//! Live operations: shared live-stream hub with instant replay, operator event
//! stream (SSE), alarm triage, per-user workspaces and guard tours.

use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::sync::{broadcast, watch};
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

use crate::api::{ApiError, AppState, bad, log_op, require_camera_priv, require_cap};
use crate::auth::{AuthUser, PRIV_LIVE, Role, privilege_for};
use crate::db;

type R<T> = std::result::Result<T, ApiError>;

const MAX_BOX_BYTES: u64 = 32 * 1024 * 1024;
const MIB: usize = 1024 * 1024;
const SETTINGS_KEY: &str = "live_settings";
const MAX_WORKSPACE_BYTES: usize = 32 * 1024;
const MAX_NOTE_CHARS: usize = 1000;
/// Rows replayed at most when an event stream reconnects.
const MAX_CATCH_UP: i64 = 500;
/// How often open streams re-check the session and camera permission.
const AUTH_RECHECK: Duration = Duration::from_secs(30);
/// ffmpeg writes once per keyframe interval, so this must exceed long GOPs.
const STALL_TIMEOUT: Duration = Duration::from_secs(60);
const START_TIMEOUT: Duration = Duration::from_secs(15);

/// Must run after the `users` and `events` tables exist. Both reuse row ids
/// after deletes, so triggers keep a new user or event from inheriting old data.
pub fn init_schema(conn: &Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS alarm_triage (
            event_id INTEGER PRIMARY KEY,
            status TEXT NOT NULL,
            note TEXT NOT NULL DEFAULT '',
            snoozed_until TEXT,
            acked_by TEXT,
            acked_at TEXT,
            closed_by TEXT,
            closed_at TEXT,
            updated_by TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS user_workspaces (
            user_id INTEGER PRIMARY KEY,
            data TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS guard_tours (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            steps TEXT NOT NULL,
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_run_by TEXT,
            last_run_at TEXT
        );
        CREATE TRIGGER IF NOT EXISTS trg_user_workspaces_cleanup AFTER DELETE ON users
        BEGIN DELETE FROM user_workspaces WHERE user_id = OLD.id; END;
        CREATE TRIGGER IF NOT EXISTS trg_alarm_triage_cleanup AFTER DELETE ON events
        BEGIN DELETE FROM alarm_triage WHERE event_id = OLD.id; END;",
    )?;
    Ok(())
}

// ---- event bus ----

/// In-process push channel for operator event streams.
///
/// A message with an `id` announces a stored `events` row: streams read that
/// row from the database. A message without `id` is forwarded as-is (SSE event
/// name = its `type`) to callers with live access to its `camera_id`.
pub struct LiveEventBus {
    tx: broadcast::Sender<Value>,
}

impl LiveEventBus {
    pub fn publish(&self, event: Value) {
        // An error only means that nobody is listening.
        let _ = self.tx.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Value> {
        self.tx.subscribe()
    }
}

pub fn new_event_bus() -> LiveEventBus {
    LiveEventBus {
        tx: broadcast::channel(256).0,
    }
}

pub fn event_bus() -> &'static LiveEventBus {
    static BUS: OnceLock<LiveEventBus> = OnceLock::new();
    BUS.get_or_init(new_event_bus)
}

/// Cancelled on Ctrl-C; endless responses would otherwise block graceful
/// shutdown, and with it the clean stop of the recorder.
fn shutdown_token() -> &'static CancellationToken {
    static TOKEN: OnceLock<CancellationToken> = OnceLock::new();
    TOKEN.get_or_init(|| {
        let token = CancellationToken::new();
        let t = token.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                t.cancel();
            }
        });
        token
    })
}

/// Cancel all endless live/SSE responses and active hub ffmpeg processes on shutdown.
pub fn shutdown() {
    shutdown_token().cancel();
    let hubs: Vec<Arc<Hub>> = hub().hubs.lock().unwrap().drain().map(|(_, h)| h).collect();
    for h in hubs {
        h.stop.cancel();
    }
}

// ---- MP4 parsing ----

/// Drain all complete top-level MP4 boxes from `buf`; an incomplete tail stays
/// in place. Boxes that are undersized, open-ended or over 32 MiB are errors.
pub fn split_mp4_boxes(buf: &mut Vec<u8>) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut boxes = Vec::new();
    let mut pos = 0usize;
    while let Some(head) = buf.get(pos..pos + 8) {
        let kind = String::from_utf8_lossy(&head[4..8]).into_owned();
        let mut size = u64::from(u32::from_be_bytes([head[0], head[1], head[2], head[3]]));
        let mut header_len = 8;
        if size == 1 {
            let Some(ext) = buf.get(pos + 8..pos + 16) else {
                break;
            };
            size = ext.iter().fold(0, |n, b| (n << 8) | u64::from(*b));
            header_len = 16;
        }
        if size < header_len {
            return Err(format!("invalid MP4 box size {size}"));
        }
        if size > MAX_BOX_BYTES {
            return Err(format!("MP4 box of {size} bytes exceeds the 32 MiB limit"));
        }
        let end = pos + size as usize;
        let Some(data) = buf.get(pos..end) else {
            break;
        };
        boxes.push((kind, data.to_vec()));
        pos = end;
    }
    buf.drain(..pos);
    Ok(boxes)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// RFC 6381 codec list read from the init segment, `None` for unknown video.
fn codecs_from_init(init: &[u8]) -> Option<String> {
    let mut codecs = if let Some(p) = find(init, b"avcC") {
        let c = init.get(p + 5..p + 8)?;
        format!("avc1.{:02x}{:02x}{:02x}", c[0], c[1], c[2])
    } else {
        let p = find(init, b"hvcC")?;
        let c = init.get(p + 5..p + 17)?;
        let entry = if find(init, b"hvc1").is_some() {
            "hvc1"
        } else {
            "hev1"
        };
        let space = ["", "A", "B", "C"][usize::from(c[0] >> 6)];
        let tier = if c[0] & 0x20 == 0 { 'L' } else { 'H' };
        let compat = u32::from_be_bytes([c[1], c[2], c[3], c[4]]).reverse_bits();
        let mut s = format!("{entry}.{space}{}.{compat:X}.{tier}{}", c[0] & 0x1f, c[11]);
        let constraints = &c[5..11];
        let used = constraints
            .iter()
            .rposition(|b| *b != 0)
            .map_or(0, |i| i + 1);
        for b in &constraints[..used] {
            s.push_str(&format!(".{b:X}"));
        }
        s
    };
    if find(init, b"mp4a").is_some() {
        codecs.push_str(",mp4a.40.2"); // audio is always encoded as AAC-LC
    }
    Some(codecs)
}

struct InitSegment {
    bytes: Bytes,
    codecs: Option<String>,
}

/// One `moof`+`mdat` pair. It starts at a keyframe, so it is a valid join point.
struct Fragment {
    init: Arc<InitSegment>,
    bytes: Bytes,
    begin: DateTime<Utc>,
    end: DateTime<Utc>,
    received: Instant,
}

enum Segment {
    Init(Vec<u8>),
    Media(Vec<u8>),
}

#[derive(Default)]
struct Assembler {
    ftyp: Vec<u8>,
    moof: Vec<u8>,
}

impl Assembler {
    fn push(&mut self, kind: &str, data: Vec<u8>) -> Option<Segment> {
        let join = |head: &mut Vec<u8>| {
            let mut out = std::mem::take(head);
            out.extend_from_slice(&data);
            out
        };
        match kind {
            "ftyp" => self.ftyp = data,
            "moof" => self.moof = data,
            "moov" => return Some(Segment::Init(join(&mut self.ftyp))),
            "mdat" if !self.moof.is_empty() => {
                return Some(Segment::Media(join(&mut self.moof)));
            }
            _ => {}
        }
        None
    }
}

// ---- live settings ----

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LiveSettings {
    pub replay_seconds: u64,
    pub max_ring_mb_per_stream: usize,
    pub max_ring_mb_total: usize,
    pub linger_seconds: u64,
    /// Cameras whose main stream stays connected so replay is always available.
    pub warm_camera_ids: Vec<String>,
}

impl Default for LiveSettings {
    fn default() -> Self {
        LiveSettings {
            replay_seconds: 30,
            max_ring_mb_per_stream: 32,
            max_ring_mb_total: 512,
            linger_seconds: 10,
            warm_camera_ids: Vec::new(),
        }
    }
}

pub fn validate_live_settings(s: &LiveSettings) -> Result<(), String> {
    if !(5..=120).contains(&s.replay_seconds) {
        return Err("replay_seconds must be 5..=120".into());
    }
    if !(1..=256).contains(&s.max_ring_mb_per_stream) {
        return Err("max_ring_mb_per_stream must be 1..=256".into());
    }
    if !(s.max_ring_mb_per_stream..=16_384).contains(&s.max_ring_mb_total) {
        return Err("max_ring_mb_total must be max_ring_mb_per_stream..=16384".into());
    }
    if s.linger_seconds > 300 {
        return Err("linger_seconds must be 0..=300".into());
    }
    if s.warm_camera_ids.len() > 32 {
        return Err("warm_camera_ids allows at most 32 cameras".into());
    }
    Ok(())
}

fn load_settings(conn: &Connection) -> anyhow::Result<LiveSettings> {
    db::get_json_setting(conn, SETTINGS_KEY)
}

// ---- live hub ----

/// Identity of one ffmpeg output. No `Debug`: `source_url` may hold a password.
#[derive(Clone, PartialEq, Eq, Hash)]
struct HubKey {
    camera_id: String,
    source_url: String,
    transport: String,
    audio: bool,
    vf: Option<String>,
}

struct StreamSpec {
    key: HubKey,
    stream: &'static str,
}

/// What a live request resolves to right now; `None` when the camera is gone.
fn resolve_stream(
    conn: &Connection,
    camera_id: &str,
    sub: bool,
    audio: bool,
) -> anyhow::Result<Option<StreamSpec>> {
    let Some(cam) = db::get_camera(conn, camera_id)? else {
        return Ok(None);
    };
    let masks = crate::cam_ops::masks_for_camera(conn, camera_id)?;
    let dynamic = crate::cam_ops::dynamic_mask_active(conn, camera_id, 5);
    let rotation = crate::hardware_ops::hardware_config_for(conn, camera_id).rotation_deg;
    // Rotate before masks/OSD so they align with the rotated preview.
    let filters: Vec<String> = crate::hardware_ops::rotation_vf(rotation)
        .map(str::to_string)
        .into_iter()
        .chain(crate::cam_ops::vf_for_camera(&cam, &masks, dynamic))
        .collect();
    let (stream, source_url) = match cam.substream_url {
        Some(url) if sub => ("sub", url),
        _ => ("main", cam.rtsp_url),
    };
    Ok(Some(StreamSpec {
        key: HubKey {
            camera_id: cam.id,
            source_url,
            transport: cam.transport,
            audio,
            vf: (!filters.is_empty()).then(|| filters.join(",")),
        },
        stream,
    }))
}

fn live_args(key: &HubKey) -> Vec<String> {
    let mut args = crate::media::input_args(&key.source_url, &key.transport);
    let mut add = |list: &[&str]| args.extend(list.iter().map(|s| s.to_string()));
    add(&["-nostdin", "-map", "0:v:0"]);
    if key.audio {
        add(&["-map", "0:a:0?", "-c:a", "aac", "-b:a", "64k"]);
    } else {
        add(&["-an"]);
    }
    match key.vf.as_deref() {
        // Fragments end at keyframes, so filtered streams force one every 2 s.
        Some(vf) => add(&[
            "-vf",
            vf,
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-tune",
            "zerolatency",
            "-force_key_frames",
            "expr:gte(t,n_forced*2)",
        ]),
        None => add(&["-c:v", "copy"]),
    }
    add(&[
        "-f",
        "mp4",
        "-movflags",
        "frag_keyframe+empty_moov+default_base_moof",
        "pipe:1",
    ]);
    args
}

struct Ring {
    fragments: VecDeque<Arc<Fragment>>,
    bytes: usize,
    /// End of the newest fragment, i.e. the start of the next one.
    last_end: DateTime<Utc>,
}

struct Hub {
    key: HubKey,
    stream: &'static str,
    started: Instant,
    viewers: AtomicUsize,
    last_viewer: Mutex<Instant>,
    restarts: AtomicU32,
    /// Guards ring, `init` updates and sends, so joining viewers miss nothing.
    ring: Mutex<Ring>,
    init: watch::Sender<Option<Arc<InitSegment>>>,
    /// `None` tells viewers that the upstream ended.
    // shortcut: a stalled client pins up to 64 fragments outside the ring budget;
    // lower the capacity if high-bitrate cameras with many slow clients use too much RAM.
    tx: broadcast::Sender<Option<Arc<Fragment>>>,
    stop: CancellationToken,
}

type Joined = (
    broadcast::Receiver<Option<Arc<Fragment>>>,
    Arc<InitSegment>,
    VecDeque<Bytes>,
);

impl Hub {
    fn new(spec: StreamSpec) -> Hub {
        Hub {
            key: spec.key,
            stream: spec.stream,
            started: Instant::now(),
            viewers: AtomicUsize::new(0),
            last_viewer: Mutex::new(Instant::now()),
            restarts: AtomicU32::new(0),
            ring: Mutex::new(Ring {
                fragments: VecDeque::new(),
                bytes: 0,
                last_end: Utc::now(),
            }),
            init: watch::Sender::new(None),
            tx: broadcast::channel(64).0,
            stop: CancellationToken::new(),
        }
    }

    fn ingest(&self, segment: Segment, max_age: Duration, max_bytes: usize) {
        let mut ring = self.ring.lock().unwrap();
        let now = Utc::now();
        match segment {
            Segment::Init(bytes) => {
                // Older fragments cannot be decoded with the new init segment.
                ring.fragments.clear();
                ring.bytes = 0;
                self.init.send_replace(Some(Arc::new(InitSegment {
                    codecs: codecs_from_init(&bytes),
                    bytes: bytes.into(),
                })));
            }
            Segment::Media(bytes) => {
                let Some(init) = self.init.borrow().clone() else {
                    return;
                };
                let fragment = Arc::new(Fragment {
                    init,
                    bytes: bytes.into(),
                    begin: ring.last_end,
                    end: now,
                    received: Instant::now(),
                });
                ring.bytes += fragment.bytes.len();
                ring.fragments.push_back(fragment.clone());
                while ring.bytes > max_bytes
                    || ring
                        .fragments
                        .front()
                        .is_some_and(|f| f.received.elapsed() > max_age)
                {
                    let Some(old) = ring.fragments.pop_front() else {
                        break;
                    };
                    ring.bytes -= old.bytes.len();
                }
                let _ = self.tx.send(Some(fragment));
            }
        }
        ring.last_end = now;
    }

    /// Upstream is gone: end all viewers, keep the ring for replay.
    fn mark_down(&self) {
        let _ring = self.ring.lock().unwrap();
        self.init.send_replace(None);
        let _ = self.tx.send(None);
    }

    /// Live feed plus the init segment and newest fragment to start with.
    fn join(&self) -> Option<Joined> {
        let ring = self.ring.lock().unwrap();
        let init = self.init.borrow().clone()?;
        let mut pending = VecDeque::from([init.bytes.clone()]);
        if let Some(f) = ring.fragments.back() {
            pending.push_back(f.bytes.clone());
        }
        Some((self.tx.subscribe(), init, pending))
    }

    fn replay(&self, seconds: u64) -> Option<ReplayClip> {
        let window = Duration::from_secs(seconds);
        let fragments: Vec<Arc<Fragment>> = {
            let ring = self.ring.lock().unwrap();
            ring.fragments
                .iter()
                .filter(|f| f.received.elapsed() <= window)
                .cloned()
                .collect()
        };
        let (first, last) = (fragments.first()?, fragments.last()?);
        Some(ReplayClip {
            codecs: last.init.codecs.clone(),
            start: first.begin,
            seconds: seconds_between(first.begin, last.end),
            chunks: std::iter::once(last.init.bytes.clone())
                .chain(fragments.iter().map(|f| f.bytes.clone()))
                .collect(),
        })
    }

    async fn pump(&self, manager: &LiveHubManager, ffmpeg: &str) -> Result<(), String> {
        let mut child = tokio::process::Command::new(ffmpeg)
            .args(live_args(&self.key))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("spawn ffmpeg: {e}"))?;
        let mut stdout = child.stdout.take().ok_or("no stdout")?;
        let mut buf = Vec::new();
        let mut assembler = Assembler::default();
        loop {
            buf.reserve(64 * 1024);
            let n = tokio::time::timeout(STALL_TIMEOUT, stdout.read_buf(&mut buf))
                .await
                .map_err(|_| "stream stalled".to_string())?
                .map_err(|e| format!("read: {e}"))?;
            if n == 0 {
                return Err("stream ended".into());
            }
            for (kind, data) in split_mp4_boxes(&mut buf)? {
                if let Some(segment) = assembler.push(&kind, data) {
                    let (max_age, max_bytes) = manager.ring_limits();
                    self.ingest(segment, max_age, max_bytes);
                }
            }
        }
    }

    /// Keep ffmpeg running, restarting it with 1-30 s backoff.
    async fn supervise(&self, manager: &LiveHubManager, ffmpeg: &str) {
        let mut backoff = 1;
        loop {
            let started = Instant::now();
            if let Err(e) = self.pump(manager, ffmpeg).await {
                tracing::warn!(camera = %self.key.camera_id, stream = self.stream, "live hub: {e}");
            }
            self.mark_down();
            self.restarts.fetch_add(1, Ordering::Relaxed);
            if started.elapsed() > Duration::from_secs(30) {
                backoff = 1;
            }
            tokio::time::sleep(Duration::from_secs(backoff)).await;
            backoff = (backoff * 2).min(30);
        }
    }
}

fn seconds_between(from: DateTime<Utc>, to: DateTime<Utc>) -> f64 {
    (to - from).num_milliseconds().max(0) as f64 / 1000.0
}

/// Counts as one viewer of the hub until dropped.
struct Viewer(Arc<Hub>);

impl Drop for Viewer {
    fn drop(&mut self) {
        *self.0.last_viewer.lock().unwrap() = Instant::now();
        self.0.viewers.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Buffered footage as playable chunks: init segment, then fragments.
pub struct ReplayClip {
    pub chunks: Vec<Bytes>,
    pub codecs: Option<String>,
    pub start: DateTime<Utc>,
    pub seconds: f64,
}

/// Public view of a hub. Never add the source URL: it may contain credentials.
#[derive(Debug, Clone, Serialize)]
pub struct LiveSession {
    pub camera_id: String,
    pub stream: &'static str,
    pub audio: bool,
    pub viewers: usize,
    pub uptime_seconds: u64,
    pub ring_seconds: f64,
    pub ring_bytes: usize,
    pub restarts: u32,
}

/// One ffmpeg per distinct live output, shared by all of its viewers.
#[derive(Default)]
pub struct LiveHubManager {
    hubs: Mutex<HashMap<HubKey, Arc<Hub>>>,
    settings: Mutex<LiveSettings>,
    warm: Mutex<HashSet<HubKey>>,
}

pub fn hub() -> &'static LiveHubManager {
    static HUB: OnceLock<LiveHubManager> = OnceLock::new();
    HUB.get_or_init(LiveHubManager::default)
}

impl LiveHubManager {
    /// Age and byte limit per ring; hubs share the total budget equally.
    fn ring_limits(&self) -> (Duration, usize) {
        let s = self.settings.lock().unwrap().clone();
        let hubs = self.hubs.lock().unwrap().len().max(1);
        (
            Duration::from_secs(s.replay_seconds),
            s.max_ring_mb_per_stream
                .saturating_mul(MIB)
                .min(s.max_ring_mb_total.saturating_mul(MIB) / hubs),
        )
    }

    /// Get or start the hub for `spec`, registering `viewers` atomically so it
    /// cannot be reaped in between.
    fn acquire(&'static self, app: &Arc<AppState>, spec: StreamSpec, viewers: usize) -> Arc<Hub> {
        let (hub, fresh) = {
            let mut hubs = self.hubs.lock().unwrap();
            let existing = hubs.get(&spec.key).cloned();
            let fresh = existing.is_none();
            let hub = existing.unwrap_or_else(|| {
                let hub = Arc::new(Hub::new(spec));
                hubs.insert(hub.key.clone(), hub.clone());
                hub
            });
            hub.viewers.fetch_add(viewers, Ordering::SeqCst);
            (hub, fresh)
        };
        if fresh {
            tokio::spawn(self.run_hub(app.clone(), hub.clone()));
        }
        hub
    }

    async fn run_hub(&self, app: Arc<AppState>, hub: Arc<Hub>) {
        let watchdog = async {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                if self.reap(&hub) {
                    return;
                }
                self.drop_stale(&app.db.lock().unwrap(), &hub.key.camera_id);
            }
        };
        tokio::select! {
            _ = hub.stop.cancelled() => {}
            _ = shutdown_token().cancelled() => {}
            _ = watchdog => {}
            _ = hub.supervise(self, &app.cfg.ffmpeg_path) => {}
        }
        hub.mark_down();
    }

    /// Remove an unwatched hub once its linger time is over.
    fn reap(&self, hub: &Hub) -> bool {
        let linger = Duration::from_secs(self.settings.lock().unwrap().linger_seconds);
        if self.warm.lock().unwrap().contains(&hub.key) {
            return false;
        }
        let mut hubs = self.hubs.lock().unwrap();
        let expired = hub.viewers.load(Ordering::SeqCst) == 0
            && hub.last_viewer.lock().unwrap().elapsed() >= linger;
        if expired {
            hubs.remove(&hub.key);
        }
        expired
    }

    /// Stop hubs whose URL, masks, rotation or overlay no longer match the
    /// camera, so neither live nor replay shows an area that is now masked.
    fn drop_stale(&self, conn: &Connection, camera_id: &str) {
        self.stop_hubs(|h| {
            h.key.camera_id == camera_id
                && match resolve_stream(conn, camera_id, h.stream == "sub", h.key.audio) {
                    Ok(spec) => spec.is_none_or(|s| s.key != h.key),
                    Err(e) => {
                        tracing::warn!(camera = %camera_id, "live hub check failed: {e}");
                        false
                    }
                }
        });
    }

    fn stop_hubs(&self, matches: impl Fn(&Hub) -> bool) {
        self.hubs.lock().unwrap().retain(|_, h| {
            let stop = matches(h);
            if stop {
                h.stop.cancel();
            }
            !stop
        });
    }

    /// Stop all hubs of a camera at once. Hubs also notice camera edits and
    /// deletion by themselves within about a second.
    #[allow(dead_code)] // optional hook for the camera delete/update handlers
    pub fn drop_camera(&self, camera_id: &str) {
        self.stop_hubs(|h| h.key.camera_id == camera_id);
    }

    pub fn active_sessions(&self) -> Vec<LiveSession> {
        let hubs: Vec<Arc<Hub>> = self.hubs.lock().unwrap().values().cloned().collect();
        let mut sessions: Vec<LiveSession> = hubs
            .iter()
            .map(|h| {
                let ring = h.ring.lock().unwrap();
                let ends = ring.fragments.front().zip(ring.fragments.back());
                LiveSession {
                    camera_id: h.key.camera_id.clone(),
                    stream: h.stream,
                    audio: h.key.audio,
                    viewers: h.viewers.load(Ordering::SeqCst),
                    uptime_seconds: h.started.elapsed().as_secs(),
                    ring_seconds: ends.map_or(0.0, |(a, b)| seconds_between(a.begin, b.end)),
                    ring_bytes: ring.bytes,
                    restarts: h.restarts.load(Ordering::Relaxed),
                }
            })
            .collect();
        sessions.sort_by(|a, b| {
            (&a.camera_id, a.stream, a.audio).cmp(&(&b.camera_id, b.stream, b.audio))
        });
        sessions
    }

    /// Footage of the last `seconds`, from the camera's hub that covers most of it.
    pub fn replay_bytes(&self, camera_id: &str, seconds: u64) -> Option<ReplayClip> {
        let hubs: Vec<Arc<Hub>> = self
            .hubs
            .lock()
            .unwrap()
            .values()
            .filter(|h| h.key.camera_id == camera_id)
            .cloned()
            .collect();
        hubs.iter()
            .filter_map(|h| h.replay(seconds))
            .max_by(|a, b| a.seconds.total_cmp(&b.seconds))
    }

    /// Apply stored settings and start hubs for the warm cameras.
    fn sync_warm(&'static self, app: &Arc<AppState>) -> anyhow::Result<()> {
        let (settings, specs) = {
            let conn = app.db.lock().unwrap();
            let settings = load_settings(&conn)?;
            let mut specs = Vec::new();
            for id in &settings.warm_camera_ids {
                specs.extend(resolve_stream(&conn, id, false, false)?);
            }
            (settings, specs)
        };
        *self.settings.lock().unwrap() = settings;
        *self.warm.lock().unwrap() = specs.iter().map(|s| s.key.clone()).collect();
        for spec in specs {
            self.acquire(app, spec, 0);
        }
        Ok(())
    }
}

/// Keeps `warm_camera_ids` connected across restarts and camera edits.
#[allow(dead_code)] // hook for api::spawn_workers
pub fn spawn_worker(app: Arc<AppState>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if let Err(e) = hub().sync_warm(&app) {
                tracing::warn!("warm live streams: {e}");
            }
        }
    });
}

fn bearer(headers: &HeaderMap) -> String {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
        .to_string()
}

/// Re-validate the session behind an open stream without refreshing its idle
/// timer, so a forgotten tab can still be signed out for inactivity.
fn session_user(app: &AppState, token: &str) -> Option<AuthUser> {
    if token.starts_with(crate::security_ops::API_KEY_PREFIX) {
        let conn = app.db.lock().unwrap();
        return crate::security_ops::authenticate_api_key(
            &conn,
            token,
            "GET",
            "/api/events/stream",
        )
        .ok();
    }
    let (user_id, idle) = app.tokens.peek_idle(token)?;
    let user = db::get_user(&app.db.lock().unwrap(), user_id)
        .ok()
        .flatten()
        .filter(|u| u.enabled)?;
    let limit = Duration::from_secs((user.inactivity_minutes.max(0) as u64).saturating_mul(60));
    if !limit.is_zero() && idle >= limit {
        return None;
    }
    if !user.activation_schedule.trim().is_empty()
        && !crate::schedule::allowed_at(&user.activation_schedule, &chrono::Local::now())
    {
        return None;
    }
    Some(AuthUser {
        id: user.id,
        role: Role::parse(&user.role)?,
        username: user.username,
    })
}

fn may_watch(app: &AppState, token: &str, camera_id: &str) -> bool {
    session_user(app, token).is_some_and(|user| {
        privilege_for(&app.db.lock().unwrap(), &user, camera_id) & PRIV_LIVE != 0
    })
}

fn recheck_interval() -> tokio::time::Interval {
    let mut t = tokio::time::interval_at(tokio::time::Instant::now() + AUTH_RECHECK, AUTH_RECHECK);
    t.set_missed_tick_behavior(MissedTickBehavior::Delay);
    t
}

/// Shared replacement for the per-request ffmpeg in `api::live`.
///
/// The first media timestamp of a late joiner is not zero: clients must seek
/// to `buffered.start(0)`, and must reconnect when the response ends.
pub async fn live_response(
    app: &Arc<AppState>,
    user: &AuthUser,
    headers: &HeaderMap,
    camera_id: &str,
    sub: bool,
    audio: bool,
) -> R<Response> {
    let spec = {
        let conn = app.db.lock().unwrap();
        require_camera_priv(&conn, user, camera_id, PRIV_LIVE)?;
        *hub().settings.lock().unwrap() = load_settings(&conn)?;
        resolve_stream(&conn, camera_id, sub, audio)?
            .ok_or_else(|| ApiError::NotFound("camera not found".into()))?
    };
    let viewer = Viewer(hub().acquire(app, spec, 1));
    let unavailable = || ApiError::BadGateway("camera stream is not available".into());
    let mut init_rx = viewer.0.init.subscribe();
    tokio::time::timeout(START_TIMEOUT, init_rx.wait_for(Option::is_some))
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;
    let (rx, init, pending) = viewer.0.join().ok_or_else(unavailable)?;

    struct Feed {
        app: Arc<AppState>,
        token: String,
        viewer: Viewer,
        rx: broadcast::Receiver<Option<Arc<Fragment>>>,
        init: Arc<InitSegment>,
        pending: VecDeque<Bytes>,
        recheck: tokio::time::Interval,
    }
    let mut res = Response::builder()
        .header(header::CONTENT_TYPE, "video/mp4")
        .header(header::CACHE_CONTROL, "no-store")
        .header("X-Rcam-Shared", "1");
    if let Some(codecs) = &init.codecs {
        res = res.header("X-Rcam-Codecs", codecs);
    }
    let feed = Feed {
        app: app.clone(),
        token: bearer(headers),
        viewer,
        rx,
        init,
        pending,
        recheck: recheck_interval(),
    };
    let stream = futures::stream::unfold(feed, |mut f| async move {
        loop {
            if let Some(chunk) = f.pending.pop_front() {
                return Some((Ok::<_, Infallible>(chunk), f));
            }
            tokio::select! {
                _ = shutdown_token().cancelled() => return None,
                _ = f.recheck.tick() => {
                    if !may_watch(&f.app, &f.token, &f.viewer.0.key.camera_id) {
                        return None;
                    }
                }
                msg = f.rx.recv() => match msg {
                    Ok(Some(frag)) if Arc::ptr_eq(&frag.init, &f.init) => {
                        f.pending.push_back(frag.bytes.clone());
                    }
                    // A slow client skips ahead; every fragment is a join point.
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    _ => return None,
                },
            }
        }
    });
    Ok(res.body(Body::from_stream(stream)).unwrap())
}

// ---- live handlers ----

async fn list_sessions(Extension(user): Extension<AuthUser>) -> R<Json<Vec<LiveSession>>> {
    require_cap(&user, user.role.can_manage_system(), "live sessions")?;
    Ok(Json(hub().active_sessions()))
}

async fn get_live_settings(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<LiveSettings>> {
    require_cap(&user, user.role.can_manage_system(), "live settings")?;
    Ok(Json(load_settings(&app.db.lock().unwrap())?))
}

async fn put_live_settings(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(mut settings): Json<LiveSettings>,
) -> R<Json<LiveSettings>> {
    require_cap(&user, user.role.can_manage_system(), "live settings")?;
    settings.warm_camera_ids.sort();
    settings.warm_camera_ids.dedup();
    validate_live_settings(&settings).map_err(bad)?;
    {
        let conn = app.db.lock().unwrap();
        for id in &settings.warm_camera_ids {
            if db::get_camera(&conn, id)?.is_none() {
                return Err(bad("warm_camera_ids contains an unknown camera"));
            }
        }
        db::set_json_setting(&conn, SETTINGS_KEY, &settings)?;
        log_op(&conn, &user.username, "live_settings_update", None);
    }
    hub().sync_warm(&app)?;
    Ok(Json(settings))
}

fn default_replay_seconds() -> u64 {
    30
}

#[derive(Deserialize)]
struct ReplayQuery {
    #[serde(default = "default_replay_seconds")]
    seconds: u64,
}

async fn replay(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Query(q): Query<ReplayQuery>,
) -> R<Response> {
    let clip = {
        let conn = app.db.lock().unwrap();
        require_camera_priv(&conn, &user, &id, PRIV_LIVE)?;
        if !(5..=120).contains(&q.seconds) {
            return Err(bad("seconds must be 5..=120"));
        }
        hub().drop_stale(&conn, &id);
        let clip = hub()
            .replay_bytes(&id, q.seconds)
            .ok_or_else(|| ApiError::NotFound("no replay buffer for this camera".into()))?;
        log_op(&conn, &user.username, "live_replay", Some(&id));
        clip
    };
    let mut res = Response::builder()
        .header(header::CONTENT_TYPE, "video/mp4")
        .header(header::CACHE_CONTROL, "no-store")
        .header(
            "X-Rcam-Replay-Start",
            clip.start.to_rfc3339_opts(SecondsFormat::Millis, true),
        )
        .header("X-Rcam-Replay-Seconds", format!("{:.1}", clip.seconds));
    if let Some(codecs) = clip.codecs {
        res = res.header("X-Rcam-Codecs", codecs);
    }
    let chunks = clip.chunks.into_iter().map(Ok::<_, Infallible>);
    Ok(res
        .body(Body::from_stream(futures::stream::iter(chunks)))
        .unwrap())
}

// ---- operator event stream ----

fn max_event_id(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row("SELECT COALESCE(MAX(id), 0) FROM events", [], |r| r.get(0))
}

/// Visible events after `last`, advancing it. The flag asks the client to
/// reload: rows were skipped, or ids restarted after events were deleted.
fn events_since(
    conn: &Connection,
    user: &AuthUser,
    last: &mut i64,
) -> rusqlite::Result<(Vec<db::Event>, bool)> {
    let max = max_event_id(conn)?;
    if max < *last {
        *last = max;
        return Ok((Vec::new(), true));
    }
    let from = (*last).max(max - MAX_CATCH_UP);
    let skipped = from > *last;
    let mut stmt = conn.prepare_cached(
        "SELECT id, camera_id, kind, detail, created_at FROM events WHERE id > ?1 ORDER BY id",
    )?;
    let mut events = stmt
        .query_map(params![from], |r| {
            Ok(db::Event {
                id: r.get(0)?,
                camera_id: r.get(1)?,
                kind: r.get(2)?,
                detail: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    *last = max;
    events.retain(|e| privilege_for(conn, user, &e.camera_id) != 0);
    Ok((events, skipped))
}

fn sse(name: &str, data: &impl Serialize) -> Option<SseEvent> {
    SseEvent::default().event(name).json_data(data).ok()
}

/// SSE form of a bus message without stored row, if `user` may see it.
fn push_event(conn: &Connection, user: &AuthUser, msg: &Value) -> Option<SseEvent> {
    let visible = match msg["camera_id"].as_str() {
        Some(cam) => privilege_for(conn, user, cam) & PRIV_LIVE != 0,
        None => user.role.can_manage_system(),
    };
    if !visible {
        return None;
    }
    // Event names with line breaks would panic inside axum.
    let name = msg["type"]
        .as_str()
        .filter(|t| t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or("message");
    sse(name, msg)
}

async fn event_stream(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    headers: HeaderMap,
) -> R<Response> {
    struct Feed {
        app: Arc<AppState>,
        user: AuthUser,
        token: String,
        last: i64,
        rx: broadcast::Receiver<Value>,
        pending: VecDeque<SseEvent>,
        poll: tokio::time::Interval,
        recheck: tokio::time::Interval,
    }
    let last = match headers.get("last-event-id") {
        Some(v) => v
            .to_str()
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .filter(|v| *v >= 0)
            .ok_or_else(|| bad("Last-Event-ID must be an event id"))?,
        None => max_event_id(&app.db.lock().unwrap())?,
    };
    // Polling catches the writers that insert events without using the bus.
    let mut poll = tokio::time::interval(Duration::from_secs(1));
    poll.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let feed = Feed {
        app,
        user,
        token: bearer(&headers),
        last,
        rx: event_bus().subscribe(),
        pending: VecDeque::new(),
        poll,
        recheck: recheck_interval(),
    };
    let stream = futures::stream::unfold(feed, |mut f| async move {
        loop {
            if let Some(ev) = f.pending.pop_front() {
                return Some((Ok::<_, Infallible>(ev), f));
            }
            tokio::select! {
                _ = shutdown_token().cancelled() => return None,
                _ = f.recheck.tick() => {
                    f.user = session_user(&f.app, &f.token)?;
                    continue;
                }
                _ = f.poll.tick() => {}
                msg = f.rx.recv() => match msg {
                    Ok(msg) if msg.get("id").is_none() => {
                        let conn = f.app.db.lock().unwrap();
                        f.pending.extend(push_event(&conn, &f.user, &msg));
                        continue;
                    }
                    Ok(_) => {}
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        f.pending.extend(sse("resync", &json!({ "reason": "lagged" })));
                    }
                    Err(broadcast::error::RecvError::Closed) => return None,
                },
            }
            let result = events_since(&f.app.db.lock().unwrap(), &f.user, &mut f.last);
            match result {
                Ok((events, resync)) => {
                    if resync {
                        f.pending.extend(sse("resync", &json!({ "reason": "gap" })));
                    }
                    f.pending.extend(
                        events
                            .iter()
                            .filter_map(|e| Some(sse("event", e)?.id(e.id.to_string()))),
                    );
                }
                Err(e) => tracing::warn!("event stream query failed: {e}"),
            }
        }
    });
    let keep_alive = KeepAlive::new()
        .interval(Duration::from_secs(15))
        .text("keep-alive");
    Ok((
        [("X-Accel-Buffering", "no")],
        Sse::new(stream).keep_alive(keep_alive),
    )
        .into_response())
}

// ---- alarms ----

/// Event joined with its triage state. Events without triage row are `open`.
#[derive(Debug, Clone, Serialize)]
pub struct Alarm {
    pub event_id: i64,
    pub camera_id: String,
    pub camera_name: Option<String>,
    pub kind: String,
    pub detail: Option<String>,
    pub created_at: String,
    /// open | acked | snoozed | closed (an expired snooze is open again)
    pub status: String,
    pub note: String,
    pub snoozed_until: Option<String>,
    pub acked_by: Option<String>,
    pub acked_at: Option<String>,
    pub closed_by: Option<String>,
    pub closed_at: Option<String>,
}

/// `?1` is the current time.
const ALARM_SELECT: &str = "SELECT e.id, e.camera_id, c.name, e.kind, e.detail, e.created_at,
        CASE WHEN t.status IS NULL OR (t.status = 'snoozed' AND t.snoozed_until <= ?1)
             THEN 'open' ELSE t.status END AS state,
        COALESCE(t.note, ''), t.snoozed_until, t.acked_by, t.acked_at, t.closed_by, t.closed_at
     FROM events e
     LEFT JOIN alarm_triage t ON t.event_id = e.id
     LEFT JOIN cameras c ON c.id = e.camera_id";

/// Routine bookkeeping events that need no operator response.
const ROUTINE_KINDS: &str = "'recorder_start','recorder_stop','recorder_exit','camera_enabled',\
    'camera_disabled','camera_resumed','action_rule','io_output','deterrence'";

fn row_to_alarm(r: &rusqlite::Row) -> rusqlite::Result<Alarm> {
    Ok(Alarm {
        event_id: r.get(0)?,
        camera_id: r.get(1)?,
        camera_name: r.get(2)?,
        kind: r.get(3)?,
        detail: r.get(4)?,
        created_at: r.get(5)?,
        status: r.get(6)?,
        note: r.get(7)?,
        snoozed_until: r.get(8)?,
        acked_by: r.get(9)?,
        acked_at: r.get(10)?,
        closed_by: r.get(11)?,
        closed_at: r.get(12)?,
    })
}

fn get_alarm(conn: &Connection, event_id: i64) -> rusqlite::Result<Option<Alarm>> {
    conn.query_row(
        &format!("{ALARM_SELECT} WHERE e.id = ?2"),
        params![db::now(), event_id],
        row_to_alarm,
    )
    .optional()
}

#[derive(Deserialize)]
struct AlarmQuery {
    status: Option<String>,
    camera_id: Option<String>,
    limit: Option<i64>,
}

fn list_alarms(conn: &Connection, user: &AuthUser, q: &AlarmQuery) -> rusqlite::Result<Vec<Alarm>> {
    let restricted_user = (!user.role.unrestricted_cameras()).then_some(user.id);
    // shortcut: a rare status scans the events table newest-first; index triage
    // status and query from that side once event counts reach the millions.
    let mut stmt = conn.prepare(&format!(
        "{ALARM_SELECT}
         WHERE e.kind NOT IN ({ROUTINE_KINDS})
           AND (?2 IS NULL OR e.camera_id = ?2)
           AND (?3 IS NULL OR state = ?3)
           AND (?4 IS NULL OR EXISTS (SELECT 1 FROM camera_permissions p
                WHERE p.user_id = ?4 AND p.camera_id = e.camera_id AND p.privilege & {PRIV_LIVE} != 0))
         ORDER BY e.id DESC LIMIT ?5"
    ))?;
    stmt.query_map(
        params![
            db::now(),
            q.camera_id,
            q.status,
            restricted_user,
            q.limit.unwrap_or(100).clamp(1, 1000)
        ],
        row_to_alarm,
    )?
    .collect()
}

async fn list_alarms_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<AlarmQuery>,
) -> R<Json<Value>> {
    if let Some(s) = q.status.as_deref()
        && !matches!(s, "open" | "acked" | "snoozed" | "closed")
    {
        return Err(bad("status must be open, acked, snoozed or closed"));
    }
    let conn = app.db.lock().unwrap();
    if let Some(cam) = q.camera_id.as_deref() {
        require_camera_priv(&conn, &user, cam, PRIV_LIVE)?;
    }
    Ok(Json(
        json!({ "alarms": list_alarms(&conn, &user, &q)?, "server_time": db::now() }),
    ))
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Triage {
    Ack,
    Snooze(i64),
    Close,
}

impl Triage {
    fn status(self) -> &'static str {
        match self {
            Triage::Ack => "acked",
            Triage::Snooze(_) => "snoozed",
            Triage::Close => "closed",
        }
    }

    /// Closed is final, and only the first acknowledgement counts.
    fn allowed_from(self, status: &str) -> bool {
        status != "closed" && !(self == Triage::Ack && status == "acked")
    }
}

/// The caller holds the database lock, so check and write cannot race.
fn save_triage(
    conn: &Connection,
    event_id: i64,
    username: &str,
    action: Triage,
    note: Option<&str>,
) -> rusqlite::Result<()> {
    let snoozed_until = match action {
        Triage::Snooze(minutes) => Some(
            (Utc::now() + chrono::Duration::minutes(minutes))
                .to_rfc3339_opts(SecondsFormat::Secs, true),
        ),
        _ => None,
    };
    conn.execute(
        "INSERT INTO alarm_triage (event_id, status, note, snoozed_until, updated_by, updated_at,
                                   acked_by, acked_at, closed_by, closed_at)
         VALUES (?1, ?2, COALESCE(?3, ''), ?4, ?5, ?6,
                 CASE WHEN ?2 = 'acked' THEN ?5 END, CASE WHEN ?2 = 'acked' THEN ?6 END,
                 CASE WHEN ?2 = 'closed' THEN ?5 END, CASE WHEN ?2 = 'closed' THEN ?6 END)
         ON CONFLICT(event_id) DO UPDATE SET
             status = excluded.status,
             note = COALESCE(?3, note),
             snoozed_until = excluded.snoozed_until,
             updated_by = excluded.updated_by,
             updated_at = excluded.updated_at,
             acked_by = COALESCE(excluded.acked_by, acked_by),
             acked_at = COALESCE(excluded.acked_at, acked_at),
             closed_by = excluded.closed_by,
             closed_at = excluded.closed_at",
        params![
            event_id,
            action.status(),
            note,
            snoozed_until,
            username,
            db::now()
        ],
    )?;
    Ok(())
}

fn triage_alarm(
    app: &AppState,
    user: &AuthUser,
    event_id: i64,
    action: Triage,
    note: Option<String>,
) -> R<Response> {
    let note = note.as_deref().map(str::trim);
    if note.is_some_and(|n| n.chars().count() > MAX_NOTE_CHARS) {
        return Err(bad(format!(
            "note must be at most {MAX_NOTE_CHARS} characters"
        )));
    }
    let not_found = || ApiError::NotFound("alarm not found".into());
    let alarm = {
        let conn = app.db.lock().unwrap();
        let current = get_alarm(&conn, event_id)?.ok_or_else(not_found)?;
        // No existence check on the camera: alarms of deleted cameras stay closable.
        if privilege_for(&conn, user, &current.camera_id) & PRIV_LIVE == 0 {
            return Err(ApiError::Forbidden(
                "insufficient privileges for this camera".into(),
            ));
        }
        if !action.allowed_from(&current.status) {
            let error = format!("alarm is already {}", current.status);
            return Ok((
                StatusCode::CONFLICT,
                Json(json!({ "error": error, "alarm": current })),
            )
                .into_response());
        }
        save_triage(&conn, event_id, &user.username, action, note)?;
        log_op(
            &conn,
            &user.username,
            &format!("alarm_{}", action.status()),
            Some(&event_id.to_string()),
        );
        get_alarm(&conn, event_id)?.ok_or_else(not_found)?
    };
    event_bus().publish(json!({
        "type": "alarm",
        "event_id": event_id,
        "camera_id": alarm.camera_id,
        "status": alarm.status,
        "updated_by": user.username,
    }));
    Ok(Json(alarm).into_response())
}

#[derive(Default, Deserialize)]
struct NoteBody {
    note: Option<String>,
}

/// The body is optional, with or without a JSON content type.
fn parse_note(body: &[u8]) -> R<Option<String>> {
    if body.is_empty() {
        return Ok(None);
    }
    serde_json::from_slice::<NoteBody>(body)
        .map(|b| b.note)
        .map_err(|_| bad("body must be JSON like {\"note\":\"...\"}"))
}

async fn ack_alarm(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(event_id): Path<i64>,
    body: Bytes,
) -> R<Response> {
    triage_alarm(&app, &user, event_id, Triage::Ack, parse_note(&body)?)
}

async fn close_alarm(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(event_id): Path<i64>,
    body: Bytes,
) -> R<Response> {
    triage_alarm(&app, &user, event_id, Triage::Close, parse_note(&body)?)
}

#[derive(Deserialize)]
struct SnoozeBody {
    minutes: i64,
    note: Option<String>,
}

async fn snooze_alarm(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(event_id): Path<i64>,
    Json(body): Json<SnoozeBody>,
) -> R<Response> {
    if !(1..=1440).contains(&body.minutes) {
        return Err(bad("minutes must be 1..=1440"));
    }
    triage_alarm(
        &app,
        &user,
        event_id,
        Triage::Snooze(body.minutes),
        body.note,
    )
}

// ---- workspace ----

async fn get_workspace(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Value>> {
    let data: Option<String> = app
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT data FROM user_workspaces WHERE user_id = ?1",
            params![user.id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(Json(match data {
        Some(s) => serde_json::from_str(&s)?,
        None => json!({}),
    }))
}

async fn put_workspace(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    body: Bytes,
) -> R<Json<Value>> {
    if body.len() > MAX_WORKSPACE_BYTES {
        return Err(bad("workspace must be at most 32 KiB"));
    }
    let data: Value =
        serde_json::from_slice(&body).map_err(|_| bad("workspace must be valid JSON"))?;
    app.db.lock().unwrap().execute(
        "INSERT INTO user_workspaces (user_id, data, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(user_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at",
        params![user.id, data.to_string(), db::now()],
    )?;
    Ok(Json(data))
}

// ---- guard tours ----

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TourStep {
    pub camera_id: String,
    pub dwell_seconds: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GuardTour {
    pub id: i64,
    pub name: String,
    pub steps: Vec<TourStep>,
    /// Steps on cameras the caller cannot view (or that no longer exist).
    pub hidden_steps: usize,
    pub created_by: String,
    pub created_at: String,
    pub last_run_by: Option<String>,
    pub last_run_at: Option<String>,
}

#[derive(Deserialize)]
struct TourBody {
    name: String,
    steps: Vec<TourStep>,
}

fn validate_tour(name: &str, steps: &[TourStep]) -> Result<(), String> {
    if !(1..=100).contains(&name.chars().count()) {
        return Err("name must be 1..=100 characters".into());
    }
    if !(1..=100).contains(&steps.len()) {
        return Err("a tour needs 1..=100 steps".into());
    }
    if steps.iter().any(|s| !(3..=600).contains(&s.dwell_seconds)) {
        return Err("dwell_seconds must be 3..=600".into());
    }
    Ok(())
}

const TOUR_SELECT: &str =
    "SELECT id, name, steps, created_by, created_at, last_run_by, last_run_at FROM guard_tours";

fn row_to_tour(r: &rusqlite::Row) -> rusqlite::Result<GuardTour> {
    let steps: String = r.get(2)?;
    Ok(GuardTour {
        id: r.get(0)?,
        name: r.get(1)?,
        steps: serde_json::from_str(&steps).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
        })?,
        hidden_steps: 0,
        created_by: r.get(3)?,
        created_at: r.get(4)?,
        last_run_by: r.get(5)?,
        last_run_at: r.get(6)?,
    })
}

fn hide_inaccessible_steps(conn: &Connection, user: &AuthUser, tour: &mut GuardTour) {
    let total = tour.steps.len();
    tour.steps
        .retain(|s| require_camera_priv(conn, user, &s.camera_id, PRIV_LIVE).is_ok());
    tour.hidden_steps = total - tour.steps.len();
}

fn get_tour(conn: &Connection, user: &AuthUser, id: i64) -> R<GuardTour> {
    let mut tour = conn
        .query_row(
            &format!("{TOUR_SELECT} WHERE id = ?1"),
            params![id],
            row_to_tour,
        )
        .optional()?
        .ok_or_else(|| ApiError::NotFound("guard tour not found".into()))?;
    hide_inaccessible_steps(conn, user, &mut tour);
    Ok(tour)
}

async fn list_tours(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Vec<GuardTour>>> {
    require_cap(&user, user.role.can_manage_cameras(), "guard tours")?;
    let conn = app.db.lock().unwrap();
    let mut tours = conn
        .prepare(&format!("{TOUR_SELECT} ORDER BY name, id"))?
        .query_map([], row_to_tour)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for tour in &mut tours {
        hide_inaccessible_steps(&conn, &user, tour);
    }
    Ok(Json(tours))
}

async fn add_tour(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(body): Json<TourBody>,
) -> R<(StatusCode, Json<GuardTour>)> {
    require_cap(&user, user.role.can_manage_cameras(), "guard tours")?;
    let name = body.name.trim();
    validate_tour(name, &body.steps).map_err(bad)?;
    let conn = app.db.lock().unwrap();
    for step in &body.steps {
        require_camera_priv(&conn, &user, &step.camera_id, PRIV_LIVE)?;
        if let Some(preset) = step.preset_id {
            let known: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM ptz_presets WHERE id = ?1 AND camera_id = ?2)",
                params![preset, step.camera_id],
                |r| r.get(0),
            )?;
            if !known {
                return Err(bad("preset_id does not belong to the step's camera"));
            }
        }
    }
    conn.execute(
        "INSERT INTO guard_tours (name, steps, created_by, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![
            name,
            serde_json::to_string(&body.steps)?,
            user.username,
            db::now()
        ],
    )?;
    let id = conn.last_insert_rowid();
    log_op(&conn, &user.username, "guard_tour_create", Some(name));
    Ok((StatusCode::CREATED, Json(get_tour(&conn, &user, id)?)))
}

async fn delete_tour(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_cameras(), "guard tours")?;
    let conn = app.db.lock().unwrap();
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT created_by, steps FROM guard_tours WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((created_by, steps_json)) = row else {
        return Err(ApiError::NotFound("guard tour not found".into()));
    };
    if !user.role.can_manage_system() && created_by != user.username {
        let steps: Vec<TourStep> = serde_json::from_str(&steps_json).unwrap_or_default();
        let all_allowed = steps
            .iter()
            .all(|s| privilege_for(&conn, &user, &s.camera_id) & PRIV_LIVE != 0);
        if !all_allowed {
            return Err(ApiError::Forbidden(
                "insufficient privileges to delete this guard tour".into(),
            ));
        }
    }
    conn.execute("DELETE FROM guard_tours WHERE id = ?1", params![id])?;
    log_op(
        &conn,
        &user.username,
        "guard_tour_delete",
        Some(&id.to_string()),
    );
    Ok(StatusCode::NO_CONTENT)
}

/// Record the start of a tour and return the steps for the client to play.
async fn run_tour(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<Json<GuardTour>> {
    require_cap(&user, user.role.can_manage_cameras(), "guard tours")?;
    let conn = app.db.lock().unwrap();
    if get_tour(&conn, &user, id)?.steps.is_empty() {
        return Err(bad("no camera of this tour is accessible"));
    }
    conn.execute(
        "UPDATE guard_tours SET last_run_by = ?1, last_run_at = ?2 WHERE id = ?3",
        params![user.username, db::now(), id],
    )?;
    let tour = get_tour(&conn, &user, id)?;
    log_op(
        &conn,
        &user.username,
        "guard_tour_run",
        Some(&format!(
            "{} ({id}): {} step(s), {} skipped",
            tour.name,
            tour.steps.len(),
            tour.hidden_steps
        )),
    );
    Ok(Json(tour))
}

// ---- router ----

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/live/sessions", get(list_sessions))
        .route(
            "/api/live/settings",
            get(get_live_settings).put(put_live_settings),
        )
        .route("/api/cameras/{id}/replay", get(replay))
        .route("/api/events/stream", get(event_stream))
        .route("/api/alarms", get(list_alarms_handler))
        .route("/api/alarms/{event_id}/ack", post(ack_alarm))
        .route("/api/alarms/{event_id}/snooze", post(snooze_alarm))
        .route("/api/alarms/{event_id}/close", post(close_alarm))
        .route("/api/me/workspace", get(get_workspace).put(put_workspace))
        .route("/api/guard-tours", get(list_tours).post(add_tour))
        .route("/api/guard-tours/{id}", delete(delete_tour))
        .route("/api/guard-tours/{id}/run", post(run_tour))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use futures::StreamExt;
    use tower::ServiceExt;

    const HOUR: Duration = Duration::from_secs(3600);

    fn mp4_box(kind: &str, payload: &[u8]) -> Vec<u8> {
        let mut b = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
        b.extend_from_slice(kind.as_bytes());
        b.extend_from_slice(payload);
        b
    }

    /// ftyp + moov (H.264 High-ish config record), then two fragments.
    fn sample_stream() -> Vec<u8> {
        [
            mp4_box("ftyp", b"isom"),
            mp4_box("moov", b"....avcC\x01\x4d\x00\x28...."),
            mp4_box("moof", b"1"),
            mp4_box("mdat", b"first"),
            mp4_box("moof", b"2"),
            mp4_box("mdat", b"second"),
        ]
        .concat()
    }

    // ---- box splitter ----

    #[test]
    fn splits_boxes_cut_at_every_offset() {
        let data = sample_stream();
        let whole = split_mp4_boxes(&mut data.clone()).unwrap();
        let kinds: Vec<&str> = whole.iter().map(|b| b.0.as_str()).collect();
        assert_eq!(kinds, ["ftyp", "moov", "moof", "mdat", "moof", "mdat"]);
        for cut in 0..=data.len() {
            let mut buf = data[..cut].to_vec();
            let mut got = split_mp4_boxes(&mut buf).unwrap();
            buf.extend_from_slice(&data[cut..]);
            got.extend(split_mp4_boxes(&mut buf).unwrap());
            assert_eq!(got, whole, "cut at {cut}");
            assert!(buf.is_empty());
        }
        let mut buf = Vec::new();
        let mut got = Vec::new();
        for b in &data {
            buf.push(*b);
            got.extend(split_mp4_boxes(&mut buf).unwrap());
        }
        assert_eq!(got, whole);
    }

    #[test]
    fn keeps_truncated_tail() {
        let mut buf = mp4_box("moof", b"x");
        let tail = &mp4_box("mdat", b"payload")[..10];
        buf.extend_from_slice(tail);
        assert_eq!(split_mp4_boxes(&mut buf).unwrap().len(), 1);
        assert_eq!(buf, tail);
        assert!(split_mp4_boxes(&mut Vec::new()).unwrap().is_empty());
    }

    #[test]
    fn rejects_bad_box_sizes() {
        for size in [0u32, 2, 7, MAX_BOX_BYTES as u32 + 1, u32::MAX] {
            let mut buf = size.to_be_bytes().to_vec();
            buf.extend_from_slice(b"mdat");
            assert!(split_mp4_boxes(&mut buf).is_err(), "size {size}");
        }
        // exactly at the limit: accepted, waiting for data
        let mut buf = (MAX_BOX_BYTES as u32).to_be_bytes().to_vec();
        buf.extend_from_slice(b"mdat");
        assert!(split_mp4_boxes(&mut buf).unwrap().is_empty());
        assert_eq!(buf.len(), 8);
        assert_eq!(
            split_mp4_boxes(&mut mp4_box("free", b"")).unwrap()[0].0,
            "free"
        );
    }

    #[test]
    fn extended_box_sizes() {
        let ext = |size: u64, payload: &[u8]| {
            let mut b = 1u32.to_be_bytes().to_vec();
            b.extend_from_slice(b"mdat");
            b.extend_from_slice(&size.to_be_bytes());
            b.extend_from_slice(payload);
            b
        };
        let full = ext(19, b"abc");
        for cut in 0..full.len() {
            let mut buf = full[..cut].to_vec();
            assert!(split_mp4_boxes(&mut buf).unwrap().is_empty());
            assert_eq!(buf.len(), cut);
        }
        assert_eq!(
            split_mp4_boxes(&mut full.clone()).unwrap(),
            vec![("mdat".to_string(), full)]
        );
        for size in [0, 8, 15, MAX_BOX_BYTES + 1, u64::MAX] {
            assert!(split_mp4_boxes(&mut ext(size, b"")).is_err(), "size {size}");
        }
    }

    #[test]
    fn codec_strings() {
        assert_eq!(
            codecs_from_init(b"..avcC\x01\x4d\x00\x28..").as_deref(),
            Some("avc1.4d0028")
        );
        assert_eq!(
            codecs_from_init(b"..avcC\x01\x64\x00\x1f..mp4a..").as_deref(),
            Some("avc1.64001f,mp4a.40.2")
        );
        assert_eq!(
            codecs_from_init(b"hev1hvcC\x01\x01\x60\0\0\0\xb0\0\0\0\0\0\x5d..").as_deref(),
            Some("hev1.1.6.L93.B0")
        );
        assert_eq!(codecs_from_init(b"avcC\x01"), None);
        assert_eq!(codecs_from_init(b"nothing"), None);
    }

    // ---- hub ----

    fn test_hub(camera_id: &str) -> Hub {
        Hub::new(StreamSpec {
            key: HubKey {
                camera_id: camera_id.into(),
                source_url: "rtsp://admin:hunter2@cam/1".into(),
                transport: "tcp".into(),
                audio: false,
                vf: None,
            },
            stream: "main",
        })
    }

    fn feed(hub: &Hub, data: &[u8], max_age: Duration, max_bytes: usize) {
        let mut asm = Assembler::default();
        for (kind, data) in split_mp4_boxes(&mut data.to_vec()).unwrap() {
            if let Some(s) = asm.push(&kind, data) {
                hub.ingest(s, max_age, max_bytes);
            }
        }
    }

    #[test]
    fn ring_replay_and_join() {
        let hub = test_hub("c1");
        assert!(hub.join().is_none());
        assert!(hub.replay(30).is_none());
        feed(&hub, &sample_stream(), HOUR, MIB);
        let clip = hub.replay(30).unwrap();
        assert_eq!(clip.chunks.concat(), sample_stream());
        assert_eq!(clip.codecs.as_deref(), Some("avc1.4d0028"));

        // A late viewer starts at the newest fragment and gets no duplicates.
        let (mut rx, _, pending) = hub.join().unwrap();
        assert_eq!(pending.len(), 2);
        assert!(pending[1].ends_with(b"second"));
        assert!(rx.try_recv().is_err());

        // Upstream loss ends viewers but keeps the replay.
        hub.mark_down();
        assert!(rx.try_recv().unwrap().is_none());
        assert!(hub.join().is_none());
        assert!(hub.replay(30).is_some());

        // A new init segment replaces the old footage.
        feed(&hub, &sample_stream()[..40], HOUR, MIB);
        assert!(hub.replay(30).is_none());
        assert_eq!(hub.ring.lock().unwrap().bytes, 0);
    }

    #[test]
    fn ring_is_bounded_by_bytes_and_age() {
        let hub = test_hub("c1");
        let second = mp4_box("moof", b"2").len() + mp4_box("mdat", b"second").len();
        feed(&hub, &sample_stream(), HOUR, second);
        assert_eq!(hub.ring.lock().unwrap().fragments.len(), 1);
        assert_eq!(hub.ring.lock().unwrap().bytes, second);
        feed(&hub, &sample_stream(), HOUR, second - 1);
        assert_eq!(hub.ring.lock().unwrap().bytes, 0);
        feed(&hub, &sample_stream(), Duration::ZERO, MIB);
        assert_eq!(hub.ring.lock().unwrap().fragments.len(), 0);
    }

    #[test]
    fn manager_sessions_limits_reap_and_drop() {
        let m = LiveHubManager::default();
        for id in ["a", "b"] {
            let hub = Arc::new(test_hub(id));
            feed(&hub, &sample_stream(), HOUR, MIB);
            m.hubs.lock().unwrap().insert(hub.key.clone(), hub);
        }
        let json = serde_json::to_string(&m.active_sessions()).unwrap();
        assert!(json.contains("\"camera_id\":\"a\""));
        assert!(!json.contains("rtsp") && !json.contains("hunter2"));
        assert!(m.replay_bytes("a", 30).is_some());
        assert!(m.replay_bytes("missing", 30).is_none());

        *m.settings.lock().unwrap() = LiveSettings {
            max_ring_mb_per_stream: 32,
            max_ring_mb_total: 40,
            ..Default::default()
        };
        assert_eq!(m.ring_limits().1, 20 * MIB);

        let a = m.hubs.lock().unwrap()[&test_hub("a").key].clone();
        assert!(!m.reap(&a), "still lingering");
        m.settings.lock().unwrap().linger_seconds = 0;
        a.viewers.store(1, Ordering::SeqCst);
        assert!(!m.reap(&a), "has a viewer");
        drop(Viewer(a.clone()));
        m.warm.lock().unwrap().insert(a.key.clone());
        assert!(!m.reap(&a), "kept warm");
        m.warm.lock().unwrap().clear();
        assert!(m.reap(&a));

        let b = m.hubs.lock().unwrap()[&test_hub("b").key].clone();
        m.drop_camera("b");
        assert!(b.stop.is_cancelled());
        assert!(m.active_sessions().is_empty());
    }

    #[test]
    fn ffmpeg_arguments() {
        let mut key = test_hub("a").key;
        let args = live_args(&key).join(" ");
        assert!(args.contains("-an -c:v copy"));
        assert!(args.ends_with("frag_keyframe+empty_moov+default_base_moof pipe:1"));
        key.audio = true;
        key.vf = Some("transpose=1".into());
        let args = live_args(&key).join(" ");
        assert!(args.contains("-c:a aac"));
        assert!(args.contains("-vf transpose=1 -c:v libx264"));
        assert!(!args.contains("copy"));
    }

    #[test]
    fn live_settings_validation() {
        let ok = LiveSettings::default();
        assert!(validate_live_settings(&ok).is_ok());
        let bad_settings: [fn(&mut LiveSettings); 7] = [
            |s| s.replay_seconds = 4,
            |s| s.replay_seconds = 121,
            |s| s.max_ring_mb_per_stream = 0,
            |s| s.max_ring_mb_per_stream = 257,
            |s| s.max_ring_mb_total = 31,
            |s| s.linger_seconds = 301,
            |s| s.warm_camera_ids = vec!["x".into(); 33],
        ];
        for (i, change) in bad_settings.iter().enumerate() {
            let mut s = ok.clone();
            change(&mut s);
            assert!(validate_live_settings(&s).is_err(), "case {i}");
        }
        // Missing fields fall back to defaults.
        let s: LiveSettings = serde_json::from_str(r#"{"replay_seconds":60}"#).unwrap();
        assert_eq!(s.linger_seconds, 10);
    }

    // ---- API ----

    struct TestApp {
        app: Arc<AppState>,
        dir: std::path::PathBuf,
    }

    impl Drop for TestApp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn test_app_with(ffmpeg: Option<&str>) -> TestApp {
        let dir = std::env::temp_dir().join(format!("rcam-live-test-{}", uuid::Uuid::new_v4()));
        let mut cfg: crate::config::Config =
            toml::from_str("admin_password = \"test-bootstrap-password\"").unwrap();
        cfg.data_dir = dir.clone();
        cfg.ffmpeg_path = ffmpeg.unwrap_or("rcam-test-no-such-ffmpeg").into();
        let (app, _rx) = AppState::new(cfg).unwrap();
        init_schema(&app.db.lock().unwrap()).unwrap();
        TestApp { app, dir }
    }

    fn test_app() -> TestApp {
        test_app_with(None)
    }

    impl TestApp {
        /// Unique camera id: the hub is shared by all tests of the process.
        fn camera(&self) -> String {
            let id = uuid::Uuid::new_v4().to_string();
            let conn = self.app.db.lock().unwrap();
            db::insert_camera(&conn, &id, "Gate", "rtsp://admin:hunter2@cam/1", true).unwrap();
            id
        }

        fn user(&self, role: Role, grants: &[(&str, u8)]) -> AuthUser {
            let conn = self.app.db.lock().unwrap();
            let name = uuid::Uuid::new_v4().to_string();
            let id = db::insert_user(&conn, &name, "h", role.as_str(), true).unwrap();
            let perms: Vec<db::Permission> = grants
                .iter()
                .map(|(cam, privilege)| db::Permission {
                    camera_id: cam.to_string(),
                    privilege: *privilege,
                })
                .collect();
            db::set_permissions(&conn, id, &perms).unwrap();
            AuthUser {
                id,
                username: name,
                role,
            }
        }

        fn event(&self, camera_id: &str, kind: &str) -> i64 {
            let conn = self.app.db.lock().unwrap();
            db::insert_event(&conn, camera_id, kind, None).unwrap();
            conn.last_insert_rowid()
        }

        async fn raw(&self, user: &AuthUser, method: &str, uri: &str, body: String) -> Response {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            let router: Router = router()
                .with_state(self.app.clone())
                .layer(Extension(user.clone()));
            router.oneshot(req).await.unwrap()
        }

        async fn send(
            &self,
            user: &AuthUser,
            method: &str,
            uri: &str,
            body: Option<Value>,
        ) -> (StatusCode, Value) {
            let body = body.map(|b| b.to_string()).unwrap_or_default();
            let res = self.raw(user, method, uri, body).await;
            let status = res.status();
            let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            )
        }
    }

    #[test]
    fn schema_is_idempotent_and_cleans_up_reused_ids() {
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        init_schema(&conn).unwrap();
        init_schema(&conn).unwrap();
        let uid = db::insert_user(&conn, "u", "h", "spectator", true).unwrap();
        conn.execute(
            "INSERT INTO user_workspaces VALUES (?1, '{}', '')",
            params![uid],
        )
        .unwrap();
        db::insert_event(&conn, "c", "motion", None).unwrap();
        save_triage(&conn, 1, "u", Triage::Close, None).unwrap();
        init_schema(&conn).unwrap();
        let count = |table: &str| -> i64 {
            conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!((count("user_workspaces"), count("alarm_triage")), (1, 1));
        assert_eq!(count("guard_tours"), 0);
        db::delete_user(&conn, uid).unwrap();
        conn.execute("DELETE FROM events", []).unwrap();
        assert_eq!((count("user_workspaces"), count("alarm_triage")), (0, 0));
    }

    #[tokio::test]
    async fn settings_and_sessions_need_system_role() {
        let t = test_app();
        let cam = t.camera();
        let admin = t.user(Role::SiteAdmin, &[]);
        let manager = t.user(Role::Manager, &[(&cam, 15)]);
        for uri in ["/api/live/sessions", "/api/live/settings"] {
            let (s, _) = t.send(&manager, "GET", uri, None).await;
            assert_eq!(s, StatusCode::FORBIDDEN);
        }
        let uri = "/api/live/settings";
        let (s, v) = t.send(&admin, "GET", uri, None).await;
        assert_eq!((s, &v["replay_seconds"]), (StatusCode::OK, &json!(30)));
        for body in [
            json!({ "replay_seconds": 1 }),
            json!({ "warm_camera_ids": ["nope"] }),
        ] {
            let (s, _) = t.send(&admin, "PUT", uri, Some(body)).await;
            assert_eq!(s, StatusCode::BAD_REQUEST);
        }
        let body = json!({ "replay_seconds": 60 });
        let (s, _) = t.send(&manager, "PUT", uri, Some(body.clone())).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = t.send(&admin, "PUT", uri, Some(body)).await;
        assert_eq!(s, StatusCode::OK);
        let (_, v) = t.send(&admin, "GET", uri, None).await;
        assert_eq!(v["replay_seconds"], 60);
        let (s, v) = t.send(&admin, "GET", "/api/live/sessions", None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(!v.to_string().contains("hunter2"));
    }

    #[tokio::test]
    async fn replay_checks_access_and_drops_footage_with_old_masks() {
        let t = test_app();
        let cam = t.camera();
        let admin = t.user(Role::Admin, &[]);
        let viewer = t.user(Role::Spectator, &[(&cam, PRIV_LIVE)]);
        let other = t.user(Role::Spectator, &[(&cam, 2)]);
        let uri = format!("/api/cameras/{cam}/replay?seconds=30");
        let (s, _) = t.send(&viewer, "GET", &uri, None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);

        let spec = resolve_stream(&t.app.db.lock().unwrap(), &cam, true, false)
            .unwrap()
            .unwrap();
        assert_eq!(spec.stream, "main", "no sub-stream configured");
        let h = Arc::new(Hub::new(spec));
        feed(&h, &sample_stream(), HOUR, MIB);
        hub().hubs.lock().unwrap().insert(h.key.clone(), h.clone());

        let (s, _) = t.send(&other, "GET", &uri, None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let short = format!("/api/cameras/{cam}/replay?seconds=1");
        let (s, _) = t.send(&viewer, "GET", &short, None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let res = t.raw(&viewer, "GET", &uri, String::new()).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers()["x-rcam-codecs"], "avc1.4d0028");
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(bytes, sample_stream());

        t.app
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO privacy_masks (camera_id, name, x, y, w, h) VALUES (?1, 'm', 0, 0, 0.5, 0.5)",
                params![cam],
            )
            .unwrap();
        let (s, _) = t.send(&admin, "GET", &uri, None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert!(h.stop.is_cancelled());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn viewers_share_one_process_and_end_with_the_camera() {
        use std::os::unix::fs::PermissionsExt;
        let bin = std::env::temp_dir().join(format!("rcam-live-bin-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("stream.mp4"), sample_stream()).unwrap();
        let script = bin.join("ffmpeg");
        let dir = bin.display();
        std::fs::write(
            &script,
            format!("#!/bin/sh\necho x >> {dir}/starts\ncat {dir}/stream.mp4\nexec sleep 60\n"),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let t = test_app_with(script.to_str());
        let cam = t.camera();
        let admin = t.user(Role::Admin, &[]);
        let headers = HeaderMap::new();
        let open = || live_response(&t.app, &admin, &headers, &cam, false, false);
        let (a, b) = tokio::join!(open(), open());
        let (a, b) = (a.unwrap(), b.unwrap());
        assert_eq!(a.headers()["x-rcam-codecs"], "avc1.4d0028");
        let starts = std::fs::read_to_string(bin.join("starts")).unwrap();
        assert_eq!(starts.lines().count(), 1);
        let viewers = || {
            hub()
                .active_sessions()
                .iter()
                .find(|s| s.camera_id == cam)
                .map(|s| s.viewers)
        };
        assert_eq!(viewers(), Some(2));
        drop(b);
        assert_eq!(viewers(), Some(1));

        // Deleting the camera ends the remaining response.
        db::delete_camera(&t.app.db.lock().unwrap(), &cam).unwrap();
        let body = tokio::time::timeout(
            Duration::from_secs(10),
            axum::body::to_bytes(a.into_body(), usize::MAX),
        )
        .await
        .expect("stream must end")
        .unwrap();
        assert!(body.starts_with(&mp4_box("ftyp", b"isom")));
        assert!(body.ends_with(b"second"));
        assert_eq!(viewers(), None);
        let _ = std::fs::remove_dir_all(&bin);
    }

    #[tokio::test]
    async fn event_stream_catches_up_and_filters_cameras() {
        let t = test_app();
        let (mine, other) = (t.camera(), t.camera());
        let user = t.user(Role::Spectator, &[(&mine, PRIV_LIVE)]);
        let first = t.event(&mine, "motion");
        let hidden = t.event(&other, "motion");
        let second = t.event(&mine, "person");

        let req = Request::builder()
            .uri("/api/events/stream")
            .header("last-event-id", first.to_string())
            .body(Body::empty())
            .unwrap();
        let app: Router = router()
            .with_state(t.app.clone())
            .layer(Extension(user.clone()));
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.headers()["content-type"], "text/event-stream");
        let mut body = res.into_body().into_data_stream();
        let mut next = async || {
            let chunk = tokio::time::timeout(Duration::from_secs(5), body.next())
                .await
                .expect("event expected")
                .unwrap()
                .unwrap();
            String::from_utf8(chunk.to_vec()).unwrap()
        };
        let msg = next().await;
        assert!(msg.contains(&format!("id: {second}")), "{msg}");
        assert!(msg.contains("event: event") && msg.contains("person"));
        assert!(!msg.contains(&format!("\"id\":{hidden}")));

        event_bus().publish(json!({ "type": "detections", "camera_id": other }));
        event_bus().publish(json!({ "type": "detections", "camera_id": mine }));
        let msg = next().await;
        assert!(
            msg.contains("event: detections") && msg.contains(&mine),
            "{msg}"
        );
        let third = t.event(&mine, "vehicle");
        assert!(next().await.contains(&format!("id: {third}")));
    }

    #[test]
    fn events_since_limits_and_resyncs() {
        let t = test_app();
        let cam = t.camera();
        let admin = t.user(Role::Admin, &[]);
        for _ in 0..=MAX_CATCH_UP {
            t.event(&cam, "motion");
        }
        let conn = t.app.db.lock().unwrap();
        let mut last = 0;
        let (events, resync) = events_since(&conn, &admin, &mut last).unwrap();
        assert_eq!((events.len() as i64, resync), (MAX_CATCH_UP, true));
        assert_eq!(last, MAX_CATCH_UP + 1);
        let (events, resync) = events_since(&conn, &admin, &mut last).unwrap();
        assert!(events.is_empty() && !resync);
        last += 10;
        assert!(events_since(&conn, &admin, &mut last).unwrap().1);
        assert_eq!(last, MAX_CATCH_UP + 1);
        // Hostile event names must not reach the SSE writer.
        assert!(push_event(&conn, &admin, &json!({ "type": "a\nb" })).is_some());
    }

    #[test]
    fn sessions_are_rechecked() {
        let t = test_app();
        let cam = t.camera();
        let user = t.user(Role::Spectator, &[(&cam, PRIV_LIVE)]);
        let token = t.app.tokens.issue(user.id);
        assert!(may_watch(&t.app, &token, &cam));
        db::set_permissions(&t.app.db.lock().unwrap(), user.id, &[]).unwrap();
        assert!(!may_watch(&t.app, &token, &cam));
        assert!(session_user(&t.app, &token).is_some());
        t.app.tokens.revoke(&token);
        assert!(session_user(&t.app, &token).is_none());
    }

    #[test]
    fn triage_transition_rules() {
        let snooze = Triage::Snooze(5);
        for (from, ack, snoozed, close) in [
            ("open", true, true, true),
            ("acked", false, true, true),
            ("snoozed", true, true, true),
            ("closed", false, false, false),
        ] {
            assert_eq!(Triage::Ack.allowed_from(from), ack, "{from}");
            assert_eq!(snooze.allowed_from(from), snoozed, "{from}");
            assert_eq!(Triage::Close.allowed_from(from), close, "{from}");
        }
    }

    #[tokio::test]
    async fn alarm_lifecycle() {
        let t = test_app();
        let (cam, other) = (t.camera(), t.camera());
        let user = t.user(Role::Spectator, &[(&cam, PRIV_LIVE)]);
        let blind = t.user(Role::Spectator, &[(&cam, 2)]);
        let id = t.event(&cam, "intrusion");
        t.event(&cam, "recorder_start");
        let foreign = t.event(&other, "intrusion");

        let statuses = async |query: &str| -> Vec<(i64, String)> {
            let uri = format!("/api/alarms{query}");
            let (s, v) = t.send(&user, "GET", &uri, None).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            v["alarms"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| {
                    (
                        a["event_id"].as_i64().unwrap(),
                        a["status"].as_str().unwrap().to_string(),
                    )
                })
                .collect()
        };
        assert_eq!(statuses("").await, [(id, "open".to_string())]);
        let (_, v) = t.send(&blind, "GET", "/api/alarms", None).await;
        assert_eq!(v["alarms"], json!([]));
        let (s, _) = t.send(&user, "GET", "/api/alarms?status=x", None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let uri = format!("/api/alarms?camera_id={other}");
        let (s, _) = t.send(&user, "GET", &uri, None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);

        let ack = format!("/api/alarms/{id}/ack");
        let snooze = format!("/api/alarms/{id}/snooze");
        let close = format!("/api/alarms/{id}/close");
        let (s, _) = t.send(&blind, "POST", &ack, None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let uri = format!("/api/alarms/{foreign}/ack");
        let (s, _) = t.send(&user, "POST", &uri, None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = t.send(&user, "POST", "/api/alarms/9999/ack", None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);

        let note = json!({ "note": "checking" });
        let (s, v) = t.send(&user, "POST", &ack, Some(note)).await;
        assert_eq!((s, &v["status"]), (StatusCode::OK, &json!("acked")));
        assert_eq!(v["acked_by"], json!(user.username));
        let (s, v) = t.send(&user, "POST", &ack, None).await;
        assert_eq!(s, StatusCode::CONFLICT);
        assert_eq!(v["alarm"]["status"], "acked");
        assert!(statuses("?status=open").await.is_empty());

        for minutes in [0, 1441] {
            let body = json!({ "minutes": minutes });
            let (s, _) = t.send(&user, "POST", &snooze, Some(body)).await;
            assert_eq!(s, StatusCode::BAD_REQUEST);
        }
        let body = json!({ "minutes": 5 });
        let (s, v) = t.send(&user, "POST", &snooze, Some(body)).await;
        assert_eq!((s, &v["status"]), (StatusCode::OK, &json!("snoozed")));
        assert_eq!(v["note"], "checking", "an omitted note is kept");
        assert_eq!(statuses("?status=snoozed").await.len(), 1);
        t.app
            .db
            .lock()
            .unwrap()
            .execute(
                "UPDATE alarm_triage SET snoozed_until = '2000-01-01T00:00:00Z'",
                [],
            )
            .unwrap();
        assert_eq!(
            statuses("?status=open").await,
            [(id, "open".to_string())],
            "expired snooze reopens"
        );

        let long = json!({ "note": "x".repeat(MAX_NOTE_CHARS + 1) });
        let (s, _) = t.send(&user, "POST", &close, Some(long)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, v) = t.send(&user, "POST", &close, None).await;
        assert_eq!((s, &v["status"]), (StatusCode::OK, &json!("closed")));
        assert_eq!(v["closed_by"], json!(user.username));
        for uri in [&ack, &close] {
            let (s, _) = t.send(&user, "POST", uri, None).await;
            assert_eq!(s, StatusCode::CONFLICT);
        }
    }

    #[tokio::test]
    async fn workspace_is_per_user_and_capped() {
        let t = test_app();
        let (a, b) = (t.user(Role::Spectator, &[]), t.user(Role::Admin, &[]));
        let uri = "/api/me/workspace";
        assert_eq!(t.send(&a, "GET", uri, None).await.1, json!({}));
        let data = json!({ "version": 1, "data": { "density": "9" } });
        let (s, _) = t.send(&a, "PUT", uri, Some(data.clone())).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(t.send(&a, "GET", uri, None).await.1, data);
        assert_eq!(t.send(&b, "GET", uri, None).await.1, json!({}));

        let exact = format!("\"{}\"", "x".repeat(MAX_WORKSPACE_BYTES - 2));
        let res = t.raw(&a, "PUT", uri, exact).await;
        assert_eq!(res.status(), StatusCode::OK);
        let over = format!("\"{}\"", "x".repeat(MAX_WORKSPACE_BYTES - 1));
        for body in [over, "{broken".to_string(), String::new()] {
            let res = t.raw(&a, "PUT", uri, body).await;
            assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        }
    }

    #[test]
    fn tour_validation() {
        let step = |dwell_seconds| TourStep {
            camera_id: "c".into(),
            dwell_seconds,
            preset_id: None,
        };
        assert!(validate_tour("Night", &[step(3), step(600)]).is_ok());
        assert!(validate_tour("", &[step(10)]).is_err());
        assert!(validate_tour(&"n".repeat(101), &[step(10)]).is_err());
        assert!(validate_tour("Night", &[]).is_err());
        assert!(validate_tour("Night", &vec![step(10); 101]).is_err());
        assert!(validate_tour("Night", &[step(2)]).is_err());
        assert!(validate_tour("Night", &[step(601)]).is_err());
    }

    #[tokio::test]
    async fn guard_tour_crud_and_run() {
        let t = test_app();
        let (cam, other) = (t.camera(), t.camera());
        let admin = t.user(Role::Admin, &[]);
        let manager = t.user(Role::Manager, &[(&cam, PRIV_LIVE)]);
        let spectator = t.user(Role::Spectator, &[(&cam, 15)]);
        let preset = {
            let conn = t.app.db.lock().unwrap();
            conn.execute(
                "INSERT INTO ptz_presets (camera_id, name) VALUES (?1, 'Door')",
                params![cam],
            )
            .unwrap();
            conn.last_insert_rowid()
        };
        let uri = "/api/guard-tours";
        let tour = |camera: &str, preset: Option<i64>| {
            Some(json!({ "name": "Night", "steps": [
                { "camera_id": cam, "dwell_seconds": 10 },
                { "camera_id": camera, "dwell_seconds": 15, "preset_id": preset },
            ]}))
        };
        let (s, _) = t.send(&spectator, "GET", uri, None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = t.send(&manager, "POST", uri, tour(&other, None)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = t.send(&admin, "POST", uri, tour("missing", None)).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = t
            .send(&admin, "POST", uri, tour(&other, Some(preset)))
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, v) = t
            .send(&manager, "POST", uri, tour(&cam, Some(preset)))
            .await;
        assert_eq!(
            (s, &v["steps"][1]["preset_id"]),
            (StatusCode::CREATED, &json!(preset))
        );

        let (_, v) = t.send(&admin, "POST", uri, tour(&other, None)).await;
        let run = format!("{uri}/{}/run", v["id"]);
        let (s, v) = t.send(&manager, "POST", &run, None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["steps"].as_array().unwrap().len(), 1);
        assert_eq!(v["hidden_steps"], 1);
        assert_eq!(v["last_run_by"], json!(manager.username));
        let (_, v) = t.send(&manager, "GET", uri, None).await;
        assert_eq!(v.as_array().unwrap().len(), 2);
        assert!(!v.to_string().contains(&other));

        let one = run.trim_end_matches("/run");
        let (s, _) = t.send(&spectator, "DELETE", one, None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = t.send(&admin, "DELETE", one, None).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        let (s, _) = t.send(&admin, "POST", &run, None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }
}
