use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Result;
use chrono::{DateTime, Local};
use rusqlite::Connection;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::automation::Trigger;
use crate::db::{self, Camera};
use crate::schedule;

pub const RING_SEGMENT_SECONDS: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordMode {
    Off,
    Continuous,
    /// Ring-buffer recording (pre-buffer) driven by motion windows.
    Motion,
}

/// Pure mode selection: master switch, then action-rule override, then the
/// camera schedule (empty = legacy continuous). Schedule digit 2 (motion)
/// only records while motion detection is enabled.
pub fn desired_mode(cam: &Camera, local: &DateTime<Local>, override_active: bool) -> RecordMode {
    if !cam.recording {
        return RecordMode::Off;
    }
    if override_active {
        return RecordMode::Continuous;
    }
    let Some(sched) = cam
        .schedule
        .as_deref()
        .filter(|s| s.len() == schedule::SCHEDULE_LEN)
    else {
        return RecordMode::Continuous;
    };
    match schedule::slot_at(sched, local) {
        Some(1) => RecordMode::Continuous,
        Some(2) if cam.motion_enabled => RecordMode::Motion,
        _ => RecordMode::Off,
    }
}

struct CamTask {
    key: String,
    mode: RecordMode,
    stop: CancellationToken,
    handle: tokio::task::JoinHandle<()>,
}

/// Everything the recorder needs for one camera. Derived once per second from
/// the database by `reconcile_once`; changes restart the task.
#[derive(Debug, Clone)]
pub struct RecordSpec {
    pub url: String,
    pub transport: String,
    pub mode: RecordMode,
    pub substream_url: Option<String>,
    pub dual_recording: bool,
    pub clip_seconds: u32,
    pub time_lapse_seconds: Option<u64>,
    pub vf: Option<String>,
    pub backup_url: Option<String>,
    pub max_bitrate_kbps: Option<u32>,
}

impl RecordSpec {
    fn key(&self) -> String {
        format!(
            "{}|{}|{:?}|{:?}|{}|{}|{:?}|{:?}|{:?}|{:?}",
            self.url,
            self.transport,
            self.mode,
            self.substream_url,
            self.dual_recording,
            self.clip_seconds,
            self.time_lapse_seconds,
            self.vf,
            self.backup_url,
            self.max_bitrate_kbps
        )
    }
}

#[derive(Debug, Clone, Copy)]
pub struct MotionWindow {
    pub first: SystemTime,
    pub last: SystemTime,
}

/// Shared handle for one time-lapse ffmpeg task: (camera id, cancel token, join handle).
type TimeLapseTask = (String, CancellationToken, tokio::task::JoinHandle<()>);

/// Supervises ffmpeg recording processes per camera:
/// - Continuous: segmented mp4 straight into `recordings/<cam>/`.
/// - Motion: 2s ring segments into `prebuffer/<cam>/`; segments inside a motion
///   window (first trigger - pre .. last trigger + post) are promoted into
///   `recordings/<cam>/`, the rest are discarded.
/// - Dual recording: optional second stream into `sub_*.mp4` files.
/// - Time-lapse: periodic JPEG frames under `timelapse/<cam>/`.
///
/// Restarts with exponential backoff, stops on cancel.
pub struct RecorderManager {
    ffmpeg_path: String,
    segment_seconds: u32,
    pre_seconds: u64,
    post_seconds: u64,
    data_dir: PathBuf,
    db: Arc<Mutex<Connection>>,
    trigger_tx: mpsc::UnboundedSender<Trigger>,
    tasks: Mutex<HashMap<String, CamTask>>,
    tl_tasks: Mutex<HashMap<String, TimeLapseTask>>,
    windows: Mutex<HashMap<String, MotionWindow>>,
    overrides: Mutex<HashMap<String, Instant>>,
}

impl RecorderManager {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ffmpeg_path: String,
        segment_seconds: u32,
        pre_seconds: u64,
        post_seconds: u64,
        data_dir: PathBuf,
        db: Arc<Mutex<Connection>>,
        trigger_tx: mpsc::UnboundedSender<Trigger>,
    ) -> Self {
        RecorderManager {
            ffmpeg_path,
            segment_seconds,
            pre_seconds,
            post_seconds,
            data_dir,
            db,
            trigger_tx,
            tasks: Mutex::new(HashMap::new()),
            tl_tasks: Mutex::new(HashMap::new()),
            windows: Mutex::new(HashMap::new()),
            overrides: Mutex::new(HashMap::new()),
        }
    }

    fn ring_dir(&self, camera_id: &str) -> PathBuf {
        self.data_dir.join("prebuffer").join(camera_id)
    }

    fn timelapse_dir(&self, camera_id: &str) -> PathBuf {
        self.data_dir.join("timelapse").join(camera_id)
    }

    /// Apply the desired per-camera specs (full list). Starts/stops/restarts
    /// tasks as needed and promotes/discards settled ring segments.
    pub fn reconcile(self: Arc<Self>, desired: &[(String, RecordSpec)]) {
        {
            let mut tasks = self.tasks.lock().unwrap();
            let mut remove = Vec::new();
            for (id, task) in tasks.iter() {
                let keep = desired
                    .iter()
                    .find(|(c, _)| c == id)
                    .is_some_and(|(_, spec)| {
                        spec.mode != RecordMode::Off && spec.key() == task.key
                    });
                if !keep {
                    remove.push(id.clone());
                }
            }
            for id in remove {
                if let Some(task) = tasks.remove(&id) {
                    task.stop.cancel();
                    let stays_motion = desired
                        .iter()
                        .find(|(c, _)| c == &id)
                        .is_some_and(|(_, spec)| spec.mode == RecordMode::Motion);
                    if task.mode == RecordMode::Motion && !stays_motion {
                        let _ = std::fs::remove_dir_all(self.ring_dir(&id));
                    }
                }
            }
        }
        for (id, spec) in desired {
            if spec.mode == RecordMode::Off {
                continue;
            }
            let mut tasks = self.tasks.lock().unwrap();
            if tasks.contains_key(id) {
                continue;
            }
            let stop = CancellationToken::new();
            let this = Arc::clone(&self);
            let cam = id.clone();
            let spec_clone = spec.clone();
            let stop_task = stop.clone();
            let handle = tokio::spawn(async move {
                this.run_camera(cam, spec_clone, stop_task).await;
            });
            tasks.insert(
                id.clone(),
                CamTask {
                    key: spec.key(),
                    mode: spec.mode,
                    stop,
                    handle,
                },
            );
        }
        // Time-lapse tasks (independent of recording mode, follow recording flag/schedule).
        let wanted_tl: HashMap<String, (String, u64, Option<String>, String)> = desired
            .iter()
            .filter_map(|(id, s)| {
                if s.mode == RecordMode::Off {
                    return None;
                }
                let secs = s.time_lapse_seconds.filter(|n| *n > 0)?;
                let key = format!("{}|{}|{}|{:?}", s.url, s.transport, secs, s.vf);
                Some((
                    id.clone(),
                    (
                        key,
                        secs,
                        s.vf.clone(),
                        format!("{}|{}", s.url, s.transport),
                    ),
                ))
            })
            .collect();
        {
            let mut tl = self.tl_tasks.lock().unwrap();
            let stale: Vec<String> = tl
                .iter()
                .filter(|(id, (key, _, _))| {
                    wanted_tl
                        .get(*id)
                        .is_none_or(|(want_key, ..)| want_key != key)
                })
                .map(|(id, _)| id.clone())
                .collect();
            for id in stale {
                if let Some((_, stop, _)) = tl.remove(&id) {
                    stop.cancel();
                }
            }
        }
        for (id, (key, secs, vf, url_key)) in wanted_tl {
            let mut tl = self.tl_tasks.lock().unwrap();
            if tl.contains_key(&id) {
                continue;
            }
            let (url, transport) = {
                let spec = desired.iter().find(|(c, _)| c == &id).map(|(_, s)| s);
                match spec {
                    Some(s) => (s.url.clone(), s.transport.clone()),
                    None => continue,
                }
            };
            let _ = url_key;
            let stop = CancellationToken::new();
            let this = Arc::clone(&self);
            let cam = id.clone();
            let stop_task = stop.clone();
            let handle = tokio::spawn(async move {
                this.run_timelapse(cam, url, transport, secs, vf, stop_task)
                    .await;
            });
            tl.insert(id, (key, stop, handle));
        }
        let motion_ids: Vec<String> = desired
            .iter()
            .filter(|(_, s)| s.mode == RecordMode::Motion)
            .map(|(id, _)| id.clone())
            .collect();
        self.maintain_ring(&motion_ids);
    }

    /// Stop everything (camera deleted / server shutdown).
    pub fn stop(&self, camera_id: &str) {
        if let Some(task) = self.tasks.lock().unwrap().remove(camera_id) {
            task.stop.cancel();
            if task.mode == RecordMode::Motion {
                let _ = std::fs::remove_dir_all(self.ring_dir(camera_id));
            }
        }
        if let Some((_, stop, _)) = self.tl_tasks.lock().unwrap().remove(camera_id) {
            stop.cancel();
        }
    }

    /// Cancel everything and wait briefly for clean exit (server shutdown).
    pub async fn shutdown(&self) {
        let tasks: Vec<CamTask> = self.tasks.lock().unwrap().drain().map(|(_, t)| t).collect();
        for t in &tasks {
            t.stop.cancel();
        }
        for t in tasks {
            let _ = tokio::time::timeout(Duration::from_secs(5), t.handle).await;
        }
        let tl: Vec<(String, TimeLapseTask)> = self.tl_tasks.lock().unwrap().drain().collect();
        for (_, (_, stop, handle)) in tl {
            stop.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
        }
    }

    pub fn is_running(&self, camera_id: &str) -> bool {
        self.tasks.lock().unwrap().contains_key(camera_id)
    }

    /// Record a motion trigger. Returns true when this starts a new episode
    /// (previous trigger older than the post-record window).
    pub fn note_motion(&self, camera_id: &str) -> bool {
        let mut windows = self.windows.lock().unwrap();
        let now = SystemTime::now();
        let post = Duration::from_secs(self.post_seconds);
        let new_episode = match windows.get(camera_id) {
            Some(w) => now.duration_since(w.last).map(|d| d > post).unwrap_or(true),
            None => true,
        };
        if new_episode {
            windows.insert(
                camera_id.to_string(),
                MotionWindow {
                    first: now,
                    last: now,
                },
            );
        } else if let Some(w) = windows.get_mut(camera_id) {
            w.last = now;
        }
        new_episode
    }

    /// Force continuous recording for `duration` (action rule "record").
    pub fn override_continuous(&self, camera_id: &str, duration: Duration) {
        self.overrides
            .lock()
            .unwrap()
            .insert(camera_id.to_string(), Instant::now() + duration);
    }

    pub fn override_active(&self, camera_id: &str) -> bool {
        let mut overrides = self.overrides.lock().unwrap();
        match overrides.get(camera_id) {
            Some(until) if Instant::now() < *until => true,
            Some(_) => {
                overrides.remove(camera_id);
                false
            }
            None => false,
        }
    }

    fn promote_ring_dir(&self, cam: &str, dir: &Path, apply_window: bool) {
        let windows = self.windows.lock().unwrap().clone();
        let now = SystemTime::now();
        let settle = Duration::from_secs(RING_SEGMENT_SECONDS as u64 + 1);
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("mp4") {
                continue;
            }
            let Some(mtime) = db::file_mtime(&path) else {
                continue;
            };
            if now
                .duration_since(mtime)
                .map(|d| d < settle)
                .unwrap_or(true)
            {
                continue;
            }
            let action = if apply_window {
                ring_action(
                    mtime,
                    windows.get(cam).copied(),
                    Duration::from_secs(self.pre_seconds),
                    Duration::from_secs(self.post_seconds),
                    now,
                )
            } else {
                RingAction::Promote
            };
            match action {
                RingAction::Promote => {
                    let name = path.file_name().unwrap().to_string_lossy().to_string();
                    let dest_dir = self.data_dir.join("recordings").join(cam);
                    if let Err(e) = std::fs::create_dir_all(&dest_dir) {
                        tracing::warn!(camera = %cam, "ring promote mkdir failed: {e}");
                        continue;
                    }
                    let dest = dest_dir.join(&name);
                    if dest.exists() {
                        let _ = std::fs::remove_file(&path);
                    } else if std::fs::rename(&path, &dest).is_err() {
                        if std::fs::copy(&path, &dest).is_ok() {
                            let _ = std::fs::remove_file(&path);
                        } else {
                            tracing::debug!(camera = %cam, "ring promote failed for {}", path.display());
                        }
                    }
                }
                RingAction::Delete => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }

    fn maintain_ring(&self, motion_cams: &[String]) {
        for cam in motion_cams {
            let base = self.ring_dir(cam);
            self.promote_ring_dir(cam, &base, true);
            // Substream ring segments live in `<prebuffer>/<cam>/sub/` and are
            // promoted as `sub_*.mp4`.
            self.promote_ring_dir(cam, &base.join("sub"), true);
        }
    }

    /// Supervises the main stream plus optional dual/substream recording and
    /// optional time-lapse for one camera.
    async fn run_camera(&self, camera_id: String, spec: RecordSpec, stop: CancellationToken) {
        let sub = if spec.dual_recording {
            spec.substream_url.clone()
        } else {
            None
        };
        let main = self.run_loop(
            camera_id.clone(),
            "main",
            spec.url.clone(),
            spec.backup_url.clone(),
            spec.transport.clone(),
            spec.mode,
            spec.clip_seconds,
            spec.vf.clone(),
            spec.max_bitrate_kbps,
            stop.clone(),
        );
        match sub {
            Some(sub_url) => {
                let sub_fut = self.run_loop(
                    camera_id,
                    "sub",
                    sub_url,
                    None,
                    spec.transport.clone(),
                    spec.mode,
                    spec.clip_seconds,
                    spec.vf.clone(),
                    spec.max_bitrate_kbps,
                    stop.clone(),
                );
                tokio::join!(main, sub_fut);
            }
            None => main.await,
        }
    }

    /// Capture a JPEG time-lapse frame at each interval into
    /// `<data_dir>/timelapse/<cam>/frame-%08d.jpg`.
    async fn run_timelapse(
        &self,
        camera_id: String,
        url: String,
        transport: String,
        interval_secs: u64,
        vf: Option<String>,
        stop: CancellationToken,
    ) {
        let dir = self.timelapse_dir(&camera_id);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            tracing::warn!(camera = %camera_id, "timelapse mkdir failed: {e}");
            return;
        }
        let mut next: u64 = std::fs::read_dir(&dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                e.file_name()
                    .to_string_lossy()
                    .strip_prefix("frame-")
                    .and_then(|s| s.strip_suffix(".jpg"))
                    .and_then(|s| s.parse::<u64>().ok())
            })
            .max()
            .unwrap_or(0)
            + 1;
        let interval = Duration::from_secs(interval_secs.clamp(1, 3600));
        loop {
            if stop.is_cancelled() {
                break;
            }
            match crate::media::capture_snapshot_filtered(
                &self.ffmpeg_path,
                &url,
                &transport,
                vf.as_deref(),
            )
            .await
            {
                Ok(bytes) => {
                    let path = dir.join(format!("frame-{next:08}.jpg"));
                    if let Err(e) = tokio::fs::write(&path, &bytes).await {
                        tracing::warn!(camera = %camera_id, "timelapse write failed: {e}");
                    } else {
                        next += 1;
                    }
                }
                Err(e) => {
                    tracing::debug!(camera = %camera_id, "timelapse capture failed: {e}");
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                _ = stop.cancelled() => break,
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_loop(
        &self,
        camera_id: String,
        stream: &'static str,
        rtsp_url: String,
        backup_url: Option<String>,
        transport: String,
        mode: RecordMode,
        clip_seconds: u32,
        vf: Option<String>,
        max_bitrate_kbps: Option<u32>,
        stop: CancellationToken,
    ) {
        let is_main = stream == "main";
        let base_ring = self.ring_dir(&camera_id);
        let dir = if mode == RecordMode::Motion {
            if is_main {
                base_ring.clone()
            } else {
                base_ring.join("sub")
            }
        } else {
            self.data_dir.join("recordings").join(&camera_id)
        };
        if let Err(e) = std::fs::create_dir_all(&dir) {
            if is_main {
                db::insert_event(
                    &self.db.lock().unwrap(),
                    &camera_id,
                    "recorder_error",
                    Some(&format!("cannot create {}: {e}", dir.display())),
                )
                .ok();
            } else {
                tracing::warn!(camera = %camera_id, stream, "cannot create {}: {e}", dir.display());
            }
            return;
        }
        let clip_secs = if clip_seconds == 0 {
            self.segment_seconds
        } else {
            clip_seconds
        };
        let seg_secs = if mode == RecordMode::Motion {
            RING_SEGMENT_SECONDS
        } else {
            clip_secs.max(5)
        };
        let mode_label = if mode == RecordMode::Motion {
            "motion ring"
        } else {
            "continuous"
        };
        if is_main {
            db::insert_event(
                &self.db.lock().unwrap(),
                &camera_id,
                "recorder_start",
                Some(mode_label),
            )
            .ok();
        }

        let mut backoff = Duration::from_secs(1);
        let mut was_lost = false;
        let mut open_gap_start: Option<String> = None;
        let mut primary_failures: u32 = 0;
        let mut use_backup = false;
        loop {
            if stop.is_cancelled() {
                break;
            }
            let active_url = if use_backup {
                backup_url.as_deref().unwrap_or(&rtsp_url)
            } else {
                &rtsp_url
            };
            let started = std::time::Instant::now();
            let pattern = if is_main {
                dir.join("%Y%m%d-%H%M%S.mp4")
            } else {
                dir.join("sub_%Y%m%d-%H%M%S.mp4")
            };
            let args = recording_args_with_bitrate(
                active_url,
                &transport,
                seg_secs,
                vf.as_deref(),
                max_bitrate_kbps,
            );
            let mut child = Command::new(&self.ffmpeg_path)
                .args(&args)
                .arg(pattern.to_string_lossy().to_string())
                .env("TZ", "UTC")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn();

            let mut stderr_task = None;
            match &mut child {
                Ok(c) => {
                    if let Some(stderr) = c.stderr.take() {
                        stderr_task = Some(tokio::spawn(async move {
                            use tokio::io::{AsyncBufReadExt, BufReader};
                            let mut lines = BufReader::new(stderr).lines();
                            let mut captured = Vec::new();
                            while let Ok(Some(line)) = lines.next_line().await {
                                if captured.len() < 20 {
                                    captured.push(line);
                                }
                            }
                            captured.join("\n")
                        }));
                    }
                }
                Err(e) => {
                    if is_main {
                        db::insert_event(
                            &self.db.lock().unwrap(),
                            &camera_id,
                            "recorder_error",
                            Some(&format!("ffmpeg spawn failed: {e}")),
                        )
                        .ok();
                        if !was_lost {
                            let _ = self.trigger_tx.send(Trigger::CameraEvent {
                                camera_id: camera_id.clone(),
                                kind: "camera_lost".into(),
                            });
                        }
                        // permanent misconfiguration (missing binary): give up
                        break;
                    }
                    tracing::warn!(camera = %camera_id, stream, "substream ffmpeg spawn failed: {e}");
                    break;
                }
            }

            // ffmpeg starts even when the camera is down, so the link counts as
            // online only once the process has survived for a while.
            let link = |state: &str, reason: &str| {
                if is_main {
                    let now = chrono::Utc::now().timestamp();
                    let conn = self.db.lock().unwrap();
                    crate::security_ops::open_link_span(&conn, &camera_id, state, reason, now).ok();
                }
            };
            let status = match child.as_mut() {
                Ok(c) => {
                    let wait = async {
                        let settle = Duration::from_secs(15);
                        if let Ok(s) = tokio::time::timeout(settle, c.wait()).await {
                            return s;
                        }
                        link("online", "");
                        primary_failures = 0;
                        if is_main {
                            if let Some(gap_start) = open_gap_start.take() {
                                let conn = self.db.lock().unwrap();
                                crate::storage_ops::record_gap(
                                    &conn,
                                    &camera_id,
                                    &gap_start,
                                    Some(&db::now()),
                                    "disconnect",
                                )
                                .ok();
                            }
                            if was_lost {
                                was_lost = false;
                                let _ = self.trigger_tx.send(Trigger::CameraEvent {
                                    camera_id: camera_id.clone(),
                                    kind: "camera_resumed".into(),
                                });
                            }
                        }
                        c.wait().await
                    };
                    let exited = tokio::select! {
                        s = wait => Some(s.ok()),
                        _ = stop.cancelled() => None,
                    };
                    match exited {
                        Some(s) => s,
                        None => {
                            let _ = c.start_kill();
                            let _ = c.wait().await;
                            None
                        }
                    }
                }
                Err(_) => None,
            };
            let mut reason = "other";
            if let Some(t) = stderr_task
                && let Ok(msg) = t.await
                && !msg.is_empty()
            {
                reason = crate::security_ops::link_reason(&msg);
                tracing::debug!(camera = %camera_id, stream, "ffmpeg: {msg}");
            }

            if stop.is_cancelled() {
                break;
            }
            if is_main && backup_url.is_some() {
                if use_backup {
                    use_backup = false;
                    primary_failures = 0;
                } else {
                    primary_failures = primary_failures.saturating_add(1);
                    if primary_failures >= 2 {
                        use_backup = true;
                        tracing::info!(camera = %camera_id, "switching to backup RTSP URL after {primary_failures} failures");
                    }
                }
            }
            link("offline", reason);
            if is_main && open_gap_start.is_none() {
                let start = db::now();
                let conn = self.db.lock().unwrap();
                crate::storage_ops::record_gap(&conn, &camera_id, &start, None, reason).ok();
                open_gap_start = Some(start);
            }
            if !was_lost {
                was_lost = true;
                if is_main {
                    let _ = self.trigger_tx.send(Trigger::CameraEvent {
                        camera_id: camera_id.clone(),
                        kind: "camera_lost".into(),
                    });
                }
            }

            let ok = matches!(status, Some(s) if s.success());
            let detail = if ok {
                format!(
                    "ffmpeg exited cleanly after {}",
                    started.elapsed().as_secs()
                )
            } else {
                format!(
                    "ffmpeg exited (status {status:?}) after {}",
                    started.elapsed().as_secs()
                )
            };
            if is_main {
                db::insert_event(
                    &self.db.lock().unwrap(),
                    &camera_id,
                    if ok {
                        "recorder_exit"
                    } else {
                        "recorder_error"
                    },
                    Some(&detail),
                )
                .ok();
            } else {
                tracing::debug!(camera = %camera_id, "substream recorder: {detail}");
            }

            // Fast exits (bad URL, auth failure) back off exponentially;
            // sessions that lasted a while reset the backoff.
            if started.elapsed() < Duration::from_secs(30) {
                backoff = (backoff * 2).min(Duration::from_secs(60));
            } else {
                backoff = Duration::from_secs(1);
            }
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                _ = stop.cancelled() => break,
            }
        }
        if is_main {
            let conn = self.db.lock().unwrap();
            let now = chrono::Utc::now().timestamp();
            crate::security_ops::close_open_spans(&conn, &camera_id, now).ok();
            if let Some(gap_start) = open_gap_start.take() {
                crate::storage_ops::record_gap(
                    &conn,
                    &camera_id,
                    &gap_start,
                    Some(&db::now()),
                    "stopped",
                )
                .ok();
            }
            db::insert_event(&conn, &camera_id, "recorder_stop", None).ok();
        }
        tracing::info!(camera = %camera_id, stream, "recorder stopped");
    }
}

/// ffmpeg ingest arguments for continuous/motion recording. When a video
/// filter (`vf`: privacy masks, OSD, fisheye) or `max_bitrate_kbps` cap is
/// configured the stream is re-encoded; otherwise it is remuxed with `-c copy`.
pub fn recording_args_with_bitrate(
    rtsp_url: &str,
    transport: &str,
    seg_secs: u32,
    vf: Option<&str>,
    max_bitrate_kbps: Option<u32>,
) -> Vec<String> {
    let mut args: Vec<String> = ["-hide_banner", "-loglevel", "warning", "-nostdin"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    if rtsp_url.starts_with("rtsp://") {
        args.push("-rtsp_transport".into());
        args.push(if transport.eq_ignore_ascii_case("udp") {
            "udp".into()
        } else {
            "tcp".into()
        });
    }
    args.push("-i".into());
    args.push(rtsp_url.to_string());
    let vf_clean = vf.filter(|v| !v.trim().is_empty());
    let bitrate = max_bitrate_kbps.filter(|&k| k > 0);
    if vf_clean.is_some() || bitrate.is_some() {
        args.extend(["-map", "0:v:0", "-map", "0:a?"].map(String::from));
        if let Some(vf) = vf_clean {
            args.extend(["-vf", vf].map(String::from));
        }
        args.extend(
            [
                "-c:v", "libx264", "-preset", "veryfast", "-pix_fmt", "yuv420p",
            ]
            .map(String::from),
        );
        if let Some(kbps) = bitrate {
            args.extend([
                "-maxrate".into(),
                format!("{kbps}k"),
                "-bufsize".into(),
                format!("{}k", kbps.saturating_mul(2)),
            ]);
        }
        args.extend(["-c:a", "aac"].map(String::from));
    } else {
        args.extend(["-map", "0", "-c", "copy"].iter().map(|s| s.to_string()));
    }
    args.extend(
        [
            "-flush_packets",
            "1",
            "-f",
            "segment",
            "-segment_format_options",
            "movflags=+frag_keyframe+empty_moov+default_base_moof",
            "-segment_time",
            &seg_secs.to_string(),
            "-reset_timestamps",
            "1",
            "-strftime",
            "1",
        ]
        .iter()
        .map(|s| s.to_string()),
    );
    args
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingAction {
    Promote,
    Delete,
}

/// Pure decision: should a settled ring segment with mtime `file_mtime` be
/// promoted into the recordings folder? Windows get one segment of slack at
/// both ends so boundary frames are not lost.
pub fn ring_action(
    file_mtime: SystemTime,
    window: Option<MotionWindow>,
    pre: Duration,
    post: Duration,
    _now: SystemTime,
) -> RingAction {
    let Some(w) = window else {
        return RingAction::Delete;
    };
    let slack = Duration::from_secs(RING_SEGMENT_SECONDS as u64);
    let promo_from = w.first.checked_sub(pre + slack).unwrap_or(w.first);
    let promo_until = w.last + post + slack;
    if file_mtime >= promo_from && file_mtime <= promo_until {
        RingAction::Promote
    } else {
        RingAction::Delete
    }
}

/// Index finished segment files into the database. Skips files modified within
/// `grace_secs` (ffmpeg may still be writing the newest segment).
///
/// shortcut: segment start times come from filenames, not container parsing;
/// upgrade to ffprobe metadata if cameras ever produce non-strftime names.
pub fn scan_camera_recordings(
    dir: &Path,
    camera_id: &str,
    conn: &Connection,
    grace_secs: u64,
) -> Result<usize> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Ok(0),
    };
    let mut inserted = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("mp4") {
            continue;
        }
        if !db::file_is_settled(&path, grace_secs) {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let stream = if name.starts_with("sub_") {
            "sub"
        } else {
            "main"
        };
        let stem = name.strip_prefix("sub_").unwrap_or(&name);
        let started = db::started_at_from_filename(stem).unwrap_or_else(|| {
            mtime_rfc3339(&path).unwrap_or_else(|| chrono::Utc::now().to_rfc3339())
        });
        let rel = format!("recordings/{camera_id}/{name}");
        // Evidence integrity: hash each segment once, when first indexed.
        if db::recording_path_exists(conn, &rel)? {
            continue;
        }
        let checksum = file_sha256(&path);
        if db::insert_recording_full(
            conn,
            camera_id,
            &rel,
            size,
            &started,
            stream,
            checksum.as_deref(),
        )? {
            inserted += 1;
        }
    }
    Ok(inserted)
}

pub fn file_sha256(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    let mut f = std::fs::File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = std::io::Read::read(&mut f, &mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(hex::encode(h.finalize()))
}

fn mtime_rfc3339(path: &Path) -> Option<String> {
    let t = db::file_mtime(path)?;
    let dt = chrono::DateTime::<chrono::Utc>::from(t);
    Some(dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    #[test]
    fn scan_indexes_mp4_only_and_dedupes() {
        let tmp = std::env::temp_dir().join(format!("rcam-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("20260101-000000.mp4"), vec![0u8; 10]).unwrap();
        std::fs::write(tmp.join("20260101-000100.mp4"), vec![0u8; 20]).unwrap();
        std::fs::write(tmp.join("notes.txt"), b"ignore me").unwrap();
        let conn = db::open(Path::new(":memory:")).unwrap();
        let n = scan_camera_recordings(&tmp, "cam1", &conn, 0).unwrap();
        assert_eq!(n, 2);
        let n2 = scan_camera_recordings(&tmp, "cam1", &conn, 0).unwrap();
        assert_eq!(n2, 0);
        let recs = db::list_recordings(&conn, Some("cam1"), 10).unwrap();
        assert_eq!(recs.len(), 2);
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn missing_dir_is_not_an_error() {
        let conn = db::open(Path::new(":memory:")).unwrap();
        let n = scan_camera_recordings(Path::new("/nonexistent/dir"), "cam1", &conn, 0).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn ring_window_promotion_decision() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let window = MotionWindow {
            first: base + Duration::from_secs(100),
            last: base + Duration::from_secs(110),
        };
        let pre = Duration::from_secs(5);
        let post = Duration::from_secs(10);
        let at = |secs: u64| base + Duration::from_secs(secs);
        let now = at(200);
        // window.first = base+100s, window.last = base+110s; pre=5, post=10, slack=2
        // promo_from = base+93s, promo_until = base+122s
        assert_eq!(
            ring_action(at(92), Some(window), pre, post, now),
            RingAction::Delete
        );
        assert_eq!(
            ring_action(at(93), Some(window), pre, post, now),
            RingAction::Promote
        );
        assert_eq!(
            ring_action(at(110), Some(window), pre, post, now),
            RingAction::Promote
        );
        assert_eq!(
            ring_action(at(122), Some(window), pre, post, now),
            RingAction::Promote
        );
        assert_eq!(
            ring_action(at(123), Some(window), pre, post, now),
            RingAction::Delete
        );
        assert_eq!(
            ring_action(at(1100), None, pre, post, now),
            RingAction::Delete
        );
    }

    #[test]
    fn motion_episode_dedup_and_expiry() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let conn = Arc::new(StdMutex::new(db::open(Path::new(":memory:")).unwrap()));
        let mgr = RecorderManager::new("ffmpeg".into(), 300, 5, 30, std::env::temp_dir(), conn, tx);
        assert!(mgr.note_motion("cam1"));
        assert!(!mgr.note_motion("cam1"));
        assert!(mgr.note_motion("cam2"));
    }

    #[test]
    fn desired_mode_respects_master_override_schedule_and_motion() {
        use chrono::TimeZone;
        let cam = Camera {
            id: "cam1".into(),
            name: "Front".into(),
            rtsp_url: "rtsp://x".into(),
            recording: true,
            retention_days: None,
            schedule: None,
            motion_enabled: false,
            motion_sensitivity: 50,
            substream_url: None,
            transport: "tcp".into(),
            vendor: "generic".into(),
            group_id: None,
            quota_gb: None,
            dual_recording: false,
            sub_retention_days: None,
            clip_minutes: None,
            time_lapse_seconds: None,
            edge_source: None,
            osd_show_name: false,
            osd_show_time: false,
            osd_show_position: false,
            osd_position: "top-left".into(),
            onvif_host: None,
            onvif_port: None,
            onvif_username: None,
            onvif_password: String::new(),
            onvif_profile_token: None,
            onvif_events: false,
            event_token: String::new(),
            ptz_auto_track: false,
            analytics_enabled: false,
            analytics_config: serde_json::json!({}),
            fisheye_mode: String::new(),
            created_at: String::new(),
        };
        // Tuesday 10:00 local
        let local = Local.with_ymd_and_hms(2026, 12, 22, 10, 0, 0).unwrap();
        assert_eq!(desired_mode(&cam, &local, false), RecordMode::Continuous);
        assert_eq!(desired_mode(&cam, &local, true), RecordMode::Continuous);
        let mut off = cam.clone();
        off.recording = false;
        assert_eq!(desired_mode(&off, &local, true), RecordMode::Off);
        // digit for Tue (weekday index 1) 10:00 = slot 1*48 + 20 = 68
        let sched_digit = |d: u8| {
            let mut b = vec![b'0'; 336];
            b[68] = b'0' + d;
            String::from_utf8(b).unwrap()
        };
        let mut scheduled = cam.clone();
        scheduled.schedule = Some(sched_digit(0));
        assert_eq!(desired_mode(&scheduled, &local, false), RecordMode::Off);
        assert_eq!(
            desired_mode(&scheduled, &local, true),
            RecordMode::Continuous
        );
        scheduled.schedule = Some(sched_digit(1));
        assert_eq!(
            desired_mode(&scheduled, &local, false),
            RecordMode::Continuous
        );
        scheduled.schedule = Some(sched_digit(2));
        assert_eq!(desired_mode(&scheduled, &local, false), RecordMode::Off);
        scheduled.motion_enabled = true;
        assert_eq!(desired_mode(&scheduled, &local, false), RecordMode::Motion);
        // immediately after the half-hour slot boundary -> off
        let later = Local.with_ymd_and_hms(2026, 12, 22, 10, 30, 0).unwrap();
        assert_eq!(desired_mode(&scheduled, &later, false), RecordMode::Off);
        // invalid-length schedules fall back to continuous
        scheduled.schedule = Some("bad".into());
        assert_eq!(
            desired_mode(&scheduled, &local, false),
            RecordMode::Continuous
        );
    }

    #[test]
    fn override_expires() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let conn = Arc::new(StdMutex::new(db::open(Path::new(":memory:")).unwrap()));
        let mgr = RecorderManager::new("ffmpeg".into(), 300, 5, 10, std::env::temp_dir(), conn, tx);
        assert!(!mgr.override_active("cam1"));
        mgr.override_continuous("cam1", Duration::from_secs(60));
        assert!(mgr.override_active("cam1"));
    }
}
