//! Storage resilience: volume marker guard, retention, storage pools, per-camera
//! storage policy, recording gap ledger, clip repair and orphan reclaim.

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::path::{Component, Path as FsPath, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::{ApiError, AppState, SECRET_MASK, bad, log_op, require_camera_priv, require_cap};
use crate::auth::{self, AuthUser, PRIV_ALL, PRIV_PLAYBACK};
use crate::db::{self, Recording};
use crate::playback_ops::{recording_file, sha256_file};

type R<T> = std::result::Result<T, ApiError>;

const MARKER_FILE: &str = ".rcam-volume";
const MARKER_SETTING: &str = "storage_marker_default";
const DEFAULT_VOLUME: &str = "default";
const GIB: u64 = 1024 * 1024 * 1024;
const DELETE_BATCH: usize = 100;
const SAMPLE_IDS: usize = 20;
const REPAIR_TIMEOUT: Duration = Duration::from_secs(600);
/// Low-bitrate segments can go 20+ seconds between writes while still open.
const REPAIR_SETTLE_SECS: u64 = 60;

/// Two repairs of one clip could otherwise store the hash of the losing file.
static REPAIR_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub fn init_schema(conn: &Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS storage_pools (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            path TEXT NOT NULL UNIQUE,
            tier TEXT NOT NULL DEFAULT 'hot',
            max_gb INTEGER NOT NULL DEFAULT 0,
            marker TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS camera_storage_policies (
            camera_id TEXT PRIMARY KEY,
            continuous_retention_days INTEGER,
            event_retention_days INTEGER,
            backup_rtsp_url TEXT,
            max_bitrate_kbps INTEGER,
            pool_id INTEGER
        );
        CREATE TABLE IF NOT EXISTS recording_gaps (
            id INTEGER PRIMARY KEY,
            camera_id TEXT NOT NULL,
            started_at TEXT NOT NULL,
            ended_at TEXT,
            reason TEXT NOT NULL,
            UNIQUE (camera_id, started_at)
        );",
    )?;
    let (columns, health): (i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(name = 'health'), 0) FROM pragma_table_info('recordings')",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if columns > 0 && health == 0 {
        conn.execute_batch(
            "ALTER TABLE recordings ADD COLUMN health TEXT NOT NULL DEFAULT 'unknown'",
        )?;
    }
    Ok(())
}

/// Dedicated connection for storage jobs, so that slow file I/O never happens
/// while the shared `app.db` mutex is held.
pub fn open_connection(app: &AppState) -> anyhow::Result<Connection> {
    let conn = Connection::open_with_flags(
        app.cfg.data_dir.join("rcam.db"),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_secs(5))?;
    Ok(conn)
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> R<T> + Send + 'static) -> R<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("storage task: {e}")))?
}

fn normalize_time(s: &str) -> anyhow::Result<String> {
    Ok(iso(DateTime::parse_from_rfc3339(s)?.with_timezone(&Utc)))
}

fn iso(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

// ---- volume marker ----

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum VolumeState {
    Online,
    Offline { reason: String },
    ReadOnly { reason: String },
}

fn offline(reason: impl Into<String>) -> VolumeState {
    VolumeState::Offline {
        reason: reason.into(),
    }
}

/// `None` when the marker is absent or does not hold a UUID.
fn read_marker(dir: &FsPath) -> io::Result<Option<String>> {
    match std::fs::read_to_string(dir.join(MARKER_FILE)) {
        Ok(s) => Ok(uuid::Uuid::parse_str(s.trim()).ok().map(|u| u.to_string())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn write_marker(dir: &FsPath, marker: &str) -> io::Result<()> {
    let tmp = TempFile(dir.join(format!("{MARKER_FILE}-{}.tmp", uuid::Uuid::new_v4())));
    let mut f = std::fs::File::create_new(&tmp.0)?;
    f.write_all(marker.as_bytes())?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp.0, dir.join(MARKER_FILE))
}

fn probe_write(dir: &FsPath) -> io::Result<()> {
    let tmp = TempFile(dir.join(format!(".rcam-write-test-{}", uuid::Uuid::new_v4())));
    std::fs::File::create_new(&tmp.0)?.write_all(b"ok")
}

fn write_state(result: io::Result<()>) -> VolumeState {
    match result {
        Ok(()) => VolumeState::Online,
        // A full volume must stay online: retention is what frees it.
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
            ) =>
        {
            VolumeState::Online
        }
        Err(e) => VolumeState::ReadOnly {
            reason: format!("write test failed: {}", e.kind()),
        },
    }
}

fn marker_state(dir: &FsPath, expected: &str) -> VolumeState {
    match read_marker(dir) {
        Ok(Some(m)) if m == expected => write_state(probe_write(dir)),
        Ok(Some(_)) => offline("volume marker does not match: a different volume is mounted"),
        Ok(None) => offline("volume marker is missing: the volume is probably not mounted"),
        Err(e) => offline(format!("volume marker is unreadable: {}", e.kind())),
    }
}

/// True when the newest indexed clips are all absent, which on the first check
/// after an upgrade means the volume is not mounted.
fn indexed_footage_missing(recordings_dir: &FsPath, conn: &Connection) -> rusqlite::Result<bool> {
    let paths = conn
        .prepare("SELECT path FROM recordings WHERE archived = 0 ORDER BY id DESC LIMIT 50")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(!paths.is_empty()
        && !paths.iter().any(|p| {
            recordings_dir
                .join(p.strip_prefix("recordings/").unwrap_or(p))
                .exists()
        }))
}

/// State of the default recordings volume. The first call pairs the volume with
/// this database. Does file I/O: do not pass the `app.db` guard.
pub fn check_volume_marker(recordings_dir: &FsPath, conn: &Connection) -> VolumeState {
    match volume_state(recordings_dir, conn) {
        Ok(state) => state,
        Err(e) => {
            tracing::error!("volume check failed: {e}");
            offline("database error during the volume check")
        }
    }
}

fn volume_state(dir: &FsPath, conn: &Connection) -> anyhow::Result<VolumeState> {
    if let Some(expected) = db::get_setting(conn, MARKER_SETTING)? {
        return Ok(marker_state(dir, &expected));
    }
    if !dir.is_dir() {
        return Ok(offline("recordings directory does not exist"));
    }
    let marker = match read_marker(dir) {
        Ok(Some(m)) => m,
        Ok(None) => {
            if indexed_footage_missing(dir, conn)? {
                return Ok(offline(
                    "indexed recordings are missing: mount the volume or adopt this one",
                ));
            }
            let m = uuid::Uuid::new_v4().to_string();
            if let Err(e) = write_marker(dir, &m) {
                return Ok(write_state(Err(e)));
            }
            m
        }
        Err(e) => {
            return Ok(offline(format!(
                "volume marker is unreadable: {}",
                e.kind()
            )));
        }
    };
    conn.execute(
        "INSERT OR IGNORE INTO settings (key, value) VALUES (?1, ?2)",
        params![MARKER_SETTING, marker],
    )?;
    // A parallel first check may have stored its own marker: the setting wins.
    let expected = db::get_setting(conn, MARKER_SETTING)?.unwrap_or_default();
    if expected != marker
        && let Err(e) = write_marker(dir, &expected)
    {
        return Ok(write_state(Err(e)));
    }
    Ok(marker_state(dir, &expected))
}

static VOLUME_ONLINE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
static VOLUME_FAILURES: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Last probed volume state (lock-free, never blocks async workers).
pub fn volume_online_cached() -> bool {
    VOLUME_ONLINE.load(std::sync::atomic::Ordering::Relaxed)
}

/// Perform one blocking volume probe and update the cached flag immediately.
pub fn refresh_volume_online(app: &AppState) -> bool {
    let ok = is_volume_online(app);
    VOLUME_FAILURES.store(if ok { 0 } else { 3 }, std::sync::atomic::Ordering::Relaxed);
    VOLUME_ONLINE.store(ok, std::sync::atomic::Ordering::Relaxed);
    ok
}

/// Probe the recording volume periodically on a blocking thread with 3-failure
/// debounce so a transient I/O blip never flaps recorders or wipes ring buffers.
pub fn spawn_volume_probe(app: Arc<AppState>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(15));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let app2 = app.clone();
            let ok = tokio::task::spawn_blocking(move || is_volume_online(&app2))
                .await
                .unwrap_or(false);
            if ok {
                VOLUME_FAILURES.store(0, std::sync::atomic::Ordering::Relaxed);
                VOLUME_ONLINE.store(true, std::sync::atomic::Ordering::Relaxed);
            } else {
                let fails = VOLUME_FAILURES
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    .saturating_add(1);
                if fails >= 3 {
                    VOLUME_ONLINE.store(false, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
    });
}

/// Blocking file I/O; never locks `app.db`.
pub fn is_volume_online(app: &AppState) -> bool {
    match open_connection(app) {
        Ok(conn) => check_volume_marker(&app.cfg.recordings_dir(), &conn) == VolumeState::Online,
        Err(e) => {
            tracing::error!("volume check failed: {e}");
            false
        }
    }
}

fn require_online(app: &AppState) -> R<()> {
    if is_volume_online(app) {
        Ok(())
    } else {
        Err(bad("recording volume is offline or read-only"))
    }
}

// ---- recording gaps ----

/// Opens a gap (`ended_at = None`) or records a finished one. Calling it again
/// with the same camera and start closes the open gap.
pub fn record_gap(
    conn: &Connection,
    camera_id: &str,
    started_at: &str,
    ended_at: Option<&str>,
    reason: &str,
) -> anyhow::Result<()> {
    let start = normalize_time(started_at)?;
    // The clock can step back while a gap is open.
    let end = ended_at
        .map(normalize_time)
        .transpose()?
        .map(|e| e.max(start.clone()));
    conn.execute(
        "INSERT INTO recording_gaps (camera_id, started_at, ended_at, reason) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(camera_id, started_at) DO UPDATE SET ended_at = COALESCE(excluded.ended_at, ended_at)",
        params![camera_id, start, end, reason],
    )?;
    Ok(())
}

// ---- camera policy ----

/// No `Debug`: `backup_rtsp_url` may hold credentials and must not reach logs.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CameraStoragePolicy {
    /// Overrides the camera's `retention_days` (None = camera or global value).
    pub continuous_retention_days: Option<i64>,
    /// Keeps clips that contain an event for longer than the rest.
    pub event_retention_days: Option<i64>,
    pub backup_rtsp_url: Option<String>,
    pub max_bitrate_kbps: Option<i64>,
    /// None = default volume.
    pub pool_id: Option<i64>,
}

fn load_policies(conn: &Connection) -> rusqlite::Result<HashMap<String, CameraStoragePolicy>> {
    conn.prepare(
        "SELECT camera_id, continuous_retention_days, event_retention_days, backup_rtsp_url,
                max_bitrate_kbps, pool_id FROM camera_storage_policies",
    )?
    .query_map([], |r| {
        Ok((
            r.get(0)?,
            CameraStoragePolicy {
                continuous_retention_days: r.get(1)?,
                event_retention_days: r.get(2)?,
                backup_rtsp_url: r.get(3)?,
                max_bitrate_kbps: r.get(4)?,
                pool_id: r.get(5)?,
            },
        ))
    })?
    .collect()
}

/// Defaults when the camera has no policy or the lookup fails.
pub fn camera_policy(conn: &Connection, camera_id: &str) -> CameraStoragePolicy {
    match load_policies(conn) {
        Ok(mut all) => all.remove(camera_id).unwrap_or_default(),
        Err(e) => {
            tracing::error!("storage policy lookup failed: {e}");
            CameraStoragePolicy::default()
        }
    }
}

/// Host only: credentials also occur in camera URL paths and query strings.
fn mask_url(url: &str) -> String {
    let Ok(u) = reqwest::Url::parse(url) else {
        return SECRET_MASK.into();
    };
    let userinfo = !u.username().is_empty() || u.password().is_some();
    let Some(host) = u.host_str().filter(|_| userinfo || !url.contains('@')) else {
        return SECRET_MASK.into();
    };
    let user = if userinfo {
        format!("{SECRET_MASK}@")
    } else {
        String::new()
    };
    let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
    format!("{}://{user}{host}{port}", u.scheme())
}

/// `base_days` is the retention that applies without a policy (0 = forever).
fn validate_policy(p: &mut CameraStoragePolicy, base_days: i64) -> R<()> {
    for (v, name) in [
        (p.continuous_retention_days, "continuous_retention_days"),
        (p.event_retention_days, "event_retention_days"),
    ] {
        if v.is_some_and(|d| !(1..=3650).contains(&d)) {
            return Err(bad(format!("{name} must be 1..=3650")));
        }
    }
    let continuous = p.continuous_retention_days.unwrap_or(base_days);
    if p.event_retention_days.is_some_and(|e| e < continuous) {
        return Err(bad(format!(
            "event_retention_days must not be below the continuous retention ({continuous} days)"
        )));
    }
    if p.max_bitrate_kbps
        .is_some_and(|b| !(64..=1_000_000).contains(&b))
    {
        return Err(bad("max_bitrate_kbps must be 64..=1000000"));
    }
    p.backup_rtsp_url = p
        .backup_rtsp_url
        .take()
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());
    if let Some(u) = &p.backup_rtsp_url
        && (!crate::media::valid_source_url(u)
            || u.len() > 500
            || u.contains(SECRET_MASK)
            || u.chars().any(|c| c.is_whitespace() || c.is_control()))
    {
        return Err(bad(
            "backup_rtsp_url must be an rtsp(s), rtmp(s) or http(s) URL without whitespace (max 500)",
        ));
    }
    Ok(())
}

/// Load all per-camera storage policies in one query.
pub fn all_policies(conn: &Connection) -> std::collections::HashMap<String, CameraStoragePolicy> {
    let mut map = std::collections::HashMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT camera_id, continuous_retention_days, event_retention_days, backup_rtsp_url, max_bitrate_kbps, pool_id
         FROM camera_storage_policies",
    ) && let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            CameraStoragePolicy {
                continuous_retention_days: r.get(1)?,
                event_retention_days: r.get(2)?,
                backup_rtsp_url: r.get(3)?,
                max_bitrate_kbps: r.get(4)?,
                pool_id: r.get(5)?,
            },
        ))
    }) {
        for (cam, policy) in rows.flatten() {
            map.insert(cam, policy);
        }
    }
    map
}

async fn get_policy(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
) -> R<Json<CameraStoragePolicy>> {
    let conn = app.db.lock().unwrap();
    require_camera_priv(&conn, &user, &id, PRIV_PLAYBACK)?;
    let mut policy = camera_policy(&conn, &id);
    let may_write = user.role.can_manage_cameras()
        && auth::privilege_for(&conn, &user, &id) & PRIV_ALL == PRIV_ALL;
    if !may_write {
        policy.backup_rtsp_url = policy.backup_rtsp_url.as_deref().map(mask_url);
    }
    Ok(Json(policy))
}

async fn put_policy(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(mut p): Json<CameraStoragePolicy>,
) -> R<Json<CameraStoragePolicy>> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let conn = app.db.lock().unwrap();
    require_camera_priv(&conn, &user, &id, PRIV_ALL)?;
    let base_days = db::get_camera(&conn, &id)?
        .and_then(|c| c.retention_days)
        .filter(|d| *d > 0)
        .unwrap_or(app.cfg.retention_days);
    validate_policy(&mut p, base_days)?;
    if let Some(pool) = p.pool_id
        && !conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM storage_pools WHERE id = ?1)",
            params![pool],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Err(bad("unknown pool_id"));
    }
    // shortcut: pool_id is validated and stored; route recorder writes to pool paths when multi-disk ingest is added.
    let old = camera_policy(&conn, &id);
    conn.execute(
        "INSERT OR REPLACE INTO camera_storage_policies (camera_id, continuous_retention_days,
            event_retention_days, backup_rtsp_url, max_bitrate_kbps, pool_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            id,
            p.continuous_retention_days,
            p.event_retention_days,
            p.backup_rtsp_url,
            p.max_bitrate_kbps,
            p.pool_id
        ],
    )?;
    let days = |p: &CameraStoragePolicy| {
        let show = |v: Option<i64>| v.map_or("default".to_string(), |d| d.to_string());
        format!(
            "continuous {} / event {} days",
            show(p.continuous_retention_days),
            show(p.event_retention_days)
        )
    };
    log_op(
        &conn,
        &user.username,
        "storage_policy_update",
        Some(&format!(
            "{id}: {} -> {}, backup stream {}",
            days(&old),
            days(&p),
            if p.backup_rtsp_url.is_some() {
                "set"
            } else {
                "none"
            }
        )),
    );
    Ok(Json(p))
}

// ---- retention ----

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RetentionReport {
    pub dry_run: bool,
    pub volumes_offline: Vec<String>,
    pub expired: usize,
    /// Rows whose file is gone.
    pub orphans: usize,
    pub over_quota: usize,
    pub over_budget: usize,
    /// Sheets in `storyboards/` without a recording.
    pub orphan_storyboards: usize,
    /// Selected bytes in a dry run, freed bytes otherwise.
    pub bytes: u64,
    /// Rows removed (always 0 in a dry run).
    pub deleted: u64,
    /// Files that could not be removed; their rows are kept.
    pub failed: usize,
    pub sample_ids: Vec<i64>,
}

#[derive(Default)]
struct RetentionPlan {
    expired: Vec<Recording>,
    orphans: Vec<Recording>,
    over_quota: Vec<Recording>,
    over_budget: Vec<Recording>,
}

fn take_ids(recs: &mut Vec<Recording>, ids: impl IntoIterator<Item = i64>) -> Vec<Recording> {
    let ids: HashSet<i64> = ids.into_iter().collect();
    let (taken, kept) = std::mem::take(recs)
        .into_iter()
        .partition(|r| ids.contains(&r.id));
    *recs = kept;
    taken
}

/// Oldest unlocked recordings to drop until the total fits `max_bytes`.
/// `db::select_over_budget` starts with the newest footage, so it is not used.
fn select_oldest_over_budget(recs: &[Recording], max_bytes: u64) -> Vec<i64> {
    let total: u64 = recs.iter().map(|r| r.size).sum();
    let mut overflow = total.saturating_sub(max_bytes);
    let mut ids = Vec::new();
    for r in recs.iter().filter(|r| !r.locked) {
        if overflow == 0 {
            break;
        }
        ids.push(r.id);
        overflow = overflow.saturating_sub(r.size);
    }
    ids
}

/// Each selector only sees what the previous ones left. `recs` is oldest-first
/// with protected rows flagged as locked; `missing` holds rows without a file,
/// which use no space.
fn plan_retention(
    mut recs: Vec<Recording>,
    missing: &HashSet<i64>,
    expired: HashSet<i64>,
    quotas: &[(String, i64)],
    max_bytes: u64,
) -> RetentionPlan {
    let expired = take_ids(&mut recs, expired);
    let mut orphans = take_ids(&mut recs, missing.iter().copied());
    // Archived rows lost their local copy on purpose.
    orphans.retain(|r| !r.locked && !r.archived);
    let ids = db::select_over_camera_quota(&recs, quotas);
    let over_quota = take_ids(&mut recs, ids);
    let over_budget = if max_bytes > 0 {
        let ids = select_oldest_over_budget(&recs, max_bytes);
        take_ids(&mut recs, ids)
    } else {
        Vec::new()
    };
    RetentionPlan {
        expired,
        orphans,
        over_quota,
        over_budget,
    }
}

/// Ids past their age limit, minus event clips still inside `event_retention_days`.
fn select_expired(
    conn: &Connection,
    app: &AppState,
    recs: &[Recording],
    now: DateTime<Utc>,
) -> anyhow::Result<HashSet<i64>> {
    let policies = load_policies(conn)?;
    let mut cutoffs = db::retention_cutoffs(conn)?;
    for (cam, days) in &mut cutoffs {
        if let Some(d) = policies.get(cam).and_then(|p| p.continuous_retention_days) {
            *days = d;
        }
    }
    let sub_cutoffs = db::sub_retention_cutoffs(conn)?;
    let mut expired: HashSet<i64> = db::select_expired_by_age_streams(
        recs,
        now,
        app.cfg.retention_days,
        &cutoffs,
        &sub_cutoffs,
    )
    .into_iter()
    .collect();

    for cam in db::list_cameras(conn)? {
        let Some(days) = policies.get(&cam.id).and_then(|p| p.event_retention_days) else {
            continue;
        };
        let cutoff = now - chrono::Duration::days(days);
        let sub_has_own_limit = sub_cutoffs.iter().any(|(c, _)| c == &cam.id);
        let candidates: Vec<(i64, i64)> = recs
            .iter()
            .filter(|r| r.camera_id == cam.id && expired.contains(&r.id))
            .filter(|r| !(r.stream == "sub" && sub_has_own_limit))
            .filter_map(|r| {
                let start = DateTime::parse_from_rfc3339(&r.started_at).ok()?;
                (start >= cutoff).then_some((r.id, start.timestamp()))
            })
            .collect();
        if candidates.is_empty() {
            continue;
        }
        let pre = app.cfg.pre_record_seconds as i64;
        // shortcut: clip length is the configured one, so events late in a merged
        // or trimmed clip are missed; use a stored duration once rows have one.
        let post = cam
            .clip_minutes
            .filter(|m| *m > 0)
            .map_or(i64::from(app.cfg.segment_seconds), |m| m * 60)
            + app.cfg.post_record_seconds as i64;
        let mut events: Vec<i64> = conn
            .prepare(
                "SELECT created_at FROM events WHERE camera_id = ?1 AND created_at >= ?2
                 AND kind NOT IN ('camera_lost', 'camera_resumed', 'camera_enabled', 'camera_disabled')",
            )?
            .query_map(
                params![cam.id, iso(cutoff - chrono::Duration::seconds(pre))],
                |r| r.get::<_, String>(0),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .iter()
            .filter_map(|t| Some(DateTime::parse_from_rfc3339(t).ok()?.timestamp()))
            .collect();
        events.sort_unstable();
        for (id, start) in candidates {
            let next = events.partition_point(|t| *t < start - pre);
            if events.get(next).is_some_and(|t| *t <= start + post) {
                expired.remove(&id);
            }
        }
    }
    Ok(expired)
}

/// Storyboard ids on disk without a recording row.
fn orphan_storyboards(data_dir: &FsPath, conn: &Connection) -> anyhow::Result<Vec<i64>> {
    // List files before rows, so a sheet rendered meanwhile is not an orphan.
    let on_disk: Vec<i64> = match std::fs::read_dir(data_dir.join("storyboards")) {
        Ok(entries) => entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name();
                name.to_str()?.strip_suffix(".jpg")?.parse().ok()
            })
            .collect(),
        Err(_) => return Ok(Vec::new()),
    };
    let known = conn
        .prepare("SELECT id FROM recordings")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<HashSet<i64>>>()?;
    Ok(on_disk
        .into_iter()
        .filter(|id| !known.contains(id))
        .collect())
}

/// One retention pass. Blocking: run it in `spawn_blocking` and pass a
/// connection from [`open_connection`], never the `app.db` guard, because files
/// are unlinked while `conn` is borrowed. This function does not lock `app.db`.
pub fn run_retention_plan(
    conn: &Connection,
    app: &AppState,
    dry_run: bool,
    now: DateTime<Utc>,
) -> anyhow::Result<RetentionReport> {
    let mut report = RetentionReport {
        dry_run,
        ..Default::default()
    };
    let dir = app.cfg.recordings_dir();
    let online = || match check_volume_marker(&dir, conn) {
        VolumeState::Online => true,
        VolumeState::Offline { reason } | VolumeState::ReadOnly { reason } => {
            tracing::warn!("retention skipped: {reason}");
            false
        }
    };
    if !online() {
        report.volumes_offline.push(DEFAULT_VOLUME.into());
        return Ok(report);
    }

    let protected = conn
        .prepare(
            "SELECT recording_id FROM recording_protection
             UNION
             SELECT recording_id FROM case_items WHERE recording_id IS NOT NULL",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<HashSet<i64>>>()?;
    let mut recs = db::all_recordings(conn)?;
    for r in &mut recs {
        r.locked |= protected.contains(&r.id);
    }
    // An I/O error is not proof that a file is gone.
    let missing: HashSet<i64> = recs
        .iter()
        .filter(|r| {
            recording_file(app, &r.path).is_some_and(|p| matches!(p.try_exists(), Ok(false)))
        })
        .map(|r| r.id)
        .collect();
    let expired = select_expired(conn, app, &recs, now)?;
    let plan = plan_retention(
        recs,
        &missing,
        expired,
        &db::quota_cutoffs(conn)?,
        app.cfg.max_storage_gb.saturating_mul(GIB),
    );
    report.expired = plan.expired.len();
    report.orphans = plan.orphans.len();
    report.over_quota = plan.over_quota.len();
    report.over_budget = plan.over_budget.len();
    let selected: Vec<Recording> = [
        plan.expired,
        plan.orphans,
        plan.over_quota,
        plan.over_budget,
    ]
    .concat();
    report.sample_ids = selected.iter().take(SAMPLE_IDS).map(|r| r.id).collect();

    if dry_run {
        report.bytes = selected
            .iter()
            .filter(|r| !missing.contains(&r.id))
            .map(|r| r.size)
            .sum();
        report.orphan_storyboards = orphan_storyboards(&app.cfg.data_dir, conn)?.len();
        return Ok(report);
    }

    for batch in selected.chunks(DELETE_BATCH) {
        let mut gone = Vec::with_capacity(batch.len());
        for r in batch {
            // The user may have locked or protected the clip since the selection.
            let deletable = conn
                .query_row(
                    "SELECT locked = 0 AND NOT EXISTS (
                        SELECT 1 FROM recording_protection WHERE recording_id = recordings.id
                     ) AND NOT EXISTS (
                        SELECT 1 FROM case_items WHERE recording_id = recordings.id
                     ) FROM recordings WHERE id = ?1 AND path = ?2",
                    params![r.id, r.path],
                    |row| row.get::<_, bool>(0),
                )
                .optional()?
                .unwrap_or(false);
            if !deletable {
                continue;
            }
            let Some(path) = recording_file(app, &r.path) else {
                tracing::warn!("retention: recording {} has an invalid path", r.id);
                report.failed += 1;
                continue;
            };
            match std::fs::remove_file(&path) {
                Ok(()) => {
                    report.bytes += r.size;
                    gone.push(r.id);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => gone.push(r.id),
                Err(e) => {
                    tracing::warn!("retention: cannot remove recording {}: {e}", r.id);
                    report.failed += 1;
                }
            }
        }
        // "Not found" is only trustworthy while the volume is still mounted.
        if !online() {
            report.volumes_offline.push(DEFAULT_VOLUME.into());
            return Ok(report);
        }
        let mut gone_meta: Vec<(String, String)> = Vec::new();
        for r in batch {
            if gone.contains(&r.id) {
                gone_meta.push((r.camera_id.clone(), r.started_at.clone()));
            }
        }
        report.deleted += db::delete_recordings_by_id(conn, &gone)?;
        for id in gone {
            crate::timeline_ops::remove_storyboard(&app.cfg.data_dir, id);
        }
        for (cam_id, started_at) in gone_meta {
            crate::forensics::remove_frames_for_recording_window(
                conn,
                &app.cfg.data_dir,
                &cam_id,
                &started_at,
                app.cfg.segment_seconds,
            );
        }
    }
    let sheets = orphan_storyboards(&app.cfg.data_dir, conn)?;
    report.orphan_storyboards = sheets.len();
    for id in sheets {
        crate::timeline_ops::remove_storyboard(&app.cfg.data_dir, id);
    }
    if report.deleted > 0 || report.failed > 0 {
        tracing::info!(
            "retention: removed {} recording(s), {} byte(s), {} failure(s)",
            report.deleted,
            report.bytes,
            report.failed
        );
    }
    Ok(report)
}

#[derive(Debug, Deserialize)]
struct DryRunReq {
    /// Deleting footage must be asked for explicitly.
    #[serde(default = "yes")]
    dry_run: bool,
}

fn yes() -> bool {
    true
}

async fn run_retention(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<DryRunReq>,
) -> R<Json<RetentionReport>> {
    require_cap(&user, user.role.can_manage_system(), "storage")?;
    blocking(move || {
        let conn = open_connection(&app)?;
        let report = run_retention_plan(&conn, &app, req.dry_run, Utc::now())?;
        log_op(
            &app.db.lock().unwrap(),
            &user.username,
            "retention_run",
            Some(&format!(
                "dry_run {}, removed {} recording(s), {} byte(s)",
                report.dry_run, report.deleted, report.bytes
            )),
        );
        Ok(Json(report))
    })
    .await
}

// ---- volumes & pools ----

#[derive(Debug, Clone, Serialize)]
struct StoragePool {
    id: i64,
    name: String,
    path: String,
    tier: String,
    max_gb: i64,
    #[serde(skip)]
    marker: String,
    created_at: String,
}

fn list_pools(conn: &Connection) -> rusqlite::Result<Vec<StoragePool>> {
    conn.prepare(
        "SELECT id, name, path, tier, max_gb, marker, created_at FROM storage_pools ORDER BY id",
    )?
    .query_map([], |r| {
        Ok(StoragePool {
            id: r.get(0)?,
            name: r.get(1)?,
            path: r.get(2)?,
            tier: r.get(3)?,
            max_gb: r.get(4)?,
            marker: r.get(5)?,
            created_at: r.get(6)?,
        })
    })?
    .collect()
}

/// `(free, total)` bytes from `df -P -k` output.
fn parse_df(text: &str) -> Option<(u64, u64)> {
    let mut cols = text.lines().nth(1)?.split_whitespace().skip(1);
    let total: u64 = cols.next()?.parse().ok()?;
    let free: u64 = cols.nth(1)?.parse().ok()?;
    Some((free.checked_mul(1024)?, total.checked_mul(1024)?))
}

async fn disk_space(dir: &str) -> Option<(u64, u64)> {
    let run = tokio::process::Command::new("df")
        .args(["-P", "-k", "--", dir])
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(Duration::from_secs(5), run)
        .await
        .ok()?
        .ok()?;
    parse_df(&String::from_utf8_lossy(&out.stdout))
}

async fn volume_json(base: impl Serialize, state: &VolumeState, path: &str) -> R<Value> {
    let mut v = serde_json::to_value(base)?;
    let space = disk_space(path).await;
    let mut extra = serde_json::to_value(state)?;
    extra["free_bytes"] = json!(space.map(|s| s.0));
    extra["total_bytes"] = json!(space.map(|s| s.1));
    if let (Some(v), Value::Object(extra)) = (v.as_object_mut(), extra) {
        v.extend(extra);
    }
    Ok(v)
}

async fn pools_json(app: &Arc<AppState>) -> R<Vec<Value>> {
    let pools = list_pools(&app.db.lock().unwrap())?;
    let pools = blocking(move || {
        Ok(pools
            .into_iter()
            .map(|p| (marker_state(FsPath::new(&p.path), &p.marker), p))
            .collect::<Vec<_>>())
    })
    .await?;
    let mut out = Vec::with_capacity(pools.len());
    for (state, p) in &pools {
        out.push(volume_json(p, state, &p.path).await?);
    }
    Ok(out)
}

async fn get_volumes(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "storage")?;
    let dir = app.cfg.recordings_dir();
    let path = dir.to_string_lossy().into_owned();
    let state = {
        let app = app.clone();
        blocking(move || Ok(check_volume_marker(&dir, &open_connection(&app)?))).await?
    };
    let base = json!({ "name": DEFAULT_VOLUME, "path": path });
    Ok(Json(json!({
        "default": volume_json(base, &state, &path).await?,
        "pools": pools_json(&app).await?,
    })))
}

#[derive(Debug, Deserialize)]
struct AdoptReq {
    #[serde(default)]
    confirm: bool,
}

async fn adopt_volume(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<AdoptReq>,
) -> R<Json<VolumeState>> {
    require_cap(&user, user.role.can_manage_system(), "storage")?;
    if !req.confirm {
        return Err(bad("confirm must be true to adopt the mounted volume"));
    }
    blocking(move || {
        let dir = app.cfg.recordings_dir();
        let marker = uuid::Uuid::new_v4().to_string();
        write_marker(&dir, &marker)
            .map_err(|e| bad(format!("cannot write the volume marker: {}", e.kind())))?;
        let conn = open_connection(&app)?;
        db::set_setting(&conn, MARKER_SETTING, &marker)?;
        log_op(
            &app.db.lock().unwrap(),
            &user.username,
            "storage_adopt",
            Some(DEFAULT_VOLUME),
        );
        Ok(Json(marker_state(&dir, &marker)))
    })
    .await
}

async fn get_pools(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "storage")?;
    Ok(Json(json!({ "pools": pools_json(&app).await? })))
}

fn is_system_path(p: &FsPath) -> bool {
    p.parent().is_none()
        || ["/etc", "/proc", "/sys", "/dev"]
            .iter()
            .any(|s| p.starts_with(s))
}

fn overlaps(a: &FsPath, b: &FsPath) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// Canonical path of an existing, writable directory outside `data_dir`.
fn validate_pool_path(raw: &str, data_dir: &FsPath) -> R<PathBuf> {
    let path = FsPath::new(raw.trim());
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return Err(bad("pool path must be absolute and must not contain '..'"));
    }
    let system = || bad("pool path must not be a system directory");
    if is_system_path(path) {
        return Err(system());
    }
    let real = std::fs::canonicalize(path).map_err(|_| bad("pool path does not exist"))?;
    // Checked again because the path may be a symlink.
    if is_system_path(&real) {
        return Err(system());
    }
    if !real.is_dir() {
        return Err(bad("pool path is not a directory"));
    }
    if overlaps(&real, &std::fs::canonicalize(data_dir)?) {
        return Err(bad("pool path overlaps the data directory"));
    }
    probe_write(&real).map_err(|e| bad(format!("pool path is not writable: {}", e.kind())))?;
    Ok(real)
}

#[derive(Debug, Deserialize)]
struct NewPool {
    name: String,
    path: String,
    #[serde(default)]
    tier: Option<String>,
    #[serde(default)]
    max_gb: i64,
}

async fn add_pool(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<NewPool>,
) -> R<(StatusCode, Json<StoragePool>)> {
    require_cap(&user, user.role.can_manage_system(), "storage")?;
    let name = req.name.trim().to_string();
    if name.is_empty()
        || name.chars().count() > 64
        || name.chars().any(char::is_control)
        || name.eq_ignore_ascii_case(DEFAULT_VOLUME)
    {
        return Err(bad("name must be 1..=64 characters and not 'default'"));
    }
    let tier = req.tier.unwrap_or_else(|| "hot".into());
    if tier != "hot" && tier != "cold" {
        return Err(bad("tier must be hot or cold"));
    }
    if req.max_gb < 0 {
        return Err(bad("max_gb must not be negative"));
    }
    blocking(move || {
        let path = validate_pool_path(&req.path, &app.cfg.data_dir)?;
        let path_str = path
            .to_str()
            .ok_or_else(|| bad("pool path must be valid UTF-8"))?;
        let conn = open_connection(&app)?;
        for p in list_pools(&conn)? {
            if p.name == name {
                return Err(bad("a pool with this name already exists"));
            }
            if overlaps(&path, FsPath::new(&p.path)) {
                return Err(bad(format!("pool path overlaps pool {}", p.name)));
            }
        }
        let marker = match read_marker(&path)? {
            Some(m) => m,
            None => {
                let m = uuid::Uuid::new_v4().to_string();
                write_marker(&path, &m)
                    .map_err(|e| bad(format!("cannot write the volume marker: {}", e.kind())))?;
                m
            }
        };
        let pool = StoragePool {
            id: 0,
            name,
            path: path_str.to_string(),
            tier,
            max_gb: req.max_gb,
            marker,
            created_at: db::now(),
        };
        conn.execute(
            "INSERT INTO storage_pools (name, path, tier, max_gb, marker, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                pool.name,
                pool.path,
                pool.tier,
                pool.max_gb,
                pool.marker,
                pool.created_at
            ],
        )?;
        let id = conn.last_insert_rowid();
        log_op(
            &app.db.lock().unwrap(),
            &user.username,
            "storage_pool_add",
            Some(&format!("{} ({})", pool.name, pool.path)),
        );
        Ok((StatusCode::CREATED, Json(StoragePool { id, ..pool })))
    })
    .await
}

async fn delete_pool(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_system(), "storage")?;
    let conn = app.db.lock().unwrap();
    let used: i64 = conn.query_row(
        "SELECT COUNT(*) FROM camera_storage_policies WHERE pool_id = ?1",
        params![id],
        |r| r.get(0),
    )?;
    if used > 0 {
        return Err(bad(format!("pool is used by {used} camera policies")));
    }
    if conn.execute("DELETE FROM storage_pools WHERE id = ?1", params![id])? == 0 {
        return Err(ApiError::NotFound("pool not found".into()));
    }
    log_op(
        &conn,
        &user.username,
        "storage_pool_delete",
        Some(&id.to_string()),
    );
    Ok(StatusCode::NO_CONTENT)
}

// ---- gaps ----

#[derive(Debug, Deserialize)]
struct GapQuery {
    camera_id: Option<String>,
    from: Option<String>,
    to: Option<String>,
    limit: Option<i64>,
}

async fn list_gaps(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<GapQuery>,
) -> R<Json<Value>> {
    let time = |v: Option<String>, name: &str| -> R<Option<String>> {
        v.filter(|s| !s.is_empty())
            .map(|s| normalize_time(&s).map_err(|_| bad(format!("{name} must be RFC 3339"))))
            .transpose()
    };
    let from = time(q.from, "from")?;
    let to = time(q.to, "to")?;
    let camera_id = q.camera_id.filter(|s| !s.is_empty());
    let conn = app.db.lock().unwrap();
    if let Some(cam) = &camera_id {
        require_camera_priv(&conn, &user, cam, PRIV_PLAYBACK)?;
    }
    let mut stmt = conn.prepare(
        "SELECT id, camera_id, started_at, ended_at, reason FROM recording_gaps
         WHERE (?1 IS NULL OR camera_id = ?1)
           AND (?2 IS NULL OR ended_at IS NULL OR ended_at > ?2)
           AND (?3 IS NULL OR started_at < ?3)
           AND (?4 OR camera_id IN (SELECT camera_id FROM camera_permissions
                                    WHERE user_id = ?5 AND privilege & ?6 != 0))
         ORDER BY started_at DESC, id DESC LIMIT ?7",
    )?;
    let gaps = stmt
        .query_map(
            params![
                camera_id,
                from,
                to,
                user.role.unrestricted_cameras(),
                user.id,
                PRIV_PLAYBACK,
                q.limit.unwrap_or(200).clamp(1, 1000)
            ],
            |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "camera_id": r.get::<_, String>(1)?,
                    "started_at": r.get::<_, String>(2)?,
                    "ended_at": r.get::<_, Option<String>>(3)?,
                    "reason": r.get::<_, String>(4)?,
                }))
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({ "gaps": gaps })))
}

// ---- repair ----

/// Deletes its file on drop, also when the client disconnects mid-repair.
struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn run_tool(program: &str, args: &[&str], timeout: Duration, what: &str) -> R<String> {
    let run = tokio::process::Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(timeout, run)
        .await
        .map_err(|_| ApiError::BadGateway(format!("{what} timed out")))?
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("spawn {what}: {e}")))?;
    if !out.status.success() {
        let err: String = String::from_utf8_lossy(&out.stderr)
            .chars()
            .take(300)
            .collect();
        return Err(ApiError::BadGateway(format!("{what} failed: {err}")));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The recording, if the caller may rewrite its file.
fn repairable(conn: &Connection, user: &AuthUser, id: i64) -> R<Recording> {
    let rec = db::get_recording(conn, id)?
        .ok_or_else(|| ApiError::NotFound("recording not found".into()))?;
    require_camera_priv(conn, user, &rec.camera_id, PRIV_ALL)?;
    let in_case: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM case_items WHERE recording_id = ?1)
             OR EXISTS(SELECT 1 FROM recording_protection WHERE recording_id = ?1)",
        params![id],
        |r| r.get(0),
    )?;
    if rec.locked || in_case {
        return Err(bad(
            "recording is locked, protected or part of a case: a repair would change evidence",
        ));
    }
    Ok(rec)
}

async fn repair_recording(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "recordings")?;
    repairable(&app.db.lock().unwrap(), &user, id)?;
    let _repair = REPAIR_LOCK.lock().await;
    let _permit = app
        .media_job_sem
        .acquire()
        .await
        .map_err(|_| ApiError::Internal(anyhow::anyhow!("media job semaphore closed")))?;
    // Read again: the clip may have changed while waiting.
    let rec = repairable(&app.db.lock().unwrap(), &user, id)?;
    let missing = || ApiError::NotFound("recording file not found".into());
    let input = recording_file(&app, &rec.path).ok_or_else(missing)?;
    let old_size = {
        let (app, input) = (app.clone(), input.clone());
        blocking(move || {
            require_online(&app)?;
            let size = std::fs::metadata(&input).map_err(|_| missing())?.len();
            if !db::file_is_settled(&input, REPAIR_SETTLE_SECS) {
                return Err(bad("recording is still being written"));
            }
            Ok(size)
        })
        .await?
    };

    // Not *.mp4, or the scanner would index it half-written.
    let part =
        TempFile(input.with_file_name(format!("repair-{}.part", uuid::Uuid::new_v4().simple())));
    let (input_arg, part_arg) = (input.to_string_lossy(), part.0.to_string_lossy());
    run_tool(
        &app.cfg.ffmpeg_path,
        &[
            "-v",
            "error",
            "-i",
            &input_arg,
            "-c",
            "copy",
            "-movflags",
            "+faststart",
            "-f",
            "mp4",
            &part_arg,
        ],
        REPAIR_TIMEOUT,
        "repair",
    )
    .await?;
    let probe = run_tool(
        &crate::cam_ops::ffprobe_path_for(&app.cfg.ffmpeg_path),
        &[
            "-v",
            "error",
            "-show_entries",
            "format=duration",
            "-of",
            "default=noprint_wrappers=1:nokey=1",
            &part_arg,
        ],
        Duration::from_secs(30),
        "repair check",
    )
    .await?;
    let duration_s = probe
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|d| d.is_finite() && *d > 0.0)
        .ok_or_else(|| ApiError::BadGateway("repair produced no playable footage".into()))?;
    let (size, checksum) = {
        let path = part.0.clone();
        blocking(move || Ok((std::fs::metadata(&path)?.len(), sha256_file(&path)?))).await?
    };
    // The original is replaced, so a remux that lost footage must not win.
    if size < old_size / 10 * 9 {
        return Err(ApiError::BadGateway(format!(
            "repair would lose footage ({size} of {old_size} bytes left); original kept"
        )));
    }

    repairable(&app.db.lock().unwrap(), &user, id)?;
    tokio::fs::rename(&part.0, &input).await?;
    let updated = {
        let conn = app.db.lock().unwrap();
        let n = conn.execute(
            "UPDATE recordings SET checksum = ?1, size = ?2, health = 'repaired'
             WHERE id = ?3 AND path = ?4",
            params![checksum, size as i64, id, rec.path],
        )?;
        if n > 0 {
            log_op(
                &conn,
                &user.username,
                "recording_repair",
                Some(&format!(
                    "recording {id}: sha256 {} -> {checksum}",
                    rec.checksum.as_deref().unwrap_or("none")
                )),
            );
        }
        n > 0
    };
    if !updated {
        // Deleted while repairing: the rename must not bring the file back.
        let _ = tokio::fs::remove_file(&input).await;
        return Err(ApiError::NotFound("recording not found".into()));
    }
    Ok(Json(json!({
        "id": id,
        "health": "repaired",
        "duration_s": duration_s,
        "size": size,
        "checksum": checksum,
    })))
}

// ---- orphaned camera directories ----

/// Directories in `recordings_dir` that do not belong to a camera in `live`.
/// Symlinks, dot directories and `lost+found` are never returned.
fn orphan_dirs(names: Vec<String>, live: &HashSet<String>) -> Vec<String> {
    names
        .into_iter()
        .filter(|n| !live.contains(n) && !n.starts_with('.') && n != "lost+found")
        .collect()
}

fn sub_dirs(dir: &FsPath) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        // `file_type` does not follow symlinks.
        if e.file_type()?.is_dir()
            && let Some(n) = e.file_name().to_str()
        {
            names.push(n.to_string());
        }
    }
    names.sort();
    Ok(names)
}

/// Row ids stored under a camera directory, or `None` if one of them must be
/// kept (locked, protected or owned by an existing camera).
fn removable_rows(conn: &Connection, camera_id: &str) -> rusqlite::Result<Option<Vec<i64>>> {
    let rows = conn
        .prepare(
            "SELECT id, locked != 0
                 OR id IN (SELECT recording_id FROM recording_protection)
                 OR id IN (SELECT recording_id FROM case_items WHERE recording_id IS NOT NULL)
                 OR camera_id IN (SELECT id FROM cameras)
             FROM recordings
             WHERE camera_id = ?1 OR substr(path, 1, length(?2)) = ?2",
        )?
        .query_map(
            params![camera_id, format!("recordings/{camera_id}/")],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, bool>(1)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows
        .iter()
        .all(|(_, keep)| !keep)
        .then(|| rows.iter().map(|(id, _)| *id).collect()))
}

fn reclaim(app: &AppState, dry_run: bool) -> R<Value> {
    require_online(app)?;
    let conn = open_connection(app)?;
    let base = std::fs::canonicalize(app.cfg.recordings_dir())?;
    // List directories before cameras, so a new camera is never an orphan.
    let names = sub_dirs(&base)?;
    let live = db::list_cameras(&conn)?.into_iter().map(|c| c.id).collect();
    let mut items = Vec::new();
    let (mut bytes, mut deleted) = (0u64, 0usize);
    for name in orphan_dirs(names, &live) {
        let dir = std::fs::canonicalize(base.join(&name))?;
        if dir.parent() != Some(base.as_path()) {
            continue;
        }
        let size = crate::api::dir_size(&dir);
        let rows = removable_rows(&conn, &name)?;
        let mut status = if rows.is_some() { "orphan" } else { "kept" };
        if let Some(rows) = rows {
            if dry_run {
                bytes += size;
            } else if let Err(e) = std::fs::remove_dir_all(&dir) {
                tracing::warn!("orphan reclaim: cannot remove {name}: {e}");
                status = "failed";
            } else {
                db::delete_recordings_by_id(&conn, &rows)?;
                bytes += size;
                deleted += 1;
                status = "deleted";
            }
        }
        items.push(json!({ "camera_id": name, "bytes": size, "status": status }));
    }
    // Deleting a camera drops its lock flags, so evidence may sit in these folders.
    let case_items_without_recording: i64 = conn.query_row(
        "SELECT COUNT(*) FROM case_items WHERE recording_id IS NOT NULL
         AND recording_id NOT IN (SELECT id FROM recordings)",
        [],
        |r| r.get(0),
    )?;
    Ok(json!({
        "dry_run": dry_run,
        "items": items,
        "bytes": bytes,
        "deleted": deleted,
        "case_items_without_recording": case_items_without_recording,
    }))
}

async fn reclaim_orphans(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<DryRunReq>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "storage")?;
    blocking(move || {
        let report = reclaim(&app, req.dry_run)?;
        log_op(
            &app.db.lock().unwrap(),
            &user.username,
            "storage_reclaim_orphans",
            Some(&format!(
                "dry_run {}, deleted {} folder(s), {} byte(s)",
                req.dry_run, report["deleted"], report["bytes"]
            )),
        );
        Ok(Json(report))
    })
    .await
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/storage/volumes", get(get_volumes))
        .route("/api/storage/volumes/default/adopt", post(adopt_volume))
        .route("/api/storage/retention/run", post(run_retention))
        .route("/api/storage/pools", get(get_pools).post(add_pool))
        .route("/api/storage/pools/{id}", delete(delete_pool))
        .route(
            "/api/cameras/{id}/storage-policy",
            get(get_policy).put(put_policy),
        )
        .route("/api/recordings/gaps", get(list_gaps))
        .route("/api/recordings/{id}/repair", post(repair_recording))
        .route("/api/storage/reclaim-orphans", post(reclaim_orphans))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Role;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    struct TestApp {
        app: Arc<AppState>,
        dir: PathBuf,
    }

    impl Drop for TestApp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn test_app(extra: &str) -> TestApp {
        let dir = std::env::temp_dir().join(format!("rcam-storage-test-{}", uuid::Uuid::new_v4()));
        let dir_toml = dir.to_string_lossy().replace('\\', "/");
        let cfg = toml::from_str(&format!(
            "admin_password = \"adminpass123\"\ndata_dir = \"{dir_toml}\"\n{extra}"
        ))
        .unwrap();
        let (app, _rx) = AppState::new(cfg).unwrap();
        init_schema(&app.db.lock().unwrap()).unwrap();
        TestApp { app, dir }
    }

    impl TestApp {
        fn conn(&self) -> Connection {
            open_connection(&self.app).unwrap()
        }

        fn camera(&self, id: &str) {
            db::insert_camera(&self.conn(), id, id, "rtsp://x/y", false).unwrap();
        }

        /// Indexed clip with a file on disk; returns its id.
        fn clip(&self, cam: &str, name: &str, started: &str) -> i64 {
            let conn = self.conn();
            let rel = format!("recordings/{cam}/{name}.mp4");
            let file = self.dir.join(&rel);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, b"0123456789").unwrap();
            db::insert_recording(&conn, cam, &rel, 10, started).unwrap();
            conn.last_insert_rowid()
        }

        fn ids(&self) -> Vec<i64> {
            let mut ids: Vec<i64> = db::all_recordings(&self.conn())
                .unwrap()
                .iter()
                .map(|r| r.id)
                .collect();
            ids.sort_unstable();
            ids
        }

        async fn send(
            &self,
            role: Role,
            method: &str,
            uri: &str,
            body: Value,
        ) -> (StatusCode, Value) {
            let user = AuthUser {
                id: 7,
                username: "u".into(),
                role,
            };
            let res = router()
                .layer(Extension(user))
                .with_state(self.app.clone())
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = res.status();
            let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            )
        }
    }

    fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn rec(id: i64, size: u64, locked: bool) -> Recording {
        Recording {
            id,
            camera_id: "a".into(),
            path: format!("recordings/a/{id}.mp4"),
            size,
            started_at: format!("2026-01-{id:02}T00:00:00Z"),
            locked,
            stream: "main".into(),
            checksum: None,
            archived: false,
        }
    }

    fn ids(recs: &[Recording]) -> Vec<i64> {
        recs.iter().map(|r| r.id).collect()
    }

    #[test]
    fn schema_is_idempotent() {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        init_schema(&conn).unwrap();

        let conn = db::open(FsPath::new(":memory:")).unwrap();
        init_schema(&conn).unwrap();
        init_schema(&conn).unwrap();
        conn.prepare("SELECT health FROM recordings").unwrap();
    }

    #[test]
    fn marker_first_boot_online_offline() {
        let t = test_app("");
        let conn = t.conn();
        let dir = t.app.cfg.recordings_dir();
        assert_eq!(check_volume_marker(&dir, &conn), VolumeState::Online);
        let marker = read_marker(&dir).unwrap().unwrap();
        assert_eq!(
            db::get_setting(&conn, MARKER_SETTING).unwrap(),
            Some(marker.clone())
        );
        assert_eq!(check_volume_marker(&dir, &conn), VolumeState::Online);
        // The write test leaves nothing behind.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

        std::fs::remove_file(dir.join(MARKER_FILE)).unwrap();
        assert!(matches!(
            check_volume_marker(&dir, &conn),
            VolumeState::Offline { .. }
        ));
        assert!(!is_volume_online(&t.app));
        write_marker(&dir, &uuid::Uuid::new_v4().to_string()).unwrap();
        assert!(!is_volume_online(&t.app));
        write_marker(&dir, &marker).unwrap();
        assert!(is_volume_online(&t.app));
    }

    #[test]
    fn first_boot_on_unmounted_volume_is_offline() {
        let t = test_app("");
        t.camera("a");
        t.clip("a", "1", "2026-01-01T00:00:00Z");
        let dir = t.app.cfg.recordings_dir();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!is_volume_online(&t.app));
        // The recorder may already have created an empty camera folder.
        std::fs::create_dir_all(dir.join("a")).unwrap();
        assert!(!is_volume_online(&t.app));
        assert_eq!(read_marker(&dir).unwrap(), None);
    }

    #[test]
    fn failed_write_test_is_read_only_but_full_disk_is_online() {
        for kind in [
            io::ErrorKind::ReadOnlyFilesystem,
            io::ErrorKind::PermissionDenied,
        ] {
            assert!(matches!(
                write_state(Err(kind.into())),
                VolumeState::ReadOnly { .. }
            ));
        }
        assert_eq!(
            write_state(Err(io::ErrorKind::StorageFull.into())),
            VolumeState::Online
        );
        assert_eq!(
            serde_json::to_value(VolumeState::ReadOnly { reason: "x".into() }).unwrap(),
            json!({ "state": "read_only", "reason": "x" })
        );
    }

    #[test]
    fn selectors_run_in_sequence() {
        let recs = vec![
            rec(1, 100, false),
            rec(2, 100, true),
            rec(3, 100, false),
            rec(4, 100, false),
            rec(5, 100, false),
        ];
        // 500 bytes, 150 allowed. Clip 1 is expired and clip 3 has no file, so
        // 300 bytes remain and the oldest unlocked clips 4 and 5 must go.
        let plan = plan_retention(
            recs.clone(),
            &HashSet::from([3]),
            HashSet::from([1]),
            &[],
            150,
        );
        assert_eq!(ids(&plan.expired), [1]);
        assert_eq!(ids(&plan.orphans), [3]);
        assert_eq!(ids(&plan.over_budget), [4, 5]);

        // Expired rows no longer count: what is left fits.
        let plan = plan_retention(recs, &HashSet::new(), HashSet::from([1, 3]), &[], 300);
        assert!(plan.over_budget.is_empty());

        assert_eq!(
            select_oldest_over_budget(
                &[rec(1, 100, false), rec(2, 100, true), rec(3, 100, false)],
                250
            ),
            [1]
        );
    }

    #[test]
    fn orphan_rows_keep_locked_and_archived() {
        let mut archived = rec(2, 10, false);
        archived.archived = true;
        let plan = plan_retention(
            vec![rec(1, 10, true), archived, rec(3, 10, false)],
            &HashSet::from([1, 2, 3]),
            HashSet::new(),
            &[],
            1,
        );
        assert_eq!(ids(&plan.orphans), [3]);
        assert!(plan.over_budget.is_empty());
    }

    #[test]
    fn retention_deletes_files_rows_and_storyboards() {
        let t = test_app("");
        t.camera("a");
        let old = t.clip("a", "old", "2026-01-01T00:00:00Z");
        let locked = t.clip("a", "locked", "2026-01-01T01:00:00Z");
        let protected = t.clip("a", "protected", "2026-01-01T02:00:00Z");
        let stuck = t.clip("a", "stuck", "2026-01-01T03:00:00Z");
        let gone = t.clip("a", "gone", "2026-01-09T00:00:00Z");
        let fresh = t.clip("a", "fresh", "2026-01-09T01:00:00Z");
        let file = |n: &str| t.dir.join(format!("recordings/a/{n}.mp4"));
        std::fs::remove_file(file("gone")).unwrap();
        // A non-empty directory cannot be unlinked, even by root.
        std::fs::remove_file(file("stuck")).unwrap();
        std::fs::create_dir_all(file("stuck").join("x")).unwrap();
        let sheets = t.dir.join("storyboards");
        std::fs::create_dir_all(&sheets).unwrap();
        for id in [old, fresh, 999] {
            std::fs::write(sheets.join(format!("{id}.jpg")), b"x").unwrap();
        }
        let conn = t.conn();
        db::set_recording_locked(&conn, locked, true).unwrap();
        conn.execute(
            "INSERT INTO recording_protection (recording_id, password_hash, updated_at) VALUES (?1, 'h', 'n')",
            [protected],
        )
        .unwrap();
        let now = at("2026-01-10T00:00:00Z");

        let dry = run_retention_plan(&conn, &t.app, true, now).unwrap();
        assert_eq!((dry.expired, dry.orphans, dry.bytes), (2, 1, 20));
        assert_eq!((dry.deleted, dry.orphan_storyboards), (0, 1));
        assert_eq!(dry.sample_ids, [old, stuck, gone]);
        assert_eq!(t.ids().len(), 6);
        assert!(file("old").exists());

        // The shared mutex is held here: the pass must not need it.
        let guard = t.app.db.lock().unwrap();
        let run = run_retention_plan(&conn, &t.app, false, now).unwrap();
        drop(guard);
        assert_eq!((run.deleted, run.failed, run.bytes), (2, 1, 10));
        assert_eq!(t.ids(), [locked, protected, stuck, fresh]);
        assert!(!file("old").exists());
        assert!(file("locked").exists() && file("protected").exists());
        assert!(!sheets.join(format!("{old}.jpg")).exists());
        assert!(!sheets.join("999.jpg").exists());
        assert!(sheets.join(format!("{fresh}.jpg")).exists());
    }

    #[test]
    fn retention_skips_offline_volume() {
        let t = test_app("");
        t.camera("a");
        t.clip("a", "1", "2026-01-01T00:00:00Z");
        assert!(is_volume_online(&t.app));
        std::fs::remove_dir_all(t.app.cfg.recordings_dir()).unwrap();
        std::fs::create_dir_all(t.app.cfg.recordings_dir()).unwrap();
        let r = run_retention_plan(&t.conn(), &t.app, false, Utc::now()).unwrap();
        assert_eq!(r.volumes_offline, [DEFAULT_VOLUME]);
        assert_eq!(r.deleted, 0);
        assert_eq!(t.ids().len(), 1);
    }

    #[test]
    fn event_footage_outlives_continuous_footage() {
        let t = test_app("");
        t.camera("a");
        let plain = t.clip("a", "plain", "2026-01-05T00:00:00Z");
        let event = t.clip("a", "event", "2026-01-05T01:00:00Z");
        let lost = t.clip("a", "lost", "2026-01-05T02:00:00Z");
        let ancient = t.clip("a", "ancient", "2025-11-01T00:00:00Z");
        let conn = t.conn();
        conn.execute_batch(
            "INSERT INTO camera_storage_policies (camera_id, continuous_retention_days, event_retention_days)
                VALUES ('a', 2, 30);
             INSERT INTO events (camera_id, kind, created_at) VALUES
                ('a', 'motion', '2026-01-05T01:02:00Z'),
                ('a', 'camera_lost', '2026-01-05T02:02:00Z'),
                ('a', 'motion', '2025-11-01T00:01:00Z');",
        )
        .unwrap();
        let recs = db::all_recordings(&conn).unwrap();
        let expired = select_expired(&conn, &t.app, &recs, at("2026-01-10T00:00:00Z")).unwrap();
        assert_eq!(expired, HashSet::from([plain, lost, ancient]));
        assert!(!expired.contains(&event));
    }

    #[test]
    fn pool_paths() {
        let t = test_app("");
        let data = &t.dir;
        for p in [
            "",
            "rel/dir",
            "/",
            "/etc",
            "/etc/rcam",
            "/proc",
            "/sys",
            "/dev/shm",
            "/tmp/../etc",
            "/no/such/dir",
        ] {
            assert!(validate_pool_path(p, data).is_err(), "{p}");
        }
        // Inside or around the data directory.
        assert!(validate_pool_path(data.join("recordings").to_str().unwrap(), data).is_err());
        assert!(validate_pool_path(data.parent().unwrap().to_str().unwrap(), data).is_err());

        let pool = std::env::temp_dir().join(format!("rcam-pool-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&pool).unwrap();
        let ok = validate_pool_path(pool.to_str().unwrap(), data);
        let file = pool.join("f");
        std::fs::write(&file, b"x").unwrap();
        let not_dir = validate_pool_path(file.to_str().unwrap(), data);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc", pool.join("link")).unwrap();
            assert!(validate_pool_path(pool.join("link").to_str().unwrap(), data).is_err());
        }
        std::fs::remove_dir_all(&pool).unwrap();
        assert!(ok.is_ok());
        assert!(not_dir.is_err());
    }

    #[test]
    fn policy_validation_and_masking() {
        let check = |p: CameraStoragePolicy, base| {
            let mut p = p;
            validate_policy(&mut p, base).map(|()| p)
        };
        let url = |u: &str| CameraStoragePolicy {
            backup_rtsp_url: Some(u.into()),
            ..Default::default()
        };
        let days = |c, e| CameraStoragePolicy {
            continuous_retention_days: c,
            event_retention_days: e,
            ..Default::default()
        };
        assert!(check(CameraStoragePolicy::default(), 7).is_ok());
        assert!(check(days(Some(3), Some(30)), 7).is_ok());
        assert!(check(days(Some(0), None), 7).is_err());
        assert!(check(days(None, Some(3)), 7).is_err());
        assert!(check(days(Some(2), Some(3)), 7).is_ok());
        assert!(check(url("rtsp://u:p@10.0.0.5/alt"), 7).is_ok());
        for bad in [
            "file:///etc/passwd",
            "rtsp://a b/",
            "-i",
            "rtsp://********@h/",
        ] {
            assert!(check(url(bad), 7).is_err(), "{bad}");
        }
        assert!(check(url("  "), 7).is_ok_and(|p| p.backup_rtsp_url.is_none()));
        let rate = |b| CameraStoragePolicy {
            max_bitrate_kbps: Some(b),
            ..Default::default()
        };
        assert!(check(rate(8000), 7).is_ok());
        assert!(check(rate(1), 7).is_err());

        assert_eq!(
            mask_url("rtsp://user:hunter2@10.0.0.5:554/s?password=hunter2"),
            "rtsp://********@10.0.0.5:554"
        );
        assert_eq!(mask_url("rtsp://10.0.0.5/s"), "rtsp://10.0.0.5");
        assert_eq!(mask_url("rtsp://user:12/x@host/s"), SECRET_MASK);
    }

    #[test]
    fn gaps_open_and_close() {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let start = "2026-01-01T00:00:10Z";
        record_gap(&conn, "a", start, None, "camera_lost").unwrap();
        // Same instant with an offset, ended before it started.
        record_gap(
            &conn,
            "a",
            "2026-01-01T01:00:10+01:00",
            Some("2026-01-01T00:00:00Z"),
            "camera_lost",
        )
        .unwrap();
        assert!(record_gap(&conn, "a", "yesterday", None, "x").is_err());
        let row: (i64, String) = conn
            .query_row(
                "SELECT COUNT(*), MAX(ended_at) FROM recording_gaps",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(row, (1, start.to_string()));
    }

    #[test]
    fn df_columns() {
        let text = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 600 40% /data\n";
        assert_eq!(parse_df(text), Some((600 * 1024, 1000 * 1024)));
        assert_eq!(parse_df(""), None);
    }

    #[test]
    fn reclaim_ignores_live_and_locked_cameras() {
        let t = test_app("");
        t.camera("live");
        t.clip("live", "1", "2026-01-01T00:00:00Z");
        t.clip("old", "1", "2026-01-01T00:00:00Z");
        let locked = t.clip("evidence", "1", "2026-01-01T00:00:00Z");
        db::set_recording_locked(&t.conn(), locked, true).unwrap();
        let base = t.app.cfg.recordings_dir();
        std::fs::create_dir(base.join("lost+found")).unwrap();
        let outside = t.dir.join("snapshots");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, base.join("link")).unwrap();

        let dry = reclaim(&t.app, true).unwrap();
        assert_eq!((&dry["bytes"], &dry["deleted"]), (&json!(10), &json!(0)));
        assert_eq!(dry["items"].as_array().unwrap().len(), 2);
        assert!(base.join("old").exists());

        let run = reclaim(&t.app, false).unwrap();
        assert_eq!(run["deleted"], 1);
        assert!(!base.join("old").exists());
        for kept in ["live", "evidence", "lost+found"] {
            assert!(base.join(kept).exists(), "{kept}");
        }
        assert!(outside.exists());
        assert_eq!(t.ids().len(), 2);
    }

    #[tokio::test]
    async fn routes_enforce_roles_and_mask_urls() {
        let t = test_app("");
        t.camera("a");
        t.camera("b");
        let conn = t.conn();
        db::set_permissions(
            &conn,
            7,
            &[db::Permission {
                camera_id: "a".into(),
                privilege: PRIV_PLAYBACK,
            }],
        )
        .unwrap();
        for cam in ["a", "b"] {
            record_gap(&conn, cam, "2026-01-01T00:00:00Z", None, "camera_lost").unwrap();
        }

        for (method, uri) in [
            ("GET", "/api/storage/volumes"),
            ("POST", "/api/storage/volumes/default/adopt"),
            ("POST", "/api/storage/retention/run"),
            ("GET", "/api/storage/pools"),
            ("DELETE", "/api/storage/pools/1"),
            ("POST", "/api/storage/reclaim-orphans"),
        ] {
            let (s, _) = t.send(Role::Manager, method, uri, json!({})).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{method} {uri}");
        }

        let policy = "/api/cameras/a/storage-policy";
        let body = json!({ "backup_rtsp_url": "rtsp://u:hunter2@h/s", "event_retention_days": 30 });
        // A manager with playback only may not write.
        let (s, _) = t.send(Role::Manager, "PUT", policy, body.clone()).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = t.send(Role::Admin, "PUT", policy, body.clone()).await;
        assert_eq!(s, StatusCode::OK);
        let (_, v) = t.send(Role::Admin, "GET", policy, json!({})).await;
        assert_eq!(v["backup_rtsp_url"], body["backup_rtsp_url"]);
        for role in [Role::Spectator, Role::Manager] {
            let (s, v) = t.send(role, "GET", policy, json!({})).await;
            assert_eq!(s, StatusCode::OK);
            assert_eq!(v["backup_rtsp_url"], "rtsp://********@h");
        }
        let logs = serde_json::to_string(&db::list_system_logs(&conn, 50).unwrap()).unwrap();
        assert!(!logs.contains("hunter2"));
        let (s, _) = t
            .send(Role::Admin, "PUT", policy, json!({ "pool_id": 99 }))
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        let gaps = "/api/recordings/gaps";
        let (_, v) = t.send(Role::Spectator, "GET", gaps, json!({})).await;
        assert_eq!(v["gaps"].as_array().unwrap().len(), 1);
        let (_, v) = t.send(Role::Admin, "GET", gaps, json!({})).await;
        assert_eq!(v["gaps"].as_array().unwrap().len(), 2);
        let uri = format!("{gaps}?camera_id=b");
        let (s, _) = t.send(Role::Spectator, "GET", &uri, json!({})).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let uri = format!("{gaps}?to=2025-01-01T00:00:00Z");
        let (_, v) = t.send(Role::Admin, "GET", &uri, json!({})).await;
        assert_eq!(v["gaps"], json!([]));
    }

    #[tokio::test]
    async fn adopt_and_pool_lifecycle() {
        let t = test_app("");
        assert!(is_volume_online(&t.app));
        std::fs::remove_file(t.app.cfg.recordings_dir().join(MARKER_FILE)).unwrap();
        let (_, v) = t
            .send(Role::Admin, "GET", "/api/storage/volumes", json!({}))
            .await;
        assert_eq!(v["default"]["state"], "offline");
        let adopt = "/api/storage/volumes/default/adopt";
        let (s, _) = t.send(Role::Admin, "POST", adopt, json!({})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (_, v) = t
            .send(Role::Admin, "POST", adopt, json!({ "confirm": true }))
            .await;
        assert_eq!(v["state"], "online");
        assert!(is_volume_online(&t.app));

        let pool = std::env::temp_dir().join(format!("rcam-pool-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&pool).unwrap();
        let body = json!({ "name": "disk2", "path": pool });
        let pools = "/api/storage/pools";
        let (s, v) = t.send(Role::Admin, "POST", pools, body.clone()).await;
        assert_eq!(s, StatusCode::CREATED);
        let id = v["id"].as_i64().unwrap();
        let (s, _) = t.send(Role::Admin, "POST", pools, body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (_, v) = t.send(Role::Admin, "GET", pools, json!({})).await;
        assert_eq!(v["pools"][0]["state"], "online");
        assert!(v["pools"][0].get("marker").is_none());

        t.camera("a");
        let (s, _) = t
            .send(
                Role::Admin,
                "PUT",
                "/api/cameras/a/storage-policy",
                json!({ "pool_id": id }),
            )
            .await;
        assert_eq!(s, StatusCode::OK);
        let uri = format!("{pools}/{id}");
        let (s, _) = t.send(Role::Admin, "DELETE", &uri, json!({})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        t.conn()
            .execute("DELETE FROM camera_storage_policies", [])
            .unwrap();
        let (s, _) = t.send(Role::Admin, "DELETE", &uri, json!({})).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        std::fs::remove_dir_all(&pool).unwrap();
    }

    #[tokio::test]
    async fn repair_guards_and_failure_keep_the_original() {
        let t = test_app("");
        t.camera("a");
        let id = t.clip("a", "1", "2026-01-01T00:00:00Z");
        let uri = format!("/api/recordings/{id}/repair");
        let post = |role| t.send(role, "POST", &uri, json!({}));
        assert_eq!(post(Role::Spectator).await.0, StatusCode::FORBIDDEN);
        assert_eq!(post(Role::Manager).await.0, StatusCode::FORBIDDEN);
        // Just written.
        assert_eq!(post(Role::Admin).await.0, StatusCode::BAD_REQUEST);
        let file = t.dir.join("recordings/a/1.mp4");
        std::fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
            .unwrap();
        // Not a video: 502 with ffmpeg, 500 without it.
        assert!(post(Role::Admin).await.0.is_server_error());
        assert_eq!(std::fs::read(&file).unwrap(), b"0123456789");
        assert_eq!(
            std::fs::read_dir(t.dir.join("recordings/a"))
                .unwrap()
                .count(),
            1
        );
        db::set_recording_locked(&t.conn(), id, true).unwrap();
        assert_eq!(post(Role::Admin).await.0, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn repair_updates_hash_size_and_health() {
        let has_ffmpeg = std::process::Command::new("ffmpeg")
            .arg("-version")
            .output()
            .is_ok();
        if !has_ffmpeg {
            eprintln!("skipped: ffmpeg not installed");
            return;
        }
        let t = test_app("");
        t.camera("a");
        let id = t.clip("a", "1", "2026-01-01T00:00:00Z");
        let file = t.dir.join("recordings/a/1.mp4");
        let made = std::process::Command::new("ffmpeg")
            .args(["-v", "error", "-y", "-f", "lavfi", "-i"])
            .args(["testsrc=duration=3:size=320x240:rate=10", "-c:v", "mpeg4"])
            .arg(&file)
            .status()
            .unwrap();
        assert!(made.success());
        std::fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
            .unwrap();
        let (s, v) = t
            .send(
                Role::Admin,
                "POST",
                &format!("/api/recordings/{id}/repair"),
                json!({}),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let rec = db::get_recording(&t.conn(), id).unwrap().unwrap();
        assert_eq!(rec.checksum.unwrap(), sha256_file(&file).unwrap());
        assert_eq!(rec.size, std::fs::metadata(&file).unwrap().len());
        let health: String = t
            .conn()
            .query_row("SELECT health FROM recordings", [], |r| r.get(0))
            .unwrap();
        assert_eq!(health, "repaired");
    }
}
