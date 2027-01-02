//! Forensic workflow: evidence holds, event frames, the shared review queue,
//! ZIP evidence bundles, redacted exports, bookmark search and activity density.

use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use chrono::{DateTime, SecondsFormat, Utc};
use futures::StreamExt;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tokio_util::io::ReaderStream;

use crate::api::{ApiError, AppState, bad, log_op, require_camera_priv, require_cap};
use crate::auth::{AuthUser, PRIV_ALL, PRIV_LIVE, PRIV_PLAYBACK, privilege_for, verify_password};
use crate::cases::{Case, CaseAuditEntry, CaseItem, compute_audit_hash, verify_audit_chain};
use crate::db::{self, Recording};
use crate::integrations::ALL_DETECTION_KINDS;
use crate::playback_ops::{recording_file, sha256_file, watermark_burn_filter};

type R<T> = std::result::Result<T, ApiError>;

const REVIEW_START_KEY: &str = "review_start_event_id";
const REVIEW_PRIVS: u8 = PRIV_LIVE | PRIV_PLAYBACK;
const MAX_MARK_IDS: usize = 1000;
const MAX_NOTE_CHARS: usize = 1000;
const FRAME_WIDTHS: [u32; 3] = [320, 640, 1280];
const FRAME_TIMEOUT: Duration = Duration::from_secs(20);
const REDACT_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const MAX_REDACT_BOXES: usize = 20;
const MAX_BUNDLE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// `prev_hash` of the first audit entry of every case.
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Needs the `events`, `settings` and `case_items` tables to exist.
pub fn init_schema(conn: &Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS event_reviews (
            event_id INTEGER PRIMARY KEY,
            status TEXT NOT NULL,
            note TEXT NOT NULL DEFAULT '',
            reviewed_by TEXT NOT NULL,
            reviewed_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_events_cam_time ON events(camera_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_case_items_rec_id ON case_items(recording_id);
        CREATE TRIGGER IF NOT EXISTS trg_event_reviews_cleanup AFTER DELETE ON events
        BEGIN DELETE FROM event_reviews WHERE event_id = OLD.id; END;",
    )?;
    // Set once: events that predate the queue never show up as unreviewed.
    conn.execute(
        "INSERT OR IGNORE INTO settings (key, value)
         SELECT ?1, CAST(COALESCE(MAX(id), 0) AS TEXT) FROM events",
        params![REVIEW_START_KEY],
    )?;
    Ok(())
}

// ---- shared helpers ----

fn iso(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn parse_iso(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

/// Treat an empty query parameter as absent.
fn given(v: Option<&str>) -> Option<&str> {
    v.map(str::trim).filter(|s| !s.is_empty())
}

/// Optional RFC 3339 bound in the UTC form stored in the database.
fn time_bound(name: &str, v: Option<&str>) -> R<Option<String>> {
    given(v)
        .map(|s| {
            parse_iso(s)
                .map(iso)
                .ok_or_else(|| bad(format!("{name} must be RFC 3339")))
        })
        .transpose()
}

/// Like `require_camera_priv`, but unrestricted roles also keep access to
/// footage of cameras that were deleted since.
fn require_footage(conn: &Connection, user: &AuthUser, camera_id: &str, bits: u8) -> R<()> {
    if user.role.unrestricted_cameras() {
        return Ok(());
    }
    require_camera_priv(conn, user, camera_id, bits)
}

fn require_recording(conn: &Connection, id: i64) -> R<Recording> {
    db::get_recording(conn, id)?.ok_or_else(|| ApiError::NotFound("recording not found".into()))
}

/// Cameras (id -> name) on which the caller holds any of `bits`, narrowed to
/// `camera_id` when given.
fn visible_cameras(
    conn: &Connection,
    user: &AuthUser,
    camera_id: Option<&str>,
    bits: u8,
) -> R<BTreeMap<String, String>> {
    let wanted = given(camera_id);
    if let Some(id) = wanted {
        require_camera_priv(conn, user, id, bits)?;
    }
    Ok(db::list_cameras(conn)?
        .into_iter()
        .filter(|c| wanted.is_none_or(|id| id == c.id))
        .filter(|c| privilege_for(conn, user, &c.id) & bits != 0)
        .map(|c| (c.id, c.name))
        .collect())
}

/// Camera ids as a JSON array for `IN (SELECT value FROM json_each(?))`.
fn camera_ids_json(cameras: &BTreeMap<String, String>) -> String {
    json!(cameras.keys().collect::<Vec<_>>()).to_string()
}

/// Deletes its file on drop, also when the client disconnects.
struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn run_ffmpeg(app: &AppState, args: &[String], timeout: Duration, what: &str) -> R<()> {
    let run = tokio::process::Command::new(&app.cfg.ffmpeg_path)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(timeout, run)
        .await
        .map_err(|_| ApiError::BadGateway(format!("{what} timed out")))?
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("spawn ffmpeg: {e}")))?;
    if !out.status.success() {
        return Err(ApiError::BadGateway(format!(
            "{what} failed: {}",
            String::from_utf8_lossy(&out.stderr)
                .chars()
                .take(300)
                .collect::<String>()
        )));
    }
    Ok(())
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> R<T> {
    Ok(tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("blocking task: {e}")))??)
}

pub(crate) fn protection_hash(
    conn: &Connection,
    recording_id: i64,
) -> anyhow::Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT password_hash FROM recording_protection WHERE recording_id = ?1",
            params![recording_id],
            |r| r.get(0),
        )
        .optional()?)
}

/// Check `supplied` against the `(recording_id, password_hash)` pairs. The
/// error names the recordings it does not unlock.
pub(crate) async fn require_unprotected(
    protected: Vec<(i64, String)>,
    supplied: Option<&str>,
) -> R<()> {
    if protected.is_empty() {
        return Ok(());
    }
    let supplied = supplied.unwrap_or("").to_string();
    // Argon2 is slow on purpose; keep it off the async workers.
    let refused = blocking(move || {
        Ok(protected
            .iter()
            .filter(|(_, hash)| supplied.is_empty() || !verify_password(&supplied, hash))
            .map(|(id, _)| id.to_string())
            .collect::<Vec<_>>())
    })
    .await?;
    if refused.is_empty() {
        return Ok(());
    }
    Err(ApiError::Forbidden(format!(
        "password missing or incorrect for protected recording(s): {}",
        refused.join(", ")
    )))
}

// ---- evidence hold ----

/// Cases `(id, title)` that reference the recording. It is held while this is
/// not empty.
pub fn is_recording_held(
    conn: &Connection,
    recording_id: i64,
) -> anyhow::Result<Vec<(i64, String)>> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT c.id, c.title FROM case_items i JOIN cases c ON c.id = i.case_id
         WHERE i.recording_id = ?1 ORDER BY c.id",
    )?;
    let rows = stmt
        .query_map(params![recording_id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn list_items(conn: &Connection, case_id: i64) -> anyhow::Result<Vec<CaseItem>> {
    let mut stmt = conn.prepare(
        "SELECT id, case_id, item_type, recording_id, event_id, note, sha256, added_by, created_at
         FROM case_items WHERE case_id = ?1 ORDER BY id",
    )?;
    let rows = stmt
        .query_map(params![case_id], |r| {
            Ok(CaseItem {
                id: r.get(0)?,
                case_id: r.get(1)?,
                item_type: r.get(2)?,
                recording_id: r.get(3)?,
                event_id: r.get(4)?,
                note: r.get(5)?,
                sha256: r.get(6)?,
                added_by: r.get(7)?,
                created_at: r.get(8)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn event_camera(conn: &Connection, event_id: i64) -> anyhow::Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT camera_id FROM events WHERE id = ?1",
            params![event_id],
            |r| r.get(0),
        )
        .optional()?)
}

/// Case viewer role plus access to the camera behind every item, the same rule
/// the case endpoints apply.
fn require_case_access(conn: &Connection, user: &AuthUser, case_id: i64) -> R<Vec<CaseItem>> {
    require_cap(user, user.role.can_manage_cameras(), "cases")?;
    let items = list_items(conn, case_id)?;
    for item in &items {
        if let Some(rid) = item.recording_id
            && let Some(rec) = db::get_recording(conn, rid)?
        {
            require_footage(conn, user, &rec.camera_id, PRIV_PLAYBACK)?;
        }
        if let Some(eid) = item.event_id
            && let Some(camera_id) = event_camera(conn, eid)?
        {
            require_footage(conn, user, &camera_id, REVIEW_PRIVS)?;
        }
    }
    Ok(items)
}

async fn recording_hold(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<Json<Value>> {
    let conn = app.db.lock().unwrap();
    let rec = require_recording(&conn, id)?;
    require_footage(&conn, &user, &rec.camera_id, PRIV_PLAYBACK)?;
    let held_by = is_recording_held(&conn, id)?;
    let cases: Vec<Value> = held_by
        .iter()
        .filter(|(case_id, _)| require_case_access(&conn, &user, *case_id).is_ok())
        .map(|(case_id, title)| json!({ "id": case_id, "title": title }))
        .collect();
    Ok(Json(json!({
        "held": !held_by.is_empty(),
        "hidden_case_count": held_by.len() - cases.len(),
        "cases": cases,
    })))
}

// ---- event frames ----

fn frame_path(data_dir: &FsPath, event_id: i64, width: u32) -> PathBuf {
    data_dir
        .join("event_frames")
        .join(format!("{event_id}_{width}.jpg"))
}

/// Remove the cached frames of an event, so they do not outlive its footage.
pub fn remove_event_frame(data_dir: &std::path::Path, event_id: i64) {
    for w in FRAME_WIDTHS {
        let _ = std::fs::remove_file(frame_path(data_dir, event_id, w));
    }
}

/// Remove cached event frames for `camera_id` between `started_at` and
/// `ended_at` (or up to 1 hour after `started_at` when unknown).
pub(crate) fn remove_frames_for_recording_window(
    conn: &Connection,
    data_dir: &std::path::Path,
    camera_id: &str,
    started_at: &str,
    default_clip_seconds: u32,
) {
    let clip_seconds: u32 = db::get_camera(conn, camera_id)
        .ok()
        .flatten()
        .and_then(|c| c.clip_minutes)
        .filter(|m| *m > 0)
        .and_then(|m| u32::try_from(m.saturating_mul(60)).ok())
        .unwrap_or(default_clip_seconds);
    let end = chrono::DateTime::parse_from_rfc3339(started_at)
        .ok()
        .map(|t| {
            (t.with_timezone(&chrono::Utc)
                + chrono::Duration::seconds(i64::from(clip_seconds.max(60)) + 60))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        })
        .unwrap_or_else(|| started_at.to_string());
    if let Ok(mut stmt) = conn.prepare(
        "SELECT id FROM events WHERE camera_id = ?1 AND created_at >= ?2 AND created_at <= ?3",
    ) && let Ok(rows) =
        stmt.query_map(params![camera_id, started_at, end], |r| r.get::<_, i64>(0))
    {
        for id in rows.flatten() {
            remove_event_frame(data_dir, id);
        }
    }
}

fn build_frame_args(input: &str, offset_s: i64, width: u32, out: &str) -> Vec<String> {
    let offset = offset_s.to_string();
    let vf = format!("scale={width}:-2");
    [
        "-hide_banner",
        "-loglevel",
        "error",
        "-y",
        "-ss",
        &offset,
        "-i",
        input,
        "-frames:v",
        "1",
        "-vf",
        &vf,
        "-q:v",
        "3",
        "-f",
        "mjpeg",
        out,
    ]
    .map(String::from)
    .to_vec()
}

/// Main-stream segment that may contain `at`: `(path, offset in seconds)`.
/// Merged and converted files are derived footage and are left out.
fn segment_at(
    conn: &Connection,
    camera_id: &str,
    clip_s: i64,
    at: DateTime<Utc>,
) -> anyhow::Result<Option<(String, i64)>> {
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT path, started_at FROM recordings
             WHERE camera_id = ?1 AND stream = 'main' AND started_at <= ?2
               AND path NOT LIKE '%/merged-%' AND path NOT LIKE '%/conv-%'
             ORDER BY started_at DESC, id LIMIT 1",
            params![camera_id, iso(at)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(row.and_then(|(path, started_at)| {
        let offset = (at - parse_iso(&started_at)?).num_seconds();
        (0..clip_s).contains(&offset).then_some((path, offset))
    }))
}

#[derive(Debug, Deserialize)]
struct FrameQuery {
    w: Option<u32>,
    password: Option<String>,
}

async fn event_frame(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Query(q): Query<FrameQuery>,
) -> R<Response> {
    let width = q.w.unwrap_or(640);
    if !FRAME_WIDTHS.contains(&width) {
        return Err(bad("w must be 320, 640 or 1280"));
    }
    let (segment, pending, protected) = {
        let conn = app.db.lock().unwrap();
        let (camera_id, created_at): (String, String) = conn
            .query_row(
                "SELECT camera_id, created_at FROM events WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| ApiError::NotFound("event not found".into()))?;
        require_footage(&conn, &user, &camera_id, PRIV_PLAYBACK)?;
        let at = parse_iso(&created_at)
            .ok_or_else(|| ApiError::NotFound("no footage for this event".into()))?;
        let clip_s = db::get_camera(&conn, &camera_id)?
            .and_then(|c| c.clip_minutes)
            .filter(|m| *m > 0)
            .map_or(i64::from(app.cfg.segment_seconds), |m| m * 60);
        let newer_indexed: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM recordings
             WHERE camera_id = ?1 AND stream = 'main' AND started_at > ?2)",
            params![camera_id, iso(at)],
            |r| r.get(0),
        )?;
        // A segment is indexed only once it is complete.
        let pending = !newer_indexed && (Utc::now() - at).num_seconds() < clip_s + 120;
        let seg = segment_at(&conn, &camera_id, clip_s, at)?;
        let protected = if let Some((ref path, _)) = seg
            && let Some(rec_id) = conn
                .query_row(
                    "SELECT id FROM recordings WHERE path = ?1",
                    params![path],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?
            && let Some(hash) = protection_hash(&conn, rec_id)?
        {
            vec![(rec_id, hash)]
        } else {
            Vec::new()
        };
        (seg, pending, protected)
    };
    let supplied_pw = q.password.as_deref().or_else(|| {
        headers
            .get("x-download-password")
            .and_then(|v| v.to_str().ok())
    });
    require_unprotected(protected, supplied_pw).await?;
    let missing = || {
        ApiError::NotFound(if pending {
            "footage not indexed yet".into()
        } else {
            "no footage for this event".into()
        })
    };
    let source = segment.and_then(|(path, offset)| {
        let file = recording_file(&app, &path)?;
        let mtime = db::file_mtime(&file)?;
        Some((file, mtime, offset))
    });
    let Some((input, input_mtime, offset_s)) = source else {
        remove_event_frame(&app.cfg.data_dir, id);
        return Err(missing());
    };
    let cached = frame_path(&app.cfg.data_dir, id, width);
    if db::file_mtime(&cached).is_none_or(|t| t < input_mtime) {
        let dir = app.cfg.data_dir.join("event_frames");
        tokio::fs::create_dir_all(&dir).await?;
        // Render aside and rename, so parallel requests never read half a file.
        let tmp = TempFile(dir.join(format!("{id}-{}.tmp", uuid::Uuid::new_v4().simple())));
        let args = build_frame_args(
            &input.to_string_lossy(),
            offset_s,
            width,
            &tmp.0.to_string_lossy(),
        );
        // Separate from `media_job_sem`: long exports must not block thumbnails.
        static FRAME_SEM: OnceLock<Semaphore> = OnceLock::new();
        let _permit = FRAME_SEM
            .get_or_init(|| Semaphore::new(2))
            .acquire()
            .await
            .map_err(|e| ApiError::Internal(e.into()))?;
        run_ffmpeg(&app, &args, FRAME_TIMEOUT, "frame render").await?;
        // Seeking past the end of the clip still exits 0, without an image.
        if !std::fs::metadata(&tmp.0).is_ok_and(|m| m.len() > 0) {
            return Err(missing());
        }
        tokio::fs::rename(&tmp.0, &cached).await?;
    }
    let bytes = tokio::fs::read(&cached).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "image/jpeg"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from(bytes),
    )
        .into_response())
}

// ---- review queue ----

/// States a reviewer can set; `unreviewed` removes the stored review.
fn valid_review_status(s: &str) -> bool {
    matches!(s, "unreviewed" | "reviewed" | "flagged" | "false_alarm")
}

/// Highest event id that predates the queue.
fn review_start(conn: &Connection) -> anyhow::Result<i64> {
    Ok(db::get_setting(conn, REVIEW_START_KEY)?
        .and_then(|v| v.parse().ok())
        .unwrap_or(0))
}

/// Reviewable event kinds as a JSON array; recorder status events are not
/// part of the queue.
fn kinds_json(kind: Option<&str>) -> R<String> {
    match given(kind).filter(|k| *k != "all") {
        None => Ok(json!(ALL_DETECTION_KINDS).to_string()),
        Some(k) if ALL_DETECTION_KINDS.contains(&k) => Ok(json!([k]).to_string()),
        Some(k) => Err(bad(format!("unknown detection kind: {k}"))),
    }
}

#[derive(Debug, Deserialize)]
struct QueueQuery {
    status: Option<String>,
    camera_id: Option<String>,
    kind: Option<String>,
    from: Option<String>,
    to: Option<String>,
    before_id: Option<i64>,
    limit: Option<i64>,
}

async fn review_queue(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<QueueQuery>,
) -> R<Json<Value>> {
    let status = given(q.status.as_deref()).unwrap_or("unreviewed");
    if status != "all" && !valid_review_status(status) {
        return Err(bad(
            "status must be unreviewed, reviewed, flagged, false_alarm or all",
        ));
    }
    let kinds = kinds_json(q.kind.as_deref())?;
    let from = time_bound("from", q.from.as_deref())?;
    let to = time_bound("to", q.to.as_deref())?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let conn = app.db.lock().unwrap();
    let cameras = visible_cameras(&conn, &user, q.camera_id.as_deref(), REVIEW_PRIVS)?;
    let mut stmt = conn.prepare(
        "SELECT e.id, e.camera_id, e.kind, e.detail, e.created_at,
                COALESCE(v.status, 'unreviewed'), v.reviewed_by, v.reviewed_at, COALESCE(v.note, '')
         FROM events e LEFT JOIN event_reviews v ON v.event_id = e.id
         WHERE e.camera_id IN (SELECT value FROM json_each(?1))
           AND e.kind IN (SELECT value FROM json_each(?2))
           AND (?3 = 'all' OR COALESCE(v.status, 'unreviewed') = ?3)
           AND (v.event_id IS NOT NULL OR e.id > ?4)
           AND (?5 IS NULL OR e.created_at >= ?5)
           AND (?6 IS NULL OR e.created_at < ?6)
           AND (?7 IS NULL OR e.id < ?7)
         ORDER BY e.id DESC LIMIT ?8",
    )?;
    let rows = stmt
        .query_map(
            params![
                camera_ids_json(&cameras),
                kinds,
                status,
                review_start(&conn)?,
                from,
                to,
                q.before_id,
                limit
            ],
            |r| {
                let id: i64 = r.get(0)?;
                let camera_id: String = r.get(1)?;
                Ok((
                    id,
                    json!({
                        "id": id,
                        "camera_name": cameras.get(&camera_id),
                        "camera_id": camera_id,
                        "kind": r.get::<_, String>(2)?,
                        "detail": r.get::<_, Option<String>>(3)?,
                        "created_at": r.get::<_, String>(4)?,
                        "frame_url": format!("/api/events/{id}/frame"),
                        "status": r.get::<_, String>(5)?,
                        "reviewed_by": r.get::<_, Option<String>>(6)?,
                        "reviewed_at": r.get::<_, Option<String>>(7)?,
                        "note": r.get::<_, String>(8)?,
                    }),
                ))
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let newest_id = rows.first().map(|(id, _)| *id);
    let next_before_id = rows
        .last()
        .filter(|_| rows.len() as i64 == limit)
        .map(|(id, _)| *id);
    let items: Vec<Value> = rows.into_iter().map(|(_, v)| v).collect();
    Ok(Json(json!({
        "items": items,
        "next_before_id": next_before_id,
        "newest_id": newest_id,
    })))
}

async fn review_summary(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Value>> {
    let conn = app.db.lock().unwrap();
    let cameras = visible_cameras(&conn, &user, None, REVIEW_PRIVS)?;
    let mut stmt = conn.prepare(
        "SELECT e.camera_id, SUM(v.event_id IS NULL), SUM(COALESCE(v.status, '') = 'flagged')
         FROM events e LEFT JOIN event_reviews v ON v.event_id = e.id
         WHERE e.camera_id IN (SELECT value FROM json_each(?1))
           AND e.kind IN (SELECT value FROM json_each(?2))
           AND (v.event_id IS NOT NULL OR e.id > ?3)
         GROUP BY e.camera_id ORDER BY 2 DESC, 1",
    )?;
    let rows = stmt
        .query_map(
            params![
                camera_ids_json(&cameras),
                kinds_json(None)?,
                review_start(&conn)?
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?
        .collect::<rusqlite::Result<Vec<(String, i64, i64)>>>()?;
    Ok(Json(json!({
        "unreviewed": rows.iter().map(|r| r.1).sum::<i64>(),
        "flagged": rows.iter().map(|r| r.2).sum::<i64>(),
        "by_camera": rows.iter().map(|(id, unreviewed, flagged)| json!({
            "camera_id": id,
            "camera_name": cameras.get(id),
            "unreviewed": unreviewed,
            "flagged": flagged,
        })).collect::<Vec<_>>(),
    })))
}

#[derive(Debug, Deserialize)]
struct MarkFilter {
    camera_id: Option<String>,
    kind: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MarkReq {
    ids: Option<Vec<i64>>,
    filter: Option<MarkFilter>,
    up_to_id: Option<i64>,
    status: String,
    #[serde(default)]
    note: String,
}

fn mark_ids(conn: &Connection, user: &AuthUser, ids: &[i64], status: &str, note: &str) -> R<usize> {
    if !(1..=MAX_MARK_IDS).contains(&ids.len()) {
        return Err(bad(format!("ids must hold 1..={MAX_MARK_IDS} entries")));
    }
    // All or nothing: one inaccessible event rejects the whole request.
    for id in ids {
        let camera_id = event_camera(conn, *id)?
            .ok_or_else(|| ApiError::NotFound(format!("event {id} not found")))?;
        require_footage(conn, user, &camera_id, REVIEW_PRIVS)?;
    }
    let ids = json!(ids).to_string();
    Ok(if status == "unreviewed" {
        conn.execute(
            "DELETE FROM event_reviews WHERE event_id IN (SELECT value FROM json_each(?1))",
            params![ids],
        )?
    } else {
        conn.execute(
            "INSERT INTO event_reviews (event_id, status, note, reviewed_by, reviewed_at)
             SELECT DISTINCT value, ?2, ?3, ?4, ?5 FROM json_each(?1) WHERE true
             ON CONFLICT(event_id) DO UPDATE SET status = excluded.status, note = excluded.note,
                 reviewed_by = excluded.reviewed_by, reviewed_at = excluded.reviewed_at",
            params![ids, status, note, user.username, db::now()],
        )?
    })
}

/// Bulk marking touches only events that are still unreviewed, so it never
/// overwrites a flag another reviewer has set.
fn mark_filtered(
    conn: &Connection,
    user: &AuthUser,
    filter: &MarkFilter,
    up_to_id: Option<i64>,
    status: &str,
    note: &str,
) -> R<usize> {
    let up_to_id = up_to_id.ok_or_else(|| bad("up_to_id is required with filter"))?;
    if status == "unreviewed" {
        return Err(bad("undoing reviews needs ids"));
    }
    let kinds = kinds_json(filter.kind.as_deref())?;
    let cameras = visible_cameras(conn, user, filter.camera_id.as_deref(), REVIEW_PRIVS)?;
    Ok(conn.execute(
        "INSERT INTO event_reviews (event_id, status, note, reviewed_by, reviewed_at)
         SELECT e.id, ?1, ?2, ?3, ?4 FROM events e
         WHERE e.camera_id IN (SELECT value FROM json_each(?5))
           AND e.kind IN (SELECT value FROM json_each(?6))
           AND e.id > ?7 AND e.id <= ?8
           AND NOT EXISTS (SELECT 1 FROM event_reviews v WHERE v.event_id = e.id)",
        params![
            status,
            note,
            user.username,
            db::now(),
            camera_ids_json(&cameras),
            kinds,
            review_start(conn)?,
            up_to_id
        ],
    )?)
}

async fn review_mark(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<MarkReq>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "reviews")?;
    if !valid_review_status(&req.status) {
        return Err(bad(
            "status must be unreviewed, reviewed, flagged or false_alarm",
        ));
    }
    let note = req.note.trim();
    if note.chars().count() > MAX_NOTE_CHARS {
        return Err(bad(format!(
            "note must be at most {MAX_NOTE_CHARS} characters"
        )));
    }
    let conn = app.db.lock().unwrap();
    let updated = match (&req.ids, &req.filter) {
        (Some(ids), None) => mark_ids(&conn, &user, ids, &req.status, note)?,
        (None, Some(f)) => mark_filtered(&conn, &user, f, req.up_to_id, &req.status, note)?,
        _ => return Err(bad("send either ids or filter")),
    };
    log_op(
        &conn,
        &user.username,
        "review_mark",
        Some(&format!("{updated} event(s) -> {}", req.status)),
    );
    Ok(Json(json!({ "updated": updated })))
}

// ---- STORE-only ZIP writer ----

const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            c = if c & 1 == 1 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// Continue an IEEE CRC-32; start with `0`.
fn crc32(crc: u32, data: &[u8]) -> u32 {
    !data.iter().fold(!crc, |c, b| {
        CRC_TABLE[((c ^ u32::from(*b)) & 0xFF) as usize] ^ (c >> 8)
    })
}

/// Relative ASCII entry name that cannot leave the extraction directory.
fn sanitize_entry_name(name: &str) -> String {
    name.split(['/', '\\'])
        .map(str::trim)
        .filter(|part| !matches!(*part, "" | "." | ".."))
        .map(|part| {
            part.chars()
                .map(|c| match c {
                    'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '_' | '-' | ' ' => c,
                    _ => '_',
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("/")
}

struct ZipEntry {
    /// Name after sanitizing.
    name: String,
    size: u64,
    sha256: String,
}

/// Writes entries uncompressed, because video does not deflate. Memory use is
/// constant: each header is patched once its data has been copied.
///
/// shortcut: no ZIP64, so archives stay below 4 GiB and 65,535 entries; add
/// ZIP64 records if larger bundles are needed.
struct StoreZip<W: Write + Seek> {
    out: W,
    pos: u64,
    central: Vec<u8>,
    names: HashSet<String>,
}

impl<W: Write + Seek> StoreZip<W> {
    fn new(out: W) -> Self {
        StoreZip {
            out,
            pos: 0,
            central: Vec::new(),
            names: HashSet::new(),
        }
    }

    /// Header fields shared by local and central records, from "version
    /// needed" up to the extra field length.
    fn common(crc: u32, size: u32, name_len: u16) -> Vec<u8> {
        let mut h = Vec::with_capacity(26);
        // Version 2.0, no flags, method 0 (STORE), 1980-01-01 00:00.
        for v in [20u16, 0, 0, 0, 0x21] {
            h.extend(v.to_le_bytes());
        }
        for v in [crc, size, size] {
            h.extend(v.to_le_bytes());
        }
        h.extend(name_len.to_le_bytes());
        h.extend(0u16.to_le_bytes());
        h
    }

    fn add(&mut self, name: &str, data: &mut dyn Read) -> anyhow::Result<ZipEntry> {
        let name = sanitize_entry_name(name);
        let name_len = u16::try_from(name.len())?;
        anyhow::ensure!(name_len > 0, "empty ZIP entry name");
        anyhow::ensure!(
            self.names.len() < usize::from(u16::MAX),
            "too many ZIP entries"
        );
        anyhow::ensure!(
            self.names.insert(name.clone()),
            "duplicate ZIP entry name: {name}"
        );
        let offset = u32::try_from(self.pos)?;
        self.out.write_all(b"PK\x03\x04")?;
        self.out.write_all(&Self::common(0, 0, name_len))?;
        self.out.write_all(name.as_bytes())?;
        self.pos += 30 + u64::from(name_len);

        let (mut crc, mut size, mut sha) = (0u32, 0u64, Sha256::new());
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = data.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let chunk = &buf[..n];
            self.pos += n as u64;
            anyhow::ensure!(self.pos <= u64::from(u32::MAX), "ZIP archive exceeds 4 GiB");
            self.out.write_all(chunk)?;
            crc = crc32(crc, chunk);
            sha.update(chunk);
            size += n as u64;
        }
        let common = Self::common(crc, u32::try_from(size)?, name_len);
        self.out.seek(SeekFrom::Start(u64::from(offset) + 4))?;
        self.out.write_all(&common)?;
        self.out.seek(SeekFrom::Start(self.pos))?;

        self.central.extend(b"PK\x01\x02");
        self.central.extend(20u16.to_le_bytes());
        self.central.extend(common);
        // Comment length, disk number and attributes are all zero.
        self.central.extend([0u8; 10]);
        self.central.extend(offset.to_le_bytes());
        self.central.extend(name.as_bytes());
        Ok(ZipEntry {
            name,
            size,
            sha256: hex::encode(sha.finalize()),
        })
    }

    fn finish(mut self) -> anyhow::Result<W> {
        let count = u16::try_from(self.names.len())?;
        let offset = u32::try_from(self.pos)?;
        let size = u32::try_from(self.central.len())?;
        self.out.write_all(&self.central)?;
        self.out.write_all(b"PK\x05\x06\0\0\0\0")?;
        self.out.write_all(&count.to_le_bytes())?;
        self.out.write_all(&count.to_le_bytes())?;
        self.out.write_all(&size.to_le_bytes())?;
        self.out.write_all(&offset.to_le_bytes())?;
        self.out.write_all(&[0, 0])?;
        self.out.flush()?;
        Ok(self.out)
    }
}

/// Build a small STORE-only ZIP in memory. Entry names are sanitized and must
/// stay unique afterwards.
#[allow(dead_code)] // the bundle endpoint streams to disk instead
pub fn build_store_zip(entries: &[(String, Vec<u8>)]) -> anyhow::Result<Vec<u8>> {
    let mut zip = StoreZip::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in entries {
        zip.add(name, &mut data.as_slice())?;
    }
    Ok(zip.finish()?.into_inner())
}

// ---- evidence bundle ----

fn list_audit(conn: &Connection, case_id: i64) -> anyhow::Result<Vec<CaseAuditEntry>> {
    let mut stmt = conn.prepare(
        "SELECT id, case_id, action, actor, detail, prev_hash, entry_hash, created_at
         FROM case_audit WHERE case_id = ?1 ORDER BY id",
    )?;
    let rows = stmt
        .query_map(params![case_id], |r| {
            Ok(CaseAuditEntry {
                id: r.get(0)?,
                case_id: r.get(1)?,
                action: r.get(2)?,
                actor: r.get(3)?,
                detail: r.get(4)?,
                prev_hash: r.get(5)?,
                entry_hash: r.get(6)?,
                created_at: r.get(7)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn append_audit(
    conn: &Connection,
    case_id: i64,
    action: &str,
    actor: &str,
    detail: &str,
) -> anyhow::Result<()> {
    let prev = conn
        .query_row(
            "SELECT entry_hash FROM case_audit WHERE case_id = ?1 ORDER BY id DESC LIMIT 1",
            params![case_id],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .unwrap_or_else(|| GENESIS_HASH.to_string());
    let at = db::now();
    let hash = compute_audit_hash(&prev, case_id, action, actor, detail, &at);
    conn.execute(
        "INSERT INTO case_audit (case_id, action, actor, detail, prev_hash, entry_hash, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![case_id, action, actor, detail, prev, hash, at],
    )?;
    Ok(())
}

struct BundleFile {
    recording_id: i64,
    /// `None` when the recording row is gone.
    recording: Option<Recording>,
    path: Option<PathBuf>,
    /// Checksum stored when the recording was attached, or empty.
    expected: String,
}

/// Archive name: the id keeps it unique, the rest is for the reader.
fn media_entry_name(rec: &Recording) -> String {
    let file = rec.path.rsplit('/').next().unwrap_or("recording.mp4");
    format!("media/{}-{}-{file}", rec.id, rec.camera_id)
}

const BUNDLE_README: &str = "\
Contents
  media/          attached recordings, unmodified
  manifest.json   case data, items, audit trail and the check result per file
  SHA256SUMS.txt  checksums of all other files in this archive

All times are UTC.

Verify the files after extracting:
  sha256sum -c SHA256SUMS.txt

The \"integrity\" field of each file in manifest.json means:
  ok           matches the checksum stored when it was attached to the case
  mismatch     differs from that checksum
  no_baseline  no checksum was stored when it was attached
  missing      the file is no longer on the server and is not in this archive

manifest_sha256 is the SHA-256 of the compact JSON of manifest.json without
that field. It detects accidental changes; it is not a signature.
";

/// Write the archive and return `manifest_sha256`. `manifest` holds the case
/// data; the per-file results are added here.
fn write_bundle<W: Write + Seek>(
    out: W,
    case_id: i64,
    files: &[BundleFile],
    mut manifest: Value,
) -> anyhow::Result<String> {
    let mut zip = StoreZip::new(out);
    let mut sums = String::new();
    let mut sum = |e: &ZipEntry| sums.push_str(&format!("{}  {}\n", e.sha256, e.name));
    let mut results = Vec::new();
    let mut problems = String::new();
    for f in files {
        let source = match (&f.recording, &f.path) {
            (Some(rec), Some(path)) => match std::fs::File::open(path) {
                Ok(file) => Some((rec, file)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e.into()),
            },
            _ => None,
        };
        let entry = match source {
            Some((rec, mut file)) => Some(zip.add(&media_entry_name(rec), &mut file)?),
            None => None,
        };
        let integrity = match &entry {
            None => "missing",
            Some(_) if f.expected.is_empty() => "no_baseline",
            Some(e) if e.sha256.eq_ignore_ascii_case(&f.expected) => "ok",
            Some(_) => "mismatch",
        };
        if matches!(integrity, "missing" | "mismatch") {
            problems.push_str(&format!("  recording {}: {integrity}\n", f.recording_id));
        }
        if let Some(e) = &entry {
            sum(e);
        }
        results.push(json!({
            "recording_id": f.recording_id,
            "camera_id": f.recording.as_ref().map(|r| &r.camera_id),
            "started_at": f.recording.as_ref().map(|r| &r.started_at),
            "path": entry.as_ref().map(|e| &e.name),
            "size": entry.as_ref().map(|e| e.size),
            "sha256": entry.as_ref().map(|e| &e.sha256),
            "expected_sha256": (!f.expected.is_empty()).then_some(&f.expected),
            "integrity": integrity,
        }));
    }
    manifest["files"] = json!(results);
    let manifest_sha256 = hex::encode(Sha256::digest(manifest.to_string().as_bytes()));
    manifest["manifest_sha256"] = json!(manifest_sha256);
    sum(&zip.add(
        "manifest.json",
        &mut serde_json::to_vec_pretty(&manifest)?.as_slice(),
    )?);
    let mut readme = format!("Evidence bundle of case {case_id}\n\n{BUNDLE_README}");
    if !problems.is_empty() {
        readme.push_str(&format!("\nWARNING, files with problems:\n{problems}"));
    }
    sum(&zip.add("README.txt", &mut readme.as_bytes())?);
    zip.add("SHA256SUMS.txt", &mut sums.as_bytes())?;
    zip.finish()?;
    Ok(manifest_sha256)
}

#[derive(Debug, Deserialize)]
struct BundleQuery {
    password: Option<String>,
}

/// shortcut: one password must unlock every protected recording of the case;
/// take a password per recording if cases mix differently protected footage.
async fn case_bundle(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    Query(q): Query<BundleQuery>,
) -> R<Response> {
    let (files, protected, manifest) = {
        let conn = app.db.lock().unwrap();
        require_cap(&user, user.role.can_manage_cameras(), "cases")?;
        let case = conn
            .query_row(
                "SELECT id, title, description, status, tags, created_by, created_at, updated_at
                 FROM cases WHERE id = ?1",
                params![id],
                |r| {
                    Ok(Case {
                        id: r.get(0)?,
                        title: r.get(1)?,
                        description: r.get(2)?,
                        status: r.get(3)?,
                        tags: r.get(4)?,
                        created_by: r.get(5)?,
                        created_at: r.get(6)?,
                        updated_at: r.get(7)?,
                    })
                },
            )
            .optional()?
            .ok_or_else(|| ApiError::NotFound("case not found".into()))?;
        let items = require_case_access(&conn, &user, id)?;
        // A recording attached twice is exported once, against its first
        // stored checksum.
        let mut expected: BTreeMap<i64, String> = BTreeMap::new();
        for item in &items {
            if let Some(rid) = item.recording_id {
                let sha = expected.entry(rid).or_default();
                if sha.is_empty() {
                    sha.clone_from(&item.sha256);
                }
            }
        }
        let mut files = Vec::new();
        let mut protected = Vec::new();
        for (recording_id, expected) in expected {
            let recording = db::get_recording(&conn, recording_id)?;
            if let Some(hash) = protection_hash(&conn, recording_id)? {
                protected.push((recording_id, hash));
            }
            files.push(BundleFile {
                recording_id,
                path: recording
                    .as_ref()
                    .and_then(|r| recording_file(&app, &r.path)),
                recording,
                expected,
            });
        }
        let audit = list_audit(&conn, id)?;
        let manifest = json!({
            "case": case,
            "items": items,
            "audit": audit,
            "chain_valid": verify_audit_chain(&audit),
            "exported_by": user.username,
            "exported_at": db::now(),
        });
        (files, protected, manifest)
    };
    let password = q.password.as_deref().or_else(|| {
        headers
            .get("x-download-password")
            .and_then(|v| v.to_str().ok())
    });
    require_unprotected(protected, password).await?;
    let total: u64 = files
        .iter()
        .filter_map(|f| std::fs::metadata(f.path.as_ref()?).ok())
        .map(|m| m.len())
        .sum();
    if total > MAX_BUNDLE_BYTES {
        return Err(bad(format!(
            "bundle would hold {total} bytes of footage; the limit is {MAX_BUNDLE_BYTES}"
        )));
    }

    let tmp_dir = app.cfg.data_dir.join("tmp");
    tokio::fs::create_dir_all(&tmp_dir).await?;
    let tmp = TempFile(tmp_dir.join(format!("bundle-{}.zip", uuid::Uuid::new_v4().simple())));
    let permit = app
        .media_job_sem
        .clone()
        .acquire_owned()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    let file_count = files.len();
    // The task owns the permit and the temp file: it keeps running when the
    // client disconnects, and then cleans up after itself.
    let (tmp, manifest_sha256) = blocking(move || {
        let _permit = permit;
        let sha = write_bundle(std::fs::File::create(&tmp.0)?, id, &files, manifest)?;
        Ok((tmp, sha))
    })
    .await?;
    let file = tokio::fs::File::open(&tmp.0).await?;
    let size = file.metadata().await?.len();
    {
        let conn = app.db.lock().unwrap();
        let detail = json!({
            "manifest_sha256": manifest_sha256,
            "recordings": file_count,
            "bytes": size,
        });
        append_audit(
            &conn,
            id,
            "bundle_export",
            &user.username,
            &detail.to_string(),
        )?;
        log_op(
            &conn,
            &user.username,
            "case_bundle_export",
            Some(&format!("case {id}")),
        );
    }
    // The closure owns the temp file, which is deleted along with the body.
    let stream = ReaderStream::with_capacity(file, 64 * 1024).map(move |chunk| {
        let _ = &tmp;
        chunk
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "application/zip")
        .header(header::CONTENT_LENGTH, size)
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"case-{id}-evidence.zip\""),
        )
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from_stream(stream))
        .map_err(|e| ApiError::Internal(e.into()))
}

// ---- redaction ----

/// Region to hide, normalized to 0..1 of the frame.
#[derive(Debug, Clone, Deserialize)]
struct RedactBox {
    x: f64,
    y: f64,
    w: f64,
    h: f64,
}

#[derive(Debug, Deserialize)]
struct RedactReq {
    recording_id: i64,
    boxes: Vec<RedactBox>,
    #[serde(default)]
    watermark: bool,
    password: Option<String>,
}

fn validate_boxes(boxes: &[RedactBox]) -> Result<(), String> {
    if !(1..=MAX_REDACT_BOXES).contains(&boxes.len()) {
        return Err(format!("boxes must hold 1..={MAX_REDACT_BOXES} entries"));
    }
    for (i, b) in boxes.iter().enumerate() {
        // Written so that NaN fails too.
        let inside = |start: f64, len: f64| {
            (0.0..=1.0).contains(&start)
                && (0.005..=1.0).contains(&len)
                && start + len <= 1.0 + 1e-6
        };
        if !inside(b.x, b.w) || !inside(b.y, b.h) {
            return Err(format!(
                "box {i} must lie inside the frame (0..1) and be at least 0.005 wide and high"
            ));
        }
    }
    Ok(())
}

/// Filter chain that blurs every box, then burns in the optional watermark.
///
/// The blur radius is half the box size and applied four times, which leaves
/// an almost flat patch; a light blur could be reversed. Boxes grow to even
/// pixels, because `crop` would otherwise shrink them to the chroma grid.
fn build_redact_filter(boxes: &[RedactBox], watermark_vf: Option<&str>) -> String {
    let mut chain: Vec<String> = boxes
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let start = |dim: &str, v: f64| format!("2*floor({dim}*{v:.6}/2)");
            let len = |dim: &str, v: f64, l: f64| {
                format!("min({dim},2*ceil({dim}*{:.6}/2))-{}", v + l, start(dim, v))
            };
            format!(
                "split[base{i}][src{i}];\
                 [src{i}]crop=w='{}':h='{}':x='{}':y='{}',\
                 boxblur=lr='min(w,h)/2':lp=4:cr='min(cw,ch)/2':cp=4[blur{i}];\
                 [base{i}][blur{i}]overlay=x='{}':y='{}'",
                len("iw", b.x, b.w),
                len("ih", b.y, b.h),
                start("iw", b.x),
                start("ih", b.y),
                start("main_w", b.x),
                start("main_h", b.y),
            )
        })
        .collect();
    chain.extend(watermark_vf.map(String::from));
    chain.join(",")
}

fn build_redact_args(input: &str, vf: &str, out: &str) -> Vec<String> {
    [
        "-hide_banner",
        "-loglevel",
        "error",
        "-y",
        "-i",
        input,
        "-vf",
        vf,
        "-map_metadata",
        "-1",
        "-c:v",
        "libx264",
        "-preset",
        "veryfast",
        "-pix_fmt",
        "yuv420p",
        "-c:a",
        "aac",
        "-movflags",
        "+faststart",
        // Explicit muxer: the output is written under a temporary extension.
        "-f",
        "mp4",
        out,
    ]
    .map(String::from)
    .to_vec()
}

async fn redact(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<RedactReq>,
) -> R<(StatusCode, Json<Value>)> {
    require_cap(&user, user.role.can_manage_cameras(), "recordings")?;
    validate_boxes(&req.boxes).map_err(bad)?;
    let (source, camera_name, protected) = {
        let conn = app.db.lock().unwrap();
        let rec = require_recording(&conn, req.recording_id)?;
        require_footage(&conn, &user, &rec.camera_id, PRIV_ALL)?;
        let name = db::get_camera(&conn, &rec.camera_id)?
            .map_or_else(|| rec.camera_id.clone(), |c| c.name);
        let hash = protection_hash(&conn, rec.id)?;
        let protected: Vec<_> = hash.into_iter().map(|h| (rec.id, h)).collect();
        (rec, name, protected)
    };
    require_unprotected(protected, req.password.as_deref()).await?;
    let input = recording_file(&app, &source.path)
        .filter(|p| p.exists())
        .ok_or_else(|| ApiError::NotFound("recording file not found".into()))?;
    let out_dir = app.cfg.camera_dir(&source.camera_id);
    tokio::fs::create_dir_all(&out_dir).await?;
    let token = uuid::Uuid::new_v4().simple().to_string();
    // Not *.mp4 until finished, or the scanner would index it half-written.
    let part = TempFile(out_dir.join(format!("redacted-{token}.part")));
    let watermark = req
        .watermark
        .then(|| watermark_burn_filter(&camera_name, ""));
    let args = build_redact_args(
        &input.to_string_lossy(),
        &build_redact_filter(&req.boxes, watermark.as_deref()),
        &part.0.to_string_lossy(),
    );
    let _permit = app
        .media_job_sem
        .acquire()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    run_ffmpeg(&app, &args, REDACT_TIMEOUT, "redaction").await?;
    let size = tokio::fs::metadata(&part.0).await?.len();
    // ffmpeg exits 0 with a header-only file when the input holds no frames.
    if size < 1024 {
        return Err(ApiError::BadGateway("redaction produced no video".into()));
    }
    let hash_path = part.0.clone();
    let checksum = blocking(move || sha256_file(&hash_path)).await?;

    // Rename and insert under one lock: the scanner needs the same lock and
    // would otherwise index the file as a main-stream segment first.
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let name = format!("redacted-{stamp}-{}.mp4", &token[..8]);
    let rel = format!("recordings/{}/{name}", source.camera_id);
    let out = out_dir.join(&name);
    let conn = app.db.lock().unwrap();
    std::fs::rename(&part.0, &out)?;
    let stored = (|| -> anyhow::Result<i64> {
        let tx = conn.unchecked_transaction()?;
        let new = db::insert_recording_full(
            &tx,
            &source.camera_id,
            &rel,
            size,
            &source.started_at,
            "redacted",
            Some(&checksum),
        )?;
        anyhow::ensure!(new, "{rel} is already indexed");
        let id = tx.last_insert_rowid();
        // It keeps the source start time, so retention could delete it at once.
        db::set_recording_locked(&tx, id, true)?;
        log_op(
            &tx,
            &user.username,
            "recording_redact",
            Some(&format!(
                "recording {} -> {id} ({} box(es))",
                source.id,
                req.boxes.len()
            )),
        );
        tx.commit()?;
        Ok(id)
    })();
    let id = match stored {
        Ok(id) => id,
        Err(e) => {
            let _ = std::fs::remove_file(&out);
            return Err(e.into());
        }
    };
    let mut body = serde_json::to_value(require_recording(&conn, id)?)?;
    body["source_id"] = json!(source.id);
    body["media_url"] = json!(crate::totp::media_url_for(
        &app.media_secret,
        &rel,
        Utc::now().timestamp(),
        3600
    ));
    Ok((StatusCode::CREATED, Json(body)))
}

// ---- bookmark search ----

#[derive(Debug, Deserialize)]
struct BookmarkQuery {
    q: Option<String>,
    camera_id: Option<String>,
    from: Option<String>,
    to: Option<String>,
    limit: Option<i64>,
}

/// `LIKE` pattern that finds `needle` literally, with `\` as escape character.
fn like_pattern(needle: &str) -> String {
    let escaped = needle
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

/// `from` and `to` refer to the footage time of the bookmark.
async fn bookmark_search(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<BookmarkQuery>,
) -> R<Json<Value>> {
    let from = time_bound("from", q.from.as_deref())?;
    let to = time_bound("to", q.to.as_deref())?;
    let conn = app.db.lock().unwrap();
    let cameras = visible_cameras(&conn, &user, q.camera_id.as_deref(), PRIV_PLAYBACK)?;
    let mut stmt = conn.prepare(
        "SELECT id, recording_id, camera_id, at_seconds, label, created_by, created_at, at FROM (
            SELECT b.*, COALESCE(strftime('%Y-%m-%dT%H:%M:%SZ', r.started_at,
                '+' || b.at_seconds || ' seconds'), r.started_at) AS at
            FROM bookmarks b JOIN recordings r ON r.id = b.recording_id
            WHERE r.camera_id IN (SELECT value FROM json_each(?1))
              AND (?2 IS NULL OR b.label LIKE ?2 ESCAPE '\\')
         )
         WHERE (?3 IS NULL OR at >= ?3) AND (?4 IS NULL OR at < ?4)
         ORDER BY at DESC, id DESC LIMIT ?5",
    )?;
    let items = stmt
        .query_map(
            params![
                camera_ids_json(&cameras),
                given(q.q.as_deref()).map(like_pattern),
                from,
                to,
                q.limit.unwrap_or(100).clamp(1, 500)
            ],
            |r| {
                let camera_id: String = r.get(2)?;
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "recording_id": r.get::<_, i64>(1)?,
                    "camera_name": cameras.get(&camera_id),
                    "camera_id": camera_id,
                    "at_seconds": r.get::<_, f64>(3)?,
                    "label": r.get::<_, String>(4)?,
                    "created_by": r.get::<_, String>(5)?,
                    "created_at": r.get::<_, String>(6)?,
                    "at": r.get::<_, String>(7)?,
                }))
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({ "items": items })))
}

// ---- activity density ----

/// Counts as `matrix[day_of_week][hour]`, Sunday first, UTC.
type Density = [[i64; 24]; 7];

#[derive(Debug, Deserialize)]
struct DensityQuery {
    camera_id: Option<String>,
    days: Option<i64>,
}

/// `sql` selects timestamps `t` of the cameras in `?1` since `?2`.
fn density(conn: &Connection, sql: &str, cameras: &str, since: &str) -> anyhow::Result<Density> {
    let mut stmt = conn.prepare(&format!(
        "SELECT CAST(strftime('%w', t) AS INTEGER), CAST(strftime('%H', t) AS INTEGER), COUNT(*)
         FROM ({sql}) WHERE strftime('%w', t) IS NOT NULL GROUP BY 1, 2"
    ))?;
    let mut matrix: Density = [[0; 24]; 7];
    let mut rows = stmt.query(params![cameras, since])?;
    while let Some(r) = rows.next()? {
        // strftime yields 0..=6 and 0..=23.
        let (day, hour): (u8, u8) = (r.get(0)?, r.get(1)?);
        matrix[usize::from(day)][usize::from(hour)] = r.get(2)?;
    }
    Ok(matrix)
}

async fn recording_density(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<DensityQuery>,
) -> R<Json<Value>> {
    let days = q.days.unwrap_or(30);
    if !(1..=366).contains(&days) {
        return Err(bad("days must be 1..=366"));
    }
    let since = iso(Utc::now() - chrono::Duration::days(days));
    let conn = app.db.lock().unwrap();
    let cameras = visible_cameras(&conn, &user, q.camera_id.as_deref(), PRIV_PLAYBACK)?;
    let ids = camera_ids_json(&cameras);
    let recordings = density(
        &conn,
        "SELECT started_at AS t FROM recordings
         WHERE camera_id IN (SELECT value FROM json_each(?1)) AND started_at >= ?2
           AND stream = 'main' AND path NOT LIKE '%/merged-%' AND path NOT LIKE '%/conv-%'",
        &ids,
        &since,
    )?;
    let events = density(
        &conn,
        "SELECT created_at AS t FROM events
         WHERE camera_id IN (SELECT value FROM json_each(?1)) AND created_at >= ?2",
        &ids,
        &since,
    )?;
    Ok(Json(json!({
        "days": days,
        "from": since,
        "timezone": "UTC",
        "week_start": "sunday",
        "recordings": recordings,
        "events": events,
    })))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/recordings/{id}/hold", get(recording_hold))
        .route("/api/events/{id}/frame", get(event_frame))
        .route("/api/review/queue", get(review_queue))
        .route("/api/review/summary", get(review_summary))
        .route("/api/review/mark", post(review_mark))
        .route("/api/cases/{id}/bundle", get(case_bundle))
        .route("/api/recordings/redact", post(redact))
        .route("/api/bookmarks/search", get(bookmark_search))
        .route("/api/recordings/density", get(recording_density))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{Role, hash_password};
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

    fn test_app() -> TestApp {
        let dir = std::env::temp_dir().join(format!("rcam-forensics-{}", uuid::Uuid::new_v4()));
        let mut cfg: crate::config::Config =
            toml::from_str("admin_password = \"test-bootstrap-password\"").unwrap();
        cfg.data_dir = dir.clone();
        let (app, _rx) = AppState::new(cfg).unwrap();
        {
            let conn = app.db.lock().unwrap();
            init_schema(&conn).unwrap();
            for cam in ["cam1", "cam2"] {
                db::insert_camera(&conn, cam, cam, "rtsp://x", true).unwrap();
            }
        }
        TestApp { app, dir }
    }

    fn admin() -> AuthUser {
        AuthUser {
            id: 1,
            username: "admin".into(),
            role: Role::Admin,
        }
    }

    /// Manager with `privilege` on cam1 and nothing on cam2.
    fn manager(t: &TestApp, privilege: u8) -> AuthUser {
        let conn = t.app.db.lock().unwrap();
        let id = db::insert_user(&conn, "mgr", "h", "manager", true).unwrap();
        let perm = db::Permission {
            camera_id: "cam1".into(),
            privilege,
        };
        db::set_permissions(&conn, id, &[perm]).unwrap();
        AuthUser {
            id,
            username: "mgr".into(),
            role: Role::Manager,
        }
    }

    async fn send_raw(
        t: &TestApp,
        user: &AuthUser,
        method: &str,
        uri: &str,
        body: Value,
    ) -> (StatusCode, Vec<u8>) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let router: Router = router()
            .with_state(t.app.clone())
            .layer(Extension(user.clone()));
        let res = router.oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, bytes.to_vec())
    }

    async fn send(
        t: &TestApp,
        user: &AuthUser,
        method: &str,
        uri: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let (status, bytes) = send_raw(t, user, method, uri, body).await;
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// Insert a recording row and its file.
    fn add_recording(t: &TestApp, cam: &str, stamp: &str, at: &str, data: &[u8]) -> i64 {
        let rel = format!("recordings/{cam}/{stamp}.mp4");
        let path = t.dir.join(&rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, data).unwrap();
        let conn = t.app.db.lock().unwrap();
        db::insert_recording_full(&conn, cam, &rel, data.len() as u64, at, "main", None).unwrap();
        conn.last_insert_rowid()
    }

    fn add_event(conn: &Connection, cam: &str, kind: &str, at: &str) -> i64 {
        conn.execute(
            "INSERT INTO events (camera_id, kind, detail, created_at) VALUES (?1, ?2, NULL, ?3)",
            params![cam, kind, at],
        )
        .unwrap();
        conn.last_insert_rowid()
    }

    fn add_case(conn: &Connection, title: &str) -> i64 {
        conn.execute(
            "INSERT INTO cases (title, created_by, created_at, updated_at)
             VALUES (?1, 'admin', ?2, ?2)",
            params![title, db::now()],
        )
        .unwrap();
        conn.last_insert_rowid()
    }

    fn attach(conn: &Connection, case_id: i64, recording_id: i64, sha256: &str) {
        conn.execute(
            "INSERT INTO case_items (case_id, item_type, recording_id, sha256, added_by, created_at)
             VALUES (?1, 'recording', ?2, ?3, 'admin', ?4)",
            params![case_id, recording_id, sha256, db::now()],
        )
        .unwrap();
    }

    fn u16_at(b: &[u8], i: usize) -> usize {
        u16::from_le_bytes(b[i..i + 2].try_into().unwrap()).into()
    }

    fn u32_at(b: &[u8], i: usize) -> usize {
        u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as usize
    }

    /// Independent reader: walks the central directory, checks both headers
    /// and the CRC, and returns `(name, data)`.
    fn read_zip(zip: &[u8]) -> Vec<(String, Vec<u8>)> {
        let eocd = zip.len() - 22;
        assert_eq!(&zip[eocd..eocd + 4], b"PK\x05\x06");
        let count = u16_at(zip, eocd + 10);
        assert_eq!(u16_at(zip, eocd + 8), count);
        let mut p = u32_at(zip, eocd + 16);
        assert_eq!(p + u32_at(zip, eocd + 12), eocd);
        let mut out = Vec::new();
        for _ in 0..count {
            assert_eq!(&zip[p..p + 4], b"PK\x01\x02");
            assert_eq!(u16_at(zip, p + 10), 0, "method must be STORE");
            let (crc, size) = (u32_at(zip, p + 16), u32_at(zip, p + 24));
            assert_eq!(u32_at(zip, p + 20), size);
            let name_len = u16_at(zip, p + 28);
            let name = &zip[p + 46..p + 46 + name_len];
            let local = u32_at(zip, p + 42);
            assert_eq!(&zip[local..local + 4], b"PK\x03\x04");
            assert_eq!(zip[local + 4..local + 30], zip[p + 6..p + 32]);
            assert_eq!(&zip[local + 30..local + 30 + name_len], name);
            let start = local + 30 + name_len;
            let data = zip[start..start + size].to_vec();
            assert_eq!(crc32(0, &data) as usize, crc);
            out.push((String::from_utf8(name.to_vec()).unwrap(), data));
            p += 46 + name_len;
        }
        assert_eq!(p, eocd);
        out
    }

    #[test]
    fn schema_is_idempotent_and_keeps_review_start() {
        let conn = db::open(FsPath::new(":memory:")).unwrap();
        conn.execute(
            "DELETE FROM settings WHERE key = ?1",
            params![REVIEW_START_KEY],
        )
        .unwrap();
        let old = add_event(&conn, "cam1", "motion", "2026-01-01T00:00:00Z");
        init_schema(&conn).unwrap();
        assert_eq!(review_start(&conn).unwrap(), old);
        add_event(&conn, "cam1", "motion", "2026-01-02T00:00:00Z");
        init_schema(&conn).unwrap();
        assert_eq!(review_start(&conn).unwrap(), old);
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE name IN ('event_reviews', 'idx_events_cam_time', 'idx_case_items_rec_id')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 3);
    }

    #[test]
    fn hold_lists_each_case_once() {
        let conn = db::open(FsPath::new(":memory:")).unwrap();
        init_schema(&conn).unwrap();
        assert!(is_recording_held(&conn, 7).unwrap().is_empty());
        let (a, b) = (add_case(&conn, "Theft"), add_case(&conn, "Damage"));
        attach(&conn, a, 7, "");
        attach(&conn, a, 7, "");
        attach(&conn, b, 7, "");
        attach(&conn, b, 8, "");
        assert_eq!(
            is_recording_held(&conn, 7).unwrap(),
            [(a, "Theft".to_string()), (b, "Damage".to_string())]
        );
    }

    #[test]
    fn crc32_known_vectors() {
        assert_eq!(crc32(0, b""), 0);
        assert_eq!(crc32(0, b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(crc32(0, b"1234"), b"56789"), 0xCBF4_3926);
    }

    #[test]
    fn entry_names_are_sanitized() {
        for (raw, want) in [
            ("media/a b.mp4", "media/a b.mp4"),
            ("../../etc/passwd", "etc/passwd"),
            ("/abs//x", "abs/x"),
            ("C:\\win\\..\\x", "C_/win/x"),
            ("caf\u{e9}\0\n.txt", "caf___.txt"),
            (" .. /.", ""),
        ] {
            assert_eq!(sanitize_entry_name(raw), want, "{raw:?}");
        }
    }

    #[test]
    fn store_zip_structure() {
        let entries = [
            ("a.txt".to_string(), b"123456789".to_vec()),
            ("../dir/empty".to_string(), Vec::new()),
            ("dir/b.bin".to_string(), vec![7u8; 600 * 1024]),
        ];
        let zip = build_store_zip(&entries).unwrap();
        assert_eq!(&zip[..4], b"PK\x03\x04");
        assert_eq!(u32_at(&zip, 14), 0xCBF4_3926);
        assert_eq!(u32_at(&zip, 18), 9);
        let read = read_zip(&zip);
        assert_eq!(
            read.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            ["a.txt", "dir/empty", "dir/b.bin"]
        );
        for ((_, got), (_, want)) in read.iter().zip(&entries) {
            assert_eq!(got, want);
        }

        assert!(read_zip(&build_store_zip(&[]).unwrap()).is_empty());
        let named = |n: &str| (n.to_string(), Vec::new());
        assert!(build_store_zip(&[named("a"), named("/a")]).is_err());
        assert!(build_store_zip(&[named("..")]).is_err());
    }

    #[test]
    fn review_statuses() {
        for s in ["unreviewed", "reviewed", "flagged", "false_alarm"] {
            assert!(valid_review_status(s));
        }
        for s in ["", "all", "Reviewed", "done"] {
            assert!(!valid_review_status(s));
        }
    }

    fn rbox(x: f64, y: f64, w: f64, h: f64) -> RedactBox {
        RedactBox { x, y, w, h }
    }

    #[test]
    fn redact_box_validation() {
        assert!(validate_boxes(&[rbox(0.0, 0.0, 1.0, 1.0)]).is_ok());
        // 0.7 + 0.3 and similar sums may exceed 1.0 by a rounding error.
        assert!(validate_boxes(&[rbox(0.7, 0.9, 0.3, 0.1)]).is_ok());
        assert!(validate_boxes(&[]).is_err());
        assert!(validate_boxes(&vec![rbox(0.1, 0.1, 0.1, 0.1); 21]).is_err());
        for b in [
            rbox(-0.1, 0.0, 0.5, 0.5),
            rbox(0.6, 0.0, 0.5, 0.5),
            rbox(0.0, 0.6, 0.5, 0.5),
            rbox(0.0, 0.0, 0.0, 0.5),
            rbox(0.0, 0.0, 0.5, -0.5),
            rbox(f64::NAN, 0.0, 0.5, 0.5),
            rbox(0.0, 0.0, f64::INFINITY, 0.5),
        ] {
            assert!(validate_boxes(std::slice::from_ref(&b)).is_err(), "{b:?}");
        }
    }

    #[test]
    fn redact_filter_chain() {
        let boxes = [rbox(0.1, 0.2, 0.3, 0.4), rbox(0.5, 0.5, 0.1, 0.1)];
        let vf = build_redact_filter(&boxes, Some("drawtext=text='x'"));
        assert!(vf.starts_with("split[base0][src0];[src0]crop=w='min(iw,2*ceil(iw*0.400000/2))"));
        assert!(vf.contains("x='2*floor(iw*0.100000/2)':y='2*floor(ih*0.200000/2)',boxblur="));
        assert!(vf.contains("overlay=x='2*floor(main_w*0.100000/2)':y='2*floor(main_h*0.200000/2)',split[base1][src1];"));
        assert!(vf.ends_with(",drawtext=text='x'"));
        assert!(!build_redact_filter(&boxes[..1], None).contains("drawtext"));
        let args = build_redact_args("in.mp4", &vf, "out.part");
        assert!(args.contains(&vf));
        assert_eq!(args.last().unwrap(), "out.part");
    }

    #[test]
    fn like_pattern_is_literal() {
        assert_eq!(like_pattern("50%_\\"), "%50\\%\\_\\\\%");
    }

    #[test]
    fn segment_lookup() {
        let conn = db::open(FsPath::new(":memory:")).unwrap();
        for (name, at, stream) in [
            ("a", "2026-01-01T00:00:00Z", "main"),
            ("b", "2026-01-01T00:05:00Z", "main"),
            ("sub_b", "2026-01-01T00:06:00Z", "sub"),
            ("merged-1", "2026-01-01T00:06:00Z", "main"),
        ] {
            let path = format!("recordings/cam1/{name}.mp4");
            db::insert_recording_full(&conn, "cam1", &path, 1, at, stream, None).unwrap();
        }
        let find = |at: &str| segment_at(&conn, "cam1", 300, parse_iso(at).unwrap()).unwrap();
        let hit = |name: &str, off| Some((format!("recordings/cam1/{name}.mp4"), off));
        assert_eq!(find("2026-01-01T00:04:59Z"), hit("a", 299));
        assert_eq!(find("2026-01-01T00:07:00Z"), hit("b", 120));
        assert_eq!(find("2026-01-01T00:10:00Z"), None);
        assert_eq!(find("2025-12-31T23:59:59Z"), None);
    }

    #[test]
    fn density_matrix_bounds() {
        let conn = db::open(FsPath::new(":memory:")).unwrap();
        // 2026-01-03 is a Saturday, 2026-01-04 a Sunday.
        for at in [
            "2026-01-03T23:59:59Z",
            "2026-01-04T00:00:00Z",
            "2026-01-04T00:30:00Z",
            "2027-junk",
        ] {
            add_event(&conn, "cam1", "motion", at);
        }
        add_event(&conn, "cam2", "motion", "2026-01-04T00:00:00Z");
        let m = density(
            &conn,
            "SELECT created_at AS t FROM events
             WHERE camera_id IN (SELECT value FROM json_each(?1)) AND created_at >= ?2",
            "[\"cam1\"]",
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        assert_eq!(m[6][23], 1);
        assert_eq!(m[0][0], 2);
        assert_eq!(m.iter().flatten().sum::<i64>(), 3);
    }

    #[tokio::test]
    async fn hold_hides_inaccessible_cases() {
        let t = test_app();
        let mgr = manager(&t, PRIV_PLAYBACK);
        let r1 = add_recording(&t, "cam1", "20260101-000000", "2026-01-01T00:00:00Z", b"a");
        let r2 = add_recording(&t, "cam2", "20260101-000000", "2026-01-01T00:00:00Z", b"b");
        let open = {
            let conn = t.app.db.lock().unwrap();
            let (open, secret) = (add_case(&conn, "Open"), add_case(&conn, "Secret"));
            attach(&conn, open, r1, "");
            attach(&conn, secret, r1, "");
            attach(&conn, secret, r2, "");
            open
        };
        let uri = format!("/api/recordings/{r1}/hold");
        let (s, v) = send(&t, &mgr, "GET", &uri, Value::Null).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            v,
            json!({ "held": true, "cases": [{ "id": open, "title": "Open" }], "hidden_case_count": 1 })
        );
        let (_, v) = send(&t, &admin(), "GET", &uri, Value::Null).await;
        assert_eq!(v["cases"].as_array().unwrap().len(), 2);
        let (s, _) = send(
            &t,
            &mgr,
            "GET",
            &format!("/api/recordings/{r2}/hold"),
            Value::Null,
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn review_flow() {
        let t = test_app();
        let mgr = manager(&t, PRIV_LIVE);
        let (e, other) = {
            let conn = t.app.db.lock().unwrap();
            add_event(&conn, "cam1", "motion", "2026-01-01T00:00:00Z");
            conn.execute(
                "UPDATE settings SET value = '1' WHERE key = ?1",
                params![REVIEW_START_KEY],
            )
            .unwrap();
            let e: Vec<i64> = [
                ("motion", "2026-01-02T00:00:00Z"),
                ("person", "2026-01-03T00:00:00Z"),
                ("motion", "2026-01-04T00:00:00Z"),
            ]
            .iter()
            .map(|(k, at)| add_event(&conn, "cam1", k, at))
            .collect();
            add_event(&conn, "cam1", "recorder_start", "2026-01-04T00:00:00Z");
            (
                e,
                add_event(&conn, "cam2", "motion", "2026-01-05T00:00:00Z"),
            )
        };
        let queue = async |q: &str| {
            let (s, v) = send(
                &t,
                &mgr,
                "GET",
                &format!("/api/review/queue?{q}"),
                Value::Null,
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{q}: {v}");
            v
        };
        let ids = |v: &Value| -> Vec<i64> {
            v["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["id"].as_i64().unwrap())
                .collect()
        };
        // Old, foreign and recorder events stay out.
        assert_eq!(ids(&queue("").await), [e[2], e[1], e[0]]);
        assert_eq!(ids(&queue("kind=person").await), [e[1]]);
        assert_eq!(
            ids(&queue("from=2026-01-03T00:00:00Z&to=2026-01-04T00:00:00Z").await),
            [e[1]]
        );
        let page = queue("limit=2").await;
        assert_eq!(page["newest_id"], e[2]);
        assert_eq!(page["next_before_id"], e[1]);
        let page = queue(&format!("limit=2&before_id={}", e[1])).await;
        assert_eq!(ids(&page), [e[0]]);
        assert_eq!(page["next_before_id"], Value::Null);

        let mark = async |body: Value| send(&t, &mgr, "POST", "/api/review/mark", body).await;
        let (s, v) = mark(json!({ "ids": [e[1], e[1]], "status": "flagged", "note": "x" })).await;
        assert_eq!((s, &v["updated"]), (StatusCode::OK, &json!(1)));
        let flagged = queue("status=flagged").await;
        assert_eq!(flagged["items"][0]["note"], "x");
        assert_eq!(flagged["items"][0]["reviewed_by"], "mgr");

        // Bulk marking stops at up_to_id and keeps the flag.
        let (s, v) = mark(json!({ "filter": {}, "up_to_id": e[1], "status": "reviewed" })).await;
        assert_eq!((s, &v["updated"]), (StatusCode::OK, &json!(1)));
        assert_eq!(ids(&queue("status=reviewed").await), [e[0]]);
        assert_eq!(ids(&queue("status=flagged").await), [e[1]]);
        assert_eq!(ids(&queue("status=all").await), [e[2], e[1], e[0]]);
        let (s, v) = send(&t, &mgr, "GET", "/api/review/summary", Value::Null).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            v,
            json!({ "unreviewed": 1, "flagged": 1, "by_camera": [
                { "camera_id": "cam1", "camera_name": "cam1", "unreviewed": 1, "flagged": 1 }
            ]})
        );
        let (_, v) = mark(json!({ "ids": [e[0]], "status": "unreviewed" })).await;
        assert_eq!(v["updated"], 1);
        assert_eq!(ids(&queue("").await), [e[2], e[0]]);

        for (body, want) in [
            (
                json!({ "ids": [e[2], other], "status": "reviewed" }),
                StatusCode::FORBIDDEN,
            ),
            (
                json!({ "filter": { "camera_id": "cam2" }, "up_to_id": 99, "status": "reviewed" }),
                StatusCode::FORBIDDEN,
            ),
            (
                json!({ "ids": [999], "status": "reviewed" }),
                StatusCode::NOT_FOUND,
            ),
            (
                json!({ "ids": [], "status": "reviewed" }),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({ "ids": [e[2]], "status": "all" }),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({ "filter": {}, "status": "reviewed" }),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({ "filter": {}, "up_to_id": 99, "status": "unreviewed" }),
                StatusCode::BAD_REQUEST,
            ),
            (json!({ "status": "reviewed" }), StatusCode::BAD_REQUEST),
        ] {
            assert_eq!(mark(body.clone()).await.0, want, "{body}");
        }
        // The rejected request changed nothing.
        assert_eq!(ids(&queue("").await), [e[2], e[0]]);

        let viewer = AuthUser {
            role: Role::Spectator,
            ..mgr.clone()
        };
        let body = json!({ "ids": [e[2]], "status": "reviewed" });
        let (s, _) = send(&t, &viewer, "POST", "/api/review/mark", body).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        for q in ["status=bogus", "kind=bogus", "from=yesterday"] {
            let uri = format!("/api/review/queue?{q}");
            let (s, _) = send(&t, &mgr, "GET", &uri, Value::Null).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{q}");
        }
    }

    #[tokio::test]
    async fn bundle_contains_verified_footage() {
        let t = test_app();
        let mgr = manager(&t, PRIV_PLAYBACK);
        let at = "2026-01-01T00:00:00Z";
        let good = add_recording(&t, "cam1", "good", at, b"good video");
        let edited = add_recording(&t, "cam1", "edited", at, b"edited video");
        let gone = add_recording(&t, "cam1", "gone", at, b"gone");
        std::fs::remove_file(t.dir.join("recordings/cam1/gone.mp4")).unwrap();
        let case_id = {
            let conn = t.app.db.lock().unwrap();
            let id = add_case(&conn, "Theft");
            append_audit(&conn, id, "create", "admin", "Theft").unwrap();
            attach(&conn, id, good, &hex::encode(Sha256::digest(b"good video")));
            attach(&conn, id, edited, &hex::encode(Sha256::digest(b"original")));
            attach(&conn, id, gone, "");
            id
        };
        let uri = format!("/api/cases/{case_id}/bundle");
        let (s, zip) = send_raw(&t, &mgr, "GET", &uri, Value::Null).await;
        assert_eq!(s, StatusCode::OK);
        let files: BTreeMap<String, Vec<u8>> = read_zip(&zip).into_iter().collect();
        assert_eq!(files.len(), 5);
        assert_eq!(files[&format!("media/{good}-cam1-good.mp4")], b"good video");

        let mut manifest: Value = serde_json::from_slice(&files["manifest.json"]).unwrap();
        let integrity: Vec<&str> = manifest["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["integrity"].as_str().unwrap())
            .collect();
        assert_eq!(integrity, ["ok", "mismatch", "missing"]);
        assert_eq!(manifest["chain_valid"], true);
        let manifest_sha = manifest
            .as_object_mut()
            .unwrap()
            .remove("manifest_sha256")
            .unwrap();
        assert_eq!(
            manifest_sha,
            hex::encode(Sha256::digest(manifest.to_string().as_bytes()))
        );
        let readme = String::from_utf8(files["README.txt"].clone()).unwrap();
        assert!(readme.contains(&format!("recording {edited}: mismatch")));

        let sums = String::from_utf8(files["SHA256SUMS.txt"].clone()).unwrap();
        assert_eq!(sums.lines().count(), 4);
        for line in sums.lines() {
            let (sha, name) = line.split_once("  ").unwrap();
            assert_eq!(sha, hex::encode(Sha256::digest(&files[name])), "{name}");
        }

        {
            let conn = t.app.db.lock().unwrap();
            let audit = list_audit(&conn, case_id).unwrap();
            assert!(verify_audit_chain(&audit));
            assert_eq!(audit.last().unwrap().action, "bundle_export");
            assert!(
                audit
                    .last()
                    .unwrap()
                    .detail
                    .contains(manifest_sha.as_str().unwrap())
            );
            conn.execute(
                "INSERT INTO recording_protection (recording_id, password_hash, updated_by, updated_at)
                 VALUES (?1, ?2, 'admin', ?3)",
                params![good, hash_password("secret").unwrap(), db::now()],
            )
            .unwrap();
        }
        // The temporary archive is deleted with the response.
        assert_eq!(std::fs::read_dir(t.dir.join("tmp")).unwrap().count(), 0);

        for (query, want) in [
            ("", StatusCode::FORBIDDEN),
            ("?password=wrong", StatusCode::FORBIDDEN),
            ("?password=secret", StatusCode::OK),
        ] {
            let (s, _) = send_raw(&t, &mgr, "GET", &format!("{uri}{query}"), Value::Null).await;
            assert_eq!(s, want, "{query}");
        }
        // One item of a foreign camera closes the whole case.
        let foreign = add_recording(&t, "cam2", "x", at, b"x");
        attach(&t.app.db.lock().unwrap(), case_id, foreign, "");
        let uri = format!("{uri}?password=secret");
        let (s, _) = send_raw(&t, &mgr, "GET", &uri, Value::Null).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = send_raw(&t, &admin(), "GET", "/api/cases/999/bundle", Value::Null).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn redact_checks_rights_and_password() {
        let t = test_app();
        let rec = add_recording(&t, "cam1", "a", "2026-01-01T00:00:00Z", b"x");
        let body = |boxes: Value, password: &str| json!({ "recording_id": rec, "boxes": boxes, "password": password });
        let one = json!([{ "x": 0.1, "y": 0.1, "w": 0.2, "h": 0.2 }]);
        let uri = "/api/recordings/redact";
        let playback_only = manager(&t, PRIV_PLAYBACK);
        let (s, _) = send(&t, &playback_only, "POST", uri, body(one.clone(), "")).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = send(&t, &admin(), "POST", uri, body(json!([]), "")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        t.app
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO recording_protection (recording_id, password_hash, updated_by, updated_at)
                 VALUES (?1, ?2, 'admin', '')",
                params![rec, hash_password("secret").unwrap()],
            )
            .unwrap();
        for pw in ["", "wrong"] {
            let (s, _) = send(&t, &admin(), "POST", uri, body(one.clone(), pw)).await;
            assert_eq!(s, StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn bookmark_search_and_density() {
        let t = test_app();
        let mgr = manager(&t, PRIV_PLAYBACK);
        let now = Utc::now() - chrono::Duration::hours(1);
        let r1 = add_recording(&t, "cam1", "a", &iso(now), b"a");
        let r2 = add_recording(&t, "cam2", "b", &iso(now), b"b");
        {
            let conn = t.app.db.lock().unwrap();
            db::insert_bookmark(&conn, r1, "cam1", 10.5, "100% sure", "admin").unwrap();
            db::insert_bookmark(&conn, r1, "cam1", 20.0, "1000 cars", "admin").unwrap();
            db::insert_bookmark(&conn, r2, "cam2", 5.0, "100% hidden", "admin").unwrap();
            add_event(&conn, "cam1", "motion", &iso(now));
        }
        let search = async |q: String| {
            let uri = format!("/api/bookmarks/search?{q}");
            let (s, v) = send(&t, &mgr, "GET", &uri, Value::Null).await;
            assert_eq!(s, StatusCode::OK);
            v["items"].as_array().unwrap().clone()
        };
        let hits = search("q=100%25".into()).await;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["label"], "100% sure");
        let at = parse_iso(hits[0]["at"].as_str().unwrap()).unwrap();
        assert!((10..=11).contains(&(at.timestamp() - now.timestamp())));
        assert_eq!(search(String::new()).await.len(), 2);
        assert_eq!(search("limit=1".into()).await[0]["label"], "1000 cars");
        let from = iso(now + chrono::Duration::seconds(15));
        assert_eq!(search(format!("from={from}")).await.len(), 1);

        let uri = "/api/recordings/density?camera_id=cam1&days=7";
        let (s, v) = send(&t, &mgr, "GET", uri, Value::Null).await;
        assert_eq!(s, StatusCode::OK);
        for key in ["recordings", "events"] {
            let m: Vec<Vec<i64>> = serde_json::from_value(v[key].clone()).unwrap();
            assert_eq!(m.len(), 7);
            assert!(m.iter().all(|d| d.len() == 24));
            assert_eq!(m.iter().flatten().sum::<i64>(), 1, "{key}");
        }
        for (uri, want) in [
            ("/api/recordings/density?days=0", StatusCode::BAD_REQUEST),
            ("/api/recordings/density?days=367", StatusCode::BAD_REQUEST),
            (
                "/api/recordings/density?camera_id=cam2",
                StatusCode::FORBIDDEN,
            ),
            (
                "/api/bookmarks/search?camera_id=cam2",
                StatusCode::FORBIDDEN,
            ),
        ] {
            assert_eq!(send(&t, &mgr, "GET", uri, Value::Null).await.0, want);
        }
    }

    #[tokio::test]
    async fn frame_errors_without_footage() {
        let t = test_app();
        let (old, fresh) = {
            let conn = t.app.db.lock().unwrap();
            (
                add_event(&conn, "cam1", "motion", "2026-01-01T00:00:00Z"),
                add_event(&conn, "cam1", "motion", &db::now()),
            )
        };
        let stale = frame_path(&t.dir, old, 320);
        std::fs::create_dir_all(stale.parent().unwrap()).unwrap();
        std::fs::write(&stale, b"jpg").unwrap();
        let frame = async |id: i64, q: &str| {
            let uri = format!("/api/events/{id}/frame{q}");
            send(&t, &admin(), "GET", &uri, Value::Null).await
        };
        assert_eq!(frame(old, "?w=100").await.0, StatusCode::BAD_REQUEST);
        assert!(stale.exists());
        let (s, v) = frame(old, "?w=320").await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert_eq!(v["error"], "no footage for this event");
        assert!(!stale.exists(), "frames must not outlive the footage");
        let (s, v) = frame(fresh, "").await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert_eq!(v["error"], "footage not indexed yet");
        assert_eq!(frame(999, "").await.0, StatusCode::NOT_FOUND);
    }

    /// Run with `cargo test -- --ignored` where ffmpeg is installed.
    #[tokio::test]
    #[ignore = "needs ffmpeg"]
    async fn ffmpeg_frame_and_redaction() {
        let t = test_app();
        let ffmpeg = async |args: &[&str]| {
            let out = tokio::process::Command::new("ffmpeg")
                .args(["-v", "error", "-y"])
                .args(args)
                .output()
                .await
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            out.stdout
        };
        let rec = add_recording(&t, "cam1", "clip", "2026-01-01T00:00:00Z", b"");
        let clip = t.dir.join("recordings/cam1/clip.mp4");
        let src = "testsrc2=size=322x240:rate=10:duration=5";
        let clip_path = clip.to_str().unwrap();
        ffmpeg(&["-f", "lavfi", "-i", src, "-pix_fmt", "yuv420p", clip_path]).await;
        let (inside, past_end) = {
            let conn = t.app.db.lock().unwrap();
            (
                add_event(&conn, "cam1", "motion", "2026-01-01T00:00:02Z"),
                add_event(&conn, "cam1", "motion", "2026-01-01T00:01:00Z"),
            )
        };
        let uri = format!("/api/events/{inside}/frame?w=320");
        let (s, jpg) = send_raw(&t, &admin(), "GET", &uri, Value::Null).await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&jpg));
        assert_eq!(&jpg[..2], [0xFF, 0xD8]);
        assert!(frame_path(&t.dir, inside, 320).exists());
        let uri = format!("/api/events/{past_end}/frame");
        let (s, _) = send(&t, &admin(), "GET", &uri, Value::Null).await;
        assert_eq!(s, StatusCode::NOT_FOUND);

        let body = json!({
            "recording_id": rec,
            "watermark": true,
            "boxes": [
                { "x": 0.101, "y": 0.103, "w": 0.3, "h": 0.4 },
                { "x": 0.6, "y": 0.1, "w": 0.4, "h": 0.3 },
            ],
        });
        let (s, v) = send(&t, &admin(), "POST", "/api/recordings/redact", body).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        assert_eq!(v["locked"], true);
        assert_eq!(v["stream"], "redacted");
        assert_eq!(v["source_id"], rec);
        assert!(v["media_url"].as_str().unwrap().contains("sig="));
        let out = t.dir.join(v["path"].as_str().unwrap());
        assert_eq!(v["checksum"], sha256_file(&out).unwrap());

        let luma = async |path: &FsPath| {
            let p = path.to_str().unwrap();
            ffmpeg(&[
                "-i",
                p,
                "-frames:v",
                "1",
                "-pix_fmt",
                "gray",
                "-f",
                "rawvideo",
                "-",
            ])
            .await
        };
        let (before, after) = (luma(&clip).await, luma(&out).await);
        assert_eq!(before.len(), 322 * 240);
        assert_eq!(after.len(), before.len());
        // Largest step between neighbouring pixels inside a region.
        let detail = |img: &[u8], xs: std::ops::Range<usize>, ys: std::ops::Range<usize>| {
            ys.flat_map(|y| xs.clone().map(move |x| y * 322 + x))
                .map(|i| img[i].abs_diff(img[i + 1]))
                .max()
                .unwrap()
        };
        for (xs, ys) in [(36..126, 28..118), (196..319, 28..92)] {
            assert!(detail(&before, xs.clone(), ys.clone()) > 60);
            assert!(detail(&after, xs, ys) < 12);
        }
        // Outside the boxes the picture is unchanged apart from re-encoding.
        assert!(detail(&after, 10..300, 140..200) > 60);
    }
}
