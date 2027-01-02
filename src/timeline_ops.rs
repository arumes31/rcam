use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use chrono::{DateTime, Months, NaiveDate, SecondsFormat, Utc};
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::{ApiError, AppState, bad, log_op, require_camera_priv, require_cap};
use crate::auth::{self, AuthUser, PRIV_ALL, PRIV_PLAYBACK};
use crate::cam_ops::ffprobe_path_for;
use crate::db::{self, Camera};
use crate::playback_ops::{recording_file, sha256_file, watermark_burn_filter};

type R<T> = std::result::Result<T, ApiError>;

const MAX_TIMELINE_CAMERAS: usize = 8;
const STORYBOARD_COLS: u32 = 8;
const STORYBOARD_ROWS: u32 = 4;
const STORYBOARD_TIMEOUT: Duration = Duration::from_secs(30);
const TRIM_TIMEOUT: Duration = Duration::from_secs(30 * 60);

// ---- pure helpers ----

fn parse_strict_date(s: &str) -> Option<NaiveDate> {
    // chrono alone also accepts signs and unpadded numbers.
    let shaped = s.len() == 10
        && s.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        });
    if !shaped {
        return None;
    }
    NaiveDate::parse_from_str(s, "%Y-%m-%d").ok()
}

fn midnight(d: NaiveDate) -> String {
    format!("{}T00:00:00Z", d.format("%Y-%m-%d"))
}

/// `"YYYY-MM"` -> UTC `(start_iso, end_iso, days_in_month)`, end exclusive.
pub fn parse_month_bounds(month: &str) -> Result<(String, String, u32), String> {
    let err = || "month must be YYYY-MM".to_string();
    let start = parse_strict_date(&format!("{month}-01")).ok_or_else(err)?;
    let end = start.checked_add_months(Months::new(1)).ok_or_else(err)?;
    Ok((
        midnight(start),
        midnight(end),
        (end - start).num_days() as u32,
    ))
}

/// `"YYYY-MM-DD"` -> UTC `(start_iso, end_iso)`, end exclusive.
pub fn parse_day_bounds(date: &str) -> Result<(String, String), String> {
    let err = || "date must be YYYY-MM-DD".to_string();
    let start = parse_strict_date(date).ok_or_else(err)?;
    let end = start.succ_opt().ok_or_else(err)?;
    Ok((midnight(start), midnight(end)))
}

/// ffmpeg arguments that cut `duration_s` seconds out of a concat list.
/// Without a watermark the streams are copied, so the cut starts on the
/// keyframe at or before `start_offset_s`; with one it is re-encoded.
pub fn build_trim_args(
    concat_list: &str,
    start_offset_s: f64,
    duration_s: f64,
    watermark_vf: Option<&str>,
    out_path: &str,
) -> Vec<String> {
    let offset = format!("{start_offset_s:.3}");
    let duration = format!("{duration_s:.3}");
    let mut args = vec![
        "-hide_banner",
        "-loglevel",
        "error",
        "-y",
        "-f",
        "concat",
        "-safe",
        "0",
        "-ss",
        &offset,
        "-i",
        concat_list,
        "-t",
        &duration,
    ];
    match watermark_vf {
        Some(vf) => args.extend([
            "-vf", vf, "-c:v", "libx264", "-preset", "veryfast", "-pix_fmt", "yuv420p", "-c:a",
            "aac",
        ]),
        None => args.extend(["-c", "copy"]),
    }
    // Explicit muxer: the output is written under a temporary extension.
    args.extend(["-movflags", "+faststart", "-f", "mp4", out_path]);
    args.into_iter().map(String::from).collect()
}

/// ffmpeg arguments that render one `cols`x`rows` sprite sheet with a frame
/// every `interval_s` seconds.
pub fn build_storyboard_args(
    input_path: &str,
    out_jpg: &str,
    cols: u32,
    rows: u32,
    interval_s: f64,
) -> Vec<String> {
    let vf = format!("fps=1/{interval_s},scale=160:-1,tile={cols}x{rows}");
    let mut args = vec!["-hide_banner", "-loglevel", "error", "-y"];
    // Decoding only keyframes keeps long clips inside the render timeout;
    // short intervals need every frame.
    if interval_s >= 2.0 {
        args.extend(["-skip_frame", "nokey"]);
    }
    args.extend([
        "-i",
        input_path,
        "-an",
        "-vf",
        &vf,
        "-frames:v",
        "1",
        "-q:v",
        "5",
        "-f",
        "mjpeg",
        out_jpg,
    ]);
    args.into_iter().map(String::from).collect()
}

/// One `file` line for the ffmpeg concat demuxer.
pub fn safe_concat_line(path: &str) -> String {
    format!("file '{}'", path.replace('\'', "'\\''"))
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

fn secs(d: chrono::Duration) -> f64 {
    d.num_milliseconds() as f64 / 1000.0
}

fn is_true(v: Option<&str>) -> bool {
    v.is_some_and(|v| matches!(v, "1" | "true" | "yes"))
}

/// Deletes its file on drop, also when the client disconnects mid-render.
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

async fn probe_duration(ffmpeg_path: &str, path: &FsPath) -> Option<f64> {
    let run = tokio::process::Command::new(ffprobe_path_for(ffmpeg_path))
        .args(["-v", "error", "-show_entries", "format=duration"])
        .args(["-of", "default=noprint_wrappers=1:nokey=1"])
        .arg(path)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(Duration::from_secs(10), run)
        .await
        .ok()?
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|d| d.is_finite() && *d > 0.0)
}

/// Nominal segment length of a camera in seconds.
fn clip_seconds(app: &AppState, cam: &Camera) -> i64 {
    cam.clip_minutes
        .filter(|m| *m > 0)
        .map(|m| m * 60)
        .unwrap_or(app.cfg.segment_seconds as i64)
}

struct Segment {
    id: i64,
    path: String,
    size: i64,
    locked: bool,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
}

/// Main-stream segments of a camera overlapping `[start, end)`, oldest first.
/// Merged, converted and trimmed files are derived footage and are left out.
///
/// shortcut: a segment ends at the next segment start or after `clip_s`,
/// because clip lengths are not stored; store a duration column if motion
/// clips or changed clip lengths need exact ends.
fn load_segments(
    conn: &Connection,
    camera_id: &str,
    clip_s: i64,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> anyhow::Result<Vec<Segment>> {
    let clip = chrono::Duration::seconds(clip_s);
    let mut stmt = conn.prepare(
        "SELECT id, path, size, locked, started_at FROM recordings
         WHERE camera_id = ?1 AND stream = 'main' AND started_at >= ?2 AND started_at < ?3
           AND path NOT LIKE '%/merged-%' AND path NOT LIKE '%/conv-%'
         ORDER BY started_at, id",
    )?;
    let mut segs: Vec<Segment> = stmt
        .query_map(params![camera_id, iso(start - clip), iso(end)], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)? != 0,
                r.get::<_, String>(4)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        .filter_map(|(id, path, size, locked, started_at)| {
            let start = parse_iso(&started_at)?;
            Some(Segment {
                id,
                path,
                size,
                locked,
                start,
                end: start + clip,
            })
        })
        .collect();
    segs.dedup_by_key(|s| s.start);
    for i in 1..segs.len() {
        let next = segs[i].start;
        segs[i - 1].end = segs[i - 1].end.min(next);
    }
    segs.retain(|s| s.end > start && s.start < end);
    Ok(segs)
}

// ---- calendar ----

#[derive(Debug, Deserialize)]
struct CalendarQuery {
    #[serde(default)]
    camera_id: Option<String>,
    month: String,
}

#[derive(Debug, Clone, Default)]
struct DayStats {
    recordings: i64,
    events: i64,
    bytes: i64,
}

async fn calendar(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<CalendarQuery>,
) -> R<Json<Value>> {
    let (start, end, days_in_month) = parse_month_bounds(&q.month).map_err(bad)?;
    let conn = app.db.lock().unwrap();
    let cameras: Vec<String> = match q.camera_id.filter(|c| !c.is_empty()) {
        Some(id) => {
            require_camera_priv(&conn, &user, &id, PRIV_PLAYBACK)?;
            vec![id]
        }
        None => db::list_cameras(&conn)?
            .into_iter()
            .map(|c| c.id)
            .filter(|id| auth::privilege_for(&conn, &user, id) & PRIV_PLAYBACK != 0)
            .collect(),
    };
    let mut days = vec![DayStats::default(); days_in_month as usize];
    let mut rec_stmt = conn.prepare(
        "SELECT CAST(substr(started_at, 9, 2) AS INTEGER), COUNT(*), SUM(size) FROM recordings
         WHERE camera_id = ?1 AND started_at >= ?2 AND started_at < ?3 GROUP BY 1",
    )?;
    let mut event_stmt = conn.prepare(
        "SELECT CAST(substr(created_at, 9, 2) AS INTEGER), COUNT(*) FROM events
         WHERE camera_id = ?1 AND created_at >= ?2 AND created_at < ?3 GROUP BY 1",
    )?;
    for cam in &cameras {
        let mut rows = rec_stmt.query(params![cam, start, end])?;
        while let Some(r) = rows.next()? {
            let day: i64 = r.get(0)?;
            if let Some(d) = days.get_mut((day - 1) as usize) {
                d.recordings += r.get::<_, i64>(1)?;
                d.bytes += r.get::<_, i64>(2)?;
            }
        }
        let mut rows = event_stmt.query(params![cam, start, end])?;
        while let Some(r) = rows.next()? {
            let day: i64 = r.get(0)?;
            if let Some(d) = days.get_mut((day - 1) as usize) {
                d.events += r.get::<_, i64>(1)?;
            }
        }
    }
    let days: Vec<Value> = days
        .iter()
        .enumerate()
        .map(|(i, d)| {
            json!({
                "date": format!("{}-{:02}", q.month, i + 1),
                "recording_count": d.recordings,
                "event_count": d.events,
                "total_bytes": d.bytes,
            })
        })
        .collect();
    Ok(Json(json!({ "month": q.month, "days": days })))
}

// ---- timeline ----

#[derive(Debug, Deserialize)]
struct TimelineQuery {
    camera_ids: String,
    date: String,
}

fn list_day_events(
    conn: &Connection,
    camera_id: &str,
    start: &str,
    end: &str,
) -> anyhow::Result<Vec<db::Event>> {
    let mut stmt = conn.prepare(
        "SELECT id, camera_id, kind, detail, created_at FROM events
         WHERE camera_id = ?1 AND created_at >= ?2 AND created_at < ?3 ORDER BY created_at, id",
    )?;
    let rows = stmt
        .query_map(params![camera_id, start, end], |r| {
            Ok(db::Event {
                id: r.get(0)?,
                camera_id: r.get(1)?,
                kind: r.get(2)?,
                detail: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Bookmarks whose wall-clock position lies in `[start, end)`.
fn list_day_bookmarks(
    conn: &Connection,
    camera_id: &str,
    clip_s: i64,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> anyhow::Result<Vec<Value>> {
    let mut stmt = conn.prepare(
        "SELECT b.id, b.recording_id, b.at_seconds, b.label, b.created_by, r.started_at
         FROM recordings r JOIN bookmarks b ON b.recording_id = r.id
         WHERE r.camera_id = ?1 AND r.started_at >= ?2 AND r.started_at < ?3
         ORDER BY r.started_at, b.at_seconds",
    )?;
    let from = iso(start - chrono::Duration::seconds(clip_s));
    let mut out = Vec::new();
    let mut rows = stmt.query(params![camera_id, from, iso(end)])?;
    while let Some(r) = rows.next()? {
        let at_seconds: f64 = r.get(2)?;
        let Some(rec_start) = parse_iso(&r.get::<_, String>(5)?) else {
            continue;
        };
        let offset = chrono::Duration::milliseconds((at_seconds * 1000.0) as i64);
        let Some(at) = rec_start.checked_add_signed(offset) else {
            continue;
        };
        if at < start || at >= end {
            continue;
        }
        out.push(json!({
            "id": r.get::<_, i64>(0)?,
            "recording_id": r.get::<_, i64>(1)?,
            "at_seconds": at_seconds,
            "at": iso(at),
            "label": r.get::<_, String>(3)?,
            "created_by": r.get::<_, String>(4)?,
        }));
    }
    Ok(out)
}

async fn timeline(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<TimelineQuery>,
) -> R<Json<Value>> {
    let (start_iso, end_iso) = parse_day_bounds(&q.date).map_err(bad)?;
    let (Some(start), Some(end)) = (parse_iso(&start_iso), parse_iso(&end_iso)) else {
        return Err(bad("date is out of range"));
    };
    let mut ids: Vec<&str> = Vec::new();
    for id in q.camera_ids.split(',').map(str::trim) {
        if !id.is_empty() && !ids.contains(&id) {
            ids.push(id);
        }
    }
    if ids.is_empty() {
        return Err(bad("camera_ids is required"));
    }
    ids.truncate(MAX_TIMELINE_CAMERAS);
    let conn = app.db.lock().unwrap();
    let now_s = Utc::now().timestamp();
    let mut tracks = Vec::new();
    for id in ids {
        require_camera_priv(&conn, &user, id, PRIV_PLAYBACK)?;
        let cam = db::get_camera(&conn, id)?
            .ok_or_else(|| ApiError::NotFound("camera not found".into()))?;
        let clip_s = clip_seconds(&app, &cam);
        let segments: Vec<Value> = load_segments(&conn, id, clip_s, start, end)?
            .iter()
            .map(|s| {
                let url = crate::totp::media_url_for(&app.media_secret, &s.path, now_s, 3600);
                json!({
                    "id": s.id,
                    "started_at": iso(s.start),
                    "ended_at": iso(s.end),
                    "duration_s": secs(s.end - s.start),
                    "size": s.size,
                    "locked": s.locked,
                    "url": url,
                })
            })
            .collect();
        tracks.push(json!({
            "camera_id": cam.id,
            "camera_name": cam.name,
            "segments": segments,
            "events": list_day_events(&conn, id, &start_iso, &end_iso)?,
            "bookmarks": list_day_bookmarks(&conn, id, clip_s, start, end)?,
        }));
    }
    Ok(Json(json!({
        "date": q.date,
        "start_iso": start_iso,
        "end_iso": end_iso,
        "tracks": tracks,
    })))
}

// ---- storyboard ----

#[derive(Debug, Deserialize)]
struct StoryboardQuery {
    #[serde(default)]
    meta: Option<String>,
    #[serde(default)]
    password: Option<String>,
}

pub(crate) fn remove_storyboard(data_dir: &std::path::Path, recording_id: i64) {
    let _ = std::fs::remove_file(
        data_dir
            .join("storyboards")
            .join(format!("{recording_id}.jpg")),
    );
}

async fn storyboard(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    headers: axum::http::HeaderMap,
    Path(id): Path<i64>,
    Query(q): Query<StoryboardQuery>,
) -> R<Response> {
    let (rec, clip_s, protected) = {
        let conn = app.db.lock().unwrap();
        let rec = db::get_recording(&conn, id)?
            .ok_or_else(|| ApiError::NotFound("recording not found".into()))?;
        require_camera_priv(&conn, &user, &rec.camera_id, PRIV_PLAYBACK)?;
        let protected = crate::playback_ops::collect_protection(&conn, &[id])?;
        let cam = db::get_camera(&conn, &rec.camera_id)?
            .ok_or_else(|| ApiError::NotFound("camera not found".into()))?;
        (rec, clip_seconds(&app, &cam), protected)
    };
    let supplied_pw = q.password.as_deref().or_else(|| {
        headers
            .get("x-download-password")
            .and_then(|v| v.to_str().ok())
    });
    crate::forensics::require_unprotected(protected, supplied_pw).await?;
    let missing = || ApiError::NotFound("recording file not found".into());
    let input = recording_file(&app, &rec.path).ok_or_else(missing)?;
    let Some(input_mtime) = db::file_mtime(&input) else {
        return Err(missing());
    };
    let dir = app.cfg.data_dir.join("storyboards");
    let cached = dir.join(format!("{id}.jpg"));
    // Recording ids can be reused after deletion, so a sheet older than its
    // source may show another recording and must be rendered again.
    let fresh = db::file_mtime(&cached).is_some_and(|t| t >= input_mtime);
    let want_meta = is_true(q.meta.as_deref());
    if want_meta || !fresh {
        let duration = probe_duration(&app.cfg.ffmpeg_path, &input)
            .await
            .unwrap_or(clip_s as f64);
        let frames = f64::from(STORYBOARD_COLS * STORYBOARD_ROWS);
        let interval_s = ((duration / frames * 1000.0).ceil() / 1000.0).max(0.04);
        if want_meta {
            return Ok(Json(json!({
                "recording_id": id,
                "cols": STORYBOARD_COLS,
                "rows": STORYBOARD_ROWS,
                "interval_s": interval_s,
                "url": format!("/api/recordings/{id}/storyboard"),
            }))
            .into_response());
        }
        tokio::fs::create_dir_all(&dir).await?;
        // Render aside and rename, so parallel requests never read half a file.
        let tmp = TempFile(dir.join(format!("{id}-{}.tmp", uuid::Uuid::new_v4().simple())));
        let args = build_storyboard_args(
            &input.to_string_lossy(),
            &tmp.0.to_string_lossy(),
            STORYBOARD_COLS,
            STORYBOARD_ROWS,
            interval_s,
        );
        let _permit = app
            .media_job_sem
            .acquire()
            .await
            .map_err(|_| ApiError::Internal(anyhow::anyhow!("media job semaphore closed")))?;
        run_ffmpeg(&app, &args, STORYBOARD_TIMEOUT, "storyboard render").await?;
        tokio::fs::rename(&tmp.0, &cached)
            .await
            .map_err(|_| ApiError::BadGateway("storyboard render produced no image".into()))?;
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

// ---- trim ----

#[derive(Debug, Deserialize)]
struct TrimReq {
    camera_id: String,
    start_iso: String,
    end_iso: String,
    #[serde(default)]
    watermark: bool,
    #[serde(default)]
    password: Option<String>,
}

async fn trim(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    headers: axum::http::HeaderMap,
    Json(req): Json<TrimReq>,
) -> R<(StatusCode, Json<Value>)> {
    require_cap(&user, user.role.can_manage_cameras(), "recordings")?;
    let start = parse_iso(&req.start_iso).ok_or_else(|| bad("start_iso must be RFC 3339"))?;
    let end = parse_iso(&req.end_iso).ok_or_else(|| bad("end_iso must be RFC 3339"))?;
    if !(1.0..=3600.0).contains(&secs(end - start)) {
        return Err(bad("trim range must be 1..=3600 seconds"));
    }
    let (cam, mut segs, should_lock, protected) = {
        let conn = app.db.lock().unwrap();
        let cam = db::get_camera(&conn, &req.camera_id)?
            .ok_or_else(|| ApiError::NotFound("camera not found".into()))?;
        // require_camera_priv accepts any matching bit; trimming needs all.
        if auth::privilege_for(&conn, &user, &cam.id) & PRIV_ALL != PRIV_ALL {
            return Err(ApiError::Forbidden(
                "insufficient privileges for this camera".into(),
            ));
        }
        let segs = load_segments(&conn, &cam.id, clip_seconds(&app, &cam), start, end)?;
        let mut lock_out = false;
        let seg_ids: Vec<i64> = segs.iter().map(|s| s.id).collect();
        let protected = crate::playback_ops::collect_protection(&conn, &seg_ids)?;
        for s in &segs {
            if db::get_recording(&conn, s.id)?.is_some_and(|r| r.locked)
                || !crate::forensics::is_recording_held(&conn, s.id)?.is_empty()
            {
                lock_out = true;
            }
        }
        (cam, segs, lock_out, protected)
    };
    let supplied_pw = req.password.as_deref().or_else(|| {
        headers
            .get("x-download-password")
            .and_then(|v| v.to_str().ok())
    });
    crate::forensics::require_unprotected(protected, supplied_pw).await?;
    // Segment ends are estimates: skip a clip that really ended before `start`,
    // or a stream copy would return its last seconds under the wrong time.
    if let Some(s) = segs.first().filter(|s| s.start < start)
        && let Some(path) = recording_file(&app, &s.path)
        && let Some(d) = probe_duration(&app.cfg.ffmpeg_path, &path).await
        && secs(start - s.start) >= d
    {
        segs.remove(0);
    }
    let Some(first) = segs.first() else {
        return Err(ApiError::NotFound("no recordings in this range".into()));
    };
    // Footage may begin later than requested.
    let start = start.max(first.start);
    let start_offset_s = secs(start - first.start);
    let duration_s = secs(end - start);

    let mut list = String::new();
    for (i, s) in segs.iter().enumerate() {
        let path = recording_file(&app, &s.path)
            .filter(|p| !p.to_string_lossy().contains(['\n', '\r']))
            .ok_or_else(|| bad("invalid recording path"))?;
        if !path.exists() {
            return Err(ApiError::NotFound(format!(
                "recording {} file missing",
                s.id
            )));
        }
        // Relative entries would resolve against the list file's directory.
        let path = std::path::absolute(path)?;
        // Durations keep recording gaps on the concat clock, so offsets stay
        // wall-clock exact, and ffmpeg can only seek a list that has them all.
        let next = segs.get(i + 1).map_or(s.end, |n| n.start);
        list.push_str(&format!(
            "{}\nduration {:.3}\n",
            safe_concat_line(&path.to_string_lossy()),
            secs(next - s.start)
        ));
    }

    let tmp_dir = app.cfg.data_dir.join("tmp");
    let out_dir = app.cfg.camera_dir(&cam.id);
    tokio::fs::create_dir_all(&tmp_dir).await?;
    tokio::fs::create_dir_all(&out_dir).await?;
    let token = uuid::Uuid::new_v4().simple().to_string();
    let list_file = TempFile(tmp_dir.join(format!("trim-{token}.txt")));
    // Not *.mp4 until finished, or the scanner would index it half-written.
    let part = TempFile(out_dir.join(format!("trim-{token}.part")));
    tokio::fs::write(&list_file.0, list).await?;
    let vf = req.watermark.then(|| watermark_burn_filter(&cam.name, ""));
    let args = build_trim_args(
        &list_file.0.to_string_lossy(),
        start_offset_s,
        duration_s,
        vf.as_deref(),
        &part.0.to_string_lossy(),
    );
    let _permit = app
        .media_job_sem
        .acquire()
        .await
        .map_err(|_| ApiError::Internal(anyhow::anyhow!("media job semaphore closed")))?;
    run_ffmpeg(&app, &args, TRIM_TIMEOUT, "trim").await?;
    let size = tokio::fs::metadata(&part.0).await?.len();
    // ffmpeg exits 0 with a header-only file when the range holds no frames.
    if size < 1024 {
        return Err(ApiError::NotFound("no footage in this range".into()));
    }
    let hash_path = part.0.clone();
    let checksum = tokio::task::spawn_blocking(move || sha256_file(&hash_path))
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("checksum task: {e}")))??;

    // Rename and insert under one lock: the scanner needs the same lock and
    // would otherwise index the file as a main-stream segment first.
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let name = format!("trim-{stamp}-{suffix}.mp4");
    let out = out_dir.join(&name);
    let conn = app.db.lock().unwrap();
    std::fs::rename(&part.0, &out)?;
    let rel = format!("recordings/{}/{name}", cam.id);
    let inserted = db::insert_recording_full(
        &conn,
        &cam.id,
        &rel,
        size,
        &iso(start),
        "trim",
        Some(&checksum),
    );
    if !matches!(inserted, Ok(true)) {
        let _ = std::fs::remove_file(&out);
        inserted?;
        return Err(ApiError::Internal(anyhow::anyhow!(
            "{rel} is already indexed"
        )));
    }
    let id = conn.last_insert_rowid();
    if should_lock {
        db::set_recording_locked(&conn, id, true)?;
    }
    log_op(
        &conn,
        &user.username,
        "recording_trim",
        Some(&format!(
            "{name} from {} clips ({} +{duration_s}s)",
            segs.len(),
            iso(start)
        )),
    );
    let rec = db::get_recording(&conn, id)?
        .ok_or_else(|| ApiError::NotFound("recording not found".into()))?;
    let mut out = serde_json::to_value(&rec)?;
    let url =
        crate::totp::media_url_for(&app.media_secret, &rec.path, Utc::now().timestamp(), 3600);
    if let Some(obj) = out.as_object_mut() {
        obj.insert("media_url".into(), Value::String(url));
    }
    Ok((StatusCode::CREATED, Json(out)))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/recordings/calendar", get(calendar))
        .route("/api/recordings/timeline", get(timeline))
        .route("/api/recordings/{id}/storyboard", get(storyboard))
        .route("/api/recordings/trim", post(trim))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Role;
    use axum::http::Request;
    use tower::ServiceExt;

    #[test]
    fn month_bounds() {
        assert_eq!(
            parse_month_bounds("2024-02").unwrap(),
            (
                "2024-02-01T00:00:00Z".into(),
                "2024-03-01T00:00:00Z".into(),
                29
            )
        );
        assert_eq!(parse_month_bounds("2025-02").unwrap().2, 28);
        assert_eq!(
            parse_month_bounds("2025-12").unwrap(),
            (
                "2025-12-01T00:00:00Z".into(),
                "2026-01-01T00:00:00Z".into(),
                31
            )
        );
        for bad in [
            "",
            "2025",
            "2025-13",
            "2025-00",
            "2025-1",
            "2025/01",
            "2025-01-01",
            "+025-01",
            "abcd-ef",
        ] {
            assert!(parse_month_bounds(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn day_bounds() {
        assert_eq!(
            parse_day_bounds("2024-02-29").unwrap(),
            ("2024-02-29T00:00:00Z".into(), "2024-03-01T00:00:00Z".into())
        );
        assert_eq!(
            parse_day_bounds("2025-12-31").unwrap().1,
            "2026-01-01T00:00:00Z"
        );
        for bad in [
            "",
            "2025-02-29",
            "2025-1-1",
            "2025-01-32",
            "2025-01",
            "20250101",
            "2025-01-01T00",
        ] {
            assert!(parse_day_bounds(bad).is_err(), "{bad}");
        }
    }

    fn after<'a>(args: &'a [String], flag: &str) -> &'a str {
        let i = args.iter().position(|a| a == flag).unwrap();
        &args[i + 1]
    }

    #[test]
    fn trim_args() {
        let args = build_trim_args("/tmp/l.txt", 12.5, 60.0, None, "/out/t.part");
        assert_eq!(after(&args, "-ss"), "12.500");
        assert_eq!(after(&args, "-t"), "60.000");
        assert_eq!(after(&args, "-i"), "/tmp/l.txt");
        assert_eq!(after(&args, "-c"), "copy");
        assert!(!args.contains(&"-vf".to_string()));
        assert_eq!(args.last().unwrap(), "/out/t.part");
        let pos = |f: &str| args.iter().position(|a| a == f).unwrap();
        assert!(pos("-ss") < pos("-i"), "seek must be an input option");

        let args = build_trim_args("l", 0.0, 1.0, Some("drawtext=text='x'"), "o");
        assert_eq!(after(&args, "-vf"), "drawtext=text='x'");
        assert_eq!(after(&args, "-c:v"), "libx264");
        assert!(!args.contains(&"copy".to_string()));
    }

    #[test]
    fn storyboard_args() {
        let args = build_storyboard_args("/in.mp4", "/out.jpg", 8, 4, 9.375);
        assert_eq!(after(&args, "-vf"), "fps=1/9.375,scale=160:-1,tile=8x4");
        assert_eq!(after(&args, "-i"), "/in.mp4");
        assert_eq!(after(&args, "-frames:v"), "1");
        assert_eq!(after(&args, "-skip_frame"), "nokey");
        assert_eq!(args.last().unwrap(), "/out.jpg");
        let args = build_storyboard_args("/in.mp4", "/out.jpg", 8, 4, 0.5);
        assert!(!args.contains(&"-skip_frame".to_string()));
    }

    #[test]
    fn concat_line_escapes_quotes() {
        assert_eq!(safe_concat_line("/data/a.mp4"), "file '/data/a.mp4'");
        assert_eq!(
            safe_concat_line("/data/a'b.mp4"),
            "file '/data/a'\\''b.mp4'"
        );
    }

    #[test]
    fn segments_overlap_and_end_estimates() {
        let conn = db::open(FsPath::new(":memory:")).unwrap();
        for (name, at, stream) in [
            ("20251231-235800", "2025-12-31T23:58:00Z", "main"),
            ("20260101-000300", "2026-01-01T00:03:00Z", "main"),
            ("20260101-000500", "2026-01-01T00:05:00Z", "main"),
            ("sub_20260101-000500", "2026-01-01T00:05:00Z", "sub"),
            ("merged-20260101-000600", "2026-01-01T00:06:00Z", "main"),
            ("20260101-010000", "2026-01-01T01:00:00Z", "main"),
        ] {
            let path = format!("recordings/cam1/{name}.mp4");
            db::insert_recording_full(&conn, "cam1", &path, 1, at, stream, None).unwrap();
        }
        let at = |s: &str| parse_iso(s).unwrap();
        let load = |a: &str, b: &str| -> Vec<(String, String)> {
            load_segments(&conn, "cam1", 300, at(a), at(b))
                .unwrap()
                .iter()
                .map(|s| (iso(s.start), iso(s.end)))
                .collect()
        };
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(
            load("2026-01-01T00:00:00Z", "2026-01-01T00:30:00Z"),
            [
                // Started the day before, still running at midnight.
                pair("2025-12-31T23:58:00Z", "2026-01-01T00:03:00Z"),
                // Cut short by the next segment.
                pair("2026-01-01T00:03:00Z", "2026-01-01T00:05:00Z"),
                pair("2026-01-01T00:05:00Z", "2026-01-01T00:10:00Z"),
            ]
        );
        assert!(load("2026-01-01T00:20:00Z", "2026-01-01T00:30:00Z").is_empty());
    }

    #[tokio::test]
    async fn endpoints_validate_and_filter() {
        let dir = std::env::temp_dir().join(format!("rcam-timeline-{}", uuid::Uuid::new_v4()));
        let mut cfg: crate::config::Config =
            toml::from_str("admin_password = \"test-bootstrap-password\"").unwrap();
        cfg.data_dir = dir.clone();
        let (app, _rx) = AppState::new(cfg).unwrap();
        let mgr = {
            let conn = app.db.lock().unwrap();
            for cam in ["cam1", "cam2"] {
                db::insert_camera(&conn, cam, cam, "rtsp://x", true).unwrap();
                db::insert_recording_full(
                    &conn,
                    cam,
                    &format!("recordings/{cam}/20260102-030405.mp4"),
                    100,
                    "2026-01-02T03:04:05Z",
                    "main",
                    None,
                )
                .unwrap();
            }
            let rec_id = db::list_recordings(&conn, Some("cam1"), 1).unwrap()[0].id;
            db::insert_bookmark(&conn, rec_id, "cam1", 10.0, "door", "admin").unwrap();
            let id = db::insert_user(&conn, "mgr", "h", "manager", true).unwrap();
            let perm = db::Permission {
                camera_id: "cam1".into(),
                privilege: PRIV_PLAYBACK,
            };
            db::set_permissions(&conn, id, &[perm]).unwrap();
            AuthUser {
                id,
                username: "mgr".into(),
                role: Role::Manager,
            }
        };
        let router: Router = router().with_state(app.clone()).layer(Extension(mgr));
        let send = async |method: &str, uri: &str, body: Value| -> (StatusCode, Value) {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let res = router.clone().oneshot(req).await.unwrap();
            let status = res.status();
            let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            )
        };

        // Only cam1 is visible to this user.
        let uri = "/api/recordings/calendar?camera_id=&month=2026-01";
        let (s, cal) = send("GET", uri, Value::Null).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(cal["days"].as_array().unwrap().len(), 31);
        assert_eq!(
            cal["days"][1],
            json!({ "date": "2026-01-02", "recording_count": 1, "event_count": 0, "total_bytes": 100 })
        );
        assert_eq!(cal["days"][0]["recording_count"], 0);

        let uri = "/api/recordings/timeline?camera_ids=cam1,cam1&date=2026-01-02";
        let (s, tl) = send("GET", uri, Value::Null).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(tl["tracks"].as_array().unwrap().len(), 1);
        assert_eq!(
            tl["tracks"][0]["segments"][0]["ended_at"],
            "2026-01-02T03:09:05Z"
        );
        assert_eq!(
            tl["tracks"][0]["bookmarks"][0]["at"],
            "2026-01-02T03:04:15Z"
        );

        for (uri, want) in [
            (
                "/api/recordings/calendar?month=2026-1",
                StatusCode::BAD_REQUEST,
            ),
            (
                "/api/recordings/calendar?camera_id=cam2&month=2026-01",
                StatusCode::FORBIDDEN,
            ),
            (
                "/api/recordings/timeline?camera_ids=,&date=2026-01-02",
                StatusCode::BAD_REQUEST,
            ),
            (
                "/api/recordings/timeline?camera_ids=cam1,cam2&date=2026-01-02",
                StatusCode::FORBIDDEN,
            ),
            ("/api/recordings/999/storyboard", StatusCode::NOT_FOUND),
        ] {
            assert_eq!(send("GET", uri, Value::Null).await.0, want, "{uri}");
        }

        let body = |end: &str| {
            json!({
                "camera_id": "cam1",
                "start_iso": "2026-01-02T03:04:10Z",
                "end_iso": end,
            })
        };
        let uri = "/api/recordings/trim";
        for end in ["2026-01-02T03:04:10Z", "2026-01-02T05:00:00Z", "junk"] {
            let (s, _) = send("POST", uri, body(end)).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{end}");
        }
        // Playback alone is not enough; trimming needs every privilege.
        let (s, _) = send("POST", uri, body("2026-01-02T03:04:20Z")).await;
        assert_eq!(s, StatusCode::FORBIDDEN);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
