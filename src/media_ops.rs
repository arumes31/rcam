use std::path::Path as FsPath;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{Html, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use rusqlite::params;
use serde::Serialize;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::api::{ApiError, AppState, bad, log_op, require_camera_access, require_cap};
use crate::auth::AuthUser;
use crate::db::{self, Camera};
use crate::media;
use crate::recorder::scan_camera_recordings;

type R<T> = std::result::Result<T, ApiError>;

pub const LIVECAM_HTML: &str = include_str!("../web/livecam.html");
pub const MAX_LIVECAM_FRAME: usize = 2 * 1024 * 1024;
const LIVECAM_FRAME_MAX_AGE: Duration = Duration::from_secs(10);

// ---- Phone-as-camera stream ingest ----

#[derive(Debug, Clone, Serialize)]
pub struct LivecamToken {
    pub id: i64,
    pub token: String,
    pub camera_id: String,
    pub created_at: String,
    pub last_frame_at: Option<String>,
    pub capture_url: String,
    pub stream_url: String,
}

fn livecam_row(r: &rusqlite::Row) -> rusqlite::Result<LivecamToken> {
    let token: String = r.get(1)?;
    Ok(LivecamToken {
        id: r.get(0)?,
        capture_url: format!("/livecam/{token}"),
        stream_url: format!("/livecam/{token}/stream.mjpg"),
        token,
        camera_id: r.get(2)?,
        created_at: r.get(3)?,
        last_frame_at: r.get(4)?,
    })
}

fn list_livecam(conn: &rusqlite::Connection, camera_id: &str) -> anyhow::Result<Vec<LivecamToken>> {
    let mut stmt = conn.prepare(
        "SELECT id, token, camera_id, created_at, last_frame_at FROM livecam_tokens WHERE camera_id = ?1 ORDER BY id",
    )?;
    let rows = stmt
        .query_map(params![camera_id], livecam_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

async fn list_livecam_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(camera_id): Path<String>,
) -> R<Json<Vec<LivecamToken>>> {
    let conn = app.db.lock().unwrap();
    require_camera_access(&conn, &user, &camera_id)?;
    Ok(Json(list_livecam(&conn, &camera_id)?))
}

async fn create_livecam(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(camera_id): Path<String>,
) -> R<(StatusCode, Json<LivecamToken>)> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let conn = app.db.lock().unwrap();
    require_camera_access(&conn, &user, &camera_id)?;
    let token = uuid::Uuid::new_v4().simple().to_string();
    conn.execute(
        "INSERT INTO livecam_tokens (token, camera_id, created_at) VALUES (?1, ?2, ?3)",
        params![token, camera_id, db::now()],
    )?;
    let id = conn.last_insert_rowid();
    log_op(
        &conn,
        &user.username,
        "livecam_create",
        Some(&format!("{camera_id} ({id})")),
    );
    let tok = conn.query_row(
        "SELECT id, token, camera_id, created_at, last_frame_at FROM livecam_tokens WHERE id = ?1",
        params![id],
        livecam_row,
    )?;
    Ok((StatusCode::CREATED, Json(tok)))
}

async fn delete_livecam(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let conn = app.db.lock().unwrap();
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT token, camera_id FROM livecam_tokens WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok();
    let Some((token, camera_id)) = row else {
        return Err(ApiError::NotFound("phone camera token not found".into()));
    };
    require_camera_access(&conn, &user, &camera_id)?;
    conn.execute("DELETE FROM livecam_tokens WHERE id = ?1", params![id])?;
    log_op(
        &conn,
        &user.username,
        "livecam_delete",
        Some(&format!("{camera_id} ({id})")),
    );
    drop(conn);
    app.livecam_frames.lock().unwrap().remove(&token);
    Ok(StatusCode::NO_CONTENT)
}

async fn livecam_page(Path(_token): Path<String>) -> Html<&'static str> {
    Html(LIVECAM_HTML)
}

async fn livecam_frame(
    State(app): State<Arc<AppState>>,
    Path(token): Path<String>,
    body: Bytes,
) -> R<Json<Value>> {
    if body.is_empty() || body.len() > MAX_LIVECAM_FRAME {
        return Err(bad(format!("frame must be 1..={MAX_LIVECAM_FRAME} bytes")));
    }
    if !(body.len() >= 2 && body[0] == 0xFF && body[1] == 0xD8) {
        return Err(bad("frame must be a JPEG image"));
    }
    {
        let conn = app.db.lock().unwrap();
        let exists: i64 = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM livecam_tokens WHERE token = ?1)",
            params![token],
            |r| r.get(0),
        )?;
        if exists == 0 {
            return Err(ApiError::NotFound("unknown phone camera token".into()));
        }
        // Throttle the DB touch; frames arrive several times per second.
        let _ = conn.execute(
            "UPDATE livecam_tokens SET last_frame_at = ?1 WHERE token = ?2 AND (last_frame_at IS NULL OR last_frame_at < ?3)",
            params![db::now(), token, (chrono::Utc::now() - chrono::Duration::seconds(3)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)],
        );
    }
    app.livecam_frames
        .lock()
        .unwrap()
        .insert(token, (body.to_vec(), Instant::now()));
    Ok(Json(json!({ "ok": true, "bytes": body.len() })))
}

async fn livecam_stream(
    State(app): State<Arc<AppState>>,
    Path(token): Path<String>,
) -> R<Response> {
    {
        let conn = app.db.lock().unwrap();
        let exists: i64 = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM livecam_tokens WHERE token = ?1)",
            params![token],
            |r| r.get(0),
        )?;
        if exists == 0 {
            return Err(ApiError::NotFound("unknown phone camera token".into()));
        }
    }
    let stream = futures::stream::unfold((app, token), |(app, token)| async move {
        loop {
            let frame = app
                .livecam_frames
                .lock()
                .unwrap()
                .get(&token)
                .map(|(b, t)| (b.clone(), *t));
            if let Some((bytes, at)) = frame
                && at.elapsed() < LIVECAM_FRAME_MAX_AGE
            {
                let mut part = Vec::with_capacity(bytes.len() + 96);
                part.extend_from_slice(b"--frame\r\nContent-Type: image/jpeg\r\nContent-Length: ");
                part.extend_from_slice(bytes.len().to_string().as_bytes());
                part.extend_from_slice(b"\r\n\r\n");
                part.extend_from_slice(&bytes);
                part.extend_from_slice(b"\r\n");
                return Some((Ok::<Bytes, std::io::Error>(Bytes::from(part)), (app, token)));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    Ok(Response::builder()
        .header(
            header::CONTENT_TYPE,
            "multipart/x-mixed-replace; boundary=frame",
        )
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from_stream(stream))
        .unwrap())
}

// ---- RTMP(S) broadcast relay ----

#[derive(Debug)]
pub struct Broadcast {
    pub url: String,
    pub started_at: String,
    pub stop: CancellationToken,
    pub handle: tokio::task::JoinHandle<()>,
}

pub fn valid_broadcast_url(url: &str) -> bool {
    matches!(url.split_once("://"), Some((scheme, rest)) if matches!(scheme, "rtmp" | "rtmps") && !rest.is_empty())
        && url.len() <= 500
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn broadcast_args(rtsp_url: &str, transport: &str, rtmp_url: &str) -> Vec<String> {
    let mut args = media::input_args(rtsp_url, transport);
    args.push("-nostdin".into());
    args.extend(
        [
            "-map",
            "0:v:0",
            "-c:v",
            "libx264",
            "-preset",
            "veryfast",
            "-tune",
            "zerolatency",
            "-pix_fmt",
            "yuv420p",
            "-g",
            "50",
            "-an",
            "-f",
            "flv",
            rtmp_url,
        ]
        .iter()
        .map(|s| s.to_string()),
    );
    args
}

async fn start_broadcast(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(camera_id): Path<String>,
    Json(req): Json<Value>,
) -> R<(StatusCode, Json<Value>)> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let url = req
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if !valid_broadcast_url(url) {
        return Err(bad("url must be a valid rtmp:// or rtmps:// URL"));
    }
    let cam = {
        let conn = app.db.lock().unwrap();
        require_camera_access(&conn, &user, &camera_id)?;
        let cam = db::get_camera(&conn, &camera_id)?
            .ok_or_else(|| ApiError::NotFound("camera not found".into()))?;
        log_op(
            &conn,
            &user.username,
            "broadcast_start",
            Some(&format!("{camera_id} -> {url}")),
        );
        cam
    };
    stop_broadcast(&app, &camera_id);
    let stop = CancellationToken::new();
    let args = broadcast_args(&cam.rtsp_url, &cam.transport, url);
    let ffmpeg = app.cfg.ffmpeg_path.clone();
    let stop_task = stop.clone();
    let task_cam = camera_id.clone();
    let handle = tokio::spawn(async move {
        loop {
            if stop_task.is_cancelled() {
                break;
            }
            let mut cmd = tokio::process::Command::new(&ffmpeg);
            cmd.args(&args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true);
            match cmd.spawn() {
                Ok(mut child) => {
                    tokio::select! {
                        _ = child.wait() => {}
                        _ = stop_task.cancelled() => {
                            let _ = child.start_kill();
                            let _ = child.wait().await;
                            break;
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(camera = %task_cam, "broadcast ffmpeg spawn failed: {e}");
                    break;
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(3)) => {}
                _ = stop_task.cancelled() => break,
            }
        }
    });
    app.broadcasts.lock().unwrap().insert(
        camera_id.clone(),
        Broadcast {
            url: url.to_string(),
            started_at: db::now(),
            stop,
            handle,
        },
    );
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "camera_id": camera_id, "url": url, "active": true })),
    ))
}

fn stop_broadcast(app: &AppState, camera_id: &str) -> bool {
    let removed = app.broadcasts.lock().unwrap().remove(camera_id);
    match removed {
        Some(b) => {
            b.stop.cancel();
            b.handle.abort();
            true
        }
        None => false,
    }
}

async fn stop_broadcast_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(camera_id): Path<String>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    {
        let conn = app.db.lock().unwrap();
        require_camera_access(&conn, &user, &camera_id)?;
        if stop_broadcast(&app, &camera_id) {
            log_op(&conn, &user.username, "broadcast_stop", Some(&camera_id));
        }
    }
    Ok(Json(json!({ "camera_id": camera_id, "active": false })))
}

async fn get_broadcast(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(camera_id): Path<String>,
) -> R<Json<Value>> {
    {
        let conn = app.db.lock().unwrap();
        require_camera_access(&conn, &user, &camera_id)?;
    }
    let info = app
        .broadcasts
        .lock()
        .unwrap()
        .get(&camera_id)
        .map(|b| (b.url.clone(), b.started_at.clone()));
    Ok(Json(match info {
        Some((url, started_at)) => {
            json!({ "camera_id": camera_id, "active": true, "url": url, "started_at": started_at })
        }
        None => json!({ "camera_id": camera_id, "active": false }),
    }))
}

// ---- time-lapse gallery + render ----

async fn list_timelapse(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(camera_id): Path<String>,
) -> R<Json<Value>> {
    {
        let conn = app.db.lock().unwrap();
        require_camera_access(&conn, &user, &camera_id)?;
    }
    let dir = app.cfg.data_dir.join("timelapse").join(&camera_id);
    let mut frames = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with("frame-") && name.ends_with(".jpg") {
                frames.push(json!({
                    "name": name,
                    "size": e.metadata().map(|m| m.len()).unwrap_or(0),
                }));
            }
        }
    }
    frames.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let interval_seconds = {
        let conn = app.db.lock().unwrap();
        db::get_camera(&conn, &camera_id)
            .ok()
            .flatten()
            .and_then(|c| c.time_lapse_seconds)
    };
    Ok(Json(json!({
        "camera_id": camera_id,
        "count": frames.len(),
        "interval_seconds": interval_seconds,
        "frames": frames,
    })))
}

async fn render_timelapse(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(camera_id): Path<String>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    {
        let conn = app.db.lock().unwrap();
        require_camera_access(&conn, &user, &camera_id)?;
    }
    let frames_dir = app.cfg.data_dir.join("timelapse").join(&camera_id);
    let mut indices: Vec<u64> = std::fs::read_dir(&frames_dir)
        .map(|es| {
            es.flatten()
                .filter_map(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .strip_prefix("frame-")
                        .and_then(|s| s.strip_suffix(".jpg"))
                        .and_then(|s| s.parse::<u64>().ok())
                })
                .collect()
        })
        .unwrap_or_default();
    if indices.is_empty() {
        return Err(bad("no time-lapse frames captured yet"));
    }
    indices.sort_unstable();
    let start = indices[0];
    let out_dir = app.cfg.camera_dir(&camera_id);
    tokio::fs::create_dir_all(&out_dir)
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("create dir: {e}")))?;
    let name = format!("{}.mp4", chrono::Utc::now().format("%Y%m%d-%H%M%S"));
    let out = out_dir.join(&name);
    let pattern = frames_dir.join("frame-%08d.jpg");
    let status = tokio::process::Command::new(&app.cfg.ffmpeg_path)
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-y",
            "-framerate",
            "10",
            "-start_number",
            &start.to_string(),
            "-i",
        ])
        .arg(pattern.to_string_lossy().as_ref())
        .args([
            "-vf",
            "scale=trunc(iw/2)*2:trunc(ih/2)*2",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-movflags",
            "+faststart",
        ])
        .arg(&out)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("spawn ffmpeg: {e}")))?;
    if !status.status.success() {
        let msg = String::from_utf8_lossy(&status.stderr);
        let _ = tokio::fs::remove_file(&out).await;
        return Err(ApiError::BadGateway(format!(
            "timelapse render failed: {}",
            msg.chars().take(300).collect::<String>()
        )));
    }
    let conn = app.db.lock().unwrap();
    let _ = scan_camera_recordings(&out_dir, &camera_id, &conn, 0);
    log_op(
        &conn,
        &user.username,
        "timelapse_render",
        Some(&format!("{camera_id}/{name}")),
    );
    let url = crate::totp::media_url_for(
        &app.media_secret,
        &format!("recordings/{camera_id}/{name}"),
        chrono::Utc::now().timestamp(),
        3600,
    );
    Ok(Json(json!({
        "camera_id": camera_id,
        "frames": indices.len(),
        "file": name,
        "url": url,
    })))
}

async fn clear_timelapse(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(camera_id): Path<String>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    {
        let conn = app.db.lock().unwrap();
        require_camera_access(&conn, &user, &camera_id)?;
    }
    let dir = app.cfg.data_dir.join("timelapse").join(&camera_id);
    let mut removed = 0u64;
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for e in entries.flatten() {
            if e.file_name().to_string_lossy().ends_with(".jpg")
                && std::fs::remove_file(e.path()).is_ok()
            {
                removed += 1;
            }
        }
    }
    Ok(Json(json!({ "camera_id": camera_id, "removed": removed })))
}

// ---- edge recording (SD card / local export) sync ----

/// Copy settled `.mp4` files from a camera's `edge_source` directory into its
/// recordings folder so the normal scanner indexes them. Returns copies made.
pub fn sync_edge_dir(
    edge_src: &FsPath,
    recordings_dir: &FsPath,
    cam: &Camera,
    conn: &rusqlite::Connection,
    grace_secs: u64,
) -> usize {
    let Ok(entries) = std::fs::read_dir(edge_src) else {
        return 0;
    };
    let mut copied = 0;
    for e in entries.flatten() {
        let src = e.path();
        if !src.is_file() || src.extension().and_then(|x| x.to_str()) != Some("mp4") {
            continue;
        }
        if grace_secs > 0 && !db::file_is_settled(&src, grace_secs) {
            continue;
        }
        let Some(name) = src.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if std::fs::metadata(&src)
            .map(|m| m.len() == 0)
            .unwrap_or(true)
        {
            continue;
        }
        let _ = std::fs::create_dir_all(recordings_dir);
        let dest = recordings_dir.join(name);
        if dest.exists() {
            continue;
        }
        let rel = format!("recordings/{}/{}", cam.id, name);
        if db::recording_path_exists(conn, &rel).unwrap_or(false) {
            continue;
        }
        match std::fs::copy(&src, &dest) {
            Ok(_) => copied += 1,
            Err(err) => {
                tracing::warn!(camera = %cam.id, "edge copy {} failed: {err}", src.display())
            }
        }
    }
    if copied > 0 {
        let _ = scan_camera_recordings(recordings_dir, &cam.id, conn, 0);
    }
    copied
}

// ---- camera-native / vendor event hook ----

/// Normalize a vendor event name (AXIS/Hikvision/Dahua/ONVIF/custom) to one of
/// our event kinds. Unknown names pass through as a generic `analytics` event.
pub fn normalize_event_kind(raw: &str) -> (&'static str, Option<String>) {
    let s = raw
        .trim()
        .to_ascii_lowercase()
        .replace(['-', '.', ' '], "_");
    let exact = |k: &'static str| (k, None);
    match s.as_str() {
        "motion" | "motiondetection" | "moved" | "move" | "vmd" | "videomotion" => exact("motion"),
        "tamper" | "tampering" | "tamperdetection" => exact("tamper"),
        "pir" | "pirdetection" => exact("pir"),
        "person" | "human" | "people" | "humanbody" | "pedestrian" => exact("person"),
        "vehicle" | "car" | "truck" | "motorvehicle" | "vehicle_detection" => exact("vehicle"),
        "pet" | "animal" | "dog" | "cat" => exact("pet"),
        "package" | "parcel" | "delivery" => exact("package"),
        "doorbell" | "doorbell_ring" | "ring" | "chime" => exact("doorbell_ring"),
        "audio_alarm" | "smoke_alarm" | "co_alarm" | "alarm_sound" => exact("audio_alarm"),
        "glass_break" | "glassbreak" => exact("glass_break"),
        "bark" | "barking" | "dog_bark" => exact("bark"),
        "cry" | "crying" | "baby_cry" => exact("cry"),
        "face" | "facedetection" | "facedetect" => exact("face"),
        "plate" | "lpr" | "anpr" | "licenseplate" | "license_plate" | "platedetection" => {
            exact("plate")
        }
        "intrusion" | "intrusiondetection" | "fielddetector" | "field_detection" | "crossline"
        | "linecross" | "linedetector" => exact("intrusion"),
        "loitering" | "loiter" => exact("loitering"),
        "crowd" | "crowd_detection" | "peoplecount" => exact("crowd"),
        "vacancy" | "unattended" | "absence" => exact("vacancy"),
        "smoke" | "smokedetection" | "fire" | "firedetection" => exact("smoke"),
        "edge" | "edgesync" => exact("edge"),
        "" => exact("analytics"),
        _ => {
            // Vendor-prefixed names (e.g. "dahua_ivs_intrusion", "hikvision_vehicle").
            for (needle, kind) in [
                ("intrusion", "intrusion"),
                ("loiter", "loitering"),
                ("crowd", "crowd"),
                ("vacancy", "vacancy"),
                ("smoke", "smoke"),
                ("doorbell", "doorbell_ring"),
                ("package", "package"),
                ("parcel", "package"),
                ("glass", "glass_break"),
                ("bark", "bark"),
                ("cry", "cry"),
                ("pet", "pet"),
                ("plate", "plate"),
                ("face", "face"),
                ("vehicle", "vehicle"),
                ("person", "person"),
                ("tamper", "tamper"),
                ("pir", "pir"),
                ("motion", "motion"),
            ] {
                if s.contains(needle) {
                    return (kind, Some(raw.trim().to_string()));
                }
            }
            ("analytics", Some(raw.trim().to_string()))
        }
    }
}

pub async fn camera_event_hook(
    State(app): State<Arc<AppState>>,
    Path(token): Path<String>,
    Json(body): Json<Value>,
) -> R<Json<Value>> {
    let cam = {
        let conn = app.db.lock().unwrap();
        db::get_camera_by_event_token(&conn, &token)?
            .ok_or_else(|| ApiError::NotFound("unknown camera event token".into()))?
    };
    let obj = body.as_object();
    let raw_kind = ["kind", "event", "type", "eventType", "event_type"]
        .iter()
        .find_map(|k| body.get(k).and_then(|v| v.as_str()))
        .unwrap_or("analytics");
    let (kind, original) = normalize_event_kind(raw_kind);
    // Also inspect label/object/class for detector-style payloads.
    let label = ["label", "class", "object", "detection"]
        .iter()
        .find_map(|k| body.get(k).and_then(|v| v.as_str()))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let (kind, original) = match label {
        Some(l) if kind == "analytics" || kind == "motion" => {
            let (lkind, lorig) = normalize_event_kind(l);
            if lkind != "analytics" {
                (lkind, original.or(lorig))
            } else {
                (kind, original)
            }
        }
        _ => (kind, original),
    };
    let mut detail_parts: Vec<String> = Vec::new();
    if let Some(o) = original {
        detail_parts.push(format!("source={o}"));
    }
    if let Some(l) = label {
        detail_parts.push(format!("label={l}"));
    }
    for k in [
        "zone",
        "confidence",
        "text",
        "plate",
        "name",
        "vendor",
        "camera_name",
        "details",
    ] {
        if let Some(v) = body.get(k) {
            match v {
                Value::String(s) if !s.trim().is_empty() => {
                    detail_parts.push(format!("{k}={}", s.trim()))
                }
                Value::Number(n) => detail_parts.push(format!("{k}={n}")),
                _ => {}
            }
        }
    }
    if let Some(o) = obj
        && detail_parts.is_empty()
    {
        let compact: String = o
            .iter()
            .take(8)
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" ");
        detail_parts.push(compact.chars().take(300).collect());
    }
    let detail = if detail_parts.is_empty() {
        format!("{kind} event")
    } else {
        detail_parts.join(" ").chars().take(500).collect()
    };
    app.automation.send(crate::automation::Trigger::Event {
        camera_id: cam.id.clone(),
        kind: kind.to_string(),
        detail: detail.clone(),
        meta: None,
    });
    Ok(Json(json!({
        "ok": true,
        "camera_id": cam.id,
        "kind": kind,
        "detail": detail,
    })))
}

/// True when reports/passthrough treat `kind` as a counting analytics event.
pub fn is_counting_kind(kind: &str) -> bool {
    matches!(
        kind,
        "person"
            | "vehicle"
            | "face"
            | "plate"
            | "intrusion"
            | "loitering"
            | "crowd"
            | "vacancy"
            | "smoke"
    )
}

// ---- background worker: edge sync ----

pub fn spawn_worker(app: Arc<AppState>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let cams: Vec<Camera> = {
                let conn = app.db.lock().unwrap();
                db::list_cameras(&conn)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|c| {
                        c.edge_source
                            .as_deref()
                            .is_some_and(|s| !s.trim().is_empty())
                    })
                    .collect()
            };
            for cam in cams {
                let Some(src) = cam.edge_source.as_deref() else {
                    continue;
                };
                let src = std::path::PathBuf::from(src.trim());
                let dest = app.cfg.camera_dir(&cam.id);
                let conn = app.db.lock().unwrap();
                let copied = sync_edge_dir(&src, &dest, &cam, &conn, 5);
                if copied > 0 {
                    let _ = db::log_system(
                        &conn,
                        "system",
                        "edge_sync",
                        Some(&format!(
                            "camera {}: imported {copied} file(s) from {}",
                            cam.id,
                            src.display()
                        )),
                    );
                }
                drop(conn);
                if copied > 0 {
                    app.automation.send(crate::automation::Trigger::Event {
                        camera_id: cam.id.clone(),
                        kind: "edge".into(),
                        detail: format!("Synced {copied} edge recording file(s)"),
                        meta: None,
                    });
                }
            }
        }
    });
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/cameras/{id}/livecam",
            get(list_livecam_handler).post(create_livecam),
        )
        .route("/api/livecam/{id}", delete(delete_livecam))
        .route("/livecam/{token}", get(livecam_page))
        .route("/livecam/{token}/frame", post(livecam_frame))
        .route("/livecam/{token}/stream.mjpg", get(livecam_stream))
        .route(
            "/api/cameras/{id}/broadcast",
            get(get_broadcast)
                .post(start_broadcast)
                .delete(stop_broadcast_handler),
        )
        .route(
            "/api/cameras/{id}/timelapse",
            get(list_timelapse).delete(clear_timelapse),
        )
        .route("/api/cameras/{id}/timelapse/render", post(render_timelapse))
        .route("/hooks/camera/{token}", post(camera_event_hook))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_known_and_vendor_events() {
        assert_eq!(normalize_event_kind("MotionDetection").0, "motion");
        assert_eq!(
            normalize_event_kind("hikvision_smart_events_vehicle").0,
            "vehicle"
        );
        assert_eq!(normalize_event_kind("dahua_ivs_intrusion").0, "intrusion");
        assert_eq!(normalize_event_kind("axis_acap_loitering").0, "loitering");
        assert_eq!(normalize_event_kind("tamper").0, "tamper");
        assert_eq!(normalize_event_kind("PIR").0, "pir");
        assert_eq!(normalize_event_kind("license-plate").0, "plate");
        assert_eq!(normalize_event_kind("smoke").0, "smoke");
        let (k, orig) = normalize_event_kind("custom_weird");
        assert_eq!(k, "analytics");
        assert_eq!(orig.as_deref(), Some("custom_weird"));
    }

    #[test]
    fn broadcast_url_validation() {
        assert!(valid_broadcast_url("rtmp://a.rtmp.youtube.com/live2/key"));
        assert!(valid_broadcast_url("rtmps://live.example.com/app/stream"));
        assert!(!valid_broadcast_url("rtsp://camera/stream"));
        assert!(!valid_broadcast_url("rtmp://"));
        assert!(!valid_broadcast_url("rtmp://host/a b"));
        assert!(!valid_broadcast_url("http://x"));
    }

    #[test]
    fn broadcast_args_are_scheme_aware() {
        let rtmp = broadcast_args("rtmp://ingest/live", "tcp", "rtmp://out/live");
        assert!(!rtmp.iter().any(|a| a == "-rtsp_transport"));
        assert!(rtmp.contains(&"flv".to_string()));
        let rtsp_udp = broadcast_args("rtsp://cam/1", "udp", "rtmps://out/live");
        let pos = rtsp_udp
            .iter()
            .position(|a| a == "-rtsp_transport")
            .unwrap();
        assert_eq!(rtsp_udp[pos + 1], "udp");
    }

    #[test]
    fn edge_sync_copies_once() {
        let base = std::env::temp_dir().join(format!("rcam-edge-test-{}", uuid::Uuid::new_v4()));
        let src = base.join("sd");
        let dest = base.join("recordings").join("cam1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("20260101-000000.mp4"), b"edge-data").unwrap();
        let conn = db::open(FsPath::new(":memory:")).unwrap();
        let cam = Camera {
            id: "cam1".into(),
            name: "Edge".into(),
            rtsp_url: "rtsp://x/y".into(),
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
            edge_source: Some(src.to_string_lossy().to_string()),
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
            event_token: "tok".into(),
            ptz_auto_track: false,
            analytics_enabled: false,
            analytics_config: json!({}),
            fisheye_mode: String::new(),
            created_at: String::new(),
        };
        // First call copies + indexes as a main-stream recording with checksum.
        assert_eq!(sync_edge_dir(&src, &dest, &cam, &conn, 0), 1);
        assert!(dest.join("20260101-000000.mp4").exists());
        let recs = db::list_recordings(&conn, Some("cam1"), 10).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].stream, "main");
        assert!(recs[0].checksum.as_deref().is_some_and(|c| c.len() == 64));
        // Second call is a no-op.
        assert_eq!(sync_edge_dir(&src, &dest, &cam, &conn, 0), 0);
        let _ = std::fs::remove_dir_all(&base);
    }
}
