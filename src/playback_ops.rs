use std::io::Read;
use std::path::Path as FsPath;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::io::ReaderStream;

use crate::api::{
    ApiError, AppState, bad, log_op, require_camera_access, require_camera_priv, require_cap,
};
use crate::auth::{self, AuthUser};
use crate::db::{self, Recording};
use crate::recorder::scan_camera_recordings;

type R<T> = std::result::Result<T, ApiError>;

const SHARE_HTML: &str = include_str!("../web/share.html");

// ---- helpers ----

/// True when `s` can be used as a relative path inside the data directory
/// (no absolute paths, parent traversal, backslashes or NUL bytes).
pub fn safe_rel_path(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('/')
        && !s.contains('\\')
        && !s.contains('\0')
        && s.split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

pub fn sha256_file(path: &FsPath) -> anyhow::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn concat_list_line(path: &FsPath, base_dir: &FsPath) -> String {
    let rel = path
        .strip_prefix(base_dir)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| path.to_string_lossy().replace('\\', "/"));
    format!("file '{}'", rel.replace('\'', "'\\''"))
}

fn mp4_content_type(path: &FsPath) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("mkv") => "video/x-matroska",
        Some("ts") => "video/mp2t",
        _ => "video/mp4",
    }
}

/// Parse a single `Range: bytes=start-end` header into inclusive offsets.
pub fn parse_range(value: &str, len: u64) -> Option<(u64, u64)> {
    if len == 0 {
        return None;
    }
    let spec = value.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (a, b) = spec.split_once('-')?;
    if a.is_empty() {
        let suffix: u64 = b.trim().parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = len.saturating_sub(suffix);
        return Some((start, len - 1));
    }
    let start: u64 = a.trim().parse().ok()?;
    if start >= len {
        return None;
    }
    let end = if b.trim().is_empty() {
        len - 1
    } else {
        b.trim().parse::<u64>().ok()?.min(len - 1)
    };
    (end >= start).then_some((start, end))
}

fn safe_download_name(name: &str) -> String {
    name.chars()
        .filter(|c| !c.is_control() && !matches!(c, '"' | '\\' | '/' | '\r' | '\n'))
        .take(120)
        .collect()
}

pub(crate) async fn file_response(
    path: &FsPath,
    headers: &HeaderMap,
    download_name: Option<&str>,
) -> R<Response> {
    let meta = tokio::fs::metadata(path)
        .await
        .map_err(|_| ApiError::NotFound("recording file not found".into()))?;
    if !meta.is_file() {
        return Err(ApiError::NotFound("recording file not found".into()));
    }
    let len = meta.len();
    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    let (status, start, end) = match headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        Some(raw) => match parse_range(raw, len) {
            Some((s, e)) => (StatusCode::PARTIAL_CONTENT, s, e),
            None => {
                return Response::builder()
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header(header::CONTENT_RANGE, format!("bytes */{len}"))
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(Body::empty())
                    .map_err(|e| ApiError::Internal(e.into()));
            }
        },
        None => (StatusCode::OK, 0, len.saturating_sub(1)),
    };
    let count = if len == 0 { 0 } else { end - start + 1 };
    if start > 0 {
        file.seek(std::io::SeekFrom::Start(start))
            .await
            .map_err(|e| ApiError::Internal(e.into()))?;
    }
    let stream = ReaderStream::new(file.take(count));
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, mp4_content_type(path))
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, count.to_string())
        .header(header::CACHE_CONTROL, "no-store");
    if status == StatusCode::PARTIAL_CONTENT {
        builder = builder.header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{len}"));
    }
    if let Some(name) = download_name {
        builder = builder.header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}\"", safe_download_name(name)),
        );
    }
    builder
        .body(Body::from_stream(stream))
        .map_err(|e| ApiError::Internal(e.into()))
}

pub fn recording_file(app: &AppState, rel: &str) -> Option<std::path::PathBuf> {
    safe_rel_path(rel).then(|| app.cfg.data_dir.join(rel))
}

// ---- recording protection (password-protected downloads) ----

#[derive(Debug, Deserialize)]
struct ProtectReq {
    password: String,
}

fn protection_hash(conn: &Connection, recording_id: i64) -> anyhow::Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT password_hash FROM recording_protection WHERE recording_id = ?1",
            params![recording_id],
            |r| r.get::<_, String>(0),
        )
        .optional()?)
}

async fn set_protection(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(req): Json<ProtectReq>,
) -> R<Json<serde_json::Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "recordings")?;
    let pw = req.password;
    if !(4..=128).contains(&pw.chars().count()) {
        return Err(bad("protection password must be 4..=128 characters"));
    }
    let hash = auth::hash_password(&pw)?;
    let conn = app.db.lock().unwrap();
    let rec = db::get_recording(&conn, id)?
        .ok_or_else(|| ApiError::NotFound("recording not found".into()))?;
    require_camera_access(&conn, &user, &rec.camera_id)?;
    conn.execute(
        "INSERT INTO recording_protection (recording_id, password_hash, updated_by, updated_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(recording_id) DO UPDATE SET password_hash=excluded.password_hash, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
        params![id, hash, user.username, db::now()],
    )?;
    log_op(
        &conn,
        &user.username,
        "recording_protect",
        Some(&format!("recording {id}")),
    );
    Ok(Json(json!({ "recording_id": id, "protected": true })))
}

async fn clear_protection(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<Json<serde_json::Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "recordings")?;
    let conn = app.db.lock().unwrap();
    let rec = db::get_recording(&conn, id)?
        .ok_or_else(|| ApiError::NotFound("recording not found".into()))?;
    require_camera_access(&conn, &user, &rec.camera_id)?;
    let n = conn.execute(
        "DELETE FROM recording_protection WHERE recording_id = ?1",
        params![id],
    )?;
    if n > 0 {
        log_op(
            &conn,
            &user.username,
            "recording_unprotect",
            Some(&format!("recording {id}")),
        );
    }
    Ok(Json(json!({ "recording_id": id, "protected": false })))
}

async fn get_protection(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<Json<serde_json::Value>> {
    let conn = app.db.lock().unwrap();
    let rec = db::get_recording(&conn, id)?
        .ok_or_else(|| ApiError::NotFound("recording not found".into()))?;
    require_camera_priv(&conn, &user, &rec.camera_id, auth::PRIV_PLAYBACK)?;
    let protected = protection_hash(&conn, id)?.is_some();
    Ok(Json(json!({ "recording_id": id, "protected": protected })))
}

// ---- downloads (password + watermark) ----

#[derive(Debug, Default, Deserialize)]
struct DownloadQuery {
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    watermark: Option<String>,
}

fn drawtext_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace(':', "\\:")
        .replace(['\'', '%'], "")
}

fn watermark_filter(camera_name: &str, watermark_text: &str) -> String {
    let label = if watermark_text.trim().is_empty() {
        format!("rcam · {camera_name} · {}", watermark_text_time())
    } else {
        watermark_text.trim().to_string()
    };
    format!(
        "drawtext=text='{}':x=w-tw-16:y=h-th-16:fontsize=18:fontcolor=white@0.85:box=1:boxcolor=black@0.45",
        drawtext_escape(&label)
    )
}

fn watermark_text_time() -> String {
    Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

/// Watermark download filter: caller text, else `rcam · <camera> · <UTC time>`.
pub fn watermark_burn_filter(camera_name: &str, text: &str) -> String {
    watermark_filter(camera_name, text)
}

pub(crate) fn collect_protection(
    conn: &Connection,
    recording_ids: &[i64],
) -> anyhow::Result<Vec<(i64, String)>> {
    let mut out = Vec::new();
    for &id in recording_ids {
        if let Some(hash) = protection_hash(conn, id)? {
            out.push((id, hash));
        }
    }
    Ok(out)
}

async fn download_recording(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    Query(q): Query<DownloadQuery>,
) -> R<Response> {
    let (rec, cam_name, protected) = {
        let conn = app.db.lock().unwrap();
        let rec = db::get_recording(&conn, id)?
            .ok_or_else(|| ApiError::NotFound("recording not found".into()))?;
        require_camera_priv(&conn, &user, &rec.camera_id, auth::PRIV_PLAYBACK)?;
        let protected = collect_protection(&conn, &[id])?;
        let cam_name = db::get_camera(&conn, &rec.camera_id)?
            .map(|c| c.name)
            .unwrap_or_else(|| rec.camera_id.clone());
        (rec, cam_name, protected)
    };
    let supplied = q.password.as_deref().or_else(|| {
        headers
            .get("x-download-password")
            .and_then(|v| v.to_str().ok())
    });
    crate::forensics::require_unprotected(protected, supplied).await?;
    let path = recording_file(&app, &rec.path)
        .ok_or_else(|| ApiError::NotFound("recording file not found".into()))?;
    if !path.exists() {
        return Err(ApiError::NotFound("recording file not found".into()));
    }
    let base = FsPath::new(&rec.path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("recording.mp4")
        .to_string();
    if q.watermark
        .as_deref()
        .is_some_and(|v| matches!(v, "1" | "true" | "yes"))
    {
        let tmp = app
            .cfg
            .data_dir
            .join("tmp")
            .join(format!("wm-{}.mp4", uuid::Uuid::new_v4().simple()));
        if let Some(parent) = tmp.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| ApiError::Internal(e.into()))?;
        }
        let filter = watermark_burn_filter(&cam_name, "");
        let out = tokio::process::Command::new(&app.cfg.ffmpeg_path)
            .args(["-hide_banner", "-loglevel", "error", "-y", "-i"])
            .arg(&path)
            .args(["-vf", &filter])
            .args([
                "-c:v",
                "libx264",
                "-preset",
                "veryfast",
                "-pix_fmt",
                "yuv420p",
                "-c:a",
                "copy",
                "-movflags",
                "+faststart",
            ])
            .arg(&tmp)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output()
            .await
            .map_err(|e| ApiError::Internal(anyhow::anyhow!("spawn ffmpeg: {e}")))?;
        if !out.status.success() {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(ApiError::BadGateway(format!(
                "watermark render failed: {}",
                String::from_utf8_lossy(&out.stderr)
                    .chars()
                    .take(300)
                    .collect::<String>()
            )));
        }
        let bytes = tokio::fs::read(&tmp)
            .await
            .map_err(|e| ApiError::Internal(e.into()))?;
        let _ = tokio::fs::remove_file(&tmp).await;
        let name = format!("wm-{base}");
        return Response::builder()
            .header(header::CONTENT_TYPE, "video/mp4")
            .header(header::CONTENT_LENGTH, bytes.len().to_string())
            .header(
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{}\"", safe_download_name(&name)),
            )
            .body(Body::from(bytes))
            .map_err(|e| ApiError::Internal(e.into()));
    }
    {
        let conn = app.db.lock().unwrap();
        log_op(
            &conn,
            &user.username,
            "recording_download",
            Some(&format!("recording {id}")),
        );
    }
    file_response(&path, &headers, Some(&base)).await
}

// ---- share links ----

#[derive(Debug, Deserialize)]
struct NewShareLink {
    recording_id: i64,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    download_password: Option<String>,
    #[serde(default)]
    expires_in_hours: Option<i64>,
    #[serde(default)]
    max_views: Option<i64>,
}

#[derive(Debug, serde::Serialize)]
pub struct ShareLink {
    pub id: i64,
    pub token: String,
    pub recording_id: Option<i64>,
    pub camera_id: Option<String>,
    pub protected: bool,
    pub expires_at: Option<String>,
    pub max_views: i64,
    pub views: i64,
    pub revoked: bool,
    pub created_by: String,
    pub created_at: String,
    pub url: String,
}

const SHARE_COLS: &str = "id, token, recording_id, camera_id, password_hash, expires_at, max_views, views, revoked, created_by, created_at";

fn row_to_share(r: &rusqlite::Row) -> rusqlite::Result<ShareLink> {
    let token: String = r.get(1)?;
    let hash: Option<String> = r.get(4)?;
    Ok(ShareLink {
        id: r.get(0)?,
        url: format!("/share/{token}"),
        token,
        recording_id: r.get(2)?,
        camera_id: r.get(3)?,
        protected: hash.is_some_and(|h| !h.is_empty()),
        expires_at: r.get(5)?,
        max_views: r.get(6)?,
        views: r.get(7)?,
        revoked: r.get::<_, i64>(8)? != 0,
        created_by: r.get(9)?,
        created_at: r.get(10)?,
    })
}

fn get_share(conn: &Connection, token: &str) -> anyhow::Result<Option<ShareLink>> {
    Ok(conn
        .query_row(
            &format!("SELECT {SHARE_COLS} FROM share_links WHERE token = ?1"),
            params![token],
            row_to_share,
        )
        .optional()?)
}

/// Validate a share link public availability: not revoked, not expired, and
/// view limit not reached. Returns a machine-readable reason on failure.
pub fn share_status(link: &ShareLink, now: DateTime<Utc>) -> Result<(), &'static str> {
    if link.revoked {
        return Err("revoked");
    }
    if let Some(exp) = link.expires_at.as_deref()
        && let Ok(t) = DateTime::parse_from_rfc3339(exp)
        && now > t.with_timezone(&Utc)
    {
        return Err("expired");
    }
    if link.max_views > 0 && link.views >= link.max_views {
        return Err("view limit reached");
    }
    Ok(())
}

async fn create_share(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    headers: HeaderMap,
    Json(req): Json<NewShareLink>,
) -> R<(StatusCode, Json<ShareLink>)> {
    require_cap(&user, user.role.can_manage_cameras(), "recordings")?;
    let pw_hash = match req.password.as_deref().filter(|p| !p.is_empty()) {
        Some(p) => {
            if !(4..=128).contains(&p.chars().count()) {
                return Err(bad("share password must be 4..=128 characters"));
            }
            Some(auth::hash_password(p)?)
        }
        None => None,
    };
    let expires = match req.expires_in_hours {
        Some(h) if h > 0 => {
            if h > 24 * 365 {
                return Err(bad("expires_in_hours must be <= 8760"));
            }
            Some(
                (Utc::now() + chrono::Duration::hours(h))
                    .to_rfc3339_opts(SecondsFormat::Secs, true),
            )
        }
        Some(h) if h < 0 => return Err(bad("expires_in_hours must be >= 0")),
        _ => None,
    };
    let max_views = req.max_views.unwrap_or(0);
    if !(0..=1_000_000).contains(&max_views) {
        return Err(bad("max_views must be 0..=1000000"));
    }
    let (rec, protected) = {
        let conn = app.db.lock().unwrap();
        let rec = db::get_recording(&conn, req.recording_id)?
            .ok_or_else(|| ApiError::NotFound("recording not found".into()))?;
        require_camera_priv(&conn, &user, &rec.camera_id, auth::PRIV_PLAYBACK)?;
        let protected = collect_protection(&conn, &[rec.id])?;
        (rec, protected)
    };
    let supplied_pw = req.download_password.as_deref().or_else(|| {
        headers
            .get("x-download-password")
            .and_then(|v| v.to_str().ok())
    });
    crate::forensics::require_unprotected(protected, supplied_pw).await?;
    let conn = app.db.lock().unwrap();
    let token = uuid::Uuid::new_v4().simple().to_string();
    conn.execute(
        "INSERT INTO share_links (token, recording_id, camera_id, password_hash, expires_at, max_views, views, revoked, created_by, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7, ?8)",
        params![token, rec.id, rec.camera_id, pw_hash, expires, max_views, user.username, db::now()],
    )?;
    let id = conn.last_insert_rowid();
    log_op(
        &conn,
        &user.username,
        "share_link_create",
        Some(&format!("recording {} ({id})", rec.id)),
    );
    let link = conn
        .query_row(
            &format!("SELECT {SHARE_COLS} FROM share_links WHERE id = ?1"),
            params![id],
            row_to_share,
        )
        .map_err(|e| ApiError::Internal(e.into()))?;
    Ok((StatusCode::CREATED, Json(link)))
}

async fn list_shares(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Vec<ShareLink>>> {
    require_cap(&user, user.role.can_manage_cameras(), "recordings")?;
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare(&format!(
        "SELECT {SHARE_COLS} FROM share_links ORDER BY id DESC"
    ))?;
    let all = stmt
        .query_map([], row_to_share)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let visible: Vec<ShareLink> = all
        .into_iter()
        .filter(|l| {
            l.camera_id
                .as_deref()
                .is_some_and(|c| auth::privilege_for(&conn, &user, c) & auth::PRIV_PLAYBACK != 0)
        })
        .collect();
    Ok(Json(visible))
}

async fn revoke_share(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<Json<serde_json::Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "recordings")?;
    let conn = app.db.lock().unwrap();
    let cam: Option<String> = conn
        .query_row(
            "SELECT camera_id FROM share_links WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(cam) = cam else {
        return Err(ApiError::NotFound("share link not found".into()));
    };
    require_camera_access(&conn, &user, &cam)?;
    conn.execute(
        "UPDATE share_links SET revoked = 1 WHERE id = ?1",
        params![id],
    )?;
    log_op(
        &conn,
        &user.username,
        "share_link_revoke",
        Some(&format!("share {id}")),
    );
    Ok(Json(json!({ "id": id, "revoked": true })))
}

// ---- public share endpoints (no auth; token is the credential) ----

async fn share_page(Path(_token): Path<String>) -> Html<&'static str> {
    Html(SHARE_HTML)
}

fn share_lookup_error(status: &'static str) -> ApiError {
    match status {
        "revoked" => ApiError::NotFound("share link revoked".into()),
        "expired" => ApiError::Forbidden("share link expired".into()),
        other => ApiError::Forbidden(format!("share link unavailable: {other}")),
    }
}

async fn share_meta(
    State(app): State<Arc<AppState>>,
    Path(token): Path<String>,
) -> R<Json<serde_json::Value>> {
    let conn = app.db.lock().unwrap();
    let link = get_share(&conn, &token)?
        .ok_or_else(|| ApiError::NotFound("share link not found".into()))?;
    share_status(&link, Utc::now()).map_err(share_lookup_error)?;
    let rec = match link.recording_id {
        Some(id) => db::get_recording(&conn, id)?,
        None => None,
    };
    let started_at = rec.as_ref().map(|r| r.started_at.clone());
    let size = rec.as_ref().map(|r| r.size).unwrap_or(0);
    let camera_name = link
        .camera_id
        .as_deref()
        .and_then(|c| db::get_camera(&conn, c).ok().flatten())
        .map(|c| c.name)
        .unwrap_or_else(|| "Camera".into());
    Ok(Json(json!({
        "camera_name": camera_name,
        "started_at": started_at,
        "size": size,
        "has_password": link.protected,
        "expires_at": link.expires_at,
        "remaining_views": if link.max_views > 0 { (link.max_views - link.views).max(0) } else { -1 },
    })))
}

#[derive(Debug, Default, Deserialize)]
struct ShareQuery {
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    download: Option<String>,
}

// ---- merge clips ----

#[derive(Debug, Deserialize)]
struct MergeReq {
    recording_ids: Vec<i64>,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TranscodeReq {
    recording_id: i64,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    video_codec: Option<String>,
    #[serde(default)]
    audio_codec: Option<String>,
    #[serde(default)]
    scale_height: Option<u32>,
}

/// Validate and normalize converter options. `scale_height` is clamped to
/// 144..=2160 (0/None = keep source). Returns (container, vcodec, acodec, scale).
pub fn validate_transcode(
    format: Option<&str>,
    video_codec: Option<&str>,
    audio_codec: Option<&str>,
    scale_height: Option<u32>,
) -> Result<(String, String, String, Option<u32>), String> {
    let format = match format.unwrap_or("mp4").trim().to_ascii_lowercase().as_str() {
        "" | "mp4" => "mp4".to_string(),
        "mkv" => "mkv".to_string(),
        other => return Err(format!("unsupported container: {other}")),
    };
    let vcodec = match video_codec
        .unwrap_or("h264")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "h264" | "libx264" => "libx264".to_string(),
        "hevc" | "h265" | "libx265" => "libx265".to_string(),
        "copy" => "copy".to_string(),
        other => return Err(format!("unsupported video codec: {other}")),
    };
    let acodec = match audio_codec
        .unwrap_or("aac")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "aac" => "aac".to_string(),
        "copy" => "copy".to_string(),
        "none" | "noaudio" => "none".to_string(),
        other => return Err(format!("unsupported audio codec: {other}")),
    };
    let scale = match scale_height {
        None | Some(0) => None,
        Some(h) if (144..=2160).contains(&h) => Some(h),
        Some(_) => return Err("scale_height must be 144..=2160".into()),
    };
    Ok((format, vcodec, acodec, scale))
}

fn transcode_ffmpeg_args(vcodec: &str, acodec: &str, scale: Option<u32>) -> Vec<String> {
    let mut args: Vec<String> = ["-hide_banner", "-loglevel", "error", "-y"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    args.extend(["-i", "IN"].iter().map(|s| s.to_string()));
    if let Some(h) = scale {
        args.extend(
            ["-vf", &format!("scale=-2:{h}")]
                .iter()
                .map(|s| s.to_string()),
        );
    }
    args.extend(["-c:v", vcodec].iter().map(|s| s.to_string()));
    if vcodec == "libx264" {
        args.extend(["-preset", "veryfast", "-pix_fmt", "yuv420p"].map(String::from));
    }
    match acodec {
        "none" => args.push("-an".into()),
        other => args.extend(["-c:a", other].map(String::from)),
    }
    args
}

// ---- verify + sync ----

async fn verify_recording(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<Json<serde_json::Value>> {
    let (rec, cam_name) = {
        let conn = app.db.lock().unwrap();
        let rec = db::get_recording(&conn, id)?
            .ok_or_else(|| ApiError::NotFound("recording not found".into()))?;
        require_camera_priv(&conn, &user, &rec.camera_id, auth::PRIV_PLAYBACK)?;
        (rec, String::new())
    };
    let _ = cam_name;
    let path = recording_file(&app, &rec.path)
        .ok_or_else(|| ApiError::NotFound("recording file not found".into()))?;
    if !path.exists() {
        return Err(ApiError::NotFound("recording file not found".into()));
    }
    let actual = tokio::task::spawn_blocking(move || sha256_file(&path))
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("checksum task: {e}")))?
        .map_err(ApiError::Internal)?;
    let mut conn = app.db.lock().unwrap();
    let expected = rec.checksum.clone();
    let result = match expected {
        Some(exp) if !exp.is_empty() => {
            let ok = exp.eq_ignore_ascii_case(&actual);
            let detail = if ok {
                format!("recording {id} checksum ok")
            } else {
                format!("recording {id} checksum mismatch: expected {exp}, got {actual}")
            };
            log_op(
                &conn,
                &user.username,
                if ok {
                    "recording_verify_ok"
                } else {
                    "recording_verify_mismatch"
                },
                Some(&detail),
            );
            json!({ "recording_id": id, "ok": ok, "expected": exp, "actual": actual, "stored": true })
        }
        _ => {
            db::update_recording_checksum(&conn, id, &actual)?;
            log_op(
                &conn,
                &user.username,
                "recording_checksum_store",
                Some(&format!("recording {id}")),
            );
            json!({ "recording_id": id, "ok": true, "expected": null, "actual": actual, "stored": false })
        }
    };
    // keep mut warning-free without extra work
    let _ = &mut conn;
    Ok(Json(result))
}

async fn verify_all_recordings(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<serde_json::Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "recordings")?;
    let recs = {
        let conn = app.db.lock().unwrap();
        let all = db::all_recordings(&conn)?;
        all.into_iter()
            .filter(|r| auth::privilege_for(&conn, &user, &r.camera_id) & auth::PRIV_PLAYBACK != 0)
            .collect::<Vec<_>>()
    };
    let mut checked = 0u64;
    let mut mismatches = Vec::new();
    let mut missing = Vec::new();
    for rec in recs {
        let Some(path) = recording_file(&app, &rec.path) else {
            missing.push(rec.id);
            continue;
        };
        if !path.exists() {
            if !rec.archived {
                missing.push(rec.id);
            }
            continue;
        }
        let actual = tokio::task::spawn_blocking(move || sha256_file(&path))
            .await
            .map_err(|e| ApiError::Internal(anyhow::anyhow!("checksum task: {e}")))?
            .map_err(ApiError::Internal)?;
        checked += 1;
        let conn = app.db.lock().unwrap();
        match rec.checksum.as_deref().filter(|c| !c.is_empty()) {
            Some(exp) if !exp.eq_ignore_ascii_case(&actual) => mismatches.push(json!({
                "recording_id": rec.id,
                "expected": exp,
                "actual": actual,
            })),
            Some(_) => {}
            None => {
                if rec.archived {
                    continue;
                }
                db::update_recording_checksum(&conn, rec.id, &actual)?;
            }
        }
    }
    Ok(Json(json!({
        "checked": checked,
        "mismatches": mismatches,
        "missing": missing,
        "ok": mismatches.is_empty() && missing.is_empty(),
    })))
}

async fn sync_recordings(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<serde_json::Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "recordings")?;
    let (indexed, pruned) = sync_all(&app)?;
    {
        let conn = app.db.lock().unwrap();
        log_op(
            &conn,
            &user.username,
            "recording_sync",
            Some(&format!("indexed {indexed}, pruned {pruned}")),
        );
    }
    Ok(Json(json!({ "indexed": indexed, "pruned": pruned })))
}

/// Reconcile recordings index with files on disk in both directions:
/// indexes new segment files and removes rows whose file vanished (except
/// archived rows, whose local copy was deleted on purpose after upload).
pub fn sync_all(app: &AppState) -> anyhow::Result<(usize, usize)> {
    let mut indexed = 0usize;
    let cameras = {
        let conn = app.db.lock().unwrap();
        db::list_cameras(&conn)?
    };
    for cam in &cameras {
        let dir = app.cfg.camera_dir(&cam.id);
        let conn = app.db.lock().unwrap();
        indexed += scan_camera_recordings(&dir, &cam.id, &conn, 0)?;
    }
    if !crate::storage_ops::is_volume_online(app) {
        return Ok((indexed, 0));
    }
    let conn = app.db.lock().unwrap();
    let recs = db::all_recordings(&conn)?;
    let mut prune_ids = Vec::new();
    for r in &recs {
        if r.archived || r.locked {
            continue;
        }
        let exists = recording_file(app, &r.path).is_some_and(|p| p.exists());
        if !exists {
            prune_ids.push(r.id);
        }
    }
    let pruned = db::delete_recordings_by_id(&conn, &prune_ids)? as usize;
    Ok((indexed, pruned))
}

// ---- share media + merge (completed below) ----

async fn share_media_inner(
    app: &AppState,
    token: &str,
    headers: &HeaderMap,
    q: &ShareQuery,
) -> R<Response> {
    let (link, rec, link_hash) = {
        let conn = app.db.lock().unwrap();
        let link = get_share(&conn, token)?
            .ok_or_else(|| ApiError::NotFound("share link not found".into()))?;
        share_status(&link, Utc::now()).map_err(share_lookup_error)?;
        let hash: Option<String> = conn
            .query_row(
                "SELECT password_hash FROM share_links WHERE token = ?1",
                params![token],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let rec = match link.recording_id {
            Some(id) => db::get_recording(&conn, id)?
                .ok_or_else(|| ApiError::NotFound("recording not found".into()))?,
            None => return Err(ApiError::NotFound("share link has no recording".into())),
        };
        (link, rec, hash)
    };
    if let Some(hash) = link_hash.filter(|h| !h.is_empty()) {
        let supplied = q
            .password
            .as_deref()
            .or_else(|| {
                headers
                    .get("x-share-password")
                    .and_then(|v| v.to_str().ok())
            })
            .unwrap_or("");
        if supplied.is_empty() {
            return Err(ApiError::Forbidden("share link requires a password".into()));
        }
        if !auth::verify_password(supplied, &hash) {
            return Err(ApiError::Forbidden("incorrect share password".into()));
        }
    }
    let path = recording_file(app, &rec.path)
        .ok_or_else(|| ApiError::NotFound("recording file not found".into()))?;
    if !path.exists() {
        return Err(ApiError::NotFound("recording file not found".into()));
    }
    {
        let conn = app.db.lock().unwrap();
        conn.execute(
            "UPDATE share_links SET views = views + 1 WHERE token = ?1",
            params![token],
        )?;
    }
    let base = FsPath::new(&rec.path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("recording.mp4")
        .to_string();
    let download = q
        .download
        .as_deref()
        .is_some_and(|v| matches!(v, "1" | "true" | "yes"));
    let name = download.then_some(base.as_str());
    let _ = &link;
    file_response(&path, headers, name).await
}

async fn start_merge(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    headers: HeaderMap,
    Json(req): Json<MergeReq>,
) -> R<(StatusCode, Json<serde_json::Value>)> {
    require_cap(&user, user.role.can_manage_cameras(), "recordings")?;
    if req.recording_ids.len() < 2 || req.recording_ids.len() > 50 {
        return Err(bad("merge needs 2..=50 recordings"));
    }
    let mut recs: Vec<Recording> = Vec::new();
    let protected = {
        let conn = app.db.lock().unwrap();
        let mut seen = std::collections::HashSet::new();
        for id in &req.recording_ids {
            if !seen.insert(*id) {
                return Err(bad(format!("duplicate recording id {id}")));
            }
            let rec = db::get_recording(&conn, *id)?
                .ok_or_else(|| ApiError::NotFound(format!("recording {id} not found")))?;
            require_camera_priv(&conn, &user, &rec.camera_id, auth::PRIV_PLAYBACK)?;
            recs.push(rec);
        }
        collect_protection(&conn, &req.recording_ids)?
    };
    let supplied_pw = req.password.as_deref().or_else(|| {
        headers
            .get("x-download-password")
            .and_then(|v| v.to_str().ok())
    });
    crate::forensics::require_unprotected(protected, supplied_pw).await?;
    recs.sort_by(|a, b| a.started_at.cmp(&b.started_at).then(a.id.cmp(&b.id)));
    let cam_id = recs[0].camera_id.clone();
    let out_dir = app.cfg.camera_dir(&cam_id);
    tokio::fs::create_dir_all(&out_dir)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    let tmp_dir = app.cfg.data_dir.join("tmp");
    tokio::fs::create_dir_all(&tmp_dir)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    let list_path = tmp_dir.join(format!("merge-{}.txt", uuid::Uuid::new_v4().simple()));
    let mut lines = Vec::new();
    for r in &recs {
        let p = recording_file(&app, &r.path).ok_or_else(|| bad("invalid recording path"))?;
        if !p.exists() {
            return Err(ApiError::NotFound(format!(
                "recording {} file missing",
                r.id
            )));
        }
        let canon = p.canonicalize().unwrap_or(p);
        lines.push(concat_list_line(&canon, &app.cfg.data_dir));
    }
    tokio::fs::write(&list_path, lines.join("\n") + "\n")
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    let name = format!("merged-{}.mp4", Utc::now().format("%Y%m%d-%H%M%S"));
    let out = out_dir.join(&name);
    let result = tokio::process::Command::new(&app.cfg.ffmpeg_path)
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-y",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
        ])
        .arg(&list_path)
        .args(["-c", "copy", "-movflags", "+faststart"])
        .arg(&out)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output()
        .await;
    let _ = tokio::fs::remove_file(&list_path).await;
    let result = result.map_err(|e| ApiError::Internal(anyhow::anyhow!("spawn ffmpeg: {e}")))?;
    if !result.status.success() {
        let _ = tokio::fs::remove_file(&out).await;
        return Err(ApiError::BadGateway(format!(
            "merge failed: {}",
            String::from_utf8_lossy(&result.stderr)
                .chars()
                .take(300)
                .collect::<String>()
        )));
    }
    let conn = app.db.lock().unwrap();
    let _ = scan_camera_recordings(&out_dir, &cam_id, &conn, 0);
    let rel = format!("recordings/{cam_id}/{name}");
    let merged = conn
        .query_row(
            "SELECT id FROM recordings WHERE path = ?1",
            params![rel],
            |r| r.get::<_, i64>(0),
        )
        .optional()?;
    log_op(
        &conn,
        &user.username,
        "recording_merge",
        Some(&format!("{name} from {} clips", recs.len())),
    );
    let url = crate::totp::media_url_for(
        &app.media_secret,
        &rel,
        chrono::Utc::now().timestamp(),
        3600,
    );
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": merged,
            "path": rel,
            "url": url,
            "source_ids": req.recording_ids,
            "size": std::fs::metadata(&out).map(|m| m.len()).unwrap_or(0),
        })),
    ))
}

async fn transcode_recording(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    headers: HeaderMap,
    Json(req): Json<TranscodeReq>,
) -> R<(StatusCode, Json<serde_json::Value>)> {
    require_cap(&user, user.role.can_manage_cameras(), "recordings")?;
    let (fmt, vcodec, acodec, scale) = validate_transcode(
        req.format.as_deref(),
        req.video_codec.as_deref(),
        req.audio_codec.as_deref(),
        req.scale_height,
    )
    .map_err(bad)?;
    let (rec, protected) = {
        let conn = app.db.lock().unwrap();
        let rec = db::get_recording(&conn, req.recording_id)?
            .ok_or_else(|| ApiError::NotFound("recording not found".into()))?;
        require_camera_priv(&conn, &user, &rec.camera_id, auth::PRIV_PLAYBACK)?;
        let protected = collect_protection(&conn, &[rec.id])?;
        (rec, protected)
    };
    let supplied_pw = req.password.as_deref().or_else(|| {
        headers
            .get("x-download-password")
            .and_then(|v| v.to_str().ok())
    });
    crate::forensics::require_unprotected(protected, supplied_pw).await?;
    let input = recording_file(&app, &rec.path)
        .ok_or_else(|| ApiError::NotFound("recording file not found".into()))?;
    if !input.exists() {
        return Err(ApiError::NotFound("recording file not found".into()));
    }
    let out_dir = app.cfg.camera_dir(&rec.camera_id);
    tokio::fs::create_dir_all(&out_dir)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    let name = format!("conv-{}.{}", Utc::now().format("%Y%m%d-%H%M%S"), fmt);
    let out = out_dir.join(&name);
    let args = transcode_ffmpeg_args(&vcodec, &acodec, scale);
    let mut cmd = tokio::process::Command::new(&app.cfg.ffmpeg_path);
    for a in args {
        if a == "IN" {
            cmd.arg(&input);
        } else {
            cmd.arg(a);
        }
    }
    if fmt == "mp4" {
        cmd.args(["-movflags", "+faststart"]);
    }
    let result = cmd
        .arg(&out)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("spawn ffmpeg: {e}")))?;
    if !result.status.success() {
        let _ = tokio::fs::remove_file(&out).await;
        return Err(ApiError::BadGateway(format!(
            "transcode failed: {}",
            String::from_utf8_lossy(&result.stderr)
                .chars()
                .take(300)
                .collect::<String>()
        )));
    }
    let conn = app.db.lock().unwrap();
    let _ = scan_camera_recordings(&out_dir, &rec.camera_id, &conn, 0);
    let rel = format!("recordings/{}/{name}", rec.camera_id);
    let id = conn
        .query_row(
            "SELECT id FROM recordings WHERE path = ?1",
            params![rel],
            |r| r.get::<_, i64>(0),
        )
        .optional()?;
    log_op(
        &conn,
        &user.username,
        "recording_transcode",
        Some(&format!(
            "recording {} -> {name} ({vcodec}/{acodec})",
            rec.id
        )),
    );
    let url = crate::totp::media_url_for(
        &app.media_secret,
        &rel,
        chrono::Utc::now().timestamp(),
        3600,
    );
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "path": rel,
            "url": url,
            "format": fmt,
            "video_codec": vcodec,
            "audio_codec": acodec,
        })),
    ))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/recordings/{id}/protect",
            put(set_protection).delete(clear_protection),
        )
        .route("/api/recordings/{id}/protection", get(get_protection))
        .route("/api/recordings/{id}/download", get(download_recording))
        .route("/api/recordings/{id}/verify", post(verify_recording))
        .route("/api/recordings/verify-all", post(verify_all_recordings))
        .route("/api/recordings/sync", post(sync_recordings))
        .route("/api/recordings/merge", post(start_merge))
        .route("/api/share-links", get(list_shares).post(create_share))
        .route(
            "/api/share-links/{id}",
            post(revoke_share).delete(revoke_share),
        )
        .route("/share/{token}", get(share_page))
        .route("/share/{token}/meta", get(share_meta))
        .route("/share/{token}/media", get(share_media_inner_handler))
        .route("/api/tools/transcode", post(transcode_recording))
}

async fn share_media_inner_handler(
    State(app): State<Arc<AppState>>,
    Path(token): Path<String>,
    headers: HeaderMap,
    Query(q): Query<ShareQuery>,
) -> R<Response> {
    share_media_inner(&app, &token, &headers, &q).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_safety() {
        assert!(safe_rel_path("recordings/cam1/a.mp4"));
        assert!(!safe_rel_path("../etc/passwd"));
        assert!(!safe_rel_path("/abs/path"));
        assert!(!safe_rel_path("a\\b"));
        assert!(!safe_rel_path("a//b"));
        assert!(!safe_rel_path(""));
    }

    #[test]
    fn range_parsing() {
        assert_eq!(parse_range("bytes=0-99", 1000), Some((0, 99)));
        assert_eq!(parse_range("bytes=100-", 1000), Some((100, 999)));
        assert_eq!(parse_range("bytes=-100", 1000), Some((900, 999)));
        assert_eq!(parse_range("bytes=500-9999", 1000), Some((500, 999)));
        assert_eq!(parse_range("bytes=1000-", 1000), None);
        assert_eq!(parse_range("bytes=0-1,3-4", 1000), None);
        assert_eq!(parse_range("items=0-1", 1000), None);
        assert_eq!(parse_range("bytes=5-2", 1000), None);
    }

    #[test]
    fn concat_lines_escape_quotes() {
        let base = FsPath::new("/data");
        let line = concat_list_line(FsPath::new("/data/recordings/cam/a'b.mp4"), base);
        assert_eq!(line, "file 'recordings/cam/a'\\''b.mp4'");
    }

    #[test]
    fn watermark_filter_escapes() {
        let f = watermark_burn_filter("Front: Door", "hello 'world' 100%");
        assert!(f.contains("drawtext=text='hello world 100%'") || f.contains("hello world 100"));
        assert!(f.starts_with("drawtext="));
        assert!(f.contains("x=w-tw-16"));
    }

    #[test]
    fn transcode_validation() {
        assert_eq!(
            validate_transcode(None, None, None, None).unwrap(),
            ("mp4".into(), "libx264".into(), "aac".into(), None)
        );
        assert_eq!(
            validate_transcode(Some("mkv"), Some("hevc"), Some("none"), Some(720)).unwrap(),
            ("mkv".into(), "libx265".into(), "none".into(), Some(720))
        );
        assert!(validate_transcode(Some("avi"), None, None, None).is_err());
        assert!(validate_transcode(None, Some("vp9"), None, None).is_err());
        assert!(validate_transcode(None, None, None, Some(100)).is_err());
        let args = transcode_ffmpeg_args("libx264", "aac", Some(480));
        assert!(args.contains(&"-vf".to_string()));
        assert!(args.contains(&"scale=-2:480".to_string()));
        assert!(args.contains(&"libx264".to_string()));
        let args = transcode_ffmpeg_args("copy", "none", None);
        assert!(args.contains(&"-an".to_string()));
    }

    #[test]
    fn sha256_matches_known_vector() {
        let dir = std::env::temp_dir().join(format!("rcam-sha-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("abc.bin");
        std::fs::write(&p, b"abc").unwrap();
        // SHA-256("abc")
        assert_eq!(
            sha256_file(&p).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn share_status_checks() {
        let mut link = ShareLink {
            id: 1,
            token: "t".into(),
            recording_id: Some(1),
            camera_id: Some("cam".into()),
            protected: false,
            expires_at: None,
            max_views: 2,
            views: 0,
            revoked: false,
            created_by: "admin".into(),
            created_at: String::new(),
            url: "/share/t".into(),
        };
        let now = Utc::now();
        assert!(share_status(&link, now).is_ok());
        link.views = 2;
        assert!(share_status(&link, now).is_err());
        link.max_views = 0;
        link.revoked = true;
        assert_eq!(share_status(&link, now), Err("revoked"));
        link.revoked = false;
        link.expires_at = Some("2020-01-01T00:00:00Z".into());
        assert_eq!(share_status(&link, now), Err("expired"));
    }
}
