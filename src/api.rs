use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Extension, Json, Router};
use bytes::Bytes as RawBytes;
use chrono::Local;
use rusqlite::Connection;
use serde_json::json;
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

use crate::auth::{
    self, hash_password, require_auth, AuthUser, Role, TokenStore, PRIV_ALL, PRIV_LIVE,
    PRIV_PLAYBACK, PRIV_RECORD, PRIV_SNAPSHOT,
};
use crate::automation::{self, RuleInput, Trigger};
use crate::config::Config;
use crate::db::{
    self, Camera, EmailSettings, NotificationRule, Permission, PushSettings, Recording, Webhook,
};
use crate::media;
use crate::motion::MotionManager;
use crate::notify;
use crate::recorder::{desired_mode, scan_camera_recordings, RecorderManager};
use crate::schedule;

const SECRET_MASK: &str = "********";

pub struct AppState {
    pub cfg: Config,
    pub db: Arc<Mutex<Connection>>,
    pub tokens: TokenStore,
    pub recorder: Arc<RecorderManager>,
    pub motion: Arc<MotionManager>,
    pub automation: automation::Automation,
    pub http: reqwest::Client,
}

impl AppState {
    pub fn new(cfg: Config) -> Result<(Arc<AppState>, mpsc::UnboundedReceiver<Trigger>)> {
        std::fs::create_dir_all(&cfg.data_dir)?;
        std::fs::create_dir_all(cfg.recordings_dir())?;
        std::fs::create_dir_all(cfg.data_dir.join("snapshots"))?;
        std::fs::create_dir_all(cfg.data_dir.join("prebuffer"))?;
        let conn = db::open(&cfg.data_dir.join("rcam.db"))?;
        // Bootstrap the first admin from config only while no users exist.
        if db::count_users(&conn)? == 0 {
            let hash = hash_password(&cfg.admin_password)?;
            db::insert_user(&conn, "admin", &hash, "admin", true)?;
        }
        let db = Arc::new(Mutex::new(conn));
        let (automation, rx) = automation::Automation::new();
        let trigger_tx = automation.sender();
        let recorder = Arc::new(RecorderManager::new(
            cfg.ffmpeg_path.clone(),
            cfg.segment_seconds,
            cfg.pre_record_seconds,
            cfg.post_record_seconds,
            cfg.data_dir.clone(),
            db.clone(),
            trigger_tx.clone(),
        ));
        let motion = Arc::new(MotionManager::new(cfg.ffmpeg_path.clone(), trigger_tx));
        let tokens = TokenStore::new(cfg.token_ttl_seconds);
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok((
            Arc::new(AppState {
                cfg,
                db,
                tokens,
                recorder,
                motion,
                automation,
                http,
            }),
            rx,
        ))
    }
}

// ---- errors ----

pub enum ApiError {
    NotFound(String),
    BadRequest(String),
    Forbidden(String),
    Unauthorized(String),
    BadGateway(String),
    Internal(anyhow::Error),
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError::Internal(e)
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        ApiError::Internal(e.into())
    }
}

impl From<std::io::Error> for ApiError {
    fn from(e: std::io::Error) -> Self {
        ApiError::Internal(e.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, msg) = match self {
            ApiError::NotFound(m) => (StatusCode::NOT_FOUND, m),
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            ApiError::Forbidden(m) => (StatusCode::FORBIDDEN, m),
            ApiError::Unauthorized(m) => (StatusCode::UNAUTHORIZED, m),
            ApiError::BadGateway(m) => (StatusCode::BAD_GATEWAY, m),
            ApiError::Internal(e) => {
                tracing::error!(%e, "internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal error".to_string(),
                )
            }
        };
        (status, Json(json!({ "error": msg }))).into_response()
    }
}

type ApiResult<T> = std::result::Result<T, ApiError>;

// ---- shared helpers ----

fn bad(msg: impl Into<String>) -> ApiError {
    ApiError::BadRequest(msg.into())
}

fn yes() -> bool {
    true
}

fn default_limit() -> i64 {
    100
}

fn default_sensitivity() -> i64 {
    50
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
}

fn log_op(conn: &Connection, username: &str, action: &str, detail: Option<&str>) {
    if let Err(e) = db::log_system(conn, username, action, detail) {
        tracing::warn!("system log write failed: {e}");
    }
}

fn require_cap(_user: &AuthUser, ok: bool, what: &str) -> ApiResult<()> {
    if ok {
        Ok(())
    } else {
        Err(ApiError::Forbidden(format!(
            "your role is not allowed to manage {what}"
        )))
    }
}

/// Camera must exist and the caller must hold at least one privilege bit on it.
fn require_camera_access(conn: &Connection, user: &AuthUser, camera_id: &str) -> ApiResult<()> {
    if db::get_camera(conn, camera_id)?.is_none() {
        return Err(ApiError::NotFound("camera not found".into()));
    }
    if auth::privilege_for(conn, user, camera_id) == 0 {
        return Err(ApiError::Forbidden(
            "no permission for this camera".into(),
        ));
    }
    Ok(())
}

/// Camera must exist and the caller's privilege mask must include `bit`.
fn require_camera_priv(
    conn: &Connection,
    user: &AuthUser,
    camera_id: &str,
    bit: u8,
) -> ApiResult<()> {
    if db::get_camera(conn, camera_id)?.is_none() {
        return Err(ApiError::NotFound("camera not found".into()));
    }
    if auth::privilege_for(conn, user, camera_id) & bit == 0 {
        return Err(ApiError::Forbidden(
            "insufficient privileges for this camera".into(),
        ));
    }
    Ok(())
}

fn valid_http_url(url: &str) -> bool {
    (url.starts_with("http://") || url.starts_with("https://")) && (8..=500).contains(&url.len())
}

fn mask_secret(s: &str) -> String {
    if s.is_empty() {
        String::new()
    } else {
        SECRET_MASK.to_string()
    }
}

fn merge_secret(incoming: &str, existing: &str) -> String {
    if incoming.is_empty() || incoming == SECRET_MASK {
        existing.to_string()
    } else {
        incoming.to_string()
    }
}

fn normalize_schedule(input: Option<String>) -> std::result::Result<Option<String>, String> {
    match input.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) => {
            schedule::validate_schedule(s, 2).map_err(|e| e.to_string())?;
            Ok(Some(s.to_string()))
        }
    }
}

// ---- auth ----

#[derive(serde::Deserialize)]
struct LoginReq {
    #[serde(default)]
    username: Option<String>,
    password: String,
}

async fn login(
    State(app): State<Arc<AppState>>,
    Json(req): Json<LoginReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let username = req
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("admin");
    let user = {
        let conn = app.db.lock().unwrap();
        db::get_user_by_username(&conn, username)?
    };
    let valid = user
        .as_ref()
        .map(|u| u.enabled && auth::verify_password(&req.password, &u.password_hash))
        .unwrap_or(false);
    let Some(user) = user.filter(|_| valid) else {
        {
            let conn = app.db.lock().unwrap();
            log_op(&conn, username, "login_failed", None);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        return Err(ApiError::Unauthorized(
            "invalid username or password".into(),
        ));
    };
    let role = Role::parse(&user.role)
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("user has invalid role")))?;
    let token = app.tokens.issue(user.id);
    {
        let conn = app.db.lock().unwrap();
        log_op(&conn, &user.username, "login", None);
    }
    Ok(Json(json!({
        "token": token,
        "user": { "id": user.id, "username": user.username, "role": role.as_str() },
        "capabilities": role.capabilities(),
    })))
}

async fn logout(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    if let Some(token) = bearer(&headers) {
        app.tokens.revoke(token);
    }
    let conn = app.db.lock().unwrap();
    log_op(&conn, &user.username, "logout", None);
    Ok(StatusCode::NO_CONTENT)
}

async fn me(
    Extension(user): Extension<AuthUser>,
) -> Json<serde_json::Value> {
    Json(json!({
        "id": user.id,
        "username": user.username,
        "role": user.role.as_str(),
        "capabilities": user.role.capabilities(),
    }))
}

// ---- cameras ----

#[derive(serde::Deserialize)]
struct NewCamera {
    name: String,
    rtsp_url: String,
    #[serde(default = "yes")]
    recording: bool,
    #[serde(default)]
    retention_days: Option<i64>,
    #[serde(default)]
    schedule: Option<String>,
    #[serde(default)]
    motion_enabled: bool,
    #[serde(default = "default_sensitivity")]
    motion_sensitivity: i64,
}

#[derive(serde::Deserialize)]
struct UpdateCamera {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    rtsp_url: Option<String>,
    #[serde(default)]
    retention_days: Option<i64>,
    #[serde(default)]
    schedule: Option<String>,
    #[serde(default)]
    motion_enabled: Option<bool>,
    #[serde(default)]
    motion_sensitivity: Option<i64>,
}

#[derive(serde::Deserialize)]
struct RecordingToggle {
    recording: bool,
}

async fn list_cameras(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> ApiResult<Json<Vec<Camera>>> {
    let conn = app.db.lock().unwrap();
    let cams = db::list_cameras(&conn)?;
    let visible: Vec<Camera> = if user.role.unrestricted_cameras() {
        cams
    } else {
        cams.into_iter()
            .filter(|c| auth::privilege_for(&conn, &user, &c.id) != 0)
            .collect()
    };
    Ok(Json(visible))
}

async fn add_camera(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<NewCamera>,
) -> ApiResult<(StatusCode, Json<Camera>)> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(bad("name must be 1..=100 characters"));
    }
    // shortcut: only rtsp:// ingest is accepted; ffmpeg args assume RTSP.
    let url = req.rtsp_url.trim();
    if !url.starts_with("rtsp://") {
        return Err(bad("rtsp_url must start with rtsp://"));
    }
    if url.len() > 500 {
        return Err(bad("rtsp_url is too long (max 500)"));
    }
    if !(1..=100).contains(&req.motion_sensitivity) {
        return Err(bad("motion_sensitivity must be 1..=100"));
    }
    if let Some(d) = req.retention_days
        && !(0..=3650).contains(&d)
    {
        return Err(bad("retention_days must be 0..=3650 (0 = global default)"));
    }
    let schedule = normalize_schedule(req.schedule).map_err(bad)?;
    let id = uuid::Uuid::new_v4().to_string();
    let conn = app.db.lock().unwrap();
    db::insert_camera(&conn, &id, name, url, req.recording)?;
    let patch = db::CameraPatch {
        retention_days: req.retention_days.filter(|d| *d > 0).map(Some),
        schedule: schedule.as_deref().map(Some),
        motion_enabled: Some(req.motion_enabled),
        motion_sensitivity: Some(req.motion_sensitivity),
        ..Default::default()
    };
    db::update_camera(&conn, &id, &patch)?;
    // A manager who creates a camera gets full privileges on it.
    if !user.role.unrestricted_cameras() {
        db::set_permissions(
            &conn,
            user.id,
            &[Permission {
                camera_id: id.clone(),
                privilege: PRIV_ALL,
            }],
        )?;
    }
    log_op(&conn, &user.username, "camera_add", Some(name));
    let cam = db::get_camera(&conn, &id)?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("just-inserted camera vanished")))?;
    Ok((StatusCode::CREATED, Json(cam)))
}

async fn get_camera_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
) -> ApiResult<Json<Camera>> {
    let conn = app.db.lock().unwrap();
    require_camera_access(&conn, &user, &id)?;
    db::get_camera(&conn, &id)?
        .map(Json)
        .ok_or_else(|| ApiError::NotFound("camera not found".into()))
}

async fn update_camera_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(req): Json<UpdateCamera>,
) -> ApiResult<Json<Camera>> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let name = match req.name.as_deref().map(str::trim) {
        Some("") => return Err(bad("name must not be empty")),
        Some(n) if n.chars().count() > 100 => return Err(bad("name is too long (max 100)")),
        other => other,
    };
    let url = match req.rtsp_url.as_deref().map(str::trim) {
        Some("") => return Err(bad("rtsp_url must not be empty")),
        Some(u) if !u.starts_with("rtsp://") => {
            return Err(bad("rtsp_url must start with rtsp://"));
        }
        Some(u) if u.len() > 500 => return Err(bad("rtsp_url is too long (max 500)")),
        other => other,
    };
    if let Some(d) = req.retention_days
        && !(0..=3650).contains(&d)
    {
        return Err(bad("retention_days must be 0..=3650 (0 = global default)"));
    }
    if let Some(s) = req.motion_sensitivity
        && !(1..=100).contains(&s)
    {
        return Err(bad("motion_sensitivity must be 1..=100"));
    }
    let schedule_patch: Option<Option<String>> = match req.schedule {
        Some(s) => Some(normalize_schedule(Some(s)).map_err(bad)?),
        None => None,
    };
    let conn = app.db.lock().unwrap();
    require_camera_access(&conn, &user, &id)?;
    let patch = db::CameraPatch {
        name,
        rtsp_url: url,
        retention_days: req.retention_days.map(|d| (d > 0).then_some(d)),
        schedule: schedule_patch.as_ref().map(|s| s.as_deref()),
        motion_enabled: req.motion_enabled,
        motion_sensitivity: req.motion_sensitivity,
    };
    db::update_camera(&conn, &id, &patch)?;
    log_op(&conn, &user.username, "camera_update", Some(&id));
    let cam = db::get_camera(&conn, &id)?
        .ok_or_else(|| ApiError::NotFound("camera not found".into()))?;
    Ok(Json(cam))
}

async fn delete_camera_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    {
        let conn = app.db.lock().unwrap();
        require_camera_access(&conn, &user, &id)?;
        db::delete_camera(&conn, &id)?;
        // shortcut: recording files are left on disk for evidence retention;
        // delete the camera folder manually to reclaim the space.
        conn.execute(
            "DELETE FROM recordings WHERE camera_id = ?1",
            rusqlite::params![id],
        )?;
        log_op(&conn, &user.username, "camera_delete", Some(&id));
    }
    app.recorder.stop(&id);
    Ok(StatusCode::NO_CONTENT)
}

async fn set_recording(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(req): Json<RecordingToggle>,
) -> ApiResult<Json<Camera>> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let cam = {
        let conn = app.db.lock().unwrap();
        require_camera_priv(&conn, &user, &id, PRIV_RECORD)?;
        db::set_camera_recording(&conn, &id, req.recording)?;
        log_op(
            &conn,
            &user.username,
            "camera_recording",
            Some(&format!("{id}: {}", if req.recording { "on" } else { "off" })),
        );
        db::get_camera(&conn, &id)?
            .ok_or_else(|| ApiError::NotFound("camera not found".into()))?
    };
    app.automation.send(Trigger::CameraEvent {
        camera_id: id,
        kind: if req.recording {
            "camera_enabled".into()
        } else {
            "camera_disabled".into()
        },
    });
    Ok(Json(cam))
}

// ---- snapshots & live ----

async fn snapshot(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let url = {
        let conn = app.db.lock().unwrap();
        require_camera_priv(&conn, &user, &id, PRIV_SNAPSHOT)?;
        db::get_camera(&conn, &id)?
            .ok_or_else(|| ApiError::NotFound("camera not found".into()))?
            .rtsp_url
    };
    let bytes = media::capture_snapshot(&app.cfg.ffmpeg_path, &url)
        .await
        .map_err(|e| ApiError::BadGateway(format!("snapshot failed: {e}")))?;
    Ok(Response::builder()
        .header(header::CONTENT_TYPE, "image/jpeg")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(bytes))
        .unwrap())
}

/// Live H.264 view as fragmented MP4 over HTTP (played by MSE in the browser).
async fn live(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let url = {
        let conn = app.db.lock().unwrap();
        require_camera_priv(&conn, &user, &id, PRIV_LIVE)?;
        let conn_guard = &conn;
        db::get_camera(conn_guard, &id)?
            .ok_or_else(|| ApiError::NotFound("camera not found".into()))?
            .rtsp_url
    };
    let mut child = tokio::process::Command::new(&app.cfg.ffmpeg_path)
        .args([
            "-hide_banner",
            "-loglevel",
            "warning",
            "-rtsp_transport",
            "tcp",
            "-i",
            &url,
            "-map",
            "0:v:0",
            "-an",
            "-c:v",
            "copy",
            "-f",
            "mp4",
            "-movflags",
            "frag_keyframe+empty_moov+default_base_moof",
            "pipe:1",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("spawn ffmpeg: {e}")))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("no stdout")))?;
    // The child handle rides along in the stream state: when the client
    // disconnects the stream (and child) is dropped, and kill_on_drop
    // terminates ffmpeg.
    let stream = futures::stream::try_unfold(
        (tokio::io::BufReader::new(stdout), child),
        |(mut reader, child)| async move {
            let mut buf = vec![0u8; 64 * 1024];
            match reader.read(&mut buf).await {
                Ok(0) => Ok(None),
                Ok(n) => {
                    buf.truncate(n);
                    Ok(Some((Bytes::from(buf), (reader, child))))
                }
                Err(e) => Err(e),
            }
        },
    );
    Ok(Response::builder()
        .header(header::CONTENT_TYPE, "video/mp4")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from_stream(stream))
        .unwrap())
}

// ---- recordings ----

#[derive(serde::Deserialize)]
struct RecordingQuery {
    #[serde(default)]
    camera_id: Option<String>,
    #[serde(default = "default_limit")]
    limit: i64,
}

async fn list_recordings(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<RecordingQuery>,
) -> ApiResult<Json<Vec<Recording>>> {
    let conn = app.db.lock().unwrap();
    if let Some(cam) = q.camera_id.as_deref() {
        require_camera_priv(&conn, &user, cam, PRIV_PLAYBACK)?;
    }
    let recs = db::list_recordings(&conn, q.camera_id.as_deref(), q.limit.clamp(1, 1000))?;
    let visible: Vec<Recording> = if user.role.unrestricted_cameras() {
        recs
    } else {
        recs.into_iter()
            .filter(|r| auth::privilege_for(&conn, &user, &r.camera_id) & PRIV_PLAYBACK != 0)
            .collect()
    };
    Ok(Json(visible))
}

async fn delete_recording(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_cap(&user, user.role.can_manage_cameras(), "recordings")?;
    let path = {
        let conn = app.db.lock().unwrap();
        let rec = db::get_recording(&conn, id)?
            .ok_or_else(|| ApiError::NotFound("recording not found".into()))?;
        require_camera_access(&conn, &user, &rec.camera_id)?;
        if rec.locked {
            return Err(bad("recording is locked"));
        }
        db::delete_recording(&conn, id, false)?;
        log_op(
            &conn,
            &user.username,
            "recording_delete",
            Some(&format!("recording {id} ({})", rec.camera_id)),
        );
        rec.path
    };
    let _ = std::fs::remove_file(app.cfg.data_dir.join(&path));
    Ok(StatusCode::NO_CONTENT)
}

#[derive(serde::Deserialize)]
struct LockReq {
    locked: bool,
}

async fn lock_recording(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(req): Json<LockReq>,
) -> ApiResult<StatusCode> {
    let conn = app.db.lock().unwrap();
    let rec = db::get_recording(&conn, id)?
        .ok_or_else(|| ApiError::NotFound("recording not found".into()))?;
    require_camera_priv(&conn, &user, &rec.camera_id, PRIV_PLAYBACK)?;
    db::set_recording_locked(&conn, id, req.locked)?;
    log_op(
        &conn,
        &user.username,
        if req.locked {
            "recording_lock"
        } else {
            "recording_unlock"
        },
        Some(&format!("recording {id}")),
    );
    Ok(StatusCode::NO_CONTENT)
}

// ---- bookmarks ----

#[derive(serde::Deserialize)]
struct NewBookmark {
    at_seconds: f64,
    label: String,
}

async fn list_bookmarks(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<db::Bookmark>>> {
    let conn = app.db.lock().unwrap();
    let rec = db::get_recording(&conn, id)?
        .ok_or_else(|| ApiError::NotFound("recording not found".into()))?;
    require_camera_priv(&conn, &user, &rec.camera_id, PRIV_PLAYBACK)?;
    Ok(Json(db::list_bookmarks(&conn, id)?))
}

async fn add_bookmark(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(req): Json<NewBookmark>,
) -> ApiResult<(StatusCode, Json<db::Bookmark>)> {
    if !req.at_seconds.is_finite() || req.at_seconds < 0.0 {
        return Err(bad("at_seconds must be a non-negative number"));
    }
    let label = req.label.trim();
    if label.is_empty() || label.chars().count() > 100 {
        return Err(bad("label must be 1..=100 characters"));
    }
    let conn = app.db.lock().unwrap();
    let rec = db::get_recording(&conn, id)?
        .ok_or_else(|| ApiError::NotFound("recording not found".into()))?;
    require_camera_priv(&conn, &user, &rec.camera_id, PRIV_PLAYBACK)?;
    let bid = db::insert_bookmark(
        &conn,
        id,
        &rec.camera_id,
        req.at_seconds,
        label,
        &user.username,
    )?;
    log_op(
        &conn,
        &user.username,
        "bookmark_add",
        Some(&format!("recording {id} @ {:.1}s: {label}", req.at_seconds)),
    );
    let bm = db::get_bookmark(&conn, bid)?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("inserted bookmark vanished")))?;
    Ok((StatusCode::CREATED, Json(bm)))
}

async fn delete_bookmark(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let conn = app.db.lock().unwrap();
    let bm = db::get_bookmark(&conn, id)?
        .ok_or_else(|| ApiError::NotFound("bookmark not found".into()))?;
    require_camera_priv(&conn, &user, &bm.camera_id, PRIV_PLAYBACK)?;
    db::delete_bookmark(&conn, id)?;
    log_op(
        &conn,
        &user.username,
        "bookmark_delete",
        Some(&format!("bookmark {id} on recording {}", bm.recording_id)),
    );
    Ok(StatusCode::NO_CONTENT)
}

// ---- events ----

async fn list_events(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<RecordingQuery>,
) -> ApiResult<Json<Vec<db::Event>>> {
    let conn = app.db.lock().unwrap();
    if let Some(cam) = q.camera_id.as_deref() {
        require_camera_access(&conn, &user, cam)?;
    }
    let events = db::list_events(&conn, q.camera_id.as_deref(), q.limit.clamp(1, 1000))?;
    let visible: Vec<db::Event> = if user.role.unrestricted_cameras() {
        events
    } else {
        events
            .into_iter()
            .filter(|e| auth::privilege_for(&conn, &user, &e.camera_id) != 0)
            .collect()
    };
    Ok(Json(visible))
}

// ---- status ----

async fn status(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> ApiResult<Json<serde_json::Value>> {
    let conn = app.db.lock().unwrap();
    let cameras = db::list_cameras(&conn)?;
    let visible: Vec<&Camera> = cameras
        .iter()
        .filter(|c| {
            user.role.unrestricted_cameras()
                || auth::privilege_for(&conn, &user, &c.id) != 0
        })
        .collect();
    let recordings = db::list_recordings(&conn, None, 1)?;
    let events = db::list_events(&conn, None, 1)?;
    let disk = dir_size(&app.cfg.recordings_dir());
    Ok(Json(json!({
        "cameras": visible.iter().map(|c| json!({
            "id": c.id, "name": c.name, "recording": c.recording,
            "running": app.recorder.is_running(&c.id),
            "motion_running": app.motion.is_running(&c.id),
        })).collect::<Vec<_>>(),
        "recording_count": count_recordings(&conn)?,
        "event_count": count_events(&conn)?,
        "disk_usage_bytes": disk,
        "latest_recording": recordings.first(),
        "latest_event": events.first(),
    })))
}

fn count_recordings(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("SELECT COUNT(*) FROM recordings", [], |r| r.get(0))?)
}

fn count_events(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?)
}

fn dir_size(dir: &std::path::Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(entries) = std::fs::read_dir(d) {
            for e in entries.flatten() {
                let p = e.path();
                match e.metadata() {
                    Ok(m) if m.is_dir() => stack.push(p),
                    Ok(m) => total += m.len(),
                    Err(_) => {}
                }
            }
        }
    }
    total
}

// ---- action rules ----

#[derive(serde::Deserialize)]
struct RuleBody {
    #[serde(default)]
    name: String,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    rule_type: i64,
    #[serde(default)]
    triggers: Vec<db::RuleTrigger>,
    #[serde(default)]
    actions: Vec<db::RuleAction>,
    #[serde(default)]
    schedule: Option<String>,
}

fn rule_input(body: RuleBody) -> RuleInput {
    RuleInput {
        name: body.name,
        enabled: body.enabled,
        rule_type: body.rule_type,
        triggers: body.triggers,
        actions: body.actions,
        schedule: body.schedule,
    }
}

async fn list_rules(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> ApiResult<Json<Vec<db::ActionRule>>> {
    require_cap(&user, user.role.can_manage_rules(), "action rules")?;
    let conn = app.db.lock().unwrap();
    Ok(Json(db::list_rules(&conn)?))
}

async fn get_rule_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<db::ActionRule>> {
    require_cap(&user, user.role.can_manage_rules(), "action rules")?;
    let conn = app.db.lock().unwrap();
    db::get_rule(&conn, id)?
        .map(Json)
        .ok_or_else(|| ApiError::NotFound("rule not found".into()))
}

async fn add_rule(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(body): Json<RuleBody>,
) -> ApiResult<(StatusCode, Json<db::ActionRule>)> {
    require_cap(&user, user.role.can_manage_rules(), "action rules")?;
    let conn = app.db.lock().unwrap();
    let v = automation::validate_rule(&conn, &rule_input(body)).map_err(bad)?;
    let token = uuid::Uuid::new_v4().simple().to_string();
    let id = db::insert_rule(
        &conn,
        &v.name,
        v.enabled,
        v.rule_type,
        &v.triggers,
        &v.actions,
        v.schedule.as_deref(),
        &token,
    )?;
    log_op(&conn, &user.username, "rule_add", Some(&v.name));
    let rule = db::get_rule(&conn, id)?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("inserted rule vanished")))?;
    Ok((StatusCode::CREATED, Json(rule)))
}

async fn update_rule_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(body): Json<RuleBody>,
) -> ApiResult<Json<db::ActionRule>> {
    require_cap(&user, user.role.can_manage_rules(), "action rules")?;
    let conn = app.db.lock().unwrap();
    if db::get_rule(&conn, id)?.is_none() {
        return Err(ApiError::NotFound("rule not found".into()));
    }
    let v = automation::validate_rule(&conn, &rule_input(body)).map_err(bad)?;
    db::update_rule(
        &conn,
        id,
        &v.name,
        v.enabled,
        v.rule_type,
        &v.triggers,
        &v.actions,
        v.schedule.as_deref(),
    )?;
    log_op(&conn, &user.username, "rule_update", Some(&v.name));
    let rule = db::get_rule(&conn, id)?
        .ok_or_else(|| ApiError::NotFound("rule not found".into()))?;
    Ok(Json(rule))
}

async fn delete_rule_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_cap(&user, user.role.can_manage_rules(), "action rules")?;
    let conn = app.db.lock().unwrap();
    if !db::delete_rule(&conn, id)? {
        return Err(ApiError::NotFound("rule not found".into()));
    }
    log_op(&conn, &user.username, "rule_delete", Some(&format!("rule {id}")));
    Ok(StatusCode::NO_CONTENT)
}

/// Public webhook entry point for triggered action rules. The random rule
/// token is the only credential, so treat hook URLs as secrets.
async fn webhook_hook(
    State(app): State<Arc<AppState>>,
    Path(token): Path<String>,
    body: RawBytes,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    {
        let conn = app.db.lock().unwrap();
        let rule = db::get_rule_by_token(&conn, &token)?;
        let ok = rule
            .as_ref()
            .map(|r| {
                r.enabled
                    && r.rule_type == 0
                    && r.triggers.iter().any(|t| t.kind == "webhook")
            })
            .unwrap_or(false);
        if !ok {
            return Err(ApiError::NotFound("unknown webhook token".into()));
        }
    }
    let payload = if body.is_empty() {
        None
    } else {
        Some(
            serde_json::from_slice::<serde_json::Value>(&body)
                .map_err(|_| bad("webhook body must be valid JSON"))?,
        )
    };
    app.automation.send(Trigger::Webhook { token, payload });
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "accepted": true })),
    ))
}

// ---- notifications ----

#[derive(serde::Deserialize)]
struct WebhookBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    url: String,
    #[serde(default = "yes")]
    enabled: bool,
}

fn validate_webhook_body(name: &str, url: &str) -> ApiResult<(String, String)> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(bad("webhook name must be 1..=100 characters"));
    }
    let url = url.trim();
    if !valid_http_url(url) {
        return Err(bad("webhook url must be an http(s) url (max 500 chars)"));
    }
    Ok((name.to_string(), url.to_string()))
}

fn masked_email(email: &EmailSettings) -> Result<serde_json::Value> {
    let mut v = serde_json::to_value(email)?;
    v["password"] = json!(mask_secret(&email.password));
    Ok(v)
}

fn masked_push(push: &PushSettings) -> serde_json::Value {
    json!({ "enabled": push.enabled, "url": push.url, "token": mask_secret(&push.token) })
}

async fn get_notifications(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> ApiResult<Json<serde_json::Value>> {
    require_cap(&user, user.role.can_manage_system(), "notifications")?;
    let conn = app.db.lock().unwrap();
    let email = db::get_email_settings(&conn)?;
    let push = db::get_push_settings(&conn)?;
    let rules = db::list_notification_rules(&conn)?;
    let webhooks = db::list_webhooks(&conn)?;
    Ok(Json(json!({
        "email": masked_email(&email)?,
        "push": masked_push(&push),
        "rules": rules,
        "webhooks": webhooks,
    })))
}

async fn put_email(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(mut incoming): Json<EmailSettings>,
) -> ApiResult<Json<serde_json::Value>> {
    require_cap(&user, user.role.can_manage_system(), "notifications")?;
    let conn = app.db.lock().unwrap();
    let existing = db::get_email_settings(&conn)?;
    incoming.password = merge_secret(&incoming.password, &existing.password);
    let cfg = notify::validate_email_settings(&incoming).map_err(bad)?;
    db::set_email_settings(&conn, &cfg)?;
    log_op(
        &conn,
        &user.username,
        "notification_email_update",
        Some(if cfg.enabled { "enabled" } else { "disabled" }),
    );
    Ok(Json(json!({ "email": masked_email(&cfg)? })))
}

async fn test_email(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> ApiResult<Json<serde_json::Value>> {
    require_cap(&user, user.role.can_manage_system(), "notifications")?;
    let cfg = {
        let conn = app.db.lock().unwrap();
        db::get_email_settings(&conn)?
    };
    match notify::send_test_email(&cfg).await {
        Ok(()) => {
            let conn = app.db.lock().unwrap();
            log_op(&conn, &user.username, "notification_email_test", Some("ok"));
            Ok(Json(json!({ "ok": true })))
        }
        Err(e) => {
            let conn = app.db.lock().unwrap();
            log_op(
                &conn,
                &user.username,
                "notification_email_test_failed",
                Some(&e.to_string()),
            );
            Err(ApiError::BadGateway(e.to_string()))
        }
    }
}

async fn put_push(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(mut incoming): Json<PushSettings>,
) -> ApiResult<Json<serde_json::Value>> {
    require_cap(&user, user.role.can_manage_system(), "notifications")?;
    let conn = app.db.lock().unwrap();
    let existing = db::get_push_settings(&conn)?;
    incoming.token = merge_secret(&incoming.token, &existing.token);
    let cfg = notify::validate_push_settings(&incoming).map_err(bad)?;
    db::set_push_settings(&conn, &cfg)?;
    log_op(
        &conn,
        &user.username,
        "notification_push_update",
        Some(if cfg.enabled { "enabled" } else { "disabled" }),
    );
    Ok(Json(json!({ "push": masked_push(&cfg) })))
}

async fn test_push(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> ApiResult<Json<serde_json::Value>> {
    require_cap(&user, user.role.can_manage_system(), "notifications")?;
    let cfg = {
        let conn = app.db.lock().unwrap();
        db::get_push_settings(&conn)?
    };
    match notify::send_test_push(&app.http, &cfg).await {
        Ok(()) => {
            let conn = app.db.lock().unwrap();
            log_op(&conn, &user.username, "notification_push_test", Some("ok"));
            Ok(Json(json!({ "ok": true })))
        }
        Err(e) => {
            let conn = app.db.lock().unwrap();
            log_op(
                &conn,
                &user.username,
                "notification_push_test_failed",
                Some(&e.to_string()),
            );
            Err(ApiError::BadGateway(e.to_string()))
        }
    }
}

async fn add_webhook(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<WebhookBody>,
) -> ApiResult<(StatusCode, Json<Webhook>)> {
    require_cap(&user, user.role.can_manage_system(), "notifications")?;
    let (name, url) = validate_webhook_body(&req.name, &req.url)?;
    let conn = app.db.lock().unwrap();
    let id = db::insert_webhook(&conn, &name, &url, req.enabled)?;
    log_op(&conn, &user.username, "webhook_add", Some(&name));
    let wh = db::get_webhook(&conn, id)?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("inserted webhook vanished")))?;
    Ok((StatusCode::CREATED, Json(wh)))
}

async fn update_webhook_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(req): Json<WebhookBody>,
) -> ApiResult<Json<Webhook>> {
    require_cap(&user, user.role.can_manage_system(), "notifications")?;
    let (name, url) = validate_webhook_body(&req.name, &req.url)?;
    let conn = app.db.lock().unwrap();
    if !db::update_webhook(&conn, id, &name, &url, req.enabled)? {
        return Err(ApiError::NotFound("webhook not found".into()));
    }
    log_op(&conn, &user.username, "webhook_update", Some(&name));
    let wh = db::get_webhook(&conn, id)?
        .ok_or_else(|| ApiError::NotFound("webhook not found".into()))?;
    Ok(Json(wh))
}

async fn delete_webhook_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_cap(&user, user.role.can_manage_system(), "notifications")?;
    let conn = app.db.lock().unwrap();
    if !db::delete_webhook(&conn, id)? {
        return Err(ApiError::NotFound("webhook not found".into()));
    }
    log_op(
        &conn,
        &user.username,
        "webhook_delete",
        Some(&format!("webhook {id}")),
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn test_webhook_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    require_cap(&user, user.role.can_manage_system(), "notifications")?;
    let wh = {
        let conn = app.db.lock().unwrap();
        db::get_webhook(&conn, id)?
            .ok_or_else(|| ApiError::NotFound("webhook not found".into()))?
    };
    let payload = json!({
        "event": "test",
        "source": "rcam",
        "webhook": wh.name,
        "timestamp": db::now(),
    });
    match notify::send_webhook(&app.http, &wh.url, &payload).await {
        Ok(()) => {
            let conn = app.db.lock().unwrap();
            log_op(&conn, &user.username, "webhook_test", Some(&wh.name));
            Ok(Json(json!({ "ok": true })))
        }
        Err(e) => {
            let conn = app.db.lock().unwrap();
            log_op(
                &conn,
                &user.username,
                "webhook_test_failed",
                Some(&format!("{}: {e}", wh.name)),
            );
            Err(ApiError::BadGateway(e.to_string()))
        }
    }
}

#[derive(serde::Deserialize)]
struct NotificationRuleBody {
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    channels: Vec<String>,
    #[serde(default)]
    min_interval: i64,
    #[serde(default)]
    schedule: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    message: String,
}

async fn put_notification_rule(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(kind): Path<String>,
    Json(req): Json<NotificationRuleBody>,
) -> ApiResult<Json<NotificationRule>> {
    require_cap(&user, user.role.can_manage_system(), "notifications")?;
    if !(0..=86_400).contains(&req.min_interval) {
        return Err(bad("min_interval must be 0..=86400 seconds"));
    }
    let mut channels: Vec<String> = Vec::new();
    for raw in &req.channels {
        let c = raw.trim().to_ascii_lowercase();
        if !notify::CHANNELS.contains(&c.as_str()) {
            return Err(bad(format!("unknown notification channel: {raw}")));
        }
        if !channels.contains(&c) {
            channels.push(c);
        }
    }
    let sched = req.schedule.trim();
    if !sched.is_empty() {
        schedule::validate_schedule(sched, 1)
            .map_err(|e| bad(format!("mute schedule: {e}")))?;
    }
    let subject = req.subject.trim();
    if subject.chars().count() > 200 {
        return Err(bad("subject is too long (max 200)"));
    }
    let message = req.message.trim();
    if message.chars().count() > 2000 {
        return Err(bad("message is too long (max 2000)"));
    }
    let conn = app.db.lock().unwrap();
    let existing = db::get_notification_rule(&conn, &kind)?
        .ok_or_else(|| ApiError::NotFound("notification rule not found".into()))?;
    let rule = NotificationRule {
        event_kind: existing.event_kind,
        enabled: req.enabled,
        channels,
        min_interval: req.min_interval,
        schedule: if sched.is_empty() {
            String::new()
        } else {
            sched.to_string()
        },
        subject: subject.to_string(),
        message: message.to_string(),
    };
    db::update_notification_rule(&conn, &rule)?;
    log_op(
        &conn,
        &user.username,
        "notification_rule_update",
        Some(&rule.event_kind),
    );
    let updated = db::get_notification_rule(&conn, &rule.event_kind)?
        .ok_or_else(|| ApiError::NotFound("notification rule not found".into()))?;
    Ok(Json(updated))
}

// ---- users (admin only) ----

fn validate_username(raw: &str) -> ApiResult<String> {
    let name = raw.trim();
    if !(1..=64).contains(&name.chars().count()) {
        return Err(bad("username must be 1..=64 characters"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(bad(
            "username may only contain letters, digits, '.', '_' and '-'",
        ));
    }
    Ok(name.to_string())
}

fn validate_password(raw: &str) -> ApiResult<String> {
    let n = raw.chars().count();
    if !(8..=200).contains(&n) {
        return Err(bad("password must be 8..=200 characters"));
    }
    Ok(raw.to_string())
}

fn validate_permissions(conn: &Connection, perms: &[Permission]) -> ApiResult<Vec<Permission>> {
    let mut map = std::collections::BTreeMap::new();
    for p in perms {
        if p.privilege > PRIV_ALL {
            return Err(bad("privilege must be a 4-bit mask (0..=15)"));
        }
        if p.privilege == 0 {
            map.remove(&p.camera_id);
            continue;
        }
        if db::get_camera(conn, &p.camera_id)?.is_none() {
            return Err(bad(format!("unknown camera: {}", p.camera_id)));
        }
        map.insert(p.camera_id.clone(), p.privilege);
    }
    Ok(map
        .into_iter()
        .map(|(camera_id, privilege)| Permission {
            camera_id,
            privilege,
        })
        .collect())
}

fn user_json(conn: &Connection, u: &db::User) -> Result<serde_json::Value> {
    let perms = db::list_permissions(conn, u.id)?;
    Ok(json!({
        "id": u.id,
        "username": u.username,
        "role": u.role,
        "enabled": u.enabled,
        "created_at": u.created_at,
        "permissions": perms,
    }))
}

async fn list_users_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> ApiResult<Json<Vec<serde_json::Value>>> {
    require_cap(&user, user.role.can_manage_users(), "users")?;
    let conn = app.db.lock().unwrap();
    let users = db::list_users(&conn)?;
    let out = users
        .iter()
        .map(|u| user_json(&conn, u))
        .collect::<Result<Vec<_>>>()?;
    Ok(Json(out))
}

#[derive(serde::Deserialize)]
struct NewUser {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    role: String,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    permissions: Vec<Permission>,
}

async fn add_user(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<NewUser>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    require_cap(&user, user.role.can_manage_users(), "users")?;
    let username = validate_username(&req.username)?;
    let password = validate_password(&req.password)?;
    let role = Role::parse(req.role.trim())
        .ok_or_else(|| bad("role must be admin, site_admin, manager or spectator"))?;
    let hash = hash_password(&password)?;
    let conn = app.db.lock().unwrap();
    if db::get_user_by_username(&conn, &username)?.is_some() {
        return Err(bad("username already exists"));
    }
    let perms = validate_permissions(&conn, &req.permissions)?;
    let id = db::insert_user(&conn, &username, &hash, role.as_str(), req.enabled)?;
    db::set_permissions(&conn, id, &perms)?;
    log_op(
        &conn,
        &user.username,
        "user_add",
        Some(&format!("{username} ({})", role.as_str())),
    );
    let created = db::get_user(&conn, id)?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("inserted user vanished")))?;
    Ok((StatusCode::CREATED, Json(user_json(&conn, &created)?)))
}

#[derive(serde::Deserialize)]
struct UpdateUser {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    permissions: Option<Vec<Permission>>,
}

async fn update_user_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<UpdateUser>,
) -> ApiResult<Json<serde_json::Value>> {
    require_cap(&user, user.role.can_manage_users(), "users")?;
    let username = match req.username.as_deref() {
        Some(name) => Some(validate_username(name)?),
        None => None,
    };
    let password = match req.password.as_deref().filter(|p| !p.is_empty()) {
        Some(p) => Some(hash_password(&validate_password(p)?)?),
        None => None,
    };
    let role = match req.role.as_deref() {
        Some(r) => Some(
            Role::parse(r.trim())
                .ok_or_else(|| bad("role must be admin, site_admin, manager or spectator"))?,
        ),
        None => None,
    };
    let revoke_all;
    let password_changed = password.is_some();
    {
        let conn = app.db.lock().unwrap();
        let target = db::get_user(&conn, id)?
            .ok_or_else(|| ApiError::NotFound("user not found".into()))?;
        if id == user.id {
            if req.enabled == Some(false) {
                return Err(bad("you cannot disable your own account"));
            }
            if let Some(r) = role
                && r.as_str() != target.role
            {
                return Err(bad("you cannot change your own role"));
            }
        }
        let role_str = role.as_ref().map(|r| r.as_str());
        let removes_admin = target.enabled
            && target.role == "admin"
            && (req.enabled == Some(false)
                || role_str.is_some_and(|r| r != "admin"));
        if removes_admin && db::count_enabled_admins_except(&conn, id)? == 0 {
            return Err(bad("cannot remove the last enabled admin"));
        }
        if let Some(name) = &username
            && let Some(other) = db::get_user_by_username(&conn, name)?
            && other.id != id
        {
            return Err(bad("username already exists"));
        }
        let perms = match &req.permissions {
            Some(p) => Some(validate_permissions(&conn, p)?),
            None => None,
        };
        db::update_user(
            &conn,
            id,
            username.as_deref(),
            password.as_deref(),
            role_str,
            req.enabled,
        )?;
        if let Some(p) = perms {
            db::set_permissions(&conn, id, &p)?;
        }
        log_op(
            &conn,
            &user.username,
            "user_update",
            Some(&format!("user {id}")),
        );
        revoke_all = req.enabled == Some(false);
    }
    if revoke_all {
        app.tokens.revoke_user(id);
    } else if password_changed {
        if id == user.id {
            if let Some(tok) = bearer(&headers) {
                app.tokens.revoke_user_except(id, tok);
            } else {
                app.tokens.revoke_user(id);
            }
        } else {
            app.tokens.revoke_user(id);
        }
    }
    let conn = app.db.lock().unwrap();
    let updated = db::get_user(&conn, id)?
        .ok_or_else(|| ApiError::NotFound("user not found".into()))?;
    Ok(Json(user_json(&conn, &updated)?))
}

async fn delete_user_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_cap(&user, user.role.can_manage_users(), "users")?;
    if id == user.id {
        return Err(bad("you cannot delete your own account"));
    }
    {
        let conn = app.db.lock().unwrap();
        let target = db::get_user(&conn, id)?
            .ok_or_else(|| ApiError::NotFound("user not found".into()))?;
        if target.role == "admin" && db::count_enabled_admins_except(&conn, id)? == 0 {
            return Err(bad("cannot delete the last admin"));
        }
        db::delete_user(&conn, id)?;
        log_op(
            &conn,
            &user.username,
            "user_delete",
            Some(&format!("{} (user {id})", target.username)),
        );
    }
    app.tokens.revoke_user(id);
    Ok(StatusCode::NO_CONTENT)
}

// ---- logs ----

fn default_log_limit() -> i64 {
    200
}

#[derive(serde::Deserialize)]
struct LogQuery {
    #[serde(default = "default_log_limit")]
    limit: i64,
}

async fn list_logs(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<LogQuery>,
) -> ApiResult<Json<Vec<db::SystemLog>>> {
    require_cap(&user, user.role.can_manage_system(), "system logs")?;
    let conn = app.db.lock().unwrap();
    Ok(Json(db::list_system_logs(&conn, q.limit.clamp(1, 2000))?))
}

// ---- background workers ----

fn reconcile_once(app: &AppState) {
    let cameras = {
        let conn = app.db.lock().unwrap();
        db::list_cameras(&conn).unwrap_or_default()
    };
    let local = Local::now();
    let mut desired_rec = Vec::with_capacity(cameras.len());
    let mut desired_motion = Vec::with_capacity(cameras.len());
    for cam in &cameras {
        let mode = desired_mode(cam, &local, app.recorder.override_active(&cam.id));
        desired_rec.push((cam.id.clone(), cam.rtsp_url.clone(), mode));
        desired_motion.push((
            cam.id.clone(),
            cam.rtsp_url.clone(),
            cam.recording && cam.motion_enabled,
            cam.motion_sensitivity,
        ));
    }
    Arc::clone(&app.recorder).reconcile(&desired_rec);
    Arc::clone(&app.motion).reconcile(&desired_motion);
}

pub fn spawn_workers(app: Arc<AppState>, rx: mpsc::UnboundedReceiver<Trigger>) {
    automation::spawn_worker(app.clone(), rx);

    // Mode/schedule supervisor: derives recorder modes + motion detectors
    // from the database once per second (also drives ring promotion).
    {
        let app = app.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                reconcile_once(&app);
            }
        });
    }

    // Index new segment files.
    {
        let app = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(
                    app.cfg.scan_interval_seconds.max(1),
                ))
                .await;
                let conn = app.db.lock().unwrap();
                if let Ok(cameras) = db::list_cameras(&conn) {
                    for cam in cameras {
                        let dir = app.cfg.camera_dir(&cam.id);
                        if let Ok(n) = scan_camera_recordings(&dir, &cam.id, &conn, 5)
                            && n > 0
                        {
                            tracing::debug!(camera = %cam.id, "indexed {n} new segment(s)");
                        }
                    }
                }
            }
        });
    }

    // Retention + orphan cleanup (hourly; starts after a short delay).
    {
        let app = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                let conn = app.db.lock().unwrap();
                let Ok(recs) = db::all_recordings(&conn) else {
                    continue;
                };
                let cutoffs = db::retention_cutoffs(&conn).unwrap_or_default();
                let mut ids = db::select_expired_by_age(
                    &recs,
                    chrono::Utc::now(),
                    app.cfg.retention_days,
                    &cutoffs,
                );
                if app.cfg.max_storage_gb > 0 {
                    ids.extend(db::select_over_budget(
                        &recs,
                        app.cfg.max_storage_gb.saturating_mul(1024 * 1024 * 1024),
                    ));
                }
                // orphan rows whose files are gone
                for r in &recs {
                    if !app.cfg.data_dir.join(&r.path).exists() {
                        ids.push(r.id);
                    }
                }
                ids.sort_unstable();
                ids.dedup();
                if ids.is_empty() {
                    continue;
                }
                let mut deleted_files = 0u64;
                for r in recs.iter().filter(|r| ids.contains(&r.id)) {
                    if std::fs::remove_file(app.cfg.data_dir.join(&r.path)).is_ok() {
                        deleted_files += 1;
                    }
                }
                match db::delete_recordings_by_id(&conn, &ids) {
                    Ok(n) => {
                        tracing::info!("retention: removed {n} recording(s), {deleted_files} file(s)")
                    }
                    Err(e) => tracing::error!("retention cleanup failed: {e}"),
                }
            }
        });
    }
}

// ---- router ----

pub fn router(app: Arc<AppState>) -> Router {
    let recordings_serve = tower_http::services::ServeDir::new(app.cfg.recordings_dir());
    Router::new()
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/cameras", get(list_cameras).post(add_camera))
        .route(
            "/api/cameras/{id}",
            get(get_camera_handler)
                .put(update_camera_handler)
                .delete(delete_camera_handler),
        )
        .route("/api/cameras/{id}/recording", post(set_recording))
        .route("/api/cameras/{id}/snapshot", get(snapshot))
        .route("/api/cameras/{id}/live", get(live))
        .route("/api/recordings", get(list_recordings))
        .route("/api/recordings/{id}", delete(delete_recording))
        .route("/api/recordings/{id}/lock", post(lock_recording))
        .route(
            "/api/recordings/{id}/bookmarks",
            get(list_bookmarks).post(add_bookmark),
        )
        .route("/api/bookmarks/{id}", delete(delete_bookmark))
        .route("/api/events", get(list_events))
        .route("/api/status", get(status))
        .route("/api/rules", get(list_rules).post(add_rule))
        .route(
            "/api/rules/{id}",
            get(get_rule_handler)
                .put(update_rule_handler)
                .delete(delete_rule_handler),
        )
        .route("/hooks/{token}", post(webhook_hook))
        .route("/api/notifications", get(get_notifications))
        .route("/api/notifications/email", put(put_email))
        .route("/api/notifications/email/test", post(test_email))
        .route("/api/notifications/push", put(put_push))
        .route("/api/notifications/push/test", post(test_push))
        .route("/api/notifications/webhooks", post(add_webhook))
        .route(
            "/api/notifications/webhooks/{id}",
            put(update_webhook_handler).delete(delete_webhook_handler),
        )
        .route(
            "/api/notifications/webhooks/{id}/test",
            post(test_webhook_handler),
        )
        .route(
            "/api/notifications/rules/{kind}",
            put(put_notification_rule),
        )
        .route("/api/users", get(list_users_handler).post(add_user))
        .route(
            "/api/users/{id}",
            put(update_user_handler).delete(delete_user_handler),
        )
        .route("/api/logs", get(list_logs))
        .route("/", get(index))
        .route("/app.js", get(app_js))
        .route("/style.css", get(style_css))
        .nest_service("/recordings", recordings_serve)
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            require_auth,
        ))
        .with_state(app)
}

const INDEX_HTML: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const STYLE_CSS: &str = include_str!("../web/style.css");

async fn index() -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Body::from(INDEX_HTML))
        .unwrap()
}

async fn app_js() -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, "application/javascript")
        .body(Body::from(APP_JS))
        .unwrap()
}

async fn style_css() -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, "text/css")
        .body(Body::from(STYLE_CSS))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use tower::ServiceExt;

    struct TestApp {
        app: Arc<AppState>,
        router: Router,
        _rx: mpsc::UnboundedReceiver<Trigger>,
        dir: std::path::PathBuf,
    }

    impl Drop for TestApp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn test_app() -> TestApp {
        let dir = std::env::temp_dir().join(format!("rcam-api-test-{}", uuid::Uuid::new_v4()));
        let dir_toml = dir.to_string_lossy().replace('\\', "/");
        let cfg: Config = toml::from_str(&format!(
            "admin_password = \"adminpass123\"\ndata_dir = \"{dir_toml}\"\nffmpeg_path = \"ffmpeg\""
        ))
        .unwrap();
        let (app, rx) = AppState::new(cfg).unwrap();
        let router = router(app.clone());
        TestApp {
            app,
            router,
            _rx: rx,
            dir,
        }
    }

    async fn send(
        router: &Router,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut b = Request::builder().method(method).uri(uri);
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        let req = match body {
            Some(v) => b
                .header("content-type", "application/json")
                .body(Body::from(v.to_string()))
                .unwrap(),
            None => b.body(Body::empty()).unwrap(),
        };
        let res = router.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let val = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
        };
        (status, val)
    }

    async fn login(router: &Router, username: &str, password: &str) -> String {
        let (s, v) = send(
            router,
            "POST",
            "/api/login",
            None,
            Some(json!({ "username": username, "password": password })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "login failed: {v}");
        v["token"].as_str().unwrap().to_string()
    }

    async fn add_cam(router: &Router, admin: &str, name: &str) -> String {
        let (s, v) = send(
            router,
            "POST",
            "/api/cameras",
            Some(admin),
            Some(json!({ "name": name, "rtsp_url": format!("rtsp://host/{name}") })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "add camera failed: {v}");
        v["id"].as_str().unwrap().to_string()
    }

    async fn add_user(router: &Router, admin: &str, body: serde_json::Value) -> i64 {
        let (s, v) = send(router, "POST", "/api/users", Some(admin), Some(body)).await;
        assert_eq!(s, StatusCode::CREATED, "add user failed: {v}");
        v["id"].as_i64().unwrap()
    }

    #[tokio::test]
    async fn login_me_logout_and_bad_credentials() {
        let t = test_app();
        let (s, v) = send(
            &t.router,
            "POST",
            "/api/login",
            None,
            Some(json!({ "password": "wrong-pass" })),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert!(v["error"].is_string());

        let (s, v) = send(
            &t.router,
            "POST",
            "/api/login",
            None,
            Some(json!({ "password": "adminpass123" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let token = v["token"].as_str().unwrap().to_string();
        assert_eq!(v["user"]["role"], "admin");
        assert!(v["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "manage_users"));

        assert_eq!(
            send(&t.router, "GET", "/api/me", None, None).await.0,
            StatusCode::UNAUTHORIZED
        );
        let (s, me) = send(&t.router, "GET", "/api/me", Some(&token), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(me["username"], "admin");
        assert_eq!(me["role"], "admin");

        let (s, _) = send(&t.router, "POST", "/api/logout", Some(&token), None).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        assert_eq!(
            send(&t.router, "GET", "/api/me", Some(&token), None)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn rbac_cameras_recordings_bookmarks_rules_and_logs() {
        let t = test_app();
        let admin = login(&t.router, "admin", "adminpass123").await;
        let c1 = add_cam(&t.router, &admin, "front").await;
        let c2 = add_cam(&t.router, &admin, "back").await;

        // Spectator with playback only on c1.
        add_user(
            &t.router,
            &admin,
            json!({
                "username": "viewer", "password": "viewerpass1", "role": "spectator",
                "permissions": [{ "camera_id": c1, "privilege": 2 }],
            }),
        )
        .await;
        let viewer = login(&t.router, "viewer", "viewerpass1").await;

        let (s, cams) = send(&t.router, "GET", "/api/cameras", Some(&viewer), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(cams.as_array().unwrap().len(), 1);
        assert_eq!(cams[0]["id"], c1.as_str());
        assert_eq!(
            send(&t.router, "GET", &format!("/api/cameras/{c2}"), Some(&viewer), None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        // Spectator lacks live on c1 (only PLAYBACK bit).
        assert_eq!(
            send(
                &t.router,
                "GET",
                &format!("/api/cameras/{c1}/live"),
                Some(&viewer),
                None
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        {
            let conn = t.app.db.lock().unwrap();
            db::insert_recording(&conn, &c1, "recordings/c1/a.mp4", 100, "2026-01-01T00:00:00Z")
                .unwrap();
            db::insert_recording(&conn, &c2, "recordings/c2/b.mp4", 100, "2026-01-01T00:00:00Z")
                .unwrap();
            db::insert_event(&conn, &c1, "motion", None).unwrap();
            db::insert_event(&conn, &c2, "motion", None).unwrap();
        }
        let (s, recs) = send(&t.router, "GET", "/api/recordings", Some(&viewer), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(recs.as_array().unwrap().len(), 1);
        let rec1 = recs[0]["id"].as_i64().unwrap();
        let (s, evs) = send(&t.router, "GET", "/api/events", Some(&viewer), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(evs.as_array().unwrap().len(), 1);
        assert_eq!(evs[0]["camera_id"], c1.as_str());

        // Viewer can lock, bookmark and list bookmarks on permitted recordings.
        let (s, _) = send(
            &t.router,
            "POST",
            &format!("/api/recordings/{rec1}/lock"),
            Some(&viewer),
            Some(json!({ "locked": true })),
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        let (s, bm) = send(
            &t.router,
            "POST",
            &format!("/api/recordings/{rec1}/bookmarks"),
            Some(&viewer),
            Some(json!({ "at_seconds": 5.5, "label": "door" })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{bm}");
        let bm_id = bm["id"].as_i64().unwrap();
        assert_eq!(bm["created_by"], "viewer");
        let (s, list) = send(
            &t.router,
            "GET",
            &format!("/api/recordings/{rec1}/bookmarks"),
            Some(&viewer),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(list.as_array().unwrap().len(), 1);
        let (s, _) = send(
            &t.router,
            "POST",
            &format!("/api/recordings/{rec1}/bookmarks"),
            Some(&viewer),
            Some(json!({ "at_seconds": -1.0, "label": "bad" })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = send(
            &t.router,
            "DELETE",
            &format!("/api/bookmarks/{bm_id}"),
            Some(&viewer),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);

        // Spectator cannot delete recordings, manage rules/users/logs/notifications.
        assert_eq!(
            send(
                &t.router,
                "DELETE",
                &format!("/api/recordings/{rec1}"),
                Some(&viewer),
                None
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        for uri in ["/api/rules", "/api/users", "/api/logs", "/api/notifications"] {
            assert_eq!(
                send(&t.router, "GET", uri, Some(&viewer), None).await.0,
                StatusCode::FORBIDDEN,
                "{uri}"
            );
        }

        // Manager with permissions on c1 only.
        add_user(
            &t.router,
            &admin,
            json!({
                "username": "mgr", "password": "mgrpass123", "role": "manager",
                "permissions": [{ "camera_id": c1, "privilege": 15 }, { "camera_id": c2, "privilege": 0 }],
            }),
        )
        .await;
        let mgr = login(&t.router, "mgr", "mgrpass123").await;
        assert_eq!(
            send(&t.router, "GET", &format!("/api/cameras/{c2}"), Some(&mgr), None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        let (s, _) = send(
            &t.router,
            "POST",
            &format!("/api/cameras/{c1}/recording"),
            Some(&mgr),
            Some(json!({ "recording": false })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "recording toggle should be 200");
    }

    #[tokio::test]
    async fn users_guards_and_notification_secret_masking() {
        let t = test_app();
        let admin = login(&t.router, "admin", "adminpass123").await;
        let (_, me) = send(&t.router, "GET", "/api/me", Some(&admin), None).await;
        let admin_id = me["id"].as_i64().unwrap();

        for body in [
            json!({ "enabled": false }),
            json!({ "role": "manager" }),
        ] {
            let (s, _) = send(
                &t.router,
                "PUT",
                &format!("/api/users/{admin_id}"),
                Some(&admin),
                Some(body),
            )
            .await;
            assert_eq!(s, StatusCode::BAD_REQUEST);
        }
        // Self disable/demote rejected; username change is allowed.
        let (s, _) = send(
            &t.router,
            "PUT",
            &format!("/api/users/{admin_id}"),
            Some(&admin),
            Some(json!({ "enabled": false })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = send(
            &t.router,
            "PUT",
            &format!("/api/users/{admin_id}"),
            Some(&admin),
            Some(json!({ "role": "spectator" })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = send(
            &t.router,
            "DELETE",
            &format!("/api/users/{admin_id}"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        let admin2 = add_user(
            &t.router,
            &admin,
            json!({ "username": "admin2", "password": "admin2pass", "role": "admin" }),
        )
        .await;
        let admin2_tok = login(&t.router, "admin2", "admin2pass").await;
        let (s, _) = send(
            &t.router,
            "DELETE",
            &format!("/api/users/{admin2}"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        assert_eq!(
            send(&t.router, "GET", "/api/me", Some(&admin2_tok), None)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );

        // Wrong old password fails; duplicate username rejected.
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/users",
            Some(&admin),
            Some(json!({ "username": "admin", "password": "whatever123", "role": "spectator" })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/users",
            Some(&admin),
            Some(json!({ "username": "short", "password": "123", "role": "spectator" })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // Email settings: password masked on read, preserved on blank/masked writes.
        let email = |password: &str, enabled: bool| {
            json!({
                "enabled": enabled, "smtp_host": "localhost", "smtp_port": 2525,
                "security": "none", "username": "u", "password": password,
                "from_address": "rcam@example.com", "from_name": "rcam",
                "subject_prefix": "[rcam]", "recipients": ["ops@example.com"],
                "attach_snapshot": true,
            })
        };
        let (s, v) = send(
            &t.router,
            "PUT",
            "/api/notifications/email",
            Some(&admin),
            Some(email("secret123", true)),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["email"]["password"], SECRET_MASK);
        let (_, all) = send(
            &t.router,
            "GET",
            "/api/notifications",
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(all["email"]["password"], SECRET_MASK);
        for blank in ["", SECRET_MASK] {
            let (s, _) = send(
                &t.router,
                "PUT",
                "/api/notifications/email",
                Some(&admin),
                Some(email(blank, false)),
            )
            .await;
            assert_eq!(s, StatusCode::OK);
            let conn = t.app.db.lock().unwrap();
            assert_eq!(db::get_email_settings(&conn).unwrap().password, "secret123");
        }
        let mut bad_email = email("pw", false);
        bad_email["recipients"] = json!(["not-an-email"]);
        assert_eq!(
            send(
                &t.router,
                "PUT",
                "/api/notifications/email",
                Some(&admin),
                Some(bad_email)
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );

        // Push token masked/preserved.
        let (s, v) = send(
            &t.router,
            "PUT",
            "/api/notifications/push",
            Some(&admin),
            Some(json!({ "enabled": true, "url": "https://ntfy.sh/topic", "token": "tok123" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["push"]["token"], SECRET_MASK);
        let (s, _) = send(
            &t.router,
            "PUT",
            "/api/notifications/push",
            Some(&admin),
            Some(json!({ "enabled": false, "url": "https://ntfy.sh/topic", "token": "" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            db::get_push_settings(&t.app.db.lock().unwrap())
                .unwrap()
                .token,
            "tok123"
        );

        // Webhook CRUD.
        let (s, wh) = send(
            &t.router,
            "POST",
            "/api/notifications/webhooks",
            Some(&admin),
            Some(json!({ "name": "hook", "url": "https://example.com/hook" })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{wh}");
        let wid = wh["id"].as_i64().unwrap();
        let (s, wh) = send(
            &t.router,
            "PUT",
            &format!("/api/notifications/webhooks/{wid}"),
            Some(&admin),
            Some(json!({ "name": "hook2", "url": "https://example.com/hook2", "enabled": false })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(wh["name"], "hook2");
        assert_eq!(wh["enabled"], false);
        assert_eq!(
            send(
                &t.router,
                "POST",
                "/api/notifications/webhooks",
                Some(&admin),
                Some(json!({ "name": "bad", "url": "ftp://x" }))
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            send(
                &t.router,
                "DELETE",
                &format!("/api/notifications/webhooks/{wid}"),
                Some(&admin),
                None
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );

        // Per-event notification rule customization.
        let (s, rule) = send(
            &t.router,
            "PUT",
            "/api/notifications/rules/motion",
            Some(&admin),
            Some(json!({
                "enabled": true, "channels": ["email", "push"], "min_interval": 30,
                "schedule": "", "subject": "{event} on {camera}", "message": "hi {camera}",
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{rule}");
        assert_eq!(rule["channels"], json!(["email", "push"]));
        assert_eq!(rule["min_interval"], 30);
        assert_eq!(
            send(
                &t.router,
                "PUT",
                "/api/notifications/rules/motion",
                Some(&admin),
                Some(json!({ "enabled": true, "channels": ["sms"] }))
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            send(
                &t.router,
                "PUT",
                "/api/notifications/rules/motion",
                Some(&admin),
                Some(json!({ "enabled": true, "channels": ["email"], "schedule": "bad" }))
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            send(
                &t.router,
                "PUT",
                "/api/notifications/rules/unknown",
                Some(&admin),
                Some(json!({ "enabled": true, "channels": ["email"] }))
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn action_rules_public_webhook_and_validation() {
        let t = test_app();
        let admin = login(&t.router, "admin", "adminpass123").await;
        let c1 = add_cam(&t.router, &admin, "yard").await;
        let sched_active = "1".repeat(336);

        let (s, rule) = send(
            &t.router,
            "POST",
            "/api/rules",
            Some(&admin),
            Some(json!({
                "name": "motion-snapshot",
                "triggers": [{ "kind": "motion", "camera_id": c1, "min_interval": 5 }],
                "actions": [{ "type": "snapshot", "camera_id": c1 }],
                "schedule": sched_active,
            })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{rule}");
        let rule_id = rule["id"].as_i64().unwrap();
        assert_eq!(rule["webhook_token"].as_str().unwrap().len(), 32);
        assert_eq!(rule["schedule"], sched_active);

        let (s, bad) = send(
            &t.router,
            "POST",
            "/api/rules",
            Some(&admin),
            Some(json!({
                "name": "bad",
                "triggers": [{ "kind": "motion", "camera_id": c1 }],
                "actions": [{ "type": "snapshot", "camera_id": c1 }],
                "schedule": "2".repeat(336),
            })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");

        let (s, hook_rule) = send(
            &t.router,
            "POST",
            "/api/rules",
            Some(&admin),
            Some(json!({
                "name": "on-hook",
                "triggers": [{ "kind": "webhook", "min_interval": 0 }],
                "actions": [{ "type": "webhook", "url": "https://example.com/out" }],
            })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{hook_rule}");
        let hook_id = hook_rule["id"].as_i64().unwrap();
        let token = hook_rule["webhook_token"].as_str().unwrap().to_string();

        // Public hook requires no bearer token.
        let (s, v) = send(
            &t.router,
            "POST",
            &format!("/hooks/{token}"),
            None,
            Some(json!({ "event": "custom" })),
        )
        .await;
        assert_eq!(s, StatusCode::ACCEPTED, "{v}");
        assert_eq!(v["accepted"], true);
        assert_eq!(
            send(
                &t.router,
                "POST",
                "/hooks/not-a-token",
                None,
                Some(json!({}))
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        // Invalid JSON body rejected.
        let req = Request::builder()
            .method("POST")
            .uri(format!("/hooks/{token}"))
            .header("content-type", "application/json")
            .body(Body::from("not json"))
            .unwrap();
        let res = t.router.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // Disabling the rule disables its hook.
        let full = json!({
            "name": "on-hook",
            "enabled": false,
            "triggers": [{ "kind": "webhook", "min_interval": 0 }],
            "actions": [{ "type": "webhook", "url": "https://example.com/out" }],
        });
        let (s, _) = send(
            &t.router,
            "PUT",
            &format!("/api/rules/{hook_id}"),
            Some(&admin),
            Some(full),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            send(
                &t.router,
                "POST",
                &format!("/hooks/{token}"),
                None,
                Some(json!({}))
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send(
                &t.router,
                "DELETE",
                &format!("/api/rules/{hook_id}"),
                Some(&admin),
                None
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send(
                &t.router,
                "GET",
                &format!("/api/rules/{rule_id}"),
                Some(&admin),
                None
            )
            .await
            .0,
            StatusCode::OK
        );

        // Camera schedule, motion sensitivity and retention validation.
        for body in [
            json!({ "name": "bad", "rtsp_url": "rtsp://x/y", "schedule": "bad" }),
            json!({ "name": "bad", "rtsp_url": "rtsp://x/y", "motion_sensitivity": 0 }),
            json!({ "name": "bad", "rtsp_url": "rtsp://x/y", "retention_days": 99999 }),
            json!({ "name": "bad", "rtsp_url": "http://x/y" }),
        ] {
            assert_eq!(
                send(&t.router, "POST", "/api/cameras", Some(&admin), Some(body))
                    .await
                    .0,
                StatusCode::BAD_REQUEST
            );
        }
        let (s, cam) = send(
            &t.router,
            "PUT",
            &format!("/api/cameras/{c1}"),
            Some(&admin),
            Some(json!({
                "schedule": "2".repeat(336),
                "motion_enabled": true,
                "motion_sensitivity": 75,
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{cam}");
        assert_eq!(cam["motion_enabled"], true);
        assert_eq!(cam["motion_sensitivity"], 75);
        assert_eq!(cam["schedule"].as_str().unwrap().len(), 336);
        let (s, cam) = send(
            &t.router,
            "PUT",
            &format!("/api/cameras/{c1}"),
            Some(&admin),
            Some(json!({ "schedule": "" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(cam["schedule"].is_null());

        // System log captured the mutations.
        let (s, logs) = send(&t.router, "GET", "/api/logs", Some(&admin), None).await;
        assert_eq!(s, StatusCode::OK);
        let actions: Vec<&str> = logs
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|l| l["action"].as_str())
            .collect();
        assert!(actions.contains(&"login"));
        assert!(actions.contains(&"rule_add"));
        assert!(actions.contains(&"camera_update"));
        assert!(actions.contains(&"rule_delete"));
    }
}


