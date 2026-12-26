use std::sync::{Arc, Mutex};

use anyhow::Result;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use bytes::Bytes;
use rusqlite::Connection;
use tokio::io::AsyncReadExt;

use crate::auth::{password_matches, require_auth, TokenStore};
use crate::config::Config;
use crate::db::{self, Camera, Recording};
use crate::recorder::{scan_camera_recordings, RecorderManager};

pub struct AppState {
    pub cfg: Config,
    pub db: Arc<Mutex<Connection>>,
    pub tokens: TokenStore,
    pub recorder: Arc<RecorderManager>,
}

impl AppState {
    pub fn new(cfg: Config) -> Result<Arc<AppState>> {
        std::fs::create_dir_all(&cfg.data_dir)?;
        std::fs::create_dir_all(cfg.recordings_dir())?;
        std::fs::create_dir_all(cfg.data_dir.join("snapshots"))?;
        let db = Arc::new(Mutex::new(db::open(&cfg.data_dir.join("rcam.db"))?));
        let recorder = Arc::new(RecorderManager::new(
            cfg.ffmpeg_path.clone(),
            cfg.segment_seconds,
            cfg.data_dir.clone(),
            db.clone(),
        ));
        let tokens = TokenStore::new(cfg.token_ttl_seconds);
        Ok(Arc::new(AppState {
            cfg,
            db,
            tokens,
            recorder,
        }))
    }
}

// ---- errors ----

pub enum ApiError {
    NotFound(String),
    BadRequest(String),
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
            ApiError::Internal(e) => {
                tracing::error!(%e, "internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal error".to_string(),
                )
            }
        };
        (status, Json(serde_json::json!({ "error": msg }))).into_response()
    }
}

type ApiResult<T> = std::result::Result<T, ApiError>;

// ---- auth ----

#[derive(serde::Deserialize)]
struct LoginReq {
    password: String,
}

async fn login(
    State(app): State<Arc<AppState>>,
    Json(req): Json<LoginReq>,
) -> ApiResult<impl IntoResponse> {
    if !password_matches(&app.cfg.admin_password, &req.password) {
        // small constant-ish delay to slow brute force
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        return Err(ApiError::BadRequest("wrong password".into()));
    }
    let token = app.tokens.issue();
    Ok(Json(serde_json::json!({ "token": token })))
}

async fn logout(
    State(app): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    if let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        app.tokens.revoke(token);
    }
    StatusCode::NO_CONTENT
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
}

fn yes() -> bool {
    true
}

#[derive(serde::Deserialize)]
struct UpdateCamera {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    rtsp_url: Option<String>,
    #[serde(default)]
    retention_days: Option<Option<i64>>,
}

#[derive(serde::Deserialize)]
struct RecordingToggle {
    recording: bool,
}

async fn list_cameras(State(app): State<Arc<AppState>>) -> ApiResult<Json<Vec<Camera>>> {
    let conn = app.db.lock().unwrap();
    Ok(Json(db::list_cameras(&conn)?))
}

async fn add_camera(
    State(app): State<Arc<AppState>>,
    Json(req): Json<NewCamera>,
) -> ApiResult<(StatusCode, Json<Camera>)> {
    if req.name.trim().is_empty() {
        return Err(ApiError::BadRequest("name must not be empty".into()));
    }
    // shortcut: rtmp:// ingest accepted at the API but ffmpeg args assume RTSP;
    // add rtmp transport args when Phase 3 lands.
    if !(req.rtsp_url.starts_with("rtsp://")) {
        return Err(ApiError::BadRequest(
            "rtsp_url must start with rtsp://".into(),
        ));
    }
    let id = uuid::Uuid::new_v4().to_string();
    {
        let conn = app.db.lock().unwrap();
        db::insert_camera(&conn, &id, req.name.trim(), req.rtsp_url.trim(), req.recording)?;
        if let Some(days) = req.retention_days {
            db::update_camera(&conn, &id, None, None, Some(Some(days)))?;
        }
    }
    if req.recording {
        app.recorder.start(&id, req.rtsp_url.trim());
    }
    let cam = db::get_camera(&app.db.lock().unwrap(), &id)?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("just-inserted camera vanished")))?;
    Ok((StatusCode::CREATED, Json(cam)))
}

async fn get_camera_handler(
    State(app): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<Camera>> {
    db::get_camera(&app.db.lock().unwrap(), &id)?
        .map(Json)
        .ok_or_else(|| ApiError::NotFound("camera not found".into()))
}

async fn update_camera_handler(
    State(app): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<UpdateCamera>,
) -> ApiResult<Json<Camera>> {
    {
        let conn = app.db.lock().unwrap();
        if db::get_camera(&conn, &id)?.is_none() {
            return Err(ApiError::NotFound("camera not found".into()));
        }
        db::update_camera(
            &conn,
            &id,
            req.name.as_deref(),
            req.rtsp_url.as_deref(),
            req.retention_days,
        )?;
    }
    // URL change while recording: restart the ingest process.
    if req.rtsp_url.is_some() {
        let (recording, url) = {
            let conn = app.db.lock().unwrap();
            let cam = db::get_camera(&conn, &id)?.unwrap();
            (cam.recording, cam.rtsp_url)
        };
        app.recorder.stop(&id);
        if recording {
            app.recorder.start(&id, &url);
        }
    }
    let cam = db::get_camera(&app.db.lock().unwrap(), &id)?
        .ok_or_else(|| ApiError::NotFound("camera not found".into()))?;
    Ok(Json(cam))
}

async fn delete_camera_handler(
    State(app): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    app.recorder.stop(&id);
    let conn = app.db.lock().unwrap();
    if !db::delete_camera(&conn, &id)? {
        return Err(ApiError::NotFound("camera not found".into()));
    }
    // shortcut: recording files are left on disk; remove the folder manually
    // to reclaim space (mirrors "keep evidence" workflows).
    let mut stmt = conn.prepare("DELETE FROM recordings WHERE camera_id = ?1")?;
    stmt.execute(rusqlite::params![id])?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_recording(
    State(app): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<RecordingToggle>,
) -> ApiResult<Json<Camera>> {
    let url = {
        let conn = app.db.lock().unwrap();
        let cam = db::get_camera(&conn, &id)?
            .ok_or_else(|| ApiError::NotFound("camera not found".into()))?;
        db::set_camera_recording(&conn, &id, req.recording)?;
        cam.rtsp_url
    };
    if req.recording {
        app.recorder.start(&id, &url);
    } else {
        app.recorder.stop(&id);
    }
    let cam = db::get_camera(&app.db.lock().unwrap(), &id)?.unwrap();
    Ok(Json(cam))
}

// ---- snapshots & live ----

async fn snapshot(
    State(app): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let url = {
        let conn = app.db.lock().unwrap();
        db::get_camera(&conn, &id)?
            .ok_or_else(|| ApiError::NotFound("camera not found".into()))?
            .rtsp_url
    };
    let out = app
        .cfg
        .data_dir
        .join("snapshots")
        .join(format!("{id}-{}.jpg", uuid::Uuid::new_v4()));
    let status = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::process::Command::new(&app.cfg.ffmpeg_path)
            .args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-rtsp_transport",
                "tcp",
                "-i",
                &url,
                "-frames:v",
                "1",
                "-y",
            ])
            .arg(out.to_string_lossy().to_string())
            .status(),
    )
    .await
    .map_err(|_| ApiError::Internal(anyhow::anyhow!("snapshot timed out")))??;
    if !status.success() {
        return Err(ApiError::Internal(anyhow::anyhow!(
            "ffmpeg snapshot failed ({status})"
        )));
    }
    let bytes = std::fs::read(&out)?;
    let _ = std::fs::remove_file(&out);
    Ok(Response::builder()
        .header(header::CONTENT_TYPE, "image/jpeg")
        .body(Body::from(bytes))
        .unwrap())
}

/// Live H.264 view as fragmented MP4 over HTTP (played by MSE in the browser).
async fn live(
    State(app): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let url = {
        let conn = app.db.lock().unwrap();
        db::get_camera(&conn, &id)?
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

fn default_limit() -> i64 {
    100
}

async fn list_recordings(
    State(app): State<Arc<AppState>>,
    Query(q): Query<RecordingQuery>,
) -> ApiResult<Json<Vec<Recording>>> {
    let conn = app.db.lock().unwrap();
    Ok(Json(db::list_recordings(
        &conn,
        q.camera_id.as_deref(),
        q.limit.clamp(1, 1000),
    )?))
}

async fn delete_recording(
    State(app): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let path = {
        let conn = app.db.lock().unwrap();
        let recs = db::all_recordings(&conn)?;
        let rec = recs
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| ApiError::NotFound("recording not found".into()))?;
        if rec.locked {
            return Err(ApiError::BadRequest("recording is locked".into()));
        }
        db::delete_recording(&conn, id, false)?;
        rec.path
    };
    let full = app.cfg.data_dir.join(&path);
    let _ = std::fs::remove_file(full);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(serde::Deserialize)]
struct LockReq {
    locked: bool,
}

async fn lock_recording(
    State(app): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<LockReq>,
) -> ApiResult<StatusCode> {
    let conn = app.db.lock().unwrap();
    if db::set_recording_locked(&conn, id, req.locked)? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound("recording not found".into()))
    }
}

async fn list_events(
    State(app): State<Arc<AppState>>,
    Query(q): Query<RecordingQuery>,
) -> ApiResult<Json<Vec<db::Event>>> {
    let conn = app.db.lock().unwrap();
    Ok(Json(db::list_events(&conn, q.limit.clamp(1, 1000))?))
}

// ---- status ----

async fn status(State(app): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let conn = app.db.lock().unwrap();
    let cameras = db::list_cameras(&conn)?;
    let recordings = db::list_recordings(&conn, None, 1)?;
    let events = db::list_events(&conn, 1)?;
    let disk = dir_size(&app.cfg.recordings_dir());
    Ok(Json(serde_json::json!({
        "cameras": cameras.iter().map(|c| serde_json::json!({
            "id": c.id, "name": c.name, "recording": c.recording,
            "running": app.recorder.is_running(&c.id),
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

// ---- background workers ----

pub fn spawn_workers(app: Arc<AppState>) {
    // Index new segment files.
    {
        let app = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(
                    app.cfg.scan_interval_seconds.max(1),
                ))
                .await;
                let conn = app.db.lock().unwrap();
                if let Ok(cameras) = db::list_cameras(&conn) {
                    for cam in cameras {
                        let dir = app.cfg.camera_dir(&cam.id);
                        if let Ok(n) = scan_camera_recordings(&dir, &cam.id, &conn, 5)
                            && n > 0 {
                                tracing::debug!(camera = %cam.id, "indexed {n} new segment(s)");
                            }
                    }
                }
            }
        });
    }
    // Retention + orphan cleanup.
    {
        let app = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                let conn = app.db.lock().unwrap();
                let Ok(recs) = db::all_recordings(&conn) else {
                    continue;
                };
                let cutoffs = db::retention_cutoffs(&conn).unwrap_or_default();
                let mut ids =
                    db::select_expired_by_age(&recs, chrono::Utc::now(), app.cfg.retention_days, &cutoffs);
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
                    Ok(n) => tracing::info!("retention: removed {n} recording(s), {deleted_files} file(s)"),
                    Err(e) => tracing::error!("retention cleanup failed: {e}"),
                }
            }
        });
    }
    // Start recording for cameras flagged as recording.
    {
        let conn = app.db.lock().unwrap();
        if let Ok(cameras) = db::list_cameras(&conn) {
            for cam in cameras {
                if cam.recording {
                    app.recorder.start(&cam.id, &cam.rtsp_url);
                }
            }
        }
    }
}

// ---- router ----

pub fn router(app: Arc<AppState>) -> Router {
    let recordings_serve = tower_http::services::ServeDir::new(app.cfg.recordings_dir());
    Router::new()
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/cameras", get(list_cameras).post(add_camera))
        .route(
            "/api/cameras/{id}",
            get(get_camera_handler).put(update_camera_handler).delete(delete_camera_handler),
        )
        .route("/api/cameras/{id}/recording", post(set_recording))
        .route("/api/cameras/{id}/snapshot", get(snapshot))
        .route("/api/cameras/{id}/live", get(live))
        .route("/api/recordings", get(list_recordings))
        .route("/api/recordings/{id}", delete(delete_recording))
        .route("/api/recordings/{id}/lock", post(lock_recording))
        .route("/api/events", get(list_events))
        .route("/api/status", get(status))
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