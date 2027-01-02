use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Extension, Json, Router};
use bytes::Bytes as RawBytes;
use chrono::Local;
use rusqlite::Connection;
use serde_json::json;
use tokio::sync::mpsc;

use crate::auth::{
    self, AuthUser, PRIV_ALL, PRIV_LIVE, PRIV_PLAYBACK, PRIV_RECORD, PRIV_SNAPSHOT, Role,
    TokenStore, hash_password, require_auth,
};
use crate::automation::{self, RuleInput, Trigger};
use crate::config::Config;
use crate::db::{
    self, Camera, EmailSettings, NotificationRule, Permission, PushSettings, Recording, Webhook,
};
use crate::media;
use crate::motion::MotionManager;
use crate::notify;
use crate::recorder::{RecorderManager, desired_mode, scan_camera_recordings};
use crate::schedule;

pub(crate) const SECRET_MASK: &str = "********";

pub struct AppState {
    pub cfg: Config,
    pub db: Arc<Mutex<Connection>>,
    pub tokens: TokenStore,
    pub recorder: Arc<RecorderManager>,
    pub motion: Arc<MotionManager>,
    pub automation: automation::Automation,
    pub http: reqwest::Client,
    /// HTTP client that refuses redirects (used for SSRF-sensitive outbound calls).
    pub http_no_redirect: reqwest::Client,
    /// Limits concurrent storyboard/trim ffmpeg jobs.
    pub media_job_sem: Arc<tokio::sync::Semaphore>,
    /// Latest JPEG frame pushed per phone camera token.
    pub livecam_frames: Mutex<std::collections::HashMap<String, (Vec<u8>, std::time::Instant)>>,
    /// Active RTMP/RTMPS relays keyed by camera id.
    pub broadcasts: Mutex<std::collections::HashMap<String, crate::media_ops::Broadcast>>,
    /// Persistent HMAC signing secret for `/recordings/*` signed media URLs.
    pub media_secret: String,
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
            cfg.validate_bootstrap_password()?;
            let hash = hash_password(&cfg.admin_password)?;
            db::insert_user(&conn, "admin", &hash, "admin", true)?;
        }
        let media_secret = match db::get_setting(&conn, "media_signing_secret")? {
            Some(s) if !s.is_empty() => s,
            _ => {
                let s = format!(
                    "{}{}",
                    uuid::Uuid::new_v4().simple(),
                    uuid::Uuid::new_v4().simple()
                );
                db::set_setting(&conn, "media_signing_secret", &s)?;
                s
            }
        };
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
        let http_no_redirect = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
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
                http_no_redirect,
                media_job_sem: Arc::new(tokio::sync::Semaphore::new(3)),
                livecam_frames: Mutex::new(std::collections::HashMap::new()),
                broadcasts: Mutex::new(std::collections::HashMap::new()),
                media_secret,
            }),
            rx,
        ))
    }
}

// ---- errors ----

#[derive(Debug)]
pub enum ApiError {
    NotFound(String),
    BadRequest(String),
    Forbidden(String),
    Unauthorized(String),
    BadGateway(String),
    /// Message and `Retry-After` seconds.
    TooManyRequests(String, u64),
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

impl From<serde_json::Error> for ApiError {
    fn from(e: serde_json::Error) -> Self {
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
            ApiError::TooManyRequests(m, secs) => {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    [(header::RETRY_AFTER, secs.to_string())],
                    Json(json!({ "error": m })),
                )
                    .into_response();
            }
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

pub(crate) fn bad(msg: impl Into<String>) -> ApiError {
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

pub(crate) fn log_op(conn: &Connection, username: &str, action: &str, detail: Option<&str>) {
    if let Err(e) = db::log_system(conn, username, action, detail) {
        tracing::warn!("system log write failed: {e}");
    }
}

pub(crate) fn require_cap(_user: &AuthUser, ok: bool, what: &str) -> ApiResult<()> {
    if ok {
        Ok(())
    } else {
        Err(ApiError::Forbidden(format!(
            "your role is not allowed to manage {what}"
        )))
    }
}

/// Camera must exist and the caller must hold at least one privilege bit on it.
pub(crate) fn require_camera_access(
    conn: &Connection,
    user: &AuthUser,
    camera_id: &str,
) -> ApiResult<()> {
    if db::get_camera(conn, camera_id)?.is_none() {
        return Err(ApiError::NotFound("camera not found".into()));
    }
    if auth::privilege_for(conn, user, camera_id) == 0 {
        return Err(ApiError::Forbidden("no permission for this camera".into()));
    }
    Ok(())
}

/// Camera must exist and the caller's privilege mask must include `bit`
/// (or all bits when `bit == PRIV_ALL`).
pub(crate) fn require_camera_priv(
    conn: &Connection,
    user: &AuthUser,
    camera_id: &str,
    bit: u8,
) -> ApiResult<()> {
    if db::get_camera(conn, camera_id)?.is_none() {
        return Err(ApiError::NotFound("camera not found".into()));
    }
    let mask = auth::privilege_for(conn, user, camera_id);
    let ok = if bit == PRIV_ALL {
        mask & PRIV_ALL == PRIV_ALL
    } else {
        mask & bit != 0
    };
    if !ok {
        return Err(ApiError::Forbidden(
            "insufficient privileges for this camera".into(),
        ));
    }
    Ok(())
}

pub(crate) fn valid_http_url(url: &str) -> bool {
    (url.starts_with("http://") || url.starts_with("https://")) && (8..=500).contains(&url.len())
}

/// Blocks link-local, unspecified, and cloud metadata addresses while keeping
/// LAN and loopback targets usable for local cameras and tests.
pub(crate) fn is_blocked_metadata_url(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return true;
    };
    let h = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if h == "metadata.google.internal" || h == "metadata" {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_link_local() || v4.is_unspecified(),
            std::net::IpAddr::V6(v6) => {
                v6.is_unspecified()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4.is_link_local() || v4.is_unspecified())
            }
        };
    }
    false
}

pub(crate) fn mask_secret(s: &str) -> String {
    if s.is_empty() {
        String::new()
    } else {
        SECRET_MASK.to_string()
    }
}

pub(crate) fn merge_secret(incoming: &str, existing: &str) -> String {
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
    #[serde(default)]
    totp_code: Option<String>,
}

async fn login(
    State(app): State<Arc<AppState>>,
    Extension(crate::security_ops::ClientIp(ip)): Extension<crate::security_ops::ClientIp>,
    Json(req): Json<LoginReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let username = req
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("admin");
    let guard = crate::security_ops::access_guard();
    let ip_text = ip.map(|ip| ip.to_string()).unwrap_or_default();
    let user = {
        let conn = app.db.lock().unwrap();
        guard
            .check_allowed(&conn, ip, username)
            .map_err(|(_, msg, retry)| match retry {
                Some(secs) => ApiError::TooManyRequests(msg, secs),
                None => ApiError::Forbidden(msg),
            })?;
        db::get_user_by_username(&conn, username)?
    };
    let valid = user
        .as_ref()
        .map(|u| u.enabled && auth::verify_password(&req.password, &u.password_hash))
        .unwrap_or(false);
    let mut ldap_used = false;
    let user = if valid {
        user
    } else {
        // Directory (LDAP/LDAPS) fallback when local password auth fails.
        let ldap_cfg = {
            let conn = app.db.lock().unwrap();
            crate::ldap::get_settings(&conn)
        };
        let mut found = None;
        if ldap_cfg.enabled {
            match crate::ldap::authenticate(&ldap_cfg, username, &req.password).await {
                Ok(crate::ldap::LdapOutcome::Authenticated(identity)) => {
                    let conn = app.db.lock().unwrap();
                    match db::get_user_by_username(&conn, username)? {
                        Some(u) if u.enabled && !u.ldap_dn.trim().is_empty() => {
                            db::update_user_security(&conn, u.id, None, None, Some(&identity.dn))?;
                            found = Some(u);
                        }
                        Some(_) => {
                            tracing::warn!(
                                "LDAP login blocked for local-only account '{username}'"
                            );
                        }
                        None if ldap_cfg.auto_provision => {
                            let hash = hash_password(&uuid::Uuid::new_v4().to_string())?;
                            let role =
                                Role::parse(&ldap_cfg.default_role).unwrap_or(Role::Spectator);
                            let id = db::insert_user(&conn, username, &hash, role.as_str(), true)?;
                            db::update_user_security(&conn, id, None, None, Some(&identity.dn))?;
                            log_op(
                                &conn,
                                username,
                                "ldap_user_provisioned",
                                Some(&format!("{} ({id})", identity.dn)),
                            );
                            found = db::get_user(&conn, id)?;
                        }
                        None => {}
                    }
                    ldap_used = found.is_some();
                }
                Ok(_) => {}
                Err(e) => tracing::warn!("LDAP login error for {username}: {e}"),
            }
        }
        found
    };
    let Some(user) = user.filter(|u| u.enabled) else {
        {
            let conn = app.db.lock().unwrap();
            guard.record_failure(&conn, ip, username);
            db::log_system_from(&conn, username, "login_failed", None, &ip_text)?;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        return Err(ApiError::Unauthorized(
            "invalid username or password".into(),
        ));
    };
    if !user.activation_schedule.trim().is_empty()
        && !schedule::allowed_at(&user.activation_schedule, &Local::now())
    {
        let conn = app.db.lock().unwrap();
        log_op(&conn, &user.username, "login_blocked_schedule", None);
        return Err(ApiError::Forbidden(
            "account is outside its activation schedule".into(),
        ));
    }
    if user.totp_enabled {
        let supplied = req.totp_code.as_deref().map(str::trim).unwrap_or("");
        if supplied.is_empty() {
            return Ok(Json(json!({ "totp_required": true })));
        }
        let now_s = chrono::Utc::now().timestamp();
        let failed = {
            let conn = app.db.lock().unwrap();
            let Some(fresh) = db::get_user(&conn, user.id)? else {
                return Err(ApiError::Unauthorized("invalid 2FA code".into()));
            };
            if !fresh.totp_enabled {
                false
            } else if let Some(step) =
                crate::totp::verify_totp_step(&fresh.totp_secret, supplied, now_s)
                && step > fresh.last_totp_step
            {
                let changed = conn.execute(
                    "UPDATE users SET last_totp_step = ?1 WHERE id = ?2 AND last_totp_step < ?1",
                    rusqlite::params![step, user.id],
                )?;
                changed != 1
            } else {
                let codes: Vec<String> =
                    serde_json::from_str(&fresh.recovery_codes_json).unwrap_or_default();
                let (matched, remaining) =
                    crate::totp::verify_and_consume_recovery(&codes, supplied);
                if matched {
                    let rem_json = serde_json::to_string(&remaining)?;
                    let changed = conn.execute(
                        "UPDATE users SET recovery_codes_json = ?1 WHERE id = ?2 AND recovery_codes_json = ?3",
                        rusqlite::params![rem_json, user.id, fresh.recovery_codes_json],
                    )?;
                    if changed == 1 {
                        log_op(&conn, &user.username, "login_recovery_code_used", None);
                        false
                    } else {
                        true
                    }
                } else {
                    log_op(&conn, &user.username, "login_totp_failed", None);
                    true
                }
            }
        };
        if failed {
            guard.record_failure(&app.db.lock().unwrap(), ip, username);
            tokio::time::sleep(Duration::from_millis(250)).await;
            return Err(ApiError::Unauthorized("invalid 2FA code".into()));
        }
    }
    let role = Role::parse(&user.role)
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("user has invalid role")))?;
    guard.record_success(ip, username);
    let token = app.tokens.issue(user.id);
    {
        let conn = app.db.lock().unwrap();
        db::log_system_from(
            &conn,
            &user.username,
            "login",
            Some(if ldap_used { "ldap" } else { "local" }),
            &ip_text,
        )?;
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
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> Json<serde_json::Value> {
    let totp_enabled = app
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT totp_enabled FROM users WHERE id = ?1",
            [user.id],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0;
    Json(json!({
        "id": user.id,
        "username": user.username,
        "role": user.role.as_str(),
        "capabilities": user.role.capabilities(),
        "totp_enabled": totp_enabled,
    }))
}

#[derive(serde::Deserialize)]
struct PasswordChangeReq {
    current_password: String,
    new_password: String,
}

async fn change_my_password(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    headers: HeaderMap,
    Json(req): Json<PasswordChangeReq>,
) -> ApiResult<StatusCode> {
    if req.new_password.len() < 8 || req.new_password.len() > 256 {
        return Err(bad("new password must be 8..=256 characters"));
    }
    let db_user = {
        let conn = app.db.lock().unwrap();
        db::get_user(&conn, user.id)?.ok_or_else(|| ApiError::NotFound("user not found".into()))?
    };
    if !auth::verify_password(&req.current_password, &db_user.password_hash) {
        return Err(ApiError::Unauthorized(
            "current password is incorrect".into(),
        ));
    }
    let hash = hash_password(&req.new_password)?;
    {
        let conn = app.db.lock().unwrap();
        conn.execute(
            "UPDATE users SET password_hash = ?1 WHERE id = ?2",
            rusqlite::params![hash, user.id],
        )?;
        log_op(&conn, &user.username, "self_password_change", None);
    }
    if let Some(tok) = bearer(&headers) {
        app.tokens.revoke_user_except(user.id, tok);
    } else {
        app.tokens.revoke_user(user.id);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn totp_setup(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> ApiResult<Json<serde_json::Value>> {
    let secret = crate::totp::generate_secret();
    let uri = crate::totp::otpauth_uri(&user.username, &secret, "rcam");
    let conn = app.db.lock().unwrap();
    let db_user =
        db::get_user(&conn, user.id)?.ok_or_else(|| ApiError::NotFound("user not found".into()))?;
    if db_user.totp_enabled {
        return Err(bad("2FA is already enabled; disable it first"));
    }
    db::set_user_totp(&conn, user.id, &secret, false, "[]")?;
    db::set_user_last_totp_step(&conn, user.id, 0)?;
    log_op(&conn, &user.username, "totp_setup_started", None);
    Ok(Json(json!({ "secret": secret, "otpauth_uri": uri })))
}

#[derive(serde::Deserialize)]
struct TotpCodeReq {
    code: String,
}

async fn totp_enable(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<TotpCodeReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let now_s = chrono::Utc::now().timestamp();
    let codes = crate::totp::generate_recovery_codes(8);
    let codes_json = serde_json::to_string(&codes)?;
    {
        let conn = app.db.lock().unwrap();
        let db_user = db::get_user(&conn, user.id)?
            .ok_or_else(|| ApiError::NotFound("user not found".into()))?;
        if db_user.totp_enabled {
            return Err(bad("2FA is already enabled; disable it first"));
        }
        if db_user.totp_secret.is_empty() {
            return Err(bad("run /api/me/totp/setup first"));
        }
        let Some(step) =
            crate::totp::verify_totp_step(&db_user.totp_secret, req.code.trim(), now_s)
        else {
            return Err(bad("invalid verification code"));
        };
        db::set_user_totp(&conn, user.id, &db_user.totp_secret, true, &codes_json)?;
        db::set_user_last_totp_step(&conn, user.id, step)?;
        log_op(&conn, &user.username, "totp_enabled", None);
    }
    Ok(Json(json!({ "enabled": true, "recovery_codes": codes })))
}

async fn totp_disable(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<TotpCodeReq>,
) -> ApiResult<StatusCode> {
    let now_s = chrono::Utc::now().timestamp();
    let supplied = req.code.trim();
    let failed = {
        let conn = app.db.lock().unwrap();
        let db_user = db::get_user(&conn, user.id)?
            .ok_or_else(|| ApiError::NotFound("user not found".into()))?;
        if !db_user.totp_enabled {
            return Ok(StatusCode::NO_CONTENT);
        }
        let totp_ok = crate::totp::verify_totp_step(&db_user.totp_secret, supplied, now_s)
            .is_some_and(|step| step > db_user.last_totp_step);
        let codes: Vec<String> =
            serde_json::from_str(&db_user.recovery_codes_json).unwrap_or_default();
        let (rec_ok, _) = crate::totp::verify_and_consume_recovery(&codes, supplied);
        if totp_ok || rec_ok {
            db::set_user_totp(&conn, user.id, "", false, "[]")?;
            db::set_user_last_totp_step(&conn, user.id, 0)?;
            log_op(&conn, &user.username, "totp_disabled", None);
            false
        } else {
            true
        }
    };
    if failed {
        tokio::time::sleep(Duration::from_millis(250)).await;
        return Err(ApiError::Unauthorized("invalid 2FA code".into()));
    }
    Ok(StatusCode::NO_CONTENT)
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
    #[serde(default)]
    substream_url: Option<String>,
    #[serde(default)]
    transport: Option<String>,
    #[serde(default)]
    vendor: Option<String>,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default)]
    quota_gb: Option<i64>,
    #[serde(default)]
    dual_recording: Option<bool>,
    #[serde(default)]
    sub_retention_days: Option<i64>,
    #[serde(default)]
    clip_minutes: Option<i64>,
    #[serde(default)]
    time_lapse_seconds: Option<i64>,
    #[serde(default)]
    edge_source: Option<String>,
    #[serde(default)]
    osd_show_name: Option<bool>,
    #[serde(default)]
    osd_show_time: Option<bool>,
    #[serde(default)]
    osd_show_position: Option<bool>,
    #[serde(default)]
    osd_position: Option<String>,
    #[serde(default)]
    onvif_host: Option<String>,
    #[serde(default)]
    onvif_port: Option<i64>,
    #[serde(default)]
    onvif_username: Option<String>,
    #[serde(default)]
    onvif_password: Option<String>,
    #[serde(default)]
    onvif_profile_token: Option<String>,
    #[serde(default)]
    onvif_events: Option<bool>,
    #[serde(default)]
    ptz_auto_track: Option<bool>,
    #[serde(default)]
    analytics_enabled: Option<bool>,
    #[serde(default)]
    analytics_config: Option<serde_json::Value>,
    #[serde(default)]
    fisheye_mode: Option<String>,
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
    #[serde(default)]
    substream_url: Option<String>,
    #[serde(default)]
    transport: Option<String>,
    #[serde(default)]
    vendor: Option<String>,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default)]
    quota_gb: Option<i64>,
    #[serde(default)]
    dual_recording: Option<bool>,
    #[serde(default)]
    sub_retention_days: Option<i64>,
    #[serde(default)]
    clip_minutes: Option<i64>,
    #[serde(default)]
    time_lapse_seconds: Option<i64>,
    #[serde(default)]
    edge_source: Option<String>,
    #[serde(default)]
    osd_show_name: Option<bool>,
    #[serde(default)]
    osd_show_time: Option<bool>,
    #[serde(default)]
    osd_show_position: Option<bool>,
    #[serde(default)]
    osd_position: Option<String>,
    #[serde(default)]
    onvif_host: Option<String>,
    #[serde(default)]
    onvif_port: Option<i64>,
    #[serde(default)]
    onvif_username: Option<String>,
    #[serde(default)]
    onvif_password: Option<String>,
    #[serde(default)]
    onvif_profile_token: Option<String>,
    #[serde(default)]
    onvif_events: Option<bool>,
    #[serde(default)]
    ptz_auto_track: Option<bool>,
    #[serde(default)]
    analytics_enabled: Option<bool>,
    #[serde(default)]
    analytics_config: Option<serde_json::Value>,
    #[serde(default)]
    fisheye_mode: Option<String>,
}

fn check_source_url(url: &str, what: &str) -> ApiResult<()> {
    if !media::valid_source_url(url) {
        return Err(bad(format!(
            "{what} must start with rtsp://, rtsps://, rtmp://, rtmps://, http:// or https://"
        )));
    }
    if url.len() > 500 {
        return Err(bad(format!("{what} is too long (max 500)")));
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad(format!("{what} must not contain whitespace")));
    }
    Ok(())
}

fn check_transport(v: &str) -> ApiResult<String> {
    let t = v.trim().to_ascii_lowercase();
    if t != "tcp" && t != "udp" {
        return Err(bad("transport must be tcp or udp"));
    }
    Ok(t)
}

fn check_vendor(v: &str) -> ApiResult<String> {
    let t = v.trim().to_ascii_lowercase();
    if t.is_empty() {
        return Ok("generic".into());
    }
    if t.len() > 32
        || !t
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(bad("vendor must be 1..=32 alphanumeric characters"));
    }
    Ok(t)
}

fn check_fisheye(v: &str) -> ApiResult<String> {
    let t = v.trim().to_ascii_lowercase();
    if t.is_empty() {
        return Ok(String::new());
    }
    if !matches!(t.as_str(), "fisheye" | "equirect" | "panorama") {
        return Err(bad(
            "fisheye_mode must be '', fisheye, equirect or panorama",
        ));
    }
    Ok(t)
}

fn check_osd_position(v: &str) -> ApiResult<String> {
    let t = v.trim().to_ascii_lowercase();
    if !matches!(
        t.as_str(),
        "top-left" | "top-right" | "bottom-left" | "bottom-right"
    ) {
        return Err(bad(
            "osd_position must be top-left, top-right, bottom-left or bottom-right",
        ));
    }
    Ok(t)
}

fn check_analytics_config(v: &serde_json::Value) -> ApiResult<()> {
    if !v.is_object() {
        return Err(bad("analytics_config must be a JSON object"));
    }
    Ok(())
}

fn clean_opt_str(v: Option<&str>) -> Option<String> {
    v.map(str::trim).filter(|s| !s.is_empty()).map(String::from)
}

#[derive(serde::Deserialize)]
struct RecordingToggle {
    recording: bool,
}

fn maybe_redact_camera(mut cam: Camera, user: &AuthUser, non_admin_api_key: bool) -> Camera {
    if !user.role.can_manage_cameras() || non_admin_api_key {
        cam.rtsp_url = crate::security_ops::redact_url(&cam.rtsp_url);
        cam.substream_url = cam
            .substream_url
            .map(|s| crate::security_ops::redact_url(&s));
        cam.event_token.clear();
        cam.onvif_username = None;
        cam.onvif_password.clear();
        cam.analytics_config = crate::security_ops::redact_json(&cam.analytics_config);
    }
    cam
}

fn is_non_admin_api_key(conn: &Connection, headers: &HeaderMap) -> bool {
    let Some(raw) = bearer(headers).filter(|t| t.starts_with(crate::security_ops::API_KEY_PREFIX))
    else {
        return false;
    };
    crate::security_ops::lookup_api_key(conn, raw)
        .is_some_and(|(_, _, scopes)| !scopes.iter().any(|s| s == "admin"))
}

async fn list_cameras(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<Camera>>> {
    let conn = app.db.lock().unwrap();
    let non_admin_key = is_non_admin_api_key(&conn, &headers);
    let cams = db::list_cameras(&conn)?;
    let visible: Vec<Camera> = if user.role.unrestricted_cameras() {
        cams
    } else {
        cams.into_iter()
            .filter(|c| auth::privilege_for(&conn, &user, &c.id) != 0)
            .collect()
    }
    .into_iter()
    .map(|c| maybe_redact_camera(c, &user, non_admin_key))
    .collect();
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
    let url = req.rtsp_url.trim();
    check_source_url(url, "rtsp_url")?;
    if !(1..=100).contains(&req.motion_sensitivity) {
        return Err(bad("motion_sensitivity must be 1..=100"));
    }
    if let Some(d) = req.retention_days
        && !(0..=3650).contains(&d)
    {
        return Err(bad("retention_days must be 0..=3650 (0 = global default)"));
    }
    let schedule = normalize_schedule(req.schedule).map_err(bad)?;
    let substream = clean_opt_str(req.substream_url.as_deref());
    if let Some(s) = &substream {
        check_source_url(s, "substream_url")?;
    }
    let transport = check_transport(req.transport.as_deref().unwrap_or("tcp"))?;
    let vendor = check_vendor(req.vendor.as_deref().unwrap_or("generic"))?;
    let group_id = clean_opt_str(req.group_id.as_deref());
    if let Some(q) = req.quota_gb
        && !(0..=1_000_000).contains(&q)
    {
        return Err(bad(
            "quota_gb must be 0..=1000000 (0 = no per-camera quota)",
        ));
    }
    if let Some(d) = req.sub_retention_days
        && !(0..=3650).contains(&d)
    {
        return Err(bad("sub_retention_days must be 0..=3650"));
    }
    if let Some(m) = req.clip_minutes
        && !(0..=240).contains(&m)
    {
        return Err(bad("clip_minutes must be 0..=240 (0 = server default)"));
    }
    if let Some(t) = req.time_lapse_seconds
        && !(0..=3600).contains(&t)
    {
        return Err(bad("time_lapse_seconds must be 0..=3600 (0 = off)"));
    }
    let edge_source = clean_opt_str(req.edge_source.as_deref());
    if edge_source.as_deref().is_some_and(|s| s.len() > 1000) {
        return Err(bad("edge_source is too long (max 1000)"));
    }
    let osd_position = check_osd_position(req.osd_position.as_deref().unwrap_or("top-left"))?;
    let onvif_host = clean_opt_str(req.onvif_host.as_deref());
    let onvif_port = match req.onvif_port {
        Some(p) if !(0..=65535).contains(&p) => return Err(bad("onvif_port must be 0..=65535")),
        Some(p) if p > 0 => Some(p),
        _ => None,
    };
    let onvif_username = clean_opt_str(req.onvif_username.as_deref());
    let onvif_password = req
        .onvif_password
        .as_deref()
        .filter(|p| !p.is_empty() && *p != SECRET_MASK)
        .unwrap_or("")
        .to_string();
    let onvif_profile_token = clean_opt_str(req.onvif_profile_token.as_deref());
    let analytics_config = req.analytics_config.unwrap_or_else(|| json!({}));
    check_analytics_config(&analytics_config)?;
    let fisheye_mode = check_fisheye(req.fisheye_mode.as_deref().unwrap_or(""))?;
    let id = uuid::Uuid::new_v4().to_string();
    let conn = app.db.lock().unwrap();
    if let Some(g) = &group_id
        && !conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM camera_groups WHERE id = ?1)",
                rusqlite::params![g],
                |r| r.get::<_, i64>(0),
            )?
            .eq(&1)
    {
        return Err(bad("unknown camera group"));
    }
    db::insert_camera(&conn, &id, name, url, req.recording)?;
    let patch = db::CameraPatch {
        retention_days: req.retention_days.filter(|d| *d > 0).map(Some),
        schedule: schedule.as_deref().map(Some),
        motion_enabled: Some(req.motion_enabled),
        motion_sensitivity: Some(req.motion_sensitivity),
        substream_url: Some(substream.as_deref()),
        transport: Some(transport.as_str()),
        vendor: Some(vendor.as_str()),
        group_id: Some(group_id.as_deref()),
        quota_gb: Some(req.quota_gb.filter(|q| *q > 0)),
        dual_recording: Some(req.dual_recording.unwrap_or(false)),
        sub_retention_days: Some(req.sub_retention_days.filter(|d| *d > 0)),
        clip_minutes: Some(req.clip_minutes.filter(|m| *m > 0)),
        time_lapse_seconds: Some(req.time_lapse_seconds.filter(|t| *t > 0)),
        edge_source: Some(edge_source.as_deref()),
        osd_show_name: Some(req.osd_show_name.unwrap_or(false)),
        osd_show_time: Some(req.osd_show_time.unwrap_or(false)),
        osd_show_position: Some(req.osd_show_position.unwrap_or(false)),
        osd_position: Some(osd_position.as_str()),
        onvif_host: Some(onvif_host.as_deref()),
        onvif_port: Some(onvif_port),
        onvif_username: Some(onvif_username.as_deref()),
        onvif_password: (!onvif_password.is_empty()).then_some(onvif_password.as_str()),
        onvif_profile_token: Some(onvif_profile_token.as_deref()),
        onvif_events: Some(req.onvif_events.unwrap_or(false)),
        ptz_auto_track: Some(req.ptz_auto_track.unwrap_or(false)),
        analytics_enabled: Some(req.analytics_enabled.unwrap_or(false)),
        analytics_config: Some(analytics_config),
        fisheye_mode: Some(fisheye_mode.as_str()),
        ..Default::default()
    };
    db::update_camera(&conn, &id, &patch)?;
    // A manager who creates a camera gets full privileges on it without wiping existing grants.
    if !user.role.unrestricted_cameras() {
        db::grant_permission(&conn, user.id, &id, PRIV_ALL)?;
    }
    log_op(&conn, &user.username, "camera_add", Some(name));
    let cam = db::get_camera(&conn, &id)?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("just-inserted camera vanished")))?;
    Ok((StatusCode::CREATED, Json(cam)))
}

async fn get_camera_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Camera>> {
    let conn = app.db.lock().unwrap();
    let non_admin_key = is_non_admin_api_key(&conn, &headers);
    require_camera_access(&conn, &user, &id)?;
    db::get_camera(&conn, &id)?
        .map(|c| Json(maybe_redact_camera(c, &user, non_admin_key)))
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
        Some(u) => {
            check_source_url(u, "rtsp_url")?;
            Some(u)
        }
        None => None,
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
    // Null/blank clears nullable fields; omitted (None) leaves them untouched.
    let substream_patch: Option<Option<String>> = match req.substream_url.as_deref() {
        None => None,
        Some(raw) => match clean_opt_str(Some(raw)) {
            Some(u) => {
                check_source_url(&u, "substream_url")?;
                Some(Some(u))
            }
            None => Some(None),
        },
    };
    let transport = match req.transport.as_deref() {
        Some(t) => Some(check_transport(t)?),
        None => None,
    };
    let vendor = match req.vendor.as_deref() {
        Some(v) => Some(check_vendor(v)?),
        None => None,
    };
    let group_patch: Option<Option<String>> =
        req.group_id.as_deref().map(|raw| clean_opt_str(Some(raw)));
    if let Some(q) = req.quota_gb
        && !(0..=1_000_000).contains(&q)
    {
        return Err(bad("quota_gb must be 0..=1_000_000 (0 = none)"));
    }
    if let Some(d) = req.sub_retention_days
        && !(0..=3650).contains(&d)
    {
        return Err(bad("sub_retention_days must be 0..=3650"));
    }
    if let Some(m) = req.clip_minutes
        && !(0..=240).contains(&m)
    {
        return Err(bad("clip_minutes must be 0..=240 (0 = default)"));
    }
    if let Some(t) = req.time_lapse_seconds
        && !(0..=3600).contains(&t)
    {
        return Err(bad("time_lapse_seconds must be 0..=3600 (0 = off)"));
    }
    let edge_patch: Option<Option<String>> = match req.edge_source.as_deref() {
        None => None,
        Some(raw) => {
            let cleaned = clean_opt_str(Some(raw));
            if cleaned.as_deref().is_some_and(|s| s.len() > 1000) {
                return Err(bad("edge_source is too long (max 1000)"));
            }
            Some(cleaned)
        }
    };
    let osd_position = match req.osd_position.as_deref() {
        Some(p) => Some(check_osd_position(p)?),
        None => None,
    };
    let host_patch: Option<Option<String>> = req
        .onvif_host
        .as_deref()
        .map(|raw| clean_opt_str(Some(raw)));
    let port_patch = match req.onvif_port {
        Some(p) if !(0..=65535).contains(&p) => {
            return Err(bad("onvif_port must be 0..=65535"));
        }
        Some(p) => Some((p > 0).then_some(p)),
        None => None,
    };
    let onvif_user_patch: Option<Option<String>> = req
        .onvif_username
        .as_deref()
        .map(|raw| clean_opt_str(Some(raw)));
    let onvif_token_patch: Option<Option<String>> = req
        .onvif_profile_token
        .as_deref()
        .map(|raw| clean_opt_str(Some(raw)));
    if let Some(c) = &req.analytics_config {
        check_analytics_config(c)?;
    }
    let fisheye = match req.fisheye_mode.as_deref() {
        Some(v) => Some(check_fisheye(v)?),
        None => None,
    };
    let conn = app.db.lock().unwrap();
    require_camera_access(&conn, &user, &id)?;
    let existing =
        db::get_camera(&conn, &id)?.ok_or_else(|| ApiError::NotFound("camera not found".into()))?;
    if let Some(Some(g)) = &group_patch
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM camera_groups WHERE id = ?1)",
            rusqlite::params![g],
            |r| r.get::<_, i64>(0),
        )? != 1
    {
        return Err(bad("unknown camera group"));
    }
    // Only patch onvif_password when the request explicitly supplied one.
    let onvif_pw_value: Option<String> = match req.onvif_password.as_deref() {
        None => None,
        Some(raw) => Some(merge_secret(raw, &existing.onvif_password)),
    };
    let patch = db::CameraPatch {
        name,
        rtsp_url: url,
        retention_days: req.retention_days.map(|d| (d > 0).then_some(d)),
        schedule: schedule_patch.as_ref().map(|s| s.as_deref()),
        motion_enabled: req.motion_enabled,
        motion_sensitivity: req.motion_sensitivity,
        substream_url: substream_patch.as_ref().map(|s| s.as_deref()),
        transport: transport.as_deref(),
        vendor: vendor.as_deref(),
        group_id: group_patch.as_ref().map(|s| s.as_deref()),
        quota_gb: req.quota_gb.map(|q| (q > 0).then_some(q)),
        dual_recording: req.dual_recording,
        sub_retention_days: req.sub_retention_days.map(|d| (d > 0).then_some(d)),
        clip_minutes: req.clip_minutes.map(|m| (m > 0).then_some(m)),
        time_lapse_seconds: req.time_lapse_seconds.map(|t| (t > 0).then_some(t)),
        edge_source: edge_patch.as_ref().map(|s| s.as_deref()),
        osd_show_name: req.osd_show_name,
        osd_show_time: req.osd_show_time,
        osd_show_position: req.osd_show_position,
        osd_position: osd_position.as_deref(),
        onvif_host: host_patch.as_ref().map(|s| s.as_deref()),
        onvif_port: port_patch,
        onvif_username: onvif_user_patch.as_ref().map(|s| s.as_deref()),
        onvif_password: onvif_pw_value.as_deref(),
        onvif_profile_token: onvif_token_patch.as_ref().map(|s| s.as_deref()),
        onvif_events: req.onvif_events,
        ptz_auto_track: req.ptz_auto_track,
        analytics_enabled: req.analytics_enabled,
        analytics_config: req.analytics_config.clone(),
        fisheye_mode: fisheye.as_deref(),
    };
    db::update_camera(&conn, &id, &patch)?;
    log_op(&conn, &user.username, "camera_update", Some(&id));
    let cam =
        db::get_camera(&conn, &id)?.ok_or_else(|| ApiError::NotFound("camera not found".into()))?;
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
        let rec_ids: Vec<(i64, bool)> = conn
            .prepare("SELECT id, locked != 0 FROM recordings WHERE camera_id = ?1")?
            .query_map(rusqlite::params![&id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (rid, locked) in rec_ids {
            if locked {
                return Err(bad("camera has locked recordings"));
            }
            if !crate::forensics::is_recording_held(&conn, rid)?.is_empty() {
                return Err(bad("camera has recordings held by a case"));
            }
            if crate::forensics::protection_hash(&conn, rid)?.is_some() {
                return Err(bad("camera has password-protected recordings"));
            }
        }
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
    crate::live_ops::hub().drop_camera(&id);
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
            Some(&format!(
                "{id}: {}",
                if req.recording { "on" } else { "off" }
            )),
        );
        db::get_camera(&conn, &id)?.ok_or_else(|| ApiError::NotFound("camera not found".into()))?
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

#[derive(serde::Deserialize)]
struct StreamQuery {
    #[serde(default)]
    stream: Option<String>,
    #[serde(default)]
    audio: Option<String>,
}

pub(crate) fn append_rotation_vf(vf: Option<String>, rotation_deg: u16) -> Option<String> {
    // Rotate before masks/OSD so coordinates drawn on the rotated preview align.
    match (crate::hardware_ops::rotation_vf(rotation_deg), vf) {
        (Some(rot), Some(base)) => Some(format!("{rot},{base}")),
        (Some(rot), None) => Some(rot.to_string()),
        (None, base) => base,
    }
}

async fn snapshot(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Query(q): Query<StreamQuery>,
) -> ApiResult<Response> {
    let (cam, vf) = {
        let conn = app.db.lock().unwrap();
        require_camera_priv(&conn, &user, &id, PRIV_SNAPSHOT)?;
        let cam = db::get_camera(&conn, &id)?
            .ok_or_else(|| ApiError::NotFound("camera not found".into()))?;
        let masks = crate::cam_ops::masks_for_camera(&conn, &id).unwrap_or_default();
        let dyn_active = crate::cam_ops::dynamic_mask_active(&conn, &id, 5);
        let rot = crate::hardware_ops::hardware_config_for(&conn, &id).rotation_deg;
        let vf = append_rotation_vf(crate::cam_ops::vf_for_camera(&cam, &masks, dyn_active), rot);
        (cam, vf)
    };
    let use_sub = q.stream.as_deref() == Some("sub");
    let url = if use_sub {
        cam.substream_url.as_deref().unwrap_or(&cam.rtsp_url)
    } else {
        cam.rtsp_url.as_str()
    };
    let bytes =
        media::capture_snapshot_filtered(&app.cfg.ffmpeg_path, url, &cam.transport, vf.as_deref())
            .await
            .map_err(|e| ApiError::BadGateway(format!("snapshot failed: {e}")))?;
    Ok(Response::builder()
        .header(header::CONTENT_TYPE, "image/jpeg")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(bytes))
        .unwrap())
}

/// Live H.264 view as fragmented MP4 over HTTP (served via shared live hub).
async fn live(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<StreamQuery>,
) -> ApiResult<Response> {
    let use_sub = q.stream.as_deref() == Some("sub");
    let want_audio = matches!(q.audio.as_deref(), Some("1") | Some("true"));
    crate::live_ops::live_response(&app, &user, &headers, &id, use_sub, want_audio).await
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
) -> ApiResult<Json<Vec<serde_json::Value>>> {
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
    let now_s = chrono::Utc::now().timestamp();
    let enriched: Vec<serde_json::Value> = visible
        .into_iter()
        .filter_map(|r| {
            let mut v = serde_json::to_value(&r).ok()?;
            let url = crate::totp::media_url_for(&app.media_secret, &r.path, now_s, 3600);
            if let Some(obj) = v.as_object_mut() {
                obj.insert("media_url".into(), serde_json::Value::String(url));
            }
            Some(v)
        })
        .collect();
    Ok(Json(enriched))
}

#[derive(serde::Deserialize)]
struct MediaSigQuery {
    #[serde(default)]
    exp: Option<i64>,
    #[serde(default)]
    sig: Option<String>,
}

async fn serve_recording(
    State(app): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(subpath): Path<String>,
    Query(q): Query<MediaSigQuery>,
) -> ApiResult<Response> {
    let rel = format!("recordings/{subpath}");
    if !crate::playback_ops::safe_rel_path(&rel) {
        return Err(bad("invalid recording path"));
    }
    let cam_seg = subpath.split('/').next().unwrap_or("");
    if !app.cfg.public_recordings {
        let now_s = chrono::Utc::now().timestamp();
        let sig_ok = match (q.exp, q.sig.as_deref()) {
            (Some(exp), Some(sig)) => {
                crate::totp::verify_media_token(&app.media_secret, &rel, exp, sig, now_s)
            }
            _ => false,
        };
        if !sig_ok {
            let user = auth::authenticate_bearer(&app, &headers, "GET", &format!("/{rel}"))
                .map_err(|(s, m)| {
                    if s == StatusCode::FORBIDDEN {
                        ApiError::Forbidden(m.into())
                    } else {
                        ApiError::Unauthorized(m.into())
                    }
                })?;
            let conn = app.db.lock().unwrap();
            let rec_cam: Option<String> = conn
                .query_row(
                    "SELECT camera_id FROM recordings WHERE path = ?1",
                    [&rel],
                    |r| r.get(0),
                )
                .ok();
            let target_cam = rec_cam.as_deref().unwrap_or(cam_seg);
            if target_cam.is_empty() {
                return Err(ApiError::Forbidden("insufficient privileges".into()));
            }
            if !user.role.unrestricted_cameras()
                && auth::privilege_for(&conn, &user, target_cam) & PRIV_PLAYBACK == 0
            {
                return Err(ApiError::Forbidden(
                    "insufficient privileges for this camera".into(),
                ));
            }
        }
    }
    let base = std::fs::canonicalize(app.cfg.recordings_dir())
        .map_err(|_| ApiError::NotFound("recording file not found".into()))?;
    let full = std::fs::canonicalize(base.join(&subpath))
        .map_err(|_| ApiError::NotFound("recording file not found".into()))?;
    if !full.starts_with(&base) {
        return Err(bad("invalid recording path"));
    }
    crate::playback_ops::file_response(&full, &headers, None).await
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
        if !crate::forensics::is_recording_held(&conn, id)?.is_empty() {
            return Err(bad("recording is held by a case"));
        }
        if crate::forensics::protection_hash(&conn, id)?.is_some() {
            return Err(bad(
                "recording is password protected; remove protection before deleting",
            ));
        }
        crate::forensics::remove_frames_for_recording_window(
            &conn,
            &app.cfg.data_dir,
            &rec.camera_id,
            &rec.started_at,
            app.cfg.segment_seconds,
        );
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
    crate::timeline_ops::remove_storyboard(&app.cfg.data_dir, id);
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
    if !req.locked {
        require_cap(&user, user.role.can_manage_cameras(), "unlock recordings")?;
    }
    let conn = app.db.lock().unwrap();
    let rec = db::get_recording(&conn, id)?
        .ok_or_else(|| ApiError::NotFound("recording not found".into()))?;
    require_camera_priv(&conn, &user, &rec.camera_id, PRIV_PLAYBACK)?;
    if !req.locked && !crate::forensics::is_recording_held(&conn, id)?.is_empty() {
        return Err(bad("recording is held by a case and cannot be unlocked"));
    }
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
    let dir = app.cfg.recordings_dir();
    let disk = tokio::task::spawn_blocking(move || dir_size(&dir))
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("disk usage task: {e}")))?;
    let conn = app.db.lock().unwrap();
    let cameras = db::list_cameras(&conn)?;
    let visible: Vec<&Camera> = cameras
        .iter()
        .filter(|c| {
            user.role.unrestricted_cameras() || auth::privilege_for(&conn, &user, &c.id) != 0
        })
        .collect();
    let recordings = db::list_recordings(&conn, None, 1)?;
    let events = db::list_events(&conn, None, 1)?;
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "cameras": visible.iter().map(|c| json!({
            "id": c.id, "name": c.name, "recording": c.recording,
            "running": app.recorder.is_running(&c.id),
            "motion_running": app.motion.is_running(&c.id),
        })).collect::<Vec<_>>(),
        "recording_count": count_recordings(&conn)?,
        "event_count": count_events(&conn)?,
        "disk_usage_bytes": disk,
        "max_storage_bytes": app.cfg.max_storage_gb.saturating_mul(1024 * 1024 * 1024),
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

pub(crate) fn dir_size(dir: &std::path::Path) -> u64 {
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

fn require_rule_action_privs(
    conn: &Connection,
    user: &AuthUser,
    actions: &[db::RuleAction],
) -> ApiResult<()> {
    for a in actions {
        let Some(cam_id) = a.camera_id.as_deref() else {
            continue;
        };
        match a.action_type.as_str() {
            "siren" | "spotlight" => {
                require_cap(user, user.role.can_manage_cameras(), "camera hardware")?;
                require_camera_priv(conn, user, cam_id, PRIV_ALL)?;
            }
            "ptz_preset" => {
                require_camera_priv(conn, user, cam_id, PRIV_LIVE)?;
            }
            _ => {}
        }
    }
    Ok(())
}

async fn add_rule(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(body): Json<RuleBody>,
) -> ApiResult<(StatusCode, Json<db::ActionRule>)> {
    require_cap(&user, user.role.can_manage_rules(), "action rules")?;
    let conn = app.db.lock().unwrap();
    let v = automation::validate_rule(&conn, &rule_input(body)).map_err(bad)?;
    require_rule_action_privs(&conn, &user, &v.actions)?;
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
    require_rule_action_privs(&conn, &user, &v.actions)?;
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
    let rule =
        db::get_rule(&conn, id)?.ok_or_else(|| ApiError::NotFound("rule not found".into()))?;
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
    log_op(
        &conn,
        &user.username,
        "rule_delete",
        Some(&format!("rule {id}")),
    );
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
                r.enabled && r.rule_type == 0 && r.triggers.iter().any(|t| t.kind == "webhook")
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
    Ok((StatusCode::ACCEPTED, Json(json!({ "accepted": true }))))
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
    #[serde(default = "default_webhook_preset_body")]
    preset: String,
}

fn default_webhook_preset_body() -> String {
    "generic".into()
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
    let parsed = reqwest::Url::parse(url).map_err(|_| bad("webhook url is invalid"))?;
    if is_blocked_metadata_url(&parsed) {
        return Err(bad("webhook url targets a blocked address"));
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
    let sms = db::get_sms_settings(&conn)?;
    let rules = db::list_notification_rules(&conn)?;
    let webhooks = db::list_webhooks(&conn)?;
    Ok(Json(json!({
        "email": masked_email(&email)?,
        "push": masked_push(&push),
        "sms": masked_sms(&sms),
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

fn masked_sms(sms: &db::SmsSettings) -> serde_json::Value {
    json!({
        "enabled": sms.enabled,
        "gateway_url": sms.gateway_url,
        "api_key": mask_secret(&sms.api_key),
        "sender": sms.sender,
        "recipients": sms.recipients,
    })
}

async fn put_sms(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(mut incoming): Json<db::SmsSettings>,
) -> ApiResult<Json<serde_json::Value>> {
    require_cap(&user, user.role.can_manage_system(), "notifications")?;
    let conn = app.db.lock().unwrap();
    let existing = db::get_sms_settings(&conn)?;
    incoming.api_key = merge_secret(&incoming.api_key, &existing.api_key);
    let cfg = notify::validate_sms_settings(&incoming).map_err(bad)?;
    db::set_sms_settings(&conn, &cfg)?;
    log_op(
        &conn,
        &user.username,
        "notification_sms_update",
        Some(if cfg.enabled { "enabled" } else { "disabled" }),
    );
    Ok(Json(json!({ "sms": masked_sms(&cfg) })))
}

async fn test_sms(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> ApiResult<Json<serde_json::Value>> {
    require_cap(&user, user.role.can_manage_system(), "notifications")?;
    let cfg = {
        let conn = app.db.lock().unwrap();
        db::get_sms_settings(&conn)?
    };
    match notify::send_test_sms(&app.http, &cfg).await {
        Ok(()) => {
            let conn = app.db.lock().unwrap();
            log_op(&conn, &user.username, "notification_sms_test", Some("ok"));
            Ok(Json(json!({ "ok": true })))
        }
        Err(e) => {
            let conn = app.db.lock().unwrap();
            log_op(
                &conn,
                &user.username,
                "notification_sms_test_failed",
                Some(&e.to_string()),
            );
            Err(ApiError::BadGateway(e.to_string()))
        }
    }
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
    let preset = req.preset.trim().to_ascii_lowercase();
    if !crate::integrations::valid_webhook_preset(&preset) {
        return Err(bad("unknown webhook preset"));
    }
    let conn = app.db.lock().unwrap();
    let id = db::insert_webhook_preset(&conn, &name, &url, req.enabled, &preset)?;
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
    let preset = req.preset.trim().to_ascii_lowercase();
    if !crate::integrations::valid_webhook_preset(&preset) {
        return Err(bad("unknown webhook preset"));
    }
    let conn = app.db.lock().unwrap();
    if !db::update_webhook_preset(&conn, id, &name, &url, req.enabled, &preset)? {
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
        db::get_webhook(&conn, id)?.ok_or_else(|| ApiError::NotFound("webhook not found".into()))?
    };
    let parsed = reqwest::Url::parse(&wh.url).map_err(|_| bad("invalid webhook URL"))?;
    if is_blocked_metadata_url(&parsed) {
        return Err(bad("webhook URL targets a blocked address"));
    }
    let payload = json!({
        "event": "test",
        "source": "rcam",
        "webhook": wh.name,
        "timestamp": db::now(),
    });
    let formatted = crate::integrations::format_webhook_payload(&wh.preset, &payload);
    match notify::send_webhook(&app.http_no_redirect, &wh.url, &formatted).await {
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
        schedule::validate_schedule(sched, 1).map_err(|e| bad(format!("mute schedule: {e}")))?;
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

fn validate_inactivity(minutes: i64) -> ApiResult<i64> {
    if !(0..=10080).contains(&minutes) {
        return Err(bad("inactivity_minutes must be 0..=10080"));
    }
    Ok(minutes)
}

fn validate_activation_schedule(raw: &str) -> ApiResult<String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    schedule::validate_schedule(s, 1).map_err(|e| bad(e.to_string()))?;
    Ok(s.to_string())
}

fn validate_ldap_dn(raw: &str) -> ApiResult<String> {
    let s = raw.trim();
    if s.chars().count() > 500 {
        return Err(bad("ldap_dn is too long (max 500)"));
    }
    Ok(s.to_string())
}

fn user_json(conn: &Connection, u: &db::User) -> Result<serde_json::Value> {
    let perms = db::list_permissions(conn, u.id)?;
    Ok(json!({
        "id": u.id,
        "username": u.username,
        "role": u.role,
        "enabled": u.enabled,
        "created_at": u.created_at,
        "activation_schedule": u.activation_schedule,
        "inactivity_minutes": u.inactivity_minutes,
        "ldap_dn": u.ldap_dn,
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
    #[serde(default)]
    activation_schedule: Option<String>,
    #[serde(default)]
    inactivity_minutes: Option<i64>,
    #[serde(default)]
    ldap_dn: Option<String>,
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
    let activation = req
        .activation_schedule
        .as_deref()
        .map(validate_activation_schedule)
        .transpose()?;
    let inactivity = req
        .inactivity_minutes
        .map(validate_inactivity)
        .transpose()?;
    let ldap_dn = req.ldap_dn.as_deref().map(validate_ldap_dn).transpose()?;
    let conn = app.db.lock().unwrap();
    if db::get_user_by_username(&conn, &username)?.is_some() {
        return Err(bad("username already exists"));
    }
    let perms = validate_permissions(&conn, &req.permissions)?;
    let id = db::insert_user(&conn, &username, &hash, role.as_str(), req.enabled)?;
    db::set_permissions(&conn, id, &perms)?;
    if activation.is_some() || inactivity.is_some() || ldap_dn.is_some() {
        db::update_user_security(
            &conn,
            id,
            activation.as_deref(),
            inactivity,
            ldap_dn.as_deref(),
        )?;
    }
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
    #[serde(default)]
    activation_schedule: Option<String>,
    #[serde(default)]
    inactivity_minutes: Option<i64>,
    #[serde(default)]
    ldap_dn: Option<String>,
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
    let activation = req
        .activation_schedule
        .as_deref()
        .map(validate_activation_schedule)
        .transpose()?;
    let inactivity = req
        .inactivity_minutes
        .map(validate_inactivity)
        .transpose()?;
    let ldap_dn = req.ldap_dn.as_deref().map(validate_ldap_dn).transpose()?;
    {
        let conn = app.db.lock().unwrap();
        let target =
            db::get_user(&conn, id)?.ok_or_else(|| ApiError::NotFound("user not found".into()))?;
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
            && (req.enabled == Some(false) || role_str.is_some_and(|r| r != "admin"));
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
        if activation.is_some() || inactivity.is_some() || ldap_dn.is_some() {
            db::update_user_security(
                &conn,
                id,
                activation.as_deref(),
                inactivity,
                ldap_dn.as_deref(),
            )?;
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
    let updated =
        db::get_user(&conn, id)?.ok_or_else(|| ApiError::NotFound("user not found".into()))?;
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
        let target =
            db::get_user(&conn, id)?.ok_or_else(|| ApiError::NotFound("user not found".into()))?;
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
    let vol_online = crate::storage_ops::volume_online_cached();
    let cameras = {
        let conn = app.db.lock().unwrap();
        db::list_cameras(&conn).unwrap_or_default()
    };
    let local = Local::now();
    let mut desired_rec = Vec::with_capacity(cameras.len());
    let mut desired_motion = Vec::with_capacity(cameras.len());
    {
        let conn = app.db.lock().unwrap();
        let policies = crate::storage_ops::all_policies(&conn);
        for cam in &cameras {
            let mode = if vol_online {
                desired_mode(cam, &local, app.recorder.override_active(&cam.id))
            } else {
                crate::recorder::RecordMode::Off
            };
            let policy = policies.get(&cam.id);
            let masks = crate::cam_ops::masks_for_camera(&conn, &cam.id).unwrap_or_default();
            let dyn_active = crate::cam_ops::dynamic_mask_active(&conn, &cam.id, 5);
            let rot = crate::hardware_ops::hardware_config_for(&conn, &cam.id).rotation_deg;
            let vf =
                append_rotation_vf(crate::cam_ops::vf_for_camera(cam, &masks, dyn_active), rot);
            let clip_seconds = (cam.clip_minutes.filter(|m| *m > 0).map(|m| (m * 60) as u32))
                .unwrap_or(app.cfg.segment_seconds);
            let time_lapse_seconds = cam.time_lapse_seconds.filter(|n| *n > 0).map(|n| n as u64);
            let _ = (clip_seconds, time_lapse_seconds);
            desired_rec.push((
                cam.id.clone(),
                crate::recorder::RecordSpec {
                    url: cam.rtsp_url.clone(),
                    transport: cam.transport.clone(),
                    mode,
                    substream_url: cam.substream_url.clone(),
                    dual_recording: cam.dual_recording,
                    clip_seconds,
                    time_lapse_seconds,
                    vf,
                    backup_url: policy
                        .and_then(|p| p.backup_rtsp_url.clone())
                        .filter(|u| !u.trim().is_empty()),
                    max_bitrate_kbps: policy
                        .and_then(|p| p.max_bitrate_kbps)
                        .and_then(|v| u32::try_from(v).ok()),
                },
            ));
            desired_motion.push((
                cam.id.clone(),
                cam.rtsp_url.clone(),
                cam.recording && cam.motion_enabled,
                cam.motion_sensitivity,
            ));
        }
    }
    Arc::clone(&app.recorder).reconcile(&desired_rec);
    Arc::clone(&app.motion).reconcile(&desired_motion);
}

pub fn spawn_workers(app: Arc<AppState>, rx: mpsc::UnboundedReceiver<Trigger>) {
    crate::storage_ops::refresh_volume_online(&app);
    crate::storage_ops::spawn_volume_probe(app.clone());
    automation::spawn_worker(app.clone(), rx);
    crate::live_ops::spawn_worker(app.clone());
    crate::telemetry::spawn_retry_worker(app.clone());

    // Link spans left open by a crash end at the last heartbeat.
    {
        let app = app.clone();
        {
            let conn = app.db.lock().unwrap();
            let beat = db::get_setting(&conn, "link_heartbeat").ok().flatten();
            let beat: i64 = beat.and_then(|s| s.parse().ok()).unwrap_or(0);
            conn.execute(
                "UPDATE camera_link_spans SET ended_at = MAX(started_at, ?1) WHERE ended_at IS NULL",
                [beat],
            )
            .ok();
        }
        tokio::spawn(async move {
            loop {
                {
                    let conn = app.db.lock().unwrap();
                    let now = chrono::Utc::now().timestamp();
                    db::set_setting(&conn, "link_heartbeat", &now.to_string()).ok();
                    conn.execute(
                        "DELETE FROM camera_link_spans WHERE ended_at < ?1",
                        [now - 400 * 86_400],
                    )
                    .ok();
                }
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        });
    }
    crate::cam_ops::spawn_worker(app.clone());
    crate::onvif::spawn_worker(app.clone());
    crate::media_ops::spawn_worker(app.clone());
    crate::hardware_ops::spawn_worker(app.clone());
    crate::analytics::spawn_worker(app.clone());
    crate::system_ops::spawn_workers(app.clone());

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
                crate::telemetry::mark_reconcile_tick();
            }
        });
    }

    // Index new segment files.
    {
        let app = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(app.cfg.scan_interval_seconds.max(1))).await;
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
                let app = app.clone();
                let run = tokio::task::spawn_blocking(move || {
                    let conn = crate::storage_ops::open_connection(&app)?;
                    crate::storage_ops::run_retention_plan(&conn, &app, false, chrono::Utc::now())
                });
                match run.await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => tracing::error!("retention failed: {e}"),
                    Err(e) => tracing::error!("retention task failed: {e}"),
                }
            }
        });
    }

    // Analytics snapshot + event retention (hourly, own SQLite connection).
    {
        let data_dir = app.cfg.data_dir.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                let dir = data_dir.clone();
                let run = tokio::task::spawn_blocking(move || -> anyhow::Result<(u64, u64)> {
                    let conn = rusqlite::Connection::open(dir.join("rcam.db"))?;
                    conn.busy_timeout(Duration::from_secs(5))?;
                    crate::watchlists::prune_expired_snapshots_and_events(&conn, &dir)
                });
                match run.await {
                    Ok(Ok((files, rows))) if files > 0 || rows > 0 => {
                        tracing::info!(
                            "analytics retention: removed {files} file(s), {rows} row(s)"
                        );
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => tracing::error!("analytics retention failed: {e}"),
                    Err(e) => tracing::error!("analytics retention task failed: {e}"),
                }
            }
        });
    }
}

// ---- router ----

pub fn router(app: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/me/password", post(change_my_password))
        .route("/api/me/totp/setup", post(totp_setup))
        .route("/api/me/totp/enable", post(totp_enable))
        .route("/api/me/totp/disable", post(totp_disable))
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
        .route("/api/notifications/sms", put(put_sms))
        .route("/api/notifications/sms/test", post(test_sms))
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
        .route("/dashboard-account.js", get(dashboard_account_js))
        .route("/playback-cases.js", get(playback_cases_js))
        .route("/canvas-editors.js", get(canvas_editors_js))
        .route("/operator-ops.js", get(operator_ops_js))
        .route("/forensics-analytics.js", get(forensics_analytics_js))
        .route("/fleet-security.js", get(fleet_security_js))
        .route("/style.css", get(style_css))
        .route("/manifest.json", get(manifest_json))
        .route("/sw.js", get(service_worker))
        .route("/icon.svg", get(icon_svg))
        .route("/recordings/{*subpath}", get(serve_recording))
        .merge(crate::cam_ops::router())
        .merge(crate::media_ops::router())
        .merge(crate::playback_ops::router())
        .merge(crate::analytics::router())
        .merge(crate::system_ops::router())
        .merge(crate::health::router())
        .merge(crate::hardware_ops::router())
        .merge(crate::cases::router())
        .merge(crate::timeline_ops::router())
        .merge(crate::integrations::router())
        .merge(crate::forensics::router())
        .merge(crate::live_ops::router())
        .merge(crate::storage_ops::router())
        .merge(crate::watchlists::router())
        .merge(crate::telemetry::router())
        .merge(crate::security_ops::router())
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            require_auth,
        ))
        .with_state(app)
}

const INDEX_HTML: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const DASHBOARD_ACCOUNT_JS: &str = include_str!("../web/dashboard-account.js");
const PLAYBACK_CASES_JS: &str = include_str!("../web/playback-cases.js");
const CANVAS_EDITORS_JS: &str = include_str!("../web/canvas-editors.js");
const OPERATOR_OPS_JS: &str = include_str!("../web/operator-ops.js");
const FORENSICS_ANALYTICS_JS: &str = include_str!("../web/forensics-analytics.js");
const FLEET_SECURITY_JS: &str = include_str!("../web/fleet-security.js");
const STYLE_CSS: &str = include_str!("../web/style.css");
const MANIFEST_JSON: &str = include_str!("../web/manifest.json");
const SERVICE_WORKER: &str = include_str!("../web/sw.js");
const ICON_SVG: &str = include_str!("../web/icon.svg");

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

async fn dashboard_account_js() -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, "application/javascript")
        .body(Body::from(DASHBOARD_ACCOUNT_JS))
        .unwrap()
}

async fn playback_cases_js() -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, "application/javascript")
        .body(Body::from(PLAYBACK_CASES_JS))
        .unwrap()
}

async fn canvas_editors_js() -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, "application/javascript")
        .body(Body::from(CANVAS_EDITORS_JS))
        .unwrap()
}

async fn operator_ops_js() -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, "application/javascript")
        .body(Body::from(OPERATOR_OPS_JS))
        .unwrap()
}

async fn forensics_analytics_js() -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, "application/javascript")
        .body(Body::from(FORENSICS_ANALYTICS_JS))
        .unwrap()
}

async fn fleet_security_js() -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, "application/javascript")
        .body(Body::from(FLEET_SECURITY_JS))
        .unwrap()
}

async fn style_css() -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, "text/css")
        .body(Body::from(STYLE_CSS))
        .unwrap()
}

async fn manifest_json() -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, "application/manifest+json")
        .body(Body::from(MANIFEST_JSON))
        .unwrap()
}

async fn service_worker() -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, "application/javascript")
        .body(Body::from(SERVICE_WORKER))
        .unwrap()
}

async fn icon_svg() -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, "image/svg+xml")
        .body(Body::from(ICON_SVG))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Bytes;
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

    #[tokio::test]
    async fn bootstrap_requires_explicit_password_and_existing_install_restarts() {
        let dir =
            std::env::temp_dir().join(format!("rcam-bootstrap-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.toml");
        let config_text = format!(
            "data_dir = {}\nretention_days = 11\n",
            toml::Value::String(dir.to_string_lossy().into_owned())
        );
        std::fs::write(&config_path, &config_text).unwrap();
        let cfg = Config::load(&config_path).unwrap();
        assert!(cfg.admin_password.is_empty());
        assert!(AppState::new(cfg).is_err());
        std::fs::write(
            &config_path,
            format!("{config_text}admin_password = \"long-unique-test-password\"\n"),
        )
        .unwrap();
        let (app, rx) = AppState::new(Config::load(&config_path).unwrap()).unwrap();
        assert_eq!(db::count_users(&app.db.lock().unwrap()).unwrap(), 1);
        let original_hash = db::get_user_by_username(&app.db.lock().unwrap(), "admin")
            .unwrap()
            .unwrap()
            .password_hash;
        drop(rx);
        drop(app);
        std::fs::write(&config_path, &config_text).unwrap();
        let cfg = Config::load(&config_path).unwrap();
        assert!(cfg.admin_password.is_empty());
        assert_eq!(cfg.retention_days, 11);
        assert_eq!(cfg.data_dir, dir);
        let (app, rx) = AppState::new(cfg).unwrap();
        assert_eq!(db::count_users(&app.db.lock().unwrap()).unwrap(), 1);
        let restarted_hash = db::get_user_by_username(&app.db.lock().unwrap(), "admin")
            .unwrap()
            .unwrap()
            .password_hash;
        assert!(
            original_hash == restarted_hash,
            "stored password must not change"
        );
        assert!(auth::verify_password(
            "long-unique-test-password",
            &restarted_hash
        ));
        drop(rx);
        drop(app);
        let _ = std::fs::remove_dir_all(&dir);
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
        assert!(
            v["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == "manage_users")
        );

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
    async fn pwa_assets_are_public_with_expected_content_types() {
        let t = test_app();
        for (path, ctype, marker) in [
            (
                "/manifest.json",
                "application/manifest+json",
                "\"start_url\"",
            ),
            ("/sw.js", "application/javascript", "rcam-shell"),
            ("/icon.svg", "image/svg+xml", "<svg"),
        ] {
            let (status, headers, body) = send_raw(&t.router, "GET", path, None).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            let ct = headers
                .get(axum::http::header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap();
            assert!(ct.starts_with(ctype), "{path}: {ct}");
            assert!(String::from_utf8_lossy(&body).contains(marker), "{path}");
        }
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
            send(
                &t.router,
                "GET",
                &format!("/api/cameras/{c2}"),
                Some(&viewer),
                None
            )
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
            db::insert_recording(
                &conn,
                &c1,
                "recordings/c1/a.mp4",
                100,
                "2026-01-01T00:00:00Z",
            )
            .unwrap();
            db::insert_recording(
                &conn,
                &c2,
                "recordings/c2/b.mp4",
                100,
                "2026-01-01T00:00:00Z",
            )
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
        for uri in [
            "/api/rules",
            "/api/users",
            "/api/logs",
            "/api/notifications",
        ] {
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
            send(
                &t.router,
                "GET",
                &format!("/api/cameras/{c2}"),
                Some(&mgr),
                None
            )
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

        for body in [json!({ "enabled": false }), json!({ "role": "manager" })] {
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
        let (_, all) = send(&t.router, "GET", "/api/notifications", Some(&admin), None).await;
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
                Some(json!({ "enabled": true, "channels": ["pager"] }))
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
            json!({ "name": "bad", "rtsp_url": "ftp://x/y" }),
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

    async fn send_h(
        router: &Router,
        method: &str,
        uri: &str,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut b = Request::builder().method(method).uri(uri);
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        for (k, v) in headers {
            b = b.header(*k, *v);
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

    async fn send_raw(
        router: &Router,
        method: &str,
        uri: &str,
        token: Option<&str>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut b = Request::builder().method(method).uri(uri);
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        let res = router
            .clone()
            .oneshot(b.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        (status, headers, bytes)
    }

    type UploadLog = Vec<(String, String, Vec<u8>)>;

    #[derive(Clone, Default)]
    struct MockState {
        status_auths: Arc<Mutex<Vec<String>>>,
        created: Arc<Mutex<Vec<(String, serde_json::Value)>>>,
        uploads: Arc<Mutex<UploadLog>>,
    }

    async fn mock_status(
        State(st): State<MockState>,
        headers: HeaderMap,
    ) -> Json<serde_json::Value> {
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        st.status_auths.lock().unwrap().push(auth);
        Json(json!({ "ok": true, "version": "0.0.1" }))
    }

    async fn mock_create_camera(
        State(st): State<MockState>,
        headers: HeaderMap,
        Json(body): Json<serde_json::Value>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let name = body["name"].as_str().unwrap_or("").to_string();
        st.created.lock().unwrap().push((auth, body));
        (
            StatusCode::CREATED,
            Json(json!({ "id": "remote-cam", "name": name })),
        )
    }

    async fn mock_upload(
        State(st): State<MockState>,
        method: axum::http::Method,
        uri: axum::http::Uri,
        _headers: HeaderMap,
        body: Bytes,
    ) -> StatusCode {
        st.uploads.lock().unwrap().push((
            method.to_string(),
            uri.path().to_string(),
            body.to_vec(),
        ));
        if method.as_str() == "PUT" {
            StatusCode::OK
        } else {
            StatusCode::CREATED
        }
    }

    async fn start_mock() -> (String, MockState) {
        let st = MockState::default();
        let app = Router::new()
            .route("/api/status", get(mock_status))
            .route("/api/cameras", post(mock_create_camera))
            .fallback(mock_upload)
            .with_state(st.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), st)
    }

    #[tokio::test]
    async fn time_dual_auth_and_login_guards() {
        let t = test_app();
        // Server time is public for device clock sync.
        let (s, time) = send(&t.router, "GET", "/api/time", None, None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(time["now"].is_string());
        assert!(time["unix"].as_i64().is_some());
        assert!(time["offset_seconds"].is_i64());
        assert!(time["timezone"].is_string());
        assert!(time["ntp"].is_string());

        let admin = login(&t.router, "admin", "adminpass123").await;
        let (s, status) = send(&t.router, "GET", "/api/status", Some(&admin), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(status["version"], env!("CARGO_PKG_VERSION"));

        // Activation schedule blocks login outside the window.
        add_user(
            &t.router,
            &admin,
            json!({
                "username": "nightowl", "password": "nightpass1", "role": "spectator",
                "activation_schedule": "0".repeat(336),
            }),
        )
        .await;
        let (s, v) = send(
            &t.router,
            "POST",
            "/api/login",
            None,
            Some(json!({ "username": "nightowl", "password": "nightpass1" })),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
        // Invalid schedule value is rejected on create.
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/users",
            Some(&admin),
            Some(json!({
                "username": "badsched", "password": "badpass123", "role": "spectator",
                "activation_schedule": "2".repeat(336),
            })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // Dual authorization defaults and validation.
        let (s, cfg) = send(
            &t.router,
            "GET",
            "/api/dual-auth/config",
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(cfg["enabled"], false);
        let (s, _) = send(
            &t.router,
            "PUT",
            "/api/dual-auth/config",
            Some(&admin),
            Some(json!({ "enabled": true, "actions": ["bogus"], "ttl_minutes": 10 })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = send(
            &t.router,
            "PUT",
            "/api/dual-auth/config",
            Some(&admin),
            Some(json!({ "enabled": true, "actions": [], "ttl_minutes": 10 })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, cfg) = send(
            &t.router,
            "PUT",
            "/api/dual-auth/config",
            Some(&admin),
            Some(json!({ "enabled": true, "actions": ["config_change"], "ttl_minutes": 10 })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{cfg}");
        assert_eq!(cfg["enabled"], true);

        add_user(
            &t.router,
            &admin,
            json!({ "username": "sup", "password": "suppass123", "role": "site_admin" }),
        )
        .await;
        let sup = login(&t.router, "sup", "suppass123").await;

        // Config change opens a pending dual-auth request (202) without executing.
        let (s, pending) = send(
            &t.router,
            "POST",
            "/api/modes",
            Some(&admin),
            Some(json!({ "name": "Home" })),
        )
        .await;
        assert_eq!(s, StatusCode::ACCEPTED, "{pending}");
        assert_eq!(pending["dual_auth_required"], true);
        assert_eq!(pending["action"], "config_change");
        let req_id = pending["request_id"].as_i64().unwrap();
        let tok = pending["token"].as_str().unwrap().to_string();
        let (s, modes) = send(&t.router, "GET", "/api/modes", Some(&admin), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            modes.as_array().unwrap().len(),
            0,
            "mode must not exist yet"
        );

        // Pending listing never exposes the elevation token.
        let (s, list) = send(
            &t.router,
            "GET",
            "/api/dual-auth/requests?status=pending",
            Some(&sup),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(!list.to_string().contains(&tok));
        assert_eq!(list[0]["id"], req_id);

        // Requester cannot approve their own request.
        let (s, _) = send(
            &t.router,
            "POST",
            &format!("/api/dual-auth/requests/{req_id}/approve"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        // Still pending until the approver decides.
        let (s, _) = send_h(
            &t.router,
            "POST",
            "/api/modes",
            Some(&admin),
            &[("x-dual-auth", &tok)],
            Some(json!({ "name": "Home" })),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);

        let (s, approved) = send(
            &t.router,
            "POST",
            &format!("/api/dual-auth/requests/{req_id}/approve"),
            Some(&sup),
            Some(json!({ "note": "ok" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{approved}");
        assert_eq!(approved["status"], "approved");
        assert_eq!(approved["approver_name"], "sup");

        // Retry with the approved token succeeds exactly once.
        let (s, mode) = send_h(
            &t.router,
            "POST",
            "/api/modes",
            Some(&admin),
            &[("x-dual-auth", &tok)],
            Some(json!({ "name": "Home" })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{mode}");
        assert_eq!(mode["name"], "Home");
        let (s, _) = send_h(
            &t.router,
            "POST",
            "/api/modes",
            Some(&admin),
            &[("x-dual-auth", &tok)],
            Some(json!({ "name": "Away" })),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "token replay must fail");

        // Reject flow: rejected request can never execute.
        let (s, pending) = send(
            &t.router,
            "POST",
            "/api/modes",
            Some(&admin),
            Some(json!({ "name": "Away" })),
        )
        .await;
        assert_eq!(s, StatusCode::ACCEPTED);
        let req2 = pending["request_id"].as_i64().unwrap();
        let tok2 = pending["token"].as_str().unwrap().to_string();
        let (s, rejected) = send(
            &t.router,
            "POST",
            &format!("/api/dual-auth/requests/{req2}/reject"),
            Some(&sup),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{rejected}");
        assert_eq!(rejected["status"], "rejected");
        let (s, _) = send_h(
            &t.router,
            "POST",
            "/api/modes",
            Some(&admin),
            &[("x-dual-auth", &tok2)],
            Some(json!({ "name": "Away" })),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        // Non-supervisors cannot manage dual-auth or approve.
        add_user(
            &t.router,
            &admin,
            json!({ "username": "view", "password": "viewpass12", "role": "spectator" }),
        )
        .await;
        let viewer = login(&t.router, "view", "viewpass12").await;
        let (s, _) = send(
            &t.router,
            "GET",
            "/api/dual-auth/config",
            Some(&viewer),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = send(
            &t.router,
            "PUT",
            "/api/dual-auth/config",
            Some(&admin),
            Some(json!({ "enabled": false, "actions": ["config_change"], "ttl_minutes": 10 })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }

    #[tokio::test]
    async fn modes_geofences_sites_and_camera_migration() {
        let t = test_app();
        let admin = login(&t.router, "admin", "adminpass123").await;
        let (mock_url, mock) = start_mock().await;

        // Modes CRUD and validation.
        let (s, home) = send(
            &t.router,
            "POST",
            "/api/modes",
            Some(&admin),
            Some(json!({ "name": "Home", "description": "At home" })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{home}");
        let home_id = home["id"].as_i64().unwrap();
        let (s, away) = send(
            &t.router,
            "POST",
            "/api/modes",
            Some(&admin),
            Some(json!({ "name": "Away" })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{away}");
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/modes",
            Some(&admin),
            Some(json!({ "name": "Home" })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/modes",
            Some(&admin),
            Some(json!({ "name": "Bad", "schedule": "2".repeat(336) })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, renamed) = send(
            &t.router,
            "PUT",
            &format!("/api/modes/{home_id}"),
            Some(&admin),
            Some(json!({ "name": "At Home", "description": "At home" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{renamed}");
        assert_eq!(renamed["name"], "At Home");
        // Activation.
        let (s, active) = send(
            &t.router,
            "POST",
            &format!("/api/modes/{home_id}/activate"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(active["active"], true);
        let (s, active) = send(&t.router, "GET", "/api/modes/active", Some(&admin), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(active["mode"]["name"], "At Home");

        // Geofence referencing the renamed mode; invalid mode refs rejected.
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/geofences",
            Some(&admin),
            Some(json!({
                "name": "Bad", "lat": 0.0, "lon": 0.0, "radius_m": 100,
                "mode_inside": "Nope",
            })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, fence) = send(
            &t.router,
            "POST",
            "/api/geofences",
            Some(&admin),
            Some(json!({
                "name": "Office", "lat": 10.0, "lon": 20.0, "radius_m": 1000.0,
                "mode_inside": "At Home", "mode_outside": "Away",
            })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{fence}");
        let fence_id = fence["id"].as_i64().unwrap();
        // Renaming the mode updates geofence references.
        let (s, _) = send(
            &t.router,
            "PUT",
            &format!("/api/modes/{home_id}"),
            Some(&admin),
            Some(json!({ "name": "Homebase", "description": "At home" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, fences) = send(&t.router, "GET", "/api/geofences", Some(&admin), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(fences[0]["mode_inside"], "Homebase");

        // Evaluate inside then outside switches modes.
        let (s, inside) = send(
            &t.router,
            "POST",
            "/api/geofence/evaluate",
            Some(&admin),
            Some(json!({ "lat": 10.0005, "lon": 20.0 })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{inside}");
        assert_eq!(inside["inside"], true);
        assert_eq!(inside["applied_mode"], "Homebase");
        assert_eq!(inside["active_mode"], "Homebase");
        let (s, outside) = send(
            &t.router,
            "POST",
            "/api/geofence/evaluate",
            Some(&admin),
            Some(json!({ "lat": 11.0, "lon": 20.0 })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{outside}");
        assert_eq!(outside["inside"], false);
        assert_eq!(outside["applied_mode"], "Away");
        assert_eq!(outside["active_mode"], "Away");
        // Deleting a mode clears geofence references.
        let (s, _) = send(
            &t.router,
            "DELETE",
            &format!("/api/modes/{home_id}"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        let (s, fences) = send(&t.router, "GET", "/api/geofences", Some(&admin), None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(fences[0]["mode_inside"].is_null());
        let (s, _) = send(
            &t.router,
            "DELETE",
            &format!("/api/geofences/{fence_id}"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);

        // Sites: CRUD, masking, failover order, ping and version check.
        let (s, backup_site) = send(
            &t.router,
            "POST",
            "/api/sites",
            Some(&admin),
            Some(json!({
                "name": "Backup", "api_url": mock_url, "token": "",
                "priority": 5, "enabled": true,
            })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{backup_site}");
        let (s, primary) = send(
            &t.router,
            "POST",
            "/api/sites",
            Some(&admin),
            Some(json!({
                "name": "Primary", "api_url": format!("{mock_url}/"), "token": "site-secret",
                "priority": 20, "enabled": true,
            })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{primary}");
        assert_eq!(primary["token"], "********");
        assert_eq!(primary["api_url"], mock_url);
        let primary_id = primary["id"].as_i64().unwrap();
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/sites",
            Some(&admin),
            Some(json!({ "name": "Bad", "api_url": "ftp://x", "priority": 0 })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        // Masked token round-trips without erasing the stored secret.
        let (s, updated) = send(
            &t.router,
            "PUT",
            &format!("/api/sites/{primary_id}"),
            Some(&admin),
            Some(json!({
                "name": "Primary", "api_url": mock_url, "token": "********",
                "priority": 10, "enabled": true,
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{updated}");
        assert_eq!(updated["token"], "********");

        let (s, failover) = send(&t.router, "GET", "/api/sites/failover", Some(&admin), None).await;
        assert_eq!(s, StatusCode::OK);
        let names: Vec<&str> = failover["sites"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["Backup", "Primary"]);

        let (s, ping) = send(
            &t.router,
            "POST",
            &format!("/api/sites/{primary_id}/ping"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{ping}");
        assert_eq!(ping["ok"], true);
        assert_eq!(ping["status"], "online");
        assert_eq!(ping["version"], "0.0.1");
        assert_eq!(
            mock.status_auths.lock().unwrap().last().map(String::as_str),
            Some("Bearer site-secret")
        );
        let (s, sites) = send(&t.router, "GET", "/api/sites", Some(&admin), None).await;
        assert_eq!(s, StatusCode::OK);
        let pj = sites
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == primary_id)
            .unwrap();
        assert_eq!(pj["status"], "online");
        assert_eq!(pj["version"], "0.0.1");
        assert!(pj["last_seen"].is_string());

        let (s, versions) = send(
            &t.router,
            "POST",
            "/api/sites/version-check",
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{versions}");
        assert_eq!(versions["local_version"], env!("CARGO_PKG_VERSION"));
        let vsites = versions["sites"].as_array().unwrap();
        assert_eq!(vsites.len(), 2);
        assert!(vsites.iter().all(|v| v["ok"] == true));
        // Remote mock reports 0.0.1 < local 0.1.0 -> update available.
        assert!(vsites.iter().any(|v| v["update_available"] == true));

        // Camera migration: remote create succeeds, then local copy is removed.
        let cam = add_cam(&t.router, &admin, "mig-cam").await;
        let rel = format!("recordings/{cam}/clip.mp4");
        {
            let conn = t.app.db.lock().unwrap();
            db::insert_recording(&conn, &cam, &rel, 42, &db::now()).unwrap();
        }
        let (s, mv) = send(
            &t.router,
            "POST",
            &format!("/api/cameras/{cam}/migrate"),
            Some(&admin),
            Some(json!({ "site_id": primary_id })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "migrate failed: {mv}");
        {
            let created = mock.created.lock().unwrap();
            let (auth, payload) = created.last().unwrap();
            assert_eq!(auth, "Bearer site-secret", "migrate must authenticate");
            assert_eq!(payload["name"], "mig-cam");
            assert_eq!(payload["rtsp_url"], "rtsp://host/mig-cam");
            assert!(payload.get("group_id").is_none());
        }
        let (s, cams) = send(&t.router, "GET", "/api/cameras", Some(&admin), None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            cams.as_array()
                .unwrap()
                .iter()
                .all(|c| c["id"] != cam.as_str())
        );
        {
            let conn = t.app.db.lock().unwrap();
            let n: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM recordings WHERE camera_id = ?1",
                    rusqlite::params![cam],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 0);
        }
        // Deleting sites.
        let (s, _) = send(
            &t.router,
            "DELETE",
            &format!("/api/sites/{primary_id}"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn backup_targets_archive_rules_logs_and_ldap() {
        let t = test_app();
        let admin = login(&t.router, "admin", "adminpass123").await;
        let (mock_url, mock) = start_mock().await;

        // Backup target validation and secret masking.
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/backup-targets",
            Some(&admin),
            Some(json!({ "name": "Bad", "kind": "smb", "config": {} })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/backup-targets",
            Some(&admin),
            Some(json!({ "name": "Bad", "kind": "webdav", "config": {} })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, target) = send(
            &t.router,
            "POST",
            "/api/backup-targets",
            Some(&admin),
            Some(json!({
                "name": "Daily", "kind": "webdav",
                "config": { "url": format!("{mock_url}/dav"), "username": "u", "password": "pw" },
                "schedule": "60",
            })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{target}");
        assert_eq!(target["config"]["password"], "********");
        let target_id = target["id"].as_i64().unwrap();

        // A camera with a recording on disk.
        let cam = add_cam(&t.router, &admin, "backup-cam").await;
        let rel = format!("recordings/{cam}/clip1.mp4");
        {
            let conn = t.app.db.lock().unwrap();
            db::insert_recording(&conn, &cam, &rel, 5, &db::now()).unwrap();
        }
        let abs = t.dir.join(&rel);
        std::fs::create_dir_all(abs.parent().unwrap()).unwrap();
        std::fs::write(&abs, b"video").unwrap();

        // Manual run uploads the missing recording and config-backup.json.
        let (s, report) = send(
            &t.router,
            "POST",
            &format!("/api/backup-targets/{target_id}/run"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{report}");
        assert_eq!(report["uploaded"], 1);
        assert_eq!(report["failed"], 0);
        assert_eq!(report["config_uploaded"], true);
        {
            let ups = mock.uploads.lock().unwrap();
            let puts: Vec<(String, &Vec<u8>)> = ups
                .iter()
                .filter(|(m, _, _)| m == "PUT")
                .map(|(_, p, b)| (p.clone(), b))
                .collect();
            assert!(puts.iter().any(|(p, _)| p == &format!("/dav/{rel}")));
            let (_, snapshot) = puts
                .iter()
                .find(|(p, _)| p == "/dav/config-backup.json")
                .expect("config snapshot not uploaded");
            let text = String::from_utf8_lossy(snapshot);
            assert!(text.contains("\"cameras\""));
            assert!(!text.contains("event_token"));
            assert!(!text.contains("password_hash"));
            assert!(!text.contains("onvif_password"));
            // Parent collections were best-effort MKCOL'd.
            assert!(
                ups.iter()
                    .any(|(m, p, _)| m == "MKCOL" && p.starts_with("/dav/recordings"))
            );
        }
        // Second run skips already-backed-up recordings.
        let (s, report2) = send(
            &t.router,
            "POST",
            &format!("/api/backup-targets/{target_id}/run"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{report2}");
        assert_eq!(report2["uploaded"], 0);
        assert_eq!(report2["skipped"], 1);

        // Archive rule validation and manual run with delete_local.
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/archive-rules",
            Some(&admin),
            Some(json!({ "name": "Bad", "target_id": 9999 })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/archive-rules",
            Some(&admin),
            Some(json!({ "name": "Bad", "target_id": target_id, "from_time": "25:00" })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, rule) = send(
            &t.router,
            "POST",
            "/api/archive-rules",
            Some(&admin),
            Some(json!({
                "name": "Archive all", "camera_id": cam, "target_id": target_id,
                "delete_local": true, "kinds": "",
            })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{rule}");
        let rule_id = rule["id"].as_i64().unwrap();
        // Target referenced by a rule cannot be deleted.
        let (s, _) = send(
            &t.router,
            "DELETE",
            &format!("/api/backup-targets/{target_id}"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, run) = send(
            &t.router,
            "POST",
            &format!("/api/archive-rules/{rule_id}/run"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{run}");
        assert_eq!(run["matched"], 1);
        assert_eq!(run["archived"], 1);
        assert_eq!(run["deleted"], 1);
        assert!(!abs.exists(), "delete_local must remove the local file");
        {
            let conn = t.app.db.lock().unwrap();
            let n: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM recordings WHERE camera_id = ?1",
                    rusqlite::params![cam],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 0);
        }
        let (s, _) = send(
            &t.router,
            "DELETE",
            &format!("/api/archive-rules/{rule_id}"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        let (s, _) = send(
            &t.router,
            "DELETE",
            &format!("/api/backup-targets/{target_id}"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);

        // Log settings, rotation and export.
        let (s, logs_cfg) = send(&t.router, "GET", "/api/logs/settings", Some(&admin), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(logs_cfg["retention_days"], 30);
        let (s, _) = send(
            &t.router,
            "PUT",
            "/api/logs/settings",
            Some(&admin),
            Some(json!({ "syslog_enabled": true, "syslog_host": "" })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, saved) = send(
            &t.router,
            "PUT",
            "/api/logs/settings",
            Some(&admin),
            Some(json!({ "retention_days": 7, "max_rows": 2, "rotate_enabled": true })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{saved}");
        assert_eq!(saved["max_rows"], 2);
        let (s, rotated) = send(&t.router, "POST", "/api/logs/rotate", Some(&admin), None).await;
        assert_eq!(s, StatusCode::OK, "{rotated}");
        assert!(rotated["trimmed"].as_u64().unwrap() > 0);

        let (s, headers, html) = send_raw(
            &t.router,
            "GET",
            "/api/logs/export?format=html",
            Some(&admin),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            headers["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/html")
        );
        assert!(
            headers["content-disposition"]
                .to_str()
                .unwrap()
                .contains("attachment")
        );
        assert!(String::from_utf8_lossy(&html).contains("<table>"));
        let (s, headers, xlsx) = send_raw(
            &t.router,
            "GET",
            "/api/logs/export?format=xlsx",
            Some(&admin),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            headers["content-type"]
                .to_str()
                .unwrap()
                .contains("spreadsheet")
        );
        assert_eq!(&xlsx[..2], b"PK");
        let (s, _, _) = send_raw(
            &t.router,
            "GET",
            "/api/logs/export?format=csv",
            Some(&admin),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // Syslog forwarding test to a local UDP socket.
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        let (s, _) = send(
            &t.router,
            "PUT",
            "/api/logs/settings",
            Some(&admin),
            Some(json!({
                "retention_days": 7, "max_rows": 2,
                "syslog_enabled": true, "syslog_host": "127.0.0.1",
                "syslog_port": port, "syslog_protocol": "udp",
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, v) = send(
            &t.router,
            "POST",
            "/api/logs/syslog/test",
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let mut buf = [0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .expect("syslog datagram timed out")
            .unwrap()
            .0;
        let msg = String::from_utf8_lossy(&buf[..n]);
        assert!(msg.starts_with("<134>1 "), "{msg}");
        assert!(msg.contains("syslog forwarding test"), "{msg}");

        // LDAP settings masking/round-trip and disabled-test rejection.
        let (s, ldap) = send(&t.router, "GET", "/api/settings/ldap", Some(&admin), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(ldap["enabled"], false);
        let (s, saved) = send(
            &t.router,
            "PUT",
            "/api/settings/ldap",
            Some(&admin),
            Some(json!({
                "enabled": false, "url": "ldap://directory.example:389",
                "base_dn": "dc=example,dc=com", "bind_dn": "cn=service,dc=example,dc=com",
                "bind_password": "ldap-secret", "user_filter": "(uid={username})",
                "auto_provision": true, "default_role": "spectator",
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{saved}");
        let text = saved.to_string();
        assert!(!text.contains("ldap-secret"));
        assert_eq!(saved["ldap"]["bind_password"], "********");
        // Masked password on update preserves the stored secret.
        let (s, _) = send(
            &t.router,
            "PUT",
            "/api/settings/ldap",
            Some(&admin),
            Some(json!({
                "enabled": false, "url": "ldap://directory.example:389",
                "base_dn": "dc=example,dc=com", "bind_dn": "cn=service,dc=example,dc=com",
                "bind_password": "********", "user_filter": "(uid={username})",
                "auto_provision": true, "default_role": "manager",
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        {
            let conn = t.app.db.lock().unwrap();
            let stored = crate::ldap::get_settings(&conn);
            assert_eq!(stored.bind_password, "ldap-secret");
            assert_eq!(stored.default_role, "manager");
        }
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/settings/ldap/test",
            Some(&admin),
            Some(json!({ "username": "alice", "password": "pw" })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = send(
            &t.router,
            "PUT",
            "/api/settings/ldap",
            Some(&admin),
            Some(json!({ "enabled": true, "user_filter": "uid=static" })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // RBAC: spectators cannot touch system operations.
        add_user(
            &t.router,
            &admin,
            json!({ "username": "view2", "password": "viewpass12", "role": "spectator" }),
        )
        .await;
        let viewer = login(&t.router, "view2", "viewpass12").await;
        for path in [
            "/api/sites",
            "/api/backup-targets",
            "/api/archive-rules",
            "/api/logs/settings",
            "/api/logs/export?format=html",
            "/api/settings/ldap",
        ] {
            let (s, _) = send(&t.router, "GET", path, Some(&viewer), None).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{path}");
        }
        // Any authenticated user can read modes/geofences.
        let (s, _) = send(&t.router, "GET", "/api/modes", Some(&viewer), None).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = send(&t.router, "GET", "/api/geofences", Some(&viewer), None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn optics_diagnostics_and_calibration_rbac() {
        let t = test_app();
        let admin = login(&t.router, "admin", "adminpass123").await;
        let (s, cam) = send(
            &t.router,
            "POST",
            "/api/cameras",
            Some(&admin),
            Some(json!({ "name": "Optics Cam", "rtsp_url": "rtsp://127.0.0.1:1/test" })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        let cam_id = cam["id"].as_str().unwrap().to_string();

        let (s, diag) = send(
            &t.router,
            "GET",
            "/api/optics/diagnostics",
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(diag["probes"].as_array().is_some());

        let (s, saved) = send(
            &t.router,
            "PUT",
            &format!("/api/cameras/{cam_id}/optics/calibration"),
            Some(&admin),
            Some(json!({
                "exposure": 15,
                "brightness": 110,
                "contrast": 105,
                "saturation": 95,
                "ir_mode": "on",
                "wdr": true,
                "hdr": false
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(saved["exposure"], 15);
        assert_eq!(saved["ir_mode"], "on");

        // Invalid calibration bounds -> 400
        let (s, _) = send(
            &t.router,
            "PUT",
            &format!("/api/cameras/{cam_id}/optics/calibration"),
            Some(&admin),
            Some(json!({ "exposure": 250 })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // Status includes max_storage_bytes
        let (s, st) = send(&t.router, "GET", "/api/status", Some(&admin), None).await;
        assert_eq!(s, StatusCode::OK);
        assert!(st.get("max_storage_bytes").is_some());

        // Spectator cannot save calibration and only sees permitted cameras
        add_user(
            &t.router,
            &admin,
            json!({ "username": "optview", "password": "viewpass12", "role": "spectator" }),
        )
        .await;
        let viewer = login(&t.router, "optview", "viewpass12").await;
        let (s, _) = send(
            &t.router,
            "PUT",
            &format!("/api/cameras/{cam_id}/optics/calibration"),
            Some(&viewer),
            Some(json!({ "exposure": 0 })),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, vdiag) = send(
            &t.router,
            "GET",
            "/api/optics/diagnostics",
            Some(&viewer),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(vdiag["calibrations"].get(&cam_id).is_none());
    }

    #[tokio::test]
    async fn phases5_8_backend_routes_and_auth() {
        let t = test_app();
        let admin = login(&t.router, "admin", "adminpass123").await;
        let (s, cam) = send(
            &t.router,
            "POST",
            "/api/cameras",
            Some(&admin),
            Some(json!({ "name": "Gate Cam", "rtsp_url": "rtsp://127.0.0.1:1/gate" })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        let cam_id = cam["id"].as_str().unwrap().to_string();

        // Write a fake recording file and index it.
        let rec_rel = format!("recordings/{cam_id}/20261230-100000.mp4");
        let rec_full = t.dir.join(&rec_rel);
        std::fs::create_dir_all(rec_full.parent().unwrap()).unwrap();
        std::fs::write(&rec_full, b"0123456789abcdef").unwrap();
        {
            let conn = t.app.db.lock().unwrap();
            assert!(
                db::insert_recording(&conn, &cam_id, &rec_rel, 16, "2026-12-30T10:00:00Z").unwrap()
            );
        }

        // /recordings/* is authenticated by default, accepts Bearer and signed URL, rejects bad sig.
        let (s, _) = send(&t.router, "GET", &format!("/{rec_rel}"), None, None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let (s, _) = send(&t.router, "GET", &format!("/{rec_rel}"), Some(&admin), None).await;
        assert_eq!(s, StatusCode::OK);
        let (s, recs) = send(&t.router, "GET", "/api/recordings", Some(&admin), None).await;
        assert_eq!(s, StatusCode::OK);
        let rec_id = recs[0]["id"].as_i64().unwrap();
        let media_url = recs[0]["media_url"].as_str().unwrap().to_string();
        let (s, _) = send(&t.router, "GET", &media_url, None, None).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = send(&t.router, "GET", &format!("{media_url}x"), None, None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);

        // TOTP 2FA setup -> enable -> prompt -> verify -> replay block -> disable.
        let (s, setup) = send(&t.router, "POST", "/api/me/totp/setup", Some(&admin), None).await;
        assert_eq!(s, StatusCode::OK);
        let secret = setup["secret"].as_str().unwrap().to_string();
        let code = crate::totp::totp_at(&secret, chrono::Utc::now().timestamp()).unwrap();
        let (s, en) = send(
            &t.router,
            "POST",
            "/api/me/totp/enable",
            Some(&admin),
            Some(json!({ "code": code })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(en["recovery_codes"].as_array().unwrap().len(), 8);
        let recovery = en["recovery_codes"][0].as_str().unwrap().to_string();
        let recovery2 = en["recovery_codes"][1].as_str().unwrap().to_string();

        // Setup/enable while already enrolled must be rejected without wiping active 2FA.
        let (s, _) = send(&t.router, "POST", "/api/me/totp/setup", Some(&admin), None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/me/totp/enable",
            Some(&admin),
            Some(json!({ "code": code })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        let (s, prompt) = send(
            &t.router,
            "POST",
            "/api/login",
            None,
            Some(json!({ "username": "admin", "password": "adminpass123" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(prompt["totp_required"], true);
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/login",
            None,
            Some(json!({ "username": "admin", "password": "adminpass123", "totp_code": code })),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "replayed TOTP must fail");
        let (s, ok_rec) = send(
            &t.router,
            "POST",
            "/api/login",
            None,
            Some(json!({ "username": "admin", "password": "adminpass123", "totp_code": recovery })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(ok_rec["token"].is_string());
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/login",
            None,
            Some(json!({ "username": "admin", "password": "adminpass123", "totp_code": recovery })),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "recovery code is single-use");
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/me/totp/disable",
            Some(&admin),
            Some(json!({ "code": code })),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::UNAUTHORIZED,
            "replayed TOTP cannot disable 2FA"
        );
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/me/totp/disable",
            Some(&admin),
            Some(json!({ "code": recovery2 })),
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);

        // Spectator without camera privileges is blocked from recordings and cases.
        add_user(
            &t.router,
            &admin,
            json!({ "username": "spec58", "password": "viewpass12", "role": "spectator" }),
        )
        .await;
        let viewer = login(&t.router, "spec58", "viewpass12").await;
        let (s, _) = send(
            &t.router,
            "GET",
            &format!("/{rec_rel}"),
            Some(&viewer),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = send(&t.router, "GET", "/api/cases", Some(&viewer), None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);

        // Unsatisfiable Range header returns 416.
        let req416 = Request::builder()
            .method("GET")
            .uri(format!("/{rec_rel}"))
            .header(header::AUTHORIZATION, format!("Bearer {admin}"))
            .header(header::RANGE, "bytes=99999-100000")
            .body(Body::empty())
            .unwrap();
        let res416 = t.router.clone().oneshot(req416).await.unwrap();
        assert_eq!(res416.status(), StatusCode::RANGE_NOT_SATISFIABLE);

        // Metadata/link-local SSRF guard blocks metadata IPs while allowing loopback.
        assert!(is_blocked_metadata_url(
            &reqwest::Url::parse("http://169.254.169.254/latest/meta-data/").unwrap()
        ));
        assert!(is_blocked_metadata_url(
            &reqwest::Url::parse("http://[::]/").unwrap()
        ));
        assert!(!is_blocked_metadata_url(
            &reqwest::Url::parse("http://127.0.0.1:8080/hook").unwrap()
        ));

        // Health, cases (auto-locking recordings), timeline (signed URLs), detections, hardware, webhooks, WebRTC fallback.
        let (s, _) = send(&t.router, "GET", "/api/health/metrics", Some(&admin), None).await;
        assert_eq!(s, StatusCode::OK);

        let (s, case_obj) = send(
            &t.router,
            "POST",
            "/api/cases",
            Some(&admin),
            Some(json!({ "title": "Incident 1", "description": "Gate event" })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        let cid = case_obj["id"].as_i64().unwrap();
        let (s, _) = send(
            &t.router,
            "POST",
            &format!("/api/cases/{cid}/items"),
            Some(&admin),
            Some(json!({ "item_type": "recording", "recording_id": rec_id, "note": "clip" })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        {
            let conn = t.app.db.lock().unwrap();
            assert!(
                db::get_recording(&conn, rec_id).unwrap().unwrap().locked,
                "attaching a recording to a case must lock it"
            );
        }
        let (s, _) = send(
            &t.router,
            "GET",
            &format!("/api/cases/{cid}"),
            Some(&viewer),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, audit) = send(
            &t.router,
            "GET",
            &format!("/api/cases/{cid}/audit"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(audit["valid"], true);

        let (s, _) = send(
            &t.router,
            "GET",
            "/api/recordings/calendar?month=2026-12",
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, tl) = send(
            &t.router,
            "GET",
            &format!("/api/recordings/timeline?camera_ids={cam_id}&date=2026-12-30"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let tl_url = tl["tracks"][0]["segments"][0]["url"].as_str().unwrap();
        assert!(tl_url.contains("?exp=") && tl_url.contains("&sig="));

        // Siren duration preserved and validated.
        let (s, rule_ok) = send(
            &t.router,
            "POST",
            "/api/rules",
            Some(&admin),
            Some(json!({
                "name": "siren42",
                "rule_type": 0,
                "triggers": [{ "camera_id": cam_id, "kind": "motion" }],
                "actions": [{ "type": "siren", "camera_id": cam_id, "duration_seconds": 42 }]
            })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        assert_eq!(rule_ok["actions"][0]["duration_seconds"], 42);
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/rules",
            Some(&admin),
            Some(json!({
                "name": "sirenBad",
                "rule_type": 0,
                "triggers": [{ "camera_id": cam_id, "kind": "motion" }],
                "actions": [{ "type": "siren", "camera_id": cam_id, "duration_seconds": 999 }]
            })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = send(&t.router, "GET", "/api/detections", Some(&admin), None).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = send(
            &t.router,
            "GET",
            "/api/analytics/heatmap?days=7",
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = send(
            &t.router,
            "GET",
            "/api/analytics/summary?days=1",
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);

        let (s, _) = send(
            &t.router,
            "PUT",
            &format!("/api/cameras/{cam_id}/hardware-config"),
            Some(&admin),
            Some(json!({ "rotation_deg": 90, "lens_role": "wide" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, db_res) = send(
            &t.router,
            "POST",
            &format!("/api/cameras/{cam_id}/doorbell"),
            Some(&admin),
            Some(json!({ "action": "ring" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(db_res["action"], "ring");
        let (s, rtc) = send(
            &t.router,
            "POST",
            &format!("/api/cameras/{cam_id}/webrtc"),
            Some(&admin),
            Some(json!({})),
        )
        .await;
        assert_eq!(s, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(rtc["fallback"], "mse");

        let (s, wh) = send(
            &t.router,
            "POST",
            "/api/notifications/webhooks",
            Some(&admin),
            Some(json!({ "name": "slack-test", "url": "https://example.com/hook", "preset": "slack" })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        assert_eq!(wh["preset"], "slack");
        let (s, _) = send(
            &t.router,
            "POST",
            "/api/notifications/webhooks",
            Some(&admin),
            Some(json!({ "name": "bad", "url": "https://example.com/hook", "preset": "unknown" })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
}
