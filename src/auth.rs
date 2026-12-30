use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};
use axum::Json;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use chrono::{SecondsFormat, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::api::{AppState, log_op};
use crate::db;

pub const PRIV_LIVE: u8 = 1;
pub const PRIV_PLAYBACK: u8 = 2;
pub const PRIV_RECORD: u8 = 4;
pub const PRIV_SNAPSHOT: u8 = 8;
pub const PRIV_ALL: u8 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    SiteAdmin,
    Manager,
    Spectator,
}

impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "admin" => Some(Role::Admin),
            "site_admin" => Some(Role::SiteAdmin),
            "manager" => Some(Role::Manager),
            "spectator" => Some(Role::Spectator),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::SiteAdmin => "site_admin",
            Role::Manager => "manager",
            Role::Spectator => "spectator",
        }
    }

    /// User management and role assignment.
    pub fn can_manage_users(&self) -> bool {
        matches!(self, Role::Admin)
    }

    /// Notifications, system logs and other system-wide settings.
    pub fn can_manage_system(&self) -> bool {
        matches!(self, Role::Admin | Role::SiteAdmin)
    }

    /// Camera CRUD and per-camera settings.
    pub fn can_manage_cameras(&self) -> bool {
        matches!(self, Role::Admin | Role::SiteAdmin | Role::Manager)
    }

    /// Action rules (including schedules).
    pub fn can_manage_rules(&self) -> bool {
        matches!(self, Role::Admin | Role::SiteAdmin | Role::Manager)
    }

    /// Admin and site admin see every camera without explicit grants.
    pub fn unrestricted_cameras(&self) -> bool {
        matches!(self, Role::Admin | Role::SiteAdmin)
    }

    pub fn capabilities(&self) -> Vec<&'static str> {
        let mut caps = Vec::new();
        if self.can_manage_users() {
            caps.push("manage_users");
        }
        if self.can_manage_system() {
            caps.push("manage_system");
        }
        if self.can_manage_cameras() {
            caps.push("manage_cameras");
        }
        if self.can_manage_rules() {
            caps.push("manage_rules");
        }
        if self.unrestricted_cameras() {
            caps.push("all_cameras");
        }
        caps
    }
}

/// The authenticated caller, injected into request extensions by middleware.
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub id: i64,
    pub username: String,
    pub role: Role,
}

/// Effective per-camera privilege bitmask for `user`.
pub fn privilege_for(conn: &Connection, user: &AuthUser, camera_id: &str) -> u8 {
    if user.role.unrestricted_cameras() {
        return PRIV_ALL;
    }
    db::camera_privilege(conn, user.id, camera_id)
        .ok()
        .flatten()
        .unwrap_or(0)
}

pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let hash = Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|e| anyhow::anyhow!("hashing password: {e}"))?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

struct Session {
    user_id: i64,
    issued: Instant,
    last_seen: Instant,
}

pub struct TokenStore {
    tokens: Mutex<HashMap<String, Session>>,
    ttl: Duration,
}

impl TokenStore {
    pub fn new(ttl_seconds: i64) -> Self {
        TokenStore {
            tokens: Mutex::new(HashMap::new()),
            ttl: Duration::from_secs(ttl_seconds.max(60) as u64),
        }
    }

    pub fn issue(&self, user_id: i64) -> String {
        let token = uuid::Uuid::new_v4().to_string();
        let now = Instant::now();
        self.tokens.lock().unwrap().insert(
            token.clone(),
            Session {
                user_id,
                issued: now,
                last_seen: now,
            },
        );
        token
    }

    pub fn revoke(&self, token: &str) {
        self.tokens.lock().unwrap().remove(token);
    }

    /// User id for a live token; expired tokens are swept opportunistically.
    #[cfg(test)]
    pub fn user_for(&self, token: &str) -> Option<i64> {
        let mut tokens = self.tokens.lock().unwrap();
        tokens.retain(|_, s| s.issued.elapsed() < self.ttl);
        tokens.get(token).map(|s| s.user_id)
    }

    /// User id plus idle time since the previous request without refreshing
    /// `last_seen`. Call [`Self::touch`] once the session passes auth checks.
    pub fn peek_idle(&self, token: &str) -> Option<(i64, Duration)> {
        let mut tokens = self.tokens.lock().unwrap();
        tokens.retain(|_, s| s.issued.elapsed() < self.ttl);
        let s = tokens.get(token)?;
        Some((s.user_id, s.last_seen.elapsed()))
    }

    pub fn touch(&self, token: &str) {
        if let Some(s) = self.tokens.lock().unwrap().get_mut(token) {
            s.last_seen = Instant::now();
        }
    }

    pub fn revoke_user(&self, user_id: i64) {
        self.tokens
            .lock()
            .unwrap()
            .retain(|_, s| s.user_id != user_id);
    }

    pub fn revoke_user_except(&self, user_id: i64, keep_token: &str) {
        self.tokens
            .lock()
            .unwrap()
            .retain(|t, s| s.user_id != user_id || t == keep_token);
    }
}

// ---- dual authorization (supervisor elevation) ----

pub const DUAL_AUTH_ACTIONS: [&str; 4] = [
    "camera_delete",
    "recording_delete",
    "user_manage",
    "config_change",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DualAuthConfig {
    pub enabled: bool,
    /// Actions that require a second approver when `enabled` is true.
    pub actions: Vec<String>,
    pub ttl_minutes: i64,
}

impl Default for DualAuthConfig {
    fn default() -> Self {
        DualAuthConfig {
            enabled: false,
            actions: DUAL_AUTH_ACTIONS.iter().map(|s| s.to_string()).collect(),
            ttl_minutes: 15,
        }
    }
}

pub fn validate_dual_auth(cfg: &DualAuthConfig) -> std::result::Result<DualAuthConfig, String> {
    let mut actions: Vec<String> = Vec::new();
    for raw in &cfg.actions {
        let a = raw.trim().to_ascii_lowercase();
        if a.is_empty() {
            continue;
        }
        if !DUAL_AUTH_ACTIONS.contains(&a.as_str()) {
            return Err(format!(
                "unknown dual-auth action: {a} (allowed: {})",
                DUAL_AUTH_ACTIONS.join(", ")
            ));
        }
        if !actions.contains(&a) {
            actions.push(a);
        }
    }
    if !(1..=120).contains(&cfg.ttl_minutes) {
        return Err("ttl_minutes must be 1..=120".into());
    }
    if cfg.enabled && actions.is_empty() {
        return Err("actions must list at least one action when enabled".into());
    }
    Ok(DualAuthConfig {
        enabled: cfg.enabled,
        actions,
        ttl_minutes: cfg.ttl_minutes,
    })
}

pub fn get_dual_auth(conn: &Connection) -> DualAuthConfig {
    db::get_json_setting::<DualAuthConfig>(conn, "dual_auth").unwrap_or_default()
}

pub fn set_dual_auth(conn: &Connection, cfg: &DualAuthConfig) -> anyhow::Result<()> {
    db::set_json_setting(conn, "dual_auth", cfg)
}

/// Map a mutating API request to the dual-auth action it belongs to.
/// Returns `None` when the request is not a protected action.
pub fn dual_action(method: &str, path: &str) -> Option<&'static str> {
    let segs: Vec<&str> = path.trim_matches('/').split('/').collect();
    // segs[0] == "api"
    let is = |m: &str| method.eq_ignore_ascii_case(m);
    let write = is("POST") || is("PUT") || is("PATCH") || is("DELETE");
    if !write || segs.first() != Some(&"api") {
        return None;
    }
    match (segs.get(1).copied(), segs.len()) {
        (Some("cameras"), 3) if is("DELETE") => Some("camera_delete"),
        (Some("recordings"), 3) if is("DELETE") => Some("recording_delete"),
        (Some("recordings"), 4) if segs[3] == "protect" && (is("PUT") || is("DELETE")) => {
            Some("config_change")
        }
        (Some("users"), _) => Some("user_manage"),
        (Some("notifications"), _) if write => Some("config_change"),
        (Some("settings"), _) => Some("config_change"),
        (Some("cameras"), 4) if segs[3] == "migrate" && is("POST") => Some("config_change"),
        (Some("backup-targets"), _) | (Some("archive-rules"), _) => Some("config_change"),
        (Some("sites"), _) => {
            if segs
                .last()
                .is_some_and(|s| matches!(*s, "ping" | "version-check" | "failover"))
            {
                None
            } else {
                Some("config_change")
            }
        }
        (Some("cameras"), 3) if segs[2] == "bulk" => Some("config_change"),
        (Some("cameras"), 5) if segs[3] == "device" => Some("config_change"),
        (Some("cameras"), 4) if segs[3] == "storage-policy" => Some("config_change"),
        (Some("recordings"), 4) if segs[3] == "repair" && is("POST") => Some("config_change"),
        (Some("analytics"), 3) if segs[2] == "retention" => Some("config_change"),
        (Some("storage"), 4) if segs[2] == "retention" && segs[3] == "run" => {
            Some("recording_delete")
        }
        (Some("storage"), 3) if segs[2] == "reclaim-orphans" => Some("recording_delete"),
        (Some("storage"), _) if matches!(segs.get(2).copied(), Some("pools") | Some("volumes")) => {
            Some("config_change")
        }
        (Some("schedules"), _) | (Some("maintenance-windows"), _) | (Some("integrations"), _) => {
            Some("config_change")
        }
        (Some("system"), 4) if segs[2] == "config" => Some("config_change"),
        (Some("security"), _) => Some("config_change"),
        (Some("modes"), _) | (Some("geofences"), _) => Some("config_change"),
        _ => None,
    }
}

fn json_error(status: StatusCode, msg: &str) -> Response {
    (status, Json(serde_json::json!({ "error": msg }))).into_response()
}

/// Enforce dual authorization for `action`. Returns `Some(response)` to stop
/// the request (202 pending with a request token, or 403 invalid elevation).
fn enforce_dual_auth(
    app: &AppState,
    user: &AuthUser,
    action: &str,
    headers: &axum::http::HeaderMap,
) -> Option<Response> {
    let cfg = {
        let conn = app.db.lock().unwrap();
        get_dual_auth(&conn)
    };
    if !cfg.enabled || !cfg.actions.iter().any(|a| a == action) {
        return None;
    }
    let supplied = headers
        .get("x-dual-auth")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    let conn = app.db.lock().unwrap();
    if !supplied.is_empty() {
        let row: Option<(i64, String, i64, String, String)> = conn
            .query_row(
                "SELECT id, status, requester_id, action, expires_at FROM dual_auth_requests WHERE token = ?1",
                params![supplied],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .ok()
            .flatten();
        let Some((id, status, requester_id, req_action, expires_at)) = row else {
            return Some(json_error(
                StatusCode::FORBIDDEN,
                "unknown dual authorization token",
            ));
        };
        if requester_id != user.id || req_action != action {
            return Some(json_error(
                StatusCode::FORBIDDEN,
                "dual authorization token was issued for a different request",
            ));
        }
        match status.as_str() {
            "approved" => {
                let fresh = chrono::DateTime::parse_from_rfc3339(&expires_at)
                    .map(|t| t.with_timezone(&Utc) > Utc::now())
                    .unwrap_or(false);
                if !fresh {
                    let _ = conn.execute(
                        "UPDATE dual_auth_requests SET status = 'expired' WHERE id = ?1",
                        params![id],
                    );
                    return Some(json_error(
                        StatusCode::FORBIDDEN,
                        "dual authorization approval has expired",
                    ));
                }
                let _ = conn.execute(
                    "UPDATE dual_auth_requests SET status = 'used' WHERE id = ?1",
                    params![id],
                );
                log_op(
                    &conn,
                    &user.username,
                    "dual_auth_used",
                    Some(&format!("{action} ({id})")),
                );
                return None;
            }
            "pending" => {
                return Some(json_error(
                    StatusCode::FORBIDDEN,
                    "dual authorization request is still awaiting approval",
                ));
            }
            "used" => {
                return Some(json_error(
                    StatusCode::FORBIDDEN,
                    "dual authorization token was already used",
                ));
            }
            _ => {
                return Some(json_error(
                    StatusCode::FORBIDDEN,
                    "dual authorization request was not approved",
                ));
            }
        }
    }
    // No elevation token: open a pending request for an approver.
    let token = uuid::Uuid::new_v4().to_string();
    let expires_at = (Utc::now() + chrono::Duration::minutes(cfg.ttl_minutes))
        .to_rfc3339_opts(SecondsFormat::Secs, true);
    let created_at = db::now();
    let id = conn
        .execute(
            "INSERT INTO dual_auth_requests (token, requester_id, requester_name, action, status, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?6)",
            params![token, user.id, user.username, action, created_at, expires_at],
        )
        .ok()
        .map(|_| conn.last_insert_rowid())?;
    log_op(
        &conn,
        &user.username,
        "dual_auth_request",
        Some(&format!("{action} ({id})")),
    );
    Some(
        (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({
                "dual_auth_required": true,
                "request_id": id,
                "token": token,
                "action": action,
                "expires_at": expires_at,
                "message": "awaiting supervisor approval; retry with X-Dual-Auth header",
            })),
        )
            .into_response(),
    )
}

/// Validate a bearer token against enabled status, inactivity timeout, and
/// activation schedule, refreshing `last_seen` only after all checks pass.
pub(crate) fn authenticate_bearer(
    app: &AppState,
    headers: &axum::http::HeaderMap,
    method: &str,
    path: &str,
) -> std::result::Result<AuthUser, (StatusCode, &'static str)> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if token.starts_with(crate::security_ops::API_KEY_PREFIX) {
        let conn = app.db.lock().unwrap();
        return crate::security_ops::authenticate_api_key(&conn, token, method, path);
    }
    let Some((user_id, idle)) = app.tokens.peek_idle(token) else {
        return Err((StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    let user = {
        let conn = app.db.lock().unwrap();
        db::get_user(&conn, user_id).ok().flatten()
    };
    let Some(user) = user.filter(|u| u.enabled) else {
        app.tokens.revoke_user(user_id);
        return Err((StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    if user.inactivity_minutes > 0
        && idle >= Duration::from_secs((user.inactivity_minutes as u64).saturating_mul(60))
    {
        app.tokens.revoke(token);
        let conn = app.db.lock().unwrap();
        log_op(
            &conn,
            &user.username,
            "auto_logout_inactive",
            Some(&format!("idle {}s", idle.as_secs())),
        );
        return Err((
            StatusCode::UNAUTHORIZED,
            "signed out automatically after inactivity",
        ));
    }
    if !user.activation_schedule.trim().is_empty()
        && !crate::schedule::allowed_at(&user.activation_schedule, &chrono::Local::now())
    {
        return Err((
            StatusCode::FORBIDDEN,
            "account is outside its activation schedule",
        ));
    }
    let Some(role) = Role::parse(&user.role) else {
        return Err((StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    let is_background = headers
        .get("x-rcam-background")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| matches!(v, "1" | "true"));
    if !is_background {
        app.tokens.touch(token);
    }
    Ok(AuthUser {
        id: user.id,
        username: user.username,
        role,
    })
}

fn client_ip(app: &AppState, req: &axum::extract::Request) -> Option<std::net::IpAddr> {
    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip());
    let trusted: Vec<_> = app
        .cfg
        .trusted_proxies
        .iter()
        .filter_map(|p| crate::security_ops::Cidr::parse(p).ok())
        .collect();
    crate::security_ops::resolve_client_ip(peer, req.headers(), &trusted)
}

fn with_security_headers(mut resp: Response, path: &str) -> Response {
    let h = resp.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        axum::http::HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::X_FRAME_OPTIONS,
        axum::http::HeaderValue::from_static("DENY"),
    );
    h.insert(
        header::REFERRER_POLICY,
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        axum::http::HeaderName::from_static("permissions-policy"),
        axum::http::HeaderValue::from_static("camera=(self), microphone=(self), geolocation=()"),
    );
    let csp = if path.starts_with("/share/") || path.starts_with("/livecam/") {
        "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'"
    } else {
        "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'"
    };
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        axum::http::HeaderValue::from_static(csp),
    );
    resp
}

/// Middleware: every `/api/*` route except `/api/login` and `/api/time`
/// requires a valid bearer token and an enabled user. Static assets,
/// `/hooks/*` (token-authenticated rule webhooks), `/share/*` and
/// `/recordings/*` (self-authenticated with Bearer, signed URL, or config)
/// are exempt.
pub async fn require_auth(
    State(app): State<std::sync::Arc<AppState>>,
    mut req: axum::extract::Request,
    next: Next,
) -> Response {
    let ip = client_ip(&app, &req);
    req.extensions_mut()
        .insert(crate::security_ops::ClientIp(ip));
    let path = req.uri().path().to_string();
    if path.starts_with("/api/")
        || path.starts_with("/recordings/")
        || path.starts_with("/snapshots/")
        || path == "/metrics"
    {
        let denied = {
            let conn = app.db.lock().unwrap();
            crate::security_ops::access_guard().check_ip(&conn, ip)
        };
        if let Err((status, msg, _)) = denied {
            return with_security_headers(json_error(status, &msg), &path);
        }
    }
    if !path.starts_with("/api/") || path == "/api/login" || path == "/api/time" {
        return with_security_headers(next.run(req).await, &path);
    }
    let auth_user = match authenticate_bearer(&app, req.headers(), req.method().as_str(), &path) {
        Ok(u) => u,
        Err((status, msg)) => return with_security_headers(json_error(status, msg), &path),
    };
    if let Some(action) = dual_action(req.method().as_str(), &path)
        && let Some(resp) = enforce_dual_auth(&app, &auth_user, action, req.headers())
    {
        return with_security_headers(resp, &path);
    }
    req.extensions_mut().insert(auth_user);
    with_security_headers(next.run(req).await, &path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_lifecycle() {
        let store = TokenStore::new(3600);
        let t = store.issue(7);
        assert_eq!(store.user_for(&t), Some(7));
        assert_eq!(store.user_for("nope"), None);
        store.revoke(&t);
        assert_eq!(store.user_for(&t), None);
    }

    #[test]
    fn tokens_are_unique_and_revocable_per_user() {
        let store = TokenStore::new(3600);
        let a = store.issue(1);
        let b = store.issue(1);
        let c = store.issue(2);
        assert_ne!(a, b);
        assert_eq!(store.user_for(&a), Some(1));
        store.revoke_user_except(1, &a);
        assert_eq!(store.user_for(&a), Some(1));
        assert_eq!(store.user_for(&b), None);
        assert_eq!(store.user_for(&c), Some(2));
        store.revoke_user(1);
        assert_eq!(store.user_for(&a), None);
        assert_eq!(store.user_for(&c), Some(2));
    }

    #[test]
    fn argon2_roundtrip() {
        let hash = hash_password("hunter42").unwrap();
        assert_ne!(hash, "hunter42");
        assert!(hash.starts_with("$argon2"));
        assert!(verify_password("hunter42", &hash));
        assert!(!verify_password("hunter43", &hash));
        assert!(!verify_password("hunter42", "not-a-hash"));
        // fresh salt each time
        assert_ne!(hash, hash_password("hunter42").unwrap());
    }

    #[test]
    fn role_capabilities() {
        assert!(Role::parse("site_admin").unwrap().can_manage_system());
        assert!(!Role::parse("site_admin").unwrap().can_manage_users());
        assert!(Role::parse("manager").unwrap().can_manage_rules());
        assert!(!Role::parse("manager").unwrap().can_manage_system());
        assert!(!Role::parse("spectator").unwrap().can_manage_cameras());
        assert!(Role::parse("admin").unwrap().can_manage_users());
        assert!(Role::parse("bogus").is_none());
    }

    #[test]
    fn privilege_resolution() {
        use crate::db::{Permission, insert_camera, set_permissions};
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        insert_camera(&conn, "cam1", "Front", "rtsp://x", true).unwrap();
        let uid = db::insert_user(&conn, "mgr", "h", "manager", true).unwrap();
        let mgr = AuthUser {
            id: uid,
            username: "mgr".into(),
            role: Role::Manager,
        };
        assert_eq!(privilege_for(&conn, &mgr, "cam1"), 0);
        set_permissions(
            &conn,
            uid,
            &[Permission {
                camera_id: "cam1".into(),
                privilege: PRIV_LIVE | PRIV_PLAYBACK,
            }],
        )
        .unwrap();
        assert_eq!(privilege_for(&conn, &mgr, "cam1"), 3);
        let admin = AuthUser {
            id: 999,
            username: "admin".into(),
            role: Role::SiteAdmin,
        };
        assert_eq!(privilege_for(&conn, &admin, "cam1"), PRIV_ALL);
        assert_eq!(privilege_for(&conn, &admin, "missing"), PRIV_ALL);
    }
}
