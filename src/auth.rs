use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use argon2::password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier};
use argon2::Argon2;
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::api::AppState;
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
}

pub struct TokenStore {
    tokens: Mutex<HashMap<String, Session>>,
    ttl: std::time::Duration,
}

impl TokenStore {
    pub fn new(ttl_seconds: i64) -> Self {
        TokenStore {
            tokens: Mutex::new(HashMap::new()),
            ttl: std::time::Duration::from_secs(ttl_seconds.max(60) as u64),
        }
    }

    pub fn issue(&self, user_id: i64) -> String {
        let token = uuid::Uuid::new_v4().to_string();
        self.tokens.lock().unwrap().insert(
            token.clone(),
            Session {
                user_id,
                issued: Instant::now(),
            },
        );
        token
    }

    pub fn revoke(&self, token: &str) {
        self.tokens.lock().unwrap().remove(token);
    }

    /// User id for a live token; expired tokens are swept opportunistically.
    pub fn user_for(&self, token: &str) -> Option<i64> {
        let mut tokens = self.tokens.lock().unwrap();
        tokens.retain(|_, s| s.issued.elapsed() < self.ttl);
        tokens.get(token).map(|s| s.user_id)
    }

    pub fn revoke_user(&self, user_id: i64) {
        self.tokens.lock().unwrap().retain(|_, s| s.user_id != user_id);
    }

    pub fn revoke_user_except(&self, user_id: i64, keep_token: &str) {
        self.tokens
            .lock()
            .unwrap()
            .retain(|t, s| s.user_id != user_id || t == keep_token);
    }
}

/// Middleware: every `/api/*` route except `/api/login` requires a valid
/// bearer token and an enabled user. Static assets, `/hooks/*` (token-authenticated
/// rule webhooks) and `/recordings/*` are exempt.
///
/// shortcut: /recordings/* (segment playback/download) is unauthenticated;
/// put it behind a reverse proxy with auth, or tokenize URLs, before exposing
/// beyond a trusted LAN.
pub async fn require_auth(
    State(app): State<std::sync::Arc<AppState>>,
    mut req: axum::extract::Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if !path.starts_with("/api/") || path == "/api/login" {
        return next.run(req).await;
    }
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    let Some(user_id) = app.tokens.user_for(token) else {
        return unauthorized();
    };
    let user = {
        let conn = app.db.lock().unwrap();
        db::get_user(&conn, user_id).ok().flatten()
    };
    let Some(user) = user.filter(|u| u.enabled) else {
        app.tokens.revoke_user(user_id);
        return unauthorized();
    };
    let Some(role) = Role::parse(&user.role) else {
        return unauthorized();
    };
    req.extensions_mut().insert(AuthUser {
        id: user.id,
        username: user.username,
        role,
    });
    next.run(req).await
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({ "error": "unauthorized" })),
    )
        .into_response()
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
        use crate::db::{insert_camera, set_permissions, Permission};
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
