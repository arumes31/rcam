use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::api::AppState;

pub struct TokenStore {
    tokens: Mutex<HashMap<String, Instant>>,
    ttl: std::time::Duration,
}

impl TokenStore {
    pub fn new(ttl_seconds: i64) -> Self {
        TokenStore {
            tokens: Mutex::new(HashMap::new()),
            ttl: std::time::Duration::from_secs(ttl_seconds.max(60) as u64),
        }
    }

    pub fn issue(&self) -> String {
        let token = uuid::Uuid::new_v4().to_string();
        self.tokens.lock().unwrap().insert(token.clone(), Instant::now());
        token
    }

    pub fn revoke(&self, token: &str) {
        self.tokens.lock().unwrap().remove(token);
    }

    pub fn valid(&self, token: &str) -> bool {
        let mut tokens = self.tokens.lock().unwrap();
        // opportunistic expiry sweep
        tokens.retain(|_, t| t.elapsed() < self.ttl);
        tokens.contains_key(token)
    }
}

/// Constant-time string comparison for the admin password.
pub fn password_matches(expected: &str, provided: &str) -> bool {
    let a = expected.as_bytes();
    let b = provided.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Middleware: every `/api/*` route except `/api/login` requires a valid
/// bearer token. Static assets and `/recordings/*` are exempt.
///
/// shortcut: /recordings/* (segment playback/download) is unauthenticated;
/// put it behind a reverse proxy with auth, or tokenize URLs, before exposing
/// beyond a trusted LAN.
pub async fn require_auth(
    State(app): State<std::sync::Arc<AppState>>,
    req: axum::extract::Request,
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
    if app.tokens.valid(token) {
        next.run(req).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "unauthorized" })),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_lifecycle() {
        let store = TokenStore::new(3600);
        let t = store.issue();
        assert!(store.valid(&t));
        assert!(!store.valid("nope"));
        store.revoke(&t);
        assert!(!store.valid(&t));
    }

    #[test]
    fn tokens_are_unique() {
        let store = TokenStore::new(3600);
        let a = store.issue();
        let b = store.issue();
        assert_ne!(a, b);
        assert!(store.valid(&a) && store.valid(&b));
    }

    #[test]
    fn password_compare() {
        assert!(password_matches("hunter2", "hunter2"));
        assert!(!password_matches("hunter2", "hunter3"));
        assert!(!password_matches("hunter2", "hunter2x"));
        assert!(!password_matches("", "x"));
        assert!(password_matches("", ""));
    }
}