//! Access control (client IP, throttling, API keys), tamper-evident logging,
//! configuration export/restore, link uptime, bulk camera edits and ONVIF
//! device maintenance.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::anyhow;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Extension, Json, Router};
use base64::Engine;
use chrono::{DateTime, Datelike, SecondsFormat, TimeZone, Timelike, Utc};
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::api::{
    ApiError, AppState, SECRET_MASK, bad, is_blocked_metadata_url, log_op, mask_secret,
    require_camera_priv, require_cap, valid_http_url,
};
use crate::auth::{self, AuthUser, PRIV_ALL, PRIV_LIVE, Role};
use crate::automation::{self, RuleInput, Trigger};
use crate::db::{self, Camera};
use crate::{cam_ops, hardware_ops, media, notify, onvif, schedule, system_ops};

type R<T> = std::result::Result<T, ApiError>;

// ---- schema ----

/// Call after the `users`, `cameras` and `system_logs` tables exist: the
/// triggers keep a reused user id from inheriting a deleted user's keys.
pub fn init_schema(conn: &Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS api_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            prefix TEXT NOT NULL,
            key_hash TEXT NOT NULL UNIQUE,
            scopes TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at INTEGER,
            last_used_at INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id);
        CREATE TABLE IF NOT EXISTS camera_link_spans (
            id INTEGER PRIMARY KEY,
            camera_id TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('online','offline')),
            reason TEXT NOT NULL DEFAULT '',
            started_at INTEGER NOT NULL,
            ended_at INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_link_spans ON camera_link_spans(camera_id, started_at);
        CREATE TABLE IF NOT EXISTS camera_templates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            patch_json TEXT NOT NULL,
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS system_log_chain (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            log_id INTEGER NOT NULL,
            ip TEXT NOT NULL DEFAULT '',
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_log_chain_log ON system_log_chain(log_id);
        CREATE TRIGGER IF NOT EXISTS trg_user_delete_keys AFTER DELETE ON users
        BEGIN DELETE FROM api_keys WHERE user_id = OLD.id; END;
        CREATE TRIGGER IF NOT EXISTS trg_camera_delete_spans AFTER DELETE ON cameras
        BEGIN DELETE FROM camera_link_spans WHERE camera_id = OLD.id; END;",
    )?;
    Ok(())
}

// ---- client IP & CIDR ----

/// Resolved client address, stored in the request extensions by the auth layer.
#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub Option<IpAddr>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

fn mask_ip(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v) => {
            let mask = u32::MAX
                .checked_shl(32 - u32::from(prefix.min(32)))
                .unwrap_or(0);
            Ipv4Addr::from(u32::from(v) & mask).into()
        }
        IpAddr::V6(v) => {
            let mask = u128::MAX
                .checked_shl(128 - u32::from(prefix.min(128)))
                .unwrap_or(0);
            Ipv6Addr::from(u128::from(v) & mask).into()
        }
    }
}

impl Cidr {
    /// Accepts `addr/prefix` or a single address; IPv4-mapped IPv6 becomes IPv4.
    pub fn parse(s: &str) -> Result<Cidr, String> {
        let s = s.trim();
        let invalid = || format!("invalid address range: {s:?}");
        let (addr, bits) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let ip: IpAddr = addr.parse().map_err(|_| invalid())?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let mut prefix = match bits {
            None => max,
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|n| *n <= max && p.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(invalid)?,
        };
        let canonical = ip.to_canonical();
        if ip.is_ipv6() && canonical.is_ipv4() {
            prefix = prefix.checked_sub(96).ok_or_else(invalid)?;
        }
        Ok(Cidr {
            network: mask_ip(canonical, prefix),
            prefix,
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_ipv4() == self.network.is_ipv4() && mask_ip(ip, self.prefix) == self.network
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

fn parse_hop(raw: &str) -> Option<IpAddr> {
    let s = raw.trim();
    s.parse::<IpAddr>()
        .ok()
        .or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
        .or_else(|| s.strip_prefix('[')?.strip_suffix(']')?.parse().ok())
        .map(|ip| ip.to_canonical())
}

/// Client address of a request. `X-Forwarded-For` counts only when the peer is
/// a trusted proxy; hops are walked right to left up to the first untrusted
/// one. A malformed hop ends the walk at the last valid address.
pub fn resolve_client_ip(
    peer: Option<IpAddr>,
    headers: &HeaderMap,
    trusted: &[Cidr],
) -> Option<IpAddr> {
    let is_trusted = |ip: IpAddr| trusted.iter().any(|c| c.contains(ip));
    let mut client = peer?.to_canonical();
    if !is_trusted(client) {
        return Some(client);
    }
    let hops: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .flat_map(|v| v.to_str().unwrap_or("").split(','))
        .collect();
    for raw in hops.into_iter().rev() {
        let Some(ip) = parse_hop(raw) else { break };
        client = ip;
        if !is_trusted(ip) {
            break;
        }
    }
    Some(client)
}

// ---- login throttling & IP rules ----

const ACCESS_KEY: &str = "access_rules";
const MAX_ATTEMPT_ENTRIES: usize = 10_000;
/// Several users may share one address, so the per-address limit is higher.
const IP_LIMIT_FACTOR: u32 = 5;
const MAX_IP_RULES: usize = 256;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AccessConfig {
    pub max_failures: u32,
    pub window_seconds: u64,
    pub lockout_seconds: u64,
    /// When not empty, only these ranges (and loopback) may connect.
    pub allow: Vec<String>,
    pub block: Vec<String>,
}

impl Default for AccessConfig {
    fn default() -> Self {
        AccessConfig {
            max_failures: 10,
            window_seconds: 900,
            lockout_seconds: 900,
            allow: Vec::new(),
            block: Vec::new(),
        }
    }
}

impl AccessConfig {
    fn load(conn: &Connection) -> AccessConfig {
        db::get_json_setting(conn, ACCESS_KEY).unwrap_or_default()
    }

    fn ip_allowed(&self, ip: Option<IpAddr>) -> bool {
        let matches = |list: &[String], ip: IpAddr| {
            list.iter()
                .filter_map(|c| Cidr::parse(c).ok())
                .any(|c| c.contains(ip))
        };
        match ip.map(|ip| ip.to_canonical()) {
            Some(ip) if ip.is_loopback() => true,
            Some(ip) => {
                !matches(&self.block, ip) && (self.allow.is_empty() || matches(&self.allow, ip))
            }
            None => self.allow.is_empty(),
        }
    }
}

pub fn validate_access(cfg: &AccessConfig) -> Result<AccessConfig, String> {
    if !(3..=100).contains(&cfg.max_failures) {
        return Err("max_failures must be 3..=100".into());
    }
    if !(60..=86_400).contains(&cfg.window_seconds) {
        return Err("window_seconds must be 60..=86400".into());
    }
    if !(60..=86_400).contains(&cfg.lockout_seconds) {
        return Err("lockout_seconds must be 60..=86400".into());
    }
    let ranges = |list: &[String]| -> Result<Vec<String>, String> {
        if list.len() > MAX_IP_RULES {
            return Err(format!("at most {MAX_IP_RULES} address ranges per list"));
        }
        list.iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| Cidr::parse(s).map(|c| c.to_string()))
            .collect()
    };
    Ok(AccessConfig {
        allow: ranges(&cfg.allow)?,
        block: ranges(&cfg.block)?,
        ..cfg.clone()
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum AttemptKey {
    Ip(IpAddr),
    Login(Option<IpAddr>, String),
}

#[derive(Debug)]
struct Attempt {
    id: u64,
    failures: u32,
    window_start: Instant,
    last: Instant,
    locked_until: Option<Instant>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Lockout {
    pub id: u64,
    /// `ip` or `login` (username from one address).
    pub kind: &'static str,
    pub ip: Option<String>,
    pub username: Option<String>,
    pub failures: u32,
    pub retry_after: u64,
    pub until: String,
}

/// HTTP status, message and optional `Retry-After` seconds.
pub type Denied = (StatusCode, String, Option<u64>);

#[derive(Default)]
struct Attempts {
    next_id: u64,
    map: HashMap<AttemptKey, Attempt>,
}

/// In-memory login failure counters.
///
/// shortcut: failures count after verification, so parallel logins may exceed
/// the limit by the number in flight; reserve attempts up front if LDAP logins
/// (which await the directory) need an exact limit.
#[derive(Default)]
pub struct AccessGuard {
    attempts: Mutex<Attempts>,
}

pub fn access_guard() -> &'static AccessGuard {
    static GUARD: OnceLock<AccessGuard> = OnceLock::new();
    GUARD.get_or_init(AccessGuard::default)
}

fn attempt_keys(ip: Option<IpAddr>, username: &str) -> Vec<AttemptKey> {
    // One IPv6 customer usually controls a whole /64.
    let ip = ip.map(|ip| match ip.to_canonical() {
        v6 @ IpAddr::V6(_) => mask_ip(v6, 64),
        v4 => v4,
    });
    let name: String = username.trim().to_lowercase().chars().take(64).collect();
    let mut keys = vec![AttemptKey::Login(ip, name)];
    keys.extend(ip.map(AttemptKey::Ip));
    keys
}

impl AccessGuard {
    /// IP allow/block rules only; use for every authenticated route.
    pub fn check_ip(&self, conn: &Connection, ip: Option<IpAddr>) -> Result<(), Denied> {
        // Recovery switch for an administrator locked out by a bad rule.
        if std::env::var("RCAM_DISABLE_IP_RULES").is_ok_and(|v| v == "1")
            || AccessConfig::load(conn).ip_allowed(ip)
        {
            return Ok(());
        }
        Err((
            StatusCode::FORBIDDEN,
            "access from this address is not allowed".into(),
            None,
        ))
    }

    /// IP rules plus login lockouts; call before verifying credentials.
    pub fn check_allowed(
        &self,
        conn: &Connection,
        ip: Option<IpAddr>,
        username: &str,
    ) -> Result<(), Denied> {
        self.check_ip(conn, ip)?;
        self.check_lockout_at(ip, username, Instant::now())
    }

    fn check_lockout_at(
        &self,
        ip: Option<IpAddr>,
        username: &str,
        now: Instant,
    ) -> Result<(), Denied> {
        let attempts = self.attempts.lock().unwrap();
        let wait = attempt_keys(ip, username)
            .iter()
            .filter_map(|k| attempts.map.get(k)?.locked_until)
            .map(|until| until.saturating_duration_since(now))
            .max()
            .filter(|d| !d.is_zero());
        match wait {
            Some(d) => Err((
                StatusCode::TOO_MANY_REQUESTS,
                "too many attempts; try again later".into(),
                Some(d.as_secs().max(1)),
            )),
            None => Ok(()),
        }
    }

    /// Count a wrong password or 2FA code.
    pub fn record_failure(&self, conn: &Connection, ip: Option<IpAddr>, username: &str) {
        self.record_failure_at(&AccessConfig::load(conn), ip, username, Instant::now());
    }

    fn record_failure_at(
        &self,
        cfg: &AccessConfig,
        ip: Option<IpAddr>,
        username: &str,
        now: Instant,
    ) {
        let window = Duration::from_secs(cfg.window_seconds);
        let mut guard = self.attempts.lock().unwrap();
        let attempts = &mut *guard;
        for key in attempt_keys(ip, username) {
            let limit = match key {
                AttemptKey::Ip(_) => cfg.max_failures.saturating_mul(IP_LIMIT_FACTOR),
                AttemptKey::Login(..) => cfg.max_failures,
            };
            if !attempts.map.contains_key(&key) && attempts.map.len() >= MAX_ATTEMPT_ENTRIES {
                let oldest = attempts
                    .map
                    .iter()
                    .min_by_key(|(_, a)| a.last)
                    .map(|(k, _)| k.clone());
                if let Some(k) = oldest {
                    attempts.map.remove(&k);
                }
            }
            let next_id = &mut attempts.next_id;
            let a = attempts.map.entry(key).or_insert_with(|| {
                *next_id += 1;
                Attempt {
                    id: *next_id,
                    failures: 0,
                    window_start: now,
                    last: now,
                    locked_until: None,
                }
            });
            let lock_over = a.locked_until.is_some_and(|until| until <= now);
            if lock_over || now.saturating_duration_since(a.window_start) > window {
                a.failures = 0;
                a.window_start = now;
                if lock_over {
                    a.locked_until = None;
                }
            }
            a.failures = a.failures.saturating_add(1);
            a.last = now;
            if a.failures >= limit && a.locked_until.is_none() {
                a.locked_until = Some(now + Duration::from_secs(cfg.lockout_seconds));
            }
        }
    }

    /// Clear the login counter after full authentication. The address counter
    /// stays, or one valid account would reset it during a guessing run.
    pub fn record_success(&self, ip: Option<IpAddr>, username: &str) {
        let mut attempts = self.attempts.lock().unwrap();
        for key in attempt_keys(ip, username) {
            if matches!(key, AttemptKey::Login(..)) {
                attempts.map.remove(&key);
            }
        }
    }

    pub fn lockouts(&self) -> Vec<Lockout> {
        self.lockouts_at(Instant::now())
    }

    fn lockouts_at(&self, now: Instant) -> Vec<Lockout> {
        let attempts = self.attempts.lock().unwrap();
        let mut out: Vec<Lockout> = attempts
            .map
            .iter()
            .filter_map(|(key, a)| {
                let left = a.locked_until?.saturating_duration_since(now);
                if left.is_zero() {
                    return None;
                }
                let (kind, ip, username) = match key {
                    AttemptKey::Ip(ip) => ("ip", Some(ip.to_string()), None),
                    AttemptKey::Login(ip, name) => {
                        ("login", ip.map(|ip| ip.to_string()), Some(name.clone()))
                    }
                };
                let retry_after = left.as_secs().max(1);
                Some(Lockout {
                    id: a.id,
                    kind,
                    ip,
                    username,
                    failures: a.failures,
                    retry_after,
                    until: unix_rfc3339(Utc::now().timestamp() + retry_after as i64),
                })
            })
            .collect();
        out.sort_by_key(|l| l.id);
        out
    }

    pub fn clear_lockout(&self, id: u64) -> bool {
        let mut attempts = self.attempts.lock().unwrap();
        let before = attempts.map.len();
        attempts.map.retain(|_, a| a.id != id);
        attempts.map.len() < before
    }
}

fn unix_rfc3339(ts: i64) -> String {
    DateTime::from_timestamp(ts, 0)
        .unwrap_or_default()
        .to_rfc3339_opts(SecondsFormat::Secs, true)
}

async fn get_access(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<AccessConfig>> {
    require_cap(&user, user.role.can_manage_users(), "access rules")?;
    let conn = app.db.lock().unwrap();
    Ok(Json(AccessConfig::load(&conn)))
}

async fn put_access(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    client: Option<Extension<ClientIp>>,
    Json(req): Json<AccessConfig>,
) -> R<Json<AccessConfig>> {
    require_cap(&user, user.role.can_manage_users(), "access rules")?;
    let cfg = validate_access(&req).map_err(bad)?;
    if let Some(Extension(ClientIp(ip @ Some(_)))) = client
        && !cfg.ip_allowed(ip)
    {
        return Err(bad("these rules would block your own address"));
    }
    let conn = app.db.lock().unwrap();
    db::set_json_setting(&conn, ACCESS_KEY, &cfg)?;
    log_op(&conn, &user.username, "access_rules_update", None);
    Ok(Json(cfg))
}

async fn list_lockouts(Extension(user): Extension<AuthUser>) -> R<Json<Vec<Lockout>>> {
    require_cap(&user, user.role.can_manage_users(), "lockouts")?;
    Ok(Json(access_guard().lockouts()))
}

async fn delete_lockout(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<u64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_users(), "lockouts")?;
    if !access_guard().clear_lockout(id) {
        return Err(ApiError::NotFound("lockout not found".into()));
    }
    let conn = app.db.lock().unwrap();
    log_op(
        &conn,
        &user.username,
        "lockout_clear",
        Some(&id.to_string()),
    );
    Ok(StatusCode::NO_CONTENT)
}

/// Remove 2FA from another user who lost the device and the recovery codes.
async fn reset_user_totp(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_users(), "users")?;
    if id == user.id {
        // Otherwise a stolen session could strip its own second factor.
        return Err(bad("use a recovery code to disable your own 2FA"));
    }
    {
        let conn = app.db.lock().unwrap();
        let target =
            db::get_user(&conn, id)?.ok_or_else(|| ApiError::NotFound("user not found".into()))?;
        db::set_user_totp(&conn, id, "", false, "[]")?;
        db::set_user_last_totp_step(&conn, id, 0)?;
        log_op(
            &conn,
            &user.username,
            "totp_reset",
            Some(&format!("{} (user {id})", target.username)),
        );
    }
    app.tokens.revoke_user(id);
    Ok(StatusCode::NO_CONTENT)
}

// ---- API keys ----

pub const API_KEY_PREFIX: &str = "rcam_";
/// Ascending: each scope includes the ones before it.
const KEY_SCOPES: [&str; 4] = ["metrics", "read", "control", "admin"];
const MAX_KEYS_PER_USER: i64 = 50;

/// Scope an API key needs for a request, or `None` when keys may never use it.
/// Writes that are not listed as `control` need `admin`.
pub fn key_scope_for(method: &str, path: &str) -> Option<&'static str> {
    let read = matches!(method, "GET" | "HEAD");
    let write = matches!(method, "POST" | "PUT" | "PATCH" | "DELETE");
    if !read && !write {
        return None;
    }
    if path.starts_with("/recordings/") || path.starts_with("/snapshots/") {
        return read.then_some("read");
    }
    if path == "/metrics" {
        return read.then_some("metrics");
    }
    let segs: Vec<&str> = path.strip_prefix("/api/")?.split('/').collect();
    match segs.as_slice() {
        [
            "login" | "logout" | "keys" | "users" | "security" | "sessions" | "dual-auth",
            ..,
        ]
        | ["me", _, ..]
        | ["system", "config", "restore", ..] => None,
        ["metrics"] | ["health", "metrics"] if read => Some("metrics"),
        // These responses carry credentials or hook tokens.
        [
            "logs" | "settings" | "notifications" | "backup-targets" | "archive-rules" | "system"
            | "share-links" | "livecam" | "io-channels" | "rules",
            ..,
        ]
        | ["cameras", "export"]
        | ["cameras", _, "storage-policy"]
            if read =>
        {
            Some("admin")
        }
        _ if read => Some("read"),
        // The WebRTC offer is a POST but only starts a live view.
        ["cameras", _, "webrtc"] if method == "POST" => Some("read"),
        [
            "cameras",
            _,
            "recording" | "deterrence" | "doorbell" | "talkback",
        ]
        | [
            "cameras",
            _,
            "ptz",
            "move" | "stop" | "absolute" | "auto-track",
        ]
        | ["cameras", _, "optics", "probe"]
        | ["optics", "probe-all"]
        | ["ptz", "presets", _, "goto"]
        | ["io-channels", _, "trigger"]
        | ["modes", _, "activate"]
        | ["geofence", "evaluate"]
        | ["recordings", _, "lock" | "bookmarks" | "verify"]
        | ["recordings", "verify-all"]
            if method == "POST" =>
        {
            Some("control")
        }
        _ => Some("admin"),
    }
}

fn scope_rank(scope: &str) -> Option<usize> {
    KEY_SCOPES.iter().position(|s| *s == scope)
}

fn hash_key(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

/// `(key_id, user_id, scopes)` of a valid, unexpired key.
pub fn lookup_api_key(conn: &Connection, raw_token: &str) -> Option<(i64, i64, Vec<String>)> {
    lookup_api_key_at(conn, raw_token, Utc::now().timestamp())
}

fn lookup_api_key_at(
    conn: &Connection,
    raw_token: &str,
    now: i64,
) -> Option<(i64, i64, Vec<String>)> {
    let secret = raw_token.strip_prefix(API_KEY_PREFIX)?;
    if secret.len() != 64 || !secret.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let (id, user_id, scopes): (i64, i64, String) = conn
        .query_row(
            "SELECT id, user_id, scopes FROM api_keys
             WHERE key_hash = ?1 AND (expires_at IS NULL OR expires_at > ?2)",
            params![hash_key(raw_token), now],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .ok()
        .flatten()?;
    let scopes = serde_json::from_str(&scopes).ok()?;
    if let Err(e) = conn.execute(
        "UPDATE api_keys SET last_used_at = ?1
         WHERE id = ?2 AND (last_used_at IS NULL OR last_used_at <= ?1 - 60)",
        params![now, id],
    ) {
        tracing::warn!("api key usage update failed: {e}");
    }
    Some((id, user_id, scopes))
}

/// Authenticate a request that carries an `rcam_` key and check its scope.
/// The caller gets the key owner's current role and camera permissions.
pub fn authenticate_api_key(
    conn: &Connection,
    raw_token: &str,
    method: &str,
    path: &str,
) -> Result<AuthUser, (StatusCode, &'static str)> {
    let unauthorized = (StatusCode::UNAUTHORIZED, "unauthorized");
    let (_, user_id, scopes) = lookup_api_key(conn, raw_token).ok_or(unauthorized)?;
    let user = db::get_user(conn, user_id)
        .ok()
        .flatten()
        .filter(|u| u.enabled)
        .ok_or(unauthorized)?;
    let role = Role::parse(&user.role).ok_or(unauthorized)?;
    if !schedule::allowed_at(user.activation_schedule.trim(), &chrono::Local::now()) {
        return Err((
            StatusCode::FORBIDDEN,
            "account is outside its activation schedule",
        ));
    }
    let needed = key_scope_for(method, path)
        .and_then(scope_rank)
        .ok_or((StatusCode::FORBIDDEN, "API keys may not use this endpoint"))?;
    if !scopes
        .iter()
        .filter_map(|s| scope_rank(s))
        .any(|s| s >= needed)
    {
        return Err((
            StatusCode::FORBIDDEN,
            "the API key scope does not allow this",
        ));
    }
    Ok(AuthUser {
        id: user.id,
        username: user.username,
        role,
    })
}

/// A leaked key must not be able to mint or revoke keys.
fn require_session(headers: &HeaderMap) -> R<()> {
    let is_key = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| t.trim_start().starts_with(API_KEY_PREFIX));
    if is_key {
        return Err(ApiError::Forbidden(
            "API keys cannot manage API keys; sign in instead".into(),
        ));
    }
    Ok(())
}

async fn list_keys(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    headers: HeaderMap,
) -> R<Json<Vec<Value>>> {
    require_session(&headers)?;
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT k.id, k.user_id, u.username, k.name, k.prefix, k.scopes, k.created_at,
                k.expires_at, k.last_used_at
         FROM api_keys k JOIN users u ON u.id = k.user_id
         WHERE ?1 OR k.user_id = ?2 ORDER BY k.id",
    )?;
    let rows = stmt
        .query_map(params![user.role.can_manage_users(), user.id], |r| {
            let scopes: String = r.get(5)?;
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "user_id": r.get::<_, i64>(1)?,
                "username": r.get::<_, String>(2)?,
                "name": r.get::<_, String>(3)?,
                "prefix": r.get::<_, String>(4)?,
                "scopes": serde_json::from_str::<Value>(&scopes).unwrap_or_default(),
                "created_at": r.get::<_, String>(6)?,
                "expires_at": r.get::<_, Option<i64>>(7)?.map(unix_rfc3339),
                "last_used_at": r.get::<_, Option<i64>>(8)?.map(unix_rfc3339),
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewKey {
    name: String,
    scopes: Vec<String>,
    /// Omitted = the key does not expire.
    #[serde(default)]
    expires_in_days: Option<i64>,
}

async fn create_key(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    headers: HeaderMap,
    Json(req): Json<NewKey>,
) -> R<Response> {
    require_session(&headers)?;
    let name = valid_name(&req.name)?;
    let scopes: BTreeSet<&str> = req.scopes.iter().map(String::as_str).collect();
    if scopes.is_empty() || scopes.iter().any(|s| scope_rank(s).is_none()) {
        return Err(bad(format!(
            "scopes must list one or more of: {}",
            KEY_SCOPES.join(", ")
        )));
    }
    if req
        .expires_in_days
        .is_some_and(|d| !(1..=3650).contains(&d))
    {
        return Err(bad("expires_in_days must be 1..=3650"));
    }
    let key = format!(
        "{API_KEY_PREFIX}{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let prefix = &key[..API_KEY_PREFIX.len() + 4];
    let created_at = db::now();
    let expires_at = req
        .expires_in_days
        .map(|d| Utc::now().timestamp() + d * 86_400);
    let conn = app.db.lock().unwrap();
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM api_keys WHERE user_id = ?1",
        params![user.id],
        |r| r.get(0),
    )?;
    if count >= MAX_KEYS_PER_USER {
        return Err(bad(format!("at most {MAX_KEYS_PER_USER} keys per user")));
    }
    conn.execute(
        "INSERT INTO api_keys (user_id, name, prefix, key_hash, scopes, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            user.id,
            name,
            prefix,
            hash_key(&key),
            serde_json::to_string(&scopes)?,
            created_at,
            expires_at
        ],
    )?;
    let id = conn.last_insert_rowid();
    log_op(
        &conn,
        &user.username,
        "api_key_create",
        Some(&format!("{name} ({id})")),
    );
    Ok((
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "id": id,
            "name": name,
            "key": key,
            "prefix": prefix,
            "scopes": scopes,
            "created_at": created_at,
            "expires_at": expires_at.map(unix_rfc3339),
        })),
    )
        .into_response())
}

async fn delete_key(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_session(&headers)?;
    let conn = app.db.lock().unwrap();
    let n = conn.execute(
        "DELETE FROM api_keys WHERE id = ?1 AND (?2 OR user_id = ?3)",
        params![id, user.role.can_manage_users(), user.id],
    )?;
    if n == 0 {
        return Err(ApiError::NotFound("API key not found".into()));
    }
    log_op(
        &conn,
        &user.username,
        "api_key_delete",
        Some(&id.to_string()),
    );
    Ok(StatusCode::NO_CONTENT)
}

fn valid_name(raw: &str) -> R<String> {
    let name = raw.trim();
    if !(1..=100).contains(&name.chars().count()) || name.chars().any(char::is_control) {
        return Err(bad("name must be 1..=100 characters"));
    }
    Ok(name.to_string())
}

// ---- tamper-evident system log ----

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[allow(clippy::too_many_arguments)]
fn log_hash(
    prev: &str,
    log_id: i64,
    username: &str,
    action: &str,
    detail: &str,
    ip: &str,
    created_at: &str,
) -> String {
    // JSON keeps the field boundaries unambiguous.
    let payload = json!([prev, log_id, username, action, detail, ip, created_at]).to_string();
    hex::encode(Sha256::digest(payload.as_bytes()))
}

/// Add the `system_logs` row `log_id` to the chain. Insert the row and call
/// this in one transaction or savepoint: a row without a chain entry is
/// reported as tampering.
///
/// shortcut: chain entries (about 200 bytes) outlive rotated log rows; prune
/// the oldest ones, keeping one as anchor, if the table ever gets too large.
#[allow(clippy::too_many_arguments)]
pub fn append_log_chain(
    conn: &Connection,
    log_id: i64,
    username: &str,
    action: &str,
    detail: &str,
    ip: &str,
    created_at: &str,
) -> anyhow::Result<()> {
    let prev: String = conn
        .query_row(
            "SELECT entry_hash FROM system_log_chain ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or_else(|| GENESIS_HASH.into());
    let hash = log_hash(&prev, log_id, username, action, detail, ip, created_at);
    conn.execute(
        "INSERT INTO system_log_chain (log_id, ip, prev_hash, entry_hash) VALUES (?1, ?2, ?3, ?4)",
        params![log_id, ip, prev, hash],
    )?;
    Ok(())
}

/// Compare every chained log row with its hash. Rotation removes the oldest
/// rows, so a missing prefix is counted as `pruned`; any other gap is a break.
///
/// shortcut: someone who can write the database can rebuild the whole chain or
/// delete a prefix or the newest rows from both tables; forward logs to syslog
/// to detect that.
pub fn verify_log_chain(conn: &Connection) -> anyhow::Result<Value> {
    // Log ids restart after a full rotation: only the newest chain entry of an
    // id describes the row that exists now.
    let mut stmt = conn.prepare(
        "SELECT c.log_id, c.ip, c.prev_hash, c.entry_hash, l.at, l.username, l.action, l.detail
         FROM system_log_chain c
         LEFT JOIN system_logs l ON l.id = c.log_id
              AND c.seq = (SELECT MAX(x.seq) FROM system_log_chain x WHERE x.log_id = c.log_id)
         ORDER BY c.seq",
    )?;
    let mut rows = stmt.query([])?;
    let mut prev = GENESIS_HASH.to_string();
    let (mut checked, mut pruned) = (0i64, 0i64);
    let mut first_present: Option<i64> = None;
    let mut present_ids: std::collections::HashSet<i64> = std::collections::HashSet::new();
    let mut broken_at: Option<i64> = None;
    while let Some(r) = rows.next()? {
        let log_id: i64 = r.get(0)?;
        let linked = r.get::<_, String>(2)? == prev;
        prev = r.get(3)?;
        let ok = match r.get::<_, Option<String>>(4)? {
            None if first_present.is_none() => {
                pruned += 1;
                linked
            }
            None => false,
            Some(at) => {
                first_present.get_or_insert(log_id);
                present_ids.insert(log_id);
                checked += 1;
                let detail: Option<String> = r.get(7)?;
                let expected = log_hash(
                    &r.get::<_, String>(2)?,
                    log_id,
                    &r.get::<_, String>(5)?,
                    &r.get::<_, String>(6)?,
                    detail.as_deref().unwrap_or(""),
                    &r.get::<_, String>(1)?,
                    &at,
                );
                linked && expected == prev
            }
        };
        if !ok {
            broken_at = Some(log_id);
            break;
        }
    }
    if broken_at.is_none() && (first_present.is_some() || pruned > 0) {
        // Any row at/after `first_present` (or any row at all once all chained
        // rows are gone) not matched to the newest chain entry indicates tampering
        // or a reused row id. Legacy rows strictly before `first_present` are skipped.
        let mut s = conn.prepare("SELECT id FROM system_logs ORDER BY id")?;
        let ids = s
            .query_map([], |r| r.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for id in ids {
            let after_start = first_present.is_none_or(|first| id >= first);
            if after_start && !present_ids.contains(&id) {
                broken_at = Some(id);
                break;
            }
        }
    }
    Ok(json!({
        "valid": broken_at.is_none(),
        "checked": checked,
        "pruned": pruned,
        "broken_at": broken_at,
    }))
}

async fn verify_logs(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "system logs")?;
    let conn = app.db.lock().unwrap();
    Ok(Json(verify_log_chain(&conn)?))
}

// ---- camera link spans & uptime ----

/// Start an `online`/`offline` span. A span that is already open in the same
/// state continues, so repeated failures stay one outage.
pub fn open_link_span(
    conn: &Connection,
    camera_id: &str,
    state: &str,
    reason: &str,
    now_unix: i64,
) -> anyhow::Result<()> {
    let open: Option<String> = conn
        .query_row(
            "SELECT state FROM camera_link_spans WHERE camera_id = ?1 AND ended_at IS NULL
             ORDER BY id DESC LIMIT 1",
            params![camera_id],
            |r| r.get(0),
        )
        .optional()?;
    if open.as_deref() == Some(state) {
        return Ok(());
    }
    // Only fixed words are stored; raw ffmpeg output can contain credentials.
    let word = reason.len() <= 32 && reason.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    close_open_spans(conn, camera_id, now_unix)?;
    conn.execute(
        "INSERT INTO camera_link_spans (camera_id, state, reason, started_at) VALUES (?1, ?2, ?3, ?4)",
        params![camera_id, state, if word { reason } else { "other" }, now_unix],
    )?;
    Ok(())
}

pub fn close_open_spans(conn: &Connection, camera_id: &str, now_unix: i64) -> anyhow::Result<()> {
    conn.execute(
        "UPDATE camera_link_spans SET ended_at = MAX(started_at, ?1)
         WHERE camera_id = ?2 AND ended_at IS NULL",
        params![now_unix, camera_id],
    )?;
    Ok(())
}

/// Map ffmpeg/ffprobe stderr to a fixed reason that is safe to store and show.
pub fn link_reason(stderr: &str) -> &'static str {
    let s = stderr.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| s.contains(w));
    if has(&["401 unauthorized", "403 forbidden", "authorization failed"]) {
        "auth"
    } else if has(&["404 not found", "failed: 404", "returned 404"]) {
        "not_found"
    } else if has(&["connection refused"]) {
        "refused"
    } else if has(&["timed out"]) {
        "timeout"
    } else if has(&[
        "no route to host",
        "unreachable",
        "failed to resolve",
        "name or service not known",
    ]) {
        "unreachable"
    } else {
        "other"
    }
}

/// `(state, reason, started_at, ended_at)`; `None` = still open.
pub type LinkSpan = (String, String, i64, Option<i64>);

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UptimeStats {
    /// `None` when the camera was not monitored in the range.
    pub uptime_pct: Option<f64>,
    pub online_seconds: i64,
    pub offline_seconds: i64,
    pub unmonitored_seconds: i64,
    pub outages: i64,
    pub longest_outage_seconds: i64,
    /// Online time per outage; `None` without an outage.
    pub mtbf_seconds: Option<i64>,
}

/// Uptime of spans clipped to
/// `from..to`; open spans run to `to`.
pub fn compute_uptime_stats(spans: &[LinkSpan], from: i64, to: i64) -> UptimeStats {
    let (mut online, mut offline, mut outages, mut longest) = (0i64, 0i64, 0i64, 0i64);
    for (state, _, start, end) in spans {
        let seconds = end.unwrap_or(to).min(to) - (*start).max(from);
        if seconds <= 0 {
            continue;
        }
        if state == "online" {
            online += seconds;
        } else {
            offline += seconds;
            outages += 1;
            longest = longest.max(seconds);
        }
    }
    let monitored = online + offline;
    UptimeStats {
        uptime_pct: (monitored > 0)
            .then(|| (online as f64 / monitored as f64 * 100_000.0).round() / 1000.0),
        online_seconds: online,
        offline_seconds: offline,
        unmonitored_seconds: (to - from - monitored).max(0),
        outages,
        longest_outage_seconds: longest,
        mtbf_seconds: (outages > 0).then(|| online / outages),
    }
}

fn link_spans(
    conn: &Connection,
    camera_id: &str,
    from: i64,
    to: i64,
    limit: i64,
) -> anyhow::Result<Vec<LinkSpan>> {
    let mut stmt = conn.prepare_cached(
        "SELECT state, reason, started_at, ended_at FROM camera_link_spans
         WHERE camera_id = ?1 AND started_at < ?3 AND (ended_at IS NULL OR ended_at > ?2)
         ORDER BY started_at DESC, id DESC LIMIT ?4",
    )?;
    let rows = stmt
        .query_map(params![camera_id, from, to, limit], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn parse_time(raw: &str) -> R<i64> {
    let s = raw.trim();
    if let Ok(ts) = s.parse::<i64>() {
        return Ok(ts);
    }
    // An unencoded '+' offset arrives as a space.
    DateTime::parse_from_rfc3339(&s.replace(' ', "+"))
        .map(|t| t.timestamp())
        .map_err(|_| bad("from/to must be RFC 3339 times or unix seconds"))
}

/// Default: the last 30 days. The end is limited to now, or open spans would
/// count time that has not happened yet.
fn time_range(from: Option<&str>, to: Option<&str>, now: i64) -> R<(i64, i64)> {
    let to = to.map(parse_time).transpose()?.unwrap_or(now).min(now);
    let from = match from {
        Some(s) => parse_time(s)?,
        None => to - 30 * 86_400,
    };
    match to.checked_sub(from) {
        Some(d) if (1..=400 * 86_400).contains(&d) => Ok((from, to)),
        _ => Err(bad("from must be before to, at most 400 days apart")),
    }
}

/// Quote a CSV cell and stop spreadsheets from evaluating it as a formula.
fn csv_cell(s: &str) -> String {
    let risky = s.trim_start().starts_with([
        '=', '+', '-', '@', '\u{ff1d}', '\u{ff0b}', '\u{ff0d}', '\u{ff20}',
    ]) || s.starts_with(['\t', '\r', '\n']);
    format!(
        "\"{}{}\"",
        if risky { "'" } else { "" },
        s.replace('"', "\"\"")
    )
}

#[derive(Deserialize)]
struct UptimeQuery {
    from: Option<String>,
    to: Option<String>,
    camera_id: Option<String>,
    format: Option<String>,
}

async fn cameras_uptime(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<UptimeQuery>,
) -> R<Response> {
    let (from, to) = time_range(q.from.as_deref(), q.to.as_deref(), Utc::now().timestamp())?;
    let csv = match q.format.as_deref() {
        None | Some("json") => false,
        Some("csv") => true,
        Some(_) => return Err(bad("format must be json or csv")),
    };
    let mut rows: Vec<(Camera, String, Option<i64>, UptimeStats)> = Vec::new();
    {
        let conn = app.db.lock().unwrap();
        let cams = match q.camera_id.as_deref() {
            Some(id) => {
                require_camera_priv(&conn, &user, id, PRIV_LIVE)?;
                vec![load_camera(&conn, id)?]
            }
            None => db::list_cameras(&conn)?
                .into_iter()
                .filter(|c| auth::privilege_for(&conn, &user, &c.id) & PRIV_LIVE != 0)
                .collect(),
        };
        for cam in cams {
            let spans = link_spans(&conn, &cam.id, from, to, i64::MAX)?;
            // Newest first: the span covering the end of the range is current.
            let current = spans.first().filter(|s| s.3.is_none_or(|end| end > to));
            let state = current.map_or("unmonitored", |s| s.0.as_str()).to_string();
            let since = current.map(|s| s.2);
            rows.push((cam, state, since, compute_uptime_stats(&spans, from, to)));
        }
    }
    if !csv {
        let cameras: Vec<Value> = rows
            .into_iter()
            .map(|(cam, state, since, stats)| {
                let mut v = json!(stats);
                v["camera_id"] = json!(cam.id);
                v["name"] = json!(cam.name);
                v["state"] = json!(state);
                v["state_since"] = json!(since.map(unix_rfc3339));
                v
            })
            .collect();
        return Ok(Json(json!({
            "from": unix_rfc3339(from),
            "to": unix_rfc3339(to),
            "cameras": cameras,
        }))
        .into_response());
    }
    let mut out = String::from(
        "camera_id,name,state,state_since,uptime_pct,online_seconds,offline_seconds,unmonitored_seconds,outages,longest_outage_seconds,mtbf_seconds\r\n",
    );
    for (cam, state, since, s) in rows {
        out.push_str(&format!(
            "{},{},{state},{},{},{},{},{},{},{},{}\r\n",
            csv_cell(&cam.id),
            csv_cell(&cam.name),
            since.map(unix_rfc3339).unwrap_or_default(),
            s.uptime_pct.map(|p| p.to_string()).unwrap_or_default(),
            s.online_seconds,
            s.offline_seconds,
            s.unmonitored_seconds,
            s.outages,
            s.longest_outage_seconds,
            s.mtbf_seconds.map(|m| m.to_string()).unwrap_or_default(),
        ));
    }
    Ok((
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"rcam-uptime.csv\"",
            ),
        ],
        out,
    )
        .into_response())
}

#[derive(Deserialize)]
struct HistoryQuery {
    from: Option<String>,
    to: Option<String>,
    limit: Option<i64>,
}

async fn connection_history(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Query(q): Query<HistoryQuery>,
) -> R<Json<Value>> {
    let now = Utc::now().timestamp();
    let (from, to) = time_range(q.from.as_deref(), q.to.as_deref(), now)?;
    let conn = app.db.lock().unwrap();
    require_camera_priv(&conn, &user, &id, PRIV_LIVE)?;
    let spans: Vec<Value> =
        link_spans(&conn, &id, from, to, q.limit.unwrap_or(200).clamp(1, 1000))?
            .into_iter()
            .map(|(state, reason, start, end)| {
                json!({
                    "state": state,
                    "reason": reason,
                    "started_at": unix_rfc3339(start),
                    "ended_at": end.map(unix_rfc3339),
                    "seconds": (end.unwrap_or(now) - start).max(0),
                })
            })
            .collect();
    Ok(Json(json!({ "spans": spans })))
}

// ---- credential redaction ----

fn sensitive_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    ["pass", "pwd", "token", "auth", "key", "secret"]
        .iter()
        .any(|w| k.contains(w))
        // A percent-encoded name could hide any of them.
        || k.contains('%')
}

/// Mask the values of sensitive `key=value` pairs.
fn redact_pairs(s: &str) -> String {
    s.split_inclusive(['&', ';', '/'])
        .map(|part| {
            let (pair, sep) = match part.strip_suffix(['&', ';', '/']) {
                Some(p) => (p, &part[p.len()..]),
                None => (part, ""),
            };
            match pair.split_once('=') {
                Some((k, v)) if !v.is_empty() && sensitive_key(k) => {
                    format!("{k}={SECRET_MASK}{sep}")
                }
                _ => part.to_string(),
            }
        })
        .collect()
}

/// Remove credentials from a URL; the whole value is masked when it cannot be
/// parsed safely. A URL without credentials is returned unchanged.
pub fn redact_url(raw: &str) -> String {
    let Ok(mut url) = reqwest::Url::parse(raw.trim()) else {
        return SECRET_MASK.into();
    };
    // An unescaped '/', '?' or '#' in a password moves the rest of the
    // credentials behind the authority, together with the '@'.
    let stray = [Some(url.path()), url.query(), url.fragment()]
        .into_iter()
        .flatten()
        .any(|part| part.contains('@'));
    if url.host_str().is_none_or(str::is_empty) || stray {
        return SECRET_MASK.into();
    }
    let mut changed = false;
    if !url.username().is_empty() || url.password().is_some() {
        if url.set_username(SECRET_MASK).is_err() || url.set_password(None).is_err() {
            return SECRET_MASK.into();
        }
        changed = true;
    }
    let path = redact_pairs(url.path());
    if path != url.path() {
        url.set_path(&path);
        changed = true;
    }
    if let Some(query) = url.query() {
        // '/' is an ordinary character in a query, so mask up to the next '&'.
        let redacted = query
            .split('&')
            .map(|pair| match pair.split_once(['=', ';']) {
                Some((k, v)) if !v.is_empty() && sensitive_key(k) => {
                    format!("{k}={SECRET_MASK}")
                }
                _ => redact_pairs(pair),
            })
            .collect::<Vec<_>>()
            .join("&");
        if redacted != query {
            url.set_query(Some(&redacted));
            changed = true;
        }
    }
    if let Some(fragment) = url.fragment() {
        let redacted = redact_pairs(fragment);
        if redacted != fragment {
            url.set_fragment(Some(&redacted));
            changed = true;
        }
    }
    if changed { url.into() } else { raw.to_string() }
}

/// Redact secrets nested in a JSON value. Webhook URLs are masked completely
/// because their path is usually the credential.
pub(crate) fn redact_json(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, val)| {
                    let secret = sensitive_key(k) || k == "url" || k.contains("webhook");
                    let out = match val {
                        Value::String(s) if secret => json!(mask_secret(s)),
                        other => redact_json(other),
                    };
                    (k.clone(), out)
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(redact_json).collect()),
        Value::String(s) if s.contains("://") => json!(redact_url(s)),
        other => other.clone(),
    }
}

// ---- configuration export & restore ----

const CONFIG_FORMAT: &str = "rcam-config";
const CONFIG_VERSION: i64 = 1;
const MAX_BUNDLE_BYTES: usize = 32 * 1024 * 1024;

/// Exported tables and their primary keys, parents first. Users, permissions,
/// API keys, sites, backup targets, directory/access settings and face
/// profiles are left out: they carry credentials, biometrics or rights that a
/// system manager may not grant.
const CONFIG_TABLES: [(&str, &str); 17] = [
    ("camera_groups", "id"),
    ("cameras", "id"),
    ("privacy_masks", "id"),
    ("analytics_zones", "id"),
    ("io_channels", "id"),
    ("ptz_presets", "id"),
    ("ptz_patrols", "id"),
    ("action_rules", "id"),
    ("notification_rules", "event_kind"),
    ("notification_webhooks", "id"),
    ("modes", "id"),
    ("geofences", "id"),
    ("layouts", "id"),
    ("map_sites", "id"),
    ("map_floors", "id"),
    ("map_markers", "id"),
    ("camera_templates", "id"),
];

const CONFIG_SETTINGS: [&str; 6] = [
    "email_settings",
    "push_settings",
    "sms_settings",
    "log_settings",
    "camera_hardware",
    "optics_calibration",
];

#[derive(Clone, Copy, PartialEq)]
enum ColumnKind {
    Plain,
    /// Inbound credential: never exported, kept or generated on restore.
    Token,
    Secret,
    Url,
    Json,
}

fn column_kind(table: &str, column: &str) -> ColumnKind {
    match (table, column) {
        ("cameras", "event_token")
        | ("io_channels", "token")
        | ("action_rules", "webhook_token") => ColumnKind::Token,
        ("cameras", "onvif_password") | ("io_channels" | "notification_webhooks", "url") => {
            ColumnKind::Secret
        }
        ("cameras", "rtsp_url" | "substream_url" | "onvif_host")
        | ("map_floors", "image_url" | "tile_url") => ColumnKind::Url,
        ("cameras", "analytics_config")
        | ("analytics_zones", "params_json")
        | ("action_rules", "triggers_json" | "actions_json")
        | ("layouts", "camera_ids" | "alert_kinds")
        | ("ptz_patrols", "preset_ids")
        | ("camera_templates", "patch_json") => ColumnKind::Json,
        _ => ColumnKind::Plain,
    }
}

fn redact_column(kind: ColumnKind, v: &Value) -> Value {
    let Some(s) = v.as_str().filter(|s| !s.is_empty()) else {
        return v.clone();
    };
    match kind {
        ColumnKind::Plain => v.clone(),
        ColumnKind::Token | ColumnKind::Secret => json!(SECRET_MASK),
        ColumnKind::Url if s.contains("://") => json!(redact_url(s)),
        ColumnKind::Url if s.contains('@') => json!(SECRET_MASK),
        ColumnKind::Url => v.clone(),
        ColumnKind::Json => match serde_json::from_str::<Value>(s) {
            Ok(parsed) => json!(redact_json(&parsed).to_string()),
            Err(_) => json!(SECRET_MASK),
        },
    }
}

type Row = Map<String, Value>;

fn dump_rows(conn: &Connection, sql: &str, args: &[SqlValue]) -> anyhow::Result<Vec<Row>> {
    let mut stmt = conn.prepare(sql)?;
    let names: Vec<String> = stmt.column_names().map(String::from).collect();
    let rows = stmt
        .query_map(params_from_iter(args), |r| {
            names
                .iter()
                .enumerate()
                .map(|(i, name)| {
                    let v = match r.get_ref(i)? {
                        ValueRef::Null => Value::Null,
                        ValueRef::Integer(n) => json!(n),
                        ValueRef::Real(f) => json!(f),
                        ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
                        ValueRef::Blob(b) => json!(hex::encode(b)),
                    };
                    Ok((name.clone(), v))
                })
                .collect::<rusqlite::Result<Row>>()
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Configuration bundle without credentials.
pub fn export_config(conn: &Connection) -> anyhow::Result<Value> {
    let mut tables = Map::new();
    for (table, pk) in CONFIG_TABLES {
        let mut rows = dump_rows(conn, &format!("SELECT * FROM {table} ORDER BY {pk}"), &[])?;
        for (column, v) in rows.iter_mut().flat_map(|row| row.iter_mut()) {
            *v = redact_column(column_kind(table, column), v);
        }
        tables.insert(table.into(), json!(rows));
    }
    let mut settings = Map::new();
    for key in CONFIG_SETTINGS {
        if let Some(raw) = db::get_setting(conn, key)?
            && let Ok(v) = serde_json::from_str::<Value>(&raw)
        {
            settings.insert(key.into(), redact_json(&v));
        }
    }
    Ok(json!({
        "format": CONFIG_FORMAT,
        "format_version": CONFIG_VERSION,
        "app_version": env!("CARGO_PKG_VERSION"),
        "exported_at": db::now(),
        "tables": tables,
        "settings": settings,
    }))
}

async fn export_config_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Response> {
    require_cap(&user, user.role.can_manage_system(), "configuration")?;
    let conn = app.db.lock().unwrap();
    let bundle = export_config(&conn)?;
    log_op(&conn, &user.username, "config_export", None);
    Ok((
        [
            (header::CACHE_CONTROL, "no-store"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"rcam-config.json\"",
            ),
        ],
        Json(bundle),
    )
        .into_response())
}

struct Column {
    decl: String,
    required: bool,
}

fn table_columns(conn: &Connection, table: &str) -> anyhow::Result<HashMap<String, Column>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols = stmt
        .query_map([], |r| {
            let pk = r.get::<_, i64>(5)? != 0;
            let required =
                pk || (r.get::<_, i64>(3)? != 0 && matches!(r.get_ref(4)?, ValueRef::Null));
            Ok((
                r.get::<_, String>(1)?,
                Column {
                    decl: r.get(2)?,
                    required,
                },
            ))
        })?
        .collect::<rusqlite::Result<HashMap<_, _>>>()?;
    Ok(cols)
}

fn to_sql(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Bool(b) => SqlValue::Integer(i64::from(*b)),
        Value::Number(n) => match n.as_i64() {
            Some(i) => SqlValue::Integer(i),
            None => SqlValue::Real(n.as_f64().unwrap_or_default()),
        },
        Value::String(s) => SqlValue::Text(s.clone()),
        other => SqlValue::Text(other.to_string()),
    }
}

fn check_cell(col: &Column, not_null: bool, v: &Value) -> bool {
    match v {
        Value::Null => !not_null && !col.required,
        Value::Bool(_) => col.decl == "INTEGER",
        Value::Number(n) => match col.decl.as_str() {
            "INTEGER" => n.is_i64(),
            "REAL" => true,
            _ => false,
        },
        Value::String(s) => col.decl == "TEXT" && s.len() <= 1_000_000,
        _ => false,
    }
}

/// Fill in a redacted value. Returns the value to store and whether a secret
/// has to be entered again.
fn resolve_column(kind: ColumnKind, incoming: &Value, existing: Option<&Value>) -> (Value, bool) {
    if kind == ColumnKind::Token {
        let kept = existing.filter(|v| v.as_str().is_some_and(|s| !s.is_empty()));
        return (
            kept.cloned()
                .unwrap_or_else(|| json!(db::default_event_token())),
            false,
        );
    }
    if kind == ColumnKind::Plain {
        return (incoming.clone(), false);
    }
    if let Some(e) = existing
        && redact_column(kind, e) == *incoming
    {
        return (e.clone(), false);
    }
    match incoming.as_str() {
        Some(s) if s.contains(SECRET_MASK) => (json!(strip_mask(s)), true),
        _ => (incoming.clone(), false),
    }
}

fn strip_mask(s: &str) -> String {
    s.replace(&format!("{SECRET_MASK}@"), "")
        .replace(SECRET_MASK, "")
}

fn check_source_url(url: &str) -> Result<(), String> {
    if !media::valid_source_url(url) {
        return Err("url must start with rtsp(s)://, rtmp(s):// or http(s)://".into());
    }
    if url.len() > 500 || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("url must be at most 500 characters without whitespace".into());
    }
    Ok(())
}

/// The restore path must not accept what the normal endpoints reject.
fn check_row(table: &str, row: &Row, camera_ids: &HashSet<String>) -> Result<(), String> {
    let text = |k: &str| row.get(k).and_then(Value::as_str).unwrap_or("");
    let in_range = |k: &str, min: i64, max: i64| match row.get(k).and_then(Value::as_i64) {
        Some(n) if !(min..=max).contains(&n) => Err(format!("{k} must be {min}..={max}")),
        _ => Ok(()),
    };
    if row.contains_key("name") && text("name").chars().count() > 200 {
        return Err("name is too long".into());
    }
    if !text("schedule").is_empty() {
        schedule::validate_schedule(text("schedule"), 2).map_err(|e| e.to_string())?;
    }
    for (column, v) in row {
        if column_kind(table, column) == ColumnKind::Json
            && serde_json::from_str::<Value>(v.as_str().unwrap_or("")).is_err()
        {
            return Err(format!("{column} is not valid JSON"));
        }
    }
    let camera_id = text("camera_id");
    if !camera_id.is_empty() && !camera_ids.contains(camera_id) {
        return Err(format!("unknown camera {camera_id:?}"));
    }
    match table {
        "cameras" => {
            // The id names directories below the data dir.
            let id = text("id");
            if !(1..=64).contains(&id.len())
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err("invalid camera id".into());
            }
            if text("name").trim().is_empty() {
                return Err("name must not be empty".into());
            }
            check_source_url(text("rtsp_url"))?;
            if !text("substream_url").is_empty() {
                check_source_url(text("substream_url"))?;
            }
            if !matches!(text("transport"), "" | "tcp" | "udp") {
                return Err("transport must be tcp or udp".into());
            }
            if !matches!(
                text("fisheye_mode"),
                "" | "fisheye" | "equirect" | "panorama"
            ) {
                return Err("invalid fisheye_mode".into());
            }
            in_range("retention_days", 0, 3650)?;
            in_range("sub_retention_days", 0, 3650)?;
            in_range("motion_sensitivity", 1, 100)?;
            in_range("clip_minutes", 0, 240)?;
            in_range("time_lapse_seconds", 0, 3600)?;
            in_range("quota_gb", 0, 1_000_000)?;
            in_range("onvif_port", 0, 65_535)?;
        }
        "privacy_masks" => {
            for k in ["x", "y", "w", "h"] {
                if !row
                    .get(k)
                    .and_then(Value::as_f64)
                    .is_some_and(|v| (0.0..=1.0).contains(&v))
                {
                    return Err("mask coordinates must be 0..=1".into());
                }
            }
        }
        "io_channels" | "notification_webhooks"
            if !text("url").is_empty() && !valid_http_url(text("url")) =>
        {
            return Err("url must be http(s)".into());
        }
        "map_floors" => {
            for k in ["image_url", "tile_url"] {
                let u = text(k);
                if !(u.is_empty() || u.starts_with('/') || valid_http_url(u)) {
                    return Err(format!("{k} must be relative or http(s)"));
                }
            }
        }
        "camera_templates" => {
            let patch: BulkPatch =
                serde_json::from_str(text("patch_json")).map_err(|e| e.to_string())?;
            validate_bulk_patch(&patch)?;
        }
        _ => {}
    }
    Ok(())
}

fn restore_setting(key: &str, v: &Value) -> Result<Value, String> {
    fn parse<T: serde::de::DeserializeOwned>(v: &Value) -> Result<T, String> {
        serde_json::from_value(v.clone()).map_err(|e| e.to_string())
    }
    match key {
        "email_settings" => notify::validate_email_settings(&parse(v)?).map(|c| json!(c)),
        "push_settings" => notify::validate_push_settings(&parse(v)?).map(|c| json!(c)),
        "sms_settings" => notify::validate_sms_settings(&parse(v)?).map(|c| json!(c)),
        "log_settings" => system_ops::validate_log_settings(&parse(v)?).map(|c| json!(c)),
        "camera_hardware" => {
            let map: HashMap<String, hardware_ops::CameraHardwareConfig> = parse(v)?;
            for c in map.values() {
                hardware_ops::validate_hardware_config(c)?;
            }
            Ok(json!(map))
        }
        "optics_calibration" => {
            let map: HashMap<String, cam_ops::OpticsCalibration> = parse(v)?;
            for c in map.values() {
                cam_ops::validate_calibration(c)?;
            }
            Ok(json!(map))
        }
        _ => Err("unknown setting".into()),
    }
}

struct PlannedRow {
    table: &'static str,
    pk: &'static str,
    exists: bool,
    row: Row,
    needs_secret: bool,
}

#[derive(Default, Serialize)]
struct TablePlan {
    add: usize,
    update: usize,
    unchanged: usize,
}

/// Add and update configuration rows from a bundle; rows that are missing from
/// the bundle are kept. Everything is validated before the first write, and a
/// dry run rolls the same transaction back.
pub fn restore_config(conn: &Connection, bundle: &Value, dry_run: bool) -> R<Value> {
    if bundle["format"] != CONFIG_FORMAT {
        return Err(bad("this is not an rcam configuration bundle"));
    }
    if bundle["format_version"] != CONFIG_VERSION {
        return Err(bad("unsupported bundle version"));
    }
    let tables = bundle["tables"]
        .as_object()
        .ok_or_else(|| bad("bundle.tables must be an object"))?;
    let empty = Map::new();
    let settings = match &bundle["settings"] {
        Value::Null => &empty,
        v => v
            .as_object()
            .ok_or_else(|| bad("bundle.settings must be an object"))?,
    };
    if let Some(t) = tables
        .keys()
        .find(|t| !CONFIG_TABLES.iter().any(|(name, _)| name == t))
    {
        return Err(bad(format!("unknown table {t:?} in the bundle")));
    }

    let mut camera_ids: HashSet<String> =
        db::list_cameras(conn)?.into_iter().map(|c| c.id).collect();
    if let Some(cams) = tables.get("cameras").and_then(Value::as_array) {
        camera_ids.extend(
            cams.iter()
                .filter_map(|c| c["id"].as_str().map(String::from)),
        );
    }

    let mut planned: Vec<PlannedRow> = Vec::new();
    let mut plan: Map<String, Value> = Map::new();
    let mut missing: Vec<String> = Vec::new();
    for (table, pk) in CONFIG_TABLES {
        let Some(rows) = tables.get(table) else {
            continue;
        };
        let rows = rows
            .as_array()
            .ok_or_else(|| bad(format!("{table} must be a list")))?;
        let columns = table_columns(conn, table)?;
        let mut counts = TablePlan::default();
        let mut seen = HashSet::new();
        for (i, raw) in rows.iter().enumerate() {
            let fail = |msg: String| bad(format!("{table} row {}: {msg}", i + 1));
            let raw = raw
                .as_object()
                .ok_or_else(|| fail("must be an object".into()))?;
            let key = raw
                .get(pk)
                .filter(|v| v.is_string() || v.is_i64())
                .ok_or_else(|| fail(format!("{pk} is missing")))?;
            if !seen.insert(key.to_string()) {
                return Err(fail(format!("duplicate {pk}")));
            }
            let existing = dump_rows(
                conn,
                &format!("SELECT * FROM {table} WHERE {pk} = ?1"),
                &[to_sql(key)],
            )?
            .pop();
            let mut row = Row::new();
            let mut needs_secret = false;
            for (name, v) in raw {
                let col = columns
                    .get(name)
                    .ok_or_else(|| fail(format!("unknown column {name:?}")))?;
                if !check_cell(col, false, v) {
                    return Err(fail(format!("{name} has the wrong type")));
                }
                let old = existing.as_ref().and_then(|e| e.get(name));
                let (v, lost) = resolve_column(column_kind(table, name), v, old);
                if lost {
                    needs_secret = true;
                    missing.push(format!(
                        "{table}/{}.{name}",
                        key.as_str().map_or_else(|| key.to_string(), String::from)
                    ));
                }
                row.insert(name.clone(), v);
            }
            if existing.is_none() {
                for name in columns.keys() {
                    if column_kind(table, name) == ColumnKind::Token {
                        row.entry(name.clone())
                            .or_insert_with(|| json!(db::default_event_token()));
                    }
                }
                if let Some((name, _)) = columns
                    .iter()
                    .find(|(name, c)| c.required && !row.contains_key(*name))
                {
                    return Err(fail(format!("{name} is missing")));
                }
            }
            if needs_secret {
                // Incomplete entries stay off until the secret is entered.
                for flag in ["enabled", "recording"] {
                    if columns.contains_key(flag) {
                        row.insert(flag.into(), json!(0));
                    }
                }
            }
            let mut merged = existing.clone().unwrap_or_default();
            merged.extend(row.clone());
            check_row(table, &merged, &camera_ids).map_err(fail)?;
            let exists = existing.is_some();
            if existing.as_ref() == Some(&merged) {
                counts.unchanged += 1;
                continue;
            }
            if exists {
                counts.update += 1;
            } else {
                counts.add += 1;
            }
            planned.push(PlannedRow {
                table,
                pk,
                exists,
                row,
                needs_secret,
            });
        }
        plan.insert(table.into(), json!(counts));
    }

    let mut planned_settings: Vec<(&str, Value)> = Vec::new();
    for (key, v) in settings {
        let fail = |msg: String| bad(format!("setting {key}: {msg}"));
        let existing = db::get_setting(conn, key)?
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .filter(|e| redact_json(e) == *v);
        if existing.is_some() {
            continue;
        }
        let text = v.to_string();
        let mut v = v.clone();
        if text.contains(SECRET_MASK) {
            v = serde_json::from_str(&strip_mask(&text))?;
            missing.push(format!("settings/{key}"));
            if v.get("enabled").is_some() {
                v["enabled"] = json!(false);
            }
        }
        planned_settings.push((key, restore_setting(key, &v).map_err(fail)?));
    }

    let tx = conn.unchecked_transaction()?;
    for p in &planned {
        write_row(&tx, p).map_err(|e| match e.sqlite_error_code() {
            Some(rusqlite::ErrorCode::ConstraintViolation) => bad(format!(
                "{} row {} conflicts with an existing entry",
                p.table, p.row[p.pk]
            )),
            _ => ApiError::from(e),
        })?;
        // Rules reference cameras of the same bundle. Rules that wait for a
        // secret are disabled and validated again when they are saved.
        if p.table == "action_rules" && !p.needs_secret {
            let id = p.row[p.pk].as_i64().unwrap_or_default();
            check_rule(&tx, id).map_err(|e| bad(format!("action_rules {id}: {e}")))?;
        }
    }
    for (key, v) in &planned_settings {
        db::set_json_setting(&tx, key, v)?;
    }
    if dry_run {
        tx.rollback()?;
    } else {
        tx.commit()?;
    }
    Ok(json!({
        "dry_run": dry_run,
        "plan": plan,
        "settings": planned_settings.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
        "missing_secrets": missing,
    }))
}

/// Column names were matched against `PRAGMA table_info` and table names come
/// from `CONFIG_TABLES`, so neither is bundle-controlled text.
fn write_row(conn: &Connection, p: &PlannedRow) -> rusqlite::Result<usize> {
    let (names, mut values): (Vec<&String>, Vec<SqlValue>) = p
        .row
        .iter()
        .filter(|(k, _)| !p.exists || k.as_str() != p.pk)
        .map(|(k, v)| (k, to_sql(v)))
        .unzip();
    if names.is_empty() {
        return Ok(0);
    }
    let sql = if p.exists {
        let sets: Vec<String> = names.iter().map(|n| format!("{n} = ?")).collect();
        values.push(to_sql(&p.row[p.pk]));
        format!(
            "UPDATE {} SET {} WHERE {} = ?",
            p.table,
            sets.join(", "),
            p.pk
        )
    } else {
        let names: Vec<&str> = names.iter().map(|n| n.as_str()).collect();
        format!(
            "INSERT INTO {} ({}) VALUES ({})",
            p.table,
            names.join(", "),
            vec!["?"; names.len()].join(", ")
        )
    };
    conn.execute(&sql, params_from_iter(values))
}

fn check_rule(conn: &Connection, id: i64) -> Result<(), String> {
    let (triggers, actions): (String, String) = conn
        .query_row(
            "SELECT triggers_json, actions_json FROM action_rules WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| e.to_string())?;
    let rule = db::get_rule(conn, id)
        .map_err(|e| e.to_string())?
        .ok_or("rule not found")?;
    automation::validate_rule(
        conn,
        &RuleInput {
            name: rule.name,
            enabled: rule.enabled,
            rule_type: rule.rule_type,
            triggers: serde_json::from_str(&triggers).map_err(|e| e.to_string())?,
            actions: serde_json::from_str(&actions).map_err(|e| e.to_string())?,
            schedule: rule.schedule,
        },
    )
    .map(|_| ())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreBody {
    /// Required, so that a forgotten flag cannot overwrite the configuration.
    dry_run: bool,
    bundle: Value,
}

async fn restore_config_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<RestoreBody>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "configuration")?;
    let conn = app.db.lock().unwrap();
    let out = restore_config(&conn, &req.bundle, req.dry_run)?;
    if !req.dry_run {
        log_op(&conn, &user.username, "config_restore", None);
    }
    Ok(Json(out))
}

// ---- bulk camera edit & templates ----

const MAX_BULK_CAMERAS: usize = 500;
const MAX_TEMPLATES: i64 = 50;

/// Omitted or null fields stay unchanged; `""` and `0` clear a value.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BulkPatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recording: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retention_days: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub motion_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub motion_sensitivity: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
}

pub fn validate_bulk_patch(p: &BulkPatch) -> Result<BulkPatch, String> {
    if *p == BulkPatch::default() {
        return Err("patch must change at least one field".into());
    }
    if p.retention_days.is_some_and(|d| !(0..=3650).contains(&d)) {
        return Err("retention_days must be 0..=3650 (0 = global default)".into());
    }
    if p.motion_sensitivity
        .is_some_and(|s| !(1..=100).contains(&s))
    {
        return Err("motion_sensitivity must be 1..=100".into());
    }
    let mut out = p.clone();
    out.group_id = p.group_id.as_deref().map(|g| g.trim().to_string());
    out.transport = p
        .transport
        .as_deref()
        .map(|t| t.trim().to_ascii_lowercase());
    if out
        .transport
        .as_deref()
        .is_some_and(|t| !matches!(t, "tcp" | "udp"))
    {
        return Err("transport must be tcp or udp".into());
    }
    out.schedule = p.schedule.as_deref().map(|s| s.trim().to_string());
    if let Some(s) = out.schedule.as_deref().filter(|s| !s.is_empty()) {
        schedule::validate_schedule(s, 2).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn require_group(conn: &Connection, patch: &BulkPatch) -> R<()> {
    if let Some(g) = patch.group_id.as_deref().filter(|g| !g.is_empty())
        && !conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM camera_groups WHERE id = ?1)",
            params![g],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Err(bad("unknown camera group"));
    }
    Ok(())
}

/// Fields of `cam` that `patch` changes, as `name: [old, new]`.
fn patch_changes(cam: &Camera, patch: &BulkPatch) -> Map<String, Value> {
    let text = |s: &String| (!s.is_empty()).then(|| s.clone());
    [
        (
            "recording",
            json!(cam.recording),
            patch.recording.map(|v| json!(v)),
        ),
        (
            "retention_days",
            json!(cam.retention_days.filter(|d| *d > 0)),
            patch.retention_days.map(|d| json!((d > 0).then_some(d))),
        ),
        (
            "group_id",
            json!(cam.group_id),
            patch.group_id.as_ref().map(|g| json!(text(g))),
        ),
        (
            "motion_enabled",
            json!(cam.motion_enabled),
            patch.motion_enabled.map(|v| json!(v)),
        ),
        (
            "motion_sensitivity",
            json!(cam.motion_sensitivity),
            patch.motion_sensitivity.map(|v| json!(v)),
        ),
        (
            "transport",
            json!(cam.transport),
            patch.transport.as_ref().map(|v| json!(v)),
        ),
        (
            "schedule",
            json!(cam.schedule.as_ref().and_then(text)),
            patch.schedule.as_ref().map(|s| json!(text(s))),
        ),
    ]
    .into_iter()
    .filter_map(|(name, old, new)| {
        new.filter(|n| *n != old)
            .map(|n| (name.to_string(), json!([old, n])))
    })
    .collect()
}

/// Unlocked recordings that a shorter retention removes at the next cleanup.
fn expiring_recordings(
    conn: &Connection,
    cam: &Camera,
    new_days: i64,
    default_days: i64,
) -> anyhow::Result<(i64, i64)> {
    let effective = |d: i64| match if d > 0 { d } else { default_days } {
        d if d > 0 => d,
        _ => i64::MAX, // kept forever
    };
    let new_days = effective(new_days);
    if new_days >= effective(cam.retention_days.unwrap_or(0)) {
        return Ok((0, 0));
    }
    let own_sub_retention = cam.sub_retention_days.is_some_and(|d| d > 0);
    Ok(conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM recordings
         WHERE camera_id = ?1 AND locked = 0 AND unixepoch(started_at) < ?2
           AND NOT (?3 AND stream = 'sub')",
        params![
            cam.id,
            Utc::now().timestamp() - new_days * 86_400,
            own_sub_retention
        ],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BulkBody {
    camera_ids: Vec<String>,
    #[serde(default)]
    dry_run: bool,
    patch: BulkPatch,
}

async fn bulk_edit(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<BulkBody>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let patch = validate_bulk_patch(&req.patch).map_err(bad)?;
    let ids: BTreeSet<&String> = req.camera_ids.iter().collect();
    if !(1..=MAX_BULK_CAMERAS).contains(&ids.len()) {
        return Err(bad(format!(
            "camera_ids must list 1..={MAX_BULK_CAMERAS} cameras"
        )));
    }
    let mut changes = Vec::new();
    let mut toggled = Vec::new();
    let (mut count, mut bytes) = (0, 0);
    {
        let conn = app.db.lock().unwrap();
        let mut cams = Vec::with_capacity(ids.len());
        for id in ids {
            require_camera_priv(&conn, &user, id, PRIV_ALL)?;
            cams.push(load_camera(&conn, id)?);
        }
        require_group(&conn, &patch)?;
        let blank_is_none = |s: &'_ Option<String>| {
            s.as_ref()
                .map(|s| Some(s.clone()).filter(|s| !s.is_empty()))
        };
        let (group, plan) = (
            blank_is_none(&patch.group_id),
            blank_is_none(&patch.schedule),
        );
        let db_patch = db::CameraPatch {
            retention_days: patch.retention_days.map(|d| (d > 0).then_some(d)),
            group_id: group.as_ref().map(|g| g.as_deref()),
            motion_enabled: patch.motion_enabled,
            motion_sensitivity: patch.motion_sensitivity,
            transport: patch.transport.as_deref(),
            schedule: plan.as_ref().map(|s| s.as_deref()),
            ..Default::default()
        };
        let tx = conn.unchecked_transaction()?;
        for cam in &cams {
            let fields = patch_changes(cam, &patch);
            if fields.is_empty() {
                continue;
            }
            if let Some(days) = patch.retention_days {
                let (n, size) = expiring_recordings(&tx, cam, days, app.cfg.retention_days)?;
                count += n;
                bytes += size;
            }
            if !req.dry_run {
                db::update_camera(&tx, &cam.id, &db_patch)?;
                if let Some(on) = patch.recording.filter(|on| *on != cam.recording) {
                    db::set_camera_recording(&tx, &cam.id, on)?;
                    toggled.push((cam.id.clone(), on));
                }
            }
            changes.push(json!({ "camera_id": cam.id, "name": cam.name, "fields": fields }));
        }
        if !req.dry_run && !changes.is_empty() {
            log_op(
                &tx,
                &user.username,
                "camera_bulk_update",
                Some(&format!(
                    "{} cameras: {}",
                    changes.len(),
                    serde_json::to_string(&patch)?
                )),
            );
        }
        tx.commit()?;
    }
    for (camera_id, on) in toggled {
        app.automation.send(Trigger::CameraEvent {
            camera_id,
            kind: if on {
                "camera_enabled"
            } else {
                "camera_disabled"
            }
            .into(),
        });
    }
    Ok(Json(json!({
        "dry_run": req.dry_run,
        "updated": changes.len(),
        "recordings_expiring": { "count": count, "bytes": bytes },
        "changes": changes,
    })))
}

async fn list_templates(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Vec<Value>>> {
    require_cap(&user, user.role.can_manage_cameras(), "camera templates")?;
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT id, name, patch_json, created_by, created_at FROM camera_templates ORDER BY name",
    )?;
    let rows = stmt
        .query_map([], |r| {
            let patch: String = r.get(2)?;
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "patch": serde_json::from_str::<Value>(&patch).unwrap_or_default(),
                "created_by": r.get::<_, String>(3)?,
                "created_at": r.get::<_, String>(4)?,
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewTemplate {
    name: String,
    patch: BulkPatch,
}

async fn create_template(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<NewTemplate>,
) -> R<(StatusCode, Json<Value>)> {
    require_cap(&user, user.role.can_manage_cameras(), "camera templates")?;
    let name = valid_name(&req.name)?;
    let patch = validate_bulk_patch(&req.patch).map_err(bad)?;
    let conn = app.db.lock().unwrap();
    require_group(&conn, &patch)?;
    let (count, taken): (i64, bool) = conn.query_row(
        "SELECT COUNT(*), COALESCE(MAX(name = ?1), 0) FROM camera_templates",
        params![name],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if taken {
        return Err(bad("a template with this name already exists"));
    }
    if count >= MAX_TEMPLATES {
        return Err(bad(format!("at most {MAX_TEMPLATES} templates")));
    }
    let created_at = db::now();
    conn.execute(
        "INSERT INTO camera_templates (name, patch_json, created_by, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![name, serde_json::to_string(&patch)?, user.username, created_at],
    )?;
    let id = conn.last_insert_rowid();
    log_op(
        &conn,
        &user.username,
        "camera_template_create",
        Some(&format!("{name} ({id})")),
    );
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "name": name,
            "patch": patch,
            "created_by": user.username,
            "created_at": created_at,
        })),
    ))
}

async fn delete_template(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_cameras(), "camera templates")?;
    let conn = app.db.lock().unwrap();
    if conn.execute("DELETE FROM camera_templates WHERE id = ?1", params![id])? == 0 {
        return Err(ApiError::NotFound("template not found".into()));
    }
    log_op(
        &conn,
        &user.username,
        "camera_template_delete",
        Some(&id.to_string()),
    );
    Ok(StatusCode::NO_CONTENT)
}

fn load_camera(conn: &Connection, id: &str) -> R<Camera> {
    db::get_camera(conn, id)?.ok_or_else(|| ApiError::NotFound("camera not found".into()))
}

// ---- outbound target checks ----

fn blocked_ip(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    let host = match ip {
        IpAddr::V4(v) => v.to_string(),
        IpAddr::V6(v) => format!("[{v}]"),
    };
    // Cloud metadata services outside the link-local ranges.
    let metadata = [
        IpAddr::from([100, 100, 100, 200]),
        IpAddr::from([0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]),
    ];
    metadata.contains(&ip)
        || reqwest::Url::parse(&format!("http://{host}/"))
            .map_or(true, |u| is_blocked_metadata_url(&u))
}

/// Reject metadata and link-local targets, also behind a DNS name.
///
/// shortcut: the name is resolved again for the actual connection, so a DNS
/// server that changes its answer in between can bypass this; connect to the
/// checked address if untrusted users ever get this permission.
pub(crate) async fn check_target(raw: &str) -> R<reqwest::Url> {
    let url = reqwest::Url::parse(raw).map_err(|_| bad("the URL is not valid"))?;
    let blocked = || bad("this address is not allowed");
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| bad("the URL has no host"))?;
    // Only the http parser normalises forms such as 2852039166 or 0xa9fea9fe.
    let http = reqwest::Url::parse(&format!("http://{host}/"))
        .map_err(|_| bad("the URL has an invalid host"))?;
    let host = http
        .host_str()
        .unwrap_or_default()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_string();
    if is_blocked_metadata_url(&http) || host == "metadata.google.internal" {
        return Err(blocked());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return if blocked_ip(ip) {
            Err(blocked())
        } else {
            Ok(url)
        };
    }
    let port = url.port_or_known_default().unwrap_or(554);
    // An unresolvable name fails later with a normal connection error.
    if let Ok(Ok(mut addrs)) = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
        && addrs.any(|a| blocked_ip(a.ip()))
    {
        return Err(blocked());
    }
    Ok(url)
}

// ---- test a source before saving ----

const TEST_SOURCE_TIMEOUT: Duration = Duration::from_secs(8);
static TEST_SOURCE_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

#[derive(Deserialize)]
struct TestSourceBody {
    #[serde(alias = "rtsp_url")]
    url: String,
    #[serde(default)]
    transport: Option<String>,
}

fn source_failure(reason: &str) -> Value {
    let message = match reason {
        "auth" => "The camera rejected the username or password.",
        "not_found" => "The camera has no stream at this path.",
        "refused" => "The camera refused the connection.",
        "timeout" => "The camera did not answer in time.",
        "unreachable" => "The camera address cannot be reached.",
        "redirect" => "The source redirects to another address; enter the final URL.",
        "no_video" => "The source has no readable video stream.",
        _ => "The source could not be opened.",
    };
    json!({ "ok": false, "reason": reason, "message": message })
}

/// Result for a successful ffprobe run (`-show_streams -show_format`).
fn source_result(raw: &str, probe_ms: u64) -> Value {
    let v: Value = serde_json::from_str(raw).unwrap_or_default();
    let streams = v["streams"].as_array().cloned().unwrap_or_default();
    let of_type = |t: &str| streams.iter().find(|s| s["codec_type"] == t);
    let Some(video) = of_type("video") else {
        return source_failure("no_video");
    };
    let video_only = json!({ "streams": [video], "format": v["format"] }).to_string();
    let p = cam_ops::parse_ffprobe_diagnostics("", &video_only, probe_ms);
    let mut warnings = Vec::new();
    if p.codec == "hevc" {
        warnings.push("H.265 video is recorded, but the live view needs H.264.");
    }
    if p.fps <= 0.0 {
        warnings.push("The source does not report a frame rate.");
    }
    json!({
        "ok": true,
        "codec": p.codec,
        "width": p.width,
        "height": p.height,
        "fps": p.fps,
        "bitrate_kbps": p.bitrate_kbps,
        "has_audio": of_type("audio").is_some(),
        "probe_ms": probe_ms,
        "warnings": warnings,
    })
}

async fn probe_source(app: &AppState, url: &str, transport: &str) -> R<Value> {
    let start = Instant::now();
    if url.starts_with("http") {
        // ffprobe follows redirects, which would bypass the target check.
        match app.http_no_redirect.get(url).send().await {
            Ok(res) if res.status().is_redirection() => return Ok(source_failure("redirect")),
            Ok(_) => {}
            Err(e) if e.is_timeout() => return Ok(source_failure("timeout")),
            Err(_) => return Ok(source_failure("unreachable")),
        }
    }
    let mut cmd = tokio::process::Command::new(cam_ops::ffprobe_path_for(&app.cfg.ffmpeg_path));
    cmd.args(["-v", "error", "-hide_banner"]);
    if url.starts_with("rtsp://") {
        cmd.args(["-rtsp_transport", transport]);
    }
    let out = cmd
        .args([
            // A hostile playlist must not make ffprobe open local files.
            "-protocol_whitelist",
            "http,https,tls,tcp,udp,rtp,srtp,rtmp,rtmps,rtmpt,crypto",
            "-analyzeduration",
            "3000000",
            "-show_streams",
            "-show_format",
            "-of",
            "json",
            "-i",
            url,
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| ApiError::Internal(anyhow!("ffprobe could not be started: {e}")))?;
    if !out.status.success() {
        // stderr repeats the URL, so only the mapped reason leaves this function.
        return Ok(source_failure(link_reason(&String::from_utf8_lossy(
            &out.stderr,
        ))));
    }
    Ok(source_result(
        &String::from_utf8_lossy(&out.stdout),
        start.elapsed().as_millis() as u64,
    ))
}

async fn test_source(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<TestSourceBody>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let url = req.url.trim();
    check_source_url(url).map_err(bad)?;
    let transport = match req.transport.as_deref().unwrap_or("tcp") {
        t @ ("tcp" | "udp") => t,
        _ => return Err(bad("transport must be tcp or udp")),
    };
    let host = check_target(url).await?.host_str().map(String::from);
    let _slot = TEST_SOURCE_SLOTS
        .acquire()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    let result = tokio::time::timeout(TEST_SOURCE_TIMEOUT, probe_source(&app, url, transport))
        .await
        .unwrap_or_else(|_| Ok(source_failure("timeout")))?;
    let conn = app.db.lock().unwrap();
    log_op(&conn, &user.username, "camera_test_source", host.as_deref());
    Ok(Json(result))
}

// ---- ONVIF device maintenance ----

#[derive(Debug, PartialEq)]
enum SoapError {
    /// The request never reached the device.
    Connect,
    /// The connection ended or timed out before the response was complete.
    NoReply,
    Auth,
    Status(u16),
}

impl std::fmt::Display for SoapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SoapError::Connect => write!(f, "the camera cannot be reached"),
            SoapError::NoReply => write!(f, "the camera did not answer"),
            SoapError::Auth => write!(f, "the camera rejected the ONVIF login"),
            SoapError::Status(s) => write!(f, "the camera rejected the request (HTTP {s})"),
        }
    }
}

impl From<SoapError> for ApiError {
    fn from(e: SoapError) -> Self {
        ApiError::BadGateway(format!("ONVIF request failed: {e}"))
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Content of the first element named `local`, whatever its prefix.
fn element<'a>(xml: &'a str, local: &str) -> Option<&'a str> {
    let named = |tag: &str| {
        tag.split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .and_then(|n| n.rsplit(':').next())
            == Some(local)
    };
    let mut body_start = None;
    for (i, _) in xml.match_indices('<') {
        let tag = xml[i + 1..].split('>').next().unwrap_or("");
        match (body_start, tag.strip_prefix('/')) {
            (Some(start), Some(close)) if named(close) => return Some(&xml[start..i]),
            (None, None) if named(tag) && !tag.ends_with('/') => {
                body_start = Some((i + tag.len() + 2).min(xml.len()));
            }
            _ => {}
        }
    }
    None
}

fn first_text(xml: &str, local: &str) -> Option<String> {
    onvif::tag_texts(xml, local)
        .into_iter()
        .find(|t| !t.is_empty())
}

struct Device {
    client: reqwest::Client,
    url: String,
    login: Option<(String, String)>,
    /// Added to `Created`, or a camera with a wrong clock would reject the
    /// very call that corrects it.
    skew_seconds: i64,
}

impl Device {
    async fn connect(app: &AppState, cam: &Camera) -> R<Device> {
        let url =
            onvif::device_url(cam).ok_or_else(|| bad("camera has no ONVIF host configured"))?;
        if !valid_http_url(&url) {
            return Err(bad("the ONVIF host is not valid"));
        }
        check_target(&url).await?;
        Ok(Device {
            client: app.http_no_redirect.clone(),
            url,
            login: onvif::creds(cam).map(|(u, p)| (u.into(), p.into())),
            skew_seconds: 0,
        })
    }

    fn security_header(&self) -> String {
        let Some((user, password)) = &self.login else {
            return String::new();
        };
        let b64 = base64::engine::general_purpose::STANDARD;
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let created = (Utc::now() + chrono::Duration::seconds(self.skew_seconds))
            .to_rfc3339_opts(SecondsFormat::Secs, true);
        let digest = Sha1::digest(format!("{nonce}{created}{password}").as_bytes());
        format!(
            "<s:Header><wsse:Security xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\" xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\"><wsse:UsernameToken><wsse:Username>{}</wsse:Username><wsse:Password Type=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest\">{}</wsse:Password><wsse:Nonce EncodingType=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary\">{}</wsse:Nonce><wsu:Created>{created}</wsu:Created></wsse:UsernameToken></wsse:Security></s:Header>",
            xml_escape(user),
            b64.encode(digest),
            b64.encode(nonce),
        )
    }

    async fn call(&self, body: &str, with_login: bool) -> Result<String, SoapError> {
        let header = if with_login {
            self.security_header()
        } else {
            String::new()
        };
        let envelope = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\" xmlns:tt=\"http://www.onvif.org/ver10/schema\">{header}<s:Body>{body}</s:Body></s:Envelope>"
        );
        let res = self
            .client
            .post(&self.url)
            .header("Content-Type", "application/soap+xml; charset=utf-8")
            .body(envelope)
            .send()
            .await
            .map_err(|e| {
                if e.is_connect() {
                    SoapError::Connect
                } else {
                    SoapError::NoReply
                }
            })?;
        let status = res.status();
        let text = res.text().await.map_err(|_| SoapError::NoReply)?;
        // Some devices report faults with HTTP 200.
        if status.is_success() && element(&text, "Fault").is_none() {
            return Ok(text);
        }
        if status == StatusCode::UNAUTHORIZED || text.contains("NotAuthorized") {
            return Err(SoapError::Auth);
        }
        Err(SoapError::Status(status.as_u16()))
    }

    /// Read the clock and remember the skew for later calls.
    async fn read_clock(&mut self) -> Result<DeviceClock, SoapError> {
        const GET: &str = "<tds:GetSystemDateAndTime/>";
        let mut sent = Utc::now();
        let xml = match self.call(GET, false).await {
            Err(SoapError::Auth | SoapError::Status(_)) if self.login.is_some() => {
                sent = Utc::now();
                self.call(GET, true).await?
            }
            other => other?,
        };
        let midpoint = sent + (Utc::now() - sent) / 2;
        let clock = parse_device_clock(&xml);
        self.skew_seconds = clock.device_utc.map_or(0, |t| (t - midpoint).num_seconds());
        Ok(clock)
    }
}

#[derive(Debug, Clone, PartialEq)]
struct DeviceClock {
    device_utc: Option<DateTime<Utc>>,
    /// `Manual` or `NTP`.
    source: String,
    timezone: String,
    daylight_savings: bool,
}

fn parse_device_clock(xml: &str) -> DeviceClock {
    let device_utc = element(xml, "UTCDateTime").and_then(|utc| {
        let n = |tag: &str| first_text(utc, tag)?.parse::<u32>().ok();
        Utc.with_ymd_and_hms(
            i32::try_from(n("Year")?).ok()?,
            n("Month")?,
            n("Day")?,
            n("Hour")?,
            n("Minute")?,
            n("Second")?.min(59),
        )
        .single()
    });
    DeviceClock {
        device_utc,
        source: first_text(xml, "DateTimeType").unwrap_or_default(),
        timezone: first_text(xml, "TZ").unwrap_or_default(),
        daylight_savings: first_text(xml, "DaylightSavings").is_some_and(|v| v == "true"),
    }
}

fn parse_ntp(xml: &str) -> Value {
    let servers: Vec<String> = ["IPv4Address", "IPv6Address", "DNSname"]
        .iter()
        .flat_map(|tag| onvif::tag_texts(xml, tag))
        .filter(|s| !s.is_empty())
        .collect();
    json!({
        "from_dhcp": first_text(xml, "FromDHCP").is_some_and(|v| v == "true"),
        "servers": servers,
    })
}

/// `SetSystemDateAndTime` body; `utc` sets the clock manually, `None` selects
/// NTP. The schema is a sequence, so the order matters (time before date).
fn set_clock_xml(utc: Option<DateTime<Utc>>, timezone: &str, daylight_savings: bool) -> String {
    let zone = if timezone.is_empty() {
        String::new()
    } else {
        format!(
            "<tds:TimeZone><tt:TZ>{}</tt:TZ></tds:TimeZone>",
            xml_escape(timezone)
        )
    };
    let time = utc
        .map(|t| {
            format!(
                "<tds:UTCDateTime><tt:Time><tt:Hour>{}</tt:Hour><tt:Minute>{}</tt:Minute><tt:Second>{}</tt:Second></tt:Time><tt:Date><tt:Year>{}</tt:Year><tt:Month>{}</tt:Month><tt:Day>{}</tt:Day></tt:Date></tds:UTCDateTime>",
                t.hour(), t.minute(), t.second(), t.year(), t.month(), t.day()
            )
        })
        .unwrap_or_default();
    format!(
        "<tds:SetSystemDateAndTime><tds:DateTimeType>{}</tds:DateTimeType><tds:DaylightSavings>{daylight_savings}</tds:DaylightSavings>{zone}{time}</tds:SetSystemDateAndTime>",
        if utc.is_some() { "Manual" } else { "NTP" }
    )
}

fn set_ntp_xml(server: &str) -> Result<String, String> {
    let server = server.trim();
    let (kind, tag) = match server.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => ("IPv4", "IPv4Address"),
        Ok(IpAddr::V6(_)) => ("IPv6", "IPv6Address"),
        Err(_)
            if (1..=253).contains(&server.len())
                && server.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                }) =>
        {
            ("DNS", "DNSname")
        }
        Err(_) => return Err("ntp_server must be an IP address or host name".into()),
    };
    Ok(format!(
        "<tds:SetNTP><tds:FromDHCP>false</tds:FromDHCP><tds:NTPManual><tt:Type>{kind}</tt:Type><tt:{tag}>{server}</tt:{tag}></tds:NTPManual></tds:SetNTP>"
    ))
}

fn valid_timezone(tz: &str) -> bool {
    (1..=64).contains(&tz.len())
        && tz
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"<>+-,./:_".contains(&b))
}

fn has_full_control(conn: &Connection, user: &AuthUser, camera_id: &str) -> bool {
    user.role.can_manage_cameras() && auth::privilege_for(conn, user, camera_id) == PRIV_ALL
}

/// `manage_cameras` plus every privilege bit on the camera.
fn load_controlled_camera(app: &AppState, user: &AuthUser, id: &str) -> R<Camera> {
    require_cap(user, user.role.can_manage_cameras(), "camera hardware")?;
    let conn = app.db.lock().unwrap();
    require_camera_priv(&conn, user, id, PRIV_ALL)?;
    load_camera(&conn, id)
}

async fn get_device(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
) -> R<Json<Value>> {
    let (cam, full) = {
        let conn = app.db.lock().unwrap();
        require_camera_priv(&conn, &user, &id, PRIV_LIVE)?;
        (
            load_camera(&conn, &id)?,
            has_full_control(&conn, &user, &id),
        )
    };
    let mut dev = Device::connect(&app, &cam).await?;
    let clock = match dev.read_clock().await {
        Err(e @ (SoapError::Connect | SoapError::NoReply)) => return Err(e.into()),
        other => other.ok(),
    };
    let xml = dev.call("<tds:GetDeviceInformation/>", true).await?;
    let mut info = onvif::parse_device_info(&xml);
    if !full {
        info.serial = mask_secret(&info.serial);
    }
    // Optional on many devices; null means unknown.
    let ntp = dev.call("<tds:GetNTP/>", true).await.ok();
    Ok(Json(json!({
        "info": info,
        "clock": clock.map(|c| json!({
            "device_utc": c.device_utc.map(|t| t.to_rfc3339_opts(SecondsFormat::Secs, true)),
            "skew_seconds": c.device_utc.map(|_| dev.skew_seconds),
            "source": c.source,
            "timezone": c.timezone,
        })),
        "ntp": ntp.map(|xml| parse_ntp(&xml)),
        "fetched_at": db::now(),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClockBody {
    /// server | ntp
    mode: String,
    #[serde(default)]
    ntp_server: Option<String>,
    /// POSIX time zone; the camera's current one is kept when omitted.
    #[serde(default)]
    timezone: Option<String>,
}

async fn put_device_clock(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(req): Json<ClockBody>,
) -> R<Json<Value>> {
    let cam = load_controlled_camera(&app, &user, &id)?;
    let ntp = match (req.mode.as_str(), req.ntp_server.as_deref()) {
        ("server", None) => None,
        ("server", Some(_)) => return Err(bad("ntp_server needs mode ntp")),
        ("ntp", Some(server)) => Some(set_ntp_xml(server).map_err(bad)?),
        ("ntp", None) => return Err(bad("ntp_server is required for mode ntp")),
        _ => return Err(bad("mode must be server or ntp")),
    };
    if req
        .timezone
        .as_deref()
        .is_some_and(|tz| !valid_timezone(tz))
    {
        return Err(bad("timezone must be a POSIX time zone string"));
    }
    let mut dev = Device::connect(&app, &cam).await?;
    let before = dev.read_clock().await?;
    let skew = before.device_utc.map(|_| dev.skew_seconds);
    let timezone = req.timezone.unwrap_or(before.timezone);
    if let Some(body) = &ntp {
        dev.call(body, true).await?;
    }
    let utc = ntp.is_none().then(Utc::now);
    dev.call(
        &set_clock_xml(utc, &timezone, before.daylight_savings),
        true,
    )
    .await?;
    {
        let conn = app.db.lock().unwrap();
        log_op(
            &conn,
            &user.username,
            "device_clock_set",
            Some(&format!("{id}: mode={} skew={skew:?}", req.mode)),
        );
    }
    Ok(Json(json!({
        "ok": true,
        "mode": req.mode,
        "previous_skew_seconds": skew,
        "warning": skew.filter(|s| *s > 60).map(|_| {
            "The clock moved back by more than a minute; recordings stored on the camera may overlap."
        }),
    })))
}

#[derive(Deserialize)]
struct RebootBody {
    #[serde(default)]
    confirm: String,
}

async fn reboot_device(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(req): Json<RebootBody>,
) -> R<(StatusCode, Json<Value>)> {
    let cam = load_controlled_camera(&app, &user, &id)?;
    if req.confirm != cam.name {
        return Err(bad("confirm must be the exact camera name"));
    }
    let mut dev = Device::connect(&app, &cam).await?;
    // Proves that the device is up, so a missing answer below means that it
    // went down after it received the request.
    dev.read_clock().await?;
    let acknowledged = match dev.call("<tds:SystemReboot/>", true).await {
        Ok(_) => true,
        Err(SoapError::NoReply) => false,
        Err(e) => return Err(e.into()),
    };
    let conn = app.db.lock().unwrap();
    log_op(&conn, &user.username, "device_reboot", Some(&id));
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "accepted": true, "acknowledged": acknowledged })),
    ))
}

// ---- router ----

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/keys", get(list_keys).post(create_key))
        .route("/api/keys/{id}", delete(delete_key))
        .route("/api/security/access", get(get_access).put(put_access))
        .route("/api/security/lockouts", get(list_lockouts))
        .route("/api/security/lockouts/{id}", delete(delete_lockout))
        .route("/api/users/{id}/totp/reset", post(reset_user_totp))
        .route("/api/logs/verify", get(verify_logs))
        .route("/api/system/config/export", get(export_config_handler))
        .route(
            "/api/system/config/restore",
            post(restore_config_handler).layer(DefaultBodyLimit::max(MAX_BUNDLE_BYTES)),
        )
        .route("/api/cameras/uptime", get(cameras_uptime))
        .route(
            "/api/cameras/{id}/connection-history",
            get(connection_history),
        )
        .route("/api/cameras/bulk", post(bulk_edit))
        .route(
            "/api/camera-templates",
            get(list_templates).post(create_template),
        )
        .route("/api/camera-templates/{id}", delete(delete_template))
        .route("/api/cameras/{id}/device", get(get_device))
        .route("/api/cameras/{id}/device/clock", put(put_device_clock))
        .route("/api/cameras/{id}/device/reboot", post(reboot_device))
        .route("/api/cameras/test-source", post(test_source))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn mem() -> Connection {
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        init_schema(&conn).unwrap();
        conn
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn cidrs(list: &[&str]) -> Vec<Cidr> {
        list.iter().map(|s| Cidr::parse(s).unwrap()).collect()
    }

    fn xff(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append("x-forwarded-for", v.parse().unwrap());
        }
        h
    }

    #[test]
    fn schema_is_idempotent_and_triggers_clean_up() {
        let conn = mem();
        init_schema(&conn).unwrap();
        let uid = db::insert_user(&conn, "anna", "h", "manager", true).unwrap();
        insert_key(&conn, uid, &["read"], None);
        db::insert_camera(&conn, "c1", "Gate", "rtsp://x/1", true).unwrap();
        open_link_span(&conn, "c1", "online", "", 100).unwrap();
        db::delete_user(&conn, uid).unwrap();
        db::delete_camera(&conn, "c1").unwrap();
        for table in ["api_keys", "camera_link_spans"] {
            let n: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(n, 0, "{table}");
        }
    }

    #[test]
    fn cidr_parsing_and_matching() {
        let c = Cidr::parse("10.1.2.3/8").unwrap();
        assert_eq!(c.to_string(), "10.0.0.0/8");
        assert!(c.contains(ip("10.255.0.1")));
        assert!(c.contains(ip("::ffff:10.9.9.9")));
        assert!(!c.contains(ip("11.0.0.1")));
        assert!(!c.contains(ip("fe80::1")));
        assert_eq!(
            Cidr::parse("::ffff:10.0.0.0/104").unwrap(),
            Cidr::parse("10.0.0.0/8").unwrap()
        );
        let one = Cidr::parse(" 192.168.1.5 ").unwrap();
        assert!(one.contains(ip("192.168.1.5")) && !one.contains(ip("192.168.1.6")));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains(ip("8.8.8.8")));
        let v6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(v6.contains(ip("2001:db8:1::1")) && !v6.contains(ip("2001:db9::1")));
        assert!(Cidr::parse("::/0").unwrap().contains(ip("2001:db9::1")));
        for bad in [
            "",
            "x",
            "10.0.0.0/33",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "10.0.0.0/-1",
            "::1/129",
            "::ffff:10.0.0.0/8",
            "10.0.0/8",
        ] {
            assert!(Cidr::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn client_ip_resolution() {
        let trusted = cidrs(&["127.0.0.1", "172.18.0.0/16"]);
        let resolve = |peer: &str, h: &[&str]| {
            resolve_client_ip(Some(ip(peer)), &xff(h), &trusted)
                .unwrap()
                .to_string()
        };
        // Spoofed header from an untrusted peer.
        assert_eq!(resolve("203.0.113.9", &["1.1.1.1"]), "203.0.113.9");
        // The client-supplied left part is ignored.
        assert_eq!(
            resolve("127.0.0.1", &["1.1.1.1, 203.0.113.7"]),
            "203.0.113.7"
        );
        // Two proxies, split over two headers.
        assert_eq!(
            resolve("127.0.0.1", &["1.1.1.1, 203.0.113.7", "172.18.0.4"]),
            "203.0.113.7"
        );
        assert_eq!(
            resolve("::ffff:127.0.0.1", &["[2001:db8::1]:443"]),
            "2001:db8::1"
        );
        assert_eq!(resolve("127.0.0.1", &["203.0.113.7:5555"]), "203.0.113.7");
        // A malformed hop stops the walk at the last valid one.
        assert_eq!(
            resolve("127.0.0.1", &["1.1.1.1, junk, 172.18.0.4"]),
            "172.18.0.4"
        );
        assert_eq!(resolve("127.0.0.1", &["1.1.1.1, "]), "127.0.0.1");
        assert_eq!(resolve("127.0.0.1", &["172.18.0.9"]), "172.18.0.9");
        assert_eq!(resolve("127.0.0.1", &[]), "127.0.0.1");
        assert_eq!(resolve_client_ip(None, &xff(&["1.1.1.1"]), &trusted), None);
    }

    #[test]
    fn lockout_counts_expires_and_clears() {
        let guard = AccessGuard::default();
        let cfg = AccessConfig {
            max_failures: 3,
            window_seconds: 100,
            lockout_seconds: 200,
            ..Default::default()
        };
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let a = Some(ip("203.0.113.1"));
        for _ in 0..2 {
            guard.record_failure_at(&cfg, a, "Admin", t0);
        }
        assert!(guard.check_lockout_at(a, "admin", t0).is_ok());
        guard.record_failure_at(&cfg, a, " admin ", t0);
        let (status, _, retry) = guard.check_lockout_at(a, "ADMIN", at(1)).unwrap_err();
        assert_eq!((status, retry), (StatusCode::TOO_MANY_REQUESTS, Some(199)));
        // Nobody can lock the account for other addresses.
        assert!(
            guard
                .check_lockout_at(Some(ip("203.0.113.2")), "admin", t0)
                .is_ok()
        );
        assert!(guard.check_lockout_at(a, "bob", t0).is_ok());
        let locks = guard.lockouts_at(at(1));
        assert_eq!(locks.len(), 1);
        assert_eq!(locks[0].username.as_deref(), Some("admin"));
        // Expired: a single new failure does not lock again.
        assert!(guard.check_lockout_at(a, "admin", at(201)).is_ok());
        assert!(guard.lockouts_at(at(201)).is_empty());
        guard.record_failure_at(&cfg, a, "admin", at(201));
        assert!(guard.check_lockout_at(a, "admin", at(201)).is_ok());

        guard.record_failure_at(&cfg, a, "eve", at(201));
        guard.record_failure_at(&cfg, a, "eve", at(202));
        guard.record_success(a, "eve");
        guard.record_failure_at(&cfg, a, "eve", at(203));
        assert!(guard.check_lockout_at(a, "eve", at(203)).is_ok());
        // Failures outside the window are forgotten.
        guard.record_failure_at(&cfg, a, "slow", at(300));
        guard.record_failure_at(&cfg, a, "slow", at(301));
        guard.record_failure_at(&cfg, a, "slow", at(500));
        assert!(guard.check_lockout_at(a, "slow", at(500)).is_ok());
    }

    #[test]
    fn address_lockout_stops_username_spraying() {
        let guard = AccessGuard::default();
        let cfg = AccessConfig {
            max_failures: 3,
            ..Default::default()
        };
        let now = Instant::now();
        // Same IPv6 /64, different users; a valid login does not reset it.
        for i in 0..15 {
            let from = Some(ip(&format!("2001:db8::{i:x}")));
            guard.record_failure_at(&cfg, from, &format!("user{i}"), now);
            guard.record_success(from, "own-account");
        }
        let from = Some(ip("2001:db8::ffff"));
        assert!(guard.check_lockout_at(from, "fresh", now).is_err());
        let lock = guard.lockouts_at(now).pop().unwrap();
        assert_eq!(lock.kind, "ip");
        assert!(guard.clear_lockout(lock.id));
        assert!(!guard.clear_lockout(lock.id));
        assert!(guard.check_lockout_at(from, "fresh", now).is_ok());
    }

    #[test]
    fn attempt_map_is_bounded_and_evicts_the_oldest() {
        let guard = AccessGuard::default();
        let cfg = AccessConfig::default();
        let t0 = Instant::now();
        let mut attempts = guard.attempts.lock().unwrap();
        for i in 0..MAX_ATTEMPT_ENTRIES as u64 {
            let t = t0 + Duration::from_millis(i);
            attempts.map.insert(
                AttemptKey::Login(None, format!("u{i}")),
                Attempt {
                    id: i,
                    failures: 1,
                    window_start: t,
                    last: t,
                    locked_until: None,
                },
            );
        }
        drop(attempts);
        guard.record_failure_at(&cfg, None, "new", t0 + Duration::from_secs(60));
        let attempts = guard.attempts.lock().unwrap();
        assert_eq!(attempts.map.len(), MAX_ATTEMPT_ENTRIES);
        let has = |n: &str| {
            attempts
                .map
                .contains_key(&AttemptKey::Login(None, n.into()))
        };
        assert!(has("new") && has("u1") && !has("u0"));
    }

    #[test]
    fn ip_rules() {
        let conn = mem();
        let guard = AccessGuard::default();
        assert!(guard.check_ip(&conn, None).is_ok());
        let cfg = validate_access(&AccessConfig {
            allow: vec!["10.0.0.0/8".into(), " ".into()],
            block: vec!["10.6.6.6".into()],
            ..Default::default()
        })
        .unwrap();
        assert_eq!(cfg.block, ["10.6.6.6/32"]);
        db::set_json_setting(&conn, ACCESS_KEY, &cfg).unwrap();
        let check = |s: &str| guard.check_allowed(&conn, Some(ip(s)), "x");
        assert!(check("10.1.1.1").is_ok());
        assert!(check("::ffff:10.1.1.1").is_ok());
        assert_eq!(check("10.6.6.6").unwrap_err().0, StatusCode::FORBIDDEN);
        assert!(check("8.8.8.8").is_err());
        assert!(check("127.0.0.1").is_ok() && check("::1").is_ok());
        assert!(guard.check_ip(&conn, None).is_err());
        for bad in [
            AccessConfig {
                max_failures: 1,
                ..Default::default()
            },
            AccessConfig {
                lockout_seconds: 0,
                ..Default::default()
            },
            AccessConfig {
                block: vec!["nope".into()],
                ..Default::default()
            },
        ] {
            assert!(validate_access(&bad).is_err());
        }
    }

    #[test]
    fn key_scope_matrix() {
        for (method, path, want) in [
            ("GET", "/metrics", Some("metrics")),
            ("GET", "/api/health/metrics", Some("metrics")),
            ("GET", "/api/cameras", Some("read")),
            ("HEAD", "/api/cameras/c1/snapshot", Some("read")),
            ("GET", "/api/me", Some("read")),
            ("GET", "/recordings/c1/a.mp4", Some("read")),
            ("POST", "/api/cameras/c1/webrtc", Some("read")),
            ("POST", "/api/cameras/c1/ptz/move", Some("control")),
            ("POST", "/api/cameras/c1/recording", Some("control")),
            ("POST", "/api/io-channels/3/trigger", Some("control")),
            ("POST", "/api/ptz/presets/3/goto", Some("control")),
            ("POST", "/api/cameras/c1/ptz/presets", Some("admin")),
            ("POST", "/api/cameras", Some("admin")),
            ("DELETE", "/api/cameras/c1", Some("admin")),
            ("POST", "/api/cameras/bulk", Some("admin")),
            ("POST", "/api/cameras/c1/device/reboot", Some("admin")),
            ("GET", "/api/cameras/export", Some("admin")),
            ("GET", "/api/io-channels", Some("admin")),
            ("GET", "/api/logs", Some("admin")),
            ("GET", "/api/system/config/export", Some("admin")),
            ("POST", "/api/health/metrics", Some("admin")),
            ("POST", "/recordings/c1/a.mp4", None),
            ("GET", "/api/keys", None),
            ("DELETE", "/api/keys/1", None),
            ("POST", "/api/me/password", None),
            ("POST", "/api/me/totp/setup", None),
            ("POST", "/api/me/totp/disable", None),
            ("GET", "/api/users", None),
            ("PUT", "/api/users/1", None),
            ("POST", "/api/users/1/totp/reset", None),
            ("PUT", "/api/security/access", None),
            ("POST", "/api/dual-auth/requests/1/approve", None),
            ("POST", "/api/system/config/restore", None),
            ("POST", "/api/login", None),
            ("OPTIONS", "/api/cameras", None),
            ("GET", "/hooks/abc", None),
        ] {
            assert_eq!(key_scope_for(method, path), want, "{method} {path}");
        }
    }

    fn insert_key(
        conn: &Connection,
        user_id: i64,
        scopes: &[&str],
        expires: Option<i64>,
    ) -> String {
        let key = format!(
            "{API_KEY_PREFIX}{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        conn.execute(
            "INSERT INTO api_keys (user_id, name, prefix, key_hash, scopes, created_at, expires_at)
             VALUES (?1, 'k', 'rcam_', ?2, ?3, '', ?4)",
            params![user_id, hash_key(&key), json!(scopes).to_string(), expires],
        )
        .unwrap();
        key
    }

    #[test]
    fn api_key_lookup_expiry_and_usage() {
        let conn = mem();
        let key = insert_key(&conn, 7, &["read"], Some(1000));
        let (id, uid, scopes) = lookup_api_key_at(&conn, &key, 500).unwrap();
        assert_eq!((uid, scopes), (7, vec!["read".to_string()]));
        let used = || -> i64 {
            conn.query_row(
                "SELECT last_used_at FROM api_keys WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(used(), 500);
        lookup_api_key_at(&conn, &key, 559).unwrap();
        assert_eq!(used(), 500);
        lookup_api_key_at(&conn, &key, 560).unwrap();
        assert_eq!(used(), 560);
        assert!(lookup_api_key_at(&conn, &key, 1000).is_none());
        assert!(lookup_api_key_at(&conn, &key[5..], 500).is_none());
        assert!(lookup_api_key_at(&conn, "rcam_short", 500).is_none());
        assert!(lookup_api_key_at(&conn, &format!("rcam_{}", "0".repeat(64)), 500).is_none());
    }

    #[test]
    fn api_key_authentication_follows_the_owner() {
        let conn = mem();
        let uid = db::insert_user(&conn, "anna", "h", "manager", true).unwrap();
        let key = insert_key(&conn, uid, &["control"], None);
        let try_key = |m: &str, p: &str| authenticate_api_key(&conn, &key, m, p);
        assert_eq!(try_key("GET", "/api/cameras").unwrap().role, Role::Manager);
        assert!(try_key("GET", "/api/health/metrics").is_ok());
        assert!(try_key("POST", "/api/cameras/c/ptz/stop").is_ok());
        assert_eq!(
            try_key("DELETE", "/api/cameras/c").unwrap_err().0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            try_key("GET", "/api/keys").unwrap_err().0,
            StatusCode::FORBIDDEN
        );
        db::update_user(&conn, uid, None, None, Some("spectator"), None).unwrap();
        assert_eq!(
            try_key("GET", "/api/cameras").unwrap().role,
            Role::Spectator
        );
        db::update_user_security(&conn, uid, Some(&"0".repeat(336)), None, None).unwrap();
        assert_eq!(
            try_key("GET", "/api/cameras").unwrap_err().0,
            StatusCode::FORBIDDEN
        );
        db::update_user(&conn, uid, None, None, None, Some(false)).unwrap();
        assert_eq!(
            try_key("GET", "/api/cameras").unwrap_err().0,
            StatusCode::UNAUTHORIZED
        );
    }

    fn chained_log(conn: &Connection, action: &str, detail: Option<&str>) -> i64 {
        let at = db::now();
        conn.execute(
            "INSERT INTO system_logs (at, username, action, detail) VALUES (?1, 'u', ?2, ?3)",
            params![at, action, detail],
        )
        .unwrap();
        let id = conn.last_insert_rowid();
        append_log_chain(conn, id, "u", action, detail.unwrap_or(""), "10.0.0.1", &at).unwrap();
        id
    }

    /// A log with a legacy row and five chained rows, changed by `sql`.
    fn tampered(sql: &str) -> Value {
        let conn = mem();
        conn.execute(
            "INSERT INTO system_logs (at, username, action) VALUES ('t', 'u', 'legacy')",
            [],
        )
        .unwrap();
        for i in 0..5 {
            chained_log(&conn, &format!("a{i}"), (i % 2 == 0).then_some("d"));
        }
        conn.execute_batch(sql).unwrap();
        verify_log_chain(&conn).unwrap()
    }

    #[test]
    fn log_chain_detects_tampering() {
        assert_eq!(
            verify_log_chain(&mem()).unwrap(),
            json!({ "valid": true, "checked": 0, "pruned": 0, "broken_at": null })
        );
        assert_eq!(
            tampered(""),
            json!({ "valid": true, "checked": 5, "pruned": 0, "broken_at": null })
        );
        for (sql, at) in [
            ("UPDATE system_logs SET detail = 'x' WHERE id = 4", 4),
            ("UPDATE system_logs SET username = 'x' WHERE id = 2", 2),
            ("UPDATE system_logs SET at = 'x' WHERE id = 6", 6),
            ("UPDATE system_log_chain SET ip = 'x' WHERE log_id = 3", 3),
            ("DELETE FROM system_logs WHERE id = 4", 4),
            ("DELETE FROM system_logs WHERE id = 6", 6),
            (
                "DELETE FROM system_logs WHERE id = 4; DELETE FROM system_log_chain WHERE log_id = 4",
                5,
            ),
            (
                "INSERT INTO system_logs (at, username, action) VALUES ('t','u','forged')",
                7,
            ),
        ] {
            let v = tampered(sql);
            assert_eq!(
                (&v["valid"], &v["broken_at"]),
                (&json!(false), &json!(at)),
                "{sql}"
            );
        }
    }

    #[test]
    fn log_chain_survives_rotation() {
        let v = tampered("DELETE FROM system_logs WHERE id <= 3");
        assert_eq!(
            v,
            json!({ "valid": true, "checked": 3, "pruned": 2, "broken_at": null })
        );
        // Full rotation: SQLite hands out the old ids again.
        let conn = mem();
        for i in 0..3 {
            chained_log(&conn, &format!("a{i}"), None);
        }
        conn.execute("DELETE FROM system_logs", []).unwrap();
        assert_eq!(chained_log(&conn, "b", None), 1);
        let v = verify_log_chain(&conn).unwrap();
        assert_eq!((&v["valid"], &v["checked"]), (&json!(true), &json!(1)));
        // Deleting the newest row and reusing its id is still visible.
        chained_log(&conn, "c", None);
        conn.execute("DELETE FROM system_logs WHERE id = 2", [])
            .unwrap();
        chained_log(&conn, "d", None);
        assert_eq!(verify_log_chain(&conn).unwrap()["valid"], false);
    }

    #[test]
    fn link_span_lifecycle() {
        let conn = mem();
        open_link_span(&conn, "c1", "offline", "timeout", 100).unwrap();
        open_link_span(&conn, "c1", "offline", "refused", 110).unwrap();
        open_link_span(&conn, "c1", "online", "", 150).unwrap();
        open_link_span(&conn, "c2", "offline", "rtsp://u:p@h/", 150).unwrap();
        close_open_spans(&conn, "c1", 140).unwrap(); // clock stepped back
        let spans = link_spans(&conn, "c1", 0, 1000, 10).unwrap();
        assert_eq!(
            spans,
            [
                ("online".into(), String::new(), 150, Some(150)),
                ("offline".into(), "timeout".into(), 100, Some(150)),
            ]
        );
        let c2 = link_spans(&conn, "c2", 0, 1000, 10).unwrap();
        assert_eq!((c2[0].1.as_str(), c2[0].3), ("other", None));
        assert!(open_link_span(&conn, "c1", "weird", "", 200).is_err());
    }

    #[test]
    fn uptime_statistics() {
        let span = |s: &str, a: i64, b: Option<i64>| (s.to_string(), String::new(), a, b);
        // Clipped at both ends, one unmonitored gap (400..500), open at the end.
        let spans = [
            span("online", 0, Some(300)),
            span("offline", 300, Some(400)),
            span("online", 500, Some(900)),
            span("offline", 900, None),
            span("online", 2000, None),
        ];
        let s = compute_uptime_stats(&spans, 100, 1000);
        assert_eq!(
            s,
            UptimeStats {
                uptime_pct: Some(75.0),
                online_seconds: 600,
                offline_seconds: 200,
                unmonitored_seconds: 100,
                outages: 2,
                longest_outage_seconds: 100,
                mtbf_seconds: Some(300),
            }
        );
        let none = compute_uptime_stats(&[], 0, 100);
        assert_eq!((none.uptime_pct, none.unmonitored_seconds), (None, 100));
        let up = compute_uptime_stats(&[span("online", 0, None)], 10, 20);
        assert_eq!((up.uptime_pct, up.mtbf_seconds), (Some(100.0), None));
        assert_eq!(
            compute_uptime_stats(&[span("offline", 0, None)], 10, 20).uptime_pct,
            Some(0.0)
        );
    }

    #[test]
    fn time_ranges_and_csv_cells() {
        let now = 1_800_000_000;
        assert_eq!(
            time_range(None, None, now).unwrap(),
            (now - 30 * 86_400, now)
        );
        assert_eq!(
            time_range(Some("1799990000"), Some("1900000000"), now).unwrap(),
            (1_799_990_000, now)
        );
        assert_eq!(
            parse_time("2026-01-01T01:00:00 01:00").unwrap(),
            1_767_225_600
        );
        assert!(time_range(Some("5"), None, now).is_err());
        assert!(time_range(Some("1800000001"), None, now).is_err());
        assert!(time_range(Some(&i64::MIN.to_string()), None, now).is_err());
        assert!(parse_time("yesterday").is_err());

        assert_eq!(csv_cell("Gate \"A\", 1"), "\"Gate \"\"A\"\", 1\"");
        for risky in ["=1+1", "+1", "-1", "@SUM(A1)", " =1", "\t=1", "\r=1"] {
            assert!(csv_cell(risky).starts_with("\"'"), "{risky:?}");
        }
    }

    #[test]
    fn url_redaction() {
        for (raw, want) in [
            ("rtsp://10.0.0.5:554/s?ch=1", "rtsp://10.0.0.5:554/s?ch=1"),
            (
                "rtsp://admin:pa%20ss@10.0.0.5:554/s",
                "rtsp://********@10.0.0.5:554/s",
            ),
            ("rtsp://admin:p@ss@h/s", "rtsp://********@h/s"),
            ("rtsp://admin@h/s", "rtsp://********@h/s"),
            ("rtsp://:pw@h/s", "rtsp://********@h/s"),
            (
                "http://h/v?user=a&password=b/c;d&x=1&API_KEY=k&access_token=t",
                "http://h/v?user=a&password=********&x=1&API_KEY=********&access_token=********",
            ),
            ("http://h/v?p%61ssword=b", "http://h/v?p%61ssword=********"),
            (
                "rtsp://h:554/user=admin&password=x1&channel=1&stream=0.sdp",
                "rtsp://h:554/user=admin&password=********&channel=1&stream=0.sdp",
            ),
            ("https://t/{z}/{x}.png", "https://t/{z}/{x}.png"),
            // Unescaped delimiters in the password.
            ("rtsp://admin:12/34@h/s", SECRET_MASK),
            ("rtsp://admin:12?34@h/s", SECRET_MASK),
            ("rtsp://admin:12#34@h/s", SECRET_MASK),
            ("rtsp://admin:pa/ss@h/s", SECRET_MASK),
            ("admin:secret@10.0.0.5", SECRET_MASK),
            ("not a url", SECRET_MASK),
            ("", SECRET_MASK),
        ] {
            assert_eq!(redact_url(raw), want, "{raw}");
        }
        let v = redact_json(&json!({
            "api_key": "k", "empty_token": "", "n": 1,
            "detector_url": "http://u:p@h/d",
            "list": [{ "type": "webhook", "url": "https://hooks/T/B/X" }],
        }));
        assert_eq!(
            v,
            json!({
                "api_key": SECRET_MASK, "empty_token": "", "n": 1,
                "detector_url": "http://********@h/d",
                "list": [{ "type": "webhook", "url": SECRET_MASK }],
            })
        );
    }

    /// Database with a secret in every redacted place (all contain `s3cr3t`).
    fn config_db() -> Connection {
        let conn = mem();
        db::insert_camera(&conn, "c1", "Gate", "rtsp://u:s3cr3t@10.0.0.5/s", true).unwrap();
        db::update_camera(
            &conn,
            "c1",
            &db::CameraPatch {
                onvif_password: Some("s3cr3t"),
                analytics_config: Some(json!({ "api_key": "s3cr3t" })),
                ..Default::default()
            },
        )
        .unwrap();
        conn.execute_batch(
            "UPDATE cameras SET event_token = 's3cr3t-ev';
             INSERT INTO io_channels (camera_id, name, url, token, created_at)
                VALUES ('c1', 'Door', 'http://relay/s3cr3t', 's3cr3t-io', 't');
             INSERT INTO privacy_masks (camera_id, x, y, w, h) VALUES ('c1', 0, 0.5, 0.1, 0.1);",
        )
        .unwrap();
        db::insert_webhook_preset(&conn, "chat", "https://hooks/s3cr3t", true, "generic").unwrap();
        let actions: Vec<db::RuleAction> = serde_json::from_value(json!([
            { "type": "webhook", "url": "https://hooks/s3cr3t" }
        ]))
        .unwrap();
        let triggers: Vec<db::RuleTrigger> =
            serde_json::from_value(json!([{ "kind": "motion", "camera_id": "c1" }])).unwrap();
        db::insert_rule(
            &conn,
            "r",
            true,
            0,
            &triggers,
            &actions,
            None,
            "s3cr3t-rule",
        )
        .unwrap();
        db::set_email_settings(
            &conn,
            &db::EmailSettings {
                password: "s3cr3t".into(),
                ..Default::default()
            },
        )
        .unwrap();
        db::insert_user(&conn, "anna", "s3cr3t-hash", "admin", true).unwrap();
        conn
    }

    fn full_dump(conn: &Connection) -> String {
        let mut out = String::new();
        for (table, pk) in CONFIG_TABLES {
            let rows =
                dump_rows(conn, &format!("SELECT * FROM {table} ORDER BY {pk}"), &[]).unwrap();
            out.push_str(&json!(rows).to_string());
        }
        out + &json!(dump_rows(conn, "SELECT * FROM settings ORDER BY key", &[]).unwrap())
            .to_string()
    }

    #[test]
    fn config_export_has_no_secrets_and_restores_in_place() {
        let conn = config_db();
        let bundle = export_config(&conn).unwrap();
        let text = bundle.to_string();
        assert!(!text.contains("s3cr3t"), "{text}");
        assert!(text.contains("10.0.0.5") && !text.contains("anna"));

        let before = full_dump(&conn);
        let out = restore_config(&conn, &bundle, false).unwrap();
        assert_eq!(out["missing_secrets"], json!([]));
        assert_eq!(
            out["plan"]["cameras"],
            json!({ "add": 0, "update": 0, "unchanged": 1 })
        );
        assert_eq!(full_dump(&conn), before);

        // An edited field is restored and the secrets next to it are kept.
        let mut edited = bundle.clone();
        edited["tables"]["cameras"][0]["name"] = json!("Front gate");
        let dry = restore_config(&conn, &edited, true).unwrap();
        assert_eq!(dry["plan"]["cameras"]["update"], 1);
        assert_eq!(full_dump(&conn), before);
        restore_config(&conn, &edited, false).unwrap();
        let cam = db::get_camera(&conn, "c1").unwrap().unwrap();
        assert_eq!(cam.name, "Front gate");
        assert_eq!(cam.rtsp_url, "rtsp://u:s3cr3t@10.0.0.5/s");
        assert!(cam.recording);

        // A changed host never receives the stored login.
        edited["tables"]["cameras"][0]["rtsp_url"] = json!("rtsp://********@evil/s");
        let out = restore_config(&conn, &edited, false).unwrap();
        assert_eq!(out["missing_secrets"], json!(["cameras/c1.rtsp_url"]));
        let cam = db::get_camera(&conn, "c1").unwrap().unwrap();
        assert_eq!(cam.rtsp_url, "rtsp://evil/s");
        assert!(!cam.recording);
    }

    #[test]
    fn config_restore_into_an_empty_database() {
        let bundle = export_config(&config_db()).unwrap();
        let conn = mem();
        let out = restore_config(&conn, &bundle, false).unwrap();
        assert_eq!(out["plan"]["cameras"]["add"], 1);
        let missing = out["missing_secrets"].to_string();
        for part in [
            "cameras/c1.rtsp_url",
            "cameras/c1.onvif_password",
            "action_rules/1.actions_json",
            "notification_webhooks/1.url",
            "settings/email_settings",
        ] {
            assert!(missing.contains(part), "{part} not in {missing}");
        }
        let cam = db::get_camera(&conn, "c1").unwrap().unwrap();
        assert_eq!(cam.rtsp_url, "rtsp://10.0.0.5/s");
        assert!(!cam.recording && cam.event_token.len() == 32);
        assert!(!db::get_rule(&conn, 1).unwrap().unwrap().enabled);
        assert!(!full_dump(&conn).contains(SECRET_MASK));
    }

    #[test]
    fn config_restore_rejects_bad_bundles_without_changes() {
        let conn = config_db();
        let good = export_config(&conn).unwrap();
        let before = full_dump(&conn);
        let edit = |f: &dyn Fn(&mut Value)| {
            let mut b = good.clone();
            f(&mut b);
            // An early valid change shows whether anything was written.
            b["tables"]["camera_groups"] =
                json!([{ "id": "g", "name": "G", "description": "", "created_at": "t" }]);
            b
        };
        type Edit<'a> = (&'a str, &'a dyn Fn(&mut Value));
        let cases: [Edit; 14] = [
            ("format", &|b| b["format"] = json!("x")),
            ("version", &|b| b["format_version"] = json!(2)),
            ("table", &|b| b["tables"]["users"] = json!([])),
            ("rows", &|b| b["tables"]["modes"] = json!({})),
            ("column", &|b| {
                b["tables"]["cameras"][0]["x = 1 --"] = json!(1)
            }),
            ("type", &|b| {
                b["tables"]["cameras"][0]["recording"] = json!("yes")
            }),
            ("traversal", &|b| {
                b["tables"]["cameras"][0]["id"] = json!("../../etc")
            }),
            ("url", &|b| {
                b["tables"]["cameras"][0]["rtsp_url"] = json!("file:///etc/passwd")
            }),
            ("camera", &|b| {
                b["tables"]["privacy_masks"][0]["camera_id"] = json!("nope")
            }),
            ("duplicate", &|b| {
                let row = b["tables"]["cameras"][0].clone();
                b["tables"]["cameras"].as_array_mut().unwrap().push(row);
            }),
            ("setting", &|b| {
                b["settings"]["access_rules"] = json!({ "allow": [] })
            }),
            (
                "map url",
                &|b| {
                    b["tables"]["map_floors"] =
                        json!([{ "id": 1, "site_id": 1, "name": "f", "image_url": "javascript:x" }])
                },
            ),
            // Fails inside the transaction.
            ("rule", &|b| {
                b["tables"]["action_rules"][0]["actions_json"] = json!("[]")
            }),
            ("missing column", &|b| {
                b["tables"]["modes"] = json!([{ "id": 9 }])
            }),
        ];
        for (name, f) in cases {
            assert!(
                matches!(
                    restore_config(&conn, &edit(f), false),
                    Err(ApiError::BadRequest(_))
                ),
                "{name}"
            );
            assert_eq!(full_dump(&conn), before, "{name}");
        }
    }

    #[test]
    fn bulk_patch_validation() {
        let parse = |v: Value| serde_json::from_value::<BulkPatch>(v).map_err(|e| e.to_string());
        let check = |v: Value| parse(v).and_then(|p| validate_bulk_patch(&p));
        let p = check(json!({ "transport": " UDP ", "schedule": "", "group_id": "" })).unwrap();
        assert_eq!(p.transport.as_deref(), Some("udp"));
        assert_eq!(p.schedule.as_deref(), Some(""));
        assert!(check(json!({ "retention_days": 0, "recording": null })).is_ok());
        assert!(check(json!({ "schedule": "2".repeat(336) })).is_ok());
        for bad in [
            json!({}),
            json!({ "recording": null }),
            json!({ "retention_days": -1 }),
            json!({ "retention_days": 3651 }),
            json!({ "motion_sensitivity": 0 }),
            json!({ "transport": "sctp" }),
            json!({ "schedule": "1" }),
            json!({ "rtsp_url": "rtsp://x" }),
            json!({ "name": "x" }),
        ] {
            assert!(check(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn source_results_and_reasons() {
        for (stderr, want) in [
            ("method DESCRIBE failed: 401 Unauthorized", "auth"),
            ("Server returned 404 Not Found", "not_found"),
            ("tcp://h:554: Connection refused", "refused"),
            ("Connection timed out", "timeout"),
            // ffmpeg prints the socket options as part of the address.
            (
                "Connection to tcp://h:554?timeout=0 failed: No route to host",
                "unreachable",
            ),
            ("rtsp://u:p@h:4010/404: Invalid data", "other"),
        ] {
            assert_eq!(link_reason(stderr), want);
        }
        let ok = source_result(
            r#"{"streams":[{"codec_type":"audio","codec_name":"aac"},
                {"codec_type":"video","codec_name":"hevc","width":1920,"height":1080,"avg_frame_rate":"25/1"}],
                "format":{"bit_rate":"4000000"}}"#,
            12,
        );
        assert_eq!(ok["ok"], true);
        assert_eq!((&ok["width"], &ok["fps"]), (&json!(1920), &json!(25.0)));
        assert_eq!(ok["bitrate_kbps"], 4000);
        assert_eq!(ok["has_audio"], true);
        assert_eq!(ok["warnings"].as_array().unwrap().len(), 1);
        for raw in ["", "{}", r#"{"streams":[{"codec_type":"audio"}]}"#] {
            assert_eq!(source_result(raw, 1)["reason"], "no_video");
        }
    }

    #[tokio::test]
    async fn blocked_targets() {
        for url in [
            "rtsp://169.254.169.254/x",
            "rtsp://2852039166/x",
            "rtsp://0xa9fea9fe/x",
            "rtsp://169%2E254.169.254/x",
            "rtsp://[::ffff:169.254.169.254]/x",
            "rtsp://[fe80::1]/x",
            "http://[fd00:ec2::254]/x",
            "http://100.100.100.200/x",
            "http://metadata.google.internal./x",
            "rtsp://0.0.0.0/x",
            "rtsp:///x",
        ] {
            assert!(check_target(url).await.is_err(), "{url}");
        }
        for url in [
            "rtsp://192.168.1.5/x",
            "http://127.0.0.1:81/",
            "rtsp://[fd00::5]/x",
        ] {
            assert!(check_target(url).await.is_ok(), "{url}");
        }
    }

    #[test]
    fn onvif_xml() {
        let utc = Utc.with_ymd_and_hms(2026, 12, 30, 9, 5, 7).unwrap();
        assert_eq!(
            set_clock_xml(Some(utc), "<CET>-1", true),
            "<tds:SetSystemDateAndTime><tds:DateTimeType>Manual</tds:DateTimeType><tds:DaylightSavings>true</tds:DaylightSavings><tds:TimeZone><tt:TZ>&lt;CET&gt;-1</tt:TZ></tds:TimeZone><tds:UTCDateTime><tt:Time><tt:Hour>9</tt:Hour><tt:Minute>5</tt:Minute><tt:Second>7</tt:Second></tt:Time><tt:Date><tt:Year>2026</tt:Year><tt:Month>12</tt:Month><tt:Day>30</tt:Day></tt:Date></tds:UTCDateTime></tds:SetSystemDateAndTime>"
        );
        assert_eq!(
            set_clock_xml(None, "", false),
            "<tds:SetSystemDateAndTime><tds:DateTimeType>NTP</tds:DateTimeType><tds:DaylightSavings>false</tds:DaylightSavings></tds:SetSystemDateAndTime>"
        );
        assert_eq!(
            set_ntp_xml("192.168.1.1").unwrap(),
            "<tds:SetNTP><tds:FromDHCP>false</tds:FromDHCP><tds:NTPManual><tt:Type>IPv4</tt:Type><tt:IPv4Address>192.168.1.1</tt:IPv4Address></tds:NTPManual></tds:SetNTP>"
        );
        assert!(set_ntp_xml("fd00::1").unwrap().contains("<tt:IPv6Address>"));
        assert!(
            set_ntp_xml("pool.ntp.org")
                .unwrap()
                .contains("<tt:Type>DNS</tt:Type><tt:DNSname>pool.ntp.org</tt:DNSname>")
        );
        for bad in ["", "a b", "x</tt:DNSname>", "-a.b", "a..b", "http://x"] {
            assert!(set_ntp_xml(bad).is_err(), "{bad}");
        }
        assert!(valid_timezone("CET-1CEST,M3.5.0,M10.5.0/3"));
        assert!(!valid_timezone("") && !valid_timezone("a b") && !valid_timezone("a&b"));

        let clock = parse_device_clock(
            "<r><tt:DateTimeType>Manual</tt:DateTimeType><tt:DaylightSavings>true</tt:DaylightSavings><tt:TimeZone><tt:TZ>CET-1</tt:TZ></tt:TimeZone><tt:UTCDateTime><tt:Time><tt:Hour>9</tt:Hour><tt:Minute>5</tt:Minute><tt:Second>7</tt:Second></tt:Time><tt:Date><tt:Year>2026</tt:Year><tt:Month>12</tt:Month><tt:Day>30</tt:Day></tt:Date></tt:UTCDateTime><tt:LocalDateTime><tt:Time><tt:Hour>10</tt:Hour></tt:Time></tt:LocalDateTime></r>",
        );
        assert_eq!(clock.device_utc, Some(utc));
        assert_eq!(clock.timezone, "CET-1");
        assert!(clock.daylight_savings);
        assert_eq!(parse_device_clock("<r/>").device_utc, None);
        assert_eq!(
            parse_ntp(
                "<r><tt:FromDHCP>false</tt:FromDHCP><tt:NTPManual><tt:Type>IPv4</tt:Type><tt:IPv4Address>10.0.0.1</tt:IPv4Address></tt:NTPManual></r>"
            ),
            json!({ "from_dhcp": false, "servers": ["10.0.0.1"] })
        );
        assert_eq!(element("<a:X p='1'><b>t</b></a:X>", "X"), Some("<b>t</b>"));
        assert_eq!(element("<X/><Y>", "X"), None);
    }

    // ---- HTTP tests ----

    struct TestApp {
        app: Arc<AppState>,
        _rx: tokio::sync::mpsc::UnboundedReceiver<Trigger>,
        dir: std::path::PathBuf,
    }

    impl Drop for TestApp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl TestApp {
        fn new() -> TestApp {
            let dir = std::env::temp_dir().join(format!("rcam-sec-test-{}", uuid::Uuid::new_v4()));
            let cfg = toml::from_str(&format!(
                "admin_password = \"adminpass123\"\ndata_dir = \"{}\"\nffmpeg_path = \"/missing/ffmpeg\"",
                dir.to_string_lossy().replace('\\', "/")
            ))
            .unwrap();
            let (app, rx) = AppState::new(cfg).unwrap();
            init_schema(&app.db.lock().unwrap()).unwrap();
            TestApp { app, _rx: rx, dir }
        }

        fn user(&self, name: &str, role: Role, grants: &[(&str, u8)]) -> AuthUser {
            let conn = self.app.db.lock().unwrap();
            let id = db::insert_user(&conn, name, "h", role.as_str(), true).unwrap();
            let perms: Vec<db::Permission> = grants
                .iter()
                .map(|(c, p)| db::Permission {
                    camera_id: c.to_string(),
                    privilege: *p,
                })
                .collect();
            db::set_permissions(&conn, id, &perms).unwrap();
            AuthUser {
                id,
                username: name.into(),
                role,
            }
        }

        async fn raw(
            &self,
            user: &AuthUser,
            method: &str,
            uri: &str,
            bearer: &str,
            body: Value,
        ) -> (StatusCode, String) {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {bearer}"))
                .body(Body::from(body.to_string()))
                .unwrap();
            let res = router()
                .layer(Extension(user.clone()))
                .layer(Extension(ClientIp(Some(ip("10.0.0.9")))))
                .with_state(self.app.clone())
                .oneshot(req)
                .await
                .unwrap();
            let status = res.status();
            let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, String::from_utf8(bytes.to_vec()).unwrap())
        }

        async fn send(
            &self,
            user: &AuthUser,
            method: &str,
            uri: &str,
            body: Value,
        ) -> (StatusCode, Value) {
            let (s, text) = self.raw(user, method, uri, "session", body).await;
            (s, serde_json::from_str(&text).unwrap_or_default())
        }

        fn add_camera(&self, id: &str, name: &str) {
            let conn = self.app.db.lock().unwrap();
            db::insert_camera(&conn, id, name, "rtsp://x/1", true).unwrap();
        }
    }

    #[tokio::test]
    async fn api_key_endpoints() {
        let t = TestApp::new();
        let anna = t.user("anna", Role::Manager, &[]);
        let bob = t.user("bob", Role::Spectator, &[]);
        let root = t.user("root", Role::Admin, &[]);
        let body = json!({ "name": "link", "scopes": ["read"], "expires_in_days": 30 });
        let (s, v) = t.send(&anna, "POST", "/api/keys", body.clone()).await;
        assert_eq!(s, StatusCode::CREATED);
        let key = v["key"].as_str().unwrap().to_string();
        assert_eq!(key.len(), 69);
        {
            let conn = t.app.db.lock().unwrap();
            assert_eq!(lookup_api_key(&conn, &key).unwrap().1, anna.id);
        }
        let (_, list) = t.raw(&anna, "GET", "/api/keys", "s", json!({})).await;
        assert!(list.contains("link") && !list.contains(&key) && !list.contains(&hash_key(&key)));
        assert_eq!(
            t.send(&bob, "GET", "/api/keys", json!({})).await.1,
            json!([])
        );
        assert_eq!(
            t.send(&root, "GET", "/api/keys", json!({})).await.1[0]["username"],
            "anna"
        );
        let uri = format!("/api/keys/{}", v["id"]);
        // API keys cannot manage keys.
        for (m, u) in [
            ("GET", "/api/keys"),
            ("POST", "/api/keys"),
            ("DELETE", &uri),
        ] {
            assert_eq!(
                t.raw(&anna, m, u, &key, body.clone()).await.0,
                StatusCode::FORBIDDEN,
                "{m}"
            );
        }
        for bad in [
            json!({ "name": "", "scopes": ["read"] }),
            json!({ "name": "x", "scopes": [] }),
            json!({ "name": "x", "scopes": ["root"] }),
            json!({ "name": "x", "scopes": ["read"], "expires_in_days": 0 }),
        ] {
            assert_eq!(
                t.send(&anna, "POST", "/api/keys", bad).await.0,
                StatusCode::BAD_REQUEST
            );
        }
        assert_eq!(
            t.send(&bob, "DELETE", &uri, json!({})).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            t.send(&anna, "DELETE", &uri, json!({})).await.0,
            StatusCode::NO_CONTENT
        );
        assert!(lookup_api_key(&t.app.db.lock().unwrap(), &key).is_none());
    }

    #[tokio::test]
    async fn role_checks() {
        let t = TestApp::new();
        t.add_camera("c1", "Gate");
        let spectator = t.user("s", Role::Spectator, &[("c1", PRIV_LIVE)]);
        let manager = t.user("m", Role::Manager, &[("c1", PRIV_LIVE)]);
        let site_admin = t.user("a", Role::SiteAdmin, &[]);
        let patch = json!({ "camera_ids": ["c1"], "patch": { "recording": false } });
        let restore = json!({ "dry_run": true, "bundle": {} });
        let template = json!({ "name": "t", "patch": { "recording": true } });
        for (who, method, uri, body) in [
            (&site_admin, "GET", "/api/security/access", json!({})),
            (&site_admin, "PUT", "/api/security/access", json!({})),
            (&site_admin, "GET", "/api/security/lockouts", json!({})),
            (&site_admin, "DELETE", "/api/security/lockouts/1", json!({})),
            (&site_admin, "POST", "/api/users/1/totp/reset", json!({})),
            (&manager, "GET", "/api/logs/verify", json!({})),
            (&manager, "GET", "/api/system/config/export", json!({})),
            (&manager, "POST", "/api/system/config/restore", restore),
            (&spectator, "POST", "/api/cameras/bulk", patch.clone()),
            // PRIV_LIVE alone is not enough to edit or reboot.
            (&manager, "POST", "/api/cameras/bulk", patch),
            (
                &manager,
                "PUT",
                "/api/cameras/c1/device/clock",
                json!({ "mode": "server" }),
            ),
            (
                &manager,
                "POST",
                "/api/cameras/c1/device/reboot",
                json!({ "confirm": "Gate" }),
            ),
            (&spectator, "GET", "/api/camera-templates", json!({})),
            (&spectator, "POST", "/api/camera-templates", template),
            (&spectator, "DELETE", "/api/camera-templates/1", json!({})),
            (
                &spectator,
                "POST",
                "/api/cameras/test-source",
                json!({ "url": "rtsp://x/" }),
            ),
        ] {
            assert_eq!(
                t.send(who, method, uri, body).await.0,
                StatusCode::FORBIDDEN,
                "{method} {uri}"
            );
        }
        let nobody = t.user("n", Role::Manager, &[]);
        for uri in [
            "/api/cameras/uptime?camera_id=c1",
            "/api/cameras/c1/connection-history",
            "/api/cameras/c1/device",
        ] {
            assert_eq!(
                t.send(&nobody, "GET", uri, json!({})).await.0,
                StatusCode::FORBIDDEN,
                "{uri}"
            );
        }
        let (s, v) = t
            .send(&site_admin, "GET", "/api/logs/verify", json!({}))
            .await;
        assert_eq!((s, &v["valid"]), (StatusCode::OK, &json!(true)));
    }

    #[tokio::test]
    async fn access_rules_and_totp_reset() {
        let t = TestApp::new();
        let root = t.user("root", Role::Admin, &[]);
        let anna = t.user("anna", Role::Manager, &[]);
        let put = |v: Value| t.send(&root, "PUT", "/api/security/access", v);
        // The test client is 10.0.0.9.
        for own_lockout in [
            json!({ "block": ["10.0.0.0/24"] }),
            json!({ "allow": ["192.168.0.0/16"] }),
        ] {
            assert_eq!(put(own_lockout).await.0, StatusCode::BAD_REQUEST);
        }
        assert_eq!(put(json!({ "block": ["8.8.8.8"] })).await.0, StatusCode::OK);
        let (_, v) = t
            .send(&root, "GET", "/api/security/access", json!({}))
            .await;
        assert_eq!(v["block"], json!(["8.8.8.8/32"]));

        {
            let conn = t.app.db.lock().unwrap();
            db::set_user_totp(&conn, anna.id, "SECRET", true, "[\"x\"]").unwrap();
            db::set_user_last_totp_step(&conn, anna.id, 99).unwrap();
        }
        let session = t.app.tokens.issue(anna.id);
        let uri = format!("/api/users/{}/totp/reset", anna.id);
        assert_eq!(
            t.send(&root, "POST", &uri, json!({})).await.0,
            StatusCode::NO_CONTENT
        );
        let u = db::get_user(&t.app.db.lock().unwrap(), anna.id)
            .unwrap()
            .unwrap();
        assert!(!u.totp_enabled && u.totp_secret.is_empty());
        assert_eq!(
            (u.recovery_codes_json.as_str(), u.last_totp_step),
            ("[]", 0)
        );
        assert_eq!(t.app.tokens.user_for(&session), None);
        let own = format!("/api/users/{}/totp/reset", root.id);
        assert_eq!(
            t.send(&root, "POST", &own, json!({})).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            t.send(&root, "POST", "/api/users/9999/totp/reset", json!({}))
                .await
                .0,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn bulk_edit_is_checked_and_atomic() {
        let t = TestApp::new();
        for id in ["c1", "c2", "c3"] {
            t.add_camera(id, id);
        }
        {
            let conn = t.app.db.lock().unwrap();
            for (path, started, locked) in [
                ("old", "2020-01-01T00:00:00Z", 0),
                ("locked", "2020-01-01T00:00:00Z", 1),
                ("new", &db::now(), 0),
            ] {
                conn.execute(
                    "INSERT INTO recordings (camera_id, path, size, started_at, locked) VALUES ('c1', ?1, 10, ?2, ?3)",
                    params![path, started, locked],
                )
                .unwrap();
            }
        }
        let m = t.user(
            "m",
            Role::Manager,
            &[("c1", PRIV_ALL), ("c2", PRIV_ALL), ("c3", 7)],
        );
        let send = |ids: Value, dry: bool, patch: Value| {
            t.send(
                &m,
                "POST",
                "/api/cameras/bulk",
                json!({ "camera_ids": ids, "dry_run": dry, "patch": patch }),
            )
        };
        let retention = |id: &str| {
            let conn = t.app.db.lock().unwrap();
            db::get_camera(&conn, id).unwrap().unwrap().retention_days
        };
        let patch = json!({ "retention_days": 3, "recording": false });
        let (s, v) = send(json!(["c1", "c2", "c1"]), true, patch.clone()).await;
        assert_eq!((s, &v["updated"]), (StatusCode::OK, &json!(2)));
        assert_eq!(v["recordings_expiring"], json!({ "count": 1, "bytes": 10 }));
        assert_eq!(
            v["changes"][0]["fields"],
            json!({ "retention_days": [null, 3], "recording": [true, false] })
        );
        assert_eq!(retention("c1"), None);
        // One camera without full access or an unknown one stops everything.
        assert_eq!(
            send(json!(["c1", "c3"]), false, patch.clone()).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(json!(["c1", "zz"]), false, patch.clone()).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send(json!([]), false, patch.clone()).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            send(json!(["c1"]), false, json!({ "group_id": "nope" }))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(retention("c1"), None);
        assert_eq!(
            send(json!(["c1", "c2"]), false, patch.clone()).await.0,
            StatusCode::OK
        );
        assert_eq!((retention("c1"), retention("c2")), (Some(3), Some(3)));
        assert_eq!(send(json!(["c1"]), false, patch).await.1["updated"], 0);
        send(json!(["c1"]), false, json!({ "retention_days": 0 })).await;
        assert_eq!(retention("c1"), None);
    }

    #[tokio::test]
    async fn templates_and_uptime() {
        let t = TestApp::new();
        t.add_camera("c1", "=cmd()");
        t.add_camera("c2", "Hidden");
        let m = t.user("m", Role::Manager, &[("c1", PRIV_LIVE)]);
        let body = json!({ "name": "Outdoor", "patch": { "retention_days": 14 } });
        let (s, v) = t
            .send(&m, "POST", "/api/camera-templates", body.clone())
            .await;
        assert_eq!(s, StatusCode::CREATED);
        assert_eq!(
            t.send(&m, "POST", "/api/camera-templates", body).await.0,
            StatusCode::BAD_REQUEST
        );
        let (_, list) = t.send(&m, "GET", "/api/camera-templates", json!({})).await;
        assert_eq!(list[0]["patch"], json!({ "retention_days": 14 }));
        let uri = format!("/api/camera-templates/{}", v["id"]);
        assert_eq!(
            t.send(&m, "DELETE", &uri, json!({})).await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            t.send(&m, "DELETE", &uri, json!({})).await.0,
            StatusCode::NOT_FOUND
        );

        let now = Utc::now().timestamp();
        {
            let conn = t.app.db.lock().unwrap();
            open_link_span(&conn, "c1", "offline", "timeout", now - 400).unwrap();
            open_link_span(&conn, "c1", "online", "", now - 300).unwrap();
        }
        let uri = format!("/api/cameras/uptime?from={}&to={now}", now - 1000);
        let (_, v) = t.send(&m, "GET", &uri, json!({})).await;
        assert_eq!(v["cameras"].as_array().unwrap().len(), 1);
        let cam = &v["cameras"][0];
        assert_eq!(
            (&cam["state"], &cam["uptime_pct"]),
            (&json!("online"), &json!(75.0))
        );
        assert_eq!(cam["unmonitored_seconds"], 600);
        let (_, csv) = t
            .raw(&m, "GET", &format!("{uri}&format=csv"), "s", json!({}))
            .await;
        assert!(
            csv.contains("\"'=cmd()\"") && !csv.contains("Hidden"),
            "{csv}"
        );
        let (_, h) = t
            .send(
                &m,
                "GET",
                "/api/cameras/c1/connection-history?limit=1",
                json!({}),
            )
            .await;
        assert_eq!(h["spans"].as_array().unwrap().len(), 1);
        assert_eq!(h["spans"][0]["state"], "online");
    }

    #[tokio::test]
    async fn test_source_rejects_unsafe_input() {
        let t = TestApp::new();
        let m = t.user("m", Role::Manager, &[]);
        for url in [
            "file:///etc/passwd",
            "-i",
            "concat:/etc/passwd",
            "rtsp://u:s3cr3t@169.254.169.254/x",
            "rtsp://h/ x",
        ] {
            let (s, text) = t
                .raw(
                    &m,
                    "POST",
                    "/api/cameras/test-source",
                    "s",
                    json!({ "url": url }),
                )
                .await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{url}");
            assert!(!text.contains("s3cr3t"));
        }
        // Redirects could lead to a blocked address.
        let mock = axum::Router::new().route(
            "/",
            get(|| async { axum::response::Redirect::temporary("http://169.254.169.254/") }),
        );
        let addr = serve(mock).await;
        let (s, v) = t
            .send(
                &m,
                "POST",
                "/api/cameras/test-source",
                json!({ "url": format!("http://u:s3cr3t@{addr}/") }),
            )
            .await;
        assert_eq!((s, &v["reason"]), (StatusCode::OK, &json!("redirect")));
        let logs = db::list_system_logs(&t.app.db.lock().unwrap(), 10).unwrap();
        assert!(!format!("{logs:?}").contains("s3cr3t"));
    }

    async fn serve(router: axum::Router) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        addr
    }

    #[tokio::test]
    async fn device_maintenance_against_a_mock_camera() {
        // Clock one hour ahead; rejects logins that are not in device time.
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let log = seen.clone();
        let mock = axum::Router::new().route(
            "/onvif/device_service",
            post(move |body: String| {
                let log = log.clone();
                async move {
                    log.lock().unwrap().push(body.clone());
                    let device_now = Utc::now() + chrono::Duration::hours(1);
                    if body.contains("GetSystemDateAndTime") {
                        let xml = set_clock_xml(Some(device_now), "CET-1", true);
                        return (StatusCode::OK, xml);
                    }
                    let created = first_text(&body, "Created")
                        .and_then(|c| DateTime::parse_from_rfc3339(&c).ok());
                    if !created.is_some_and(|c| (c.to_utc() - device_now).num_seconds().abs() < 30)
                    {
                        return (
                            StatusCode::BAD_REQUEST,
                            "<Fault>ter:NotAuthorized</Fault>".into(),
                        );
                    }
                    if body.contains("GetNTP") {
                        return (StatusCode::OK, "<Fault>unsupported</Fault>".into());
                    }
                    (
                        StatusCode::OK,
                        "<r><Model>M1</Model><SerialNumber>SN9</SerialNumber></r>".into(),
                    )
                }
            }),
        );
        let addr = serve(mock).await;
        let t = TestApp::new();
        t.add_camera("c1", "Gate");
        t.add_camera("c2", "Offline");
        {
            let conn = t.app.db.lock().unwrap();
            for (id, port) in [("c1", addr.port()), ("c2", 1)] {
                db::update_camera(
                    &conn,
                    id,
                    &db::CameraPatch {
                        onvif_host: Some(Some("127.0.0.1")),
                        onvif_port: Some(Some(i64::from(port))),
                        onvif_username: Some(Some("nvr")),
                        onvif_password: Some("s3cr3t"),
                        ..Default::default()
                    },
                )
                .unwrap();
            }
        }
        let grants = [("c1", PRIV_ALL), ("c2", PRIV_ALL)];
        let m = t.user("m", Role::Manager, &grants);
        let viewer = t.user("v", Role::Spectator, &[("c1", PRIV_LIVE)]);
        let (s, v) = t.send(&m, "GET", "/api/cameras/c1/device", json!({})).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["info"]["serial"], "SN9");
        let skew = v["clock"]["skew_seconds"].as_i64().unwrap();
        assert!((3598..=3601).contains(&skew), "{skew}");
        assert_eq!(v["ntp"], Value::Null);
        let (_, v) = t
            .send(&viewer, "GET", "/api/cameras/c1/device", json!({}))
            .await;
        assert_eq!(
            (&v["info"]["model"], &v["info"]["serial"]),
            (&json!("M1"), &json!(SECRET_MASK))
        );

        let clock = "/api/cameras/c1/device/clock";
        for bad in [
            json!({ "mode": "x" }),
            json!({ "mode": "ntp" }),
            json!({ "mode": "ntp", "ntp_server": "a b" }),
            json!({ "mode": "server", "timezone": "<x> y" }),
        ] {
            assert_eq!(
                t.send(&m, "PUT", clock, bad).await.0,
                StatusCode::BAD_REQUEST
            );
        }
        let (s, v) = t.send(&m, "PUT", clock, json!({ "mode": "server" })).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(v["warning"].is_string());
        let last = seen.lock().unwrap().last().unwrap().clone();
        assert!(last.contains("<tt:TZ>CET-1</tt:TZ>") && last.contains("Savings>true"));

        let reboot = "/api/cameras/c1/device/reboot";
        for confirm in [json!({}), json!({ "confirm": "gate" })] {
            assert_eq!(
                t.send(&m, "POST", reboot, confirm).await.0,
                StatusCode::BAD_REQUEST
            );
        }
        let rebooted = || {
            seen.lock()
                .unwrap()
                .iter()
                .any(|b| b.contains("SystemReboot"))
        };
        assert!(!rebooted());
        let (s, v) = t
            .send(&m, "POST", reboot, json!({ "confirm": "Gate" }))
            .await;
        assert_eq!(
            (s, &v["acknowledged"]),
            (StatusCode::ACCEPTED, &json!(true))
        );
        assert!(rebooted());
        let (s, v) = t
            .send(
                &m,
                "POST",
                "/api/cameras/c2/device/reboot",
                json!({ "confirm": "Offline" }),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
        assert!(!v.to_string().contains("s3cr3t"));
    }
}
