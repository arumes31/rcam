use std::cmp::Ordering;
use std::path::Path as FsPath;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use chrono::{DateTime, Local, SecondsFormat, Timelike, Utc};
use hmac::{Hmac, KeyInit, Mac};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::api::{
    ApiError, AppState, bad, log_op, mask_secret, merge_secret, require_camera_access, require_cap,
    valid_http_url,
};
use crate::auth::{self, AuthUser};
use crate::db::{self, Camera, Recording, SystemLog};
use crate::schedule;

type R<T> = std::result::Result<T, ApiError>;

fn default_true() -> bool {
    true
}

// ============================================================================
// Server time (`/api/time`) — NTP is left to the host; devices can poll this.
// ============================================================================

async fn server_time() -> Json<Value> {
    let now = Utc::now();
    let local = Local::now();
    Json(json!({
        "now": now.to_rfc3339_opts(SecondsFormat::Secs, true),
        "local": local.to_rfc3339_opts(SecondsFormat::Secs, false),
        "unix": now.timestamp(),
        "timezone": local.format("%:z").to_string(),
        "offset_seconds": local.offset().local_minus_utc(),
        "ntp": "rcam does not serve NTP; sync hosts with chrony/systemd-timesyncd and devices via /api/time",
    }))
}

// ============================================================================
// Dual authorization (supervisor elevation)
// ============================================================================

async fn get_dual_auth_config(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<auth::DualAuthConfig>> {
    require_cap(&user, user.role.can_manage_system(), "dual authorization")?;
    let conn = app.db.lock().unwrap();
    Ok(Json(auth::get_dual_auth(&conn)))
}

async fn put_dual_auth_config(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(incoming): Json<auth::DualAuthConfig>,
) -> R<Json<auth::DualAuthConfig>> {
    require_cap(&user, user.role.can_manage_system(), "dual authorization")?;
    let cfg = auth::validate_dual_auth(&incoming).map_err(bad)?;
    let conn = app.db.lock().unwrap();
    auth::set_dual_auth(&conn, &cfg)?;
    log_op(
        &conn,
        &user.username,
        "dual_auth_config",
        Some(if cfg.enabled { "enabled" } else { "disabled" }),
    );
    Ok(Json(cfg))
}

#[derive(Debug, Clone, Serialize)]
struct DualAuthRequestRow {
    id: i64,
    requester_id: i64,
    requester_name: String,
    action: String,
    status: String,
    approver_id: Option<i64>,
    approver_name: Option<String>,
    created_at: String,
    expires_at: String,
}

fn row_to_dual_request(r: &rusqlite::Row) -> rusqlite::Result<DualAuthRequestRow> {
    Ok(DualAuthRequestRow {
        id: r.get(0)?,
        requester_id: r.get(1)?,
        requester_name: r.get(2)?,
        action: r.get(3)?,
        status: r.get(4)?,
        approver_id: r.get(5)?,
        approver_name: r.get(6)?,
        created_at: r.get(7)?,
        expires_at: r.get(8)?,
    })
}

#[derive(Deserialize)]
struct DualRequestsQuery {
    #[serde(default)]
    status: Option<String>,
    #[serde(default = "default_hundred")]
    limit: i64,
}

fn default_hundred() -> i64 {
    100
}

async fn list_dual_auth_requests(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<DualRequestsQuery>,
) -> R<Json<Vec<DualAuthRequestRow>>> {
    require_cap(&user, user.role.can_manage_system(), "dual authorization")?;
    let limit = q.limit.clamp(1, 500);
    let status = q.status.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let conn = app.db.lock().unwrap();
    // Opportunistically retire approvals whose TTL has lapsed.
    let _ = conn.execute(
        "UPDATE dual_auth_requests SET status = 'expired'
         WHERE status IN ('pending', 'approved') AND expires_at < ?1",
        params![db::now()],
    );
    let mut rows = Vec::new();
    if let Some(st) = status {
        let mut stmt = conn.prepare(
            "SELECT id, requester_id, requester_name, action, status, approver_id, approver_name, created_at, expires_at
             FROM dual_auth_requests WHERE status = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let mapped = stmt.query_map(params![st, limit], row_to_dual_request)?;
        for r in mapped {
            rows.push(r?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, requester_id, requester_name, action, status, approver_id, approver_name, created_at, expires_at
             FROM dual_auth_requests ORDER BY id DESC LIMIT ?1",
        )?;
        let mapped = stmt.query_map(params![limit], row_to_dual_request)?;
        for r in mapped {
            rows.push(r?);
        }
    }
    Ok(Json(rows))
}

#[derive(Deserialize)]
struct DecisionBody {
    #[serde(default)]
    note: Option<String>,
}

fn decide_dual_request(
    app: &AppState,
    user: &AuthUser,
    id: i64,
    approve: bool,
    note: Option<&str>,
) -> R<DualAuthRequestRow> {
    let conn = app.db.lock().unwrap();
    let row: Option<(i64, String, String, String)> = conn
        .query_row(
            "SELECT requester_id, action, status, expires_at FROM dual_auth_requests WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((requester_id, action, status, expires_at)) = row else {
        return Err(ApiError::NotFound(
            "dual authorization request not found".into(),
        ));
    };
    if requester_id == user.id {
        return Err(ApiError::Forbidden(
            "you cannot decide your own dual authorization request".into(),
        ));
    }
    if status != "pending" {
        return Err(bad(format!("request is already {status}")));
    }
    let fresh = DateTime::parse_from_rfc3339(&expires_at)
        .map(|t| t.with_timezone(&Utc) > Utc::now())
        .unwrap_or(false);
    if !fresh {
        conn.execute(
            "UPDATE dual_auth_requests SET status = 'expired' WHERE id = ?1",
            params![id],
        )?;
        return Err(bad("dual authorization request has expired"));
    }
    let new_status = if approve { "approved" } else { "rejected" };
    conn.execute(
        "UPDATE dual_auth_requests SET status = ?1, approver_id = ?2, approver_name = ?3 WHERE id = ?4",
        params![new_status, user.id, user.username, id],
    )?;
    let detail = match note.map(str::trim).filter(|s| !s.is_empty()) {
        Some(n) => format!("{action} ({id}): {n}"),
        None => format!("{action} ({id})"),
    };
    log_op(
        &conn,
        &user.username,
        if approve {
            "dual_auth_approve"
        } else {
            "dual_auth_reject"
        },
        Some(&detail),
    );
    let updated = conn.query_row(
        "SELECT id, requester_id, requester_name, action, status, approver_id, approver_name, created_at, expires_at
         FROM dual_auth_requests WHERE id = ?1",
        params![id],
        row_to_dual_request,
    )?;
    Ok(updated)
}

async fn approve_dual_request(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    body: Option<Json<DecisionBody>>,
) -> R<Json<DualAuthRequestRow>> {
    require_cap(&user, user.role.can_manage_system(), "dual authorization")?;
    let note = body.and_then(|Json(b)| b.note);
    Ok(Json(decide_dual_request(
        &app,
        &user,
        id,
        true,
        note.as_deref(),
    )?))
}

async fn reject_dual_request(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    body: Option<Json<DecisionBody>>,
) -> R<Json<DualAuthRequestRow>> {
    require_cap(&user, user.role.can_manage_system(), "dual authorization")?;
    let note = body.and_then(|Json(b)| b.note);
    Ok(Json(decide_dual_request(
        &app,
        &user,
        id,
        false,
        note.as_deref(),
    )?))
}

// ============================================================================
// Domain / LDAP settings
// ============================================================================

fn masked_ldap(cfg: &crate::ldap::LdapSettings) -> Value {
    json!({
        "enabled": cfg.enabled,
        "url": cfg.url,
        "base_dn": cfg.base_dn,
        "bind_dn": cfg.bind_dn,
        "bind_password": mask_secret(&cfg.bind_password),
        "user_filter": cfg.user_filter,
        "auto_provision": cfg.auto_provision,
        "default_role": cfg.default_role,
    })
}

async fn get_ldap_settings(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "LDAP settings")?;
    let conn = app.db.lock().unwrap();
    Ok(Json(masked_ldap(&crate::ldap::get_settings(&conn))))
}

async fn put_ldap_settings(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(mut incoming): Json<crate::ldap::LdapSettings>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "LDAP settings")?;
    let conn = app.db.lock().unwrap();
    let existing = crate::ldap::get_settings(&conn);
    incoming.bind_password = merge_secret(&incoming.bind_password, &existing.bind_password);
    let cfg = crate::ldap::validate_settings(&incoming).map_err(bad)?;
    crate::ldap::set_settings(&conn, &cfg)?;
    log_op(
        &conn,
        &user.username,
        "ldap_settings_update",
        Some(if cfg.enabled { "enabled" } else { "disabled" }),
    );
    Ok(Json(json!({ "ldap": masked_ldap(&cfg) })))
}

#[derive(Deserialize)]
struct LdapTestBody {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
}

async fn test_ldap_settings(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<LdapTestBody>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "LDAP settings")?;
    let username = req.username.trim();
    if username.is_empty() || req.password.is_empty() {
        return Err(bad(
            "username and password are required for an LDAP login test",
        ));
    }
    if !crate::ldap::valid_ldap_username(username) {
        return Err(bad("invalid directory username"));
    }
    let cfg = {
        let conn = app.db.lock().unwrap();
        crate::ldap::get_settings(&conn)
    };
    if !cfg.enabled {
        return Err(bad("LDAP is disabled in the saved settings"));
    }
    match crate::ldap::authenticate(&cfg, username, &req.password).await {
        Ok(crate::ldap::LdapOutcome::Authenticated(id)) => {
            let conn = app.db.lock().unwrap();
            log_op(
                &conn,
                &user.username,
                "ldap_test",
                Some(&format!("{username}: ok")),
            );
            Ok(Json(json!({
                "ok": true,
                "dn": id.dn,
                "mail": id.mail,
                "display_name": id.display_name,
            })))
        }
        Ok(crate::ldap::LdapOutcome::Invalid) => {
            let conn = app.db.lock().unwrap();
            log_op(
                &conn,
                &user.username,
                "ldap_test",
                Some(&format!("{username}: rejected")),
            );
            Err(ApiError::Unauthorized(
                "directory bind failed: invalid credentials or user not found".into(),
            ))
        }
        Err(e) => Err(ApiError::BadGateway(e.to_string())),
    }
}

// ============================================================================
// Operational modes + geofences
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mode {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub active: bool,
    /// 336-digit 0/1 weekly window for auto-activation; empty = manual only.
    pub schedule: String,
}

fn row_to_mode(r: &rusqlite::Row) -> rusqlite::Result<Mode> {
    Ok(Mode {
        id: r.get(0)?,
        name: r.get(1)?,
        description: r.get(2)?,
        active: r.get::<_, i64>(3)? != 0,
        schedule: r.get(4)?,
    })
}

fn list_modes(conn: &Connection) -> anyhow::Result<Vec<Mode>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, description, active, schedule FROM modes ORDER BY name COLLATE NOCASE, id",
    )?;
    let rows = stmt
        .query_map([], row_to_mode)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn get_mode(conn: &Connection, id: i64) -> anyhow::Result<Option<Mode>> {
    Ok(conn
        .query_row(
            "SELECT id, name, description, active, schedule FROM modes WHERE id = ?1",
            params![id],
            row_to_mode,
        )
        .optional()?)
}

fn get_mode_by_name(conn: &Connection, name: &str) -> anyhow::Result<Option<Mode>> {
    Ok(conn
        .query_row(
            "SELECT id, name, description, active, schedule FROM modes WHERE name = ?1",
            params![name],
            row_to_mode,
        )
        .optional()?)
}

fn get_active_mode(conn: &Connection) -> anyhow::Result<Option<Mode>> {
    Ok(conn
        .query_row(
            "SELECT id, name, description, active, schedule FROM modes WHERE active = 1 ORDER BY id LIMIT 1",
            [],
            row_to_mode,
        )
        .optional()?)
}

/// Make `id` the only active mode. Returns false when the mode does not exist.
fn activate_mode(conn: &Connection, id: i64) -> anyhow::Result<bool> {
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM modes WHERE id = ?1",
        params![id],
        |r| r.get(0),
    )?;
    if exists == 0 {
        return Ok(false);
    }
    conn.execute(
        "UPDATE modes SET active = CASE WHEN id = ?1 THEN 1 ELSE 0 END",
        params![id],
    )?;
    Ok(true)
}

/// Pure decision for scheduled modes: `Some(Some(id))` activates that mode,
/// `Some(None)` clears an expired scheduled mode, `None` leaves manual modes
/// and steady state untouched.
pub fn scheduled_mode_change(modes: &[Mode], local: &DateTime<Local>) -> Option<Option<i64>> {
    let scheduled: Vec<&Mode> = modes.iter().filter(|m| !m.schedule.is_empty()).collect();
    if scheduled.is_empty() {
        return None;
    }
    let active = modes.iter().find(|m| m.active);
    if let Some(a) = active
        && a.schedule.is_empty()
    {
        // A manually chosen mode is never overridden by a schedule.
        return None;
    }
    let candidate = scheduled
        .iter()
        .filter(|m| schedule::allowed_at(&m.schedule, local))
        .min_by_key(|m| m.id);
    match candidate {
        Some(m) => {
            if active.map(|a| a.id) == Some(m.id) {
                None
            } else {
                Some(Some(m.id))
            }
        }
        None => active.map(|_| None),
    }
}

fn apply_mode_change(conn: &Connection, change: Option<Option<i64>>) -> anyhow::Result<()> {
    let Some(target) = change else {
        return Ok(());
    };
    match target {
        Some(id) => {
            if activate_mode(conn, id)? {
                let name = get_mode(conn, id)?.map(|m| m.name).unwrap_or_default();
                log_op(conn, "system", "mode_auto_activate", Some(&name));
            }
        }
        None => {
            if let Some(active) = get_active_mode(conn)? {
                conn.execute("UPDATE modes SET active = 0 WHERE active = 1", [])?;
                log_op(conn, "system", "mode_auto_clear", Some(&active.name));
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct ModeBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    schedule: String,
}

fn validate_mode_body(
    conn: &Connection,
    body: &ModeBody,
    exclude_id: Option<i64>,
) -> R<(String, String, String)> {
    let name = body.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(bad("mode name must be 1..=100 characters"));
    }
    if body.description.chars().count() > 500 {
        return Err(bad("mode description is too long (max 500)"));
    }
    let sched = body.schedule.trim().to_string();
    if !sched.is_empty() {
        schedule::validate_schedule(&sched, 1).map_err(|e| bad(e.to_string()))?;
    }
    let existing = get_mode_by_name(conn, &name)?;
    if existing.is_some_and(|m| Some(m.id) != exclude_id) {
        return Err(bad("a mode with that name already exists"));
    }
    Ok((name, body.description.trim().to_string(), sched))
}

async fn list_modes_handler(
    State(app): State<Arc<AppState>>,
    Extension(_user): Extension<AuthUser>,
) -> R<Json<Vec<Mode>>> {
    let conn = app.db.lock().unwrap();
    Ok(Json(list_modes(&conn)?))
}

async fn active_mode_handler(
    State(app): State<Arc<AppState>>,
    Extension(_user): Extension<AuthUser>,
) -> R<Json<Value>> {
    let conn = app.db.lock().unwrap();
    Ok(Json(match get_active_mode(&conn)? {
        Some(m) => json!({ "mode": m }),
        None => json!({ "mode": null }),
    }))
}

async fn add_mode(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(body): Json<ModeBody>,
) -> R<(StatusCode, Json<Mode>)> {
    require_cap(&user, user.role.can_manage_system(), "modes")?;
    let conn = app.db.lock().unwrap();
    let (name, desc, sched) = validate_mode_body(&conn, &body, None)?;
    conn.execute(
        "INSERT INTO modes (name, description, active, schedule) VALUES (?1, ?2, 0, ?3)",
        params![name, desc, sched],
    )?;
    let id = conn.last_insert_rowid();
    log_op(&conn, &user.username, "mode_add", Some(&name));
    let mode = get_mode(&conn, id)?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("inserted mode vanished")))?;
    Ok((StatusCode::CREATED, Json(mode)))
}

async fn update_mode(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(body): Json<ModeBody>,
) -> R<Json<Mode>> {
    require_cap(&user, user.role.can_manage_system(), "modes")?;
    let conn = app.db.lock().unwrap();
    let old = get_mode(&conn, id)?.ok_or_else(|| ApiError::NotFound("mode not found".into()))?;
    let (name, desc, sched) = validate_mode_body(&conn, &body, Some(id))?;
    conn.execute(
        "UPDATE modes SET name = ?1, description = ?2, schedule = ?3 WHERE id = ?4",
        params![name, desc, sched, id],
    )?;
    if old.name != name {
        conn.execute(
            "UPDATE geofences SET mode_inside = ?1 WHERE mode_inside = ?2",
            params![name, old.name],
        )?;
        conn.execute(
            "UPDATE geofences SET mode_outside = ?1 WHERE mode_outside = ?2",
            params![name, old.name],
        )?;
    }
    log_op(&conn, &user.username, "mode_update", Some(&name));
    let mode = get_mode(&conn, id)?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("updated mode vanished")))?;
    Ok(Json(mode))
}

async fn delete_mode(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_system(), "modes")?;
    let conn = app.db.lock().unwrap();
    let Some(mode) = get_mode(&conn, id)? else {
        return Err(ApiError::NotFound("mode not found".into()));
    };
    conn.execute("DELETE FROM modes WHERE id = ?1", params![id])?;
    conn.execute(
        "UPDATE geofences SET mode_inside = NULL WHERE mode_inside = ?1",
        params![mode.name],
    )?;
    conn.execute(
        "UPDATE geofences SET mode_outside = NULL WHERE mode_outside = ?1",
        params![mode.name],
    )?;
    log_op(&conn, &user.username, "mode_delete", Some(&mode.name));
    Ok(StatusCode::NO_CONTENT)
}

async fn activate_mode_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<Json<Mode>> {
    require_cap(&user, user.role.can_manage_system(), "modes")?;
    let conn = app.db.lock().unwrap();
    if !activate_mode(&conn, id)? {
        return Err(ApiError::NotFound("mode not found".into()));
    }
    let mode = get_mode(&conn, id)?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("activated mode vanished")))?;
    log_op(&conn, &user.username, "mode_activate", Some(&mode.name));
    Ok(Json(mode))
}

// ---- geofences ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Geofence {
    pub id: i64,
    pub name: String,
    pub lat: f64,
    pub lon: f64,
    pub radius_m: f64,
    #[serde(default)]
    pub mode_inside: Option<String>,
    #[serde(default)]
    pub mode_outside: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct GeofenceBody {
    #[serde(default)]
    name: String,
    lat: f64,
    lon: f64,
    radius_m: f64,
    #[serde(default)]
    mode_inside: Option<String>,
    #[serde(default)]
    mode_outside: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn row_to_geofence(r: &rusqlite::Row) -> rusqlite::Result<Geofence> {
    Ok(Geofence {
        id: r.get(0)?,
        name: r.get(1)?,
        lat: r.get(2)?,
        lon: r.get(3)?,
        radius_m: r.get(4)?,
        mode_inside: r.get(5)?,
        mode_outside: r.get(6)?,
        enabled: r.get::<_, i64>(7)? != 0,
    })
}

fn list_geofences(conn: &Connection) -> anyhow::Result<Vec<Geofence>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, lat, lon, radius_m, mode_inside, mode_outside, enabled FROM geofences ORDER BY id",
    )?;
    let rows = stmt
        .query_map([], row_to_geofence)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn get_geofence(conn: &Connection, id: i64) -> anyhow::Result<Option<Geofence>> {
    Ok(conn
        .query_row(
            "SELECT id, name, lat, lon, radius_m, mode_inside, mode_outside, enabled FROM geofences WHERE id = ?1",
            params![id],
            row_to_geofence,
        )
        .optional()?)
}

pub fn haversine_m(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let r = 6_371_000.0_f64;
    let p1 = lat1.to_radians();
    let p2 = lat2.to_radians();
    let dp = (lat2 - lat1).to_radians();
    let dl = (lon2 - lon1).to_radians();
    let a = (dp / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dl / 2.0).sin().powi(2);
    2.0 * r * a.sqrt().min(1.0).asin()
}

#[derive(Debug, Clone, PartialEq)]
pub struct GeofenceHit {
    pub fence_id: i64,
    pub name: String,
    pub inside: bool,
    pub distance_m: f64,
    pub mode: Option<String>,
}

/// Nearest enabled fence decides inside/outside and the optional mode switch.
pub fn nearest_geofence(fences: &[Geofence], lat: f64, lon: f64) -> Option<GeofenceHit> {
    let mut best: Option<(f64, &Geofence)> = None;
    for f in fences.iter().filter(|f| f.enabled) {
        let d = haversine_m(lat, lon, f.lat, f.lon);
        if best.is_none_or(|(bd, _)| d < bd) {
            best = Some((d, f));
        }
    }
    best.map(|(d, f)| {
        let inside = d <= f.radius_m;
        GeofenceHit {
            fence_id: f.id,
            name: f.name.clone(),
            inside,
            distance_m: d,
            mode: if inside {
                f.mode_inside.clone()
            } else {
                f.mode_outside.clone()
            },
        }
    })
}

fn clean_mode_ref(conn: &Connection, raw: Option<&str>) -> R<Option<String>> {
    let Some(name) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if get_mode_by_name(conn, name)?.is_none() {
        return Err(bad(format!("unknown mode: {name}")));
    }
    Ok(Some(name.to_string()))
}

async fn list_geofences_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Vec<Geofence>>> {
    require_cap(&user, user.role.can_manage_system(), "geofences")?;
    let conn = app.db.lock().unwrap();
    Ok(Json(list_geofences(&conn)?))
}

async fn add_geofence(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(body): Json<GeofenceBody>,
) -> R<(StatusCode, Json<Geofence>)> {
    require_cap(&user, user.role.can_manage_system(), "geofences")?;
    let name = body.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(bad("geofence name must be 1..=100 characters"));
    }
    if !(-90.0..=90.0).contains(&body.lat) || !(-180.0..=180.0).contains(&body.lon) {
        return Err(bad("lat must be -90..=90 and lon -180..=180"));
    }
    if !(1.0..=100_000.0).contains(&body.radius_m) {
        return Err(bad("radius_m must be 1..=100000"));
    }
    let conn = app.db.lock().unwrap();
    let inside = clean_mode_ref(&conn, body.mode_inside.as_deref())?;
    let outside = clean_mode_ref(&conn, body.mode_outside.as_deref())?;
    conn.execute(
        "INSERT INTO geofences (name, lat, lon, radius_m, mode_inside, mode_outside, enabled)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            name,
            body.lat,
            body.lon,
            body.radius_m,
            inside,
            outside,
            body.enabled as i64
        ],
    )?;
    let id = conn.last_insert_rowid();
    log_op(&conn, &user.username, "geofence_add", Some(&name));
    let fence = get_geofence(&conn, id)?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("inserted geofence vanished")))?;
    Ok((StatusCode::CREATED, Json(fence)))
}

async fn update_geofence(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(body): Json<GeofenceBody>,
) -> R<Json<Geofence>> {
    require_cap(&user, user.role.can_manage_system(), "geofences")?;
    let name = body.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(bad("geofence name must be 1..=100 characters"));
    }
    if !(-90.0..=90.0).contains(&body.lat) || !(-180.0..=180.0).contains(&body.lon) {
        return Err(bad("lat must be -90..=90 and lon -180..=180"));
    }
    if !(1.0..=100_000.0).contains(&body.radius_m) {
        return Err(bad("radius_m must be 1..=100000"));
    }
    let conn = app.db.lock().unwrap();
    if get_geofence(&conn, id)?.is_none() {
        return Err(ApiError::NotFound("geofence not found".into()));
    }
    let inside = clean_mode_ref(&conn, body.mode_inside.as_deref())?;
    let outside = clean_mode_ref(&conn, body.mode_outside.as_deref())?;
    conn.execute(
        "UPDATE geofences SET name = ?1, lat = ?2, lon = ?3, radius_m = ?4, mode_inside = ?5, mode_outside = ?6, enabled = ?7 WHERE id = ?8",
        params![
            name,
            body.lat,
            body.lon,
            body.radius_m,
            inside,
            outside,
            body.enabled as i64,
            id
        ],
    )?;
    log_op(&conn, &user.username, "geofence_update", Some(&name));
    let fence = get_geofence(&conn, id)?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("updated geofence vanished")))?;
    Ok(Json(fence))
}

async fn delete_geofence(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_system(), "geofences")?;
    let conn = app.db.lock().unwrap();
    let Some(fence) = get_geofence(&conn, id)? else {
        return Err(ApiError::NotFound("geofence not found".into()));
    };
    conn.execute("DELETE FROM geofences WHERE id = ?1", params![id])?;
    log_op(&conn, &user.username, "geofence_delete", Some(&fence.name));
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct EvalBody {
    lat: f64,
    lon: f64,
}

async fn evaluate_geofence(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(body): Json<EvalBody>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "geofence evaluation")?;
    if !(-90.0..=90.0).contains(&body.lat) || !(-180.0..=180.0).contains(&body.lon) {
        return Err(bad("lat must be -90..=90 and lon -180..=180"));
    }
    let conn = app.db.lock().unwrap();
    let fences = list_geofences(&conn)?;
    let hit = nearest_geofence(&fences, body.lat, body.lon);
    let mut applied_mode: Option<String> = None;
    if let Some(h) = &hit
        && let Some(mode_name) = &h.mode
        && let Some(mode) = get_mode_by_name(&conn, mode_name)?
    {
        activate_mode(&conn, mode.id)?;
        applied_mode = Some(mode.name.clone());
        log_op(
            &conn,
            &user.username,
            "geofence_mode_switch",
            Some(&format!(
                "{} {} -> {}",
                h.name,
                if h.inside { "inside" } else { "outside" },
                mode.name
            )),
        );
    }
    let active = get_active_mode(&conn)?.map(|m| m.name);
    Ok(Json(json!({
        "inside": hit.as_ref().map(|h| h.inside).unwrap_or(false),
        "distance_m": hit.as_ref().map(|h| (h.distance_m * 10.0).round() / 10.0),
        "fence": hit.as_ref().map(|h| json!({ "id": h.fence_id, "name": h.name })),
        "applied_mode": applied_mode,
        "active_mode": active,
    })))
}

// ============================================================================
// Multi-site management: sites, heartbeat polling, failover order, migration
// ============================================================================

#[derive(Debug, Clone)]
struct Site {
    id: i64,
    name: String,
    api_url: String,
    token: String,
    priority: i64,
    enabled: bool,
    status: String,
    version: String,
    last_seen: Option<String>,
    created_at: String,
}

fn row_to_site(r: &rusqlite::Row) -> rusqlite::Result<Site> {
    Ok(Site {
        id: r.get(0)?,
        name: r.get(1)?,
        api_url: r.get(2)?,
        token: r.get(3)?,
        priority: r.get(4)?,
        enabled: r.get::<_, i64>(5)? != 0,
        status: r.get(6)?,
        version: r.get(7)?,
        last_seen: r.get(8)?,
        created_at: r.get(9)?,
    })
}

fn site_json(s: &Site) -> Value {
    json!({
        "id": s.id,
        "name": s.name,
        "api_url": s.api_url,
        "token": mask_secret(&s.token),
        "has_token": !s.token.is_empty(),
        "priority": s.priority,
        "enabled": s.enabled,
        "status": s.status,
        "version": s.version,
        "last_seen": s.last_seen,
        "created_at": s.created_at,
    })
}

fn list_sites_db(conn: &Connection) -> anyhow::Result<Vec<Site>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, api_url, token, priority, enabled, status, version, last_seen, created_at
         FROM sites ORDER BY priority ASC, id ASC",
    )?;
    let rows = stmt
        .query_map([], row_to_site)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn get_site_db(conn: &Connection, id: i64) -> anyhow::Result<Option<Site>> {
    Ok(conn
        .query_row(
            "SELECT id, name, api_url, token, priority, enabled, status, version, last_seen, created_at
             FROM sites WHERE id = ?1",
            params![id],
            row_to_site,
        )
        .optional()?)
}

#[derive(Deserialize)]
struct SiteBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    api_url: String,
    #[serde(default)]
    token: String,
    #[serde(default)]
    priority: i64,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn validate_site(body: &SiteBody, existing_token: &str) -> R<(String, String, String, i64)> {
    let name = body.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(bad("site name must be 1..=100 characters"));
    }
    let api_url = body.api_url.trim().trim_end_matches('/').to_string();
    if !valid_http_url(&api_url) {
        return Err(bad("api_url must be an http(s) URL"));
    }
    let token = merge_secret(body.token.trim(), existing_token);
    if token.chars().count() > 500 || token.chars().any(char::is_control) {
        return Err(bad(
            "token is too long (max 500) or contains control characters",
        ));
    }
    if !(0..=10_000).contains(&body.priority) {
        return Err(bad(
            "priority must be 0..=10000 (ascending, lower fails over first)",
        ));
    }
    Ok((name, api_url, token, body.priority))
}

async fn list_sites(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Vec<Value>>> {
    require_cap(&user, user.role.can_manage_system(), "sites")?;
    let conn = app.db.lock().unwrap();
    Ok(Json(list_sites_db(&conn)?.iter().map(site_json).collect()))
}

async fn add_site(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(body): Json<SiteBody>,
) -> R<(StatusCode, Json<Value>)> {
    require_cap(&user, user.role.can_manage_system(), "sites")?;
    let (name, api_url, token, priority) = validate_site(&body, "")?;
    let conn = app.db.lock().unwrap();
    conn.execute(
        "INSERT INTO sites (name, api_url, token, priority, enabled, status, version, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'unknown', '', ?6)",
        params![
            name,
            api_url,
            token,
            priority,
            body.enabled as i64,
            db::now()
        ],
    )?;
    let id = conn.last_insert_rowid();
    log_op(&conn, &user.username, "site_add", Some(&name));
    let site = get_site_db(&conn, id)?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("inserted site vanished")))?;
    Ok((StatusCode::CREATED, Json(site_json(&site))))
}

async fn update_site(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(body): Json<SiteBody>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "sites")?;
    let conn = app.db.lock().unwrap();
    let old = get_site_db(&conn, id)?.ok_or_else(|| ApiError::NotFound("site not found".into()))?;
    let (name, api_url, token, priority) = validate_site(&body, &old.token)?;
    conn.execute(
        "UPDATE sites SET name = ?1, api_url = ?2, token = ?3, priority = ?4, enabled = ?5 WHERE id = ?6",
        params![name, api_url, token, priority, body.enabled as i64, id],
    )?;
    log_op(&conn, &user.username, "site_update", Some(&name));
    let site = get_site_db(&conn, id)?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("updated site vanished")))?;
    Ok(Json(site_json(&site)))
}

async fn delete_site(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_system(), "sites")?;
    let conn = app.db.lock().unwrap();
    let Some(site) = get_site_db(&conn, id)? else {
        return Err(ApiError::NotFound("site not found".into()));
    };
    conn.execute("DELETE FROM sites WHERE id = ?1", params![id])?;
    log_op(&conn, &user.username, "site_delete", Some(&site.name));
    Ok(StatusCode::NO_CONTENT)
}

struct SiteProbe {
    ok: bool,
    version: String,
    latency_ms: u64,
    error: Option<String>,
    remote: Value,
}

async fn probe_site(http: &reqwest::Client, site: &Site) -> SiteProbe {
    let url = format!("{}/api/status", site.api_url.trim_end_matches('/'));
    let mut req = http.get(&url).timeout(Duration::from_secs(5));
    if !site.token.is_empty() {
        req = req.bearer_auth(&site.token);
    }
    let started = Instant::now();
    match req.send().await {
        Ok(resp) => {
            let latency_ms = started.elapsed().as_millis() as u64;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                return SiteProbe {
                    ok: false,
                    version: String::new(),
                    latency_ms,
                    error: Some(format!("remote returned HTTP {status}")),
                    remote: Value::Null,
                };
            }
            let remote: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            let version = remote
                .get("version")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            SiteProbe {
                ok: true,
                version,
                latency_ms,
                error: None,
                remote,
            }
        }
        Err(e) => SiteProbe {
            ok: false,
            version: String::new(),
            latency_ms: started.elapsed().as_millis() as u64,
            error: Some(format!("{e}").chars().take(300).collect()),
            remote: Value::Null,
        },
    }
}

fn record_site_probe(conn: &Connection, site: &Site, probe: &SiteProbe) -> anyhow::Result<()> {
    let status = if probe.ok { "online" } else { "offline" };
    if site.status != status && site.status != "unknown" {
        log_op(
            conn,
            "system",
            "site_status",
            Some(&format!("{}: {} -> {}", site.name, site.status, status)),
        );
    }
    let version = if probe.ok && !probe.version.is_empty() {
        probe.version.as_str()
    } else {
        site.version.as_str()
    };
    let last_seen = if probe.ok {
        Some(db::now())
    } else {
        site.last_seen.clone()
    };
    conn.execute(
        "UPDATE sites SET status = ?1, version = ?2, last_seen = ?3 WHERE id = ?4",
        params![status, version, last_seen, site.id],
    )?;
    Ok(())
}

fn probe_json(site: &Site, probe: &SiteProbe) -> Value {
    let mut v = json!({
        "site_id": site.id,
        "name": site.name,
        "ok": probe.ok,
        "status": if probe.ok { "online" } else { "offline" },
        "version": probe.version,
        "latency_ms": probe.latency_ms,
        "error": probe.error,
    });
    if probe.ok {
        v["remote"] = probe.remote.clone();
    }
    v
}

async fn ping_site_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "sites")?;
    let site = {
        let conn = app.db.lock().unwrap();
        get_site_db(&conn, id)?.ok_or_else(|| ApiError::NotFound("site not found".into()))?
    };
    let probe = probe_site(&app.http, &site).await;
    {
        let conn = app.db.lock().unwrap();
        record_site_probe(&conn, &site, &probe)?;
    }
    Ok(Json(probe_json(&site, &probe)))
}

async fn failover_sites(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "sites")?;
    let conn = app.db.lock().unwrap();
    let sites: Vec<Value> = list_sites_db(&conn)?
        .iter()
        .filter(|s| s.enabled)
        .map(site_json)
        .collect();
    Ok(Json(json!({
        "local_version": env!("CARGO_PKG_VERSION"),
        "sites": sites,
    })))
}

/// Numeric dotted version comparison (`1.2.10` > `1.2.9`); non-numeric parts count as 0.
pub fn version_cmp(a: &str, b: &str) -> Ordering {
    let parse = |s: &str| -> Vec<u64> {
        s.trim()
            .trim_start_matches(['v', 'V'])
            .split(['.', '-', '+'])
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect()
    };
    let (pa, pb) = (parse(a), parse(b));
    for i in 0..pa.len().max(pb.len()) {
        let x = pa.get(i).copied().unwrap_or(0);
        let y = pb.get(i).copied().unwrap_or(0);
        match x.cmp(&y) {
            Ordering::Equal => continue,
            other => return other,
        }
    }
    Ordering::Equal
}

async fn check_sites_versions(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "sites")?;
    let sites: Vec<Site> = {
        let conn = app.db.lock().unwrap();
        list_sites_db(&conn)?
            .into_iter()
            .filter(|s| s.enabled)
            .collect()
    };
    let local = env!("CARGO_PKG_VERSION");
    let probes = futures::future::join_all(
        sites
            .iter()
            .map(|s| async { (s.clone(), probe_site(&app.http, s).await) }),
    )
    .await;
    let conn = app.db.lock().unwrap();
    let mut out = Vec::with_capacity(probes.len());
    for (site, probe) in &probes {
        record_site_probe(&conn, site, probe)?;
        let update_available = probe.ok
            && !probe.version.is_empty()
            && version_cmp(&probe.version, local) == Ordering::Less;
        out.push(json!({
            "id": site.id,
            "name": site.name,
            "ok": probe.ok,
            "status": if probe.ok { "online" } else { "offline" },
            "version": probe.version,
            "update_available": update_available,
            "error": probe.error,
        }));
    }
    log_op(
        &conn,
        &user.username,
        "sites_version_check",
        Some(&format!("{} site(s)", sites.len())),
    );
    Ok(Json(json!({ "local_version": local, "sites": out })))
}

// ---- camera migration between servers ----

#[derive(Deserialize)]
struct MigrateBody {
    site_id: i64,
}

fn camera_migration_payload(cam: &Camera) -> Value {
    // The group lives on the source server; omit it so migration succeeds
    // even when the target server has no matching group.
    json!({
        "name": cam.name,
        "rtsp_url": cam.rtsp_url,
        "recording": cam.recording,
        "retention_days": cam.retention_days,
        "schedule": cam.schedule,
        "motion_enabled": cam.motion_enabled,
        "motion_sensitivity": cam.motion_sensitivity,
        "substream_url": cam.substream_url,
        "transport": cam.transport,
        "vendor": cam.vendor,
        "quota_gb": cam.quota_gb,
        "dual_recording": cam.dual_recording,
        "sub_retention_days": cam.sub_retention_days,
        "clip_minutes": cam.clip_minutes,
        "time_lapse_seconds": cam.time_lapse_seconds,
        "edge_source": cam.edge_source,
        "osd_show_name": cam.osd_show_name,
        "osd_show_time": cam.osd_show_time,
        "osd_show_position": cam.osd_show_position,
        "osd_position": cam.osd_position,
        "onvif_host": cam.onvif_host,
        "onvif_port": cam.onvif_port,
        "onvif_username": cam.onvif_username,
        "onvif_password": cam.onvif_password,
        "onvif_profile_token": cam.onvif_profile_token,
        "onvif_events": cam.onvif_events,
        "ptz_auto_track": cam.ptz_auto_track,
        "analytics_enabled": cam.analytics_enabled,
        "analytics_config": cam.analytics_config,
        "fisheye_mode": cam.fisheye_mode,
    })
}

async fn migrate_camera(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(body): Json<MigrateBody>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let (cam, site) = {
        let conn = app.db.lock().unwrap();
        require_camera_access(&conn, &user, &id)?;
        let rec_ids: Vec<i64> = conn
            .prepare("SELECT id FROM recordings WHERE camera_id = ?1")?
            .query_map(params![&id], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for rid in rec_ids {
            if !crate::forensics::is_recording_held(&conn, rid)?.is_empty() {
                return Err(bad("camera has recordings held by a case"));
            }
        }
        let cam = db::get_camera(&conn, &id)?
            .ok_or_else(|| ApiError::NotFound("camera not found".into()))?;
        let site = get_site_db(&conn, body.site_id)?
            .ok_or_else(|| ApiError::NotFound("site not found".into()))?;
        (cam, site)
    };
    if !site.enabled {
        return Err(bad("target site is disabled"));
    }
    let url = format!("{}/api/cameras", site.api_url.trim_end_matches('/'));
    let mut req = app
        .http
        .post(&url)
        .timeout(Duration::from_secs(20))
        .json(&camera_migration_payload(&cam));
    if !site.token.is_empty() {
        req = req.bearer_auth(&site.token);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| ApiError::BadGateway(format!("migration request failed: {e}")))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let detail = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(String::from))
            .unwrap_or_else(|| text.chars().take(300).collect());
        return Err(ApiError::BadGateway(format!(
            "target site rejected the camera (HTTP {status}): {detail}"
        )));
    }
    let remote: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    {
        let conn = app.db.lock().unwrap();
        db::delete_camera(&conn, &id)?;
        // shortcut: migrated recordings stay on disk locally (rows removed,
        // same as camera delete); clean the camera folder manually.
        conn.execute("DELETE FROM recordings WHERE camera_id = ?1", params![id])?;
        log_op(
            &conn,
            &user.username,
            "camera_migrate",
            Some(&format!("{id} -> site {} ({})", site.id, site.name)),
        );
    }
    app.recorder.stop(&id);
    crate::live_ops::hub().drop_camera(&id);
    Ok(Json(json!({
        "migrated": true,
        "site_id": site.id,
        "site_name": site.name,
        "remote": remote,
    })))
}

// ============================================================================
// Remote backup targets (WebDAV, S3, Azure Blob, rsync)
// ============================================================================

pub const BACKUP_KINDS: [&str; 4] = ["webdav", "s3", "azure", "rsync"];

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BackupConfig {
    /// WebDAV base URL.
    pub url: String,
    pub username: String,
    pub password: String,
    /// S3-compatible endpoint, region, bucket and credentials.
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    /// Azure Blob endpoint, container and SAS token.
    pub account_url: String,
    pub container: String,
    pub sas_token: String,
    /// rsync destination (`[user@]host:/path` or an absolute local path).
    pub destination: String,
    /// Optional key/path prefix for all uploads.
    pub prefix: String,
}

fn mask_backup_config(c: &BackupConfig) -> BackupConfig {
    let mut m = c.clone();
    m.password = mask_secret(&c.password);
    m.secret_key = mask_secret(&c.secret_key);
    m.sas_token = mask_secret(&c.sas_token);
    m
}

fn merge_backup_config(mut incoming: BackupConfig, existing: &BackupConfig) -> BackupConfig {
    incoming.password = merge_secret(&incoming.password, &existing.password);
    incoming.secret_key = merge_secret(&incoming.secret_key, &existing.secret_key);
    incoming.sas_token = merge_secret(&incoming.sas_token, &existing.sas_token);
    incoming
}

fn valid_prefix(prefix: &str) -> bool {
    prefix.is_empty()
        || prefix.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        })
}

fn no_control(s: &str) -> bool {
    !s.chars().any(char::is_control)
}

fn simple_token_ok(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

pub fn validate_backup_config(
    kind: &str,
    cfg: &BackupConfig,
) -> std::result::Result<BackupConfig, String> {
    let kind = kind.trim().to_ascii_lowercase();
    if !BACKUP_KINDS.contains(&kind.as_str()) {
        return Err(format!("kind must be one of: {}", BACKUP_KINDS.join(", ")));
    }
    let mut c = cfg.clone();
    c.url = c.url.trim().trim_end_matches('/').to_string();
    c.username = c.username.trim().to_string();
    c.endpoint = c.endpoint.trim().trim_end_matches('/').to_string();
    c.region = c.region.trim().to_string();
    c.bucket = c.bucket.trim().to_string();
    c.access_key = c.access_key.trim().to_string();
    c.account_url = c.account_url.trim().trim_end_matches('/').to_string();
    c.container = c.container.trim().to_string();
    c.sas_token = c.sas_token.trim().trim_start_matches('?').to_string();
    c.destination = c.destination.trim().to_string();
    c.prefix = c.prefix.trim().trim_matches('/').to_string();
    if c.prefix.len() > 200 || !valid_prefix(&c.prefix) {
        return Err(
            "prefix must be relative path segments using letters, digits, '-', '_' or '.'".into(),
        );
    }
    if c.username.len() > 200 || c.password.len() > 500 {
        return Err("credential is too long".into());
    }
    for (label, val, max) in [
        ("password", &c.password, 500),
        ("secret_key", &c.secret_key, 500),
        ("sas_token", &c.sas_token, 2000),
    ] {
        if val.len() > max || !no_control(val) {
            return Err(format!(
                "{label} is too long or contains control characters"
            ));
        }
    }
    match kind.as_str() {
        "webdav" => {
            if !valid_http_url(&c.url) {
                return Err("webdav url must be an http(s) URL (max 500 chars)".into());
            }
        }
        "s3" => {
            if c.endpoint.is_empty() {
                if c.region.is_empty() {
                    return Err("s3 region or endpoint is required".into());
                }
                c.endpoint = format!("https://s3.{}.amazonaws.com", c.region);
            }
            if !valid_http_url(&c.endpoint) {
                return Err("s3 endpoint must be an http(s) URL (max 500 chars)".into());
            }
            if c.region.is_empty()
                || c.region.len() > 64
                || !c
                    .region
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
            {
                return Err("s3 region is required (letters, digits, '-')".into());
            }
            if !simple_token_ok(&c.bucket, 63) {
                return Err(
                    "s3 bucket must be 1..=63 chars of letters, digits, '.', '-' or '_'".into(),
                );
            }
            if !simple_token_ok(&c.access_key, 200) {
                return Err("s3 access_key is required".into());
            }
            if c.secret_key.is_empty() {
                return Err("s3 secret_key is required".into());
            }
        }
        "azure" => {
            if !valid_http_url(&c.account_url) {
                return Err("azure account_url must be an http(s) URL (max 500 chars)".into());
            }
            if c.container.is_empty()
                || c.container.len() > 63
                || !c
                    .container
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
            {
                return Err(
                    "azure container must be 1..=63 lowercase letters, digits or '-'".into(),
                );
            }
            if c.sas_token.is_empty() {
                return Err("azure sas_token is required".into());
            }
        }
        "rsync" => {
            if c.destination.is_empty()
                || c.destination.len() > 500
                || !no_control(&c.destination)
                || c.destination.starts_with('-')
            {
                return Err(
                    "rsync destination is required (max 500 chars, must not start with '-')".into(),
                );
            }
        }
        _ => unreachable!(),
    }
    Ok(c)
}

pub fn canonical_schedule_minutes(raw: &str) -> std::result::Result<String, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok("0".into());
    }
    let n: i64 = t
        .parse()
        .map_err(|_| "schedule must be interval minutes 0..=10080 (0 = manual only)".to_string())?;
    if !(0..=10080).contains(&n) {
        return Err("schedule must be interval minutes 0..=10080 (0 = manual only)".into());
    }
    Ok(n.to_string())
}

/// True when an interval-scheduled job is due (0 minutes = manual only).
pub fn interval_due(last_run_at: Option<&str>, minutes: i64, now: DateTime<Utc>) -> bool {
    if minutes <= 0 {
        return false;
    }
    match last_run_at.and_then(|s| DateTime::parse_from_rfc3339(s).ok()) {
        Some(t) => {
            now.signed_duration_since(t.with_timezone(&Utc)) >= chrono::Duration::minutes(minutes)
        }
        None => true,
    }
}

fn encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn encode_key(key: &str) -> String {
    key.split('/')
        .map(encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|e| e.to_string())?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// AWS Signature V4 canonical request (method, URI, canonical headers, signed
/// headers and payload hash).
pub fn aws_canonical_request(
    method: &str,
    uri: &str,
    canonical_headers: &str,
    signed_headers: &str,
    payload_hash: &str,
) -> String {
    format!("{method}\n{uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}")
}

/// AWS Signature V4 signing key derivation + signature (service `s3`).
pub fn sigv4_signature(
    secret: &str,
    region: &str,
    datestamp: &str,
    string_to_sign: &[u8],
) -> std::result::Result<String, String> {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), datestamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, b"s3")?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let sig = hmac_sha256(&k_signing, string_to_sign)?;
    Ok(hex::encode(sig))
}

struct Uploader {
    kind: String,
    cfg: BackupConfig,
    http: reqwest::Client,
}

impl Uploader {
    fn new(kind: &str, cfg: BackupConfig, http: reqwest::Client) -> Self {
        Uploader {
            kind: kind.to_string(),
            cfg,
            http,
        }
    }

    fn key(&self, rel: &str) -> String {
        if self.cfg.prefix.is_empty() {
            rel.to_string()
        } else {
            format!("{}/{}", self.cfg.prefix, rel)
        }
    }

    async fn upload_path(&self, rel: &str, path: &FsPath) -> std::result::Result<(), String> {
        if self.kind == "rsync" {
            let dest = format!(
                "{}/{}",
                self.cfg.destination.trim_end_matches('/'),
                self.key(rel)
            );
            // rsync >= 3.2.3 (--mkpath) creates missing parent directories.
            let out = tokio::process::Command::new("rsync")
                .args(["-a", "--mkpath", "--timeout=30", "--"])
                .arg(path)
                .arg(&dest)
                .output()
                .await
                .map_err(|e| format!("rsync failed to start: {e}"))?;
            if out.status.success() {
                return Ok(());
            }
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "rsync exited {}: {}",
                out.status,
                err.chars().take(200).collect::<String>()
            ));
        }
        let bytes = tokio::fs::read(path)
            .await
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        self.upload_bytes(&self.key(rel), bytes).await
    }

    async fn upload_bytes(&self, key: &str, bytes: Vec<u8>) -> std::result::Result<(), String> {
        match self.kind.as_str() {
            "webdav" => self.upload_webdav(key, bytes).await,
            "s3" => self.upload_s3(key, bytes).await,
            "azure" => self.upload_azure(key, bytes).await,
            other => Err(format!("unsupported uploader kind: {other}")),
        }
    }

    fn webdav_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if self.cfg.username.is_empty() && self.cfg.password.is_empty() {
            req
        } else {
            req.basic_auth(&self.cfg.username, Some(&self.cfg.password))
        }
    }

    async fn upload_webdav(&self, key: &str, bytes: Vec<u8>) -> std::result::Result<(), String> {
        let base = self.cfg.url.trim_end_matches('/');
        let segs: Vec<&str> = key.split('/').collect();
        let mut cur = base.to_string();
        for seg in &segs[..segs.len().saturating_sub(1)] {
            cur = format!("{cur}/{}", encode_segment(seg));
            // Best-effort MKCOL; existing collections answer 405/301/200.
            let req = self.webdav_auth(
                self.http
                    .request(reqwest::Method::from_bytes(b"MKCOL").unwrap(), &cur)
                    .timeout(Duration::from_secs(30)),
            );
            let _ = req.send().await;
        }
        let url = format!("{base}/{}", encode_key(key));
        let resp = self
            .webdav_auth(self.http.put(&url).timeout(Duration::from_secs(180)))
            .body(bytes)
            .send()
            .await
            .map_err(|e| format!("webdav request failed: {e}"))?;
        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else {
            let body = resp.text().await.unwrap_or_default();
            Err(format!(
                "webdav PUT returned HTTP {status}: {}",
                body.chars().take(200).collect::<String>()
            ))
        }
    }

    async fn upload_s3(&self, key: &str, bytes: Vec<u8>) -> std::result::Result<(), String> {
        let url = format!(
            "{}/{}/{}",
            self.cfg.endpoint,
            encode_segment(&self.cfg.bucket),
            encode_key(key)
        );
        let parsed = reqwest::Url::parse(&url).map_err(|e| format!("s3 url: {e}"))?;
        let host = match (parsed.host_str(), parsed.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_string(),
            _ => return Err("s3 endpoint has no host".into()),
        };
        let canonical_uri = format!("/{}/{}", encode_segment(&self.cfg.bucket), encode_key(key));
        let payload_hash = hex::encode(Sha256::digest(&bytes));
        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let datestamp = now.format("%Y%m%d").to_string();
        let canonical_headers =
            format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";
        let canonical_request = aws_canonical_request(
            "PUT",
            &canonical_uri,
            &canonical_headers,
            signed_headers,
            &payload_hash,
        );
        let scope = format!("{datestamp}/{}/s3/aws4_request", self.cfg.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );
        let signature = sigv4_signature(
            &self.cfg.secret_key,
            &self.cfg.region,
            &datestamp,
            string_to_sign.as_bytes(),
        )?;
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.cfg.access_key
        );
        let resp = self
            .http
            .put(&url)
            .header("x-amz-date", &amz_date)
            .header("x-amz-content-sha256", &payload_hash)
            .header("authorization", auth)
            .timeout(Duration::from_secs(180))
            .body(bytes)
            .send()
            .await
            .map_err(|e| format!("s3 request failed: {e}"))?;
        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else {
            let body = resp.text().await.unwrap_or_default();
            Err(format!(
                "s3 PUT returned HTTP {status}: {}",
                body.chars().take(200).collect::<String>()
            ))
        }
    }

    async fn upload_azure(&self, key: &str, bytes: Vec<u8>) -> std::result::Result<(), String> {
        let base = self.cfg.account_url.trim_end_matches('/');
        let mut url = format!(
            "{base}/{}/{}",
            encode_segment(&self.cfg.container),
            encode_key(key)
        );
        let sas = self.cfg.sas_token.trim_start_matches('?');
        if !sas.is_empty() {
            url.push('?');
            url.push_str(sas);
        }
        let resp = self
            .http
            .put(&url)
            .header("x-ms-blob-type", "BlockBlob")
            .header("x-ms-version", "2021-12-02")
            .timeout(Duration::from_secs(180))
            .body(bytes)
            .send()
            .await
            .map_err(|e| format!("azure request failed: {e}"))?;
        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else {
            let body = resp.text().await.unwrap_or_default();
            Err(format!(
                "azure PUT returned HTTP {status}: {}",
                body.chars().take(200).collect::<String>()
            ))
        }
    }
}

fn dump_table(conn: &Connection, sql: &str) -> anyhow::Result<Vec<Value>> {
    use rusqlite::types::ValueRef;
    let mut stmt = conn.prepare(sql)?;
    let names: Vec<String> = stmt.column_names().map(|s| s.to_string()).collect();
    let rows = stmt.query_map([], |r| {
        let mut m = serde_json::Map::new();
        for (i, name) in names.iter().enumerate() {
            let v = match r.get_ref(i)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(n) => json!(n),
                ValueRef::Real(f) => json!(f),
                ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
                ValueRef::Blob(b) => json!(hex::encode(b)),
            };
            m.insert(name.clone(), v);
        }
        Ok(Value::Object(m))
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Portable configuration snapshot for remote backups. Credentials, tokens and
/// password hashes are deliberately left out.
pub fn config_snapshot(conn: &Connection) -> anyhow::Result<Value> {
    let cameras: Vec<Value> = db::list_cameras(conn)?
        .iter()
        .map(|c| {
            let mut v = serde_json::to_value(c).unwrap_or(Value::Null);
            if let Some(obj) = v.as_object_mut() {
                obj.remove("event_token");
                if let Some(u) = obj.get("rtsp_url").and_then(Value::as_str) {
                    obj.insert("rtsp_url".into(), json!(crate::security_ops::redact_url(u)));
                }
                if let Some(u) = obj.get("substream_url").and_then(Value::as_str) {
                    obj.insert(
                        "substream_url".into(),
                        json!(crate::security_ops::redact_url(u)),
                    );
                }
                if let Some(ac) = obj
                    .get_mut("analytics_config")
                    .and_then(Value::as_object_mut)
                {
                    let redacted = crate::security_ops::redact_json(&Value::Object(ac.clone()));
                    obj.insert("analytics_config".into(), redacted);
                }
            }
            v
        })
        .collect();
    let io_channels: Vec<Value> = dump_table(conn, "SELECT * FROM io_channels")?
        .into_iter()
        .map(|mut v| {
            if let Some(obj) = v.as_object_mut() {
                obj.remove("token");
                if let Some(u) = obj.get("url").and_then(Value::as_str) {
                    obj.insert("url".into(), json!(crate::security_ops::redact_url(u)));
                }
            }
            v
        })
        .collect();
    let action_rules: Vec<Value> = dump_table(conn, "SELECT * FROM action_rules")?
        .into_iter()
        .map(|mut v| {
            if let Some(obj) = v.as_object_mut() {
                obj.remove("webhook_token");
                if let Some(raw) = obj
                    .get("actions_json")
                    .and_then(Value::as_str)
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                {
                    obj.insert(
                        "actions_json".into(),
                        json!(crate::security_ops::redact_json(&raw).to_string()),
                    );
                }
            }
            v
        })
        .collect();
    Ok(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "exported_at": db::now(),
        "cameras": cameras,
        "users": db::list_users(conn)?,
        "camera_groups": dump_table(conn, "SELECT * FROM camera_groups")?,
        "privacy_masks": dump_table(conn, "SELECT * FROM privacy_masks")?,
        "layouts": dump_table(conn, "SELECT * FROM layouts")?,
        "io_channels": io_channels,
        "action_rules": action_rules,
        "modes": dump_table(conn, "SELECT * FROM modes")?,
        "geofences": dump_table(conn, "SELECT * FROM geofences")?,
        "analytics_zones": dump_table(conn, "SELECT * FROM analytics_zones")?,
        "face_profiles": dump_table(conn, "SELECT * FROM face_profiles")?,
        "plate_watchlist": dump_table(conn, "SELECT * FROM plate_watchlist")?,
        "occupancy_areas": dump_table(conn, "SELECT * FROM occupancy_areas")?,
        "ptz_presets": dump_table(conn, "SELECT * FROM ptz_presets")?,
        "ptz_patrols": dump_table(conn, "SELECT * FROM ptz_patrols")?,
        "map_sites": dump_table(conn, "SELECT * FROM map_sites")?,
        "map_floors": dump_table(conn, "SELECT * FROM map_floors")?,
        "map_markers": dump_table(conn, "SELECT * FROM map_markers")?,
        "notification_rules": dump_table(conn, "SELECT * FROM notification_rules")?,
    }))
}

fn write_config_backup(app: &AppState) -> anyhow::Result<std::path::PathBuf> {
    let snapshot = {
        let conn = app.db.lock().unwrap();
        config_snapshot(&conn)?
    };
    let dir = app.cfg.data_dir.join("backups");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("config-backup.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&snapshot)?)?;
    Ok(path)
}

#[derive(Debug, Clone)]
struct BackupTarget {
    id: i64,
    name: String,
    kind: String,
    config: BackupConfig,
    schedule: String,
    enabled: bool,
    created_at: String,
    last_run_at: Option<String>,
    last_status: Option<String>,
}

fn row_to_backup_target(r: &rusqlite::Row) -> rusqlite::Result<BackupTarget> {
    let config_json: String = r.get(3)?;
    Ok(BackupTarget {
        id: r.get(0)?,
        name: r.get(1)?,
        kind: r.get(2)?,
        config: serde_json::from_str(&config_json).unwrap_or_default(),
        schedule: r.get(4)?,
        enabled: r.get::<_, i64>(5)? != 0,
        created_at: r.get(6)?,
        last_run_at: r.get(7)?,
        last_status: r.get(8)?,
    })
}

const TARGET_COLS: &str =
    "id, name, kind, config_json, schedule, enabled, created_at, last_run_at, last_status";

fn list_backup_targets_db(conn: &Connection) -> anyhow::Result<Vec<BackupTarget>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {TARGET_COLS} FROM backup_targets ORDER BY name COLLATE NOCASE, id"
    ))?;
    let rows = stmt
        .query_map([], row_to_backup_target)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn get_backup_target_db(conn: &Connection, id: i64) -> anyhow::Result<Option<BackupTarget>> {
    Ok(conn
        .query_row(
            &format!("SELECT {TARGET_COLS} FROM backup_targets WHERE id = ?1"),
            params![id],
            row_to_backup_target,
        )
        .optional()?)
}

fn backup_target_json(t: &BackupTarget) -> Value {
    json!({
        "id": t.id,
        "name": t.name,
        "kind": t.kind,
        "config": mask_backup_config(&t.config),
        "schedule": t.schedule,
        "enabled": t.enabled,
        "created_at": t.created_at,
        "last_run_at": t.last_run_at,
        "last_status": t.last_status,
    })
}

#[derive(Deserialize)]
struct BackupTargetBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    config: BackupConfig,
    #[serde(default)]
    schedule: String,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn validate_backup_target(
    body: &BackupTargetBody,
    existing: Option<&BackupConfig>,
) -> R<(String, String, BackupConfig, String)> {
    let name = body.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(bad("backup target name must be 1..=100 characters"));
    }
    let kind = body.kind.trim().to_ascii_lowercase();
    if !BACKUP_KINDS.contains(&kind.as_str()) {
        return Err(bad(format!(
            "kind must be one of: {}",
            BACKUP_KINDS.join(", ")
        )));
    }
    let merged = match existing {
        Some(old) => merge_backup_config(body.config.clone(), old),
        None => body.config.clone(),
    };
    let cfg = validate_backup_config(&kind, &merged).map_err(bad)?;
    let schedule = canonical_schedule_minutes(&body.schedule).map_err(bad)?;
    Ok((name, kind, cfg, schedule))
}

async fn list_backup_targets(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Vec<Value>>> {
    require_cap(&user, user.role.can_manage_system(), "backup targets")?;
    let conn = app.db.lock().unwrap();
    Ok(Json(
        list_backup_targets_db(&conn)?
            .iter()
            .map(backup_target_json)
            .collect(),
    ))
}

async fn add_backup_target(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(body): Json<BackupTargetBody>,
) -> R<(StatusCode, Json<Value>)> {
    require_cap(&user, user.role.can_manage_system(), "backup targets")?;
    let (name, kind, cfg, schedule) = validate_backup_target(&body, None)?;
    let conn = app.db.lock().unwrap();
    conn.execute(
        "INSERT INTO backup_targets (name, kind, config_json, schedule, enabled, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            name,
            kind,
            serde_json::to_string(&cfg)?,
            schedule,
            body.enabled as i64,
            db::now()
        ],
    )?;
    let id = conn.last_insert_rowid();
    log_op(
        &conn,
        &user.username,
        "backup_target_add",
        Some(&format!("{name} ({kind})")),
    );
    let target = get_backup_target_db(&conn, id)?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("inserted backup target vanished")))?;
    Ok((StatusCode::CREATED, Json(backup_target_json(&target))))
}

async fn update_backup_target(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(body): Json<BackupTargetBody>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "backup targets")?;
    let conn = app.db.lock().unwrap();
    let old = get_backup_target_db(&conn, id)?
        .ok_or_else(|| ApiError::NotFound("backup target not found".into()))?;
    let (name, kind, cfg, schedule) = validate_backup_target(&body, Some(&old.config))?;
    conn.execute(
        "UPDATE backup_targets SET name = ?1, kind = ?2, config_json = ?3, schedule = ?4, enabled = ?5 WHERE id = ?6",
        params![
            name,
            kind,
            serde_json::to_string(&cfg)?,
            schedule,
            body.enabled as i64,
            id
        ],
    )?;
    log_op(&conn, &user.username, "backup_target_update", Some(&name));
    let target = get_backup_target_db(&conn, id)?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("updated backup target vanished")))?;
    Ok(Json(backup_target_json(&target)))
}

async fn delete_backup_target(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_system(), "backup targets")?;
    let conn = app.db.lock().unwrap();
    let Some(target) = get_backup_target_db(&conn, id)? else {
        return Err(ApiError::NotFound("backup target not found".into()));
    };
    let refs: i64 = conn.query_row(
        "SELECT COUNT(*) FROM archive_rules WHERE target_id = ?1",
        params![id],
        |r| r.get(0),
    )?;
    if refs > 0 {
        return Err(bad("backup target is referenced by archive rules"));
    }
    conn.execute("DELETE FROM backup_items WHERE target_id = ?1", params![id])?;
    conn.execute("DELETE FROM backup_targets WHERE id = ?1", params![id])?;
    log_op(
        &conn,
        &user.username,
        "backup_target_delete",
        Some(&target.name),
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize)]
struct BackupReport {
    target_id: i64,
    uploaded: usize,
    skipped: usize,
    failed: usize,
    config_uploaded: bool,
    errors: Vec<String>,
    status: String,
}

async fn run_backup(app: &AppState, target_id: i64, actor: &str) -> R<BackupReport> {
    let target = {
        let conn = app.db.lock().unwrap();
        get_backup_target_db(&conn, target_id)?
            .ok_or_else(|| ApiError::NotFound("backup target not found".into()))?
    };
    let cfg = validate_backup_config(&target.kind, &target.config)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("invalid backup target config: {e}")))?;
    let uploader = Uploader::new(&target.kind, cfg, app.http.clone());
    let recordings = {
        let conn = app.db.lock().unwrap();
        db::all_recordings(&conn)?
    };
    let mut uploaded = 0usize;
    let mut skipped = 0usize;
    let mut failed = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for rec in &recordings {
        let done = {
            let conn = app.db.lock().unwrap();
            db::backup_item_exists(&conn, target.id, rec.id)?
        };
        if done {
            skipped += 1;
            continue;
        }
        let Some(path) = crate::playback_ops::recording_file(app, &rec.path) else {
            skipped += 1;
            continue;
        };
        if !path.exists() {
            skipped += 1;
            continue;
        }
        match uploader.upload_path(&rec.path, &path).await {
            Ok(()) => {
                let conn = app.db.lock().unwrap();
                db::mark_backup_item(&conn, target.id, rec.id)?;
                uploaded += 1;
            }
            Err(e) => {
                failed += 1;
                if errors.len() < 20 {
                    errors.push(format!("recording {}: {e}", rec.id));
                }
            }
        }
    }
    let mut config_uploaded = false;
    match write_config_backup(app) {
        Ok(path) => match uploader.upload_path("config-backup.json", &path).await {
            Ok(()) => config_uploaded = true,
            Err(e) => {
                if errors.len() < 20 {
                    errors.push(format!("config-backup.json: {e}"));
                }
            }
        },
        Err(e) => {
            if errors.len() < 20 {
                errors.push(format!("config snapshot: {e}"));
            }
        }
    }
    let ok = failed == 0 && errors.is_empty();
    let status: String = if ok {
        format!("ok: {uploaded} uploaded")
    } else {
        format!("failed: {failed} recording(s), {} error(s)", errors.len())
    };
    let status_db: String = status.chars().take(300).collect();
    {
        let conn = app.db.lock().unwrap();
        conn.execute(
            "UPDATE backup_targets SET last_run_at = ?1, last_status = ?2 WHERE id = ?3",
            params![db::now(), status_db, target.id],
        )?;
        log_op(
            &conn,
            actor,
            "backup_run",
            Some(&format!("{}: {status_db}", target.name)),
        );
    }
    Ok(BackupReport {
        target_id: target.id,
        uploaded,
        skipped,
        failed,
        config_uploaded,
        errors,
        status: status_db,
    })
}

async fn run_backup_target_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<Json<BackupReport>> {
    require_cap(&user, user.role.can_manage_system(), "backup targets")?;
    Ok(Json(run_backup(&app, id, &user.username).await?))
}

// ============================================================================
// Remote archive rules
// ============================================================================

/// Event-kind filter approximates segment-relative matching: a recording
/// matches when the selected event kind occurred within 10 minutes after the
/// segment started on the same camera.
pub const ARCHIVE_KIND_WINDOW_SECS: i64 = 600;

#[derive(Debug, Clone, Serialize)]
pub struct ArchiveRule {
    pub id: i64,
    pub name: String,
    pub camera_id: Option<String>,
    pub from_time: Option<String>,
    pub to_time: Option<String>,
    /// Comma-separated event kinds; empty = every recording.
    pub kinds: String,
    pub target_id: i64,
    pub delete_local: bool,
    pub schedule: String,
    pub enabled: bool,
    pub last_run_at: Option<String>,
}

fn row_to_archive_rule(r: &rusqlite::Row) -> rusqlite::Result<ArchiveRule> {
    Ok(ArchiveRule {
        id: r.get(0)?,
        name: r.get(1)?,
        camera_id: r.get(2)?,
        from_time: r.get(3)?,
        to_time: r.get(4)?,
        kinds: r.get(5)?,
        target_id: r.get(6)?,
        delete_local: r.get::<_, i64>(7)? != 0,
        schedule: r.get(8)?,
        enabled: r.get::<_, i64>(9)? != 0,
        last_run_at: r.get(10)?,
    })
}

const ARCHIVE_COLS: &str = "id, name, camera_id, from_time, to_time, kinds, target_id, delete_local, schedule, enabled, last_run_at";

fn list_archive_rules_db(conn: &Connection) -> anyhow::Result<Vec<ArchiveRule>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {ARCHIVE_COLS} FROM archive_rules ORDER BY name COLLATE NOCASE, id"
    ))?;
    let rows = stmt
        .query_map([], row_to_archive_rule)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn get_archive_rule_db(conn: &Connection, id: i64) -> anyhow::Result<Option<ArchiveRule>> {
    Ok(conn
        .query_row(
            &format!("SELECT {ARCHIVE_COLS} FROM archive_rules WHERE id = ?1"),
            params![id],
            row_to_archive_rule,
        )
        .optional()?)
}

pub fn parse_hhmm(s: &str) -> std::result::Result<u32, String> {
    let t = s.trim();
    let (h, m) = t
        .split_once(':')
        .ok_or_else(|| "time must be HH:MM (24-hour)".to_string())?;
    if h.len() != 2 || m.len() != 2 {
        return Err("time must be HH:MM (24-hour)".into());
    }
    let h: u32 = h
        .parse()
        .map_err(|_| "time must be HH:MM (24-hour)".to_string())?;
    let m: u32 = m
        .parse()
        .map_err(|_| "time must be HH:MM (24-hour)".to_string())?;
    if h > 23 || m > 59 {
        return Err("time must be HH:MM (00:00..=23:59)".into());
    }
    Ok(h * 60 + m)
}

/// Local time-of-day window check; `None` bounds are open, a window wrapping
/// past midnight (`from > to`) matches overnight, and `from == to` is 24h.
pub fn in_time_window(minute: u32, from: Option<u32>, to: Option<u32>) -> bool {
    match (from, to) {
        (None, None) => true,
        (Some(f), None) => minute >= f,
        (None, Some(t)) => minute < t,
        (Some(f), Some(t)) => {
            if f == t {
                true
            } else if f < t {
                minute >= f && minute < t
            } else {
                minute >= f || minute < t
            }
        }
    }
}

fn normalize_kinds(raw: &str) -> std::result::Result<String, String> {
    let mut out: Vec<String> = Vec::new();
    for part in raw.split(',') {
        let k = part.trim().to_ascii_lowercase();
        if k.is_empty() {
            continue;
        }
        if k.len() > 40
            || !k
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        {
            return Err(format!("invalid event kind: {k}"));
        }
        if !out.contains(&k) {
            out.push(k);
        }
    }
    if out.len() > 30 {
        return Err("at most 30 event kinds are allowed".into());
    }
    Ok(out.join(","))
}

pub fn select_archive_recordings(
    recordings: &[Recording],
    events: &[(String, String, DateTime<Utc>)],
    rule: &ArchiveRule,
) -> Vec<i64> {
    let from = rule.from_time.as_deref().and_then(|s| parse_hhmm(s).ok());
    let to = rule.to_time.as_deref().and_then(|s| parse_hhmm(s).ok());
    let kinds: Vec<&str> = rule
        .kinds
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let mut out = Vec::new();
    for r in recordings {
        if r.archived {
            continue;
        }
        if let Some(cam) = &rule.camera_id
            && cam != &r.camera_id
        {
            continue;
        }
        let Ok(started) = DateTime::parse_from_rfc3339(&r.started_at) else {
            continue;
        };
        let started_utc = started.with_timezone(&Utc);
        if from.is_some() || to.is_some() {
            let local = started_utc.with_timezone(&Local);
            let minute = local.hour() * 60 + local.minute();
            if !in_time_window(minute, from, to) {
                continue;
            }
        }
        if !kinds.is_empty() {
            let end = started_utc + chrono::Duration::seconds(ARCHIVE_KIND_WINDOW_SECS);
            let matched = events.iter().any(|(cam, kind, at)| {
                cam == &r.camera_id
                    && *at >= started_utc
                    && *at <= end
                    && kinds.iter().any(|k| k.eq_ignore_ascii_case(kind))
            });
            if !matched {
                continue;
            }
        }
        out.push(r.id);
    }
    out
}

#[derive(Deserialize)]
struct ArchiveRuleBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    camera_id: Option<String>,
    #[serde(default)]
    from_time: Option<String>,
    #[serde(default)]
    to_time: Option<String>,
    #[serde(default)]
    kinds: String,
    target_id: i64,
    #[serde(default)]
    delete_local: bool,
    #[serde(default)]
    schedule: String,
    #[serde(default = "default_true")]
    enabled: bool,
}

struct CleanArchiveRule {
    name: String,
    camera_id: Option<String>,
    from_time: Option<String>,
    to_time: Option<String>,
    kinds: String,
    schedule: String,
}

fn validate_archive_rule(conn: &Connection, body: &ArchiveRuleBody) -> R<CleanArchiveRule> {
    let name = body.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(bad("archive rule name must be 1..=100 characters"));
    }
    let camera_id = body
        .camera_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    if let Some(cam) = &camera_id
        && db::get_camera(conn, cam)?.is_none()
    {
        return Err(bad("unknown camera_id"));
    }
    let clean_time = |raw: &Option<String>| -> R<Option<String>> {
        match raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(None),
            Some(t) => {
                let mins = parse_hhmm(t).map_err(|e| bad(format!("from_time/to_time: {e}")))?;
                Ok(Some(format!("{:02}:{:02}", mins / 60, mins % 60)))
            }
        }
    };
    let from_time = clean_time(&body.from_time)?;
    let to_time = clean_time(&body.to_time)?;
    let kinds = normalize_kinds(&body.kinds).map_err(bad)?;
    if get_backup_target_db(conn, body.target_id)?.is_none() {
        return Err(bad("target_id does not reference a backup target"));
    }
    let schedule = canonical_schedule_minutes(&body.schedule).map_err(bad)?;
    Ok(CleanArchiveRule {
        name,
        camera_id,
        from_time,
        to_time,
        kinds,
        schedule,
    })
}

async fn list_archive_rules(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Vec<ArchiveRule>>> {
    require_cap(&user, user.role.can_manage_system(), "archive rules")?;
    let conn = app.db.lock().unwrap();
    Ok(Json(list_archive_rules_db(&conn)?))
}

async fn add_archive_rule(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(body): Json<ArchiveRuleBody>,
) -> R<(StatusCode, Json<ArchiveRule>)> {
    require_cap(&user, user.role.can_manage_system(), "archive rules")?;
    let conn = app.db.lock().unwrap();
    let clean = validate_archive_rule(&conn, &body)?;
    conn.execute(
        "INSERT INTO archive_rules (name, camera_id, from_time, to_time, kinds, target_id, delete_local, schedule, enabled)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            clean.name,
            clean.camera_id,
            clean.from_time,
            clean.to_time,
            clean.kinds,
            body.target_id,
            body.delete_local as i64,
            clean.schedule,
            body.enabled as i64,
        ],
    )?;
    let id = conn.last_insert_rowid();
    log_op(&conn, &user.username, "archive_rule_add", Some(&clean.name));
    let rule = get_archive_rule_db(&conn, id)?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("inserted archive rule vanished")))?;
    Ok((StatusCode::CREATED, Json(rule)))
}

async fn update_archive_rule(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(body): Json<ArchiveRuleBody>,
) -> R<Json<ArchiveRule>> {
    require_cap(&user, user.role.can_manage_system(), "archive rules")?;
    let conn = app.db.lock().unwrap();
    if get_archive_rule_db(&conn, id)?.is_none() {
        return Err(ApiError::NotFound("archive rule not found".into()));
    }
    let clean = validate_archive_rule(&conn, &body)?;
    conn.execute(
        "UPDATE archive_rules SET name = ?1, camera_id = ?2, from_time = ?3, to_time = ?4, kinds = ?5, target_id = ?6, delete_local = ?7, schedule = ?8, enabled = ?9 WHERE id = ?10",
        params![
            clean.name,
            clean.camera_id,
            clean.from_time,
            clean.to_time,
            clean.kinds,
            body.target_id,
            body.delete_local as i64,
            clean.schedule,
            body.enabled as i64,
            id
        ],
    )?;
    log_op(
        &conn,
        &user.username,
        "archive_rule_update",
        Some(&clean.name),
    );
    let rule = get_archive_rule_db(&conn, id)?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("updated archive rule vanished")))?;
    Ok(Json(rule))
}

async fn delete_archive_rule(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_system(), "archive rules")?;
    let conn = app.db.lock().unwrap();
    let Some(rule) = get_archive_rule_db(&conn, id)? else {
        return Err(ApiError::NotFound("archive rule not found".into()));
    };
    conn.execute("DELETE FROM archive_rules WHERE id = ?1", params![id])?;
    log_op(
        &conn,
        &user.username,
        "archive_rule_delete",
        Some(&rule.name),
    );
    Ok(StatusCode::NO_CONTENT)
}

fn load_event_stamps(
    conn: &Connection,
    camera_id: Option<&str>,
) -> anyhow::Result<Vec<(String, String, DateTime<Utc>)>> {
    // shortcut: kind-filtered archive matching scans the latest 200k events.
    let pairs: Vec<(String, String, String)> = if let Some(cam) = camera_id {
        let mut stmt = conn.prepare(
            "SELECT camera_id, kind, created_at FROM events WHERE camera_id = ?1 ORDER BY id DESC LIMIT 200000",
        )?;
        let rows = stmt.query_map(params![cam], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    } else {
        let mut stmt = conn.prepare(
            "SELECT camera_id, kind, created_at FROM events ORDER BY id DESC LIMIT 200000",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    Ok(pairs
        .into_iter()
        .filter_map(|(c, k, t)| {
            DateTime::parse_from_rfc3339(&t)
                .ok()
                .map(|d| (c, k, d.with_timezone(&Utc)))
        })
        .collect())
}

#[derive(Debug, Serialize)]
struct ArchiveReport {
    rule_id: i64,
    matched: usize,
    archived: usize,
    failed: usize,
    deleted: usize,
    errors: Vec<String>,
}

async fn run_archive(app: &AppState, rule_id: i64, actor: &str) -> R<ArchiveReport> {
    let rule = {
        let conn = app.db.lock().unwrap();
        get_archive_rule_db(&conn, rule_id)?
            .ok_or_else(|| ApiError::NotFound("archive rule not found".into()))?
    };
    let target = {
        let conn = app.db.lock().unwrap();
        get_backup_target_db(&conn, rule.target_id)?
            .ok_or_else(|| ApiError::NotFound("archive target not found".into()))?
    };
    let cfg = validate_backup_config(&target.kind, &target.config)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("invalid archive target config: {e}")))?;
    let uploader = Uploader::new(&target.kind, cfg, app.http.clone());
    let (recordings, events) = {
        let conn = app.db.lock().unwrap();
        (
            db::all_recordings(&conn)?,
            load_event_stamps(&conn, rule.camera_id.as_deref())?,
        )
    };
    let ids = select_archive_recordings(&recordings, &events, &rule);
    let matched = ids.len();
    let mut archived = 0usize;
    let mut failed = 0usize;
    let mut deleted = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for rec in recordings.iter().filter(|r| ids.contains(&r.id)) {
        let Some(path) = crate::playback_ops::recording_file(app, &rec.path) else {
            continue;
        };
        if !path.exists() {
            continue;
        }
        match uploader.upload_path(&rec.path, &path).await {
            Ok(()) => {
                {
                    let conn = app.db.lock().unwrap();
                    db::mark_backup_item(&conn, target.id, rec.id)?;
                    db::set_recording_archived(&conn, rec.id, true)?;
                }
                archived += 1;
                if rule.delete_local && !rec.locked && crate::storage_ops::volume_online_cached() {
                    let keep = {
                        let conn = app.db.lock().unwrap();
                        !crate::forensics::is_recording_held(&conn, rec.id)
                            .unwrap_or_default()
                            .is_empty()
                            || crate::forensics::protection_hash(&conn, rec.id)
                                .ok()
                                .flatten()
                                .is_some()
                    };
                    if keep {
                        continue;
                    }
                    let removed = std::fs::remove_file(&path).is_ok();
                    if removed {
                        let conn = app.db.lock().unwrap();
                        crate::forensics::remove_frames_for_recording_window(
                            &conn,
                            &app.cfg.data_dir,
                            &rec.camera_id,
                            &rec.started_at,
                            app.cfg.segment_seconds,
                        );
                        db::delete_recordings_by_id(&conn, &[rec.id])?;
                        deleted += 1;
                    }
                }
            }
            Err(e) => {
                failed += 1;
                if errors.len() < 20 {
                    errors.push(format!("recording {}: {e}", rec.id));
                }
            }
        }
    }
    {
        let conn = app.db.lock().unwrap();
        conn.execute(
            "UPDATE archive_rules SET last_run_at = ?1 WHERE id = ?2",
            params![db::now(), rule.id],
        )?;
        log_op(
            &conn,
            actor,
            "archive_run",
            Some(&format!(
                "{}: {archived} archived, {failed} failed, {deleted} deleted",
                rule.name
            )),
        );
    }
    Ok(ArchiveReport {
        rule_id: rule.id,
        matched,
        archived,
        failed,
        deleted,
        errors,
    })
}

async fn run_archive_rule_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<Json<ArchiveReport>> {
    require_cap(&user, user.role.can_manage_system(), "archive rules")?;
    Ok(Json(run_archive(&app, id, &user.username).await?))
}

// ============================================================================
// Logs: settings, rotation, export (HTML/XLSX), syslog forwarding
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LogSettings {
    /// Delete log rows older than N days (0 = keep forever).
    pub retention_days: i64,
    /// Keep at most N rows (0 = unlimited).
    pub max_rows: i64,
    /// Allow the hourly automatic rotation worker.
    pub rotate_enabled: bool,
    pub syslog_enabled: bool,
    pub syslog_host: String,
    pub syslog_port: u16,
    /// udp | tcp
    pub syslog_protocol: String,
}

impl Default for LogSettings {
    fn default() -> Self {
        LogSettings {
            retention_days: 30,
            max_rows: 50_000,
            rotate_enabled: true,
            syslog_enabled: false,
            syslog_host: String::new(),
            syslog_port: 514,
            syslog_protocol: "udp".into(),
        }
    }
}

pub fn validate_log_settings(cfg: &LogSettings) -> std::result::Result<LogSettings, String> {
    if !(0..=3650).contains(&cfg.retention_days) {
        return Err("retention_days must be 0..=3650 (0 = keep forever)".into());
    }
    if !(0..=10_000_000).contains(&cfg.max_rows) {
        return Err("max_rows must be 0..=10000000 (0 = unlimited)".into());
    }
    let host = cfg.syslog_host.trim().to_string();
    let protocol = cfg.syslog_protocol.trim().to_ascii_lowercase();
    let protocol = if protocol.is_empty() {
        "udp".to_string()
    } else {
        protocol
    };
    if protocol != "udp" && protocol != "tcp" {
        return Err("syslog_protocol must be udp or tcp".into());
    }
    if cfg.syslog_port == 0 {
        return Err("syslog_port must be 1..=65535".into());
    }
    if !host.is_empty()
        && (host.len() > 253
            || !host.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_' | '[' | ']')
            }))
    {
        return Err("syslog_host must be a hostname or IP address (max 253 chars)".into());
    }
    if cfg.syslog_enabled && host.is_empty() {
        return Err("syslog_host is required when syslog forwarding is enabled".into());
    }
    Ok(LogSettings {
        retention_days: cfg.retention_days,
        max_rows: cfg.max_rows,
        rotate_enabled: cfg.rotate_enabled,
        syslog_enabled: cfg.syslog_enabled,
        syslog_host: host,
        syslog_port: cfg.syslog_port,
        syslog_protocol: protocol,
    })
}

fn get_log_settings(conn: &Connection) -> LogSettings {
    db::get_json_setting::<LogSettings>(conn, "log_settings").unwrap_or_default()
}

async fn get_log_settings_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<LogSettings>> {
    require_cap(&user, user.role.can_manage_system(), "system logs")?;
    let conn = app.db.lock().unwrap();
    Ok(Json(get_log_settings(&conn)))
}

async fn put_log_settings(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(incoming): Json<LogSettings>,
) -> R<Json<LogSettings>> {
    require_cap(&user, user.role.can_manage_system(), "system logs")?;
    let cfg = validate_log_settings(&incoming).map_err(bad)?;
    let conn = app.db.lock().unwrap();
    db::set_json_setting(&conn, "log_settings", &cfg)?;
    log_op(&conn, &user.username, "log_settings_update", None);
    Ok(Json(cfg))
}

pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

pub fn logs_html(logs: &[SystemLog]) -> String {
    let mut out = String::from(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>rcam system log</title><style>\
         body{font-family:system-ui,sans-serif;margin:24px;color:#1c2430;background:#f6f8fa}\
         h1{font-size:20px}table{border-collapse:collapse;width:100%;background:#fff}\
         th,td{border:1px solid #d5dce4;padding:6px 8px;text-align:left;vertical-align:top;font-size:13px}\
         th{background:#e9eef4}tr:nth-child(even) td{background:#fafbfd}\
         td.detail{word-break:break-word}</style></head><body>\
         <h1>rcam system log</h1><table><thead><tr>\
         <th>#</th><th>Time (UTC)</th><th>User</th><th>Action</th><th>Detail</th>\
         </tr></thead><tbody>",
    );
    for log in logs {
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"detail\">{}</td></tr>",
            log.id,
            escape_html(&log.at),
            escape_html(&log.username),
            escape_html(&log.action),
            escape_html(log.detail.as_deref().unwrap_or("")),
        ));
    }
    out.push_str("</tbody></table></body></html>");
    out
}

pub fn logs_xlsx(logs: &[SystemLog]) -> anyhow::Result<Vec<u8>> {
    use rust_xlsxwriter::{Format, Workbook};
    let mut wb = Workbook::new();
    let sheet = wb.add_worksheet();
    sheet.set_name("System Log")?;
    let bold = Format::new().set_bold();
    for (col, head) in ["id", "time_utc", "user", "action", "detail"]
        .iter()
        .enumerate()
    {
        sheet.write_string_with_format(0, col as u16, *head, &bold)?;
        sheet.set_column_width(col as u16, [8.0, 24.0, 18.0, 22.0, 60.0][col])?;
    }
    for (i, log) in logs.iter().enumerate() {
        let row = (i + 1) as u32;
        sheet.write_number(row, 0, log.id as f64)?;
        sheet.write_string(row, 1, &log.at)?;
        sheet.write_string(row, 2, &log.username)?;
        sheet.write_string(row, 3, &log.action)?;
        sheet.write_string(row, 4, log.detail.as_deref().unwrap_or(""))?;
    }
    Ok(wb.save_to_buffer()?)
}

#[derive(Deserialize)]
struct LogExportQuery {
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
}

async fn export_logs(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<LogExportQuery>,
) -> R<Response> {
    require_cap(&user, user.role.can_manage_system(), "system logs")?;
    let fmt = q
        .format
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "html".into());
    let limit = q.limit.unwrap_or(50_000).clamp(1, 200_000);
    let logs = {
        let conn = app.db.lock().unwrap();
        db::list_system_logs(&conn, limit)?
    };
    {
        let conn = app.db.lock().unwrap();
        log_op(
            &conn,
            &user.username,
            "logs_export",
            Some(&format!("{fmt} ({} rows)", logs.len())),
        );
    }
    match fmt.as_str() {
        "html" => Ok((
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"rcam-logs.html\"",
                ),
            ],
            logs_html(&logs),
        )
            .into_response()),
        "xlsx" => {
            let bytes = logs_xlsx(&logs).map_err(ApiError::Internal)?;
            Ok((
                [
                    (
                        header::CONTENT_TYPE,
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    ),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"rcam-logs.xlsx\"",
                    ),
                ],
                bytes,
            )
                .into_response())
        }
        _ => Err(bad("format must be html or xlsx")),
    }
}

fn rotate_logs(conn: &Connection, cfg: &LogSettings) -> anyhow::Result<(usize, usize)> {
    let deleted_old = if cfg.retention_days > 0 {
        let cutoff = (Utc::now() - chrono::Duration::days(cfg.retention_days))
            .to_rfc3339_opts(SecondsFormat::Secs, true);
        db::delete_system_logs_before(conn, &cutoff)?
    } else {
        0
    };
    let trimmed = db::trim_system_logs(conn, cfg.max_rows)?;
    Ok((deleted_old, trimmed))
}

async fn rotate_logs_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "system logs")?;
    let conn = app.db.lock().unwrap();
    let cfg = get_log_settings(&conn);
    let (deleted_old, trimmed) = rotate_logs(&conn, &cfg)?;
    if deleted_old + trimmed > 0 {
        log_op(
            &conn,
            &user.username,
            "logs_rotate",
            Some(&format!(
                "removed {deleted_old} expired, {trimmed} over max_rows"
            )),
        );
    }
    Ok(Json(json!({
        "deleted_old": deleted_old,
        "trimmed": trimmed,
    })))
}

fn syslog_sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn syslog_sd_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(']', "\\]")
}

/// RFC 5424 line (facility 16 local0, severity 6 info => PRI 134).
pub fn syslog_line(log: &SystemLog) -> String {
    let ts = DateTime::parse_from_rfc3339(&log.at)
        .map(|t| {
            t.with_timezone(&Utc)
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string()
        })
        .unwrap_or_else(|_| "-".into());
    let detail = syslog_sanitize(log.detail.as_deref().unwrap_or(""));
    let msg = if detail.is_empty() {
        "-"
    } else {
        detail.as_str()
    };
    format!(
        "<134>1 {ts} rcam rcam - {} [rcam@0 action=\"{}\" user=\"{}\"] {msg}",
        log.id,
        syslog_sd_escape(&log.action),
        syslog_sd_escape(&log.username),
    )
}

async fn send_syslog(cfg: &LogSettings, line: &str) -> std::result::Result<(), String> {
    let host = cfg.syslog_host.trim();
    if host.is_empty() {
        return Err("syslog host is not configured".into());
    }
    let addr = (host, cfg.syslog_port);
    let fut = async {
        if cfg.syslog_protocol == "tcp" {
            let mut stream = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(|e| format!("tcp connect: {e}"))?;
            stream
                .write_all(line.as_bytes())
                .await
                .map_err(|e| format!("tcp write: {e}"))?;
            stream
                .write_all(b"\n")
                .await
                .map_err(|e| format!("tcp write: {e}"))?;
            let _ = stream.shutdown().await;
            Ok(())
        } else {
            let sock = tokio::net::UdpSocket::bind("0.0.0.0:0")
                .await
                .map_err(|e| format!("udp bind: {e}"))?;
            sock.send_to(line.as_bytes(), addr)
                .await
                .map_err(|e| format!("udp send: {e}"))?;
            Ok(())
        }
    };
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .map_err(|_| "syslog send timed out".to_string())?
}

fn latest_system_log_id(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row("SELECT COALESCE(MAX(id), 0) FROM system_logs", [], |r| {
        r.get(0)
    })
}

async fn forward_pending_logs(app: &AppState) -> anyhow::Result<usize> {
    let cfg = {
        let conn = app.db.lock().unwrap();
        get_log_settings(&conn)
    };
    if !cfg.syslog_enabled || cfg.syslog_host.trim().is_empty() {
        // Reset the cursor while disabled so enabling only forwards new entries.
        let conn = app.db.lock().unwrap();
        conn.execute("DELETE FROM settings WHERE key = 'syslog_last_id'", [])?;
        return Ok(0);
    }
    let last_id: Option<i64> = {
        let conn = app.db.lock().unwrap();
        db::get_setting(&conn, "syslog_last_id")?.and_then(|s| s.parse::<i64>().ok())
    };
    let Some(mut cursor) = last_id else {
        let conn = app.db.lock().unwrap();
        let max = latest_system_log_id(&conn)?;
        db::set_setting(&conn, "syslog_last_id", &max.to_string())?;
        return Ok(0);
    };
    let logs: Vec<SystemLog> = {
        let conn = app.db.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, at, username, action, detail FROM system_logs WHERE id > ?1 ORDER BY id ASC LIMIT 200",
        )?;
        stmt.query_map(params![cursor], |r| {
            Ok(SystemLog {
                id: r.get(0)?,
                at: r.get(1)?,
                username: r.get(2)?,
                action: r.get(3)?,
                detail: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut sent = 0usize;
    for log in &logs {
        match send_syslog(&cfg, &syslog_line(log)).await {
            Ok(()) => {
                sent += 1;
                cursor = log.id;
            }
            Err(e) => {
                tracing::warn!("syslog forward failed at log {}: {e}", log.id);
                break;
            }
        }
    }
    if sent > 0 {
        let conn = app.db.lock().unwrap();
        db::set_setting(&conn, "syslog_last_id", &cursor.to_string())?;
    }
    Ok(sent)
}

async fn test_syslog_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "system logs")?;
    let cfg = {
        let conn = app.db.lock().unwrap();
        get_log_settings(&conn)
    };
    if !cfg.syslog_enabled {
        return Err(bad("enable syslog forwarding first"));
    }
    let line = format!(
        "<134>1 {} rcam rcam - - [rcam@0 action=\"test\"] syslog forwarding test",
        Utc::now().format("%Y-%m-%dT%H:%M:%SZ")
    );
    match send_syslog(&cfg, &line).await {
        Ok(()) => {
            let conn = app.db.lock().unwrap();
            log_op(&conn, &user.username, "syslog_test", Some("ok"));
            Ok(Json(json!({ "ok": true })))
        }
        Err(e) => Err(ApiError::BadGateway(e)),
    }
}

// ============================================================================
// Background workers
// ============================================================================

pub fn spawn_workers(app: Arc<AppState>) {
    // Scheduled mode windows.
    {
        let app = app.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(20));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                let conn = app.db.lock().unwrap();
                let Ok(modes) = list_modes(&conn) else {
                    continue;
                };
                let change = scheduled_mode_change(&modes, &Local::now());
                if let Err(e) = apply_mode_change(&conn, change) {
                    tracing::warn!("scheduled mode update failed: {e}");
                }
            }
        });
    }
    // Site heartbeat polling.
    {
        let app = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                let sites: Vec<Site> = {
                    let conn = app.db.lock().unwrap();
                    list_sites_db(&conn)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|s| s.enabled)
                        .collect()
                };
                if sites.is_empty() {
                    continue;
                }
                let probes = futures::future::join_all(
                    sites
                        .iter()
                        .map(|s| async { (s.clone(), probe_site(&app.http, s).await) }),
                )
                .await;
                let conn = app.db.lock().unwrap();
                for (site, probe) in &probes {
                    if let Err(e) = record_site_probe(&conn, site, probe) {
                        tracing::warn!("site heartbeat store failed: {e}");
                    }
                }
            }
        });
    }
    // Interval-scheduled backup targets.
    {
        let app = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let now = Utc::now();
                let due: Vec<i64> = {
                    let conn = app.db.lock().unwrap();
                    list_backup_targets_db(&conn)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|t| {
                            t.enabled
                                && interval_due(
                                    t.last_run_at.as_deref(),
                                    t.schedule.parse().unwrap_or(0),
                                    now,
                                )
                        })
                        .map(|t| t.id)
                        .collect()
                };
                for id in due {
                    if let Err(e) = run_backup(&app, id, "system").await {
                        tracing::warn!("scheduled backup target {id} failed: {e:?}");
                    }
                }
            }
        });
    }
    // Interval-scheduled archive rules.
    {
        let app = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let now = Utc::now();
                let due: Vec<i64> = {
                    let conn = app.db.lock().unwrap();
                    list_archive_rules_db(&conn)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|r| {
                            r.enabled
                                && interval_due(
                                    r.last_run_at.as_deref(),
                                    r.schedule.parse().unwrap_or(0),
                                    now,
                                )
                        })
                        .map(|r| r.id)
                        .collect()
                };
                for id in due {
                    if let Err(e) = run_archive(&app, id, "system").await {
                        tracing::warn!("scheduled archive rule {id} failed: {e:?}");
                    }
                }
            }
        });
    }
    // Syslog forwarding.
    {
        let app = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                if let Err(e) = forward_pending_logs(&app).await {
                    tracing::warn!("syslog forwarder failed: {e}");
                }
            }
        });
    }
    // Hourly log rotation.
    {
        let app = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                let conn = app.db.lock().unwrap();
                let cfg = get_log_settings(&conn);
                if !cfg.rotate_enabled {
                    continue;
                }
                match rotate_logs(&conn, &cfg) {
                    Ok((old, trimmed)) if old + trimmed > 0 => log_op(
                        &conn,
                        "system",
                        "logs_rotate",
                        Some(&format!("removed {old} expired, {trimmed} over max_rows")),
                    ),
                    Ok(_) => {}
                    Err(e) => tracing::warn!("log rotation failed: {e}"),
                }
            }
        });
    }
}

// ============================================================================
// Router
// ============================================================================

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/time", get(server_time))
        .route(
            "/api/dual-auth/config",
            get(get_dual_auth_config).put(put_dual_auth_config),
        )
        .route("/api/dual-auth/requests", get(list_dual_auth_requests))
        .route(
            "/api/dual-auth/requests/{id}/approve",
            post(approve_dual_request),
        )
        .route(
            "/api/dual-auth/requests/{id}/reject",
            post(reject_dual_request),
        )
        .route(
            "/api/settings/ldap",
            get(get_ldap_settings).put(put_ldap_settings),
        )
        .route("/api/settings/ldap/test", post(test_ldap_settings))
        .route("/api/modes", get(list_modes_handler).post(add_mode))
        .route("/api/modes/active", get(active_mode_handler))
        .route("/api/modes/{id}", put(update_mode).delete(delete_mode))
        .route("/api/modes/{id}/activate", post(activate_mode_handler))
        .route(
            "/api/geofences",
            get(list_geofences_handler).post(add_geofence),
        )
        .route(
            "/api/geofences/{id}",
            put(update_geofence).delete(delete_geofence),
        )
        .route("/api/geofence/evaluate", post(evaluate_geofence))
        .route("/api/sites", get(list_sites).post(add_site))
        .route("/api/sites/failover", get(failover_sites))
        .route("/api/sites/version-check", post(check_sites_versions))
        .route("/api/sites/{id}", put(update_site).delete(delete_site))
        .route("/api/sites/{id}/ping", post(ping_site_handler))
        .route("/api/cameras/{id}/migrate", post(migrate_camera))
        .route(
            "/api/backup-targets",
            get(list_backup_targets).post(add_backup_target),
        )
        .route(
            "/api/backup-targets/{id}",
            put(update_backup_target).delete(delete_backup_target),
        )
        .route(
            "/api/backup-targets/{id}/run",
            post(run_backup_target_handler),
        )
        .route(
            "/api/archive-rules",
            get(list_archive_rules).post(add_archive_rule),
        )
        .route(
            "/api/archive-rules/{id}",
            put(update_archive_rule).delete(delete_archive_rule),
        )
        .route(
            "/api/archive-rules/{id}/run",
            post(run_archive_rule_handler),
        )
        .route("/api/logs/export", get(export_logs))
        .route(
            "/api/logs/settings",
            get(get_log_settings_handler).put(put_log_settings),
        )
        .route("/api/logs/rotate", post(rotate_logs_handler))
        .route("/api/logs/syslog/test", post(test_syslog_handler))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Datelike, TimeZone};

    fn mode(id: i64, name: &str, active: bool, schedule: &str) -> Mode {
        Mode {
            id,
            name: name.into(),
            description: String::new(),
            active,
            schedule: schedule.into(),
        }
    }

    #[test]
    fn haversine_and_nearest_geofence() {
        let d = haversine_m(0.0, 0.0, 1.0, 0.0);
        assert!((d - 111_194.9).abs() < 200.0, "d={d}");
        assert_eq!(haversine_m(10.0, 20.0, 10.0, 20.0), 0.0);
        let fences = vec![
            Geofence {
                id: 1,
                name: "home".into(),
                lat: 0.0,
                lon: 0.0,
                radius_m: 500.0,
                mode_inside: Some("Home".into()),
                mode_outside: Some("Away".into()),
                enabled: true,
            },
            Geofence {
                id: 2,
                name: "far".into(),
                lat: 5.0,
                lon: 5.0,
                radius_m: 1000.0,
                mode_inside: None,
                mode_outside: None,
                enabled: true,
            },
            Geofence {
                id: 3,
                name: "disabled".into(),
                lat: 0.0,
                lon: 0.0,
                radius_m: 1.0,
                mode_inside: Some("X".into()),
                mode_outside: None,
                enabled: false,
            },
        ];
        let hit = nearest_geofence(&fences, 0.001, 0.0).unwrap();
        assert_eq!(hit.fence_id, 1);
        assert!(hit.inside);
        assert_eq!(hit.mode.as_deref(), Some("Home"));
        let hit = nearest_geofence(&fences, 1.0, 0.0).unwrap();
        assert_eq!(hit.fence_id, 1);
        assert!(!hit.inside);
        assert_eq!(hit.mode.as_deref(), Some("Away"));
        assert!(nearest_geofence(&fences[2..], 0.0, 0.0).is_none());
    }

    #[test]
    fn scheduled_mode_choice_respects_manual_modes() {
        let monday_noon = Local.with_ymd_and_hms(2026, 1, 5, 12, 0, 0).unwrap();
        assert_eq!(monday_noon.weekday().num_days_from_monday(), 0);
        let mut sched: Vec<u8> = vec![b'0'; 336];
        sched[24] = b'1'; // Monday 12:00 slot
        let sched = String::from_utf8(sched).unwrap();

        // No active mode -> activate matching scheduled mode.
        let modes = vec![mode(1, "Home", false, &sched), mode(2, "Away", false, "")];
        assert_eq!(scheduled_mode_change(&modes, &monday_noon), Some(Some(1)));

        // Matching mode already active -> nothing to do.
        let modes = vec![mode(1, "Home", true, &sched), mode(2, "Away", false, "")];
        assert_eq!(scheduled_mode_change(&modes, &monday_noon), None);

        // A manually chosen mode is never overridden by a schedule.
        let modes = vec![mode(1, "Home", false, &sched), mode(2, "Away", true, "")];
        assert_eq!(scheduled_mode_change(&modes, &monday_noon), None);

        // Outside every scheduled window -> clear the scheduled active mode.
        let modes = vec![
            mode(1, "Late", true, &"0".repeat(336)),
            mode(2, "Night", false, &"0".repeat(336)),
        ];
        assert_eq!(scheduled_mode_change(&modes, &monday_noon), Some(None));

        // No scheduled modes at all -> leave everything alone.
        let modes = vec![mode(1, "Away", true, "")];
        assert_eq!(scheduled_mode_change(&modes, &monday_noon), None);
    }

    #[test]
    fn version_comparison_is_numeric() {
        assert_eq!(version_cmp("1.2.10", "1.2.9"), Ordering::Greater);
        assert_eq!(version_cmp("1.2", "1.2.0"), Ordering::Equal);
        assert_eq!(version_cmp("0.1.0", "0.10.0"), Ordering::Less);
        assert_eq!(version_cmp("v2.0.0", "2.0.0"), Ordering::Equal);
        assert_eq!(version_cmp("1.2.3-beta", "1.2.3"), Ordering::Equal);
    }

    #[test]
    fn sigv4_signing_key_and_signature_vector() {
        let sig = sigv4_signature(
            "testsecret",
            "eu-central-1",
            "20260102",
            b"AWS4-HMAC-SHA256\n20260102T030405Z\n20260102/eu-central-1/s3/aws4_request\n4f3c2b1a09",
        )
        .unwrap();
        assert_eq!(
            sig,
            "140d5ee75f322d28a6774fa1b96fc65add7a2470e86c89935c36e2f02e54b3c6"
        );
        let cr = aws_canonical_request(
            "PUT",
            "/bucket/a/b.txt",
            "host:example.com\nx-amz-date:20260102T030405Z\n",
            "host;x-amz-date",
            "UNSIGNED-PAYLOAD",
        );
        assert_eq!(
            cr,
            "PUT\n/bucket/a/b.txt\n\nhost:example.com\nx-amz-date:20260102T030405Z\n\nhost;x-amz-date\nUNSIGNED-PAYLOAD"
        );
        assert_eq!(encode_key("clips/a b.mp4"), "clips/a%20b.mp4");
    }

    #[test]
    fn backup_config_and_schedule_validation() {
        let webdav = validate_backup_config(
            "webdav",
            &BackupConfig {
                url: "https://dav.example.com/remote.php/dav/files/me/".into(),
                username: "me".into(),
                password: "pw".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            webdav.url,
            "https://dav.example.com/remote.php/dav/files/me"
        );
        assert!(
            validate_backup_config(
                "webdav",
                &BackupConfig {
                    url: "ftp://dav.example.com".into(),
                    ..Default::default()
                }
            )
            .is_err()
        );
        let s3 = validate_backup_config(
            "s3",
            &BackupConfig {
                region: "us-east-1".into(),
                bucket: "my-bucket".into(),
                access_key: "AKIA".into(),
                secret_key: "secret".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(s3.endpoint, "https://s3.us-east-1.amazonaws.com");
        assert!(
            validate_backup_config(
                "s3",
                &BackupConfig {
                    region: "us-east-1".into(),
                    bucket: "Bad Bucket".into(),
                    access_key: "AKIA".into(),
                    secret_key: "secret".into(),
                    ..Default::default()
                }
            )
            .is_err()
        );
        assert!(
            validate_backup_config(
                "azure",
                &BackupConfig {
                    account_url: "https://acct.blob.core.windows.net".into(),
                    container: "backups".into(),
                    sas_token: "?sv=2020&sig=x".into(),
                    ..Default::default()
                }
            )
            .is_ok()
        );
        assert!(
            validate_backup_config(
                "rsync",
                &BackupConfig {
                    destination: "--rsh=evil".into(),
                    ..Default::default()
                }
            )
            .is_err()
        );
        assert!(
            validate_backup_config(
                "rsync",
                &BackupConfig {
                    destination: "backup@nas:/volume1/rcam".into(),
                    prefix: "../escape".into(),
                    ..Default::default()
                }
            )
            .is_err()
        );
        assert_eq!(canonical_schedule_minutes("").unwrap(), "0");
        assert_eq!(canonical_schedule_minutes(" 1440 ").unwrap(), "1440");
        assert!(canonical_schedule_minutes("10081").is_err());
        assert!(canonical_schedule_minutes("daily").is_err());
    }

    #[test]
    fn interval_schedule_due_logic() {
        let now = DateTime::parse_from_rfc3339("2026-01-02T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert!(!interval_due(None, 0, now));
        assert!(interval_due(None, 30, now));
        assert!(!interval_due(Some("2026-01-02T11:45:00Z"), 30, now));
        assert!(interval_due(Some("2026-01-02T11:30:00Z"), 30, now));
        assert!(interval_due(Some("2026-01-02T11:00:00Z"), 30, now));
        assert!(!interval_due(Some("not-a-date"), 0, now));
    }

    #[test]
    fn archive_time_window_and_selection() {
        assert_eq!(parse_hhmm("09:30").unwrap(), 570);
        assert!(parse_hhmm("24:00").is_err());
        assert!(parse_hhmm("9:30").is_err());
        assert!(in_time_window(600, None, None));
        assert!(in_time_window(600, Some(540), Some(1020)));
        assert!(!in_time_window(1020, Some(540), Some(1020)));
        assert!(in_time_window(1380, Some(1320), Some(360)));
        assert!(in_time_window(300, Some(1320), Some(360)));
        assert!(!in_time_window(720, Some(1320), Some(360)));
        assert!(in_time_window(123, Some(600), Some(600)));

        let rec = |id: i64, cam: &str, at: &str, archived: bool| Recording {
            id,
            camera_id: cam.into(),
            path: format!("recordings/{cam}/{id}.mp4"),
            size: 10,
            started_at: at.into(),
            locked: false,
            stream: "main".into(),
            checksum: None,
            archived,
        };
        let recs = vec![
            rec(1, "c1", "2026-01-01T10:00:00Z", false),
            rec(2, "c1", "2026-01-01T10:00:00Z", true),
            rec(3, "c2", "2026-01-01T10:00:00Z", false),
            rec(4, "c1", "2026-01-01T11:00:00Z", false),
        ];
        let ts = |s: &str| DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc);
        let events = vec![
            (
                "c1".to_string(),
                "motion".to_string(),
                ts("2026-01-01T10:05:00Z"),
            ),
            (
                "c2".to_string(),
                "motion".to_string(),
                ts("2026-01-01T10:05:00Z"),
            ),
            (
                "c1".to_string(),
                "person".to_string(),
                ts("2026-01-01T10:06:00Z"),
            ),
            (
                "c1".to_string(),
                "motion".to_string(),
                ts("2026-01-01T10:10:01Z"),
            ),
        ];
        let rule = ArchiveRule {
            id: 1,
            name: "motion".into(),
            camera_id: Some("c1".into()),
            from_time: None,
            to_time: None,
            kinds: "motion".into(),
            target_id: 1,
            delete_local: false,
            schedule: "0".into(),
            enabled: true,
            last_run_at: None,
        };
        assert_eq!(select_archive_recordings(&recs, &events, &rule), vec![1]);
        // No kind filter: all non-archived c1 recordings (r4 is past the 600s window
        // only for kind matching, not when kinds is empty).
        let rule = ArchiveRule {
            kinds: String::new(),
            ..rule
        };
        assert_eq!(select_archive_recordings(&recs, &events, &rule), vec![1, 4]);
        assert_eq!(
            normalize_kinds(" Motion, motion, person ").unwrap(),
            "motion,person"
        );
        assert!(normalize_kinds("bad kind").is_err());
    }

    #[test]
    fn log_export_and_syslog_formatting() {
        let logs = vec![SystemLog {
            id: 7,
            at: "2026-01-02T03:04:05Z".into(),
            username: "admin".into(),
            action: "camera_add".into(),
            detail: Some("<script>alert(1)</script>\nline".into()),
        }];
        let html = logs_html(&logs);
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("<script>"));
        let xlsx = logs_xlsx(&logs).unwrap();
        assert_eq!(&xlsx[..2], b"PK");
        assert!(xlsx.len() > 500);
        let line = syslog_line(&logs[0]);
        assert!(line.starts_with(
            "<134>1 2026-01-02T03:04:05Z rcam rcam - 7 [rcam@0 action=\"camera_add\" user=\"admin\"] "
        ));
        assert!(!line.contains('\n'));
        assert!(line.contains("alert(1)"));
    }

    #[test]
    fn log_settings_validation() {
        let d = validate_log_settings(&LogSettings::default()).unwrap();
        assert_eq!(d.retention_days, 30);
        assert_eq!(d.syslog_port, 514);
        let bad = |cfg: LogSettings| validate_log_settings(&cfg).is_err();
        assert!(bad(LogSettings {
            retention_days: 3651,
            ..Default::default()
        }));
        assert!(bad(LogSettings {
            max_rows: -1,
            ..Default::default()
        }));
        assert!(bad(LogSettings {
            syslog_port: 0,
            ..Default::default()
        }));
        assert!(bad(LogSettings {
            syslog_protocol: "tls".into(),
            ..Default::default()
        }));
        assert!(bad(LogSettings {
            syslog_enabled: true,
            ..Default::default()
        }));
        let ok = validate_log_settings(&LogSettings {
            syslog_enabled: true,
            syslog_host: "syslog.local".into(),
            syslog_protocol: "TCP".into(),
            syslog_port: 1514,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(ok.syslog_protocol, "tcp");
        assert_eq!(ok.syslog_port, 1514);
    }

    #[test]
    fn site_validation_and_camera_payload() {
        let body = SiteBody {
            name: " Branch ".into(),
            api_url: "https://branch.example.com/".into(),
            token: "tok".into(),
            priority: 10,
            enabled: true,
        };
        let (name, api_url, token, prio) = validate_site(&body, "").unwrap();
        assert_eq!(name, "Branch");
        assert_eq!(api_url, "https://branch.example.com");
        assert_eq!(token, "tok");
        assert_eq!(prio, 10);
        // Masked secret input preserves the existing token.
        let mask = SiteBody {
            token: "********".into(),
            ..body
        };
        assert_eq!(validate_site(&mask, "keepme").unwrap().2, "keepme");
        let bad_url = SiteBody {
            api_url: "ftp://x".into(),
            token: String::new(),
            ..mask
        };
        assert!(validate_site(&bad_url, "").is_err());
    }
}

// @@TESTS@@
