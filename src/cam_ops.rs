use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::api::{
    ApiError, AppState, bad, log_op, require_camera_access, require_camera_priv, require_cap,
};
use crate::auth::{AuthUser, PRIV_ALL, PRIV_LIVE};
use crate::automation::Trigger;
use crate::db::{self, Camera};
use crate::{media, onvif};

type R<T> = std::result::Result<T, ApiError>;

// ---- vendor compatibility catalog ----

/// Open camera compatibility presets. Each preset documents the usual RTSP
/// URL layout for a vendor; ONVIF discovery and arbitrary RTSP URLs cover the
/// rest of the long tail without per-model certification.
pub const VENDOR_PRESETS: &[(&str, &str, &str)] = &[
    (
        "generic",
        "rtsp://{user}:{pass}@{host}:554/stream1",
        "Generic / any RTSP",
    ),
    ("onvif", "ONVIF Profile S GetStreamUri", "ONVIF Profile S"),
    (
        "axis",
        "rtsp://{user}:{pass}@{host}/axis-media/media.amp",
        "Axis",
    ),
    (
        "hikvision",
        "rtsp://{user}:{pass}@{host}:554/Streaming/Channels/101",
        "Hikvision / HiLook",
    ),
    (
        "dahua",
        "rtsp://{user}:{pass}@{host}:554/cam/realmonitor?channel=1&subtype=0",
        "Dahua / Amcrest",
    ),
    (
        "reolink",
        "rtsp://{user}:{pass}@{host}:554/h264Preview_01_main",
        "Reolink",
    ),
    (
        "uniview",
        "rtsp://{user}:{pass}@{host}:554/unicast/c1/s0/live",
        "Uniview",
    ),
    (
        "hanwha",
        "rtsp://{user}:{pass}@{host}:554/profile1/media.smp",
        "Hanwha / Wisenet",
    ),
    (
        "bosch",
        "rtsp://{user}:{pass}@{host}:554/rtsp_tunnel?h26x=4&line=1",
        "Bosch",
    ),
    (
        "panasonic",
        "rtsp://{user}:{pass}@{host}:554/MediaInput/h264",
        "Panasonic",
    ),
    (
        "vivotek",
        "rtsp://{user}:{pass}@{host}:554/live.sdp",
        "Vivotek",
    ),
    (
        "mobotix",
        "rtsp://{user}:{pass}@{host}:554/mxpeg",
        "Mobotix",
    ),
    (
        "foscam",
        "rtsp://{user}:{pass}@{host}:554/videoMain",
        "Foscam",
    ),
    (
        "tplink",
        "rtsp://{user}:{pass}@{host}:554/stream1",
        "TP-Link Tapo/VIGI",
    ),
    (
        "milesight",
        "rtsp://{user}:{pass}@{host}:554/main",
        "Milesight",
    ),
    ("tiandy", "rtsp://{user}:{pass}@{host}:554/1/1", "Tiandy"),
    (
        "xiongmai",
        "rtsp://{user}:{pass}@{host}:554/user=admin&password=&channel=1&stream=0.sdp",
        "Xiongmai / generic OEM",
    ),
    ("sony", "rtsp://{user}:{pass}@{host}:554/Video1", "Sony"),
    (
        "lorex",
        "rtsp://{user}:{pass}@{host}:554/cam/realmonitor?channel=1&subtype=0",
        "Lorex / Dahua OEM",
    ),
    (
        "interlogix",
        "rtsp://{user}:{pass}@{host}:554/Streaming/Channels/101",
        "Interlogix / Hikvision OEM",
    ),
];

pub fn compat_catalog() -> serde_json::Value {
    json!({
        "vendors": VENDOR_PRESETS.iter().map(|(id, template, label)| json!({
            "id": id, "label": label, "template": template,
            "vendors_event_map": {
                "axis_acap": "webhook/passthrough (provider events)",
                "hikvision_smart_events": "ONVIF LineDetector/FieldDetector/VehicleDetector",
                "dahua_ivs": "ONVIF CrossLine/Intrusion/HumanDetector",
            }
        })).collect::<Vec<_>>(),
        "ingest_schemes": ["rtsp", "rtsps", "rtmp", "rtmps", "http", "https"],
        "onvif": "Profile S (discovery, media, events pull point, PTZ)",
    })
}

// ---- small DB helpers ----

fn id_str() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

fn valid_name(s: &str, what: &str) -> R<String> {
    let t = s.trim();
    if t.is_empty() || t.chars().count() > 100 {
        return Err(bad(format!("{what} must be 1..=100 characters")));
    }
    Ok(t.to_string())
}

#[cfg(test)]
fn valid_schedule(input: &str, max_digit: u8) -> R<String> {
    let s = input.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    crate::schedule::validate_schedule(s, max_digit).map_err(|e| bad(e.to_string()))?;
    Ok(s.to_string())
}

fn opt_text(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

// ---- camera groups ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CameraGroup {
    pub id: String,
    pub name: String,
    pub description: String,
    pub created_at: String,
}

fn list_groups(conn: &Connection) -> anyhow::Result<Vec<CameraGroup>> {
    let mut stmt =
        conn.prepare("SELECT id, name, description, created_at FROM camera_groups ORDER BY name")?;
    let rows = stmt
        .query_map([], |r| {
            Ok(CameraGroup {
                id: r.get(0)?,
                name: r.get(1)?,
                description: r.get(2)?,
                created_at: r.get(3)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn get_group(conn: &Connection, id: &str) -> anyhow::Result<Option<CameraGroup>> {
    Ok(conn
        .query_row(
            "SELECT id, name, description, created_at FROM camera_groups WHERE id = ?1",
            params![id],
            |r| {
                Ok(CameraGroup {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    description: r.get(2)?,
                    created_at: r.get(3)?,
                })
            },
        )
        .optional()?)
}

#[derive(Deserialize)]
struct GroupBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
}

async fn list_groups_handler(
    State(app): State<Arc<AppState>>,
    Extension(_user): Extension<AuthUser>,
) -> R<Json<Vec<CameraGroup>>> {
    let conn = app.db.lock().unwrap();
    Ok(Json(list_groups(&conn)?))
}

async fn add_group(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<GroupBody>,
) -> R<(StatusCode, Json<CameraGroup>)> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let name = valid_name(&req.name, "group name")?;
    let description = req.description.trim().chars().take(500).collect::<String>();
    let id = id_str();
    let conn = app.db.lock().unwrap();
    conn.execute(
        "INSERT INTO camera_groups (id, name, description, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![id, name, description, db::now()],
    )?;
    log_op(&conn, &user.username, "group_add", Some(&name));
    Ok((
        StatusCode::CREATED,
        Json(get_group(&conn, &id)?.ok_or_else(|| bad("group vanished"))?),
    ))
}

async fn update_group(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(req): Json<GroupBody>,
) -> R<Json<CameraGroup>> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let conn = app.db.lock().unwrap();
    if get_group(&conn, &id)?.is_none() {
        return Err(ApiError::NotFound("group not found".into()));
    }
    let name = valid_name(&req.name, "group name")?;
    let description = req.description.trim().chars().take(500).collect::<String>();
    conn.execute(
        "UPDATE camera_groups SET name = ?1, description = ?2 WHERE id = ?3",
        params![name, description, id],
    )?;
    log_op(&conn, &user.username, "group_update", Some(&id));
    Ok(Json(
        get_group(&conn, &id)?.ok_or_else(|| bad("group vanished"))?,
    ))
}

async fn delete_group(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let conn = app.db.lock().unwrap();
    let n = conn.execute("DELETE FROM camera_groups WHERE id = ?1", params![id])?;
    if n == 0 {
        return Err(ApiError::NotFound("group not found".into()));
    }
    conn.execute(
        "UPDATE cameras SET group_id = NULL WHERE group_id = ?1",
        params![id],
    )?;
    log_op(&conn, &user.username, "group_delete", Some(&id));
    Ok(StatusCode::NO_CONTENT)
}

// ---- privacy masks + video filters ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyMask {
    pub id: i64,
    pub camera_id: String,
    pub name: String,
    /// Normalized 0..=1 frame coordinates of the top-left corner + size.
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
    /// Dynamic masks are only painted while analytics sees a person.
    pub dynamic: bool,
    pub blur: bool,
}

pub fn masks_for_camera(conn: &Connection, camera_id: &str) -> anyhow::Result<Vec<PrivacyMask>> {
    let mut stmt = conn.prepare(
        "SELECT id, camera_id, name, x, y, w, h, dynamic, blur FROM privacy_masks WHERE camera_id = ?1 ORDER BY id",
    )?;
    let rows = stmt
        .query_map(params![camera_id], |r| {
            Ok(PrivacyMask {
                id: r.get(0)?,
                camera_id: r.get(1)?,
                name: r.get(2)?,
                x: r.get(3)?,
                y: r.get(4)?,
                w: r.get(5)?,
                h: r.get(6)?,
                dynamic: r.get::<_, i64>(7)? != 0,
                blur: r.get::<_, i64>(8)? != 0,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn get_mask(conn: &Connection, id: i64) -> anyhow::Result<Option<PrivacyMask>> {
    Ok(conn
        .query_row(
            "SELECT id, camera_id, name, x, y, w, h, dynamic, blur FROM privacy_masks WHERE id = ?1",
            params![id],
            |r| {
                Ok(PrivacyMask {
                    id: r.get(0)?,
                    camera_id: r.get(1)?,
                    name: r.get(2)?,
                    x: r.get(3)?,
                    y: r.get(4)?,
                    w: r.get(5)?,
                    h: r.get(6)?,
                    dynamic: r.get::<_, i64>(7)? != 0,
                    blur: r.get::<_, i64>(8)? != 0,
                })
            },
        )
        .optional()?)
}

fn validate_mask_rect(x: f64, y: f64, w: f64, h: f64) -> R<()> {
    let ok = [x, y, w, h].iter().all(|v| v.is_finite())
        && (0.0..=1.0).contains(&x)
        && (0.0..=1.0).contains(&y)
        && w > 0.0
        && h > 0.0
        && x + w <= 1.0001
        && y + h <= 1.0001;
    if !ok {
        return Err(bad(
            "mask rectangle must be normalized 0..=1 with positive w/h inside the frame",
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
struct MaskBody {
    #[serde(default)]
    name: String,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
    #[serde(default)]
    dynamic: bool,
    #[serde(default)]
    blur: bool,
}

async fn list_masks(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
) -> R<Json<Vec<PrivacyMask>>> {
    let conn = app.db.lock().unwrap();
    require_camera_access(&conn, &user, &id)?;
    Ok(Json(masks_for_camera(&conn, &id)?))
}

async fn add_mask(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(cam_id): Path<String>,
    Json(req): Json<MaskBody>,
) -> R<(StatusCode, Json<PrivacyMask>)> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    validate_mask_rect(req.x, req.y, req.w, req.h)?;
    let name = req.name.trim().chars().take(100).collect::<String>();
    let conn = app.db.lock().unwrap();
    require_camera_access(&conn, &user, &cam_id)?;
    conn.execute(
        "INSERT INTO privacy_masks (camera_id, name, x, y, w, h, dynamic, blur) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![cam_id, name, req.x, req.y, req.w, req.h, req.dynamic as i64, req.blur as i64],
    )?;
    let id = conn.last_insert_rowid();
    log_op(
        &conn,
        &user.username,
        "mask_add",
        Some(&format!("{cam_id}/{id}")),
    );
    Ok((
        StatusCode::CREATED,
        Json(get_mask(&conn, id)?.ok_or_else(|| bad("mask vanished"))?),
    ))
}

async fn update_mask(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(req): Json<MaskBody>,
) -> R<Json<PrivacyMask>> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    validate_mask_rect(req.x, req.y, req.w, req.h)?;
    let conn = app.db.lock().unwrap();
    let mask = get_mask(&conn, id)?.ok_or_else(|| ApiError::NotFound("mask not found".into()))?;
    require_camera_access(&conn, &user, &mask.camera_id)?;
    let name = req.name.trim().chars().take(100).collect::<String>();
    conn.execute(
        "UPDATE privacy_masks SET name = ?1, x = ?2, y = ?3, w = ?4, h = ?5, dynamic = ?6, blur = ?7 WHERE id = ?8",
        params![name, req.x, req.y, req.w, req.h, req.dynamic as i64, req.blur as i64, id],
    )?;
    log_op(&conn, &user.username, "mask_update", Some(&format!("{id}")));
    Ok(Json(
        get_mask(&conn, id)?.ok_or_else(|| bad("mask vanished"))?,
    ))
}

async fn delete_mask(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let conn = app.db.lock().unwrap();
    let mask = get_mask(&conn, id)?.ok_or_else(|| ApiError::NotFound("mask not found".into()))?;
    require_camera_access(&conn, &user, &mask.camera_id)?;
    conn.execute("DELETE FROM privacy_masks WHERE id = ?1", params![id])?;
    log_op(&conn, &user.username, "mask_delete", Some(&format!("{id}")));
    Ok(StatusCode::NO_CONTENT)
}

fn drawtext_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace(':', "\\:")
        .replace(['\'', '%'], "")
}

/// Build the ffmpeg `-vf` chain for snapshots/live: fisheye dewarp, privacy
/// masks (static always; dynamic only while a person is detected), and OSD
/// text overlays (camera name, clock, position).
pub fn vf_for_camera(cam: &Camera, masks: &[PrivacyMask], dynamic_active: bool) -> Option<String> {
    let mut filters: Vec<String> = Vec::new();
    let fisheye = cam.fisheye_mode.trim();
    if !fisheye.is_empty() {
        let proj = match fisheye {
            "fisheye" => "fisheye",
            "equirect" => "equirect",
            "panorama" => "fisheye",
            other => other,
        };
        if proj.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            filters.push(format!("v360={proj}:flat"));
        }
    }
    for m in masks {
        if m.dynamic && !dynamic_active {
            continue;
        }
        filters.push(format!(
            "drawbox=x=iw*{:.4}:y=ih*{:.4}:w=iw*{:.4}:h=ih*{:.4}:color=black@1:t=fill",
            m.x, m.y, m.w, m.h
        ));
    }
    let position = cam.osd_position.as_str();
    let (x, y) = match position {
        "top-right" => ("w-tw-10", "10"),
        "bottom-left" => ("10", "h-th-10"),
        "bottom-right" => ("w-tw-10", "h-th-10"),
        _ => ("10", "10"),
    };
    let mut lines: Vec<String> = Vec::new();
    if cam.osd_show_name {
        lines.push(format!(
            "drawtext=text='{}':x={x}:y={y}:fontsize=16:fontcolor=white:box=1:boxcolor=black@0.6",
            drawtext_escape(&cam.name)
        ));
    }
    let y2 = format!("{y}+{}", if cam.osd_show_name { 20 } else { 0 });
    if cam.osd_show_time {
        lines.push(format!("drawtext=text='%{{localtime\\:%Y-%m-%d %H\\:%M\\:%S}}':x={x}:y={y2}:fontsize=16:fontcolor=white:box=1:boxcolor=black@0.6"));
    }
    let y3 = format!("{y2}+20");
    if cam.osd_show_position {
        let pos = drawtext_escape(position);
        lines.push(format!("drawtext=text='{pos}':x={x}:y={y3}:fontsize=14:fontcolor=white:box=1:boxcolor=black@0.6"));
    }
    filters.extend(lines);
    (!filters.is_empty()).then(|| filters.join(","))
}

/// True if analytics recorded a person (or intrusion) on `camera_id` within
/// `secs` seconds — drives dynamic privacy masks.
pub fn dynamic_mask_active(conn: &Connection, camera_id: &str, secs: i64) -> bool {
    let cutoff = (Utc::now() - chrono::Duration::seconds(secs.max(1)))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM events WHERE camera_id = ?1 AND kind IN ('person','analytics','intrusion') AND created_at >= ?2)",
        params![camera_id, cutoff],
        |r| r.get::<_, i64>(0),
    )
    .map(|v| v != 0)
    .unwrap_or(false)
}

// ---- layouts ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Layout {
    pub id: i64,
    pub name: String,
    /// custom | alert | group | rotation
    pub kind: String,
    pub cols: i64,
    pub rows: i64,
    pub camera_ids: Vec<String>,
    pub group_id: Option<String>,
    pub alert_kinds: Vec<String>,
    pub rotation_seconds: i64,
    pub owner_id: Option<i64>,
    pub created_at: String,
}

fn row_to_layout(r: &rusqlite::Row) -> rusqlite::Result<Layout> {
    let cams: String = r.get(5)?;
    let kinds: String = r.get(7)?;
    Ok(Layout {
        id: r.get(0)?,
        name: r.get(1)?,
        kind: r.get(2)?,
        cols: r.get(3)?,
        rows: r.get(4)?,
        camera_ids: serde_json::from_str(&cams).unwrap_or_default(),
        group_id: r.get(6)?,
        alert_kinds: serde_json::from_str(&kinds).unwrap_or_default(),
        rotation_seconds: r.get(8)?,
        owner_id: r.get(9)?,
        created_at: r.get(10)?,
    })
}

fn list_layouts(conn: &Connection) -> anyhow::Result<Vec<Layout>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, kind, cols, rows, camera_ids, group_id, alert_kinds, rotation_seconds, owner_id, created_at FROM layouts ORDER BY id",
    )?;
    let rows = stmt
        .query_map([], row_to_layout)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn get_layout(conn: &Connection, id: i64) -> anyhow::Result<Option<Layout>> {
    Ok(conn
        .query_row(
            "SELECT id, name, kind, cols, rows, camera_ids, group_id, alert_kinds, rotation_seconds, owner_id, created_at FROM layouts WHERE id = ?1",
            params![id],
            row_to_layout,
        )
        .optional()?)
}

#[derive(Deserialize)]
struct LayoutBody {
    #[serde(default)]
    name: String,
    #[serde(default = "default_kind")]
    kind: String,
    #[serde(default = "default_cols")]
    cols: i64,
    #[serde(default = "default_cols")]
    rows: i64,
    #[serde(default)]
    camera_ids: Vec<String>,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default)]
    alert_kinds: Vec<String>,
    #[serde(default)]
    rotation_seconds: i64,
}

fn default_kind() -> String {
    "custom".into()
}
fn default_cols() -> i64 {
    2
}

fn validate_layout(
    conn: &Connection,
    b: &LayoutBody,
) -> R<(String, String, Vec<String>, Vec<String>)> {
    let name = valid_name(&b.name, "layout name")?;
    let kind = b.kind.trim().to_string();
    if !matches!(kind.as_str(), "custom" | "alert" | "group" | "rotation") {
        return Err(bad("kind must be custom, alert, group or rotation"));
    }
    if !(1..=16).contains(&b.cols) || !(1..=16).contains(&b.rows) || b.cols * b.rows > 100 {
        return Err(bad("grid must be 1..=16 per axis and at most 100 channels"));
    }
    if b.camera_ids.len() > 100 {
        return Err(bad("a layout holds at most 100 channels"));
    }
    for c in &b.camera_ids {
        if db::get_camera(conn, c)?.is_none() {
            return Err(bad(format!("unknown camera: {c}")));
        }
    }
    if let Some(g) = b.group_id.as_deref()
        && get_group(conn, g)?.is_none()
    {
        return Err(bad("unknown camera group"));
    }
    if !(0..=3600).contains(&b.rotation_seconds) {
        return Err(bad("rotation_seconds must be 0..=3600"));
    }
    let kinds: Vec<String> = b
        .alert_kinds
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if kinds.len() > 32 || kinds.iter().any(|k| k.chars().count() > 50) {
        return Err(bad("too many or too long alert kinds"));
    }
    Ok((name, kind, b.camera_ids.clone(), kinds))
}

async fn list_layouts_handler(
    State(app): State<Arc<AppState>>,
    Extension(_user): Extension<AuthUser>,
) -> R<Json<Vec<Layout>>> {
    let conn = app.db.lock().unwrap();
    Ok(Json(list_layouts(&conn)?))
}

async fn add_layout(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<LayoutBody>,
) -> R<(StatusCode, Json<Layout>)> {
    let conn = app.db.lock().unwrap();
    let (name, kind, cams, kinds) = validate_layout(&conn, &req)?;
    conn.execute(
        "INSERT INTO layouts (name, kind, cols, rows, camera_ids, group_id, alert_kinds, rotation_seconds, owner_id, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![
            name,
            kind,
            req.cols,
            req.rows,
            serde_json::to_string(&cams)?,
            opt_text(req.group_id),
            serde_json::to_string(&kinds)?,
            req.rotation_seconds,
            user.id,
            db::now()
        ],
    )?;
    let id = conn.last_insert_rowid();
    log_op(
        &conn,
        &user.username,
        "layout_add",
        Some(&format!("{name} ({id})")),
    );
    Ok((
        StatusCode::CREATED,
        Json(get_layout(&conn, id)?.ok_or_else(|| bad("layout vanished"))?),
    ))
}

async fn update_layout(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(req): Json<LayoutBody>,
) -> R<Json<Layout>> {
    let conn = app.db.lock().unwrap();
    let existing =
        get_layout(&conn, id)?.ok_or_else(|| ApiError::NotFound("layout not found".into()))?;
    if existing.owner_id != Some(user.id) && !user.role.can_manage_system() {
        return Err(ApiError::Forbidden(
            "cannot modify another user's layout".into(),
        ));
    }
    let (name, kind, cams, kinds) = validate_layout(&conn, &req)?;
    conn.execute(
        "UPDATE layouts SET name=?1, kind=?2, cols=?3, rows=?4, camera_ids=?5, group_id=?6, alert_kinds=?7, rotation_seconds=?8 WHERE id=?9",
        params![
            name,
            kind,
            req.cols,
            req.rows,
            serde_json::to_string(&cams)?,
            opt_text(req.group_id),
            serde_json::to_string(&kinds)?,
            req.rotation_seconds,
            id
        ],
    )?;
    log_op(
        &conn,
        &user.username,
        "layout_update",
        Some(&format!("{id}")),
    );
    Ok(Json(
        get_layout(&conn, id)?.ok_or_else(|| bad("layout vanished"))?,
    ))
}

async fn delete_layout(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    let conn = app.db.lock().unwrap();
    let existing =
        get_layout(&conn, id)?.ok_or_else(|| ApiError::NotFound("layout not found".into()))?;
    if existing.owner_id != Some(user.id) && !user.role.can_manage_system() {
        return Err(ApiError::Forbidden(
            "cannot delete another user's layout".into(),
        ));
    }
    conn.execute("DELETE FROM layouts WHERE id = ?1", params![id])?;
    log_op(
        &conn,
        &user.username,
        "layout_delete",
        Some(&format!("{id}")),
    );
    Ok(StatusCode::NO_CONTENT)
}

// ---- I/O channels ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IoChannel {
    pub id: i64,
    pub camera_id: Option<String>,
    pub name: String,
    /// input | output
    pub kind: String,
    pub state: bool,
    pub url: String,
    pub token: String,
    pub created_at: String,
}

fn row_to_io(r: &rusqlite::Row) -> rusqlite::Result<IoChannel> {
    Ok(IoChannel {
        id: r.get(0)?,
        camera_id: r.get(1)?,
        name: r.get(2)?,
        kind: r.get(3)?,
        state: r.get::<_, i64>(4)? != 0,
        url: r.get(5)?,
        token: r.get(6)?,
        created_at: r.get(7)?,
    })
}

fn list_io(conn: &Connection) -> anyhow::Result<Vec<IoChannel>> {
    let mut stmt = conn.prepare(
        "SELECT id, camera_id, name, kind, state, url, token, created_at FROM io_channels ORDER BY id",
    )?;
    let rows = stmt
        .query_map([], row_to_io)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn get_io(conn: &Connection, id: i64) -> anyhow::Result<Option<IoChannel>> {
    Ok(conn
        .query_row(
            "SELECT id, camera_id, name, kind, state, url, token, created_at FROM io_channels WHERE id = ?1",
            params![id],
            row_to_io,
        )
        .optional()?)
}

fn get_io_by_token(conn: &Connection, token: &str) -> anyhow::Result<Option<IoChannel>> {
    Ok(conn
        .query_row(
            "SELECT id, camera_id, name, kind, state, url, token, created_at FROM io_channels WHERE token = ?1",
            params![token],
            row_to_io,
        )
        .optional()?)
}

#[derive(Deserialize)]
struct IoBody {
    #[serde(default)]
    camera_id: Option<String>,
    #[serde(default)]
    name: String,
    #[serde(default = "default_io_kind")]
    kind: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    state: bool,
}

fn default_io_kind() -> String {
    "output".into()
}

async fn list_io_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Vec<IoChannel>>> {
    let conn = app.db.lock().unwrap();
    let mut rows = list_io(&conn)?;
    if !user.role.can_manage_cameras() {
        for r in &mut rows {
            r.url = crate::security_ops::redact_url(&r.url);
            r.token.clear();
        }
    }
    Ok(Json(rows))
}

async fn add_io(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<IoBody>,
) -> R<(StatusCode, Json<IoChannel>)> {
    require_cap(&user, user.role.can_manage_cameras(), "I/O channels")?;
    let name = valid_name(&req.name, "I/O name")?;
    let kind = req.kind.trim().to_string();
    if !matches!(kind.as_str(), "input" | "output") {
        return Err(bad("kind must be input or output"));
    }
    let url = req.url.trim().to_string();
    if !url.is_empty() && !crate::api::valid_http_url(&url) {
        return Err(bad("url must be http:// or https://"));
    }
    let conn = app.db.lock().unwrap();
    if let Some(cid) = req.camera_id.as_deref()
        && db::get_camera(&conn, cid)?.is_none()
    {
        return Err(bad("unknown camera"));
    }
    let token = id_str();
    conn.execute(
        "INSERT INTO io_channels (camera_id, name, kind, state, url, token, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![
            opt_text(req.camera_id),
            name,
            kind,
            req.state as i64,
            url,
            token,
            db::now()
        ],
    )?;
    let id = conn.last_insert_rowid();
    log_op(
        &conn,
        &user.username,
        "io_add",
        Some(&format!("{name} ({id})")),
    );
    Ok((
        StatusCode::CREATED,
        Json(get_io(&conn, id)?.ok_or_else(|| bad("io vanished"))?),
    ))
}

async fn update_io(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(req): Json<IoBody>,
) -> R<Json<IoChannel>> {
    require_cap(&user, user.role.can_manage_cameras(), "I/O channels")?;
    let name = valid_name(&req.name, "I/O name")?;
    let kind = req.kind.trim().to_string();
    if !matches!(kind.as_str(), "input" | "output") {
        return Err(bad("kind must be input or output"));
    }
    let url = req.url.trim().to_string();
    if !url.is_empty() && !crate::api::valid_http_url(&url) {
        return Err(bad("url must be http:// or https://"));
    }
    let conn = app.db.lock().unwrap();
    let existing =
        get_io(&conn, id)?.ok_or_else(|| ApiError::NotFound("I/O channel not found".into()))?;
    if let Some(cid) = req.camera_id.as_deref()
        && db::get_camera(&conn, cid)?.is_none()
    {
        return Err(bad("unknown camera"));
    }
    conn.execute(
        "UPDATE io_channels SET camera_id=?1, name=?2, kind=?3, state=?4, url=?5 WHERE id=?6",
        params![
            opt_text(req.camera_id).or(existing.camera_id),
            name,
            kind,
            req.state as i64,
            url,
            id
        ],
    )?;
    log_op(&conn, &user.username, "io_update", Some(&format!("{id}")));
    Ok(Json(get_io(&conn, id)?.ok_or_else(|| bad("io vanished"))?))
}

async fn delete_io(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_cameras(), "I/O channels")?;
    let conn = app.db.lock().unwrap();
    let n = conn.execute("DELETE FROM io_channels WHERE id = ?1", params![id])?;
    if n == 0 {
        return Err(ApiError::NotFound("I/O channel not found".into()));
    }
    log_op(&conn, &user.username, "io_delete", Some(&format!("{id}")));
    Ok(StatusCode::NO_CONTENT)
}

async fn trigger_io(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(req): Json<serde_json::Value>,
) -> R<Json<IoChannel>> {
    require_cap(&user, user.role.can_manage_cameras(), "I/O channels")?;
    let state = req.get("state").and_then(|v| v.as_bool()).unwrap_or(true);
    let ch = {
        let conn = app.db.lock().unwrap();
        let ch =
            get_io(&conn, id)?.ok_or_else(|| ApiError::NotFound("I/O channel not found".into()))?;
        conn.execute(
            "UPDATE io_channels SET state = ?1 WHERE id = ?2",
            params![state as i64, id],
        )?;
        log_op(
            &conn,
            &user.username,
            "io_trigger",
            Some(&format!("{} -> {}", ch.name, state)),
        );
        get_io(&conn, id)?.unwrap_or(ch)
    };
    dispatch_io(&app, &ch).await;
    Ok(Json(ch))
}

/// Public webhook trigger for an I/O channel (device alarm / relay input).
async fn io_hook(
    State(app): State<Arc<AppState>>,
    Path(token): Path<String>,
    Json(req): Json<serde_json::Value>,
) -> R<Json<IoChannel>> {
    let state = req.get("state").and_then(|v| v.as_bool()).unwrap_or(true);
    let ch = {
        let conn = app.db.lock().unwrap();
        let ch = get_io_by_token(&conn, &token)?
            .ok_or_else(|| ApiError::NotFound("I/O channel not found".into()))?;
        conn.execute(
            "UPDATE io_channels SET state = ?1 WHERE id = ?2",
            params![state as i64, ch.id],
        )?;
        log_op(
            &conn,
            "device",
            "io_input",
            Some(&format!("{} -> {state}", ch.name)),
        );
        get_io(&conn, ch.id)?.unwrap_or(ch)
    };
    dispatch_io(&app, &ch).await;
    Ok(Json(ch))
}

async fn dispatch_io(app: &AppState, ch: &IoChannel) {
    if let Some(cam) = ch.camera_id.clone() {
        let kind = if ch.kind == "input" {
            "io_input"
        } else {
            "io_output"
        };
        app.automation.send(Trigger::CameraEvent {
            camera_id: cam,
            kind: kind.into(),
        });
    }
    if !ch.url.is_empty() {
        let app_http = app.http.clone();
        let url = ch.url.clone();
        let body = json!({ "channel": ch.name, "kind": ch.kind, "state": ch.state });
        tokio::spawn(async move {
            if let Err(e) = app_http.post(&url).json(&body).send().await {
                tracing::debug!("io webhook {url} failed: {e}");
            }
        });
    }
}

// ---- interactive maps ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MapSite {
    pub id: i64,
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MapFloor {
    pub id: i64,
    pub site_id: i64,
    pub name: String,
    pub level: i64,
    pub image_url: String,
    pub tile_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MapMarker {
    pub id: i64,
    pub floor_id: i64,
    pub camera_id: Option<String>,
    pub label: String,
    pub x: f64,
    pub y: f64,
}

fn list_map_sites(conn: &Connection) -> anyhow::Result<Vec<MapSite>> {
    let mut stmt = conn.prepare("SELECT id, name, description FROM map_sites ORDER BY name")?;
    let rows = stmt
        .query_map([], |r| {
            Ok(MapSite {
                id: r.get(0)?,
                name: r.get(1)?,
                description: r.get(2)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn list_map_floors(conn: &Connection, site_id: i64) -> anyhow::Result<Vec<MapFloor>> {
    let mut stmt = conn.prepare(
        "SELECT id, site_id, name, level, image_url, tile_url FROM map_floors WHERE site_id = ?1 ORDER BY level, id",
    )?;
    let rows = stmt
        .query_map(params![site_id], |r| {
            Ok(MapFloor {
                id: r.get(0)?,
                site_id: r.get(1)?,
                name: r.get(2)?,
                level: r.get(3)?,
                image_url: r.get(4)?,
                tile_url: r.get(5)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn list_map_markers(conn: &Connection, floor_id: i64) -> anyhow::Result<Vec<MapMarker>> {
    let mut stmt = conn.prepare(
        "SELECT id, floor_id, camera_id, label, x, y FROM map_markers WHERE floor_id = ?1 ORDER BY id",
    )?;
    let rows = stmt
        .query_map(params![floor_id], |r| {
            Ok(MapMarker {
                id: r.get(0)?,
                floor_id: r.get(1)?,
                camera_id: r.get(2)?,
                label: r.get(3)?,
                x: r.get(4)?,
                y: r.get(5)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[derive(Deserialize)]
struct SiteBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
}

async fn list_sites_handler(
    State(app): State<Arc<AppState>>,
    Extension(_user): Extension<AuthUser>,
) -> R<Json<Vec<MapSite>>> {
    let conn = app.db.lock().unwrap();
    Ok(Json(list_map_sites(&conn)?))
}

async fn add_site(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<SiteBody>,
) -> R<(StatusCode, Json<MapSite>)> {
    let name = valid_name(&req.name, "site name")?;
    let conn = app.db.lock().unwrap();
    conn.execute(
        "INSERT INTO map_sites (name, description) VALUES (?1, ?2)",
        params![name, req.description.trim()],
    )?;
    let id = conn.last_insert_rowid();
    log_op(&conn, &user.username, "map_site_add", Some(&name));
    Ok((
        StatusCode::CREATED,
        Json(MapSite {
            id,
            name,
            description: req.description.trim().to_string(),
        }),
    ))
}

async fn update_site(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(req): Json<SiteBody>,
) -> R<Json<MapSite>> {
    let name = valid_name(&req.name, "site name")?;
    let conn = app.db.lock().unwrap();
    let n = conn.execute(
        "UPDATE map_sites SET name = ?1, description = ?2 WHERE id = ?3",
        params![name, req.description.trim(), id],
    )?;
    if n == 0 {
        return Err(ApiError::NotFound("map site not found".into()));
    }
    log_op(
        &conn,
        &user.username,
        "map_site_update",
        Some(&format!("{id}")),
    );
    Ok(Json(MapSite {
        id,
        name,
        description: req.description.trim().to_string(),
    }))
}

async fn delete_site(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    let conn = app.db.lock().unwrap();
    if conn.execute("DELETE FROM map_sites WHERE id = ?1", params![id])? == 0 {
        return Err(ApiError::NotFound("map site not found".into()));
    }
    let floors: Vec<i64> = {
        let mut stmt = conn.prepare("SELECT id FROM map_floors WHERE site_id = ?1")?;
        stmt.query_map(params![id], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for f in &floors {
        conn.execute("DELETE FROM map_markers WHERE floor_id = ?1", params![f])?;
    }
    conn.execute("DELETE FROM map_floors WHERE site_id = ?1", params![id])?;
    log_op(
        &conn,
        &user.username,
        "map_site_delete",
        Some(&format!("{id}")),
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct FloorBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    level: i64,
    #[serde(default)]
    image_url: String,
    #[serde(default)]
    tile_url: String,
}

fn valid_map_url(u: &str) -> R<String> {
    let u = u.trim().to_string();
    if u.is_empty() || u.starts_with('/') || crate::api::valid_http_url(&u) {
        Ok(u)
    } else {
        Err(bad("map image/tile URL must be relative or http(s)"))
    }
}

async fn list_floors(
    State(app): State<Arc<AppState>>,
    Extension(_user): Extension<AuthUser>,
    Path(site_id): Path<i64>,
) -> R<Json<Vec<MapFloor>>> {
    let conn = app.db.lock().unwrap();
    Ok(Json(list_map_floors(&conn, site_id)?))
}

async fn add_floor(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(site_id): Path<i64>,
    Json(req): Json<FloorBody>,
) -> R<(StatusCode, Json<MapFloor>)> {
    let name = valid_name(&req.name, "floor name")?;
    let image_url = valid_map_url(&req.image_url)?;
    let tile_url = valid_map_url(&req.tile_url)?;
    let conn = app.db.lock().unwrap();
    let exists: i64 = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM map_sites WHERE id = ?1)",
        params![site_id],
        |r| r.get(0),
    )?;
    if exists == 0 {
        return Err(ApiError::NotFound("map site not found".into()));
    }
    conn.execute(
        "INSERT INTO map_floors (site_id, name, level, image_url, tile_url) VALUES (?1,?2,?3,?4,?5)",
        params![site_id, name, req.level, image_url, tile_url],
    )?;
    let id = conn.last_insert_rowid();
    log_op(
        &conn,
        &user.username,
        "map_floor_add",
        Some(&format!("{site_id}/{name}")),
    );
    Ok((
        StatusCode::CREATED,
        Json(MapFloor {
            id,
            site_id,
            name,
            level: req.level,
            image_url,
            tile_url,
        }),
    ))
}

async fn delete_floor(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    let conn = app.db.lock().unwrap();
    if conn.execute("DELETE FROM map_floors WHERE id = ?1", params![id])? == 0 {
        return Err(ApiError::NotFound("map floor not found".into()));
    }
    conn.execute("DELETE FROM map_markers WHERE floor_id = ?1", params![id])?;
    log_op(
        &conn,
        &user.username,
        "map_floor_delete",
        Some(&format!("{id}")),
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct MarkerBody {
    #[serde(default)]
    camera_id: Option<String>,
    #[serde(default)]
    label: String,
    x: f64,
    y: f64,
}

async fn list_markers(
    State(app): State<Arc<AppState>>,
    Extension(_user): Extension<AuthUser>,
    Path(floor_id): Path<i64>,
) -> R<Json<Vec<MapMarker>>> {
    let conn = app.db.lock().unwrap();
    Ok(Json(list_map_markers(&conn, floor_id)?))
}

async fn add_marker(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(floor_id): Path<i64>,
    Json(req): Json<MarkerBody>,
) -> R<(StatusCode, Json<MapMarker>)> {
    if !req.x.is_finite()
        || !req.y.is_finite()
        || !(0.0..=1.0).contains(&req.x)
        || !(0.0..=1.0).contains(&req.y)
    {
        return Err(bad("marker x/y must be normalized 0..=1"));
    }
    let conn = app.db.lock().unwrap();
    let exists: i64 = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM map_floors WHERE id = ?1)",
        params![floor_id],
        |r| r.get(0),
    )?;
    if exists == 0 {
        return Err(ApiError::NotFound("map floor not found".into()));
    }
    if let Some(cid) = req.camera_id.as_deref()
        && db::get_camera(&conn, cid)?.is_none()
    {
        return Err(bad("unknown camera"));
    }
    let label = req.label.trim().chars().take(100).collect::<String>();
    let marker_cam = opt_text(req.camera_id);
    conn.execute(
        "INSERT INTO map_markers (floor_id, camera_id, label, x, y) VALUES (?1,?2,?3,?4,?5)",
        params![floor_id, marker_cam, label, req.x, req.y],
    )?;
    let id = conn.last_insert_rowid();
    log_op(
        &conn,
        &user.username,
        "map_marker_add",
        Some(&format!("{floor_id}/{id}")),
    );
    Ok((
        StatusCode::CREATED,
        Json(MapMarker {
            id,
            floor_id,
            camera_id: marker_cam,
            label,
            x: req.x,
            y: req.y,
        }),
    ))
}

async fn delete_marker(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    let conn = app.db.lock().unwrap();
    if conn.execute("DELETE FROM map_markers WHERE id = ?1", params![id])? == 0 {
        return Err(ApiError::NotFound("map marker not found".into()));
    }
    log_op(
        &conn,
        &user.username,
        "map_marker_delete",
        Some(&format!("{id}")),
    );
    Ok(StatusCode::NO_CONTENT)
}

// ---- ONVIF discovery / registration ----

#[derive(Deserialize)]
struct DiscoverBody {
    #[serde(default)]
    timeout_ms: Option<u64>,
}

async fn onvif_discover(
    Extension(user): Extension<AuthUser>,
    Json(req): Json<DiscoverBody>,
) -> R<Json<serde_json::Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let devices = onvif::discover(req.timeout_ms.unwrap_or(1000)).await;
    Ok(Json(json!({ "devices": devices })))
}

#[derive(Deserialize)]
struct ProbeBody {
    host: String,
    #[serde(default)]
    port: Option<i64>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
}

fn device_url_for(host: &str, port: Option<i64>) -> R<String> {
    let host = host.trim();
    if host.is_empty() {
        return Err(bad("host is required"));
    }
    if host.starts_with("http://") || host.starts_with("https://") {
        return Ok(host.trim_end_matches('/').to_string());
    }
    if host.contains("://") {
        return Err(bad("host must be a hostname/IP or http(s) URL"));
    }
    let port = port.unwrap_or(80);
    if !(1..=65535).contains(&port) {
        return Err(bad("port must be 1..=65535"));
    }
    Ok(format!("http://{host}:{port}/onvif/device_service"))
}

async fn onvif_probe(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<ProbeBody>,
) -> R<Json<serde_json::Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let url = device_url_for(&req.host, req.port)?;
    let username = req.username.unwrap_or_default();
    let password = req.password.unwrap_or_default();
    let creds = (!username.is_empty()).then_some((username.as_str(), password.as_str()));
    let info = onvif::probe_camera(&app.http, &url, creds)
        .await
        .map_err(|e| ApiError::BadGateway(format!("ONVIF probe failed: {e}")))?;
    Ok(Json(info))
}

#[derive(Deserialize)]
struct RegisterBody {
    #[serde(default)]
    name: String,
    host: String,
    #[serde(default)]
    port: Option<i64>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    profile_token: Option<String>,
    #[serde(default = "default_true")]
    recording: bool,
}

fn default_true() -> bool {
    true
}

async fn onvif_register(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<RegisterBody>,
) -> R<(StatusCode, Json<Camera>)> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let name = valid_name(&req.name, "camera name")?;
    let dev_url = device_url_for(&req.host, req.port)?;
    let username = req.username.clone().unwrap_or_default();
    let password = req.password.clone().unwrap_or_default();
    let creds = (!username.is_empty()).then_some((username.as_str(), password.as_str()));
    let info = onvif::probe_camera(&app.http, &dev_url, creds)
        .await
        .map_err(|e| ApiError::BadGateway(format!("ONVIF probe failed: {e}")))?;
    let media = info["capabilities"]["media"]
        .as_str()
        .unwrap_or(&dev_url)
        .to_string();
    let profiles = info["profiles"].as_array().cloned().unwrap_or_default();
    let chosen = req
        .profile_token
        .as_deref()
        .and_then(|t| profiles.iter().find(|p| p["token"] == t))
        .or_else(|| profiles.first())
        .ok_or_else(|| ApiError::BadGateway("ONVIF device reported no media profiles".into()))?;
    let token = chosen["token"]
        .as_str()
        .ok_or_else(|| ApiError::BadGateway("ONVIF profile has no token".into()))?
        .to_string();
    let mut stream_uri = onvif::get_stream_uri(&app.http, &media, &token, creds)
        .await
        .map_err(|e| ApiError::BadGateway(format!("ONVIF GetStreamUri failed: {e}")))?;
    if !username.is_empty()
        && let Ok(mut parsed) = reqwest::Url::parse(&stream_uri)
        && matches!(parsed.scheme(), "rtsp" | "rtsps")
        && parsed.username().is_empty()
    {
        let _ = parsed.set_username(&username);
        if !password.is_empty() {
            let _ = parsed.set_password(Some(&password));
        }
        stream_uri = parsed.to_string();
    }
    let id = uuid::Uuid::new_v4().to_string();
    {
        let conn = app.db.lock().unwrap();
        db::insert_camera(&conn, &id, &name, &stream_uri, req.recording)?;
        let onvif_user = opt_text(req.username.clone());
        let patch = db::CameraPatch {
            vendor: Some("onvif"),
            onvif_host: Some(Some(req.host.trim())),
            onvif_port: Some(req.port.or(Some(80))),
            onvif_username: Some(onvif_user.as_deref()),
            onvif_password: Some(password.as_str()),
            onvif_profile_token: Some(Some(&token)),
            onvif_events: Some(true),
            ..Default::default()
        };
        db::update_camera(&conn, &id, &patch)?;
        if !user.role.unrestricted_cameras() {
            db::grant_permission(&conn, user.id, &id, PRIV_ALL)?;
        }
        log_op(&conn, &user.username, "camera_add_onvif", Some(&name));
        let cam = db::get_camera(&conn, &id)?
            .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("camera vanished")))?;
        Ok((StatusCode::CREATED, Json(cam)))
    }
}

async fn camera_onvif_probe(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
) -> R<Json<serde_json::Value>> {
    let cam = {
        let conn = app.db.lock().unwrap();
        require_camera_access(&conn, &user, &id)?;
        db::get_camera(&conn, &id)?.ok_or_else(|| ApiError::NotFound("camera not found".into()))?
    };
    let dev_url =
        onvif::device_url(&cam).ok_or_else(|| bad("camera has no ONVIF host configured"))?;
    let creds = onvif::creds(&cam);
    let info = onvif::probe_camera(&app.http, &dev_url, creds)
        .await
        .map_err(|e| ApiError::BadGateway(format!("ONVIF probe failed: {e}")))?;
    Ok(Json(info))
}

// ---- PTZ ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtzPreset {
    pub id: i64,
    pub camera_id: String,
    pub name: String,
    pub token: String,
    pub pan: f64,
    pub tilt: f64,
    pub zoom: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtzPatrol {
    pub id: i64,
    pub camera_id: String,
    pub name: String,
    pub preset_ids: Vec<i64>,
    pub interval_seconds: i64,
    pub enabled: bool,
}

fn row_to_preset(r: &rusqlite::Row) -> rusqlite::Result<PtzPreset> {
    Ok(PtzPreset {
        id: r.get(0)?,
        camera_id: r.get(1)?,
        name: r.get(2)?,
        token: r.get(3)?,
        pan: r.get(4)?,
        tilt: r.get(5)?,
        zoom: r.get(6)?,
    })
}

fn list_presets(conn: &Connection, camera_id: &str) -> anyhow::Result<Vec<PtzPreset>> {
    let mut stmt = conn.prepare(
        "SELECT id, camera_id, name, token, pan, tilt, zoom FROM ptz_presets WHERE camera_id = ?1 ORDER BY id",
    )?;
    let rows = stmt
        .query_map(params![camera_id], row_to_preset)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub(crate) fn get_preset(conn: &Connection, id: i64) -> anyhow::Result<Option<PtzPreset>> {
    Ok(conn
        .query_row(
            "SELECT id, camera_id, name, token, pan, tilt, zoom FROM ptz_presets WHERE id = ?1",
            params![id],
            row_to_preset,
        )
        .optional()?)
}

fn row_to_patrol(r: &rusqlite::Row) -> rusqlite::Result<PtzPatrol> {
    let ids: String = r.get(3)?;
    Ok(PtzPatrol {
        id: r.get(0)?,
        camera_id: r.get(1)?,
        name: r.get(2)?,
        preset_ids: serde_json::from_str(&ids).unwrap_or_default(),
        interval_seconds: r.get(4)?,
        enabled: r.get::<_, i64>(5)? != 0,
    })
}

fn list_patrols(conn: &Connection, camera_id: &str) -> anyhow::Result<Vec<PtzPatrol>> {
    let mut stmt = conn.prepare(
        "SELECT id, camera_id, name, preset_ids, interval_seconds, enabled FROM ptz_patrols WHERE camera_id = ?1 ORDER BY id",
    )?;
    let rows = stmt
        .query_map(params![camera_id], row_to_patrol)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn get_patrol(conn: &Connection, id: i64) -> anyhow::Result<Option<PtzPatrol>> {
    Ok(conn
        .query_row(
            "SELECT id, camera_id, name, preset_ids, interval_seconds, enabled FROM ptz_patrols WHERE id = ?1",
            params![id],
            row_to_patrol,
        )
        .optional()?)
}

pub(crate) struct PtzCtx {
    pub ptz_url: String,
    pub profile: String,
    pub creds: Option<(String, String)>,
}

pub(crate) async fn resolve_ptz(app: &AppState, cam: &Camera) -> R<PtzCtx> {
    let dev = onvif::device_url(cam).ok_or_else(|| bad("camera has no ONVIF host configured"))?;
    let creds = onvif::creds(cam).map(|(u, p)| (u.to_string(), p.to_string()));
    let cred_refs = creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
    let ptz_url = onvif::service_url(&app.http, &dev, cred_refs, "ptz", "ptz_service")
        .await
        .map_err(|e| ApiError::BadGateway(format!("ONVIF PTZ service lookup failed: {e}")))?;
    let profile = match cam.onvif_profile_token.clone().filter(|t| !t.is_empty()) {
        Some(t) => t,
        None => {
            let media = onvif::service_url(&app.http, &dev, cred_refs, "media", "media_service")
                .await
                .map_err(|e| {
                    ApiError::BadGateway(format!("ONVIF media service lookup failed: {e}"))
                })?;
            let profiles = onvif::get_profiles(&app.http, &media, cred_refs)
                .await
                .map_err(|e| ApiError::BadGateway(format!("ONVIF GetProfiles failed: {e}")))?;
            profiles
                .first()
                .map(|p| p.token.clone())
                .ok_or_else(|| ApiError::BadGateway("ONVIF device has no media profile".into()))?
        }
    };
    Ok(PtzCtx {
        ptz_url,
        profile,
        creds,
    })
}

fn validate_ptz(v: &onvif::PtzVector) -> R<()> {
    let ok = [v.pan, v.tilt, v.zoom]
        .iter()
        .all(|x| x.is_finite() && (-1.0..=1.0).contains(x));
    if !ok {
        return Err(bad("pan/tilt/zoom must be finite numbers in -1..=1"));
    }
    Ok(())
}

fn load_cam_for_ptz(conn: &Connection, user: &AuthUser, id: &str) -> R<Camera> {
    let cam =
        db::get_camera(conn, id)?.ok_or_else(|| ApiError::NotFound("camera not found".into()))?;
    require_camera_priv(conn, user, id, PRIV_LIVE)?;
    Ok(cam)
}

async fn ptz_move(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(v): Json<onvif::PtzVector>,
) -> R<StatusCode> {
    validate_ptz(&v)?;
    let cam = {
        let conn = app.db.lock().unwrap();
        load_cam_for_ptz(&conn, &user, &id)?
    };
    let ctx = resolve_ptz(&app, &cam).await?;
    let creds = ctx.creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
    onvif::ptz_continuous(&app.http, &ctx.ptz_url, &ctx.profile, creds, v)
        .await
        .map_err(|e| ApiError::BadGateway(format!("PTZ move failed: {e}")))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn ptz_stop_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
) -> R<StatusCode> {
    let cam = {
        let conn = app.db.lock().unwrap();
        load_cam_for_ptz(&conn, &user, &id)?
    };
    let ctx = resolve_ptz(&app, &cam).await?;
    let creds = ctx.creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
    onvif::ptz_stop(&app.http, &ctx.ptz_url, &ctx.profile, creds)
        .await
        .map_err(|e| ApiError::BadGateway(format!("PTZ stop failed: {e}")))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn ptz_absolute(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(v): Json<onvif::PtzVector>,
) -> R<StatusCode> {
    validate_ptz(&v)?;
    let cam = {
        let conn = app.db.lock().unwrap();
        load_cam_for_ptz(&conn, &user, &id)?
    };
    let ctx = resolve_ptz(&app, &cam).await?;
    let creds = ctx.creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
    onvif::ptz_absolute(&app.http, &ctx.ptz_url, &ctx.profile, creds, v)
        .await
        .map_err(|e| ApiError::BadGateway(format!("PTZ absolute move failed: {e}")))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct AutoTrackBody {
    enabled: bool,
}

async fn ptz_auto_track(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(req): Json<AutoTrackBody>,
) -> R<Json<Camera>> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let conn = app.db.lock().unwrap();
    require_camera_access(&conn, &user, &id)?;
    let patch = db::CameraPatch {
        ptz_auto_track: Some(req.enabled),
        ..Default::default()
    };
    if !db::update_camera(&conn, &id, &patch)? {
        return Err(ApiError::NotFound("camera not found".into()));
    }
    log_op(
        &conn,
        &user.username,
        "ptz_auto_track",
        Some(&format!("{id}: {}", req.enabled)),
    );
    Ok(Json(
        db::get_camera(&conn, &id)?.ok_or_else(|| bad("camera vanished"))?,
    ))
}

async fn list_presets_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
) -> R<Json<Vec<PtzPreset>>> {
    let conn = app.db.lock().unwrap();
    require_camera_access(&conn, &user, &id)?;
    Ok(Json(list_presets(&conn, &id)?))
}

#[derive(Deserialize)]
struct PresetBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    pan: f64,
    #[serde(default)]
    tilt: f64,
    #[serde(default)]
    zoom: f64,
}

async fn add_preset(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(cam_id): Path<String>,
    Json(req): Json<PresetBody>,
) -> R<(StatusCode, Json<PtzPreset>)> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let name = valid_name(&req.name, "preset name")?;
    let vec = onvif::PtzVector {
        pan: req.pan,
        tilt: req.tilt,
        zoom: req.zoom,
    };
    validate_ptz(&vec)?;
    let cam = {
        let conn = app.db.lock().unwrap();
        require_camera_access(&conn, &user, &cam_id)?;
        db::get_camera(&conn, &cam_id)?
            .ok_or_else(|| ApiError::NotFound("camera not found".into()))?
    };
    let ctx = resolve_ptz(&app, &cam).await?;
    let creds = ctx.creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
    let token = onvif::ptz_set_preset(&app.http, &ctx.ptz_url, &ctx.profile, &name, None, creds)
        .await
        .map_err(|e| ApiError::BadGateway(format!("ONVIF SetPreset failed: {e}")))?;
    let token = if token.is_empty() { id_str() } else { token };
    let conn = app.db.lock().unwrap();
    conn.execute(
        "INSERT INTO ptz_presets (camera_id, name, token, pan, tilt, zoom) VALUES (?1,?2,?3,?4,?5,?6)",
        params![cam_id, name, token, req.pan, req.tilt, req.zoom],
    )?;
    let id = conn.last_insert_rowid();
    log_op(
        &conn,
        &user.username,
        "ptz_preset_add",
        Some(&format!("{cam_id}/{name}")),
    );
    Ok((
        StatusCode::CREATED,
        Json(get_preset(&conn, id)?.ok_or_else(|| bad("preset vanished"))?),
    ))
}

async fn delete_preset(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let (preset, cam) = {
        let conn = app.db.lock().unwrap();
        let preset =
            get_preset(&conn, id)?.ok_or_else(|| ApiError::NotFound("preset not found".into()))?;
        require_camera_access(&conn, &user, &preset.camera_id)?;
        let cam = db::get_camera(&conn, &preset.camera_id)?;
        (preset, cam)
    };
    if let Some(cam) = cam
        && let Ok(ctx) = resolve_ptz(&app, &cam).await
    {
        let creds = ctx.creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
        let _ =
            onvif::ptz_remove_preset(&app.http, &ctx.ptz_url, &ctx.profile, &preset.token, creds)
                .await;
    }
    let conn = app.db.lock().unwrap();
    conn.execute("DELETE FROM ptz_presets WHERE id = ?1", params![id])?;
    log_op(
        &conn,
        &user.username,
        "ptz_preset_delete",
        Some(&format!("{id}")),
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn goto_preset_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    let (preset, cam) = {
        let conn = app.db.lock().unwrap();
        let preset =
            get_preset(&conn, id)?.ok_or_else(|| ApiError::NotFound("preset not found".into()))?;
        let cam = load_cam_for_ptz(&conn, &user, &preset.camera_id)?;
        (preset, cam)
    };
    let ctx = resolve_ptz(&app, &cam).await?;
    let creds = ctx.creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
    onvif::ptz_goto_preset(&app.http, &ctx.ptz_url, &ctx.profile, &preset.token, creds)
        .await
        .map_err(|e| ApiError::BadGateway(format!("PTZ GotoPreset failed: {e}")))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct PatrolBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    preset_ids: Vec<i64>,
    #[serde(default = "default_interval")]
    interval_seconds: i64,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_interval() -> i64 {
    10
}

async fn list_patrols_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
) -> R<Json<Vec<PtzPatrol>>> {
    let conn = app.db.lock().unwrap();
    require_camera_access(&conn, &user, &id)?;
    Ok(Json(list_patrols(&conn, &id)?))
}

async fn add_patrol(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(cam_id): Path<String>,
    Json(req): Json<PatrolBody>,
) -> R<(StatusCode, Json<PtzPatrol>)> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let name = valid_name(&req.name, "patrol name")?;
    if !(1..=3600).contains(&req.interval_seconds) {
        return Err(bad("interval_seconds must be 1..=3600"));
    }
    if req.preset_ids.is_empty() || req.preset_ids.len() > 32 {
        return Err(bad("patrol needs 1..=32 presets"));
    }
    let conn = app.db.lock().unwrap();
    require_camera_access(&conn, &user, &cam_id)?;
    for pid in &req.preset_ids {
        let p = get_preset(&conn, *pid)?.ok_or_else(|| bad(format!("unknown preset {pid}")))?;
        if p.camera_id != cam_id {
            return Err(bad("preset belongs to another camera"));
        }
    }
    conn.execute(
        "INSERT INTO ptz_patrols (camera_id, name, preset_ids, interval_seconds, enabled) VALUES (?1,?2,?3,?4,?5)",
        params![
            cam_id,
            name,
            serde_json::to_string(&req.preset_ids)?,
            req.interval_seconds,
            req.enabled as i64
        ],
    )?;
    let id = conn.last_insert_rowid();
    log_op(
        &conn,
        &user.username,
        "ptz_patrol_add",
        Some(&format!("{cam_id}/{name}")),
    );
    Ok((
        StatusCode::CREATED,
        Json(get_patrol(&conn, id)?.ok_or_else(|| bad("patrol vanished"))?),
    ))
}

async fn update_patrol(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(req): Json<PatrolBody>,
) -> R<Json<PtzPatrol>> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let name = valid_name(&req.name, "patrol name")?;
    if !(1..=3600).contains(&req.interval_seconds) {
        return Err(bad("interval_seconds must be 1..=3600"));
    }
    if req.preset_ids.is_empty() || req.preset_ids.len() > 32 {
        return Err(bad("patrol needs 1..=32 presets"));
    }
    let conn = app.db.lock().unwrap();
    let p = get_patrol(&conn, id)?.ok_or_else(|| ApiError::NotFound("patrol not found".into()))?;
    require_camera_access(&conn, &user, &p.camera_id)?;
    for pid in &req.preset_ids {
        let pr = get_preset(&conn, *pid)?.ok_or_else(|| bad(format!("unknown preset {pid}")))?;
        if pr.camera_id != p.camera_id {
            return Err(bad("preset belongs to another camera"));
        }
    }
    conn.execute(
        "UPDATE ptz_patrols SET name=?1, preset_ids=?2, interval_seconds=?3, enabled=?4 WHERE id=?5",
        params![
            name,
            serde_json::to_string(&req.preset_ids)?,
            req.interval_seconds,
            req.enabled as i64,
            id
        ],
    )?;
    log_op(
        &conn,
        &user.username,
        "ptz_patrol_update",
        Some(&format!("{id}")),
    );
    Ok(Json(
        get_patrol(&conn, id)?.ok_or_else(|| bad("patrol vanished"))?,
    ))
}

async fn delete_patrol(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let conn = app.db.lock().unwrap();
    let p = get_patrol(&conn, id)?.ok_or_else(|| ApiError::NotFound("patrol not found".into()))?;
    require_camera_access(&conn, &user, &p.camera_id)?;
    conn.execute("DELETE FROM ptz_patrols WHERE id = ?1", params![id])?;
    log_op(
        &conn,
        &user.username,
        "ptz_patrol_delete",
        Some(&format!("{id}")),
    );
    Ok(StatusCode::NO_CONTENT)
}

/// PTZ worker: executes enabled patrols (cycling presets) and auto-tracking
/// (jumps to the first/`track` preset when motion or a person is seen).
pub fn spawn_worker(app: Arc<AppState>) {
    tokio::spawn(async move {
        let mut patrol_state: HashMap<i64, (Instant, usize)> = HashMap::new();
        let mut track_state: HashMap<String, Instant> = HashMap::new();
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let (patrols, cams): (Vec<PtzPatrol>, Vec<Camera>) = {
                let conn = app.db.lock().unwrap();
                let cams = db::list_cameras(&conn).unwrap_or_default();
                // Load all enabled patrols regardless of auto-track.
                let mut stmt = conn
                    .prepare("SELECT id, camera_id, name, preset_ids, interval_seconds, enabled FROM ptz_patrols WHERE enabled = 1")
                    .unwrap();
                let all: Vec<PtzPatrol> = stmt
                    .query_map([], row_to_patrol)
                    .map(|rows| rows.flatten().collect())
                    .unwrap_or_default();
                (all, cams)
            };
            for patrol in patrols {
                let Some(cam) = cams.iter().find(|c| c.id == patrol.camera_id) else {
                    continue;
                };
                let now = Instant::now();
                let due = patrol_state
                    .get(&patrol.id)
                    .map(|(last, _)| {
                        now.duration_since(*last)
                            >= Duration::from_secs(patrol.interval_seconds.clamp(1, 3600) as u64)
                    })
                    .unwrap_or(true);
                if !due || patrol.preset_ids.is_empty() {
                    continue;
                }
                let idx = patrol_state
                    .get(&patrol.id)
                    .map(|(_, i)| (i + 1) % patrol.preset_ids.len())
                    .unwrap_or(0);
                patrol_state.insert(patrol.id, (now, idx));
                let pid = patrol.preset_ids[idx];
                let preset = {
                    let conn = app.db.lock().unwrap();
                    get_preset(&conn, pid).ok().flatten()
                };
                if let (Some(preset), Ok(ctx)) = (preset, resolve_ptz(&app, cam).await) {
                    let creds = ctx.creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
                    let _ = onvif::ptz_goto_preset(
                        &app.http,
                        &ctx.ptz_url,
                        &ctx.profile,
                        &preset.token,
                        creds,
                    )
                    .await;
                }
            }
            for cam in cams.iter().filter(|c| c.ptz_auto_track) {
                if track_state
                    .get(&cam.id)
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(5))
                {
                    continue;
                }
                let recent = {
                    let conn = app.db.lock().unwrap();
                    let cutoff = (Utc::now() - chrono::Duration::seconds(4))
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                    conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM events WHERE camera_id = ?1 AND kind IN ('motion','person') AND created_at >= ?2)",
                        params![cam.id, cutoff],
                        |r| r.get::<_, i64>(0),
                    )
                    .map(|v| v != 0)
                    .unwrap_or(false)
                };
                if !recent {
                    continue;
                }
                track_state.insert(cam.id.clone(), Instant::now());
                let preset = {
                    let conn = app.db.lock().unwrap();
                    let list = list_presets(&conn, &cam.id).unwrap_or_default();
                    list.iter()
                        .find(|p| {
                            p.name.eq_ignore_ascii_case("track")
                                || p.name.eq_ignore_ascii_case("auto")
                        })
                        .or_else(|| list.first())
                        .cloned()
                };
                if let (Some(preset), Ok(ctx)) = (preset, resolve_ptz(&app, cam).await) {
                    let creds = ctx.creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
                    let _ = onvif::ptz_goto_preset(
                        &app.http,
                        &ctx.ptz_url,
                        &ctx.profile,
                        &preset.token,
                        creds,
                    )
                    .await;
                }
            }
        }
    });
}

// ---- batch import / export / IP scan ----

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct ImportRow {
    pub name: String,
    pub rtsp_url: String,
    pub retention_days: Option<i64>,
    pub schedule: Option<String>,
}

fn cell_text(d: &calamine::Data) -> String {
    match d {
        calamine::Data::String(s) => s.trim().to_string(),
        calamine::Data::Int(i) => i.to_string(),
        calamine::Data::Float(f) => {
            if (f.fract()).abs() < 1e-9 {
                (*f as i64).to_string()
            } else {
                f.to_string()
            }
        }
        calamine::Data::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

/// Parse camera rows from an XLSX/XLS/ODS workbook or a CSV body. Header row is
/// optional: recognized columns are name, rtsp_url, retention_days, schedule.
pub fn parse_import_bytes(bytes: &[u8]) -> std::result::Result<Vec<ImportRow>, String> {
    if bytes.is_empty() {
        return Err("empty import body".into());
    }
    let mut rows: Vec<Vec<String>> = Vec::new();
    let looks_csv = !bytes.starts_with(b"PK") && !bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]);
    if looks_csv {
        let text = String::from_utf8_lossy(bytes);
        for line in text.lines() {
            let line = line.trim().trim_start_matches('\u{feff}');
            if line.is_empty() {
                continue;
            }
            rows.push(
                line.split(',')
                    .map(|c| c.trim().trim_matches('"').to_string())
                    .collect(),
            );
        }
    } else {
        use calamine::Reader;
        let mut wb = calamine::open_workbook_auto_from_rs(std::io::Cursor::new(bytes.to_vec()))
            .map_err(|e| format!("unsupported spreadsheet: {e}"))?;
        let range = wb
            .worksheet_range_at(0)
            .ok_or("workbook has no sheets")?
            .map_err(|e| format!("reading first sheet: {e}"))?;
        for row in range.rows() {
            rows.push(row.iter().map(cell_text).collect());
        }
    }
    if rows.is_empty() {
        return Err("no rows found".into());
    }
    let mut idx_name = 0usize;
    let mut idx_url = 1usize;
    let mut idx_ret: Option<usize> = None;
    let mut idx_sched: Option<usize> = None;
    let first: Vec<String> = rows[0].iter().map(|s| s.to_ascii_lowercase()).collect();
    let has_header = first
        .iter()
        .any(|c| c == "name" || c == "rtsp_url" || c == "url");
    if has_header {
        for (i, h) in first.iter().enumerate() {
            match h.as_str() {
                "name" | "camera" | "camera_name" => idx_name = i,
                "rtsp_url" | "url" | "stream_url" | "rtsp" => idx_url = i,
                "retention_days" | "retention" => idx_ret = Some(i),
                "schedule" => idx_sched = Some(i),
                _ => {}
            }
        }
        if !first
            .iter()
            .any(|h| matches!(h.as_str(), "name" | "camera" | "camera_name"))
        {
            idx_name = 0;
        }
        if !first
            .iter()
            .any(|h| matches!(h.as_str(), "rtsp_url" | "url" | "stream_url" | "rtsp"))
        {
            idx_url = 1;
        }
        rows.remove(0);
    }
    let mut out = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let name = row
            .get(idx_name)
            .cloned()
            .unwrap_or_default()
            .trim()
            .to_string();
        let url = row
            .get(idx_url)
            .cloned()
            .unwrap_or_default()
            .trim()
            .to_string();
        if name.is_empty() && url.is_empty() {
            continue;
        }
        if name.is_empty() || name.chars().count() > 100 {
            return Err(format!("row {}: name must be 1..=100 characters", i + 2));
        }
        if !media::valid_source_url(&url) || url.len() > 500 {
            return Err(format!(
                "row {}: rtsp_url must be a valid rtsp(s)/rtmp(s)/http(s) URL",
                i + 2
            ));
        }
        let retention_days = idx_ret
            .and_then(|i| row.get(i))
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|d| (1..=3650).contains(d));
        let schedule = idx_sched
            .and_then(|i| row.get(i))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(s) = &schedule {
            crate::schedule::validate_schedule(s, 2).map_err(|e| format!("row {}: {e}", i + 2))?;
        }
        out.push(ImportRow {
            name,
            rtsp_url: url,
            retention_days,
            schedule,
        });
    }
    if out.len() > 1000 {
        return Err("at most 1000 cameras per import".into());
    }
    Ok(out)
}

#[derive(Deserialize)]
struct ImportQuery {
    #[serde(default)]
    dry_run: bool,
}

async fn import_cameras(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<ImportQuery>,
    body: Bytes,
) -> R<Json<serde_json::Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let rows = parse_import_bytes(&body).map_err(bad)?;
    if q.dry_run {
        return Ok(Json(json!({ "rows": rows })));
    }
    let conn = app.db.lock().unwrap();
    let mut added = Vec::new();
    let mut errors = Vec::new();
    for row in rows {
        if db::list_cameras(&conn)?.iter().any(|c| c.name == row.name) {
            errors.push(format!("{}: duplicate name", row.name));
            continue;
        }
        let id = uuid::Uuid::new_v4().to_string();
        match db::insert_camera(&conn, &id, &row.name, &row.rtsp_url, true) {
            Ok(()) => {
                let patch = db::CameraPatch {
                    retention_days: row.retention_days.filter(|d| *d > 0).map(Some),
                    schedule: row.schedule.as_deref().map(Some),
                    ..Default::default()
                };
                db::update_camera(&conn, &id, &patch)?;
                if !user.role.unrestricted_cameras() {
                    db::grant_permission(&conn, user.id, &id, PRIV_ALL)?;
                }
                added.push(row.name);
            }
            Err(e) => errors.push(format!("{}: {e}", row.name)),
        }
    }
    log_op(
        &conn,
        &user.username,
        "camera_import",
        Some(&format!("{} added, {} skipped", added.len(), errors.len())),
    );
    Ok(Json(
        json!({ "added": added.len(), "cameras": added, "errors": errors }),
    ))
}

async fn export_cameras(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<axum::response::Response> {
    require_cap(&user, user.role.can_manage_cameras(), "camera export")?;
    let cams = {
        let conn = app.db.lock().unwrap();
        let all = db::list_cameras(&conn)?;
        if user.role.unrestricted_cameras() {
            all
        } else {
            all.into_iter()
                .filter(|c| crate::auth::privilege_for(&conn, &user, &c.id) != 0)
                .collect()
        }
    };
    let bytes = export_cameras_xlsx(&cams).map_err(ApiError::Internal)?;
    Ok((
        [
            (
                axum::http::header::CONTENT_TYPE,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            ),
            (
                axum::http::header::CONTENT_DISPOSITION,
                "attachment; filename=\"rcam-cameras.xlsx\"",
            ),
        ],
        bytes,
    )
        .into_response())
}

pub fn export_cameras_xlsx(cams: &[Camera]) -> anyhow::Result<Vec<u8>> {
    use rust_xlsxwriter::Workbook;
    let mut wb = Workbook::new();
    let sheet = wb.add_worksheet();
    for (col, h) in [
        "name",
        "rtsp_url",
        "retention_days",
        "schedule",
        "vendor",
        "group_id",
    ]
    .iter()
    .enumerate()
    {
        sheet.write_string(0, col as u16, *h)?;
    }
    for (i, c) in cams.iter().enumerate() {
        let r = (i + 1) as u32;
        sheet.write_string(r, 0, &c.name)?;
        sheet.write_string(r, 1, &c.rtsp_url)?;
        if let Some(d) = c.retention_days {
            sheet.write_number(r, 2, d as f64)?;
        }
        if let Some(s) = &c.schedule {
            sheet.write_string(r, 3, s)?;
        }
        sheet.write_string(r, 4, &c.vendor)?;
        if let Some(g) = &c.group_id {
            sheet.write_string(r, 5, g)?;
        }
    }
    Ok(wb.save_to_buffer()?)
}

#[derive(Deserialize)]
struct ScanBody {
    #[serde(default)]
    cidr: Option<String>,
    #[serde(default)]
    start: Option<String>,
    #[serde(default)]
    end: Option<String>,
    #[serde(default)]
    ports: Option<Vec<u16>>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

fn ipv4_to_u32(ip: &str) -> Option<u32> {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut v = 0u32;
    for p in parts {
        let o: u32 = p.parse().ok()?;
        if o > 255 {
            return None;
        }
        v = (v << 8) | o;
    }
    Some(v)
}

fn u32_to_ipv4(v: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (v >> 24) & 255,
        (v >> 16) & 255,
        (v >> 8) & 255,
        v & 255
    )
}

pub fn parse_scan_targets(
    cidr: Option<&str>,
    start: Option<&str>,
    end: Option<&str>,
) -> std::result::Result<Vec<String>, String> {
    const MAX_HOSTS: u32 = 1024;
    let (from, to) = if let Some(c) = cidr.filter(|s| !s.trim().is_empty()) {
        let (ip, bits) = c
            .trim()
            .split_once('/')
            .ok_or("cidr must look like 192.168.1.0/24")?;
        let bits: u32 = bits.parse().map_err(|_| "invalid cidr prefix")?;
        if bits > 32 {
            return Err("cidr prefix must be 0..=32".into());
        }
        let base = ipv4_to_u32(ip).ok_or("invalid cidr address")?;
        let mask = if bits == 0 {
            0
        } else {
            u32::MAX << (32 - bits)
        };
        let first = base & mask;
        let size = if bits == 32 { 1 } else { 1u64 << (32 - bits) };
        let last = if size <= 2 {
            first + (size as u32 - 1)
        } else {
            first + (size as u32 - 2)
        };
        let start_first = if size > 2 { first + 1 } else { first };
        (start_first, last)
    } else {
        let s = start.ok_or("provide cidr or start/end")?;
        let e = end.unwrap_or(s);
        (
            ipv4_to_u32(s).ok_or("invalid start address")?,
            ipv4_to_u32(e).ok_or("invalid end address")?,
        )
    };
    if to < from {
        return Err("end address must be >= start address".into());
    }
    if (to - from + 1) as u64 > MAX_HOSTS as u64 {
        return Err(format!("range too large (max {MAX_HOSTS} addresses)"));
    }
    Ok((from..=to).map(u32_to_ipv4).collect())
}

async fn scan_cameras(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<ScanBody>,
) -> R<Json<serde_json::Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "cameras")?;
    let ips = parse_scan_targets(
        req.cidr.as_deref(),
        req.start.as_deref(),
        req.end.as_deref(),
    )
    .map_err(bad)?;
    let scanned = ips.len() as u64;
    let ports: Vec<u16> = req
        .ports
        .unwrap_or_else(|| vec![554, 80, 8000, 8080, 8554])
        .into_iter()
        .filter(|p| *p > 0)
        .take(8)
        .collect();
    let timeout = Duration::from_millis(req.timeout_ms.unwrap_or(300).clamp(50, 3000));
    let _ = &app;
    use futures::StreamExt;
    let results: Vec<serde_json::Value> = futures::stream::iter(ips)
        .map(|ip| {
            let ports = ports.clone();
            async move {
                let mut open = Vec::new();
                for p in ports {
                    let addr = format!("{ip}:{p}");
                    if tokio::time::timeout(timeout, tokio::net::TcpStream::connect(&addr))
                        .await
                        .is_ok_and(|r| r.is_ok())
                    {
                        open.push(p);
                    }
                }
                (ip, open)
            }
        })
        .buffered(64)
        .filter_map(|(ip, open)| async move {
            (!open.is_empty()).then(|| json!({ "ip": ip, "ports": open }))
        })
        .collect()
        .await;
    let count = results.len();
    Ok(Json(
        json!({ "scanned": scanned, "candidates": results, "found": count }),
    ))
}

async fn compat_handler(Extension(_user): Extension<AuthUser>) -> R<Json<serde_json::Value>> {
    Ok(Json(compat_catalog()))
}

// ---- router ----

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/onvif/discover", post(onvif_discover))
        .route("/api/onvif/probe", post(onvif_probe))
        .route("/api/onvif/register", post(onvif_register))
        .route("/api/cameras/{id}/onvif/probe", post(camera_onvif_probe))
        .route("/api/cameras/import", post(import_cameras))
        .route("/api/cameras/export", get(export_cameras))
        .route("/api/cameras/scan", post(scan_cameras))
        .route("/api/compat", get(compat_handler))
        .route("/api/cameras/{id}/ptz/move", post(ptz_move))
        .route("/api/cameras/{id}/ptz/stop", post(ptz_stop_handler))
        .route("/api/cameras/{id}/ptz/absolute", post(ptz_absolute))
        .route("/api/cameras/{id}/ptz/auto-track", post(ptz_auto_track))
        .route(
            "/api/cameras/{id}/ptz/presets",
            get(list_presets_handler).post(add_preset),
        )
        .route(
            "/api/ptz/presets/{id}",
            axum::routing::delete(delete_preset),
        )
        .route("/api/ptz/presets/{id}/goto", post(goto_preset_handler))
        .route(
            "/api/cameras/{id}/ptz/patrols",
            get(list_patrols_handler).post(add_patrol),
        )
        .route(
            "/api/ptz/patrols/{id}",
            put(update_patrol).delete(delete_patrol),
        )
        .route(
            "/api/camera-groups",
            get(list_groups_handler).post(add_group),
        )
        .route(
            "/api/camera-groups/{id}",
            put(update_group).delete(delete_group),
        )
        .route("/api/cameras/{id}/masks", get(list_masks).post(add_mask))
        .route("/api/masks/{id}", put(update_mask).delete(delete_mask))
        .route("/api/layouts", get(list_layouts_handler).post(add_layout))
        .route(
            "/api/layouts/{id}",
            put(update_layout).delete(delete_layout),
        )
        .route("/api/io-channels", get(list_io_handler).post(add_io))
        .route("/api/io-channels/{id}", put(update_io).delete(delete_io))
        .route("/api/io-channels/{id}/trigger", post(trigger_io))
        .route("/io/{token}", post(io_hook))
        .route("/api/map-sites", get(list_sites_handler).post(add_site))
        .route("/api/map-sites/{id}", put(update_site).delete(delete_site))
        .route(
            "/api/map-sites/{id}/floors",
            get(list_floors).post(add_floor),
        )
        .route("/api/map-floors/{id}", axum::routing::delete(delete_floor))
        .route(
            "/api/map-floors/{id}/markers",
            get(list_markers).post(add_marker),
        )
        .route(
            "/api/map-markers/{id}",
            axum::routing::delete(delete_marker),
        )
        .route("/api/optics/diagnostics", get(get_optics_diagnostics))
        .route("/api/optics/probe-all", post(probe_all_optics))
        .route("/api/cameras/{id}/optics/probe", post(probe_camera_optics))
        .route(
            "/api/cameras/{id}/optics/calibration",
            put(save_optics_calibration),
        )
}

// ---- optical diagnostics & camera calibration ----

const OPTICS_PROBES_KEY: &str = "optics_probes";
const OPTICS_CAL_KEY: &str = "optics_calibration";
const OPTICS_PROBE_TIMEOUT_SECS: u64 = 10;
const OPTICS_PROBE_ALL_LIMIT: usize = 24;
const OPTICS_PROBE_CONCURRENCY: usize = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpticsProbe {
    pub camera_id: String,
    pub codec: String,
    pub width: u32,
    pub height: u32,
    pub fps: f64,
    pub pix_fmt: String,
    pub color_space: String,
    pub bitrate_kbps: u64,
    pub gop_frames: u32,
    pub keyframe_s: f64,
    pub jitter_ms: f64,
    pub packet_loss_pct: f64,
    pub hdr: bool,
    pub probe_ms: u64,
    pub grade: String,
    pub probed_at: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpticsCalibration {
    #[serde(default)]
    pub exposure: i32,
    #[serde(default = "default_cal_100")]
    pub brightness: u32,
    #[serde(default = "default_cal_100")]
    pub contrast: u32,
    #[serde(default = "default_cal_100")]
    pub saturation: u32,
    #[serde(default = "default_ir_mode")]
    pub ir_mode: String,
    #[serde(default)]
    pub wdr: bool,
    #[serde(default)]
    pub hdr: bool,
    #[serde(default)]
    pub updated_at: String,
}

fn default_cal_100() -> u32 {
    100
}

fn default_ir_mode() -> String {
    "auto".into()
}

impl Default for OpticsCalibration {
    fn default() -> Self {
        OpticsCalibration {
            exposure: 0,
            brightness: 100,
            contrast: 100,
            saturation: 100,
            ir_mode: "auto".into(),
            wdr: false,
            hdr: false,
            updated_at: String::new(),
        }
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

pub fn ffprobe_path_for(ffmpeg_path: &str) -> String {
    let (dir, name) = match ffmpeg_path.rfind(['/', '\\']) {
        Some(idx) => (&ffmpeg_path[..=idx], &ffmpeg_path[idx + 1..]),
        None => ("", ffmpeg_path),
    };
    let lower = name.to_ascii_lowercase();
    let replacement = if lower == "ffmpeg.exe" {
        "ffprobe.exe"
    } else if lower == "ffmpeg" {
        "ffprobe"
    } else {
        return "ffprobe".into();
    };
    format!("{dir}{replacement}")
}

fn parse_fraction(s: &str) -> f64 {
    if let Some((n, d)) = s.split_once('/') {
        let num: f64 = n.trim().parse().unwrap_or(0.0);
        let den: f64 = d.trim().parse().unwrap_or(0.0);
        if den > 0.0 && num >= 0.0 {
            return num / den;
        }
        return 0.0;
    }
    s.trim()
        .parse::<f64>()
        .ok()
        .filter(|v| *v >= 0.0)
        .unwrap_or(0.0)
}

fn parse_u64_field(v: Option<&serde_json::Value>) -> u64 {
    match v {
        Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(serde_json::Value::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
        _ => 0,
    }
}

fn parse_f64_field(v: Option<&serde_json::Value>) -> Option<f64> {
    match v {
        Some(serde_json::Value::Number(n)) => n.as_f64(),
        Some(serde_json::Value::String(s)) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
    .filter(|f| f.is_finite())
}

fn failed_probe(camera_id: &str, probe_ms: u64, error: String) -> OpticsProbe {
    OpticsProbe {
        camera_id: camera_id.to_string(),
        codec: String::new(),
        width: 0,
        height: 0,
        fps: 0.0,
        pix_fmt: String::new(),
        color_space: String::new(),
        bitrate_kbps: 0,
        gop_frames: 0,
        keyframe_s: 0.0,
        jitter_ms: 0.0,
        packet_loss_pct: 100.0,
        hdr: false,
        probe_ms,
        grade: "Fail".into(),
        probed_at: db::now(),
        error: Some(error),
    }
}

pub fn parse_ffprobe_diagnostics(camera_id: &str, raw_json: &str, probe_ms: u64) -> OpticsProbe {
    let val: serde_json::Value = match serde_json::from_str(raw_json) {
        Ok(v) => v,
        Err(e) => return failed_probe(camera_id, probe_ms, format!("invalid ffprobe JSON: {e}")),
    };
    let Some(stream) = val
        .get("streams")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
    else {
        return failed_probe(camera_id, probe_ms, "no video stream found".into());
    };
    let codec = stream
        .get("codec_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let width = parse_u64_field(stream.get("width")) as u32;
    let height = parse_u64_field(stream.get("height")) as u32;
    let avg_fps = stream
        .get("avg_frame_rate")
        .and_then(|v| v.as_str())
        .map(parse_fraction)
        .unwrap_or(0.0);
    let r_fps = stream
        .get("r_frame_rate")
        .and_then(|v| v.as_str())
        .map(parse_fraction)
        .unwrap_or(0.0);
    let fps = round2(if avg_fps > 0.0 { avg_fps } else { r_fps });
    let pix_fmt = stream
        .get("pix_fmt")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let color_transfer = stream
        .get("color_transfer")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let color_space = stream
        .get("color_space")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && *s != "unknown")
        .or_else(|| {
            stream
                .get("color_primaries")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty() && *s != "unknown")
        })
        .unwrap_or(&pix_fmt)
        .to_string();
    let pf_lower = pix_fmt.to_ascii_lowercase();
    let hdr = matches!(
        color_transfer.to_ascii_lowercase().as_str(),
        "smpte2084" | "arib-std-b67"
    ) || pf_lower.contains("10le")
        || pf_lower.contains("10be")
        || pf_lower.contains("p010");

    let packets = val
        .get("packets")
        .and_then(|v| v.as_array())
        .map(|a| a.as_slice())
        .unwrap_or(&[]);
    let mut pkt_times: Vec<f64> = Vec::with_capacity(packets.len());
    let mut keyframe_indices: Vec<usize> = Vec::new();
    let mut keyframe_times: Vec<f64> = Vec::new();
    let mut pkt_bytes: u64 = 0;
    let mut corrupt_pkts: usize = 0;

    for (idx, p) in packets.iter().enumerate() {
        pkt_bytes = pkt_bytes.saturating_add(parse_u64_field(p.get("size")));
        let flags = p.get("flags").and_then(|v| v.as_str()).unwrap_or("");
        if flags.contains('C') || flags.contains('D') {
            corrupt_pkts += 1;
        }
        let ts = parse_f64_field(p.get("dts_time")).or_else(|| parse_f64_field(p.get("pts_time")));
        if let Some(t) = ts {
            pkt_times.push(t);
            if flags.contains('K') {
                keyframe_indices.push(idx);
                keyframe_times.push(t);
            }
        } else if flags.contains('K') {
            keyframe_indices.push(idx);
        }
    }

    let mut deltas_ms: Vec<f64> = Vec::new();
    for pair in pkt_times.windows(2) {
        let dt_ms = (pair[1] - pair[0]) * 1000.0;
        if dt_ms > 0.0 && dt_ms < 10_000.0 {
            deltas_ms.push(dt_ms);
        }
    }

    let jitter_ms = if deltas_ms.len() >= 3 {
        let mean = deltas_ms.iter().sum::<f64>() / deltas_ms.len() as f64;
        let var = deltas_ms
            .iter()
            .map(|d| (d - mean) * (d - mean))
            .sum::<f64>()
            / deltas_ms.len() as f64;
        round2(var.sqrt())
    } else {
        0.0
    };

    let expected_frame_ms = if fps > 0.0 { 1000.0 / fps } else { 0.0 };
    let mut gap_missed: usize = 0;
    if expected_frame_ms > 0.0 {
        let threshold = expected_frame_ms * 2.5;
        for &dt_ms in &deltas_ms {
            if dt_ms > threshold {
                let missed = (dt_ms / expected_frame_ms).floor() as usize;
                gap_missed += missed.saturating_sub(1);
            }
        }
    }
    let total_expected = packets.len() + gap_missed;
    let packet_loss_pct = if total_expected > 0 {
        round2(((corrupt_pkts + gap_missed) as f64 / total_expected as f64) * 100.0)
    } else {
        0.0
    };

    let (gop_frames, keyframe_s) = if keyframe_indices.len() >= 2 {
        let gaps: Vec<usize> = keyframe_indices
            .windows(2)
            .map(|w| w[1].saturating_sub(w[0]))
            .filter(|g| *g > 0)
            .collect();
        let gf = if !gaps.is_empty() {
            (gaps.iter().sum::<usize>() as f64 / gaps.len() as f64).round() as u32
        } else {
            (fps * 2.0).round() as u32
        };
        let ks = if keyframe_times.len() >= 2 {
            let tgaps: Vec<f64> = keyframe_times
                .windows(2)
                .map(|w| w[1] - w[0])
                .filter(|g| *g > 0.0)
                .collect();
            if !tgaps.is_empty() {
                round2(tgaps.iter().sum::<f64>() / tgaps.len() as f64)
            } else if fps > 0.0 {
                round2(gf as f64 / fps)
            } else {
                0.0
            }
        } else if fps > 0.0 {
            round2(gf as f64 / fps)
        } else {
            0.0
        };
        (gf, ks)
    } else if fps > 0.0 {
        ((fps * 2.0).round() as u32, 2.0)
    } else {
        (0, 0.0)
    };

    let stream_bps = parse_u64_field(stream.get("bit_rate"));
    let format_bps = val
        .get("format")
        .map(|f| parse_u64_field(f.get("bit_rate")));
    let span_s = if pkt_times.len() >= 2 {
        let s = pkt_times.last().unwrap() - pkt_times.first().unwrap();
        if s > 0.05 { s } else { 0.0 }
    } else {
        0.0
    };
    let bitrate_kbps = if stream_bps > 0 {
        stream_bps / 1000
    } else if let Some(fb) = format_bps.filter(|b| *b > 0) {
        fb / 1000
    } else if pkt_bytes > 0 && span_s > 0.0 {
        ((pkt_bytes as f64 * 8.0) / span_s / 1000.0).round() as u64
    } else {
        0
    };

    let grade = if width == 0 || packet_loss_pct >= 1.0 || jitter_ms >= 15.0 {
        "Fail"
    } else if jitter_ms >= 6.0 || keyframe_s > 3.0 || packet_loss_pct >= 0.2 {
        "Marginal"
    } else {
        "Pass"
    };

    OpticsProbe {
        camera_id: camera_id.to_string(),
        codec,
        width,
        height,
        fps,
        pix_fmt,
        color_space,
        bitrate_kbps,
        gop_frames,
        keyframe_s,
        jitter_ms,
        packet_loss_pct,
        hdr,
        probe_ms,
        grade: grade.into(),
        probed_at: db::now(),
        error: None,
    }
}

pub fn validate_calibration(c: &OpticsCalibration) -> std::result::Result<(), String> {
    if !(-100..=100).contains(&c.exposure) {
        return Err("exposure must be -100..=100".into());
    }
    if !(50..=200).contains(&c.brightness) {
        return Err("brightness must be 50..=200".into());
    }
    if !(50..=200).contains(&c.contrast) {
        return Err("contrast must be 50..=200".into());
    }
    if c.saturation > 250 {
        return Err("saturation must be 0..=250".into());
    }
    if !matches!(c.ir_mode.as_str(), "auto" | "on" | "off") {
        return Err("ir_mode must be auto, on, or off".into());
    }
    Ok(())
}

async fn probe_camera_stream(ffmpeg_path: &str, cam: &Camera) -> OpticsProbe {
    let start = Instant::now();
    let probe_bin = ffprobe_path_for(ffmpeg_path);
    let mut cmd = tokio::process::Command::new(&probe_bin);
    cmd.args(["-v", "error", "-hide_banner"]);
    if cam.rtsp_url.starts_with("rtsp://") {
        cmd.args([
            "-rtsp_transport",
            if cam.transport.eq_ignore_ascii_case("udp") {
                "udp"
            } else {
                "tcp"
            },
        ]);
    }
    cmd.args([
        "-show_streams",
        "-show_format",
        "-show_packets",
        "-select_streams",
        "v:0",
        "-read_intervals",
        "%+#75",
        "-of",
        "json",
        &cam.rtsp_url,
    ])
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped())
    .kill_on_drop(true);

    let out =
        match tokio::time::timeout(Duration::from_secs(OPTICS_PROBE_TIMEOUT_SECS), cmd.output())
            .await
        {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => {
                return failed_probe(
                    &cam.id,
                    start.elapsed().as_millis() as u64,
                    format!("ffprobe spawn failed: {e}"),
                );
            }
            Err(_) => {
                return failed_probe(
                    &cam.id,
                    start.elapsed().as_millis() as u64,
                    "probe timed out".into(),
                );
            }
        };
    let probe_ms = start.elapsed().as_millis() as u64;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let msg = if stderr.is_empty() {
            format!("ffprobe exited with {}", out.status)
        } else {
            stderr
        };
        return failed_probe(&cam.id, probe_ms, msg);
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_ffprobe_diagnostics(&cam.id, &stdout, probe_ms)
}

fn load_probes_map(conn: &Connection) -> anyhow::Result<HashMap<String, OpticsProbe>> {
    db::get_json_setting(conn, OPTICS_PROBES_KEY)
}

fn load_cals_map(conn: &Connection) -> anyhow::Result<HashMap<String, OpticsCalibration>> {
    db::get_json_setting(conn, OPTICS_CAL_KEY)
}

async fn get_optics_diagnostics(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<serde_json::Value>> {
    let conn = app.db.lock().unwrap();
    let cameras = db::list_cameras(&conn)?;
    let visible_ids: std::collections::HashSet<String> = cameras
        .into_iter()
        .filter(|c| {
            user.role.unrestricted_cameras()
                || crate::auth::privilege_for(&conn, &user, &c.id) & PRIV_LIVE != 0
        })
        .map(|c| c.id)
        .collect();
    let probes_map = load_probes_map(&conn)?;
    let cals_map = load_cals_map(&conn)?;
    let probes: Vec<OpticsProbe> = probes_map
        .into_iter()
        .filter(|(k, _)| visible_ids.contains(k))
        .map(|(_, v)| v)
        .collect();
    let calibrations: HashMap<String, OpticsCalibration> = cals_map
        .into_iter()
        .filter(|(k, _)| visible_ids.contains(k))
        .collect();
    Ok(Json(json!({
        "probes": probes,
        "calibrations": calibrations,
    })))
}

async fn probe_camera_optics(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
) -> R<Json<OpticsProbe>> {
    let cam = {
        let conn = app.db.lock().unwrap();
        require_camera_priv(&conn, &user, &id, PRIV_LIVE)?;
        db::get_camera(&conn, &id)?.ok_or_else(|| ApiError::NotFound("camera not found".into()))?
    };
    let result = probe_camera_stream(&app.cfg.ffmpeg_path, &cam).await;
    {
        let conn = app.db.lock().unwrap();
        let mut map = load_probes_map(&conn)?;
        map.insert(cam.id.clone(), result.clone());
        db::set_json_setting(&conn, OPTICS_PROBES_KEY, &map)?;
        log_op(
            &conn,
            &user.username,
            "stream_probe",
            Some(&format!(
                "{}: {} ({}ms)",
                cam.name, result.grade, result.probe_ms
            )),
        );
    }
    Ok(Json(result))
}

async fn probe_all_optics(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<serde_json::Value>> {
    let cams: Vec<Camera> = {
        let conn = app.db.lock().unwrap();
        db::list_cameras(&conn)?
            .into_iter()
            .filter(|c| {
                user.role.unrestricted_cameras()
                    || crate::auth::privilege_for(&conn, &user, &c.id) & PRIV_LIVE != 0
            })
            .take(OPTICS_PROBE_ALL_LIMIT)
            .collect()
    };
    let ffmpeg = app.cfg.ffmpeg_path.clone();
    let mut results: Vec<OpticsProbe> = Vec::with_capacity(cams.len());
    for chunk in cams.chunks(OPTICS_PROBE_CONCURRENCY) {
        let mut set = tokio::task::JoinSet::new();
        for cam in chunk {
            let ff = ffmpeg.clone();
            let c = cam.clone();
            set.spawn(async move { probe_camera_stream(&ff, &c).await });
        }
        while let Some(res) = set.join_next().await {
            if let Ok(probe) = res {
                results.push(probe);
            }
        }
    }
    {
        let conn = app.db.lock().unwrap();
        let mut map = load_probes_map(&conn)?;
        for p in &results {
            map.insert(p.camera_id.clone(), p.clone());
        }
        db::set_json_setting(&conn, OPTICS_PROBES_KEY, &map)?;
        log_op(
            &conn,
            &user.username,
            "stream_probe_all",
            Some(&format!("{} cameras probed", results.len())),
        );
    }
    Ok(Json(json!({ "probes": results })))
}

async fn save_optics_calibration(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(mut body): Json<OpticsCalibration>,
) -> R<Json<OpticsCalibration>> {
    require_cap(&user, user.role.can_manage_cameras(), "optics calibration")?;
    validate_calibration(&body).map_err(bad)?;
    body.updated_at = db::now();
    let conn = app.db.lock().unwrap();
    require_camera_priv(&conn, &user, &id, PRIV_ALL)?;
    let cam =
        db::get_camera(&conn, &id)?.ok_or_else(|| ApiError::NotFound("camera not found".into()))?;
    let mut map = load_cals_map(&conn)?;
    map.insert(id.clone(), body.clone());
    db::set_json_setting(&conn, OPTICS_CAL_KEY, &map)?;
    log_op(
        &conn,
        &user.username,
        "optics_calibration",
        Some(&format!(
            "{}: exp={} br={} ct={} sat={} ir={} wdr={} hdr={}",
            cam.name,
            body.exposure,
            body.brightness,
            body.contrast,
            body.saturation,
            body.ir_mode,
            body.wdr,
            body.hdr
        )),
    );
    Ok(Json(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cam() -> Camera {
        Camera {
            id: "c1".into(),
            name: "Front door".into(),
            rtsp_url: "rtsp://x/1".into(),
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
            edge_source: None,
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
            analytics_config: serde_json::json!({}),
            fisheye_mode: String::new(),
            created_at: String::new(),
        }
    }

    #[test]
    fn mask_validation_and_filter_builder() {
        assert!(validate_mask_rect(0.1, 0.1, 0.2, 0.2).is_ok());
        assert!(validate_mask_rect(-0.1, 0.1, 0.2, 0.2).is_err());
        assert!(validate_mask_rect(0.9, 0.1, 0.2, 0.2).is_err());
        assert!(validate_mask_rect(0.1, 0.1, 0.0, 0.2).is_err());
        assert!(validate_mask_rect(f64::NAN, 0.1, 0.2, 0.2).is_err());

        let mut cam = test_cam();
        cam.osd_show_name = true;
        cam.osd_show_time = true;
        cam.fisheye_mode = "fisheye".into();
        let masks = vec![
            PrivacyMask {
                id: 1,
                camera_id: "c1".into(),
                name: "static".into(),
                x: 0.1,
                y: 0.2,
                w: 0.3,
                h: 0.4,
                dynamic: false,
                blur: false,
            },
            PrivacyMask {
                id: 2,
                camera_id: "c1".into(),
                name: "dyn".into(),
                x: 0.5,
                y: 0.5,
                w: 0.2,
                h: 0.2,
                dynamic: true,
                blur: false,
            },
        ];
        let vf = vf_for_camera(&cam, &masks, false).unwrap();
        assert!(vf.contains("v360=fisheye:flat"));
        assert!(vf.contains("x=iw*0.1000"));
        assert!(!vf.contains("x=iw*0.5000"));
        assert!(vf.contains("drawtext=text='Front door'"));
        let vf2 = vf_for_camera(&cam, &masks, true).unwrap();
        assert!(vf2.contains("x=iw*0.5000"));
        let mut plain = test_cam();
        plain.name = "A:B'c".into();
        plain.osd_show_name = true;
        plain.osd_show_time = true;
        let plain_vf = vf_for_camera(&plain, &[], false).unwrap();
        assert!(plain_vf.contains(r"text='A\:Bc'"));
        assert!(plain_vf.contains(r"\:") && !plain_vf.contains("00:00:00"));
        assert_eq!(
            plain_vf.matches(r"\:").count(),
            4,
            "expected escaped colons in name and localtime HH:MM:SS expression: {plain_vf}"
        );
        assert!(vf_for_camera(&test_cam(), &[], false).is_none());
    }

    #[test]
    fn schedule_digits_validation() {
        assert_eq!(valid_schedule("", 1).unwrap(), "");
        assert_eq!(valid_schedule(&"1".repeat(336), 1).unwrap().len(), 336);
        assert!(valid_schedule("2", 1).is_err());
        assert!(valid_schedule(&"1".repeat(335), 1).is_err());
    }

    #[test]
    fn csv_and_xlsx_import_roundtrip() {
        let csv =
            "name,rtsp_url,retention_days,schedule\nfront,rtsp://h/1,14,\nback,rtsps://h/2,,\n";
        let rows = parse_import_bytes(csv.as_bytes()).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "front");
        assert_eq!(rows[0].retention_days, Some(14));
        assert_eq!(rows[1].rtsp_url, "rtsps://h/2");
        // headerless CSV falls back to col0/col1
        let rows = parse_import_bytes(b"cam1,rtmp://h/live\n").unwrap();
        assert_eq!(
            rows,
            vec![ImportRow {
                name: "cam1".into(),
                rtsp_url: "rtmp://h/live".into(),
                retention_days: None,
                schedule: None
            }]
        );
        // xlsx export can be re-imported
        let mut cam = test_cam();
        cam.retention_days = Some(3);
        let xlsx = export_cameras_xlsx(&[cam]).unwrap();
        assert!(xlsx.starts_with(b"PK"));
        let rows = parse_import_bytes(&xlsx).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "Front door");
        assert_eq!(rows[0].retention_days, Some(3));
        assert!(parse_import_bytes(b"").is_err());
        assert!(parse_import_bytes(b"name,url\nx,ftp://bad\n").is_err());
    }

    #[test]
    fn scan_target_parsing() {
        let hosts = parse_scan_targets(Some("192.168.1.0/30"), None, None).unwrap();
        assert_eq!(hosts, vec!["192.168.1.1", "192.168.1.2"]);
        let hosts = parse_scan_targets(None, Some("10.0.0.1"), Some("10.0.0.3")).unwrap();
        assert_eq!(hosts, vec!["10.0.0.1", "10.0.0.2", "10.0.0.3"]);
        let single = parse_scan_targets(Some("10.0.0.5/32"), None, None).unwrap();
        assert_eq!(single, vec!["10.0.0.5"]);
        assert!(parse_scan_targets(Some("10.0.0.0/8"), None, None).is_err());
        assert!(parse_scan_targets(None, Some("10.0.0.5"), Some("10.0.0.1")).is_err());
        assert!(parse_scan_targets(None, None, None).is_err());
        assert!(parse_scan_targets(Some("nope"), None, None).is_err());
    }

    #[test]
    fn compat_catalog_has_vendors() {
        let c = compat_catalog();
        assert!(c["vendors"].as_array().unwrap().len() >= 15);
        assert!(
            c["ingest_schemes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "rtmp")
        );
        assert!(VENDOR_PRESETS.iter().any(|(id, _, _)| *id == "onvif"));
    }

    #[test]
    fn device_url_resolution() {
        assert_eq!(
            device_url_for("cam.local", None).unwrap(),
            "http://cam.local:80/onvif/device_service"
        );
        assert_eq!(
            device_url_for("10.0.0.2", Some(8080)).unwrap(),
            "http://10.0.0.2:8080/onvif/device_service"
        );
        assert_eq!(
            device_url_for("http://10.0.0.2/onvif/device_service", None).unwrap(),
            "http://10.0.0.2/onvif/device_service"
        );
        assert!(device_url_for("10.0.0.2", Some(0)).is_err());
        assert!(device_url_for("ftp://x", None).is_err());
    }

    #[test]
    fn ffprobe_path_resolution() {
        assert_eq!(ffprobe_path_for("ffmpeg"), "ffprobe");
        assert_eq!(ffprobe_path_for("/usr/bin/ffmpeg"), "/usr/bin/ffprobe");
        assert_eq!(ffprobe_path_for("ffmpeg.exe"), "ffprobe.exe");
        assert_eq!(ffprobe_path_for("/opt/custom-bin"), "ffprobe");
    }

    #[test]
    fn ffprobe_diagnostics_parsing_and_grading() {
        let pass_json = r#"{
            "streams": [{
                "codec_name": "h264", "width": 1920, "height": 1080,
                "avg_frame_rate": "25/1", "pix_fmt": "yuv420p",
                "color_space": "bt709", "bit_rate": "4200000"
            }],
            "packets": [
                {"dts_time": "0.00", "size": "20000", "flags": "K__"},
                {"dts_time": "0.04", "size": "4000", "flags": "___"},
                {"dts_time": "0.08", "size": "4000", "flags": "___"},
                {"dts_time": "0.12", "size": "4000", "flags": "___"},
                {"dts_time": "0.16", "size": "20000", "flags": "K__"}
            ]
        }"#;
        let p = parse_ffprobe_diagnostics("cam1", pass_json, 145);
        assert_eq!(p.grade, "Pass");
        assert_eq!(p.codec, "h264");
        assert_eq!(p.width, 1920);
        assert_eq!(p.height, 1080);
        assert_eq!(p.fps, 25.0);
        assert_eq!(p.bitrate_kbps, 4200);
        assert_eq!(p.gop_frames, 4);
        assert_eq!(p.keyframe_s, 0.16);
        assert_eq!(p.jitter_ms, 0.0);
        assert_eq!(p.packet_loss_pct, 0.0);
        assert!(!p.hdr);
        assert!(p.error.is_none());

        let hdr_marg = r#"{
            "streams": [{
                "codec_name": "hevc", "width": 3840, "height": 2160,
                "r_frame_rate": "30/1", "pix_fmt": "yuv420p10le",
                "color_transfer": "smpte2084"
            }],
            "packets": [
                {"pts_time": "0.00", "size": "30000", "flags": "K__"},
                {"pts_time": "0.033", "size": "5000", "flags": "___"},
                {"pts_time": "0.055", "size": "5000", "flags": "___"},
                {"pts_time": "0.100", "size": "5000", "flags": "___"}
            ]
        }"#;
        let pm = parse_ffprobe_diagnostics("cam2", hdr_marg, 210);
        assert!(pm.hdr);
        assert_eq!(pm.grade, "Marginal");
        assert!(pm.jitter_ms >= 6.0 && pm.jitter_ms < 15.0);

        let fail_json = r#"{
            "streams": [{
                "codec_name": "h264", "width": 1280, "height": 720,
                "avg_frame_rate": "25/1", "pix_fmt": "yuv420p"
            }],
            "packets": [
                {"dts_time": "0.00", "size": "1000", "flags": "K__"},
                {"dts_time": "0.04", "size": "1000", "flags": "C__"}
            ]
        }"#;
        let pf = parse_ffprobe_diagnostics("cam3", fail_json, 300);
        assert_eq!(pf.grade, "Fail");
        assert_eq!(pf.packet_loss_pct, 50.0);

        let bad = parse_ffprobe_diagnostics("cam4", "{broken", 99);
        assert_eq!(bad.grade, "Fail");
        assert!(bad.error.is_some());
    }

    #[test]
    fn optics_calibration_validation() {
        let mut c = OpticsCalibration::default();
        assert!(validate_calibration(&c).is_ok());
        c.exposure = -101;
        assert!(validate_calibration(&c).is_err());
        c.exposure = 0;
        c.brightness = 49;
        assert!(validate_calibration(&c).is_err());
        c.brightness = 100;
        c.contrast = 201;
        assert!(validate_calibration(&c).is_err());
        c.contrast = 100;
        c.saturation = 251;
        assert!(validate_calibration(&c).is_err());
        c.saturation = 100;
        c.ir_mode = "invalid".into();
        assert!(validate_calibration(&c).is_err());
    }
}
