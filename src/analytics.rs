use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Extension, Json, Router};
use base64::Engine;
use chrono::{SecondsFormat, Utc};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::{
    ApiError, AppState, bad, log_op, mask_secret, merge_secret, require_camera_access, require_cap,
};
use crate::auth::AuthUser;
use crate::db::{self, Camera};
use crate::media;
use crate::media_ops::{is_counting_kind, normalize_event_kind};

type R<T> = std::result::Result<T, ApiError>;

pub const ZONE_KINDS: [&str; 8] = [
    "intrusion",
    "loitering",
    "crowd",
    "vacancy",
    "smoke",
    "line",
    "object",
    "count",
];

pub const ANALYTICS_KINDS: [&str; 17] = [
    "person",
    "vehicle",
    "pet",
    "package",
    "plate",
    "face",
    "intrusion",
    "loitering",
    "crowd",
    "vacancy",
    "smoke",
    "doorbell_ring",
    "audio_alarm",
    "glass_break",
    "bark",
    "cry",
    "analytics",
];

// ---- settings ----

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AnalyticsSettings {
    pub detector_url: String,
    pub api_key: String,
    pub interval_seconds: u32,
    pub cooldown_seconds: u32,
}

impl Default for AnalyticsSettings {
    fn default() -> Self {
        AnalyticsSettings {
            detector_url: String::new(),
            api_key: String::new(),
            interval_seconds: 2,
            cooldown_seconds: 30,
        }
    }
}

fn validate_settings(cfg: &AnalyticsSettings) -> std::result::Result<AnalyticsSettings, String> {
    let mut c = cfg.clone();
    c.detector_url = c.detector_url.trim().to_string();
    c.api_key = c.api_key.trim().to_string();
    if !c.detector_url.is_empty()
        && !((c.detector_url.starts_with("http://") || c.detector_url.starts_with("https://"))
            && c.detector_url.len() <= 500)
    {
        return Err("detector_url must be an http(s) URL (or empty to disable)".into());
    }
    if c.interval_seconds == 0 {
        c.interval_seconds = 2;
    }
    if !(1..=120).contains(&c.interval_seconds) {
        return Err("interval_seconds must be 1..=120".into());
    }
    if c.cooldown_seconds > 3600 {
        return Err("cooldown_seconds must be 0..=3600".into());
    }
    Ok(c)
}

fn get_settings(conn: &Connection) -> AnalyticsSettings {
    db::get_json_setting::<AnalyticsSettings>(conn, "analytics_settings").unwrap_or_default()
}

fn masked_settings(cfg: &AnalyticsSettings) -> Value {
    json!({
        "detector_url": cfg.detector_url,
        "api_key": mask_secret(&cfg.api_key),
        "interval_seconds": cfg.interval_seconds,
        "cooldown_seconds": cfg.cooldown_seconds,
    })
}

async fn get_analytics_settings(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "analytics")?;
    let conn = app.db.lock().unwrap();
    Ok(Json(masked_settings(&get_settings(&conn))))
}

async fn put_analytics_settings(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(mut incoming): Json<AnalyticsSettings>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "analytics")?;
    let conn = app.db.lock().unwrap();
    let existing = get_settings(&conn);
    incoming.api_key = merge_secret(&incoming.api_key, &existing.api_key);
    let cfg = validate_settings(&incoming).map_err(bad)?;
    db::set_json_setting(&conn, "analytics_settings", &cfg)?;
    log_op(&conn, &user.username, "analytics_settings_update", None);
    Ok(Json(masked_settings(&cfg)))
}

// ---- zones ----

#[derive(Debug, Clone, Serialize)]
pub struct AnalyticsZone {
    pub id: i64,
    pub camera_id: String,
    pub name: String,
    pub kind: String,
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
    pub params: Value,
}

const ZONE_COLS: &str = "id, camera_id, name, kind, x, y, w, h, params_json";

fn row_to_zone(r: &rusqlite::Row) -> rusqlite::Result<AnalyticsZone> {
    let raw: String = r.get(8)?;
    Ok(AnalyticsZone {
        id: r.get(0)?,
        camera_id: r.get(1)?,
        name: r.get(2)?,
        kind: r.get(3)?,
        x: r.get(4)?,
        y: r.get(5)?,
        w: r.get(6)?,
        h: r.get(7)?,
        params: serde_json::from_str(&raw).unwrap_or_else(|_| json!({})),
    })
}

fn list_zones(conn: &Connection, camera_id: &str) -> anyhow::Result<Vec<AnalyticsZone>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {ZONE_COLS} FROM analytics_zones WHERE camera_id = ?1 ORDER BY id"
    ))?;
    let rows = stmt
        .query_map(params![camera_id], row_to_zone)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn get_zone(conn: &Connection, id: i64) -> anyhow::Result<Option<AnalyticsZone>> {
    Ok(conn
        .query_row(
            &format!("SELECT {ZONE_COLS} FROM analytics_zones WHERE id = ?1"),
            params![id],
            row_to_zone,
        )
        .optional()?)
}

#[derive(Debug, Deserialize)]
struct ZoneBody {
    #[serde(default)]
    name: String,
    kind: String,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
    #[serde(default)]
    params: Value,
}

fn validate_zone(b: &ZoneBody) -> R<(String, String, f64, f64, f64, f64, Value)> {
    let name = b.name.trim().to_string();
    if name.chars().count() > 100 {
        return Err(bad("zone name is too long (max 100)"));
    }
    let kind = b.kind.trim().to_ascii_lowercase();
    if !ZONE_KINDS.contains(&kind.as_str()) {
        return Err(bad(format!(
            "zone kind must be one of: {}",
            ZONE_KINDS.join(", ")
        )));
    }
    let rect_ok = |v: f64| v.is_finite() && (0.0..=1.0).contains(&v);
    if !rect_ok(b.x) || !rect_ok(b.y) || !rect_ok(b.w) || !rect_ok(b.h) || b.w <= 0.0 || b.h <= 0.0
    {
        return Err(bad(
            "zone rectangle must be normalized 0..=1 with positive w/h",
        ));
    }
    if b.x + b.w > 1.000_001 || b.y + b.h > 1.000_001 {
        return Err(bad("zone rectangle exceeds frame bounds"));
    }
    let params = match &b.params {
        Value::Null => json!({}),
        Value::Object(_) => b.params.clone(),
        _ => return Err(bad("zone params must be a JSON object")),
    };
    let s = params.to_string();
    if s.len() > 4000 {
        return Err(bad("zone params too large (max 4000 bytes)"));
    }
    Ok((name, kind, b.x, b.y, b.w, b.h, params))
}

async fn list_zones_handler(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(camera_id): Path<String>,
) -> R<Json<Vec<AnalyticsZone>>> {
    let conn = app.db.lock().unwrap();
    require_camera_access(&conn, &user, &camera_id)?;
    Ok(Json(list_zones(&conn, &camera_id)?))
}

async fn add_zone(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(camera_id): Path<String>,
    Json(body): Json<ZoneBody>,
) -> R<(StatusCode, Json<AnalyticsZone>)> {
    require_cap(&user, user.role.can_manage_cameras(), "analytics")?;
    let (name, kind, x, y, w, h, p) = validate_zone(&body)?;
    let conn = app.db.lock().unwrap();
    require_camera_access(&conn, &user, &camera_id)?;
    conn.execute(
        "INSERT INTO analytics_zones (camera_id, name, kind, x, y, w, h, params_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![camera_id, name, kind, x, y, w, h, p.to_string()],
    )?;
    let id = conn.last_insert_rowid();
    log_op(
        &conn,
        &user.username,
        "analytics_zone_add",
        Some(&format!("{camera_id} ({id})")),
    );
    let z =
        get_zone(&conn, id)?.ok_or_else(|| ApiError::Internal(anyhow::anyhow!("zone vanished")))?;
    Ok((StatusCode::CREATED, Json(z)))
}

async fn update_zone(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(body): Json<ZoneBody>,
) -> R<Json<AnalyticsZone>> {
    require_cap(&user, user.role.can_manage_cameras(), "analytics")?;
    let (name, kind, x, y, w, h, p) = validate_zone(&body)?;
    let conn = app.db.lock().unwrap();
    let existing = get_zone(&conn, id)?
        .ok_or_else(|| ApiError::NotFound("analytics zone not found".into()))?;
    require_camera_access(&conn, &user, &existing.camera_id)?;
    conn.execute(
        "UPDATE analytics_zones SET name=?1, kind=?2, x=?3, y=?4, w=?5, h=?6, params_json=?7 WHERE id=?8",
        params![name, kind, x, y, w, h, p.to_string(), id],
    )?;
    log_op(
        &conn,
        &user.username,
        "analytics_zone_update",
        Some(&format!("{id}")),
    );
    let z = get_zone(&conn, id)?
        .ok_or_else(|| ApiError::NotFound("analytics zone not found".into()))?;
    Ok(Json(z))
}

async fn delete_zone(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_cameras(), "analytics")?;
    let conn = app.db.lock().unwrap();
    let existing = get_zone(&conn, id)?
        .ok_or_else(|| ApiError::NotFound("analytics zone not found".into()))?;
    require_camera_access(&conn, &user, &existing.camera_id)?;
    conn.execute("DELETE FROM analytics_zones WHERE id = ?1", params![id])?;
    log_op(
        &conn,
        &user.username,
        "analytics_zone_delete",
        Some(&format!("{id}")),
    );
    Ok(StatusCode::NO_CONTENT)
}

// ---- face profiles ----

#[derive(Debug, Clone, Serialize)]
pub struct FaceProfile {
    pub id: i64,
    pub name: String,
    pub note: String,
    pub tags: String,
    pub embedding: String,
    pub created_at: String,
}

const FACE_COLS: &str = "id, name, note, tags, embedding, created_at";

fn row_to_face(r: &rusqlite::Row) -> rusqlite::Result<FaceProfile> {
    Ok(FaceProfile {
        id: r.get(0)?,
        name: r.get(1)?,
        note: r.get(2)?,
        tags: r.get(3)?,
        embedding: r.get(4)?,
        created_at: r.get(5)?,
    })
}

#[derive(Debug, Deserialize)]
struct FaceBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    tags: String,
    #[serde(default)]
    embedding: String,
}

fn validate_face(b: &FaceBody) -> R<(String, String, String, String)> {
    let name = b.name.trim().to_string();
    if !(1..=100).contains(&name.chars().count()) {
        return Err(bad("face profile name must be 1..=100 characters"));
    }
    let note = b.note.trim().to_string();
    if note.chars().count() > 500 {
        return Err(bad("note is too long (max 500)"));
    }
    let tags = b.tags.trim().to_string();
    if tags.chars().count() > 200 {
        return Err(bad("tags is too long (max 200)"));
    }
    let embedding = b.embedding.trim().to_string();
    if embedding.len() > 8000 {
        return Err(bad("embedding is too large (max 8000 chars)"));
    }
    Ok((name, note, tags, embedding))
}

async fn list_faces(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<HashMap<String, String>>,
) -> R<Json<Vec<FaceProfile>>> {
    require_cap(&user, user.role.can_manage_cameras(), "analytics")?;
    let conn = app.db.lock().unwrap();
    let needle = q
        .get("q")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let mut stmt = conn.prepare(&format!(
        "SELECT {FACE_COLS} FROM face_profiles ORDER BY name"
    ))?;
    let all = stmt
        .query_map([], row_to_face)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let out: Vec<FaceProfile> = if needle.is_empty() {
        all
    } else {
        all.into_iter()
            .filter(|f| {
                f.name.to_ascii_lowercase().contains(&needle)
                    || f.tags.to_ascii_lowercase().contains(&needle)
                    || f.note.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    };
    Ok(Json(out))
}

async fn add_face(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(body): Json<FaceBody>,
) -> R<(StatusCode, Json<FaceProfile>)> {
    require_cap(&user, user.role.can_manage_cameras(), "analytics")?;
    let (name, note, tags, embedding) = validate_face(&body)?;
    let conn = app.db.lock().unwrap();
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM face_profiles", [], |r| r.get(0))?;
    if count >= 10_000 {
        return Err(bad("face profile limit reached (10000)"));
    }
    conn.execute(
        "INSERT INTO face_profiles (name, note, tags, embedding, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![name, note, tags, embedding, db::now()],
    )?;
    let id = conn.last_insert_rowid();
    log_op(
        &conn,
        &user.username,
        "face_profile_add",
        Some(&format!("{name} ({id})")),
    );
    let f = conn
        .query_row(
            &format!("SELECT {FACE_COLS} FROM face_profiles WHERE id = ?1"),
            params![id],
            row_to_face,
        )
        .map_err(|e| ApiError::Internal(e.into()))?;
    Ok((StatusCode::CREATED, Json(f)))
}

async fn update_face(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(body): Json<FaceBody>,
) -> R<Json<FaceProfile>> {
    require_cap(&user, user.role.can_manage_cameras(), "analytics")?;
    let (name, note, tags, embedding) = validate_face(&body)?;
    let conn = app.db.lock().unwrap();
    let n = conn.execute(
        "UPDATE face_profiles SET name=?1, note=?2, tags=?3, embedding=?4 WHERE id=?5",
        params![name, note, tags, embedding, id],
    )?;
    if n == 0 {
        return Err(ApiError::NotFound("face profile not found".into()));
    }
    log_op(
        &conn,
        &user.username,
        "face_profile_update",
        Some(&format!("{id}")),
    );
    let f = conn
        .query_row(
            &format!("SELECT {FACE_COLS} FROM face_profiles WHERE id = ?1"),
            params![id],
            row_to_face,
        )
        .map_err(|e| ApiError::Internal(e.into()))?;
    Ok(Json(f))
}

async fn delete_face(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_cameras(), "analytics")?;
    let conn = app.db.lock().unwrap();
    let n = conn.execute("DELETE FROM face_profiles WHERE id = ?1", params![id])?;
    if n == 0 {
        return Err(ApiError::NotFound("face profile not found".into()));
    }
    log_op(
        &conn,
        &user.username,
        "face_profile_delete",
        Some(&format!("{id}")),
    );
    Ok(StatusCode::NO_CONTENT)
}

// ---- detection interpretation (pure) ----

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Detection {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub confidence: Option<f64>,
    #[serde(default)]
    pub zone: Option<String>,
    /// Normalized [x, y, w, h] in 0..=1.
    #[serde(default)]
    pub bbox: Option<[f64; 4]>,
    #[serde(default)]
    pub plate: Option<String>,
    #[serde(default)]
    pub face: Option<String>,
    #[serde(default)]
    pub object_id: Option<String>,
    #[serde(default)]
    pub attributes: Option<Value>,
    #[serde(default)]
    pub embedding: Option<Vec<f32>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DetectorResponse {
    #[serde(default, alias = "objects")]
    pub detections: Vec<Detection>,
    #[serde(default)]
    pub counts: HashMap<String, i64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnalyticsEvent {
    pub kind: String,
    pub detail: String,
    pub meta: crate::watchlists::DetectionMeta,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct AnalysisOutcome {
    pub events: Vec<AnalyticsEvent>,
    pub counts: BTreeMap<String, i64>,
    pub occupancy_deltas: Vec<(String, i64)>,
}

#[derive(Debug, Default)]
pub struct ZoneState {
    occupied: HashMap<i64, bool>,
    crowd: HashMap<i64, bool>,
    last_points: HashMap<(i64, String), (f64, f64, Instant)>,
}

type FaceProfileVec = (i64, String, Vec<f32>);

#[cfg(test)]
pub fn zone_contains(zone: &AnalyticsZone, px: f64, py: f64) -> bool {
    px >= zone.x && px <= zone.x + zone.w && py >= zone.y && py <= zone.y + zone.h
}

fn bbox_center(d: &Detection) -> Option<(f64, f64)> {
    let [x, y, w, h] = d.bbox?;
    if ![x, y, w, h].iter().all(|v| v.is_finite()) {
        return None;
    }
    Some((x + w / 2.0, y + h / 2.0))
}

fn format_value(v: &Value) -> String {
    match v {
        Value::String(s) => s.trim().to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Convert detector output into events + counting stats, applying zones:
/// - labels map to our event kinds (person/vehicle/plate/face/smoke/...);
/// - detections inside an intrusion/loitering zone use the zone's kind;
/// - crowd zones fire when person count in the zone reaches `params.threshold`
///   (default 3), only on the rising edge;
/// - vacancy zones fire when a previously occupied zone becomes empty;
/// - `profiles` (face profile names) annotate matching `face` detections.
#[cfg(test)]
pub fn interpret_detections(
    zones: &[AnalyticsZone],
    dets: &[Detection],
    provided_counts: &HashMap<String, i64>,
    profiles: &[String],
    state: &mut ZoneState,
) -> AnalysisOutcome {
    let empty_profiles: Vec<FaceProfileVec> = profiles
        .iter()
        .enumerate()
        .map(|(i, n)| (i as i64 + 1, n.clone(), Vec::new()))
        .collect();
    interpret_with_config(
        zones,
        dets,
        provided_counts,
        &empty_profiles,
        &Value::Null,
        state,
    )
}

pub fn interpret_with_config(
    zones: &[AnalyticsZone],
    dets: &[Detection],
    provided_counts: &HashMap<String, i64>,
    profiles: &[FaceProfileVec],
    size_filter: &Value,
    state: &mut ZoneState,
) -> AnalysisOutcome {
    let mut out = AnalysisOutcome::default();
    let mut derived_counts: BTreeMap<String, i64> = BTreeMap::new();
    let mut persons_in_zone: HashMap<i64, i64> = HashMap::new();

    for d in dets {
        if let Some(bbox) = d.bbox
            && !crate::watchlists::bbox_passes_size_filter(bbox, size_filter)
        {
            continue;
        }
        let raw_label = d.label.trim();
        let (base_kind, original) = normalize_event_kind(raw_label);
        let mut event_kind = base_kind.to_string();
        let center = bbox_center(d);
        let explicit_zone = d.zone.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let matched_zone: Option<&AnalyticsZone> = if let Some(zname) = explicit_zone {
            zones
                .iter()
                .find(|z| z.name.eq_ignore_ascii_case(zname) || z.kind.eq_ignore_ascii_case(zname))
                .filter(|z| crate::watchlists::class_allowed(&z.params, raw_label))
        } else if let Some((px, py)) = center {
            zones.iter().find(|z| {
                z.kind != "count"
                    && z.kind != "line"
                    && crate::watchlists::zone_matches_point(z.x, z.y, z.w, z.h, &z.params, px, py)
                    && crate::watchlists::class_allowed(&z.params, raw_label)
            })
        } else {
            None
        };
        let now_inst = Instant::now();
        if state.last_points.len() > 1000 {
            state
                .last_points
                .retain(|_, (_, _, t)| now_inst.duration_since(*t) < Duration::from_secs(60));
            if state.last_points.len() > 1000 {
                state.last_points.clear();
            }
        }
        if let Some((px, py)) = center
            && let Some(obj_key) = d
                .object_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            for z in zones.iter().filter(|z| z.kind == "line") {
                if !crate::watchlists::class_allowed(&z.params, raw_label) {
                    continue;
                }
                let parse_pt = |key: &str| {
                    z.params
                        .get(key)
                        .and_then(|v| <[f64; 2]>::deserialize(v).ok())
                        .map(|[x, y]| (x, y))
                };
                let start = parse_pt("start").unwrap_or((z.x, z.y));
                let end = parse_pt("end").unwrap_or((z.x + z.w, z.y + z.h));
                let dir = z
                    .params
                    .get("direction")
                    .and_then(Value::as_str)
                    .unwrap_or("both");
                if let Some((prev_x, prev_y, prev_t)) = state
                    .last_points
                    .insert((z.id, obj_key.to_string()), (px, py, now_inst))
                    && now_inst.duration_since(prev_t) < Duration::from_secs(60)
                    && crate::watchlists::tripwire_crossed(
                        (prev_x, prev_y),
                        (px, py),
                        start,
                        end,
                        dir,
                    )
                {
                    let cross = |o: (f64, f64), a: (f64, f64), b: (f64, f64)| {
                        (a.0 - o.0) * (b.1 - o.1) - (a.1 - o.1) * (b.0 - o.0)
                    };
                    let delta = if cross(start, end, (px, py)) >= 0.0 {
                        1
                    } else {
                        -1
                    };
                    out.occupancy_deltas.push((z.name.clone(), delta));
                }
            }
        }
        if let Some(z) = matched_zone
            && matches!(base_kind, "person" | "vehicle")
            && matches!(z.kind.as_str(), "intrusion" | "loitering")
        {
            event_kind = z.kind.clone();
        }
        // People count toward every zone they are inside (crowd/vacancy zones
        // may overlap), not only the first zone used to label the detection.
        if base_kind == "person" {
            if explicit_zone.is_some() {
                if let Some(z) = matched_zone {
                    *persons_in_zone.entry(z.id).or_insert(0) += 1;
                }
            } else if let Some((px, py)) = center {
                for z in zones.iter().filter(|z| {
                    z.kind != "count"
                        && z.kind != "line"
                        && crate::watchlists::zone_matches_point(
                            z.x, z.y, z.w, z.h, &z.params, px, py,
                        )
                        && crate::watchlists::class_allowed(&z.params, raw_label)
                }) {
                    *persons_in_zone.entry(z.id).or_insert(0) += 1;
                }
            }
        }
        if base_kind == "analytics" && original.is_none() {
            // empty/unknown label but a zone matched: zone kind decides
            if let Some(z) = matched_zone
                && z.kind != "count"
            {
                event_kind = z.kind.clone();
            }
        }
        // trim whitespace-only labels from events
        if raw_label.is_empty() && matched_zone.is_none() {
            continue;
        }
        let mut parts: Vec<String> = Vec::new();
        if !raw_label.is_empty() {
            parts.push(format!("label={raw_label}"));
        }
        if let Some(o) = original.as_deref().filter(|o| !o.is_empty()) {
            parts.push(format!("source={o}"));
        }
        if let Some(z) = matched_zone {
            if !z.name.is_empty() {
                parts.push(format!("zone={}", z.name));
            } else {
                parts.push(format!("zone_kind={}", z.kind));
            }
        }
        if let Some(c) = d.confidence.filter(|c| c.is_finite()) {
            parts.push(format!("confidence={c:.2}"));
        }
        let plate_raw = d
            .plate
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("");
        if !plate_raw.is_empty() {
            parts.push(format!("plate={plate_raw}"));
        }
        let mut matched_profile: Option<(i64, String)> = None;
        if let Some(f) = d.face.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            parts.push(format!("face={f}"));
            if let Some((pid, pname, _)) =
                profiles.iter().find(|(_, p, _)| p.eq_ignore_ascii_case(f))
            {
                parts.push(format!("profile={pname}"));
                matched_profile = Some((*pid, pname.clone()));
            }
        }
        if matched_profile.is_none()
            && let Some(emb) = d.embedding.as_deref().filter(|e| !e.is_empty())
        {
            let mut best: Option<(f32, i64, String)> = None;
            for (pid, pname, pvec) in profiles {
                if let Some(sim) = crate::watchlists::cosine_similarity(emb, pvec)
                    && sim >= 0.72
                    && best.as_ref().is_none_or(|(b, _, _)| sim > *b)
                {
                    best = Some((sim, *pid, pname.clone()));
                }
            }
            if let Some((sim, pid, pname)) = best {
                parts.push(format!("profile={pname}"));
                parts.push(format!("face_sim={sim:.2}"));
                matched_profile = Some((pid, pname));
            }
        }
        if let Some(id) = d
            .object_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            parts.push(format!("object_id={id}"));
        }
        let attrs_json = match &d.attributes {
            Some(Value::Object(map)) => {
                for (k, v) in map.iter().take(8) {
                    let sv = format_value(v);
                    if !sv.is_empty() {
                        parts.push(format!("{k}={sv}"));
                    }
                }
                serde_json::to_string(map).unwrap_or_else(|_| "{}".into())
            }
            Some(Value::String(s)) if !s.trim().is_empty() => {
                parts.push(format!("attributes={}", s.trim()));
                "{}".into()
            }
            _ => "{}".into(),
        };
        let detail: String = parts.join(" ").chars().take(500).collect();
        if is_counting_kind(&event_kind) {
            *derived_counts.entry(event_kind.clone()).or_insert(0) += 1;
        }
        // Crowd/vacancy zones only count people and emit their own zone events;
        // raw per-frame person alerts inside them would spam notifications.
        let count_only_person = base_kind == "person"
            && matched_zone.is_some_and(|z| matches!(z.kind.as_str(), "crowd" | "vacancy"));
        if count_only_person {
            continue;
        }
        out.events.push(AnalyticsEvent {
            kind: event_kind,
            detail,
            meta: crate::watchlists::DetectionMeta {
                captured_ms: Utc::now().timestamp_millis(),
                label: raw_label.to_string(),
                confidence: d.confidence.filter(|c| c.is_finite()),
                bbox: d.bbox,
                zone_id: matched_zone.map(|z| z.id),
                object_id: d.object_id.clone().unwrap_or_default(),
                plate: crate::watchlists::normalize_plate(plate_raw),
                plate_raw: plate_raw.to_string(),
                face: matched_profile
                    .as_ref()
                    .map(|(_, n)| n.clone())
                    .or_else(|| d.face.clone())
                    .unwrap_or_default(),
                face_profile_id: matched_profile.map(|(id, _)| id),
                attributes_json: attrs_json,
                snapshot: String::new(),
            },
        });
    }

    // Zone-level events: crowd threshold (rising edge), vacancy (occupied→empty).
    for z in zones {
        let people = *persons_in_zone.get(&z.id).unwrap_or(&0);
        match z.kind.as_str() {
            "crowd" => {
                let threshold = z
                    .params
                    .get("threshold")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(3)
                    .clamp(1, 1000);
                let now = people >= threshold;
                let prev = state.crowd.get(&z.id).copied().unwrap_or(false);
                if now && !prev {
                    out.events.push(AnalyticsEvent {
                        kind: "crowd".into(),
                        detail: format!("zone={} count={people} threshold={threshold}", z.name),
                        meta: crate::watchlists::DetectionMeta {
                            captured_ms: Utc::now().timestamp_millis(),
                            label: "crowd".into(),
                            zone_id: Some(z.id),
                            ..Default::default()
                        },
                    });
                }
                state.crowd.insert(z.id, now);
                if now {
                    *derived_counts.entry("crowd".into()).or_insert(0) += 1;
                }
            }
            "vacancy" => {
                let occupied = people > 0;
                let prev = state.occupied.get(&z.id).copied();
                if prev == Some(true) && !occupied {
                    out.events.push(AnalyticsEvent {
                        kind: "vacancy".into(),
                        detail: format!("zone={} empty", z.name),
                        meta: crate::watchlists::DetectionMeta {
                            captured_ms: Utc::now().timestamp_millis(),
                            label: "vacancy".into(),
                            zone_id: Some(z.id),
                            ..Default::default()
                        },
                    });
                    *derived_counts.entry("vacancy".into()).or_insert(0) += 1;
                }
                state.occupied.insert(z.id, occupied);
            }
            _ => {}
        }
    }

    // Counts: provided counts win; otherwise use derived detection counts.
    for (raw_kind, n) in provided_counts {
        if *n <= 0 {
            continue;
        }
        let (kind, _) = normalize_event_kind(raw_kind);
        if is_counting_kind(kind) || *n > 0 {
            *out.counts.entry(kind.to_string()).or_insert(0) += *n;
        }
    }
    for (kind, n) in derived_counts {
        out.counts.entry(kind).or_insert(n);
    }
    out
}

// ---- worker ----

pub fn spawn_worker(app: Arc<AppState>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_capture: HashMap<String, Instant> = HashMap::new();
        let mut last_emit: HashMap<String, Instant> = HashMap::new();
        let mut zone_state: HashMap<String, ZoneState> = HashMap::new();
        loop {
            tick.tick().await;
            let (settings, cameras): (AnalyticsSettings, Vec<Camera>) = {
                let conn = app.db.lock().unwrap();
                (
                    get_settings(&conn),
                    db::list_cameras(&conn)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|c| c.analytics_enabled)
                        .collect(),
                )
            };
            for cam in cameras {
                let cfg = &cam.analytics_config;
                let detector_url = cfg
                    .get("detector_url")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(settings.detector_url.as_str());
                if detector_url.is_empty() {
                    continue;
                }
                let api_key = cfg
                    .get("api_key")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(settings.api_key.as_str());
                let interval = cfg
                    .get("interval_seconds")
                    .and_then(|v| v.as_u64())
                    .map(|n| n.clamp(1, 120))
                    .unwrap_or(settings.interval_seconds as u64);
                let cooldown = cfg
                    .get("cooldown_seconds")
                    .and_then(|v| v.as_u64())
                    .map(|n| n.min(3600))
                    .unwrap_or(settings.cooldown_seconds as u64);
                let now = Instant::now();
                if let Some(prev) = last_capture.get(&cam.id)
                    && now.duration_since(*prev) < Duration::from_secs(interval)
                {
                    continue;
                }
                last_capture.insert(cam.id.clone(), now);

                let vf = {
                    let conn = app.db.lock().unwrap();
                    let masks =
                        crate::cam_ops::masks_for_camera(&conn, &cam.id).unwrap_or_default();
                    let dyn_active = crate::cam_ops::dynamic_mask_active(&conn, &cam.id, 5);
                    let rot = crate::hardware_ops::hardware_config_for(&conn, &cam.id).rotation_deg;
                    crate::api::append_rotation_vf(
                        crate::cam_ops::vf_for_camera(&cam, &masks, dyn_active),
                        rot,
                    )
                };
                let frame = match media::capture_snapshot_filtered(
                    &app.cfg.ffmpeg_path,
                    &cam.rtsp_url,
                    &cam.transport,
                    vf.as_deref(),
                )
                .await
                {
                    Ok(b) if !b.is_empty() => b,
                    Ok(_) => continue,
                    Err(e) => {
                        tracing::debug!(camera = %cam.id, "analytics frame capture failed: {e}");
                        continue;
                    }
                };
                let (zones, profiles): (Vec<AnalyticsZone>, Vec<FaceProfileVec>) = {
                    let conn = app.db.lock().unwrap();
                    let zones = list_zones(&conn, &cam.id).unwrap_or_default();
                    let profiles = conn
                        .prepare("SELECT id, name, embedding FROM face_profiles")
                        .and_then(|mut s| {
                            s.query_map([], |r| {
                                let id: i64 = r.get(0)?;
                                let name: String = r.get(1)?;
                                let raw: String = r.get(2)?;
                                let vec: Vec<f32> = serde_json::from_str(&raw).unwrap_or_default();
                                Ok((id, name, vec))
                            })?
                            .collect::<rusqlite::Result<Vec<_>>>()
                        })
                        .unwrap_or_default();
                    (zones, profiles)
                };
                let payload = json!({
                    "camera_id": cam.id,
                    "camera_name": cam.name,
                    "timestamp": Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                    "image": base64::engine::general_purpose::STANDARD.encode(&frame),
                    "image_mime": "image/jpeg",
                    "zones": zones.iter().map(|z| json!({
                        "id": z.id, "name": z.name, "kind": z.kind,
                        "x": z.x, "y": z.y, "w": z.w, "h": z.h, "params": z.params
                    })).collect::<Vec<_>>(),
                });
                let mut req = app.http.post(detector_url).json(&payload);
                if !api_key.is_empty() {
                    req = req.header("Authorization", format!("Bearer {api_key}"));
                }
                let resp = match req.send().await {
                    Ok(r) if r.status().is_success() => r,
                    Ok(r) => {
                        tracing::debug!(camera = %cam.id, "analytics detector HTTP {}", r.status());
                        continue;
                    }
                    Err(e) => {
                        tracing::debug!(camera = %cam.id, "analytics detector request failed: {e}");
                        continue;
                    }
                };
                let parsed: DetectorResponse = match resp.json().await {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::debug!(camera = %cam.id, "analytics detector bad JSON: {e}");
                        continue;
                    }
                };
                let size_filter = cam
                    .analytics_config
                    .get("size_filter")
                    .unwrap_or(&Value::Null);
                let outcome = {
                    let st = zone_state.entry(cam.id.clone()).or_default();
                    interpret_with_config(
                        &zones,
                        &parsed.detections,
                        &parsed.counts,
                        &profiles,
                        size_filter,
                        st,
                    )
                };
                let now_emit = Instant::now();
                let max_keep = Duration::from_secs(cooldown.max(60));
                if last_emit.len() > 4096 {
                    last_emit.retain(|_, t| now_emit.duration_since(*t) < max_keep);
                    if last_emit.len() > 4096 {
                        last_emit.clear();
                    }
                }
                let mut to_emit = Vec::new();
                for ev in outcome.events {
                    let extra_key = if !ev.meta.plate.is_empty() {
                        ev.meta.plate.as_str()
                    } else if !ev.meta.face.is_empty() {
                        ev.meta.face.as_str()
                    } else {
                        ""
                    };
                    let emit_key = format!("{}|{}|{}", cam.id, ev.kind, extra_key);
                    let allowed = last_emit.get(&emit_key).is_none_or(|t| {
                        now_emit.duration_since(*t) >= Duration::from_secs(cooldown)
                    });
                    if !allowed {
                        continue;
                    }
                    last_emit.insert(emit_key, now_emit);
                    to_emit.push(ev);
                }
                let snapshot_rel = if to_emit.is_empty() {
                    String::new()
                } else {
                    media::write_snapshot(&app.cfg.data_dir, &cam.id, &frame)
                        .await
                        .unwrap_or_default()
                };
                {
                    let conn = app.db.lock().unwrap();
                    for (kind, n) in &outcome.counts {
                        let _ = db::insert_analytics_count(&conn, &cam.id, kind, *n);
                    }
                    let now_ts = db::now();
                    for (zone_name, delta) in &outcome.occupancy_deltas {
                        let updated = if !zone_name.trim().is_empty() {
                            conn.execute(
                                "UPDATE occupancy_areas SET current_count = MAX(0, current_count + ?2), updated_at = ?3
                                 WHERE camera_id = ?1 AND LOWER(area_name) = LOWER(?4)",
                                params![cam.id, delta, now_ts, zone_name],
                            )
                            .unwrap_or(0)
                        } else {
                            0
                        };
                        if updated == 0 {
                            let area_count: i64 = conn
                                .query_row(
                                    "SELECT COUNT(*) FROM occupancy_areas WHERE camera_id = ?1",
                                    params![cam.id],
                                    |r| r.get(0),
                                )
                                .unwrap_or(0);
                            if area_count == 1 {
                                let _ = conn.execute(
                                    "UPDATE occupancy_areas SET current_count = MAX(0, current_count + ?2), updated_at = ?3 WHERE camera_id = ?1",
                                    params![cam.id, delta, now_ts],
                                );
                            }
                        }
                    }
                }
                for mut ev in to_emit {
                    ev.meta.snapshot = snapshot_rel.clone();
                    app.automation.send(crate::automation::Trigger::Event {
                        camera_id: cam.id.clone(),
                        kind: ev.kind,
                        detail: ev.detail,
                        meta: Some(Box::new(ev.meta)),
                    });
                }
            }
        }
    });
}

// ---- reports + search ----

fn allowed_camera_ids(conn: &Connection, user: &AuthUser) -> Vec<String> {
    let cams = db::list_cameras(conn).unwrap_or_default();
    cams.into_iter()
        .filter(|c| {
            user.role.unrestricted_cameras() || crate::auth::privilege_for(conn, user, &c.id) != 0
        })
        .map(|c| c.id)
        .collect()
}

#[derive(Debug, Default, Deserialize)]
struct ReportQuery {
    #[serde(default)]
    camera_id: Option<String>,
    #[serde(default)]
    days: Option<i64>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Option<String>,
}

async fn analytics_reports(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<ReportQuery>,
) -> R<Json<Value>> {
    let conn = app.db.lock().unwrap();
    if let Some(cam) = q.camera_id.as_deref().filter(|s| !s.is_empty()) {
        require_camera_access(&conn, &user, cam)?;
    }
    let days = q.days.unwrap_or(7).clamp(1, 366);
    let from = q.from.filter(|s| !s.trim().is_empty()).unwrap_or_else(|| {
        (Utc::now() - chrono::Duration::days(days)).to_rfc3339_opts(SecondsFormat::Secs, true)
    });
    let to = q.to.filter(|s| !s.trim().is_empty()).unwrap_or_else(|| {
        (Utc::now() + chrono::Duration::seconds(60)).to_rfc3339_opts(SecondsFormat::Secs, true)
    });

    let mut allowed = allowed_camera_ids(&conn, &user);
    if let Some(cam) = q.camera_id.as_deref().filter(|s| !s.is_empty()) {
        allowed.retain(|c| c == cam);
    }
    if allowed.is_empty() {
        return Ok(Json(
            json!({ "from": from, "to": to, "counts": [], "events": [] }),
        ));
    }
    let placeholders = std::iter::repeat_n("?", allowed.len())
        .collect::<Vec<_>>()
        .join(",");
    let mut params_vec: Vec<rusqlite::types::Value> =
        allowed.iter().map(|c| c.clone().into()).collect();
    params_vec.push(from.clone().into());
    params_vec.push(to.clone().into());

    let mut counts = Vec::new();
    let sql = format!(
        "SELECT substr(created_at,1,10) AS day, camera_id, kind, SUM(count) FROM analytics_counts
         WHERE camera_id IN ({placeholders}) AND created_at >= ? AND created_at <= ?
         GROUP BY day, camera_id, kind ORDER BY day DESC, camera_id, kind"
    );
    if let Ok(mut stmt) = conn.prepare(&sql) {
        let rows = stmt.query_map(params_from_iter(params_vec.iter()), |r| {
            Ok(json!({
                "day": r.get::<_, String>(0)?,
                "camera_id": r.get::<_, String>(1)?,
                "kind": r.get::<_, String>(2)?,
                "count": r.get::<_, i64>(3)?,
            }))
        });
        if let Ok(rows) = rows {
            for row in rows.flatten() {
                counts.push(row);
            }
        }
    }

    let kinds_ph = ANALYTICS_KINDS
        .iter()
        .map(|_| "?")
        .collect::<Vec<_>>()
        .join(",");
    let mut ev_params: Vec<rusqlite::types::Value> =
        allowed.iter().map(|c| c.clone().into()).collect();
    ev_params.extend(ANALYTICS_KINDS.iter().map(|k| (*k).to_string().into()));
    ev_params.push(from.clone().into());
    ev_params.push(to.clone().into());
    let mut events = Vec::new();
    let ev_sql = format!(
        "SELECT substr(created_at,1,10) AS day, camera_id, kind, COUNT(*) FROM events
         WHERE camera_id IN ({placeholders}) AND kind IN ({kinds_ph})
           AND created_at >= ? AND created_at <= ?
         GROUP BY day, camera_id, kind ORDER BY day DESC, camera_id, kind"
    );
    if let Ok(mut stmt) = conn.prepare(&ev_sql) {
        let rows = stmt.query_map(params_from_iter(ev_params.iter()), |r| {
            Ok(json!({
                "day": r.get::<_, String>(0)?,
                "camera_id": r.get::<_, String>(1)?,
                "kind": r.get::<_, String>(2)?,
                "count": r.get::<_, i64>(3)?,
            }))
        });
        if let Ok(rows) = rows {
            for row in rows.flatten() {
                events.push(row);
            }
        }
    }

    Ok(Json(json!({
        "from": from,
        "to": to,
        "counts": counts,
        "events": events,
    })))
}

#[derive(Debug, Default, Deserialize)]
struct SearchQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    camera_id: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
}

async fn analytics_search(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<SearchQuery>,
) -> R<Json<Vec<db::Event>>> {
    let conn = app.db.lock().unwrap();
    if let Some(cam) = q.camera_id.as_deref().filter(|s| !s.is_empty()) {
        require_camera_access(&conn, &user, cam)?;
    }
    let mut allowed = allowed_camera_ids(&conn, &user);
    if let Some(cam) = q.camera_id.as_deref().filter(|s| !s.is_empty()) {
        allowed.retain(|c| c == cam);
    }
    if allowed.is_empty() {
        return Ok(Json(Vec::new()));
    }
    let placeholders = std::iter::repeat_n("?", allowed.len())
        .collect::<Vec<_>>()
        .join(",");
    let mut sql = format!(
        "SELECT id, camera_id, kind, detail, created_at FROM events WHERE camera_id IN ({placeholders})"
    );
    let mut vals: Vec<rusqlite::types::Value> = allowed.into_iter().map(Into::into).collect();
    let kind_sel = q
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all");
    if let Some(kind) = kind_sel {
        if !ANALYTICS_KINDS.contains(&kind)
            && !crate::automation::CAMERA_EVENT_KINDS.contains(&kind)
        {
            return Err(bad(format!("unknown event kind: {kind}")));
        }
        sql.push_str(" AND kind = ?");
        vals.push(kind.to_string().into());
    } else {
        let kinds_ph = ANALYTICS_KINDS
            .iter()
            .map(|_| "?")
            .collect::<Vec<_>>()
            .join(",");
        sql.push_str(&format!(" AND kind IN ({kinds_ph})"));
        vals.extend(ANALYTICS_KINDS.iter().map(|k| (*k).to_string().into()));
    }
    if let Some(needle) = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        sql.push_str(" AND (detail LIKE ? OR kind LIKE ?)");
        vals.push(format!("%{needle}%").into());
        vals.push(format!("%{needle}%").into());
    }
    if let Some(from) = q.from.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        sql.push_str(" AND created_at >= ?");
        vals.push(from.to_string().into());
    }
    if let Some(to) = q.to.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        sql.push_str(" AND created_at <= ?");
        vals.push(to.to_string().into());
    }
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    sql.push_str(" ORDER BY id DESC LIMIT ?");
    vals.push(limit.into());
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(vals.iter()), |r| {
            Ok(db::Event {
                id: r.get(0)?,
                camera_id: r.get(1)?,
                kind: r.get(2)?,
                detail: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(rows))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/analytics/settings",
            get(get_analytics_settings).put(put_analytics_settings),
        )
        .route("/api/analytics/reports", get(analytics_reports))
        .route("/api/analytics/search", get(analytics_search))
        .route(
            "/api/cameras/{id}/analytics-zones",
            get(list_zones_handler).post(add_zone),
        )
        .route(
            "/api/analytics-zones/{id}",
            put(update_zone).delete(delete_zone),
        )
        .route("/api/face-profiles", get(list_faces).post(add_face))
        .route(
            "/api/face-profiles/{id}",
            put(update_face).delete(delete_face),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone(id: i64, name: &str, kind: &str, rect: (f64, f64, f64, f64)) -> AnalyticsZone {
        AnalyticsZone {
            id,
            camera_id: "cam1".into(),
            name: name.into(),
            kind: kind.into(),
            x: rect.0,
            y: rect.1,
            w: rect.2,
            h: rect.3,
            params: json!({}),
        }
    }

    fn det(label: &str, bbox: Option<[f64; 4]>) -> Detection {
        Detection {
            label: label.into(),
            confidence: Some(0.9),
            bbox,
            ..Default::default()
        }
    }

    #[test]
    fn settings_validation() {
        let ok = validate_settings(&AnalyticsSettings {
            detector_url: "http://127.0.0.1:9000/detect".into(),
            api_key: " k ".into(),
            interval_seconds: 0,
            cooldown_seconds: 10,
        })
        .unwrap();
        assert_eq!(ok.api_key, "k");
        assert_eq!(ok.interval_seconds, 2);
        let mut bad = ok.clone();
        bad.detector_url = "ftp://x".into();
        assert!(validate_settings(&bad).is_err());
        bad.detector_url.clear();
        assert!(validate_settings(&bad).is_ok());
        bad.interval_seconds = 999;
        assert!(validate_settings(&bad).is_err());
        bad.interval_seconds = 1;
        bad.cooldown_seconds = 4000;
        assert!(validate_settings(&bad).is_err());
    }

    #[test]
    fn zone_geometry() {
        let z = zone(1, "door", "intrusion", (0.1, 0.1, 0.5, 0.5));
        assert!(zone_contains(&z, 0.2, 0.2));
        assert!(zone_contains(&z, 0.6, 0.6));
        assert!(!zone_contains(&z, 0.7, 0.7));
        assert!(!zone_contains(&z, 0.05, 0.2));
    }

    #[test]
    fn labels_and_zones_produce_events() {
        let zones = vec![
            zone(1, "Entrance", "intrusion", (0.0, 0.0, 0.5, 1.0)),
            zone(2, "Yard", "object", (0.5, 0.0, 0.5, 1.0)),
        ];
        let dets = vec![
            Detection {
                label: "person".into(),
                bbox: Some([0.1, 0.1, 0.2, 0.2]),
                confidence: Some(0.91),
                ..Default::default()
            },
            Detection {
                label: "car".into(),
                bbox: Some([0.6, 0.1, 0.2, 0.2]),
                ..Default::default()
            },
            Detection {
                plate: Some("ABC123".into()),
                label: "license_plate".into(),
                bbox: Some([0.6, 0.6, 0.1, 0.1]),
                confidence: Some(0.8),
                ..Default::default()
            },
        ];
        let mut st = ZoneState::default();
        let out = interpret_detections(&zones, &dets, &HashMap::new(), &[], &mut st);
        let kinds: Vec<&str> = out.events.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(kinds, vec!["intrusion", "vehicle", "plate"]);
        assert!(out.events[0].detail.contains("label=person"));
        assert!(out.events[0].detail.contains("zone=Entrance"));
        assert!(out.events[0].detail.contains("confidence=0.91"));
        assert!(out.events[2].detail.contains("plate=ABC123"));
        assert_eq!(out.counts.get("intrusion"), Some(&1));
        assert_eq!(out.counts.get("vehicle"), Some(&1));
        assert_eq!(out.counts.get("plate"), Some(&1));
    }

    #[test]
    fn face_profile_annotation_and_custom_labels() {
        let dets = vec![
            Detection {
                label: "face".into(),
                face: Some("alice".into()),
                ..Default::default()
            },
            Detection {
                label: "custom_widget".into(),
                attributes: Some(json!({"color": "red", "size": 3})),
                ..Default::default()
            },
        ];
        let profiles = vec!["Alice".to_string()];
        let mut st = ZoneState::default();
        let out = interpret_detections(&[], &dets, &HashMap::new(), &profiles, &mut st);
        assert_eq!(out.events[0].kind, "face");
        assert!(out.events[0].detail.contains("profile=Alice"));
        assert_eq!(out.events[1].kind, "analytics");
        assert!(out.events[1].detail.contains("source=custom_widget"));
        assert!(out.events[1].detail.contains("color=red"));
        assert_eq!(out.counts.get("face"), Some(&1));
        assert!(!out.counts.contains_key("analytics"));
    }

    #[test]
    fn crowd_rising_edge_and_vacancy() {
        let mut crowd = zone(1, "Plaza", "crowd", (0.0, 0.0, 1.0, 1.0));
        crowd.params = json!({"threshold": 2});
        let vacancy = zone(2, "Lobby", "vacancy", (0.0, 0.0, 1.0, 1.0));
        let zones = vec![crowd, vacancy];
        let mut st = ZoneState::default();

        // one person: crowd below threshold, lobby occupied
        let one = vec![det("person", Some([0.1, 0.1, 0.1, 0.1]))];
        let out = interpret_detections(&zones, &one, &HashMap::new(), &[], &mut st);
        assert!(out.events.is_empty());

        // two people: crowd fires once
        let two = vec![
            det("person", Some([0.1, 0.1, 0.1, 0.1])),
            det("person", Some([0.2, 0.2, 0.1, 0.1])),
        ];
        let out = interpret_detections(&zones, &two, &HashMap::new(), &[], &mut st);
        assert_eq!(out.events.iter().filter(|e| e.kind == "crowd").count(), 1);
        let out = interpret_detections(&zones, &two, &HashMap::new(), &[], &mut st);
        assert!(out.events.iter().all(|e| e.kind != "crowd"));

        // nobody: vacancy fires once on occupied→empty
        let out = interpret_detections(&zones, &[], &HashMap::new(), &[], &mut st);
        assert_eq!(out.events.iter().filter(|e| e.kind == "vacancy").count(), 1);
        let out = interpret_detections(&zones, &[], &HashMap::new(), &[], &mut st);
        assert!(out.events.is_empty());
    }

    #[test]
    fn provided_counts_take_precedence() {
        let mut provided = HashMap::new();
        provided.insert("person".to_string(), 7);
        provided.insert("vehicle".to_string(), 0);
        let dets = vec![det("person", None)];
        let mut st = ZoneState::default();
        let out = interpret_detections(&[], &dets, &provided, &[], &mut st);
        assert_eq!(out.counts.get("person"), Some(&7));
        assert!(!out.counts.contains_key("vehicle"));
    }

    #[test]
    fn zone_validation() {
        let good = ZoneBody {
            name: " Door ".into(),
            kind: "INTRUSION".into(),
            x: 0.1,
            y: 0.1,
            w: 0.5,
            h: 0.5,
            params: json!({"threshold": 2}),
        };
        let (name, kind, ..) = validate_zone(&good).unwrap();
        assert_eq!(name, "Door");
        assert_eq!(kind, "intrusion");
        let mut bad = ZoneBody {
            kind: "bogus".into(),
            ..good
        };
        assert!(validate_zone(&bad).is_err());
        bad.kind = "object".into();
        bad.x = 0.8;
        bad.w = 0.5;
        assert!(validate_zone(&bad).is_err());
        bad.x = f64::NAN;
        assert!(validate_zone(&bad).is_err());
        bad.x = 0.0;
        bad.params = json!([1, 2]);
        assert!(validate_zone(&bad).is_err());
    }
}
