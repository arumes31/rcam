//! Structured detection records, zone geometry, plate watchlists, occupancy
//! areas, stored event snapshots and analytics retention.

use std::collections::BTreeMap;
use std::path::Path as FsPath;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Extension, Json, Router};
use chrono::{SecondsFormat, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::{
    ApiError, AppState, bad, log_op, require_camera_access, require_camera_priv, require_cap,
};
use crate::auth::{
    AuthUser, PRIV_LIVE, PRIV_PLAYBACK, PRIV_SNAPSHOT, authenticate_bearer, privilege_for,
};
use crate::db;
use crate::integrations::ALL_DETECTION_KINDS;
use crate::media_ops::normalize_event_kind;
use crate::playback_ops::{file_response, safe_rel_path};
use crate::totp::{media_url_for, verify_media_token};

type R<T> = std::result::Result<T, ApiError>;

const SNAPSHOT_URL_TTL_SECS: i64 = 3600;
const PRUNE_BATCH: i64 = 500;
const EXPORT_MAX_ROWS: usize = 100_000;
const PLATE_MAX_CHARS: usize = 16;
const RETENTION_KEY: &str = "analytics_retention";

// ---- schema ----

pub fn init_schema(conn: &Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS event_objects (
            event_id INTEGER PRIMARY KEY,
            camera_id TEXT NOT NULL,
            captured_ms INTEGER NOT NULL,
            label TEXT NOT NULL DEFAULT '',
            confidence REAL,
            x REAL, y REAL, w REAL, h REAL,
            zone_id INTEGER,
            object_id TEXT NOT NULL DEFAULT '',
            plate TEXT NOT NULL DEFAULT '',
            plate_raw TEXT NOT NULL DEFAULT '',
            face TEXT NOT NULL DEFAULT '',
            face_profile_id INTEGER,
            attributes_json TEXT NOT NULL DEFAULT '{}',
            snapshot TEXT NOT NULL DEFAULT '',
            verdict TEXT NOT NULL DEFAULT '',
            verdict_by TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_eo_cam_time ON event_objects(camera_id, captured_ms);
        CREATE INDEX IF NOT EXISTS idx_eo_plate ON event_objects(plate, captured_ms) WHERE plate <> '';
        CREATE INDEX IF NOT EXISTS idx_eo_snapshot ON event_objects(snapshot) WHERE snapshot <> '';
        CREATE TABLE IF NOT EXISTS plate_watchlist (
            id INTEGER PRIMARY KEY,
            plate TEXT NOT NULL UNIQUE,
            list_kind TEXT NOT NULL,
            label TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS occupancy_areas (
            id INTEGER PRIMARY KEY,
            area_name TEXT NOT NULL,
            camera_id TEXT NOT NULL,
            max_capacity INTEGER NOT NULL DEFAULT 0,
            current_count INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_occupancy_camera ON occupancy_areas(camera_id);",
    )?;
    Ok(())
}

// ---- detection records ----

/// Structured data of one detection, stored next to its `events` row.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DetectionMeta {
    /// Unix milliseconds of the analyzed frame; 0 = time of insertion.
    pub captured_ms: i64,
    pub label: String,
    pub confidence: Option<f64>,
    /// Normalized [x, y, w, h] in 0..=1.
    pub bbox: Option<[f64; 4]>,
    pub zone_id: Option<i64>,
    pub object_id: String,
    pub plate: String,
    pub plate_raw: String,
    pub face: String,
    pub face_profile_id: Option<i64>,
    pub attributes_json: String,
    /// `snapshots/<file>.jpg`, or empty.
    pub snapshot: String,
}

/// Uppercase alphanumerics only, at most 16 characters.
pub fn normalize_plate(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_uppercase)
        .take(PLATE_MAX_CHARS)
        .collect()
}

/// File name of a `snapshots/<file>` path, or `None` if it could leave the
/// snapshot directory.
fn snapshot_file_name(rel: &str) -> Option<&str> {
    let name = rel.strip_prefix("snapshots/")?;
    // ':' covers Windows drive prefixes and alternate data streams.
    (safe_rel_path(rel) && !name.contains(['/', ':'])).then_some(name)
}

/// Boxes outside 0..=1 are most likely pixel coordinates.
fn normalized_bbox(bbox: [f64; 4]) -> Option<[f64; 4]> {
    let [x, y, w, h] = bbox;
    // Tolerates float rounding at the right and bottom edges.
    let max = 1.0 + 1e-6;
    (bbox.iter().all(|v| (0.0..=max).contains(v)) && x + w <= max && y + h <= max).then_some(bbox)
}

fn capped(s: &str) -> String {
    s.trim().chars().take(200).collect()
}

/// Detector data is untrusted: an unusable field is blanked instead of losing
/// the whole record.
pub fn insert_event_object(
    conn: &Connection,
    event_id: i64,
    camera_id: &str,
    meta: &DetectionMeta,
) -> anyhow::Result<()> {
    let captured_ms = if meta.captured_ms > 0 {
        meta.captured_ms
    } else {
        Utc::now().timestamp_millis()
    };
    let [x, y, w, h] = match meta.bbox.and_then(normalized_bbox) {
        Some(b) => b.map(Some),
        None => [None; 4],
    };
    let plate_raw = if meta.plate_raw.trim().is_empty() {
        &meta.plate
    } else {
        &meta.plate_raw
    };
    let plate = match normalize_plate(&meta.plate) {
        p if p.is_empty() => normalize_plate(plate_raw),
        p => p,
    };
    let attributes = if meta.attributes_json.len() <= 4000
        && serde_json::from_str::<serde_json::Map<String, Value>>(&meta.attributes_json).is_ok()
    {
        meta.attributes_json.as_str()
    } else {
        "{}"
    };
    let snapshot = snapshot_file_name(&meta.snapshot).map_or("", |_| meta.snapshot.as_str());
    conn.execute(
        "INSERT INTO event_objects (event_id, camera_id, captured_ms, label, confidence, x, y, w, h,
            zone_id, object_id, plate, plate_raw, face, face_profile_id, attributes_json, snapshot)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        params![
            event_id,
            camera_id,
            captured_ms,
            capped(&meta.label),
            meta.confidence.filter(|c| c.is_finite()),
            x,
            y,
            w,
            h,
            meta.zone_id,
            capped(&meta.object_id),
            plate,
            capped(plate_raw),
            capped(&meta.face),
            meta.face_profile_id,
            attributes,
            snapshot,
        ],
    )?;
    Ok(())
}

/// `(list_kind, label)` of the watchlist entry for `raw_plate`.
pub fn match_plate_watchlist(
    conn: &Connection,
    raw_plate: &str,
) -> anyhow::Result<Option<(String, String)>> {
    Ok(conn
        .query_row(
            "SELECT list_kind, label FROM plate_watchlist WHERE plate = ?1",
            [normalize_plate(raw_plate)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

// ---- geometry and matching (pure) ----

/// Even-odd ray casting; fewer than 3 vertices contain nothing.
pub fn point_in_polygon(px: f64, py: f64, pts: &[[f64; 2]]) -> bool {
    if pts.len() < 3 {
        return false;
    }
    let mut inside = false;
    let mut prev = pts[pts.len() - 1];
    for &cur in pts {
        let ([x1, y1], [x2, y2]) = (prev, cur);
        if (y1 > py) != (y2 > py) && px < (x2 - x1) * (py - y1) / (y2 - y1) + x1 {
            inside = !inside;
        }
        prev = cur;
    }
    inside
}

/// Tests the drawn polygon in `params.points`, or the rectangle without one.
pub fn zone_matches_point(
    zone_x: f64,
    zone_y: f64,
    zone_w: f64,
    zone_h: f64,
    params: &Value,
    px: f64,
    py: f64,
) -> bool {
    let polygon = params
        .get("points")
        .and_then(|v| Vec::<[f64; 2]>::deserialize(v).ok())
        .filter(|pts| pts.len() >= 3);
    match polygon {
        Some(pts) => point_in_polygon(px, py, &pts),
        None => {
            (zone_x..=zone_x + zone_w).contains(&px) && (zone_y..=zone_y + zone_h).contains(&py)
        }
    }
}

/// `params.classes` entries match the raw label or its event kind, so
/// `vehicle` also allows `car`. A missing or empty list allows everything.
pub fn class_allowed(params: &Value, label: &str) -> bool {
    let Some(classes) = params
        .get("classes")
        .and_then(Value::as_array)
        .filter(|c| !c.is_empty())
    else {
        return true;
    };
    let label = label.trim();
    let kind = normalize_event_kind(label).0;
    classes
        .iter()
        .filter_map(Value::as_str)
        .map(str::trim)
        .any(|c| c.eq_ignore_ascii_case(label) || c.eq_ignore_ascii_case(kind))
}

/// Width and height must both lie within the `min` and `max` example boxes
/// (`[x, y, w, h]`); a missing or malformed bound is ignored.
pub fn bbox_passes_size_filter(bbox: [f64; 4], size_filter: &Value) -> bool {
    let bound = |key: &str| {
        size_filter
            .get(key)
            .and_then(|v| <[f64; 4]>::deserialize(v).ok())
    };
    let [_, _, w, h] = bbox;
    bound("min").is_none_or(|[_, _, min_w, min_h]| w >= min_w && h >= min_h)
        && bound("max").is_none_or(|[_, _, max_w, max_h]| w <= max_w && h <= max_h)
}

/// True when the move `prev` -> `curr` crosses the line `start` -> `end`.
/// `a_to_b` is the side the zone editor's arrow points to: for a line drawn
/// left to right that is downwards. Unknown directions count as `both`.
pub fn tripwire_crossed(
    prev: (f64, f64),
    curr: (f64, f64),
    start: (f64, f64),
    end: (f64, f64),
    direction: &str,
) -> bool {
    let cross = |o: (f64, f64), a: (f64, f64), b: (f64, f64)| {
        (a.0 - o.0) * (b.1 - o.1) - (a.1 - o.1) * (b.0 - o.0)
    };
    // A point exactly on the line counts as the positive side, so a path that
    // stops on the line triggers once instead of never or twice.
    let was_positive = cross(start, end, prev) >= 0.0;
    let is_positive = cross(start, end, curr) >= 0.0;
    let within_segment = cross(prev, curr, start) * cross(prev, curr, end) <= 0.0;
    was_positive != is_positive
        && within_segment
        && match direction {
            "a_to_b" => is_positive,
            "b_to_a" => !is_positive,
            _ => true,
        }
}

/// `None` for empty, differently sized, zero-length or non-finite vectors.
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> Option<f32> {
    if a.len() != b.len() {
        return None;
    }
    let (mut dot, mut na, mut nb) = (0f64, 0f64, 0f64);
    for (&x, &y) in a.iter().zip(b) {
        let (x, y) = (f64::from(x), f64::from(y));
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    let sim = dot / (na.sqrt() * nb.sqrt());
    sim.is_finite().then_some(sim.clamp(-1.0, 1.0) as f32)
}

// ---- retention ----

/// 0 = keep forever / no size limit. Fields have no serde defaults, so an
/// incomplete PUT is rejected instead of silently enabling deletion.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct AnalyticsRetention {
    event_days: u32,
    count_days: u32,
    snapshot_days: u32,
    snapshot_max_mb: u64,
}

impl Default for AnalyticsRetention {
    fn default() -> Self {
        AnalyticsRetention {
            event_days: 0,
            count_days: 0,
            snapshot_days: 30,
            snapshot_max_mb: 2048,
        }
    }
}

/// Apply `settings.analytics_retention`; returns `(snapshot files removed,
/// event and count rows removed)`. Evidence attached to a case is kept.
///
/// Blocking. Pass a dedicated connection rather than `AppState::db`: files are
/// then removed while no lock is held, as every batch commits on its own.
/// Files without an `event_objects` row (rule and e-mail snapshots) are not
/// touched.
#[allow(dead_code)] // called by the hourly retention task
pub fn prune_expired_snapshots_and_events(
    conn: &Connection,
    data_dir: &FsPath,
) -> anyhow::Result<(u64, u64)> {
    let cfg: AnalyticsRetention = db::get_json_setting(conn, RETENTION_KEY)?;
    let cutoff =
        |days: u32| (days > 0).then(|| Utc::now() - chrono::Duration::days(i64::from(days)));
    // The fallbacks sort before every stored value, so nothing expires.
    let text_cutoff = |days: u32| {
        cutoff(days).map_or_else(String::new, |t| {
            t.to_rfc3339_opts(SecondsFormat::Secs, true)
        })
    };
    let snapshot_cutoff = cutoff(cfg.snapshot_days).map_or(i64::MIN, |t| t.timestamp_millis());
    let event_cutoff = text_cutoff(cfg.event_days);
    let mut files = 0u64;
    let mut rows = 0u64;

    // Events of one frame share a file, so expiry is decided per file. Paging
    // by name keeps a file that cannot be removed from stalling the loop.
    let mut after = String::new();
    loop {
        let batch = conn
            .prepare(
                "SELECT o.snapshot FROM event_objects o LEFT JOIN events e ON e.id = o.event_id
                 WHERE o.snapshot <> '' AND o.snapshot > ?1
                 GROUP BY o.snapshot
                 HAVING (MAX(o.captured_ms) < ?2 OR MAX(e.created_at) < ?3)
                    AND SUM(EXISTS(SELECT 1 FROM case_items c WHERE c.event_id = o.event_id)) = 0
                 ORDER BY o.snapshot LIMIT ?4",
            )?
            .query_map(
                params![after, snapshot_cutoff, event_cutoff, PRUNE_BATCH],
                |r| r.get(0),
            )?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        let Some(last) = batch.last() else { break };
        after = last.clone();
        files += remove_snapshots(conn, data_dir, &batch)?;
    }

    if cfg.snapshot_max_mb > 0 {
        let stored = conn
            .prepare(
                "SELECT o.snapshot,
                        SUM(EXISTS(SELECT 1 FROM case_items c WHERE c.event_id = o.event_id))
                 FROM event_objects o WHERE o.snapshot <> ''
                 GROUP BY o.snapshot ORDER BY MAX(o.captured_ms)",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? > 0)))?
            .collect::<rusqlite::Result<Vec<(String, bool)>>>()?;
        let sized: Vec<(String, bool, u64)> = stored
            .into_iter()
            .map(|(rel, in_case)| {
                let size = snapshot_file_name(&rel)
                    .and_then(|n| std::fs::metadata(data_dir.join("snapshots").join(n)).ok())
                    .map_or(0, |m| m.len());
                (rel, in_case, size)
            })
            .collect();
        let mut total: u64 = sized.iter().map(|(_, _, size)| size).sum();
        let max = cfg.snapshot_max_mb.saturating_mul(1024 * 1024);
        let mut excess = Vec::new();
        for (rel, in_case, size) in sized {
            if total <= max {
                break;
            }
            if !in_case && size > 0 {
                total -= size;
                excess.push(rel);
            }
        }
        for batch in excess.chunks(PRUNE_BATCH as usize) {
            files += remove_snapshots(conn, data_dir, batch)?;
        }
    }

    // An event whose snapshot is still stored (shared with case evidence, or
    // not removable) stays, because its row is the only link to the file.
    loop {
        let tx = conn.unchecked_transaction()?;
        let ids = tx
            .prepare(
                "DELETE FROM events WHERE id IN (
                    SELECT e.id FROM events e
                    WHERE e.created_at < ?1
                      AND NOT EXISTS (SELECT 1 FROM case_items c WHERE c.event_id = e.id)
                      AND NOT EXISTS (SELECT 1 FROM event_objects o
                                      WHERE o.event_id = e.id AND o.snapshot <> '')
                    LIMIT ?2) RETURNING id",
            )?
            .query_map(params![event_cutoff, PRUNE_BATCH], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<i64>>>()?;
        if ids.is_empty() {
            break;
        }
        // Same transaction: SQLite may reuse event ids, and a leftover row
        // would then describe the wrong event.
        tx.execute(
            "DELETE FROM event_objects WHERE event_id IN (SELECT value FROM json_each(?1))",
            [serde_json::to_string(&ids)?],
        )?;
        tx.commit()?;
        rows += ids.len() as u64;
    }

    let count_cutoff = text_cutoff(cfg.count_days);
    loop {
        let n = conn.execute(
            "DELETE FROM analytics_counts WHERE id IN (
                SELECT id FROM analytics_counts WHERE created_at < ?1 LIMIT ?2)",
            params![count_cutoff, PRUNE_BATCH],
        )?;
        if n == 0 {
            break;
        }
        rows += n as u64;
    }
    Ok((files, rows))
}

/// Remove files first and unlink their rows afterwards, so a crash in between
/// is repaired by the next run instead of leaving an untracked file.
fn remove_snapshots(conn: &Connection, data_dir: &FsPath, rels: &[String]) -> anyhow::Result<u64> {
    let mut removed = 0;
    let mut gone = Vec::with_capacity(rels.len());
    for rel in rels {
        // An invalid path is only unlinked, never followed.
        if let Some(name) = snapshot_file_name(rel) {
            match std::fs::remove_file(data_dir.join("snapshots").join(name)) {
                Ok(()) => removed += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    tracing::warn!("cannot remove snapshot {rel}: {e}");
                    continue;
                }
            }
        }
        gone.push(rel);
    }
    conn.execute(
        "UPDATE event_objects SET snapshot = '' WHERE snapshot IN (SELECT value FROM json_each(?1))",
        [serde_json::to_string(&gone)?],
    )?;
    Ok(removed)
}

async fn get_retention(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<AnalyticsRetention>> {
    require_cap(&user, user.role.can_manage_system(), "analytics retention")?;
    let conn = app.db.lock().unwrap();
    Ok(Json(db::get_json_setting(&conn, RETENTION_KEY)?))
}

async fn put_retention(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(cfg): Json<AnalyticsRetention>,
) -> R<Json<AnalyticsRetention>> {
    require_cap(&user, user.role.can_manage_system(), "analytics retention")?;
    if [cfg.event_days, cfg.count_days, cfg.snapshot_days]
        .iter()
        .any(|d| *d > 3650)
    {
        return Err(bad("retention days must be 0..=3650 (0 = keep forever)"));
    }
    let conn = app.db.lock().unwrap();
    db::set_json_setting(&conn, RETENTION_KEY, &cfg)?;
    log_op(
        &conn,
        &user.username,
        "analytics_retention_update",
        Some(&serde_json::to_string(&cfg)?),
    );
    Ok(Json(cfg))
}

// ---- event detail, verdict and snapshots ----

/// Cameras (id -> name) on which the caller holds `bit`, narrowed to `camera_id`.
fn cameras_with(
    conn: &Connection,
    user: &AuthUser,
    camera_id: Option<&str>,
    bit: u8,
) -> R<BTreeMap<String, String>> {
    let wanted = camera_id.filter(|s| !s.is_empty());
    if let Some(id) = wanted {
        require_camera_priv(conn, user, id, bit)?;
    }
    Ok(db::list_cameras(conn)?
        .into_iter()
        .filter(|c| wanted.is_none_or(|id| id == c.id))
        .filter(|c| privilege_for(conn, user, &c.id) & bit != 0)
        .map(|c| (c.id, c.name))
        .collect())
}

/// JSON array of camera ids for `IN (SELECT value FROM json_each(?))`.
fn id_list(cameras: &BTreeMap<String, String>) -> String {
    json!(cameras.keys().collect::<Vec<_>>()).to_string()
}

/// Signed URL, or `None` without a file or without the snapshot privilege.
pub(crate) fn signed_snapshot_url(
    app: &AppState,
    conn: &Connection,
    user: &AuthUser,
    camera_id: &str,
    snapshot: &str,
) -> Option<String> {
    (!snapshot.is_empty() && privilege_for(conn, user, camera_id) & PRIV_SNAPSHOT != 0).then(|| {
        media_url_for(
            &app.media_secret,
            snapshot,
            Utc::now().timestamp(),
            SNAPSHOT_URL_TTL_SECS,
        )
    })
}

async fn get_event(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<Json<Value>> {
    let conn = app.db.lock().unwrap();
    let (camera_id, snapshot, mut event) = conn
        .query_row(
            "SELECT e.camera_id, e.kind, e.detail, e.created_at, o.captured_ms, o.label,
                    o.confidence, o.x, o.y, o.w, o.h, o.zone_id, o.object_id, o.plate, o.plate_raw,
                    o.face, o.face_profile_id, o.attributes_json, o.snapshot, o.verdict, o.verdict_by
             FROM events e LEFT JOIN event_objects o ON o.event_id = e.id WHERE e.id = ?1",
            [id],
            |r| {
                let text = |i: usize| r.get::<_, Option<String>>(i);
                let num = |i: usize| r.get::<_, Option<f64>>(i);
                let bbox = match (num(7)?, num(8)?, num(9)?, num(10)?) {
                    (Some(x), Some(y), Some(w), Some(h)) => Some([x, y, w, h]),
                    _ => None,
                };
                let attributes = text(17)?
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    .unwrap_or_else(|| json!({}));
                let camera_id: String = r.get(0)?;
                let event = json!({
                    "id": id,
                    "camera_id": camera_id,
                    "kind": r.get::<_, String>(1)?,
                    "detail": text(2)?,
                    "created_at": r.get::<_, String>(3)?,
                    "captured_ms": r.get::<_, Option<i64>>(4)?,
                    "label": text(5)?,
                    "confidence": num(6)?,
                    "bbox": bbox,
                    "zone_id": r.get::<_, Option<i64>>(11)?,
                    "object_id": text(12)?,
                    "plate": text(13)?,
                    "plate_raw": text(14)?,
                    "face": text(15)?,
                    "face_profile_id": r.get::<_, Option<i64>>(16)?,
                    "attributes": attributes,
                    "verdict": text(19)?.unwrap_or_default(),
                    "verdict_by": text(20)?.unwrap_or_default(),
                });
                Ok((camera_id, text(18)?.unwrap_or_default(), event))
            },
        )
        .optional()?
        .ok_or_else(|| ApiError::NotFound("event not found".into()))?;
    require_camera_priv(&conn, &user, &camera_id, PRIV_LIVE)?;
    event["snapshot_url"] = json!(signed_snapshot_url(
        &app, &conn, &user, &camera_id, &snapshot
    ));
    Ok(Json(event))
}

#[derive(Deserialize)]
struct VerdictBody {
    verdict: String,
}

async fn set_verdict(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(body): Json<VerdictBody>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_cameras(), "event verdicts")?;
    if !["", "confirmed", "false_positive"].contains(&body.verdict.as_str()) {
        return Err(bad("verdict must be confirmed, false_positive or empty"));
    }
    let conn = app.db.lock().unwrap();
    let camera_id: String = conn
        .query_row("SELECT camera_id FROM events WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or_else(|| ApiError::NotFound("event not found".into()))?;
    require_camera_access(&conn, &user, &camera_id)?;
    // Events recorded before structured records existed have no row yet.
    conn.execute(
        "INSERT INTO event_objects (event_id, camera_id, captured_ms, verdict, verdict_by)
         SELECT id, camera_id, COALESCE(CAST(strftime('%s', created_at) AS INTEGER), 0) * 1000, ?2, ?3
         FROM events WHERE id = ?1
         ON CONFLICT(event_id) DO UPDATE
         SET verdict = excluded.verdict, verdict_by = excluded.verdict_by",
        params![id, body.verdict, user.username],
    )?;
    log_op(
        &conn,
        &user.username,
        "event_verdict",
        Some(&format!("{id}: {}", body.verdict)),
    );
    Ok(Json(json!({ "event_id": id, "verdict": body.verdict })))
}

#[derive(Deserialize)]
struct MediaSigQuery {
    exp: Option<i64>,
    sig: Option<String>,
}

/// Camera id of `<camera_id>-<date>-<time>-<uid>.jpg`; the id may contain dashes.
fn camera_from_snapshot_name(name: &str) -> Option<&str> {
    name.rsplitn(4, '-').nth(3).filter(|s| !s.is_empty())
}

async fn serve_snapshot(
    State(app): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(file): Path<String>,
    Query(q): Query<MediaSigQuery>,
) -> R<Response> {
    let rel = format!("snapshots/{file}");
    if snapshot_file_name(&rel).is_none() {
        return Err(bad("invalid snapshot path"));
    }
    let signed = matches!((q.exp, q.sig.as_deref()), (Some(exp), Some(sig))
        if verify_media_token(&app.media_secret, &rel, exp, sig, Utc::now().timestamp()));
    // The auth middleware only guards /api/*.
    if !signed {
        let user = authenticate_bearer(&app, &headers, "GET", &format!("/{rel}")).map_err(
            |(status, msg)| {
                if status == StatusCode::FORBIDDEN {
                    ApiError::Forbidden(msg.into())
                } else {
                    ApiError::Unauthorized(msg.into())
                }
            },
        )?;
        let conn = app.db.lock().unwrap();
        let camera_id = conn
            .query_row(
                "SELECT camera_id FROM event_objects WHERE snapshot = ?1 AND snapshot <> '' LIMIT 1",
                [&rel],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .or_else(|| camera_from_snapshot_name(&file).map(str::to_string))
            .ok_or_else(|| ApiError::NotFound("snapshot not found".into()))?;
        require_camera_priv(&conn, &user, &camera_id, PRIV_SNAPSHOT)?;
    }
    let missing = |_| ApiError::NotFound("snapshot not found".into());
    let base = std::fs::canonicalize(app.cfg.data_dir.join("snapshots")).map_err(missing)?;
    let full = std::fs::canonicalize(base.join(&file)).map_err(missing)?;
    if !full.starts_with(&base) {
        return Err(bad("invalid snapshot path"));
    }
    file_response(&full, &headers, None).await
}

// ---- plate watchlist ----

#[derive(Serialize)]
struct PlateEntry {
    id: i64,
    plate: String,
    list_kind: String,
    label: String,
    created_by: String,
    created_at: String,
}

const PLATE_COLS: &str = "id, plate, list_kind, label, created_by, created_at";

fn row_to_plate(r: &rusqlite::Row) -> rusqlite::Result<PlateEntry> {
    Ok(PlateEntry {
        id: r.get(0)?,
        plate: r.get(1)?,
        list_kind: r.get(2)?,
        label: r.get(3)?,
        created_by: r.get(4)?,
        created_at: r.get(5)?,
    })
}

#[derive(Deserialize)]
struct PlateBody {
    plate: String,
    list_kind: String,
    #[serde(default)]
    label: String,
}

/// Normalized plate and trimmed label.
fn validate_plate(body: &PlateBody) -> R<(String, String)> {
    let plate = normalize_plate(&body.plate);
    if plate.is_empty() {
        return Err(bad("plate must contain letters or digits"));
    }
    if !["allow", "block", "vip"].contains(&body.list_kind.as_str()) {
        return Err(bad("list_kind must be allow, block or vip"));
    }
    let label = body.label.trim();
    if label.chars().count() > 200 {
        return Err(bad("label too long (max 200 characters)"));
    }
    Ok((plate, label.to_string()))
}

fn plate_write_error(e: rusqlite::Error) -> ApiError {
    if e.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation) {
        bad("plate is already on a watchlist")
    } else {
        e.into()
    }
}

async fn list_plates(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Vec<PlateEntry>>> {
    require_cap(&user, user.role.can_manage_cameras(), "plate watchlists")?;
    let conn = app.db.lock().unwrap();
    let rows = conn
        .prepare(&format!(
            "SELECT {PLATE_COLS} FROM plate_watchlist ORDER BY plate"
        ))?
        .query_map([], row_to_plate)?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Json(rows))
}

async fn add_plate(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(body): Json<PlateBody>,
) -> R<(StatusCode, Json<PlateEntry>)> {
    require_cap(&user, user.role.can_manage_cameras(), "plate watchlists")?;
    let (plate, label) = validate_plate(&body)?;
    let conn = app.db.lock().unwrap();
    let entry = conn
        .query_row(
            &format!(
                "INSERT INTO plate_watchlist (plate, list_kind, label, created_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5) RETURNING {PLATE_COLS}"
            ),
            params![plate, body.list_kind, label, user.username, db::now()],
            row_to_plate,
        )
        .map_err(plate_write_error)?;
    log_op(
        &conn,
        &user.username,
        "plate_watchlist_add",
        Some(&format!("{plate} ({})", body.list_kind)),
    );
    Ok((StatusCode::CREATED, Json(entry)))
}

async fn update_plate(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(body): Json<PlateBody>,
) -> R<Json<PlateEntry>> {
    require_cap(&user, user.role.can_manage_cameras(), "plate watchlists")?;
    let (plate, label) = validate_plate(&body)?;
    let conn = app.db.lock().unwrap();
    let entry = conn
        .query_row(
            &format!(
                "UPDATE plate_watchlist SET plate = ?1, list_kind = ?2, label = ?3
                 WHERE id = ?4 RETURNING {PLATE_COLS}"
            ),
            params![plate, body.list_kind, label, id],
            row_to_plate,
        )
        .optional()
        .map_err(plate_write_error)?
        .ok_or_else(|| ApiError::NotFound("watchlist entry not found".into()))?;
    log_op(
        &conn,
        &user.username,
        "plate_watchlist_update",
        Some(&format!("{id}: {plate} ({})", body.list_kind)),
    );
    Ok(Json(entry))
}

async fn delete_plate(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_cameras(), "plate watchlists")?;
    let conn = app.db.lock().unwrap();
    let plate: String = conn
        .query_row(
            "DELETE FROM plate_watchlist WHERE id = ?1 RETURNING plate",
            [id],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| ApiError::NotFound("watchlist entry not found".into()))?;
    log_op(
        &conn,
        &user.username,
        "plate_watchlist_delete",
        Some(&format!("{id}: {plate}")),
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct PlateHistoryQuery {
    plate: Option<String>,
    camera_id: Option<String>,
    limit: Option<i64>,
}

/// Watchlist labels may name people, so only the list kind is returned here.
async fn plate_history(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<PlateHistoryQuery>,
) -> R<Json<Vec<Value>>> {
    let plate = match q.plate.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        Some(raw) => match normalize_plate(raw) {
            p if p.is_empty() => return Err(bad("plate must contain letters or digits")),
            p => Some(p),
        },
        None => None,
    };
    let conn = app.db.lock().unwrap();
    let cameras = cameras_with(&conn, &user, q.camera_id.as_deref(), PRIV_PLAYBACK)?;
    let rows = conn
        .prepare(
            "SELECT o.event_id, o.camera_id, o.captured_ms, o.plate, o.plate_raw, o.confidence,
                    o.snapshot, w.list_kind
             FROM event_objects o LEFT JOIN plate_watchlist w ON w.plate = o.plate
             WHERE o.plate <> '' AND (?1 IS NULL OR o.plate = ?1)
               AND o.camera_id IN (SELECT value FROM json_each(?2))
             ORDER BY o.captured_ms DESC, o.event_id DESC LIMIT ?3",
        )?
        .query_map(
            params![
                plate,
                id_list(&cameras),
                q.limit.unwrap_or(100).clamp(1, 1000)
            ],
            |r| {
                let camera_id: String = r.get(1)?;
                Ok(json!({
                    "event_id": r.get::<_, i64>(0)?,
                    "camera_name": cameras.get(&camera_id),
                    "captured_ms": r.get::<_, i64>(2)?,
                    "plate": r.get::<_, String>(3)?,
                    "plate_raw": r.get::<_, String>(4)?,
                    "confidence": r.get::<_, Option<f64>>(5)?,
                    "snapshot_url":
                        signed_snapshot_url(&app, &conn, &user, &camera_id, &r.get::<_, String>(6)?),
                    "list_kind": r.get::<_, Option<String>>(7)?,
                    "camera_id": camera_id,
                }))
            },
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Json(rows))
}

// ---- occupancy ----

#[derive(Serialize)]
struct OccupancyArea {
    id: i64,
    area_name: String,
    camera_id: String,
    /// 0 = no limit.
    max_capacity: i64,
    current_count: i64,
    updated_at: String,
}

const AREA_COLS: &str = "id, area_name, camera_id, max_capacity, current_count, updated_at";

fn row_to_area(r: &rusqlite::Row) -> rusqlite::Result<OccupancyArea> {
    Ok(OccupancyArea {
        id: r.get(0)?,
        area_name: r.get(1)?,
        camera_id: r.get(2)?,
        max_capacity: r.get(3)?,
        current_count: r.get(4)?,
        updated_at: r.get(5)?,
    })
}

#[derive(Deserialize)]
struct AreaBody {
    area_name: String,
    camera_id: String,
    #[serde(default)]
    max_capacity: i64,
}

async fn list_occupancy(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Vec<OccupancyArea>>> {
    let conn = app.db.lock().unwrap();
    let cameras = cameras_with(&conn, &user, None, PRIV_LIVE)?;
    let rows = conn
        .prepare(&format!(
            "SELECT {AREA_COLS} FROM occupancy_areas
             WHERE camera_id IN (SELECT value FROM json_each(?1)) ORDER BY area_name, id"
        ))?
        .query_map([id_list(&cameras)], row_to_area)?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Json(rows))
}

async fn add_occupancy(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(body): Json<AreaBody>,
) -> R<(StatusCode, Json<OccupancyArea>)> {
    require_cap(&user, user.role.can_manage_cameras(), "occupancy areas")?;
    let name = body.area_name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(bad("area_name must be 1..=100 characters"));
    }
    if !(0..=1_000_000).contains(&body.max_capacity) {
        return Err(bad("max_capacity must be 0..=1000000 (0 = no limit)"));
    }
    let conn = app.db.lock().unwrap();
    require_camera_access(&conn, &user, &body.camera_id)?;
    let area = conn.query_row(
        &format!(
            "INSERT INTO occupancy_areas (area_name, camera_id, max_capacity, updated_at)
             VALUES (?1, ?2, ?3, ?4) RETURNING {AREA_COLS}"
        ),
        params![name, body.camera_id, body.max_capacity, db::now()],
        row_to_area,
    )?;
    log_op(
        &conn,
        &user.username,
        "occupancy_area_add",
        Some(&format!("{name} ({})", area.id)),
    );
    Ok((StatusCode::CREATED, Json(area)))
}

/// The caller must be able to manage the area's camera.
fn require_area(conn: &Connection, user: &AuthUser, id: i64) -> R<()> {
    require_cap(user, user.role.can_manage_cameras(), "occupancy areas")?;
    let camera_id: String = conn
        .query_row(
            "SELECT camera_id FROM occupancy_areas WHERE id = ?1",
            [id],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| ApiError::NotFound("occupancy area not found".into()))?;
    require_camera_access(conn, user, &camera_id)
}

async fn delete_occupancy(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    let conn = app.db.lock().unwrap();
    require_area(&conn, &user, id)?;
    conn.execute("DELETE FROM occupancy_areas WHERE id = ?1", [id])?;
    log_op(
        &conn,
        &user.username,
        "occupancy_area_delete",
        Some(&id.to_string()),
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn reset_occupancy(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<Json<OccupancyArea>> {
    let conn = app.db.lock().unwrap();
    require_area(&conn, &user, id)?;
    let area = conn.query_row(
        &format!(
            "UPDATE occupancy_areas SET current_count = 0, updated_at = ?2
             WHERE id = ?1 RETURNING {AREA_COLS}"
        ),
        params![id, db::now()],
        row_to_area,
    )?;
    log_op(
        &conn,
        &user.username,
        "occupancy_area_reset",
        Some(&id.to_string()),
    );
    Ok(Json(area))
}

// ---- export ----

#[derive(Deserialize)]
struct ExportQuery {
    format: Option<String>,
    camera_id: Option<String>,
    days: Option<i64>,
    kind: Option<String>,
}

#[derive(Serialize)]
struct ExportRow {
    event_id: i64,
    created_at_utc: String,
    camera_id: String,
    camera_name: String,
    kind: String,
    label: String,
    confidence: Option<f64>,
    plate: String,
    face: String,
    object_id: String,
    zone_id: Option<i64>,
    verdict: String,
    detail: String,
}

/// Quote a text cell and stop spreadsheets from running it as a formula.
fn csv_cell(s: &str) -> String {
    let guard = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        "'"
    } else {
        ""
    };
    format!("\"{guard}{}\"", s.replace('"', "\"\""))
}

fn export_csv(rows: &[ExportRow]) -> String {
    // The BOM makes spreadsheet software read the file as UTF-8.
    let mut out = String::from(
        "\u{feff}event_id,created_at_utc,camera_id,camera_name,kind,label,confidence,plate,face,object_id,zone_id,verdict,detail\r\n",
    );
    for r in rows {
        let cells = [
            r.event_id.to_string(),
            csv_cell(&r.created_at_utc),
            csv_cell(&r.camera_id),
            csv_cell(&r.camera_name),
            csv_cell(&r.kind),
            csv_cell(&r.label),
            r.confidence.map(|c| c.to_string()).unwrap_or_default(),
            csv_cell(&r.plate),
            csv_cell(&r.face),
            csv_cell(&r.object_id),
            r.zone_id.map(|z| z.to_string()).unwrap_or_default(),
            csv_cell(&r.verdict),
            csv_cell(&r.detail),
        ];
        out.push_str(&cells.join(","));
        out.push_str("\r\n");
    }
    out
}

async fn export_analytics(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<ExportQuery>,
) -> R<Response> {
    let format = q.format.as_deref().unwrap_or("csv");
    if !["csv", "json"].contains(&format) {
        return Err(bad("format must be csv or json"));
    }
    let kind = q
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty() && *k != "all");
    if let Some(k) = kind
        && !ALL_DETECTION_KINDS.contains(&k)
    {
        return Err(bad(format!("unknown detection kind: {k}")));
    }
    let kinds = kind
        .as_ref()
        .map_or(ALL_DETECTION_KINDS, std::slice::from_ref);
    let since = (Utc::now() - chrono::Duration::days(q.days.unwrap_or(7).clamp(1, 366)))
        .to_rfc3339_opts(SecondsFormat::Secs, true);
    let rows = {
        let conn = app.db.lock().unwrap();
        let cameras = cameras_with(&conn, &user, q.camera_id.as_deref(), PRIV_PLAYBACK)?;
        let rows = conn
            .prepare(
                "SELECT e.id, e.created_at, e.camera_id, e.kind, COALESCE(o.label, ''),
                        o.confidence, COALESCE(o.plate, ''), COALESCE(o.face, ''),
                        COALESCE(o.object_id, ''), o.zone_id, COALESCE(o.verdict, ''),
                        COALESCE(e.detail, '')
                 FROM events e LEFT JOIN event_objects o ON o.event_id = e.id
                 WHERE e.camera_id IN (SELECT value FROM json_each(?1))
                   AND e.kind IN (SELECT value FROM json_each(?2))
                   AND e.created_at >= ?3
                 ORDER BY e.id DESC LIMIT ?4",
            )?
            .query_map(
                params![
                    id_list(&cameras),
                    json!(kinds).to_string(),
                    since,
                    EXPORT_MAX_ROWS as i64 + 1
                ],
                |r| {
                    let camera_id: String = r.get(2)?;
                    Ok(ExportRow {
                        event_id: r.get(0)?,
                        created_at_utc: r.get(1)?,
                        camera_name: cameras.get(&camera_id).cloned().unwrap_or_default(),
                        camera_id,
                        kind: r.get(3)?,
                        label: r.get(4)?,
                        confidence: r.get(5)?,
                        plate: r.get(6)?,
                        face: r.get(7)?,
                        object_id: r.get(8)?,
                        zone_id: r.get(9)?,
                        verdict: r.get(10)?,
                        detail: r.get(11)?,
                    })
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if rows.len() > EXPORT_MAX_ROWS {
            return Err(bad(format!(
                "more than {EXPORT_MAX_ROWS} rows; choose fewer days, one camera or one kind"
            )));
        }
        log_op(
            &conn,
            &user.username,
            "analytics_export",
            Some(&format!("{format}: {} row(s)", rows.len())),
        );
        rows
    };
    let (content_type, body) = if format == "csv" {
        ("text/csv; charset=utf-8", export_csv(&rows))
    } else {
        ("application/json", serde_json::to_string(&rows)?)
    };
    let disposition = format!(
        "attachment; filename=\"rcam-analytics-{}.{format}\"",
        Utc::now().format("%Y%m%d-%H%M%S")
    );
    Ok((
        [
            (header::CONTENT_TYPE, content_type),
            (header::CONTENT_DISPOSITION, disposition.as_str()),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response())
}

// ---- router ----

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/events/{id}", get(get_event))
        .route("/api/events/{id}/verdict", post(set_verdict))
        .route("/snapshots/{file}", get(serve_snapshot))
        .route(
            "/api/analytics/retention",
            get(get_retention).put(put_retention),
        )
        .route("/api/watchlists/plates", get(list_plates).post(add_plate))
        .route("/api/watchlists/plates/history", get(plate_history))
        .route(
            "/api/watchlists/plates/{id}",
            put(update_plate).delete(delete_plate),
        )
        .route(
            "/api/analytics/occupancy",
            get(list_occupancy).post(add_occupancy),
        )
        .route("/api/analytics/occupancy/{id}", delete(delete_occupancy))
        .route("/api/analytics/occupancy/{id}/reset", post(reset_occupancy))
        .route("/api/analytics/export", get(export_analytics))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Role;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    struct TestApp {
        app: Arc<AppState>,
        dir: std::path::PathBuf,
    }

    impl Drop for TestApp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// Cameras `cam-1` and `cam-2` exist.
    fn test_app() -> TestApp {
        let dir = std::env::temp_dir().join(format!("rcam-watch-test-{}", uuid::Uuid::new_v4()));
        let mut cfg: crate::config::Config =
            toml::from_str("admin_password = \"test-bootstrap-password\"").unwrap();
        cfg.data_dir = dir.clone();
        let (app, _rx) = AppState::new(cfg).unwrap();
        {
            let conn = app.db.lock().unwrap();
            init_schema(&conn).unwrap();
            db::insert_camera(&conn, "cam-1", "=Front", "rtsp://x", true).unwrap();
            db::insert_camera(&conn, "cam-2", "Back", "rtsp://y", true).unwrap();
        }
        TestApp { app, dir }
    }

    fn admin() -> AuthUser {
        AuthUser {
            id: 1,
            username: "admin".into(),
            role: Role::Admin,
        }
    }

    /// Stored user with `mask` on `cam-1` only.
    fn restricted(t: &TestApp, role: Role, mask: u8) -> AuthUser {
        let conn = t.app.db.lock().unwrap();
        let name = format!("u{}", uuid::Uuid::new_v4().simple());
        db::insert_user(&conn, &name, "x", role.as_str(), true).unwrap();
        let id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO camera_permissions (user_id, camera_id, privilege) VALUES (?1, 'cam-1', ?2)",
            params![id, mask],
        )
        .unwrap();
        AuthUser {
            id,
            username: name,
            role,
        }
    }

    async fn send_raw(t: &TestApp, user: &AuthUser, req: Request<Body>) -> Response {
        router()
            .with_state(t.app.clone())
            .layer(Extension(user.clone()))
            .oneshot(req)
            .await
            .unwrap()
    }

    async fn text(res: Response) -> String {
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    async fn send(
        t: &TestApp,
        user: &AuthUser,
        method: &str,
        uri: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let res = send_raw(t, user, req).await;
        let status = res.status();
        let body = text(res).await;
        (status, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    fn add_event(t: &TestApp, camera_id: &str, kind: &str, meta: &DetectionMeta) -> i64 {
        let conn = t.app.db.lock().unwrap();
        db::insert_event(&conn, camera_id, kind, Some("d")).unwrap();
        let id = conn.last_insert_rowid();
        insert_event_object(&conn, id, camera_id, meta).unwrap();
        id
    }

    #[test]
    fn schema_init_is_idempotent() {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        init_schema(&conn).unwrap();
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'
                 AND name IN ('event_objects', 'plate_watchlist', 'occupancy_areas')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 3);
    }

    #[test]
    fn plates_are_normalized() {
        assert_eq!(normalize_plate(" ab-123 cd "), "AB123CD");
        assert_eq!(normalize_plate("wü·77"), "WÜ77");
        assert_eq!(normalize_plate("-- "), "");
        assert_eq!(normalize_plate(&"a".repeat(50)).len(), PLATE_MAX_CHARS);
    }

    #[test]
    fn polygon_contains_points() {
        // Concave "U" shape: the notch is outside.
        let u = [
            [0.0, 0.0],
            [1.0, 0.0],
            [1.0, 1.0],
            [0.7, 1.0],
            [0.7, 0.3],
            [0.3, 0.3],
            [0.3, 1.0],
            [0.0, 1.0],
        ];
        assert!(point_in_polygon(0.1, 0.9, &u));
        assert!(point_in_polygon(0.5, 0.1, &u));
        assert!(!point_in_polygon(0.5, 0.8, &u));
        assert!(!point_in_polygon(1.5, 0.5, &u));
        assert!(!point_in_polygon(0.5, 0.5, &u[..2]));
    }

    #[test]
    fn zone_prefers_polygon_over_rectangle() {
        let hit = |params: Value, x, y| zone_matches_point(0.0, 0.0, 1.0, 1.0, &params, x, y);
        let triangle = json!({ "points": [[0.0, 0.0], [1.0, 0.0], [0.0, 1.0]] });
        assert!(hit(triangle.clone(), 0.2, 0.2));
        assert!(!hit(triangle, 0.9, 0.9));
        for fallback in [
            json!({}),
            Value::Null,
            json!({ "points": [[0.0, 0.0], [0.1, 0.1]] }),
            json!({ "points": [[0.0], [0.1, 0.1], ["x", 1]] }),
        ] {
            assert!(hit(fallback.clone(), 0.9, 0.9), "{fallback}");
            assert!(!hit(fallback, 1.1, 0.9));
        }
    }

    #[test]
    fn classes_filter_labels() {
        assert!(class_allowed(&json!({}), "dog"));
        assert!(class_allowed(&json!({ "classes": [] }), "dog"));
        let p = json!({ "classes": ["Person", "vehicle"] });
        assert!(class_allowed(&p, " person "));
        assert!(class_allowed(&p, "car"));
        assert!(!class_allowed(&p, "dog"));
    }

    #[test]
    fn size_filter_checks_width_and_height() {
        let f = json!({ "min": [0.5, 0.5, 0.1, 0.2], "max": [0.0, 0.0, 0.5, 0.6] });
        assert!(bbox_passes_size_filter([0.0, 0.0, 0.1, 0.2], &f));
        assert!(bbox_passes_size_filter([0.0, 0.0, 0.5, 0.6], &f));
        assert!(!bbox_passes_size_filter([0.0, 0.0, 0.05, 0.4], &f));
        assert!(!bbox_passes_size_filter([0.0, 0.0, 0.4, 0.7], &f));
        let min_only = json!({ "min": [0.0, 0.0, 0.1, 0.1], "max": null });
        assert!(bbox_passes_size_filter([0.0, 0.0, 1.0, 1.0], &min_only));
        assert!(bbox_passes_size_filter([0.0; 4], &Value::Null));
    }

    #[test]
    fn tripwire_directions() {
        // Line drawn left to right: the editor's A→B arrow points down (+y).
        let (a, b) = ((0.2, 0.5), (0.8, 0.5));
        let (up, down) = ((0.5, 0.4), (0.5, 0.6));
        assert!(tripwire_crossed(up, down, a, b, "a_to_b"));
        assert!(!tripwire_crossed(up, down, a, b, "b_to_a"));
        assert!(tripwire_crossed(down, up, a, b, "b_to_a"));
        assert!(!tripwire_crossed(down, up, a, b, "a_to_b"));
        assert!(tripwire_crossed(up, down, a, b, "both"));
        assert!(tripwire_crossed(down, up, a, b, "both"));
        // Past the end of the line, not reaching it, and not moving.
        assert!(!tripwire_crossed((0.9, 0.4), (0.9, 0.6), a, b, "both"));
        assert!(!tripwire_crossed(up, (0.5, 0.45), a, b, "both"));
        assert!(!tripwire_crossed(up, up, a, b, "both"));
        // Stopping on the line counts once.
        let on = (0.5, 0.5);
        assert!(tripwire_crossed(up, on, a, b, "a_to_b"));
        assert!(!tripwire_crossed(on, down, a, b, "both"));
        assert!(!tripwire_crossed(up, down, a, a, "both"));
    }

    #[test]
    fn cosine() {
        let close = |x: Option<f32>, y: f32| (x.unwrap() - y).abs() < 1e-6;
        assert!(close(cosine_similarity(&[1.0, 2.0], &[2.0, 4.0]), 1.0));
        assert!(close(cosine_similarity(&[1.0, 0.0], &[0.0, 1.0]), 0.0));
        assert!(close(cosine_similarity(&[1.0], &[-3.0]), -1.0));
        assert_eq!(cosine_similarity(&[1.0], &[1.0, 2.0]), None);
        assert_eq!(cosine_similarity(&[], &[]), None);
        assert_eq!(cosine_similarity(&[0.0], &[1.0]), None);
        assert_eq!(cosine_similarity(&[f32::NAN], &[1.0]), None);
    }

    #[test]
    fn csv_cells_are_escaped() {
        for s in ["=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx"] {
            assert_eq!(csv_cell(s), format!("\"'{s}\""));
        }
        assert_eq!(csv_cell("a,\"b\"\n"), "\"a,\"\"b\"\"\n\"");
        assert_eq!(csv_cell("a=b"), "\"a=b\"");
    }

    #[tokio::test]
    async fn plate_watchlist_crud_and_history() {
        let t = test_app();
        let admin = admin();
        let base = "/api/watchlists/plates";
        let new = json!({ "plate": "ab-123 cd", "list_kind": "block", "label": " Stolen " });
        let (s, v) = send(&t, &admin, "POST", base, new).await;
        assert_eq!(s, StatusCode::CREATED);
        assert_eq!(v["plate"], "AB123CD");
        let uri = format!("{base}/{}", v["id"]);
        let lookup = |raw: &str| match_plate_watchlist(&t.app.db.lock().unwrap(), raw).unwrap();
        assert_eq!(lookup("AB 123-CD"), Some(("block".into(), "Stolen".into())));
        assert_eq!(lookup("AB124CD"), None);
        assert_eq!(lookup(""), None);

        for invalid in [
            json!({ "plate": "AB123CD", "list_kind": "vip" }),
            json!({ "plate": "--", "list_kind": "vip" }),
            json!({ "plate": "X1", "list_kind": "other" }),
        ] {
            let (s, _) = send(&t, &admin, "POST", base, invalid.clone()).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{invalid}");
        }

        for (cam, plate) in [
            ("cam-1", "ab 123 cd"),
            ("cam-2", "AB123CD"),
            ("cam-1", "ZZ9"),
        ] {
            let meta = DetectionMeta {
                plate: plate.into(),
                ..Default::default()
            };
            add_event(&t, cam, "plate", &meta);
        }
        let viewer = restricted(&t, Role::Spectator, PRIV_PLAYBACK);
        let history = format!("{base}/history");
        let (_, v) = send(
            &t,
            &admin,
            "GET",
            &format!("{history}?plate=ab123cd"),
            json!(null),
        )
        .await;
        assert_eq!(v.as_array().unwrap().len(), 2);
        assert_eq!(v[0]["list_kind"], "block");
        assert!(v[0].get("label").is_none());
        let (_, v) = send(&t, &viewer, "GET", &history, json!(null)).await;
        assert_eq!(v.as_array().unwrap().len(), 2);
        assert!(
            v.as_array()
                .unwrap()
                .iter()
                .all(|r| r["camera_id"] == "cam-1")
        );
        let (s, _) = send(
            &t,
            &viewer,
            "GET",
            &format!("{history}?camera_id=cam-2"),
            json!(null),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = send(&t, &viewer, "GET", base, json!(null)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);

        let edit = json!({ "plate": "AB123CD", "list_kind": "vip", "label": "Boss" });
        let (s, v) = send(&t, &admin, "PUT", &uri, edit.clone()).await;
        assert_eq!((s, &v["list_kind"]), (StatusCode::OK, &json!("vip")));
        let (s, _) = send(&t, &admin, "DELETE", &uri, json!(null)).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        let (s, _) = send(&t, &admin, "DELETE", &uri, json!(null)).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = send(&t, &admin, "PUT", &uri, edit).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (_, v) = send(&t, &admin, "GET", base, json!(null)).await;
        assert_eq!(v, json!([]));
    }

    #[tokio::test]
    async fn event_detail_and_verdict() {
        let t = test_app();
        let admin = admin();
        let id = add_event(
            &t,
            "cam-1",
            "person",
            &DetectionMeta {
                captured_ms: 1234,
                label: "person".into(),
                confidence: Some(0.5),
                bbox: Some([0.1, 0.2, 0.3, 0.4]),
                attributes_json: r#"{"upper_color":"red"}"#.into(),
                snapshot: "snapshots/cam-1-20260101-000000-ab12cd34.jpg".into(),
                ..Default::default()
            },
        );
        let uri = format!("/api/events/{id}");
        let (s, v) = send(&t, &admin, "GET", &uri, json!(null)).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["bbox"], json!([0.1, 0.2, 0.3, 0.4]));
        assert_eq!(v["attributes"]["upper_color"], "red");
        assert!(v["snapshot_url"].as_str().unwrap().contains("&sig="));
        let viewer = restricted(&t, Role::Spectator, PRIV_LIVE);
        let (s, v) = send(&t, &viewer, "GET", &uri, json!(null)).await;
        assert_eq!(s, StatusCode::OK);
        assert!(v["snapshot_url"].is_null());

        // Pixel boxes, unsafe paths and broken attributes are blanked.
        let odd = DetectionMeta {
            bbox: Some([10.0, 20.0, 300.0, 400.0]),
            attributes_json: "nope".into(),
            snapshot: "snapshots/../rcam.db".into(),
            ..Default::default()
        };
        let other = add_event(&t, "cam-2", "person", &odd);
        let other_uri = format!("/api/events/{other}");
        let (_, v) = send(&t, &admin, "GET", &other_uri, json!(null)).await;
        assert!(v["bbox"].is_null() && v["snapshot_url"].is_null());
        assert_eq!(v["attributes"], json!({}));
        let (s, _) = send(&t, &viewer, "GET", &other_uri, json!(null)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);

        // Verdicts also work for events without a structured record.
        let legacy = {
            let conn = t.app.db.lock().unwrap();
            db::insert_event(&conn, "cam-1", "person", None).unwrap();
            conn.last_insert_rowid()
        };
        for id in [id, legacy] {
            let uri = format!("/api/events/{id}");
            let verdict = format!("{uri}/verdict");
            let body = json!({ "verdict": "false_positive" });
            let (s, _) = send(&t, &viewer, "POST", &verdict, body.clone()).await;
            assert_eq!(s, StatusCode::FORBIDDEN);
            let (s, _) = send(&t, &admin, "POST", &verdict, body).await;
            assert_eq!(s, StatusCode::OK);
            let (_, v) = send(&t, &admin, "GET", &uri, json!(null)).await;
            assert_eq!(v["verdict"], "false_positive");
            assert!(v["captured_ms"].as_i64().unwrap() > 0);
            let (s, _) = send(&t, &admin, "POST", &verdict, json!({ "verdict": "maybe" })).await;
            assert_eq!(s, StatusCode::BAD_REQUEST);
        }
        let (s, _) = send(&t, &admin, "GET", "/api/events/99999", json!(null)).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn snapshots_need_a_signature_or_the_privilege() {
        let t = test_app();
        // The row decides over the file name, which points at cam-2.
        let linked = "snapshots/cam-2-20260101-000000-aaaaaaaa.jpg";
        let unlinked = "snapshots/cam-2-20260101-000000-bbbbbbbb.jpg";
        for rel in [linked, unlinked] {
            std::fs::write(t.dir.join(rel), b"jpg").unwrap();
        }
        let meta = DetectionMeta {
            snapshot: linked.into(),
            ..Default::default()
        };
        add_event(&t, "cam-1", "person", &meta);
        let get = async |uri: String, user: Option<&AuthUser>| {
            let mut req = Request::builder().uri(uri);
            if let Some(u) = user {
                req = req.header(
                    "authorization",
                    format!("Bearer {}", t.app.tokens.issue(u.id)),
                );
            }
            send_raw(&t, &admin(), req.body(Body::empty()).unwrap()).await
        };
        let allowed = restricted(&t, Role::Spectator, PRIV_SNAPSHOT);
        let denied = restricted(&t, Role::Spectator, PRIV_LIVE);
        let status = async |uri: String, user| get(uri, user).await.status();
        assert_eq!(status(format!("/{linked}"), None).await, 401);
        assert_eq!(status(format!("/{linked}"), Some(&denied)).await, 403);
        assert_eq!(status(format!("/{unlinked}"), Some(&allowed)).await, 403);
        let res = get(format!("/{linked}"), Some(&allowed)).await;
        assert_eq!(res.headers()["content-type"], "image/jpeg");
        assert_eq!(text(res).await, "jpg");

        let now = Utc::now().timestamp();
        let url = media_url_for(&t.app.media_secret, linked, now, 60);
        assert_eq!(status(url.clone(), None).await, 200);
        assert_eq!(status(url.replace("aaaaaaaa", "bbbbbbbb"), None).await, 401);
        let expired = media_url_for(&t.app.media_secret, linked, now - 100, 60);
        assert_eq!(status(expired, None).await, 401);
        for bad_path in [
            "/snapshots/..%2Frcam.db",
            "/snapshots/..%5Crcam.db",
            "/snapshots/C%3Ax",
        ] {
            assert_eq!(status(bad_path.into(), Some(&allowed)).await, 400);
        }
        let missing = "/snapshots/cam-1-20260101-000000-cccccccc.jpg";
        assert_eq!(status(missing.into(), Some(&allowed)).await, 404);
    }

    #[tokio::test]
    async fn occupancy_lifecycle() {
        let t = test_app();
        let admin = admin();
        let base = "/api/analytics/occupancy";
        let new = |cam: &str| json!({ "area_name": "Hall", "camera_id": cam, "max_capacity": 10 });
        let (s, v) = send(&t, &admin, "POST", base, new("cam-1")).await;
        assert_eq!(s, StatusCode::CREATED);
        let uri = format!("{base}/{}", v["id"]);
        let (s, _) = send(&t, &admin, "POST", base, new("cam-2")).await;
        assert_eq!(s, StatusCode::CREATED);
        let (s, _) = send(&t, &admin, "POST", base, new("nope")).await;
        assert_eq!(s, StatusCode::NOT_FOUND);

        t.app
            .db
            .lock()
            .unwrap()
            .execute("UPDATE occupancy_areas SET current_count = 7", [])
            .unwrap();
        let viewer = restricted(&t, Role::Spectator, PRIV_LIVE);
        let (_, v) = send(&t, &viewer, "GET", base, json!(null)).await;
        assert_eq!(v.as_array().unwrap().len(), 1);
        assert_eq!(v[0]["current_count"], 7);
        let reset = format!("{uri}/reset");
        let (s, _) = send(&t, &viewer, "POST", &reset, json!(null)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (_, v) = send(&t, &admin, "POST", &reset, json!(null)).await;
        assert_eq!(v["current_count"], 0);
        let (s, _) = send(&t, &admin, "DELETE", &uri, json!(null)).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        let (s, _) = send(&t, &admin, "DELETE", &uri, json!(null)).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn export_formats_and_access() {
        let t = test_app();
        let meta = DetectionMeta {
            label: "=cmd()".into(),
            ..Default::default()
        };
        add_event(&t, "cam-1", "person", &meta);
        add_event(&t, "cam-2", "vehicle", &meta);
        let get = async |user: &AuthUser, query: &str| {
            let uri = format!("/api/analytics/export{query}");
            let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
            send_raw(&t, user, req).await
        };
        let viewer = restricted(&t, Role::Spectator, PRIV_PLAYBACK);
        let res = get(&viewer, "").await;
        assert!(
            res.headers()["content-disposition"]
                .to_str()
                .unwrap()
                .ends_with(".csv\"")
        );
        let csv = text(res).await;
        assert_eq!(csv.lines().count(), 2);
        assert!(csv.contains("\"'=Front\"") && csv.contains("\"'=cmd()\""));

        let json_rows = text(get(&admin(), "?format=json&kind=vehicle").await).await;
        let v: Value = serde_json::from_str(&json_rows).unwrap();
        assert_eq!(v.as_array().unwrap().len(), 1);
        assert_eq!(v[0]["camera_id"], "cam-2");
        assert_eq!(get(&admin(), "?format=xml").await.status(), 400);
        assert_eq!(get(&admin(), "?kind=nope").await.status(), 400);
        assert_eq!(get(&viewer, "?camera_id=cam-2").await.status(), 403);
    }

    #[tokio::test]
    async fn retention_settings_and_pruning() {
        let t = test_app();
        let uri = "/api/analytics/retention";
        let manager = restricted(&t, Role::Manager, crate::auth::PRIV_ALL);
        let (s, _) = send(&t, &manager, "GET", uri, json!(null)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (_, v) = send(&t, &admin(), "GET", uri, json!(null)).await;
        assert_eq!(v["snapshot_days"], 30);
        let (s, _) = send(&t, &admin(), "PUT", uri, json!({ "event_days": 1 })).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

        let day_ms = 86_400_000;
        let now = Utc::now();
        // (file, age in days); events are aged together with their file.
        let add = |name: &str, age: i64| {
            let rel = format!("snapshots/{name}.jpg");
            std::fs::write(t.dir.join(&rel), vec![0u8; 700 * 1024]).unwrap();
            let meta = DetectionMeta {
                captured_ms: now.timestamp_millis() - age * day_ms,
                snapshot: rel,
                ..Default::default()
            };
            let id = add_event(&t, "cam-1", "person", &meta);
            let created =
                (now - chrono::Duration::days(age)).to_rfc3339_opts(SecondsFormat::Secs, true);
            t.app
                .db
                .lock()
                .unwrap()
                .execute(
                    "UPDATE events SET created_at = ?1 WHERE id = ?2",
                    params![created, id],
                )
                .unwrap();
            id
        };
        let exists = |name: &str| t.dir.join(format!("snapshots/{name}.jpg")).exists();
        let ancient = add("ancient", 100);
        let evidence = add("evidence", 100);
        let old = add("old", 40);
        let recent = add("recent", 2);
        add("newest", 0);
        std::fs::write(t.dir.join("snapshots/unlinked.jpg"), b"x").unwrap();
        {
            let conn = t.app.db.lock().unwrap();
            conn.execute(
                "INSERT INTO case_items (case_id, item_type, event_id, added_by, created_at)
                 VALUES (1, 'event', ?1, 'a', 'b')",
                [evidence],
            )
            .unwrap();
            // More than two batches.
            for _ in 0..1100 {
                conn.execute(
                    "INSERT INTO analytics_counts (camera_id, kind, count, created_at)
                     VALUES ('cam-1', 'person', 1, '2020-01-01T00:00:00Z')",
                    [],
                )
                .unwrap();
            }
            db::insert_analytics_count(&conn, "cam-1", "person", 1).unwrap();
        }
        let prune =
            || prune_expired_snapshots_and_events(&t.app.db.lock().unwrap(), &t.dir).unwrap();

        // Defaults: only snapshots expire, rows stay.
        assert_eq!(prune(), (2, 0));
        assert!(!exists("ancient") && !exists("old"));
        assert!(exists("evidence") && exists("recent") && exists("unlinked"));

        // 2.1 MB are stored; 2 MB fit only without the oldest file outside a case.
        let cfg = json!({
            "event_days": 60, "count_days": 60, "snapshot_days": 0, "snapshot_max_mb": 2
        });
        let (s, _) = send(&t, &admin(), "PUT", uri, cfg).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(prune(), (1, 1101));
        assert!(!exists("recent") && exists("newest") && exists("evidence"));
        let conn = t.app.db.lock().unwrap();
        let count =
            |sql: &str, id: i64| -> i64 { conn.query_row(sql, [id], |r| r.get(0)).unwrap() };
        for (id, n) in [(ancient, 0), (evidence, 1), (old, 1), (recent, 1)] {
            for table in ["events WHERE id", "event_objects WHERE event_id"] {
                assert_eq!(count(&format!("SELECT COUNT(*) FROM {table} = ?1"), id), n);
            }
        }
        assert_eq!(
            count("SELECT COUNT(*) FROM analytics_counts WHERE ?1 = 0", 0),
            1
        );
    }
}
