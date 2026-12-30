//! Outbound webhook formats, the detections feed with heatmap and summary,
//! multi-site live proxying and WHEP (WebRTC playback) passthrough.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use chrono::{SecondsFormat, Utc};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::{ApiError, AppState, bad, require_camera_priv, require_cap, valid_http_url};
use crate::auth::{AuthUser, PRIV_LIVE, privilege_for};
use crate::db::{self, Event};

type R<T> = std::result::Result<T, ApiError>;

const REMOTE_TIMEOUT: Duration = Duration::from_secs(10);
/// Replaces the shared client's 15s total timeout, which would cut live video.
const LIVE_MAX: Duration = Duration::from_secs(24 * 3600);

// ---- webhook payload formats (pure) ----

pub const WEBHOOK_PRESETS: &[&str] = &["generic", "slack", "teams", "discord", "home_assistant"];

pub fn valid_webhook_preset(preset: &str) -> bool {
    WEBHOOK_PRESETS.contains(&preset) || crate::telemetry::EXTRA_WEBHOOK_PRESETS.contains(&preset)
}

/// First non-empty string among `keys`.
fn field<'a>(payload: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .filter_map(|k| payload.get(k).and_then(Value::as_str))
        .map(str::trim)
        .find(|s| !s.is_empty())
}

/// Shape an alert payload for the receiving service. Unknown presets behave
/// like `generic`.
pub fn format_webhook_payload(preset: &str, payload: &Value) -> Value {
    if let Some(extra) = crate::telemetry::format_extra_webhook_preset(preset, payload) {
        return extra;
    }
    let camera = field(payload, &["camera_name", "camera", "camera_id"]).unwrap_or("unknown");
    let kind = field(payload, &["kind", "event"]).unwrap_or("event");
    let detail = field(payload, &["detail", "message"]).unwrap_or("");
    let timestamp = field(payload, &["created_at", "time", "timestamp"]).unwrap_or("");
    let title = format!("{kind} on {camera}");
    let summary = if detail.is_empty() {
        title.clone()
    } else {
        format!("{title}: {detail}")
    };
    match preset {
        "slack" => {
            // Unescaped angle brackets would allow <!channel> mentions and links.
            let text = summary
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            json!({
                "text": text,
                "blocks": [{ "type": "section", "text": { "type": "mrkdwn", "text": text } }],
            })
        }
        "teams" => {
            let mut body = vec![json!({
                "type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": true,
            })];
            if !detail.is_empty() {
                body.push(json!({ "type": "TextBlock", "text": detail, "wrap": true }));
            }
            let mut facts = vec![
                json!({ "title": "Camera", "value": camera }),
                json!({ "title": "Event", "value": kind }),
            ];
            if !timestamp.is_empty() {
                facts.push(json!({ "title": "Time", "value": timestamp }));
            }
            body.push(json!({ "type": "FactSet", "facts": facts }));
            json!({
                "type": "message",
                "attachments": [{
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": { "type": "AdaptiveCard", "version": "1.4", "body": body },
                }],
            })
        }
        "discord" => json!({
            "content": summary,
            "embeds": [{ "title": title, "description": detail, "color": 1013358 }],
            // Event text can come from outside; never let it ping @everyone.
            "allowed_mentions": { "parse": [] },
        }),
        "home_assistant" => json!({
            "event_type": "rcam_alert",
            "camera": camera,
            "kind": kind,
            "detail": detail,
            "timestamp": timestamp,
            "raw": payload,
        }),
        _ => payload.clone(),
    }
}

// ---- detection helpers (pure) ----

pub const ALL_DETECTION_KINDS: &[&str] = &[
    "motion",
    "person",
    "vehicle",
    "pet",
    "package",
    "plate",
    "plate_block",
    "plate_vip",
    "plate_allow",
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

const HEATMAP_COLS: usize = 16;
const HEATMAP_ROWS: usize = 9;
const HEATMAP_MAX_EVENTS: i64 = 50_000;

/// Count points per cell as `grid[row][col]`, scaled so the busiest cell is 1.0.
pub fn bucket_heatmap(points: &[(f64, f64)], cols: usize, rows: usize) -> Vec<Vec<f64>> {
    let mut grid = vec![vec![0.0f64; cols]; rows];
    if cols == 0 || rows == 0 {
        return grid;
    }
    for &(x, y) in points {
        if x.is_nan() || y.is_nan() {
            continue;
        }
        let col = ((x.clamp(0.0, 1.0) * cols as f64) as usize).min(cols - 1);
        let row = ((y.clamp(0.0, 1.0) * rows as f64) as usize).min(rows - 1);
        grid[row][col] += 1.0;
    }
    let max = grid.iter().flatten().copied().fold(0.0, f64::max);
    if max > 0.0 {
        for cell in grid.iter_mut().flatten() {
            *cell /= max;
        }
    }
    grid
}

fn parse_bbox(detail: &Value) -> Option<[f64; 4]> {
    let bbox: [f64; 4] = serde_json::from_value(detail.get("bbox")?.clone()).ok()?;
    (bbox[2] >= 0.0 && bbox[3] >= 0.0).then_some(bbox)
}

/// Normalized center from JSON detail holding `bbox: [x,y,w,h]` or `x`/`y`
/// (optionally with `w`/`h`). Centers outside the frame, such as pixel
/// coordinates, are rejected because the frame size is unknown.
pub fn parse_bbox_center(detail: Option<&str>) -> Option<(f64, f64)> {
    let v: Value = serde_json::from_str(detail?).ok()?;
    let [x, y, w, h] = match parse_bbox(&v) {
        Some(b) => b,
        None => {
            let num = |k: &str| v.get(k).and_then(Value::as_f64);
            [
                num("x")?,
                num("y")?,
                num("w").unwrap_or(0.0),
                num("h").unwrap_or(0.0),
            ]
        }
    };
    let (cx, cy) = (x + w / 2.0, y + h / 2.0);
    ((0.0..=1.0).contains(&cx) && (0.0..=1.0).contains(&cy)).then_some((cx, cy))
}

/// Read `key` from JSON detail or from the `key=value key2=value` text written
/// by the analytics worker (values may contain spaces).
fn detail_field(detail: &str, key: &str) -> Option<String> {
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(detail) {
        return match map.get(key)? {
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            other => Some(other.to_string()),
        };
    }
    let mut words = detail.split_whitespace();
    let first = words.find_map(|w| w.strip_prefix(key)?.strip_prefix('='))?;
    let mut value = first.to_string();
    for w in words.take_while(|w| !w.contains('=')) {
        value.push(' ');
        value.push_str(w);
    }
    Some(value)
}

fn detection_json(ev: &Event, camera_name: &str) -> Value {
    let detail = ev.detail.as_deref().unwrap_or("");
    let live_snapshot = format!("/api/cameras/{}/snapshot", ev.camera_id);
    // shortcut: stored files under snapshots/ have no HTTP route, so this links
    // the camera's current frame; link the file once a route serves it.
    let snapshot_url =
        (detail.contains("snapshots/") || detail.contains(&live_snapshot)).then_some(live_snapshot);
    json!({
        "id": ev.id,
        "camera_id": ev.camera_id,
        "camera_name": camera_name,
        "kind": ev.kind,
        "detail": ev.detail,
        "created_at": ev.created_at,
        "snapshot_url": snapshot_url,
        "label": detail_field(detail, "label"),
        "confidence": detail_field(detail, "confidence").and_then(|c| c.parse::<f64>().ok()),
        "bbox": serde_json::from_str::<Value>(detail).ok().as_ref().and_then(parse_bbox),
    })
}

struct ZoneCenter {
    name: String,
    x: f64,
    y: f64,
}

/// Heatmap position of an event and whether it is estimated: bbox center, then
/// the named (or an id-picked) zone, then an even spread for plain motion.
fn event_point(ev: &Event, zones: &[ZoneCenter]) -> Option<((f64, f64), bool)> {
    let detail = ev.detail.as_deref();
    if let Some(p) = parse_bbox_center(detail) {
        return Some((p, false));
    }
    if !zones.is_empty() {
        let wanted = detail
            .and_then(|d| detail_field(d, "zone"))
            .unwrap_or_default()
            .to_lowercase();
        // Prefix match: vacancy details read "zone=<name> empty".
        let zone = zones
            .iter()
            .filter(|z| !z.name.is_empty() && wanted.starts_with(&z.name.to_lowercase()))
            .max_by_key(|z| z.name.len())
            .unwrap_or(&zones[ev.id.unsigned_abs() as usize % zones.len()]);
        return Some(((zone.x, zone.y), true));
    }
    // Low-discrepancy sequence: deterministic per event id, evenly spread.
    let id = ev.id as f64;
    (ev.kind == "motion").then(|| {
        (
            (
                (id * 0.754_877_666).fract().abs(),
                (id * 0.569_840_291).fract().abs(),
            ),
            true,
        )
    })
}

/// Aggregate `(camera_id, kind, count)` rows, busiest camera first.
fn summarize(days: i64, names: &BTreeMap<String, String>, rows: &[(String, String, i64)]) -> Value {
    let mut by_kind: BTreeMap<&str, i64> = BTreeMap::new();
    let mut by_camera: BTreeMap<&str, (i64, BTreeMap<&str, i64>)> = BTreeMap::new();
    for (camera_id, kind, n) in rows {
        *by_kind.entry(kind).or_default() += n;
        let cam = by_camera.entry(camera_id).or_default();
        cam.0 += n;
        *cam.1.entry(kind).or_default() += n;
    }
    let mut cameras: Vec<_> = by_camera.into_iter().collect();
    cameras.sort_by_key(|(_, (total, _))| std::cmp::Reverse(*total));
    json!({
        "days": days,
        "total_events": by_kind.values().sum::<i64>(),
        "by_kind": by_kind,
        "by_camera": cameras.iter().map(|(id, (total, kinds))| json!({
            "camera_id": id,
            "camera_name": names.get(*id),
            "total": total,
            "by_kind": kinds,
        })).collect::<Vec<_>>(),
    })
}

// ---- detection queries ----

/// Cameras (id -> name) the caller may view live, narrowed to `camera_id`.
fn visible_cameras(
    conn: &Connection,
    user: &AuthUser,
    camera_id: Option<&str>,
) -> R<BTreeMap<String, String>> {
    let wanted = camera_id.filter(|s| !s.is_empty());
    if let Some(id) = wanted {
        require_camera_priv(conn, user, id, PRIV_LIVE)?;
    }
    Ok(db::list_cameras(conn)?
        .into_iter()
        .filter(|c| wanted.is_none_or(|id| id == c.id))
        .filter(|c| privilege_for(conn, user, &c.id) & PRIV_LIVE != 0)
        .map(|c| (c.id, c.name))
        .collect())
}

fn since(days: i64) -> String {
    (Utc::now() - chrono::Duration::days(days)).to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn placeholders(n: usize) -> String {
    vec!["?"; n].join(",")
}

/// `WHERE` clause and bindings shared by every detection query.
fn detection_filter(
    cameras: &BTreeMap<String, String>,
    kinds: &[&str],
) -> (String, Vec<rusqlite::types::Value>) {
    let sql = format!(
        "camera_id IN ({}) AND kind IN ({})",
        placeholders(cameras.len()),
        placeholders(kinds.len())
    );
    let vals = cameras
        .keys()
        .cloned()
        .chain(kinds.iter().map(|k| k.to_string()))
        .map(Into::into)
        .collect();
    (sql, vals)
}

fn query_detections(
    conn: &Connection,
    cameras: &BTreeMap<String, String>,
    kinds: &[&str],
    needle: Option<&str>,
    from: Option<String>,
    limit: i64,
) -> rusqlite::Result<Vec<Event>> {
    let (filter, mut vals) = detection_filter(cameras, kinds);
    let mut sql =
        format!("SELECT id, camera_id, kind, detail, created_at FROM events WHERE {filter}");
    if let Some(n) = needle {
        sql.push_str(" AND (detail LIKE ? OR kind LIKE ?)");
        vals.push(format!("%{n}%").into());
        vals.push(format!("%{n}%").into());
    }
    if let Some(from) = from {
        sql.push_str(" AND created_at >= ?");
        vals.push(from.into());
    }
    sql.push_str(" ORDER BY id DESC LIMIT ?");
    vals.push(limit.into());
    conn.prepare(&sql)?
        .query_map(params_from_iter(vals), |r| {
            Ok(Event {
                id: r.get(0)?,
                camera_id: r.get(1)?,
                kind: r.get(2)?,
                detail: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?
        .collect()
}

#[derive(Deserialize)]
struct DetectionQuery {
    camera_id: Option<String>,
    kind: Option<String>,
    q: Option<String>,
    limit: Option<i64>,
}

struct EventObjectRow {
    label: String,
    confidence: Option<f64>,
    bbox: Option<[f64; 4]>,
    plate: String,
    snapshot: String,
    verdict: String,
}

fn load_event_objects(conn: &Connection, event_ids: &[i64]) -> HashMap<i64, EventObjectRow> {
    let mut out = HashMap::new();
    for chunk in event_ids.chunks(400) {
        let sql = format!(
            "SELECT event_id, label, confidence, x, y, w, h, plate, snapshot, verdict
             FROM event_objects WHERE event_id IN ({})",
            placeholders(chunk.len())
        );
        let Ok(mut stmt) = conn.prepare(&sql) else {
            continue;
        };
        let vals: Vec<rusqlite::types::Value> = chunk.iter().map(|id| (*id).into()).collect();
        let Ok(rows) = stmt.query_map(params_from_iter(vals), |r| {
            let bbox = match (
                r.get::<_, Option<f64>>(3)?,
                r.get::<_, Option<f64>>(4)?,
                r.get::<_, Option<f64>>(5)?,
                r.get::<_, Option<f64>>(6)?,
            ) {
                (Some(x), Some(y), Some(w), Some(h)) => Some([x, y, w, h]),
                _ => None,
            };
            Ok((
                r.get::<_, i64>(0)?,
                EventObjectRow {
                    label: r.get(1)?,
                    confidence: r.get(2)?,
                    bbox,
                    plate: r.get(7)?,
                    snapshot: r.get(8)?,
                    verdict: r.get(9)?,
                },
            ))
        }) else {
            continue;
        };
        for (id, row) in rows.flatten() {
            out.insert(id, row);
        }
    }
    out
}

async fn list_detections(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<DetectionQuery>,
) -> R<Json<Vec<Value>>> {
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
    let needle = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let conn = app.db.lock().unwrap();
    let cameras = visible_cameras(&conn, &user, q.camera_id.as_deref())?;
    let events = query_detections(
        &conn,
        &cameras,
        kind.as_ref()
            .map_or(ALL_DETECTION_KINDS, std::slice::from_ref),
        needle,
        None,
        q.limit.unwrap_or(100).clamp(1, 1000),
    )?;
    let ids: Vec<i64> = events.iter().map(|e| e.id).collect();
    let objs = load_event_objects(&conn, &ids);
    Ok(Json(
        events
            .iter()
            .map(|e| {
                let mut v = detection_json(e, &cameras[&e.camera_id]);
                if let Some(obj) = objs.get(&e.id)
                    && let Some(map) = v.as_object_mut()
                {
                    if !obj.label.is_empty() {
                        map.insert("label".into(), json!(obj.label));
                    }
                    if let Some(c) = obj.confidence {
                        map.insert("confidence".into(), json!(c));
                    }
                    if let Some(b) = obj.bbox {
                        map.insert("bbox".into(), json!(b));
                    }
                    if !obj.plate.is_empty() {
                        map.insert("plate".into(), json!(obj.plate));
                    }
                    map.insert("verdict".into(), json!(obj.verdict));
                    if !obj.snapshot.is_empty() {
                        let url = crate::watchlists::signed_snapshot_url(
                            &app,
                            &conn,
                            &user,
                            &e.camera_id,
                            &obj.snapshot,
                        );
                        map.insert("snapshot_url".into(), json!(url));
                    }
                }
                v
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
struct RangeQuery {
    camera_id: Option<String>,
    days: Option<i64>,
}

async fn heatmap(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<RangeQuery>,
) -> R<Json<Value>> {
    let days = q.days.unwrap_or(7).clamp(1, 366);
    let (events, zones, objs) = {
        let conn = app.db.lock().unwrap();
        let cameras = visible_cameras(&conn, &user, q.camera_id.as_deref())?;
        // shortcut: only the newest 50k events count; aggregate in SQL if a
        // site records more than that per range.
        let events = query_detections(
            &conn,
            &cameras,
            ALL_DETECTION_KINDS,
            None,
            Some(since(days)),
            HEATMAP_MAX_EVENTS,
        )?;
        let ids: Vec<i64> = events.iter().map(|e| e.id).collect();
        let objs = load_event_objects(&conn, &ids);
        let mut zones: HashMap<String, Vec<ZoneCenter>> = HashMap::new();
        let mut stmt = conn.prepare(
            "SELECT camera_id, name, x + w / 2, y + h / 2 FROM analytics_zones ORDER BY id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                ZoneCenter {
                    name: r.get(1)?,
                    x: r.get(2)?,
                    y: r.get(3)?,
                },
            ))
        })?;
        for row in rows {
            let (camera_id, zone) = row?;
            zones.entry(camera_id).or_default().push(zone);
        }
        (events, zones, objs)
    };
    let located: Vec<((f64, f64), bool)> = events
        .iter()
        .filter_map(|e| {
            if let Some(obj) = objs.get(&e.id)
                && let Some([x, y, w, h]) = obj.bbox
            {
                let (cx, cy) = (x + w / 2.0, y + h / 2.0);
                if (0.0..=1.0).contains(&cx) && (0.0..=1.0).contains(&cy) {
                    return Some(((cx, cy), false));
                }
            }
            event_point(
                e,
                zones
                    .get(&e.camera_id)
                    .map(Vec::as_slice)
                    .unwrap_or_default(),
            )
        })
        .collect();
    let points: Vec<(f64, f64)> = located.iter().map(|(p, _)| *p).collect();
    Ok(Json(json!({
        "camera_id": q.camera_id,
        "days": days,
        "cols": HEATMAP_COLS,
        "rows": HEATMAP_ROWS,
        "grid": bucket_heatmap(&points, HEATMAP_COLS, HEATMAP_ROWS),
        "total_events": events.len(),
        "located_events": located.len(),
        "estimated_events": located.iter().filter(|(_, estimated)| *estimated).count(),
    })))
}

async fn summary(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<RangeQuery>,
) -> R<Json<Value>> {
    let days = q.days.unwrap_or(1).clamp(1, 366);
    let conn = app.db.lock().unwrap();
    let cameras = visible_cameras(&conn, &user, q.camera_id.as_deref())?;
    let (filter, mut vals) = detection_filter(&cameras, ALL_DETECTION_KINDS);
    vals.push(since(days).into());
    let mut stmt = conn.prepare(&format!(
        "SELECT camera_id, kind, COUNT(*) FROM events WHERE {filter} AND created_at >= ?
         GROUP BY camera_id, kind"
    ))?;
    let rows = stmt
        .query_map(params_from_iter(vals), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<rusqlite::Result<Vec<(String, String, i64)>>>()?;
    Ok(Json(summarize(days, &cameras, &rows)))
}

// ---- multi-site proxy ----

struct RemoteSite {
    name: String,
    api_url: String,
    token: String,
}

fn remote_site(conn: &Connection, id: i64) -> R<RemoteSite> {
    let (site, enabled) = conn
        .query_row(
            "SELECT name, api_url, token, enabled FROM sites WHERE id = ?1",
            params![id],
            |r| {
                Ok((
                    RemoteSite {
                        name: r.get(0)?,
                        api_url: r.get(1)?,
                        token: r.get(2)?,
                    },
                    r.get::<_, i64>(3)? != 0,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| ApiError::NotFound("site not found".into()))?;
    if !enabled {
        return Err(bad("site is disabled"));
    }
    Ok(site)
}

fn parse_http_url(url: &str) -> R<reqwest::Url> {
    if !valid_http_url(url) {
        return Err(bad("remote URL must be an http(s) URL"));
    }
    reqwest::Url::parse(url).map_err(|_| bad("remote URL is invalid"))
}

/// Ids are spliced into a remote path, so `/`, `..` and `?` must not pass.
fn valid_camera_id(id: &str) -> bool {
    (1..=100).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn remote_live_url(
    api_url: &str,
    cam_id: &str,
    query: &HashMap<String, String>,
) -> R<reqwest::Url> {
    if !valid_camera_id(cam_id) {
        return Err(bad("invalid camera id"));
    }
    let base = api_url.trim_end_matches('/');
    let mut url = parse_http_url(&format!("{base}/api/cameras/{cam_id}/live"))?;
    for key in ["stream", "audio"] {
        if let Some(v) = query.get(key) {
            url.query_pairs_mut().append_pair(key, v);
        }
    }
    Ok(url)
}

/// Send and require a 2xx. Remote failures become 502 so a remote 401 does not
/// sign the local user out; URLs are dropped from errors as they may hold credentials.
async fn send_remote(req: reqwest::RequestBuilder, what: &str) -> R<reqwest::Response> {
    let resp = tokio::time::timeout(REMOTE_TIMEOUT, req.send())
        .await
        .map_err(|_| ApiError::BadGateway(format!("{what} timed out")))?
        .map_err(|e| ApiError::BadGateway(format!("{what} unreachable: {}", e.without_url())))?;
    if !resp.status().is_success() {
        return Err(ApiError::BadGateway(format!(
            "{what} returned HTTP {}",
            resp.status()
        )));
    }
    Ok(resp)
}

fn with_token(req: reqwest::RequestBuilder, token: &str) -> reqwest::RequestBuilder {
    if token.is_empty() {
        req
    } else {
        req.bearer_auth(token)
    }
}

/// Attach the site and drop fields that carry the remote site's credentials.
fn tag_remote_camera(mut cam: Value, site_id: i64, site_name: &str) -> Option<Value> {
    let obj = cam.as_object_mut()?;
    for secret in [
        "rtsp_url",
        "substream_url",
        "event_token",
        "onvif_username",
        "analytics_config",
    ] {
        obj.remove(secret);
    }
    obj.insert("site_id".into(), json!(site_id));
    obj.insert("site_name".into(), json!(site_name));
    Some(cam)
}

async fn read_capped(mut resp: reqwest::Response, max_bytes: usize, what: &str) -> R<Vec<u8>> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| ApiError::BadGateway(format!("{what} read failed: {}", e.without_url())))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ApiError::BadGateway(format!(
                "{what} response exceeded {max_bytes} bytes"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn site_cameras(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<Json<Vec<Value>>> {
    require_cap(&user, user.role.can_manage_system(), "multi-site cameras")?;
    let site = {
        let conn = app.db.lock().unwrap();
        remote_site(&conn, id)?
    };
    let url = parse_http_url(&format!(
        "{}/api/cameras",
        site.api_url.trim_end_matches('/')
    ))?;
    if crate::api::is_blocked_metadata_url(&url) {
        return Err(bad("remote site URL targets a blocked address"));
    }
    let req = with_token(
        app.http_no_redirect.get(url).timeout(REMOTE_TIMEOUT),
        &site.token,
    );
    let resp = send_remote(req, "remote site").await?;
    let raw = read_capped(resp, 4 * 1024 * 1024, "remote site").await?;
    let cams: Vec<Value> = serde_json::from_slice(&raw)
        .map_err(|_| ApiError::BadGateway("remote site sent an invalid camera list".into()))?;
    Ok(Json(
        cams.into_iter()
            .filter_map(|c| tag_remote_camera(c, id, &site.name))
            .collect(),
    ))
}

async fn site_camera_live(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path((id, cam_id)): Path<(i64, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> R<Response> {
    require_cap(&user, user.role.can_manage_system(), "multi-site cameras")?;
    let site = {
        let conn = app.db.lock().unwrap();
        remote_site(&conn, id)?
    };
    let url = remote_live_url(&site.api_url, &cam_id, &q)?;
    if crate::api::is_blocked_metadata_url(&url) {
        return Err(bad("remote site URL targets a blocked address"));
    }
    let req = with_token(app.http_no_redirect.get(url).timeout(LIVE_MAX), &site.token);
    let resp = send_remote(req, "remote site").await?;
    // `chunk()` because reqwest's `stream` feature is not enabled. Dropping the
    // stream on client disconnect also closes the remote connection.
    let stream = futures::stream::try_unfold(resp, |mut resp| async move {
        let chunk = resp.chunk().await?;
        Ok::<_, reqwest::Error>(chunk.map(|c| (c, resp)))
    });
    Ok((
        [
            (header::CONTENT_TYPE, "video/mp4"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}

// ---- WHEP passthrough ----

async fn camera_webrtc(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    offer: String,
) -> R<Response> {
    let whep_url = {
        let conn = app.db.lock().unwrap();
        require_camera_priv(&conn, &user, &id, PRIV_LIVE)?;
        crate::hardware_ops::hardware_config_for(&conn, &id).whep_url
    };
    let whep_url = whep_url.trim();
    if whep_url.is_empty() {
        return Ok((
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({
                "supported": false,
                "fallback": "mse",
                "error": "no WHEP endpoint configured for this camera",
            })),
        )
            .into_response());
    }
    let url = parse_http_url(whep_url)?;
    if crate::api::is_blocked_metadata_url(&url) {
        return Err(bad("WHEP URL targets a blocked address"));
    }
    if offer.trim().is_empty() {
        return Err(bad("SDP offer body is required"));
    }
    let req = app
        .http_no_redirect
        .post(url)
        .timeout(REMOTE_TIMEOUT)
        .header(header::CONTENT_TYPE, "application/sdp")
        .body(offer);
    let resp = send_remote(req, "WHEP endpoint").await?;
    let status = resp.status();
    let raw = read_capped(resp, 256 * 1024, "WHEP endpoint").await?;
    let answer = String::from_utf8_lossy(&raw).into_owned();
    Ok((status, [(header::CONTENT_TYPE, "application/sdp")], answer).into_response())
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/detections", get(list_detections))
        .route("/api/analytics/heatmap", get(heatmap))
        .route("/api/analytics/summary", get(summary))
        .route("/api/sites/{id}/cameras", get(site_cameras))
        .route(
            "/api/sites/{id}/cameras/{cam_id}/live",
            get(site_camera_live),
        )
        .route("/api/cameras/{id}/webrtc", post(camera_webrtc))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert() -> Value {
        json!({
            "camera_name": "Front Door",
            "kind": "person",
            "detail": "label=person confidence=0.91",
            "created_at": "2026-01-02T03:04:05Z",
        })
    }

    fn event(id: i64, kind: &str, detail: Option<&str>) -> Event {
        Event {
            id,
            camera_id: "cam1".into(),
            kind: kind.into(),
            detail: detail.map(Into::into),
            created_at: "2026-01-02T03:04:05Z".into(),
        }
    }

    fn zone(name: &str, x: f64, y: f64) -> ZoneCenter {
        ZoneCenter {
            name: name.into(),
            x,
            y,
        }
    }

    const SUMMARY: &str = "person on Front Door: label=person confidence=0.91";

    #[test]
    fn webhook_presets() {
        assert!(WEBHOOK_PRESETS.iter().all(|p| valid_webhook_preset(p)));
        assert!(!valid_webhook_preset("Slack"));
        assert!(!valid_webhook_preset(""));
    }

    #[test]
    fn webhook_generic_is_unchanged() {
        assert_eq!(format_webhook_payload("generic", &alert()), alert());
        assert_eq!(format_webhook_payload("bogus", &alert()), alert());
    }

    #[test]
    fn webhook_slack() {
        let v = format_webhook_payload("slack", &alert());
        assert_eq!(v["text"], SUMMARY);
        assert_eq!(v["blocks"][0]["type"], "section");
        assert_eq!(v["blocks"][0]["text"]["type"], "mrkdwn");
        assert_eq!(v["blocks"][0]["text"]["text"], SUMMARY);
        let v = format_webhook_payload("slack", &json!({ "camera": "<!channel> & co" }));
        assert_eq!(v["text"], "event on &lt;!channel&gt; &amp; co");
    }

    #[test]
    fn webhook_teams() {
        let v = format_webhook_payload("teams", &alert());
        assert_eq!(v["type"], "message");
        let att = &v["attachments"][0];
        assert_eq!(
            att["contentType"],
            "application/vnd.microsoft.card.adaptive"
        );
        assert_eq!(att["content"]["type"], "AdaptiveCard");
        assert_eq!(att["content"]["version"], "1.4");
        let body = att["content"]["body"].as_array().unwrap();
        assert_eq!(body[0]["text"], "person on Front Door");
        assert_eq!(body[1]["text"], "label=person confidence=0.91");
        assert_eq!(body[2]["facts"][2]["value"], "2026-01-02T03:04:05Z");
    }

    #[test]
    fn webhook_discord() {
        let v = format_webhook_payload("discord", &alert());
        assert_eq!(v["content"], SUMMARY);
        assert_eq!(v["embeds"][0]["title"], "person on Front Door");
        assert_eq!(
            v["embeds"][0]["description"],
            "label=person confidence=0.91"
        );
        assert_eq!(v["embeds"][0]["color"], 1013358);
        assert_eq!(v["allowed_mentions"]["parse"], json!([]));
    }

    #[test]
    fn webhook_home_assistant_accepts_alternate_fields() {
        let p = json!({ "camera": "Yard", "event": "motion", "time": "12:00" });
        let v = format_webhook_payload("home_assistant", &p);
        assert_eq!(
            v,
            json!({
                "event_type": "rcam_alert", "camera": "Yard", "kind": "motion",
                "detail": "", "timestamp": "12:00", "raw": p,
            })
        );
        // Non-object payloads must not panic.
        let v = format_webhook_payload("home_assistant", &Value::Null);
        assert_eq!(v["camera"], "unknown");
    }

    #[test]
    fn heatmap_shape_bounds_and_normalization() {
        let grid = bucket_heatmap(
            &[
                (0.0, 0.0),
                (-5.0, -1.0),
                (1.0, 1.0),
                (f64::NAN, 0.5),
                (0.5, 0.5),
                (0.5, 0.5),
                (0.5, 0.5),
                (0.5, 0.5),
            ],
            16,
            9,
        );
        assert_eq!(grid.len(), 9);
        assert!(grid.iter().all(|r| r.len() == 16));
        assert_eq!(grid[0][0], 0.5);
        assert_eq!(grid[8][15], 0.25);
        assert_eq!(grid[4][8], 1.0);
        assert_eq!(grid.iter().flatten().sum::<f64>(), 1.75);
        assert_eq!(bucket_heatmap(&[], 2, 1), vec![vec![0.0, 0.0]]);
        assert!(bucket_heatmap(&[(0.5, 0.5)], 4, 0).is_empty());
        assert_eq!(
            bucket_heatmap(&[(0.5, 0.5)], 0, 2),
            vec![Vec::<f64>::new(); 2]
        );
    }

    #[test]
    fn bbox_center() {
        let c = |s| parse_bbox_center(Some(s));
        assert_eq!(c(r#"{"bbox":[0.25,0.5,0.5,0.25]}"#), Some((0.5, 0.625)));
        assert_eq!(c(r#"{"x":0.25,"y":0.75}"#), Some((0.25, 0.75)));
        assert_eq!(
            c(r#"{"x":0.25,"y":0.5,"w":0.5,"h":0.5}"#),
            Some((0.5, 0.75))
        );
        assert_eq!(c(r#"{"bbox":[100,200,50,50]}"#), None);
        assert_eq!(c(r#"{"bbox":[0.1,0.2]}"#), None);
        assert_eq!(c(r#"{"x":0.25}"#), None);
        assert_eq!(c("label=person"), None);
        assert_eq!(parse_bbox_center(None), None);
    }

    #[test]
    fn detail_fields_from_text_and_json() {
        let text = "label=traffic light zone=Front Door confidence=0.80";
        assert_eq!(
            detail_field(text, "label").as_deref(),
            Some("traffic light")
        );
        assert_eq!(detail_field(text, "zone").as_deref(), Some("Front Door"));
        assert_eq!(detail_field(text, "confidence").as_deref(), Some("0.80"));
        assert_eq!(detail_field(text, "plate"), None);
        let js = r#"{"label":"car","confidence":0.5}"#;
        assert_eq!(detail_field(js, "label").as_deref(), Some("car"));
        assert_eq!(detail_field(js, "confidence").as_deref(), Some("0.5"));
    }

    #[test]
    fn detection_enrichment() {
        let v = detection_json(
            &event(
                1,
                "person",
                Some(
                    r#"{"label":"person","confidence":0.9,"bbox":[0.1,0.2,0.3,0.4],"snapshot":"snapshots/a.jpg"}"#,
                ),
            ),
            "Front",
        );
        assert_eq!(v["camera_name"], "Front");
        assert_eq!(v["label"], "person");
        assert_eq!(v["confidence"], 0.9);
        assert_eq!(v["bbox"], json!([0.1, 0.2, 0.3, 0.4]));
        assert_eq!(v["snapshot_url"], "/api/cameras/cam1/snapshot");
        let v = detection_json(&event(2, "motion", None), "Front");
        assert!(v["snapshot_url"].is_null() && v["label"].is_null() && v["bbox"].is_null());
    }

    #[test]
    fn event_points_fall_back_in_order() {
        let zones = [zone("Lobby", 0.1, 0.1), zone("Lobby 2", 0.9, 0.9)];
        let boxed = event(1, "person", Some(r#"{"bbox":[0.25,0.25,0.5,0.5]}"#));
        assert_eq!(event_point(&boxed, &zones), Some(((0.5, 0.5), false)));
        let named = event(1, "vacancy", Some("zone=Lobby empty"));
        assert_eq!(event_point(&named, &zones), Some(((0.1, 0.1), true)));
        let longer = event(2, "crowd", Some("zone=Lobby 2 count=3 threshold=2"));
        assert_eq!(event_point(&longer, &zones), Some(((0.9, 0.9), true)));
        let motion = event(7, "motion", None);
        assert_eq!(event_point(&motion, &zones), Some(((0.9, 0.9), true)));
        let (p, estimated) = event_point(&motion, &[]).unwrap();
        assert!(estimated && (0.0..1.0).contains(&p.0) && (0.0..1.0).contains(&p.1));
        assert_eq!(event_point(&motion, &[]), Some((p, true)));
        assert_eq!(event_point(&event(7, "person", None), &[]), None);
    }

    #[test]
    fn summary_totals_and_order() {
        let names = BTreeMap::from([
            ("a".to_string(), "Alpha".to_string()),
            ("b".to_string(), "Beta".to_string()),
        ]);
        let rows = [
            ("a".to_string(), "motion".to_string(), 2),
            ("b".to_string(), "motion".to_string(), 3),
            ("b".to_string(), "person".to_string(), 4),
        ];
        let v = summarize(1, &names, &rows);
        assert_eq!(v["days"], 1);
        assert_eq!(v["total_events"], 9);
        assert_eq!(v["by_kind"], json!({ "motion": 5, "person": 4 }));
        assert_eq!(
            v["by_camera"][0],
            json!({
                "camera_id": "b", "camera_name": "Beta", "total": 7,
                "by_kind": { "motion": 3, "person": 4 },
            })
        );
        assert_eq!(v["by_camera"][1]["camera_id"], "a");
        assert_eq!(summarize(1, &names, &[])["total_events"], 0);
    }

    #[test]
    fn detection_query_filters() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE events (id INTEGER PRIMARY KEY, camera_id TEXT, kind TEXT, detail TEXT, created_at TEXT);
             INSERT INTO events VALUES
                (1, 'cam1', 'person', 'label=person', '2026-01-01T00:00:00Z'),
                (2, 'cam1', 'camera_lost', NULL, '2026-01-02T00:00:00Z'),
                (3, 'cam2', 'person', 'label=person', '2026-01-02T00:00:00Z'),
                (4, 'cam1', 'motion', NULL, '2026-01-03T00:00:00Z');",
        )
        .unwrap();
        let cams = BTreeMap::from([("cam1".to_string(), "One".to_string())]);
        let ids = |cams: &BTreeMap<String, String>, kinds: &[&str], needle, from, limit| {
            query_detections(&conn, cams, kinds, needle, from, limit)
                .unwrap()
                .iter()
                .map(|e| e.id)
                .collect::<Vec<_>>()
        };
        let all = ALL_DETECTION_KINDS;
        assert_eq!(ids(&cams, all, None, None, 10), vec![4, 1]);
        assert_eq!(ids(&cams, all, None, None, 1), vec![4]);
        assert_eq!(ids(&cams, &["person"], None, None, 10), vec![1]);
        assert_eq!(ids(&cams, all, Some("label"), None, 10), vec![1]);
        let from = Some("2026-01-02T00:00:00Z".to_string());
        assert_eq!(ids(&cams, all, None, from, 10), vec![4]);
        assert!(ids(&BTreeMap::new(), all, None, None, 10).is_empty());
    }

    #[test]
    fn remote_urls_are_validated() {
        let q = HashMap::from([
            ("stream".to_string(), "sub&x=1".to_string()),
            ("other".to_string(), "no".to_string()),
        ]);
        let url = remote_live_url("https://nvr.example/", "cam-1", &q).unwrap();
        assert_eq!(
            url.as_str(),
            "https://nvr.example/api/cameras/cam-1/live?stream=sub%26x%3D1"
        );
        let none = HashMap::new();
        assert!(remote_live_url("https://nvr.example", "../users", &none).is_err());
        assert!(remote_live_url("https://nvr.example", "a?b", &none).is_err());
        assert!(remote_live_url("file:///etc", "cam-1", &none).is_err());
        assert!(parse_http_url("ftp://nvr.example").is_err());
        assert!(parse_http_url("").is_err());
    }

    #[test]
    fn remote_cameras_are_tagged_without_credentials() {
        let cam = json!({ "id": "c", "rtsp_url": "rtsp://u:p@h/", "event_token": "t" });
        assert_eq!(
            tag_remote_camera(cam, 3, "HQ"),
            Some(json!({ "id": "c", "site_id": 3, "site_name": "HQ" }))
        );
        assert_eq!(tag_remote_camera(json!("junk"), 3, "HQ"), None);
    }
}
