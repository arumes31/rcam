use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::Response;
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::api::{ApiError, AppState, bad, log_op, require_camera_priv, require_cap};
use crate::auth::{AuthUser, PRIV_LIVE, PRIV_PLAYBACK};
use crate::db;

type R<T> = std::result::Result<T, ApiError>;

/// `prev_hash` of the first audit entry of every case.
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub fn init_schema(conn: &Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'open',
            tags TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS case_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            item_type TEXT NOT NULL,
            recording_id INTEGER,
            event_id INTEGER,
            note TEXT NOT NULL DEFAULT '',
            sha256 TEXT NOT NULL DEFAULT '',
            added_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_case_items_case ON case_items(case_id);
        CREATE TABLE IF NOT EXISTS case_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            action TEXT NOT NULL,
            actor TEXT NOT NULL,
            detail TEXT NOT NULL DEFAULT '',
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_case_audit_case ON case_audit(case_id, id);",
    )?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct Case {
    pub id: i64,
    pub title: String,
    pub description: String,
    /// open | closed | archived
    pub status: String,
    pub tags: String,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CaseItem {
    pub id: i64,
    pub case_id: i64,
    /// recording | event | note
    pub item_type: String,
    pub recording_id: Option<i64>,
    pub event_id: Option<i64>,
    pub note: String,
    /// Recording checksum at the time it was attached (empty when none).
    pub sha256: String,
    pub added_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CaseAuditEntry {
    pub id: i64,
    pub case_id: i64,
    pub action: String,
    pub actor: String,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub created_at: String,
}

// ---- validation ----

pub fn validate_case_status(s: &str) -> bool {
    matches!(s, "open" | "closed" | "archived")
}

pub fn validate_item_type(s: &str) -> bool {
    matches!(s, "recording" | "event" | "note")
}

fn check_len(field: &str, value: &str, min: usize, max: usize) -> R<()> {
    if (min..=max).contains(&value.chars().count()) {
        Ok(())
    } else {
        Err(bad(format!("{field} must be {min}..={max} characters")))
    }
}

// ---- audit chain ----

/// SHA-256 hex over the compact JSON array
/// `[prev_hash, case_id, action, actor, detail, created_at]`; JSON keeps the
/// field boundaries unambiguous.
pub fn compute_audit_hash(
    prev_hash: &str,
    case_id: i64,
    action: &str,
    actor: &str,
    detail: &str,
    created_at: &str,
) -> String {
    let payload = json!([prev_hash, case_id, action, actor, detail, created_at]).to_string();
    hex::encode(Sha256::digest(payload.as_bytes()))
}

/// Check that `entries` (oldest first) form an unbroken chain from genesis.
///
/// shortcut: removing the newest entries is not detectable from the chain
/// alone; compare with an exported manifest, or anchor hashes externally.
pub fn verify_audit_chain(entries: &[CaseAuditEntry]) -> bool {
    let mut prev = GENESIS_HASH;
    for e in entries {
        let expected = compute_audit_hash(
            prev,
            e.case_id,
            &e.action,
            &e.actor,
            &e.detail,
            &e.created_at,
        );
        if e.prev_hash != prev || e.entry_hash != expected {
            return false;
        }
        prev = &e.entry_hash;
    }
    true
}

fn append_audit(
    conn: &Connection,
    case_id: i64,
    action: &str,
    actor: &str,
    detail: &str,
) -> anyhow::Result<()> {
    let prev = conn
        .query_row(
            "SELECT entry_hash FROM case_audit WHERE case_id = ?1 ORDER BY id DESC LIMIT 1",
            params![case_id],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .unwrap_or_else(|| GENESIS_HASH.to_string());
    let at = db::now();
    let hash = compute_audit_hash(&prev, case_id, action, actor, detail, &at);
    conn.execute(
        "INSERT INTO case_audit (case_id, action, actor, detail, prev_hash, entry_hash, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![case_id, action, actor, detail, prev, hash, at],
    )?;
    Ok(())
}

fn list_audit(conn: &Connection, case_id: i64) -> anyhow::Result<Vec<CaseAuditEntry>> {
    let mut stmt = conn.prepare(
        "SELECT id, case_id, action, actor, detail, prev_hash, entry_hash, created_at
         FROM case_audit WHERE case_id = ?1 ORDER BY id",
    )?;
    let rows = stmt
        .query_map(params![case_id], |r| {
            Ok(CaseAuditEntry {
                id: r.get(0)?,
                case_id: r.get(1)?,
                action: r.get(2)?,
                actor: r.get(3)?,
                detail: r.get(4)?,
                prev_hash: r.get(5)?,
                entry_hash: r.get(6)?,
                created_at: r.get(7)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

// ---- queries ----

const CASE_COLS: &str = "id, title, description, status, tags, created_by, created_at, updated_at";

fn row_to_case(r: &rusqlite::Row) -> rusqlite::Result<Case> {
    Ok(Case {
        id: r.get(0)?,
        title: r.get(1)?,
        description: r.get(2)?,
        status: r.get(3)?,
        tags: r.get(4)?,
        created_by: r.get(5)?,
        created_at: r.get(6)?,
        updated_at: r.get(7)?,
    })
}

fn require_case(conn: &Connection, id: i64) -> R<Case> {
    conn.query_row(
        &format!("SELECT {CASE_COLS} FROM cases WHERE id = ?1"),
        params![id],
        row_to_case,
    )
    .optional()?
    .ok_or_else(|| ApiError::NotFound("case not found".into()))
}

const ITEM_COLS: &str =
    "id, case_id, item_type, recording_id, event_id, note, sha256, added_by, created_at";

fn row_to_item(r: &rusqlite::Row) -> rusqlite::Result<CaseItem> {
    Ok(CaseItem {
        id: r.get(0)?,
        case_id: r.get(1)?,
        item_type: r.get(2)?,
        recording_id: r.get(3)?,
        event_id: r.get(4)?,
        note: r.get(5)?,
        sha256: r.get(6)?,
        added_by: r.get(7)?,
        created_at: r.get(8)?,
    })
}

fn list_items(conn: &Connection, case_id: i64) -> anyhow::Result<Vec<CaseItem>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {ITEM_COLS} FROM case_items WHERE case_id = ?1 ORDER BY id"
    ))?;
    let rows = stmt
        .query_map(params![case_id], row_to_item)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn touch_case(conn: &Connection, id: i64) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE cases SET updated_at = ?1 WHERE id = ?2",
        params![db::now(), id],
    )
}

// ---- manifest ----

/// SHA-256 hex over the compact JSON of `manifest` without `manifest_sha256`.
fn manifest_hash(manifest: &Value) -> String {
    let mut body = manifest.clone();
    if let Some(map) = body.as_object_mut() {
        map.remove("manifest_sha256");
    }
    hex::encode(Sha256::digest(body.to_string().as_bytes()))
}

fn build_manifest(
    case: &Case,
    items: &[CaseItem],
    audit: &[CaseAuditEntry],
    exported_by: &str,
    exported_at: &str,
) -> Value {
    let mut manifest = json!({
        "case": case,
        "items": items,
        "audit": audit,
        "chain_valid": verify_audit_chain(audit),
        "exported_by": exported_by,
        "exported_at": exported_at,
    });
    manifest["manifest_sha256"] = json!(manifest_hash(&manifest));
    manifest
}

// ---- handlers ----

#[derive(Debug, Deserialize)]
struct NewCase {
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    tags: String,
}

#[derive(Debug, Deserialize)]
struct CasePatch {
    title: Option<String>,
    description: Option<String>,
    status: Option<String>,
    tags: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NewItem {
    item_type: String,
    recording_id: Option<i64>,
    event_id: Option<i64>,
    #[serde(default)]
    note: String,
}

fn require_case_editor(user: &AuthUser) -> R<()> {
    require_cap(
        user,
        user.role.can_manage_cameras() || user.role.can_manage_rules(),
        "cases",
    )
}

fn require_case_viewer(user: &AuthUser) -> R<()> {
    require_cap(user, user.role.can_manage_cameras(), "cases")
}

fn require_item_access(conn: &Connection, user: &AuthUser, item: &CaseItem) -> R<()> {
    if user.role.unrestricted_cameras() {
        return Ok(());
    }
    if let Some(rid) = item.recording_id
        && let Some(rec) = db::get_recording(conn, rid)?
    {
        require_camera_priv(conn, user, &rec.camera_id, PRIV_PLAYBACK)?;
    }
    if let Some(eid) = item.event_id
        && let Some(camera_id) = conn
            .query_row(
                "SELECT camera_id FROM events WHERE id = ?1",
                params![eid],
                |r| r.get::<_, String>(0),
            )
            .optional()?
    {
        require_camera_priv(conn, user, &camera_id, PRIV_LIVE | PRIV_PLAYBACK)?;
    }
    Ok(())
}

fn require_case_items_access(conn: &Connection, user: &AuthUser, case_id: i64) -> R<Vec<CaseItem>> {
    let items = list_items(conn, case_id)?;
    if !user.role.unrestricted_cameras() {
        for item in &items {
            require_item_access(conn, user, item)?;
        }
    }
    Ok(items)
}

async fn list_cases(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Vec<Case>>> {
    require_case_viewer(&user)?;
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare(&format!("SELECT {CASE_COLS} FROM cases ORDER BY id DESC"))?;
    let rows = stmt
        .query_map([], row_to_case)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if user.role.unrestricted_cameras() {
        return Ok(Json(rows));
    }
    let visible = rows
        .into_iter()
        .filter(|c| require_case_items_access(&conn, &user, c.id).is_ok())
        .collect();
    Ok(Json(visible))
}

async fn create_case(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<NewCase>,
) -> R<(StatusCode, Json<Case>)> {
    require_case_editor(&user)?;
    let title = req.title.trim();
    check_len("title", title, 1, 200)?;
    check_len("description", &req.description, 0, 10_000)?;
    check_len("tags", &req.tags, 0, 500)?;
    let conn = app.db.lock().unwrap();
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO cases (title, description, tags, created_by, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
        params![
            title,
            req.description,
            req.tags.trim(),
            user.username,
            db::now()
        ],
    )?;
    let id = tx.last_insert_rowid();
    append_audit(&tx, id, "create", &user.username, title)?;
    log_op(
        &tx,
        &user.username,
        "case_create",
        Some(&format!("case {id}")),
    );
    let case = require_case(&tx, id)?;
    tx.commit()?;
    Ok((StatusCode::CREATED, Json(case)))
}

async fn get_case(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<Json<Value>> {
    require_case_viewer(&user)?;
    let conn = app.db.lock().unwrap();
    let case = require_case(&conn, id)?;
    let items = require_case_items_access(&conn, &user, id)?;
    let cutoff = (chrono::Utc::now() - chrono::Duration::seconds(60))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let recently_viewed: bool = conn
        .query_row(
            "SELECT 1 FROM case_audit WHERE case_id = ?1 AND action = 'view' AND actor = ?2 AND created_at >= ?3 LIMIT 1",
            params![id, user.username, cutoff],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if !recently_viewed {
        append_audit(&conn, id, "view", &user.username, "")?;
    }
    let audit_valid = verify_audit_chain(&list_audit(&conn, id)?);
    Ok(Json(json!({
        "case": case,
        "items": items,
        "audit_valid": audit_valid,
    })))
}

async fn update_case(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(req): Json<CasePatch>,
) -> R<Json<Case>> {
    require_cap(&user, user.role.can_manage_cameras(), "cases")?;
    let conn = app.db.lock().unwrap();
    let old = require_case(&conn, id)?;
    require_case_items_access(&conn, &user, id)?;
    let title = req
        .title
        .map_or_else(|| old.title.clone(), |t| t.trim().to_string());
    let description = req.description.unwrap_or_else(|| old.description.clone());
    let status = req.status.unwrap_or_else(|| old.status.clone());
    let tags = req
        .tags
        .map_or_else(|| old.tags.clone(), |t| t.trim().to_string());
    check_len("title", &title, 1, 200)?;
    check_len("description", &description, 0, 10_000)?;
    check_len("tags", &tags, 0, 500)?;
    if !validate_case_status(&status) {
        return Err(bad("status must be open, closed or archived"));
    }
    let changes: Vec<String> = [
        ("title", &old.title, &title),
        ("description", &old.description, &description),
        ("status", &old.status, &status),
        ("tags", &old.tags, &tags),
    ]
    .iter()
    .filter(|(_, a, b)| a != b)
    .map(|(field, a, b)| format!("{field}: {a:?} -> {b:?}"))
    .collect();
    if changes.is_empty() {
        return Ok(Json(old));
    }
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "UPDATE cases SET title = ?1, description = ?2, status = ?3, tags = ?4, updated_at = ?5
         WHERE id = ?6",
        params![title, description, status, tags, db::now(), id],
    )?;
    append_audit(&tx, id, "update", &user.username, &changes.join("; "))?;
    log_op(
        &tx,
        &user.username,
        "case_update",
        Some(&format!("case {id}")),
    );
    let case = require_case(&tx, id)?;
    tx.commit()?;
    Ok(Json(case))
}

/// Removes the case and its items. The audit trail is kept on purpose and
/// stays readable through `/api/cases/{id}/audit`.
async fn delete_case(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_cameras(), "cases")?;
    let conn = app.db.lock().unwrap();
    let case = require_case(&conn, id)?;
    if !user.role.can_manage_system() && case.created_by != user.username {
        return Err(ApiError::Forbidden(
            "only admins or the case creator may delete a case".into(),
        ));
    }
    require_case_items_access(&conn, &user, id)?;
    let tx = conn.unchecked_transaction()?;
    let items = tx.execute("DELETE FROM case_items WHERE case_id = ?1", params![id])?;
    tx.execute("DELETE FROM cases WHERE id = ?1", params![id])?;
    append_audit(
        &tx,
        id,
        "delete",
        &user.username,
        &format!("{} ({items} items)", case.title),
    )?;
    log_op(
        &tx,
        &user.username,
        "case_delete",
        Some(&format!("case {id}")),
    );
    tx.commit()?;
    Ok(StatusCode::NO_CONTENT)
}

async fn add_item(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(req): Json<NewItem>,
) -> R<(StatusCode, Json<CaseItem>)> {
    require_case_editor(&user)?;
    if !validate_item_type(&req.item_type) {
        return Err(bad("item_type must be recording, event or note"));
    }
    let note = req.note.trim();
    check_len("note", note, 0, 10_000)?;
    match req.item_type.as_str() {
        "recording" if req.recording_id.is_none() => return Err(bad("recording_id is required")),
        "event" if req.event_id.is_none() => return Err(bad("event_id is required")),
        "note" if note.is_empty() => return Err(bad("note is required")),
        _ => {}
    }
    let conn = app.db.lock().unwrap();
    require_case(&conn, id)?;
    // Unrestricted roles may also attach evidence of cameras deleted since.
    let check_access = |camera_id: &str, bits: u8| -> R<()> {
        if user.role.unrestricted_cameras() {
            return Ok(());
        }
        require_camera_priv(&conn, &user, camera_id, bits)
    };
    let recording_id = (req.item_type == "recording")
        .then_some(req.recording_id)
        .flatten();
    let event_id = (req.item_type == "event").then_some(req.event_id).flatten();
    let mut sha256 = String::new();
    if let Some(rid) = recording_id {
        let rec = db::get_recording(&conn, rid)?
            .ok_or_else(|| ApiError::NotFound("recording not found".into()))?;
        check_access(&rec.camera_id, PRIV_PLAYBACK)?;
        sha256 = rec.checksum.unwrap_or_default();
    }
    if let Some(eid) = event_id {
        let camera_id: String = conn
            .query_row(
                "SELECT camera_id FROM events WHERE id = ?1",
                params![eid],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| ApiError::NotFound("event not found".into()))?;
        check_access(&camera_id, PRIV_LIVE | PRIV_PLAYBACK)?;
    }
    let tx = conn.unchecked_transaction()?;
    if let Some(rid) = recording_id {
        db::set_recording_locked(&tx, rid, true)?;
    }
    tx.execute(
        "INSERT INTO case_items (case_id, item_type, recording_id, event_id, note, sha256, added_by, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            id,
            req.item_type,
            recording_id,
            event_id,
            note,
            sha256,
            user.username,
            db::now()
        ],
    )?;
    let item = tx.query_row(
        &format!("SELECT {ITEM_COLS} FROM case_items WHERE id = ?1"),
        params![tx.last_insert_rowid()],
        row_to_item,
    )?;
    touch_case(&tx, id)?;
    append_audit(
        &tx,
        id,
        "item_add",
        &user.username,
        &serde_json::to_string(&item)?,
    )?;
    tx.commit()?;
    Ok((StatusCode::CREATED, Json(item)))
}

async fn remove_item(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path((id, item_id)): Path<(i64, i64)>,
) -> R<StatusCode> {
    require_case_editor(&user)?;
    let conn = app.db.lock().unwrap();
    require_case(&conn, id)?;
    let item = conn
        .query_row(
            &format!("SELECT {ITEM_COLS} FROM case_items WHERE id = ?1 AND case_id = ?2"),
            params![item_id, id],
            row_to_item,
        )
        .optional()?
        .ok_or_else(|| ApiError::NotFound("case item not found".into()))?;
    require_item_access(&conn, &user, &item)?;
    let tx = conn.unchecked_transaction()?;
    tx.execute("DELETE FROM case_items WHERE id = ?1", params![item_id])?;
    touch_case(&tx, id)?;
    append_audit(
        &tx,
        id,
        "item_remove",
        &user.username,
        &serde_json::to_string(&item)?,
    )?;
    tx.commit()?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_audit(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<Json<Value>> {
    require_case_viewer(&user)?;
    let conn = app.db.lock().unwrap();
    let case_opt = conn
        .query_row(
            &format!("SELECT {CASE_COLS} FROM cases WHERE id = ?1"),
            params![id],
            row_to_case,
        )
        .optional()?;
    match case_opt {
        Some(_) => {
            require_case_items_access(&conn, &user, id)?;
        }
        None if !user.role.unrestricted_cameras() => {
            return Err(ApiError::Forbidden(
                "only admins may inspect audit trails of deleted cases".into(),
            ));
        }
        None => {}
    }
    let entries = list_audit(&conn, id)?;
    if entries.is_empty() {
        // A live case without entries means its trail was wiped.
        require_case(&conn, id)?;
        return Ok(Json(json!({ "entries": [], "valid": false })));
    }
    let valid = verify_audit_chain(&entries);
    Ok(Json(json!({ "entries": entries, "valid": valid })))
}

async fn export_case(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<Response> {
    require_case_viewer(&user)?;
    let manifest = {
        let conn = app.db.lock().unwrap();
        let case = require_case(&conn, id)?;
        let items = require_case_items_access(&conn, &user, id)?;
        append_audit(&conn, id, "export", &user.username, "")?;
        log_op(
            &conn,
            &user.username,
            "case_export",
            Some(&format!("case {id}")),
        );
        build_manifest(
            &case,
            &items,
            &list_audit(&conn, id)?,
            &user.username,
            &db::now(),
        )
    };
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"case-{id}-manifest.json\""),
        )
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(serde_json::to_vec_pretty(&manifest)?))
        .map_err(|e| ApiError::Internal(e.into()))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/cases", get(list_cases).post(create_case))
        .route(
            "/api/cases/{id}",
            get(get_case).put(update_case).delete(delete_case),
        )
        .route("/api/cases/{id}/items", post(add_item))
        .route("/api/cases/{id}/items/{item_id}", delete(remove_item))
        .route("/api/cases/{id}/audit", get(get_audit))
        .route("/api/cases/{id}/export", get(export_case))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Role;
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

    fn test_app() -> TestApp {
        let dir = std::env::temp_dir().join(format!("rcam-cases-test-{}", uuid::Uuid::new_v4()));
        let mut cfg: crate::config::Config =
            toml::from_str("admin_password = \"test-bootstrap-password\"").unwrap();
        cfg.data_dir = dir.clone();
        let (app, _rx) = AppState::new(cfg).unwrap();
        init_schema(&app.db.lock().unwrap()).unwrap();
        TestApp { app, dir }
    }

    fn user(id: i64, role: Role) -> AuthUser {
        AuthUser {
            id,
            username: role.as_str().into(),
            role,
        }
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
        let router: Router = router()
            .with_state(t.app.clone())
            .layer(Extension(user.clone()));
        let res = router.oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    fn mem() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        conn
    }

    #[test]
    fn schema_init_is_idempotent() {
        let conn = mem();
        init_schema(&conn).unwrap();
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'
                 AND name IN ('cases', 'case_items', 'case_audit')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 3);
    }

    #[test]
    fn validators() {
        for s in ["open", "closed", "archived"] {
            assert!(validate_case_status(s));
        }
        assert!(!validate_case_status("Open"));
        assert!(!validate_case_status(""));
        for s in ["recording", "event", "note"] {
            assert!(validate_item_type(s));
        }
        assert!(!validate_item_type("file"));
    }

    #[test]
    fn audit_hash_separates_fields() {
        let h = compute_audit_hash(GENESIS_HASH, 1, "view", "bob", "", "t");
        assert_eq!(h.len(), 64);
        assert_eq!(
            h,
            compute_audit_hash(GENESIS_HASH, 1, "view", "bob", "", "t")
        );
        assert_ne!(
            h,
            compute_audit_hash(GENESIS_HASH, 1, "viewb", "ob", "", "t")
        );
        assert_ne!(
            h,
            compute_audit_hash(GENESIS_HASH, 2, "view", "bob", "", "t")
        );
    }

    #[test]
    fn audit_chain_detects_tampering() {
        let conn = mem();
        assert!(verify_audit_chain(&[]));
        for (action, detail) in [("create", "a"), ("view", ""), ("export", "")] {
            append_audit(&conn, 1, action, "admin", detail).unwrap();
        }
        // Another case has its own chain.
        append_audit(&conn, 2, "create", "admin", "b").unwrap();
        let good = list_audit(&conn, 1).unwrap();
        assert_eq!(good.len(), 3);
        assert_eq!(good[0].prev_hash, GENESIS_HASH);
        assert_eq!(good[1].prev_hash, good[0].entry_hash);
        assert!(verify_audit_chain(&good));
        assert!(verify_audit_chain(&list_audit(&conn, 2).unwrap()));

        let mut edited = good.clone();
        edited[1].actor = "mallory".into();
        assert!(!verify_audit_chain(&edited));

        // Re-hashing the edited entry still breaks the link that follows it.
        edited[1].entry_hash = compute_audit_hash(
            &edited[1].prev_hash,
            1,
            &edited[1].action,
            &edited[1].actor,
            &edited[1].detail,
            &edited[1].created_at,
        );
        assert!(!verify_audit_chain(&edited));

        let mut removed = good.clone();
        removed.remove(1);
        assert!(!verify_audit_chain(&removed));
        assert!(!verify_audit_chain(&good[1..]));

        let mut swapped = good;
        swapped.swap(0, 1);
        assert!(!verify_audit_chain(&swapped));
    }

    #[test]
    fn manifest_hash_covers_content() {
        let conn = mem();
        append_audit(&conn, 1, "create", "admin", "").unwrap();
        let case = Case {
            id: 1,
            title: "Theft".into(),
            description: String::new(),
            status: "open".into(),
            tags: String::new(),
            created_by: "admin".into(),
            created_at: db::now(),
            updated_at: db::now(),
        };
        let audit = list_audit(&conn, 1).unwrap();
        let mut m = build_manifest(&case, &[], &audit, "admin", "2026-01-01T00:00:00Z");
        assert_eq!(m["chain_valid"], true);
        assert_eq!(m["manifest_sha256"], json!(manifest_hash(&m)));
        m["case"]["title"] = json!("Edited");
        assert_ne!(m["manifest_sha256"], json!(manifest_hash(&m)));
    }

    #[tokio::test]
    async fn case_lifecycle() {
        let t = test_app();
        let admin = user(1, Role::Admin);
        let (rec_id, event_id) = {
            let conn = t.app.db.lock().unwrap();
            db::insert_camera(&conn, "cam1", "Front", "rtsp://x", true).unwrap();
            db::insert_recording_full(
                &conn,
                "cam1",
                "recordings/cam1/20260101-000000.mp4",
                10,
                "2026-01-01T00:00:00Z",
                "main",
                Some("abc123"),
            )
            .unwrap();
            let rec_id = conn.last_insert_rowid();
            db::insert_event(&conn, "cam1", "motion", None).unwrap();
            (rec_id, conn.last_insert_rowid())
        };

        let (s, _) = send(&t, &admin, "POST", "/api/cases", json!({ "title": "  " })).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, case) = send(
            &t,
            &admin,
            "POST",
            "/api/cases",
            json!({ "title": "Theft" }),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        assert_eq!(case["status"], "open");
        let base = format!("/api/cases/{}", case["id"]);
        let items_uri = format!("{base}/items");

        let (s, item) = send(
            &t,
            &admin,
            "POST",
            &items_uri,
            json!({ "item_type": "recording", "recording_id": rec_id }),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        assert_eq!(item["sha256"], "abc123");
        let (s, _) = send(
            &t,
            &admin,
            "POST",
            &items_uri,
            json!({ "item_type": "event", "event_id": event_id }),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        for (body, want) in [
            (json!({ "item_type": "note" }), StatusCode::BAD_REQUEST),
            (json!({ "item_type": "file" }), StatusCode::BAD_REQUEST),
            (json!({ "item_type": "recording" }), StatusCode::BAD_REQUEST),
            (
                json!({ "item_type": "recording", "recording_id": 999 }),
                StatusCode::NOT_FOUND,
            ),
            (
                json!({ "item_type": "event", "event_id": 999 }),
                StatusCode::NOT_FOUND,
            ),
        ] {
            assert_eq!(send(&t, &admin, "POST", &items_uri, body).await.0, want);
        }

        let (s, _) = send(&t, &admin, "PUT", &base, json!({ "status": "bogus" })).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, updated) = send(&t, &admin, "PUT", &base, json!({ "status": "closed" })).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(updated["status"], "closed");
        assert_eq!(updated["title"], "Theft");

        let (s, _) = send(
            &t,
            &admin,
            "DELETE",
            &format!("{items_uri}/{}", item["id"]),
            Value::Null,
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        let (s, got) = send(&t, &admin, "GET", &base, Value::Null).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(got["items"].as_array().unwrap().len(), 1);
        assert_eq!(got["audit_valid"], true);

        let (s, manifest) = send(&t, &admin, "GET", &format!("{base}/export"), Value::Null).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(manifest["chain_valid"], true);
        assert_eq!(manifest["manifest_sha256"], json!(manifest_hash(&manifest)));

        let (s, _) = send(&t, &admin, "DELETE", &base, Value::Null).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        let (s, _) = send(&t, &admin, "GET", &base, Value::Null).await;
        assert_eq!(s, StatusCode::NOT_FOUND);

        // The chain of custody outlives the case.
        let (s, audit) = send(&t, &admin, "GET", &format!("{base}/audit"), Value::Null).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(audit["valid"], true);
        let actions: Vec<&str> = audit["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["action"].as_str().unwrap())
            .collect();
        assert_eq!(
            actions,
            [
                "create",
                "item_add",
                "item_add",
                "update",
                "item_remove",
                "view",
                "export",
                "delete"
            ]
        );
    }

    #[tokio::test]
    async fn access_is_enforced() {
        let t = test_app();
        let (mgr, rec_id) = {
            let conn = t.app.db.lock().unwrap();
            db::insert_camera(&conn, "cam1", "Front", "rtsp://x", true).unwrap();
            db::insert_recording_full(
                &conn,
                "cam1",
                "recordings/cam1/20260101-000000.mp4",
                10,
                "2026-01-01T00:00:00Z",
                "main",
                None,
            )
            .unwrap();
            let rec_id = conn.last_insert_rowid();
            let id = db::insert_user(&conn, "mgr", "h", "manager", true).unwrap();
            (user(id, Role::Manager), rec_id)
        };
        let viewer = user(99, Role::Spectator);
        let (s, _) = send(&t, &viewer, "POST", "/api/cases", json!({ "title": "x" })).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, case) = send(&t, &mgr, "POST", "/api/cases", json!({ "title": "x" })).await;
        assert_eq!(s, StatusCode::CREATED);
        let base = format!("/api/cases/{}", case["id"]);
        let items_uri = format!("{base}/items");
        for method in ["PUT", "DELETE"] {
            let (s, _) = send(&t, &viewer, method, &base, json!({ "title": "y" })).await;
            assert_eq!(s, StatusCode::FORBIDDEN);
        }

        let body = json!({ "item_type": "recording", "recording_id": rec_id });
        let (s, _) = send(&t, &mgr, "POST", &items_uri, body.clone()).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        db::set_permissions(
            &t.app.db.lock().unwrap(),
            mgr.id,
            &[db::Permission {
                camera_id: "cam1".into(),
                privilege: PRIV_PLAYBACK,
            }],
        )
        .unwrap();
        let (s, _) = send(&t, &mgr, "POST", &items_uri, body).await;
        assert_eq!(s, StatusCode::CREATED);
    }
}
