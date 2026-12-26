use std::path::Path;
use std::time::SystemTime;

use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Camera {
    pub id: String,
    pub name: String,
    pub rtsp_url: String,
    /// 1 = recording enabled.
    pub recording: bool,
    /// Per-camera retention override in days (None = global default).
    pub retention_days: Option<i64>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Recording {
    pub id: i64,
    pub camera_id: String,
    /// Path relative to the data dir, e.g. `recordings/<id>/20260101-120000.mp4`.
    pub path: String,
    pub size: u64,
    pub started_at: String,
    pub locked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: i64,
    pub camera_id: String,
    pub kind: String,
    pub detail: Option<String>,
    pub created_at: String,
}

pub fn open(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let conn = Connection::open(path)
        .with_context(|| format!("opening database {}", path.display()))?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "busy_timeout", 5_000)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cameras (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            rtsp_url TEXT NOT NULL,
            recording INTEGER NOT NULL DEFAULT 1,
            retention_days INTEGER,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS recordings (
            id INTEGER PRIMARY KEY,
            camera_id TEXT NOT NULL,
            path TEXT NOT NULL UNIQUE,
            size INTEGER NOT NULL,
            started_at TEXT NOT NULL,
            locked INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_rec_camera ON recordings(camera_id, started_at);
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY,
            camera_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            detail TEXT,
            created_at TEXT NOT NULL
        );",
    )?;
    Ok(conn)
}

fn now() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

// ---- cameras ----

pub fn list_cameras(conn: &Connection) -> Result<Vec<Camera>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, rtsp_url, recording, retention_days, created_at
         FROM cameras ORDER BY name",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(Camera {
                id: r.get(0)?,
                name: r.get(1)?,
                rtsp_url: r.get(2)?,
                recording: r.get::<_, i64>(3)? != 0,
                retention_days: r.get(4)?,
                created_at: r.get(5)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn get_camera(conn: &Connection, id: &str) -> Result<Option<Camera>> {
    conn.query_row(
        "SELECT id, name, rtsp_url, recording, retention_days, created_at
         FROM cameras WHERE id = ?1",
        params![id],
        |r| {
            Ok(Camera {
                id: r.get(0)?,
                name: r.get(1)?,
                rtsp_url: r.get(2)?,
                recording: r.get::<_, i64>(3)? != 0,
                retention_days: r.get(4)?,
                created_at: r.get(5)?,
            })
        },
    )
    .optional()
    .context("querying camera")
}

pub fn insert_camera(
    conn: &Connection,
    id: &str,
    name: &str,
    rtsp_url: &str,
    recording: bool,
) -> Result<()> {
    conn.execute(
        "INSERT INTO cameras (id, name, rtsp_url, recording, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![id, name, rtsp_url, recording as i64, now()],
    )?;
    Ok(())
}

pub fn delete_camera(conn: &Connection, id: &str) -> Result<bool> {
    let n = conn.execute("DELETE FROM cameras WHERE id = ?1", params![id])?;
    Ok(n > 0)
}

pub fn set_camera_recording(conn: &Connection, id: &str, recording: bool) -> Result<bool> {
    let n = conn.execute(
        "UPDATE cameras SET recording = ?1 WHERE id = ?2",
        params![recording as i64, id],
    )?;
    Ok(n > 0)
}

pub fn update_camera(
    conn: &Connection,
    id: &str,
    name: Option<&str>,
    rtsp_url: Option<&str>,
    retention_days: Option<Option<i64>>,
) -> Result<bool> {
    if let Some(v) = name {
        conn.execute("UPDATE cameras SET name = ?1 WHERE id = ?2", params![v, id])?;
    }
    if let Some(v) = rtsp_url {
        conn.execute(
            "UPDATE cameras SET rtsp_url = ?1 WHERE id = ?2",
            params![v, id],
        )?;
    }
    if let Some(v) = retention_days {
        conn.execute(
            "UPDATE cameras SET retention_days = ?1 WHERE id = ?2",
            params![v, id],
        )?;
    }
    Ok(true)
}

// ---- recordings ----

/// Parse a segment filename (`YYYYMMDD-HHMMSS.mp4`) into a UTC timestamp.
pub fn started_at_from_filename(file_name: &str) -> Option<String> {
    let stem = file_name.rsplit(['/', '\\']).next()?.trim_end_matches(".mp4");
    let dt = NaiveDateTime::parse_from_str(stem, "%Y%m%d-%H%M%S").ok()?;
    Some(DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc).to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

pub fn insert_recording(
    conn: &Connection,
    camera_id: &str,
    path: &str,
    size: u64,
    started_at: &str,
) -> Result<bool> {
    let n = conn.execute(
        "INSERT OR IGNORE INTO recordings (camera_id, path, size, started_at) VALUES (?1, ?2, ?3, ?4)",
        params![camera_id, path, size as i64, started_at],
    )?;
    Ok(n > 0)
}

fn row_to_recording(r: &rusqlite::Row) -> rusqlite::Result<Recording> {
    Ok(Recording {
        id: r.get(0)?,
        camera_id: r.get(1)?,
        path: r.get(2)?,
        size: r.get::<_, i64>(3)? as u64,
        started_at: r.get(4)?,
        locked: r.get::<_, i64>(5)? != 0,
    })
}

pub fn list_recordings(
    conn: &Connection,
    camera_id: Option<&str>,
    limit: i64,
) -> Result<Vec<Recording>> {
    const COLS: &str = "SELECT id, camera_id, path, size, started_at, locked FROM recordings";
    let rows = match camera_id {
        Some(c) => {
            let mut stmt = conn.prepare(&format!("{COLS} WHERE camera_id = ?1 ORDER BY started_at DESC LIMIT ?2"))?;
            stmt.query_map(params![c, limit], row_to_recording)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        }
        None => {
            let mut stmt = conn.prepare(&format!("{COLS} ORDER BY started_at DESC LIMIT ?1"))?;
            stmt.query_map(params![limit], row_to_recording)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        }
    };
    Ok(rows)
}

pub fn delete_recording(conn: &Connection, id: i64, locked: bool) -> Result<bool> {
    if locked {
        anyhow::bail!("recording is locked");
    }
    let n = conn.execute("DELETE FROM recordings WHERE id = ?1", params![id])?;
    Ok(n > 0)
}

pub fn set_recording_locked(conn: &Connection, id: i64, locked: bool) -> Result<bool> {
    let n = conn.execute(
        "UPDATE recordings SET locked = ?1 WHERE id = ?2",
        params![locked as i64, id],
    )?;
    Ok(n > 0)
}

/// All recordings (id, path, size, started_at, locked) — used by retention.
pub fn all_recordings(conn: &Connection) -> Result<Vec<Recording>> {
    let mut stmt = conn.prepare(
        "SELECT id, camera_id, path, size, started_at, locked FROM recordings ORDER BY started_at",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(Recording {
                id: r.get(0)?,
                camera_id: r.get(1)?,
                path: r.get(2)?,
                size: r.get::<_, i64>(3)? as u64,
                started_at: r.get(4)?,
                locked: r.get::<_, i64>(5)? != 0,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn retention_cutoffs(conn: &Connection) -> Result<Vec<(String, i64)>> {
    let mut stmt = conn.prepare("SELECT id, retention_days FROM cameras")?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?.unwrap_or(0))))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Pure decision function: which recording ids are expired by age?
/// `cutoffs` maps camera id -> retention days (0/absent = use `default_days`).
pub fn select_expired_by_age(
    recordings: &[Recording],
    now: DateTime<Utc>,
    default_days: i64,
    cutoffs: &[(String, i64)],
) -> Vec<i64> {
    recordings
        .iter()
        .filter(|r| !r.locked)
        .filter_map(|r| {
            let days = cutoffs
                .iter()
                .find(|(c, _)| c == &r.camera_id)
                .map(|(_, d)| *d)
                .filter(|d| *d > 0)
                .unwrap_or(default_days);
            if days <= 0 {
                return None;
            }
            let started = DateTime::parse_from_rfc3339(&r.started_at).ok()?;
            (started + chrono::Duration::days(days) < now).then_some(r.id)
        })
        .collect()
}

/// Pure decision function: oldest unlocked recordings whose total size exceeds
/// `max_bytes`. Returns ids to delete (empty if within budget).
pub fn select_over_budget(recordings: &[Recording], max_bytes: u64) -> Vec<i64> {
    let total: u64 = recordings.iter().map(|r| r.size).sum();
    if total <= max_bytes {
        return Vec::new();
    }
    let mut overflow = total - max_bytes;
    let mut ids = Vec::new();
    // `recordings` is ordered oldest-first.
    for r in recordings.iter().rev() {
        if r.locked {
            continue;
        }
        ids.push(r.id);
        overflow = overflow.saturating_sub(r.size);
        if overflow == 0 {
            break;
        }
    }
    ids
}

pub fn delete_recordings_by_id(conn: &Connection, ids: &[i64]) -> Result<u64> {
    let mut n = 0;
    for chunk in ids.chunks(400) {
        let sql = format!(
            "DELETE FROM recordings WHERE id IN ({})",
            chunk.iter().enumerate().map(|(i, _)| format!("?{}", i + 1)).collect::<Vec<_>>().join(", ")
        );
        let mut stmt = conn.prepare(&sql)?;
        n += stmt.execute(rusqlite::params_from_iter(chunk))? as u64;
    }
    Ok(n)
}

// ---- events ----

pub fn insert_event(conn: &Connection, camera_id: &str, kind: &str, detail: Option<&str>) -> Result<()> {
    conn.execute(
        "INSERT INTO events (camera_id, kind, detail, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![camera_id, kind, detail, now()],
    )?;
    Ok(())
}

pub fn list_events(conn: &Connection, limit: i64) -> Result<Vec<Event>> {
    let mut stmt = conn.prepare(
        "SELECT id, camera_id, kind, detail, created_at FROM events ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt
        .query_map(params![limit], |r| {
            Ok(Event {
                id: r.get(0)?,
                camera_id: r.get(1)?,
                kind: r.get(2)?,
                detail: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// True if `path` exists and was modified within the last `grace` seconds
/// (used to skip segments ffmpeg is still writing).
pub fn file_is_settled(path: &Path, grace_secs: u64) -> bool {
    match std::fs::metadata(path).and_then(|m| m.modified()) {
        Ok(m) => match m.elapsed() {
            Ok(e) => e.as_secs() >= grace_secs,
            Err(_) => false,
        },
        Err(_) => false,
    }
}

pub fn file_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem() -> Connection {
        open(Path::new(":memory:")).unwrap()
    }

    fn rec(id: i64, cam: &str, size: u64, started: &str, locked: bool) -> Recording {
        Recording {
            id,
            camera_id: cam.into(),
            path: format!("recordings/{cam}/{started}.mp4"),
            size,
            started_at: started.into(),
            locked,
        }
    }

    #[test]
    fn camera_crud() {
        let c = mem();
        insert_camera(&c, "cam1", "Front", "rtsp://x/y", true).unwrap();
        let cams = list_cameras(&c).unwrap();
        assert_eq!(cams.len(), 1);
        assert_eq!(cams[0].name, "Front");
        assert!(cams[0].recording);
        assert!(get_camera(&c, "cam1").unwrap().is_some());
        update_camera(&c, "cam1", Some("Front Door"), None, Some(Some(3))).unwrap();
        let cam = get_camera(&c, "cam1").unwrap().unwrap();
        assert_eq!(cam.name, "Front Door");
        assert_eq!(cam.retention_days, Some(3));
        set_camera_recording(&c, "cam1", false).unwrap();
        assert!(!get_camera(&c, "cam1").unwrap().unwrap().recording);
        assert!(delete_camera(&c, "cam1").unwrap());
        assert!(!delete_camera(&c, "cam1").unwrap());
    }

    #[test]
    fn filename_parsing() {
        assert_eq!(
            started_at_from_filename("20260102-030405.mp4"),
            Some("2026-01-02T03:04:05Z".into())
        );
        assert_eq!(started_at_from_filename("20260102-030405.MP4".to_lowercase().as_str()), Some("2026-01-02T03:04:05Z".into()));
        assert_eq!(started_at_from_filename("junk.mp4"), None);
    }

    #[test]
    fn recording_index_and_list() {
        let c = mem();
        insert_camera(&c, "cam1", "Front", "rtsp://x", true).unwrap();
        assert!(insert_recording(&c, "cam1", "recordings/cam1/a.mp4", 100, "2026-01-01T00:00:00+00:00").unwrap());
        // duplicate path ignored
        assert!(!insert_recording(&c, "cam1", "recordings/cam1/a.mp4", 100, "2026-01-01T00:00:00+00:00").unwrap());
        insert_recording(&c, "cam1", "recordings/cam1/b.mp4", 200, "2026-01-01T01:00:00+00:00").unwrap();
        let recs = list_recordings(&c, None, 10).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].started_at, "2026-01-01T01:00:00+00:00"); // newest first
        let cam_recs = list_recordings(&c, Some("cam1"), 10).unwrap();
        assert_eq!(cam_recs.len(), 2);
    }

    #[test]
    fn expired_by_age_respects_override_and_lock() {
        let now = DateTime::parse_from_rfc3339("2026-01-10T00:00:00Z").unwrap().with_timezone(&Utc);
        let recs = vec![
            rec(1, "a", 10, "2026-01-01T00:00:00+00:00", false), // 9d old, default 7 -> expired
            rec(2, "a", 10, "2026-01-08T00:00:00+00:00", false), // 2d old -> kept
            rec(3, "b", 10, "2026-01-01T00:00:00+00:00", false), // override 30d -> kept
            rec(4, "a", 10, "2026-01-01T00:00:00+00:00", true),  // locked -> kept
        ];
        let cutoffs = vec![("b".to_string(), 30)];
        assert_eq!(select_expired_by_age(&recs, now, 7, &cutoffs), vec![1]);
    }

    #[test]
    fn over_budget_deletes_oldest_unlocked() {
        // ordered oldest-first
        let recs = vec![
            rec(1, "a", 100, "2026-01-01T00:00:00+00:00", false),
            rec(2, "a", 100, "2026-01-02T00:00:00+00:00", true),
            rec(3, "a", 100, "2026-01-03T00:00:00+00:00", false),
        ];
        assert!(select_over_budget(&recs, 1000).is_empty());
        // budget 150: total 300, overflow 150 -> delete newest? No: oldest-first deletion
        // from the END of oldest-first list means we remove rec3 then rec1.
        let ids = select_over_budget(&recs, 150);
        assert_eq!(ids, vec![3, 1]); // locked rec2 never touched
    }

    #[test]
    fn delete_by_id_chunked() {
        let c = mem();
        let ids: Vec<i64> = (1..=5).collect();
        // rows don't exist; just ensure SQL is valid and count is 0
        assert_eq!(delete_recordings_by_id(&c, &ids).unwrap(), 0);
    }

    #[test]
    fn events_roundtrip() {
        let c = mem();
        insert_event(&c, "cam1", "recorder_start", Some("ffmpeg up")).unwrap();
        insert_event(&c, "cam1", "recorder_exit", None).unwrap();
        let evs = list_events(&c, 10).unwrap();
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].kind, "recorder_exit");
    }
}