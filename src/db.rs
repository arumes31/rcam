use std::path::Path;
use std::time::SystemTime;

use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Camera {
    pub id: String,
    pub name: String,
    pub rtsp_url: String,
    /// Master recording switch. Combined with `schedule` to pick the mode.
    pub recording: bool,
    /// Per-camera retention override in days (None = global default).
    pub retention_days: Option<i64>,
    /// 336 half-hour digits (Mon-first): 0 off, 1 continuous, 2 motion-triggered.
    /// None/empty = legacy mode (continuous whenever `recording` is on).
    pub schedule: Option<String>,
    pub motion_enabled: bool,
    /// 1..=100, higher = more sensitive.
    pub motion_sensitivity: i64,
    /// Optional second RTSP(S) stream used for dual recording, sub-stream live and time-lapse.
    pub substream_url: Option<String>,
    /// tcp | udp (RTSP transport; rtsps URLs use TLS automatically).
    pub transport: String,
    /// Compatibility preset: generic | onvif | axis | hikvision | dahua.
    pub vendor: String,
    pub group_id: Option<String>,
    /// Per-camera storage quota in GB (None/0 = none).
    pub quota_gb: Option<i64>,
    pub dual_recording: bool,
    pub sub_retention_days: Option<i64>,
    /// Clip length override in minutes (1..=240; None = config segment_seconds).
    pub clip_minutes: Option<i64>,
    /// Capture a time-lapse frame every N seconds (None/0 = off).
    pub time_lapse_seconds: Option<i64>,
    /// Local / mounted edge-recording directory to sync (camera SD card export).
    pub edge_source: Option<String>,
    pub osd_show_name: bool,
    pub osd_show_time: bool,
    pub osd_show_position: bool,
    pub osd_position: String,
    pub onvif_host: Option<String>,
    pub onvif_port: Option<i64>,
    pub onvif_username: Option<String>,
    #[serde(skip_serializing)]
    pub onvif_password: String,
    pub onvif_profile_token: Option<String>,
    pub onvif_events: bool,
    /// Token for camera-native event push (`/hooks/camera/{token}`).
    pub event_token: String,
    pub ptz_auto_track: bool,
    pub analytics_enabled: bool,
    /// Per-camera analytics overrides (detector URL, classes, frame interval).
    pub analytics_config: serde_json::Value,
    /// Optional fisheye dewarp: empty = off, else ffmpeg v360 preset (e.g. `fisheye`).
    pub fisheye_mode: String,
    pub created_at: String,
}

pub fn default_event_token() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

#[derive(Debug, Default)]
pub struct CameraPatch<'a> {
    pub name: Option<&'a str>,
    pub rtsp_url: Option<&'a str>,
    pub retention_days: Option<Option<i64>>,
    /// Some(None) clears the schedule, Some(Some(s)) sets it.
    pub schedule: Option<Option<&'a str>>,
    pub motion_enabled: Option<bool>,
    pub motion_sensitivity: Option<i64>,
    pub substream_url: Option<Option<&'a str>>,
    pub transport: Option<&'a str>,
    pub vendor: Option<&'a str>,
    pub group_id: Option<Option<&'a str>>,
    pub quota_gb: Option<Option<i64>>,
    pub dual_recording: Option<bool>,
    pub sub_retention_days: Option<Option<i64>>,
    pub clip_minutes: Option<Option<i64>>,
    pub time_lapse_seconds: Option<Option<i64>>,
    pub edge_source: Option<Option<&'a str>>,
    pub osd_show_name: Option<bool>,
    pub osd_show_time: Option<bool>,
    pub osd_show_position: Option<bool>,
    pub osd_position: Option<&'a str>,
    pub onvif_host: Option<Option<&'a str>>,
    pub onvif_port: Option<Option<i64>>,
    pub onvif_username: Option<Option<&'a str>>,
    pub onvif_password: Option<&'a str>,
    pub onvif_profile_token: Option<Option<&'a str>>,
    pub onvif_events: Option<bool>,
    pub ptz_auto_track: Option<bool>,
    pub analytics_enabled: Option<bool>,
    pub analytics_config: Option<serde_json::Value>,
    pub fisheye_mode: Option<&'a str>,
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
    /// main | sub
    #[serde(default = "default_stream")]
    pub stream: String,
    /// SHA-256 hex of the file once indexed (evidence integrity).
    #[serde(default)]
    pub checksum: Option<String>,
    #[serde(default)]
    pub archived: bool,
}

fn default_stream() -> String {
    "main".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: i64,
    pub camera_id: String,
    pub kind: String,
    pub detail: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: i64,
    pub username: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    /// admin | site_admin | manager | spectator
    pub role: String,
    pub enabled: bool,
    pub created_at: String,
    /// 336-digit 0/1 activation schedule, empty = always active.
    #[serde(default)]
    pub activation_schedule: String,
    /// Auto sign-out after N minutes without API activity (0 = token TTL only).
    #[serde(default)]
    pub inactivity_minutes: i64,
    /// Optional LDAP distinguished name for directory-linked accounts.
    #[serde(default)]
    pub ldap_dn: String,
    #[serde(default, skip_serializing)]
    pub totp_secret: String,
    #[serde(default)]
    pub totp_enabled: bool,
    #[serde(default, skip_serializing)]
    pub recovery_codes_json: String,
    #[serde(default, skip_serializing)]
    pub last_totp_step: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Permission {
    pub camera_id: String,
    pub privilege: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bookmark {
    pub id: i64,
    pub recording_id: i64,
    pub camera_id: String,
    pub at_seconds: f64,
    pub label: String,
    pub created_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleTrigger {
    /// Camera event kind (motion, camera_lost, camera_resumed, camera_enabled,
    /// camera_disabled) or "webhook".
    pub kind: String,
    #[serde(default)]
    pub camera_id: Option<String>,
    /// Minimum seconds between firings of this trigger.
    #[serde(default)]
    pub min_interval: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleAction {
    #[serde(rename = "type")]
    pub action_type: String,
    #[serde(default)]
    pub camera_id: Option<String>,
    #[serde(default)]
    pub duration_seconds: Option<i64>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub preset_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionRule {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    /// 0 = triggered, 1 = scheduled.
    pub rule_type: i64,
    pub triggers: Vec<RuleTrigger>,
    pub actions: Vec<RuleAction>,
    /// 336 digits (0/1). For triggered rules: active window (None = always).
    /// For scheduled rules: required firing schedule.
    pub schedule: Option<String>,
    pub webhook_token: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub smtp_host: String,
    #[serde(default = "default_smtp_port")]
    pub smtp_port: u16,
    /// none | starttls | tls
    #[serde(default = "default_security")]
    pub security: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub from_address: String,
    #[serde(default)]
    pub from_name: String,
    #[serde(default)]
    pub subject_prefix: String,
    #[serde(default)]
    pub recipients: Vec<String>,
    #[serde(default)]
    pub attach_snapshot: bool,
}

impl Default for EmailSettings {
    fn default() -> Self {
        EmailSettings {
            enabled: false,
            smtp_host: String::new(),
            smtp_port: 587,
            security: "starttls".into(),
            username: String::new(),
            password: String::new(),
            from_address: String::new(),
            from_name: String::new(),
            subject_prefix: String::new(),
            recipients: Vec::new(),
            attach_snapshot: true,
        }
    }
}

fn default_smtp_port() -> u16 {
    587
}
fn default_security() -> String {
    "starttls".into()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PushSettings {
    #[serde(default)]
    pub enabled: bool,
    /// ntfy topic URL, e.g. https://ntfy.sh/my-rcam-topic
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub token: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SmsSettings {
    #[serde(default)]
    pub enabled: bool,
    /// Generic HTTP SMS gateway endpoint (receives JSON `{to, message, from, api_key}`).
    #[serde(default)]
    pub gateway_url: String,
    /// Optional bearer token sent to the gateway; also included as `api_key` field.
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub sender: String,
    #[serde(default)]
    pub recipients: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Webhook {
    pub id: i64,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    #[serde(default = "default_webhook_preset")]
    pub preset: String,
}

fn default_webhook_preset() -> String {
    "generic".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationRule {
    pub event_kind: String,
    pub enabled: bool,
    /// Channel names: email, webhook, push.
    pub channels: Vec<String>,
    /// 0 = send immediately; >0 = combine events per camera/kind over this window.
    pub min_interval: i64,
    /// Mute schedule (336 digits 0/1, empty = always notify).
    pub schedule: String,
    pub subject: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemLog {
    pub id: i64,
    pub at: String,
    pub username: String,
    pub action: String,
    pub detail: Option<String>,
}

pub fn open(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let conn =
        Connection::open(path).with_context(|| format!("opening database {}", path.display()))?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "busy_timeout", 5_000)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cameras (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            rtsp_url TEXT NOT NULL,
            recording INTEGER NOT NULL DEFAULT 1,
            retention_days INTEGER,
            schedule TEXT,
            motion_enabled INTEGER NOT NULL DEFAULT 0,
            motion_sensitivity INTEGER NOT NULL DEFAULT 50,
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
        );
        CREATE INDEX IF NOT EXISTS idx_events_camera ON events(camera_id, id);
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS camera_permissions (
            user_id INTEGER NOT NULL,
            camera_id TEXT NOT NULL,
            privilege INTEGER NOT NULL,
            PRIMARY KEY (user_id, camera_id)
        );
        CREATE TABLE IF NOT EXISTS bookmarks (
            id INTEGER PRIMARY KEY,
            recording_id INTEGER NOT NULL,
            camera_id TEXT NOT NULL,
            at_seconds REAL NOT NULL,
            label TEXT NOT NULL,
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_bookmarks_rec ON bookmarks(recording_id);
        CREATE TABLE IF NOT EXISTS action_rules (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            rule_type INTEGER NOT NULL DEFAULT 0,
            triggers_json TEXT NOT NULL,
            actions_json TEXT NOT NULL,
            schedule TEXT,
            webhook_token TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS notification_webhooks (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            url TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS notification_rules (
            event_kind TEXT PRIMARY KEY,
            enabled INTEGER NOT NULL DEFAULT 1,
            channels TEXT NOT NULL DEFAULT 'email,webhook,push,sms',
            min_interval INTEGER NOT NULL DEFAULT 0,
            schedule TEXT NOT NULL DEFAULT '',
            subject TEXT NOT NULL DEFAULT '',
            message TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS system_logs (
            id INTEGER PRIMARY KEY,
            at TEXT NOT NULL,
            username TEXT NOT NULL,
            action TEXT NOT NULL,
            detail TEXT
        );
        CREATE TABLE IF NOT EXISTS camera_groups (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS privacy_masks (
            id INTEGER PRIMARY KEY,
            camera_id TEXT NOT NULL,
            name TEXT NOT NULL DEFAULT '',
            x REAL NOT NULL,
            y REAL NOT NULL,
            w REAL NOT NULL,
            h REAL NOT NULL,
            dynamic INTEGER NOT NULL DEFAULT 0,
            blur INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS layouts (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            kind TEXT NOT NULL DEFAULT 'custom',
            cols INTEGER NOT NULL DEFAULT 2,
            rows INTEGER NOT NULL DEFAULT 2,
            camera_ids TEXT NOT NULL DEFAULT '[]',
            group_id TEXT,
            alert_kinds TEXT NOT NULL DEFAULT '[]',
            rotation_seconds INTEGER NOT NULL DEFAULT 0,
            owner_id INTEGER,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS io_channels (
            id INTEGER PRIMARY KEY,
            camera_id TEXT,
            name TEXT NOT NULL,
            kind TEXT NOT NULL DEFAULT 'output',
            state INTEGER NOT NULL DEFAULT 0,
            url TEXT NOT NULL DEFAULT '',
            token TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS map_sites (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS map_floors (
            id INTEGER PRIMARY KEY,
            site_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            level INTEGER NOT NULL DEFAULT 0,
            image_url TEXT NOT NULL DEFAULT '',
            tile_url TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS map_markers (
            id INTEGER PRIMARY KEY,
            floor_id INTEGER NOT NULL,
            camera_id TEXT,
            label TEXT NOT NULL DEFAULT '',
            x REAL NOT NULL,
            y REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS ptz_presets (
            id INTEGER PRIMARY KEY,
            camera_id TEXT NOT NULL,
            name TEXT NOT NULL,
            token TEXT NOT NULL DEFAULT '',
            pan REAL NOT NULL DEFAULT 0,
            tilt REAL NOT NULL DEFAULT 0,
            zoom REAL NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS ptz_patrols (
            id INTEGER PRIMARY KEY,
            camera_id TEXT NOT NULL,
            name TEXT NOT NULL,
            preset_ids TEXT NOT NULL DEFAULT '[]',
            interval_seconds INTEGER NOT NULL DEFAULT 10,
            enabled INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS share_links (
            id INTEGER PRIMARY KEY,
            token TEXT NOT NULL UNIQUE,
            recording_id INTEGER,
            camera_id TEXT,
            password_hash TEXT,
            expires_at TEXT,
            max_views INTEGER NOT NULL DEFAULT 0,
            views INTEGER NOT NULL DEFAULT 0,
            revoked INTEGER NOT NULL DEFAULT 0,
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS recording_protection (
            recording_id INTEGER PRIMARY KEY,
            password_hash TEXT NOT NULL,
            updated_by TEXT,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS backup_targets (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            config_json TEXT NOT NULL DEFAULT '{}',
            schedule TEXT NOT NULL DEFAULT '',
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            last_run_at TEXT,
            last_status TEXT
        );
        CREATE TABLE IF NOT EXISTS archive_rules (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            camera_id TEXT,
            from_time TEXT,
            to_time TEXT,
            kinds TEXT NOT NULL DEFAULT '',
            target_id INTEGER NOT NULL,
            delete_local INTEGER NOT NULL DEFAULT 0,
            schedule TEXT NOT NULL DEFAULT '',
            enabled INTEGER NOT NULL DEFAULT 1,
            last_run_at TEXT
        );
        CREATE TABLE IF NOT EXISTS analytics_zones (
            id INTEGER PRIMARY KEY,
            camera_id TEXT NOT NULL,
            name TEXT NOT NULL DEFAULT '',
            kind TEXT NOT NULL,
            x REAL NOT NULL DEFAULT 0,
            y REAL NOT NULL DEFAULT 0,
            w REAL NOT NULL DEFAULT 1,
            h REAL NOT NULL DEFAULT 1,
            params_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS face_profiles (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            note TEXT NOT NULL DEFAULT '',
            tags TEXT NOT NULL DEFAULT '',
            embedding TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS modes (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL DEFAULT '',
            active INTEGER NOT NULL DEFAULT 0,
            schedule TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS geofences (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            lat REAL NOT NULL,
            lon REAL NOT NULL,
            radius_m REAL NOT NULL,
            mode_inside TEXT,
            mode_outside TEXT,
            enabled INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS sites (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            api_url TEXT NOT NULL DEFAULT '',
            token TEXT NOT NULL DEFAULT '',
            priority INTEGER NOT NULL DEFAULT 0,
            enabled INTEGER NOT NULL DEFAULT 1,
            status TEXT NOT NULL DEFAULT 'unknown',
            version TEXT NOT NULL DEFAULT '',
            last_seen TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS dual_auth_requests (
            id INTEGER PRIMARY KEY,
            token TEXT NOT NULL UNIQUE,
            requester_id INTEGER NOT NULL,
            requester_name TEXT NOT NULL,
            action TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            approver_id INTEGER,
            approver_name TEXT,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS livecam_tokens (
            id INTEGER PRIMARY KEY,
            token TEXT NOT NULL UNIQUE,
            camera_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_frame_at TEXT
        );
        CREATE TABLE IF NOT EXISTS analytics_counts (
            id INTEGER PRIMARY KEY,
            camera_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            count INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_counts_camera ON analytics_counts(camera_id, created_at);
        CREATE TABLE IF NOT EXISTS backup_items (
            target_id INTEGER NOT NULL,
            recording_id INTEGER NOT NULL,
            uploaded_at TEXT NOT NULL,
            PRIMARY KEY (target_id, recording_id)
        );",
    )?;
    // Migrate Phase 1 databases created before Phase 2 columns existed.
    ensure_column(&conn, "cameras", "schedule", "TEXT")?;
    ensure_column(
        &conn,
        "cameras",
        "motion_enabled",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    ensure_column(
        &conn,
        "cameras",
        "motion_sensitivity",
        "INTEGER NOT NULL DEFAULT 50",
    )?;
    for (col, ddl) in [
        ("substream_url", "TEXT"),
        ("transport", "TEXT NOT NULL DEFAULT 'tcp'"),
        ("vendor", "TEXT NOT NULL DEFAULT 'generic'"),
        ("group_id", "TEXT"),
        ("quota_gb", "INTEGER"),
        ("dual_recording", "INTEGER NOT NULL DEFAULT 0"),
        ("sub_retention_days", "INTEGER"),
        ("clip_minutes", "INTEGER"),
        ("time_lapse_seconds", "INTEGER"),
        ("edge_source", "TEXT"),
        ("osd_show_name", "INTEGER NOT NULL DEFAULT 0"),
        ("osd_show_time", "INTEGER NOT NULL DEFAULT 0"),
        ("osd_show_position", "INTEGER NOT NULL DEFAULT 0"),
        ("osd_position", "TEXT NOT NULL DEFAULT 'top-left'"),
        ("onvif_host", "TEXT"),
        ("onvif_port", "INTEGER"),
        ("onvif_username", "TEXT"),
        ("onvif_password", "TEXT NOT NULL DEFAULT ''"),
        ("onvif_profile_token", "TEXT"),
        ("onvif_events", "INTEGER NOT NULL DEFAULT 0"),
        ("event_token", "TEXT NOT NULL DEFAULT ''"),
        ("ptz_auto_track", "INTEGER NOT NULL DEFAULT 0"),
        ("analytics_enabled", "INTEGER NOT NULL DEFAULT 0"),
        ("analytics_config", "TEXT NOT NULL DEFAULT '{}'"),
        ("fisheye_mode", "TEXT NOT NULL DEFAULT ''"),
    ] {
        ensure_column(&conn, "cameras", col, ddl)?;
    }
    for (col, ddl) in [
        ("stream", "TEXT NOT NULL DEFAULT 'main'"),
        ("checksum", "TEXT"),
        ("archived", "INTEGER NOT NULL DEFAULT 0"),
    ] {
        ensure_column(&conn, "recordings", col, ddl)?;
    }
    for (col, ddl) in [
        ("activation_schedule", "TEXT NOT NULL DEFAULT ''"),
        ("inactivity_minutes", "INTEGER NOT NULL DEFAULT 0"),
        ("ldap_dn", "TEXT NOT NULL DEFAULT ''"),
        ("totp_secret", "TEXT NOT NULL DEFAULT ''"),
        ("totp_enabled", "INTEGER NOT NULL DEFAULT 0"),
        ("recovery_codes_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("last_totp_step", "INTEGER NOT NULL DEFAULT 0"),
    ] {
        ensure_column(&conn, "users", col, ddl)?;
    }
    ensure_column(
        &conn,
        "notification_webhooks",
        "preset",
        "TEXT NOT NULL DEFAULT 'generic'",
    )?;
    crate::cases::init_schema(&conn)?;
    crate::forensics::init_schema(&conn)?;
    crate::live_ops::init_schema(&conn)?;
    crate::storage_ops::init_schema(&conn)?;
    crate::watchlists::init_schema(&conn)?;
    crate::telemetry::init_schema(&conn)?;
    crate::security_ops::init_schema(&conn)?;
    // Backfill event tokens for cameras created before token support.
    let missing: Vec<String> = {
        let mut stmt = conn.prepare("SELECT id FROM cameras WHERE event_token = ''")?;
        stmt.query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for id in missing {
        conn.execute(
            "UPDATE cameras SET event_token = ?1 WHERE id = ?2",
            params![default_event_token(), id],
        )?;
    }
    seed_notification_rules(&conn)?;
    Ok(conn)
}

fn ensure_column(conn: &Connection, table: &str, column: &str, ddl: &str) -> Result<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let exists = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .iter()
        .any(|c| c == column);
    if !exists {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {ddl}"))?;
    }
    Ok(())
}

fn seed_notification_rules(conn: &Connection) -> Result<()> {
    for kind in [
        "motion",
        "camera_lost",
        "camera_resumed",
        "camera_enabled",
        "camera_disabled",
        "action_rule",
        "tamper",
        "pir",
        "io_input",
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
        "edge",
    ] {
        conn.execute(
            "INSERT OR IGNORE INTO notification_rules (event_kind) VALUES (?1)",
            params![kind],
        )?;
    }
    Ok(())
}

pub fn now() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

// ---- cameras ----

const CAM_COLS: &str = "id, name, rtsp_url, recording, retention_days, schedule, motion_enabled, motion_sensitivity, created_at, \
    substream_url, transport, vendor, group_id, quota_gb, dual_recording, sub_retention_days, clip_minutes, \
    time_lapse_seconds, edge_source, osd_show_name, osd_show_time, osd_show_position, osd_position, \
    onvif_host, onvif_port, onvif_username, onvif_password, onvif_profile_token, onvif_events, \
    event_token, ptz_auto_track, analytics_enabled, analytics_config, fisheye_mode";

fn row_to_camera(r: &rusqlite::Row) -> rusqlite::Result<Camera> {
    let analytics_raw: String = r.get(32)?;
    Ok(Camera {
        id: r.get(0)?,
        name: r.get(1)?,
        rtsp_url: r.get(2)?,
        recording: r.get::<_, i64>(3)? != 0,
        retention_days: r.get(4)?,
        schedule: r.get(5)?,
        motion_enabled: r.get::<_, i64>(6)? != 0,
        motion_sensitivity: r.get(7)?,
        created_at: r.get(8)?,
        substream_url: r.get(9)?,
        transport: r.get(10)?,
        vendor: r.get(11)?,
        group_id: r.get(12)?,
        quota_gb: r.get(13)?,
        dual_recording: r.get::<_, i64>(14)? != 0,
        sub_retention_days: r.get(15)?,
        clip_minutes: r.get(16)?,
        time_lapse_seconds: r.get(17)?,
        edge_source: r.get(18)?,
        osd_show_name: r.get::<_, i64>(19)? != 0,
        osd_show_time: r.get::<_, i64>(20)? != 0,
        osd_show_position: r.get::<_, i64>(21)? != 0,
        osd_position: r.get(22)?,
        onvif_host: r.get(23)?,
        onvif_port: r.get(24)?,
        onvif_username: r.get(25)?,
        onvif_password: r.get(26)?,
        onvif_profile_token: r.get(27)?,
        onvif_events: r.get::<_, i64>(28)? != 0,
        event_token: r.get(29)?,
        ptz_auto_track: r.get::<_, i64>(30)? != 0,
        analytics_enabled: r.get::<_, i64>(31)? != 0,
        analytics_config: serde_json::from_str(&analytics_raw)
            .unwrap_or_else(|_| serde_json::json!({})),
        fisheye_mode: r.get(33)?,
    })
}

pub fn list_cameras(conn: &Connection) -> Result<Vec<Camera>> {
    let mut stmt = conn.prepare(&format!("SELECT {CAM_COLS} FROM cameras ORDER BY name"))?;
    let rows = stmt
        .query_map([], row_to_camera)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn get_camera(conn: &Connection, id: &str) -> Result<Option<Camera>> {
    conn.query_row(
        &format!("SELECT {CAM_COLS} FROM cameras WHERE id = ?1"),
        params![id],
        row_to_camera,
    )
    .optional()
    .context("querying camera")
}

pub fn get_camera_by_event_token(conn: &Connection, token: &str) -> Result<Option<Camera>> {
    conn.query_row(
        &format!("SELECT {CAM_COLS} FROM cameras WHERE event_token = ?1"),
        params![token],
        row_to_camera,
    )
    .optional()
    .context("querying camera by event token")
}

pub fn insert_camera(
    conn: &Connection,
    id: &str,
    name: &str,
    rtsp_url: &str,
    recording: bool,
) -> Result<()> {
    conn.execute(
        "INSERT INTO cameras (id, name, rtsp_url, recording, event_token, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            id,
            name,
            rtsp_url,
            recording as i64,
            default_event_token(),
            now()
        ],
    )?;
    Ok(())
}

pub fn delete_camera(conn: &Connection, id: &str) -> Result<bool> {
    let n = conn.execute("DELETE FROM cameras WHERE id = ?1", params![id])?;
    conn.execute(
        "DELETE FROM camera_permissions WHERE camera_id = ?1",
        params![id],
    )?;
    conn.execute("DELETE FROM bookmarks WHERE camera_id = ?1", params![id])?;
    conn.execute(
        "DELETE FROM occupancy_areas WHERE camera_id = ?1",
        params![id],
    )?;
    conn.execute(
        "DELETE FROM camera_storage_policies WHERE camera_id = ?1",
        params![id],
    )?;
    Ok(n > 0)
}

pub fn set_camera_recording(conn: &Connection, id: &str, recording: bool) -> Result<bool> {
    let n = conn.execute(
        "UPDATE cameras SET recording = ?1 WHERE id = ?2",
        params![recording as i64, id],
    )?;
    Ok(n > 0)
}

pub fn update_camera(conn: &Connection, id: &str, patch: &CameraPatch) -> Result<bool> {
    let exists = get_camera(conn, id)?.is_some();
    if !exists {
        return Ok(false);
    }
    if let Some(v) = patch.name {
        conn.execute("UPDATE cameras SET name = ?1 WHERE id = ?2", params![v, id])?;
    }
    if let Some(v) = patch.rtsp_url {
        conn.execute(
            "UPDATE cameras SET rtsp_url = ?1 WHERE id = ?2",
            params![v, id],
        )?;
    }
    if let Some(v) = patch.retention_days {
        conn.execute(
            "UPDATE cameras SET retention_days = ?1 WHERE id = ?2",
            params![v, id],
        )?;
    }
    if let Some(v) = patch.schedule {
        conn.execute(
            "UPDATE cameras SET schedule = ?1 WHERE id = ?2",
            params![v, id],
        )?;
    }
    if let Some(v) = patch.motion_enabled {
        conn.execute(
            "UPDATE cameras SET motion_enabled = ?1 WHERE id = ?2",
            params![v as i64, id],
        )?;
    }
    if let Some(v) = patch.motion_sensitivity {
        conn.execute(
            "UPDATE cameras SET motion_sensitivity = ?1 WHERE id = ?2",
            params![v, id],
        )?;
    }
    macro_rules! text_opt {
        ($field:expr, $col:expr) => {
            if let Some(v) = $field {
                conn.execute(
                    &format!("UPDATE cameras SET {} = ?1 WHERE id = ?2", $col),
                    params![v, id],
                )?;
            }
        };
    }
    text_opt!(patch.substream_url, "substream_url");
    text_opt!(patch.transport, "transport");
    text_opt!(patch.vendor, "vendor");
    text_opt!(patch.group_id, "group_id");
    text_opt!(patch.quota_gb, "quota_gb");
    text_opt!(patch.sub_retention_days, "sub_retention_days");
    text_opt!(patch.clip_minutes, "clip_minutes");
    text_opt!(patch.time_lapse_seconds, "time_lapse_seconds");
    text_opt!(patch.edge_source, "edge_source");
    text_opt!(patch.osd_position, "osd_position");
    text_opt!(patch.onvif_host, "onvif_host");
    text_opt!(patch.onvif_port, "onvif_port");
    text_opt!(patch.onvif_username, "onvif_username");
    text_opt!(patch.onvif_profile_token, "onvif_profile_token");
    if let Some(v) = patch.onvif_password {
        conn.execute(
            "UPDATE cameras SET onvif_password = ?1 WHERE id = ?2",
            params![v, id],
        )?;
    }
    if let Some(v) = patch.dual_recording {
        conn.execute(
            "UPDATE cameras SET dual_recording = ?1 WHERE id = ?2",
            params![v as i64, id],
        )?;
    }
    macro_rules! bool_opt {
        ($field:expr, $col:expr) => {
            if let Some(v) = $field {
                conn.execute(
                    &format!("UPDATE cameras SET {} = ?1 WHERE id = ?2", $col),
                    params![v as i64, id],
                )?;
            }
        };
    }
    bool_opt!(patch.osd_show_name, "osd_show_name");
    bool_opt!(patch.osd_show_time, "osd_show_time");
    bool_opt!(patch.osd_show_position, "osd_show_position");
    bool_opt!(patch.onvif_events, "onvif_events");
    bool_opt!(patch.ptz_auto_track, "ptz_auto_track");
    bool_opt!(patch.analytics_enabled, "analytics_enabled");
    if let Some(v) = &patch.analytics_config {
        conn.execute(
            "UPDATE cameras SET analytics_config = ?1 WHERE id = ?2",
            params![v.to_string(), id],
        )?;
    }
    text_opt!(patch.fisheye_mode, "fisheye_mode");
    Ok(true)
}

// ---- recordings ----

/// Parse a segment filename (`YYYYMMDD-HHMMSS.mp4`) into a UTC timestamp.
pub fn started_at_from_filename(file_name: &str) -> Option<String> {
    let stem = file_name
        .rsplit(['/', '\\'])
        .next()?
        .trim_end_matches(".mp4");
    let dt = NaiveDateTime::parse_from_str(stem, "%Y%m%d-%H%M%S").ok()?;
    Some(
        DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    )
}

#[cfg(test)]
pub fn insert_recording(
    conn: &Connection,
    camera_id: &str,
    path: &str,
    size: u64,
    started_at: &str,
) -> Result<bool> {
    insert_recording_stream(conn, camera_id, path, size, started_at, "main")
}

#[cfg(test)]
pub fn insert_recording_stream(
    conn: &Connection,
    camera_id: &str,
    path: &str,
    size: u64,
    started_at: &str,
    stream: &str,
) -> Result<bool> {
    insert_recording_full(conn, camera_id, path, size, started_at, stream, None)
}

pub fn insert_recording_full(
    conn: &Connection,
    camera_id: &str,
    path: &str,
    size: u64,
    started_at: &str,
    stream: &str,
    checksum: Option<&str>,
) -> Result<bool> {
    let n = conn.execute(
        "INSERT OR IGNORE INTO recordings (camera_id, path, size, started_at, stream, checksum) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![camera_id, path, size as i64, started_at, stream, checksum],
    )?;
    Ok(n > 0)
}

pub fn recording_path_exists(conn: &Connection, path: &str) -> Result<bool> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM recordings WHERE path = ?1",
        params![path],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

const REC_COLS: &str = "id, camera_id, path, size, started_at, locked, stream, checksum, archived";

fn row_to_recording(r: &rusqlite::Row) -> rusqlite::Result<Recording> {
    Ok(Recording {
        id: r.get(0)?,
        camera_id: r.get(1)?,
        path: r.get(2)?,
        size: r.get::<_, i64>(3)? as u64,
        started_at: r.get(4)?,
        locked: r.get::<_, i64>(5)? != 0,
        stream: r.get(6)?,
        checksum: r.get(7)?,
        archived: r.get::<_, i64>(8)? != 0,
    })
}

pub fn get_recording(conn: &Connection, id: i64) -> Result<Option<Recording>> {
    conn.query_row(
        &format!("SELECT {REC_COLS} FROM recordings WHERE id = ?1"),
        params![id],
        row_to_recording,
    )
    .optional()
    .context("querying recording")
}

pub fn list_recordings(
    conn: &Connection,
    camera_id: Option<&str>,
    limit: i64,
) -> Result<Vec<Recording>> {
    let rows = match camera_id {
        Some(c) => {
            let mut stmt = conn.prepare(&format!(
                "SELECT {REC_COLS} FROM recordings WHERE camera_id = ?1 ORDER BY started_at DESC LIMIT ?2"
            ))?;
            stmt.query_map(params![c, limit], row_to_recording)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        }
        None => {
            let mut stmt = conn.prepare(&format!(
                "SELECT {REC_COLS} FROM recordings ORDER BY started_at DESC LIMIT ?1"
            ))?;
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
    conn.execute("DELETE FROM bookmarks WHERE recording_id = ?1", params![id])?;
    let n = conn.execute("DELETE FROM recordings WHERE id = ?1", params![id])?;
    Ok(n > 0)
}

pub fn update_recording_checksum(conn: &Connection, id: i64, checksum: &str) -> Result<()> {
    conn.execute(
        "UPDATE recordings SET checksum = ?1 WHERE id = ?2",
        params![checksum, id],
    )?;
    Ok(())
}

pub fn set_recording_archived(conn: &Connection, id: i64, archived: bool) -> Result<bool> {
    let n = conn.execute(
        "UPDATE recordings SET archived = ?1 WHERE id = ?2",
        params![archived as i64, id],
    )?;
    Ok(n > 0)
}

pub fn backup_item_exists(conn: &Connection, target_id: i64, recording_id: i64) -> Result<bool> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM backup_items WHERE target_id = ?1 AND recording_id = ?2",
        params![target_id, recording_id],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

pub fn mark_backup_item(conn: &Connection, target_id: i64, recording_id: i64) -> Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO backup_items (target_id, recording_id, uploaded_at) VALUES (?1, ?2, ?3)",
        params![target_id, recording_id, now()],
    )?;
    Ok(())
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
    let mut stmt = conn.prepare(&format!(
        "SELECT {REC_COLS} FROM recordings ORDER BY started_at"
    ))?;
    let rows = stmt
        .query_map([], row_to_recording)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn retention_cutoffs(conn: &Connection) -> Result<Vec<(String, i64)>> {
    let mut stmt = conn.prepare("SELECT id, retention_days FROM cameras")?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<i64>>(1)?.unwrap_or(0),
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Per-camera quotas (quota_gb > 0) and sub-stream retention cutoffs.
pub fn quota_cutoffs(conn: &Connection) -> Result<Vec<(String, i64)>> {
    let mut stmt = conn.prepare("SELECT id, quota_gb FROM cameras WHERE quota_gb > 0")?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn sub_retention_cutoffs(conn: &Connection) -> Result<Vec<(String, i64)>> {
    let mut stmt =
        conn.prepare("SELECT id, sub_retention_days FROM cameras WHERE sub_retention_days > 0")?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Pure decision function: which recording ids are expired by age?
/// `cutoffs` maps camera id -> retention days (0/absent = use `default_days`).
#[cfg(test)]
pub fn select_expired_by_age(
    recordings: &[Recording],
    now: DateTime<Utc>,
    default_days: i64,
    cutoffs: &[(String, i64)],
) -> Vec<i64> {
    select_expired_by_age_streams(recordings, now, default_days, cutoffs, &[])
}

/// Like `select_expired_by_age`, but the `sub` stream uses `sub_cutoffs`
/// (per-camera second-stream retention) when configured.
pub fn select_expired_by_age_streams(
    recordings: &[Recording],
    now: DateTime<Utc>,
    default_days: i64,
    cutoffs: &[(String, i64)],
    sub_cutoffs: &[(String, i64)],
) -> Vec<i64> {
    recordings
        .iter()
        .filter(|r| !r.locked)
        .filter_map(|r| {
            let sub_days = if r.stream == "sub" {
                sub_cutoffs
                    .iter()
                    .find(|(c, _)| c == &r.camera_id)
                    .map(|(_, d)| *d)
                    .filter(|d| *d > 0)
            } else {
                None
            };
            let days = sub_days.unwrap_or_else(|| {
                cutoffs
                    .iter()
                    .find(|(c, _)| c == &r.camera_id)
                    .map(|(_, d)| *d)
                    .filter(|d| *d > 0)
                    .unwrap_or(default_days)
            });
            if days <= 0 {
                return None;
            }
            let started = DateTime::parse_from_rfc3339(&r.started_at).ok()?;
            (started + chrono::Duration::days(days) < now).then_some(r.id)
        })
        .collect()
}

/// Pure decision: per-camera quota (`quota_gb`) overflow, deleting oldest
/// unlocked recordings of each over-quota camera. Locked recordings count
/// toward usage but are never returned.
pub fn select_over_camera_quota(recordings: &[Recording], quotas: &[(String, i64)]) -> Vec<i64> {
    let mut ids = Vec::new();
    for (cam, gb) in quotas {
        if *gb <= 0 {
            continue;
        }
        let max_bytes = (*gb as u64).saturating_mul(1024 * 1024 * 1024);
        let cam_recs: Vec<&Recording> = recordings.iter().filter(|r| &r.camera_id == cam).collect();
        let total: u64 = cam_recs.iter().map(|r| r.size).sum();
        if total <= max_bytes {
            continue;
        }
        let mut overflow = total - max_bytes;
        // recordings arrive oldest-first by started_at; delete oldest first.
        for r in cam_recs {
            if r.locked {
                continue;
            }
            if overflow == 0 {
                break;
            }
            ids.push(r.id);
            overflow = overflow.saturating_sub(r.size);
        }
    }
    ids
}

pub fn delete_recordings_by_id(conn: &Connection, ids: &[i64]) -> Result<u64> {
    let mut n = 0;
    for chunk in ids.chunks(400) {
        let placeholders = chunk
            .iter()
            .enumerate()
            .map(|(i, _)| format!("?{}", i + 1))
            .collect::<Vec<_>>()
            .join(", ");
        conn.execute(
            &format!("DELETE FROM bookmarks WHERE recording_id IN ({placeholders})"),
            params_from_iter(chunk),
        )?;
        n += conn.execute(
            &format!("DELETE FROM recordings WHERE id IN ({placeholders})"),
            params_from_iter(chunk),
        )? as u64;
    }
    Ok(n)
}

// ---- events ----

pub fn insert_event(
    conn: &Connection,
    camera_id: &str,
    kind: &str,
    detail: Option<&str>,
) -> Result<i64> {
    conn.execute(
        "INSERT INTO events (camera_id, kind, detail, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![camera_id, kind, detail, now()],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn list_events(conn: &Connection, camera_id: Option<&str>, limit: i64) -> Result<Vec<Event>> {
    let map = |r: &rusqlite::Row| {
        Ok(Event {
            id: r.get(0)?,
            camera_id: r.get(1)?,
            kind: r.get(2)?,
            detail: r.get(3)?,
            created_at: r.get(4)?,
        })
    };
    let rows = match camera_id {
        Some(cam) => {
            let mut stmt = conn.prepare(
                "SELECT id, camera_id, kind, detail, created_at FROM events
                 WHERE camera_id = ?1 ORDER BY id DESC LIMIT ?2",
            )?;
            stmt.query_map(params![cam, limit], map)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        }
        None => {
            let mut stmt = conn.prepare(
                "SELECT id, camera_id, kind, detail, created_at FROM events ORDER BY id DESC LIMIT ?1",
            )?;
            stmt.query_map(params![limit], map)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        }
    };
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

// ---- users & permissions ----

const USER_COLS: &str = "id, username, password_hash, role, enabled, created_at, activation_schedule, inactivity_minutes, ldap_dn, totp_secret, totp_enabled, recovery_codes_json, last_totp_step";

fn row_to_user(r: &rusqlite::Row) -> rusqlite::Result<User> {
    Ok(User {
        id: r.get(0)?,
        username: r.get(1)?,
        password_hash: r.get(2)?,
        role: r.get(3)?,
        enabled: r.get::<_, i64>(4)? != 0,
        created_at: r.get(5)?,
        activation_schedule: r.get(6)?,
        inactivity_minutes: r.get(7)?,
        ldap_dn: r.get(8)?,
        totp_secret: r.get(9)?,
        totp_enabled: r.get::<_, i64>(10)? != 0,
        recovery_codes_json: r.get(11)?,
        last_totp_step: r.get(12)?,
    })
}

pub fn set_user_totp(
    conn: &Connection,
    id: i64,
    secret: &str,
    enabled: bool,
    recovery_codes_json: &str,
) -> Result<()> {
    conn.execute(
        "UPDATE users SET totp_secret = ?1, totp_enabled = ?2, recovery_codes_json = ?3 WHERE id = ?4",
        params![secret, enabled as i64, recovery_codes_json, id],
    )?;
    Ok(())
}

pub fn set_user_last_totp_step(conn: &Connection, id: i64, step: i64) -> Result<()> {
    conn.execute(
        "UPDATE users SET last_totp_step = ?1 WHERE id = ?2",
        params![step, id],
    )?;
    Ok(())
}

pub fn count_users(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?)
}

pub fn list_users(conn: &Connection) -> Result<Vec<User>> {
    let mut stmt = conn.prepare(&format!("SELECT {USER_COLS} FROM users ORDER BY username"))?;
    let rows = stmt
        .query_map([], row_to_user)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn get_user(conn: &Connection, id: i64) -> Result<Option<User>> {
    conn.query_row(
        &format!("SELECT {USER_COLS} FROM users WHERE id = ?1"),
        params![id],
        row_to_user,
    )
    .optional()
    .context("querying user")
}

pub fn get_user_by_username(conn: &Connection, username: &str) -> Result<Option<User>> {
    conn.query_row(
        &format!("SELECT {USER_COLS} FROM users WHERE username = ?1"),
        params![username],
        row_to_user,
    )
    .optional()
    .context("querying user by name")
}

/// Update account activation/inactivity/LDAP-link settings.
pub fn update_user_security(
    conn: &Connection,
    id: i64,
    activation_schedule: Option<&str>,
    inactivity_minutes: Option<i64>,
    ldap_dn: Option<&str>,
) -> Result<bool> {
    if get_user(conn, id)?.is_none() {
        return Ok(false);
    }
    if let Some(v) = activation_schedule {
        conn.execute(
            "UPDATE users SET activation_schedule = ?1 WHERE id = ?2",
            params![v, id],
        )?;
    }
    if let Some(v) = inactivity_minutes {
        conn.execute(
            "UPDATE users SET inactivity_minutes = ?1 WHERE id = ?2",
            params![v, id],
        )?;
    }
    if let Some(v) = ldap_dn {
        conn.execute(
            "UPDATE users SET ldap_dn = ?1 WHERE id = ?2",
            params![v, id],
        )?;
    }
    Ok(true)
}

pub fn insert_user(
    conn: &Connection,
    username: &str,
    password_hash: &str,
    role: &str,
    enabled: bool,
) -> Result<i64> {
    conn.execute(
        "INSERT INTO users (username, password_hash, role, enabled, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![username, password_hash, role, enabled as i64, now()],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn update_user(
    conn: &Connection,
    id: i64,
    username: Option<&str>,
    password_hash: Option<&str>,
    role: Option<&str>,
    enabled: Option<bool>,
) -> Result<bool> {
    if get_user(conn, id)?.is_none() {
        return Ok(false);
    }
    if let Some(v) = username {
        conn.execute(
            "UPDATE users SET username = ?1 WHERE id = ?2",
            params![v, id],
        )?;
    }
    if let Some(v) = password_hash {
        conn.execute(
            "UPDATE users SET password_hash = ?1 WHERE id = ?2",
            params![v, id],
        )?;
    }
    if let Some(v) = role {
        conn.execute("UPDATE users SET role = ?1 WHERE id = ?2", params![v, id])?;
    }
    if let Some(v) = enabled {
        conn.execute(
            "UPDATE users SET enabled = ?1 WHERE id = ?2",
            params![v as i64, id],
        )?;
    }
    Ok(true)
}

pub fn delete_user(conn: &Connection, id: i64) -> Result<bool> {
    conn.execute(
        "DELETE FROM camera_permissions WHERE user_id = ?1",
        params![id],
    )?;
    let n = conn.execute("DELETE FROM users WHERE id = ?1", params![id])?;
    Ok(n > 0)
}

pub fn count_enabled_admins_except(conn: &Connection, exclude_id: i64) -> Result<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM users WHERE role = 'admin' AND enabled = 1 AND id != ?1",
        params![exclude_id],
        |r| r.get(0),
    )?)
}

pub fn list_permissions(conn: &Connection, user_id: i64) -> Result<Vec<Permission>> {
    let mut stmt = conn.prepare(
        "SELECT camera_id, privilege FROM camera_permissions WHERE user_id = ?1 ORDER BY camera_id",
    )?;
    let rows = stmt
        .query_map(params![user_id], |r| {
            Ok(Permission {
                camera_id: r.get(0)?,
                privilege: r.get::<_, i64>(1)? as u8,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn set_permissions(conn: &Connection, user_id: i64, perms: &[Permission]) -> Result<()> {
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "DELETE FROM camera_permissions WHERE user_id = ?1",
        params![user_id],
    )?;
    for p in perms {
        if p.privilege == 0 {
            continue;
        }
        tx.execute(
            "INSERT OR REPLACE INTO camera_permissions (user_id, camera_id, privilege) VALUES (?1, ?2, ?3)",
            params![user_id, p.camera_id, p.privilege as i64],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// Upsert one camera permission without disturbing the user's other grants.
pub fn grant_permission(
    conn: &Connection,
    user_id: i64,
    camera_id: &str,
    privilege: u8,
) -> Result<()> {
    if privilege == 0 {
        conn.execute(
            "DELETE FROM camera_permissions WHERE user_id = ?1 AND camera_id = ?2",
            params![user_id, camera_id],
        )?;
        return Ok(());
    }
    conn.execute(
        "INSERT INTO camera_permissions (user_id, camera_id, privilege) VALUES (?1, ?2, ?3)
         ON CONFLICT(user_id, camera_id) DO UPDATE SET privilege = excluded.privilege",
        params![user_id, camera_id, privilege as i64],
    )?;
    Ok(())
}

pub fn camera_privilege(conn: &Connection, user_id: i64, camera_id: &str) -> Result<Option<u8>> {
    Ok(conn
        .query_row(
            "SELECT privilege FROM camera_permissions WHERE user_id = ?1 AND camera_id = ?2",
            params![user_id, camera_id],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
        .map(|p| p as u8))
}

// ---- bookmarks ----

pub fn insert_bookmark(
    conn: &Connection,
    recording_id: i64,
    camera_id: &str,
    at_seconds: f64,
    label: &str,
    created_by: &str,
) -> Result<i64> {
    conn.execute(
        "INSERT INTO bookmarks (recording_id, camera_id, at_seconds, label, created_by, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            recording_id,
            camera_id,
            at_seconds,
            label,
            created_by,
            now()
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

fn row_to_bookmark(r: &rusqlite::Row) -> rusqlite::Result<Bookmark> {
    Ok(Bookmark {
        id: r.get(0)?,
        recording_id: r.get(1)?,
        camera_id: r.get(2)?,
        at_seconds: r.get(3)?,
        label: r.get(4)?,
        created_by: r.get(5)?,
        created_at: r.get(6)?,
    })
}

pub fn list_bookmarks(conn: &Connection, recording_id: i64) -> Result<Vec<Bookmark>> {
    let mut stmt = conn.prepare(
        "SELECT id, recording_id, camera_id, at_seconds, label, created_by, created_at
         FROM bookmarks WHERE recording_id = ?1 ORDER BY at_seconds",
    )?;
    let rows = stmt
        .query_map(params![recording_id], row_to_bookmark)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn get_bookmark(conn: &Connection, id: i64) -> Result<Option<Bookmark>> {
    conn.query_row(
        "SELECT id, recording_id, camera_id, at_seconds, label, created_by, created_at
         FROM bookmarks WHERE id = ?1",
        params![id],
        row_to_bookmark,
    )
    .optional()
    .context("querying bookmark")
}

pub fn delete_bookmark(conn: &Connection, id: i64) -> Result<bool> {
    let n = conn.execute("DELETE FROM bookmarks WHERE id = ?1", params![id])?;
    Ok(n > 0)
}

// ---- action rules ----

fn row_to_rule(r: &rusqlite::Row) -> rusqlite::Result<ActionRule> {
    let triggers_json: String = r.get(4)?;
    let actions_json: String = r.get(5)?;
    Ok(ActionRule {
        id: r.get(0)?,
        name: r.get(1)?,
        enabled: r.get::<_, i64>(2)? != 0,
        rule_type: r.get(3)?,
        triggers: serde_json::from_str(&triggers_json).unwrap_or_default(),
        actions: serde_json::from_str(&actions_json).unwrap_or_default(),
        schedule: r.get(6)?,
        webhook_token: r.get(7)?,
        created_at: r.get(8)?,
    })
}

const RULE_COLS: &str = "id, name, enabled, rule_type, triggers_json, actions_json, schedule, webhook_token, created_at";

pub fn list_rules(conn: &Connection) -> Result<Vec<ActionRule>> {
    let mut stmt = conn.prepare(&format!("SELECT {RULE_COLS} FROM action_rules ORDER BY id"))?;
    let rows = stmt
        .query_map([], row_to_rule)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn get_rule(conn: &Connection, id: i64) -> Result<Option<ActionRule>> {
    conn.query_row(
        &format!("SELECT {RULE_COLS} FROM action_rules WHERE id = ?1"),
        params![id],
        row_to_rule,
    )
    .optional()
    .context("querying action rule")
}

pub fn get_rule_by_token(conn: &Connection, token: &str) -> Result<Option<ActionRule>> {
    conn.query_row(
        &format!("SELECT {RULE_COLS} FROM action_rules WHERE webhook_token = ?1"),
        params![token],
        row_to_rule,
    )
    .optional()
    .context("querying action rule by token")
}

#[allow(clippy::too_many_arguments)]
pub fn insert_rule(
    conn: &Connection,
    name: &str,
    enabled: bool,
    rule_type: i64,
    triggers: &[RuleTrigger],
    actions: &[RuleAction],
    schedule: Option<&str>,
    webhook_token: &str,
) -> Result<i64> {
    conn.execute(
        "INSERT INTO action_rules (name, enabled, rule_type, triggers_json, actions_json, schedule, webhook_token, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            name,
            enabled as i64,
            rule_type,
            serde_json::to_string(triggers)?,
            serde_json::to_string(actions)?,
            schedule,
            webhook_token,
            now()
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

#[allow(clippy::too_many_arguments)]
pub fn update_rule(
    conn: &Connection,
    id: i64,
    name: &str,
    enabled: bool,
    rule_type: i64,
    triggers: &[RuleTrigger],
    actions: &[RuleAction],
    schedule: Option<&str>,
) -> Result<bool> {
    let n = conn.execute(
        "UPDATE action_rules SET name = ?1, enabled = ?2, rule_type = ?3, triggers_json = ?4,
         actions_json = ?5, schedule = ?6 WHERE id = ?7",
        params![
            name,
            enabled as i64,
            rule_type,
            serde_json::to_string(triggers)?,
            serde_json::to_string(actions)?,
            schedule,
            id
        ],
    )?;
    Ok(n > 0)
}

pub fn delete_rule(conn: &Connection, id: i64) -> Result<bool> {
    Ok(conn.execute("DELETE FROM action_rules WHERE id = ?1", params![id])? > 0)
}

// ---- notification settings ----

pub fn get_setting(conn: &Connection, key: &str) -> Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT value FROM settings WHERE key = ?1",
            params![key],
            |r| r.get(0),
        )
        .optional()?)
}

pub fn set_setting(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

pub fn get_email_settings(conn: &Connection) -> Result<EmailSettings> {
    Ok(get_setting(conn, "email_settings")?
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default())
}

pub fn set_email_settings(conn: &Connection, cfg: &EmailSettings) -> Result<()> {
    set_setting(conn, "email_settings", &serde_json::to_string(cfg)?)
}

pub fn get_push_settings(conn: &Connection) -> Result<PushSettings> {
    Ok(get_setting(conn, "push_settings")?
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default())
}

pub fn set_push_settings(conn: &Connection, cfg: &PushSettings) -> Result<()> {
    set_setting(conn, "push_settings", &serde_json::to_string(cfg)?)
}

pub fn get_json_setting<T: serde::de::DeserializeOwned + Default>(
    conn: &Connection,
    key: &str,
) -> Result<T> {
    Ok(get_setting(conn, key)?
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default())
}

pub fn set_json_setting<T: Serialize>(conn: &Connection, key: &str, value: &T) -> Result<()> {
    set_setting(conn, key, &serde_json::to_string(value)?)
}

pub fn get_sms_settings(conn: &Connection) -> Result<SmsSettings> {
    get_json_setting(conn, "sms_settings")
}

pub fn set_sms_settings(conn: &Connection, cfg: &SmsSettings) -> Result<()> {
    set_json_setting(conn, "sms_settings", cfg)
}

pub fn list_webhooks(conn: &Connection) -> Result<Vec<Webhook>> {
    let mut stmt = conn
        .prepare("SELECT id, name, url, enabled, preset FROM notification_webhooks ORDER BY id")?;
    let rows = stmt
        .query_map([], |r| {
            Ok(Webhook {
                id: r.get(0)?,
                name: r.get(1)?,
                url: r.get(2)?,
                enabled: r.get::<_, i64>(3)? != 0,
                preset: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn get_webhook(conn: &Connection, id: i64) -> Result<Option<Webhook>> {
    conn.query_row(
        "SELECT id, name, url, enabled, preset FROM notification_webhooks WHERE id = ?1",
        params![id],
        |r| {
            Ok(Webhook {
                id: r.get(0)?,
                name: r.get(1)?,
                url: r.get(2)?,
                enabled: r.get::<_, i64>(3)? != 0,
                preset: r.get(4)?,
            })
        },
    )
    .optional()
    .context("querying webhook")
}

pub fn insert_webhook_preset(
    conn: &Connection,
    name: &str,
    url: &str,
    enabled: bool,
    preset: &str,
) -> Result<i64> {
    conn.execute(
        "INSERT INTO notification_webhooks (name, url, enabled, preset) VALUES (?1, ?2, ?3, ?4)",
        params![name, url, enabled as i64, preset],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn update_webhook_preset(
    conn: &Connection,
    id: i64,
    name: &str,
    url: &str,
    enabled: bool,
    preset: &str,
) -> Result<bool> {
    let n = conn.execute(
        "UPDATE notification_webhooks SET name = ?1, url = ?2, enabled = ?3, preset = ?4 WHERE id = ?5",
        params![name, url, enabled as i64, preset, id],
    )?;
    Ok(n > 0)
}

pub fn delete_webhook(conn: &Connection, id: i64) -> Result<bool> {
    Ok(conn.execute(
        "DELETE FROM notification_webhooks WHERE id = ?1",
        params![id],
    )? > 0)
}

fn row_to_notification_rule(r: &rusqlite::Row) -> rusqlite::Result<NotificationRule> {
    let channels: String = r.get(2)?;
    Ok(NotificationRule {
        event_kind: r.get(0)?,
        enabled: r.get::<_, i64>(1)? != 0,
        channels: channels
            .split(',')
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(String::from)
            .collect(),
        min_interval: r.get(3)?,
        schedule: r.get(4)?,
        subject: r.get(5)?,
        message: r.get(6)?,
    })
}

const NR_COLS: &str = "event_kind, enabled, channels, min_interval, schedule, subject, message";

pub fn list_notification_rules(conn: &Connection) -> Result<Vec<NotificationRule>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {NR_COLS} FROM notification_rules ORDER BY event_kind"
    ))?;
    let rows = stmt
        .query_map([], row_to_notification_rule)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn get_notification_rule(conn: &Connection, kind: &str) -> Result<Option<NotificationRule>> {
    conn.query_row(
        &format!("SELECT {NR_COLS} FROM notification_rules WHERE event_kind = ?1"),
        params![kind],
        row_to_notification_rule,
    )
    .optional()
    .context("querying notification rule")
}

pub fn update_notification_rule(conn: &Connection, rule: &NotificationRule) -> Result<bool> {
    let n = conn.execute(
        "UPDATE notification_rules SET enabled = ?1, channels = ?2, min_interval = ?3,
         schedule = ?4, subject = ?5, message = ?6 WHERE event_kind = ?7",
        params![
            rule.enabled as i64,
            rule.channels.join(","),
            rule.min_interval,
            rule.schedule,
            rule.subject,
            rule.message,
            rule.event_kind
        ],
    )?;
    Ok(n > 0)
}

// ---- system logs ----

pub fn log_system(
    conn: &Connection,
    username: &str,
    action: &str,
    detail: Option<&str>,
) -> Result<()> {
    log_system_from(conn, username, action, detail, "")
}

/// `log_system` with the client address. The row and its chain entry are
/// written together; a savepoint also works inside a transaction.
pub fn log_system_from(
    conn: &Connection,
    username: &str,
    action: &str,
    detail: Option<&str>,
    ip: &str,
) -> Result<()> {
    conn.execute_batch("SAVEPOINT system_log")?;
    let at = now();
    let res = conn
        .execute(
            "INSERT INTO system_logs (at, username, action, detail) VALUES (?1, ?2, ?3, ?4)",
            params![at, username, action, detail],
        )
        .map_err(anyhow::Error::from)
        .and_then(|_| {
            let id = conn.last_insert_rowid();
            let detail = detail.unwrap_or("");
            crate::security_ops::append_log_chain(conn, id, username, action, detail, ip, &at)
        });
    conn.execute_batch(if res.is_ok() {
        "RELEASE system_log"
    } else {
        "ROLLBACK TO system_log; RELEASE system_log"
    })?;
    res
}

/// Delete system log rows older than `cutoff` (RFC 3339); returns rows removed.
pub fn delete_system_logs_before(conn: &Connection, cutoff: &str) -> Result<usize> {
    Ok(conn.execute(
        "DELETE FROM system_logs WHERE at < ?1
         AND id < COALESCE((SELECT MIN(id) FROM system_logs WHERE at >= ?1), 9223372036854775807)",
        params![cutoff],
    )?)
}

/// Keep only the newest `max_rows` system log rows; returns rows removed.
pub fn trim_system_logs(conn: &Connection, max_rows: i64) -> Result<usize> {
    if max_rows <= 0 {
        return Ok(0);
    }
    Ok(conn.execute(
        "DELETE FROM system_logs WHERE id NOT IN (SELECT id FROM system_logs ORDER BY id DESC LIMIT ?1)",
        params![max_rows],
    )?)
}

pub fn insert_analytics_count(
    conn: &Connection,
    camera_id: &str,
    kind: &str,
    count: i64,
) -> Result<()> {
    if count <= 0 {
        return Ok(());
    }
    conn.execute(
        "INSERT INTO analytics_counts (camera_id, kind, count, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![camera_id, kind, count, now()],
    )?;
    Ok(())
}

pub fn list_system_logs(conn: &Connection, limit: i64) -> Result<Vec<SystemLog>> {
    let mut stmt = conn.prepare(
        "SELECT id, at, username, action, detail FROM system_logs ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt
        .query_map(params![limit], |r| {
            Ok(SystemLog {
                id: r.get(0)?,
                at: r.get(1)?,
                username: r.get(2)?,
                action: r.get(3)?,
                detail: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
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
            stream: "main".into(),
            checksum: None,
            archived: false,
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
        assert!(!cams[0].motion_enabled);
        assert_eq!(cams[0].motion_sensitivity, 50);
        assert!(cams[0].schedule.is_none());
        assert!(get_camera(&c, "cam1").unwrap().is_some());
        update_camera(
            &c,
            "cam1",
            &CameraPatch {
                name: Some("Front Door"),
                retention_days: Some(Some(3)),
                schedule: Some(Some(&"1".repeat(336))),
                motion_enabled: Some(true),
                motion_sensitivity: Some(70),
                ..Default::default()
            },
        )
        .unwrap();
        let cam = get_camera(&c, "cam1").unwrap().unwrap();
        assert_eq!(cam.name, "Front Door");
        assert_eq!(cam.retention_days, Some(3));
        assert_eq!(cam.schedule.as_deref(), Some("1".repeat(336).as_str()));
        assert!(cam.motion_enabled);
        assert_eq!(cam.motion_sensitivity, 70);
        update_camera(
            &c,
            "cam1",
            &CameraPatch {
                schedule: Some(None),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(get_camera(&c, "cam1").unwrap().unwrap().schedule.is_none());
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
        assert_eq!(
            started_at_from_filename("20260102-030405.MP4".to_lowercase().as_str()),
            Some("2026-01-02T03:04:05Z".into())
        );
        assert_eq!(started_at_from_filename("junk.mp4"), None);
    }

    #[test]
    fn recording_index_and_list() {
        let c = mem();
        insert_camera(&c, "cam1", "Front", "rtsp://x", true).unwrap();
        assert!(
            insert_recording(
                &c,
                "cam1",
                "recordings/cam1/a.mp4",
                100,
                "2026-01-01T00:00:00+00:00"
            )
            .unwrap()
        );
        assert!(
            !insert_recording(
                &c,
                "cam1",
                "recordings/cam1/a.mp4",
                100,
                "2026-01-01T00:00:00+00:00"
            )
            .unwrap()
        );
        insert_recording(
            &c,
            "cam1",
            "recordings/cam1/b.mp4",
            200,
            "2026-01-01T01:00:00+00:00",
        )
        .unwrap();
        let recs = list_recordings(&c, None, 10).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].started_at, "2026-01-01T01:00:00+00:00");
        let cam_recs = list_recordings(&c, Some("cam1"), 10).unwrap();
        assert_eq!(cam_recs.len(), 2);
        let one = get_recording(&c, recs[0].id).unwrap().unwrap();
        assert_eq!(one.path, "recordings/cam1/b.mp4");
        insert_bookmark(&c, one.id, "cam1", 12.5, "door", "admin").unwrap();
        assert!(delete_recording(&c, one.id, one.locked).unwrap());
        assert!(list_bookmarks(&c, one.id).unwrap().is_empty());
    }

    #[test]
    fn expired_by_age_respects_override_and_lock() {
        let now = DateTime::parse_from_rfc3339("2026-01-10T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let recs = vec![
            rec(1, "a", 10, "2026-01-01T00:00:00+00:00", false),
            rec(2, "a", 10, "2026-01-08T00:00:00+00:00", false),
            rec(3, "b", 10, "2026-01-01T00:00:00+00:00", false),
            rec(4, "a", 10, "2026-01-01T00:00:00+00:00", true),
        ];
        let cutoffs = vec![("b".to_string(), 30)];
        assert_eq!(select_expired_by_age(&recs, now, 7, &cutoffs), vec![1]);
    }

    #[test]
    fn delete_by_id_chunked() {
        let c = mem();
        let ids: Vec<i64> = (1..=5).collect();
        assert_eq!(delete_recordings_by_id(&c, &ids).unwrap(), 0);
    }

    #[test]
    fn events_roundtrip_and_filter() {
        let c = mem();
        insert_event(&c, "cam1", "recorder_start", Some("ffmpeg up")).unwrap();
        insert_event(&c, "cam1", "recorder_exit", None).unwrap();
        insert_event(&c, "cam2", "motion", None).unwrap();
        let evs = list_events(&c, None, 10).unwrap();
        assert_eq!(evs.len(), 3);
        assert_eq!(evs[0].kind, "motion");
        let cam1 = list_events(&c, Some("cam1"), 10).unwrap();
        assert_eq!(cam1.len(), 2);
        assert_eq!(cam1[0].kind, "recorder_exit");
    }

    #[test]
    fn users_and_permissions() {
        let c = mem();
        let id = insert_user(&c, "alice", "hash", "manager", true).unwrap();
        let bob = insert_user(&c, "bob", "hash2", "spectator", true).unwrap();
        assert_eq!(count_users(&c).unwrap(), 2);
        assert_eq!(count_enabled_admins_except(&c, 0).unwrap(), 0);
        let alice = get_user_by_username(&c, "alice").unwrap().unwrap();
        assert_eq!(alice.id, id);
        assert_eq!(alice.role, "manager");
        assert!(alice.enabled);
        set_permissions(
            &c,
            id,
            &[
                Permission {
                    camera_id: "cam1".into(),
                    privilege: 15,
                },
                Permission {
                    camera_id: "cam2".into(),
                    privilege: 0,
                },
            ],
        )
        .unwrap();
        assert_eq!(camera_privilege(&c, id, "cam1").unwrap(), Some(15));
        assert_eq!(camera_privilege(&c, id, "cam2").unwrap(), None);
        assert_eq!(list_permissions(&c, id).unwrap().len(), 1);
        update_user(&c, id, Some("alice2"), None, Some("admin"), Some(true)).unwrap();
        assert_eq!(get_user(&c, id).unwrap().unwrap().username, "alice2");
        assert_eq!(count_enabled_admins_except(&c, 0).unwrap(), 1);
        assert!(delete_user(&c, bob).unwrap());
        assert!(list_permissions(&c, bob).unwrap().is_empty());
        assert!(get_user(&c, bob).unwrap().is_none());
    }

    #[test]
    fn bookmarks_crud() {
        let c = mem();
        let id = insert_bookmark(&c, 7, "cam1", 4.5, "person", "admin").unwrap();
        assert_eq!(get_bookmark(&c, id).unwrap().unwrap().label, "person");
        assert_eq!(list_bookmarks(&c, 7).unwrap().len(), 1);
        assert!(delete_bookmark(&c, id).unwrap());
        assert!(get_bookmark(&c, id).unwrap().is_none());
    }

    #[test]
    fn action_rules_crud() {
        let c = mem();
        let triggers = vec![RuleTrigger {
            kind: "motion".into(),
            camera_id: Some("cam1".into()),
            min_interval: 30,
        }];
        let actions = vec![RuleAction {
            action_type: "snapshot".into(),
            camera_id: Some("cam1".into()),
            duration_seconds: None,
            url: None,
            message: None,
            preset_id: None,
        }];
        let id = insert_rule(&c, "r1", true, 0, &triggers, &actions, None, "tok123").unwrap();
        let rule = get_rule(&c, id).unwrap().unwrap();
        assert_eq!(rule.name, "r1");
        assert_eq!(rule.triggers, triggers);
        assert_eq!(rule.actions, actions);
        assert_eq!(get_rule_by_token(&c, "tok123").unwrap().unwrap().id, id);
        assert!(update_rule(&c, id, "r2", false, 0, &triggers, &actions, Some("1")).unwrap());
        let rule = get_rule(&c, id).unwrap().unwrap();
        assert_eq!(rule.name, "r2");
        assert!(!rule.enabled);
        assert_eq!(rule.schedule.as_deref(), Some("1"));
        assert!(delete_rule(&c, id).unwrap());
        assert!(get_rule(&c, id).unwrap().is_none());
    }

    #[test]
    fn notification_settings_roundtrip() {
        let c = mem();
        let rules = list_notification_rules(&c).unwrap();
        assert!(rules.iter().any(|r| r.event_kind == "motion"));
        let mut email = get_email_settings(&c).unwrap();
        assert_eq!(email.smtp_port, 587);
        assert!(!email.enabled);
        email.enabled = true;
        email.smtp_host = "smtp.example.com".into();
        email.recipients = vec!["a@example.com".into()];
        set_email_settings(&c, &email).unwrap();
        assert_eq!(get_email_settings(&c).unwrap().recipients, email.recipients);
        let push = PushSettings {
            enabled: true,
            url: "https://ntfy.sh/x".into(),
            token: "t".into(),
        };
        set_push_settings(&c, &push).unwrap();
        assert_eq!(get_push_settings(&c).unwrap().url, push.url);

        let wid =
            insert_webhook_preset(&c, "hook", "https://example.com/h", true, "generic").unwrap();
        assert_eq!(list_webhooks(&c).unwrap().len(), 1);
        assert!(
            update_webhook_preset(&c, wid, "hook2", "https://example.com/h2", false, "slack")
                .unwrap()
        );
        let w = get_webhook(&c, wid).unwrap().unwrap();
        assert_eq!(w.name, "hook2");
        assert_eq!(w.preset, "slack");
        assert!(!w.enabled);
        assert!(delete_webhook(&c, wid).unwrap());

        let mut rule = get_notification_rule(&c, "motion").unwrap().unwrap();
        rule.enabled = false;
        rule.channels = vec!["email".into(), "push".into()];
        rule.min_interval = 60;
        rule.subject = "Hi {camera}".into();
        assert!(update_notification_rule(&c, &rule).unwrap());
        let got = get_notification_rule(&c, "motion").unwrap().unwrap();
        assert!(!got.enabled);
        assert_eq!(got.channels, vec!["email".to_string(), "push".to_string()]);
        assert_eq!(got.min_interval, 60);
        assert_eq!(got.subject, "Hi {camera}");
        assert!(get_notification_rule(&c, "nope").unwrap().is_none());
    }

    #[test]
    fn system_logs_roundtrip() {
        let c = mem();
        log_system(&c, "admin", "login", Some("ok")).unwrap();
        log_system(&c, "admin", "camera_add", None).unwrap();
        let logs = list_system_logs(&c, 10).unwrap();
        assert_eq!(logs.len(), 2);
        assert_eq!(logs[0].action, "camera_add");
        assert_eq!(logs[1].username, "admin");
        assert_eq!(logs[1].detail.as_deref(), Some("ok"));
    }
}
