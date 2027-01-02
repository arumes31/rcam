//! Probes, Prometheus metrics, webhook delivery queue, MQTT publishing,
//! holidays, maintenance windows and the OpenAPI document.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::Path as FsPath;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, TryLockError};
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail, ensure};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use chrono::{DateTime, Local, NaiveDate, SecondsFormat, Utc};
use futures::StreamExt;
use hmac::{Hmac, KeyInit, Mac};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

use crate::api::{
    ApiError, AppState, bad, is_blocked_metadata_url, log_op, mask_secret, merge_secret,
    require_cap,
};
use crate::auth::{AuthUser, authenticate_bearer};
use crate::{db, health, schedule};

type R<T> = std::result::Result<T, ApiError>;

pub fn init_schema(conn: &Connection) -> anyhow::Result<()> {
    // AUTOINCREMENT: receivers deduplicate on the delivery id, so pruned ids
    // must never be handed out again.
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS webhook_deliveries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            webhook_id INTEGER,
            url TEXT NOT NULL,
            preset TEXT NOT NULL,
            body TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            attempts INTEGER NOT NULL DEFAULT 0,
            last_status INTEGER,
            last_error TEXT,
            next_attempt_at INTEGER,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_due
            ON webhook_deliveries(status, next_attempt_at);
        CREATE TABLE IF NOT EXISTS holidays (
            id INTEGER PRIMARY KEY,
            date TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS maintenance_windows (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            scope TEXT NOT NULL,
            camera_ids TEXT NOT NULL DEFAULT '[]',
            group_id TEXT,
            start_at TEXT,
            end_at TEXT,
            schedule TEXT NOT NULL DEFAULT '',
            enabled INTEGER NOT NULL DEFAULT 1,
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        );",
    )?;
    Ok(())
}

// ---- process state ----

const RECONCILE_STALE_SECS: u64 = 60;

/// First use, which is process start for all practical purposes.
static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);
/// Seconds after `EPOCH`; 0 until the first tick, so startup gets the same grace.
static LAST_RECONCILE: AtomicU64 = AtomicU64::new(0);
static DRAINING: AtomicBool = AtomicBool::new(false);

pub fn mark_reconcile_tick() {
    LAST_RECONCILE.store(EPOCH.elapsed().as_secs(), Ordering::Relaxed);
}

pub fn set_draining(v: bool) {
    DRAINING.store(v, Ordering::Relaxed);
}

pub fn is_draining() -> bool {
    DRAINING.load(Ordering::Relaxed)
}

fn tick_is_fresh(now: u64, last: u64) -> bool {
    now.saturating_sub(last) <= RECONCILE_STALE_SECS
}

fn reconcile_fresh() -> bool {
    tick_is_fresh(
        EPOCH.elapsed().as_secs(),
        LAST_RECONCILE.load(Ordering::Relaxed),
    )
}

// ---- container healthcheck client ----

/// A wildcard listen address is not connectable everywhere; use its loopback.
fn healthcheck_target(listen: &str) -> String {
    match listen.parse::<SocketAddr>() {
        Ok(mut addr) if addr.ip().is_unspecified() => {
            addr.set_ip(if addr.is_ipv4() {
                Ipv4Addr::LOCALHOST.into()
            } else {
                Ipv6Addr::LOCALHOST.into()
            });
            addr.to_string()
        }
        _ => listen.to_string(),
    }
}

fn probe_healthz(listen: &str) -> anyhow::Result<bool> {
    const TIMEOUT: Duration = Duration::from_secs(2);
    let addr = healthcheck_target(listen)
        .to_socket_addrs()?
        .next()
        .context("listen address did not resolve")?;
    let mut stream = std::net::TcpStream::connect_timeout(&addr, TIMEOUT)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    stream.write_all(b"GET /healthz HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
    let mut line = String::new();
    BufReader::new(stream.take(256)).read_line(&mut line)?;
    Ok(line.starts_with("HTTP/1.") && line.split_whitespace().nth(1) == Some("200"))
}

/// Exit code for `rcam healthcheck`: 0 when `/healthz` answers 200.
pub fn run_healthcheck(listen: &str) -> i32 {
    i32::from(!probe_healthz(listen).unwrap_or(false))
}

// ---- probes ----

const DB_WAIT: Duration = Duration::from_secs(1);

/// Never blocks on the mutex: retention may hold it while deleting files.
async fn db_alive(app: &AppState) -> bool {
    let started = Instant::now();
    loop {
        match app.db.try_lock() {
            Ok(conn) => return conn.query_row("SELECT 1", [], |_| Ok(())).is_ok(),
            Err(TryLockError::Poisoned(_)) => return false,
            Err(TryLockError::WouldBlock) => {}
        }
        if started.elapsed() >= DB_WAIT {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

type CachedCheck = tokio::sync::Mutex<Option<(Instant, bool)>>;

/// The probes are public, so expensive checks run at most once per `ttl`.
async fn cached(cell: &CachedCheck, ttl: Duration, check: impl Future<Output = bool>) -> bool {
    let mut slot = cell.lock().await;
    if let Some((at, ok)) = *slot
        && at.elapsed() < ttl
    {
        return ok;
    }
    let ok = check.await;
    *slot = Some((Instant::now(), ok));
    ok
}

fn storage_writable(dir: &FsPath) -> bool {
    let file = dir.join(".rcam-write-probe");
    std::fs::write(&file, b"ok").is_ok() && std::fs::remove_file(&file).is_ok()
}

async fn storage_check(app: &AppState) -> bool {
    let dir = app.cfg.recordings_dir();
    let task = tokio::task::spawn_blocking(move || storage_writable(&dir));
    matches!(
        tokio::time::timeout(Duration::from_secs(2), task).await,
        Ok(Ok(true))
    )
}

async fn ffmpeg_check(app: &AppState) -> bool {
    let mut cmd = tokio::process::Command::new(&app.cfg.ffmpeg_path);
    cmd.arg("-version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    matches!(
        tokio::time::timeout(Duration::from_secs(2), cmd.status()).await,
        Ok(Ok(status)) if status.success()
    )
}

fn probe_response(ok: bool, body: Value) -> Response {
    let status = if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

async fn healthz(State(app): State<Arc<AppState>>) -> Response {
    let ok = reconcile_fresh() && db_alive(&app).await;
    probe_response(ok, json!({ "status": if ok { "ok" } else { "failed" } }))
}

async fn readyz(State(app): State<Arc<AppState>>) -> Response {
    static STORAGE: CachedCheck = CachedCheck::const_new(None);
    static FFMPEG: CachedCheck = CachedCheck::const_new(None);
    let (database, storage, ffmpeg) = tokio::join!(
        db_alive(&app),
        cached(&STORAGE, Duration::from_secs(10), storage_check(&app)),
        cached(&FFMPEG, Duration::from_secs(60), ffmpeg_check(&app)),
    );
    let workers = reconcile_fresh();
    let draining = is_draining();
    let ready = database && storage && ffmpeg && workers && !draining;
    let word = |ok: bool| if ok { "ok" } else { "failed" };
    probe_response(
        ready,
        json!({
            "status": if ready { "ready" } else { "not_ready" },
            "checks": {
                "database": word(database),
                "storage": word(storage),
                "ffmpeg": word(ffmpeg),
                "workers": word(workers),
                "draining": draining,
            },
        }),
    )
}

// ---- prometheus ----

struct Metric {
    name: &'static str,
    kind: &'static str,
    help: &'static str,
    /// `None` = not measurable on this host; the series is left out.
    value: Option<f64>,
}

fn render_prometheus(metrics: &[Metric]) -> String {
    metrics
        .iter()
        .filter_map(|m| {
            let (name, value) = (m.name, m.value?);
            Some(format!(
                "# HELP {name} {}\n# TYPE {name} {}\n{name} {value}\n",
                m.help, m.kind
            ))
        })
        .collect()
}

async fn cpu_percent() -> Option<f64> {
    let sample =
        || async { health::parse_proc_stat(&tokio::fs::read_to_string("/proc/stat").await.ok()?) };
    let prev = sample().await?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    Some(health::cpu_percent(prev, sample().await?))
}

async fn memory_used() -> Option<f64> {
    let text = tokio::fs::read_to_string("/proc/meminfo").await.ok()?;
    Some(health::parse_proc_meminfo(&text)?.0 as f64)
}

async fn metrics(State(app): State<Arc<AppState>>, headers: HeaderMap) -> R<Response> {
    let public: bool = {
        let conn = app.db.lock().unwrap();
        db::get_json_setting(&conn, "metrics_public")?
    };
    // `/metrics` is outside `/api/`, so the auth middleware does not cover it.
    if !public {
        let user = match authenticate_bearer(&app, &headers, "GET", "/metrics") {
            Ok(u) => u,
            Err((status, msg)) => {
                return Ok((status, Json(json!({ "error": msg }))).into_response());
            }
        };
        require_cap(&user, user.role.can_manage_system(), "metrics")?;
    }
    let (cpu, memory) = tokio::join!(cpu_percent(), memory_used());
    let conn = app.db.lock().unwrap();
    let cameras = db::list_cameras(&conn)?;
    let recording = cameras
        .iter()
        .filter(|c| app.recorder.is_running(&c.id))
        .count();
    let (recordings, bytes): (i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM recordings",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    // The highest id, unlike COUNT(*), does not drop when old events are pruned.
    let events: i64 =
        conn.query_row("SELECT COALESCE(MAX(id), 0) FROM events", [], |r| r.get(0))?;
    let deliveries = |status: &str| -> rusqlite::Result<i64> {
        conn.query_row(
            "SELECT COUNT(*) FROM webhook_deliveries WHERE status = ?1",
            params![status],
            |r| r.get(0),
        )
    };
    let gauge = |name, help, value| Metric {
        name,
        kind: "gauge",
        help,
        value,
    };
    let text = render_prometheus(&[
        gauge(
            "rcam_cameras_total",
            "Configured cameras.",
            Some(cameras.len() as f64),
        ),
        gauge(
            "rcam_cameras_recording",
            "Cameras with an active recorder task.",
            Some(recording as f64),
        ),
        gauge(
            "rcam_recordings_total",
            "Recordings in the index.",
            Some(recordings as f64),
        ),
        Metric {
            name: "rcam_events_total",
            kind: "counter",
            help: "Events recorded since the database was created.",
            value: Some(events as f64),
        },
        gauge(
            "rcam_storage_used_bytes",
            "Size of all indexed recordings.",
            Some(bytes as f64),
        ),
        gauge("rcam_cpu_percent", "Host CPU usage.", cpu),
        gauge("rcam_memory_used_bytes", "Host memory in use.", memory),
        gauge(
            "rcam_uptime_seconds",
            "Seconds since the server started.",
            Some(EPOCH.elapsed().as_secs() as f64),
        ),
        gauge(
            "rcam_webhook_deliveries_pending",
            "Webhook deliveries waiting to be sent.",
            Some(deliveries("pending")? as f64),
        ),
        gauge(
            "rcam_webhook_deliveries_dead",
            "Webhook deliveries that ran out of retries.",
            Some(deliveries("dead")? as f64),
        ),
    ]);
    Ok((
        [
            (
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        text,
    )
        .into_response())
}

// ---- webhook formats and signing ----

pub const EXTRA_WEBHOOK_PRESETS: &[&str] = &["telegram", "gotify", "pushover", "matrix"];

fn truncated(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

/// Request body for the push services; `None` for presets handled elsewhere.
/// Recipients and credentials come from the webhook URL (see `prepare_request`).
/// All text is plain: no parse mode, so camera names cannot break formatting.
pub fn format_extra_webhook_preset(preset: &str, payload: &Value) -> Option<Value> {
    let field = |keys: &[&str]| {
        keys.iter()
            .filter_map(|k| payload.get(k)?.as_str())
            .map(str::trim)
            .find(|s| !s.is_empty())
    };
    let title = field(&["title"]).map_or_else(
        || {
            format!(
                "{} on {}",
                field(&["kind", "event"]).unwrap_or("event"),
                field(&["camera_name", "camera", "camera_id"]).unwrap_or("unknown")
            )
        },
        str::to_string,
    );
    let message = field(&["message", "detail"]).unwrap_or(&title);
    let combined = if message == title {
        title.clone()
    } else {
        format!("{title}\n{message}")
    };
    Some(match preset {
        "telegram" => json!({ "text": truncated(&combined, 4096) }),
        "gotify" => json!({ "title": title, "message": message, "priority": 5 }),
        "pushover" => json!({
            "title": truncated(&title, 250),
            "message": truncated(message, 1024),
        }),
        "matrix" => json!({ "msgtype": "m.text", "body": combined }),
        _ => return None,
    })
}

/// `t=<ts>,v1=<hex>` where the HMAC-SHA256 covers `"<ts>.<raw body>"`.
pub fn sign_webhook_body(secret: &str, timestamp: i64, body: &[u8]) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(format!("{timestamp}.").as_bytes());
    mac.update(body);
    format!(
        "t={timestamp},v1={}",
        hex::encode(mac.finalize().into_bytes())
    )
}

/// Installation-wide signing secret, created on first use.
fn signing_secret(conn: &Connection) -> anyhow::Result<String> {
    const KEY: &str = "webhook_signing_secret";
    if let Some(s) = db::get_setting(conn, KEY)?.filter(|s| !s.is_empty()) {
        return Ok(s);
    }
    let s = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    db::set_setting(conn, KEY, &s)?;
    Ok(s)
}

// ---- webhook delivery queue ----

const RETRY_DELAYS: [i64; 4] = [10, 60, 300, 1800];
const POLL_INTERVAL: Duration = Duration::from_secs(15);
/// Wakes the worker so a new alert does not wait for the next poll.
static WAKE: Notify = Notify::const_new();

/// Queue `body_json`, already formatted for `preset`, for immediate delivery.
pub fn enqueue_webhook_delivery(
    conn: &Connection,
    webhook_id: Option<i64>,
    url: &str,
    preset: &str,
    body_json: &str,
) -> anyhow::Result<i64> {
    let now = db::now();
    conn.execute(
        "INSERT INTO webhook_deliveries
            (webhook_id, url, preset, body, next_attempt_at, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
        params![
            webhook_id,
            url,
            preset,
            body_json,
            Utc::now().timestamp(),
            now
        ],
    )?;
    let id = conn.last_insert_rowid();
    WAKE.notify_one();
    Ok(id)
}

struct Delivery {
    id: i64,
    url: String,
    preset: String,
    body: String,
    attempts: usize,
    created_at: String,
    /// False once the webhook was deleted, disabled or pointed elsewhere.
    target_valid: bool,
}

fn due_deliveries(conn: &Connection, now: i64) -> rusqlite::Result<Vec<Delivery>> {
    let mut stmt = conn.prepare(
        "SELECT d.id, d.url, d.preset, d.body, d.attempts, d.created_at,
                d.webhook_id IS NULL OR EXISTS (
                    SELECT 1 FROM notification_webhooks w
                    WHERE w.id = d.webhook_id AND w.enabled = 1 AND w.url = d.url)
         FROM webhook_deliveries d
         WHERE d.status = 'pending' AND d.next_attempt_at <= ?1
         ORDER BY d.next_attempt_at, d.id LIMIT 100",
    )?;
    stmt.query_map(params![now], |r| {
        Ok(Delivery {
            id: r.get(0)?,
            url: r.get(1)?,
            preset: r.get(2)?,
            body: r.get(3)?,
            attempts: r.get::<_, i64>(4)?.max(0) as usize,
            created_at: r.get(5)?,
            target_valid: r.get(6)?,
        })
    })?
    .collect()
}

struct Prepared {
    method: reqwest::Method,
    url: reqwest::Url,
    bearer: Option<String>,
    body: String,
}

/// Turn a stored delivery into the request its service expects. Credentials
/// given as URL query parameters are moved to where each service documents them.
fn prepare_request(d: &Delivery) -> anyhow::Result<Prepared> {
    let mut url = reqwest::Url::parse(&d.url).map_err(|_| anyhow!("invalid webhook URL"))?;
    ensure!(
        !is_blocked_metadata_url(&url),
        "webhook URL targets a blocked address"
    );
    let mut method = reqwest::Method::POST;
    let mut bearer = None;
    let mut body = d.body.clone();
    match d.preset.as_str() {
        // chat_id / token + user belong in the JSON body.
        "telegram" | "pushover" => {
            let mut fields: serde_json::Map<String, Value> =
                serde_json::from_str(&body).context("invalid delivery body")?;
            for (k, v) in url.query_pairs() {
                fields.entry(k).or_insert_with(|| json!(v));
            }
            body = Value::Object(fields).to_string();
            url.set_query(None);
        }
        // `.../rooms/{room}/send/m.room.message?access_token=...`; the stable
        // transaction id stops a retry from posting the message twice.
        "matrix" => {
            method = reqwest::Method::PUT;
            bearer = url
                .query_pairs()
                .find(|(k, _)| k == "access_token")
                .map(|(_, v)| v.into_owned());
            url.set_query(None);
            url.path_segments_mut()
                .map_err(|()| anyhow!("invalid webhook URL"))?
                .pop_if_empty()
                .push(&format!("rcam-{}-{}", d.created_at, d.id));
        }
        _ => {}
    }
    Ok(Prepared {
        method,
        url,
        bearer,
        body,
    })
}

/// Error text is stored and logged, so it must never contain the URL.
struct Failure {
    status: Option<u16>,
    error: String,
    permanent: bool,
}

async fn send_delivery(app: &AppState, secret: &str, d: &Delivery) -> Result<u16, Failure> {
    let permanent = |error: String| Failure {
        status: None,
        error,
        permanent: true,
    };
    if !d.target_valid {
        return Err(permanent(
            "webhook was deleted, disabled or its URL changed".into(),
        ));
    }
    let p = prepare_request(d).map_err(|e| permanent(e.to_string()))?;
    let signature = sign_webhook_body(secret, Utc::now().timestamp(), p.body.as_bytes());
    let mut req = app
        .http_no_redirect
        .request(p.method, p.url)
        .header(header::CONTENT_TYPE, "application/json")
        .header("X-Rcam-Delivery", d.id)
        .header("X-Rcam-Signature-256", signature)
        .body(p.body);
    if let Some(token) = p.bearer {
        req = req.bearer_auth(token);
    }
    let res = req.send().await.map_err(|e| Failure {
        status: None,
        error: e.without_url().to_string(),
        permanent: false,
    })?;
    let code = res.status().as_u16();
    if res.status().is_success() {
        Ok(code)
    } else {
        Err(Failure {
            status: Some(code),
            error: format!("HTTP {code}"),
            permanent: false,
        })
    }
}

fn record_result(
    conn: &Connection,
    d: &Delivery,
    result: &Result<u16, Failure>,
    now: i64,
) -> rusqlite::Result<()> {
    let (status, code, error, next) = match result {
        Ok(code) => ("sent", Some(*code), None, None),
        Err(f) => {
            let delay = RETRY_DELAYS.get(d.attempts).filter(|_| !f.permanent);
            let status = if delay.is_some() { "pending" } else { "dead" };
            (status, f.status, Some(&f.error), delay.map(|s| now + s))
        }
    };
    conn.execute(
        "UPDATE webhook_deliveries SET status = ?2, attempts = ?3, last_status = ?4,
            last_error = ?5, next_attempt_at = ?6, updated_at = ?7 WHERE id = ?1",
        params![
            d.id,
            status,
            d.attempts as i64 + 1,
            code,
            error,
            next,
            db::now()
        ],
    )?;
    Ok(())
}

async fn process_due(app: &AppState, now: i64) -> anyhow::Result<()> {
    let (due, secret) = {
        let conn = app.db.lock().unwrap();
        let cutoff = |days| {
            (Utc::now() - chrono::Duration::days(days)).to_rfc3339_opts(SecondsFormat::Secs, true)
        };
        conn.execute(
            "DELETE FROM webhook_deliveries
             WHERE (status = 'sent' AND updated_at < ?1) OR (status = 'dead' AND updated_at < ?2)",
            params![cutoff(7), cutoff(30)],
        )?;
        let due = due_deliveries(&conn, now)?;
        if due.is_empty() {
            return Ok(());
        }
        (due, signing_secret(&conn)?)
    };
    futures::stream::iter(&due)
        .for_each_concurrent(8, |d| {
            let secret = &secret;
            async move {
                let result = send_delivery(app, secret, d).await;
                if let Err(f) = &result {
                    tracing::warn!(
                        delivery = d.id, host = %url_host(&d.url),
                        "webhook delivery failed: {}", f.error
                    );
                }
                let conn = app.db.lock().unwrap();
                if let Err(e) = record_result(&conn, d, &result, now) {
                    tracing::error!(delivery = d.id, "saving webhook delivery result: {e}");
                }
            }
        })
        .await;
    Ok(())
}

pub fn spawn_retry_worker(app: Arc<AppState>) {
    tokio::spawn(async move {
        loop {
            if let Err(e) = process_due(&app, Utc::now().timestamp()).await {
                tracing::error!("webhook delivery worker: {e}");
            }
            tokio::select! {
                () = tokio::time::sleep(POLL_INTERVAL) => {}
                () = WAKE.notified() => {}
            }
        }
    });
}

fn url_host(url: &str) -> String {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "invalid-url".into())
}

/// Chat services put the credential in the path as often as in the query, so
/// everything after the host is hidden.
fn mask_url(url: &str) -> String {
    let Ok(u) = reqwest::Url::parse(url) else {
        return mask_secret(url);
    };
    let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
    let host = u.host_str().unwrap_or_default();
    let rest = u.path().trim_start_matches('/');
    let hidden = mask_secret(if rest.is_empty() {
        u.query().unwrap_or_default()
    } else {
        rest
    });
    format!("{}://{host}{port}/{hidden}", u.scheme())
}

#[derive(Deserialize)]
struct DeliveryQuery {
    status: Option<String>,
    limit: Option<i64>,
}

async fn list_deliveries(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<DeliveryQuery>,
) -> R<Json<Vec<Value>>> {
    require_cap(&user, user.role.can_manage_system(), "notifications")?;
    let status = q.status.filter(|s| !s.is_empty());
    if let Some(s) = &status
        && !["pending", "sent", "dead"].contains(&s.as_str())
    {
        return Err(bad("status must be pending, sent or dead"));
    }
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT id, webhook_id, url, preset, status, attempts, last_status, last_error,
                next_attempt_at, created_at, updated_at
         FROM webhook_deliveries WHERE ?1 IS NULL OR status = ?1 ORDER BY id DESC LIMIT ?2",
    )?;
    let rows = stmt.query_map(
        params![status, q.limit.unwrap_or(100).clamp(1, 1000)],
        |r| {
            let next = r
                .get::<_, Option<i64>>(8)?
                .and_then(|t| DateTime::from_timestamp(t, 0))
                .map(|t| t.to_rfc3339_opts(SecondsFormat::Secs, true));
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "webhook_id": r.get::<_, Option<i64>>(1)?,
                "url": mask_url(&r.get::<_, String>(2)?),
                "preset": r.get::<_, String>(3)?,
                "status": r.get::<_, String>(4)?,
                "attempts": r.get::<_, i64>(5)?,
                "last_status": r.get::<_, Option<i64>>(6)?,
                "last_error": r.get::<_, Option<String>>(7)?,
                "next_attempt_at": next,
                "created_at": r.get::<_, String>(9)?,
                "updated_at": r.get::<_, String>(10)?,
            }))
        },
    )?;
    Ok(Json(rows.collect::<rusqlite::Result<_>>()?))
}

async fn retry_delivery(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "notifications")?;
    let conn = app.db.lock().unwrap();
    let status: Option<String> = conn
        .query_row(
            "SELECT status FROM webhook_deliveries WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )
        .optional()?;
    match status.as_deref() {
        None => return Err(ApiError::NotFound("delivery not found".into())),
        Some("sent") => return Err(bad("delivery was already sent")),
        Some(_) => {}
    }
    conn.execute(
        "UPDATE webhook_deliveries SET status = 'pending', attempts = 0,
            next_attempt_at = ?2, updated_at = ?3 WHERE id = ?1",
        params![id, Utc::now().timestamp(), db::now()],
    )?;
    log_op(
        &conn,
        &user.username,
        "webhook_delivery_retry",
        Some(&format!("delivery {id}")),
    );
    WAKE.notify_one();
    Ok(Json(json!({ "id": id, "status": "pending" })))
}

/// Receivers need the secret to verify `X-Rcam-Signature-256`.
async fn get_signing_secret(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Response> {
    require_cap(&user, user.role.can_manage_system(), "notifications")?;
    let conn = app.db.lock().unwrap();
    let secret = signing_secret(&conn)?;
    log_op(&conn, &user.username, "webhook_signing_secret_view", None);
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({ "secret": secret })),
    )
        .into_response())
}

// ---- MQTT 3.1.1 ----

const MQTT_TIMEOUT: Duration = Duration::from_secs(5);
const MQTT_DISCONNECT: [u8; 2] = [0xE0, 0x00];

/// Callers keep strings below the 65535-byte protocol limit.
fn put_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u16).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

/// Fixed header with the variable-length "remaining length", then `body`.
fn mqtt_packet(first: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![first];
    let mut n = body.len();
    loop {
        let byte = (n % 128) as u8;
        n /= 128;
        out.push(if n > 0 { byte | 0x80 } else { byte });
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(body);
    out
}

/// Clean-session CONNECT. MQTT 3.1.1 forbids a password without a username.
pub fn encode_connect(
    client_id: &str,
    username: Option<&str>,
    password: Option<&str>,
    keep_alive: u16,
) -> Vec<u8> {
    let password = password.filter(|_| username.is_some());
    let mut flags = 0x02;
    if username.is_some() {
        flags |= 0x80;
    }
    if password.is_some() {
        flags |= 0x40;
    }
    let mut body = Vec::new();
    put_str(&mut body, "MQTT");
    body.extend_from_slice(&[4, flags]);
    body.extend_from_slice(&keep_alive.to_be_bytes());
    put_str(&mut body, client_id);
    for s in [username, password].into_iter().flatten() {
        put_str(&mut body, s);
    }
    mqtt_packet(0x10, &body)
}

/// QoS 0 PUBLISH.
pub fn encode_publish(topic: &str, payload: &[u8], retain: bool) -> Vec<u8> {
    let mut body = Vec::new();
    put_str(&mut body, topic);
    body.extend_from_slice(payload);
    mqtt_packet(0x30 | u8::from(retain), &body)
}

/// QoS 0 SUBSCRIBE to one topic filter.
#[allow(dead_code)] // rcam only publishes so far; inbound commands will need it.
pub fn encode_subscribe(packet_id: u16, topic: &str) -> Vec<u8> {
    let mut body = packet_id.to_be_bytes().to_vec();
    put_str(&mut body, topic);
    body.push(0);
    mqtt_packet(0x82, &body)
}

pub fn encode_pingreq() -> Vec<u8> {
    vec![0xC0, 0x00]
}

/// Keeps ids and event kinds from adding topic levels or wildcards.
fn topic_part(s: &str) -> String {
    s.chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn state_topic(base: &str, camera_id: &str, kind: &str) -> String {
    format!(
        "{base}/camera/{}/state/{}",
        topic_part(camera_id),
        topic_part(kind)
    )
}

/// Retained home-automation discovery message: one binary sensor per camera
/// and event kind, which turns itself off 30 s after the last event.
pub fn encode_home_discovery(
    discovery_prefix: &str,
    base_topic: &str,
    camera_id: &str,
    camera_name: &str,
    kind: &str,
) -> Vec<u8> {
    let device = format!("rcam_{}", topic_part(camera_id));
    let object = topic_part(kind);
    let mut config = json!({
        "name": kind,
        "unique_id": format!("{device}_{object}"),
        "state_topic": state_topic(base_topic, camera_id, kind),
        "payload_on": "ON",
        "off_delay": 30,
        "device": { "identifiers": [device], "name": camera_name, "manufacturer": "rcam" },
    });
    if kind == "motion" {
        config["device_class"] = json!("motion");
    }
    encode_publish(
        &format!("{discovery_prefix}/binary_sensor/{device}/{object}/config"),
        config.to_string().as_bytes(),
        true,
    )
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct MqttSettings {
    enabled: bool,
    host: String,
    port: u16,
    /// Only `false` is accepted: silently ignoring `true` would send the
    /// password in clear text.
    tls: bool,
    username: String,
    password: String,
    client_id: String,
    base_topic: String,
    discovery_enabled: bool,
    discovery_prefix: String,
}

impl Default for MqttSettings {
    fn default() -> Self {
        MqttSettings {
            enabled: false,
            host: String::new(),
            port: 1883,
            tls: false,
            username: String::new(),
            password: String::new(),
            client_id: "rcam".into(),
            base_topic: "rcam".into(),
            discovery_enabled: true,
            discovery_prefix: "homeassistant".into(),
        }
    }
}

/// `host` as a URL host, which also validates it; IPv6 literals get brackets.
fn broker_url(host: &str) -> Option<reqwest::Url> {
    let bare = host.trim_matches(['[', ']']);
    if bare.is_empty() || bare.contains(['/', '@', '?', '#', '\\']) {
        return None;
    }
    reqwest::Url::parse(&if bare.parse::<Ipv6Addr>().is_ok() {
        format!("http://[{bare}]")
    } else if bare.contains(':') {
        return None;
    } else {
        format!("http://{bare}")
    })
    .ok()
}

fn validate_mqtt(mut s: MqttSettings) -> Result<MqttSettings, String> {
    for f in [
        &mut s.host,
        &mut s.username,
        &mut s.client_id,
        &mut s.base_topic,
        &mut s.discovery_prefix,
    ] {
        *f = f.trim().to_string();
    }
    if s.tls {
        return Err("MQTT over TLS is not supported; use a broker on a trusted network".into());
    }
    if s.host.is_empty() {
        if s.enabled {
            return Err("host is required".into());
        }
    } else {
        let url = broker_url(&s.host)
            .filter(|_| s.host.len() <= 253)
            .ok_or("host must be a host name or IP address")?;
        if is_blocked_metadata_url(&url) {
            return Err("host is a blocked address".into());
        }
    }
    if s.port == 0 {
        return Err("port must be 1..=65535".into());
    }
    if s.username.len() > 256 || s.password.len() > 1024 {
        return Err("username or password is too long".into());
    }
    if s.username.is_empty() {
        s.password.clear();
    }
    // With the random suffix this stays within the 23 bytes every broker accepts.
    if s.client_id.is_empty() || s.client_id.len() > 14 || topic_part(&s.client_id) != s.client_id {
        return Err("client_id must be 1..=14 letters, digits, '-' or '_'".into());
    }
    for (name, topic) in [
        ("base_topic", &s.base_topic),
        ("discovery_prefix", &s.discovery_prefix),
    ] {
        if topic.len() > 100
            || topic.split('/').any(str::is_empty)
            || topic.contains(['+', '#'])
            || topic.chars().any(char::is_control)
        {
            return Err(format!(
                "{name} must be 1..=100 characters without '+', '#' or empty levels"
            ));
        }
    }
    Ok(s)
}

/// Connect, send `packets`, wait until the broker has processed them, disconnect.
async fn mqtt_publish(s: &MqttSettings, packets: &[Vec<u8>]) -> anyhow::Result<()> {
    let url = broker_url(&s.host).ok_or_else(|| anyhow::anyhow!("invalid MQTT host"))?;
    crate::security_ops::check_target(url.as_str())
        .await
        .map_err(|_| anyhow::anyhow!("MQTT host resolves to a blocked address"))?;
    let session = async {
        let host = s.host.trim_matches(['[', ']']);
        let mut stream = tokio::net::TcpStream::connect((host, s.port))
            .await
            .context("cannot connect to the MQTT broker")?;
        // A broker drops the older of two sessions with the same client id.
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let client_id = format!("{}-{}", s.client_id, &suffix[..8]);
        let user = Some(s.username.as_str()).filter(|u| !u.is_empty());
        let password = Some(s.password.as_str()).filter(|p| !p.is_empty());
        stream
            .write_all(&encode_connect(&client_id, user, password, 30))
            .await?;
        let mut ack = [0u8; 4];
        stream
            .read_exact(&mut ack)
            .await
            .context("the MQTT broker closed the connection")?;
        ensure!(ack[..2] == [0x20, 0x02], "unexpected reply to MQTT connect");
        match ack[3] {
            0 => {}
            1 => bail!("the MQTT broker does not support version 3.1.1"),
            2 => bail!("the MQTT broker rejected the client id"),
            3 => bail!("the MQTT broker is unavailable"),
            4 | 5 => bail!("the MQTT broker rejected the username or password"),
            n => bail!("the MQTT broker refused the connection (code {n})"),
        }
        for p in packets {
            stream.write_all(p).await?;
        }
        // QoS 0 has no acknowledgement; a ping reply proves the broker read
        // everything before it and did not drop the session.
        stream.write_all(&encode_pingreq()).await?;
        let mut pong = [0u8; 2];
        stream
            .read_exact(&mut pong)
            .await
            .context("the MQTT broker closed the connection after publishing")?;
        ensure!(pong == [0xD0, 0x00], "unexpected reply to MQTT ping");
        stream.write_all(&MQTT_DISCONNECT).await?;
        stream.shutdown().await?;
        Ok(())
    };
    tokio::time::timeout(MQTT_TIMEOUT, session)
        .await
        .map_err(|_| anyhow!("the MQTT broker did not answer within 5 s"))?
}

/// Publish an alert payload (`camera_id`, `camera_name`, `event`, ...) if MQTT
/// is enabled. Failures are logged, never returned.
/// shortcut: one connection per alert; keep one open if alert volume grows.
pub async fn mqtt_publish_alert(app: &AppState, payload: &Value) {
    let settings: MqttSettings = {
        let conn = app.db.lock().unwrap();
        db::get_json_setting(&conn, "mqtt_settings").unwrap_or_default()
    };
    if !settings.enabled {
        return;
    }
    if let Err(e) = mqtt_publish(&settings, &alert_packets(&settings, payload)).await {
        tracing::warn!(host = %settings.host, "MQTT publish failed: {e:#}");
    }
}

fn alert_packets(s: &MqttSettings, payload: &Value) -> Vec<Vec<u8>> {
    let text = |key: &str| payload[key].as_str().filter(|v| !v.is_empty());
    let camera_id = text("camera_id").unwrap_or("external");
    let kind = text("event").unwrap_or("event");
    let base = &s.base_topic;
    let mut packets = Vec::new();
    if s.discovery_enabled {
        let name = text("camera_name").unwrap_or(camera_id);
        packets.push(encode_home_discovery(
            &s.discovery_prefix,
            base,
            camera_id,
            name,
            kind,
        ));
    }
    packets.push(encode_publish(
        &format!("{base}/camera/{}/event", topic_part(camera_id)),
        payload.to_string().as_bytes(),
        false,
    ));
    packets.push(encode_publish(
        &state_topic(base, camera_id, kind),
        b"ON",
        false,
    ));
    packets
}

fn masked_mqtt(s: &MqttSettings) -> R<Json<Value>> {
    let mut v = serde_json::to_value(s)?;
    v["password"] = json!(mask_secret(&s.password));
    Ok(Json(v))
}

async fn get_mqtt(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "integrations")?;
    let conn = app.db.lock().unwrap();
    masked_mqtt(&db::get_json_setting(&conn, "mqtt_settings")?)
}

async fn put_mqtt(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(mut req): Json<MqttSettings>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "integrations")?;
    let stored: MqttSettings = {
        let conn = app.db.lock().unwrap();
        db::get_json_setting(&conn, "mqtt_settings")?
    };
    req.password = merge_secret(&req.password, &stored.password);
    let settings = validate_mqtt(req).map_err(bad)?;
    if !settings.host.is_empty()
        && let Some(url) = broker_url(&settings.host)
    {
        crate::security_ops::check_target(url.as_str()).await?;
    }
    let conn = app.db.lock().unwrap();
    db::set_json_setting(&conn, "mqtt_settings", &settings)?;
    log_op(&conn, &user.username, "mqtt_update", Some(&settings.host));
    masked_mqtt(&settings)
}

/// Tests the saved settings, even while MQTT is disabled.
async fn test_mqtt(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Value>> {
    require_cap(&user, user.role.can_manage_system(), "integrations")?;
    let settings: MqttSettings = {
        let conn = app.db.lock().unwrap();
        db::get_json_setting(&conn, "mqtt_settings")?
    };
    if settings.host.is_empty() {
        return Err(bad("MQTT host is not configured"));
    }
    let topic = format!("{}/test", settings.base_topic);
    let message = json!({ "event": "test", "source": "rcam", "timestamp": db::now() });
    let packet = encode_publish(&topic, message.to_string().as_bytes(), false);
    let result = mqtt_publish(&settings, &[packet]).await;
    let conn = app.db.lock().unwrap();
    match result {
        Ok(()) => {
            log_op(&conn, &user.username, "mqtt_test", Some(&settings.host));
            Ok(Json(json!({ "ok": true, "topic": topic })))
        }
        Err(e) => {
            log_op(
                &conn,
                &user.username,
                "mqtt_test_failed",
                Some(&format!("{}: {e:#}", settings.host)),
            );
            Err(ApiError::BadGateway(format!("{e:#}")))
        }
    }
}

// ---- holidays ----

/// Name of the holiday on `date_ymd` (`YYYY-MM-DD`, server local date). A
/// one-off date wins over a yearly one.
pub fn is_holiday(conn: &Connection, date_ymd: &str) -> Option<String> {
    if date_ymd.len() != 10 || !valid_holiday_date(date_ymd) {
        return None;
    }
    let month_day = &date_ymd[5..];
    conn.query_row(
        "SELECT name FROM holidays WHERE date IN (?1, ?2) ORDER BY LENGTH(date) DESC LIMIT 1",
        params![date_ymd, month_day],
        |r| r.get(0),
    )
    .optional()
    .unwrap_or_else(|e| {
        tracing::warn!("holiday lookup failed: {e}");
        None
    })
}

/// `YYYY-MM-DD` or yearly `MM-DD` (29 February is allowed), zero-padded.
fn valid_holiday_date(s: &str) -> bool {
    let full = if s.len() == 5 {
        format!("2000-{s}")
    } else {
        s.to_string()
    };
    full.len() == 10
        && NaiveDate::parse_from_str(&full, "%Y-%m-%d").is_ok_and(|d| d.to_string() == full)
}

fn valid_name(raw: &str) -> R<String> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(bad("name must be 1..=100 characters"));
    }
    Ok(name.to_string())
}

fn holiday_json(id: i64, date: &str, name: &str) -> Value {
    json!({ "id": id, "date": date, "name": name, "recurring": date.len() == 5 })
}

async fn list_holidays(State(app): State<Arc<AppState>>) -> R<Json<Vec<Value>>> {
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare("SELECT id, date, name FROM holidays ORDER BY date")?;
    let rows = stmt.query_map([], |r| {
        Ok(holiday_json(
            r.get(0)?,
            &r.get::<_, String>(1)?,
            &r.get::<_, String>(2)?,
        ))
    })?;
    Ok(Json(rows.collect::<rusqlite::Result<_>>()?))
}

#[derive(Deserialize)]
struct HolidayBody {
    date: String,
    name: String,
}

async fn add_holiday(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<HolidayBody>,
) -> R<(StatusCode, Json<Value>)> {
    require_cap(&user, user.role.can_manage_system(), "holidays")?;
    let name = valid_name(&req.name)?;
    let date = req.date.trim();
    if !valid_holiday_date(date) {
        return Err(bad("date must be YYYY-MM-DD, or MM-DD for every year"));
    }
    let conn = app.db.lock().unwrap();
    let added = conn.execute(
        "INSERT OR IGNORE INTO holidays (date, name) VALUES (?1, ?2)",
        params![date, name],
    )?;
    if added == 0 {
        return Err(bad("a holiday already exists on this date"));
    }
    let id = conn.last_insert_rowid();
    log_op(
        &conn,
        &user.username,
        "holiday_add",
        Some(&format!("{date} {name}")),
    );
    Ok((StatusCode::CREATED, Json(holiday_json(id, date, &name))))
}

async fn delete_holiday(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_system(), "holidays")?;
    let conn = app.db.lock().unwrap();
    if conn.execute("DELETE FROM holidays WHERE id = ?1", params![id])? == 0 {
        return Err(ApiError::NotFound("holiday not found".into()));
    }
    log_op(
        &conn,
        &user.username,
        "holiday_delete",
        Some(&format!("holiday {id}")),
    );
    Ok(StatusCode::NO_CONTENT)
}

// ---- maintenance windows ----

const MAX_WINDOWS: usize = 200;
const MAX_WINDOW_DAYS: i64 = 30;

#[derive(Debug, Clone, Serialize)]
struct Window {
    id: i64,
    name: String,
    scope: String,
    camera_ids: Vec<String>,
    group_id: Option<String>,
    start_at: Option<String>,
    end_at: Option<String>,
    schedule: String,
    enabled: bool,
    created_by: String,
    created_at: String,
}

fn load_windows(conn: &Connection) -> rusqlite::Result<Vec<Window>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, scope, camera_ids, group_id, start_at, end_at, schedule, enabled,
                created_by, created_at
         FROM maintenance_windows ORDER BY id",
    )?;
    stmt.query_map([], |r| {
        Ok(Window {
            id: r.get(0)?,
            name: r.get(1)?,
            scope: r.get(2)?,
            camera_ids: serde_json::from_str(&r.get::<_, String>(3)?).unwrap_or_default(),
            group_id: r.get(4)?,
            start_at: r.get(5)?,
            end_at: r.get(6)?,
            schedule: r.get(7)?,
            enabled: r.get(8)?,
            created_by: r.get(9)?,
            created_at: r.get(10)?,
        })
    })?
    .collect()
}

fn parse_utc(s: &str) -> Option<DateTime<Utc>> {
    Some(DateTime::parse_from_rfc3339(s).ok()?.with_timezone(&Utc))
}

impl Window {
    /// One-off windows use UTC and exclude the end; weekly schedules use
    /// server local time like every other schedule.
    fn active_at(&self, now: DateTime<Utc>) -> bool {
        if !self.enabled {
            return false;
        }
        let bound = |s: &Option<String>| s.as_deref().and_then(parse_utc);
        if let (Some(start), Some(end)) = (bound(&self.start_at), bound(&self.end_at)) {
            return start <= now && now < end;
        }
        // Not `allowed_at`: there an empty schedule means "always".
        schedule::slot_at(&self.schedule, &now.with_timezone(&Local)).is_some_and(|d| d > 0)
    }

    fn covers(&self, conn: &Connection, camera_id: Option<&str>) -> bool {
        match (self.scope.as_str(), camera_id) {
            ("all", _) => true,
            ("cameras", Some(id)) => self.camera_ids.iter().any(|c| c == id),
            ("group", Some(id)) => conn
                .query_row(
                    "SELECT 1 FROM cameras WHERE id = ?1 AND group_id = ?2",
                    params![id, self.group_id],
                    |_| Ok(()),
                )
                .is_ok(),
            _ => false,
        }
    }
}

/// True while an enabled maintenance window covers the camera. Events without
/// a camera are only covered by scope `all`. On errors alerts are not muted.
pub fn is_suppressed(conn: &Connection, camera_id: Option<&str>, now: DateTime<Utc>) -> bool {
    match load_windows(conn) {
        Ok(windows) => windows
            .iter()
            .any(|w| w.active_at(now) && w.covers(conn, camera_id)),
        Err(e) => {
            tracing::warn!("maintenance window lookup failed: {e}");
            false
        }
    }
}

fn window_json(w: &Window) -> R<Value> {
    let mut v = serde_json::to_value(w)?;
    v["active"] = json!(w.active_at(Utc::now()));
    Ok(v)
}

fn enabled_by_default() -> bool {
    true
}

#[derive(Deserialize)]
struct WindowBody {
    name: String,
    scope: String,
    #[serde(default)]
    camera_ids: Vec<String>,
    group_id: Option<String>,
    start_at: Option<String>,
    end_at: Option<String>,
    #[serde(default)]
    schedule: String,
    #[serde(default = "enabled_by_default")]
    enabled: bool,
}

/// Unknown cameras and groups are refused: a typo would silently mute nothing.
fn validate_window(conn: &Connection, req: WindowBody, user: &str) -> R<Window> {
    let exists = |sql: &str, id: &str| -> rusqlite::Result<bool> {
        Ok(conn
            .query_row(sql, params![id], |_| Ok(()))
            .optional()?
            .is_some())
    };
    let mut w = Window {
        id: 0,
        name: valid_name(&req.name)?,
        scope: req.scope,
        camera_ids: Vec::new(),
        group_id: None,
        start_at: None,
        end_at: None,
        schedule: req.schedule.trim().to_string(),
        enabled: req.enabled,
        created_by: user.to_string(),
        created_at: db::now(),
    };
    match w.scope.as_str() {
        "all" => {}
        "cameras" => {
            if req.camera_ids.is_empty() {
                return Err(bad("camera_ids is required for scope 'cameras'"));
            }
            for id in &req.camera_ids {
                if !exists("SELECT 1 FROM cameras WHERE id = ?1", id)? {
                    return Err(bad("camera_ids contains an unknown camera"));
                }
            }
            w.camera_ids = req.camera_ids;
        }
        "group" => {
            let id = req.group_id.unwrap_or_default();
            if !exists("SELECT 1 FROM camera_groups WHERE id = ?1", &id)? {
                return Err(bad("group_id must be an existing camera group"));
            }
            w.group_id = Some(id);
        }
        _ => return Err(bad("scope must be all, cameras or group")),
    }
    let given = |s: Option<String>| s.filter(|s| !s.trim().is_empty());
    match (
        given(req.start_at),
        given(req.end_at),
        w.schedule.is_empty(),
    ) {
        (Some(start), Some(end), true) => {
            let parse = |s: &str| {
                parse_utc(s.trim()).ok_or_else(|| bad("start_at and end_at must be RFC 3339 times"))
            };
            let (start, end) = (parse(&start)?, parse(&end)?);
            if end <= start || end - start > chrono::Duration::days(MAX_WINDOW_DAYS) {
                return Err(bad("end_at must be after start_at, by at most 30 days"));
            }
            let text = |t: DateTime<Utc>| t.to_rfc3339_opts(SecondsFormat::Secs, true);
            (w.start_at, w.end_at) = (Some(text(start)), Some(text(end)));
        }
        (None, None, false) => {
            schedule::validate_schedule(&w.schedule, 1).map_err(|e| bad(e.to_string()))?;
        }
        _ => return Err(bad("give either start_at and end_at, or schedule")),
    }
    Ok(w)
}

async fn list_windows(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> R<Json<Vec<Value>>> {
    require_cap(&user, user.role.can_manage_cameras(), "maintenance windows")?;
    let conn = app.db.lock().unwrap();
    let windows = load_windows(&conn)?;
    Ok(Json(windows.iter().map(window_json).collect::<R<_>>()?))
}

async fn add_window(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<WindowBody>,
) -> R<(StatusCode, Json<Value>)> {
    require_cap(&user, user.role.can_manage_system(), "maintenance windows")?;
    let conn = app.db.lock().unwrap();
    let mut w = validate_window(&conn, req, &user.username)?;
    if load_windows(&conn)?.len() >= MAX_WINDOWS {
        return Err(bad("at most 200 maintenance windows are allowed"));
    }
    conn.execute(
        "INSERT INTO maintenance_windows
            (name, scope, camera_ids, group_id, start_at, end_at, schedule, enabled,
             created_by, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            w.name,
            w.scope,
            serde_json::to_string(&w.camera_ids)?,
            w.group_id,
            w.start_at,
            w.end_at,
            w.schedule,
            w.enabled,
            w.created_by,
            w.created_at
        ],
    )?;
    w.id = conn.last_insert_rowid();
    log_op(
        &conn,
        &user.username,
        "maintenance_window_add",
        Some(&format!("{} (scope {})", w.name, w.scope)),
    );
    Ok((StatusCode::CREATED, Json(window_json(&w)?)))
}

async fn delete_window(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> R<StatusCode> {
    require_cap(&user, user.role.can_manage_system(), "maintenance windows")?;
    let conn = app.db.lock().unwrap();
    let n = conn.execute("DELETE FROM maintenance_windows WHERE id = ?1", params![id])?;
    if n == 0 {
        return Err(ApiError::NotFound("maintenance window not found".into()));
    }
    log_op(
        &conn,
        &user.username,
        "maintenance_window_delete",
        Some(&format!("window {id}")),
    );
    Ok(StatusCode::NO_CONTENT)
}

// ---- OpenAPI ----

/// `(path, methods, summary)`.
#[rustfmt::skip]
const API_PATHS: &[(&str, &str, &str)] = &[
    ("/healthz", "get", "Liveness probe"),
    ("/readyz", "get", "Readiness probe"),
    ("/metrics", "get", "Prometheus metrics"),
    ("/hooks/{token}", "post", "Trigger a rule by webhook token"),
    ("/hooks/camera/{token}", "post", "Receive a camera event by token"),
    ("/io/{token}", "post", "Report an I/O input by token"),
    ("/recordings/{path}", "get", "Recording file (Bearer or signed URL)"),
    ("/snapshots/{file}", "get", "Event snapshot image (Bearer or signed URL)"),
    ("/share/{token}", "get", "Shared recording page"),
    ("/share/{token}/media", "get", "Shared recording media"),
    ("/share/{token}/meta", "get", "Shared recording details"),
    ("/api/login", "post", "Sign in and get a bearer token"),
    ("/api/logout", "post", "Sign out"),
    ("/api/time", "get", "Server time"),
    ("/api/status", "get", "Server status"),
    ("/api/me", "get", "Current user"),
    ("/api/me/password", "post", "Change own password"),
    ("/api/me/totp/setup", "post", "Start two-factor setup"),
    ("/api/me/totp/enable", "post", "Enable two-factor sign-in"),
    ("/api/me/totp/disable", "post", "Disable two-factor sign-in"),
    ("/api/users", "get,post", "Users"),
    ("/api/users/{id}", "put,delete", "User"),
    ("/api/cameras", "get,post", "Cameras"),
    ("/api/cameras/export", "get", "Export cameras"),
    ("/api/cameras/import", "post", "Import cameras"),
    ("/api/cameras/scan", "post", "Scan the network for cameras"),
    ("/api/cameras/{id}", "get,put,delete", "Camera"),
    ("/api/cameras/{id}/recording", "post", "Turn recording on or off"),
    ("/api/cameras/{id}/snapshot", "get", "Current frame"),
    ("/api/cameras/{id}/live", "get", "Live video"),
    ("/api/cameras/{id}/webrtc", "post", "WebRTC playback"),
    ("/api/cameras/{id}/masks", "get,post", "Privacy masks of a camera"),
    ("/api/cameras/{id}/migrate", "post", "Move a camera to another site"),
    ("/api/cameras/{id}/hardware-config", "get,put", "Camera hardware settings"),
    ("/api/cameras/{id}/deterrence", "get,post", "Siren and light state"),
    ("/api/cameras/{id}/doorbell", "post", "Doorbell action"),
    ("/api/cameras/{id}/talkback", "post", "Send audio to a camera"),
    ("/api/cameras/{id}/broadcast", "get,post,delete", "Outbound stream relay"),
    ("/api/cameras/{id}/livecam", "get,post", "Phone camera links"),
    ("/api/cameras/{id}/timelapse", "get,delete", "Time-lapse files"),
    ("/api/cameras/{id}/timelapse/render", "post", "Render a time-lapse"),
    ("/api/cameras/{id}/analytics-zones", "get,post", "Analytics zones of a camera"),
    ("/api/cameras/{id}/onvif/imaging", "get,put", "ONVIF imaging settings"),
    ("/api/cameras/{id}/onvif/probe", "post", "Probe a camera over ONVIF"),
    ("/api/cameras/{id}/optics/calibration", "put", "Optics calibration"),
    ("/api/cameras/{id}/optics/probe", "post", "Probe camera optics"),
    ("/api/cameras/{id}/ptz/absolute", "post", "Absolute PTZ move"),
    ("/api/cameras/{id}/ptz/auto-track", "post", "PTZ auto-tracking"),
    ("/api/cameras/{id}/ptz/move", "post", "Continuous PTZ move"),
    ("/api/cameras/{id}/ptz/stop", "post", "Stop PTZ movement"),
    ("/api/cameras/{id}/ptz/patrols", "get,post", "PTZ patrols of a camera"),
    ("/api/cameras/{id}/ptz/presets", "get,post", "PTZ presets of a camera"),
    ("/api/camera-groups", "get,post", "Camera groups"),
    ("/api/camera-groups/{id}", "put,delete", "Camera group"),
    ("/api/masks/{id}", "put,delete", "Privacy mask"),
    ("/api/livecam/{id}", "delete", "Phone camera link"),
    ("/api/ptz/patrols/{id}", "put,delete", "PTZ patrol"),
    ("/api/ptz/presets/{id}", "delete", "PTZ preset"),
    ("/api/ptz/presets/{id}/goto", "post", "Move to a PTZ preset"),
    ("/api/onvif/discover", "post", "Discover ONVIF devices"),
    ("/api/onvif/probe", "post", "Probe an ONVIF device"),
    ("/api/onvif/register", "post", "Add a camera from an ONVIF device"),
    ("/api/optics/diagnostics", "get", "Optics diagnostics"),
    ("/api/optics/probe-all", "post", "Probe the optics of all cameras"),
    ("/api/compat", "get", "Camera compatibility catalog"),
    ("/api/recordings", "get", "Recordings"),
    ("/api/recordings/calendar", "get", "Days with recordings"),
    ("/api/recordings/timeline", "get", "Recording timeline"),
    ("/api/recordings/trim", "post", "Export part of a recording"),
    ("/api/recordings/merge", "post", "Merge recordings"),
    ("/api/recordings/sync", "post", "Synchronize recordings"),
    ("/api/recordings/verify-all", "post", "Verify all recordings"),
    ("/api/recordings/{id}", "delete", "Recording"),
    ("/api/recordings/{id}/bookmarks", "get,post", "Bookmarks of a recording"),
    ("/api/recordings/{id}/download", "get", "Download a recording"),
    ("/api/recordings/{id}/lock", "post", "Lock or unlock a recording"),
    ("/api/recordings/{id}/protect", "put,delete", "Recording password"),
    ("/api/recordings/{id}/protection", "get", "Recording protection state"),
    ("/api/recordings/{id}/storyboard", "get", "Recording preview images"),
    ("/api/recordings/{id}/verify", "post", "Verify a recording"),
    ("/api/bookmarks/{id}", "delete", "Bookmark"),
    ("/api/share-links", "get,post", "Share links"),
    ("/api/share-links/{id}", "post,delete", "Revoke or delete a share link"),
    ("/api/tools/transcode", "post", "Transcode a recording"),
    ("/api/events", "get", "Events"),
    ("/api/detections", "get", "Detections"),
    ("/api/analytics/heatmap", "get", "Detection heatmap"),
    ("/api/analytics/reports", "get", "Analytics reports"),
    ("/api/analytics/search", "get", "Search events"),
    ("/api/analytics/settings", "get,put", "Analytics settings"),
    ("/api/analytics/summary", "get", "Detection summary"),
    ("/api/analytics-zones/{id}", "put,delete", "Analytics zone"),
    ("/api/face-profiles", "get,post", "Face profiles"),
    ("/api/face-profiles/{id}", "put,delete", "Face profile"),
    ("/api/cases", "get,post", "Cases"),
    ("/api/cases/{id}", "get,put,delete", "Case"),
    ("/api/cases/{id}/audit", "get", "Case audit trail"),
    ("/api/cases/{id}/export", "get", "Export a case"),
    ("/api/cases/{id}/items", "post", "Add a case item"),
    ("/api/cases/{id}/items/{item_id}", "delete", "Case item"),
    ("/api/rules", "get,post", "Action rules"),
    ("/api/rules/{id}", "get,put,delete", "Action rule"),
    ("/api/modes", "get,post", "Modes"),
    ("/api/modes/active", "get", "Active mode"),
    ("/api/modes/{id}", "put,delete", "Mode"),
    ("/api/modes/{id}/activate", "post", "Activate a mode"),
    ("/api/geofences", "get,post", "Geofences"),
    ("/api/geofences/{id}", "put,delete", "Geofence"),
    ("/api/geofence/evaluate", "post", "Evaluate a position"),
    ("/api/io-channels", "get,post", "I/O channels"),
    ("/api/io-channels/{id}", "put,delete", "I/O channel"),
    ("/api/io-channels/{id}/trigger", "post", "Trigger an I/O channel"),
    ("/api/schedules/holidays", "get,post", "Holidays"),
    ("/api/schedules/holidays/{id}", "delete", "Holiday"),
    ("/api/maintenance-windows", "get,post", "Maintenance windows"),
    ("/api/maintenance-windows/{id}", "delete", "Maintenance window"),
    ("/api/notifications", "get", "Notification settings"),
    ("/api/notifications/email", "put", "Email settings"),
    ("/api/notifications/email/test", "post", "Send a test email"),
    ("/api/notifications/push", "put", "Push settings"),
    ("/api/notifications/push/test", "post", "Send a test push"),
    ("/api/notifications/sms", "put", "SMS settings"),
    ("/api/notifications/sms/test", "post", "Send a test SMS"),
    ("/api/notifications/rules/{kind}", "put", "Notification rule of an event kind"),
    ("/api/notifications/webhooks", "post", "Add a webhook"),
    ("/api/notifications/webhooks/{id}", "put,delete", "Webhook"),
    ("/api/notifications/webhooks/{id}/test", "post", "Send a test webhook"),
    ("/api/notifications/deliveries", "get", "Webhook delivery log"),
    ("/api/notifications/deliveries/{id}/retry", "post", "Retry a webhook delivery"),
    ("/api/notifications/signing-secret", "get", "Webhook signing secret"),
    ("/api/integrations/mqtt", "get,put", "MQTT settings"),
    ("/api/integrations/mqtt/test", "post", "Publish an MQTT test message"),
    ("/api/layouts", "get,post", "Live view layouts"),
    ("/api/layouts/{id}", "put,delete", "Live view layout"),
    ("/api/map-sites", "get,post", "Map sites"),
    ("/api/map-sites/{id}", "put,delete", "Map site"),
    ("/api/map-sites/{id}/floors", "get,post", "Floors of a map site"),
    ("/api/map-floors/{id}", "delete", "Map floor"),
    ("/api/map-floors/{id}/markers", "get,post", "Markers on a map floor"),
    ("/api/map-markers/{id}", "delete", "Map marker"),
    ("/api/sites", "get,post", "Remote sites"),
    ("/api/sites/failover", "get", "Failover order"),
    ("/api/sites/version-check", "post", "Compare site versions"),
    ("/api/sites/{id}", "put,delete", "Remote site"),
    ("/api/sites/{id}/cameras", "get", "Cameras of a remote site"),
    ("/api/sites/{id}/cameras/{cam_id}/live", "get", "Live video from a remote site"),
    ("/api/sites/{id}/ping", "post", "Check a remote site"),
    ("/api/backup-targets", "get,post", "Backup targets"),
    ("/api/backup-targets/{id}", "put,delete", "Backup target"),
    ("/api/backup-targets/{id}/run", "post", "Run a backup"),
    ("/api/archive-rules", "get,post", "Archive rules"),
    ("/api/archive-rules/{id}", "put,delete", "Archive rule"),
    ("/api/archive-rules/{id}/run", "post", "Run an archive rule"),
    ("/api/dual-auth/config", "get,put", "Dual authorization settings"),
    ("/api/dual-auth/requests", "get", "Dual authorization requests"),
    ("/api/dual-auth/requests/{id}/approve", "post", "Approve a request"),
    ("/api/dual-auth/requests/{id}/reject", "post", "Reject a request"),
    ("/api/settings/ldap", "get,put", "LDAP settings"),
    ("/api/settings/ldap/test", "post", "Test LDAP settings"),
    ("/api/health/metrics", "get", "Host and recording health"),
    ("/api/logs", "get", "System log"),
    ("/api/logs/export", "get", "Export the system log"),
    ("/api/logs/rotate", "post", "Apply log retention now"),
    ("/api/logs/settings", "get,put", "Log settings"),
    ("/api/logs/syslog/test", "post", "Send a test syslog message"),
    ("/api/logs/verify", "get", "Verify tamper-evident system log chain"),
    ("/api/live/sessions", "get", "Active live stream sessions"),
    ("/api/live/settings", "get,put", "Live hub settings"),
    ("/api/cameras/{id}/replay", "get", "Instant replay clip"),
    ("/api/events/stream", "get", "Server-sent live event stream"),
    ("/api/alarms", "get", "Operator alarm queue"),
    ("/api/alarms/{event_id}/ack", "post", "Acknowledge alarm"),
    ("/api/alarms/{event_id}/snooze", "post", "Snooze alarm"),
    ("/api/alarms/{event_id}/close", "post", "Close alarm"),
    ("/api/me/workspace", "get,put", "Per-user workspace preferences"),
    ("/api/guard-tours", "get,post", "Guard tours"),
    ("/api/guard-tours/{id}", "delete", "Delete guard tour"),
    ("/api/guard-tours/{id}/run", "post", "Run guard tour"),
    ("/api/recordings/{id}/hold", "get", "Case evidence hold status"),
    ("/api/events/{id}/frame", "get", "Event-time frame thumbnail"),
    ("/api/review/queue", "get", "Event review queue"),
    ("/api/review/summary", "get", "Event review summary"),
    ("/api/review/mark", "post", "Mark events reviewed or flagged"),
    ("/api/cases/{id}/bundle", "get", "Download ZIP evidence bundle"),
    ("/api/recordings/redact", "post", "Export redacted recording clip"),
    ("/api/bookmarks/search", "get", "Search bookmarks"),
    ("/api/recordings/density", "get", "7x24 recording/event density"),
    ("/api/storage/volumes", "get", "Storage volume status"),
    ("/api/storage/volumes/default/adopt", "post", "Adopt mounted volume"),
    ("/api/storage/retention/run", "post", "Run retention plan"),
    ("/api/storage/pools", "get,post", "Storage pools"),
    ("/api/storage/pools/{id}", "delete", "Delete storage pool"),
    ("/api/storage/reclaim-orphans", "post", "Reclaim orphan recording folders"),
    ("/api/cameras/{id}/storage-policy", "get,put", "Camera storage policy"),
    ("/api/recordings/gaps", "get", "Recording gaps"),
    ("/api/recordings/{id}/repair", "post", "Repair recording container"),
    ("/api/events/{id}", "get", "Event detail with object metadata"),
    ("/api/events/{id}/verdict", "post", "Set event verdict"),
    ("/api/analytics/retention", "get,put", "Analytics retention policy"),
    ("/api/watchlists/plates", "get,post", "Plate watchlist"),
    ("/api/watchlists/plates/{id}", "put,delete", "Update/delete plate watchlist entry"),
    ("/api/watchlists/plates/history", "get", "Plate watchlist match history"),
    ("/api/analytics/occupancy", "get,post", "Occupancy areas"),
    ("/api/analytics/occupancy/{id}", "delete", "Delete occupancy area"),
    ("/api/analytics/occupancy/{id}/reset", "post", "Reset occupancy counter"),
    ("/api/analytics/export", "get", "Export analytics events"),
    ("/api/keys", "get,post", "Scoped API keys"),
    ("/api/keys/{id}", "delete", "Revoke API key"),
    ("/api/security/access", "get,put", "IP allow/deny and lockout policy"),
    ("/api/security/lockouts", "get", "Active login lockouts"),
    ("/api/security/lockouts/{id}", "delete", "Clear login lockout"),
    ("/api/users/{id}/totp/reset", "post", "Admin reset user 2FA"),
    ("/api/system/config/export", "get", "Export redacted config"),
    ("/api/system/config/restore", "post", "Restore config"),
    ("/api/cameras/uptime", "get", "Camera uptime SLA summary"),
    ("/api/cameras/{id}/connection-history", "get", "Camera link history"),
    ("/api/cameras/bulk", "post", "Bulk update cameras"),
    ("/api/camera-templates", "get,post", "Camera templates"),
    ("/api/camera-templates/{id}", "delete", "Delete camera template"),
    ("/api/cameras/{id}/device", "get", "ONVIF device status"),
    ("/api/cameras/{id}/device/clock", "put", "Update camera clock"),
    ("/api/cameras/{id}/device/reboot", "post", "Reboot camera"),
    ("/api/cameras/test-source", "post", "Probe camera stream source"),
    ("/api/openapi.json", "get", "This document"),
];

/// shortcut: bodies are generic JSON objects; add schemas when clients need
/// generated types.
fn openapi_document() -> Value {
    let mut paths = BTreeMap::new();
    for &(path, methods, summary) in API_PATHS {
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let params: Vec<Value> = segments
            .iter()
            .filter_map(|s| s.strip_prefix('{')?.strip_suffix('}'))
            .map(|name| {
                json!({
                    "name": name, "in": "path", "required": true,
                    "schema": { "type": "string" },
                })
            })
            .collect();
        let tag = match segments[0] {
            "api" => segments[1].trim_end_matches(".json"),
            first => first,
        };
        let public = !path.starts_with("/api/") || path == "/api/login" || path == "/api/time";
        let mut item = json!({ "summary": summary });
        if !params.is_empty() {
            item["parameters"] = json!(params);
        }
        for method in methods.split(',') {
            let mut op = json!({
                "operationId": format!("{method}{}", path.replace(['/', '-', '.'], "_").replace(['{', '}'], "")),
                "summary": summary,
                "tags": [tag],
                "responses": {
                    "2XX": { "description": "Success" },
                    "default": { "$ref": "#/components/responses/Error" },
                },
            });
            if path.starts_with("/api/") && method != "get" {
                op["responses"]["202"] = json!({
                    "description": "Accepted, or waiting for a second person if the body has dual_auth_required",
                });
            }
            if method != "get" && method != "delete" {
                op["requestBody"] = json!({
                    "content": { "application/json": { "schema": { "type": "object" } } },
                });
            }
            if path == "/metrics" {
                op["security"] = json!([{ "bearerAuth": [] }, {}]);
            } else if public {
                op["security"] = json!([]);
            }
            item[method] = op;
        }
        paths.insert(path, item);
    }
    json!({
        "openapi": "3.1.0",
        "info": { "title": "rcam API", "version": env!("CARGO_PKG_VERSION") },
        "servers": [{ "url": "/" }],
        "security": [{ "bearerAuth": [] }],
        "paths": paths,
        "components": {
            "securitySchemes": { "bearerAuth": { "type": "http", "scheme": "bearer" } },
            "schemas": {
                "Error": {
                    "type": "object",
                    "required": ["error"],
                    "properties": { "error": { "type": "string" } },
                },
            },
            "responses": {
                "Error": {
                    "description": "Request failed",
                    "content": {
                        "application/json": { "schema": { "$ref": "#/components/schemas/Error" } },
                    },
                },
            },
        },
    })
}

async fn openapi() -> Json<Value> {
    Json(openapi_document())
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/api/notifications/deliveries", get(list_deliveries))
        .route(
            "/api/notifications/deliveries/{id}/retry",
            post(retry_delivery),
        )
        .route("/api/notifications/signing-secret", get(get_signing_secret))
        .route("/api/integrations/mqtt", get(get_mqtt).put(put_mqtt))
        .route("/api/integrations/mqtt/test", post(test_mqtt))
        .route(
            "/api/schedules/holidays",
            get(list_holidays).post(add_holiday),
        )
        .route("/api/schedules/holidays/{id}", delete(delete_holiday))
        .route(
            "/api/maintenance-windows",
            get(list_windows).post(add_window),
        )
        .route("/api/maintenance-windows/{id}", delete(delete_window))
        .route("/api/openapi.json", get(openapi))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Role;
    use axum::body::Body;
    use axum::http::Request;
    use chrono::TimeZone;
    use std::sync::Mutex;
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
        let dir = std::env::temp_dir().join(format!("rcam-telemetry-{}", uuid::Uuid::new_v4()));
        let mut cfg: crate::config::Config =
            toml::from_str("admin_password = \"test-bootstrap-password\"").unwrap();
        cfg.data_dir = dir.clone();
        let (app, _rx) = AppState::new(cfg).unwrap();
        init_schema(&app.db.lock().unwrap()).unwrap();
        TestApp { app, dir }
    }

    fn mem() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        conn
    }

    async fn raw(t: &TestApp, role: Role, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
        let user = AuthUser {
            id: 1,
            username: role.as_str().into(),
            role,
        };
        let router: Router = router().with_state(t.app.clone()).layer(Extension(user));
        let res = router.oneshot(req).await.unwrap();
        let (status, headers) = (res.status(), res.headers().clone());
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
    }

    async fn send(
        t: &TestApp,
        role: Role,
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
        let (status, _, text) = raw(t, role, req).await;
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    #[test]
    fn schema_init_is_idempotent() {
        let conn = mem();
        init_schema(&conn).unwrap();
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'
                 AND name IN ('webhook_deliveries', 'holidays', 'maintenance_windows')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 3);
    }

    #[test]
    fn healthcheck_uses_loopback_for_wildcards() {
        assert_eq!(healthcheck_target("0.0.0.0:8080"), "127.0.0.1:8080");
        assert_eq!(healthcheck_target("[::]:9000"), "[::1]:9000");
        assert_eq!(healthcheck_target("192.0.2.5:80"), "192.0.2.5:80");
        assert_eq!(healthcheck_target("localhost:80"), "localhost:80");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn healthcheck_reads_the_status_code() {
        async fn check(router: Router) -> i32 {
            let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
            let listen = listener.local_addr().unwrap().to_string();
            let server = tokio::spawn(async move { axum::serve(listener, router).await });
            let code = tokio::task::spawn_blocking(move || run_healthcheck(&listen))
                .await
                .unwrap();
            server.abort();
            code
        }
        let ok = Router::new().route("/healthz", get(|| async { "ok" }));
        let failing = Router::new().route(
            "/healthz",
            get(|| async { StatusCode::SERVICE_UNAVAILABLE }),
        );
        assert_eq!(check(ok).await, 0);
        assert_eq!(check(failing).await, 1);
        assert_eq!(run_healthcheck("not an address"), 1);
        let unused = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        assert_eq!(run_healthcheck(&unused.to_string()), 1);
    }

    #[test]
    fn reconcile_freshness() {
        assert!(tick_is_fresh(60, 0));
        assert!(!tick_is_fresh(61, 0));
        assert!(tick_is_fresh(5, 9));
    }

    #[tokio::test]
    async fn healthz_fails_on_a_held_or_poisoned_lock() {
        let t = test_app();
        let probe = || Request::get("/healthz").body(Body::empty()).unwrap();
        mark_reconcile_tick();
        let (status, headers, body) = raw(&t, Role::Spectator, probe()).await;
        assert_eq!(
            (status, body.as_str()),
            (StatusCode::OK, r#"{"status":"ok"}"#)
        );
        assert_eq!(headers["cache-control"], "no-store");

        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let db = t.app.db.clone();
        let holder = std::thread::spawn(move || {
            let _guard = db.lock().unwrap();
            locked_tx.send(()).unwrap();
            let _ = release_rx.recv();
            panic!("poison the lock on purpose");
        });
        locked_rx.recv().unwrap();
        let started = Instant::now();
        let (status, _, body) = raw(&t, Role::Spectator, probe()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, r#"{"status":"failed"}"#);
        assert!(started.elapsed() < Duration::from_secs(3));

        release_tx.send(()).unwrap();
        assert!(holder.join().is_err());
        let (status, ..) = raw(&t, Role::Spectator, probe()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn readyz_reports_draining() {
        let t = test_app();
        mark_reconcile_tick();
        set_draining(true);
        let (status, body) = send(&t, Role::Spectator, "GET", "/readyz", json!({})).await;
        assert!(is_draining());
        set_draining(false);
        assert!(!is_draining());
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["status"], "not_ready");
        assert_eq!(body["checks"]["draining"], true);
        assert_eq!(body["checks"]["database"], "ok");
        assert_eq!(body["checks"]["storage"], "ok");
        assert_eq!(body["checks"]["workers"], "ok");
        assert!(storage_writable(&t.dir));
        assert!(!storage_writable(&t.dir.join("missing")));
    }

    #[tokio::test]
    async fn checks_are_cached() {
        let cell = CachedCheck::const_new(None);
        let ttl = Duration::from_secs(60);
        assert!(cached(&cell, ttl, async { true }).await);
        assert!(cached(&cell, ttl, async { false }).await);
        assert!(!cached(&cell, Duration::ZERO, async { false }).await);
    }

    #[test]
    fn prometheus_text_format() {
        let metric = |name, kind, value| Metric {
            name,
            kind,
            help: "Help.",
            value,
        };
        assert_eq!(
            render_prometheus(&[
                metric("a_total", "counter", Some(12.0)),
                metric("b", "gauge", None),
                metric("c_bytes", "gauge", Some(5e12)),
                metric("d", "gauge", Some(33.3)),
            ]),
            "# HELP a_total Help.\n# TYPE a_total counter\na_total 12\n\
             # HELP c_bytes Help.\n# TYPE c_bytes gauge\nc_bytes 5000000000000\n\
             # HELP d Help.\n# TYPE d gauge\nd 33.3\n"
        );
    }

    #[tokio::test]
    async fn metrics_require_a_system_manager_unless_public() {
        let t = test_app();
        let get = |token: &str| {
            Request::get("/metrics")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap()
        };
        let (status, ..) = raw(&t, Role::Admin, get("nope")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let manager = {
            let conn = t.app.db.lock().unwrap();
            db::insert_camera(&conn, "c1", "Front", "rtsp://x", true).unwrap();
            db::insert_event(&conn, "c1", "motion", None).unwrap();
            enqueue_webhook_delivery(&conn, None, "http://x.test/", "generic", "{}").unwrap();
            db::insert_user(&conn, "mgr", "h", "manager", true).unwrap()
        };
        let token = t.app.tokens.issue(manager);
        let (status, ..) = raw(&t, Role::Admin, get(&token)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let admin = t.app.tokens.issue(1);
        let (status, headers, body) = raw(&t, Role::Spectator, get(&admin)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            headers["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/plain; version=0.0.4")
        );
        for line in [
            "rcam_cameras_total 1",
            "rcam_cameras_recording 0",
            "rcam_recordings_total 0",
            "rcam_events_total 1",
            "rcam_storage_used_bytes 0",
            "rcam_webhook_deliveries_pending 1",
            "rcam_webhook_deliveries_dead 0",
        ] {
            assert!(body.lines().any(|l| l == line), "{line} missing in {body}");
        }
        assert!(body.contains("\nrcam_uptime_seconds "));

        db::set_setting(&t.app.db.lock().unwrap(), "metrics_public", "true").unwrap();
        let (status, ..) = raw(&t, Role::Spectator, get("nope")).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[test]
    fn webhook_signature() {
        // printf '1700000000.{"a":1}' | openssl dgst -sha256 -hmac secret
        assert_eq!(
            sign_webhook_body("secret", 1_700_000_000, br#"{"a":1}"#),
            "t=1700000000,v1=49f24e537407743fa4a0242bb63b94b9a47ee99cbbe071ccd8a22550ae411686"
        );
        assert_ne!(
            sign_webhook_body("secret", 1, b"x"),
            sign_webhook_body("other", 1, b"x")
        );
    }

    #[test]
    fn extra_presets() {
        let p = json!({ "event": "person", "camera_name": "Front", "detail": "at the door" });
        let f = |preset| format_extra_webhook_preset(preset, &p);
        assert_eq!(
            f("telegram").unwrap(),
            json!({ "text": "person on Front\nat the door" })
        );
        assert_eq!(
            f("gotify").unwrap(),
            json!({ "title": "person on Front", "message": "at the door", "priority": 5 })
        );
        assert_eq!(
            f("pushover").unwrap(),
            json!({ "title": "person on Front", "message": "at the door" })
        );
        assert_eq!(
            f("matrix").unwrap(),
            json!({ "msgtype": "m.text", "body": "person on Front\nat the door" })
        );
        for preset in crate::integrations::WEBHOOK_PRESETS {
            assert_eq!(f(preset), None);
        }
        for preset in EXTRA_WEBHOOK_PRESETS {
            assert!(format_extra_webhook_preset(preset, &Value::Null).is_some());
        }
        // Limits count characters and never split one.
        let long = json!({ "title": "ü".repeat(300), "message": "ü".repeat(5000) });
        let v = format_extra_webhook_preset("pushover", &long).unwrap();
        assert_eq!(v["title"].as_str().unwrap().chars().count(), 250);
        assert_eq!(v["message"].as_str().unwrap().chars().count(), 1024);
        let v = format_extra_webhook_preset("telegram", &long).unwrap();
        assert_eq!(v["text"].as_str().unwrap().chars().count(), 4096);
    }

    fn delivery(preset: &str, url: &str, body: &str) -> Delivery {
        Delivery {
            id: 7,
            url: url.into(),
            preset: preset.into(),
            body: body.into(),
            attempts: 0,
            created_at: "2026-01-02T03:04:05Z".into(),
            target_valid: true,
        }
    }

    #[test]
    fn requests_move_credentials_out_of_the_url() {
        let p = prepare_request(&delivery(
            "telegram",
            "https://push.test/botT/sendMessage?chat_id=-100",
            r#"{"text":"hi"}"#,
        ))
        .unwrap();
        assert_eq!(p.url.as_str(), "https://push.test/botT/sendMessage");
        assert_eq!(
            serde_json::from_str::<Value>(&p.body).unwrap(),
            json!({ "text": "hi", "chat_id": "-100" })
        );

        let p = prepare_request(&delivery(
            "matrix",
            "https://hs.test/_matrix/client/v3/rooms/!r:hs.test/send/m.room.message?access_token=tok",
            "{}",
        ))
        .unwrap();
        assert_eq!(p.method, reqwest::Method::PUT);
        assert_eq!(p.bearer.as_deref(), Some("tok"));
        assert_eq!(
            p.url.as_str(),
            "https://hs.test/_matrix/client/v3/rooms/!r:hs.test/send/m.room.message/rcam-2026-01-02T03:04:05Z-7"
        );

        let p = prepare_request(&delivery("generic", "http://x.test/a?k=v", "raw")).unwrap();
        assert_eq!(
            (p.url.as_str(), p.body.as_str()),
            ("http://x.test/a?k=v", "raw")
        );
        assert!(prepare_request(&delivery("generic", "http://169.254.169.254/", "{}")).is_err());
        assert!(prepare_request(&delivery("generic", "nonsense", "{}")).is_err());
    }

    #[test]
    fn urls_are_masked() {
        assert_eq!(
            mask_url("https://u:p@chat.test:8443/bot123/send?token=abc"),
            "https://chat.test:8443/********"
        );
        assert_eq!(
            mask_url("https://chat.test/?token=abc"),
            "https://chat.test/********"
        );
        assert_eq!(mask_url("https://chat.test"), "https://chat.test/");
        assert_eq!(mask_url("token"), "********");
        assert_eq!(url_host("https://u:p@chat.test/x?token=abc"), "chat.test");
    }

    fn delivery_row(t: &TestApp, id: i64) -> (String, i64, Option<i64>, Option<i64>) {
        t.app
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT status, attempts, last_status, next_attempt_at
                 FROM webhook_deliveries WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap()
    }

    #[tokio::test]
    async fn delivery_is_signed_and_retried() {
        let seen: Arc<Mutex<Vec<(HeaderMap, String)>>> = Arc::default();
        let log = seen.clone();
        let receiver = Router::new().route(
            "/hook",
            post(move |headers: HeaderMap, body: String| async move {
                let mut seen = log.lock().unwrap();
                seen.push((headers, body));
                if seen.len() == 1 {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::OK
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, receiver).await });

        let t = test_app();
        let id = {
            let conn = t.app.db.lock().unwrap();
            enqueue_webhook_delivery(&conn, None, &url, "generic", r#"{"a":1}"#).unwrap()
        };
        let now = Utc::now().timestamp() + 1;
        process_due(&t.app, now).await.unwrap();
        assert_eq!(
            delivery_row(&t, id),
            ("pending".into(), 1, Some(503), Some(now + 10))
        );
        process_due(&t.app, now + 9).await.unwrap();
        assert_eq!(seen.lock().unwrap().len(), 1);
        process_due(&t.app, now + 10).await.unwrap();
        assert_eq!(delivery_row(&t, id), ("sent".into(), 2, Some(200), None));

        let secret = signing_secret(&t.app.db.lock().unwrap()).unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        for (headers, body) in seen.iter() {
            assert_eq!(body, r#"{"a":1}"#);
            assert_eq!(headers["x-rcam-delivery"], id.to_string());
            let signature = headers["x-rcam-signature-256"].to_str().unwrap();
            let ts = signature[2..].split(',').next().unwrap().parse().unwrap();
            assert_eq!(signature, sign_webhook_body(&secret, ts, body.as_bytes()));
        }
    }

    #[test]
    fn backoff_ends_in_dead() {
        let conn = mem();
        let id = enqueue_webhook_delivery(&conn, None, "http://x.test/", "generic", "{}").unwrap();
        let mut d = delivery("generic", "http://x.test/", "{}");
        d.id = id;
        let mut delays = Vec::new();
        for attempts in 0..5 {
            d.attempts = attempts;
            let failed = Err(Failure {
                status: None,
                error: "down".into(),
                permanent: false,
            });
            record_result(&conn, &d, &failed, 1000).unwrap();
            let next: Option<i64> = conn
                .query_row("SELECT next_attempt_at FROM webhook_deliveries", [], |r| {
                    r.get(0)
                })
                .unwrap();
            delays.push(next.map(|n| n - 1000));
        }
        assert_eq!(delays, [Some(10), Some(60), Some(300), Some(1800), None]);
        let status: String = conn
            .query_row("SELECT status FROM webhook_deliveries", [], |r| r.get(0))
            .unwrap();
        assert_eq!(status, "dead");
    }

    #[tokio::test]
    async fn deliveries_api() {
        let t = test_app();
        let url = "http://hook.test/x?token=abc";
        let id = {
            let conn = t.app.db.lock().unwrap();
            let hook = db::insert_webhook_preset(&conn, "Ops", url, false, "generic").unwrap();
            enqueue_webhook_delivery(&conn, Some(hook), url, "generic", "{}").unwrap()
        };
        // The webhook is disabled, so nothing may be sent.
        process_due(&t.app, Utc::now().timestamp() + 1)
            .await
            .unwrap();
        let list = "/api/notifications/deliveries";
        let (status, body) = send(
            &t,
            Role::SiteAdmin,
            "GET",
            &format!("{list}?status=dead&limit=5"),
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body[0]["id"], id);
        assert_eq!(body[0]["status"], "dead");
        assert!(!body.to_string().contains("abc"));

        let retry = format!("{list}/{id}/retry");
        for (role, method, uri, expected) in [
            (
                Role::Manager,
                "GET",
                list.to_string(),
                StatusCode::FORBIDDEN,
            ),
            (Role::Manager, "POST", retry.clone(), StatusCode::FORBIDDEN),
            (
                Role::Admin,
                "GET",
                format!("{list}?status=bogus"),
                StatusCode::BAD_REQUEST,
            ),
            (Role::Admin, "POST", retry.clone(), StatusCode::OK),
            (
                Role::Admin,
                "POST",
                format!("{list}/999/retry"),
                StatusCode::NOT_FOUND,
            ),
        ] {
            let (status, _) = send(&t, role, method, &uri, json!({})).await;
            assert_eq!(status, expected, "{method} {uri}");
        }
        let (status, attempts, ..) = delivery_row(&t, id);
        assert_eq!((status.as_str(), attempts), ("pending", 0));

        let secret_uri = "/api/notifications/signing-secret";
        let (status, _) = send(&t, Role::Manager, "GET", secret_uri, json!({})).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (_, body) = send(&t, Role::Admin, "GET", secret_uri, json!({})).await;
        assert_eq!(body["secret"].as_str().unwrap().len(), 64);
    }

    #[test]
    fn mqtt_connect_bytes() {
        assert_eq!(
            encode_connect("rc", None, Some("ignored"), 30),
            b"\x10\x0e\x00\x04MQTT\x04\x02\x00\x1e\x00\x02rc"
        );
        assert_eq!(
            encode_connect("rc", Some("u"), Some("pw"), 60),
            b"\x10\x15\x00\x04MQTT\x04\xc2\x00\x3c\x00\x02rc\x00\x01u\x00\x02pw"
        );
    }

    #[test]
    fn mqtt_publish_bytes() {
        assert_eq!(
            encode_publish("a/b", b"hi", false),
            b"\x30\x07\x00\x03a/bhi"
        );
        assert_eq!(encode_publish("a/b", b"", true), b"\x31\x05\x00\x03a/b");
        // Remaining-length boundaries; topic "t" adds 3 bytes.
        for (remaining, header) in [
            (127, &[0x7f][..]),
            (128, &[0x80, 0x01]),
            (16_383, &[0xff, 0x7f]),
            (16_384, &[0x80, 0x80, 0x01]),
        ] {
            let p = encode_publish("t", &vec![0; remaining - 3], false);
            assert_eq!(&p[1..=header.len()], header);
            assert_eq!(p.len(), 1 + header.len() + remaining);
        }
    }

    #[test]
    fn mqtt_other_packets() {
        assert_eq!(
            encode_subscribe(10, "a/#"),
            b"\x82\x08\x00\x0a\x00\x03a/#\x00"
        );
        assert_eq!(encode_pingreq(), [0xC0, 0x00]);
        let p = encode_home_discovery("ha", "rcam", "c/1", "Front", "motion");
        assert_eq!(p[0], 0x31);
        let text = String::from_utf8_lossy(&p);
        assert!(text.contains("ha/binary_sensor/rcam_c_1/motion/config{"));
        let config: Value = serde_json::from_str(&text[text.find('{').unwrap()..]).unwrap();
        assert_eq!(config["state_topic"], "rcam/camera/c_1/state/motion");
        assert_eq!(config["unique_id"], "rcam_c_1_motion");
        assert_eq!(config["device_class"], "motion");
        assert_eq!(config["device"]["name"], "Front");
    }

    #[test]
    fn mqtt_settings_validation() {
        let valid = MqttSettings {
            enabled: true,
            host: "broker.lan".into(),
            ..Default::default()
        };
        let check = |change: fn(&mut MqttSettings)| {
            let mut s = valid.clone();
            change(&mut s);
            validate_mqtt(s)
        };
        assert!(check(|_| {}).is_ok());
        assert!(check(|s| s.host = "::1".into()).is_ok());
        assert!(check(|s| s.host = "[::1]".into()).is_ok());
        assert!(check(|s| s.base_topic = "home/rcam".into()).is_ok());
        assert!(validate_mqtt(MqttSettings::default()).is_ok());
        assert!(check(|s| s.host.clear()).is_err());
        assert!(check(|s| s.host = "http://broker".into()).is_err());
        assert!(check(|s| s.host = "broker:1883".into()).is_err());
        assert!(check(|s| s.host = "169.254.169.254".into()).is_err());
        assert!(check(|s| s.tls = true).is_err());
        assert!(check(|s| s.port = 0).is_err());
        assert!(check(|s| s.client_id = "has space".into()).is_err());
        for topic in ["", "a/#", "+", "/a", "a/", "a\0"] {
            let mut s = valid.clone();
            s.base_topic = topic.into();
            assert!(validate_mqtt(s).is_err(), "{topic:?}");
        }
        let anonymous = check(|s| s.password = "pw".into()).unwrap();
        assert_eq!(anonymous.password, "");
    }

    async fn read_packet(s: &mut tokio::net::TcpStream) -> (u8, Vec<u8>) {
        let first = s.read_u8().await.unwrap();
        let (mut len, mut shift) = (0usize, 0);
        loop {
            let b = s.read_u8().await.unwrap();
            len |= usize::from(b & 0x7f) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                break;
            }
        }
        let mut body = vec![0; len];
        s.read_exact(&mut body).await.unwrap();
        (first, body)
    }

    #[tokio::test]
    async fn mqtt_api_against_a_fake_broker() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let broker = tokio::spawn(async move {
            let mut published = Vec::new();
            for code in [0u8, 0, 5] {
                let (mut s, _) = listener.accept().await.unwrap();
                assert_eq!(read_packet(&mut s).await.0, 0x10);
                s.write_all(&[0x20, 0x02, 0x00, code]).await.unwrap();
                if code != 0 {
                    continue;
                }
                loop {
                    match read_packet(&mut s).await {
                        (0xC0, _) => s.write_all(&[0xD0, 0x00]).await.unwrap(),
                        (0xE0, _) => break,
                        p => published.push(p),
                    }
                }
            }
            published
        });

        let t = test_app();
        let uri = "/api/integrations/mqtt";
        let settings = json!({
            "enabled": true, "host": "127.0.0.1", "port": port,
            "username": "u", "password": "pw-secret",
        });
        let (status, _) = send(&t, Role::Manager, "PUT", uri, settings.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, body) = send(&t, Role::Admin, "PUT", uri, settings).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["password"], crate::api::SECRET_MASK);
        // Saving the masked form keeps the stored password.
        let (_, body) = send(&t, Role::Admin, "PUT", uri, body).await;
        let (_, read) = send(&t, Role::Admin, "GET", uri, json!({})).await;
        assert_eq!(body, read);
        let stored: MqttSettings =
            db::get_json_setting(&t.app.db.lock().unwrap(), "mqtt_settings").unwrap();
        assert_eq!(stored.password, "pw-secret");

        let test_uri = "/api/integrations/mqtt/test";
        let (status, body) = send(&t, Role::Admin, "POST", test_uri, json!({})).await;
        assert_eq!(
            (status, &body["topic"]),
            (StatusCode::OK, &json!("rcam/test"))
        );
        let alert = json!({ "event": "person", "camera_id": "c1", "camera_name": "Front" });
        mqtt_publish_alert(&t.app, &alert).await;
        let (status, body) = send(&t, Role::Admin, "POST", test_uri, json!({})).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(body["error"].as_str().unwrap().contains("password"));

        let published = broker.await.unwrap();
        let topics: Vec<(u8, String)> = published
            .iter()
            .map(|(first, body)| {
                let n = usize::from(u16::from_be_bytes([body[0], body[1]]));
                (*first, String::from_utf8(body[2..2 + n].to_vec()).unwrap())
            })
            .collect();
        assert_eq!(
            topics,
            [
                (0x30, "rcam/test".to_string()),
                (
                    0x31,
                    "homeassistant/binary_sensor/rcam_c1/person/config".into()
                ),
                (0x30, "rcam/camera/c1/event".into()),
                (0x30, "rcam/camera/c1/state/person".into()),
            ]
        );
    }

    #[test]
    fn holidays_match_exact_and_yearly_dates() {
        let conn = mem();
        for (date, name) in [
            ("12-25", "Yearly"),
            ("2027-12-25", "Special"),
            ("2026-08-03", "Closure"),
        ] {
            conn.execute(
                "INSERT INTO holidays (date, name) VALUES (?1, ?2)",
                params![date, name],
            )
            .unwrap();
        }
        let name = |d| is_holiday(&conn, d);
        assert_eq!(name("2026-12-25").as_deref(), Some("Yearly"));
        assert_eq!(name("2027-12-25").as_deref(), Some("Special"));
        assert_eq!(name("2026-08-03").as_deref(), Some("Closure"));
        assert_eq!(name("2027-08-03"), None);
        assert_eq!(name("12-25"), None);
        assert_eq!(name("garbage-12-25"), None);
        assert_eq!(name("ü"), None);
    }

    #[test]
    fn holiday_dates() {
        for ok in ["2026-12-25", "12-25", "02-29", "2028-02-29"] {
            assert!(valid_holiday_date(ok), "{ok}");
        }
        for no in [
            "2026-02-29",
            "13-01",
            "1-1",
            "2026-1-05",
            "",
            "12/25",
            "+2026-1-5",
        ] {
            assert!(!valid_holiday_date(no), "{no}");
        }
    }

    #[tokio::test]
    async fn holidays_api() {
        let t = test_app();
        let uri = "/api/schedules/holidays";
        let body = json!({ "date": "01-01", "name": " New Year " });
        let (status, _) = send(&t, Role::Manager, "POST", uri, body.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, created) = send(&t, Role::Admin, "POST", uri, body.clone()).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(created["name"], "New Year");
        assert_eq!(created["recurring"], true);
        let (status, _) = send(&t, Role::Admin, "POST", uri, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, list) = send(&t, Role::Spectator, "GET", uri, json!({})).await;
        assert_eq!((status, list), (StatusCode::OK, json!([created])));
        let item = format!("{uri}/{}", created["id"]);
        let (status, _) = send(&t, Role::Admin, "DELETE", &item, json!({})).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, _) = send(&t, Role::Admin, "DELETE", &item, json!({})).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[test]
    fn suppression_by_time_scope_and_state() {
        let conn = mem();
        conn.execute_batch(
            "CREATE TABLE cameras (id TEXT, group_id TEXT);
             INSERT INTO cameras VALUES ('a', NULL), ('g', 'grp');",
        )
        .unwrap();
        let set = |scope: &str, ids: &str, enabled: bool| {
            conn.execute_batch("DELETE FROM maintenance_windows")
                .unwrap();
            conn.execute(
                "INSERT INTO maintenance_windows (name, scope, camera_ids, group_id, start_at,
                    end_at, enabled, created_by, created_at)
                 VALUES ('w', ?1, ?2, 'grp', '2027-01-05T20:00:00Z', '2027-01-05T22:00:00Z', ?3, 'x', 'x')",
                params![scope, ids, enabled],
            )
            .unwrap();
        };
        let at = |h, m| Utc.with_ymd_and_hms(2027, 1, 5, h, m, 0).unwrap();
        assert!(!is_suppressed(&conn, Some("a"), at(21, 0)));

        set("all", "[]", true);
        assert!(!is_suppressed(&conn, Some("a"), at(19, 59)));
        assert!(is_suppressed(&conn, Some("a"), at(20, 0)));
        assert!(is_suppressed(&conn, None, at(21, 59)));
        assert!(!is_suppressed(&conn, Some("a"), at(22, 0)));

        set("all", "[]", false);
        assert!(!is_suppressed(&conn, Some("a"), at(21, 0)));

        set("cameras", r#"["a"]"#, true);
        assert!(is_suppressed(&conn, Some("a"), at(21, 0)));
        assert!(!is_suppressed(&conn, Some("g"), at(21, 0)));
        assert!(!is_suppressed(&conn, None, at(21, 0)));

        set("group", "[]", true);
        assert!(is_suppressed(&conn, Some("g"), at(21, 0)));
        assert!(!is_suppressed(&conn, Some("a"), at(21, 0)));

        // Weekly: Wednesday 09:30-10:00 server local time.
        let mut digits = vec![b'0'; schedule::SCHEDULE_LEN];
        digits[schedule::slot_index(2, 9 * 60 + 30)] = b'1';
        set("all", "[]", true);
        conn.execute(
            "UPDATE maintenance_windows SET start_at = NULL, end_at = NULL, schedule = ?1",
            params![String::from_utf8(digits).unwrap()],
        )
        .unwrap();
        let local = |h, m| {
            Local
                .with_ymd_and_hms(2026, 12, 23, h, m, 0)
                .unwrap()
                .with_timezone(&Utc)
        };
        assert!(is_suppressed(&conn, Some("a"), local(9, 45)));
        assert!(!is_suppressed(&conn, Some("a"), local(10, 0)));

        // Neither times nor schedule must not mean "always".
        conn.execute("UPDATE maintenance_windows SET schedule = ''", [])
            .unwrap();
        assert!(!is_suppressed(&conn, Some("a"), local(9, 45)));
    }

    #[tokio::test]
    async fn maintenance_windows_api() {
        let t = test_app();
        db::insert_camera(&t.app.db.lock().unwrap(), "c1", "Front", "rtsp://x", true).unwrap();
        let uri = "/api/maintenance-windows";
        let start = Utc::now() - chrono::Duration::hours(1);
        let window = |hours: i64| {
            json!({
                "name": "Switch swap", "scope": "cameras", "camera_ids": ["c1"],
                "start_at": start.to_rfc3339(),
                "end_at": (start + chrono::Duration::hours(hours)).to_rfc3339(),
            })
        };
        let with = |key: &str, value: Value| {
            let mut w = window(2);
            w[key] = value;
            w
        };
        for invalid in [
            window(0),
            window(24 * 31),
            with("camera_ids", json!([])),
            with("camera_ids", json!(["typo"])),
            with("scope", json!("everything")),
            with("scope", json!("group")),
            with("end_at", Value::Null),
            with("start_at", json!("tomorrow")),
            with("schedule", json!("1".repeat(336))),
            with("name", json!(" ")),
        ] {
            let (status, _) = send(&t, Role::Admin, "POST", uri, invalid.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{invalid}");
        }
        let (status, _) = send(&t, Role::Manager, "POST", uri, window(2)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, created) = send(&t, Role::Admin, "POST", uri, window(2)).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(created["active"], true);
        assert!(is_suppressed(
            &t.app.db.lock().unwrap(),
            Some("c1"),
            Utc::now()
        ));

        let (_, list) = send(&t, Role::Manager, "GET", uri, json!({})).await;
        assert_eq!(list, json!([created]));
        let (status, _) = send(&t, Role::Spectator, "GET", uri, json!({})).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let item = format!("{uri}/{}", created["id"]);
        let (status, _) = send(&t, Role::Admin, "DELETE", &item, json!({})).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(!is_suppressed(
            &t.app.db.lock().unwrap(),
            Some("c1"),
            Utc::now()
        ));
    }

    #[tokio::test]
    async fn openapi_is_consistent() {
        let t = test_app();
        let (status, doc) = send(&t, Role::Spectator, "GET", "/api/openapi.json", json!({})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(doc["openapi"], "3.1.0");
        let paths = doc["paths"].as_object().unwrap();
        assert_eq!(paths.len(), API_PATHS.len(), "duplicate path");
        let mut ids = std::collections::HashSet::new();
        for (path, item) in paths {
            let declared = item["parameters"].as_array().map_or(0, Vec::len);
            assert_eq!(path.matches('{').count(), declared, "{path}");
            for method in ["get", "post", "put", "delete"] {
                if let Some(op) = item.get(method) {
                    let id = op["operationId"].as_str().unwrap().to_string();
                    assert!(ids.insert(id), "duplicate operationId in {path}");
                    assert!(op["responses"]["default"].is_object());
                }
            }
        }
        assert_eq!(paths["/api/login"]["post"]["security"], json!([]));
        assert!(paths["/api/cameras"]["get"].get("security").is_none());
        assert!(doc["components"]["responses"]["Error"].is_object());
    }
}
