//! Host and recording health metrics (`GET /api/health/metrics`).

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::routing::get;
use axum::{Extension, Json, Router};
use rusqlite::{Connection, params};
use serde::Serialize;
use serde_json::{Value, json};

use crate::api::{ApiError, AppState, require_cap};
use crate::auth::AuthUser;
use crate::db;

const GIB: u64 = 1024 * 1024 * 1024;
const TOOL_TIMEOUT: Duration = Duration::from_secs(5);
const CPU_SAMPLE_INTERVAL: Duration = Duration::from_millis(200);

// ---- /proc parsing ----

/// Cumulative CPU jiffies since boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuSample {
    pub total: u64,
    pub idle: u64,
}

pub fn parse_proc_stat(text: &str) -> Option<CpuSample> {
    let line = text.lines().find_map(|l| l.strip_prefix("cpu "))?;
    // Only the first 8 columns: guest time is already included in user/nice.
    let v = line
        .split_whitespace()
        .take(8)
        .map(|n| n.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    Some(CpuSample {
        total: v.iter().sum(),
        // idle + iowait (absent on very old kernels)
        idle: v.get(3)? + v.get(4).unwrap_or(&0),
    })
}

/// Busy share between two samples, 0.0..=100.0.
pub fn cpu_percent(prev: CpuSample, curr: CpuSample) -> f64 {
    let total = curr.total.saturating_sub(prev.total);
    if total == 0 {
        return 0.0;
    }
    // iowait may decrease, so the idle delta is not guaranteed to be sane.
    let idle = curr.idle.saturating_sub(prev.idle).min(total);
    round1((total - idle) as f64 * 100.0 / total as f64)
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

/// `(used_bytes, total_bytes)`.
pub fn parse_proc_meminfo(text: &str) -> Option<(u64, u64)> {
    let field = |name: &str| -> Option<u64> {
        let rest = text
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))?;
        let kib: u64 = rest.split_whitespace().next()?.parse().ok()?;
        kib.checked_mul(1024)
    };
    let total = field("MemTotal")?;
    let available = field("MemAvailable").or_else(|| {
        Some(field("MemFree")? + field("Buffers").unwrap_or(0) + field("Cached").unwrap_or(0))
    })?;
    Some((total.saturating_sub(available), total))
}

pub fn parse_proc_uptime(text: &str) -> Option<u64> {
    text.split_whitespace()
        .next()?
        .split('.')
        .next()?
        .parse()
        .ok()
}

// ---- storage ----

/// Days until the given space is filled at the last 24 h's write rate.
pub fn estimated_retention_days(free_or_remaining_bytes: u64, bytes_last_24h: u64) -> Option<f64> {
    (bytes_last_24h > 0).then(|| round1(free_or_remaining_bytes as f64 / bytes_last_24h as f64))
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Usage {
    count: u64,
    bytes: u64,
    bytes_24h: u64,
}

/// Recording totals per camera id; `since` is a UTC `YYYY-MM-DDTHH:MM:SS` prefix.
fn camera_usage(conn: &Connection, since: &str) -> rusqlite::Result<HashMap<String, Usage>> {
    let mut stmt = conn.prepare(
        "SELECT camera_id, COUNT(*), SUM(size), SUM(CASE WHEN started_at >= ?1 THEN size ELSE 0 END)
         FROM recordings GROUP BY camera_id",
    )?;
    stmt.query_map(params![since], |r| {
        Ok((
            r.get(0)?,
            Usage {
                count: r.get::<_, i64>(1)? as u64,
                bytes: r.get::<_, i64>(2)? as u64,
                bytes_24h: r.get::<_, i64>(3)? as u64,
            },
        ))
    })?
    .collect()
}

/// Available bytes from `df -P -k` output.
fn parse_df_available(text: &str) -> Option<u64> {
    let kib: u64 = text
        .lines()
        .nth(1)?
        .split_whitespace()
        .nth(3)?
        .parse()
        .ok()?;
    kib.checked_mul(1024)
}

// ---- external tools ----

/// Stdout of an optional host tool; `None` if it is missing or times out.
/// The exit status is ignored: smartctl sets status bits for failing disks.
async fn run_tool(program: &str, args: &[&str]) -> Option<String> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args).stdin(Stdio::null()).kill_on_drop(true);
    let out = tokio::time::timeout(TOOL_TIMEOUT, cmd.output())
        .await
        .ok()?
        .ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SmartDisk {
    pub device: String,
    pub model: String,
    pub healthy: bool,
    pub temperature_c: Option<i64>,
    pub power_on_hours: Option<u64>,
}

/// `None` when the output carries no health verdict (e.g. permission denied or
/// SMART unsupported), so an unreadable disk is never reported as healthy.
pub fn parse_smartctl_json(raw: &str, device: &str) -> Option<SmartDisk> {
    let v: Value = serde_json::from_str(raw).ok()?;
    Some(SmartDisk {
        device: device.to_string(),
        model: v["model_name"]
            .as_str()
            .or_else(|| v["scsi_model_name"].as_str())
            .unwrap_or("unknown")
            .to_string(),
        healthy: v["smart_status"]["passed"].as_bool()?,
        temperature_c: v["temperature"]["current"].as_i64(),
        power_on_hours: v["power_on_time"]["hours"].as_u64(),
    })
}

async fn smart_disks() -> Vec<SmartDisk> {
    // --scan-open (unlike --scan) reports the real type of SATA disks.
    let Some(scan) = run_tool("smartctl", &["--json", "--scan-open"]).await else {
        return Vec::new();
    };
    let scan: Value = serde_json::from_str(&scan).unwrap_or_default();
    let devices = scan["devices"].as_array().cloned().unwrap_or_default();
    futures::future::join_all(devices.iter().map(probe_disk))
        .await
        .into_iter()
        .flatten()
        .collect()
}

/// `scanned` is one entry of smartctl's `devices` scan list.
async fn probe_disk(scanned: &Value) -> Option<SmartDisk> {
    let name = scanned["name"].as_str()?;
    let mut args = vec!["--json", "-a"];
    if let Some(kind) = scanned["type"].as_str() {
        args.extend(["-d", kind]);
    }
    args.push(name);
    parse_smartctl_json(&run_tool("smartctl", &args).await?, name)
}

// ---- handler ----

async fn read_proc<T>(path: &str, parse: fn(&str) -> Option<T>) -> Option<T> {
    parse(&tokio::fs::read_to_string(path).await.ok()?)
}

async fn current_cpu() -> Option<f64> {
    let prev = read_proc("/proc/stat", parse_proc_stat).await?;
    tokio::time::sleep(CPU_SAMPLE_INTERVAL).await;
    let curr = read_proc("/proc/stat", parse_proc_stat).await?;
    Some(cpu_percent(prev, curr))
}

/// Restricted to system managers: it exposes host disks and every camera.
async fn metrics(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
) -> Result<Json<Value>, ApiError> {
    require_cap(&user, user.role.can_manage_system(), "system health")?;

    let dir = app.cfg.recordings_dir();
    let dir_arg = dir.to_string_lossy().into_owned();
    let df_args = ["-P", "-k", "--", dir_arg.as_str()];
    let (cpu, memory, uptime, disks, df, disk_usage) = tokio::join!(
        current_cpu(),
        read_proc("/proc/meminfo", parse_proc_meminfo),
        read_proc("/proc/uptime", parse_proc_uptime),
        smart_disks(),
        run_tool("df", &df_args),
        tokio::task::spawn_blocking(move || crate::api::dir_size(&dir)),
    );
    let disk_usage = disk_usage.map_err(anyhow::Error::from)?;
    let (memory_used, memory_total) = memory.unwrap_or((0, 0));

    let since = (chrono::Utc::now() - chrono::Duration::hours(24))
        .format("%Y-%m-%dT%H:%M:%S")
        .to_string();
    let (cameras, usage) = {
        let conn = app.db.lock().unwrap();
        (db::list_cameras(&conn)?, camera_usage(&conn, &since)?)
    };

    // Without a configured budget the free space of the volume is the limit.
    let max_storage = app.cfg.max_storage_gb.saturating_mul(GIB);
    let remaining = if max_storage > 0 {
        Some(max_storage.saturating_sub(disk_usage))
    } else {
        df.as_deref().and_then(parse_df_available)
    };
    let total_24h: u64 = usage.values().map(|u| u.bytes_24h).sum();
    let shared_days = remaining.and_then(|b| estimated_retention_days(b, total_24h));

    let cameras: Vec<Value> = cameras
        .iter()
        .map(|c| {
            let u = usage.get(&c.id).copied().unwrap_or_default();
            // A quota limits only its camera; otherwise all cameras fill the
            // shared space together.
            let days = match c.quota_gb.filter(|q| *q > 0) {
                Some(q) => estimated_retention_days(
                    (q as u64).saturating_mul(GIB).saturating_sub(u.bytes),
                    u.bytes_24h,
                ),
                None => shared_days.filter(|_| u.bytes_24h > 0),
            };
            json!({
                "id": c.id,
                "name": c.name,
                "running": app.recorder.is_running(&c.id),
                "motion_running": app.motion.is_running(&c.id),
                "recording_count": u.count,
                "bytes": u.bytes,
                "bytes_24h": u.bytes_24h,
                "retention_days": days,
            })
        })
        .collect();

    Ok(Json(json!({
        "cpu_pct": cpu,
        "memory_used_bytes": memory_used,
        "memory_total_bytes": memory_total,
        "uptime_seconds": uptime,
        "disk_usage_bytes": disk_usage,
        "max_storage_bytes": max_storage,
        "total_recordings": usage.values().map(|u| u.count).sum::<u64>(),
        "estimated_retention_days": shared_days,
        "cameras": cameras,
        "smart_disks": disks,
    })))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route("/api/health/metrics", get(metrics))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Role;

    #[test]
    fn proc_stat_uses_aggregate_line() {
        let text = "cpu  100 5 50 800 40 3 2 0 90 0\ncpu0 1 1 1 1 1 1 1 1 1 1\nintr 5\n";
        assert_eq!(
            parse_proc_stat(text),
            Some(CpuSample {
                total: 1000,
                idle: 840
            })
        );
        assert_eq!(parse_proc_stat("cpu0 1 2 3 4\n"), None);
        assert_eq!(parse_proc_stat("cpu  1 2\n"), None);
        assert_eq!(parse_proc_stat("cpu  1 x 3 4\n"), None);
        assert_eq!(parse_proc_stat(""), None);
    }

    #[test]
    fn cpu_percent_is_rounded_and_bounded() {
        let s = |total, idle| CpuSample { total, idle };
        assert_eq!(cpu_percent(s(1000, 800), s(1300, 1000)), 33.3);
        assert_eq!(cpu_percent(s(0, 0), s(100, 0)), 100.0);
        assert_eq!(cpu_percent(s(0, 0), s(100, 100)), 0.0);
        assert_eq!(cpu_percent(s(100, 50), s(100, 50)), 0.0);
        // Counters going backwards or idle outrunning total.
        assert_eq!(cpu_percent(s(100, 50), s(50, 20)), 0.0);
        assert_eq!(cpu_percent(s(0, 0), s(10, 20)), 0.0);
        assert_eq!(cpu_percent(s(0, 50), s(10, 20)), 100.0);
    }

    #[test]
    fn meminfo_prefers_available() {
        let text = "MemTotal: 1000 kB\nMemFree: 100 kB\nMemAvailable: 600 kB\nBuffers: 50 kB\nCached: 150 kB\n";
        assert_eq!(parse_proc_meminfo(text), Some((400 * 1024, 1000 * 1024)));
    }

    #[test]
    fn meminfo_falls_back_to_free_buffers_cached() {
        let text = "MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 150 kB\nSwapCached: 9 kB\n";
        assert_eq!(parse_proc_meminfo(text), Some((700 * 1024, 1000 * 1024)));
        assert_eq!(parse_proc_meminfo("MemTotal: 1000 kB\n"), None);
        assert_eq!(parse_proc_meminfo(""), None);
    }

    #[test]
    fn uptime_is_truncated_to_seconds() {
        assert_eq!(parse_proc_uptime("12345.67 99999.01\n"), Some(12345));
        assert_eq!(parse_proc_uptime(""), None);
        assert_eq!(parse_proc_uptime("abc"), None);
    }

    #[test]
    fn retention_estimate() {
        assert_eq!(estimated_retention_days(1000, 300), Some(3.3));
        assert_eq!(estimated_retention_days(0, 300), Some(0.0));
        assert_eq!(estimated_retention_days(1000, 0), None);
    }

    #[test]
    fn df_available_column() {
        let text = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 600 40% /data\n";
        assert_eq!(parse_df_available(text), Some(600 * 1024));
        assert_eq!(parse_df_available(""), None);
    }

    #[test]
    fn smartctl_output() {
        let raw = r#"{"model_name":"Disk X","smart_status":{"passed":true},
            "temperature":{"current":37},"power_on_time":{"hours":1234}}"#;
        assert_eq!(
            parse_smartctl_json(raw, "/dev/sda"),
            Some(SmartDisk {
                device: "/dev/sda".into(),
                model: "Disk X".into(),
                healthy: true,
                temperature_c: Some(37),
                power_on_hours: Some(1234),
            })
        );
        let failing = parse_smartctl_json(r#"{"smart_status":{"passed":false}}"#, "d").unwrap();
        assert!(!failing.healthy);
        assert_eq!(failing.model, "unknown");
        assert_eq!(failing.temperature_c, None);
        assert_eq!(failing.power_on_hours, None);
        // No verdict must not turn into "healthy".
        assert_eq!(parse_smartctl_json(r#"{"model_name":"X"}"#, "d"), None);
        assert_eq!(parse_smartctl_json("not json", "d"), None);
    }

    #[test]
    fn usage_is_grouped_and_windowed() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE recordings (camera_id TEXT, size INTEGER, started_at TEXT);
             INSERT INTO recordings VALUES
               ('a', 10, '2026-01-01T00:00:00Z'),
               ('a', 20, '2026-01-02T12:00:00Z'),
               ('a', 40, '2026-01-02T12:00:01.5+00:00'),
               ('b', 5, '2026-01-01T00:00:00Z');",
        )
        .unwrap();
        let usage = camera_usage(&conn, "2026-01-02T12:00:00").unwrap();
        assert_eq!(
            usage["a"],
            Usage {
                count: 3,
                bytes: 70,
                bytes_24h: 60
            }
        );
        assert_eq!(usage["b"].bytes_24h, 0);
    }

    #[tokio::test]
    async fn metrics_require_system_capability() {
        let dir = std::env::temp_dir().join(format!("rcam-health-test-{}", uuid::Uuid::new_v4()));
        let dir_toml = dir.to_string_lossy().replace('\\', "/");
        let cfg = toml::from_str(&format!(
            "admin_password = \"adminpass123\"\ndata_dir = \"{dir_toml}\"\nffmpeg_path = \"ffmpeg\""
        ))
        .unwrap();
        let (app, _rx) = AppState::new(cfg).unwrap();
        let call = |role| {
            metrics(
                State(app.clone()),
                Extension(AuthUser {
                    id: 1,
                    username: "u".into(),
                    role,
                }),
            )
        };
        for role in [Role::Spectator, Role::Manager] {
            assert!(matches!(call(role).await, Err(ApiError::Forbidden(_))));
        }
        let Json(body) = call(Role::Admin).await.unwrap();
        assert_eq!(body["total_recordings"], 0);
        assert!(body["estimated_retention_days"].is_null());
        assert!(body["smart_disks"].is_array());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
