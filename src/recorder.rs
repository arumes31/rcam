use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use rusqlite::Connection;
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

use crate::db;

struct CamTask {
    stop: CancellationToken,
    handle: tokio::task::JoinHandle<()>,
}

/// Supervises one ffmpeg recording process per camera: starts on demand,
/// restarts with exponential backoff, stops on cancel.
pub struct RecorderManager {
    ffmpeg_path: String,
    segment_seconds: u32,
    data_dir: PathBuf,
    db: Arc<Mutex<Connection>>,
    tasks: Mutex<HashMap<String, CamTask>>,
}

impl RecorderManager {
    pub fn new(
        ffmpeg_path: String,
        segment_seconds: u32,
        data_dir: PathBuf,
        db: Arc<Mutex<Connection>>,
    ) -> Self {
        RecorderManager {
            ffmpeg_path,
            segment_seconds,
            data_dir,
            db,
            tasks: Mutex::new(HashMap::new()),
        }
    }

    /// Start recording for a camera (idempotent).
    pub fn start(self: &Arc<Self>, camera_id: &str, rtsp_url: &str) {
        let mut tasks = self.tasks.lock().unwrap();
        if tasks.contains_key(camera_id) {
            return;
        }
        let stop = CancellationToken::new();
        let this = self.clone();
        let id = camera_id.to_string();
        let url = rtsp_url.to_string();
        let stop_for_task = stop.clone();
        let handle = tokio::spawn(async move {
            this.run_loop(id, url, stop_for_task).await;
        });
        tasks.insert(camera_id.to_string(), CamTask { stop, handle });
    }

    /// Stop recording for a camera (idempotent). The ffmpeg process is killed
    /// by the supervised task itself when it observes the cancellation.
    pub fn stop(&self, camera_id: &str) {
        if let Some(task) = self.tasks.lock().unwrap().remove(camera_id) {
            task.stop.cancel();
        }
    }

    /// Cancel everything and wait briefly for clean exit (server shutdown).
    pub async fn shutdown(&self) {
        let tasks: Vec<CamTask> = self.tasks.lock().unwrap().drain().map(|(_, t)| t).collect();
        for t in &tasks {
            t.stop.cancel();
        }
        for t in tasks {
            let _ = tokio::time::timeout(Duration::from_secs(5), t.handle).await;
        }
    }

    pub fn is_running(&self, camera_id: &str) -> bool {
        self.tasks.lock().unwrap().contains_key(camera_id)
    }

    async fn run_loop(&self, camera_id: String, rtsp_url: String, stop: CancellationToken) {
        let dir = self.data_dir.join("recordings").join(&camera_id);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            db::insert_event(
                &self.db.lock().unwrap(),
                &camera_id,
                "recorder_error",
                Some(&format!("cannot create {}: {e}", dir.display())),
            )
            .ok();
            return;
        }
        db::insert_event(&self.db.lock().unwrap(), &camera_id, "recorder_start", None).ok();

        let mut backoff = Duration::from_secs(1);
        loop {
            if stop.is_cancelled() {
                break;
            }
            let started = std::time::Instant::now();
            let pattern = dir.join("%Y%m%d-%H%M%S.mp4");
            let mut child = Command::new(&self.ffmpeg_path)
                .args([
                    "-hide_banner",
                    "-loglevel",
                    "warning",
                    "-rtsp_transport",
                    "tcp",
                    "-i",
                    &rtsp_url,
                    "-map",
                    "0",
                    "-c",
                    "copy",
                    "-f",
                    "segment",
                    "-segment_time",
                    &self.segment_seconds.to_string(),
                    "-reset_timestamps",
                    "1",
                    "-strftime",
                    "1",
                ])
                .arg(pattern.to_string_lossy().to_string())
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn();

            let mut stderr_task = None;
            match &mut child {
                Ok(c) => {
                    if let Some(stderr) = c.stderr.take() {
                        stderr_task = Some(tokio::spawn(async move {
                            use tokio::io::{AsyncBufReadExt, BufReader};
                            let mut lines = BufReader::new(stderr).lines();
                            let mut captured = Vec::new();
                            while let Ok(Some(line)) = lines.next_line().await {
                                if captured.len() < 20 {
                                    captured.push(line);
                                }
                            }
                            captured.join("\n")
                        }));
                    }
                }
                Err(e) => {
                    db::insert_event(
                        &self.db.lock().unwrap(),
                        &camera_id,
                        "recorder_error",
                        Some(&format!("ffmpeg spawn failed: {e}")),
                    )
                    .ok();
                    // permanent misconfiguration (missing binary): give up
                    break;
                }
            }

            let status = match child.as_mut() {
                Ok(c) => {
                    tokio::select! {
                        s = c.wait() => s.ok(),
                        _ = stop.cancelled() => {
                            let _ = c.start_kill();
                            let _ = c.wait().await;
                            None
                        }
                    }
                }
                Err(_) => None,
            };
            if let Some(t) = stderr_task
                && let Ok(msg) = t.await
                    && !msg.is_empty() {
                        tracing::debug!(camera = %camera_id, "ffmpeg: {msg}");
                    }

            if stop.is_cancelled() {
                break;
            }

            let ok = matches!(status, Some(s) if s.success());
            let detail = if ok {
                format!("ffmpeg exited cleanly after {}", started.elapsed().as_secs())
            } else {
                format!("ffmpeg exited (status {status:?}) after {}", started.elapsed().as_secs())
            };
            db::insert_event(
                &self.db.lock().unwrap(),
                &camera_id,
                if ok { "recorder_exit" } else { "recorder_error" },
                Some(&detail),
            )
            .ok();

            // Fast exits (bad URL, auth failure) back off exponentially;
            // sessions that lasted a while reset the backoff.
            if started.elapsed() < Duration::from_secs(30) {
                backoff = (backoff * 2).min(Duration::from_secs(60));
            } else {
                backoff = Duration::from_secs(1);
            }
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                _ = stop.cancelled() => break,
            }
        }
        db::insert_event(&self.db.lock().unwrap(), &camera_id, "recorder_stop", None).ok();
        tracing::info!(camera = %camera_id, "recorder stopped");
    }
}

/// Index finished segment files into the database. Skips files modified within
/// `grace_secs` (ffmpeg may still be writing the newest segment).
///
/// shortcut: segment start times come from filenames, not container parsing;
/// upgrade to ffprobe metadata if cameras ever produce non-strftime names.
pub fn scan_camera_recordings(dir: &Path, camera_id: &str, conn: &Connection, grace_secs: u64) -> Result<usize> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Ok(0),
    };
    let mut inserted = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("mp4") {
            continue;
        }
        if !db::file_is_settled(&path, grace_secs) {
            continue;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let started = db::started_at_from_filename(&name).unwrap_or_else(|| {
            mtime_rfc3339(&path).unwrap_or_else(|| chrono::Utc::now().to_rfc3339())
        });
        let rel = format!("recordings/{camera_id}/{name}");
        if db::insert_recording(conn, camera_id, &rel, size, &started)? {
            inserted += 1;
        }
    }
    Ok(inserted)
}

fn mtime_rfc3339(path: &Path) -> Option<String> {
    let t = db::file_mtime(path)?;
    let dt = chrono::DateTime::<chrono::Utc>::from(t);
    Some(dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_indexes_mp4_only_and_dedupes() {
        let tmp = std::env::temp_dir().join(format!("rcam-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("20260101-000000.mp4"), vec![0u8; 10]).unwrap();
        std::fs::write(tmp.join("20260101-000100.mp4"), vec![0u8; 20]).unwrap();
        std::fs::write(tmp.join("notes.txt"), b"ignore me").unwrap();
        // make files "settled" by touching old mtime is platform-dependent;
        // grace_secs=0 makes everything eligible
        let conn = db::open(Path::new(":memory:")).unwrap();
        let n = scan_camera_recordings(&tmp, "cam1", &conn, 0).unwrap();
        assert_eq!(n, 2);
        // second scan inserts nothing (dedupe via UNIQUE path)
        let n2 = scan_camera_recordings(&tmp, "cam1", &conn, 0).unwrap();
        assert_eq!(n2, 0);
        let recs = db::list_recordings(&conn, Some("cam1"), 10).unwrap();
        assert_eq!(recs.len(), 2);
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn missing_dir_is_not_an_error() {
        let conn = db::open(Path::new(":memory:")).unwrap();
        let n = scan_camera_recordings(Path::new("/nonexistent/dir"), "cam1", &conn, 0).unwrap();
        assert_eq!(n, 0);
    }
}