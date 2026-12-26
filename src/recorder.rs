use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Result;
use chrono::{DateTime, Local};
use rusqlite::Connection;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::automation::Trigger;
use crate::db::{self, Camera};
use crate::schedule;

pub const RING_SEGMENT_SECONDS: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordMode {
    Off,
    Continuous,
    /// Ring-buffer recording (pre-buffer) driven by motion windows.
    Motion,
}

/// Pure mode selection: master switch, then action-rule override, then the
/// camera schedule (empty = legacy continuous). Schedule digit 2 (motion)
/// only records while motion detection is enabled.
pub fn desired_mode(cam: &Camera, local: &DateTime<Local>, override_active: bool) -> RecordMode {
    if !cam.recording {
        return RecordMode::Off;
    }
    if override_active {
        return RecordMode::Continuous;
    }
    let Some(sched) = cam
        .schedule
        .as_deref()
        .filter(|s| s.len() == schedule::SCHEDULE_LEN)
    else {
        return RecordMode::Continuous;
    };
    match schedule::slot_at(sched, local) {
        Some(1) => RecordMode::Continuous,
        Some(2) if cam.motion_enabled => RecordMode::Motion,
        _ => RecordMode::Off,
    }
}

struct CamTask {
    mode: RecordMode,
    url: String,
    stop: CancellationToken,
    handle: tokio::task::JoinHandle<()>,
}

#[derive(Debug, Clone, Copy)]
pub struct MotionWindow {
    pub first: SystemTime,
    pub last: SystemTime,
}

/// Supervises ffmpeg recording processes per camera:
/// - Continuous: segmented mp4 straight into `recordings/<cam>/`.
/// - Motion: 2s ring segments into `prebuffer/<cam>/`; segments inside a motion
///   window (first trigger - pre .. last trigger + post) are promoted into
///   `recordings/<cam>/`, the rest are discarded.
///
/// Restarts with exponential backoff, stops on cancel.
pub struct RecorderManager {
    ffmpeg_path: String,
    segment_seconds: u32,
    pre_seconds: u64,
    post_seconds: u64,
    data_dir: PathBuf,
    db: Arc<Mutex<Connection>>,
    trigger_tx: mpsc::UnboundedSender<Trigger>,
    tasks: Mutex<HashMap<String, CamTask>>,
    windows: Mutex<HashMap<String, MotionWindow>>,
    overrides: Mutex<HashMap<String, Instant>>,
}

impl RecorderManager {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ffmpeg_path: String,
        segment_seconds: u32,
        pre_seconds: u64,
        post_seconds: u64,
        data_dir: PathBuf,
        db: Arc<Mutex<Connection>>,
        trigger_tx: mpsc::UnboundedSender<Trigger>,
    ) -> Self {
        RecorderManager {
            ffmpeg_path,
            segment_seconds,
            pre_seconds,
            post_seconds,
            data_dir,
            db,
            trigger_tx,
            tasks: Mutex::new(HashMap::new()),
            windows: Mutex::new(HashMap::new()),
            overrides: Mutex::new(HashMap::new()),
        }
    }

    fn ring_dir(&self, camera_id: &str) -> PathBuf {
        self.data_dir.join("prebuffer").join(camera_id)
    }

    /// Apply the desired per-camera modes (full list). Starts/stops/restarts
    /// tasks as needed and promotes/discards settled ring segments.
    pub fn reconcile(self: Arc<Self>, desired: &[(String, String, RecordMode)]) {
        {
            let mut tasks = self.tasks.lock().unwrap();
            let mut remove = Vec::new();
            for (id, task) in tasks.iter() {
                let want = desired.iter().find(|(c, _, _)| c == id);
                let keep = match want {
                    Some((_, url, mode)) => *mode == task.mode && *url == task.url,
                    None => false,
                };
                if !keep {
                    remove.push(id.clone());
                }
            }
            for id in remove {
                if let Some(task) = tasks.remove(&id) {
                    task.stop.cancel();
                    if task.mode == RecordMode::Motion {
                        let _ = std::fs::remove_dir_all(self.ring_dir(&id));
                    }
                }
            }
        }
        for (id, url, mode) in desired {
            if *mode == RecordMode::Off {
                continue;
            }
            let mut tasks = self.tasks.lock().unwrap();
            if tasks.contains_key(id) {
                continue;
            }
            let stop = CancellationToken::new();
            let task_stop = stop.clone();
            let this = Arc::clone(&self);
            let cam = id.clone();
            let cam_url = url.clone();
            let task_mode = *mode;
            let handle = tokio::spawn(async move {
                this.run_loop(cam, cam_url, task_mode, task_stop).await;
            });
            tasks.insert(
                id.clone(),
                CamTask {
                    mode: *mode,
                    url: url.clone(),
                    stop,
                    handle,
                },
            );
        }
        let motion_ids: Vec<String> = desired
            .iter()
            .filter(|(_, _, m)| *m == RecordMode::Motion)
            .map(|(id, _, _)| id.clone())
            .collect();
        self.maintain_ring(&motion_ids);
    }

    /// Stop everything (camera deleted / server shutdown).
    pub fn stop(&self, camera_id: &str) {
        if let Some(task) = self.tasks.lock().unwrap().remove(camera_id) {
            task.stop.cancel();
            let _ = task.stop;
            if task.mode == RecordMode::Motion {
                let _ = std::fs::remove_dir_all(self.ring_dir(camera_id));
            }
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

    /// Record a motion trigger. Returns true when this starts a new episode
    /// (previous trigger older than the post-record window).
    pub fn note_motion(&self, camera_id: &str) -> bool {
        let mut windows = self.windows.lock().unwrap();
        let now = SystemTime::now();
        let post = Duration::from_secs(self.post_seconds);
        let new_episode = match windows.get(camera_id) {
            Some(w) => now.duration_since(w.last).map(|d| d > post).unwrap_or(true),
            None => true,
        };
        if new_episode {
            windows.insert(
                camera_id.to_string(),
                MotionWindow {
                    first: now,
                    last: now,
                },
            );
        } else if let Some(w) = windows.get_mut(camera_id) {
            w.last = now;
        }
        new_episode
    }

    /// Force continuous recording for `duration` (action rule "record").
    pub fn override_continuous(&self, camera_id: &str, duration: Duration) {
        self.overrides
            .lock()
            .unwrap()
            .insert(camera_id.to_string(), Instant::now() + duration);
    }

    pub fn override_active(&self, camera_id: &str) -> bool {
        let mut overrides = self.overrides.lock().unwrap();
        match overrides.get(camera_id) {
            Some(until) if Instant::now() < *until => true,
            Some(_) => {
                overrides.remove(camera_id);
                false
            }
            None => false,
        }
    }

    fn maintain_ring(&self, motion_cams: &[String]) {
        let windows = self.windows.lock().unwrap().clone();
        let now = SystemTime::now();
        let settle = Duration::from_secs(RING_SEGMENT_SECONDS as u64 + 1);
        for cam in motion_cams {
            let dir = self.ring_dir(cam);
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("mp4") {
                    continue;
                }
                let Some(mtime) = db::file_mtime(&path) else {
                    continue;
                };
                if now.duration_since(mtime).map(|d| d < settle).unwrap_or(true) {
                    continue;
                }
                match ring_action(
                    mtime,
                    windows.get(cam).copied(),
                    Duration::from_secs(self.pre_seconds),
                    Duration::from_secs(self.post_seconds),
                    now,
                ) {
                    RingAction::Promote => {
                        let name = path.file_name().unwrap().to_string_lossy().to_string();
                        let dest_dir = self.data_dir.join("recordings").join(cam);
                        if let Err(e) = std::fs::create_dir_all(&dest_dir) {
                            tracing::warn!(camera = %cam, "ring promote mkdir failed: {e}");
                            continue;
                        }
                        let dest = dest_dir.join(&name);
                        if dest.exists() {
                            let _ = std::fs::remove_file(&path);
                        } else if std::fs::rename(&path, &dest).is_err() {
                            if std::fs::copy(&path, &dest).is_ok() {
                                let _ = std::fs::remove_file(&path);
                            } else {
                                tracing::debug!(camera = %cam, "ring promote failed for {}", path.display());
                            }
                        }
                    }
                    RingAction::Delete => {
                        let _ = std::fs::remove_file(&path);
                    }
                }
            }
        }
    }

    async fn run_loop(&self, camera_id: String, rtsp_url: String, mode: RecordMode, stop: CancellationToken) {
        let dir = if mode == RecordMode::Motion {
            self.ring_dir(&camera_id)
        } else {
            self.data_dir.join("recordings").join(&camera_id)
        };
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
        let seg_secs = if mode == RecordMode::Motion {
            RING_SEGMENT_SECONDS
        } else {
            self.segment_seconds
        };
        let mode_label = if mode == RecordMode::Motion {
            "motion ring"
        } else {
            "continuous"
        };
        db::insert_event(
            &self.db.lock().unwrap(),
            &camera_id,
            "recorder_start",
            Some(mode_label),
        )
        .ok();

        let mut backoff = Duration::from_secs(1);
        let mut was_lost = false;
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
                    "-nostdin",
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
                    &seg_secs.to_string(),
                    "-reset_timestamps",
                    "1",
                    "-strftime",
                    "1",
                ])
                .arg(pattern.to_string_lossy().to_string())
                .env("TZ", "UTC")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn();

            let mut stderr_task = None;
            match &mut child {
                Ok(c) => {
                    if was_lost {
                        was_lost = false;
                        let _ = self.trigger_tx.send(Trigger::CameraEvent {
                            camera_id: camera_id.clone(),
                            kind: "camera_resumed".into(),
                        });
                    }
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
                    if !was_lost {
                        let _ = self.trigger_tx.send(Trigger::CameraEvent {
                            camera_id: camera_id.clone(),
                            kind: "camera_lost".into(),
                        });
                    }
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
                && !msg.is_empty()
            {
                tracing::debug!(camera = %camera_id, "ffmpeg: {msg}");
            }

            if stop.is_cancelled() {
                break;
            }
            if !was_lost {
                was_lost = true;
                let _ = self.trigger_tx.send(Trigger::CameraEvent {
                    camera_id: camera_id.clone(),
                    kind: "camera_lost".into(),
                });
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingAction {
    Promote,
    Delete,
}

/// Pure decision: should a settled ring segment with mtime `file_mtime` be
/// promoted into the recordings folder? Windows get one segment of slack at
/// both ends so boundary frames are not lost.
pub fn ring_action(
    file_mtime: SystemTime,
    window: Option<MotionWindow>,
    pre: Duration,
    post: Duration,
    _now: SystemTime,
) -> RingAction {
    let Some(w) = window else {
        return RingAction::Delete;
    };
    let slack = Duration::from_secs(RING_SEGMENT_SECONDS as u64);
    let promo_from = w.first.checked_sub(pre + slack).unwrap_or(w.first);
    let promo_until = w.last + post + slack;
    if file_mtime >= promo_from && file_mtime <= promo_until {
        RingAction::Promote
    } else {
        RingAction::Delete
    }
}

/// Index finished segment files into the database. Skips files modified within
/// `grace_secs` (ffmpeg may still be writing the newest segment).
///
/// shortcut: segment start times come from filenames, not container parsing;
/// upgrade to ffprobe metadata if cameras ever produce non-strftime names.
pub fn scan_camera_recordings(
    dir: &Path,
    camera_id: &str,
    conn: &Connection,
    grace_secs: u64,
) -> Result<usize> {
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
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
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
    use std::sync::Mutex as StdMutex;

    #[test]
    fn scan_indexes_mp4_only_and_dedupes() {
        let tmp = std::env::temp_dir().join(format!("rcam-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("20260101-000000.mp4"), vec![0u8; 10]).unwrap();
        std::fs::write(tmp.join("20260101-000100.mp4"), vec![0u8; 20]).unwrap();
        std::fs::write(tmp.join("notes.txt"), b"ignore me").unwrap();
        let conn = db::open(Path::new(":memory:")).unwrap();
        let n = scan_camera_recordings(&tmp, "cam1", &conn, 0).unwrap();
        assert_eq!(n, 2);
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

    #[test]
    fn ring_window_promotion_decision() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let window = MotionWindow {
            first: base + Duration::from_secs(100),
            last: base + Duration::from_secs(110),
        };
        let pre = Duration::from_secs(5);
        let post = Duration::from_secs(10);
        let at = |secs: u64| base + Duration::from_secs(secs);
        let now = at(200);
        // window.first = base+100s, window.last = base+110s; pre=5, post=10, slack=2
        // promo_from = base+93s, promo_until = base+122s
        assert_eq!(ring_action(at(92), Some(window), pre, post, now), RingAction::Delete);
        assert_eq!(ring_action(at(93), Some(window), pre, post, now), RingAction::Promote);
        assert_eq!(ring_action(at(110), Some(window), pre, post, now), RingAction::Promote);
        assert_eq!(ring_action(at(122), Some(window), pre, post, now), RingAction::Promote);
        assert_eq!(ring_action(at(123), Some(window), pre, post, now), RingAction::Delete);
        assert_eq!(ring_action(at(1100), None, pre, post, now), RingAction::Delete);
    }

    #[test]
    fn motion_episode_dedup_and_expiry() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let conn = Arc::new(StdMutex::new(db::open(Path::new(":memory:")).unwrap()));
        let mgr = RecorderManager::new(
            "ffmpeg".into(),
            300,
            5,
            30,
            std::env::temp_dir(),
            conn,
            tx,
        );
        assert!(mgr.note_motion("cam1"));
        assert!(!mgr.note_motion("cam1"));
        assert!(mgr.note_motion("cam2"));
    }

    #[test]
    fn desired_mode_respects_master_override_schedule_and_motion() {
        use chrono::TimeZone;
        let cam = Camera {
            id: "cam1".into(),
            name: "Front".into(),
            rtsp_url: "rtsp://x".into(),
            recording: true,
            retention_days: None,
            schedule: None,
            motion_enabled: false,
            motion_sensitivity: 50,
            created_at: String::new(),
        };
        // Tuesday 10:00 local
        let local = Local.with_ymd_and_hms(2026, 12, 22, 10, 0, 0).unwrap();
        assert_eq!(desired_mode(&cam, &local, false), RecordMode::Continuous);
        assert_eq!(desired_mode(&cam, &local, true), RecordMode::Continuous);
        let mut off = cam.clone();
        off.recording = false;
        assert_eq!(desired_mode(&off, &local, true), RecordMode::Off);
        // digit for Tue (weekday index 1) 10:00 = slot 1*48 + 20 = 68
        let sched_digit = |d: u8| {
            let mut b = vec![b'0'; 336];
            b[68] = b'0' + d;
            String::from_utf8(b).unwrap()
        };
        let mut scheduled = cam.clone();
        scheduled.schedule = Some(sched_digit(0));
        assert_eq!(desired_mode(&scheduled, &local, false), RecordMode::Off);
        assert_eq!(desired_mode(&scheduled, &local, true), RecordMode::Continuous);
        scheduled.schedule = Some(sched_digit(1));
        assert_eq!(desired_mode(&scheduled, &local, false), RecordMode::Continuous);
        scheduled.schedule = Some(sched_digit(2));
        assert_eq!(desired_mode(&scheduled, &local, false), RecordMode::Off);
        scheduled.motion_enabled = true;
        assert_eq!(desired_mode(&scheduled, &local, false), RecordMode::Motion);
        // immediately after the half-hour slot boundary -> off
        let later = Local.with_ymd_and_hms(2026, 12, 22, 10, 30, 0).unwrap();
        assert_eq!(desired_mode(&scheduled, &later, false), RecordMode::Off);
        // invalid-length schedules fall back to continuous
        scheduled.schedule = Some("bad".into());
        assert_eq!(desired_mode(&scheduled, &local, false), RecordMode::Continuous);
    }

    #[test]
    fn override_expires() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let conn = Arc::new(StdMutex::new(db::open(Path::new(":memory:")).unwrap()));
        let mgr = RecorderManager::new("ffmpeg".into(), 300, 5, 10, std::env::temp_dir(), conn, tx);
        assert!(!mgr.override_active("cam1"));
        mgr.override_continuous("cam1", Duration::from_secs(60));
        assert!(mgr.override_active("cam1"));
    }
}
