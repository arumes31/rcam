use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::automation::Trigger;

/// Map the UI sensitivity (1..=100, higher = more sensitive) to an ffmpeg
/// scene-change score threshold (lower = easier to trigger).
pub fn scene_threshold(sensitivity: i64) -> f32 {
    let s = sensitivity.clamp(1, 100) as f64 / 100.0;
    (0.10 * (1.0 - s)).max(0.003) as f32
}

/// ffmpeg's `metadata=print` emits `lavfi.scene_score=...` for each frame that
/// passed the scene `select` filter; seeing that line means motion.
pub fn is_scene_trigger_line(line: &str) -> bool {
    line.contains("lavfi.scene_score=")
}

struct Detector {
    stop: CancellationToken,
    url: String,
    threshold: f32,
    handle: tokio::task::JoinHandle<()>,
}

/// Runs one low-resolution ffmpeg scene-detection process per camera with
/// motion detection enabled, emitting `Trigger::Motion` on scene changes.
pub struct MotionManager {
    ffmpeg_path: String,
    trigger_tx: mpsc::UnboundedSender<Trigger>,
    detectors: Mutex<HashMap<String, Detector>>,
}

impl MotionManager {
    pub fn new(ffmpeg_path: String, trigger_tx: mpsc::UnboundedSender<Trigger>) -> Self {
        MotionManager {
            ffmpeg_path,
            trigger_tx,
            detectors: Mutex::new(HashMap::new()),
        }
    }

    /// Apply the desired detector set: `(camera_id, rtsp_url, enabled, sensitivity)`.
    pub fn reconcile(self: Arc<Self>, desired: &[(String, String, bool, i64)]) {
        let want: Vec<(String, String, f32)> = desired
            .iter()
            .filter(|(_, _, enabled, _)| *enabled)
            .map(|(id, url, _, sens)| (id.clone(), url.clone(), scene_threshold(*sens)))
            .collect();
        {
            let mut detectors = self.detectors.lock().unwrap();
            let mut remove = Vec::new();
            for (id, det) in detectors.iter() {
                let keep = want
                    .iter()
                    .any(|(cid, url, thr)| cid == id && *url == det.url && *thr == det.threshold);
                if !keep {
                    remove.push(id.clone());
                }
            }
            for id in remove {
                if let Some(det) = detectors.remove(&id) {
                    det.stop.cancel();
                }
            }
        }
        for (id, url, threshold) in want {
            let mut detectors = self.detectors.lock().unwrap();
            if detectors.contains_key(&id) {
                continue;
            }
            let stop = CancellationToken::new();
            let task_stop = stop.clone();
            let this = Arc::clone(&self);
            let cam = id.clone();
            let cam_url = url.clone();
            let handle = tokio::spawn(async move {
                this.run_detector(cam, cam_url, threshold, task_stop).await;
            });
            detectors.insert(
                id,
                Detector {
                    stop,
                    url,
                    threshold,
                    handle,
                },
            );
        }
    }

    pub fn is_running(&self, camera_id: &str) -> bool {
        self.detectors.lock().unwrap().contains_key(camera_id)
    }

    pub async fn shutdown(&self) {
        let handles: Vec<tokio::task::JoinHandle<()>> = {
            let mut detectors = self.detectors.lock().unwrap();
            detectors
                .drain()
                .map(|(_, det)| {
                    det.stop.cancel();
                    det.handle
                })
                .collect()
        };
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(3), h).await;
        }
    }

    async fn run_detector(
        &self,
        camera_id: String,
        rtsp_url: String,
        threshold: f32,
        stop: CancellationToken,
    ) {
        let mut backoff = Duration::from_secs(1);
        loop {
            if stop.is_cancelled() {
                break;
            }
            let started = Instant::now();
            let filter = format!(
                "fps=2,scale=320:-2,select='gt(scene,{threshold:.4})',metadata=print"
            );
            let mut child = match Command::new(&self.ffmpeg_path)
                .args([
                    "-hide_banner",
                    "-loglevel",
                    "info",
                    "-nostdin",
                    "-rtsp_transport",
                    "tcp",
                    "-i",
                    &rtsp_url,
                    "-an",
                    "-sn",
                    "-dn",
                    "-vf",
                    &filter,
                    "-f",
                    "null",
                    "-",
                ])
                .env("TZ", "UTC")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(camera = %camera_id, "motion detector spawn failed: {e}");
                    break;
                }
            };
            if let Some(stderr) = child.stderr.take() {
                let mut lines = BufReader::new(stderr).lines();
                loop {
                    tokio::select! {
                        _ = stop.cancelled() => {
                            let _ = child.start_kill();
                            let _ = child.wait().await;
                            return;
                        }
                        line = lines.next_line() => match line {
                            Ok(Some(l)) => {
                                if is_scene_trigger_line(&l) && started.elapsed() > Duration::from_secs(2) {
                                    let _ = self.trigger_tx.send(Trigger::Motion { camera_id: camera_id.clone() });
                                }
                            }
                            _ => break,
                        }
                    }
                }
            }
            let _ = child.wait().await;
            if stop.is_cancelled() {
                break;
            }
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitivity_maps_to_threshold() {
        let low = scene_threshold(1);
        let mid = scene_threshold(50);
        let high = scene_threshold(100);
        assert!(low > mid && mid > high);
        assert!((mid - 0.05).abs() < 1e-6);
        assert!((high - 0.003).abs() < 1e-6);
        // out-of-range values clamp
        assert_eq!(scene_threshold(0), low);
        assert_eq!(scene_threshold(500), high);
    }

    #[test]
    fn scene_trigger_line_detection() {
        assert!(is_scene_trigger_line(
            "[Parsed_metadata_4 @ 0x1] lavfi.scene_score=0.123456"
        ));
        assert!(!is_scene_trigger_line(
            "[Parsed_metadata_4 @ 0x1] frame:0 pts:0 pts_time:0"
        ));
    }
}
