use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};

/// Grab a single JPEG frame from an RTSP stream via ffmpeg, returned as bytes.
pub async fn capture_snapshot(ffmpeg: &str, rtsp_url: &str) -> Result<Vec<u8>> {
    let fut = tokio::process::Command::new(ffmpeg)
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-rtsp_transport",
            "tcp",
            "-i",
            rtsp_url,
            "-frames:v",
            "1",
            "-f",
            "mjpeg",
            "-q:v",
            "3",
            "pipe:1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(Duration::from_secs(15), fut)
        .await
        .map_err(|_| anyhow!("snapshot timed out"))??;
    if !out.status.success() {
        bail!(
            "ffmpeg snapshot failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    if out.stdout.is_empty() {
        bail!("ffmpeg snapshot returned no image data");
    }
    Ok(out.stdout)
}

/// Capture a snapshot and persist it under `<data_dir>/snapshots/`.
/// Returns the path relative to the data dir and the JPEG bytes.
pub async fn save_snapshot(
    ffmpeg: &str,
    rtsp_url: &str,
    data_dir: &Path,
    camera_id: &str,
) -> Result<(String, Vec<u8>)> {
    let bytes = capture_snapshot(ffmpeg, rtsp_url).await?;
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let uid = uuid::Uuid::new_v4().simple().to_string();
    let name = format!("{camera_id}-{stamp}-{}.jpg", &uid[..8]);
    let dir = data_dir.join("snapshots");
    tokio::fs::create_dir_all(&dir).await?;
    tokio::fs::write(dir.join(&name), &bytes).await?;
    Ok((format!("snapshots/{name}"), bytes))
}
