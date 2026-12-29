use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};

/// Scheme-aware ffmpeg input arguments. RTSP uses the configured transport
/// (tcp/udp); RTSP over TLS (`rtsps://`), HTTP/HTTPS MJPEG and RTMP(S) ingest
/// need no transport flag.
pub fn input_args(rtsp_url: &str, transport: &str) -> Vec<String> {
    let mut args = vec![
        "-hide_banner".to_string(),
        "-loglevel".to_string(),
        "error".to_string(),
    ];
    if rtsp_url.starts_with("rtsp://") {
        args.push("-rtsp_transport".into());
        args.push(if transport.eq_ignore_ascii_case("udp") {
            "udp".into()
        } else {
            "tcp".into()
        });
    }
    args.push("-i".into());
    args.push(rtsp_url.to_string());
    args
}

/// True for URL schemes accepted as camera sources: RTSP(S), RTMP(S) ingest
/// and HTTP(S) MJPEG / livecam streams.
pub fn valid_source_url(url: &str) -> bool {
    [
        "rtsp://", "rtsps://", "rtmp://", "rtmps://", "http://", "https://",
    ]
    .iter()
    .any(|p| url.starts_with(p))
}

/// Grab a single JPEG frame from the source via ffmpeg, returned as bytes.
/// `vf` is an optional ffmpeg video filter chain (privacy masks, OSD, dewarp).
pub async fn capture_snapshot_filtered(
    ffmpeg: &str,
    rtsp_url: &str,
    transport: &str,
    vf: Option<&str>,
) -> Result<Vec<u8>> {
    let mut cmd = tokio::process::Command::new(ffmpeg);
    cmd.args(input_args(rtsp_url, transport));
    if let Some(vf) = vf.filter(|f| !f.is_empty()) {
        cmd.args(["-vf", vf]);
    }
    cmd.args(["-frames:v", "1", "-f", "mjpeg", "-q:v", "3", "pipe:1"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let fut = cmd.output();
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

/// Grab a single JPEG frame (RTSP/tcp default, no filters).
pub async fn capture_snapshot(ffmpeg: &str, rtsp_url: &str) -> Result<Vec<u8>> {
    capture_snapshot_filtered(ffmpeg, rtsp_url, "tcp", None).await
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
    let rel = write_snapshot(data_dir, camera_id, &bytes).await?;
    Ok((rel, bytes))
}

/// Persist JPEG bytes as a snapshot file; returns the relative path.
pub async fn write_snapshot(data_dir: &Path, camera_id: &str, bytes: &[u8]) -> Result<String> {
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let uid = uuid::Uuid::new_v4().simple().to_string();
    let name = format!("{camera_id}-{stamp}-{}.jpg", &uid[..8]);
    let dir = data_dir.join("snapshots");
    tokio::fs::create_dir_all(&dir).await?;
    tokio::fs::write(dir.join(&name), bytes).await?;
    Ok(format!("snapshots/{name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_args_by_scheme_and_transport() {
        assert_eq!(
            input_args("rtsp://cam/1", "udp"),
            vec![
                "-hide_banner",
                "-loglevel",
                "error",
                "-rtsp_transport",
                "udp",
                "-i",
                "rtsp://cam/1"
            ]
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>()
        );
        let tls = input_args("rtsps://cam/1", "udp");
        assert!(!tls.iter().any(|a| a == "-rtsp_transport"));
        assert_eq!(tls.last().unwrap(), "rtsps://cam/1");
        let rtmp = input_args("rtmp://phone/live", "tcp");
        assert!(!rtmp.iter().any(|a| a == "-rtsp_transport"));
        let http = input_args("http://127.0.0.1:8080/livecam/stream/t", "tcp");
        assert_eq!(http.len(), 5);
    }

    #[test]
    fn valid_source_urls() {
        assert!(valid_source_url("rtsp://x/y"));
        assert!(valid_source_url("rtsps://x/y"));
        assert!(valid_source_url("rtmp://x/y"));
        assert!(valid_source_url("rtmps://x/y"));
        assert!(valid_source_url("http://x/y"));
        assert!(!valid_source_url("ftp://x/y"));
        assert!(!valid_source_url("file:///etc/passwd"));
        assert!(!valid_source_url(""));
    }
}
