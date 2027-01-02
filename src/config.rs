use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address the HTTP server binds to.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Where recordings, snapshots and the database live.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// Bootstrap password for the initial `admin` user (only used while the
    /// users table is empty; change it from the Users tab afterwards).
    #[serde(default)]
    pub admin_password: String,
    /// ffmpeg binary used for ingest, remux and snapshots.
    #[serde(default = "default_ffmpeg")]
    pub ffmpeg_path: String,
    /// Length of one recording segment in seconds.
    #[serde(default = "default_segment_seconds")]
    pub segment_seconds: u32,
    /// How often the filesystem scanner indexes new segments (seconds).
    #[serde(default = "default_scan_interval")]
    pub scan_interval_seconds: u64,
    /// Default recording retention in days (per-camera override allowed).
    #[serde(default = "default_retention_days")]
    pub retention_days: i64,
    /// Global max total recording storage in GB; 0 = unlimited.
    #[serde(default)]
    pub max_storage_gb: u64,
    /// Bearer-token lifetime in seconds.
    #[serde(default = "default_token_ttl")]
    pub token_ttl_seconds: i64,
    /// Pre-record buffer in seconds for motion-triggered recording (5..=300).
    #[serde(default = "default_pre_record")]
    pub pre_record_seconds: u64,
    /// Post-record time in seconds for motion-triggered recording (5..=300).
    #[serde(default = "default_post_record")]
    pub post_record_seconds: u64,
    /// Allow unauthenticated access to `/recordings/*` (false = require Bearer or signed URL).
    #[serde(default)]
    pub public_recordings: bool,
    /// Reverse proxies (address or CIDR) whose X-Forwarded-For is trusted.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
}

fn default_listen() -> String {
    "0.0.0.0:8080".into()
}
fn default_data_dir() -> PathBuf {
    PathBuf::from("./data")
}
fn default_ffmpeg() -> String {
    "ffmpeg".into()
}
fn default_segment_seconds() -> u32 {
    300
}
fn default_scan_interval() -> u64 {
    10
}
fn default_retention_days() -> i64 {
    7
}
fn default_token_ttl() -> i64 {
    86_400
}
fn default_pre_record() -> u64 {
    5
}
fn default_post_record() -> u64 {
    10
}

impl Config {
    /// Load from `path`; without a file, use defaults and the explicit
    /// `RCAM_ADMIN_PASSWORD` value, if supplied.
    pub fn load(path: &Path) -> Result<Config> {
        let cfg: Config = if path.exists() {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading config {}", path.display()))?;
            toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))?
        } else {
            tracing::warn!("no config at {}; using defaults", path.display());
            let mut cfg: Config = toml::from_str("admin_password = \"\"")?;
            cfg.admin_password = std::env::var("RCAM_ADMIN_PASSWORD").unwrap_or_default();
            cfg
        };
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        for p in &self.trusted_proxies {
            crate::security_ops::Cidr::parse(p)
                .map_err(|e| anyhow::anyhow!("trusted_proxies: {e}"))?;
        }
        anyhow::ensure!(self.segment_seconds >= 5, "segment_seconds must be >= 5");
        anyhow::ensure!(
            (5..=300).contains(&self.pre_record_seconds),
            "pre_record_seconds must be 5..=300"
        );
        anyhow::ensure!(
            (5..=300).contains(&self.post_record_seconds),
            "post_record_seconds must be 5..=300"
        );
        Ok(())
    }

    /// Validate only when the database has no users. Existing installations
    /// must keep using their stored password after the bootstrap secret is removed.
    pub fn validate_bootstrap_password(&self) -> Result<()> {
        let password = &self.admin_password;
        anyhow::ensure!(
            (8..=200).contains(&password.chars().count())
                && !password.trim().is_empty()
                && !matches!(
                    password.trim().to_ascii_lowercase().as_str(),
                    "admin" | "change-me" | "your-strong-password"
                ),
            "initial admin password must be explicitly set to 8..=200 characters, not a documented placeholder"
        );
        Ok(())
    }

    pub fn recordings_dir(&self) -> PathBuf {
        self.data_dir.join("recordings")
    }

    pub fn camera_dir(&self, camera_id: &str) -> PathBuf {
        self.recordings_dir().join(camera_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_parse() {
        let c: Config = toml::from_str("admin_password = \"x\"").unwrap();
        assert_eq!(c.listen, "0.0.0.0:8080");
        assert_eq!(c.segment_seconds, 300);
        assert_eq!(c.retention_days, 7);
        assert_eq!(c.max_storage_gb, 0);
        assert_eq!(c.pre_record_seconds, 5);
        assert_eq!(c.post_record_seconds, 10);
    }

    #[test]
    fn unknown_field_rejected() {
        assert!(toml::from_str::<Config>("admin_password = \"x\"\nnope = 1").is_err());
    }

    #[test]
    fn record_buffer_bounds() {
        let mut c: Config = toml::from_str("admin_password = \"x\"").unwrap();
        c.pre_record_seconds = 4;
        assert!(c.validate().is_err());
        c.pre_record_seconds = 5;
        c.post_record_seconds = 301;
        assert!(c.validate().is_err());
        c.post_record_seconds = 300;
        assert!(c.validate().is_ok());
    }

    #[test]
    fn bootstrap_password_requires_explicit_non_placeholder() {
        let mut c: Config = toml::from_str("admin_password = \"\"").unwrap();
        for password in [
            "",
            "admin",
            "change-me",
            "your-strong-password",
            "short",
            "        ",
        ] {
            c.admin_password = password.into();
            assert!(c.validate_bootstrap_password().is_err());
        }
        c.admin_password = "long-unique-test-password".into();
        assert!(c.validate_bootstrap_password().is_ok());
    }
}
