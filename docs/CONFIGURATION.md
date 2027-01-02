# Configuration & Permissions Reference

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `RCAM_CONFIG` | `./config.toml` | Path to the TOML configuration file. If missing, defaults are used. |
| `RCAM_ADMIN_PASSWORD` | Unset | Initial `admin` password when no TOML config file exists and the `users` table is empty; required on first startup only. |
| `RUST_LOG` | `rcam=info,tower_http=warn` | `tracing-subscriber` log filter (e.g. `rcam=debug,info`). |

## `config.toml` Keys

| Key | Default | Description |
|-----|---------|-------------|
| `listen` | `0.0.0.0:8080` | HTTP bind address |
| `data_dir` | `./data` | Root directory for SQLite DB, recordings, snapshots, prebuffer, and time-lapse frames |
| `admin_password` | Empty | Required on first startup when the `users` table is empty; may be omitted on subsequent starts. |
| `ffmpeg_path` | `ffmpeg` | Path to `ffmpeg` (`ffprobe` is resolved alongside it for Optical Diag) |
| `segment_seconds` | `300` | Default recording segment length in seconds (`>= 5`) |
| `scan_interval_seconds` | `10` | Filesystem segment index frequency in seconds |
| `retention_days` | `7` | Default retention in days (per-camera override supported) |
| `max_storage_gb` | `0` | Global recording storage cap in GB (`0` = unlimited) |
| `token_ttl_seconds` | `86400` | Bearer-token lifetime in seconds |
| `pre_record_seconds` | `5` | Motion pre-record buffer in seconds (`5..=300`) |
| `post_record_seconds` | `10` | Motion post-record tail in seconds (`5..=300`) |
| `public_recordings` | `false` | When `false`, `/recordings/*` requires Bearer (`PRIV_PLAYBACK`) or HMAC-SHA256 signed URL (`?exp=&sig=`) |
| `trusted_proxies` | `[]` | List of IP addresses or CIDRs whose `X-Forwarded-For` header is trusted for client IP resolution (used by IP rules and login lockouts) |

Use a unique 8–200-character initial password, not a documented placeholder. A new empty database refuses to initialize without one. After initialization, the stored account is used instead: unset the environment variable or remove only the `admin_password` key, preserving the existing data volume and other settings. Rotate any previously used default password via the Users tab.

## Scoped API Keys & Security Controls

- **API keys (`/api/keys`)** use the `rcam_` prefix and ascending scopes: `metrics` → `read` → `control` → `admin`. Non-`admin` keys always receive redacted camera URLs, analytics API keys, and event tokens.
- **Emergency IP lockout escape:** start with `RCAM_DISABLE_IP_RULES=1` if an allow/deny CIDR misconfiguration locks out remote administration. Loopback is always permitted.
- **Background polling:** send `X-Rcam-Background: 1` on periodic status/event polls so idle sign-out (`inactivity_minutes`) still triggers for forgotten tabs.
- **Healthcheck CLI:** `rcam healthcheck` probes `/healthz` on loopback (used by the Docker `HEALTHCHECK`).
- **Storage volume safety:** a cached marker probe (15 s interval, 3-failure debounce) gates both recording and retention so an unmounted or replaced volume never gets indexed over or wiped. Use `POST /api/storage/volumes/default/adopt` to pair a volume intentionally.

## Roles & Per-Camera Permissions

| Role | Capabilities |
|------|--------------|
| `admin` | Full access including user management |
| `site_admin` | Cameras, rules, notifications, system logs, dual-auth config/approvals, all cameras (no user management) |
| `manager` | Camera CRUD/recording/delete and action rules on permitted cameras only |
| `spectator` | Live view, playback, and snapshot on permitted cameras |

Per-camera permissions use a 4-bit mask:
- Live: `1`
- Playback: `2`
- Record: `4`
- Snapshot: `8`

Passwords are hashed with Argon2id. Bearer tokens live in memory and are revocable per user; self-service password changes (`/api/me/password`) revoke all other sessions. Users can also enroll RFC 6238 TOTP two-factor authentication (`/api/me/totp/*`) with 8 single-use recovery codes, configure a 336-digit weekly activation schedule (`0`/`1`), an inactivity sign-out timeout, and optional LDAP/LDAPS fallback authentication.

## Recording Modes & Schedules

- **No schedule:** continuous while `recording` is enabled.
- **Weekly schedule:** 336 digits (Mon–Sun × 48 half-hour slots, server local time): `0` off, `1` continuous, `2` motion-triggered.
- **Motion detection:** `ffmpeg` scene-score probe (2 fps) with sensitivity `1–100`.
- **Dual recording:** records `substream_url` in parallel to `sub_*.mp4` with separate `sub_retention_days`.
- **Edge recording:** polls `edge_source` every 15 s for settled MP4 files and copies them in.
- **Retention:** enforces per-camera `retention_days`, global `max_storage_gb`, and per-camera `quota_gb`, never deleting locked or protected recordings.

## Known Limitations

- Deleting or migrating a camera removes database rows only; delete camera recording folders manually to reclaim disk space.
- Live MSE playback assumes H.264 (browser H.265 MSE support varies); optional WebRTC/WHEP passthrough (`whep_url`) falls back to MSE with HTTP 501 when unset.
- Optical Diag calibration sliders apply live CSS filters and persist in SQLite; hardware ISP parameters (brightness, contrast, saturation, sharpness, IR-cut, exposure, WDR) are sent over ONVIF via `/api/cameras/{id}/onvif/imaging`.
- SMART disk health requires `smartctl` on the host/container (optional; degrades cleanly to an empty list when absent).
- No app-level encryption at rest (use host/volume encryption such as LUKS/dm-crypt).
- No native mobile/desktop binaries or hardware joystick support; NTP is delegated to the host.
- Scale figures in `FEATURES.md` are architectural targets and have not been load-tested.
