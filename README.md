<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img alt="rcam — Self-hosted Rust NVR and IP-camera workstation with zero license limits" src=".github/assets/banner-light.svg" width="100%">
</picture>

<p><strong>Self-hosted Rust NVR and IP-camera workstation with zero license limits.</strong></p>

<p>
  <a href="#quick-start">Quick Start</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#features">Features</a> ·
  <a href="docs/API.md">API Docs</a> ·
  <a href="docs/CONFIGURATION.md">Configuration</a> ·
  <a href="FEATURES.md">Checklist</a>
</p>

<p>
  <a href="https://github.com/arumes31/rcam/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/arumes31/rcam/ci.yml?branch=main&style=flat-square&label=CI"></a>
  <a href="https://github.com/arumes31/rcam/pkgs/container/rcam"><img alt="GHCR Image" src="https://img.shields.io/badge/GHCR-ghcr.io%2Farumes31%2Frcam-0f766e?style=flat-square&logo=docker&logoColor=white"></a>
  <a href="#license"><img alt="License" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-0369a1?style=flat-square"></a>
  <img alt="Rust Edition 2024" src="https://img.shields.io/badge/Rust-2024%20edition-11161d?style=flat-square&logo=rust&logoColor=white">
  <img alt="Platforms" src="https://img.shields.io/badge/platforms-amd64%20%7C%20arm64-334155?style=flat-square">
</p>

</div>

`rcam` is a single-binary IP-camera video management system (VMS) and NVR written in Rust with an embedded clinical-white reading workstation UI (installable PWA, zero external CDNs). It ingests RTSP/RTMP/HTTP streams via `ffmpeg`, records segmented MP4 clips with retention policies, probes stream optics with `ffprobe`, and ships multi-arch container images on GHCR.

## Features

- **Ingest & Camera Support** — `rtsp://`, `rtsps://`, `rtmp://`, `rtmps://`, `http://`, `https://`, ONVIF Profile S discovery/PTZ/events, phone-as-camera ingest (`/livecam/{token}`), batch XLSX/CSV import & IP scan, camera groups, privacy masks, OSD overlays, and fisheye dewarp.
- **PACS Workstation Live View** — Hanging-protocol grid densities (`Auto`, `1`, `2`, `5` hero+priors, `10`, `12`), up to 100-channel custom/group/alert/rotation layouts, live system vitals, selected-camera study banner, per-tile hover HUD (mute, main/sub switch, snapshot, record, zoom, fullscreen), interactive multi-floor maps, and I/O channels.
- **Optical Diag & Calibration** — Live `ffprobe` stream matrix (codec, resolution, fps, bitrate, color space/HDR, GOP/keyframe interval, jitter, packet loss, `Pass`/`Marginal`/`Fail` grade), 16-step grayscale wedge, GOP bar, arrival jitter sparkline, and persisted browser calibration controls.
- **Recording & Playback** — Continuous, 7×48 scheduled, and motion pre-buffer recording; dual sub-stream recording, edge SD sync, and time-lapse; playback with 0.5×–4× speed, frame step, zoomable timeline, bookmarks, image enhancement, clip merge, SHA-256 verification, transcode, watermarks, and Argon2id password-protected share links.
- **Automation, Analytics & Alerts** — Event/schedule action rules with inbound/outbound webhooks, operational modes & geofencing, pluggable external HTTP analytics detector contract (objects, zones, faces, plates, counts), and SMTP/ntfy/SMS/webhook notifications.
- **Security & Operations** — Multi-user RBAC (`admin`, `site_admin`, `manager`, `spectator`), per-camera 4-bit permissions, Argon2id, dual authorization (HTTP 202 elevation), LDAP/LDAPS, multi-site failover & migration, backup targets (`rsync`, WebDAV, S3, Azure), remote archive rules, and HTML/XLSX/syslog export.

See the full item-by-item breakdown in [FEATURES.md][features].

## Screenshots

<table>
  <tr>
    <td width="50%"><img src=".github/assets/screenshot-live.png" alt="rcam Live View workstation"><br><sub><strong>Live View</strong> — matted camera wells, study banner, vitals, hanging-protocol controls, camera rail, and recent alerts</sub></td>
    <td width="50%"><img src=".github/assets/screenshot-optics.png" alt="rcam Optical Diag bench"><br><sub><strong>Optical Diag</strong> — live <code>ffprobe</code> stream matrix, calibration well, 16-step grayscale wedge, GOP bar, and session audit log</sub></td>
  </tr>
</table>

## Quick Start

### Docker Compose (Recommended)

```yaml
services:
  rcam:
    image: ghcr.io/arumes31/rcam:latest # multi-arch: linux/amd64, linux/arm64
    ports:
      - "8080:8080"                      # web UI & REST API
    environment:
      RCAM_ADMIN_PASSWORD: ${RCAM_ADMIN_PASSWORD:?set RCAM_ADMIN_PASSWORD} # first boot only
    volumes:
      - ./data:/data                     # SQLite DB, recordings, snapshots
    restart: unless-stopped
```

Set `RCAM_ADMIN_PASSWORD` in your environment or `.env` file, save as `compose.yaml` (or use the repo's [docker-compose.yml](docker-compose.yml), which mounts `./docker/config.toml` and takes precedence over `RCAM_ADMIN_PASSWORD`), and run:

```bash
export RCAM_ADMIN_PASSWORD="your-strong-password"
docker compose up -d
# open http://localhost:8080
```

### `docker run`

Published for **`linux/amd64`** and **`linux/arm64`** on GHCR (`:latest`, `:v0.1.0`, and `:0.1.0` on release tags):

```bash
docker run -d \
  --name rcam \
  -p 8080:8080 \
  -e RCAM_ADMIN_PASSWORD="your-strong-password" \
  -v rcam-data:/data \
  --restart unless-stopped \
  ghcr.io/arumes31/rcam:latest
```

To pin a specific release tag, replace `:latest` with `:v0.1.0` (or `:0.1.0`).

<details>
<summary><strong>Build from source (Cargo)</strong></summary>

Requires Rust (edition 2024), `ffmpeg`, `ffprobe`, and optionally `rsync` on `PATH`.

```bash
git clone https://github.com/arumes31/rcam.git
cd rcam
# edit config.toml (admin_password) first, or delete it to bootstrap via RCAM_ADMIN_PASSWORD
cargo run --release
# open http://localhost:8080
```

</details>

## Configuration

| Env Variable | Default | Purpose |
|--------------|---------|---------|
| `RCAM_CONFIG` | `./config.toml` | Path to optional TOML config file (falls back to defaults if absent) |
| `RCAM_ADMIN_PASSWORD` | `admin` | Initial `admin` password when no `config.toml` exists and `users` is empty |
| `RUST_LOG` | `rcam=info,tower_http=warn` | Log filter (e.g. `rcam=debug,info`) |

<details>
<summary><strong>Full <code>config.toml</code> keys &amp; RBAC notes</strong></summary>

Mount a custom file at `/etc/rcam/config.toml` and pass `-e RCAM_CONFIG=/etc/rcam/config.toml`:

```toml
listen = "0.0.0.0:8080"
data_dir = "/data"
admin_password = "change-me"
ffmpeg_path = "ffmpeg"
segment_seconds = 300
scan_interval_seconds = 10
retention_days = 7
max_storage_gb = 0
token_ttl_seconds = 86400
pre_record_seconds = 5
post_record_seconds = 10
```

See [docs/CONFIGURATION.md][docs-config] for role capabilities, 4-bit camera permissions, weekly schedules, and known limitations.

</details>

## Architecture

- **Ingest & Recording** — Supervised `ffmpeg` worker per active camera remuxes RTSP/RTMP/HTTP into segmented MP4 files; motion probes run at 2 fps with pre/post buffers; retention enforces age, camera quota, and global storage caps without touching locked clips.
- **Live Streaming & Diagnostics** — Per-viewer `ffmpeg` pipes fragmented MP4 over MSE with privacy masks, OSD, and dewarp filters; `ffprobe` captures 75 packets per probe for real GOP, bitrate, jitter, and loss grading.
- **Embedded Web UI** — All HTML, CSS, JS, and SVG assets are compiled into the binary (`include_str!`) and served as an installable PWA with zero external dependencies.

<details>
<summary><strong>API overview &amp; source layout</strong></summary>

All `/api/*` routes except `POST /api/login` and `GET /api/time` use `Authorization: Bearer <token>`. Key groups: `/api/cameras`, `/api/optics/*`, `/api/recordings`, `/api/share-links`, `/api/rules`, `/api/modes`, `/api/geofences`, `/api/notifications`, `/api/analytics/*`, `/api/sites`, `/api/backup-targets`, `/api/archive-rules`, `/api/dual-auth/*`, `/api/settings/ldap`, `/api/logs`.

Full endpoint list, external detector JSON contract, and module tree live in [docs/API.md][docs-api].

</details>

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
node --check web/app.js
```

## Security

See [SECURITY.md][security] for reporting vulnerabilities and deployment hardening notes (notably terminating TLS at a reverse proxy and protecting `/recordings/*`).

## Contributing

Contributions are welcome — see [CONTRIBUTING.md][contributing] for workflow and PR guidelines.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE][license-apache])
- MIT License ([LICENSE-MIT][license-mit])

at your option.

[features]: FEATURES.md
[docs-api]: docs/API.md
[docs-config]: docs/CONFIGURATION.md
[security]: SECURITY.md
[contributing]: CONTRIBUTING.md
[license-apache]: LICENSE-APACHE
[license-mit]: LICENSE-MIT
