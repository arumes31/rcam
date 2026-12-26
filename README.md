# rcam

A self-hosted IP-camera video management system (VMS) and NVR written in
Rust: that ingests RTSP streams,
records them to disk with retention policies, and serves live view, playback,
snapshots, motion events, action rules, notifications and multi-user
management from a single binary + web UI. Runs headless on Linux, packaged for
Docker.

**Feature status is tracked in [FEATURES.md](FEATURES.md).**
Phase 1 (core VMS) and Phase 2 (events, motion-triggered recording, schedules,
notifications, action rules, multi-user RBAC, timeline/bookmarks, system log)
are implemented. Later phases cover PTZ/maps/batch-import, backup, and
open-source analytics equivalents. No bundled ML models, proprietary cloud relays, or per-camera device licenses.

## Quick start (Docker)

```bash
# edit docker/config.toml first: set admin_password!
docker compose up -d --build
# open http://localhost:8080
```

The `./data` volume holds the database, recordings, motion pre-buffer and
snapshots.

## Local development

Requires Rust (edition 2024 toolchain) and `ffmpeg` on PATH.

```bash
cargo test          # unit + API integration tests
cargo run           # uses ./config.toml (data_dir=./data)
```

## Configuration

`config.toml` (path via `RCAM_CONFIG` env, default `./config.toml`):

| key | default | meaning |
|-----|---------|---------|
| `listen` | `0.0.0.0:8080` | bind address |
| `data_dir` | `./data` | recordings/db/snapshots root |
| `admin_password` | — | **required**; bootstraps the first `admin` user while the users table is empty (change it in the Users tab afterwards) |
| `ffmpeg_path` | `ffmpeg` | ingest/snapshot/motion probe binary |
| `segment_seconds` | `300` | recording clip length |
| `scan_interval_seconds` | `10` | segment index frequency |
| `retention_days` | `7` | default retention (per-camera override) |
| `max_storage_gb` | `0` | global storage cap (0 = unlimited) |
| `token_ttl_seconds` | `86400` | login token lifetime |
| `pre_record_seconds` | `5` | motion pre-buffer (5–300) |
| `post_record_seconds` | `10` | motion post-record tail (5–300) |

## Roles & permissions

| role | capabilities |
|------|--------------|
| `admin` | everything, including user management |
| `site_admin` | cameras, rules, notifications, system logs, all cameras (no user management) |
| `manager` | camera CRUD/recording/delete and action rules; only cameras granted by permissions |
| `spectator` | live/playback/snapshot on permitted cameras |

Permissions are a per-camera 4-bit mask: live `1`, playback `2`, record `4`,
snapshot `8`. `admin` and `site_admin` are unrestricted on cameras. Password
hashes use Argon2id; bearer tokens live in memory and are per-user revocable.

## Recording modes & schedules

Each camera has a master `recording` switch plus these controls:

- **No schedule** — continuous while `recording` is on.
- **Schedule** — 336 digits (7 days Mon-first × 48 half-hour slots, evaluated
  in server local time): `0` off, `1` continuous, `2` motion-triggered.
- **Motion detection** — per-camera enable + sensitivity `1–100`. A dedicated
  `ffmpeg` scene-score probe (2 fps) emits motion episodes with a post-record
  dedup window.
- **Motion recording** — 2 s ring segments go to `prebuffer/<cam>/`; segments
  covering `first trigger − pre_record` through `last trigger + post_record`
  are promoted to `recordings/<cam>/` and the rest discarded.
- **Action-rule override** — a `record` action forces continuous recording on
  a camera for its duration (default 30 s, max 3600 s).

## Notifications

- **Email (SMTP)** — none/STARTTLS/TLS, up to 10 recipients, optional snapshot
  attachment. Password is masked on read and preserved when saved blank.
- **Webhooks** — outbound JSON POST, CRUD + test.
- **Push** — ntfy-compatible plain-text POST with `Title`/`Tags` headers and
  optional bearer token.
- **Per-event rules** (`motion`, `camera_lost`, `camera_resumed`,
  `camera_enabled`, `camera_disabled`, `action_rule`) choose channels, combine
  repeated events over `min_interval` seconds, mute on a 0/1 schedule, and
  render `{camera}`, `{event}`, `{time}`, `{detail}`, `{count}` templates.
  Failures are written to the system log.

## Action rules

Triggered rules match camera events (`motion`, `camera_lost`,
`camera_resumed`, `camera_enabled`, `camera_disabled`, `webhook`) with an
optional active window and per-trigger `min_interval`; scheduled rules fire on
0→1 edges of their 0/1 firing schedule. Up to 5 triggers and 5 actions per
rule. Actions: `record` (continuous override), `snapshot`, `notify` (send via
configured notification channels) and `webhook` (outbound JSON POST). Each
triggered rule exposes a random inbound token: `POST /hooks/{token}` accepts a
JSON body and triggers the rule with HTTP 202. Treat hook URLs as secrets.

## API surface

All `/api/*` routes except `POST /api/login` require
`Authorization: Bearer <token>`. `/hooks/{token}` is public (token-authenticated).

- Auth: `POST /api/login` (`{username?, password}`), `POST /api/logout`, `GET /api/me`
- Cameras: `GET|POST /api/cameras`, `GET|PUT|DELETE /api/cameras/{id}`,
  `POST /api/cameras/{id}/recording`, `GET /api/cameras/{id}/snapshot`,
  `GET /api/cameras/{id}/live` (fragmented MP4 for MSE)
- Recordings: `GET /api/recordings?camera_id=&limit=`,
  `DELETE /api/recordings/{id}`, `POST /api/recordings/{id}/lock`,
  `GET|POST /api/recordings/{id}/bookmarks`, `DELETE /api/bookmarks/{id}`
- Events: `GET /api/events?camera_id=&limit=`, `GET /api/status`
- Rules: `GET|POST /api/rules`, `GET|PUT|DELETE /api/rules/{id}`,
  `POST /hooks/{token}`
- Notifications: `GET /api/notifications`, `PUT /api/notifications/email`,
  `POST /api/notifications/email/test`, `PUT /api/notifications/push`,
  `POST /api/notifications/push/test`,
  `GET|POST /api/notifications/webhooks`,
  `PUT|DELETE /api/notifications/webhooks/{id}`,
  `POST /api/notifications/webhooks/{id}/test`,
  `PUT /api/notifications/rules/{kind}`
- Users (admin): `GET|POST /api/users`, `PUT|DELETE /api/users/{id}`
- Logs: `GET /api/logs?limit=` (admin/site_admin)
- `/recordings/*` — static segment files (playback/download)

## Architecture

```
src/
  main.rs        bootstrap, graceful shutdown
  config.rs      TOML config + validation
  db.rs          SQLite schema/migrations, CRUD, retention selectors
  auth.rs        roles, Argon2id passwords, in-memory bearer tokens, middleware
  schedule.rs    7×48 half-hour schedule parsing/validation/evaluation
  recorder.rs    per-camera ffmpeg supervisor, continuous + motion ring promotion
  motion.rs      ffmpeg scene-score motion probes
  media.rs       snapshot capture/save
  automation.rs  action-rule validation + event/notification worker
  notify.rs      email/webhook/push dispatch, templates, validation
  api.rs         axum router, handlers, RBAC checks, background workers
web/             embedded single-page UI (include_str!)
```

- **Ingest**: one supervised `ffmpeg` process per active camera remuxes
  RTSP → timestamped MP4 segments; mode changes (schedule/override/motion) are
  reconciled once per second. Restarts use exponential backoff; state changes
  are written to the event log.
- **Recording index**: a scanner indexes settled segment files into SQLite;
  retention deletes by age (per-camera override), by global size budget, and
  orphan rows, never touching locked recordings.
- **Live view**: a second ffmpeg process per viewer pipes fragmented MP4 to
  the HTTP response; the child dies when the client disconnects.

## Known limitations

- `/recordings/*` static files are unauthenticated — keep behind a trusted
  LAN or reverse proxy with auth until tokenized URLs land in a later phase.
- Recording files are not removed when a camera is deleted (the DB rows are);
  delete the camera folder manually to reclaim space.
- Live view assumes H.264 video (MSE support for H.265 varies by browser).
- Motion detection is scene-score based (no object/person classification —
  that is Phase 4); schedules use server local time only.
- Camera ingest accepts `rtsp://` URLs only.
- Segments are mapped to UTC from filenames; the container timezone should be
  set correctly if local-time schedule boundaries matter.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
