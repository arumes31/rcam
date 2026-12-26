# rcam

A self-hosted IP-camera video management system (VMS) and NVR written in
Rust: that ingests RTSP streams,
records them to disk with retention policies, and serves live view, playback,
snapshots and management from a single binary + web UI. Runs headless on
Linux, packaged for Docker.

**Feature status is tracked in [FEATURES.md](FEATURES.md).**
Phase 1 (core VMS) is implemented; later phases cover events/notifications,
PTZ/maps/batch-import, backup, and open-source analytics equivalents.
No bundled ML models, proprietary cloud relays, or per-camera device licenses.

## Quick start (Docker)

```bash
# edit docker/config.toml first: set admin_password!
docker compose up -d --build
# open http://localhost:8080
```

The `./data` volume holds the database, recordings and snapshots.

## Local development

Requires Rust (2021+ edition toolchain) and `ffmpeg` on PATH.

```bash
cargo test          # unit tests
cargo run           # uses ./config.toml (data_dir=./data)
```

## Configuration

`config.toml` (path via `RCAM_CONFIG` env, default `./config.toml`):

| key | default | meaning |
|-----|---------|---------|
| `listen` | `0.0.0.0:8080` | bind address |
| `data_dir` | `./data` | recordings/db/snapshots root |
| `admin_password` | — | **required**, change it |
| `ffmpeg_path` | `ffmpeg` | ingest/snapshot binary |
| `segment_seconds` | `300` | recording clip length |
| `scan_interval_seconds` | `10` | segment index frequency |
| `retention_days` | `7` | default retention (per-camera override) |
| `max_storage_gb` | `0` | global storage cap (0 = unlimited) |
| `token_ttl_seconds` | `86400` | login token lifetime |

## API surface (Phase 1)

All `/api/*` routes except `/api/login` require `Authorization: Bearer <token>`.

- `POST /api/login` / `POST /api/logout`
- `GET|POST /api/cameras`, `GET|PUT|DELETE /api/cameras/{id}`
- `POST /api/cameras/{id}/recording` — start/stop recording
- `GET /api/cameras/{id}/snapshot` — JPEG snapshot
- `GET /api/cameras/{id}/live` — fragmented MP4 stream (browser MSE player)
- `GET /api/recordings?camera_id=&limit=`, `DELETE /api/recordings/{id}`,
  `POST /api/recordings/{id}/lock`
- `GET /api/events`, `GET /api/status`
- `/recordings/*` — static segment files (playback/download)

## Architecture

```
src/
  main.rs      bootstrap, graceful shutdown
  config.rs    TOML config + validation
  db.rs        SQLite schema, camera/recording/event stores,
               pure retention-budget functions
  auth.rs      bearer-token store, login middleware
  recorder.rs  per-camera ffmpeg supervisor (restart w/ backoff),
               segment indexer
  api.rs       axum router, handlers, live MP4 pipe, workers
web/           embedded single-page UI (login, live grid, recordings,
               cameras, events) — served via include_str!
```

- **Ingest**: one supervised `ffmpeg` process per camera remuxes
  (`-c copy`) RTSP → timestamped MP4 segments. Restarts with exponential
  backoff; every state change is written to the event log.
- **Recording index**: a scanner task indexes settled segment files into
  SQLite; retention deletes by age (per-camera override) and by global size
  budget, never touching locked recordings.
- **Live view**: a second ffmpeg process per viewer pipes fragmented MP4 to
  the HTTP response; the child dies when the client disconnects.

## Known limitations (Phase 1)

- `/recordings/*` static files are unauthenticated — keep behind a trusted
  LAN or reverse proxy with auth until Phase 2/3 adds tokenized URLs.
- Single admin account; multi-user RBAC is Phase 2.
- Live view assumes H.264 video (MSE support for H.265 varies by browser).
- No motion/event detection yet (Phase 2); recording is continuous/manual.
- Deleting a camera keeps its recording files on disk (manual cleanup).

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
