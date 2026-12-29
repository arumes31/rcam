# rcam

A self-hosted IP-camera video management system (VMS) and NVR written in
Rust: ingests RTSP/RTMP streams, records them to disk with retention policies,
and serves live view, playback, snapshots, analytics, action rules,
notifications and multi-user management from a single binary + web UI
(installable PWA). Runs headless on Linux, packaged for Docker.

**Feature status is tracked in [FEATURES.md](FEATURES.md).**
All four phases are implemented:

- **Phase 1** — core VMS: camera CRUD, RTSP recording + retention, live view,
  playback/download, snapshots, auth, Docker.
- **Phase 2** — motion-triggered recording, schedules, action rules,
  notifications, multi-user RBAC, bookmarks/timeline, system log.
- **Phase 3** — ONVIF discovery/PTZ/events, maps, layouts, I/O channels,
  privacy masks, OSD, fisheye, substream/dual recording, edge recording,
  time-lapse, xlsx import/IP scan, live broadcast, phone-as-camera ingest,
  share links, watermarked/protected downloads, merge/verify/transcode/sync,
  backup targets (rsync/WebDAV/S3/Azure), remote archive rules, dual
  authorization, LDAP, account activation schedules/inactivity sign-out,
  modes/geofencing, multi-site failover/migration, log export/rotation/syslog.
- **Phase 4 — analytics & utilities** — external HTTP analytics detector
  contract (person/vehicle/plate/face/intrusion/loitering/crowd/vacancy/smoke/
  counting), face profiles, analytics reports/search, SMS gateway, PWA,
  phone-as-camera ingest, device scan/compat/checksum/transcode utilities.

AI detection uses a pluggable external HTTP detector contract. There are no
bundled ML models, proprietary cloud relays, or per-camera device licenses.

## Quick start (Docker)

```bash
# edit docker/config.toml first: set admin_password!
docker compose up -d --build
# open http://localhost:8080
```

The `./data` volume holds the database, recordings, motion pre-buffer,
snapshots and time-lapse frames. The runtime image includes `ffmpeg` (ingest,
snapshots, motion, transcode, timelapse, broadcast, watermark) and `rsync`
(rsync backup/archive targets).

## Local development

Requires Rust (edition 2024 toolchain), `ffmpeg`, and `rsync` (for rsync backup
targets) on PATH.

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
| `ffmpeg_path` | `ffmpeg` | ingest/snapshot/motion/transcode binary |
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
| `admin` | everything, including user management and dual-auth setup |
| `site_admin` | cameras, rules, notifications, system logs, all cameras (no user management) |
| `manager` | camera CRUD/recording/delete and action rules; only cameras granted by permissions |
| `spectator` | live/playback/snapshot on permitted cameras |

Permissions are a per-camera 4-bit mask: live `1`, playback `2`, record `4`,
snapshot `8`. `admin` and `site_admin` are unrestricted on cameras. Password
hashes use Argon2id; bearer tokens live in memory and are per-user revocable.
Users can have an activation schedule (336-digit 0/1 weekly) and an inactivity
auto sign-out timeout. Optional LDAP/LDAPS authentication falls back to a
configured directory when local passwords fail. Dual Authorization can require
a second user's approval for sensitive actions: the action returns HTTP 202
with `{dual_auth_required:true, request_id, token, action, expires_at}`,
another eligible user approves/rejects it, and the original request is retried
with `X-Dual-Auth: <token>`.

## Cameras & protocols

- **Sources**: `rtsp://`, `rtsps://`, `rtmp://`, `rtmps://`, `http://`,
  `https://` (ffmpeg handles the transport). Optional `transport`
  (`tcp`/`udp`) and ONVIF credentials (password never returned by the API).
- **ONVIF Profile S**: WS-Discovery (`/api/onvif/discover`), probe/register,
  media profiles/stream URIs, PullPoint event subscription (motion, tamper,
  PIR, intrusion/line, analytics, video loss), and PTZ
  (move/stop/absolute/presets/patrols/auto-track).
- **Camera options**: `substream_url`, `dual_recording`, `sub_retention_days`,
  `quota_gb`, `clip_minutes` (1–240, overrides segment length), `time_lapse_seconds`,
  `edge_source` (directory polled every 15 s for camera-SD-card MP4s),
  `vendor`, `group_id`, `fisheye_mode` (`fisheye`/`equirect`/`panorama`),
  `osd_show_name/time/position` + `osd_position`, `privacy` masks (static +
  dynamic for 5 s after events), `analytics_enabled`/`analytics_config`.
- **Batch**: `GET /api/cameras/export` (XLSX), `POST /api/cameras/import`
  (XLSX/CSV), `POST /api/cameras/scan` (host/port range), camera groups,
  `GET /api/compat` (vendor presets + ingest/ONVIF catalog).
- **Vendor events**: `POST /hooks/camera/{token}` accepts vendor payloads
  (AXIS ACAP / Hikvision Smart Events / Dahua IVS / ONVIF / custom names) and
  normalizes them to rcam event kinds.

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
- **Dual recording** — with `dual_recording`, the `substream_url` is recorded
  in parallel as `sub_*.mp4` with its own `sub_retention_days`.
- **Time-lapse** — periodic JPEG frames under `timelapse/<cam>/`; render/clear
  from the camera manage panel or API.
- **Edge recording** — MP4 files dropped into `edge_source` are copied in,
  indexed, and emitted as `edge` events.
- **Retention** — by age (per-camera `retention_days` or global default), by
  global `max_storage_gb`, and by per-camera `quota_gb`; locked/protected
  recordings are never deleted.

## Playback & recording protection

- Player with 0.5x–4x speed, 1/30 s frame step, event/bookmark jump,
  click-to-seek, zoomable timeline (Ctrl+wheel / touch pinch), and image
  enhancement (brightness/contrast/saturation/SVG sharpen).
- `POST /api/recordings/{id}/lock` and `/protect` lock recordings from
  retention; `GET /api/recordings/{id}/protection` reports state.
- `GET /api/recordings/{id}/download` streams a file (with optional
  `watermark=1` burning camera name + timestamp); `POST /api/recordings/merge`
  concatenates clips into one MP4; `POST /api/recordings/verify` /
  `/verify-all` compute SHA-256 checksums; `POST /api/recordings/sync`
  reconciles the database with the filesystem;
  `POST /api/tools/transcode` converts a recording.
- **Share links** (`/api/share-links`, public `/share/{token}`): optional
  password (Argon2id), expiry, max views, revoke. The standalone share page
  plays/downloads the clip without a login.
- **Phone camera stream**: `/livecam/{token}` page uploads JPEG frames via
  `/livecam/{token}/frame`; viewers pull `/livecam/{token}/stream.mjpg`.

## Live monitoring

- Up to 100-channel live grid; tiles request the sub-stream automatically when
  >4 tiles or layout width ≥3 columns. MSE (fragmented MP4) playback assumes
  H.264.
- Layouts (`custom`, `alert`, `group`, `rotation`) with sequential rotation
  (`rotation_seconds`), alert filters, and alert panel (5 s polling).
- Maps: sites, floors (`level`, custom `tile_url` or `image_url`), markers.
- I/O channels with manual trigger API/UI and public `POST /io/{token}` hook.
- RTMP broadcast out (e.g. YouTube): `POST /api/cameras/{id}/broadcast`,
  `DELETE` to stop, `GET` for status.
- PWA assets: `/manifest.json`, `/sw.js`, `/icon.svg`; installable from the
  browser with a cached app shell.
- **Radiology PACS Precision UI**: clinical light workstation shell with
  selected-camera study banner, live system vitals (`GET /api/status`, including
  `max_storage_bytes`), hanging-protocol density selector (`Auto`, `1`, `2`, `5`
  hero+priors with double-click hero swap, `10`, `12`), grouped camera rail with
  caliper nav pointer, graduated X/Y rulers, recessed `#11161d` matted wells,
  and per-tile hover HUD controls (mute, main/sub stream switch, snapshot,
  record toggle, digital zoom, Optical Diag shortcut, fullscreen).

## Optical diagnostics & calibration

- **Optical Diag tab**: stream diagnostics matrix, live calibration well (MSE
  with snapshot fallback), 16-step grayscale wedge, GOP frame structure bar,
  arrival jitter sparkline, Exposure/Brightness/Contrast/Saturation/IR/WDR/HDR
  controls with live preview, Undo/Reset, and Session Record log.
- `GET /api/optics/diagnostics`: returns cached `ffprobe` results and saved
  per-camera calibrations filtered by caller camera privileges (`PRIV_LIVE`).
- `POST /api/cameras/{id}/optics/probe` and `POST /api/optics/probe-all`:
  probe live streams via `ffprobe` (75 packets, 10 s timeout, concurrency 4,
  capped at 24 cameras on probe-all) for codec, resolution, fps, pixel format,
  color space/HDR, bitrate, GOP/keyframe interval, jitter, packet loss, and
  `Pass` / `Marginal` / `Fail` grade.
- `PUT /api/cameras/{id}/optics/calibration`: validates and persists per-camera
  image calibration settings (`manage_cameras` + `PRIV_ALL`).
- Stored under `settings` keys `optics_probes` and `optics_calibration` (no
  schema migration required); all probe/calibration actions write to the
  system log.

## Analytics

rcam ships no ML model. Enable analytics per camera, optionally set a global
or per-camera `detector_url` + bearer `api_key` (`/api/analytics/settings`),
and run any HTTP service that accepts:

```json
{
  "camera_id": "...", "camera_name": "...", "timestamp": "...",
  "image": "<base64 jpeg>", "image_mime": "image/jpeg",
  "zones": [{"id":1,"name":"door","kind":"intrusion","x":0,"y":0,"w":1,"h":1,"params":{}}]
}
```

and returns `{"detections":[{"label":"person","bbox":[x,y,w,h],"confidence":0.9,
"zone":"door","plate":"...","face":"..."}],"counts":{"person":1}}`. The worker
runs per-camera at `interval_seconds` with `cooldown_seconds`, interprets
detections against zones/face profiles, persists counts, and emits events
(`person`, `vehicle`, `plate`, `face`, `intrusion`, `loitering`, `crowd`,
`vacancy`, `smoke`, `analytics`) into automation/notifications.
`GET /api/analytics/reports` aggregates counts/events; `GET /api/analytics/search`
queries event details/kinds with RBAC camera filtering. Face profiles:
`/api/face-profiles` (10,000 cap). Camera-native/vendor events can also be
pushed to `/hooks/camera/{token}`.

## Notifications

- **Email (SMTP)** — none/STARTTLS/TLS, up to 10 recipients, optional snapshot
  attachment. Password is masked on read and preserved when saved blank.
- **Webhooks** — outbound JSON POST, CRUD + test.
- **Push** — ntfy-compatible plain-text POST with `Title`/`Tags` headers and
  optional bearer token.
- **SMS** — generic HTTP gateway URL + API key (masked/merged) + optional
  body template + test endpoint; requires an external gateway.
- **Per-event rules** (`motion`, `tamper`, `pir`, `camera_lost`,
  `camera_resumed`, `camera_enabled`, `camera_disabled`, `edge`, `action_rule`,
  analytics kinds) choose channels, combine repeated events over `min_interval`
  seconds, mute on a 0/1 schedule, and render `{camera}`, `{event}`, `{time}`,
  `{detail}`, `{count}` templates. Failures are written to the system log.

## Action rules, modes & geofences

Triggered rules match camera events (`motion`, `camera_lost`, `camera_resumed`,
`camera_enabled`, `camera_disabled`, analytics kinds, `webhook`) with an
optional active window and per-trigger `min_interval`; scheduled rules fire on
0→1 edges of their 0/1 firing schedule. Up to 5 triggers and 5 actions per
rule. Actions: `record` (continuous override), `snapshot`, `notify` (send via
configured notification channels) and `webhook` (outbound JSON POST). Each
triggered rule exposes a random inbound token: `POST /hooks/{token}` accepts a
JSON body and triggers the rule with HTTP 202. Treat hook URLs as secrets.

**Modes** (`GET|POST /api/modes`, `PUT|DELETE /api/modes/{id}`,
`POST /api/modes/{id}/activate`, `GET /api/modes/active`) are named
operational profiles with an optional 0/1 schedule (the worker switches the
active mode on schedule edges). **Geofences**
(`/api/geofences`) hold `{name,lat,lon,radius_m,mode_inside,mode_outside,enabled}`;
`POST /api/geofence/evaluate {lat,lon}` returns the nearest fence hit, distance
and applied/active mode. Any device/app can POST coordinates.

## Backup, archive & multi-site

- **Backup targets** (`/api/backup-targets`): `webdav`, `s3`, `azure`, `rsync`
  with optional schedule interval, run-now endpoint, masked secrets, S3 SigV4
  signing, and `rsync` binary invocation for rsync targets.
- **Archive rules** (`/api/archive-rules`): select by camera, day/time window,
  and event mode (kind filter matches events within 600 s after segment start,
  scanning latest 200k events), upload through a target, optionally delete
  unlocked local copies after upload; run now or on a 0/1 schedule.
- **Multi-site servers** (`/api/sites`): register remote rcam servers (`api_url` +
  masked token), ping, failover manifest, version check (flags outdated sites),
  and camera migration (`POST /api/cameras/{id}/migrate {site_id}` posts the
  camera config to the target then removes it locally).

## Logs & system

- Event log (`GET /api/events`) and system log (`GET /api/logs`).
- Log settings (`GET|PUT /api/logs/settings`): retention days, max rows,
  automatic rotation, syslog host/port/protocol (UDP/TCP) forwarding.
- `GET /api/logs/export?format=html|xlsx` downloads logs; `POST /api/logs/rotate`
  trims old rows; `POST /api/logs/syslog/test` sends a test RFC 5424 line.
- `GET /api/time` (public) returns `{now,local,unix,timezone,offset_seconds,ntp}`
  for client/device clock display; rcam does not serve NTP (use host NTP).

## API surface

All `/api/*` routes except `POST /api/login` and `GET /api/time` require
`Authorization: Bearer <token>`. Public routes: `/hooks/{token}`,
`/hooks/camera/{token}`, `/io/{token}`, `/livecam/{token}*`, `/share/{token}*`,
PWA assets (`/manifest.json`, `/sw.js`, `/icon.svg`), `/app.js`, `/style.css`,
and `/recordings/*` (static segment files, unauthenticated).

- **Auth/users**: `POST /api/login`, `POST /api/logout`, `GET /api/me`,
  `GET|POST /api/users`, `PUT|DELETE /api/users/{id}`
- **Time**: `GET /api/time`
- **Cameras**: `GET|POST /api/cameras`, `GET|PUT|DELETE /api/cameras/{id}`,
  `POST /api/cameras/{id}/recording`, `GET /api/cameras/{id}/snapshot`,
  `GET /api/cameras/{id}/live` (`?stream=sub`), `POST /api/cameras/{id}/migrate`,
  `POST /api/cameras/{id}/onvif/probe`
- **Camera data**: `GET|POST /api/cameras/{id}/masks`, `PUT|DELETE /api/masks/{id}`,
  `GET|POST /api/camera-groups`, `PUT|DELETE /api/camera-groups/{id}`,
  `POST /api/cameras/import`, `GET /api/cameras/export`,
  `POST /api/cameras/scan`
- **PTZ**: `POST /api/cameras/{id}/ptz/move|stop|absolute|auto-track`,
  `GET|POST /api/cameras/{id}/ptz/presets`,
  `DELETE /api/ptz/presets/{id}`, `POST /api/ptz/presets/{id}/goto`,
  `GET|POST /api/cameras/{id}/ptz/patrols`, `PUT|DELETE /api/ptz/patrols/{id}`
- **ONVIF**: `POST /api/onvif/discover|probe|register`
- **Layouts/maps/I/O**: `GET|POST /api/layouts`, `PUT|DELETE /api/layouts/{id}`,
  `GET|POST /api/io-channels`, `PUT|DELETE /api/io-channels/{id}`,
  `POST /api/io-channels/{id}/trigger`, `GET|POST /api/map-sites`,
  `PUT|DELETE /api/map-sites/{id}`, `GET|POST /api/map-sites/{id}/floors`,
  `DELETE /api/map-floors/{id}`, `GET|POST /api/map-floors/{id}/markers`,
  `DELETE /api/map-markers/{id}`
- **Live extras**: `GET|POST /api/cameras/{id}/livecam`,
  `DELETE /api/livecam/{id}`, `GET|POST|DELETE /api/cameras/{id}/broadcast`,
  `GET|DELETE /api/cameras/{id}/timelapse`,
  `POST /api/cameras/{id}/timelapse/render`
- **Recordings**: `GET /api/recordings?camera_id=&limit=`,
  `DELETE /api/recordings/{id}`, `POST /api/recordings/{id}/lock`,
  `GET|POST /api/recordings/{id}/bookmarks`, `DELETE /api/bookmarks/{id}`,
  `PUT|DELETE /api/recordings/{id}/protect`,
  `GET /api/recordings/{id}/protection`,
  `GET /api/recordings/{id}/download`, `POST /api/recordings/{id}/verify`,
  `POST /api/recordings/verify-all`, `POST /api/recordings/sync`,
  `POST /api/recordings/merge`, `GET|POST /api/share-links`,
  `POST|DELETE /api/share-links/{id}`, `POST /api/tools/transcode`
- **Analytics**: `GET|PUT /api/analytics/settings`,
  `GET|POST /api/cameras/{id}/analytics-zones`,
  `PUT|DELETE /api/analytics-zones/{id}`, `GET|POST /api/face-profiles`,
  `PUT|DELETE /api/face-profiles/{id}`, `GET /api/analytics/reports`,
  `GET /api/analytics/search`
- **Events/rules**: `GET /api/events`, `GET /api/status`,
  `GET|POST /api/rules`, `GET|PUT|DELETE /api/rules/{id}`,
  `POST /hooks/{token}`, `POST /hooks/camera/{token}`
- **Notifications**: `GET /api/notifications`, `PUT /api/notifications/email`,
  `POST /api/notifications/email/test`, `PUT /api/notifications/push`,
  `POST /api/notifications/push/test`, `PUT /api/notifications/sms`,
  `POST /api/notifications/sms/test`,
  `GET|POST /api/notifications/webhooks`,
  `PUT|DELETE /api/notifications/webhooks/{id}`,
  `POST /api/notifications/webhooks/{id}/test`,
  `PUT /api/notifications/rules/{kind}`
- **Modes/geofencing**: `GET|POST /api/modes`, `GET /api/modes/active`,
  `PUT|DELETE /api/modes/{id}`, `POST /api/modes/{id}/activate`,
  `GET|POST /api/geofences`, `PUT|DELETE /api/geofences/{id}`,
  `POST /api/geofence/evaluate`
- **Dual auth**: `GET|PUT /api/dual-auth/config`,
  `GET /api/dual-auth/requests`,
  `POST /api/dual-auth/requests/{id}/approve|reject`
- **LDAP**: `GET|PUT /api/settings/ldap`, `POST /api/settings/ldap/test`
- **Sites**: `GET|POST /api/sites`, `PUT|DELETE /api/sites/{id}`,
  `POST /api/sites/{id}/ping`, `GET /api/sites/failover`,
  `POST /api/sites/version-check`
- **Backup/archive**: `GET|POST /api/backup-targets`,
  `PUT|DELETE /api/backup-targets/{id}`,
  `POST /api/backup-targets/{id}/run`, `GET|POST /api/archive-rules`,
  `PUT|DELETE /api/archive-rules/{id}`,`POST /api/archive-rules/{id}/run`
- **Logs/tools**: `GET /api/logs`, `GET /api/logs/export`,
  `GET|PUT /api/logs/settings`, `POST /api/logs/rotate`,
  `POST /api/logs/syslog/test`, `GET /api/compat`
- **Share & phone camera public pages**: `GET /share/{token}`,
  `GET /share/{token}/meta`, `GET /share/{token}/media`,
  `GET /livecam/{token}`, `POST /livecam/{token}/frame`,
  `GET /livecam/{token}/stream.mjpg`

## Architecture

```
src/
  main.rs         bootstrap, graceful shutdown
  config.rs       TOML config + validation
  db.rs           SQLite schema/migrations, CRUD, retention selectors
  auth.rs         roles, Argon2id, bearer tokens, dual-auth middleware
  schedule.rs     7×48 half-hour schedule parsing/validation/evaluation
  recorder.rs     per-camera ffmpeg supervisor, continuous/motion/sub/time-lapse
  motion.rs       ffmpeg scene-score motion probes
  media.rs        snapshot capture/save
  automation.rs   action-rule validation + event/notification worker
  notify.rs       email/webhook/push/sms dispatch, templates, validation
  cam_ops.rs      groups, privacy masks, layouts, I/O, maps, ONVIF, PTZ, import/scan
  system_ops.rs   time, dual-auth, LDAP settings, modes/geofences, sites, backup/archive, logs/syslog
  playback_ops.rs protect/download/verify/sync/merge/share links/transcode
  media_ops.rs    phone-as-camera ingest, broadcast, time-lapse, edge sync, vendor event hook
  analytics.rs    analytics detector worker, zones, face profiles, reports/search
  onvif.rs        WS-Discovery, SOAP device/media/PTZ/events client
  ldap.rs         LDAP/LDAPS bind + filter authentication
  api.rs          axum router, handlers, RBAC checks, background workers
web/              embedded SPA + PWA assets (include_str!)
```

- **Ingest**: one supervised `ffmpeg` process per active camera remuxes
  RTSP/RTMP → timestamped MP4 segments; mode changes (schedule/override/motion)
  are reconciled once per second. Dual recording supervises a second sub-stream
  process; time-lapse captures JPEG frames. Restarts use exponential backoff;
  state changes are written to the event log.
- **Recording index**: a scanner indexes settled segment files into SQLite;
  retention deletes by age (per-camera override), per-camera quota, global size
  budget, and orphan rows, never touching locked/protected recordings.
- **Live view**: a second ffmpeg process per viewer pipes fragmented MP4 to
  the HTTP response (video filter chain applies privacy masks, OSD and
  dewarp); the child dies when the client disconnects.
- **Background workers**: recorder reconciliation, motion probes, retention,
  scanner, ONVIF PullPoint events, PTZ patrols, analytics detector, nightly
  mode schedules, backup/archive schedules, log rotation/syslog forwarding,
  edge sync.

## Known limitations

- `/recordings/*` static files are unauthenticated — keep behind a trusted
  LAN or reverse proxy with auth until tokenized URLs land.
- Recording files are not removed when a camera is deleted or migrated (the DB
  rows are); delete the camera folder manually to reclaim space.
- Live view assumes H.264 video (MSE support for H.265 varies by browser).
- Motion detection is scene-score based; object/face/plate recognition requires
  an external HTTP detector (no bundled ML model). Face embeddings/tags are
  stored but matching relies on detector-supplied labels.
- Schedules use server local time; segments are mapped to UTC from filenames,
  so set the container timezone if local-time boundaries matter.
- No app-level at-rest encryption: use volume encryption (LUKS/dm-crypt) for
  recordings; exports are protected by authenticated downloads, password
  share links and SHA-256 verification.
- No hardware joystick support; no native desktop/mobile apps (installable PWA
  instead). NTP is delegated to the host (`/api/time` only reports time).
- Scale targets in FEATURES.md (600 cameras, 5,000 multi-site servers) are
  architectural; they are not load-tested.
- Watermark text on downloads is the camera name (not a custom per-request
  label); archive event-kind filtering scans the latest 200k events.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
