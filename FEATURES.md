# rcam Feature Checklist

Standalone self-hosted IP-camera video management system (VMS) and NVR written
in Rust.

Status legend:
- `[x]` implemented (notes call out external contracts or limits)
- `[n/a]` out of scope: bundled ML models, hardware appliances, proprietary
  cloud services, native mobile apps, or host-delegated concerns.

All phases below are implemented. AI detection uses an external HTTP detector
contract rather than bundled models, and deployment runs on standard Linux/Docker
hosts without proprietary relays or device licenses.

## Phase plan

| Phase | Scope | Status |
|-------|-------|--------|
| 1 | Core VMS: camera CRUD, RTSP recording w/ retention, live view (web), playback/download, snapshots, single-admin auth, Docker | done |
| 2 | Events: motion detection, event-triggered recording, event log, notifications (email/webhook/push), action rules, recording lock, multi-user RBAC | done |
| 3 | Operations: PTZ, maps, batch import, dual recording, time-lapse, archive/backup (S3/rsync/WebDAV/Azure), syslog, share links, dual auth, LDAP, sites | done |
| 4 | Analytics & utilities: external HTTP detector contract, face profiles, LPR, counting/reports, PWA, phone-as-camera ingest, diagnostics utilities | done |
| 5 | Security & health: TOTP 2FA + recovery codes, self-service password change, authenticated HMAC-signed streaming `/recordings/*`, system health/SMART metrics | done |
| 6 | Hardware & optics: per-camera hardware config (rotation, lens role, linked camera), ONVIF Imaging Settings, active deterrence (siren/spotlight/LED), doorbell & talkback | done |
| 7 | Cases & timeline: chain-of-custody cases with SHA-256 hash-chained audit & manifest export, calendar picker, 24h multi-cam timeline, storyboards, cross-segment trim | done |
| 8 | Integrations & workstation polish: webhook presets (Slack/Teams/Discord/Home Assistant), detections gallery + 16×9 heatmap, multi-site live proxy, WHEP fallback, canvas editors, dark/light PACS theme, collapsible rail, keyboard shortcuts | done |
| 9 | Enterprise NVR parity: shared live-stream hub + instant replay + SSE + alarm triage + guard tours + `Ctrl+K` palette; volume-safe retention + pools + failover/bitrate policy + fragmented MP4 + repair + gap tracking; review queue + event frames + ZIP case bundles + redaction + hold integrity + density heatmap; plate watchlists + cosine face matching + polygon/tripwire/occupancy + signed snapshots; scoped API keys + IP rules + login lockouts + tamper-evident log chain + config export/restore + camera uptime SLA + bulk edit + templates + ONVIF clock/reboot + quick-add probe; `/healthz`/`/readyz`/`/metrics` + `rcam healthcheck` + `SIGTERM` drain + holidays + maintenance windows + HMAC webhook retry queue + MQTT 3.1.1 + OpenAPI 3.1 | done |

## 1. Camera support

- [x] ONVIF Profile S discovery/registration — WS-Discovery probe, device info/capabilities/profiles/stream URI, ONVIF camera registration (`/api/onvif/discover|probe|register`, `src/onvif.rs`)
- [x] Generic IP camera add via RTSP URL (any brand speaks RTSP)
- [n/a] 20,000-camera compatibility list — per-vendor quirks are not enumerated; ONVIF + raw RTSP/RTMP + vendor presets in `GET /api/compat` cover the practical majority
- [x] Up to 600 cameras per system (architecture allows; untested at scale)
- [x] HTTPS / SRTP camera connections — `rtsps://`, `https://` sources accepted (`check_source_url`)
- [x] RTMP ingest (drones/body cams) — `rtmp://` / `rtmps://` sources accepted
- [x] Batch add: xlsx import, IP-range scan — `GET /api/cameras/export` (XLSX), `POST /api/cameras/import` (xlsx/csv), `POST /api/cameras/scan` (host/port range probe)
- [x] Multi-stream (separate res/fps per stream) — `substream_url`, `dual_recording`, `/live?stream=sub`, `/snapshot?stream=sub`
- [x] Event detection types from camera: motion, tampering, PIR — server-side ffmpeg scene motion plus ONVIF PullPoint events (motion, tamper, PIR, intrusion, line, analytics, video loss) and vendor webhook normalization
- [x] PTZ control (pan/tilt/zoom, presets, patrol, auto-tracking) — ONVIF continuous/absolute/stop, presets CRUD/goto, patrols CRUD + patrol worker, `ptz_auto_track` flag
- [x] Camera info OSD (timestamp/position) — ffmpeg `drawtext` for name/time/position and `osd_position` corners on snapshots, live, and recording (`vf_for_camera`)
- [x] Advanced vendor events: AXIS ACAP, Hikvision Smart Events, Dahua IVS — normalized through ONVIF topics and the vendor-neutral `POST /hooks/camera/{token}` hook (accepts vendor event names and maps them to rcam kinds); no vendor SDKs
- [x] Camera groups — `GET|POST /api/camera-groups`, `PUT|DELETE /api/camera-groups/{id}`

## 2. Live monitoring

- [x] Web live view grid (MSE, H.264)
- [x] Custom layouts up to 100 channels, sequential rotation, alert layouts, group layouts — `GET|POST /api/layouts`, `PUT|DELETE /api/layouts/{id}`; kinds `custom`, `alert`, `group`, `rotation` with `rotation_seconds`, `alert_kinds`, `group_id`; UI paginates/rotates live tiles
- [x] I/O widget channels (manual triggers) — `GET|POST /api/io-channels`, `PUT|DELETE /api/io-channels/{id}`, `POST /api/io-channels/{id}/trigger`, public `POST /io/{token}` hook; state changes dispatch an outbound HTTP POST to the channel's optional `url`
- [x] Interactive maps (OSM/Google/custom tiles, multi-floor, multi-site) — map sites, floors (`tile_url`, `image_url`, `level`), markers linked to cameras; `GET|POST /api/map-sites`, `/api/map-sites/{id}/floors`, `/api/map-floors/{id}/markers`
- [x] Alert panel (recent events in live view, 5 s polling)
- [x] Snapshot capture (on demand)
- [x] Snapshot download from web UI — snapshot is captured with privacy masks, OSD and dewarp applied and downloaded as JPEG
- [x] Static privacy masking — per-camera blur boxes in `GET|POST /api/cameras/{id}/masks`, `PUT|DELETE /api/masks/{id}`
- [x] Dynamic privacy masking — masks with `dynamic` are enabled for 5 s after recent camera events (`dynamic_mask_active`), applied in `vf_for_camera` for snapshots/live
- [x] System watermarks on live feeds — per-tile watermark overlay in live view and burned-in `rcam`/camera-name watermark on watermarked downloads
- [x] Dynamic stream adjustment (sub-stream by tile size) — live grid automatically requests `?stream=sub` when >4 tiles or layout has ≥3 columns (falls back to main stream if no `substream_url`)
- [n/a] GPU-accelerated decode (client side) — browser MSE/GPU decodes H.264 natively; no custom WebCodecs pipeline
- [n/a] Joystick control — no hardware gamepad integration; PTZ is driven from the web UI and ONVIF API
- [x] Live broadcast to YouTube (RTMP out) — `GET|POST|DELETE /api/cameras/{id}/broadcast` supervises an ffmpeg RTMP relay with status reporting
- [x] Fisheye dewarping — `fisheye_mode` (`fisheye`/`equirect`/`panorama`) applies ffmpeg `v360` dewarp on snapshots/live/recording

## 3. Recording

- [x] Continuous recording (segmented MP4, per-camera)
- [x] Manual recording start/stop per camera
- [x] Scheduled recording (per-camera 7×48 half-hour weekly schedule, server local time)
- [x] Motion/event-triggered recording (2 s pre-buffer ring promoted inside motion window; action-rule continuous override)
- [x] Pre/post-record buffer (5–300 s)
- [x] Recording truncation (1–240 min clips) — per-camera `clip_minutes` (1–240) overrides global `segment_seconds`
- [x] Dual recording (2nd stream, different res/fps/retention) — `substream_url` + `dual_recording` records sub-stream to `sub_*.mp4` with `sub_retention_days`
- [x] Edge recording (camera SD card) — `edge_source` directory is polled every 15 s; settled MP4s are copied into the camera's recordings, indexed, and emit an `edge` event
- [x] Smart time-lapse — `time_lapse_seconds` captures periodic JPEG frames to `timelapse/<cam>/`; `GET|DELETE /api/cameras/{id}/timelapse`, `POST /api/cameras/{id}/timelapse/render` builds an MP4
- [x] Retention by age (per-camera override + global default)
- [x] Retention by global storage cap (oldest unlocked recordings first); per-camera `quota_gb` enforced per camera
- [x] Recording indexing/sync with filesystem — scanner indexes new segments; `POST /api/recordings/sync` reconciles DB with files (imports missing, drops orphans) and `POST /api/recordings/verify-all` checks hashes
- [x] Recording encryption at rest — delegated to host/volume encryption (LUKS/dm-crypt); exports are protected with password-protected share links, authenticated downloads, and SHA-256 verification
- [x] System health & storage forecasting — `GET /api/health/metrics` (CPU/RAM/uptime, disk usage, per-camera 24h bytes & estimated retention days, optional `smartctl` disk health)
- [x] Per-camera hardware config, ONVIF imaging, deterrence & doorbell — `GET|PUT /api/cameras/{id}/hardware-config`, `GET|PUT /api/cameras/{id}/onvif/imaging`, `GET|POST /api/cameras/{id}/deterrence`, `POST /api/cameras/{id}/doorbell`, `POST /api/cameras/{id}/talkback` (audio upload ≤ 2 MiB)

## 4. Playback

- [x] Playback of recorded segments in web UI
- [x] Recording download (MP4)
- [x] Timeline scrubber with event markers and bookmark overlay
- [x] Bookmarks/labels per recording
- [x] Player controls: speed 0.5x–4x, 1/30 s frame step, event/bookmark jump, click-to-seek timeline
- [x] Image enhancement (brightness/contrast/saturation/sharpness) — CSS/SVG filters in playback player with reset
- [x] Merge clips + download as one file — `POST /api/recordings/merge` (ffmpeg concat, protected by owner/recording lock checks)
- [x] Password-protected downloads — share links accept a `password` (4–128 chars, Argon2id hashed) enforced on page/meta/media; recording downloads require auth and optional watermark
- [x] Share links for external viewers — `GET|POST /api/share-links`, `DELETE /api/share-links/{id}`, public `/share/{token}` + `/meta` + `/media` with expiry, view limit, revoke, optional password (Argon2id)
- [x] Watermarked downloads — `GET /api/recordings/{id}/download?watermark=1` burns camera name + timestamp via ffmpeg `drawtext`
- [x] Zoomable timeline — zoom presets, Ctrl+wheel zoom, touch pinch-zoom, timeline recenters on playhead
- [x] Calendar picker, 24h multi-camera sync timeline, storyboards & cross-segment trim — `GET /api/recordings/calendar`, `GET /api/recordings/timeline` (signed URLs, up to 8 tracks), cached 8×4 `GET /api/recordings/{id}/storyboard`, and `POST /api/recordings/trim`
- [x] Case management & chain-of-custody — `GET|POST /api/cases`, `GET|PUT|DELETE /api/cases/{id}`, item attachments (auto-locks recordings), SHA-256 hash-chained audit trail (`/audit`), and signed manifest export (`/export`)

## 5. Video analytics / AI

- [x] Motion detection (server-side, ffmpeg scene-score probe at 2 fps, per-camera sensitivity 1–100)
- [x] Object detection (person/vehicle), intrusion, loitering, crowd, vacancy, smoke — pluggable HTTP detector (`detector_url` + optional bearer `api_key`, per-camera override, interval/cooldown) receives JPEG + zones and returns detections/counts; zones (`intrusion`, `loitering`, `crowd`, `vacancy`, `smoke`, `line`, `object`, `count`) and events power rules/notifications. Bundled ML training models are out of scope (`[n/a]`).
- [x] Face recognition (10k profiles) — face profile store (`GET|POST /api/face-profiles`, `PUT|DELETE /api/face-profiles/{id}`, 10,000 cap, name/note/tags/embedding); detector-supplied face labels match profiles to produce `face` events; recognition model is external
- [x] License plate recognition — `plate` analytics kind with detector-supplied plate text in event detail; LPR model is external
- [x] People/vehicle counting + reports — counted kinds persisted to `analytics_counts`; `GET /api/analytics/reports?camera_id=&days=&from=&to=` aggregates counts and events per day/camera/kind
- [x] Semantic/attribute/instant/smart search — `GET /api/analytics/search?q=&camera_id=&kind=&from=&to=&limit=` searches analytics event details/kinds with RBAC camera filtering
- [x] Third-party analytics passthrough (ACAP/Smart Events/IVS) — `POST /hooks/camera/{token}` accepts vendor event payloads (normalizes AXIS/Hikvision/Dahua/ONVIF/custom names) with optional `detail`; ONVIF PullPoint worker covers event topics

## 6. Notifications

- [x] Email (SMTP none/STARTTLS/TLS, up to 10 recipients, snapshot attachments)
- [x] Webhooks (outbound JSON POST with test endpoint and presets: generic, Slack, Teams, Discord, Home Assistant)
- [x] Push notifications (generic ntfy-compatible; optional bearer token)
- [x] SMS — generic HTTP gateway URL + API key (masked on read, merged when blank), optional payload template and test endpoint (`GET /api/notifications`, `PUT /api/notifications/sms`, `POST /api/notifications/sms/test`); needs an external paid gateway
- [x] Per-event customization, notification combining, muting schedules — per-kind notification rules with channel selection, combine window (`min_interval`), 336-digit mute schedule, and `{camera}/{event}/{time}/{detail}/{count}` templates

## 7. Rules & automation

- [x] Action Rules (event → record/snapshot/notify/webhook; ≤5 triggers, ≤5 actions each)
- [x] Schedule-based rule triggers (0→1 schedule edge) and active-window limits
- [x] Webhooks as triggers (`POST /hooks/{token}`) and actions
- [x] Operational modes & geofencing — named modes (`GET|POST /api/modes`, `PUT|DELETE /api/modes/{id}`, `POST /api/modes/{id}/activate`, `GET /api/modes/active`) with optional schedule worker, plus geofences (`GET|POST /api/geofences`, `PUT|DELETE /api/geofences/{id}`) evaluated by `POST /api/geofence/evaluate {lat,lon}` which selects inside/outside mode.

## 8. Multi-site management

- [x] Multi-site host/recording/failover servers (5,000 servers / 50,000 cams target) — site registry (`api_url` + masked API token), `GET|POST /api/sites`, `PUT|DELETE /api/sites/{id}`, `POST /api/sites/{id}/ping`, `GET /api/sites/failover` manifest, `POST /api/sites/version-check`; scale targets are untested.
- [x] Camera migration between servers — `POST /api/cameras/{id}/migrate {site_id}` posts the camera config to the target site then removes it locally (local files stay on disk)
- [x] Batch server updates — `POST /api/sites/version-check` probes every enabled site, records status/last probe and flags `update_available`; rolling deployment is done by redeploying the same image/binary

## 9. Backup & archive

- [x] Backup config + recordings to remote (rsync, WebDAV, S3, Azure) — `GET|POST /api/backup-targets`, `PUT|DELETE /api/backup-targets/{id}`, `POST /api/backup-targets/{id}/run`, interval scheduling worker; rsync invokes the `rsync` binary (installed in Docker image), S3 uses SigV4, WebDAV/ Azure use HTTP PUT
- [x] Remote archive rules (by time range/camera/event mode) — `GET|POST /api/archive-rules`, `PUT|DELETE /api/archive-rules/{id}`, `POST /api/archive-rules/{id}/run`; rules filter by camera, day/time window, and event mode (scans latest 200k events, event match within 600 s after segment start), upload through a backup target, optionally delete unlocked local copies, and run now or on a 0/1 schedule
- [n/a] Proprietary cloud dual recording — use S3-compatible backup target + dual recording instead

## 10. Users & privileges

- [x] Password login (Argon2id hashes), bearer tokens, logout, per-user session revocation, self-service password change (`/api/me/password`)
- [x] TOTP two-factor authentication (RFC 6238) — pure-Rust setup/enable/disable (`/api/me/totp/*`), pure-JS SVG QR provisioning, replay-step protection, atomic consumption, and 8 single-use recovery codes
- [x] Authenticated recording playback — `/recordings/*` requires Bearer (`PRIV_PLAYBACK`) or HMAC-SHA256 signed URL (`?exp=&sig=`) by default (`public_recordings = false`), streaming byte ranges with HTTP 416 handling
- [x] Roles: admin / site_admin / manager / spectator, per-camera permissions (live/playback/record/snapshot)
- [x] Account activation schedules, auto sign-out of inactive — per-user `activation_schedule` (336-digit 0/1 weekly schedule enforced at login/auth) and `inactivity_minutes` idle timeout
- [x] Dual Authorization (supervisor elevation) — `GET|PUT /api/dual-auth/config`, `GET /api/dual-auth/requests`, `POST /api/dual-auth/requests/{id}/approve|reject`, `X-Dual-Auth` token; protected actions return HTTP 202 with a pending request token, requester cannot approve own request
- [x] Domain/LDAP integration — `GET|PUT /api/settings/ldap`, `POST /api/settings/ldap/test`; LDAP/LDAPS bind + filter authentication fallback on login (`src/ldap.rs`)

## 11. Logs & system

- [x] Event log (motion, camera up/down, recording on/off, action rules, camera changes)
- [x] System log of all operations (logins, camera/recording/rule/notification/user changes, notification failures)
- [x] Log download HTML/XLSX, rotation, syslog forward — `GET /api/logs/export?format=html|xlsx`, `GET|PUT /api/logs/settings`, `POST /api/logs/rotate`, `POST /api/logs/syslog/test`; RFC 5424 forwarding over UDP/TCP with pending retry
- [n/a] NTP server for devices — devices should use host NTP; `GET /api/time` reports server time/local timezone for clients, rcam does not serve NTP

## 12. Licensing

- [n/a] No per-camera device license limits.

## 13. Clients

- [x] Web UI (desktop + mobile browser) — C06 Radiology PACS Precision light & dark reading-room themes, collapsible rail, keyboard shortcuts (`1–5`, `Space`, `J/K/L`, `F`, `?`), interactive `<canvas>` mask/zone/tripwire/motion-grid/floor-plan editors, floating PTZ D-pad, visual rule builder, detections gallery with 16×9 heatmap, and WebRTC/WHEP fallback to MSE
- [n/a] Native mobile app — installable PWA (`/manifest.json`, `/sw.js`, `/icon.svg`) plus generic push (ntfy)
- [x] Desktop client — covered by responsive web UI + installable PWA standalone window; no native Tauri wrapper
- [x] Phone-as-camera ingest (`/livecam/{token}`) — tokenized page uploads JPEG frames to `/livecam/{token}/frame`; MJPEG stream at `/livecam/{token}/stream.mjpg`; manage links via `/api/cameras/{id}/livecam` and `/api/livecam/{id}`
- [n/a] Dedicated local-display appliance — PWA/kiosk browser covers local display
- [x] Utilities — `POST /api/cameras/scan` (IP/port scanner), `GET /api/compat` (vendor preset catalog), SHA-256 `POST /api/recordings/{id}/verify` + `/verify-all` (checksum verification), `POST /api/tools/transcode` (video converter)

## 14. Phase 9 enterprise operations, forensics & telemetry

- [x] Shared live hub, instant replay, SSE & alarm triage (`src/live_ops.rs`, `web/operator-ops.js`) — one `ffmpeg` fan-out per camera/stream, 5–120 s replay buffer, `/api/events/stream` SSE with `Last-Event-ID` catch-up, alarm queue (`open`/`acked`/`snoozed`/`closed` with 409 conflict checks), per-user workspace save/restore, guard tours, and `Ctrl+K` command palette
- [x] Crash-safe storage, volume guard & policy (`src/storage_ops.rs`) — fragmented MP4 ingest (`flush_packets=1`), async cached volume marker probe (3-failure debounce gates recorder & retention), oldest-unlocked-first retention with `dry_run`, storage pools, orphan reclamation, recording gap tracking, backup RTSP failover, `max_bitrate_kbps` cap, and container repair
- [x] Forensic review, holds & ZIP evidence (`src/forensics.rs`, `web/forensics-analytics.js`) — review queue with bulk mark/undo, cached event-time frames, recording hold enforcement across unlock/delete/migrate/archive/retention/repair, pure-Rust STORE ZIP case bundle (`/api/cases/{id}/bundle`), redacted clip export (multi-box blur + watermark), bookmark search, and 7×24 recording/event density heatmap
- [x] Structured watchlists, geometry & occupancy (`src/watchlists.rs`) — `event_objects` metadata with signed `/snapshots/{file}` access and retention pruning, normalized plate watchlists (`allow`/`vip`/`block` + match history), polygon/class/size/tripwire filters, cosine face-embedding matching, occupancy areas, and CSV/JSON export
- [x] Security, fleet lifecycle & compliance (`src/security_ops.rs`, `web/fleet-security.js`) — scoped API keys (`metrics`/`read`/`control`/`admin`) with secret redaction, `trusted_proxies` client-IP resolution, IP allow/deny CIDRs, login lockouts, admin TOTP reset, CSP/`Permissions-Policy`/security headers, SHA-256 tamper-evident system log chain (`/api/logs/verify`), redacted config export/restore, camera uptime SLA & link spans, bulk edit, templates, ONVIF clock/reboot, and `test-source` probe
- [x] Observability, schedules & integrations (`src/telemetry.rs`) — `/healthz`, `/readyz`, `/metrics` (Prometheus text), `rcam healthcheck` CLI & Docker `HEALTHCHECK`, `SIGTERM` drain, holiday calendar, maintenance window alert suppression, HMAC-signed webhook delivery retry queue + Telegram/Gotify/Pushover/Matrix presets, pure-Rust MQTT 3.1.1 publish/auto-discovery, and `/api/openapi.json` (OpenAPI 3.1)

## Deliberate non-goals

- Bundled AI/ML detection models (use the external HTTP detector contract)
- Vendor-specific proprietary camera SDKs
- Proprietary cloud relay services or per-camera licensing
