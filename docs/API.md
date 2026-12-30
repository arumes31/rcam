# API & Architecture Reference

All `/api/*` routes except `POST /api/login` and `GET /api/time` require `Authorization: Bearer <token>`.

Public routes: `/healthz`, `/readyz`, `/hooks/{token}`, `/hooks/camera/{token}`, `/io/{token}`, `/livecam/{token}*`, `/share/{token}*`, PWA assets (`/manifest.json`, `/sw.js`, `/icon.svg`), `/app.js`, `/dashboard-account.js`, `/playback-cases.js`, `/canvas-editors.js`, `/operator-ops.js`, `/forensics-analytics.js`, `/fleet-security.js`, and `/style.css`.

`/recordings/*` and `/snapshots/*` require either `Authorization: Bearer <token>` (checked for per-camera `PRIV_PLAYBACK` / `PRIV_SNAPSHOT`, `read` scope for API keys) or an HMAC-SHA256 signed query (`?exp=<unix>&sig=<hex>`) unless `public_recordings = true` (recordings only).

### Phase 9 Live Ops, Forensics, Storage, Watchlists, Fleet Security & Telemetry
Full interactive OpenAPI 3.1 schema is served at `GET /api/openapi.json`.
- **Live Ops (`src/live_ops.rs`)**: `GET /api/live/sessions`, `GET|PUT /api/live/settings`, `GET /api/cameras/{id}/replay?seconds=5..120`, `GET /api/events/stream` (SSE with `Last-Event-ID`), `GET /api/alarms`, `POST /api/alarms/{event_id}/ack|snooze|close`, `GET|PUT /api/me/workspace`, `GET|POST /api/guard-tours`, `DELETE /api/guard-tours/{id}`, `POST /api/guard-tours/{id}/run`
- **Forensics (`src/forensics.rs`)**: `GET /api/recordings/{id}/hold`, `GET /api/events/{id}/frame?w=320|640|1280`, `GET /api/review/queue`, `GET /api/review/summary`, `POST /api/review/mark`, `GET /api/cases/{id}/bundle` (ZIP), `POST /api/recordings/redact`, `GET /api/bookmarks/search`, `GET /api/recordings/density`
- **Storage (`src/storage_ops.rs`)**: `GET /api/storage/volumes`, `POST /api/storage/volumes/default/adopt`, `POST /api/storage/retention/run` (`dry_run` defaults `true`), `GET|POST /api/storage/pools`, `DELETE /api/storage/pools/{id}`, `POST /api/storage/reclaim-orphans`, `GET|PUT /api/cameras/{id}/storage-policy`, `GET /api/recordings/gaps`, `POST /api/recordings/{id}/repair`
- **Watchlists & Analytics (`src/watchlists.rs`)**: `GET /api/events/{id}`, `POST /api/events/{id}/verdict`, `GET /snapshots/{file}`, `GET|PUT /api/analytics/retention`, `GET|POST /api/watchlists/plates`, `PUT|DELETE /api/watchlists/plates/{id}`, `GET /api/watchlists/plates/history`, `GET|POST /api/analytics/occupancy`, `DELETE /api/analytics/occupancy/{id}`, `POST /api/analytics/occupancy/{id}/reset`, `GET /api/analytics/export`
- **Security & Fleet (`src/security_ops.rs`)**: `GET|POST /api/keys`, `DELETE /api/keys/{id}`, `GET|PUT /api/security/access`, `GET /api/security/lockouts`, `DELETE /api/security/lockouts/{id}`, `POST /api/users/{id}/totp/reset`, `GET /api/logs/verify`, `GET /api/system/config/export`, `POST /api/system/config/restore`, `GET /api/cameras/uptime`, `GET /api/cameras/{id}/connection-history`, `POST /api/cameras/bulk`, `GET|POST /api/camera-templates`, `DELETE /api/camera-templates/{id}`, `GET /api/cameras/{id}/device`, `PUT /api/cameras/{id}/device/clock`, `POST /api/cameras/{id}/device/reboot`, `POST /api/cameras/test-source`
- **Telemetry & Integrations (`src/telemetry.rs`)**: `GET /healthz`, `GET /readyz`, `GET /metrics`, `GET /api/notifications/deliveries`, `POST /api/notifications/deliveries/{id}/retry`, `GET /api/notifications/signing-secret`, `GET|PUT /api/integrations/mqtt`, `POST /api/integrations/mqtt/test`, `GET|POST /api/schedules/holidays`, `DELETE /api/schedules/holidays/{id}`, `GET|POST /api/maintenance-windows`, `DELETE /api/maintenance-windows/{id}`, `GET /api/openapi.json`

## Endpoints

### Auth, Account & Users
- `POST /api/login` (supports optional `totp_code`; returns `{ totp_required: true }` when 2FA challenge is needed), `POST /api/logout`, `GET /api/me`
- `POST /api/me/password` (revokes other sessions), `POST /api/me/totp/setup`, `POST /api/me/totp/enable`, `POST /api/me/totp/disable`
- `GET|POST /api/users`, `PUT|DELETE /api/users/{id}`

### Health, Time & Status
- `GET /api/time` (public) — `{now, local, unix, timezone, offset_seconds, ntp}`
- `GET /api/status` — camera states, recording/event counts, `disk_usage_bytes`, `max_storage_bytes`, latest clip/event
- `GET /api/health/metrics` (`manage_system`) — CPU, RAM, uptime, disk space, per-camera 24h bytes & retention-days estimate, optional SMART disk health

### Cameras, Groups & Discovery
- `GET|POST /api/cameras`, `GET|PUT|DELETE /api/cameras/{id}`
- `POST /api/cameras/{id}/recording`, `GET /api/cameras/{id}/snapshot`, `GET /api/cameras/{id}/live` (`?stream=sub`)
- `POST /api/cameras/{id}/migrate`, `POST /api/cameras/{id}/onvif/probe`
- `GET|POST /api/cameras/{id}/masks`, `PUT|DELETE /api/masks/{id}`
- `GET|POST /api/camera-groups`, `PUT|DELETE /api/camera-groups/{id}`
- `POST /api/cameras/import` (XLSX/CSV), `GET /api/cameras/export` (XLSX), `POST /api/cameras/scan`
- `GET /api/compat` — vendor presets and ingest catalog
- `POST /api/onvif/discover`, `POST /api/onvif/probe`, `POST /api/onvif/register`

### Optical Diagnostics, Hardware & Calibration
- `GET /api/optics/diagnostics` — cached `ffprobe` metrics and saved per-camera calibrations filtered by `PRIV_LIVE`
- `POST /api/cameras/{id}/optics/probe` — probes live stream via `ffprobe -read_intervals %+#75` (10 s timeout, codec/resolution/fps/color/HDR/bitrate/GOP/keyframe/jitter/loss/`Pass|Marginal|Fail`)
- `POST /api/optics/probe-all` — probes up to 24 visible cameras (concurrency 4)
- `PUT /api/cameras/{id}/optics/calibration` — validates and persists exposure/brightness/contrast/saturation/IR/WDR/HDR (`manage_cameras` + `PRIV_ALL`)
- `GET|PUT /api/cameras/{id}/hardware-config` — `rotation_deg`, `lens_role`, `linked_camera_id`, deterrence/doorbell/talkback webhooks, `whep_url`
- `GET|PUT /api/cameras/{id}/onvif/imaging` — live ONVIF Imaging Settings (`brightness`, `contrast`, `saturation`, `sharpness`, `ir_cut_filter`, `exposure_mode`, `wdr_mode`) & encoder summary
- `GET|POST /api/cameras/{id}/deterrence` — siren, spotlight, status LED with duration timer
- `POST /api/cameras/{id}/doorbell` — ring/chime/message action (emits `doorbell_ring` trigger)
- `POST /api/cameras/{id}/talkback` — audio upload (`audio/*` or `application/octet-stream`, ≤ 2 MiB)
- `POST /api/cameras/{id}/webrtc` — WHEP SDP passthrough (returns HTTP `501` `{ fallback: "mse" }` when `whep_url` is unset)

### PTZ, Layouts, Maps & I/O
- `POST /api/cameras/{id}/ptz/move|stop|absolute|auto-track`
- `GET|POST /api/cameras/{id}/ptz/presets`, `DELETE /api/ptz/presets/{id}`, `POST /api/ptz/presets/{id}/goto`
- `GET|POST /api/cameras/{id}/ptz/patrols`, `PUT|DELETE /api/ptz/patrols/{id}`
- `GET|POST /api/layouts`, `PUT|DELETE /api/layouts/{id}`
- `GET|POST /api/io-channels`, `PUT|DELETE /api/io-channels/{id}`, `POST /api/io-channels/{id}/trigger`, `POST /io/{token}`
- `GET|POST /api/map-sites`, `PUT|DELETE /api/map-sites/{id}`
- `GET|POST /api/map-sites/{id}/floors`, `DELETE /api/map-floors/{id}`
- `GET|POST /api/map-floors/{id}/markers`, `DELETE /api/map-markers/{id}`

### Live Extras
- `GET|POST /api/cameras/{id}/livecam`, `DELETE /api/livecam/{id}`
- `GET /livecam/{token}`, `POST /livecam/{token}/frame`, `GET /livecam/{token}/stream.mjpg`
- `GET|POST|DELETE /api/cameras/{id}/broadcast` (RTMP relay out)
- `GET|DELETE /api/cameras/{id}/timelapse`, `POST /api/cameras/{id}/timelapse/render`

### Recordings, Timeline, Cases, Shares & Tools
- `GET /api/recordings?camera_id=&limit=` (includes signed `media_url`), `DELETE /api/recordings/{id}`, `POST /api/recordings/{id}/lock`
- `GET /api/recordings/calendar?month=YYYY-MM&camera_id=` — per-day recording/event counts and bytes
- `GET /api/recordings/timeline?camera_ids=...&date=YYYY-MM-DD` — up to 8 tracks with signed segment URLs, events, and bookmarks
- `GET /api/recordings/{id}/storyboard` (`?meta=1`) — cached 8×4 JPEG sprite sheet
- `POST /api/recordings/trim` — cross-segment ffmpeg trim with optional watermark & SHA-256
- `GET|POST /api/cases`, `GET|PUT|DELETE /api/cases/{id}` — incident cases (`manage_cameras` + per-camera access)
- `POST /api/cases/{id}/items` (auto-locks recordings), `DELETE /api/cases/{id}/items/{item_id}`
- `GET /api/cases/{id}/audit` — SHA-256 hash-chained audit trail verification
- `GET /api/cases/{id}/export` — JSON evidence manifest with `manifest_sha256`
- `GET|POST /api/recordings/{id}/bookmarks`, `DELETE /api/bookmarks/{id}`
- `PUT|DELETE /api/recordings/{id}/protect`, `GET /api/recordings/{id}/protection`
- `GET /api/recordings/{id}/download` (`?watermark=1`), `POST /api/recordings/{id}/verify`
- `POST /api/recordings/verify-all`, `POST /api/recordings/sync`, `POST /api/recordings/merge`
- `GET|POST /api/share-links`, `POST|DELETE /api/share-links/{id}`
- `GET /share/{token}`, `GET /share/{token}/meta`, `GET /share/{token}/media`
- `POST /api/tools/transcode`

### Analytics, Detections, Events, Rules & Notifications
- `GET|PUT /api/analytics/settings`
- `GET|POST /api/cameras/{id}/analytics-zones`, `PUT|DELETE /api/analytics-zones/{id}`
- `GET|POST /api/face-profiles`, `PUT|DELETE /api/face-profiles/{id}`
- `GET /api/analytics/reports`, `GET /api/analytics/search`
- `GET /api/detections`, `GET /api/analytics/heatmap?days=7&camera_id=`, `GET /api/analytics/summary?days=1`
- `GET /api/events`, `GET|POST /api/rules` (supports `record`, `snapshot`, `notify`, `webhook`, `siren`, `spotlight`, `ptz_preset`), `GET|PUT|DELETE /api/rules/{id}`
- `POST /hooks/{token}`, `POST /hooks/camera/{token}`
- `GET /api/notifications`
- `PUT /api/notifications/email|push|sms`, `POST /api/notifications/email|push|sms/test`
- `POST /api/notifications/webhooks` (`preset`: `generic|slack|teams|discord|home_assistant`), `PUT|DELETE /api/notifications/webhooks/{id}`, `POST /api/notifications/webhooks/{id}/test`
- `PUT /api/notifications/rules/{kind}`

### Modes, Geofences, Auth & Operations
- `GET|POST /api/modes`, `GET /api/modes/active`, `PUT|DELETE /api/modes/{id}`, `POST /api/modes/{id}/activate`
- `GET|POST /api/geofences`, `PUT|DELETE /api/geofences/{id}`, `POST /api/geofence/evaluate`
- `GET|PUT /api/dual-auth/config`, `GET /api/dual-auth/requests`, `POST /api/dual-auth/requests/{id}/approve|reject`
- `GET|PUT /api/settings/ldap`, `POST /api/settings/ldap/test`
- `GET|POST /api/sites`, `PUT|DELETE /api/sites/{id}`, `POST /api/sites/{id}/ping`, `GET /api/sites/failover`, `POST /api/sites/version-check`
- `GET /api/sites/{id}/cameras`, `GET /api/sites/{id}/cameras/{cam_id}/live` (`manage_system`, strips remote creds)
- `GET|POST /api/backup-targets`, `PUT|DELETE /api/backup-targets/{id}`, `POST /api/backup-targets/{id}/run`
- `GET|POST /api/archive-rules`, `PUT|DELETE /api/archive-rules/{id}`, `POST /api/archive-rules/{id}/run`
- `GET /api/logs`, `GET /api/logs/export?format=html|xlsx`, `GET|PUT /api/logs/settings`, `POST /api/logs/rotate`, `POST /api/logs/syslog/test`

## External Analytics Detector Contract

rcam bundles no ML model. Point `detector_url` (`/api/analytics/settings` or per-camera override) at any HTTP service accepting:

```json
{
  "camera_id": "...",
  "camera_name": "...",
  "timestamp": "...",
  "image": "<base64 jpeg>",
  "image_mime": "image/jpeg",
  "zones": [{"id": 1, "name": "door", "kind": "intrusion", "x": 0, "y": 0, "w": 1, "h": 1, "params": {}}]
}
```

and returning:

```json
{
  "detections": [{"label": "person", "bbox": [0.1, 0.2, 0.3, 0.4], "confidence": 0.9, "zone": "door", "plate": "...", "face": "..."}],
  "counts": {"person": 1}
}
```

## Source Layout

```text
src/
  main.rs         bootstrap, graceful shutdown
  config.rs       TOML config + validation
  db.rs           SQLite schema/migrations, CRUD, retention selectors
  auth.rs         roles, Argon2id, bearer tokens, dual-auth middleware
  schedule.rs     7x48 half-hour schedule parsing/validation/evaluation
  recorder.rs     per-camera ffmpeg supervisor, continuous/motion/sub/time-lapse
  motion.rs       ffmpeg scene-score motion probes
  media.rs        snapshot capture/save
  automation.rs   action-rule validation + event/notification worker
  notify.rs       email/webhook/push/sms dispatch, templates, validation
  cam_ops.rs      groups, masks, layouts, I/O, maps, ONVIF, PTZ, import/scan, optics diagnostics
  system_ops.rs   time, dual-auth, LDAP settings, modes/geofences, sites, backup/archive, logs/syslog
  playback_ops.rs protect/download/verify/sync/merge/share links/transcode
  media_ops.rs    phone-as-camera ingest, broadcast, time-lapse, edge sync, vendor event hook
  analytics.rs    analytics detector worker, zones, face profiles, reports/search
  onvif.rs        WS-Discovery, SOAP device/media/PTZ/events client
  ldap.rs         LDAP/LDAPS bind + filter authentication
  totp.rs         RFC 6238 TOTP, recovery codes, HMAC-SHA256 media URL signing
  health.rs       CPU/RAM/uptime, per-camera retention forecast, optional SMART health
  hardware_ops.rs hardware config, ONVIF Imaging, deterrence, doorbell, talkback
  cases.rs        incident cases, auto-locking, hash-chained audit trail, manifest export
  timeline_ops.rs calendar, 24h multi-cam timeline, cached storyboards, cross-segment trim
  integrations.rs webhook presets, detections, 16x9 heatmap, multi-site proxy, WHEP fallback
  live_ops.rs     shared live hub, instant replay, SSE event bus, alarm triage, workspaces, guard tours
  storage_ops.rs  volume marker probe, pools, retention planner, orphan reclaim, gaps, policies, repair
  forensics.rs    review queue, event frames, hold checks, STORE ZIP bundle, redaction, density heatmap
  watchlists.rs   event_objects, signed snapshots, plate watchlists, geometry/tripwire/cosine, occupancy
  security_ops.rs scoped API keys, trusted proxies, IP rules, lockouts, log chain, config export/restore, fleet/ONVIF
  telemetry.rs    /healthz, /readyz, /metrics, webhook retry queue, MQTT 3.1.1, holidays, maintenance windows, OpenAPI 3.1
  api.rs          axum router, handlers, RBAC checks, embedded SPA assets
web/              embedded SPA + PWA assets (include_str!)
```
