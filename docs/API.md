# API & Architecture Reference

All `/api/*` routes except `POST /api/login` and `GET /api/time` require `Authorization: Bearer <token>`.

Public routes: `/hooks/{token}`, `/hooks/camera/{token}`, `/io/{token}`, `/livecam/{token}*`, `/share/{token}*`, PWA assets (`/manifest.json`, `/sw.js`, `/icon.svg`), `/app.js`, `/style.css`, and `/recordings/*`.

## Endpoints

### Auth & Users
- `POST /api/login`, `POST /api/logout`, `GET /api/me`
- `GET|POST /api/users`, `PUT|DELETE /api/users/{id}`

### Time & Status
- `GET /api/time` (public) — `{now, local, unix, timezone, offset_seconds, ntp}`
- `GET /api/status` — camera states, recording/event counts, `disk_usage_bytes`, `max_storage_bytes`, latest clip/event

### Cameras, Groups & Discovery
- `GET|POST /api/cameras`, `GET|PUT|DELETE /api/cameras/{id}`
- `POST /api/cameras/{id}/recording`, `GET /api/cameras/{id}/snapshot`, `GET /api/cameras/{id}/live` (`?stream=sub`)
- `POST /api/cameras/{id}/migrate`, `POST /api/cameras/{id}/onvif/probe`
- `GET|POST /api/cameras/{id}/masks`, `PUT|DELETE /api/masks/{id}`
- `GET|POST /api/camera-groups`, `PUT|DELETE /api/camera-groups/{id}`
- `POST /api/cameras/import` (XLSX/CSV), `GET /api/cameras/export` (XLSX), `POST /api/cameras/scan`
- `GET /api/compat` — vendor presets and ingest catalog
- `POST /api/onvif/discover`, `POST /api/onvif/probe`, `POST /api/onvif/register`

### Optical Diagnostics & Calibration
- `GET /api/optics/diagnostics` — cached `ffprobe` metrics and saved per-camera calibrations filtered by `PRIV_LIVE`
- `POST /api/cameras/{id}/optics/probe` — probes live stream via `ffprobe -read_intervals %+#75` (10 s timeout, codec/resolution/fps/color/HDR/bitrate/GOP/keyframe/jitter/loss/`Pass|Marginal|Fail`)
- `POST /api/optics/probe-all` — probes up to 24 visible cameras (concurrency 4)
- `PUT /api/cameras/{id}/optics/calibration` — validates and persists exposure/brightness/contrast/saturation/IR/WDR/HDR (`manage_cameras` + `PRIV_ALL`)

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

### Recordings, Shares & Tools
- `GET /api/recordings?camera_id=&limit=`, `DELETE /api/recordings/{id}`, `POST /api/recordings/{id}/lock`
- `GET|POST /api/recordings/{id}/bookmarks`, `DELETE /api/bookmarks/{id}`
- `PUT|DELETE /api/recordings/{id}/protect`, `GET /api/recordings/{id}/protection`
- `GET /api/recordings/{id}/download` (`?watermark=1`), `POST /api/recordings/{id}/verify`
- `POST /api/recordings/verify-all`, `POST /api/recordings/sync`, `POST /api/recordings/merge`
- `GET|POST /api/share-links`, `POST|DELETE /api/share-links/{id}`
- `GET /share/{token}`, `GET /share/{token}/meta`, `GET /share/{token}/media`
- `POST /api/tools/transcode`

### Analytics, Events, Rules & Notifications
- `GET|PUT /api/analytics/settings`
- `GET|POST /api/cameras/{id}/analytics-zones`, `PUT|DELETE /api/analytics-zones/{id}`
- `GET|POST /api/face-profiles`, `PUT|DELETE /api/face-profiles/{id}`
- `GET /api/analytics/reports`, `GET /api/analytics/search`
- `GET /api/events`, `GET|POST /api/rules`, `GET|PUT|DELETE /api/rules/{id}`
- `POST /hooks/{token}`, `POST /hooks/camera/{token}`
- `GET /api/notifications`
- `PUT /api/notifications/email|push|sms`, `POST /api/notifications/email|push|sms/test`
- `POST /api/notifications/webhooks` (list returned via `GET /api/notifications`), `PUT|DELETE /api/notifications/webhooks/{id}`, `POST /api/notifications/webhooks/{id}/test`
- `PUT /api/notifications/rules/{kind}`

### Modes, Geofences, Auth & Operations
- `GET|POST /api/modes`, `GET /api/modes/active`, `PUT|DELETE /api/modes/{id}`, `POST /api/modes/{id}/activate`
- `GET|POST /api/geofences`, `PUT|DELETE /api/geofences/{id}`, `POST /api/geofence/evaluate`
- `GET|PUT /api/dual-auth/config`, `GET /api/dual-auth/requests`, `POST /api/dual-auth/requests/{id}/approve|reject`
- `GET|PUT /api/settings/ldap`, `POST /api/settings/ldap/test`
- `GET|POST /api/sites`, `PUT|DELETE /api/sites/{id}`, `POST /api/sites/{id}/ping`, `GET /api/sites/failover`, `POST /api/sites/version-check`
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
  api.rs          axum router, handlers, RBAC checks, embedded SPA assets
web/              embedded SPA + PWA assets (include_str!)
```
