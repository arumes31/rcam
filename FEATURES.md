# rcam Feature Checklist

Standalone self-hosted IP-camera video management system (VMS) and NVR written
in Rust.

Status legend:
- `[x]` implemented
- `[~]` partially implemented (noted inline)
- `[ ]` planned, with phase
- `[n/a]` out of scope: bundled ML models, hardware appliances, proprietary
  cloud services, or native mobile apps.

## Phase plan

| Phase | Scope |
|-------|-------|
| 1 | Core VMS: camera CRUD, RTSP recording w/ retention, live view (web), playback/download, snapshots, single-admin auth, Docker |
| 2 | Events: motion detection, event-triggered recording, event log, notifications (email/webhook/push-generic), action rules, recording lock, multi-user RBAC |
| 3 | Operations: PTZ, maps, batch import, dual recording, time-lapse, archive/backup (S3/rsync/WebDAV), syslog, HTTPS, recording encryption, share links |
| 4 | Ecosystem (open equivalents only) |

## 1. Camera support

- [~] ONVIF Profile S discovery/registration — Phase 2 (manual RTSP add in P1)
- [x] Generic IP camera add via RTSP URL (any brand speaks RTSP)
- [~] 20,000-camera compatibility list — n/a (per-vendor quirks); ONVIF + raw RTSP covers the practical majority
- [x] Up to 600 cameras per system (architecture allows; untested at scale)
- [ ] HTTPS / SRTP camera connections — Phase 3
- [ ] RTMP ingest (drones/body cams) — Phase 3
- [ ] Batch add: xlsx import, IP-range scan — Phase 3
- [ ] Multi-stream (separate res/fps per stream) — Phase 3
- [~] Event detection types from camera: motion, tampering, PIR — server-side motion detection implemented (ffmpeg scene analysis); camera-native tamper/PIR via ONVIF Phase 3
- [ ] PTZ control (pan/tilt/zoom, presets, patrol, auto-tracking) — Phase 3
- [ ] Camera info OSD (timestamp/position) — Phase 3
- [ ] Advanced vendor events: AXIS ACAP, Hikvision Smart Events, Dahua IVS — Phase 3+ (per-vendor)
- [ ] Camera groups — Phase 3

## 2. Live monitoring

- [x] Web live view grid (MSE, H.264)
- [ ] Custom layouts up to 100 channels, sequential rotation, alert layouts, group layouts — Phase 2/3
- [ ] I/O widget channels (manual triggers) — Phase 3
- [ ] Interactive maps (OSM/Google/custom tiles, multi-floor, multi-site) — Phase 3
- [x] Alert panel (recent events in live view, 5 s polling)
- [x] Snapshot capture (on demand)
- [~] Snapshot download from web UI — blur/mask Phase 3
- [ ] Static privacy masking — Phase 3
- [ ] Dynamic privacy masking — n/a-ish (needs people detection; Phase 4 equivalent)
- [ ] System watermarks on live feeds — Phase 3
- [ ] Dynamic stream adjustment (sub-stream by tile size) — Phase 3
- [ ] GPU-accelerated decode (client side) — n/a (browser handles decode; WebCodecs later)
- [ ] Joystick control — Phase 4 (n/a priority)
- [ ] Live broadcast to YouTube (RTMP out) — Phase 3
- [ ] Fisheye dewarping — Phase 4 (n/a priority)

## 3. Recording

- [x] Continuous recording (segmented MP4, per-camera)
- [x] Manual recording start/stop per camera
- [x] Scheduled recording (per-camera 7×48 half-hour weekly schedule, server local time)
- [x] Motion/event-triggered recording (2 s pre-buffer ring promoted inside motion window; action-rule continuous override)
- [x] Pre/post-record buffer (5–300 s) — Phase 2
- [ ] Recording truncation (1–240 min clips) — covered by segment length config (P1)
- [ ] Dual recording (2nd stream, different res/fps/retention) — Phase 3
- [ ] Edge recording (camera SD card) — Phase 3 (ONVIF edge)
- [ ] Smart time-lapse — Phase 3
- [x] Retention by age (per-camera override + global default)
- [x] Retention by global storage cap (oldest unlocked recordings first); per-camera quotas Phase 3
- [ ] Recording indexing/sync with filesystem — P1 scanner covers insert; two-way sync Phase 3
- [x] Recording encryption at rest — Phase 3 (LUKS/volume level recommended instead)

## 4. Playback

- [x] Playback of recorded segments in web UI
- [x] Recording download (MP4)
- [x] Timeline scrubber with event markers and bookmark overlay
- [x] Bookmarks/labels per recording
- [x] Player controls: speed 0.5x–4x, 1/30 s frame step, event/bookmark jump, click-to-seek timeline
- [ ] Image enhancement (brightness/contrast/saturation/sharpness) — Phase 3 (CSS filters)
- [ ] Merge clips + download as one file — Phase 3
- [ ] Password-protected downloads — Phase 3
- [ ] Share links for external viewers — Phase 3
- [ ] Watermarked downloads — Phase 3
- [ ] Zoomable timeline — Phase 3 (mobile)

## 5. Video analytics / AI

- [x] Motion detection (server-side, ffmpeg scene-score probe at 2 fps, per-camera sensitivity 1–100)
- [ ] Object detection (person/vehicle), intrusion, loitering, crowd, vacancy, smoke — Phase 4: open-source equivalents (e.g. YOLO-based) on decoded frames; bundled ML training models are `[n/a]`
- [ ] Face recognition (10k profiles) — Phase 4 (open-source face detection/recognition; recognition model is external)
- [ ] License plate recognition — Phase 4 (open-source LPR; LPR model is external)
- [ ] People/vehicle counting + reports — Phase 4 (depends on object detection)
- [ ] Semantic/attribute/instant/smart search — Phase 4 (depends on analytics)
- [ ] Third-party analytics passthrough (ACAP/Smart Events/IVS) — Phase 3+

## 6. Notifications

- [x] Email (SMTP none/STARTTLS/TLS, up to 10 recipients, snapshot attachments)
- [x] Webhooks (outbound JSON POST with test endpoint)
- [x] Push notifications (generic ntfy-compatible; optional bearer token)
- [ ] SMS — Phase 4 (needs paid gateway)
- [x] Per-event customization, notification combining, muting schedules

## 7. Rules & automation

- [x] Action Rules (event → record/snapshot/notify/webhook; ≤5 triggers, ≤5 actions each)
- [x] Schedule-based rule triggers (0→1 schedule edge) and active-window limits
- [x] Webhooks as triggers (`POST /hooks/{token}`) and actions
- [ ] Operational modes & geofencing — manual/API-activated modes — Phase 3

## 8. Multi-site management

- [ ] Multi-site host/recording/failover servers (5,000 servers / 50,000 cams) — Phase 4 (architecture: stateless server + shared DB schema leaves room)
- [ ] Camera migration between servers — Phase 4
- [ ] Batch server updates — Phase 4

## 9. Backup & archive

- [ ] Backup config + recordings to remote (rsync, WebDAV, S3, Azure) — Phase 3
- [ ] Remote archive rules (by time range/camera/event mode) — Phase 3
- [ ] Proprietary cloud dual recording — `[n/a]`; use S3-compatible backup target instead, Phase 3

## 10. Users & privileges

- [x] Password login (Argon2id hashes), bearer tokens, logout, per-user session revocation
- [x] Roles: admin / site_admin / manager / spectator, per-camera permissions (live/playback/record/snapshot)
- [ ] Account activation schedules, auto sign-out of inactive — Phase 3
- [ ] Dual Authorization (supervisor elevation) — Phase 3
- [ ] Domain/LDAP integration — Phase 3

## 11. Logs & system

- [x] Event log (motion, camera up/down, recording on/off, action rules, camera changes)
- [x] System log of all operations (logins, camera/recording/rule/notification/user changes, notification failures)
- [ ] Log download HTML/XLSX, rotation, syslog forward — Phase 3
- [ ] NTP server for devices — `[n/a]` (host NTP; document)

## 12. Licensing

- [n/a] No per-camera device license limits.

## 13. Clients

- [x] Web UI (desktop + mobile browser)
- [ ] Native mobile app — `[n/a]`; installable PWA + generic push instead
- [ ] Desktop client — Phase 4 (Tauri possible)
- [ ] Phone-as-camera ingest (/livecam/{token}) — Phase 4 (separate crate: phone streams RTSP to rcam)
- [ ] Dedicated local-display appliance — `[n/a]` (use PWA/kiosk browser)
- [ ] Utilities (IP/port scanner, vendor preset catalog, SHA-256 recording checksums, video converter) — Phase 3/4

## Deliberate non-goals

- Vendor-specific proprietary camera SDKs
- Proprietary cloud relay services or per-camera licensing