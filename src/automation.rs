use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Local;
use rusqlite::Connection;
use serde_json::Value;
use tokio::sync::mpsc;

use crate::api::AppState;
use crate::db::{self, ActionRule, RuleAction, RuleTrigger};
use crate::media;
use crate::notify::{self, NotificationPayload};
use crate::schedule;

pub const CAMERA_EVENT_KINDS: [&str; 30] = [
    "motion",
    "camera_lost",
    "camera_resumed",
    "camera_enabled",
    "camera_disabled",
    "tamper",
    "pir",
    "io_input",
    "io_output",
    "person",
    "vehicle",
    "pet",
    "package",
    "plate",
    "plate_block",
    "plate_vip",
    "plate_allow",
    "face",
    "intrusion",
    "loitering",
    "crowd",
    "vacancy",
    "smoke",
    "doorbell_ring",
    "audio_alarm",
    "glass_break",
    "bark",
    "cry",
    "analytics",
    "edge",
];

#[derive(Debug, Clone)]
pub enum Trigger {
    Motion {
        camera_id: String,
    },
    CameraEvent {
        camera_id: String,
        kind: String,
    },
    /// Generic camera/analytics event with a human detail; fires rules and
    /// notifications like a built-in event.
    Event {
        camera_id: String,
        kind: String,
        detail: String,
        meta: Option<Box<crate::watchlists::DetectionMeta>>,
    },
    Webhook {
        token: String,
        payload: Option<Value>,
    },
}

pub struct Automation {
    tx: mpsc::UnboundedSender<Trigger>,
}

impl Automation {
    pub fn new() -> (Self, mpsc::UnboundedReceiver<Trigger>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Automation { tx }, rx)
    }

    pub fn sender(&self) -> mpsc::UnboundedSender<Trigger> {
        self.tx.clone()
    }

    pub fn send(&self, t: Trigger) {
        let _ = self.tx.send(t);
    }
}

// ---- action rule validation ----

pub struct RuleInput {
    pub name: String,
    pub enabled: bool,
    pub rule_type: i64,
    pub triggers: Vec<RuleTrigger>,
    pub actions: Vec<RuleAction>,
    pub schedule: Option<String>,
}

pub struct ValidatedRule {
    pub name: String,
    pub enabled: bool,
    pub rule_type: i64,
    pub triggers: Vec<RuleTrigger>,
    pub actions: Vec<RuleAction>,
    pub schedule: Option<String>,
}

fn camera_exists(conn: &Connection, id: &str) -> bool {
    db::get_camera(conn, id).ok().flatten().is_some()
}

fn valid_http_url(url: &str) -> bool {
    (url.starts_with("http://") || url.starts_with("https://")) && url.len() > 8 && url.len() <= 500
}

/// Validate and normalize an action rule payload (at most 5 triggers, 5 actions).
pub fn validate_rule(conn: &Connection, input: &RuleInput) -> Result<ValidatedRule, String> {
    let name = input.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 100 {
        return Err("rule name must be 1..=100 characters".into());
    }
    if input.rule_type != 0 && input.rule_type != 1 {
        return Err("rule_type must be 0 (triggered) or 1 (scheduled)".into());
    }
    if input.actions.is_empty() || input.actions.len() > 5 {
        return Err("a rule needs 1..=5 actions".into());
    }

    let mut actions = Vec::with_capacity(input.actions.len());
    for a in &input.actions {
        let kind = a.action_type.trim().to_ascii_lowercase();
        let mut out = RuleAction {
            action_type: kind.clone(),
            camera_id: a
                .camera_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from),
            duration_seconds: None,
            url: None,
            message: None,
            preset_id: a.preset_id,
        };
        match kind.as_str() {
            "record" => {
                let cam = out
                    .camera_id
                    .clone()
                    .ok_or("record action requires camera_id")?;
                if !camera_exists(conn, &cam) {
                    return Err(format!("record action: unknown camera {cam}"));
                }
                let dur = a.duration_seconds.unwrap_or(30);
                if !(1..=3600).contains(&dur) {
                    return Err("record action: duration_seconds must be 1..=3600".into());
                }
                out.duration_seconds = Some(dur);
            }
            "snapshot" => {
                let cam = out
                    .camera_id
                    .clone()
                    .ok_or("snapshot action requires camera_id")?;
                if !camera_exists(conn, &cam) {
                    return Err(format!("snapshot action: unknown camera {cam}"));
                }
            }
            "notify" => {
                if let Some(cam) = &out.camera_id
                    && !camera_exists(conn, cam)
                {
                    return Err(format!("notify action: unknown camera {cam}"));
                }
                let msg = a
                    .message
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(m) = msg {
                    if m.chars().count() > 500 {
                        return Err("notify action: message is too long (max 500)".into());
                    }
                    out.message = Some(m.to_string());
                }
            }
            "webhook" => {
                out.camera_id = None;
                let url = a.url.as_deref().map(str::trim).unwrap_or("");
                if !valid_http_url(url) {
                    return Err("webhook action requires a valid http(s) url".into());
                }
                out.url = Some(url.to_string());
            }
            "siren" | "spotlight" => {
                let cam = out
                    .camera_id
                    .clone()
                    .ok_or_else(|| format!("{} action requires camera_id", a.action_type))?;
                if !camera_exists(conn, &cam) {
                    return Err(format!("{}: unknown camera {cam}", a.action_type));
                }
                let dur = a.duration_seconds.unwrap_or(15);
                if !(0..=600).contains(&dur) {
                    return Err("deterrence duration_seconds must be 0..=600".into());
                }
                out.duration_seconds = Some(dur);
            }
            "ptz_preset" => {
                let cam = out
                    .camera_id
                    .clone()
                    .ok_or("ptz_preset action requires camera_id")?;
                if !camera_exists(conn, &cam) {
                    return Err(format!("ptz_preset: unknown camera {cam}"));
                }
                let pid = out.preset_id.unwrap_or(0);
                if pid <= 0 {
                    return Err("ptz_preset action requires positive preset_id".into());
                }
                let preset_ok = crate::cam_ops::get_preset(conn, pid)
                    .ok()
                    .flatten()
                    .is_some_and(|p| p.camera_id == cam);
                if !preset_ok {
                    return Err(format!("ptz_preset: preset {pid} not found for {cam}"));
                }
            }
            _ => return Err(format!("unknown action type: {}", a.action_type)),
        }
        actions.push(out);
    }

    let (triggers, schedule) = if input.rule_type == 1 {
        let s = input.schedule.as_deref().map(str::trim).unwrap_or("");
        schedule::validate_schedule(s, 1).map_err(|e| format!("scheduled rule: {e}"))?;
        (Vec::new(), Some(s.to_string()))
    } else {
        if input.triggers.is_empty() || input.triggers.len() > 5 {
            return Err("a triggered rule needs 1..=5 triggers".into());
        }
        let mut triggers = Vec::with_capacity(input.triggers.len());
        for t in &input.triggers {
            let kind = t.kind.trim().to_ascii_lowercase();
            if !CAMERA_EVENT_KINDS.contains(&kind.as_str()) && kind != "webhook" {
                return Err(format!("unknown trigger kind: {}", t.kind));
            }
            if !(0..=86_400).contains(&t.min_interval) {
                return Err("trigger min_interval must be 0..=86400 seconds".into());
            }
            let camera_id = if kind == "webhook" {
                None
            } else {
                let cam = t
                    .camera_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| format!("{kind} trigger requires camera_id"))?;
                if !camera_exists(conn, cam) {
                    return Err(format!("unknown camera {cam}"));
                }
                Some(cam.to_string())
            };
            triggers.push(RuleTrigger {
                kind,
                camera_id,
                min_interval: t.min_interval,
            });
        }
        let schedule = match input.schedule.as_deref().map(str::trim) {
            Some(s) if !s.is_empty() => {
                schedule::validate_schedule(s, 1)
                    .map_err(|e| format!("rule active window: {e}"))?;
                Some(s.to_string())
            }
            _ => None,
        };
        (triggers, schedule)
    };

    Ok(ValidatedRule {
        name,
        enabled: input.enabled,
        rule_type: input.rule_type,
        triggers,
        actions,
        schedule,
    })
}

pub fn trigger_matches(trig: &RuleTrigger, kind: &str, camera_id: Option<&str>) -> bool {
    trig.kind == kind && trig.camera_id.as_deref() == camera_id
}

// ---- worker ----

struct PendingBatch {
    kind: String,
    camera_id: String,
    camera_name: String,
    detail: String,
    count: u32,
    channels: Vec<String>,
    min_interval: i64,
    subject: String,
    message: String,
    first_seen: Instant,
}

#[derive(Default)]
struct WorkerState {
    rule_last_fire: HashMap<(i64, usize), Instant>,
    pending: HashMap<(String, String), PendingBatch>,
    sched_prev: HashMap<i64, bool>,
}

pub fn spawn_worker(app: Arc<AppState>, mut rx: mpsc::UnboundedReceiver<Trigger>) {
    tokio::spawn(async move {
        let mut state = WorkerState::default();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                msg = rx.recv() => match msg {
                    Some(t) => state.handle_trigger(&app, t),
                    None => break,
                },
                _ = tick.tick() => state.tick(&app),
            }
        }
    });
}

fn load_camera(app: &AppState, camera_id: &str) -> Option<db::Camera> {
    let conn = app.db.lock().unwrap();
    db::get_camera(&conn, camera_id).ok().flatten()
}

fn publish_event_effects(
    app: &Arc<AppState>,
    id: i64,
    camera_id: &str,
    camera_name: &str,
    kind: &str,
    detail: Option<&str>,
) {
    crate::live_ops::event_bus().publish(serde_json::json!({ "id": id }));
    let app2 = app.clone();
    let payload = serde_json::json!({
        "event": kind,
        "camera_id": camera_id,
        "camera_name": camera_name,
        "detail": detail.unwrap_or(""),
        "timestamp": db::now(),
    });
    tokio::spawn(async move {
        crate::telemetry::mqtt_publish_alert(&app2, &payload).await;
    });
}

fn insert_event(app: &Arc<AppState>, camera_id: &str, kind: &str, detail: Option<&str>) {
    let (id, cam_name) = {
        let conn = app.db.lock().unwrap();
        let Ok(id) = db::insert_event(&conn, camera_id, kind, detail) else {
            return;
        };
        let cam_name = db::get_camera(&conn, camera_id)
            .ok()
            .flatten()
            .map(|c| c.name)
            .unwrap_or_else(|| camera_id.to_string());
        (id, cam_name)
    };
    publish_event_effects(app, id, camera_id, &cam_name, kind, detail);
}

fn system_log(app: &AppState, action: &str, detail: &str) {
    let conn = app.db.lock().unwrap();
    let _ = db::log_system(&conn, "system", action, Some(detail));
}

impl WorkerState {
    fn interval_ok(&mut self, rule_id: i64, idx: usize, min_interval: i64) -> bool {
        if min_interval <= 0 {
            return true;
        }
        let now = Instant::now();
        if let Some(last) = self.rule_last_fire.get(&(rule_id, idx))
            && now.duration_since(*last) < Duration::from_secs(min_interval as u64)
        {
            return false;
        }
        self.rule_last_fire.insert((rule_id, idx), now);
        true
    }

    fn handle_trigger(&mut self, app: &Arc<AppState>, t: Trigger) {
        match t {
            Trigger::Motion { camera_id } => {
                let is_new = app.recorder.note_motion(&camera_id);
                if !is_new {
                    return;
                }
                let Some(cam) = load_camera(app, &camera_id) else {
                    return;
                };
                insert_event(app, &camera_id, "motion", None);
                self.fire_rules(app, "motion", Some(&camera_id), None);
                self.queue_notification(app, "motion", &camera_id, &cam.name, "Motion detected");
            }
            Trigger::Event {
                camera_id,
                kind,
                detail,
                meta,
            } => {
                let Some(cam) = load_camera(app, &camera_id) else {
                    return;
                };
                let (ev_id, plate_hit) = {
                    let conn = app.db.lock().unwrap();
                    let tx = match conn.unchecked_transaction() {
                        Ok(tx) => tx,
                        Err(_) => return,
                    };
                    let Ok(id) = db::insert_event(&tx, &camera_id, &kind, Some(&detail)) else {
                        return;
                    };
                    let mut hit = None;
                    if let Some(m) = meta.as_deref() {
                        if let Err(e) =
                            crate::watchlists::insert_event_object(&tx, id, &camera_id, m)
                        {
                            tracing::warn!("insert_event_object failed for event {id}: {e}");
                        }
                        if !m.plate.trim().is_empty() || !m.plate_raw.trim().is_empty() {
                            let raw = if m.plate.trim().is_empty() {
                                &m.plate_raw
                            } else {
                                &m.plate
                            };
                            hit = crate::watchlists::match_plate_watchlist(&tx, raw)
                                .ok()
                                .flatten()
                                .map(|(list_kind, label)| (raw.to_string(), list_kind, label));
                        }
                    }
                    if tx.commit().is_err() {
                        return;
                    }
                    (id, hit)
                };
                publish_event_effects(app, ev_id, &camera_id, &cam.name, &kind, Some(&detail));
                self.fire_rules(app, &kind, Some(&camera_id), None);
                self.queue_notification(app, &kind, &camera_id, &cam.name, &detail);
                if let Some((plate, list_kind, label)) = plate_hit {
                    let plate_kind = match list_kind.as_str() {
                        "block" | "blocklist" => Some("plate_block"),
                        "vip" => Some("plate_vip"),
                        "allow" | "allowlist" => Some("plate_allow"),
                        _ => None,
                    };
                    if let Some(pk) = plate_kind {
                        let pdetail = if label.is_empty() {
                            format!("plate={plate} list={list_kind}")
                        } else {
                            format!("plate={plate} list={list_kind} label={label}")
                        };
                        app.automation.send(Trigger::Event {
                            camera_id: camera_id.clone(),
                            kind: pk.into(),
                            detail: pdetail,
                            meta: None,
                        });
                    }
                }
            }
            Trigger::CameraEvent { camera_id, kind } => {
                if !CAMERA_EVENT_KINDS.contains(&kind.as_str()) {
                    return;
                }
                let Some(cam) = load_camera(app, &camera_id) else {
                    return;
                };
                let detail = match kind.as_str() {
                    "camera_lost" => "Connection to camera lost",
                    "camera_resumed" => "Connection to camera resumed",
                    "camera_enabled" => "Recording enabled",
                    "camera_disabled" => "Recording disabled",
                    "io_input" => "I/O input triggered",
                    "io_output" => "I/O output activated",
                    _ => "Event",
                };
                insert_event(app, &camera_id, &kind, Some(detail));
                self.fire_rules(app, &kind, Some(&camera_id), None);
                let notif_detail = match kind.as_str() {
                    "camera_lost" => "Connection to camera lost",
                    "camera_resumed" => "Connection to camera resumed",
                    "camera_enabled" => "Recording enabled on camera",
                    "camera_disabled" => "Recording disabled on camera",
                    _ => detail,
                };
                self.queue_notification(app, &kind, &camera_id, &cam.name, notif_detail);
            }
            Trigger::Webhook { token, payload } => {
                let rule = {
                    let conn = app.db.lock().unwrap();
                    db::get_rule_by_token(&conn, &token).ok().flatten()
                }
                .filter(|r| {
                    r.enabled && r.rule_type == 0 && r.triggers.iter().any(|t| t.kind == "webhook")
                });
                let Some(rule) = rule else {
                    return;
                };
                let summary = payload
                    .as_ref()
                    .map(|p| p.to_string().chars().take(200).collect::<String>())
                    .unwrap_or_default();
                insert_event(
                    app,
                    "external",
                    "webhook",
                    Some(&format!("rule '{}': {summary}", rule.name)),
                );
                if let Some(idx) = rule.triggers.iter().position(|t| t.kind == "webhook")
                    && self.interval_ok(rule.id, idx, rule.triggers[idx].min_interval)
                {
                    self.execute_rule_actions(app, &rule, "webhook", None, payload.as_ref());
                }
            }
        }
    }

    fn fire_rules(
        &mut self,
        app: &Arc<AppState>,
        kind: &str,
        camera_id: Option<&str>,
        payload: Option<&Value>,
    ) {
        let rules = {
            let conn = app.db.lock().unwrap();
            db::list_rules(&conn).unwrap_or_default()
        };
        let local = Local::now();
        for rule in rules {
            if !rule.enabled || rule.rule_type != 0 {
                continue;
            }
            if let Some(sched) = rule.schedule.as_deref().filter(|s| !s.is_empty())
                && !schedule::allowed_at(sched, &local)
            {
                continue;
            }
            for (idx, trig) in rule.triggers.iter().enumerate() {
                if !trigger_matches(trig, kind, camera_id) {
                    continue;
                }
                if self.interval_ok(rule.id, idx, trig.min_interval) {
                    self.execute_rule_actions(app, &rule, kind, camera_id, payload);
                    break;
                }
            }
        }
    }

    fn execute_rule_actions(
        &self,
        app: &Arc<AppState>,
        rule: &ActionRule,
        trigger_kind: &str,
        event_camera: Option<&str>,
        payload: Option<&Value>,
    ) {
        {
            let conn = app.db.lock().unwrap();
            if crate::telemetry::is_suppressed(&conn, event_camera, chrono::Utc::now()) {
                return;
            }
        }
        let descriptions: Vec<String> = rule.actions.iter().map(describe_action).collect();
        let ev_cam = event_camera.unwrap_or("external");
        insert_event(
            app,
            ev_cam,
            "action_rule",
            Some(&format!(
                "rule '{}' ({trigger_kind}) -> {}",
                rule.name,
                descriptions.join(", ")
            )),
        );
        for action in &rule.actions {
            self.execute_action(app, rule, action, trigger_kind, event_camera, payload);
        }
    }

    fn execute_action(
        &self,
        app: &Arc<AppState>,
        rule: &ActionRule,
        action: &RuleAction,
        trigger_kind: &str,
        event_camera: Option<&str>,
        payload: Option<&Value>,
    ) {
        match action.action_type.as_str() {
            "record" => {
                if let Some(cam) = &action.camera_id {
                    let dur = action.duration_seconds.unwrap_or(30).clamp(1, 3600) as u64;
                    app.recorder
                        .override_continuous(cam, Duration::from_secs(dur));
                    tracing::info!(camera = %cam, seconds = dur, "action rule forced recording");
                }
            }
            "snapshot" => {
                let Some(cam_id) = action.camera_id.clone() else {
                    return;
                };
                let app2 = app.clone();
                let rule_name = rule.name.clone();
                tokio::spawn(async move {
                    let loaded = {
                        let conn = app2.db.lock().unwrap();
                        db::get_camera(&conn, &cam_id).ok().flatten().map(|c| {
                            let masks = crate::cam_ops::masks_for_camera(&conn, &cam_id)
                                .unwrap_or_default();
                            let dyn_active = crate::cam_ops::dynamic_mask_active(&conn, &cam_id, 5);
                            let rot = crate::hardware_ops::hardware_config_for(&conn, &cam_id)
                                .rotation_deg;
                            let vf = crate::api::append_rotation_vf(
                                crate::cam_ops::vf_for_camera(&c, &masks, dyn_active),
                                rot,
                            );
                            (c, vf)
                        })
                    };
                    let res = match loaded {
                        Some((c, vf)) => match media::capture_snapshot_filtered(
                            &app2.cfg.ffmpeg_path,
                            &c.rtsp_url,
                            &c.transport,
                            vf.as_deref(),
                        )
                        .await
                        {
                            Ok(bytes) => {
                                media::write_snapshot(&app2.cfg.data_dir, &cam_id, &bytes).await
                            }
                            Err(e) => Err(e),
                        },
                        None => Err(anyhow::anyhow!("camera not found")),
                    };
                    match res {
                        Ok(rel) => system_log(
                            &app2,
                            "action_snapshot",
                            &format!("rule '{rule_name}': saved {rel}"),
                        ),
                        Err(e) => system_log(
                            &app2,
                            "action_snapshot_failed",
                            &format!("rule '{rule_name}': {e}"),
                        ),
                    }
                });
            }
            "notify" => {
                let cam_id = action
                    .camera_id
                    .clone()
                    .or_else(|| event_camera.map(String::from))
                    .unwrap_or_default();
                let cam_name = load_camera(app, &cam_id)
                    .map(|c| c.name)
                    .unwrap_or_else(|| "External".into());
                let body_tpl = action.message.clone().unwrap_or_else(|| {
                    format!(
                        "Action rule '{}' was triggered by {}.\nCamera: {{camera}}\nTime: {{time}}",
                        rule.name, trigger_kind
                    )
                });
                let payload = NotificationPayload {
                    kind: "action_rule".into(),
                    camera_id: cam_id,
                    camera_name: cam_name,
                    detail: format!("Rule '{}' triggered by {}", rule.name, trigger_kind),
                    count: 1,
                    subject_template: format!("Action rule: {}", rule.name),
                    message_template: body_tpl,
                };
                let channels: Vec<String> =
                    notify::CHANNELS.iter().map(|s| s.to_string()).collect();
                let app2 = app.clone();
                tokio::spawn(async move {
                    notify::dispatch(&app2, &channels, payload).await;
                });
            }
            "webhook" => {
                let Some(url) = action.url.clone() else {
                    return;
                };
                let rule_name = rule.name.clone();
                let trigger = trigger_kind.to_string();
                let cam = event_camera.map(String::from);
                let body = serde_json::json!({
                    "source": "rcam-action-rule",
                    "rule": rule.name,
                    "trigger": trigger_kind,
                    "camera_id": event_camera,
                    "timestamp": db::now(),
                    "payload": payload,
                });
                let app2 = app.clone();
                tokio::spawn(async move {
                    let res = app2.http.post(&url).json(&body).send().await;
                    let err = match res {
                        Ok(r) if r.status().is_success() => None,
                        Ok(r) => Some(format!("HTTP {}", r.status())),
                        Err(e) => Some(e.to_string()),
                    };
                    if let Some(e) = err {
                        tracing::warn!("action rule webhook failed: {e}");
                        system_log(
                            &app2,
                            "action_webhook_failed",
                            &format!(
                                "rule '{rule_name}' ({trigger}, camera {cam:?}) -> {url}: {e}"
                            ),
                        );
                    }
                });
            }
            "siren" | "spotlight" => {
                let Some(cam_id) = action.camera_id.clone() else {
                    return;
                };
                let kind = action.action_type.clone();
                let dur = action.duration_seconds.unwrap_or(15).clamp(0, 600) as u64;
                let app2 = app.clone();
                tokio::spawn(async move {
                    if let Err(e) =
                        crate::hardware_ops::trigger_deterrence_action(app2, &cam_id, &kind, dur)
                            .await
                    {
                        tracing::warn!("action rule {kind} failed for {cam_id}: {e}");
                    }
                });
            }
            "ptz_preset" => {
                let (Some(cam_id), Some(pid)) = (action.camera_id.clone(), action.preset_id) else {
                    return;
                };
                let app2 = app.clone();
                tokio::spawn(async move {
                    let loaded = {
                        let conn = app2.db.lock().unwrap();
                        let preset = crate::cam_ops::get_preset(&conn, pid).ok().flatten();
                        let cam = db::get_camera(&conn, &cam_id).ok().flatten();
                        preset.zip(cam)
                    };
                    let Some((preset, cam)) = loaded else {
                        tracing::warn!("action rule ptz_preset {pid} missing for {cam_id}");
                        return;
                    };
                    if preset.camera_id != cam.id {
                        tracing::warn!(
                            "action rule ptz_preset {pid} belongs to {}, not {cam_id}",
                            preset.camera_id
                        );
                        return;
                    }
                    let ctx = match crate::cam_ops::resolve_ptz(&app2, &cam).await {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::warn!(
                                "action rule ptz_preset resolve failed for {cam_id}: {e:?}"
                            );
                            return;
                        }
                    };
                    let creds = ctx.creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
                    if let Err(e) = crate::onvif::ptz_goto_preset(
                        &app2.http_no_redirect,
                        &ctx.ptz_url,
                        &ctx.profile,
                        &preset.token,
                        creds,
                    )
                    .await
                    {
                        tracing::warn!("action rule ptz_preset {pid} failed for {cam_id}: {e}");
                    } else {
                        let conn = app2.db.lock().unwrap();
                        let _ = db::insert_event(
                            &conn,
                            &cam.id,
                            "action_rule",
                            Some(&format!("ptz_preset {pid} ({})", preset.name)),
                        );
                    }
                });
            }
            _ => {}
        }
    }

    fn queue_notification(
        &mut self,
        app: &Arc<AppState>,
        kind: &str,
        camera_id: &str,
        camera_name: &str,
        detail: &str,
    ) {
        let rule = {
            let conn = app.db.lock().unwrap();
            db::get_notification_rule(&conn, kind).ok().flatten()
        };
        let Some(rule) = rule else {
            return;
        };
        if !rule.enabled
            || rule.channels.is_empty()
            || !schedule::allowed_at(&rule.schedule, &Local::now())
        {
            return;
        }
        if rule.min_interval <= 0 {
            let payload = NotificationPayload {
                kind: kind.into(),
                camera_id: camera_id.into(),
                camera_name: camera_name.into(),
                detail: detail.into(),
                count: 1,
                subject_template: rule.subject,
                message_template: rule.message,
            };
            let app2 = app.clone();
            let channels = rule.channels;
            tokio::spawn(async move {
                notify::dispatch(&app2, &channels, payload).await;
            });
            return;
        }
        let key = (camera_id.to_string(), kind.to_string());
        self.pending
            .entry(key)
            .and_modify(|p| {
                p.count = p.count.saturating_add(1);
                p.detail = detail.to_string();
            })
            .or_insert(PendingBatch {
                kind: kind.into(),
                camera_id: camera_id.into(),
                camera_name: camera_name.into(),
                detail: detail.into(),
                count: 1,
                channels: rule.channels,
                min_interval: rule.min_interval,
                subject: rule.subject,
                message: rule.message,
                first_seen: Instant::now(),
            });
    }

    fn tick(&mut self, app: &Arc<AppState>) {
        let ready: Vec<(String, String)> = self
            .pending
            .iter()
            .filter(|(_, p)| p.first_seen.elapsed().as_secs() as i64 >= p.min_interval)
            .map(|(k, _)| k.clone())
            .collect();
        for key in ready {
            if let Some(p) = self.pending.remove(&key) {
                let payload = NotificationPayload {
                    kind: p.kind,
                    camera_id: p.camera_id,
                    camera_name: p.camera_name,
                    detail: p.detail,
                    count: p.count,
                    subject_template: p.subject,
                    message_template: p.message,
                };
                let app2 = app.clone();
                tokio::spawn(async move {
                    notify::dispatch(&app2, &p.channels, payload).await;
                });
            }
        }

        let rules = {
            let conn = app.db.lock().unwrap();
            db::list_rules(&conn).unwrap_or_default()
        };
        let local = Local::now();
        let is_holiday = {
            let conn = app.db.lock().unwrap();
            crate::telemetry::is_holiday(&conn, &local.format("%Y-%m-%d").to_string()).is_some()
        };
        let mut seen = Vec::new();
        for rule in rules.into_iter().filter(|r| r.enabled && r.rule_type == 1) {
            seen.push(rule.id);
            let active = !is_holiday
                && rule
                    .schedule
                    .as_deref()
                    .map(|s| !s.is_empty() && schedule::allowed_at(s, &local))
                    .unwrap_or(false);
            let prev = self.sched_prev.insert(rule.id, active).unwrap_or(false);
            if active && !prev {
                self.execute_rule_actions(app, &rule, "schedule", None, None);
            }
        }
        self.sched_prev.retain(|id, _| seen.contains(id));
    }
}

fn describe_action(a: &RuleAction) -> String {
    match a.action_type.as_str() {
        "record" => format!(
            "record {} {}s",
            a.camera_id.as_deref().unwrap_or("?"),
            a.duration_seconds.unwrap_or(30)
        ),
        "snapshot" => format!("snapshot {}", a.camera_id.as_deref().unwrap_or("?")),
        "notify" => "notify".into(),
        "webhook" => format!("webhook {}", a.url.as_deref().unwrap_or("?")),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> Connection {
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        db::insert_camera(&conn, "cam1", "Front", "rtsp://x/y", true).unwrap();
        conn
    }

    fn motion_trigger(cam: &str) -> RuleTrigger {
        RuleTrigger {
            kind: "motion".into(),
            camera_id: Some(cam.into()),
            min_interval: 10,
        }
    }

    fn snapshot_action(cam: &str) -> RuleAction {
        RuleAction {
            action_type: "snapshot".into(),
            camera_id: Some(cam.into()),
            duration_seconds: None,
            url: None,
            message: None,
            preset_id: None,
        }
    }

    #[test]
    fn validate_rejects_bad_limits_and_unknown_refs() {
        let conn = setup();
        let base = RuleInput {
            name: "r".into(),
            enabled: true,
            rule_type: 0,
            triggers: vec![motion_trigger("cam1")],
            actions: vec![snapshot_action("cam1")],
            schedule: None,
        };
        assert!(validate_rule(&conn, &base).is_ok());

        let mut no_actions = RuleInput {
            actions: vec![],
            ..base
        };
        assert!(validate_rule(&conn, &no_actions).is_err());
        no_actions.actions = vec![snapshot_action("cam1"); 6];
        assert!(validate_rule(&conn, &no_actions).is_err());

        let mut six_triggers = RuleInput {
            name: "r".into(),
            enabled: true,
            rule_type: 0,
            triggers: vec![motion_trigger("cam1"); 6],
            actions: vec![snapshot_action("cam1")],
            schedule: None,
        };
        assert!(validate_rule(&conn, &six_triggers).is_err());
        six_triggers.triggers = vec![motion_trigger("missing")];
        assert!(validate_rule(&conn, &six_triggers).is_err());

        let bad_action = RuleInput {
            name: "r".into(),
            enabled: true,
            rule_type: 0,
            triggers: vec![motion_trigger("cam1")],
            actions: vec![RuleAction {
                action_type: "record".into(),
                camera_id: Some("cam1".into()),
                duration_seconds: Some(0),
                url: None,
                message: None,
                preset_id: None,
            }],
            schedule: None,
        };
        assert!(validate_rule(&conn, &bad_action).is_err());

        let webhook_bad = RuleInput {
            name: "r".into(),
            enabled: true,
            rule_type: 0,
            triggers: vec![RuleTrigger {
                kind: "webhook".into(),
                camera_id: None,
                min_interval: 0,
            }],
            actions: vec![RuleAction {
                action_type: "webhook".into(),
                camera_id: None,
                duration_seconds: None,
                url: Some("ftp://nope".into()),
                message: None,
                preset_id: None,
            }],
            schedule: None,
        };
        assert!(validate_rule(&conn, &webhook_bad).is_err());
    }

    #[test]
    fn validate_scheduled_and_normalize() {
        let conn = setup();
        let input = RuleInput {
            name: "  nightly ".into(),
            enabled: true,
            rule_type: 1,
            triggers: vec![motion_trigger("missing")], // ignored for scheduled rules
            actions: vec![RuleAction {
                action_type: "record".into(),
                camera_id: Some("cam1".into()),
                duration_seconds: None,
                url: None,
                message: None,
                preset_id: None,
            }],
            schedule: Some("0".repeat(336)),
        };
        let v = validate_rule(&conn, &input).unwrap();
        assert_eq!(v.name, "nightly");
        assert!(v.triggers.is_empty());
        assert_eq!(v.actions[0].duration_seconds, Some(30));
        assert_eq!(v.schedule.as_deref().map(str::len), Some(336));

        let missing_sched = RuleInput {
            name: "x".into(),
            enabled: true,
            rule_type: 1,
            triggers: vec![],
            actions: vec![snapshot_action("cam1")],
            schedule: None,
        };
        assert!(validate_rule(&conn, &missing_sched).is_err());

        let bad_sched = RuleInput {
            name: "x".into(),
            enabled: true,
            rule_type: 0,
            triggers: vec![motion_trigger("cam1")],
            actions: vec![snapshot_action("cam1")],
            schedule: Some("2".repeat(336)),
        };
        assert!(validate_rule(&conn, &bad_sched).is_err());

        let webhook_ok = RuleInput {
            name: "hook".into(),
            enabled: true,
            rule_type: 0,
            triggers: vec![RuleTrigger {
                kind: "webhook".into(),
                camera_id: Some("ignored".into()),
                min_interval: 5,
            }],
            actions: vec![RuleAction {
                action_type: "webhook".into(),
                camera_id: None,
                duration_seconds: None,
                url: Some("https://example.com/hook".into()),
                message: None,
                preset_id: None,
            }],
            schedule: Some(String::new()),
        };
        let v = validate_rule(&conn, &webhook_ok).unwrap();
        assert_eq!(v.triggers[0].camera_id, None);
        assert_eq!(v.schedule, None);
    }

    #[test]
    fn trigger_match() {
        let t = motion_trigger("cam1");
        assert!(trigger_matches(&t, "motion", Some("cam1")));
        assert!(!trigger_matches(&t, "motion", Some("cam2")));
        assert!(!trigger_matches(&t, "camera_lost", Some("cam1")));
    }
}
