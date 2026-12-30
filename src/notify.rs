use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use lettre::message::{Attachment, Mailbox, MultiPart, SinglePart, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::api::AppState;
use crate::db::{self, EmailSettings, PushSettings, SmsSettings};
use crate::media;

pub const CHANNELS: [&str; 4] = ["email", "webhook", "push", "sms"];
pub const MAX_RECIPIENTS: usize = 10;

// ---- validation ----

pub fn looks_like_email(s: &str) -> bool {
    if s.chars().any(|c| c.is_whitespace() || c == ',' || c == ';') {
        return false;
    }
    let mut parts = s.split('@');
    let local = parts.next().unwrap_or("");
    let domain = parts.next().unwrap_or("");
    !local.is_empty()
        && parts.next().is_none()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

pub fn validate_recipients(list: &[String]) -> std::result::Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for raw in list {
        let addr = raw.trim();
        if addr.is_empty() {
            continue;
        }
        if !looks_like_email(addr) {
            return Err(format!("invalid email address: {addr}"));
        }
        if !out.iter().any(|x| x.eq_ignore_ascii_case(addr)) {
            out.push(addr.to_string());
        }
    }
    if out.len() > MAX_RECIPIENTS {
        return Err(format!(
            "at most {MAX_RECIPIENTS} email recipients are allowed"
        ));
    }
    Ok(out)
}

pub fn validate_email_settings(cfg: &EmailSettings) -> std::result::Result<EmailSettings, String> {
    let mut c = cfg.clone();
    c.smtp_host = c.smtp_host.trim().to_string();
    c.username = c.username.trim().to_string();
    c.from_address = c.from_address.trim().to_string();
    c.from_name = c.from_name.trim().to_string();
    c.subject_prefix = c.subject_prefix.trim().to_string();
    c.security = c.security.trim().to_ascii_lowercase();
    c.recipients = validate_recipients(&c.recipients)?;
    if c.smtp_port == 0 {
        return Err("smtp_port must be 1..65535".into());
    }
    if !matches!(c.security.as_str(), "none" | "starttls" | "tls") {
        return Err("security must be one of none, starttls, tls".into());
    }
    if c.subject_prefix.chars().count() > 100 {
        return Err("subject_prefix is too long (max 100)".into());
    }
    if !c.from_address.is_empty() && !looks_like_email(&c.from_address) {
        return Err(format!("invalid from_address: {}", c.from_address));
    }
    if c.enabled {
        if c.smtp_host.is_empty() {
            return Err("smtp_host is required when email is enabled".into());
        }
        if c.from_address.is_empty() {
            return Err("from_address is required when email is enabled".into());
        }
        if c.recipients.is_empty() {
            return Err("at least one recipient is required when email is enabled".into());
        }
    }
    Ok(c)
}

pub fn validate_push_settings(cfg: &PushSettings) -> std::result::Result<PushSettings, String> {
    let mut c = cfg.clone();
    c.url = c.url.trim().to_string();
    c.token = c.token.trim().to_string();
    if c.enabled {
        if c.url.is_empty() {
            return Err("push url is required when push is enabled".into());
        }
        if !(c.url.starts_with("http://") || c.url.starts_with("https://")) {
            return Err("push url must start with http:// or https://".into());
        }
    }
    Ok(c)
}

/// E.164-ish phone check: optional leading '+', 5..=20 digits, common
/// separators (space, '-', '(', ')') allowed.
pub fn looks_like_phone(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.chars().count() > 32 {
        return false;
    }
    let digits = t.chars().filter(|c| c.is_ascii_digit()).count();
    let ok_chars = t
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '+' | ' ' | '-' | '(' | ')'))
        && t.chars().filter(|c| *c == '+').count() <= 1
        && (!t.contains('+') || t.starts_with('+'));
    ok_chars && (5..=20).contains(&digits)
}

pub fn validate_sms_settings(cfg: &SmsSettings) -> std::result::Result<SmsSettings, String> {
    let mut c = cfg.clone();
    c.gateway_url = c.gateway_url.trim().to_string();
    c.api_key = c.api_key.trim().to_string();
    c.sender = c.sender.trim().to_string();
    let mut out: Vec<String> = Vec::new();
    for raw in &c.recipients {
        let n = raw.trim();
        if n.is_empty() {
            continue;
        }
        if !looks_like_phone(n) {
            return Err(format!("invalid phone number: {raw}"));
        }
        if !out.iter().any(|x| x == n) {
            out.push(n.to_string());
        }
    }
    c.recipients = out;
    if c.recipients.len() > MAX_RECIPIENTS {
        return Err(format!(
            "at most {MAX_RECIPIENTS} SMS recipients are allowed"
        ));
    }
    if c.sender.chars().count() > 32 {
        return Err("sender is too long (max 32)".into());
    }
    if c.enabled {
        if c.gateway_url.is_empty() {
            return Err("gateway_url is required when SMS is enabled".into());
        }
        if !(c.gateway_url.starts_with("http://") || c.gateway_url.starts_with("https://")) {
            return Err("gateway_url must start with http:// or https://".into());
        }
        if c.recipients.is_empty() {
            return Err("at least one SMS recipient is required when SMS is enabled".into());
        }
    }
    Ok(c)
}

// ---- templates ----

pub struct TemplateCtx<'a> {
    pub camera: &'a str,
    pub event: &'a str,
    pub time: &'a str,
    pub detail: &'a str,
    pub count: u32,
}

pub fn render_template(tpl: &str, ctx: &TemplateCtx) -> String {
    tpl.replace("{camera}", ctx.camera)
        .replace("{event}", ctx.event)
        .replace("{time}", ctx.time)
        .replace("{detail}", ctx.detail)
        .replace("{count}", &ctx.count.to_string())
}

// ---- transports ----

fn build_transport(cfg: &EmailSettings) -> Result<AsyncSmtpTransport<Tokio1Executor>> {
    let builder = match cfg.security.as_str() {
        "tls" => AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.smtp_host)
            .map_err(|e| anyhow!("invalid SMTP host: {e}"))?,
        "starttls" => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.smtp_host)
            .map_err(|e| anyhow!("invalid SMTP host: {e}"))?,
        _ => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&cfg.smtp_host),
    };
    let mut builder = builder
        .port(cfg.smtp_port)
        .timeout(Some(Duration::from_secs(15)));
    if !cfg.username.is_empty() {
        builder = builder.credentials(Credentials::new(cfg.username.clone(), cfg.password.clone()));
    }
    Ok(builder.build())
}

pub async fn send_email(
    cfg: &EmailSettings,
    subject: &str,
    body: &str,
    attachment: Option<(&str, &[u8])>,
) -> Result<()> {
    let cfg = validate_email_settings(&EmailSettings {
        enabled: true,
        ..cfg.clone()
    })
    .map_err(|e| anyhow!(e))?;
    let from_addr = cfg
        .from_address
        .parse()
        .map_err(|e| anyhow!("invalid from_address: {e}"))?;
    let from = if cfg.from_name.is_empty() {
        Mailbox::new(None, from_addr)
    } else {
        Mailbox::new(Some(cfg.from_name.clone()), from_addr)
    };
    let mut builder = Message::builder().from(from).subject(subject);
    for r in &cfg.recipients {
        let addr = r
            .parse()
            .map_err(|e| anyhow!("invalid recipient {r}: {e}"))?;
        builder = builder.to(addr);
    }
    let message = match attachment {
        Some((name, bytes)) => builder
            .multipart(
                MultiPart::mixed()
                    .singlepart(SinglePart::plain(body.to_string()))
                    .singlepart(Attachment::new(name.to_string()).body(
                        bytes.to_vec(),
                        ContentType::parse("image/jpeg").unwrap_or(ContentType::TEXT_PLAIN),
                    )),
            )
            .map_err(|e| anyhow!("building email: {e}"))?,
        None => builder
            .body(body.to_string())
            .map_err(|e| anyhow!("building email: {e}"))?,
    };
    build_transport(&cfg)?
        .send(message)
        .await
        .map_err(|e| anyhow!("SMTP send failed: {e}"))?;
    Ok(())
}

pub async fn send_webhook(
    client: &reqwest::Client,
    url: &str,
    payload: &serde_json::Value,
) -> Result<()> {
    let res = client
        .post(url)
        .json(payload)
        .send()
        .await
        .map_err(|e| anyhow!("webhook request failed: {e}"))?;
    if !res.status().is_success() {
        bail!("webhook {url} returned HTTP {}", res.status());
    }
    Ok(())
}

pub async fn send_push(
    client: &reqwest::Client,
    cfg: &PushSettings,
    title: &str,
    body: &str,
) -> Result<()> {
    let clean_title: String = title
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    let mut req = client
        .post(&cfg.url)
        .header("Title", clean_title)
        .header("Tags", "video_camera")
        .body(body.to_string());
    if !cfg.token.is_empty() {
        req = req.header("Authorization", format!("Bearer {}", cfg.token));
    }
    let res = req
        .send()
        .await
        .map_err(|e| anyhow!("push request failed: {e}"))?;
    if !res.status().is_success() {
        bail!("push endpoint {} returned HTTP {}", cfg.url, res.status());
    }
    Ok(())
}

/// POST a generic SMS gateway request. Gateways that accept a different JSON
/// shape can be fronted by a small adapter; this covers common HTTP SMS APIs.
pub async fn send_sms(client: &reqwest::Client, cfg: &SmsSettings, message: &str) -> Result<()> {
    let payload = serde_json::json!({
        "to": cfg.recipients,
        "message": message,
        "from": cfg.sender,
        "api_key": cfg.api_key,
    });
    let mut req = client.post(&cfg.gateway_url).json(&payload);
    if !cfg.api_key.is_empty() {
        req = req.header("Authorization", format!("Bearer {}", cfg.api_key));
    }
    let res = req
        .send()
        .await
        .map_err(|e| anyhow!("SMS gateway request failed: {e}"))?;
    if !res.status().is_success() {
        bail!(
            "SMS gateway {} returned HTTP {}",
            cfg.gateway_url,
            res.status()
        );
    }
    Ok(())
}

pub async fn send_test_sms(client: &reqwest::Client, cfg: &SmsSettings) -> Result<()> {
    let cfg = validate_sms_settings(&SmsSettings {
        enabled: true,
        ..cfg.clone()
    })
    .map_err(|e| anyhow!(e))?;
    send_sms(client, &cfg, "rcam test SMS notification.").await
}

pub async fn send_test_email(cfg: &EmailSettings) -> Result<()> {
    let subject_prefix = cfg.subject_prefix.trim();
    let subject = if subject_prefix.is_empty() {
        "rcam test email".to_string()
    } else {
        format!("{subject_prefix} rcam test email")
    };
    send_email(
        cfg,
        &subject,
        "This is a test notification from rcam.",
        None,
    )
    .await
}

pub async fn send_test_push(client: &reqwest::Client, cfg: &PushSettings) -> Result<()> {
    let cfg = validate_push_settings(&PushSettings {
        enabled: true,
        ..cfg.clone()
    })
    .map_err(|e| anyhow!(e))?;
    send_push(
        client,
        &cfg,
        "rcam test push",
        "This is a test notification from rcam.",
    )
    .await
}

// ---- dispatch ----

#[derive(Debug, Clone)]
pub struct NotificationPayload {
    pub kind: String,
    pub camera_id: String,
    pub camera_name: String,
    pub detail: String,
    pub count: u32,
    pub subject_template: String,
    pub message_template: String,
}

fn log_system(app: &AppState, action: &str, detail: &str) {
    if let Ok(conn) = app.db.lock() {
        let _ = db::log_system(&conn, "system", action, Some(detail));
    }
}

fn has_channel(channels: &[String], name: &str) -> bool {
    channels.iter().any(|c| c == name)
}

/// Deliver a notification over the requested channels. Never fails the caller;
/// per-channel errors are recorded in the system log and tracing.
pub async fn dispatch(app: &Arc<AppState>, channels: &[String], payload: NotificationPayload) {
    let cam_opt = (!payload.camera_id.is_empty() && payload.camera_id != "external")
        .then_some(payload.camera_id.as_str());
    {
        let conn = app.db.lock().unwrap();
        if crate::telemetry::is_suppressed(&conn, cam_opt, chrono::Utc::now()) {
            return;
        }
    }
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let camera_name = if payload.camera_name.trim().is_empty() {
        if payload.camera_id.is_empty() || payload.camera_id == "external" {
            "External".to_string()
        } else {
            payload.camera_id.clone()
        }
    } else {
        payload.camera_name.clone()
    };
    let ctx = TemplateCtx {
        camera: &camera_name,
        event: &payload.kind,
        time: &now,
        detail: &payload.detail,
        count: payload.count,
    };
    let subject = if payload.subject_template.trim().is_empty() {
        format!("rcam: {} on {}", payload.kind, camera_name)
    } else {
        render_template(&payload.subject_template, &ctx)
    };
    let body = if payload.message_template.trim().is_empty() {
        if payload.count > 1 {
            format!(
                "{} '{}' events on {}.\nLatest: {}\nTime: {}",
                payload.count, payload.kind, camera_name, payload.detail, now
            )
        } else {
            format!(
                "Event: {}\nCamera: {}\nTime: {}\nDetails: {}",
                payload.kind, camera_name, now, payload.detail
            )
        }
    } else {
        render_template(&payload.message_template, &ctx)
    };

    let email = {
        let conn = app.db.lock().unwrap();
        db::get_email_settings(&conn).unwrap_or_default()
    };
    let email_wanted =
        has_channel(channels, "email") && email.enabled && !email.recipients.is_empty();

    // Capture one snapshot only when an email with attachment needs it.
    let mut snapshot_rel: Option<String> = None;
    let mut snapshot_bytes: Option<Vec<u8>> = None;
    if email_wanted
        && email.attach_snapshot
        && !payload.camera_id.is_empty()
        && payload.camera_id != "external"
    {
        let cam_vf = {
            let conn = app.db.lock().unwrap();
            db::get_camera(&conn, &payload.camera_id)
                .ok()
                .flatten()
                .map(|c| {
                    let masks = crate::cam_ops::masks_for_camera(&conn, &payload.camera_id)
                        .unwrap_or_default();
                    let dyn_active =
                        crate::cam_ops::dynamic_mask_active(&conn, &payload.camera_id, 5);
                    let rot = crate::hardware_ops::hardware_config_for(&conn, &payload.camera_id)
                        .rotation_deg;
                    let vf = crate::api::append_rotation_vf(
                        crate::cam_ops::vf_for_camera(&c, &masks, dyn_active),
                        rot,
                    );
                    (c.rtsp_url, c.transport, vf)
                })
        };
        if let Some((url, transport, vf)) = cam_vf {
            match media::capture_snapshot_filtered(
                &app.cfg.ffmpeg_path,
                &url,
                &transport,
                vf.as_deref(),
            )
            .await
            {
                Ok(bytes) => {
                    match media::write_snapshot(&app.cfg.data_dir, &payload.camera_id, &bytes).await
                    {
                        Ok(rel) => {
                            snapshot_rel = Some(rel);
                            snapshot_bytes = Some(bytes);
                        }
                        Err(e) => {
                            tracing::warn!(camera = %payload.camera_id, "snapshot save for notification failed: {e}");
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(camera = %payload.camera_id, "snapshot capture for notification failed: {e}");
                    log_system(
                        app,
                        "notification_snapshot_failed",
                        &format!("camera {}: {e}", payload.camera_id),
                    );
                }
            }
        }
    }

    if email_wanted {
        let subject = if email.subject_prefix.trim().is_empty() {
            subject.clone()
        } else {
            format!("{} {}", email.subject_prefix.trim(), subject)
        };
        let attachment = snapshot_bytes
            .as_deref()
            .map(|bytes| ("snapshot.jpg", bytes));
        match send_email(&email, &subject, &body, attachment).await {
            Ok(()) => tracing::info!(kind = %payload.kind, "notification email sent"),
            Err(e) => {
                tracing::warn!("notification email failed: {e}");
                log_system(app, "notification_email_failed", &e.to_string());
            }
        }
    }

    if has_channel(channels, "webhook") {
        let webhooks = {
            let conn = app.db.lock().unwrap();
            db::list_webhooks(&conn).unwrap_or_default()
        };
        let hook_payload = serde_json::json!({
            "event": payload.kind,
            "camera_id": payload.camera_id,
            "camera_name": camera_name,
            "detail": payload.detail,
            "count": payload.count,
            "title": subject,
            "message": body,
            "snapshot": snapshot_rel,
            "timestamp": db::now(),
        });
        for hook in webhooks.into_iter().filter(|w| w.enabled) {
            if let Ok(parsed) = reqwest::Url::parse(&hook.url)
                && crate::api::is_blocked_metadata_url(&parsed)
            {
                tracing::warn!(webhook = %hook.name, "skipped blocked webhook address");
                continue;
            }
            let formatted =
                crate::integrations::format_webhook_payload(&hook.preset, &hook_payload);
            let conn = app.db.lock().unwrap();
            if let Err(e) = crate::telemetry::enqueue_webhook_delivery(
                &conn,
                Some(hook.id),
                &hook.url,
                &hook.preset,
                &formatted.to_string(),
            ) {
                tracing::warn!(webhook = %hook.name, "webhook enqueue failed: {e}");
            }
        }
    }

    if has_channel(channels, "push") {
        let push = {
            let conn = app.db.lock().unwrap();
            db::get_push_settings(&conn).unwrap_or_default()
        };
        if push.enabled
            && !push.url.is_empty()
            && let Err(e) = send_push(&app.http, &push, &subject, &body).await
        {
            tracing::warn!("push notification failed: {e}");
            log_system(app, "notification_push_failed", &e.to_string());
        }
    }

    if has_channel(channels, "sms") {
        let sms = {
            let conn = app.db.lock().unwrap();
            db::get_sms_settings(&conn).unwrap_or_default()
        };
        if sms.enabled
            && !sms.gateway_url.is_empty()
            && !sms.recipients.is_empty()
            && let Err(e) = send_sms(&app.http, &sms, &format!("{subject}\n{body}")).await
        {
            tracing::warn!("SMS notification failed: {e}");
            log_system(app, "notification_sms_failed", &e.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_validation_and_recipient_limit() {
        let base = EmailSettings {
            enabled: true,
            smtp_host: "smtp.example.com".into(),
            smtp_port: 587,
            security: "starttls".into(),
            from_address: "rcam@example.com".into(),
            recipients: vec![
                "a@example.com".into(),
                "A@example.com".into(),
                " b@example.com ".into(),
            ],
            ..Default::default()
        };
        let ok = validate_email_settings(&base).unwrap();
        assert_eq!(
            ok.recipients,
            vec!["a@example.com".to_string(), "b@example.com".to_string()]
        );
        let mut bad = base.clone();
        bad.recipients = vec!["not-an-email".into()];
        assert!(validate_email_settings(&bad).is_err());
        let mut too_many = base.clone();
        too_many.recipients = (0..11).map(|i| format!("u{i}@example.com")).collect();
        assert!(validate_email_settings(&too_many).is_err());
        let mut ten = base.clone();
        ten.recipients = (0..10).map(|i| format!("u{i}@example.com")).collect();
        assert!(validate_email_settings(&ten).is_ok());
        let mut disabled_no_host = base.clone();
        disabled_no_host.enabled = false;
        disabled_no_host.smtp_host.clear();
        disabled_no_host.recipients.clear();
        assert!(validate_email_settings(&disabled_no_host).is_ok());
        let mut bad_sec = base.clone();
        bad_sec.security = "ssl3".into();
        assert!(validate_email_settings(&bad_sec).is_err());
        let mut no_from = base;
        no_from.from_address.clear();
        assert!(validate_email_settings(&no_from).is_err());
    }

    #[test]
    fn push_validation() {
        let mut cfg = PushSettings {
            enabled: true,
            url: "https://ntfy.sh/rcam-test".into(),
            token: "".into(),
        };
        assert!(validate_push_settings(&cfg).is_ok());
        cfg.url = "ftp://x".into();
        assert!(validate_push_settings(&cfg).is_err());
        cfg.enabled = false;
        cfg.url = "".into();
        assert!(validate_push_settings(&cfg).is_ok());
    }

    #[test]
    fn sms_validation_and_phone_check() {
        assert!(looks_like_phone("+1 555-010-9999"));
        assert!(looks_like_phone("5550109999"));
        assert!(!looks_like_phone("abc"));
        assert!(!looks_like_phone("123"));
        assert!(!looks_like_phone("+1+2 5550109999"));
        let base = SmsSettings {
            enabled: true,
            gateway_url: "https://sms.example.com/send".into(),
            api_key: "k".into(),
            sender: "rcam".into(),
            recipients: vec!["+15550109999".into(), " +15550109999 ".into()],
        };
        let ok = validate_sms_settings(&base).unwrap();
        assert_eq!(ok.recipients.len(), 1);
        let mut bad = base.clone();
        bad.recipients = vec!["nope".into()];
        assert!(validate_sms_settings(&bad).is_err());
        let mut no_url = base.clone();
        no_url.gateway_url.clear();
        assert!(validate_sms_settings(&no_url).is_err());
        let mut off = base;
        off.enabled = false;
        off.gateway_url.clear();
        off.recipients.clear();
        assert!(validate_sms_settings(&off).is_ok());
    }

    #[test]
    fn template_rendering() {
        let ctx = TemplateCtx {
            camera: "Front Door",
            event: "motion",
            time: "2026-01-01 12:00:00",
            detail: "zone 1",
            count: 3,
        };
        assert_eq!(
            render_template("{event} x{count} on {camera} at {time} ({detail})", &ctx),
            "motion x3 on Front Door at 2026-01-01 12:00:00 (zone 1)"
        );
        assert_eq!(render_template("no placeholders", &ctx), "no placeholders");
    }
}
