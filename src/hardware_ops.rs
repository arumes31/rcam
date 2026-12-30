use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use base64::Engine;
use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha1::{Digest, Sha1};

use crate::api::{
    ApiError, AppState, bad, log_op, mask_secret, require_camera_priv, require_cap, valid_http_url,
};
use crate::auth::{self, AuthUser, PRIV_ALL, PRIV_LIVE};
use crate::db::{self, Camera};
use crate::{notify, onvif};

type R<T> = std::result::Result<T, ApiError>;

const HARDWARE_KEY: &str = "camera_hardware";
const DETERRENCE_KEY: &str = "deterrence_state";
const MAX_DETERRENCE_SECS: u64 = 600;
const MAX_TALKBACK_BYTES: usize = 2_097_152;

// ---- settings ----

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CameraHardwareConfig {
    /// Clockwise rotation: 0 | 90 | 180 | 270.
    pub rotation_deg: u16,
    /// "" | wide | telephoto | panorama
    pub lens_role: String,
    /// Other camera of a multi-lens pair (empty = none).
    pub linked_camera_id: String,
    pub deterrence_webhook_url: String,
    pub doorbell_webhook_url: String,
    pub talkback_webhook_url: String,
    /// WebRTC WHEP endpoint.
    pub whep_url: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeterrenceState {
    pub siren: bool,
    pub spotlight: bool,
    pub status_led: bool,
    pub updated_at: String,
    /// When siren and spotlight switch off again (None = until changed).
    pub until_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OnvifImagingSettings {
    pub brightness: Option<f64>,
    pub contrast: Option<f64>,
    pub saturation: Option<f64>,
    pub sharpness: Option<f64>,
    /// ON | OFF | AUTO
    pub ir_cut_filter: Option<String>,
    /// AUTO | MANUAL
    pub exposure_mode: Option<String>,
    /// ON | OFF
    pub wdr_mode: Option<String>,
}

pub fn hardware_config_for(conn: &Connection, camera_id: &str) -> CameraHardwareConfig {
    db::get_json_setting::<HashMap<String, CameraHardwareConfig>>(conn, HARDWARE_KEY)
        .unwrap_or_default()
        .remove(camera_id)
        .unwrap_or_default()
}

fn deterrence_for(conn: &Connection, camera_id: &str) -> anyhow::Result<DeterrenceState> {
    Ok(
        db::get_json_setting::<HashMap<String, DeterrenceState>>(conn, DETERRENCE_KEY)?
            .remove(camera_id)
            .unwrap_or_default(),
    )
}

/// ffmpeg video filter for a clockwise rotation.
pub fn rotation_vf(rotation_deg: u16) -> Option<&'static str> {
    match rotation_deg {
        90 => Some("transpose=1"),
        180 => Some("transpose=2,transpose=2"),
        270 => Some("transpose=2"),
        _ => None,
    }
}

// ---- validation ----

pub fn validate_hardware_config(c: &CameraHardwareConfig) -> Result<(), String> {
    if !matches!(c.rotation_deg, 0 | 90 | 180 | 270) {
        return Err("rotation_deg must be 0, 90, 180 or 270".into());
    }
    if !matches!(c.lens_role.as_str(), "" | "wide" | "telephoto" | "panorama") {
        return Err("lens_role must be empty, wide, telephoto or panorama".into());
    }
    for (name, url) in [
        ("deterrence_webhook_url", &c.deterrence_webhook_url),
        ("doorbell_webhook_url", &c.doorbell_webhook_url),
        ("talkback_webhook_url", &c.talkback_webhook_url),
        ("whep_url", &c.whep_url),
    ] {
        if !url.is_empty() && !valid_http_url(url) {
            return Err(format!(
                "{name} must be an http(s) url of at most 500 characters"
            ));
        }
    }
    Ok(())
}

pub fn validate_doorbell_action(action: &str, message: Option<&str>) -> Result<(), String> {
    if !matches!(action, "ring" | "chime" | "lcd" | "unlock") {
        return Err("action must be ring, chime, lcd or unlock".into());
    }
    if message.is_some_and(|m| m.chars().count() > 120) {
        return Err("message is too long (max 120 characters)".into());
    }
    Ok(())
}

pub fn validate_imaging_settings(s: &OnvifImagingSettings) -> Result<(), String> {
    for (name, value) in [
        ("brightness", s.brightness),
        ("contrast", s.contrast),
        ("saturation", s.saturation),
        ("sharpness", s.sharpness),
    ] {
        if value.is_some_and(|v| !(0.0..=100.0).contains(&v)) {
            return Err(format!("{name} must be 0..=100"));
        }
    }
    for (name, value, allowed) in [
        (
            "ir_cut_filter",
            &s.ir_cut_filter,
            &["ON", "OFF", "AUTO"][..],
        ),
        ("exposure_mode", &s.exposure_mode, &["AUTO", "MANUAL"][..]),
        ("wdr_mode", &s.wdr_mode, &["ON", "OFF"][..]),
    ] {
        if value.as_deref().is_some_and(|v| !allowed.contains(&v)) {
            return Err(format!("{name} must be one of {}", allowed.join(", ")));
        }
    }
    Ok(())
}

// ---- ONVIF imaging XML ----

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Slices starting at each `local` element and running to the next sibling of
/// the same name (or the end), so the first match inside belongs to it.
fn sections<'a>(xml: &'a str, local: &str) -> Vec<&'a str> {
    let starts: Vec<usize> = xml
        .match_indices('<')
        .map(|(i, _)| i)
        .filter(|i| {
            let name = xml[i + 1..]
                .split(|c: char| c.is_whitespace() || c == '>' || c == '/')
                .next()
                .unwrap_or("");
            name.rsplit(':').next() == Some(local)
        })
        .collect();
    starts
        .iter()
        .enumerate()
        .map(|(n, &start)| &xml[start..starts.get(n + 1).copied().unwrap_or(xml.len())])
        .collect()
}

fn first_text(xml: &str, local: &str) -> Option<String> {
    onvif::tag_texts(xml, local)
        .into_iter()
        .find(|t| !t.is_empty())
}

pub fn get_imaging_xml(video_source_token: &str) -> String {
    format!(
        "<timg:GetImagingSettings><timg:VideoSourceToken>{}</timg:VideoSourceToken></timg:GetImagingSettings>",
        xml_escape(video_source_token)
    )
}

pub fn set_imaging_xml(video_source_token: &str, s: &OnvifImagingSettings) -> String {
    let num = |tag: &str, v: Option<f64>| {
        v.map(|v| format!("<tt:{tag}>{v}</tt:{tag}>"))
            .unwrap_or_default()
    };
    let mode = |tag: &str, v: &Option<String>| {
        v.as_deref()
            .map(|v| format!("<tt:{tag}><tt:Mode>{}</tt:Mode></tt:{tag}>", xml_escape(v)))
            .unwrap_or_default()
    };
    let ir = s
        .ir_cut_filter
        .as_deref()
        .map(|v| format!("<tt:IrCutFilter>{}</tt:IrCutFilter>", xml_escape(v)))
        .unwrap_or_default();
    // The ONVIF schema is an xs:sequence, so the element order matters.
    format!(
        "<timg:SetImagingSettings><timg:VideoSourceToken>{}</timg:VideoSourceToken><timg:ImagingSettings>{}{}{}{}{ir}{}{}</timg:ImagingSettings><timg:ForcePersistence>true</timg:ForcePersistence></timg:SetImagingSettings>",
        xml_escape(video_source_token),
        num("Brightness", s.brightness),
        num("ColorSaturation", s.saturation),
        num("Contrast", s.contrast),
        mode("Exposure", &s.exposure_mode),
        num("Sharpness", s.sharpness),
        mode("WideDynamicRange", &s.wdr_mode),
    )
}

pub fn parse_imaging_settings(xml: &str) -> OnvifImagingSettings {
    let num = |tag: &str| first_text(xml, tag).and_then(|v| v.parse().ok());
    let mode = |tag: &str| {
        sections(xml, tag)
            .first()
            .and_then(|block| first_text(block, "Mode"))
    };
    OnvifImagingSettings {
        brightness: num("Brightness"),
        contrast: num("Contrast"),
        saturation: num("ColorSaturation"),
        sharpness: num("Sharpness"),
        ir_cut_filter: first_text(xml, "IrCutFilter"),
        exposure_mode: mode("Exposure"),
        wdr_mode: mode("WideDynamicRange"),
    }
}

pub fn get_video_encoders_xml() -> String {
    "<trt:GetVideoEncoderConfigurations/>".into()
}

pub fn parse_video_encoder_summary(xml: &str) -> Vec<serde_json::Value> {
    sections(xml, "Configurations")
        .into_iter()
        .map(|block| {
            let int = |tag: &str| first_text(block, tag).and_then(|v| v.parse::<i64>().ok());
            let encoding = first_text(block, "Encoding").unwrap_or_default();
            // Devices may list several codec blocks; use the active codec's GOP.
            let gov_length = sections(block, &encoding)
                .first()
                .and_then(|codec| first_text(codec, "GovLength"))
                .and_then(|v| v.parse::<i64>().ok())
                .or_else(|| int("GovLength"));
            json!({
                "encoding": encoding,
                "width": int("Width"),
                "height": int("Height"),
                "fps_limit": first_text(block, "FrameRateLimit").and_then(|v| v.parse::<f64>().ok()),
                "bitrate_limit": int("BitrateLimit"),
                "gov_length": gov_length,
            })
        })
        .collect()
}

// ---- ONVIF transport ----

fn security_header(user: &str, password: &str) -> String {
    let b64 = base64::engine::general_purpose::STANDARD;
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let created = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let mut h = Sha1::new();
    h.update(nonce.as_bytes());
    h.update(created.as_bytes());
    h.update(password.as_bytes());
    let digest = b64.encode(h.finalize());
    let nonce_b64 = b64.encode(nonce.as_bytes());
    format!(
        "<s:Header><wsse:Security xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\" xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\"><wsse:UsernameToken><wsse:Username>{}</wsse:Username><wsse:Password Type=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest\">{digest}</wsse:Password><wsse:Nonce EncodingType=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary\">{nonce_b64}</wsse:Nonce><wsu:Created>{created}</wsu:Created></wsse:UsernameToken></wsse:Security></s:Header>",
        xml_escape(user)
    )
}

async fn send_onvif_soap(
    client: &reqwest::Client,
    url: &str,
    user_pass: Option<(&str, &str)>,
    body: &str,
) -> anyhow::Result<String> {
    let header = user_pass
        .filter(|(u, _)| !u.is_empty())
        .map(|(u, p)| security_header(u, p))
        .unwrap_or_default();
    let envelope = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\" xmlns:trt=\"http://www.onvif.org/ver10/media/wsdl\" xmlns:timg=\"http://www.onvif.org/ver20/imaging/wsdl\" xmlns:tt=\"http://www.onvif.org/ver10/schema\">{header}<s:Body>{body}</s:Body></s:Envelope>"
    );
    let res = client
        .post(url)
        .header("Content-Type", "application/soap+xml; charset=utf-8")
        .body(envelope)
        .send()
        .await
        .map_err(|e| anyhow!("ONVIF request failed: {e}"))?;
    let status = res.status();
    let text = res
        .text()
        .await
        .map_err(|e| anyhow!("ONVIF response could not be read: {e}"))?;
    // Some devices report SOAP faults with HTTP 200.
    if !status.is_success() || !sections(&text, "Fault").is_empty() {
        let reason: String = first_text(&text, "Text")
            .unwrap_or(text)
            .chars()
            .take(200)
            .collect();
        bail!("ONVIF device returned HTTP {status}: {reason}");
    }
    Ok(text)
}

struct ImagingCtx {
    imaging_url: String,
    media_url: String,
    source_token: String,
}

fn validate_onvif_xaddr(device_url: &str, candidate: &str) -> anyhow::Result<String> {
    let dev = reqwest::Url::parse(device_url)?;
    let url = reqwest::Url::parse(candidate)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(anyhow!("ONVIF XAddr must use http(s)"));
    }
    if url.host_str() != dev.host_str() {
        return Err(anyhow!("ONVIF XAddr host does not match camera host"));
    }
    Ok(candidate.to_string())
}

async fn resolve_imaging(
    client: &reqwest::Client,
    cam: &Camera,
    device_url: &str,
) -> anyhow::Result<ImagingCtx> {
    let creds = onvif::creds(cam);
    let caps = send_onvif_soap(
        client,
        device_url,
        creds,
        "<tds:GetCapabilities><tds:Category>All</tds:Category></tds:GetCapabilities>",
    )
    .await?;
    let imaging_url = validate_onvif_xaddr(
        device_url,
        &sections(&caps, "Imaging")
            .first()
            .and_then(|block| first_text(block, "XAddr"))
            .unwrap_or_else(|| device_url.replace("device_service", "imaging_service")),
    )?;
    let media_url = validate_onvif_xaddr(
        device_url,
        &onvif::parse_capabilities(&caps)
            .remove("media")
            .unwrap_or_else(|| device_url.replace("device_service", "media_service")),
    )?;
    // The configured profile picks the right sensor on multi-lens devices.
    let profile_request = match cam.onvif_profile_token.as_deref().filter(|t| !t.is_empty()) {
        Some(t) => format!(
            "<trt:GetProfile><trt:ProfileToken>{}</trt:ProfileToken></trt:GetProfile>",
            xml_escape(t)
        ),
        None => "<trt:GetProfiles/>".into(),
    };
    let profiles = send_onvif_soap(client, &media_url, creds, &profile_request).await?;
    let source_token = first_text(&profiles, "SourceToken")
        .ok_or_else(|| anyhow!("ONVIF device reported no video source"))?;
    Ok(ImagingCtx {
        imaging_url,
        media_url,
        source_token,
    })
}

// ---- shared handler helpers ----

/// `require_camera_priv` accepts any bit of its mask, so the full mask needs
/// an explicit comparison before sirens or door locks may be operated.
fn has_full_control(conn: &Connection, user: &AuthUser, camera_id: &str) -> bool {
    user.role.can_manage_cameras() && auth::privilege_for(conn, user, camera_id) == PRIV_ALL
}

fn require_full_control(conn: &Connection, user: &AuthUser, camera_id: &str) -> R<()> {
    require_cap(user, user.role.can_manage_cameras(), "camera hardware")?;
    require_camera_priv(conn, user, camera_id, PRIV_ALL)?;
    if !has_full_control(conn, user, camera_id) {
        return Err(ApiError::Forbidden(
            "insufficient privileges for this camera".into(),
        ));
    }
    Ok(())
}

fn load_camera(conn: &Connection, id: &str) -> R<Camera> {
    db::get_camera(conn, id)?.ok_or_else(|| ApiError::NotFound("camera not found".into()))
}

fn onvif_error(e: anyhow::Error) -> ApiError {
    ApiError::BadGateway(format!("ONVIF imaging failed: {e}"))
}

/// The URL may embed credentials, so details go to the server log only.
fn webhook_error(e: impl std::fmt::Display) -> ApiError {
    tracing::warn!("camera hardware webhook failed: {e}");
    ApiError::BadGateway("camera hardware webhook failed".into())
}

// ---- hardware config ----

async fn get_hardware_config(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
) -> R<Json<CameraHardwareConfig>> {
    let conn = app.db.lock().unwrap();
    require_camera_priv(&conn, &user, &id, PRIV_LIVE)?;
    let mut cfg = hardware_config_for(&conn, &id);
    if !has_full_control(&conn, &user, &id) {
        for url in [
            &mut cfg.deterrence_webhook_url,
            &mut cfg.doorbell_webhook_url,
            &mut cfg.talkback_webhook_url,
            &mut cfg.whep_url,
        ] {
            *url = mask_secret(url);
        }
    }
    Ok(Json(cfg))
}

async fn put_hardware_config(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(mut cfg): Json<CameraHardwareConfig>,
) -> R<Json<CameraHardwareConfig>> {
    for s in [
        &mut cfg.lens_role,
        &mut cfg.linked_camera_id,
        &mut cfg.deterrence_webhook_url,
        &mut cfg.doorbell_webhook_url,
        &mut cfg.talkback_webhook_url,
        &mut cfg.whep_url,
    ] {
        *s = s.trim().to_string();
    }
    let conn = app.db.lock().unwrap();
    require_full_control(&conn, &user, &id)?;
    validate_hardware_config(&cfg).map_err(bad)?;
    if !cfg.linked_camera_id.is_empty()
        && (cfg.linked_camera_id == id || db::get_camera(&conn, &cfg.linked_camera_id)?.is_none())
    {
        return Err(bad("linked_camera_id must be another existing camera"));
    }
    let mut map: HashMap<String, CameraHardwareConfig> = db::get_json_setting(&conn, HARDWARE_KEY)?;
    map.insert(id.clone(), cfg.clone());
    db::set_json_setting(&conn, HARDWARE_KEY, &map)?;
    log_op(&conn, &user.username, "hardware_config_update", Some(&id));
    Ok(Json(cfg))
}

// ---- ONVIF imaging ----

async fn get_imaging(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
) -> R<Json<serde_json::Value>> {
    let cam = {
        let conn = app.db.lock().unwrap();
        require_camera_priv(&conn, &user, &id, PRIV_LIVE)?;
        load_camera(&conn, &id)?
    };
    let device_url =
        onvif::device_url(&cam).ok_or_else(|| bad("camera has no ONVIF host configured"))?;
    let creds = onvif::creds(&cam);
    let ctx = resolve_imaging(&app.http_no_redirect, &cam, &device_url)
        .await
        .map_err(onvif_error)?;
    let xml = send_onvif_soap(
        &app.http_no_redirect,
        &ctx.imaging_url,
        creds,
        &get_imaging_xml(&ctx.source_token),
    )
    .await
    .map_err(onvif_error)?;
    // Encoder details are informational; imaging still works without them.
    let encoders = send_onvif_soap(
        &app.http_no_redirect,
        &ctx.media_url,
        creds,
        &get_video_encoders_xml(),
    )
    .await
    .map(|xml| parse_video_encoder_summary(&xml))
    .unwrap_or_default();
    let mut out = serde_json::to_value(parse_imaging_settings(&xml))?;
    out["video_encoders"] = json!(encoders);
    Ok(Json(out))
}

// shortcut: values are sent as-is, map them via GetOptions if a device's range is not 0..=100.
async fn put_imaging(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(settings): Json<OnvifImagingSettings>,
) -> R<Json<OnvifImagingSettings>> {
    let cam = {
        let conn = app.db.lock().unwrap();
        require_full_control(&conn, &user, &id)?;
        load_camera(&conn, &id)?
    };
    validate_imaging_settings(&settings).map_err(bad)?;
    if settings == OnvifImagingSettings::default() {
        return Err(bad("no imaging settings given"));
    }
    let device_url =
        onvif::device_url(&cam).ok_or_else(|| bad("camera has no ONVIF host configured"))?;
    let ctx = resolve_imaging(&app.http_no_redirect, &cam, &device_url)
        .await
        .map_err(onvif_error)?;
    send_onvif_soap(
        &app.http_no_redirect,
        &ctx.imaging_url,
        onvif::creds(&cam),
        &set_imaging_xml(&ctx.source_token, &settings),
    )
    .await
    .map_err(onvif_error)?;
    let conn = app.db.lock().unwrap();
    log_op(&conn, &user.username, "onvif_imaging_update", Some(&id));
    Ok(Json(settings))
}

// ---- active deterrence ----

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct DeterrenceReq {
    siren: Option<bool>,
    spotlight: Option<bool>,
    status_led: Option<bool>,
    /// Seconds until siren and spotlight switch off; 0 = no limit.
    duration_s: Option<u64>,
}

fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn merge_deterrence(
    prev: &DeterrenceState,
    req: &DeterrenceReq,
    now: DateTime<Utc>,
) -> DeterrenceState {
    let siren = req.siren.unwrap_or(prev.siren);
    let spotlight = req.spotlight.unwrap_or(prev.spotlight);
    let updated_at = rfc3339(now);
    let until_at = match req.duration_s {
        _ if !siren && !spotlight => None,
        Some(0) => None,
        Some(s) => Some(rfc3339(now + chrono::Duration::seconds(s as i64))),
        // Keep a running timer so an unrelated change cannot leave the siren on.
        None => prev.until_at.clone().filter(|u| *u > updated_at),
    };
    DeterrenceState {
        siren,
        spotlight,
        status_led: req.status_led.unwrap_or(prev.status_led),
        updated_at,
        until_at,
    }
}

fn deterrence_lock(camera_id: &str) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: std::sync::OnceLock<
        std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    > = std::sync::OnceLock::new();
    let map = LOCKS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    map.lock()
        .unwrap()
        .entry(camera_id.to_string())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

/// Deliver a change to the device, then persist it. Serialized per camera so
/// concurrent commands and shutdown timers cannot send conflicting states.
async fn commit_deterrence(
    app: &AppState,
    camera_id: &str,
    req: &DeterrenceReq,
    actor: &str,
) -> R<DeterrenceState> {
    let lock = deterrence_lock(camera_id);
    let _guard = lock.lock().await;
    let (url, next) = {
        let conn = app.db.lock().unwrap();
        (
            hardware_config_for(&conn, camera_id).deterrence_webhook_url,
            merge_deterrence(&deterrence_for(&conn, camera_id)?, req, Utc::now()),
        )
    };
    if !url.is_empty() {
        let parsed =
            reqwest::Url::parse(&url).map_err(|_| bad("invalid deterrence webhook URL"))?;
        if crate::api::is_blocked_metadata_url(&parsed) {
            return Err(bad("deterrence webhook URL targets a blocked address"));
        }
        let body = json!({
            "source": "rcam-deterrence",
            "camera_id": camera_id,
            "siren": next.siren,
            "spotlight": next.spotlight,
            "status_led": next.status_led,
            "duration_s": req.duration_s,
            "until_at": next.until_at,
            "timestamp": next.updated_at,
        });
        if let Err(e) = notify::send_webhook(&app.http_no_redirect, &url, &body).await {
            let conn = app.db.lock().unwrap();
            log_op(&conn, actor, "deterrence_failed", Some(camera_id));
            return Err(webhook_error(e));
        }
    }
    let conn = app.db.lock().unwrap();
    let mut map: HashMap<String, DeterrenceState> = db::get_json_setting(&conn, DETERRENCE_KEY)?;
    let prev = map.get(camera_id).cloned().unwrap_or_default();
    let state = merge_deterrence(&prev, req, Utc::now());
    map.insert(camera_id.to_string(), state.clone());
    db::set_json_setting(&conn, DETERRENCE_KEY, &map)?;
    let detail = format!(
        "siren={} spotlight={} status_led={}",
        state.siren, state.spotlight, state.status_led
    );
    db::insert_event(&conn, camera_id, "deterrence", Some(&detail))?;
    log_op(
        &conn,
        actor,
        "deterrence",
        Some(&format!("{camera_id}: {detail}")),
    );
    Ok(state)
}

fn spawn_deterrence_timer(app: Arc<AppState>, camera_id: String, until: String, wait: Duration) {
    tokio::spawn(async move {
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
        let off = DeterrenceReq {
            siren: Some(false),
            spotlight: Some(false),
            ..Default::default()
        };
        for _ in 0..3 {
            let current = {
                let conn = app.db.lock().unwrap();
                deterrence_for(&conn, &camera_id).unwrap_or_default()
            };
            // A newer request replaced this timer.
            if current.until_at.as_deref() != Some(until.as_str()) {
                return;
            }
            if commit_deterrence(&app, &camera_id, &off, "system")
                .await
                .is_ok()
            {
                return;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        tracing::error!(camera = %camera_id, "deterrence could not be switched off");
    });
}

/// Reconcile persisted timed deterrence shutdowns after a restart.
pub fn spawn_worker(app: Arc<AppState>) {
    let entries: Vec<(String, DeterrenceState)> = {
        let conn = app.db.lock().unwrap();
        db::get_json_setting::<HashMap<String, DeterrenceState>>(&conn, DETERRENCE_KEY)
            .unwrap_or_default()
            .into_iter()
            .collect()
    };
    let now = Utc::now();
    for (camera_id, state) in entries {
        if !state.siren && !state.spotlight {
            continue;
        }
        let Some(until_s) = state.until_at else {
            continue;
        };
        let Ok(until_dt) = DateTime::parse_from_rfc3339(&until_s) else {
            continue;
        };
        let rem = until_dt.with_timezone(&Utc) - now;
        let wait = if rem.num_milliseconds() <= 0 {
            Duration::ZERO
        } else {
            Duration::from_millis(rem.num_milliseconds() as u64)
        };
        spawn_deterrence_timer(app.clone(), camera_id, until_s, wait);
    }
}

/// Commit a change and switch siren and spotlight off when its duration ends.
async fn apply_deterrence(
    app: Arc<AppState>,
    camera_id: &str,
    req: DeterrenceReq,
    actor: &str,
) -> R<DeterrenceState> {
    let state = commit_deterrence(&app, camera_id, &req, actor).await?;
    if let Some(secs) = req.duration_s
        && let Some(until) = state.until_at.clone()
    {
        spawn_deterrence_timer(app, camera_id.to_string(), until, Duration::from_secs(secs));
    }
    Ok(state)
}

/// Switch on `siren` or `spotlight` from an action rule (`duration_s` 0 = no limit).
pub async fn trigger_deterrence_action(
    app: Arc<AppState>,
    camera_id: &str,
    action: &str,
    duration_s: u64,
) -> anyhow::Result<()> {
    if duration_s > MAX_DETERRENCE_SECS {
        bail!("deterrence duration must be 0..={MAX_DETERRENCE_SECS} seconds");
    }
    let mut req = DeterrenceReq {
        duration_s: Some(duration_s),
        ..Default::default()
    };
    match action {
        "siren" => req.siren = Some(true),
        "spotlight" => req.spotlight = Some(true),
        _ => bail!("unknown deterrence action: {action}"),
    }
    let exists = {
        let conn = app.db.lock().unwrap();
        db::get_camera(&conn, camera_id)?.is_some()
    };
    if !exists {
        bail!("camera not found");
    }
    apply_deterrence(app, camera_id, req, "system")
        .await
        .map_err(|e| anyhow!("deterrence action failed: {e:?}"))?;
    Ok(())
}

async fn get_deterrence(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
) -> R<Json<DeterrenceState>> {
    let conn = app.db.lock().unwrap();
    require_camera_priv(&conn, &user, &id, PRIV_LIVE)?;
    Ok(Json(deterrence_for(&conn, &id)?))
}

async fn post_deterrence(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(req): Json<DeterrenceReq>,
) -> R<Json<DeterrenceState>> {
    {
        let conn = app.db.lock().unwrap();
        require_full_control(&conn, &user, &id)?;
    }
    if req.duration_s.is_some_and(|d| d > MAX_DETERRENCE_SECS) {
        return Err(bad("duration_s must be 0..=600"));
    }
    if req.siren.is_none() && req.spotlight.is_none() && req.status_led.is_none() {
        return Err(bad("set at least one of siren, spotlight or status_led"));
    }
    Ok(Json(apply_deterrence(app, &id, req, &user.username).await?))
}

// ---- doorbell ----

#[derive(Debug, Deserialize)]
struct DoorbellReq {
    action: String,
    #[serde(default)]
    message: Option<String>,
}

async fn post_doorbell(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(req): Json<DoorbellReq>,
) -> R<Json<serde_json::Value>> {
    validate_doorbell_action(&req.action, req.message.as_deref()).map_err(bad)?;
    let url = {
        let conn = app.db.lock().unwrap();
        if matches!(req.action.as_str(), "ring" | "chime") {
            require_camera_priv(&conn, &user, &id, PRIV_LIVE)?;
        } else {
            require_full_control(&conn, &user, &id)?;
        }
        log_op(
            &conn,
            &user.username,
            "doorbell_action",
            Some(&format!("{id}: {}", req.action)),
        );
        hardware_config_for(&conn, &id).doorbell_webhook_url
    };
    // Trigger automation + notification worker (also persists the event).
    if req.action == "ring" {
        app.automation.send(crate::automation::Trigger::Event {
            camera_id: id.clone(),
            kind: "doorbell_ring".into(),
            detail: req.message.clone().unwrap_or_default(),
            meta: None,
        });
    }
    if !url.is_empty() {
        let parsed = reqwest::Url::parse(&url).map_err(|_| bad("invalid doorbell webhook URL"))?;
        if crate::api::is_blocked_metadata_url(&parsed) {
            return Err(bad("doorbell webhook URL targets a blocked address"));
        }
        let body = json!({
            "source": "rcam-doorbell",
            "camera_id": id,
            "action": req.action,
            "message": req.message,
            "timestamp": db::now(),
        });
        notify::send_webhook(&app.http_no_redirect, &url, &body)
            .await
            .map_err(webhook_error)?;
    }
    Ok(Json(
        json!({ "action": req.action, "delivered": !url.is_empty() }),
    ))
}

// ---- talkback ----

async fn post_talkback(
    State(app): State<Arc<AppState>>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    headers: HeaderMap,
    audio: Bytes,
) -> R<StatusCode> {
    let url = {
        let conn = app.db.lock().unwrap();
        require_camera_priv(&conn, &user, &id, PRIV_LIVE)?;
        hardware_config_for(&conn, &id).talkback_webhook_url
    };
    if audio.is_empty() || audio.len() > MAX_TALKBACK_BYTES {
        return Err(bad("audio body must be 1..=2097152 bytes"));
    }
    if url.is_empty() {
        return Err(bad("no talkback endpoint configured for this camera"));
    }
    let parsed = reqwest::Url::parse(&url).map_err(|_| bad("invalid talkback webhook URL"))?;
    if crate::api::is_blocked_metadata_url(&parsed) {
        return Err(bad("talkback webhook URL targets a blocked address"));
    }
    let raw_ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .unwrap_or_else(|| "application/octet-stream".into());
    let content_type = if raw_ct.starts_with("audio/") || raw_ct == "application/octet-stream" {
        raw_ct
    } else {
        return Err(bad(
            "talkback Content-Type must be audio/* or application/octet-stream",
        ));
    };
    let size = audio.len();
    app.http_no_redirect
        .post(&url)
        .header("Content-Type", content_type)
        .body(audio)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(webhook_error)?;
    let conn = app.db.lock().unwrap();
    log_op(
        &conn,
        &user.username,
        "talkback_tx",
        Some(&format!("{id}: {size} bytes")),
    );
    Ok(StatusCode::NO_CONTENT)
}

// ---- router ----

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/cameras/{id}/hardware-config",
            get(get_hardware_config).put(put_hardware_config),
        )
        .route(
            "/api/cameras/{id}/onvif/imaging",
            get(get_imaging).put(put_imaging),
        )
        .route(
            "/api/cameras/{id}/deterrence",
            get(get_deterrence).post(post_deterrence),
        )
        .route("/api/cameras/{id}/doorbell", post(post_doorbell))
        .route(
            "/api/cameras/{id}/talkback",
            post(post_talkback).layer(DefaultBodyLimit::max(MAX_TALKBACK_BYTES)),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_filters() {
        assert_eq!(rotation_vf(0), None);
        assert_eq!(rotation_vf(90), Some("transpose=1"));
        assert_eq!(rotation_vf(180), Some("transpose=2,transpose=2"));
        assert_eq!(rotation_vf(270), Some("transpose=2"));
        assert_eq!(rotation_vf(45), None);
    }

    #[test]
    fn hardware_config_validation() {
        let ok = CameraHardwareConfig {
            rotation_deg: 270,
            lens_role: "telephoto".into(),
            whep_url: "https://media.local/cam/whep".into(),
            ..Default::default()
        };
        assert!(validate_hardware_config(&CameraHardwareConfig::default()).is_ok());
        assert!(validate_hardware_config(&ok).is_ok());
        assert!(
            validate_hardware_config(&CameraHardwareConfig {
                rotation_deg: 45,
                ..ok.clone()
            })
            .is_err()
        );
        assert!(
            validate_hardware_config(&CameraHardwareConfig {
                lens_role: "macro".into(),
                ..ok.clone()
            })
            .is_err()
        );
        for url in [
            "ftp://x/y".to_string(),
            format!("http://{}", "a".repeat(500)),
        ] {
            let mut bad_urls = vec![ok.clone(); 4];
            bad_urls[0].deterrence_webhook_url = url.clone();
            bad_urls[1].doorbell_webhook_url = url.clone();
            bad_urls[2].talkback_webhook_url = url.clone();
            bad_urls[3].whep_url = url;
            for c in &bad_urls {
                assert!(validate_hardware_config(c).is_err());
            }
        }
    }

    #[test]
    fn hardware_config_storage_defaults() {
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        assert_eq!(
            hardware_config_for(&conn, "c1"),
            CameraHardwareConfig::default()
        );
        db::set_setting(&conn, HARDWARE_KEY, r#"{"c1":{"rotation_deg":90}}"#).unwrap();
        let cfg = hardware_config_for(&conn, "c1");
        assert_eq!(cfg.rotation_deg, 90);
        assert!(cfg.whep_url.is_empty());
        assert_eq!(hardware_config_for(&conn, "c2").rotation_deg, 0);
    }

    #[test]
    fn doorbell_validation() {
        for a in ["ring", "chime", "lcd", "unlock"] {
            assert!(validate_doorbell_action(a, None).is_ok());
        }
        assert!(validate_doorbell_action("explode", None).is_err());
        assert!(validate_doorbell_action("lcd", Some(&"ü".repeat(120))).is_ok());
        assert!(validate_doorbell_action("lcd", Some(&"x".repeat(121))).is_err());
    }

    #[test]
    fn imaging_validation() {
        let check = |s: OnvifImagingSettings| validate_imaging_settings(&s);
        assert!(check(OnvifImagingSettings::default()).is_ok());
        for v in [0.0, 100.0] {
            assert!(
                check(OnvifImagingSettings {
                    brightness: Some(v),
                    ..Default::default()
                })
                .is_ok()
            );
        }
        for v in [-0.1, 100.1, f64::NAN] {
            assert!(
                check(OnvifImagingSettings {
                    sharpness: Some(v),
                    ..Default::default()
                })
                .is_err()
            );
        }
        assert!(
            check(OnvifImagingSettings {
                ir_cut_filter: Some("auto".into()),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            check(OnvifImagingSettings {
                exposure_mode: Some("ON".into()),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            check(OnvifImagingSettings {
                wdr_mode: Some("AUTO".into()),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn imaging_xml_roundtrip() {
        let s = OnvifImagingSettings {
            brightness: Some(55.5),
            contrast: Some(40.0),
            saturation: Some(60.0),
            sharpness: Some(10.0),
            ir_cut_filter: Some("AUTO".into()),
            exposure_mode: Some("MANUAL".into()),
            wdr_mode: Some("ON".into()),
        };
        let xml = set_imaging_xml("src<1>", &s);
        assert!(xml.contains("<timg:VideoSourceToken>src&lt;1&gt;</timg:VideoSourceToken>"));
        assert_eq!(parse_imaging_settings(&xml), s);
        let order: Vec<usize> = [
            "<tt:Brightness>",
            "<tt:ColorSaturation>",
            "<tt:Contrast>",
            "<tt:Exposure>",
            "<tt:IrCutFilter>",
            "<tt:Sharpness>",
            "<tt:WideDynamicRange>",
        ]
        .iter()
        .map(|t| xml.find(t).unwrap())
        .collect();
        assert!(order.is_sorted());

        let partial = OnvifImagingSettings {
            contrast: Some(1.0),
            ..Default::default()
        };
        let xml = set_imaging_xml("v", &partial);
        assert!(!xml.contains("Brightness") && !xml.contains("Exposure"));
        assert_eq!(parse_imaging_settings(&xml), partial);
        assert!(get_imaging_xml("a&b").contains(">a&amp;b<"));
    }

    #[test]
    fn imaging_modes_come_from_their_own_element() {
        let s = parse_imaging_settings(
            "<timg:ImagingSettings><tt:BacklightCompensation><tt:Mode>ON</tt:Mode></tt:BacklightCompensation><tt:Exposure><tt:Mode>AUTO</tt:Mode></tt:Exposure><tt:WideDynamicRange><tt:Mode>OFF</tt:Mode></tt:WideDynamicRange><tt:WhiteBalance><tt:Mode>MANUAL</tt:Mode></tt:WhiteBalance></timg:ImagingSettings>",
        );
        assert_eq!(s.exposure_mode.as_deref(), Some("AUTO"));
        assert_eq!(s.wdr_mode.as_deref(), Some("OFF"));
        assert_eq!(s.brightness, None);
    }

    #[test]
    fn video_encoder_summary() {
        assert!(get_video_encoders_xml().contains("GetVideoEncoderConfigurations"));
        let xml = r#"<trt:GetVideoEncoderConfigurationsResponse><trt:Configurations token="e1"><tt:Encoding>H264</tt:Encoding><tt:Resolution><tt:Width>1920</tt:Width><tt:Height>1080</tt:Height></tt:Resolution><tt:RateControl><tt:FrameRateLimit>25</tt:FrameRateLimit><tt:BitrateLimit>4096</tt:BitrateLimit></tt:RateControl><tt:MPEG4><tt:GovLength>10</tt:GovLength></tt:MPEG4><tt:H264><tt:GovLength>50</tt:GovLength></tt:H264></trt:Configurations><trt:Configurations token="e2"><tt:Encoding>JPEG</tt:Encoding><tt:Resolution><tt:Width>640</tt:Width><tt:Height>360</tt:Height></tt:Resolution></trt:Configurations></trt:GetVideoEncoderConfigurationsResponse>"#;
        let v = parse_video_encoder_summary(xml);
        assert_eq!(
            v,
            vec![
                json!({"encoding": "H264", "width": 1920, "height": 1080, "fps_limit": 25.0, "bitrate_limit": 4096, "gov_length": 50}),
                json!({"encoding": "JPEG", "width": 640, "height": 360, "fps_limit": null, "bitrate_limit": null, "gov_length": null}),
            ]
        );
        assert!(parse_video_encoder_summary("<x/>").is_empty());
    }

    #[test]
    fn deterrence_merge_and_timer() {
        let t0 = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let on = merge_deterrence(
            &DeterrenceState::default(),
            &DeterrenceReq {
                siren: Some(true),
                duration_s: Some(30),
                ..Default::default()
            },
            t0,
        );
        let until = rfc3339(t0 + chrono::Duration::seconds(30));
        assert!(on.siren && !on.spotlight);
        assert_eq!(on.until_at.as_deref(), Some(until.as_str()));

        // An unrelated change keeps the running timer.
        let led = DeterrenceReq {
            status_led: Some(true),
            ..Default::default()
        };
        let kept = merge_deterrence(&on, &led, t0 + chrono::Duration::seconds(5));
        assert!(kept.siren && kept.status_led);
        assert_eq!(kept.until_at, on.until_at);

        let off = merge_deterrence(
            &kept,
            &DeterrenceReq {
                siren: Some(false),
                duration_s: Some(30),
                ..Default::default()
            },
            t0,
        );
        assert!(!off.siren && off.status_led);
        assert_eq!(off.until_at, None);
    }

    #[tokio::test]
    async fn soap_auth_and_faults() {
        let app = Router::new()
            .route("/ok", post(|body: String| async move { body }))
            .route(
                "/fault",
                post(|| async {
                    "<s:Fault><s:Reason><s:Text>Not authorized</s:Text></s:Reason></s:Fault>"
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = reqwest::Client::new();
        let url = format!("http://{addr}/ok");
        let echoed = send_onvif_soap(&client, &url, Some(("admin", "s3cret")), "<x/>")
            .await
            .unwrap();
        assert!(echoed.contains("PasswordDigest") && echoed.contains("<s:Body><x/></s:Body>"));
        assert!(!echoed.contains("s3cret"));
        let anon = send_onvif_soap(&client, &url, None, "<x/>").await.unwrap();
        assert!(!anon.contains("UsernameToken"));
        let err = send_onvif_soap(&client, &format!("http://{addr}/fault"), None, "<x/>")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Not authorized"));
    }
}
