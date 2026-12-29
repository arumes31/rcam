use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use base64::Engine;
use sha1::{Digest, Sha1};

use crate::api::AppState;
use crate::automation::Trigger;
use crate::db;

// ---- tiny XML helpers (namespace-prefix agnostic) ----

fn local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn opening_tags<'a>(xml: &'a str, local: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find('<') {
        let after = &rest[i + 1..];
        if after.starts_with('/') || after.starts_with('!') || after.starts_with('?') {
            rest = after;
            continue;
        }
        let Some(end) = after.find('>') else { break };
        let tag = &after[..end];
        let name = tag
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        if local_name(name) == local {
            out.push(tag);
        }
        rest = &after[end + 1..];
    }
    out
}

fn attr_value(tag: &str, attr: &str) -> Option<String> {
    for quote in ['"', '\''] {
        let pat = format!("{attr}={quote}");
        if let Some(i) = tag.find(&pat) {
            let rest = &tag[i + pat.len()..];
            if let Some(e) = rest.find(quote) {
                return Some(rest[..e].to_string());
            }
        }
    }
    None
}

/// Text content of every element whose local name is `local`.
pub fn tag_texts(xml: &str, local: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find('<') {
        let after = &rest[i + 1..];
        if after.starts_with('/') || after.starts_with('!') || after.starts_with('?') {
            rest = after;
            continue;
        }
        let Some(end) = after.find('>') else { break };
        let tag = &after[..end];
        let self_closing = tag.trim_end().ends_with('/');
        let name = tag
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        if local_name(name) == local && !self_closing {
            let body = &after[end + 1..];
            let text = match body.find('<') {
                Some(e) => &body[..e],
                None => body,
            };
            out.push(unescape(text.trim()));
        }
        rest = &after[end + 1..];
    }
    out
}

/// Attribute values for every element whose local name is `local`.
pub fn tag_attr_values(xml: &str, local: &str, attr: &str) -> Vec<String> {
    opening_tags(xml, local)
        .into_iter()
        .filter_map(|t| attr_value(t, attr).map(|v| unescape(&v)))
        .collect()
}

fn find_closing(body: &str, local: &str) -> Option<usize> {
    let mut rest = body;
    let mut offset = 0;
    while let Some(i) = rest.find("</") {
        let after = &rest[i + 2..];
        let Some(end) = after.find('>') else { break };
        let name = after[..end].trim();
        if local_name(name) == local {
            return Some(offset + i);
        }
        offset += i + 2;
        rest = after;
    }
    None
}

fn tag_blocks<'a>(xml: &'a str, local: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find('<') {
        let after = &rest[i + 1..];
        if after.starts_with('/') || after.starts_with('!') || after.starts_with('?') {
            rest = after;
            continue;
        }
        let Some(end) = after.find('>') else { break };
        let tag = &after[..end];
        let self_closing = tag.trim_end().ends_with('/');
        let name = tag
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        if local_name(name) == local && !self_closing {
            let body = &after[end + 1..];
            if let Some(close_rel) = find_closing(body, local) {
                out.push(&body[..close_rel]);
                rest = &body[close_rel..];
                continue;
            }
        }
        rest = &after[end + 1..];
    }
    out
}

// ---- WS-Discovery ----

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DiscoveredDevice {
    pub address: String,
    pub xaddr: String,
    pub ip: String,
}

fn url_host(url: &str) -> Option<String> {
    let rest = url.split("://").nth(1)?;
    let hostport = rest.split('/').next().unwrap_or(rest);
    let host = if hostport.starts_with('[') {
        hostport.split(']').next().map(|h| format!("{h}]"))?
    } else {
        hostport
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(hostport)
            .to_string()
    };
    (!host.is_empty()).then_some(host)
}

/// Parse a WS-Discovery ProbeMatch SOAP message.
pub fn parse_probe_match(xml: &str, fallback_ip: &str) -> Option<DiscoveredDevice> {
    let addrs = tag_texts(xml, "XAddrs")
        .into_iter()
        .next()
        .unwrap_or_default();
    let xaddr = addrs
        .split_whitespace()
        .find(|a| a.starts_with("http://") || a.starts_with("https://"))?
        .to_string();
    let ip = url_host(&xaddr).unwrap_or_else(|| fallback_ip.to_string());
    Some(DiscoveredDevice {
        address: xaddr.clone(),
        xaddr,
        ip,
    })
}

pub const ONVIF_DISCOVERY_PROBE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
<e:Header><w:MessageID>uuid:rcam-discovery</w:MessageID><w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To><w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>
<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>"#;

async fn ws_discover(timeout: Duration) -> Vec<DiscoveredDevice> {
    let mut out = Vec::new();
    let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else {
        return out;
    };
    let _ = sock.set_broadcast(true);
    let _ = sock
        .send_to(ONVIF_DISCOVERY_PROBE.as_bytes(), "239.255.255.250:3702")
        .await;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = vec![0u8; 16 * 1024];
    while let Ok(Ok((n, from))) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await
    {
        let text = String::from_utf8_lossy(&buf[..n]);
        if let Some(dev) = parse_probe_match(&text, &from.ip().to_string())
            && !out.iter().any(|d: &DiscoveredDevice| d.xaddr == dev.xaddr)
        {
            out.push(dev);
        }
    }
    out
}

pub async fn discover(timeout_ms: u64) -> Vec<DiscoveredDevice> {
    ws_discover(Duration::from_millis(timeout_ms.clamp(200, 5000))).await
}

// ---- SOAP client ----

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn soap_envelope(_action: &str, body: &str, auth: Option<(&str, &str)>) -> String {
    let header = if let Some((u, p)) = auth
        && !u.is_empty()
    {
        let nonce = uuid::Uuid::new_v4().simple().to_string()[..16].to_string();
        let created = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let mut h = Sha1::new();
        h.update(nonce.as_bytes());
        h.update(created.as_bytes());
        h.update(p.as_bytes());
        let digest = base64::engine::general_purpose::STANDARD.encode(h.finalize());
        let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(nonce.as_bytes());
        format!(
            "<s:Header><wsse:Security xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\" xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\"><wsse:UsernameToken><wsse:Username>{}</wsse:Username><wsse:Password Type=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest\">{digest}</wsse:Password><wsse:Nonce EncodingType=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary\">{nonce_b64}</wsse:Nonce><wsu:Created>{created}</wsu:Created></wsse:UsernameToken></wsse:Security></s:Header>",
            xml_escape(u)
        )
    } else {
        String::new()
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\" xmlns:trt=\"http://www.onvif.org/ver10/media/wsdl\" xmlns:tptz=\"http://www.onvif.org/ver20/ptz/wsdl\" xmlns:tev=\"http://www.onvif.org/ver10/events/wsdl\" xmlns:tt=\"http://www.onvif.org/ver10/schema\" xmlns:wsnt=\"http://docs.oasis-open.org/wsn/b-2\">{header}<s:Body>{body}</s:Body></s:Envelope>"
    )
}

async fn soap_call(
    client: &reqwest::Client,
    url: &str,
    action: &str,
    body: &str,
    creds: Option<(&str, &str)>,
) -> Result<String> {
    let env = soap_envelope(action, body, creds);
    let res = client
        .post(url)
        .header(
            "Content-Type",
            format!("application/soap+xml; charset=utf-8; action=\"{action}\""),
        )
        .body(env)
        .send()
        .await
        .map_err(|e| anyhow!("ONVIF request failed: {e}"))?;
    let status = res.status();
    let text = res.text().await.unwrap_or_default();
    if !status.is_success() {
        let snippet: String = text.chars().take(200).collect();
        bail!("ONVIF {action} returned HTTP {status}: {snippet}");
    }
    Ok(text)
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct DeviceInfo {
    pub manufacturer: String,
    pub model: String,
    pub firmware: String,
    pub serial: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OnvifProfile {
    pub token: String,
    pub name: String,
    pub encoding: String,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub fps: Option<f64>,
}

pub async fn get_device_info(
    client: &reqwest::Client,
    device_url: &str,
    creds: Option<(&str, &str)>,
) -> Result<DeviceInfo> {
    let xml = soap_call(
        client,
        device_url,
        "http://www.onvif.org/ver10/device/wsdl/GetDeviceInformation",
        "<tds:GetDeviceInformation/>",
        creds,
    )
    .await?;
    Ok(parse_device_info(&xml))
}

pub fn parse_device_info(xml: &str) -> DeviceInfo {
    let first = |tag: &str| tag_texts(xml, tag).into_iter().next().unwrap_or_default();
    DeviceInfo {
        manufacturer: first("Manufacturer"),
        model: first("Model"),
        firmware: first("FirmwareVersion"),
        serial: first("SerialNumber"),
    }
}

pub async fn get_capabilities(
    client: &reqwest::Client,
    device_url: &str,
    creds: Option<(&str, &str)>,
) -> Result<HashMap<String, String>> {
    let xml = soap_call(
        client,
        device_url,
        "http://www.onvif.org/ver10/device/wsdl/GetCapabilities",
        "<tds:GetCapabilities><tds:Category>All</tds:Category></tds:GetCapabilities>",
        creds,
    )
    .await?;
    Ok(parse_capabilities(&xml))
}

pub fn parse_capabilities(xml: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (tag, key) in [
        ("Media", "media"),
        ("PTZ", "ptz"),
        ("Events", "events"),
        ("Analytics", "analytics"),
        ("Device", "device"),
    ] {
        if let Some(block) = tag_blocks(xml, tag).into_iter().next()
            && let Some(url) = tag_texts(block, "XAddr").into_iter().next()
        {
            out.insert(key.to_string(), url);
        }
    }
    out
}

pub async fn get_profiles(
    client: &reqwest::Client,
    media_url: &str,
    creds: Option<(&str, &str)>,
) -> Result<Vec<OnvifProfile>> {
    let xml = soap_call(
        client,
        media_url,
        "http://www.onvif.org/ver10/media/wsdl/GetProfiles",
        "<trt:GetProfiles/>",
        creds,
    )
    .await?;
    Ok(parse_profiles(&xml))
}

pub fn parse_profiles(xml: &str) -> Vec<OnvifProfile> {
    let mut out = Vec::new();
    let tokens = tag_attr_values(xml, "Profiles", "token");
    let blocks = tag_blocks(xml, "Profiles");
    let texts = tag_texts(xml, "Name");
    for (i, block) in blocks.iter().enumerate() {
        let token = tokens.get(i).cloned().unwrap_or_default();
        let name = tag_texts(block, "Name")
            .into_iter()
            .next()
            .or_else(|| texts.get(i).cloned())
            .unwrap_or_default();
        let encoding = tag_texts(block, "Encoding")
            .into_iter()
            .next()
            .unwrap_or_default();
        let width = tag_texts(block, "Width")
            .into_iter()
            .next()
            .and_then(|v| v.parse().ok());
        let height = tag_texts(block, "Height")
            .into_iter()
            .next()
            .and_then(|v| v.parse().ok());
        let fps = tag_texts(block, "FrameRateLimit")
            .into_iter()
            .next()
            .and_then(|v| v.parse().ok());
        if !token.is_empty() {
            out.push(OnvifProfile {
                token,
                name,
                encoding,
                width,
                height,
                fps,
            });
        }
    }
    out
}

pub async fn get_stream_uri(
    client: &reqwest::Client,
    media_url: &str,
    profile_token: &str,
    creds: Option<(&str, &str)>,
) -> Result<String> {
    let body = format!(
        "<trt:GetStreamUri><trt:StreamSetup><tt:Stream>RTP-Unicast</tt:Stream><tt:Transport><tt:Protocol>RTSP</tt:Protocol></tt:Transport></trt:StreamSetup><trt:ProfileToken>{}</trt:ProfileToken></trt:GetStreamUri>",
        xml_escape(profile_token)
    );
    let xml = soap_call(
        client,
        media_url,
        "http://www.onvif.org/ver10/media/wsdl/GetStreamUri",
        &body,
        creds,
    )
    .await?;
    tag_texts(&xml, "Uri")
        .into_iter()
        .find(|u| u.starts_with("rtsp"))
        .ok_or_else(|| anyhow!("ONVIF GetStreamUri returned no rtsp uri"))
}

/// Derive a service URL: capabilities first, then conventional path rewrite.
pub async fn service_url(
    client: &reqwest::Client,
    device_url: &str,
    creds: Option<(&str, &str)>,
    category: &str,
    fallback_suffix: &str,
) -> Result<String> {
    if let Ok(caps) = get_capabilities(client, device_url, creds).await
        && let Some(u) = caps.get(category)
    {
        return Ok(u.clone());
    }
    let base = device_url.trim_end_matches('/');
    if let Some(prefix) = base.strip_suffix("device_service") {
        return Ok(format!("{prefix}{fallback_suffix}"));
    }
    Ok(base.to_string())
}

// ---- camera helpers ----

pub fn device_url(cam: &db::Camera) -> Option<String> {
    let h = cam.onvif_host.as_deref()?.trim();
    if h.is_empty() {
        return None;
    }
    if h.starts_with("http://") || h.starts_with("https://") {
        return Some(h.to_string());
    }
    let port = cam.onvif_port.unwrap_or(80);
    Some(format!("http://{h}:{port}/onvif/device_service"))
}

pub fn creds(cam: &db::Camera) -> Option<(&str, &str)> {
    match (cam.onvif_username.as_deref(), cam.onvif_password.as_str()) {
        (Some(u), p) if !u.is_empty() => Some((u, p)),
        _ => None,
    }
}

pub async fn probe_camera(
    client: &reqwest::Client,
    device_url: &str,
    creds: Option<(&str, &str)>,
) -> Result<serde_json::Value> {
    let caps = get_capabilities(client, device_url, creds).await?;
    let info = get_device_info(client, device_url, creds)
        .await
        .unwrap_or_default();
    let media = caps
        .get("media")
        .cloned()
        .unwrap_or_else(|| device_url.to_string());
    let profiles = get_profiles(client, &media, creds)
        .await
        .unwrap_or_default();
    Ok(serde_json::json!({
        "device": info,
        "profiles": profiles,
        "capabilities": caps,
    }))
}

// ---- PTZ ----

#[derive(Debug, Clone, Copy, Default, serde::Serialize, serde::Deserialize)]
pub struct PtzVector {
    #[serde(default)]
    pub pan: f64,
    #[serde(default)]
    pub tilt: f64,
    #[serde(default)]
    pub zoom: f64,
}

fn clamp_ptz(v: PtzVector) -> PtzVector {
    PtzVector {
        pan: v.pan.clamp(-1.0, 1.0),
        tilt: v.tilt.clamp(-1.0, 1.0),
        zoom: v.zoom.clamp(-1.0, 1.0),
    }
}

pub fn ptz_move_xml(profile: &str, v: PtzVector) -> String {
    let v = clamp_ptz(v);
    format!(
        "<tptz:ContinuousMove><tptz:ProfileToken>{}</tptz:ProfileToken><tptz:Velocity><tt:PanTilt x=\"{:.3}\" y=\"{:.3}\"/><tt:Zoom x=\"{:.3}\"/></tptz:Velocity></tptz:ContinuousMove>",
        xml_escape(profile),
        v.pan,
        v.tilt,
        v.zoom
    )
}

pub async fn ptz_continuous(
    client: &reqwest::Client,
    ptz_url: &str,
    profile: &str,
    creds: Option<(&str, &str)>,
    v: PtzVector,
) -> Result<()> {
    let body = ptz_move_xml(profile, v);
    soap_call(
        client,
        ptz_url,
        "http://www.onvif.org/ver20/ptz/wsdl/ContinuousMove",
        &body,
        creds,
    )
    .await?;
    Ok(())
}

pub async fn ptz_stop(
    client: &reqwest::Client,
    ptz_url: &str,
    profile: &str,
    creds: Option<(&str, &str)>,
) -> Result<()> {
    let body = format!(
        "<tptz:Stop><tptz:ProfileToken>{}</tptz:ProfileToken><tptz:PanTilt>true</tptz:PanTilt><tptz:Zoom>true</tptz:Zoom></tptz:Stop>",
        xml_escape(profile)
    );
    soap_call(
        client,
        ptz_url,
        "http://www.onvif.org/ver20/ptz/wsdl/Stop",
        &body,
        creds,
    )
    .await?;
    Ok(())
}

pub fn ptz_absolute_xml(profile: &str, v: PtzVector) -> String {
    let v = clamp_ptz(v);
    format!(
        "<tptz:AbsoluteMove><tptz:ProfileToken>{}</tptz:ProfileToken><tptz:Position><tt:PanTilt x=\"{:.3}\" y=\"{:.3}\"/><tt:Zoom x=\"{:.3}\"/></tptz:Position></tptz:AbsoluteMove>",
        xml_escape(profile),
        v.pan,
        v.tilt,
        v.zoom
    )
}

pub async fn ptz_absolute(
    client: &reqwest::Client,
    ptz_url: &str,
    profile: &str,
    creds: Option<(&str, &str)>,
    v: PtzVector,
) -> Result<()> {
    let body = ptz_absolute_xml(profile, v);
    soap_call(
        client,
        ptz_url,
        "http://www.onvif.org/ver20/ptz/wsdl/AbsoluteMove",
        &body,
        creds,
    )
    .await?;
    Ok(())
}

pub async fn ptz_goto_preset(
    client: &reqwest::Client,
    ptz_url: &str,
    profile: &str,
    preset: &str,
    creds: Option<(&str, &str)>,
) -> Result<()> {
    let body = format!(
        "<tptz:GotoPreset><tptz:ProfileToken>{}</tptz:ProfileToken><tptz:PresetToken>{}</tptz:PresetToken></tptz:GotoPreset>",
        xml_escape(profile),
        xml_escape(preset)
    );
    soap_call(
        client,
        ptz_url,
        "http://www.onvif.org/ver20/ptz/wsdl/GotoPreset",
        &body,
        creds,
    )
    .await?;
    Ok(())
}

pub async fn ptz_set_preset(
    client: &reqwest::Client,
    ptz_url: &str,
    profile: &str,
    name: &str,
    preset: Option<&str>,
    creds: Option<(&str, &str)>,
) -> Result<String> {
    let token_xml = preset
        .filter(|t| !t.is_empty())
        .map(|t| format!("<tptz:PresetToken>{}</tptz:PresetToken>", xml_escape(t)))
        .unwrap_or_default();
    let body = format!(
        "<tptz:SetPreset><tptz:ProfileToken>{}</tptz:ProfileToken>{token_xml}<tptz:PresetName>{}</tptz:PresetName></tptz:SetPreset>",
        xml_escape(profile),
        xml_escape(name)
    );
    let xml = soap_call(
        client,
        ptz_url,
        "http://www.onvif.org/ver20/ptz/wsdl/SetPreset",
        &body,
        creds,
    )
    .await?;
    Ok(tag_texts(&xml, "PresetToken")
        .into_iter()
        .next()
        .unwrap_or_default())
}

pub async fn ptz_remove_preset(
    client: &reqwest::Client,
    ptz_url: &str,
    profile: &str,
    preset: &str,
    creds: Option<(&str, &str)>,
) -> Result<()> {
    let body = format!(
        "<tptz:RemovePreset><tptz:ProfileToken>{}</tptz:ProfileToken><tptz:PresetToken>{}</tptz:PresetToken></tptz:RemovePreset>",
        xml_escape(profile),
        xml_escape(preset)
    );
    soap_call(
        client,
        ptz_url,
        "http://www.onvif.org/ver20/ptz/wsdl/RemovePreset",
        &body,
        creds,
    )
    .await?;
    Ok(())
}

// ---- events ----

#[derive(Debug, Clone, serde::Serialize)]
pub struct OnvifNotification {
    pub topic: String,
    pub kind: Option<String>,
    pub data: HashMap<String, String>,
}

pub fn parse_notifications(xml: &str) -> Vec<OnvifNotification> {
    let mut out = Vec::new();
    for block in tag_blocks(xml, "NotificationMessage") {
        let topic = tag_texts(block, "Topic")
            .into_iter()
            .next()
            .unwrap_or_default();
        let names = tag_attr_values(block, "SimpleItem", "Name");
        let values = tag_attr_values(block, "SimpleItem", "Value");
        let mut data = HashMap::new();
        for (n, v) in names.into_iter().zip(values) {
            data.insert(n, v);
        }
        let kind = map_event_kind(&topic, &data);
        out.push(OnvifNotification { topic, kind, data });
    }
    out
}

/// Map an ONVIF topic + SimpleItem data to an rcam event kind.
pub fn map_event_kind(topic: &str, data: &HashMap<String, String>) -> Option<String> {
    let t = topic.to_ascii_lowercase();
    let val = |key: &str| {
        data.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.to_ascii_lowercase())
            .unwrap_or_default()
    };
    if val("IsMotion") == "false" || val("State") == "false" || val("Active") == "false" {
        return None;
    }
    let kind = if t.contains("tamper") || t.contains("scenecount") || t.contains("global") {
        "tamper"
    } else if t.contains("pir") {
        "pir"
    } else if t.contains("loiter") || t.contains("dwell") {
        "loitering"
    } else if t.contains("crowd") {
        "crowd"
    } else if t.contains("face") {
        "face"
    } else if t.contains("licenseplate") || t.contains("lpr") || t.contains("plate") {
        "plate"
    } else if t.contains("linedetector")
        || t.contains("fielddetector")
        || t.contains("intrusion")
        || t.contains("crossline")
    {
        "intrusion"
    } else if t.contains("vehicledetector") {
        "vehicle"
    } else if t.contains("human") || t.contains("persondetector") {
        "person"
    } else if t.contains("objectdetector") || t.contains("analytics") {
        "analytics"
    } else if t.contains("digitalinput") || t.contains("input") || t.contains("trigger") {
        "io_input"
    } else if t.contains("motion") || t.contains("cellmotion") {
        "motion"
    } else if t.contains("videoloss") || t.contains("connection") {
        "camera_lost"
    } else {
        return None;
    };
    Some(kind.to_string())
}

pub async fn create_pull_subscription(
    client: &reqwest::Client,
    events_url: &str,
    creds: Option<(&str, &str)>,
) -> Result<String> {
    let body = "<tev:CreatePullPointSubscription><tev:InitialTerminationTime>PT1M</tev:InitialTerminationTime></tev:CreatePullPointSubscription>";
    let xml = soap_call(
        client,
        events_url,
        "http://www.onvif.org/ver10/events/wsdl/EventPortType/CreatePullPointSubscriptionRequest",
        body,
        creds,
    )
    .await?;
    let addr = tag_blocks(&xml, "SubscriptionReference")
        .into_iter()
        .next()
        .and_then(|b| tag_texts(b, "Address").into_iter().next())
        .or_else(|| {
            tag_blocks(&xml, "SubscriptionReference")
                .first()
                .map(|_| String::new())
        });
    // Some devices include Address inside SubscriptionReference without namespace.
    tag_texts(&xml, "Address")
        .into_iter()
        .find(|a| a.starts_with("http"))
        .or(addr.filter(|a| a.starts_with("http")))
        .ok_or_else(|| anyhow!("ONVIF event subscription returned no Address"))
}

pub async fn pull_messages(
    client: &reqwest::Client,
    subscription_url: &str,
    creds: Option<(&str, &str)>,
) -> Result<Vec<OnvifNotification>> {
    let body = "<tev:PullMessages><tev:Timeout>PT1S</tev:Timeout><tev:MessageLimit>10</tev:MessageLimit></tev:PullMessages>";
    let xml = soap_call(
        client,
        subscription_url,
        "http://www.onvif.org/ver10/events/wsdl/PullPointSubscription/PullMessagesRequest",
        body,
        creds,
    )
    .await?;
    Ok(parse_notifications(&xml))
}

/// Supervisor: polls ONVIF event subscriptions for cameras with `onvif_events`.
pub fn spawn_worker(app: Arc<AppState>) {
    tokio::spawn(async move {
        let mut handles: HashMap<String, (String, tokio::task::JoinHandle<()>)> = HashMap::new();
        loop {
            let cameras = {
                let conn = app.db.lock().unwrap();
                db::list_cameras(&conn).unwrap_or_default()
            };
            let mut wanted = Vec::new();
            for cam in cameras.into_iter().filter(|c| c.onvif_events) {
                let Some(device_url) = device_url(&cam) else {
                    continue;
                };
                let key = format!(
                    "{}|{}|{:?}|{}",
                    cam.id, device_url, cam.onvif_username, cam.onvif_password
                );
                wanted.push(key.clone());
                if handles.contains_key(&cam.id) && handles[&cam.id].0 == key {
                    continue;
                }
                if let Some((_, old)) = handles.remove(&cam.id) {
                    old.abort();
                }
                let app2 = app.clone();
                let cam_id = cam.id.clone();
                let run_id = cam_id.clone();
                let handle = tokio::spawn(async move {
                    poll_camera_events(app2, run_id, device_url, cam).await;
                });
                handles.insert(cam_id, (key, handle));
            }
            handles.retain(|_, (key, h)| {
                let keep = wanted.contains(key);
                if !keep {
                    h.abort();
                }
                keep
            });
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
}

async fn poll_camera_events(
    app: Arc<AppState>,
    camera_id: String,
    device_url: String,
    cam: db::Camera,
) {
    let creds = creds(&cam);
    let events_url =
        match service_url(&app.http, &device_url, creds, "events", "events_service").await {
            Ok(u) => u,
            Err(e) => {
                tracing::debug!(camera = %camera_id, "ONVIF events service lookup failed: {e}");
                return;
            }
        };
    loop {
        let sub = match create_pull_subscription(&app.http, &events_url, creds).await {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!(camera = %camera_id, "ONVIF subscribe failed: {e}");
                tokio::time::sleep(Duration::from_secs(10)).await;
                continue;
            }
        };
        loop {
            match pull_messages(&app.http, &sub, creds).await {
                Ok(items) => {
                    for n in items {
                        let Some(kind) = n.kind else { continue };
                        if kind == "motion" {
                            app.automation.send(Trigger::Motion {
                                camera_id: camera_id.clone(),
                            });
                        } else {
                            app.automation.send(Trigger::CameraEvent {
                                camera_id: camera_id.clone(),
                                kind,
                            });
                        }
                    }
                }
                Err(e) => {
                    tracing::debug!(camera = %camera_id, "ONVIF pull failed: {e}");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_match_parsing() {
        let xml = r#"<s:Envelope xmlns:s="x" xmlns:a="y" xmlns:d="z"><s:Body><d:ProbeMatches><d:ProbeMatch><a:EndpointReference><a:Address>urn:uuid:1234</a:Address></a:EndpointReference><d:XAddrs>http://192.168.1.50/onvif/device_service http://[fe80::1]/onvif/device_service</d:XAddrs></d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>"#;
        let d = parse_probe_match(xml, "10.0.0.1").unwrap();
        assert_eq!(d.xaddr, "http://192.168.1.50/onvif/device_service");
        assert_eq!(d.ip, "192.168.1.50");
        assert!(parse_probe_match("<x>nope</x>", "1.2.3.4").is_none());
    }

    #[test]
    fn device_info_and_profiles_parsing() {
        let info = parse_device_info(
            "<tds:GetDeviceInformationResponse><tds:Manufacturer>Acme</tds:Manufacturer><tds:Model>CAM-1 &amp; Co</tds:Model><tds:FirmwareVersion>1.2</tds:FirmwareVersion><tds:SerialNumber>SN9</tds:SerialNumber></tds:GetDeviceInformationResponse>",
        );
        assert_eq!(info.manufacturer, "Acme");
        assert_eq!(info.model, "CAM-1 & Co");
        assert_eq!(info.firmware, "1.2");
        assert_eq!(info.serial, "SN9");

        let xml = r#"<trt:GetProfilesResponse><trt:Profiles token="prof_main" fixed="true"><tt:Name>MainStream</tt:Name><tt:VideoEncoderConfiguration><tt:Encoding>H264</tt:Encoding><tt:Resolution><tt:Width>1920</tt:Width><tt:Height>1080</tt:Height></tt:Resolution><tt:RateControl><tt:FrameRateLimit>25</tt:FrameRateLimit></tt:RateControl></tt:VideoEncoderConfiguration></trt:Profiles><trt:Profiles token="prof_sub"><tt:Name>SubStream</tt:Name><tt:VideoEncoderConfiguration><tt:Encoding>H264</tt:Encoding><tt:Resolution><tt:Width>640</tt:Width><tt:Height>360</tt:Height></tt:Resolution><tt:RateControl><tt:FrameRateLimit>15</tt:FrameRateLimit></tt:RateControl></tt:VideoEncoderConfiguration></trt:Profiles></trt:GetProfilesResponse>"#;
        let profiles = parse_profiles(xml);
        assert_eq!(profiles.len(), 2);
        assert_eq!(profiles[0].token, "prof_main");
        assert_eq!(profiles[0].name, "MainStream");
        assert_eq!(profiles[0].width, Some(1920));
        assert_eq!(profiles[0].fps, Some(25.0));
        assert_eq!(profiles[1].token, "prof_sub");
    }

    #[test]
    fn capabilities_and_events_parsing() {
        let caps = parse_capabilities(
            "<tds:Capabilities><tt:Media><tt:XAddr>http://cam/media</tt:XAddr></tt:Media><tt:PTZ><tt:XAddr>http://cam/ptz</tt:XAddr></tt:PTZ><tt:Events><tt:XAddr>http://cam/events</tt:XAddr></tt:Events></tds:Capabilities>",
        );
        assert_eq!(
            caps.get("media").map(String::as_str),
            Some("http://cam/media")
        );
        assert_eq!(caps.get("ptz").map(String::as_str), Some("http://cam/ptz"));
        assert_eq!(
            caps.get("events").map(String::as_str),
            Some("http://cam/events")
        );

        let xml = r#"<tev:PullMessagesResponse><wsnt:NotificationMessage><wsnt:Topic Dialect="x">tns1:RuleEngine/CellMotionDetector/Motion</wsnt:Topic><wsnt:Message><tt:Message><tt:Source><tt:SimpleItem Name="VideoSourceConfigurationToken" Value="v1"/></tt:Source><tt:Data><tt:SimpleItem Name="IsMotion" Value="true"/></tt:Data></tt:Message></wsnt:Message></wsnt:NotificationMessage><wsnt:NotificationMessage><wsnt:Topic>tns1:RuleEngine/TamperDetector/Tamper</wsnt:Topic><wsnt:Message><tt:Message><tt:Data><tt:SimpleItem Name="IsTamper" Value="true"/></tt:Data></tt:Message></wsnt:Message></wsnt:NotificationMessage><wsnt:NotificationMessage><wsnt:Topic>tns1:RuleEngine/CellMotionDetector/Motion</wsnt:Topic><wsnt:Message><tt:Message><tt:Data><tt:SimpleItem Name="IsMotion" Value="false"/></tt:Data></tt:Message></wsnt:Message></wsnt:NotificationMessage></wsnt:PullMessagesResponse>"#;
        let items = parse_notifications(xml);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].kind.as_deref(), Some("motion"));
        assert_eq!(items[1].kind.as_deref(), Some("tamper"));
        assert_eq!(items[2].kind, None);
        assert_eq!(
            map_event_kind("tns1:Device/Trigger/DigitalInput", &HashMap::new()).as_deref(),
            Some("io_input")
        );
        assert_eq!(
            map_event_kind("tns1:RuleEngine/LineDetector/Crossed", &HashMap::new()).as_deref(),
            Some("intrusion")
        );
        assert_eq!(
            map_event_kind("tns1:RuleEngine/PIR", &HashMap::new()).as_deref(),
            Some("pir")
        );
    }

    #[test]
    fn ptz_xml_is_well_formed_and_clamped() {
        let xml = ptz_move_xml(
            "prof<1>",
            PtzVector {
                pan: 5.0,
                tilt: -2.0,
                zoom: 0.5,
            },
        );
        assert!(xml.contains("prof&lt;1&gt;"));
        assert!(xml.contains("x=\"1.000\" y=\"-1.000\""));
        assert!(xml.contains("<tt:Zoom x=\"0.500\"/>"));
        assert!(
            ptz_absolute_xml(
                "p",
                PtzVector {
                    pan: 0.1,
                    tilt: 0.2,
                    zoom: 0.3
                }
            )
            .contains("AbsoluteMove")
        );
    }

    #[tokio::test]
    async fn soap_requests_against_mock_server() {
        use axum::{Router, routing::post};
        let app = Router::new().route(
            "/onvif/device_service",
            post(|body: String| async move {
                if body.contains("GetDeviceInformation") {
                    "<tds:GetDeviceInformationResponse><tds:Manufacturer>Mock</tds:Manufacturer><tds:Model>M1</tds:Model><tds:FirmwareVersion>9</tds:FirmwareVersion><tds:SerialNumber>S1</tds:SerialNumber></tds:GetDeviceInformationResponse>".to_string()
                } else if body.contains("CreatePullPointSubscription") {
                    "<tev:CreatePullPointSubscriptionResponse><wsnt:SubscriptionReference><wsa:Address>http://sub/1</wsa:Address></wsnt:SubscriptionReference></tev:CreatePullPointSubscriptionResponse>".to_string()
                } else {
                    "<tds:Capabilities><tt:PTZ><tt:XAddr>http://ptz</tt:XAddr></tt:PTZ></tds:Capabilities>".to_string()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = reqwest::Client::new();
        let url = format!("http://{addr}/onvif/device_service");
        let info = get_device_info(&client, &url, Some(("admin", "pw")))
            .await
            .unwrap();
        assert_eq!(info.manufacturer, "Mock");
        let caps = get_capabilities(&client, &url, None).await.unwrap();
        assert_eq!(caps.get("ptz").unwrap(), "http://ptz");
        let sub = create_pull_subscription(&client, &url, None).await.unwrap();
        assert_eq!(sub, "http://sub/1");
    }
}
