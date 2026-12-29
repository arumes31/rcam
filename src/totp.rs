//! RFC 6238 TOTP, recovery codes and signed media URLs.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use uuid::Uuid;

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const STEP_SECONDS: i64 = 30;

// ---- base32 ----

/// RFC 4648 Base32, uppercase, without padding.
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32_ALPHABET[((buf >> bits) & 31) as usize] as char);
        }
        buf &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(BASE32_ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Case-insensitive Base32 decode; ignores spaces, hyphens and trailing `=`.
pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let cleaned = strip_separators(input);
    let symbols = cleaned.trim_end_matches('=');
    // These lengths cannot result from encoding whole bytes.
    if matches!(symbols.len() % 8, 1 | 3 | 6) {
        return None;
    }
    let mut out = Vec::with_capacity(symbols.len() * 5 / 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in symbols.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        buf = (buf << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Uppercased input without spaces and hyphens.
fn strip_separators(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, ' ' | '-'))
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

// ---- TOTP ----

/// New 160-bit shared secret, Base32-encoded.
pub fn generate_secret() -> String {
    // A v4 UUID carries 122 random bits, so two are needed to cover 160.
    let digest = Sha256::new()
        .chain_update(Uuid::new_v4().as_bytes())
        .chain_update(Uuid::new_v4().as_bytes())
        .finalize();
    base32_encode(&digest[..20])
}

/// Six-digit code for the 30 s step containing `unix_secs`.
pub fn totp_at(secret_b32: &str, unix_secs: i64) -> Option<String> {
    let key = base32_decode(secret_b32)?;
    // An empty key would make every code publicly computable.
    if key.is_empty() {
        return None;
    }
    let counter = u64::try_from(unix_secs).ok()? / STEP_SECONDS as u64;
    let mut mac = Hmac::<Sha1>::new_from_slice(&key).ok()?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let value = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    Some(format!("{:06}", value % 1_000_000))
}

/// Accepts the current step and one step either side (clock drift), returning
/// the matched time-step counter so callers can reject replays.
pub fn verify_totp_step(secret_b32: &str, code: &str, unix_secs: i64) -> Option<i64> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut matched = None;
    for drift in [-STEP_SECONDS, 0, STEP_SECONDS] {
        let t = unix_secs.saturating_add(drift);
        if let Some(expected) = totp_at(secret_b32, t)
            && ct_eq(expected.as_bytes(), code.as_bytes())
        {
            matched = Some(t.div_euclid(STEP_SECONDS));
        }
    }
    matched
}

/// Accepts the current step and one step either side (clock drift).
///
/// Codes stay valid for the whole window: callers that need replay protection
/// should use [`verify_totp_step`] and persist the matched step.
#[cfg(test)]
pub fn verify_totp(secret_b32: &str, code: &str, unix_secs: i64) -> bool {
    verify_totp_step(secret_b32, code, unix_secs).is_some()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Provisioning URI for authenticator apps (usually shown as a QR code).
pub fn otpauth_uri(username: &str, secret_b32: &str, issuer: &str) -> String {
    let user = percent_encode(username);
    let issuer = percent_encode(issuer);
    format!(
        "otpauth://totp/{issuer}:{user}?secret={secret_b32}&issuer={issuer}&algorithm=SHA1&digits=6&period={STEP_SECONDS}"
    )
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

// ---- recovery codes ----

/// One-time codes formatted `XXXX-XXXX` (uppercase hex).
pub fn generate_recovery_codes(count: usize) -> Vec<String> {
    (0..count)
        .map(|_| {
            // The first 8 hex digits of a v4 UUID are all random.
            let hex = Uuid::new_v4().simple().to_string().to_uppercase();
            format!("{}-{}", &hex[..4], &hex[4..8])
        })
        .collect()
}

/// Returns whether `input` matched, plus the codes that remain valid.
pub fn verify_and_consume_recovery(codes: &[String], input: &str) -> (bool, Vec<String>) {
    let wanted = strip_separators(input);
    let mut remaining = codes.to_vec();
    if wanted.is_empty() {
        return (false, remaining);
    }
    let mut hit = None;
    for (i, code) in codes.iter().enumerate() {
        if ct_eq(strip_separators(code).as_bytes(), wanted.as_bytes()) {
            hit = Some(i);
        }
    }
    if let Some(i) = hit {
        remaining.remove(i);
    }
    (hit.is_some(), remaining)
}

// ---- signed media URLs ----

fn media_mac(secret: &str, rel_path: &str, exp_unix: i64) -> Hmac<Sha256> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(format!("{exp_unix}:{rel_path}").as_bytes());
    mac
}

/// Hex HMAC-SHA256 over `"{exp_unix}:{rel_path}"`.
pub fn sign_media_token(secret: &str, rel_path: &str, exp_unix: i64) -> String {
    hex::encode(
        media_mac(secret, rel_path, exp_unix)
            .finalize()
            .into_bytes(),
    )
}

/// `rel_path` must be the signed form: for URLs from [`media_url_for`] that is
/// the path without its leading `/`.
pub fn verify_media_token(
    secret: &str,
    rel_path: &str,
    exp_unix: i64,
    sig_hex: &str,
    now_unix: i64,
) -> bool {
    // An unset secret must fail closed, since anyone could sign with it.
    if secret.is_empty() || exp_unix < now_unix {
        return false;
    }
    let Ok(sig) = hex::decode(sig_hex) else {
        return false;
    };
    // verify_slice compares in constant time.
    media_mac(secret, rel_path, exp_unix)
        .verify_slice(&sig)
        .is_ok()
}

/// `/{rel_path}?exp={exp}&sig={sig}`, signed over the path without leading `/`.
/// `rel_path` must already be URL-safe.
pub fn media_url_for(secret: &str, rel_path: &str, now_unix: i64, ttl_secs: i64) -> String {
    let path = rel_path.trim_start_matches('/');
    let exp = now_unix.saturating_add(ttl_secs);
    let sig = sign_media_token(secret, path, exp);
    format!("/{path}?exp={exp}&sig={sig}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Base32 of the RFC 6238 SHA-1 test key `12345678901234567890`.
    const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn base32_rfc4648_vectors() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32_encode(plain.as_bytes()), encoded);
            assert_eq!(base32_decode(encoded).unwrap(), plain.as_bytes());
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(base32_decode(&base32_encode(&all)).unwrap(), all);
    }

    #[test]
    fn base32_decode_is_lenient_about_format_only() {
        assert_eq!(base32_decode("mzxw-6ytb oi======").unwrap(), b"foobar");
        for bad in ["MZXW1", "MZ=XQ", "M", "MZX", "MZXW6Y", "MZXWé"] {
            assert_eq!(base32_decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn totp_rfc6238_vectors() {
        assert_eq!(base32_encode(b"12345678901234567890"), RFC_SECRET);
        for (at, code) in [
            (59, "287082"),
            (1111111109, "081804"),
            (1111111111, "050471"),
            (1234567890, "005924"),
            (2000000000, "279037"),
            (20000000000, "353130"),
        ] {
            assert_eq!(totp_at(RFC_SECRET, at).as_deref(), Some(code));
        }
        assert_eq!(totp_at(RFC_SECRET, -1), None);
        assert_eq!(totp_at("", 59), None);
        assert_eq!(totp_at("not base32!", 59), None);
    }

    #[test]
    fn verify_totp_allows_one_step_of_drift() {
        let now = 1_234_567_890; // start of a step
        let code = totp_at(RFC_SECRET, now).unwrap();
        for drift in [-30, 0, 29, 30, 59] {
            assert!(verify_totp(RFC_SECRET, &code, now + drift), "{drift}");
        }
        for drift in [-31, 60, 90] {
            assert!(!verify_totp(RFC_SECRET, &code, now + drift), "{drift}");
        }
    }

    #[test]
    fn verify_totp_rejects_malformed_codes() {
        for bad in ["", "28708", "2870820", "28708a", " 287082", "２87082"] {
            assert!(!verify_totp(RFC_SECRET, bad, 59), "{bad}");
        }
        assert!(verify_totp(RFC_SECRET, "287082", 59));
        assert!(!verify_totp("", "287082", 59));
    }

    #[test]
    fn generated_secrets_are_160_bit_and_unique() {
        let (a, b) = (generate_secret(), generate_secret());
        assert_eq!(base32_decode(&a).unwrap().len(), 20);
        assert_ne!(a, b);
    }

    #[test]
    fn otpauth_uri_encodes_labels() {
        assert_eq!(
            otpauth_uri("jo+e@ex.com", "ABC", "My NVR&Co"),
            "otpauth://totp/My%20NVR%26Co:jo%2Be%40ex.com?secret=ABC&issuer=My%20NVR%26Co&algorithm=SHA1&digits=6&period=30"
        );
    }

    #[test]
    fn recovery_codes_have_expected_format() {
        let codes = generate_recovery_codes(8);
        assert_eq!(codes.len(), 8);
        for c in &codes {
            assert_eq!(c.len(), 9);
            assert_eq!(c.as_bytes()[4], b'-');
            assert!(
                c.bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F' | b'-'))
            );
        }
    }

    #[test]
    fn recovery_code_is_consumed_once() {
        let codes = vec!["AB12-CD34".to_string(), "1111-2222".to_string()];
        let (ok, left) = verify_and_consume_recovery(&codes, "ab12 cd34");
        assert!(ok);
        assert_eq!(left, ["1111-2222"]);
        let (ok, left) = verify_and_consume_recovery(&left, "AB12-CD34");
        assert!(!ok);
        assert_eq!(left, ["1111-2222"]);
        for bad in ["", " - ", "1111"] {
            assert_eq!(
                verify_and_consume_recovery(&codes, bad),
                (false, codes.clone())
            );
        }
    }

    #[test]
    fn media_token_expiry_and_tampering() {
        let path = "recordings/cam/a.mp4";
        let sig = sign_media_token("k", path, 1000);
        assert_eq!(sig.len(), 64);
        assert!(verify_media_token("k", path, 1000, &sig, 999));
        assert!(verify_media_token("k", path, 1000, &sig, 1000));
        assert!(!verify_media_token("k", path, 1000, &sig, 1001));
        assert!(!verify_media_token("k", path, 2000, &sig, 999));
        assert!(!verify_media_token("other", path, 1000, &sig, 999));
        assert!(!verify_media_token(
            "k",
            "recordings/cam/b.mp4",
            1000,
            &sig,
            999
        ));
        assert!(!verify_media_token("k", path, 1000, &sig[..62], 999));
        assert!(!verify_media_token("k", path, 1000, "", 999));
        assert!(!verify_media_token("k", path, 1000, "zz", 999));
        let unset = sign_media_token("", path, 1000);
        assert!(!verify_media_token("", path, 1000, &unset, 999));
    }

    #[test]
    fn media_url_has_single_leading_slash_and_verifies() {
        let url = media_url_for("k", "//recordings/cam/a.mp4", 1000, 60);
        assert_eq!(url, media_url_for("k", "recordings/cam/a.mp4", 1000, 60));
        let sig = url
            .strip_prefix("/recordings/cam/a.mp4?exp=1060&sig=")
            .unwrap();
        assert!(verify_media_token(
            "k",
            "recordings/cam/a.mp4",
            1060,
            sig,
            1000
        ));
    }
}
