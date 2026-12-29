use ldap3::{LdapConnAsync, Scope, SearchEntry};
use serde::{Deserialize, Serialize};

use crate::auth::Role;

/// Directory (LDAP/LDAPS) login settings, stored as JSON under `ldap_settings`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LdapSettings {
    pub enabled: bool,
    /// `ldap://host:389` or `ldaps://host:636`
    pub url: String,
    pub base_dn: String,
    /// Service account used to search for the user entry.
    pub bind_dn: String,
    pub bind_password: String,
    /// Filter template containing `{username}`.
    pub user_filter: String,
    /// Create a local account on first successful directory login.
    pub auto_provision: bool,
    pub default_role: String,
}

impl Default for LdapSettings {
    fn default() -> Self {
        LdapSettings {
            enabled: false,
            url: String::new(),
            base_dn: String::new(),
            bind_dn: String::new(),
            bind_password: String::new(),
            user_filter: "(uid={username})".into(),
            auto_provision: true,
            default_role: "spectator".into(),
        }
    }
}

pub fn validate_settings(cfg: &LdapSettings) -> std::result::Result<LdapSettings, String> {
    let mut c = cfg.clone();
    c.url = c.url.trim().trim_end_matches('/').to_string();
    c.base_dn = c.base_dn.trim().to_string();
    c.bind_dn = c.bind_dn.trim().to_string();
    c.bind_password = c.bind_password.trim().to_string();
    c.user_filter = c.user_filter.trim().to_string();
    c.default_role = c.default_role.trim().to_ascii_lowercase();
    if c.user_filter.is_empty() {
        c.user_filter = "(uid={username})".into();
    }
    if !c.user_filter.contains("{username}") {
        return Err("user_filter must contain {username}".into());
    }
    if c.user_filter.chars().count() > 300 {
        return Err("user_filter is too long (max 300)".into());
    }
    if !Role::parse(&c.default_role)
        .is_some_and(|r| matches!(r, Role::Spectator | Role::Manager | Role::SiteAdmin))
    {
        return Err("default_role must be spectator, manager or site_admin".into());
    }
    if c.enabled {
        if c.url.is_empty() {
            return Err("LDAP url is required when LDAP is enabled".into());
        }
        if !(c.url.starts_with("ldap://") || c.url.starts_with("ldaps://")) || c.url.len() > 500 {
            return Err("LDAP url must start with ldap:// or ldaps:// (max 500 chars)".into());
        }
        if c.base_dn.is_empty() || c.base_dn.len() > 500 {
            return Err("base_dn is required (max 500 chars)".into());
        }
        if c.bind_dn.len() > 500 {
            return Err("bind_dn is too long (max 500 chars)".into());
        }
    }
    Ok(c)
}

/// RFC 4515 filter-value escaping.
pub fn escape_filter_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '\\' => out.push_str("\\5c"),
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\0' => out.push_str("\\00"),
            other => out.push(other),
        }
    }
    out
}

/// One LDAP filter value cannot contain a NUL and we require a sane username.
pub fn valid_ldap_username(username: &str) -> bool {
    !username.is_empty()
        && username.chars().count() <= 128
        && !username.chars().any(|c| c.is_control() || c == '\0')
        && !username.contains(',')
        && !username.contains('=')
}

pub fn build_filter(settings: &LdapSettings, username: &str) -> String {
    settings
        .user_filter
        .replace("{username}", &escape_filter_value(username))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapIdentity {
    pub dn: String,
    pub mail: Option<String>,
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LdapOutcome {
    Authenticated(LdapIdentity),
    Invalid,
}

fn attr_value(entry: &SearchEntry, name: &str) -> Option<String> {
    entry
        .attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.first())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Bind with the service account, locate the user entry, then re-bind as that
/// entry with the supplied password.
pub async fn authenticate(
    settings: &LdapSettings,
    username: &str,
    password: &str,
) -> anyhow::Result<LdapOutcome> {
    if !settings.enabled || settings.url.is_empty() || settings.base_dn.is_empty() {
        return Ok(LdapOutcome::Invalid);
    }
    if password.is_empty() || !valid_ldap_username(username) {
        return Ok(LdapOutcome::Invalid);
    }
    let filter = build_filter(settings, username);
    let (conn, mut ldap) = LdapConnAsync::new(&settings.url)
        .await
        .map_err(|e| anyhow::anyhow!("LDAP connect failed: {e}"))?;
    ldap3::drive!(conn);
    if !settings.bind_dn.is_empty() {
        let res = ldap
            .simple_bind(&settings.bind_dn, &settings.bind_password)
            .await
            .map_err(|e| anyhow::anyhow!("LDAP service bind failed: {e}"))?;
        if let Err(e) = res.success() {
            let _ = ldap.unbind().await;
            anyhow::bail!("LDAP service bind rejected: {e}");
        }
    }
    let (entries, _res) = ldap
        .search(
            &settings.base_dn,
            Scope::Subtree,
            &filter,
            vec!["uid", "cn", "mail", "displayName"],
        )
        .await
        .map_err(|e| anyhow::anyhow!("LDAP search failed: {e}"))?
        .success()
        .map_err(|e| anyhow::anyhow!("LDAP search rejected: {e}"))?;
    if entries.len() != 1 {
        let _ = ldap.unbind().await;
        return Ok(LdapOutcome::Invalid);
    }
    let entry = SearchEntry::construct(entries.into_iter().next().unwrap());
    let identity = LdapIdentity {
        dn: entry.dn.clone(),
        mail: attr_value(&entry, "mail"),
        display_name: attr_value(&entry, "displayName")
            .or_else(|| attr_value(&entry, "cn"))
            .unwrap_or_else(|| username.to_string()),
    };
    let bind = ldap
        .simple_bind(&identity.dn, password)
        .await
        .map_err(|e| anyhow::anyhow!("LDAP user bind failed: {e}"))?;
    let ok = bind.success().is_ok();
    let _ = ldap.unbind().await;
    if ok {
        Ok(LdapOutcome::Authenticated(identity))
    } else {
        Ok(LdapOutcome::Invalid)
    }
}

pub fn get_settings(conn: &rusqlite::Connection) -> LdapSettings {
    crate::db::get_json_setting::<LdapSettings>(conn, "ldap_settings").unwrap_or_default()
}

pub fn set_settings(conn: &rusqlite::Connection, cfg: &LdapSettings) -> anyhow::Result<()> {
    crate::db::set_json_setting(conn, "ldap_settings", cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_escaping_blocks_injection() {
        assert_eq!(
            escape_filter_value("*)(uid=admin)"),
            "\\2a\\29\\28uid=admin\\29"
        );
        assert_eq!(escape_filter_value("a\\b\0"), "a\\5cb\\00");
        let s = LdapSettings::default();
        assert_eq!(build_filter(&s, "alice"), "(uid=alice)");
        let f = build_filter(&s, "*)(|(uid=*))");
        assert!(!f.contains("*)("));
        assert_eq!(f, "(uid=\\2a\\29\\28|\\28uid=\\2a\\29\\29)");
    }

    #[test]
    fn username_checks() {
        assert!(valid_ldap_username("alice"));
        assert!(valid_ldap_username("alice.smith"));
        assert!(!valid_ldap_username(""));
        assert!(!valid_ldap_username("alice,dc=x"));
        assert!(!valid_ldap_username("a=b"));
        assert!(!valid_ldap_username("a\0b"));
    }

    #[test]
    fn settings_validation() {
        let mut s = LdapSettings::default();
        assert!(validate_settings(&s).is_ok());
        s.enabled = true;
        assert!(validate_settings(&s).is_err());
        s.url = "ldaps://dc.example.com:636/".into();
        s.base_dn = "dc=example,dc=com".into();
        assert_eq!(
            validate_settings(&s).unwrap().url,
            "ldaps://dc.example.com:636"
        );
        s.url = "http://x".into();
        assert!(validate_settings(&s).is_err());
        s.url = "ldap://dc.example.com".into();
        s.default_role = "admin".into();
        assert!(validate_settings(&s).is_err());
        s.default_role = "MANAGER".into();
        s.user_filter = "(cn=static)".into();
        assert!(validate_settings(&s).is_err());
        s.user_filter = "(sAMAccountName={username})".into();
        let ok = validate_settings(&s).unwrap();
        assert_eq!(ok.default_role, "manager");
        assert_eq!(ok.user_filter, "(sAMAccountName={username})");
    }
}
