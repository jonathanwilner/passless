//! HP-OS live-reloaded unattended RP allowlist and escape-valve checks.
//!
//! Reads and evaluates `allowlist.json` fresh on each desktop UP/UV request so
//! GUI edits take effect immediately without restarting `passless` or detaching
//! `/dev/uhid`. Honors the four-stage HP-OS escape valve before any unattended
//! auto-approval can fire.

use log::{debug, warn};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

pub const ENV_ESCAPE_DISABLED_FILE: &str = "PASSLESS_ESCAPE_DISABLED_FILE";
pub const ENV_PROC_CMDLINE_FOR_TEST: &str = "PASSLESS_PROC_CMDLINE_FOR_TEST";
pub const ENV_DENY_WHEN_ESCAPED: &str = "PASSLESS_DENY_WHEN_ESCAPED";
pub const ENV_ALLOWLIST_FILE: &str = "PASSLESS_ALLOWLIST_FILE";

#[cfg(test)]
pub const ENV_SYSTEM_ESCAPE_FILE_FOR_TEST: &str = "PASSLESS_SYSTEM_ESCAPE_FILE_FOR_TEST";

pub const SYSTEM_ESCAPE_DISABLED_PATH: &str = "/var/lib/hpos-auth/DISABLED";
pub const KERNEL_ESCAPE_TOKEN: &str = "hpos.auth=off";

#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn default_version() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

/// Live-reloaded unattended RP allowlist configuration (`allowlist.json`).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HposAllowlist {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default = "default_true", alias = "unattended_enabled", alias = "enabled")]
    pub unattended_enabled: bool,
    #[serde(default, alias = "audit_log_path")]
    pub audit_log_path: Option<String>,
    #[serde(default)]
    pub rules: Vec<AllowlistRule>,
}

impl Default for HposAllowlist {
    fn default() -> Self {
        Self {
            version: default_version(),
            unattended_enabled: true,
            audit_log_path: None,
            rules: Vec::new(),
        }
    }
}

/// Single relying-party rule entry inside `allowlist.json`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AllowlistRule {
    #[serde(default, alias = "rp_id", alias = "rpId")]
    pub domain: String,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default, alias = "include_subdomains")]
    pub include_subdomains: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, alias = "allow_registration")]
    pub allow_registration: bool,
}

impl Default for AllowlistRule {
    fn default() -> Self {
        Self {
            domain: String::new(),
            group: None,
            include_subdomains: false,
            enabled: true,
            allow_registration: false,
        }
    }
}

/// Outcome of evaluating the HP-OS escape valve and unattended allowlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnattendedDecision {
    /// Matched an active allowlist rule and was not escaped.
    AutoApprove { matched_domain: String },
    /// Escape valve is active and `PASSLESS_DENY_WHEN_ESCAPED=1` is set.
    EscapedDeny,
    /// Not auto-approved (escaped without force-deny, missing file, disabled, or no rule match);
    /// fall through to normal Passless desktop verification flow.
    Fallthrough,
}

#[derive(Serialize)]
struct AuditLogEntry<'a> {
    ts: u64,
    source: &'a str,
    event: &'a str,
    rp_id: &'a str,
    ceremony: &'a str,
    matched_domain: &'a str,
}

/// Determine whether a CTAP `info` prompt describes a registration ceremony,
/// matching `PasslessCallbacks::request_up` semantics.
pub fn is_registration_ceremony(info: &str) -> bool {
    let lower = info.to_lowercase();
    lower.contains("registration") && !lower.contains("credential excluded")
}

/// Check whether kernel command line text contains the whitespace-delimited
/// token `hpos.auth=off`.
pub fn cmdline_has_hpos_auth_off(cmdline: &str) -> bool {
    cmdline
        .split_whitespace()
        .any(|token| token == KERNEL_ESCAPE_TOKEN)
}

fn xdg_config_home() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg));
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return Some(PathBuf::from(home).join(".config"));
    }
    dirs::config_dir()
}

fn xdg_state_home() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg));
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return Some(PathBuf::from(home).join(".local/state"));
    }
    dirs::state_dir()
}

fn expand_tilde(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(trimmed)
}

fn system_escape_disabled_path() -> PathBuf {
    #[cfg(test)]
    if let Some(override_path) = std::env::var_os(ENV_SYSTEM_ESCAPE_FILE_FOR_TEST)
        && !override_path.is_empty()
    {
        return PathBuf::from(override_path);
    }
    PathBuf::from(SYSTEM_ESCAPE_DISABLED_PATH)
}

fn kernel_cmdline_escaped() -> bool {
    #[cfg(test)]
    if let Ok(test_cmdline) = std::env::var(ENV_PROC_CMDLINE_FOR_TEST) {
        return cmdline_has_hpos_auth_off(&test_cmdline);
    }

    if let Ok(real_cmdline) = fs::read_to_string("/proc/cmdline")
        && cmdline_has_hpos_auth_off(&real_cmdline)
    {
        return true;
    }

    #[cfg(not(test))]
    if let Ok(test_cmdline) = std::env::var(ENV_PROC_CMDLINE_FOR_TEST)
        && cmdline_has_hpos_auth_off(&test_cmdline)
    {
        return true;
    }

    false
}

/// Check the HP-OS Escape Valve in strict priority order:
/// 1. `PASSLESS_ESCAPE_DISABLED_FILE` environment override exists.
/// 2. `/var/lib/hpos-auth/DISABLED` exists.
/// 3. `$XDG_CONFIG_HOME/hpos-auth/DISABLED` (or `$HOME/.config/hpos-auth/DISABLED`) exists.
/// 4. `/proc/cmdline` (or `PASSLESS_PROC_CMDLINE_FOR_TEST`) contains `hpos.auth=off`.
pub fn is_hpos_auth_escaped() -> bool {
    if let Some(override_file) = std::env::var_os(ENV_ESCAPE_DISABLED_FILE)
        && !override_file.is_empty()
        && Path::new(&override_file).exists()
    {
        return true;
    }

    if system_escape_disabled_path().exists() {
        return true;
    }

    if let Some(config_dir) = xdg_config_home()
        && config_dir.join("hpos-auth/DISABLED").exists()
    {
        return true;
    }

    kernel_cmdline_escaped()
}

/// Return true when `PASSLESS_DENY_WHEN_ESCAPED=1` instructs Passless to
/// immediately deny ceremonies rather than prompting when the escape valve is active.
pub fn deny_when_escaped() -> bool {
    matches!(
        std::env::var(ENV_DENY_WHEN_ESCAPED).ok().as_deref(),
        Some("1")
    )
}

/// Resolve the active `allowlist.json` path.
pub fn resolve_allowlist_path() -> Option<PathBuf> {
    if let Some(override_file) = std::env::var_os(ENV_ALLOWLIST_FILE)
        && !override_file.is_empty()
    {
        return Some(PathBuf::from(override_file));
    }
    xdg_config_home().map(|dir| dir.join("hpos-auth/allowlist.json"))
}

/// Resolve the target `audit.jsonl` path from `allowlist.audit_log_path` or XDG state defaults.
pub fn resolve_audit_log_path(allowlist: &HposAllowlist) -> Option<PathBuf> {
    if let Some(ref configured) = allowlist.audit_log_path
        && !configured.trim().is_empty()
    {
        return Some(expand_tilde(configured));
    }
    xdg_state_home().map(|dir| dir.join("hpos-auth/audit.jsonl"))
}

/// Normalize a relying-party ID for allowlist comparison.
///
/// Trims leading/trailing whitespace, strips trailing `.`, converts to ASCII
/// lowercase, and rejects empty strings, wildcards, whitespace, `/`, or `:`.
pub fn normalize_rp_id(rp: &str) -> Option<String> {
    let trimmed = rp.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains(':')
        || trimmed.chars().any(char::is_whitespace)
    {
        return None;
    }
    let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() || normalized.starts_with('.') || normalized.contains('*') {
        return None;
    }
    Some(normalized)
}

/// Normalize a rule domain.
///
/// Strips a leading `*.` wildcard (treating `include_subdomains = true`),
/// lowercases ASCII, trims trailing `.`, and rejects empty/malformed domains.
pub fn normalize_rule_domain(
    raw_domain: &str,
    rule_include_subdomains: bool,
) -> Option<(String, bool)> {
    let trimmed = raw_domain.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains(':')
        || trimmed.chars().any(char::is_whitespace)
    {
        return None;
    }
    let lowered = trimmed.trim_end_matches('.').to_ascii_lowercase();
    let (base_domain, include_subdomains) = if let Some(stripped) = lowered.strip_prefix("*.") {
        (stripped.trim_end_matches('.').to_string(), true)
    } else {
        (lowered, rule_include_subdomains)
    };
    if base_domain.is_empty() || base_domain.starts_with('.') || base_domain.contains('*') {
        return None;
    }
    Some((base_domain, include_subdomains))
}

/// Pure allowlist rule matcher assuming the caller has already verified
/// `!is_hpos_auth_escaped()`. Returns `(normalized_rp, matched_base_domain)`.
pub fn match_allowlist_rules(
    allowlist: &HposAllowlist,
    rp: &str,
    is_registration: bool,
) -> Option<(String, String)> {
    if !allowlist.unattended_enabled {
        return None;
    }
    let normalized_rp = normalize_rp_id(rp)?;

    for rule in &allowlist.rules {
        if !rule.enabled {
            continue;
        }
        if is_registration && !rule.allow_registration {
            continue;
        }
        let Some((base_domain, include_subdomains)) =
            normalize_rule_domain(&rule.domain, rule.include_subdomains)
        else {
            continue;
        };

        let domain_matches = normalized_rp == base_domain
            || (include_subdomains && normalized_rp.ends_with(&format!(".{base_domain}")));

        if domain_matches {
            return Some((normalized_rp, base_domain));
        }
    }

    None
}

/// Append a single `0600` JSONL audit entry, creating any missing parent
/// directory with `0700` permissions. Errors are logged and never fail the ceremony.
pub fn append_audit_log(
    audit_path: &Path,
    rp_id: &str,
    is_registration: bool,
    matched_domain: &str,
) {
    if let Err(err) = try_append_audit_log(audit_path, rp_id, is_registration, matched_domain) {
        warn!(
            "Failed to append HP-OS unattended audit entry to {}: {}",
            audit_path.display(),
            err
        );
    }
}

fn try_append_audit_log(
    audit_path: &Path,
    rp_id: &str,
    is_registration: bool,
    matched_domain: &str,
) -> std::io::Result<()> {
    if let Some(parent) = audit_path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        #[cfg(unix)]
        {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(parent)?;
        }
    }

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let ceremony = if is_registration {
        "registration"
    } else {
        "authentication"
    };
    let entry = AuditLogEntry {
        ts,
        source: "passless-uhid",
        event: "passkey_auto_approved",
        rp_id,
        ceremony,
        matched_domain,
    };

    let mut line = serde_json::to_vec(&entry).map_err(std::io::Error::other)?;
    line.push(b'\n');

    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        options.mode(0o600);
    }
    let mut file = options.open(audit_path)?;
    #[cfg(unix)]
    {
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    file.write_all(&line)?;
    Ok(())
}

/// Evaluate the HP-OS escape valve and live-reloaded `allowlist.json` for a
/// single desktop UP or UV ceremony.
pub fn check_unattended_ceremony(rp: &str, is_registration: bool) -> UnattendedDecision {
    if is_hpos_auth_escaped() {
        if deny_when_escaped() {
            return UnattendedDecision::EscapedDeny;
        }
        debug!(
            "HP-OS escape valve active; skipping unattended allowlist for rp={}",
            rp
        );
        return UnattendedDecision::Fallthrough;
    }

    let Some(allowlist_path) = resolve_allowlist_path() else {
        return UnattendedDecision::Fallthrough;
    };

    let raw = match fs::read_to_string(&allowlist_path) {
        Ok(contents) => contents,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return UnattendedDecision::Fallthrough;
        }
        Err(err) => {
            warn!(
                "Failed to read HP-OS unattended allowlist {}: {}",
                allowlist_path.display(),
                err
            );
            return UnattendedDecision::Fallthrough;
        }
    };

    let allowlist: HposAllowlist = match serde_json::from_str(&raw) {
        Ok(parsed) => parsed,
        Err(err) => {
            warn!(
                "Failed to parse HP-OS unattended allowlist {}: {}",
                allowlist_path.display(),
                err
            );
            return UnattendedDecision::Fallthrough;
        }
    };

    let Some((normalized_rp, matched_domain)) =
        match_allowlist_rules(&allowlist, rp, is_registration)
    else {
        return UnattendedDecision::Fallthrough;
    };

    if let Some(audit_path) = resolve_audit_log_path(&allowlist) {
        append_audit_log(&audit_path, &normalized_rp, is_registration, &matched_domain);
    }

    UnattendedDecision::AutoApprove { matched_domain }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    struct ScopedEnv {
        saved: Vec<(&'static str, Option<OsString>)>,
    }

    impl ScopedEnv {
        fn isolated(base: &Path) -> Self {
            let keys = [
                ENV_ESCAPE_DISABLED_FILE,
                ENV_SYSTEM_ESCAPE_FILE_FOR_TEST,
                ENV_PROC_CMDLINE_FOR_TEST,
                ENV_DENY_WHEN_ESCAPED,
                ENV_ALLOWLIST_FILE,
                "XDG_CONFIG_HOME",
                "XDG_STATE_HOME",
            ];
            let saved = keys.iter().map(|k| (*k, std::env::var_os(k))).collect();
            let config_home = base.join("xdg-config");
            let state_home = base.join("xdg-state");
            fs::create_dir_all(&config_home).expect("create isolated XDG_CONFIG_HOME");
            fs::create_dir_all(&state_home).expect("create isolated XDG_STATE_HOME");

            // SAFETY: Protected by TEST_ENV_LOCK across all env-mutating unit tests.
            unsafe {
                std::env::set_var(ENV_ESCAPE_DISABLED_FILE, base.join("override-DISABLED"));
                std::env::set_var(
                    ENV_SYSTEM_ESCAPE_FILE_FOR_TEST,
                    base.join("var-lib-hpos-auth-DISABLED"),
                );
                std::env::set_var(ENV_PROC_CMDLINE_FOR_TEST, "BOOT_IMAGE=/vmlinuz quiet");
                std::env::remove_var(ENV_DENY_WHEN_ESCAPED);
                std::env::remove_var(ENV_ALLOWLIST_FILE);
                std::env::set_var("XDG_CONFIG_HOME", &config_home);
                std::env::set_var("XDG_STATE_HOME", &state_home);
            }

            Self { saved }
        }

        fn set(&self, key: &'static str, value: impl AsRef< std::ffi::OsStr>) {
            // SAFETY: Protected by TEST_ENV_LOCK.
            unsafe {
                std::env::set_var(key, value);
            }
        }
    }

    impl Drop for ScopedEnv {
        fn drop(&mut self) {
            for (key, old) in self.saved.drain(..) {
                // SAFETY: Protected by TEST_ENV_LOCK.
                unsafe {
                    match old {
                        Some(val) => std::env::set_var(key, val),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }
    }

    fn sample_allowlist() -> HposAllowlist {
        serde_json::from_str(
            r#"{
              "version": 1,
              "unattendedEnabled": true,
              "rules": [
                {
                  "domain": "hp.com",
                  "group": "HP",
                  "includeSubdomains": true,
                  "enabled": true,
                  "allowRegistration": false
                },
                {
                  "domain": "login.microsoftonline.com",
                  "group": "Microsoft",
                  "includeSubdomains": false,
                  "enabled": true,
                  "allowRegistration": false
                },
                {
                  "domain": "accounts.google.com",
                  "group": "Google",
                  "includeSubdomains": false,
                  "enabled": true,
                  "allowRegistration": false
                }
              ]
            }"#,
        )
        .expect("parse sample allowlist")
    }

    #[test]
    fn exact_and_subdomain_matching_prevents_suffix_spoofing() {
        let allowlist = sample_allowlist();

        assert_eq!(
            match_allowlist_rules(&allowlist, "hp.com", false),
            Some(("hp.com".to_string(), "hp.com".to_string()))
        );
        assert_eq!(
            match_allowlist_rules(&allowlist, "login.ext.hp.com", false),
            Some(("login.ext.hp.com".to_string(), "hp.com".to_string()))
        );
        assert_eq!(
            match_allowlist_rules(&allowlist, "  LOGIN.EXT.HP.COM. ", false),
            Some(("login.ext.hp.com".to_string(), "hp.com".to_string()))
        );
        assert_eq!(
            match_allowlist_rules(&allowlist, "login.microsoftonline.com", false),
            Some((
                "login.microsoftonline.com".to_string(),
                "login.microsoftonline.com".to_string()
            ))
        );
        assert_eq!(
            match_allowlist_rules(&allowlist, "accounts.google.com", false),
            Some((
                "accounts.google.com".to_string(),
                "accounts.google.com".to_string()
            ))
        );

        // Suffix spoofing and non-subdomain rules MUST NOT match
        assert_eq!(match_allowlist_rules(&allowlist, "evilhp.com", false), None);
        assert_eq!(
            match_allowlist_rules(&allowlist, "hp.com.evil.com", false),
            None
        );
        assert_eq!(
            match_allowlist_rules(&allowlist, "sub.login.microsoftonline.com", false),
            None
        );
        assert_eq!(
            match_allowlist_rules(&allowlist, "google.com", false),
            None
        );
        assert_eq!(
            match_allowlist_rules(&allowlist, "https://hp.com", false),
            None
        );
        assert_eq!(
            match_allowlist_rules(&allowlist, "hp.com:8443", false),
            None
        );
        assert_eq!(
            match_allowlist_rules(&allowlist, "hp.com/login", false),
            None
        );
        assert_eq!(match_allowlist_rules(&allowlist, "", false), None);
    }

    #[test]
    fn wildcard_prefix_rule_normalizes_to_include_subdomains() {
        let allowlist: HposAllowlist = serde_json::from_str(
            r#"{
              "version": 1,
              "unattended_enabled": true,
              "rules": [
                {
                  "domain": "*.HP.COM.",
                  "include_subdomains": false,
                  "enabled": true,
                  "allow_registration": false
                }
              ]
            }"#,
        )
        .expect("parse snake_case wildcard allowlist");

        assert_eq!(
            match_allowlist_rules(&allowlist, "hp.com", false),
            Some(("hp.com".to_string(), "hp.com".to_string()))
        );
        assert_eq!(
            match_allowlist_rules(&allowlist, "id.hp.com", false),
            Some(("id.hp.com".to_string(), "hp.com".to_string()))
        );
        assert_eq!(match_allowlist_rules(&allowlist, "evilhp.com", false), None);

        // Bare wildcards are rejected so `*` or `*.` can never match everything
        assert_eq!(normalize_rule_domain("*", true), None);
        assert_eq!(normalize_rule_domain("*.", true), None);
    }

    #[test]
    fn registration_blocked_by_default_and_allowed_when_enabled() {
        let mut allowlist = sample_allowlist();
        assert_eq!(match_allowlist_rules(&allowlist, "hp.com", true), None);
        assert_eq!(
            match_allowlist_rules(&allowlist, "login.ext.hp.com", true),
            None
        );

        allowlist.rules[0].allow_registration = true;
        assert_eq!(
            match_allowlist_rules(&allowlist, "login.ext.hp.com", true),
            Some(("login.ext.hp.com".to_string(), "hp.com".to_string()))
        );

        assert!(is_registration_ceremony("Credential registration"));
        assert!(!is_registration_ceremony(
            "Credential registration (credential excluded)"
        ));
        assert!(!is_registration_ceremony("User authentication"));
    }

    #[test]
    fn global_unattended_disabled_or_rule_disabled_prevents_match() {
        let mut allowlist = sample_allowlist();
        allowlist.rules[0].enabled = false;
        assert_eq!(match_allowlist_rules(&allowlist, "hp.com", false), None);
        assert!(match_allowlist_rules(&allowlist, "accounts.google.com", false).is_some());

        allowlist.unattended_enabled = false;
        assert_eq!(
            match_allowlist_rules(&allowlist, "accounts.google.com", false),
            None
        );
    }

    #[test]
    fn cmdline_escape_requires_exact_whitespace_delimited_token() {
        assert!(cmdline_has_hpos_auth_off("BOOT_IMAGE=/vmlinuz hpos.auth=off quiet\n"));
        assert!(cmdline_has_hpos_auth_off("hpos.auth=off"));
        assert!(!cmdline_has_hpos_auth_off("BOOT_IMAGE=/vmlinuz hpos.auth=on quiet"));
        assert!(!cmdline_has_hpos_auth_off("BOOT_IMAGE=/vmlinuz hpos.auth=office"));
        assert!(!cmdline_has_hpos_auth_off("BOOT_IMAGE=/vmlinuz foo=hpos.auth=off"));
    }

    #[test]
    fn escape_valve_checks_all_four_sources_and_blocks_auto_approval() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let temp = tempfile::tempdir().expect("tempdir");
        let env = ScopedEnv::isolated(temp.path());

        let audit_path = temp.path().join("audit/audit.jsonl");
        let allowlist_path = temp.path().join("xdg-config/hpos-auth/allowlist.json");
        fs::create_dir_all(allowlist_path.parent().unwrap()).unwrap();
        fs::write(
            &allowlist_path,
            serde_json::json!({
                "version": 1,
                "unattendedEnabled": true,
                "auditLogPath": audit_path,
                "rules": [{
                    "domain": "hp.com",
                    "includeSubdomains": true,
                    "enabled": true,
                    "allowRegistration": false
                }]
            })
            .to_string(),
        )
        .unwrap();

        assert!(!is_hpos_auth_escaped());
        assert_eq!(
            check_unattended_ceremony("login.ext.hp.com", false),
            UnattendedDecision::AutoApprove {
                matched_domain: "hp.com".to_string()
            }
        );

        // 1a. PASSLESS_ESCAPE_DISABLED_FILE
        let override_sentinel = temp.path().join("override-DISABLED");
        fs::write(&override_sentinel, "").unwrap();
        assert!(is_hpos_auth_escaped());
        assert_eq!(
            check_unattended_ceremony("login.ext.hp.com", false),
            UnattendedDecision::Fallthrough
        );
        env.set(ENV_DENY_WHEN_ESCAPED, "1");
        assert_eq!(
            check_unattended_ceremony("login.ext.hp.com", false),
            UnattendedDecision::EscapedDeny
        );
        env.set(ENV_DENY_WHEN_ESCAPED, "0");
        fs::remove_file(&override_sentinel).unwrap();
        assert!(!is_hpos_auth_escaped());

        // 1b. /var/lib/hpos-auth/DISABLED
        let system_sentinel = temp.path().join("var-lib-hpos-auth-DISABLED");
        fs::write(&system_sentinel, "").unwrap();
        assert!(is_hpos_auth_escaped());
        assert_eq!(
            check_unattended_ceremony("hp.com", false),
            UnattendedDecision::Fallthrough
        );
        fs::remove_file(&system_sentinel).unwrap();
        assert!(!is_hpos_auth_escaped());

        // 1c. $XDG_CONFIG_HOME/hpos-auth/DISABLED
        let user_sentinel = temp.path().join("xdg-config/hpos-auth/DISABLED");
        fs::write(&user_sentinel, "").unwrap();
        assert!(is_hpos_auth_escaped());
        assert_eq!(
            check_unattended_ceremony("hp.com", false),
            UnattendedDecision::Fallthrough
        );
        fs::remove_file(&user_sentinel).unwrap();
        assert!(!is_hpos_auth_escaped());

        // 1d. /proc/cmdline token `hpos.auth=off`
        env.set(
            ENV_PROC_CMDLINE_FOR_TEST,
            "BOOT_IMAGE=/vmlinuz root=UUID=123 hpos.auth=off quiet",
        );
        assert!(is_hpos_auth_escaped());
        assert_eq!(
            check_unattended_ceremony("hp.com", false),
            UnattendedDecision::Fallthrough
        );
    }

    #[test]
    fn live_reload_and_audit_jsonl_emission_with_0600_permissions() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let temp = tempfile::tempdir().expect("tempdir");
        let env = ScopedEnv::isolated(temp.path());

        let allowlist_path = temp.path().join("custom-allowlist.json");
        let audit_path = temp.path().join("state/hpos-auth/audit.jsonl");
        env.set(ENV_ALLOWLIST_FILE, &allowlist_path);

        // Missing file -> Fallthrough with zero error and no audit file
        assert_eq!(
            check_unattended_ceremony("hp.com", false),
            UnattendedDecision::Fallthrough
        );
        assert!(!audit_path.exists());

        // Create allowlist -> immediate AutoApprove + JSONL audit line
        fs::write(
            &allowlist_path,
            serde_json::json!({
                "version": 1,
                "unattendedEnabled": true,
                "auditLogPath": audit_path,
                "rules": [{
                    "domain": "hp.com",
                    "group": "HP",
                    "includeSubdomains": true,
                    "enabled": true,
                    "allowRegistration": false
                }]
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(
            check_unattended_ceremony("login.ext.hp.com", false),
            UnattendedDecision::AutoApprove {
                matched_domain: "hp.com".to_string()
            }
        );

        // Live-edit allowlist on disk to enable registration -> immediate effect
        fs::write(
            &allowlist_path,
            serde_json::json!({
                "version": 1,
                "unattendedEnabled": true,
                "auditLogPath": audit_path,
                "rules": [{
                    "domain": "hp.com",
                    "group": "HP",
                    "includeSubdomains": true,
                    "enabled": true,
                    "allowRegistration": true
                }]
            })
            .to_string(),
        )
        .unwrap();

        assert_eq!(
            check_unattended_ceremony("hp.com", true),
            UnattendedDecision::AutoApprove {
                matched_domain: "hp.com".to_string()
            }
        );

        let audit_contents = fs::read_to_string(&audit_path).expect("read audit.jsonl");
        let lines: Vec<&str> = audit_contents.lines().collect();
        assert_eq!(lines.len(), 2);

        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert!(first["ts"].as_u64().unwrap() > 0);
        assert_eq!(first["source"], "passless-uhid");
        assert_eq!(first["event"], "passkey_auto_approved");
        assert_eq!(first["rp_id"], "login.ext.hp.com");
        assert_eq!(first["ceremony"], "authentication");
        assert_eq!(first["matched_domain"], "hp.com");

        let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(second["rp_id"], "hp.com");
        assert_eq!(second["ceremony"], "registration");
        assert_eq!(second["matched_domain"], "hp.com");

        #[cfg(unix)]
        {
            let file_mode = fs::metadata(&audit_path).unwrap().permissions().mode() & 0o777;
            let dir_mode = fs::metadata(audit_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
            assert_eq!(dir_mode, 0o700);
        }
    }
}
