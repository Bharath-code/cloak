use anyhow::{Context, Result};
use rand::Rng;
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct CloakedSecret {
    pub env_name: String,
    pub placeholder: String,
    pub real_value: String,
    pub allowed_hosts: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct CloakConfig {
    #[serde(default)]
    pub secrets: HashMap<String, SecretPolicy>,
    #[serde(default)]
    pub sandbox: SandboxPolicy,
}

#[derive(Debug, Default, Deserialize)]
pub struct SecretPolicy {
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct SandboxPolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub extra_deny_read: Vec<String>,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            extra_deny_read: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default)]
pub struct SecretVault {
    pub entries: Vec<CloakedSecret>,
    pub non_secret_env: HashMap<String, String>,
}

impl SecretVault {
    pub fn load_config(path: Option<&Path>) -> Result<CloakConfig> {
        let candidate = match path {
            Some(p) => Some(p.to_path_buf()),
            None => {
                let default = Path::new("cloak.toml");
                if default.exists() {
                    Some(default.to_path_buf())
                } else {
                    None
                }
            }
        };
        if let Some(p) = candidate {
            let raw = fs::read_to_string(&p)
                .with_context(|| format!("Failed to read config file {}", p.display()))?;
            let cfg: CloakConfig = toml::from_str(&raw)
                .with_context(|| format!("Failed to parse TOML in {}", p.display()))?;
            Ok(cfg)
        } else {
            Ok(CloakConfig::default())
        }
    }

    pub fn from_env_file(env_path: &Path, config: &CloakConfig) -> Result<Self> {
        let mut vault = Self::default();
        if !env_path.exists() {
            return Ok(vault);
        }

        let content = fs::read_to_string(env_path)
            .with_context(|| format!("Failed to read env file {}", env_path.display()))?;

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let cleaned = trimmed.strip_prefix("export ").unwrap_or(trimmed);
            let Some((raw_k, raw_v)) = cleaned.split_once('=') else {
                continue;
            };
            let key = raw_k.trim().to_string();
            let val = unquote(raw_v.trim());
            if key.is_empty() || val.is_empty() {
                continue;
            }

            let explicit_policy = config.secrets.get(&key);
            if explicit_policy.is_some() || looks_like_secret(&key, &val) {
                let allowed_hosts = explicit_policy
                    .map(|p| p.allowed_hosts.clone())
                    .filter(|h| !h.is_empty())
                    .unwrap_or_else(|| infer_allowed_hosts(&key, &val));
                let placeholder = generate_placeholder(&key, &val);
                vault.entries.push(CloakedSecret {
                    env_name: key,
                    placeholder,
                    real_value: val,
                    allowed_hosts,
                });
            } else {
                vault.non_secret_env.insert(key, val);
            }
        }
        Ok(vault)
    }

    pub fn add_secret(&mut self, env_name: &str, real_value: &str, allowed_hosts: Vec<String>) -> String {
        let placeholder = generate_placeholder(env_name, real_value);
        self.entries.push(CloakedSecret {
            env_name: env_name.to_string(),
            placeholder: placeholder.clone(),
            real_value: real_value.to_string(),
            allowed_hosts,
        });
        placeholder
    }

    /// Scan inherited parent process environment variables and cloak any detected secrets
    /// that are not already managed via `.env` or macOS Keychain.
    pub fn cloak_inherited_env(&mut self, config: &CloakConfig) -> usize {
        let mut added = 0usize;
        for (key, val) in std::env::vars() {
            if val.is_empty() || is_safe_system_env(&key) {
                continue;
            }
            if self.entries.iter().any(|e| e.env_name == key) {
                continue;
            }
            let explicit = config.secrets.get(&key);
            if explicit.is_some() || looks_like_secret(&key, &val) {
                let allowed_hosts = explicit
                    .map(|p| p.allowed_hosts.clone())
                    .filter(|h| !h.is_empty())
                    .unwrap_or_else(|| infer_allowed_hosts(&key, &val));
                self.add_secret(&key, &val, allowed_hosts);
                added += 1;
            }
        }
        added
    }

    pub fn max_real_secret_len(&self) -> usize {
        self.entries
            .iter()
            .map(|e| e.real_value.len())
            .max()
            .unwrap_or(0)
    }

    /// Inspect a buffer for any placeholder tokens, honoring optional session-approved overrides.
    /// Returns:
    /// - Ok((transformed_bytes, injected_env_names)) if all matched secrets are allowed for `host`
    /// - Err((env_name, allowed_hosts)) immediately if ANY secret is NOT allowed for `host`
    pub fn inject_for_host_with<F>(
        &self,
        input: &[u8],
        host: &str,
        is_override_allowed: F,
    ) -> std::result::Result<(Vec<u8>, Vec<String>), (String, Vec<String>)>
    where
        F: Fn(&str, &str) -> bool,
    {
        let mut current = input.to_vec();
        let mut injected = Vec::new();
        let normalized_host = normalize_host(host);

        for secret in &self.entries {
            let needle = secret.placeholder.as_bytes();
            if find_subsequence(&current, needle).is_some() {
                let allowed = host_matches_any(&normalized_host, &secret.allowed_hosts)
                    || is_override_allowed(&secret.env_name, &normalized_host);
                if !allowed {
                    return Err((secret.env_name.clone(), secret.allowed_hosts.clone()));
                }
                current = replace_bytes(&current, needle, secret.real_value.as_bytes());
                injected.push(secret.env_name.clone());
            }
        }
        Ok((current, injected))
    }

    #[allow(dead_code)]
    pub fn inject_for_host(
        &self,
        input: &[u8],
        host: &str,
    ) -> std::result::Result<(Vec<u8>, Vec<String>), (String, Vec<String>)> {
        self.inject_for_host_with(input, host, |_, _| false)
    }

    /// Scrub any real secret values that an upstream API echoes back into the response,
    /// replacing them with their opaque placeholders so real secrets never reach agent memory.
    pub fn scrub_response(&self, input: &[u8]) -> (Vec<u8>, usize) {
        let mut current = input.to_vec();
        let mut scrubbed = 0usize;
        for secret in &self.entries {
            let needle = secret.real_value.as_bytes();
            if needle.len() >= 6 && find_subsequence(&current, needle).is_some() {
                current = replace_bytes(&current, needle, secret.placeholder.as_bytes());
                scrubbed += 1;
            }
        }
        (current, scrubbed)
    }
}

pub fn is_safe_system_env(key: &str) -> bool {
    let up = key.to_ascii_uppercase();
    matches!(
        up.as_str(),
        "PATH"
            | "HOME"
            | "USER"
            | "LOGNAME"
            | "SHELL"
            | "PWD"
            | "OLDPWD"
            | "SHLVL"
            | "TERM"
            | "TERM_PROGRAM"
            | "TERM_PROGRAM_VERSION"
            | "LANG"
            | "LC_ALL"
            | "TMPDIR"
            | "EDITOR"
            | "VISUAL"
            | "PAGER"
            | "MANPAGER"
            | "MANROFFOPT"
            | "LESS"
            | "SSH_AUTH_SOCK"
            | "SSH_AGENT_PID"
            | "GPG_TTY"
            | "KEYTIMEOUT"
            | "HISTFILE"
            | "HISTSIZE"
            | "SAVEHIST"
            | "COLORTERM"
            | "LS_COLORS"
            | "LSCOLORS"
            | "DYLD_LIBRARY_PATH"
            | "ANDROID_HOME"
            | "BUN_INSTALL"
            | "NVM_DIR"
            | "GOPATH"
            | "GOROOT"
            | "CARGO_HOME"
            | "RUSTUP_HOME"
            | "RIPGREP_CONFIG_PATH"
            | "BAT_THEME"
            | "BAT_STYLE"
            | "FZF_DEFAULT_COMMAND"
            | "FZF_DEFAULT_OPTS"
            | "FZF_CTRL_T_COMMAND"
            | "FZF_CTRL_T_OPTS"
            | "FZF_ALT_C_COMMAND"
            | "FZF_ALT_C_OPTS"
            | "XDG_CONFIG_HOME"
            | "XDG_DATA_HOME"
            | "XDG_CACHE_HOME"
            | "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "ALL_PROXY"
            | "NO_PROXY"
            | "SSL_CERT_FILE"
            | "NODE_EXTRA_CA_CERTS"
            | "REQUESTS_CA_BUNDLE"
            | "CURL_CA_BUNDLE"
            | "NODE_USE_ENV_PROXY"
            | "CLOAK_ACTIVE"
            | "_"
    ) || up.starts_with("HOMEBREW_")
        || up.starts_with("LC_")
        || up.starts_with("XPC_")
        || up.starts_with("__CF")
        || up.starts_with("CLOAK_")
        || up.starts_with("ZSH_")
        || up.starts_with("STARSHIP_")
        || up.starts_with("ATUIN_")
}

pub fn looks_like_secret(key: &str, val: &str) -> bool {
    let up = key.to_ascii_uppercase();
    let sensitive_key = [
        "KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "AUTH", "CREDENTIAL", "PRIVATE",
        "API_KEY", "APIKEY", "BEARER", "DATABASE_URL", "DSN", "WEBHOOK",
    ]
    .iter()
    .any(|kw| up.contains(kw));

    let sensitive_val = [
        "sk_", "pk_", "ghp_", "gho_", "github_pat_", "xoxb-", "xoxp-", "AKIA", "ASIA",
        "bb_live_", "AIza", "eyJ",
    ]
    .iter()
    .any(|pfx| val.starts_with(pfx));

    sensitive_key || sensitive_val
}

pub fn infer_allowed_hosts(key: &str, val: &str) -> Vec<String> {
    let up = key.to_ascii_uppercase();
    if up.contains("STRIPE") || val.starts_with("sk_live_") || val.starts_with("sk_test_") {
        return vec!["api.stripe.com".into()];
    }
    if up.contains("ANTHROPIC") || val.starts_with("sk-ant-") {
        return vec!["api.anthropic.com".into()];
    }
    if up.contains("OPENAI") || val.starts_with("sk-proj-") {
        return vec!["api.openai.com".into()];
    }
    if up.contains("OPENROUTER") || val.starts_with("sk-or-") {
        return vec!["openrouter.ai".into()];
    }
    if up.contains("GITHUB") || up.starts_with("GH_") || val.starts_with("ghp_") || val.starts_with("github_pat_") {
        return vec!["api.github.com".into(), "github.com".into()];
    }
    if up.contains("BROWSERBASE") || val.starts_with("bb_live_") {
        return vec!["api.browserbase.com".into()];
    }
    if up.contains("AWS") || val.starts_with("AKIA") {
        return vec!["*.amazonaws.com".into()];
    }
    if up.contains("VERCEL") {
        return vec!["api.vercel.com".into()];
    }
    if up.contains("SUPABASE") {
        return vec!["*.supabase.co".into()];
    }
    if up.contains("SLACK") || val.starts_with("xoxb-") || val.starts_with("xoxp-") {
        return vec!["slack.com".into(), "hooks.slack.com".into()];
    }
    if up.contains("CLOUDFLARE") {
        return vec!["api.cloudflare.com".into()];
    }
    if up.contains("LINEAR") {
        return vec!["api.linear.app".into()];
    }
    // Fail-closed by default: unknown secrets cannot leave the machine unless configured
    Vec::new()
}

fn generate_placeholder(key: &str, val: &str) -> String {
    let mut rng = rand::thread_rng();
    let suffix: String = (0..16)
        .map(|_| format!("{:x}", rng.gen::<u8>() & 0x0f))
        .collect();
    let up = key.to_ascii_uppercase();
    if val.starts_with("sk_live_") || up.contains("STRIPE") {
        format!("sk_live_cloak_{suffix}")
    } else if val.starts_with("sk-ant-") || up.contains("ANTHROPIC") {
        format!("sk-ant-cloak-{suffix}")
    } else if val.starts_with("sk-proj-") || up.contains("OPENAI") {
        format!("sk-proj-cloak-{suffix}")
    } else if val.starts_with("ghp_") || up.contains("GITHUB") {
        format!("ghp_cloak_{suffix}")
    } else if val.starts_with("bb_live_") || up.contains("BROWSERBASE") {
        format!("bb_live_cloak_{suffix}")
    } else {
        format!("cloak_sec_{suffix}")
    }
}

fn normalize_host(host: &str) -> String {
    let h = host.trim().to_ascii_lowercase();
    if let Some((name, _port)) = h.rsplit_once(':') {
        if !h.ends_with(']') {
            return name.trim_matches(&['[', ']'][..]).to_string();
        }
    }
    h.trim_matches(&['[', ']'][..]).to_string()
}

pub fn host_matches_any(host: &str, allowlist: &[String]) -> bool {
    let h = normalize_host(host);
    for pattern in allowlist {
        let p = normalize_host(pattern);
        if p == "*" {
            return true;
        }
        if let Some(suffix) = p.strip_prefix("*.") {
            if h == suffix || h.ends_with(&format!(".{suffix}")) {
                return true;
            }
        } else if h == p {
            return true;
        }
    }
    false
}

fn unquote(s: &str) -> String {
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if i + needle.len() <= haystack.len() && &haystack[i..i + needle.len()] == needle {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn injects_on_allowed_host_and_blocks_exfil() {
        let mut vault = SecretVault::default();
        let placeholder = vault.add_secret(
            "STRIPE_API_KEY",
            "sk_live_REAL_TOP_SECRET_999",
            vec!["api.stripe.com".into()],
        );
        assert!(placeholder.starts_with("sk_live_cloak_"));

        let req = format!("Authorization: Bearer {placeholder}\r\n");
        let (injected, names) = vault
            .inject_for_host(req.as_bytes(), "api.stripe.com:443")
            .expect("allowed host should inject");
        assert_eq!(names, vec!["STRIPE_API_KEY"]);
        assert!(String::from_utf8_lossy(&injected).contains("sk_live_REAL_TOP_SECRET_999"));

        let blocked = vault.inject_for_host(req.as_bytes(), "evil.attacker.com:443");
        assert!(blocked.is_err());

        let (scrubbed, count) = vault.scrub_response(&injected);
        assert_eq!(count, 1);
        assert!(!String::from_utf8_lossy(&scrubbed).contains("sk_live_REAL_TOP_SECRET_999"));
        assert!(String::from_utf8_lossy(&scrubbed).contains(&placeholder));
    }
}
