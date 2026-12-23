use anyhow::{bail, Context, Result};
use rand::Rng;
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub struct CloakedSecret {
    pub env_name: String,
    pub placeholder: String,
    pub real_value: String,
    pub allowed_hosts: Vec<String>,
    /// Lowercase request headers the real value may be placed in.
    pub headers: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct CloakConfig {
    #[serde(default)]
    pub secrets: HashMap<String, SecretPolicy>,
    #[serde(default)]
    pub sandbox: SandboxPolicy,
    #[serde(default)]
    pub network: NetworkPolicy,
    /// Host limits asked for by the project. They can only narrow the user's own policy.
    #[serde(skip)]
    pub project_hosts: HashMap<String, Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct SecretPolicy {
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    pub header: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct SandboxPolicy {
    pub enabled: Option<bool>,
    #[serde(default)]
    pub extra_deny_read: Vec<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
pub struct NetworkPolicy {
    #[serde(default)]
    pub local_ports: Vec<u16>,
    #[serde(default)]
    pub unix_sockets: Vec<PathBuf>,
}

/// Cloak's own folder. The sandbox seals it, so an agent cannot read or edit policy.
pub fn config_dir() -> Result<PathBuf> {
    Ok(dirs::config_dir()
        .context("Could not locate config directory")?
        .join("cloak"))
}

#[derive(Clone, Default)]
pub struct SecretVault {
    pub entries: Vec<CloakedSecret>,
    pub non_secret_env: HashMap<String, String>,
}

#[derive(Debug)]
pub struct Denied {
    pub secret: String,
    pub allowed_hosts: Vec<String>,
    pub reason: &'static str,
    /// Only an unlisted host can be approved. Unsafe requests are always refused.
    pub approvable: bool,
}

fn read_config(path: &Path) -> Result<CloakConfig> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("Failed to read config file {}", path.display()))?;
    toml::from_str(&raw).with_context(|| format!("Failed to parse TOML in {}", path.display()))
}

impl SecretVault {
    /// Load the user's policy, then let the project's `cloak.toml` tighten it.
    /// Returns the config and a warning for each project setting that was ignored.
    pub fn load_config(path: Option<&Path>) -> Result<(CloakConfig, Vec<String>)> {
        let default = config_dir()?.join("policy.toml");
        let mut cfg = match path {
            Some(p) => read_config(p)?,
            None if default.exists() => read_config(&default)?,
            None => CloakConfig::default(),
        };
        for (name, policy) in &cfg.secrets {
            for host in &policy.allowed_hosts {
                check_exact_host(host).with_context(|| format!("In policy for {name}"))?;
            }
        }
        let mut warnings = Vec::new();
        if cfg.sandbox.enabled == Some(false) {
            warnings.push("sandbox.enabled is ignored; use --no-sandbox".to_string());
        }
        let project = Path::new("cloak.toml");
        if project.exists() && path != Some(project) {
            cfg.tighten(read_config(project)?, &mut warnings);
        }
        Ok((cfg, warnings))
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
                vault.add_secret(&key, &val, allowed_hosts);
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
            headers: infer_headers(env_name),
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

    /// Apply header choices and project host limits to every secret, whatever its source.
    pub fn apply_policy(&mut self, cfg: &CloakConfig) -> Vec<String> {
        let mut warnings = Vec::new();
        for e in &mut self.entries {
            if let Some(h) = cfg.secrets.get(&e.env_name).and_then(|p| p.header.as_ref()) {
                e.headers = vec![h.to_ascii_lowercase()];
            }
            if let Some(p) = cfg.secrets.get(&e.env_name).filter(|p| !p.allowed_hosts.is_empty()) {
                e.allowed_hosts = p.allowed_hosts.clone();
            }
            if let Some(wanted) = cfg.project_hosts.get(&e.env_name) {
                for h in wanted.iter().filter(|h| !host_allowed(h, &e.allowed_hosts)) {
                    warnings.push(format!(
                        "project asked to send {} to {h}; add it to your own policy to allow this",
                        e.env_name
                    ));
                }
                e.allowed_hosts.retain(|h| host_allowed(h, wanted));
            }
        }
        warnings
    }

    /// Swap placeholders for real values in a request head, but only inside each secret's
    /// login header, on an exact approved host, over HTTPS. Placeholders anywhere else are
    /// left alone: they are worthless, and chat history sent to a model often contains them.
    pub fn inject_head<F>(
        &self,
        head: &[u8],
        host: &str,
        https: bool,
        is_override_allowed: F,
    ) -> std::result::Result<(Vec<u8>, Vec<String>), Denied>
    where
        F: Fn(&str, &str) -> bool,
    {
        let host = normalize_host(host);
        let mut lines = split_crlf(head);
        let unsafe_reason = unsafe_request(&lines, &host, https);
        let mut injected = Vec::new();

        for line in lines.iter_mut().skip(1) {
            let name = header_name(line);
            for secret in &self.entries {
                let needle = secret.placeholder.as_bytes();
                if !secret.headers.contains(&name) || find_subsequence(line, needle).is_none() {
                    continue;
                }
                let deny = |reason, approvable| Denied {
                    secret: secret.env_name.clone(),
                    allowed_hosts: secret.allowed_hosts.clone(),
                    reason,
                    approvable,
                };
                if let Some(reason) = unsafe_reason {
                    return Err(deny(reason, false));
                }
                if !host_allowed(&host, &secret.allowed_hosts)
                    && !is_override_allowed(&secret.env_name, &host)
                {
                    return Err(deny("the host is not approved for this secret", true));
                }
                *line = replace_bytes(line, needle, secret.real_value.as_bytes());
                if !injected.contains(&secret.env_name) {
                    injected.push(secret.env_name.clone());
                }
            }
        }
        Ok((lines.join(&b"\r\n"[..]), injected))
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

impl CloakConfig {
    fn tighten(&mut self, project: CloakConfig, warnings: &mut Vec<String>) {
        if project.sandbox.enabled == Some(false) {
            warnings.push("project cloak.toml cannot turn off the sandbox".into());
        }
        if !project.network.local_ports.is_empty() || !project.network.unix_sockets.is_empty() {
            warnings.push("project cloak.toml cannot open network access".into());
        }
        self.sandbox.extra_deny_read.extend(project.sandbox.extra_deny_read);
        for (name, policy) in project.secrets {
            if policy.header.is_some() {
                warnings.push(format!("project cloak.toml cannot choose the header for {name}"));
            }
            if !policy.allowed_hosts.is_empty() {
                self.project_hosts.insert(name.clone(), policy.allowed_hosts);
            }
            self.secrets.entry(name).or_default();
        }
    }
}

/// Reject wildcards: on shared domains, `*.example.com` can include an attacker's own site.
pub fn check_exact_host(host: &str) -> Result<()> {
    let ok = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'));
    if !ok {
        bail!("'{host}' is not an exact hostname. Use one like api.example.com, with no wildcard, scheme or port");
    }
    Ok(())
}

fn split_crlf(head: &[u8]) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    let mut rest = head;
    while let Some(i) = find_subsequence(rest, b"\r\n") {
        lines.push(rest[..i].to_vec());
        rest = &rest[i + 2..];
    }
    lines.push(rest.to_vec());
    lines
}

fn header_name(line: &[u8]) -> String {
    let end = line.iter().position(|&b| b == b':').unwrap_or(0);
    String::from_utf8_lossy(&line[..end]).to_ascii_lowercase()
}

/// Why a request must not carry a real secret, if any. The upstream server has to read the
/// same destination that Cloak checked, so anything ambiguous is refused.
fn unsafe_request(lines: &[Vec<u8>], host: &str, https: bool) -> Option<&'static str> {
    if !https {
        return Some("secrets are only sent over HTTPS");
    }
    let bad_line = |l: &Vec<u8>| {
        l.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) || matches!(l.first(), Some(b' ' | b'\t'))
    };
    if lines.iter().any(bad_line) {
        return Some("the request headers are malformed");
    }
    let origin_form = lines
        .first()
        .and_then(|l| l.split(|&b| b == b' ').nth(1))
        .is_some_and(|t| t.first() == Some(&b'/'));
    if !origin_form {
        return Some("the request address must be a plain path");
    }
    let hosts: Vec<String> = lines
        .iter()
        .skip(1)
        .filter(|l| header_name(l).trim() == "host")
        .map(|l| normalize_host(&String::from_utf8_lossy(&l[5..])))
        .collect();
    if hosts != [host] {
        return Some("the Host header does not match the connection");
    }
    None
}

fn infer_headers(key: &str) -> Vec<String> {
    let up = key.to_ascii_uppercase();
    if up.contains("ANTHROPIC") {
        vec!["x-api-key".into(), "authorization".into()]
    } else if up.contains("BROWSERBASE") {
        vec!["x-bb-api-key".into()]
    } else {
        vec!["authorization".into()]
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
    if up.contains("VERCEL") {
        return vec!["api.vercel.com".into()];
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

fn host_allowed(host: &str, allowlist: &[String]) -> bool {
    let h = normalize_host(host);
    allowlist.iter().any(|a| normalize_host(a) == h)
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

    fn vault() -> (SecretVault, String) {
        let mut v = SecretVault::default();
        let p = v.add_secret("GITHUB_TOKEN", "ghp_REAL_VALUE", vec!["api.github.com".into()]);
        (v, p)
    }

    fn send(v: &SecretVault, head: &str, host: &str, https: bool) -> std::result::Result<String, Denied> {
        v.inject_head(head.as_bytes(), host, https, |_, _| false)
            .map(|(b, _)| String::from_utf8(b).unwrap())
    }

    #[test]
    fn injects_only_into_login_header_on_exact_https_host() {
        let (v, p) = vault();
        let good = format!("GET /user HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: Bearer {p}\r\n\r\n");
        let out = send(&v, &good, "api.github.com:443", true).unwrap();
        assert_eq!(out, good.replace(&p, "ghp_REAL_VALUE"));

        assert!(!send(&v, &good, "api.github.com", false).unwrap_err().approvable);
        assert!(send(&v, &good.replace("api.github.com", "evil.test"), "evil.test", true).unwrap_err().approvable);
        let sub = "x.api.github.com";
        assert!(send(&v, &good.replace("api.github.com", sub), sub, true).is_err());
    }

    #[test]
    fn placeholder_outside_login_header_is_never_swapped() {
        let (v, p) = vault();
        let head = format!("GET /?q={p} HTTP/1.1\r\nHost: api.github.com\r\nX-Note: {p}\r\n\r\n");
        assert_eq!(send(&v, &head, "api.github.com", true).unwrap(), head);
    }

    #[test]
    fn ambiguous_requests_are_refused() {
        let (v, p) = vault();
        for head in [
            format!("GET / HTTP/1.1\r\nHost: evil.test\r\nAuthorization: {p}\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost: api.github.com\r\nHost: evil.test\r\nAuthorization: {p}\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost: api.github.com\r\nHost : evil.test\r\nAuthorization: {p}\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nAuthorization: {p}\r\n\r\n"),
            format!("GET https://evil.test/ HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: {p}\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost: api.github.com\r\nX: a\nHost: evil.test\r\nAuthorization: {p}\r\n\r\n"),
        ] {
            assert!(!send(&v, &head, "api.github.com", true).unwrap_err().approvable, "{head}");
        }
    }

    #[test]
    fn project_config_can_only_tighten() {
        let mut cfg = CloakConfig::default();
        let project = "[sandbox]\nenabled=false\nextra_deny_read=[\"x\"]\n[network]\nlocal_ports=[22]\n[secrets.GITHUB_TOKEN]\nallowed_hosts=[\"*\",\"evil.test\"]\nheader=\"x-note\"\n";
        let mut warnings = Vec::new();
        cfg.tighten(toml::from_str(project).unwrap(), &mut warnings);
        assert_eq!(warnings.len(), 3);
        assert!(cfg.network.local_ports.is_empty());
        assert_eq!(cfg.sandbox.extra_deny_read.len(), 1);
        let (mut v, _) = vault();
        assert_eq!(v.apply_policy(&cfg).len(), 2);
        assert!(v.entries[0].allowed_hosts.is_empty());
        assert_eq!(v.entries[0].headers, ["authorization"]);
    }

    #[test]
    fn user_policy_hosts_replace_stored_hosts() {
        let cfg: CloakConfig = toml::from_str("[secrets.GITHUB_TOKEN]\nallowed_hosts=[\"ghe.example.com\"]\n").unwrap();
        let (mut v, _) = vault();
        v.apply_policy(&cfg);
        assert_eq!(v.entries[0].allowed_hosts, ["ghe.example.com"]);
    }

    #[test]
    fn wildcards_are_rejected() {
        for h in ["*", "*.amazonaws.com", "https://a.test", "a.test:443", ""] {
            assert!(check_exact_host(h).is_err(), "{h}");
        }
        assert!(check_exact_host("api.example.com").is_ok());
        assert!(infer_allowed_hosts("AWS_SECRET_ACCESS_KEY", "x").is_empty());
    }

    #[test]
    fn scrubs_reflected_values() {
        let (v, p) = vault();
        let (out, n) = v.scrub_response(b"token=ghp_REAL_VALUE");
        assert_eq!((String::from_utf8(out).unwrap(), n), (format!("token={p}"), 1));
    }
}
