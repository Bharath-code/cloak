use crate::secrets::{infer_allowed_hosts, looks_like_secret, SecretVault};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const KEYCHAIN_SERVICE: &str = "cloak.secret";

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct KeychainIndex {
    /// Maps ENV_NAME -> allowed hostnames (NEVER stores secret values!)
    pub entries: BTreeMap<String, Vec<String>>,
}

fn index_path() -> Result<PathBuf> {
    let base = dirs::config_dir().ok_or_else(|| anyhow!("Could not locate config directory"))?;
    let dir = base.join("cloak");
    fs::create_dir_all(&dir)?;
    Ok(dir.join("keychain-index.json"))
}

pub fn load_index() -> Result<KeychainIndex> {
    let p = index_path()?;
    if !p.exists() {
        return Ok(KeychainIndex::default());
    }
    let raw = fs::read_to_string(&p)?;
    let idx: KeychainIndex = serde_json::from_str(&raw)
        .with_context(|| format!("Failed to parse {}", p.display()))?;
    Ok(idx)
}

fn save_index(idx: &KeychainIndex) -> Result<()> {
    let p = index_path()?;
    let json = serde_json::to_string_pretty(idx)?;
    fs::write(&p, json)?;
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Store a secret in macOS Keychain via `security -i` stdin so the real value NEVER appears in `ps` args.
pub fn set_secret(key: &str, value: &str, allowed_hosts: Vec<String>) -> Result<Vec<String>> {
    if key.trim().is_empty() || value.is_empty() {
        return Err(anyhow!("Secret key and value must be non-empty"));
    }
    if !cfg!(target_os = "macos") {
        return Err(anyhow!("macOS Keychain custody is only supported on macOS"));
    }

    let hosts = if allowed_hosts.is_empty() {
        infer_allowed_hosts(key, value)
    } else {
        allowed_hosts
    };

    // Pass command through stdin to `/usr/bin/security -i` to keep secret out of process argv
    let escaped_val = value.replace('\\', "\\\\").replace('"', "\\\"");
    let escaped_key = key.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!(
        "add-generic-password -U -s \"{KEYCHAIN_SERVICE}\" -a \"{escaped_key}\" -w \"{escaped_val}\"\n"
    );

    let mut child = Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("Failed to launch /usr/bin/security")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!("Keychain store failed: {}", err.trim()));
    }

    let mut idx = load_index()?;
    idx.entries.insert(key.to_string(), hosts.clone());
    save_index(&idx)?;
    Ok(hosts)
}

pub fn get_secret_value(key: &str) -> Result<Option<String>> {
    if !cfg!(target_os = "macos") {
        return Ok(None);
    }
    let output = Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", key, "-w"])
        .output()
        .context("Failed to read from macOS Keychain")?;

    if !output.status.success() {
        return Ok(None);
    }
    let val = String::from_utf8_lossy(&output.stdout)
        .trim_end_matches(&['\r', '\n'][..])
        .to_string();
    if val.is_empty() {
        Ok(None)
    } else {
        Ok(Some(val))
    }
}

pub fn delete_secret(key: &str) -> Result<bool> {
    if !cfg!(target_os = "macos") {
        return Err(anyhow!("macOS Keychain custody is only supported on macOS"));
    }
    let _ = Command::new("/usr/bin/security")
        .args(["delete-generic-password", "-s", KEYCHAIN_SERVICE, "-a", key])
        .output();

    let mut idx = load_index()?;
    let removed = idx.entries.remove(key).is_some();
    save_index(&idx)?;
    Ok(removed)
}

pub fn load_into_vault(vault: &mut SecretVault) -> Result<usize> {
    let idx = load_index()?;
    let mut loaded = 0usize;
    for (key, hosts) in idx.entries {
        if vault.entries.iter().any(|e| e.env_name == key) {
            continue;
        }
        if let Some(val) = get_secret_value(&key)? {
            vault.add_secret(&key, &val, hosts);
            loaded += 1;
        }
    }
    Ok(loaded)
}

pub fn import_env_file(env_path: &Path) -> Result<Vec<(String, Vec<String>)>> {
    let content = fs::read_to_string(env_path)
        .with_context(|| format!("Failed to read {}", env_path.display()))?;
    let mut imported = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cleaned = trimmed.strip_prefix("export ").unwrap_or(trimmed);
        let Some((raw_k, raw_v)) = cleaned.split_once('=') else {
            continue;
        };
        let key = raw_k.trim();
        let val = raw_v
            .trim()
            .trim_matches('"')
            .trim_matches('\'');
        if !key.is_empty() && !val.is_empty() && looks_like_secret(key, val) {
            let hosts = set_secret(key, val, Vec::new())?;
            imported.push((key.to_string(), hosts));
        }
    }
    Ok(imported)
}
