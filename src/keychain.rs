use crate::secrets::{check_exact_host, config_dir, infer_allowed_hosts, looks_like_secret, SecretVault};
use anyhow::{bail, Context, Result};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const SECURITY: &str = "/usr/bin/security";
const SECRET_SERVICE: &str = "cloak.secret";
const UNLOCK_SERVICE: &str = "cloak.keychain-password";

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct KeychainIndex {
    /// Maps ENV_NAME -> allowed hostnames (NEVER stores secret values!)
    pub entries: BTreeMap<String, Vec<String>>,
}

fn private_dir() -> Result<PathBuf> {
    let dir = config_dir()?;
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn index_path() -> Result<PathBuf> {
    Ok(private_dir()?.join("keychain-index.json"))
}

/// Secrets live in Cloak's own keychain file, not the login keychain. macOS reads that file
/// inside the asking process, so sealing its folder keeps a sandboxed agent out. The login
/// keychain holds only the unlock password, which is useless without the file.
fn keychain_path() -> Result<PathBuf> {
    Ok(private_dir()?.join("cloak.keychain-db"))
}

fn quote(s: &str) -> Result<String> {
    if s.contains(['\n', '\r', '\0']) {
        bail!("Secret names and values must be a single line");
    }
    Ok(format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
}

/// Run `security` commands over stdin, so no value ever appears in a process list.
fn security_script(script: &str) -> Result<()> {
    let mut child = Command::new(SECURITY)
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("Failed to launch /usr/bin/security")?;
    child
        .stdin
        .take()
        .context("No stdin for /usr/bin/security")?
        .write_all(script.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!("Keychain command failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

fn find(service: &str, account: &str, keychain: Option<&Path>) -> Result<Option<String>> {
    let mut cmd = Command::new(SECURITY);
    cmd.args(["find-generic-password", "-s", service, "-a", account, "-w"]);
    cmd.args(keychain);
    let out = cmd.output().context("Failed to read from macOS Keychain")?;
    if !found(&out, account)? {
        return Ok(None);
    }
    let val = String::from_utf8_lossy(&out.stdout)
        .trim_end_matches(['\r', '\n'])
        .to_string();
    Ok((!val.is_empty()).then_some(val))
}

/// Only "not found" counts as absent. A locked or refused keychain is an error.
fn found(out: &std::process::Output, account: &str) -> Result<bool> {
    const NOT_FOUND: i32 = 44;
    match out.status.code() {
        Some(0) => Ok(true),
        Some(NOT_FOUND) => Ok(false),
        _ => bail!("Could not check {account} in your keychain: {}", String::from_utf8_lossy(&out.stderr).trim()),
    }
}

fn has_old_copy(key: &str) -> Result<bool> {
    let out = Command::new(SECURITY)
        .args(["find-generic-password", "-s", SECRET_SERVICE, "-a", key])
        .output()
        .context("Failed to read from macOS Keychain")?;
    found(&out, key)
}

/// Unlock Cloak's keychain, creating it on first use.
fn unlock() -> Result<PathBuf> {
    let path = keychain_path()?;
    let file = quote(path.to_str().context("Keychain path is not UTF-8")?)?;
    let password = match find(UNLOCK_SERVICE, "cloak", None)? {
        Some(p) => p,
        None if path.exists() => bail!("The password for {} is missing from your login keychain", path.display()),
        None => {
            let p: String = rand::rngs::OsRng
                .sample_iter(&rand::distributions::Alphanumeric)
                .take(40)
                .map(char::from)
                .collect();
            security_script(&format!("add-generic-password -s {UNLOCK_SERVICE} -a cloak -w {p}\n"))?;
            p
        }
    };
    if !path.exists() {
        security_script(&format!("create-keychain -p {password} {file}\n"))?;
    }
    security_script(&format!("unlock-keychain -p {password} {file}\n"))?;
    Ok(path)
}

fn lock(path: &Path) {
    let _ = Command::new(SECURITY).arg("lock-keychain").arg(path).output();
}

/// v0.3.0 kept secrets in the login keychain, where a sandboxed agent can read them.
fn purge_old_copy(key: &str) -> Result<()> {
    if !has_old_copy(key)? {
        return Ok(());
    }
    let _ = Command::new(SECURITY)
        .args(["delete-generic-password", "-s", SECRET_SERVICE, "-a", key])
        .output();
    if has_old_copy(key)? {
        bail!("An old copy of {key} is still in your login keychain, where an agent can read it. Delete the 'cloak.secret' item in Keychain Access");
    }
    Ok(())
}

/// Move a v0.3.0 secret into Cloak's keychain, keeping only its exact hosts.
fn migrate(key: &str, value: &str, hosts: &[String]) -> Result<()> {
    let (exact, dropped): (Vec<_>, Vec<_>) = hosts.iter().cloned().partition(|h| check_exact_host(h).is_ok());
    store(key, value, exact)?;
    if !dropped.is_empty() {
        eprintln!("[cloak] {key} is no longer allowed for {}: list exact hosts in your policy.toml", dropped.join(", "));
    }
    eprintln!("[cloak] moved {key} from your login keychain to Cloak's keychain");
    Ok(())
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

pub fn set_secret(key: &str, value: &str, allowed_hosts: Vec<String>) -> Result<Vec<String>> {
    if key.trim().is_empty() || value.is_empty() {
        bail!("Secret key and value must be non-empty");
    }
    for host in &allowed_hosts {
        check_exact_host(host)?;
    }
    let hosts = if allowed_hosts.is_empty() {
        infer_allowed_hosts(key, value)
    } else {
        allowed_hosts
    };
    store(key, value, hosts)
}

/// Save exactly these hosts. An empty list means the secret may not be sent anywhere.
fn store(key: &str, value: &str, hosts: Vec<String>) -> Result<Vec<String>> {
    let (account, secret) = (quote(key)?, quote(value)?);
    let mut idx = load_index()?;

    let path = unlock()?;
    let file = quote(path.to_str().context("Keychain path is not UTF-8")?)?;
    let stored = security_script(&format!(
        "add-generic-password -U -s {SECRET_SERVICE} -a {account} -w {secret} {file}\n"
    ))
    .and_then(|()| find(SECRET_SERVICE, key, Some(&path)));
    lock(&path);
    if stored?.as_deref() != Some(value) {
        bail!("Keychain did not store {key} correctly");
    }

    idx.entries.insert(key.to_string(), hosts.clone());
    save_index(&idx)?;
    purge_old_copy(key)?;
    Ok(hosts)
}

pub fn delete_secret(key: &str) -> Result<bool> {
    let mut idx = load_index()?;
    if idx.entries.remove(key).is_none() {
        return Ok(false);
    }
    let path = unlock()?;
    let _ = Command::new(SECURITY)
        .args(["delete-generic-password", "-s", SECRET_SERVICE, "-a", key])
        .arg(&path)
        .output();
    let left = find(SECRET_SERVICE, key, Some(&path));
    lock(&path);
    if left?.is_some() {
        bail!("Keychain did not delete {key}");
    }
    purge_old_copy(key)?;
    save_index(&idx)?;
    Ok(true)
}

pub fn load_into_vault(vault: &mut SecretVault) -> Result<usize> {
    let mut idx = load_index()?;
    if idx.entries.is_empty() {
        return Ok(0);
    }
    for (key, hosts) in &idx.entries {
        if has_old_copy(key)? {
            let path = unlock()?;
            let current = find(SECRET_SERVICE, key, Some(&path));
            lock(&path);
            match current? {
                Some(_) => purge_old_copy(key)?,
                None => {
                    let old = find(SECRET_SERVICE, key, None)?.with_context(|| format!("The old copy of {key} is empty"))?;
                    migrate(key, &old, hosts)?
                }
            }
        }
    }
    idx = load_index()?;
    let path = unlock()?;
    let mut loaded = 0usize;
    for (key, hosts) in idx.entries {
        if vault.entries.iter().any(|e| e.env_name == key) {
            continue;
        }
        match find(SECRET_SERVICE, &key, Some(&path)) {
            Ok(Some(val)) => {
                vault.add_secret(&key, &val, hosts);
                loaded += 1;
            }
            _ => eprintln!("[cloak] {key} is listed but not in Cloak's keychain. Run: cloak secret set {key}"),
        }
    }
    lock(&path);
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
