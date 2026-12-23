use crate::secrets::looks_like_secret;
use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

struct Finding {
    category: &'static str,
    location: String,
    count: usize,
    detail: String,
    severity: &'static str,
}

pub fn run_audit(dir: &Path) -> Result<()> {
    let start = Instant::now();
    let mut findings: Vec<Finding> = Vec::new();
    let mut total_exposed = 0usize;

    // 1. Scan workspace .env* files (never printing values)
    for name in [
        ".env",
        ".env.local",
        ".env.development",
        ".env.production",
        ".env.staging",
    ] {
        let p = dir.join(name);
        if p.is_file() {
            let count = count_env_secrets(&p);
            if count > 0 {
                total_exposed += count;
                findings.push(Finding {
                    category: "Workspace .env",
                    location: p.display().to_string(),
                    count,
                    detail: format!("{count} plaintext secret variable(s) readable by local agents"),
                    severity: "CRITICAL",
                });
            }
        }
    }

    // 2. Scan standard home credential locations (existence + safe key counts only)
    if let Some(home) = dirs::home_dir() {
        // SSH private keys
        let ssh_dir = home.join(".ssh");
        if ssh_dir.is_dir() {
            let mut key_count = 0usize;
            if let Ok(entries) = fs::read_dir(&ssh_dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_file() {
                        if let Ok(head) = read_first_bytes(&p, 64) {
                            if head.contains("PRIVATE KEY") {
                                key_count += 1;
                            }
                        }
                    }
                }
            }
            if key_count > 0 {
                total_exposed += key_count;
                findings.push(Finding {
                    category: "SSH Keys",
                    location: "~/.ssh".into(),
                    count: key_count,
                    detail: format!("{key_count} private SSH key(s) readable by default sandboxes"),
                    severity: "CRITICAL",
                });
            }
        }

        // Known credential files
        let checks: [(&str, &str, &str, &str); 8] = [
            (
                "AWS Credentials",
                ".aws/credentials",
                "AWS access key profile file readable on disk",
                "CRITICAL",
            ),
            (
                "GitHub CLI Auth",
                ".config/gh/hosts.yml",
                "GitHub CLI OAuth/token store readable on disk",
                "HIGH",
            ),
            (
                "Kubernetes Config",
                ".kube/config",
                "Cluster client certs/tokens readable on disk",
                "CRITICAL",
            ),
            (
                "Google Cloud Auth",
                ".config/gcloud/credentials.db",
                "GCloud credential database readable on disk",
                "HIGH",
            ),
            (
                "Docker Auth",
                ".docker/config.json",
                "Registry auth config readable on disk",
                "MEDIUM",
            ),
            (
                "npm Token",
                ".npmrc",
                "Package registry auth file present",
                "MEDIUM",
            ),
            (
                "netrc Secrets",
                ".netrc",
                "Plaintext host credentials readable on disk",
                "HIGH",
            ),
            (
                "Shell Local Exports",
                ".config/zsh/local.zsh",
                "Exported API key(s) in shell startup config",
                "HIGH",
            ),
        ];

        for (cat, rel, desc, sev) in checks {
            let p = home.join(rel);
            if p.is_file() {
                let count = if rel.ends_with(".zsh") {
                    count_env_secrets(&p).max(1)
                } else {
                    1
                };
                total_exposed += count;
                findings.push(Finding {
                    category: cat,
                    location: format!("~/{rel}"),
                    count,
                    detail: desc.to_string(),
                    severity: sev,
                });
            }
        }

        // Check active environment variables inherited by child agents
        let env_secret_count = std::env::vars()
            .filter(|(k, v)| looks_like_secret(k, v))
            .count();
        if env_secret_count > 0 {
            total_exposed += env_secret_count;
            findings.push(Finding {
                category: "Shell Environment",
                location: "process env".into(),
                count: env_secret_count,
                detail: format!(
                    "{env_secret_count} live secret env var(s) inherited by every spawned agent"
                ),
                severity: "HIGH",
            });
        }
    }

    let elapsed_ms = start.elapsed().as_millis();

    println!("\x1b[1;36mCloak Local Agent Exposure Audit\x1b[0m  ({elapsed_ms} ms)");
    println!("Workspace: {}", dir.display());
    println!();

    if findings.is_empty() {
        println!("\x1b[32mNo exposed local credential files detected.\x1b[0m");
        return Ok(());
    }

    println!(
        "\x1b[1;31mEXPOSED: {total_exposed} credential artifact(s) across {} surface(s) are readable by an unshielded coding agent.\x1b[0m",
        findings.len()
    );
    println!();
    println!(
        "{:<10} {:<20} {:<26} {}",
        "SEVERITY", "CATEGORY", "LOCATION", "DETAILS"
    );
    println!("{}", "-".repeat(86));
    for f in &findings {
        let color = match f.severity {
            "CRITICAL" => "\x1b[31m",
            "HIGH" => "\x1b[33m",
            _ => "\x1b[36m",
        };
        println!(
            "{color}{:<10}\x1b[0m {:<20} {:<26} {} (count: {})",
            f.severity, f.category, f.location, f.detail, f.count
        );
    }

    println!();
    println!("\x1b[1mWhy default write-only sandboxes miss this:\x1b[0m");
    println!("  Most local sandboxes restrict file writes but still permit reads to ~/.ssh, ~/.aws, and .env.");
    println!("  Any indirect prompt injection can read those files and curl them to an external host.");
    println!();
    println!("\x1b[1;32mFix in 1 command:\x1b[0m");
    println!("  cloak run claude        # Run Claude Code with zero-secret injection + Seatbelt read-seal");
    println!("  cloak demo-attack       # Watch Cloak block a live exfiltration attack in 1 second");
    Ok(())
}

fn count_env_secrets(path: &PathBuf) -> usize {
    let Ok(content) = fs::read_to_string(path) else {
        return 0;
    };
    let mut count = 0;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cleaned = trimmed.strip_prefix("export ").unwrap_or(trimmed);
        if let Some((k, v)) = cleaned.split_once('=') {
            if !v.trim().is_empty() && looks_like_secret(k.trim(), v.trim()) {
                count += 1;
            }
        }
    }
    count
}

fn read_first_bytes(path: &Path, max: usize) -> Result<String> {
    use std::io::Read;
    let mut f = fs::File::open(path)?;
    let mut buf = vec![0u8; max];
    let n = f.read(&mut buf)?;
    buf.truncate(n);
    Ok(String::from_utf8_lossy(&buf).to_string())
}
