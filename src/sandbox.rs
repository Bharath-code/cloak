use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

pub struct SeatbeltProfile {
    file: NamedTempFile,
    pub sealed_paths: Vec<String>,
}

impl SeatbeltProfile {
    pub fn create(env_files: &[PathBuf], extra_deny_read: &[String]) -> Result<Self> {
        let mut deny_subpaths = Vec::new();
        let mut deny_literals = Vec::new();
        let mut sealed_paths = Vec::new();

        if let Some(home) = dirs::home_dir() {
            for rel in [
                ".ssh",
                ".aws",
                ".gnupg",
                ".kube",
                ".config/gh",
                ".config/gcloud",
                ".docker/config.json",
                ".netrc",
                ".npmrc",
                ".pypirc",
            ] {
                let p = home.join(rel);
                if p.exists() {
                    let canonical = fs::canonicalize(&p).unwrap_or(p);
                    let s = canonical.to_string_lossy().to_string();
                    if canonical.is_dir() {
                        deny_subpaths.push(s.clone());
                    } else {
                        deny_literals.push(s.clone());
                    }
                    sealed_paths.push(format!("~/{rel}"));
                }
            }
        }

        for env_file in env_files {
            if env_file.exists() {
                let canonical = fs::canonicalize(env_file).unwrap_or_else(|_| env_file.clone());
                let s = canonical.to_string_lossy().to_string();
                deny_literals.push(s.clone());
                sealed_paths.push(
                    env_file
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or(s),
                );
            }
        }

        for extra in extra_deny_read {
            let expanded = expand_tilde(extra);
            let p = PathBuf::from(&expanded);
            let canonical = fs::canonicalize(&p).unwrap_or(p);
            let s = canonical.to_string_lossy().to_string();
            if canonical.is_dir() {
                deny_subpaths.push(s);
            } else {
                deny_literals.push(s);
            }
            sealed_paths.push(extra.clone());
        }

        let mut sb = String::from("(version 1)\n(allow default)\n");
        for p in &deny_subpaths {
            sb.push_str(&format!(
                "(deny file-read* (subpath \"{}\"))\n",
                escape_sb(p)
            ));
        }
        for p in &deny_literals {
            sb.push_str(&format!(
                "(deny file-read* (literal \"{}\"))\n",
                escape_sb(p)
            ));
        }

        let mut file = tempfile::Builder::new()
            .prefix("cloak-seatbelt-")
            .suffix(".sb")
            .tempfile()
            .context("Failed to create Seatbelt profile file")?;
        std::io::Write::write_all(&mut file, sb.as_bytes())?;

        Ok(Self { file, sealed_paths })
    }

    pub fn path(&self) -> &Path {
        self.file.path()
    }
}

pub fn seatbelt_available() -> bool {
    cfg!(target_os = "macos") && Path::new("/usr/bin/sandbox-exec").exists()
}

fn escape_sb(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn expand_tilde(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest).to_string_lossy().to_string();
        }
    }
    path.to_string()
}
