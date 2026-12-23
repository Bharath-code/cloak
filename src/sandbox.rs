use anyhow::{Context, Result};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

/// Home-relative credential locations an agent may neither read nor modify.
const SEALED_HOME: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".azure",
    ".config/gh",
    ".config/gcloud",
    ".config/git/credentials",
    ".config/zsh/local.zsh",
    ".docker/config.json",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".terraform.d/credentials.tfrc.json",
    ".git-credentials",
    ".vault-token",
    ".pgpass",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".zsh_history",
    ".zsh_sessions",
    ".bash_history",
    ".bash_sessions",
    ".python_history",
    ".node_repl_history",
    ".psql_history",
    ".local/share/fish/fish_history",
];

/// Readable, but not writable: anything here would later run outside the sandbox.
const WRITE_PROTECTED_HOME: &[&str] = &[
    "Library/LaunchAgents",
    ".config/zsh",
    ".config/fish",
    ".config/git",
    ".gitconfig",
    ".claude/settings.json",
    ".codex/config.toml",
    ".codex/hooks.json",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".zlogout",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
];

/// Every env file at any depth. Templates are re-allowed because they hold no secrets.
const ENV_FILES: &str = r##"(deny file-read* file-write* (regex #"/\.[eE][nN][vV]([rR][cC])?(\.[^/]*)?$"))
(allow file-read* file-write* (regex #"/\.env\.(example|sample|template|dist|defaults)$"))
"##;

/// Block the ways a process can ask something outside the sandbox to act for it,
/// or look into the Cloak parent process, which holds the real values.
const NO_ESCAPE: &str = r#"(deny job-creation)
(deny appleevent-send)
(deny lsopen)
(deny mach-lookup (global-name "com.apple.nsurlsessiond"))
(deny mach-priv-task-port)
(deny file-ioctl (ioctl-command TIOCSTI))
(deny process-info* (target others))
(allow process-info* (target same-sandbox))
"#;

#[derive(Default)]
pub struct SealOptions {
    pub proxy_port: u16,
    pub deny_read: Vec<PathBuf>,
    pub deny_write: Vec<PathBuf>,
    pub local_ports: Vec<u16>,
    pub unix_sockets: Vec<PathBuf>,
}

/// Real locations behind every symlink at or below `path`, as in a dotfiles repo.
fn link_targets(path: &Path, home: &Path, seen: &mut BTreeSet<PathBuf>) {
    let Ok(meta) = fs::symlink_metadata(path) else { return };
    if meta.is_symlink() {
        // A link to the home folder or above would block everything, so it is skipped.
        let Ok(real) = fs::canonicalize(path) else { return };
        let real_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
        if !real_home.starts_with(&real) && seen.insert(real.clone()) {
            link_targets(&real, home, seen);
        }
    } else if meta.is_dir() {
        for entry in fs::read_dir(path).into_iter().flatten().flatten() {
            link_targets(&entry.path(), home, seen);
        }
    }
}

/// Shell startup files where someone exported one of `secrets` in plain text.
pub fn shell_files_holding<'a>(secrets: impl Iterator<Item = &'a str>) -> Result<Vec<PathBuf>> {
    let secrets: Vec<&str> = secrets.filter(|s| s.len() >= 8).collect();
    let home = dirs::home_dir().context("Could not locate home directory")?;
    let mut files: Vec<PathBuf> = WRITE_PROTECTED_HOME.iter().map(|r| home.join(r)).collect();
    for dir in files.clone() {
        files.extend(fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()));
    }
    files.retain(|f| {
        fs::read(f).is_ok_and(|data| {
            let text = String::from_utf8_lossy(&data);
            secrets.iter().any(|s| text.contains(s))
        })
    });
    Ok(files)
}

pub struct SeatbeltProfile {
    file: NamedTempFile,
    pub sealed_count: usize,
}

impl SeatbeltProfile {
    pub fn create(opts: &SealOptions) -> Result<Self> {
        let home = dirs::home_dir().context("Could not locate home directory")?;
        let mut sealed: Vec<PathBuf> = SEALED_HOME.iter().map(|r| home.join(r)).collect();
        sealed.push(crate::secrets::config_dir()?);
        sealed.extend(opts.deny_read.iter().cloned());

        let mut frozen: Vec<PathBuf> = WRITE_PROTECTED_HOME.iter().map(|r| home.join(r)).collect();
        frozen.extend(std::env::current_exe());
        frozen.extend(opts.deny_write.iter().cloned());

        for list in [&mut sealed, &mut frozen] {
            let mut seen = BTreeSet::new();
            list.iter().for_each(|p| link_targets(p, &home, &mut seen));
            list.extend(seen);
        }

        let mut sb = String::from("(version 1)\n(allow default)\n");
        sb.push_str(ENV_FILES);
        for p in both_names(&sealed)? {
            sb.push_str(&format!("(deny file-read* file-write* (subpath {}))\n", quote(&p)?));
        }
        for p in both_names(&frozen)? {
            sb.push_str(&format!("(deny file-write* (subpath {}))\n", quote(&p)?));
        }
        // Seatbelt matches the current path, so moving or cloning a parent folder would undo the seal.
        let mut parents = BTreeSet::new();
        for p in both_names(&sealed)?.iter().chain(&both_names(&frozen)?) {
            parents.extend(p.ancestors().skip(1).map(Path::to_path_buf));
        }
        for p in parents {
            sb.push_str(&format!("(deny file-write-unlink file-clone (literal {}))\n", quote(&p)?));
        }
        sb.push_str(NO_ESCAPE);

        sb.push_str("(deny network-outbound)\n");
        for port in std::iter::once(&opts.proxy_port).chain(&opts.local_ports) {
            sb.push_str(&format!("(allow network-outbound (remote ip \"localhost:{port}\"))\n"));
        }
        for p in both_names(&opts.unix_sockets)? {
            sb.push_str(&format!(
                "(allow network-outbound (remote unix-socket (path-literal {})))\n",
                quote(&p)?
            ));
        }

        let mut file = tempfile::Builder::new()
            .prefix("cloak-seatbelt-")
            .suffix(".sb")
            .tempfile()
            .context("Failed to create Seatbelt profile file")?;
        std::io::Write::write_all(&mut file, sb.as_bytes())?;
        Ok(Self { file, sealed_count: sealed.len() })
    }

    pub fn path(&self) -> &Path {
        self.file.path()
    }
}

pub fn seatbelt_available() -> bool {
    cfg!(target_os = "macos") && Path::new("/usr/bin/sandbox-exec").exists()
}

/// A path and, when it is a symlink, its target. Works for paths that do not exist yet.
fn both_names(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut out = BTreeSet::new();
    for p in paths {
        let abs = std::path::absolute(expand_tilde(p))?;
        if let (Some(dir), Some(name)) = (abs.parent(), abs.file_name()) {
            out.insert(resolve(dir).join(name));
        }
        out.insert(resolve(&abs));
    }
    Ok(out.into_iter().collect())
}

fn resolve(p: &Path) -> PathBuf {
    if let Ok(real) = fs::canonicalize(p) {
        return real;
    }
    match (p.parent(), p.file_name()) {
        (Some(dir), Some(name)) => resolve(dir).join(name),
        _ => p.to_path_buf(),
    }
}

/// Fail closed on a path that cannot be written into the profile exactly.
fn quote(p: &Path) -> Result<String> {
    let s = p
        .to_str()
        .with_context(|| format!("Cannot seal non-UTF-8 path {}", p.display()))?;
    Ok(format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
}

fn expand_tilde(path: &Path) -> PathBuf {
    match (path.strip_prefix("~"), dirs::home_dir()) {
        (Ok(rest), Some(home)) => home.join(rest),
        _ => path.to_path_buf(),
    }
}
