use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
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

/// The real location of a path, plus every symlink crossed on the way there.
struct Trail {
    real: PathBuf,
    links: Vec<PathBuf>,
}

/// Follow a path one step at a time. Targets that do not exist yet still resolve.
fn follow(path: &Path) -> Result<Trail> {
    const MAX_LINKS: usize = 64;
    let mut rest = std::path::absolute(expand_tilde(path))?;
    let mut links = Vec::new();
    'restart: loop {
        let mut cur = PathBuf::from("/");
        let mut parts = rest.components();
        while let Some(part) = parts.next() {
            match part {
                Component::ParentDir => {
                    cur.pop();
                }
                Component::Normal(name) => {
                    let next = cur.join(name);
                    if !fs::symlink_metadata(&next).is_ok_and(|m| m.is_symlink()) {
                        cur = next;
                        continue;
                    }
                    if links.len() == MAX_LINKS {
                        bail!("Too many symlinks in {}", path.display());
                    }
                    let target = fs::read_link(&next)
                        .with_context(|| format!("Cannot read the link {}", next.display()))?;
                    rest = cur.join(target).join(parts.as_path());
                    links.push(next);
                    continue 'restart;
                }
                _ => {}
            }
        }
        return Ok(Trail { real: fs::canonicalize(&cur).unwrap_or(cur), links });
    }
}

/// Everything that must be protected so a set of paths cannot be reached or re-pointed.
#[derive(Default)]
struct Guarded {
    real: BTreeSet<PathBuf>,
    links: BTreeSet<PathBuf>,
}

impl Guarded {
    fn collect(paths: &[PathBuf], home: &Path) -> Result<Self> {
        let home = follow(home)?.real;
        let mut out = Self::default();
        for p in paths {
            let trail = follow(p)?;
            out.links.extend(trail.links);
            if out.real.insert(trail.real.clone()) {
                out.links_inside(&trail.real, &home)?;
            }
        }
        Ok(out)
    }

    fn links_inside(&mut self, dir: &Path, home: &Path) -> Result<()> {
        if !dir.is_dir() {
            return Ok(());
        }
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            let kind = entry.file_type()?;
            if kind.is_dir() {
                self.links_inside(&path, home)?;
            } else if kind.is_symlink() {
                let trail = follow(&path)?;
                self.links.extend(trail.links);
                // A link to the home folder or above would block everything, so only the link is kept.
                if !home.starts_with(&trail.real) && self.real.insert(trail.real.clone()) {
                    self.links_inside(&trail.real, home)?;
                }
            }
        }
        Ok(())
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

        let sealed_count = sealed.len();
        let sealed = Guarded::collect(&sealed, &home)?;
        let frozen = Guarded::collect(&frozen, &home)?;

        let mut sb = String::from("(version 1)\n(allow default)\n");
        sb.push_str(ENV_FILES);
        for p in &sealed.real {
            sb.push_str(&format!("(deny file-read* file-write* (subpath {}))\n", quote(p)?));
        }
        for p in &frozen.real {
            sb.push_str(&format!("(deny file-write* (subpath {}))\n", quote(p)?));
        }
        for p in sealed.links.iter().chain(&frozen.links) {
            sb.push_str(&format!("(deny file-write* (literal {}))\n", quote(p)?));
        }
        // Seatbelt matches the current path, so moving or cloning a parent folder would undo the seal.
        let mut parents = BTreeSet::new();
        for p in [&sealed.real, &sealed.links, &frozen.real, &frozen.links].into_iter().flatten() {
            parents.extend(p.ancestors().skip(1).map(Path::to_path_buf));
        }
        // A missing parent must stay missing, or a prepared folder or link could take its place.
        for p in parents {
            let ops = if p.exists() { "file-write-unlink file-clone" } else { "file-write* file-clone" };
            sb.push_str(&format!("(deny {ops} (literal {}))\n", quote(&p)?));
        }
        sb.push_str(NO_ESCAPE);

        sb.push_str("(deny network-outbound)\n");
        for port in std::iter::once(&opts.proxy_port).chain(&opts.local_ports) {
            sb.push_str(&format!("(allow network-outbound (remote ip \"localhost:{port}\"))\n"));
        }
        for p in &opts.unix_sockets {
            sb.push_str(&format!(
                "(allow network-outbound (remote unix-socket (path-literal {})))\n",
                quote(&follow(p)?.real)?
            ));
        }

        let mut file = tempfile::Builder::new()
            .prefix("cloak-seatbelt-")
            .suffix(".sb")
            .tempfile()
            .context("Failed to create Seatbelt profile file")?;
        std::io::Write::write_all(&mut file, sb.as_bytes())?;
        Ok(Self { file, sealed_count })
    }

    pub fn path(&self) -> &Path {
        self.file.path()
    }
}

pub fn seatbelt_available() -> bool {
    cfg!(target_os = "macos") && Path::new("/usr/bin/sandbox-exec").exists()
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
