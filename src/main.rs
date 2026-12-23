mod approval;
mod audit;
mod ca;
mod demo;
mod guard;
mod keychain;
mod procenv;
mod proxy;
mod sandbox;
mod secrets;

use anyhow::{Context, Result};
use approval::{ApprovalGate, ApprovalMode};
use ca::EphemeralCa;
use clap::{Parser, Subcommand};
use demo::configure_child_env;
use proxy::{start_proxy, Routes};
use sandbox::{seatbelt_available, SealOptions, SeatbeltProfile};
use secrets::SecretVault;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "cloak",
    version,
    about = "Zero-secret local agent firewall, Touch ID gate, and Keychain credential proxy"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan local workspace and home credential surfaces exposed to unshielded agents
    Audit {
        /// Directory to scan (defaults to current working directory)
        #[arg(default_value = ".")]
        dir: PathBuf,
    },

    /// Run a coding agent or command inside Cloak's zero-secret proxy and Seatbelt sandbox
    Run {
        /// Path to .env file to cloak
        #[arg(long, default_value = ".env")]
        env_file: PathBuf,

        /// Use this policy file instead of your own policy.toml
        #[arg(long)]
        config: Option<PathBuf>,

        /// Approval mode for unapproved outbound secret hosts (deny, prompt, touchid)
        #[arg(long, value_enum, default_value_t = ApprovalMode::Deny)]
        approve_mode: ApprovalMode,

        /// Skip loading secrets stored in macOS Keychain
        #[arg(long)]
        no_keychain: bool,

        /// Skip auto-cloaking inherited secret env vars from the parent shell
        #[arg(long)]
        no_cloak_env: bool,

        /// Disable macOS Seatbelt file-read sealing
        #[arg(long)]
        no_sandbox: bool,

        /// Suppress live proxy event logs
        #[arg(long, short)]
        quiet: bool,

        /// Command and arguments to execute under Cloak
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },

    /// Manage zero-custody secrets stored natively in macOS Keychain
    Secret {
        #[command(subcommand)]
        action: SecretAction,
    },

    /// Evaluate a shell command against Cloak's destructive command firewall (or Claude Code PreToolUse hook)
    Guard {
        /// Approval mode when a destructive command is detected (deny, prompt, touchid)
        #[arg(long, value_enum, default_value_t = ApprovalMode::Deny)]
        approve_mode: ApprovalMode,

        /// Read Claude Code PreToolUse JSON payload from stdin
        #[arg(long)]
        claude_hook: bool,

        /// Shell command string to evaluate
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },

    /// Print ready-to-paste hook configuration for Claude Code PreToolUse protection
    HookConfig {
        /// Agent target (currently: claude)
        #[arg(default_value = "claude")]
        agent: String,
    },

    /// Check native macOS Touch ID / LocalAuthentication availability
    TouchidStatus,

    /// Run a 1-second local red-team simulation proving zero-secret injection and exfiltration blocking
    DemoAttack,

    /// Verify zero-SSL-error HTTPS injection and exfiltration blocking across curl, Python, Node, and Go
    VerifyRuntimes,

    /// Verify real-time SSE token streaming (zero buffering) and inline secret scrubbing
    VerifySse,
}

#[derive(Subcommand)]
enum SecretAction {
    /// Store a secret in macOS Keychain (value read from --value or stdin)
    Set {
        /// Environment variable name (e.g. STRIPE_API_KEY)
        key: String,

        /// Comma-separated allowlisted hostnames (auto-inferred if omitted)
        #[arg(long, value_delimiter = ',')]
        allow: Vec<String>,

        /// Secret value (omit to read safely from stdin)
        #[arg(long)]
        value: Option<String>,
    },

    /// List cloaked Keychain secret names and host allowlists (never prints values)
    List,

    /// Remove a secret from macOS Keychain
    Delete {
        /// Environment variable name to remove
        key: String,
    },

    /// Import all detected secret variables from a .env file into macOS Keychain
    ImportEnv {
        /// Path to .env file
        #[arg(default_value = ".env")]
        file: PathBuf,
    },
}

fn main() -> ExitCode {
    unsafe { procenv::hide_own_env() };
    start()
}

#[tokio::main]
async fn start() -> ExitCode {
    #[allow(deprecated)]
    let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());

    match run_cli(crypto_provider).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("\x1b[31mcloak error:\x1b[0m {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run_cli(crypto_provider: Arc<rustls::crypto::CryptoProvider>) -> Result<ExitCode> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Audit { dir } => {
            audit::run_audit(&dir)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::DemoAttack => {
            demo::run_demo_attack(crypto_provider).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::VerifyRuntimes => {
            demo::run_verify_runtimes(crypto_provider).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::VerifySse => {
            demo::run_verify_sse(crypto_provider).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::TouchidStatus => {
            let available = ApprovalGate::touchid_supported();
            println!(
                "macOS LocalAuthentication (Touch ID / Owner Auth): {}",
                if available { "AVAILABLE" } else { "UNAVAILABLE (will fall back to /dev/tty)" }
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::HookConfig { agent } => {
            if agent.to_ascii_lowercase() != "claude" {
                anyhow::bail!("Unsupported agent '{agent}'. Currently supported: claude");
            }
            let exe = std::env::current_exe()
                .ok()
                .and_then(|p| p.to_str().map(|s| s.to_string()))
                .unwrap_or_else(|| "cloak".to_string());
            println!("{}", guard::claude_hook_snippet(&exe));
            Ok(ExitCode::SUCCESS)
        }
        Commands::Guard {
            approve_mode,
            claude_hook,
            cmd,
        } => {
            let gate = ApprovalGate::new(approve_mode);
            if claude_hook {
                let (code, out) = guard::run_claude_hook(&gate)?;
                if !out.is_empty() {
                    println!("{out}");
                }
                return Ok(ExitCode::from(code));
            }
            let joined = cmd.join(" ");
            let decision = guard::evaluate_command(&joined, &gate);
            println!("{}", serde_json::to_string_pretty(&decision)?);
            if decision.action == "block" {
                Ok(ExitCode::from(2))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        Commands::Secret { action } => {
            match action {
                SecretAction::Set { key, allow, value } => {
                    let val = match value {
                        Some(v) => v,
                        None => {
                            let mut buf = String::new();
                            std::io::stdin().read_to_string(&mut buf)?;
                            buf.trim_end_matches(&['\r', '\n'][..]).to_string()
                        }
                    };
                    let hosts = keychain::set_secret(&key, &val, allow)?;
                    let host_str = if hosts.is_empty() {
                        "none (fail-closed until configured)".to_string()
                    } else {
                        hosts.join(", ")
                    };
                    println!(
                        "\x1b[32mStored {key} in macOS Keychain\x1b[0m (allowed hosts: {host_str})"
                    );
                }
                SecretAction::List => {
                    let idx = keychain::load_index()?;
                    if idx.entries.is_empty() {
                        println!("No secrets stored in Cloak Keychain yet.");
                        println!("Add one with: echo -n 'sk_...' | cloak secret set STRIPE_API_KEY");
                    } else {
                        println!("{:<28} {}", "SECRET KEY", "ALLOWED HOSTS");
                        println!("{}", "-".repeat(64));
                        for (k, hosts) in idx.entries {
                            let h = if hosts.is_empty() {
                                "(none — fail-closed)".to_string()
                            } else {
                                hosts.join(", ")
                            };
                            println!("{:<28} {}", k, h);
                        }
                    }
                }
                SecretAction::Delete { key } => {
                    let removed = keychain::delete_secret(&key)?;
                    if removed {
                        println!("\x1b[32mDeleted {key} from macOS Keychain\x1b[0m");
                    } else {
                        println!("{key} was not in Cloak Keychain index.");
                    }
                }
                SecretAction::ImportEnv { file } => {
                    let imported = keychain::import_env_file(&file)?;
                    println!(
                        "\x1b[32mImported {} secret(s) from {} into macOS Keychain\x1b[0m",
                        imported.len(),
                        file.display()
                    );
                    for (k, hosts) in imported {
                        println!(
                            "  - {} -> [{}]",
                            k,
                            if hosts.is_empty() {
                                "fail-closed".to_string()
                            } else {
                                hosts.join(", ")
                            }
                        );
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Run {
            env_file,
            config,
            approve_mode,
            no_keychain,
            no_cloak_env,
            no_sandbox,
            quiet,
            cmd,
        } => {
            let use_sandbox = !no_sandbox;
            if use_sandbox && !seatbelt_available() {
                anyhow::bail!("The macOS sandbox is not available, so Cloak cannot protect this command. Use --no-sandbox to run without protection");
            }
            let (cfg, mut warnings) = SecretVault::load_config(config.as_deref())?;
            let mut vault_inner = SecretVault::from_env_file(&env_file, &cfg)?;
            let kc_count = if !no_keychain && use_sandbox {
                keychain::load_into_vault(&mut vault_inner)?
            } else {
                0
            };
            let env_count = if !no_cloak_env {
                vault_inner.cloak_inherited_env(&cfg)
            } else {
                0
            };
            warnings.extend(vault_inner.apply_policy(&cfg));
            if no_sandbox {
                warnings.push("sandbox is off: files and network are open, and stored secrets were not loaded".into());
            }
            let exposed = procenv::exposed_by(vault_inner.entries.iter().map(|e| e.real_value.as_str()));
            if !exposed.is_empty() {
                let more = exposed.len().saturating_sub(4);
                warnings.push(format!(
                    "{} running program(s) were started with one of your keys, and the agent can read it from them: {}{}. Restart them without it, or use 'cloak secret set' instead of exporting the key",
                    exposed.len(),
                    exposed[..exposed.len() - more].join(", "),
                    if more > 0 { format!(" and {more} more") } else { String::new() }
                ));
            }
            let leaky = sandbox::shell_files_holding(vault_inner.entries.iter().map(|e| e.real_value.as_str()))?;
            for f in &leaky {
                warnings.push(format!("{} contains one of your keys, so it is sealed for this run", f.display()));
            }
            for w in &warnings {
                eprintln!("[cloak] warning: {w}");
            }
            let vault = Arc::new(vault_inner);
            let ca = Arc::new(EphemeralCa::generate(crypto_provider.clone())?);
            let gate = Arc::new(ApprovalGate::new(approve_mode));
            let proxy = start_proxy(
                ca.clone(),
                vault.clone(),
                gate,
                crypto_provider,
                Arc::new(Routes { local_ports: cfg.network.local_ports.clone(), ..Default::default() }),
                quiet,
            )
            .await?;
            let proxy_url = format!("http://{}", proxy.addr);

            let sb_profile = if use_sandbox {
                let mut deny_read = cfg.sandbox.extra_deny_read;
                deny_read.push(env_file);
                deny_read.extend(leaky);
                Some(SeatbeltProfile::create(&SealOptions {
                    proxy_port: proxy.addr.port(),
                    deny_read,
                    deny_write: config.into_iter().collect(),
                    local_ports: cfg.network.local_ports,
                    unix_sockets: cfg.network.unix_sockets,
                })?)
            } else {
                None
            };

            if !quiet {
                let sb_label = if let Some(ref p) = sb_profile {
                    format!("Seatbelt ON ({} sealed)", p.sealed_count)
                } else {
                    "Seatbelt OFF".to_string()
                };
                let mut sources = Vec::new();
                if kc_count > 0 {
                    sources.push(format!("{kc_count} Keychain"));
                }
                if env_count > 0 {
                    sources.push(format!("{env_count} shell env"));
                }
                let src_label = if sources.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", sources.join(", "))
                };
                eprintln!(
                    "\x1b[1;36m[cloak]\x1b[0m {} secret(s) cloaked{src_label} · {} · gate {:?} · proxy {}",
                    vault.entries.len(),
                    sb_label,
                    approve_mode,
                    proxy.addr
                );
            }

            let program = &cmd[0];
            let args = &cmd[1..];

            let mut child = if let Some(ref profile) = sb_profile {
                let mut c = Command::new("/usr/bin/sandbox-exec");
                c.arg("-f").arg(profile.path()).arg(program).args(args);
                c
            } else {
                let mut c = Command::new(program);
                c.args(args);
                c
            };

            configure_child_env(&mut child, &proxy_url, &ca, &vault);

            for secret in &vault.entries {
                child.env(&secret.env_name, &secret.placeholder);
            }

            let status = child
                .status()
                .with_context(|| format!("Failed to launch command '{program}'"))?;

            let (injected, blocked, scrubbed) = proxy.audit.summary();
            proxy.shutdown();

            if !quiet && (injected > 0 || blocked > 0 || scrubbed > 0) {
                eprintln!(
                    "\x1b[1;36m[cloak]\x1b[0m session receipt: {injected} injected · {blocked} exfiltration blocked · {scrubbed} response reflection(s) scrubbed"
                );
            }

            Ok(status
                .code()
                .map(|c| ExitCode::from(c.clamp(0, 255) as u8))
                .unwrap_or(ExitCode::FAILURE))
        }
    }
}
