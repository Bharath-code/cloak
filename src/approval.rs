use clap::ValueEnum;
use std::collections::HashSet;
use std::ffi::CString;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::sync::Mutex;

#[cfg(target_os = "macos")]
extern "C" {
    fn cloak_touchid_prompt(reason_utf8: *const std::os::raw::c_char) -> std::os::raw::c_int;
    fn cloak_touchid_available() -> std::os::raw::c_int;
    fn tcflush(fd: std::os::raw::c_int, queue: std::os::raw::c_int) -> std::os::raw::c_int;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ApprovalMode {
    /// Fail closed immediately (HTTP 403 / exit 2) with zero prompts
    Deny,
    /// Prompt on /dev/tty for interactive [a]llow once / [s]ession / [d]eny
    Prompt,
    /// Trigger native macOS Touch ID (falls back to /dev/tty prompt if unavailable)
    Touchid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalOutcome {
    ApprovedOnce,
    ApprovedSession,
    Denied,
}

pub struct ApprovalGate {
    pub mode: ApprovalMode,
    /// Cached (scope_key, target) approvals for this session to prevent Touch ID fatigue
    session_allows: Mutex<HashSet<(String, String)>>,
    /// Serialize concurrent prompts so two parallel agent requests never collide
    prompt_lock: Mutex<()>,
}

impl ApprovalGate {
    pub fn new(mode: ApprovalMode) -> Self {
        Self {
            mode,
            session_allows: Mutex::new(HashSet::new()),
            prompt_lock: Mutex::new(()),
        }
    }

    pub fn touchid_supported() -> bool {
        #[cfg(target_os = "macos")]
        unsafe {
            cloak_touchid_available() == 1
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    pub fn is_session_allowed(&self, key: &str, target: &str) -> bool {
        let set = self.session_allows.lock().unwrap();
        set.contains(&(key.to_string(), target.to_ascii_lowercase()))
    }

    /// Ask for approval synchronously (call inside `tokio::task::spawn_blocking` from async code).
    pub fn request_approval(&self, key: &str, target: &str, reason: &str) -> ApprovalOutcome {
        if self.is_session_allowed(key, target) {
            return ApprovalOutcome::ApprovedSession;
        }
        if self.mode == ApprovalMode::Deny {
            return ApprovalOutcome::Denied;
        }

        let _guard = self.prompt_lock.lock().unwrap();
        // Re-check after acquiring lock in case a sibling request already got session approval
        if self.is_session_allowed(key, target) {
            return ApprovalOutcome::ApprovedSession;
        }

        match self.mode {
            ApprovalMode::Deny => ApprovalOutcome::Denied,
            ApprovalMode::Touchid => {
                eprintln!("\x1b[1;33m[cloak] Touch ID required:\x1b[0m {reason}");
                match invoke_touchid(reason) {
                    Some(true) => {
                        self.session_allows
                            .lock()
                            .unwrap()
                            .insert((key.to_string(), target.to_ascii_lowercase()));
                        eprintln!("\x1b[32m[cloak] Touch ID approved for session:\x1b[0m {key} -> {target}");
                        ApprovalOutcome::ApprovedSession
                    }
                    Some(false) => {
                        eprintln!("\x1b[31m[cloak] Touch ID denied:\x1b[0m {key} -> {target}");
                        ApprovalOutcome::Denied
                    }
                    None => {
                        // Headless / SSH fallback to /dev/tty
                        self.prompt_tty(key, target, reason)
                    }
                }
            }
            ApprovalMode::Prompt => self.prompt_tty(key, target, reason),
        }
    }

    fn prompt_tty(&self, key: &str, target: &str, reason: &str) -> ApprovalOutcome {
        let Ok(mut tty_out) = OpenOptions::new().write(true).open("/dev/tty") else {
            return ApprovalOutcome::Denied;
        };
        let Ok(tty_in) = OpenOptions::new().read(true).open("/dev/tty") else {
            return ApprovalOutcome::Denied;
        };

        let _ = writeln!(tty_out, "\n\x1b[1;33m[cloak] APPROVAL REQUIRED\x1b[0m");
        let _ = writeln!(tty_out, "  Action : {reason}");
        let _ = write!(tty_out, "  Choice : [a]llow once / [s]ession allow / [d]eny (default: d): ");
        let _ = tty_out.flush();
        // Drop anything typed before the question appeared.
        #[cfg(target_os = "macos")]
        unsafe {
            const TCIFLUSH: std::os::raw::c_int = 1;
            tcflush(std::os::fd::AsRawFd::as_raw_fd(&tty_in), TCIFLUSH);
        }

        let mut reader = BufReader::new(tty_in);
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() {
            return ApprovalOutcome::Denied;
        }
        match line.trim().to_ascii_lowercase().as_str() {
            "s" | "session" => {
                self.session_allows
                    .lock()
                    .unwrap()
                    .insert((key.to_string(), target.to_ascii_lowercase()));
                ApprovalOutcome::ApprovedSession
            }
            "a" | "y" | "yes" | "once" => ApprovalOutcome::ApprovedOnce,
            _ => ApprovalOutcome::Denied,
        }
    }
}

fn invoke_touchid(reason: &str) -> Option<bool> {
    #[cfg(target_os = "macos")]
    {
        let c_reason = CString::new(reason).ok()?;
        let rc = unsafe { cloak_touchid_prompt(c_reason.as_ptr()) };
        match rc {
            1 => Some(true),
            0 => Some(false),
            _ => None,
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = reason;
        None
    }
}
