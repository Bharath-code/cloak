# Cloak v0.3 — Zero-Secret Local Agent Firewall & Touch ID Gate

> [!WARNING]
> **Experimental. Do not use Cloak v0.3.0 with real credentials.**
> It does not reliably isolate secrets from a malicious or hijacked agent. File sealing, Keychain storage, network rules, project policy and host allowlists all have known gaps. Fixes are in progress.

Run any local coding agent (Claude Code, Codex CLI, Gemini CLI, OpenCode) on macOS with placeholder credentials, a local credential proxy and a Touch ID approval gate. This is an early prototype.

## Commands

```bash
# 1. Scan exposed local credentials an unshielded agent can read today
cloak audit

# 2. Store real secrets safely in macOS Keychain (never in plaintext .env)
pbpaste | cloak secret set STRIPE_API_KEY   # copy the key first, so it stays out of shell history
cloak secret import-env .env
cloak secret list

# 3. Run any coding agent behind Cloak + macOS Seatbelt + Touch ID gate
#    (automatically cloaks .env, Keychain, and inherited parent shell secrets)
cloak run --approve-mode touchid -- claude
cloak run --approve-mode touchid -- codex

# 4. Guard against destructive shell commands (or wire into Claude Code PreToolUse)
cloak guard --approve-mode touchid "git push --force origin main"
cloak hook-config claude

# 5. Verify native Touch ID, live red-team proof, SSE streaming, and 4-runtime TLS
cloak touchid-status
cloak demo-attack
cloak verify-runtimes
cloak verify-sse
```

## How it protects you (main branch, not in the v0.3.0 download)

1. **Files.** `.env*` files at any depth, SSH and cloud credentials, shell history, and Cloak's own folder cannot be read, moved or linked. A shell startup file is sealed too if it contains a key Cloak has loaded. This is a list of blocked paths; other files stay readable. Common shell, git and agent settings files cannot be changed, but an agent can still edit other files you may run later, such as scripts and a project's git hooks.
2. **Stored secrets.** They live in a separate keychain file that the sandboxed agent cannot open. This does not protect against programs running outside Cloak.
3. **Network.** All direct connections are blocked, including DNS, databases, Docker and SSH. Web traffic goes through Cloak's proxy, which can still reach any website, but without your secrets. It refuses services running on your own Mac.
4. **Destinations.** A real key is added only in its login header, over HTTPS, to an exact host you approved. A placeholder anywhere else is sent as is and is worthless.
5. **Policy.** Your rules live in `~/Library/Application Support/cloak/policy.toml`. A project's `cloak.toml` can only make them stricter.

```toml
# ~/Library/Application Support/cloak/policy.toml
[secrets.STRIPE_API_KEY]
allowed_hosts = ["api.stripe.com"]   # exact names, no wildcards
header = "authorization"             # optional

[network]
local_ports = [5432]                 # let the agent reach a local database
```

Start a new agent once outside Cloak first: Cloak will not let it create a missing settings folder such as `~/.codex` or `~/.config`.

`cloak run --no-sandbox` turns protection off and does not load stored secrets.

**Known limits.** macOS lets an agent read the starting environment of your other running programs. Cloak hides its own and checks once at startup, warning you if another program holds one of your keys. There is no list of allowed websites, and no rules for request paths or methods yet. WebSockets are refused, so tools must fall back to normal HTTPS.

## Homebrew Tap Formula

See [Formula/cloak.rb](Formula/cloak.rb) and [scripts/package-release.sh](scripts/package-release.sh).
