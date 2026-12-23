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
printf '%s' 'sk_live_...' | cloak secret set STRIPE_API_KEY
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

## Homebrew Tap Formula

See [Formula/cloak.rb](Formula/cloak.rb) and [scripts/package-release.sh](scripts/package-release.sh).
