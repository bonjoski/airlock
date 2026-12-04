# 09. Default-Deny `$HOME` Confinement & Workstation Secret Denials (`--strict-home`)

> **Use Case:** Prevent sandboxed build tools, package managers, and autonomous AI coding agents from reading unprotected workstation dotfiles, `~/.locksmith`, shell histories/rc files, infra/DB credentials, AI agent stores, keychains, or browser profiles.  
> **Primary Flags:** `airlock run --strict-home -- <cmd>`, `airlock run --profile untrusted-agent -- <cmd>`, `airlock vet --strict --profile dev-agent`  
> **Specification:** `RFC-2026-11-28-72`

---

## 1. Problem Statement

Historically, macOS Seatbelt profiles started with `(allow file-read*)` followed by a finite deny-list (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.npmrc`, `~/.pypirc`, `~/.netrc`). That left dozens of high-value local files readable by sandboxed children:

- `~/.locksmith` (`ssh_keys.json` and local UDS sockets)
- Shell histories & persistence rc files (`~/.zsh_history`, `~/.bash_history`, `~/.psql_history`, `~/.rediscli_history`, `~/.zshenv`, `~/.zprofile`, `~/.zshrc`, `~/.bashrc`, `~/.bash_profile`, `~/.profile`)
- Infrastructure & database credentials (`~/.azure`, `~/.terraform.d`, `~/.vault-token`, `~/.oci`, `~/.pgpass`, `~/.my.cnf`, `~/.s3cfg`, `~/.boto`, `~/.git-credentials`, `~/.cargo/credentials.toml`, `~/.gem/credentials`)
- AI agent, IDE & browser/keychain stores (`~/.claude`, `~/.codex`, `~/.cursor`, `~/.vscode`, `~/.gemini`, `~/.antigravity`, `~/.config/{opencode,Cursor,Code}`, `~/Library/Application Support/{Cursor,Code,Antigravity}`, `~/Library/Keychains`, `~/Library/Cookies`, `~/Library/Safari`, Chrome/Arc/Brave/Firefox profiles) — verified by Siren Rule #13 (`AIRLOCK-SIREN-013`)
- Any newly installed CLI tool's custom dotfile in `$HOME`

---

## 2. Immediate Default Denials (All Profiles)

Airlock now unconditionally denies `file-read* file-write* file-link` across **both** `{{.UserHome}}` and the macOS APFS data volume alias `/System/Volumes/Data/Users/<user>` (plus a parameterized `-D HOME=...` block, a defense-in-depth fallback regex, and Linux Bubblewrap read-only masks) for all of the paths above across `standard`, `dev-agent`, `mcp`, and `untrusted-agent` profiles.

Whitelisted Unix domain sockets explicitly declared via `allowed_unix_sockets` are validated fail-closed against forbidden/ancestor paths and have their filesystem access emitted strictly **before** Section 5b so credential and Docker socket denials always win under Seatbelt's last-match-wins precedence.

---

## 3. Flipping `$HOME` to Default-Deny (`--strict-home`)

For maximum workstation isolation, `--strict-home` flips macOS Seatbelt `$HOME` reads from denylist to **default-deny allowlist** (enabled automatically on `--profile untrusted-agent` and opt-in on `standard`/`dev-agent`):

```bash
# Confine a dev-agent command with default-deny $HOME (0ms runtime hop tax)
airlock run --profile dev-agent --strict-home -- go test ./...

# Untrusted third-party agent frameworks enable --strict-home automatically
airlock run --profile untrusted-agent --allow-egress api.anthropic.com -- ./agent-cli
```

Or enable it declaratively in `airlock.yaml`:

```yaml
version: "1"
mode: strict
filesystem:
  strict_home: true
```

### What Remains Readable Under `--strict-home`
- **Workspace & Ephemeral Scratch:** `workspace-root`, `scratch-dir`, and ancestor directory metadata (`file-read-metadata`) so `getwd()`/`realpath()` never fail.
- **Read-Only Host Package Caches & Toolchains:** `~/.npm`, `~/.cache/pip`, `~/go/pkg/mod`, `~/.cargo/registry`, `~/.cargo/git`, `~/.cargo/bin`, `~/.rustup`, `~/go/bin`, `~/.nvm`, `~/.fnm`, `~/.pyenv`, `~/.local/bin` (omitted on `untrusted-agent`), `~/.asdf`, `~/.volta`, `~/.mise`.
- **High-Precedence Credential Denials:** Emitted strictly **last**, so even if a credential directory sits beneath an allowlisted tree, Seatbelt last-match-wins keeps it blocked.

---

## 4. Verification

```bash
# Verify compiled dev-agent profile passes Siren strict AST linting (checks ~/.locksmith & ~/.zsh_history denies)
airlock vet --strict --profile dev-agent
```
