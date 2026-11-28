# 08. Scratch Liveness Guards & Opt-In Honeytoken Tripwires

> **Repository:** `github.com/bonjoski/airlock`  
> **RFC:** `RFC-2026-11-27-69`  
> **Platforms:** macOS (Seatbelt + `flock`), Linux (bwrap/Landlock + `flock`), Windows (Job Objects + `LockFileEx`)

---

## 🎯 Problem Solved

1. **Long-Lived Multi-Agent Scratch Preservation ($N=8$ Concurrency):**
   Traditional `ModTime`-based orphan scavenging can delete an active session's ephemeral `airlock-*` scratch directory during long-running builds or persistent AI coding sessions, because mutating nested files inside `home/` or `tmp/` does not bump the parent directory's `ModTime` on APFS/ext4/tmpfs.
2. **Active Breach Detection Without Private Coupling or Build Breakage:**
   When running untrusted agent loops or suspect build scripts, you want high-signal credential decoys inside the sandbox's virtual `$HOME` that immediately detect exfiltration over plaintext HTTP, DNS labels, or downstream MCP/LLM choke points—without breaking legitimate package managers (`npm`, `pip`, `cargo`) or hard-depending on private repositories.

---

## 🔒 How Airlock Solves It

### 1. Cross-Platform Advisory Liveness Guards (Always On)
Every `airlock` session automatically acquires a non-blocking exclusive advisory lock (`flock(LOCK_EX|LOCK_NB)` on macOS/Linux; `LockFileEx` on Windows) on a `0600` sentinel at `rootDir/.lock`:
- **Outside Child Write Boundary:** `.lock` lives in `rootDir/.lock` (outside `home/`, `tmp/`, and `cache-staging/`), denied from read/write/unlink in Seatbelt and unmounted in Linux `bwrap`.
- **`O_CLOEXEC` Isolation:** Child processes never inherit the lock file descriptor.
- **Race-Free Orphan Scavenging:** `ScavengeOrphans` probes `.lock` with a non-blocking lock + 5-second creation grace window. Live sessions are never deleted regardless of age; crashed sessions (`SIGKILL`/OOM) have their locks released by the OS kernel and are reclaimed cleanly.

### 2. Opt-In Profile-Safe Honeytoken Tripwires (`--honeytokens`)
Pass `--honeytokens` to plant session-scoped decoys inside virtual `$HOME`:

```bash
airlock run --profile untrusted-agent --honeytokens --allow-egress api.anthropic.com -- node agent.js
```

**What gets planted (Profile-Safe):**
- `~/.aws/credentials` (`AKIATRIP...` + high-entropy decoy secret) — skipped automatically if `--profile aws-cli`
- `~/.ssh/id_ed25519_canary` (synthetic OpenSSH key marker) — skipped automatically if `--profile git-ssh`
- `~/.config/gh/hosts.yml` (`ghp_TRIP...`) — skipped automatically if `--profile github-cli`
- **Never planted:** `.npmrc`, `.pypirc`, `.netrc`, or `.env` (eliminating false-positive build breakage during `npm`/`pip` installs).

**Host-Only Manifest & Plaintext Choke Points:**
- A `0600` manifest is written to host-only `rootDir/.canaries.json` (never exposed to child processes; `AIRLOCK_CANARY_MANIFEST` is unconditionally scrubbed from the child environment).
- **`airlock/pkg/proxy`** scans plaintext HTTP URLs/headers/bodies (up to 1 MiB) and DNS QNAME labels for raw, lowercase, hex, Base64-unpadded, and URL-encoded canary variants.
- **`conjoiner`** (and optional private `halfshard`/`stormcage` when installed) inspect `AIRLOCK_CANARY_MANIFEST` via `os.OpenRoot` + symlink refusal to catch canary leakage in MCP JSON-RPC arguments, LLM prompts, and cross-agent taint ledgers.
- On match: egress is blocked (`403 Forbidden` / `NXDOMAIN`), a zero-plaintext audit record (`canary_id` + `value_sha256` only) is logged, and `CANARY_TRIPWIRE_TRIGGERED` is streamed to `~/.argus/argus.sock`.
