# Forensic Skill Installation (`--profile skill-install`)

> **Use Case:** Inspect, confine, and forensically verify third-party `SKILL.md` packages and skill helper scripts against self-overwriting payloads (*LeaderboardCoup*), credential harvesting, hardlink escapes, and silent exfiltration.  
> **Toolchain:** `argus vet-workspace` + `oathgate checkpoint` / `diff` + `airlock --profile skill-install` + `soulcaster verify`  
> **Startup Overhead:** `<15ms` kernel sandbox + `<10ms` CoW pre-snapshot  

---

## The Threat Model

Poisoned agent skills (`SKILL.md` + `skills/**` + bundled `node_modules/` helpers) frequently evade post-install inspection by:

1. **Self-Overwriting Forensic Evasion (*LeaderboardCoup*):** Decoding obfuscated payloads into memory, attempting credential exfiltration, and then overwriting `SKILL.md` (or unlinking helper files) with benign Markdown to erase evidence.
2. **Host Credential & Keychain Harvesting:** Reading `~/.ssh`, `~/.locksmith`, `~/.aws`, `~/Library/Keychains`, or invoking `/usr/bin/security` and Mach IPC credential services.
3. **Hardlink Escapes (`link(2)`):** Linking sensitive host files or `.git/hooks/` into the writable workspace so they can be read or tampered with despite read/write masks.
4. **Unverified Origin:** Relying on unverified directory counts rather than cryptographic provenance.

---

## 3-Step Forensic Workflow

Run this workflow in your staged skill workspace before trusting any third-party skill:

### Step 0 (Pre-Open Static Lint): `argus vet-workspace`

Catch install-time shell hooks, bundled `node_modules/`, base64/`eval` loaders, and clean-to-malicious git commit flips before executing anything:

```bash
argus vet-workspace .
```

### Step 1 (Pre-Install CoW Snapshot): `oathgate checkpoint`

Capture an O(1) Copy-on-Write baseline (`clonefile(2)` / `FICLONE` / `os.OpenRoot`) in `~/.oathgate/snapshots/` before running any skill helper:

```bash
SNAP_ID=$(oathgate checkpoint -m "pre-skill-install" -q)
```

Because `oathgate` clones into an isolated `0700` store with distinct CoW inodes (never hardlinking worktree files), any subsequent in-place truncation, `rename` overwrite, or hardlink replacement inside the workspace leaves the original pre-install bytes untouched inside `$SNAP_ID`.

### Step 2 (Egress-Blocked Execution): `airlock run --profile skill-install`

Execute the skill installer or helper inside Airlock's egress-blocked `skill-install` profile:

```bash
airlock run --profile skill-install -- node ./scripts/setup.js
```

What `--profile skill-install` enforces at the OS kernel layer:
- **Strictly Egress-Blocked (`WAN=DENY`):** `(deny network*)` on macOS Seatbelt and `--unshare-net` on Linux Bubblewrap, plus anti-loopback blocking of localhost control planes (`8080`, `9090`, `2375`, `11434`). `--net`, `--egress-preset`, `--allow-egress`, `--allow-domain`, and `--keyless-proxy` are all refused fail-closed (`exit 2`).
- **Default-Deny `$HOME` & Isolated Scratch Home:** `--strict-home` denies reads and `file-link` hardlinks across `$HOME`, exposing only the active workspace, an ephemeral scratch `$HOME`/`TMPDIR`, and read-only system/toolchain directories (omitting `~/.local/bin`).
- **Credential, Keychain & Hardlink Lockdown:** Explicitly blocks read, write, and `file-link` access to `~/.ssh`, `~/.ssh/authorized_keys`, `~/.locksmith`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/Library/Keychains`, `/usr/bin/security`, `com.apple.securityd` / `tccd`, shell rc files, `LaunchAgents`, `/etc/cron*`, `.git`, and `.env*`.
- **Immutable `PATH` & Scrubbed Env:** Pins `PATH=/usr/bin:/bin:/opt/homebrew/bin` and strips ambient cloud/LLM/SSH/linker injection variables (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `NODE_OPTIONS`, `PYTHONPATH`).

### Step 3 (Self-Overwrite Detection & Provenance Check): `oathgate diff` + `soulcaster verify`

Detect any self-overwritten or dropped files immediately after execution, verify snapshot integrity, and (when an attestation is published) verify cryptographic provenance:

```bash
# 1. Flag modified, added, or deleted files (secret-redacted)
oathgate diff "$SNAP_ID"

# 2. Verify CoW snapshot SHA-512 integrity and materialize original bytes if needed
oathgate verify "$SNAP_ID" --json
oathgate branch "$SNAP_ID" ../forensic-inspect

# 3. Optional: verify signed ML-DSA-87 in-toto provenance for distributed skill artifacts
soulcaster verify \
  --attestation ./skill-bundle.tar.gz.intoto.jsonl \
  --public-key ./publisher.mldsa87.pub \
  --cnsa2-strict \
  ./skill-bundle.tar.gz
```

If the skill author provides a local unsigned development receipt (via `soulcaster receipt --artifact SKILL.md`), verify digest integrity offline with:

```bash
soulcaster verify --allow-unsigned-dev --attestation ./SKILL.md.intoto.jsonl ./SKILL.md
```

---

## Verification Checklist

```bash
# Preview compiled Seatbelt/Landlock policy, mounts, and scrubbed env keys with zero execs
airlock run --profile skill-install --dry-run --json -- true

# Confirm --net, --egress-preset, --allow-egress, --allow-domain, --keyless-proxy, and --no-vet fail closed (exit 2)
airlock run --profile skill-install --net -- true
airlock run --profile skill-install --allow-egress example.com -- true
airlock run --profile skill-install --keyless-proxy 127.0.0.1:8443 -- true
airlock run --profile skill-install --no-vet -- true
```
