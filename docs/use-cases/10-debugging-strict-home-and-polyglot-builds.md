# 10. Debugging `--strict-home` & Polyglot Builds (`npm`, `pnpm`, `pip`, `uv`, `cargo`, `go`, `swift`)

> **Use Case:** Preview compiled Seatbelt/Landlock rules before execution, diagnose `EPERM` denials during polyglot builds under `--strict-home`, and verify toolchain cache readiness without weakening `$HOME` isolation.  
> **Primary Commands:** `airlock run --strict-home --dry-run -- <cmd>`, `airlock profile show strict`, `airlock doctor`, `airlock explain strict-home --why`, `airlock gc`  
> **Specification:** `RFC-2026-11-30-76`

---

## 1. Problem Statement

Enabling default-deny `$HOME` mode (`--strict-home`, active by default on `--profile strict` and `--profile untrusted-agent`) eliminates blind spots across developer dotfiles, shell histories, browser stores, and `~/.locksmith`. However, polyglot builds (`npm`, `pnpm`, `pip`, `uv`, `cargo`, `go`, `swift`) frequently read toolchain binaries or package caches under `$HOME`. When a custom SDK or toolchain hits `EPERM` (`exit 126`), developers need a fast, zero-exec way to see:

1. Which host caches and toolchains Airlock already mounts read-only.
2. Which environment variables are kept vs. scrubbed (without leaking secret values).
3. The exact minimal `.airlock.yaml` rule required to unblock a legitimate toolchain path.

---

## 2. Step-by-Step Workflow

### Step 1: Check Toolchain Cache Readiness (`airlock doctor`)

```bash
airlock doctor
```

`airlock doctor` reports each polyglot cache honestly:
- `✓ PASS` — cache directory exists and is readable (`~/.npm`, `~/Library/pnpm`, `~/.cache/pip`, `~/.cache/uv`, `~/.cargo/registry`, `~/go/pkg/mod`, `~/Library/Caches/org.swift.swiftpm`).
- `○ SKIPPED` — optional toolchain cache is not installed on this machine (never a false-green `PASS`).
- `◈ CONFINED` — when running inside an already-confined sandbox, inner kernel probes are classified as informational (`exit 0`, `healthy: true`) instead of false failures.
- `[Posture Summary]` — summarizes active `$HOME` mode (denylist vs `--strict-home` allowlist), protected paths, and active shims.

For Mach/SBPL technical details, pass `--why`:
```bash
airlock doctor --why
```

### Step 2: Inspect a Profile Before Running (`airlock profile show`)

```bash
airlock profile list
airlock profile show strict
airlock profile show untrusted-agent --json
```

### Step 3: Preview Compiled Policy & Mounts Without Executing (`--dry-run`)

`airlock run --dry-run` compiles the exact Seatbelt SBPL / Landlock ruleset, prints the mount table, and lists kept/scrubbed environment **keys only** (never secret values, zero process execs, zero Locksmith lease redemptions):

```bash
airlock run --profile strict --dry-run -- swift build
airlock run --profile untrusted-agent --allow-egress api.anthropic.com --dry-run --json -- uv run pytest
```

### Step 4: Initialize a Polyglot Policy (`airlock init`)

```bash
# Swift / Apple project
airlock init --type swift

# Autonomous agent workspace (defaults to strict_home: true & vetting.strict: true)
airlock init --type agent
```

### Step 5: Allowlist a Custom Toolchain Read Path Safely

If a custom SDK outside Airlock's built-in polyglot allowlist hits `EPERM` (`exit 126`), re-run with `--why` to see the copy-pasteable `.airlock.yaml` hint, add **only** the minimal read-only path, and validate:

```yaml
# .airlock.yaml
version: "1"
mode: strict
filesystem:
  strict_home: true
  allow_read:
    - "~/.local/share/custom-sdk"
```

```bash
airlock config validate
airlock config show
airlock vet --strict --dir .
```

> **Invariant:** Guardrails automatically strip forbidden credential paths (`~/.ssh`, `~/.aws`, `~/.locksmith`, `Keychains`, `.git`, etc.) if anyone attempts to add them to `allow_read` or `allow_write`.

---

## 3. Reclaiming Abandoned Scratch Directories & Pruning Audit Logs

Under heavy $N=8$ parallel agent loops, SIGKILL/OOM exits can leave orphaned `/tmp/airlock-*` directories. Reclaim them safely without touching any active peer worktree (protected via non-blocking `flock`/`LockFileEx` + 5-second grace window):

```bash
# Preview reclaimable scratch dirs
airlock gc --dry-run

# Reclaim abandoned scratch dirs safely
airlock gc --json

# Prune audit log records older than 30 days
airlock audit prune --older-than 30d --dry-run
airlock audit prune --older-than 30d
```
