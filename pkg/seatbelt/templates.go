package seatbelt

const profileTemplate = `;; Airlock Hardened Confinement Policy
(version 1)
(deny default)

(define workspace-root (if (param "WORKSPACE_ROOT") (param "WORKSPACE_ROOT") "{{.WorkspaceRoot}}"))
(define scratch-dir (if (param "SCRATCH_DIR") (param "SCRATCH_DIR") "{{.ScratchDir}}"))
(define user-home (if (param "HOME") (param "HOME") "{{.UserHome}}"))

;; 1. Core Process Lifecycle & System Discovery
(allow process-fork)
(allow process-exec)
(allow sysctl-read)

;; 2. Terminal and Pseudo-Device I/O & File Locking
(allow file-read* file-write*
  (literal "/dev/null")
  (literal "/dev/zero")
  (literal "/dev/random")
  (literal "/dev/urandom")
  (literal "/dev/dtracehelper")
  (regex #"^/dev/tty.*")
  (regex #"^/dev/ptmx.*"))

;; Block controlling terminal ioctl injection such as TIOCSTI (AIR-06 / V-05)
(deny file-ioctl (literal "/dev/tty"))

(allow file-lock)
(allow ipc-posix-shm*)

;; 3. Mach IPC Hardening (V-10: Neutralize Keychain, LaunchServices, Clipboard, TCC)
(deny mach-lookup
  (global-name "com.apple.securityd")
  (global-name "com.apple.CoreAuthentication.daemon")
  (global-name "com.apple.accountsd")
  (global-name "com.apple.keychainsharingreferent")
  (global-name "com.apple.coreservices.launchservicesd")
  (global-name "com.apple.pasteboard.pboard")
  (global-name "com.apple.tccd"))

(allow mach-lookup
  (global-name "com.apple.system.logger")
  (global-name "com.apple.system.notification_center")
  (global-name "com.apple.trustd.agent")
  (global-name "com.apple.trustd"))

;; 4. Filesystem Read Policy: Allow system reads; denials follow all allows below
(allow file-read*)
{{if .StrictHome}}
;; 4b. Strict-Home Default-Deny $HOME Mode (RFC-2026-11-28-72)
;; Deny all reads inside $HOME by default, then re-allow ONLY workspace, scratch,
;; directory traversal metadata, and explicit read-only toolchains/caches.
(deny file-read*
  (subpath "{{.UserHome}}"){{if .UserHomeData}}
  (subpath "{{.UserHomeData}}"){{end}})
(deny file-link
  (subpath "{{.UserHome}}"){{if .UserHomeData}}
  (subpath "{{.UserHomeData}}"){{end}})
(allow file-read-metadata
  (literal "{{.UserHome}}"){{if .UserHomeData}}
  (literal "{{.UserHomeData}}"){{end}}{{range .StrictHomeMetadataAncestors}}
  (literal "{{.}}"){{end}})
(allow file-read*
  (subpath workspace-root)
  (subpath "{{.WorkspaceRoot}}")
  (subpath scratch-dir)
  (subpath "{{.ScratchDir}}"))
{{range .AllowedHomeToolchains}}
(allow file-read* (subpath "{{.}}"))
{{end}}
{{end}}
{{range .ExtraAllowRead}}
(allow file-read* (subpath "{{.}}"))
{{end}}

;; 5. Filesystem Write Policy: Strictly confined to Workspace, Scratch, and System Temp (V-03)
(deny file-write*)

(allow file-write*
  (subpath workspace-root)
  (subpath scratch-dir)
  (subpath "/tmp")
  (subpath "/private/tmp"))
{{range .ExtraAllowWrite}}
(allow file-write* (subpath "{{.}}"))
{{end}}
{{range .AllowedUnixSockets}}
;; Whitelisted Unix Domain Socket filesystem access (placed BEFORE Section 5b denies so denies always win)
(allow file-read* file-write* (literal "{{.}}") (subpath "{{.}}"))
{{end}}

;; 5b. High-Precedence Credential, Secret & Metadata Denials (AIR-01 / AIR-05 / RFC-2026-11-28-72)
;; Placed strictly AFTER all file-read* and file-write* allows so denials always win.

;; Block host secrets, Locksmith vault/sockets, shell histories/rc, infra/DB creds, AI & browser stores
(deny file-read* file-write* file-link
  (subpath "{{.UserHome}}/.ssh")
  (subpath "{{.UserHome}}/.aws")
  (subpath "{{.UserHome}}/.gnupg")
  (subpath "{{.UserHome}}/.kube")
  (subpath "{{.UserHome}}/.docker")
  (subpath "{{.UserHome}}/.fabrial")
  (subpath "{{.UserHome}}/.locksmith")
  (subpath "{{.UserHome}}/.config/gh")
  (subpath "{{.UserHome}}/.config/gcloud")
  (subpath "{{.UserHome}}/.config/opencode")
  (subpath "{{.UserHome}}/.azure")
  (subpath "{{.UserHome}}/.terraform.d")
  (subpath "{{.UserHome}}/.oci")
  (subpath "{{.UserHome}}/.claude")
  (subpath "{{.UserHome}}/.codex")
  (subpath "{{.UserHome}}/.cursor")
  (subpath "{{.UserHome}}/.vscode")
  (subpath "{{.UserHome}}/.gemini")
  (subpath "{{.UserHome}}/.antigravity")
  (subpath "{{.UserHome}}/.config/Cursor")
  (subpath "{{.UserHome}}/.config/Code")
  (subpath "{{.UserHome}}/Library/Keychains")
  (subpath "{{.UserHome}}/Library/Cookies")
  (subpath "{{.UserHome}}/Library/Safari")
  (subpath "{{.UserHome}}/Library/Application Support/Google/Chrome")
  (subpath "{{.UserHome}}/Library/Application Support/BraveSoftware")
  (subpath "{{.UserHome}}/Library/Application Support/Arc")
  (subpath "{{.UserHome}}/Library/Application Support/Firefox")
  (subpath "{{.UserHome}}/Library/Application Support/Cursor")
  (subpath "{{.UserHome}}/Library/Application Support/Code")
  (subpath "{{.UserHome}}/Library/Application Support/Antigravity")
  (literal "{{.UserHome}}/.npmrc")
  (subpath "{{.UserHome}}/.npmrc")
  (literal "{{.UserHome}}/.pypirc")
  (subpath "{{.UserHome}}/.pypirc")
  (literal "{{.UserHome}}/.netrc")
  (subpath "{{.UserHome}}/.netrc")
  (literal "{{.UserHome}}/.git-credentials")
  (subpath "{{.UserHome}}/.git-credentials")
  (literal "{{.UserHome}}/.vault-token")
  (subpath "{{.UserHome}}/.vault-token")
  (literal "{{.UserHome}}/.pgpass")
  (subpath "{{.UserHome}}/.pgpass")
  (literal "{{.UserHome}}/.my.cnf")
  (subpath "{{.UserHome}}/.my.cnf")
  (literal "{{.UserHome}}/.s3cfg")
  (subpath "{{.UserHome}}/.s3cfg")
  (literal "{{.UserHome}}/.boto")
  (subpath "{{.UserHome}}/.boto")
  (literal "{{.UserHome}}/.cargo/credentials")
  (literal "{{.UserHome}}/.cargo/credentials.toml")
  (literal "{{.UserHome}}/.gem/credentials")
  (literal "{{.UserHome}}/.zsh_history")
  (literal "{{.UserHome}}/.bash_history")
  (literal "{{.UserHome}}/.psql_history")
  (literal "{{.UserHome}}/.rediscli_history")
  (literal "{{.UserHome}}/.zshenv")
  (literal "{{.UserHome}}/.zprofile")
  (literal "{{.UserHome}}/.zshrc")
  (literal "{{.UserHome}}/.bashrc")
  (literal "{{.UserHome}}/.bash_profile")
  (literal "{{.UserHome}}/.profile"))

{{if .UserHomeData}}
(deny file-read* file-write* file-link
  (subpath "{{.UserHomeData}}/.ssh")
  (subpath "{{.UserHomeData}}/.aws")
  (subpath "{{.UserHomeData}}/.gnupg")
  (subpath "{{.UserHomeData}}/.kube")
  (subpath "{{.UserHomeData}}/.docker")
  (subpath "{{.UserHomeData}}/.fabrial")
  (subpath "{{.UserHomeData}}/.locksmith")
  (subpath "{{.UserHomeData}}/.config/gh")
  (subpath "{{.UserHomeData}}/.config/gcloud")
  (subpath "{{.UserHomeData}}/.config/opencode")
  (subpath "{{.UserHomeData}}/.azure")
  (subpath "{{.UserHomeData}}/.terraform.d")
  (subpath "{{.UserHomeData}}/.oci")
  (subpath "{{.UserHomeData}}/.claude")
  (subpath "{{.UserHomeData}}/.codex")
  (subpath "{{.UserHomeData}}/.cursor")
  (subpath "{{.UserHomeData}}/.vscode")
  (subpath "{{.UserHomeData}}/.gemini")
  (subpath "{{.UserHomeData}}/.antigravity")
  (subpath "{{.UserHomeData}}/.config/Cursor")
  (subpath "{{.UserHomeData}}/.config/Code")
  (subpath "{{.UserHomeData}}/Library/Keychains")
  (subpath "{{.UserHomeData}}/Library/Cookies")
  (subpath "{{.UserHomeData}}/Library/Safari")
  (subpath "{{.UserHomeData}}/Library/Application Support/Google/Chrome")
  (subpath "{{.UserHomeData}}/Library/Application Support/BraveSoftware")
  (subpath "{{.UserHomeData}}/Library/Application Support/Arc")
  (subpath "{{.UserHomeData}}/Library/Application Support/Firefox")
  (subpath "{{.UserHomeData}}/Library/Application Support/Cursor")
  (subpath "{{.UserHomeData}}/Library/Application Support/Code")
  (subpath "{{.UserHomeData}}/Library/Application Support/Antigravity")
  (literal "{{.UserHomeData}}/.npmrc")
  (subpath "{{.UserHomeData}}/.npmrc")
  (literal "{{.UserHomeData}}/.pypirc")
  (subpath "{{.UserHomeData}}/.pypirc")
  (literal "{{.UserHomeData}}/.netrc")
  (subpath "{{.UserHomeData}}/.netrc")
  (literal "{{.UserHomeData}}/.git-credentials")
  (subpath "{{.UserHomeData}}/.git-credentials")
  (literal "{{.UserHomeData}}/.vault-token")
  (subpath "{{.UserHomeData}}/.vault-token")
  (literal "{{.UserHomeData}}/.pgpass")
  (subpath "{{.UserHomeData}}/.pgpass")
  (literal "{{.UserHomeData}}/.my.cnf")
  (subpath "{{.UserHomeData}}/.my.cnf")
  (literal "{{.UserHomeData}}/.s3cfg")
  (subpath "{{.UserHomeData}}/.s3cfg")
  (literal "{{.UserHomeData}}/.boto")
  (subpath "{{.UserHomeData}}/.boto")
  (literal "{{.UserHomeData}}/.cargo/credentials")
  (literal "{{.UserHomeData}}/.cargo/credentials.toml")
  (literal "{{.UserHomeData}}/.gem/credentials")
  (literal "{{.UserHomeData}}/.zsh_history")
  (literal "{{.UserHomeData}}/.bash_history")
  (literal "{{.UserHomeData}}/.psql_history")
  (literal "{{.UserHomeData}}/.rediscli_history")
  (literal "{{.UserHomeData}}/.zshenv")
  (literal "{{.UserHomeData}}/.zprofile")
  (literal "{{.UserHomeData}}/.zshrc")
  (literal "{{.UserHomeData}}/.bashrc")
  (literal "{{.UserHomeData}}/.bash_profile")
  (literal "{{.UserHomeData}}/.profile"))
{{end}}

;; Parameterized -D HOME=... core credential, shell, browser & PolinRider IDE store lockdown (AIR-01 / RFC-2026-11-27-67)
(deny file-read* file-write* file-link
  (subpath (string-append user-home "/.ssh"))
  (subpath (string-append user-home "/.aws"))
  (subpath (string-append user-home "/.gnupg"))
  (subpath (string-append user-home "/.kube"))
  (subpath (string-append user-home "/.docker"))
  (subpath (string-append user-home "/.fabrial"))
  (subpath (string-append user-home "/.locksmith"))
  (subpath (string-append user-home "/.config/gh"))
  (subpath (string-append user-home "/.config/gcloud"))
  (subpath (string-append user-home "/.config/opencode"))
  (subpath (string-append user-home "/.azure"))
  (subpath (string-append user-home "/.terraform.d"))
  (subpath (string-append user-home "/.oci"))
  (subpath (string-append user-home "/.claude"))
  (subpath (string-append user-home "/.codex"))
  (subpath (string-append user-home "/Library/Keychains"))
  (subpath (string-append user-home "/Library/Cookies"))
  (subpath (string-append user-home "/Library/Safari"))
  (subpath (string-append user-home "/Library/Application Support/Google/Chrome"))
  (subpath (string-append user-home "/Library/Application Support/BraveSoftware"))
  (subpath (string-append user-home "/Library/Application Support/Arc"))
  (subpath (string-append user-home "/Library/Application Support/Firefox"))
  (literal (string-append user-home "/.vault-token"))
  (subpath (string-append user-home "/.vault-token"))
  (literal (string-append user-home "/.pgpass"))
  (subpath (string-append user-home "/.pgpass"))
  (literal (string-append user-home "/.my.cnf"))
  (subpath (string-append user-home "/.my.cnf"))
  (literal (string-append user-home "/.s3cfg"))
  (subpath (string-append user-home "/.s3cfg"))
  (literal (string-append user-home "/.boto"))
  (subpath (string-append user-home "/.boto"))
  (literal (string-append user-home "/.zsh_history"))
  (literal (string-append user-home "/.bash_history"))
  (literal (string-append user-home "/.psql_history"))
  (literal (string-append user-home "/.rediscli_history"))
  (literal (string-append user-home "/.zshenv"))
  (literal (string-append user-home "/.zprofile"))
  (literal (string-append user-home "/.zshrc"))
  (literal (string-append user-home "/.bashrc"))
  (literal (string-append user-home "/.bash_profile"))
  (literal (string-append user-home "/.profile"))
  (literal (string-append user-home "/.git-credentials"))
  (subpath (string-append user-home "/.git-credentials"))
  (literal (string-append user-home "/.netrc"))
  (subpath (string-append user-home "/.netrc"))
  (literal (string-append user-home "/.npmrc"))
  (subpath (string-append user-home "/.npmrc"))
  (literal (string-append user-home "/.pypirc"))
  (subpath (string-append user-home "/.pypirc"))
  (literal (string-append user-home "/.gem/credentials"))
  (literal (string-append user-home "/.cargo/credentials"))
  (literal (string-append user-home "/.cargo/credentials.toml"))
  (subpath (string-append user-home "/.cursor"))
  (subpath (string-append user-home "/.vscode"))
  (subpath (string-append user-home "/.gemini"))
  (subpath (string-append user-home "/.antigravity"))
  (subpath (string-append user-home "/Library/Application Support/Cursor"))
  (subpath (string-append user-home "/Library/Application Support/Code"))
  (subpath (string-append user-home "/Library/Application Support/Antigravity"))
  (subpath (string-append user-home "/.config/Cursor"))
  (subpath (string-append user-home "/.config/Code")))

;; Fallback defense-in-depth regex for non-standard user profiles and volume mounts
(deny file-read* file-write* file-link
  (regex #"^(/System/Volumes/Data)?/(Users|home)/[^/]+/(\.(ssh|aws|gnupg|kube|docker|fabrial|locksmith|npmrc|pypirc|netrc|git-credentials|azure|terraform\.d|vault-token|oci|pgpass|my\.cnf|s3cfg|boto|claude|codex|cursor|vscode|gemini|antigravity|zsh_history|bash_history|psql_history|rediscli_history|zshenv|zprofile|zshrc|bashrc|bash_profile|profile|config/gh|config/gcloud|config/opencode|config/[Cc]ursor|config/[Cc]ode|cargo/credentials|gem/credentials)|Library/(Keychains|Cookies|Safari|Application Support/(Google/Chrome|BraveSoftware|Arc|Firefox|[Cc]ursor|[Cc]ode|[Aa]ntigravity)))"))

;; Block Docker daemon socket (V-06: Localhost Pivoting)
(deny file-read* file-write* file-link
  (literal "/var/run/docker.sock")
  (literal "/private/var/run/docker.sock"))

;; Block access to launchd listeners in /tmp (V-10: ssh-agent socket protection)
(deny file-read* file-write* file-link
  (regex #"^(/private)?/tmp/com\.apple\.launchd\..*"))

;; Mask project secret files across workspace and all subdirectories (V-04 / AIR-05: strict .pem/.key masking)
(deny file-read* file-write* file-link
  (subpath (string-append workspace-root "/.env"))
  (subpath "{{.WorkspaceRoot}}/.env")
  (regex (string-append "^" "{{.WorkspaceRootEscaped}}" #"/(.*/)?\.env(\..+)?$"))
  (regex (string-append "^" "{{.WorkspaceRootEscaped}}" #"/.*\.pem$"))
  (regex (string-append "^" "{{.WorkspaceRootEscaped}}" #"/.*\.key$"))
  (regex (string-append "^" "{{.WorkspaceRootEscaped}}" #"/(.*/)?(id_rsa|id_ed25519|id_ecdsa|id_dsa).*$"))
  (regex (string-append "^" "{{.WorkspaceRootEscaped}}" #"/(.*/)?(secrets|service-account)\.json$")))
{{range .ExtraDenyRead}}
(deny file-read* file-link (subpath "{{.}}"))
{{end}}

;; Prevent Workspace poisoning: protect .git directory from modification or hardlinking (V-03 / AIR-05)
(deny file-write* file-link
  (subpath (string-append workspace-root "/.git"))
  (subpath "{{.WorkspaceRoot}}/.git"))
;; Protect host-only scratch liveness lock and canary manifest from child read/tampering (RFC-2026-11-27-69)
(deny file-write* file-link
  (literal scratch-dir)
  (literal "{{.ScratchDir}}")
  (literal "/System/Volumes/Data{{.ScratchDir}}"))
(deny file-read* file-write* file-link
  (literal (string-append scratch-dir "/.lock"))
  (literal (string-append scratch-dir "/.canaries.json"))
  (literal "{{.ScratchDir}}/.lock")
  (literal "{{.ScratchDir}}/.canaries.json")
  (literal "/System/Volumes/Data{{.ScratchDir}}/.lock")
  (literal "/System/Volumes/Data{{.ScratchDir}}/.canaries.json"))
{{range .ExtraDenyWrite}}
(deny file-write* file-link (subpath "{{.}}"))
{{end}}

;; 6. Network Egress Policy (V-02 & V-08)
{{if .Airgap}}
(deny network*)
{{else if gt .ProxyPort 0}}
;; Kernel-Enforced Egress Proxy: Deny external; permit ONLY to local proxy port
(deny network*)
(allow network-outbound (to tcp "localhost:{{.ProxyPort}}"))
(allow network-inbound (local tcp "localhost:{{.ProxyPort}}"))
{{else if .AllowDirectNet}}
;; Direct external networking permitted for development
(allow network-outbound (to tcp "*:443") (to tcp "*:80"))
(allow network-outbound (to udp "*:53"))
(allow network-outbound (to tcp "*:53"))
(allow network-outbound (literal "/private/var/run/mDNSResponder") (literal "/var/run/mDNSResponder"))
{{else}}
(deny network*)
{{end}}

{{if .AntiLoopback}}
;; Anti-Loopback Confinement (CVE-2026-25253: Mitigate OpenClaw loopback control-plane pivoting)
;; Deny network-outbound to localhost / 127.0.0.1 / [::1] control planes
(deny network-outbound
  (to ip "localhost:*")
  (to tcp "localhost:8080")
  (to tcp "localhost:9090")
  (to tcp "localhost:2375")
  (to tcp "localhost:11434"))
{{if gt .ProxyPort 0}}
;; Re-allow supervisor egress proxy port
(allow network-outbound (to tcp "localhost:{{.ProxyPort}}"))
(allow network-inbound (local tcp "localhost:{{.ProxyPort}}"))
{{end}}
{{range .AllowedLoopbackPorts}}
(allow network-outbound (to tcp "localhost:{{.}}"))
{{end}}
{{end}}

{{if .AllowedUnixSockets}}
{{range .AllowedUnixSockets}}
;; Whitelisted Unix Domain Sockets (CVE-2026-25253: explicit per-socket IPC whitelist; no wildcard unix-socket)
(allow network-outbound (literal "{{.}}") (subpath "{{.}}"))
{{end}}
{{end}}
`

// EscapeSBPLString validates and escapes a string literal before emitting it inside
