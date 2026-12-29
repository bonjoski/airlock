package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bonjoski/airlock/pkg/cache"
	"github.com/bonjoski/airlock/pkg/scratch"
	"github.com/bonjoski/airlock/pkg/seccomp"
)

func TestFindWorkspaceSecrets(t *testing.T) {
	tempDir := t.TempDir()

	secretFiles := []string{
		".env",
		".env.local",
		".env.production",
		"id_rsa",
		"id_ed25519",
		"server.pem",
		"secrets.json",
		"service-account.json",
	}

	for _, name := range secretFiles {
		p := filepath.Join(tempDir, name)
		if err := os.WriteFile(p, []byte("SECRET"), 0600); err != nil {
			t.Fatalf("WriteFile %s failed: %v", name, err)
		}
	}

	// Normal non-secret files
	normalFiles := []string{"main.go", "package.json", "README.md"}
	for _, name := range normalFiles {
		p := filepath.Join(tempDir, name)
		if err := os.WriteFile(p, []byte("CODE"), 0644); err != nil {
			t.Fatalf("WriteFile %s failed: %v", name, err)
		}
	}

	found, err := FindWorkspaceSecrets(tempDir)
	if err != nil {
		t.Fatalf("FindWorkspaceSecrets failed: %v", err)
	}

	if len(found) != len(secretFiles) {
		t.Errorf("Expected %d secrets, got %d: %v", len(secretFiles), len(found), found)
	}

	for _, sec := range found {
		base := filepath.Base(sec)
		isSecret := false
		for _, expected := range secretFiles {
			if base == expected {
				isSecret = true
				break
			}
		}
		if !isSecret {
			t.Errorf("Non-secret file returned as secret: %s", base)
		}
	}
}

func TestLinuxEngine_BuildBwrapArgs(t *testing.T) {
	tempDir := t.TempDir()
	workspace := filepath.Join(tempDir, "workspace")
	if err := os.Mkdir(workspace, 0755); err != nil {
		t.Fatalf("Mkdir workspace failed: %v", err)
	}

	// Create .git directory
	gitDir := filepath.Join(workspace, ".git")
	if err := os.Mkdir(gitDir, 0755); err != nil {
		t.Fatalf("Mkdir .git failed: %v", err)
	}

	// Create a .env file to verify secret masking
	envFile := filepath.Join(workspace, ".env")
	if err := os.WriteFile(envFile, []byte("SECRET=1"), 0600); err != nil {
		t.Fatalf("WriteFile .env failed: %v", err)
	}

	sc, err := scratch.New(tempDir)
	if err != nil {
		t.Fatalf("scratch.New failed: %v", err)
	}
	defer func() {
		_ = sc.Cleanup()
	}()

	filter := seccomp.NewFilter()
	seccompFile, err := filter.CreateFilterFile("amd64")
	if err != nil {
		t.Fatalf("CreateFilterFile failed: %v", err)
	}
	defer func() {
		_ = seccompFile.Close()
		_ = os.Remove(seccompFile.Name())
	}()

	opts := Options{
		WorkspaceRoot:  workspace,
		Airgap:         true,
		AllowDirectNet: false,
	}

	eng := &LinuxEngine{
		opts:      opts,
		bwrapPath: "/usr/bin/bwrap",
		seccomp:   filter,
		cacheMgr:  cache.NewManager(),
	}

	mockHome := filepath.Join(tempDir, "home")
	args, err := eng.BuildBwrapArgs(sc, seccompFile, mockHome)
	if err != nil {
		t.Fatalf("BuildBwrapArgs failed: %v", err)
	}

	argsStr := strings.Join(args, " ")

	// 1. Mandatory namespace isolation
	if !strings.Contains(argsStr, "--unshare-user") ||
		!strings.Contains(argsStr, "--unshare-pid") ||
		!strings.Contains(argsStr, "--unshare-ipc") {
		t.Errorf("Missing namespace isolation flags: %s", argsStr)
	}

	// 2. Mandatory network isolation (V-09)
	if !strings.Contains(argsStr, "--unshare-net") {
		t.Errorf("Missing --unshare-net flag in proxy/airgap mode")
	}

	// 3. Git protection (V-03)
	if !strings.Contains(argsStr, "--ro-bind-try "+gitDir+" "+gitDir) {
		t.Errorf("Missing read-only .git mount: %s", argsStr)
	}

	// 4. Secret masking (V-04)
	if !strings.Contains(argsStr, "--ro-bind") || !strings.Contains(argsStr, envFile) {
		t.Errorf("Missing workspace secret masking mount for %s: %s", envFile, argsStr)
	}

	// 5. Seccomp filter attachment (Target 2)
	if !strings.Contains(argsStr, "--seccomp 3") {
		t.Errorf("Missing --seccomp 3 flag: %s", argsStr)
	}

	// 6. Die with parent and separator
	if !strings.Contains(argsStr, "--die-with-parent --") {
		t.Errorf("Missing --die-with-parent -- terminator: %s", argsStr)
	}
}

func TestLinuxEngine_NestedBypass(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}

	origVal := os.Getenv("__AIRLOCK_ACTIVE")
	_ = os.Setenv("__AIRLOCK_ACTIVE", "1")
	defer func() {
		_ = os.Setenv("__AIRLOCK_ACTIVE", origVal)
	}()

	tempDir := t.TempDir()
	opts := Options{
		WorkspaceRoot: tempDir,
	}

	// 1. Spoofed __AIRLOCK_ACTIVE=1 without kernel Seccomp MUST NOT bypass bwrap (AIR-03)
	unverifiedEng := &LinuxEngine{
		opts:      opts,
		bwrapPath: "/nonexistent/bwrap",
		seccomp:   seccomp.NewFilter(),
	}
	if _, err := unverifiedEng.Execute(context.Background(), []string{"/bin/sh", "-c", "exit 0"}); err == nil {
		t.Fatalf("AIR-03 VIOLATION: Spoofed __AIRLOCK_ACTIVE=1 bypassed bwrap without kernel confinement!")
	}

	// 2. Verified nested confinement skips inner bwrap while still sanitizing env & failing closed on --airgap
	eng := &LinuxEngine{
		opts:                  opts,
		bwrapPath:             "/nonexistent/bwrap", // would fail if executed
		nestedVerifiedForTest: true,
	}

	// Should execute directly via exec.Command without touching bwrapPath when kernel confinement is verified
	code, err := eng.Execute(context.Background(), []string{"/bin/sh", "-c", "exit 0"})
	if err != nil {
		t.Fatalf("Nested execution failed: %v", err)
	}
	if code != 0 {
		t.Errorf("Expected exit code 0, got %d", code)
	}

	// Requesting --airgap inside nested sandbox must fail closed
	airgapEng := &LinuxEngine{
		opts: Options{
			WorkspaceRoot: tempDir,
			Airgap:        true,
		},
		bwrapPath:             "/nonexistent/bwrap",
		nestedVerifiedForTest: true,
	}
	if _, err := airgapEng.Execute(context.Background(), []string{"/bin/sh", "-c", "exit 0"}); err == nil {
		t.Fatalf("AIR-03 VIOLATION: Nested --airgap did not fail closed!")
	}
}

func TestLinuxEngine_BuildBwrapArgs_DevAgent(t *testing.T) {
	tempDir := t.TempDir()
	workspace := filepath.Join(tempDir, "workspace")
	_ = os.Mkdir(workspace, 0755)

	sc, err := scratch.New(tempDir)
	if err != nil {
		t.Fatalf("Failed to create scratch: %v", err)
	}
	defer sc.Cleanup()

	filter := seccomp.NewFilter()
	seccompFile, err := filter.CreateFilterFile("amd64")
	if err != nil {
		t.Fatalf("CreateFilterFile failed: %v", err)
	}
	defer func() {
		_ = seccompFile.Close()
		_ = os.Remove(seccompFile.Name())
	}()

	opts := Options{
		WorkspaceRoot:  workspace,
		Profile:        "dev-agent",
		Airgap:         false,
		AllowDirectNet: false,
	}

	eng := &LinuxEngine{
		opts:      opts,
		bwrapPath: "/usr/bin/bwrap",
		seccomp:   filter,
		cacheMgr:  cache.NewManager(),
	}

	mockHome := filepath.Join(tempDir, "home")
	args, err := eng.BuildBwrapArgs(sc, seccompFile, mockHome)
	if err != nil {
		t.Fatalf("BuildBwrapArgs failed: %v", err)
	}

	argsStr := strings.Join(args, " ")

	// dev-agent profile must drop capabilities and mask host credentials & /proc/sys
	if !strings.Contains(argsStr, "--cap-drop ALL") {
		t.Errorf("dev-agent bwrap args missing --cap-drop ALL: %s", argsStr)
	}
	if !strings.Contains(argsStr, "/proc/sys") {
		t.Errorf("dev-agent bwrap args missing /proc/sys masking: %s", argsStr)
	}
	if !strings.Contains(argsStr, filepath.Join(mockHome, ".ssh")) {
		t.Errorf("dev-agent bwrap args missing ~/.ssh masking: %s", argsStr)
	}
	if !strings.Contains(argsStr, filepath.Join(mockHome, ".aws")) {
		t.Errorf("dev-agent bwrap args missing ~/.aws masking: %s", argsStr)
	}
	if !strings.Contains(argsStr, "--unshare-net") {
		t.Errorf("dev-agent without AllowDirectNet must unshare network: %s", argsStr)
	}

	// Verify AllowDirectNet allows network namespace sharing
	eng.opts.AllowDirectNet = true
	directArgs, err := eng.BuildBwrapArgs(sc, seccompFile, mockHome)
	if err != nil {
		t.Fatalf("BuildBwrapArgs with AllowDirectNet failed: %v", err)
	}
	directArgsStr := strings.Join(directArgs, " ")
	if strings.Contains(directArgsStr, "--unshare-net") {
		t.Errorf("dev-agent with AllowDirectNet must not unshare network: %s", directArgsStr)
	}

	// Verify Airgap overrides AllowDirectNet
	eng.opts.Airgap = true
	airgapArgs, err := eng.BuildBwrapArgs(sc, seccompFile, mockHome)
	if err != nil {
		t.Fatalf("BuildBwrapArgs with Airgap failed: %v", err)
	}
	airgapArgsStr := strings.Join(airgapArgs, " ")
	if !strings.Contains(airgapArgsStr, "--unshare-net") {
		t.Errorf("Airgap must always unshare network even if AllowDirectNet is set: %s", airgapArgsStr)
	}
}

func TestLinuxEngine_BuildBwrapArgs_MCPGateway(t *testing.T) {
	tempDir := t.TempDir()
	sc, err := scratch.New(tempDir)
	if err != nil {
		t.Fatalf("failed to initialize scratch manager: %v", err)
	}
	defer sc.Cleanup()

	filter := seccomp.NewFilter()
	seccompFile, err := filter.CreateFilterFile("amd64")
	if err != nil {
		t.Fatalf("failed to create seccomp filter file: %v", err)
	}
	defer func() {
		_ = seccompFile.Close()
		_ = os.Remove(seccompFile.Name())
	}()

	opts := Options{
		WorkspaceRoot:  filepath.Join(tempDir, "workspace"),
		Profile:        "mcp-gateway",
		Airgap:         false,
		AllowDirectNet: false,
	}

	eng := &LinuxEngine{
		opts:      opts,
		bwrapPath: "/usr/bin/bwrap",
		seccomp:   filter,
		cacheMgr:  cache.NewManager(),
	}

	mockHome := filepath.Join(tempDir, "home")
	args, err := eng.BuildBwrapArgs(sc, seccompFile, mockHome)
	if err != nil {
		t.Fatalf("BuildBwrapArgs failed: %v", err)
	}

	argsStr := strings.Join(args, " ")

	if !strings.Contains(argsStr, "--cap-drop ALL") {
		t.Errorf("mcp-gateway bwrap args missing --cap-drop ALL: %s", argsStr)
	}
	if !strings.Contains(argsStr, "/proc/sys") {
		t.Errorf("mcp-gateway bwrap args missing /proc/sys masking: %s", argsStr)
	}
	if !strings.Contains(argsStr, filepath.Join(mockHome, ".azure")) && !strings.Contains(argsStr, filepath.ToSlash(filepath.Join(mockHome, ".azure"))) {
		t.Errorf("mcp-gateway bwrap args missing ~/.azure masking: %s", argsStr)
	}
	if !strings.Contains(argsStr, filepath.Join(mockHome, ".ssh")) && !strings.Contains(argsStr, filepath.ToSlash(filepath.Join(mockHome, ".ssh"))) {
		t.Errorf("mcp-gateway bwrap args missing ~/.ssh masking: %s", argsStr)
	}
	if !strings.Contains(argsStr, "--unshare-net") {
		t.Errorf("mcp-gateway without AllowDirectNet must unshare network: %s", argsStr)
	}
}

func TestLinuxEngine_BuildBwrapArgs_WebWorker(t *testing.T) {
	tempDir := t.TempDir()
	sc, err := scratch.New(tempDir)
	if err != nil {
		t.Fatalf("failed to initialize scratch manager: %v", err)
	}
	defer sc.Cleanup()

	filter := seccomp.NewFilter()
	seccompFile, err := filter.CreateFilterFile("amd64")
	if err != nil {
		t.Fatalf("failed to create seccomp filter file: %v", err)
	}
	defer func() {
		_ = seccompFile.Close()
		_ = os.Remove(seccompFile.Name())
	}()

	workspace := filepath.Join(tempDir, "webroot")
	opts := Options{
		WorkspaceRoot:  workspace,
		Profile:        "web-worker",
		Airgap:         false,
		AllowDirectNet: true,
	}

	eng := &LinuxEngine{
		opts:      opts,
		bwrapPath: "/usr/bin/bwrap",
		seccomp:   filter,
		cacheMgr:  cache.NewManager(),
	}

	mockHome := filepath.Join(tempDir, "home")
	args, err := eng.BuildBwrapArgs(sc, seccompFile, mockHome)
	if err != nil {
		t.Fatalf("BuildBwrapArgs failed: %v", err)
	}

	argsStr := strings.Join(args, " ")

	if !strings.Contains(argsStr, "--cap-drop ALL") {
		t.Errorf("web-worker bwrap args missing --cap-drop ALL: %s", argsStr)
	}
	if !strings.Contains(argsStr, "--ro-bind "+workspace) {
		t.Errorf("web-worker bwrap args missing --ro-bind for workspace: %s", argsStr)
	}
	if !strings.Contains(argsStr, "--tmpfs "+sc.Root()) {
		t.Errorf("web-worker bwrap args missing --tmpfs for scratch: %s", argsStr)
	}
}

func TestLinuxEngine_BuildBwrapArgs_DirectoryMaskNeverUsesRegularFile(t *testing.T) {
	tempDir := t.TempDir()
	sc, err := scratch.New(tempDir)
	if err != nil {
		t.Fatalf("failed to initialize scratch manager: %v", err)
	}
	defer sc.Cleanup()

	filter := seccomp.NewFilter()
	seccompFile, err := filter.CreateFilterFile("amd64")
	if err != nil {
		t.Fatalf("failed to create seccomp filter file: %v", err)
	}
	defer func() {
		_ = seccompFile.Close()
		_ = os.Remove(seccompFile.Name())
	}()

	mockHome := filepath.Join(tempDir, "home")
	_ = os.MkdirAll(filepath.Join(mockHome, ".ssh"), 0700)
	_ = os.MkdirAll(filepath.Join(mockHome, ".cursor"), 0700)

	for _, prof := range []string{"mcp", "mcp-gateway", "untrusted-agent", "skill-install", "dev-agent"} {
		eng := &LinuxEngine{
			opts: Options{
				WorkspaceRoot: filepath.Join(tempDir, "workspace"),
				Profile:       prof,
			},
			bwrapPath: "/usr/bin/bwrap",
			seccomp:   filter,
			cacheMgr:  cache.NewManager(),
		}
		args, err := eng.BuildBwrapArgs(sc, seccompFile, mockHome)
		if err != nil {
			t.Fatalf("profile %s BuildBwrapArgs failed: %v", prof, err)
		}
		fileMask := filepath.Join(sc.Root(), ".airlock_secret_mask")
		for i := 0; i+2 < len(args); i++ {
			if args[i] == "--ro-bind-try" && args[i+1] == fileMask {
				target := args[i+2]
				base := filepath.Base(target)
				if base == ".ssh" || base == ".aws" || base == ".cursor" || base == ".vscode" || base == "cron.d" {
					t.Errorf("profile %s bound regular file mask %q onto directory target %q (causes ENOTDIR on Linux bwrap)", prof, fileMask, target)
				}
			}
		}

		// Verify macOS-only /Library/ targets are omitted on Linux and nested files precede parent dirs (prevents EROFS/EACCES)
		if prof == "untrusted-agent" {
			authKeysIdx, sshDirIdx := -1, -1
			for i, a := range args {
				slash := filepath.ToSlash(a)
				if strings.Contains(slash, "/Library/Application Support") ||
					strings.Contains(slash, "/Library/Keychains") ||
					strings.Contains(slash, "/Library/LaunchAgents") ||
					strings.Contains(slash, "/Library/Cookies") ||
					strings.Contains(slash, "/Library/Safari") {
					t.Errorf("untrusted-agent Linux bwrap args leaked macOS-only mask path %q", a)
				}
				if strings.HasSuffix(slash, "/.ssh/authorized_keys") {
					authKeysIdx = i
				}
				if strings.HasSuffix(slash, "/.ssh") {
					sshDirIdx = i
				}
			}
			if authKeysIdx == -1 || sshDirIdx == -1 || authKeysIdx > sshDirIdx {
				t.Errorf("untrusted-agent must mount ~/.ssh/authorized_keys BEFORE ~/.ssh (got authKeysIdx=%d sshDirIdx=%d)", authKeysIdx, sshDirIdx)
			}
		}
		if prof == "untrusted-agent" || prof == "skill-install" {
			localBin := filepath.ToSlash(filepath.Join(mockHome, ".local", "bin"))
			npmCache := filepath.ToSlash(filepath.Join(mockHome, ".npm"))
			for _, a := range args {
				slash := filepath.ToSlash(a)
				if slash == localBin || slash == npmCache {
					t.Errorf("%s Linux bwrap args must omit %q", prof, a)
				}
			}
		}
	}

	// skill-install must fail closed in BuildBwrapArgs if egress/proxy/domains are set
	for _, bad := range []Options{
		{WorkspaceRoot: filepath.Join(tempDir, "workspace"), Profile: "skill-install", AllowEgressHosts: []string{"example.com"}},
		{WorkspaceRoot: filepath.Join(tempDir, "workspace"), Profile: "skill-install", KeylessProxyAddr: "127.0.0.1:8443"},
		{WorkspaceRoot: filepath.Join(tempDir, "workspace"), Profile: "skill-install", AllowedDomains: []string{"example.com"}},
		{WorkspaceRoot: filepath.Join(tempDir, "workspace"), Profile: "skill-install", AllowDirectNet: true},
	} {
		engBad := &LinuxEngine{opts: bad, bwrapPath: "/usr/bin/bwrap", seccomp: filter, cacheMgr: cache.NewManager()}
		if _, err := engBad.BuildBwrapArgs(sc, seccompFile, mockHome); err == nil {
			t.Errorf("skill-install BuildBwrapArgs accepted forbidden network opts %+v", bad)
		}
	}

	// Forbidden unix socket (/var/run/docker.sock, /run/docker.sock, /private, /tmp, WorkspaceRoot, untrusted-agent /etc/ld.so.preload) and ExtraAllowRead/Write MUST fail closed
	wsDir := filepath.Join(tempDir, "workspace")
	for _, badSock := range []string{"/var/run/docker.sock", "/run/docker.sock", "/private", "/tmp", wsDir, "/etc/ld.so.preload"} {
		eng := &LinuxEngine{
			opts: Options{
				WorkspaceRoot:      wsDir,
				Profile:            "untrusted-agent",
				AllowedUnixSockets: []string{badSock},
			},
			bwrapPath: "/usr/bin/bwrap",
			seccomp:   filter,
			cacheMgr:  cache.NewManager(),
		}
		if _, err := eng.BuildBwrapArgs(sc, seccompFile, mockHome); err == nil {
			t.Errorf("FAIL-OPEN: LinuxEngine.BuildBwrapArgs accepted forbidden unix socket %q", badSock)
		}
	}
	for _, badExtra := range []string{"/var/run/docker.sock", "/run/docker.sock", mockHome, filepath.Join(mockHome, ".ssh")} {
		engR := &LinuxEngine{
			opts:      Options{WorkspaceRoot: filepath.Join(tempDir, "workspace"), ExtraAllowRead: []string{badExtra}},
			bwrapPath: "/usr/bin/bwrap", seccomp: filter, cacheMgr: cache.NewManager(),
		}
		if _, err := engR.BuildBwrapArgs(sc, seccompFile, mockHome); err == nil {
			t.Errorf("FAIL-OPEN: LinuxEngine.BuildBwrapArgs accepted forbidden ExtraAllowRead %q", badExtra)
		}
		engW := &LinuxEngine{
			opts:      Options{WorkspaceRoot: filepath.Join(tempDir, "workspace"), ExtraAllowWrite: []string{badExtra}},
			bwrapPath: "/usr/bin/bwrap", seccomp: filter, cacheMgr: cache.NewManager(),
		}
		if _, err := engW.BuildBwrapArgs(sc, seccompFile, mockHome); err == nil {
			t.Errorf("FAIL-OPEN: LinuxEngine.BuildBwrapArgs accepted forbidden ExtraAllowWrite %q", badExtra)
		}
	}

	// Nil scratch context MUST return error (never panic)
	engNilSC := &LinuxEngine{
		opts:      Options{WorkspaceRoot: wsDir},
		bwrapPath: "/usr/bin/bwrap", seccomp: filter, cacheMgr: cache.NewManager(),
	}
	if _, err := engNilSC.BuildBwrapArgs(nil, seccompFile, mockHome); err == nil {
		t.Errorf("FAIL-OPEN: BuildBwrapArgs accepted nil scratch context")
	}

	// Symlinked parent + nonexistent leaf targeting ~/.ssh/future_key MUST fail closed
	symParent := filepath.Join(tempDir, "sym_to_ssh")
	if err := os.Symlink(filepath.Join(mockHome, ".ssh"), symParent); err == nil {
		engSym := &LinuxEngine{
			opts:      Options{WorkspaceRoot: wsDir, ExtraAllowRead: []string{filepath.Join(symParent, "future_key")}},
			bwrapPath: "/usr/bin/bwrap", seccomp: filter, cacheMgr: cache.NewManager(),
		}
		if _, err := engSym.BuildBwrapArgs(sc, seccompFile, mockHome); err == nil {
			t.Errorf("FAIL-OPEN: symlinked parent + nonexistent leaf into ~/.ssh bypassed validateExtraPath")
		}
	}

	// Relative AllowedUnixSockets and CacheDir MUST fail closed
	for _, tc := range []struct {
		name string
		opts Options
	}{
		{"relative-socket", Options{WorkspaceRoot: wsDir, AllowedUnixSockets: []string{"rel/app.sock"}}},
		{"relative-cache", Options{WorkspaceRoot: wsDir, CacheDir: "rel/cache"}},
		{"traversal-read", Options{WorkspaceRoot: wsDir, ExtraAllowRead: []string{"../wsB"}}},
		{"traversal-write", Options{WorkspaceRoot: wsDir, ExtraAllowWrite: []string{"../wsB"}}},
		{"tilde-traversal-write", Options{WorkspaceRoot: wsDir, ExtraAllowWrite: []string{"~/../otheruser/data"}}},
		{"tilde-traversal-socket", Options{WorkspaceRoot: wsDir, AllowedUnixSockets: []string{"~/../otheruser/app.sock"}}},
		{"tilde-traversal-cache", Options{WorkspaceRoot: wsDir, CacheDir: "~/../otheruser/cache"}},
	} {
		eng := &LinuxEngine{opts: tc.opts, bwrapPath: "/usr/bin/bwrap", seccomp: filter, cacheMgr: cache.NewManager()}
		if _, err := eng.BuildBwrapArgs(sc, seccompFile, mockHome); err == nil {
			t.Errorf("FAIL-OPEN: %s accepted relative path", tc.name)
		}
	}

	// Symlinked WorkspaceRoot with ExtraAllowRead == WorkspaceRoot MUST NOT falsely fail,
	// CacheDir == WorkspaceRoot MUST NOT remount WorkspaceRoot read-only,
	// a second symlink alias (wsAlias -> realWS) in ExtraAllowWrite MUST NOT emit an unmasked RW bind,
	// and a socket pointing into WorkspaceRoot/.git MUST fail closed.
	realWS := filepath.Join(tempDir, "real_ws")
	_ = os.MkdirAll(filepath.Join(realWS, ".git"), 0755)
	symWS := filepath.Join(tempDir, "sym_ws")
	wsAlias := filepath.Join(tempDir, "ws_alias")
	symGit := filepath.Join(tempDir, "sym_git")
	if err := os.Symlink(realWS, symWS); err == nil {
		_ = os.Symlink(realWS, wsAlias)
		_ = os.Symlink(filepath.Join(realWS, ".git"), symGit)
		engWS := &LinuxEngine{
			opts:      Options{WorkspaceRoot: symWS, ExtraAllowRead: []string{symWS, realWS}, ExtraAllowWrite: []string{wsAlias, realWS}, CacheDir: symWS},
			bwrapPath: "/usr/bin/bwrap", seccomp: filter, cacheMgr: cache.NewManager(),
		}
		gotArgs, err := engWS.BuildBwrapArgs(sc, seccompFile, mockHome)
		if err != nil {
			t.Errorf("unexpected error for symlinked WorkspaceRoot == ExtraAllowRead/CacheDir: %v", err)
		}
		for i := 0; i+2 < len(gotArgs); i++ {
			if gotArgs[i] == "--ro-bind-try" && gotArgs[i+1] == symWS && gotArgs[i+2] == symWS {
				t.Errorf("CacheDir == WorkspaceRoot erroneously remounted workspace read-only")
			}
			if (gotArgs[i] == "--bind-try" || gotArgs[i] == "--ro-bind-try") && (gotArgs[i+1] == wsAlias || gotArgs[i+1] == realWS) {
				t.Errorf("FAIL-OPEN: symlink/resolved workspace alias %q emitted second unmasked mount", gotArgs[i+1])
			}
		}
		engSockGit := &LinuxEngine{
			opts:      Options{WorkspaceRoot: symWS, AllowedUnixSockets: []string{symGit}},
			bwrapPath: "/usr/bin/bwrap", seccomp: filter, cacheMgr: cache.NewManager(),
		}
		if _, err := engSockGit.BuildBwrapArgs(sc, seccompFile, mockHome); err == nil {
			t.Errorf("FAIL-OPEN: AllowedUnixSockets accepted symlink into WorkspaceRoot/.git")
		}
	}
}

func TestLinuxEngine_BuildBwrapArgs_ExtraDenyReadSymlinkAndTilde(t *testing.T) {
	tempDir := t.TempDir()
	wsDir := filepath.Join(tempDir, "ws")
	mockHome := filepath.Join(tempDir, "home")
	realSecret := filepath.Join(tempDir, "real_secret")
	symSecret := filepath.Join(tempDir, "sym_secret")
	tildeSecret := filepath.Join(mockHome, "secret_dir")
	for _, d := range []string{wsDir, realSecret, tildeSecret} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatalf("MkdirAll %s failed: %v", d, err)
		}
	}
	if err := os.Symlink(realSecret, symSecret); err != nil {
		t.Fatalf("Symlink failed: %v", err)
	}

	sc, err := scratch.New(tempDir)
	if err != nil {
		t.Fatalf("scratch.New failed: %v", err)
	}
	defer func() { _ = sc.Cleanup() }()

	filter := seccomp.NewFilter()
	seccompFile, err := filter.CreateFilterFile("amd64")
	if err != nil {
		t.Fatalf("CreateFilterFile failed: %v", err)
	}
	defer func() {
		_ = seccompFile.Close()
		_ = os.Remove(seccompFile.Name())
	}()

	eng := &LinuxEngine{
		opts: Options{
			WorkspaceRoot: wsDir,
			ExtraDenyRead: []string{symSecret, "~/secret_dir"},
		},
		bwrapPath: "/usr/bin/bwrap",
		seccomp:   filter,
		cacheMgr:  cache.NewManager(),
	}
	args, err := eng.BuildBwrapArgs(sc, seccompFile, mockHome)
	if err != nil {
		t.Fatalf("BuildBwrapArgs failed: %v", err)
	}

	resolvedRealSecret, err := filepath.EvalSymlinks(realSecret)
	if err != nil {
		t.Fatalf("EvalSymlinks failed: %v", err)
	}
	hasMask := func(target, maskSubstr string) bool {
		for i := 0; i+2 < len(args); i++ {
			if (args[i] == "--ro-bind-try" || args[i] == "--ro-bind") && strings.Contains(args[i+1], maskSubstr) && args[i+2] == target {
				return true
			}
		}
		return false
	}
	// symSecret is Lstat'd as a symlink (file mask), resolved real target & ~/secret_dir are directories (dir mask).
	for _, tc := range []struct {
		target string
		mask   string
	}{
		{symSecret, ".airlock_secret_mask"},
		{resolvedRealSecret, ".airlock_secret_dir_mask"},
		{tildeSecret, ".airlock_secret_dir_mask"},
	} {
		if !hasMask(tc.target, tc.mask) {
			t.Errorf("FAIL-OPEN: expected bwrap deny-read %s mount for %q, args=%v", tc.mask, tc.target, args)
		}
	}
}
