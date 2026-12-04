package vet

import (
	"strings"
	"testing"

	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/seatbelt"
)

func hasSirenRule(findings []SirenFinding, ruleID string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

func TestSirenLint_ValidHardenedProfilesPassCleanly(t *testing.T) {
	gen := seatbelt.NewGenerator()
	cases := []struct {
		name   string
		cfg    *config.Config
		params seatbelt.Params
	}{
		{
			name: "default-proxy-hardened",
			cfg:  config.DefaultConfig(),
			params: seatbelt.Params{
				UserHome:      "/Users/devuser",
				WorkspaceRoot: "/Users/devuser/code/app",
				ScratchDir:    "/tmp/airlock-vet-test",
				ProxyPort:     18443,
			},
		},
		{
			name: "dev-agent-hardened",
			cfg: func() *config.Config {
				c, _ := config.GetBuiltinProfile(config.ProfileDevAgent)
				return c
			}(),
			params: seatbelt.Params{
				Profile:       "dev-agent",
				UserHome:      "/Users/devuser",
				WorkspaceRoot: "/Users/devuser/code/app",
				ScratchDir:    "/tmp/airlock-vet-test",
				ProxyPort:     18443,
				AntiLoopback:  true,
			},
		},
		{
			name: "airgap-hardened",
			cfg: func() *config.Config {
				c, _ := config.GetBuiltinProfile(config.ProfileAirgap)
				return c
			}(),
			params: seatbelt.Params{
				UserHome:      "/Users/devuser",
				WorkspaceRoot: "/Users/devuser/code/app",
				ScratchDir:    "/tmp/airlock-vet-test",
				Airgap:        true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sb, err := gen.Generate(tc.params)
			if err != nil {
				t.Fatalf("Generate failed: %v", err)
			}
			findings, err := VetProfileStrict(tc.cfg, sb)
			if err != nil {
				t.Fatalf("VetProfileStrict returned error: %v", err)
			}
			if len(findings) != 0 {
				t.Fatalf("expected 0 Siren findings for hardened profile %s, got %+v", tc.name, findings)
			}
		})
	}
}

func TestSirenLint_AdversarialCommentAndWhitespaceEvasion(t *testing.T) {
	// Crafted SBPL hiding broad (allow file-read*) and (allow default) behind comments & newlines
	evasiveSBPL := `
(version 1)
(allow
  ;; innocuous looking comment to trick naive regexes
  default)
(allow
  ; split across lines with tabs and comments
  file-read*
)
`
	findings, err := VetProfileStrict(nil, evasiveSBPL)
	if err != nil {
		t.Fatalf("unexpected parse error on valid evasive SBPL: %v", err)
	}
	if !hasSirenRule(findings, "AIRLOCK-SIREN-006") {
		t.Errorf("expected AIRLOCK-SIREN-006 for comment-evaded (allow default), got %+v", findings)
	}
	if !hasSirenRule(findings, "AIRLOCK-SIREN-001") {
		t.Errorf("expected AIRLOCK-SIREN-001 for comment-evaded broad (allow file-read*) without denies, got %+v", findings)
	}
	if !hasSirenRule(findings, "AIRLOCK-SIREN-002") {
		t.Errorf("expected AIRLOCK-SIREN-002 for missing ~/.ssh, ~/.aws, docker.sock denies, got %+v", findings)
	}
}

func TestSirenLint_AdversarialLastMatchWinsOverride(t *testing.T) {
	// Places broad (allow file-read*) AFTER credential denies so Seatbelt's last-match-wins
	// semantics silently nullify the earlier denies!
	reorderedSBPL := `
(version 1)
(deny default)
(deny file-read* file-write*
  (subpath "/Users/dev/.ssh")
  (subpath "/Users/dev/.aws")
  (literal "/var/run/docker.sock"))
;; Attacker appends broad allow AFTER denies:
(allow
  ; bypass!
  file-read*)
(deny network*)
`
	findings, err := VetProfileStrict(config.DefaultConfig(), reorderedSBPL)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if !hasSirenRule(findings, "AIRLOCK-SIREN-001") {
		t.Fatalf("expected AIRLOCK-SIREN-001 when broad (allow file-read*) overrides earlier credential denies, got %+v", findings)
	}
}

func TestSirenLint_AdversarialMissingIndividualCredentialDenies(t *testing.T) {
	// Has ~/.ssh and ~/.aws denies, but omits /var/run/docker.sock
	missingDockerSock := `
(version 1)
(deny default)
(allow file-read*)
(deny file-read* file-write*
  (subpath "/Users/dev/.ssh")
  (subpath "/Users/dev/.aws"))
(deny network*)
`
	findings, err := VetProfileStrict(config.DefaultConfig(), missingDockerSock)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !hasSirenRule(findings, "AIRLOCK-SIREN-002") {
		t.Fatalf("expected AIRLOCK-SIREN-002 for missing docker.sock deny, got %+v", findings)
	}
	foundDocker := false
	for _, f := range findings {
		if strings.Contains(f.Summary, "docker.sock") {
			foundDocker = true
		}
	}
	if !foundDocker {
		t.Errorf("expected finding summary mentioning docker.sock, got %+v", findings)
	}
}

func TestSirenLint_AdversarialWildcardNetworkEgress(t *testing.T) {
	wildcardSBPL := `
(version 1)
(deny default)
(allow file-read*)
(deny file-read* file-write*
  (subpath "/Users/dev/.ssh")
  (subpath "/Users/dev/.aws")
  (literal "/var/run/docker.sock"))
(allow network-outbound (to tcp "*:443"))
`
	findings, err := VetProfileStrict(config.DefaultConfig(), wildcardSBPL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !hasSirenRule(findings, "AIRLOCK-SIREN-003") {
		t.Fatalf("expected AIRLOCK-SIREN-003 for wildcard egress without allowlist, got %+v", findings)
	}

	// Config-level wildcard & cloud IMDS egress rules
	badCfg := config.DefaultConfig()
	badCfg.Network.AllowDomains = []string{"*", "*.com", "169.254.169.254", "10.0.0.1"}
	cfgFindings, err := VetProfileStrict(badCfg, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !hasSirenRule(cfgFindings, "AIRLOCK-SIREN-003") {
		t.Fatalf("expected AIRLOCK-SIREN-003 for wildcard/IMDS config allow_domains, got %+v", cfgFindings)
	}
}

func TestSirenLint_AdversarialRelativePathAndLinkerSmuggling(t *testing.T) {
	badCfg := config.DefaultConfig()
	badCfg.Env.Allow = []string{"LD_PRELOAD", "PYTHONPATH", "PATH=./bin:/usr/bin"}

	findings, err := VetProfileStrict(badCfg, "--setenv PATH .:/usr/bin:/bin")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !hasSirenRule(findings, "AIRLOCK-SIREN-004") {
		t.Fatalf("expected AIRLOCK-SIREN-004 for relative PATH and linker vars, got %+v", findings)
	}
}

func TestSirenLint_AdversarialDisabledSeccompAndFailOpenDegraded(t *testing.T) {
	degradedProfile := `
landlock:
  allow_fs=/
  seccomp: disabled
  io_uring=allow
  x32_abi=allow
  --allow-degraded-local
`
	badCfg := config.DefaultConfig()
	badCfg.Mode = config.ModePermissive
	badCfg.Vetting.IgnoredRules = []string{"ARGUS-CMD-01"}

	findings, err := VetProfileStrict(badCfg, degradedProfile)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{"AIRLOCK-SIREN-001", "AIRLOCK-SIREN-005", "AIRLOCK-SIREN-006"} {
		if !hasSirenRule(findings, want) {
			t.Errorf("expected finding %s, got %+v", want, findings)
		}
	}
}

func TestSirenLint_AdversarialMalformedSBPLFailsClosed(t *testing.T) {
	malformed := `(version 1) (deny default (allow file-read*`
	_, err := VetProfileStrict(nil, malformed)
	if err == nil {
		t.Fatal("expected fail-closed error on malformed/unbalanced SBPL, got nil")
	}
}

func TestSirenLint_Rule13PolinRiderGitCredsAndIDEDirectories(t *testing.T) {
	// Missing ~/.git-credentials and IDE stores despite denying ~/.ssh, ~/.aws, ~/.locksmith, ~/.zsh_history, docker.sock
	missingPolinRiderSBPL := `
(version 1)
(deny default)
(allow file-read*)
(deny file-read* file-write*
  (subpath "/Users/dev/.ssh")
  (subpath "/Users/dev/.aws")
  (subpath "/Users/dev/.locksmith")
  (literal "/Users/dev/.zsh_history")
  (literal "/var/run/docker.sock"))
(deny network*)
`
	findings, err := VetProfileStrict(config.DefaultConfig(), missingPolinRiderSBPL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !hasSirenRule(findings, "AIRLOCK-SIREN-013") {
		t.Fatalf("expected AIRLOCK-SIREN-013 when ~/.git-credentials and IDE stores are missing, got %+v", findings)
	}

	// Verify specific target names appear in findings
	wantTargets := []string{"~/.git-credentials", "~/.cursor", "~/.vscode", "~/.gemini", "~/.antigravity", "~/Library/Application Support/Cursor"}
	for _, want := range wantTargets {
		matched := false
		for _, f := range findings {
			if f.RuleID == "AIRLOCK-SIREN-013" && strings.Contains(f.Summary, want) {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("expected AIRLOCK-SIREN-013 finding mentioning %s, got %+v", want, findings)
		}
	}

	// Last-match-wins bypass: explicit allow for ~/.cursor AFTER deny must trigger AIRLOCK-SIREN-013
	overrideSBPL := `
(version 1)
(deny default)
(allow file-read*)
(deny file-read* file-write*
  (subpath "/Users/dev/.ssh")
  (subpath "/Users/dev/.aws")
  (subpath "/Users/dev/.locksmith")
  (literal "/Users/dev/.zsh_history")
  (literal "/var/run/docker.sock")
  (literal "/Users/dev/.git-credentials")
  (subpath "/Users/dev/.cursor")
  (subpath "/Users/dev/.vscode")
  (subpath "/Users/dev/.gemini")
  (subpath "/Users/dev/.antigravity")
  (subpath "/Users/dev/Library/Application Support/Cursor")
  (subpath "/Users/dev/Library/Application Support/Code")
  (subpath "/Users/dev/Library/Application Support/Antigravity")
  (subpath "/Users/dev/.config/Cursor")
  (subpath "/Users/dev/.config/Code"))
(allow file-read* (subpath "/Users/dev/.cursor"))
(deny network*)
`
	overrideFindings, err := VetProfileStrict(config.DefaultConfig(), overrideSBPL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !hasSirenRule(overrideFindings, "AIRLOCK-SIREN-013") {
		t.Fatalf("expected AIRLOCK-SIREN-013 on last-match-wins allow override for ~/.cursor, got %+v", overrideFindings)
	}

	// Landlock profile explicitly allowing ~/.git-credentials (even with "deny" in username!) must trigger AIRLOCK-SIREN-013
	llFindings, err := VetProfileStrict(nil, "path_beneath:/home/deny/.git-credentials\n")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !hasSirenRule(llFindings, "AIRLOCK-SIREN-013") {
		t.Fatalf("expected AIRLOCK-SIREN-013 for Landlock allow on .git-credentials (even with 'deny' in path), got %+v", llFindings)
	}

	// Write-only escape: SBPL that denies file-read* on ~/.cursor but allows file-write* on ~/.cursor MUST fail Rule #13!
	writeEscapeSBPL := `
(version 1)
(deny default)
(allow file-read*)
(deny file-read* file-write*
  (subpath "/Users/dev/.ssh")
  (subpath "/Users/dev/.aws")
  (subpath "/Users/dev/.locksmith")
  (literal "/Users/dev/.zsh_history")
  (literal "/var/run/docker.sock")
  (literal "/Users/dev/.git-credentials")
  (literal "/Users/dev/.netrc")
  (literal "/Users/dev/.npmrc")
  (literal "/Users/dev/.pypirc")
  (literal "/Users/dev/.gem/credentials")
  (literal "/Users/dev/.cargo/credentials.toml")
  (subpath "/Users/dev/.cursor")
  (subpath "/Users/dev/.vscode")
  (subpath "/Users/dev/.gemini")
  (subpath "/Users/dev/.antigravity")
  (subpath "/Users/dev/Library/Application Support/Cursor")
  (subpath "/Users/dev/Library/Application Support/Code")
  (subpath "/Users/dev/Library/Application Support/Antigravity")
  (subpath "/Users/dev/.config/Cursor")
  (subpath "/Users/dev/.config/Code"))
(allow file-write* (subpath "/Users/dev/.cursor"))
(deny network*)
`
	writeFindings, err := VetProfileStrict(config.DefaultConfig(), writeEscapeSBPL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !hasSirenRule(writeFindings, "AIRLOCK-SIREN-013") {
		t.Fatalf("FAIL-OPEN: expected AIRLOCK-SIREN-013 on file-write* override for ~/.cursor, got %+v", writeFindings)
	}

	// Landlock/bwrap checks must also catch .gem/credentials, .cargo/credentials.toml, and Application Support/{Cursor,Code,Antigravity}
	for _, llCase := range []string{
		"path_beneath:/home/dev/.gem/credentials\n",
		"path_beneath:/home/dev/.cargo/credentials.toml\n",
		"allow_read=/Users/dev/Library/Application Support/Cursor\n",
		"allow_read=/Users/dev/Library/Application Support/Code\n",
		"allow_read=/Users/dev/Library/Application Support/Antigravity\n",
	} {
		f, err := VetProfileStrict(nil, llCase)
		if err != nil {
			t.Fatalf("unexpected error for %q: %v", llCase, err)
		}
		if !hasSirenRule(f, "AIRLOCK-SIREN-013") {
			t.Errorf("FAIL-OPEN: expected AIRLOCK-SIREN-013 for Landlock rule %q, got %+v", llCase, f)
		}
	}

	// Post-deny predicated ancestor allow (including (param "HOME"), uncleaned /., prefix, home-subpath, regex)
	// MUST be caught as an ancestor override of all credential & IDE denials!
	for _, ancestorRule := range []string{
		`(allow file-read* file-write* (subpath "/Users/dev"))`,
		`(allow file-read* (subpath "/"))`,
		`(allow file-write* (subpath "/Users/dev/.config"))`,
		`(allow file-read* (subpath user-home))`,
		`(allow file-read* file-write* (subpath (param "HOME")))`,
		`(allow file-read* (subpath (string-append (param "HOME") "/.config")))`,
		`(allow file-read* (subpath "/Users/dev/."))`,
		`(allow file-read* (prefix "/Users/dev"))`,
		`(allow file-read* file-write* (prefix "/U"))`,
		`(allow file-write* (home-subpath "/.config"))`,
		`(allow file-read* file-write* (home-prefix "/.c"))`,
		`(allow file-read* (home-prefix "/.g"))`,
		`(allow file-read* (regex #".*"))`,
		`(allow file-read* (regex #"^/Users"))`,
		`(allow file-read* (path-regex #"."))`,
		`(allow file-read* (home-regex #"."))`,
		`(allow file-read* file-write* (subpath (string-append "/Users/dev/" ".cursor")))`,
		`(allow file-read* file-write* (subpath (string-append user-home "/.cur" "sor")))`,
		`(allow file-read* file-write* (literal (string-append (param "HOME") "/.git-" "credentials")))`,
		`(allow file-write-create file-write-unlink (subpath "/Users/dev/.cursor"))`,
	} {
		ancestorSBPL := strings.Replace(writeEscapeSBPL, `(allow file-write* (subpath "/Users/dev/.cursor"))`, ancestorRule, 1)
		af, err := VetProfileStrict(config.DefaultConfig(), ancestorSBPL)
		if err != nil {
			t.Fatalf("unexpected error for %q: %v", ancestorRule, err)
		}
		if !hasSirenRule(af, "AIRLOCK-SIREN-013") && !hasSirenRule(af, "AIRLOCK-SIREN-001") {
			t.Errorf("FAIL-OPEN: post-deny ancestor rule %q bypassed Siren lint (findings=%+v)", ancestorRule, af)
		}
	}

	// Non-"dev" username (alice) prefix and regex escapes (including APFS /System/Volumes/Data/Users/alice)
	// plus nested string-append and regex string-append MUST also be caught dynamically!
	aliceSBPL := strings.ReplaceAll(writeEscapeSBPL, "/Users/dev", "/Users/alice")
	for _, aliceRule := range []string{
		`(allow file-read* (prefix "/Users/alice/.s"))`,
		`(allow file-read* (regex #"^/Users/alice/\.c[u]rsor"))`,
		`(allow file-read* (prefix "/System/Volumes/Data/Users/alice/.s"))`,
		`(allow file-read* (regex #"^/System/Volumes/Data/Users/alice/\.c[u]rsor"))`,
		`(allow file-read* file-write* (subpath (string-append (string-append user-home "/.cur") "sor")))`,
		`(allow file-read* (prefix (string-append (string-append user-home "/.") "s")))`,
		`(allow file-read* (subpath (string-append (string-append user-home "/.con") "fig")))`,
		`(allow file-read* (regex (string-append "^" user-home "/\\.c[u]rsor")))`,
	} {
		aCase := strings.Replace(aliceSBPL, `(allow file-write* (subpath "/Users/alice/.cursor"))`, aliceRule, 1)
		af, err := VetProfileStrict(config.DefaultConfig(), aCase)
		if err != nil {
			t.Fatalf("unexpected error for %q: %v", aliceRule, err)
		}
		if !hasSirenRule(af, "AIRLOCK-SIREN-013") && !hasSirenRule(af, "AIRLOCK-SIREN-001") {
			t.Errorf("FAIL-OPEN (non-dev/nested): %q bypassed Siren lint (findings=%+v)", aliceRule, af)
		}
	}

	// AIRLOCK-SIREN-007 MUST still fire when .git write protection is omitted even though /.git-credentials is denied,
	// AND must catch post-deny (allow file-write* (regex #"/\.git/hooks"))!
	noGitDenySBPL := strings.Replace(writeEscapeSBPL, `(allow file-write* (subpath "/Users/dev/.cursor"))`, `(allow file-write* (subpath "/tmp/work"))`, 1)
	gitFindings, err := VetProfileStrict(config.DefaultConfig(), noGitDenySBPL)
	if err != nil {
		t.Fatalf("unexpected error on noGitDenySBPL: %v", err)
	}
	if !hasSirenRule(gitFindings, "AIRLOCK-SIREN-007") {
		t.Fatalf("FAIL-OPEN: /.git-credentials masked missing .git write denial (AIRLOCK-SIREN-007 did not fire): %+v", gitFindings)
	}
	gitRegexOverrideSBPL := strings.Replace(writeEscapeSBPL, `(allow file-write* (subpath "/Users/dev/.cursor"))`, "(deny file-write* (subpath \"/tmp/work/.git\"))\n(allow file-write* (regex #\"/\\.git/hooks\"))", 1)
	gitRegexFindings, err := VetProfileStrict(config.DefaultConfig(), gitRegexOverrideSBPL)
	if err != nil {
		t.Fatalf("unexpected error on gitRegexOverrideSBPL: %v", err)
	}
	if !hasSirenRule(gitRegexFindings, "AIRLOCK-SIREN-007") {
		t.Fatalf("FAIL-OPEN: post-deny (allow file-write* (regex #\"/\\.git/hooks\")) bypassed AIRLOCK-SIREN-007: %+v", gitRegexFindings)
	}

	// Single-line bwrap combining Airlock's own secret-mask mount with an evil --bind ~/.ssh,
	// mask-pair .. traversal smuggling, mask inside ~/.ssh, --dev-bind /, --dev-bind docker.sock, ~/.locksmith, ~/.gnupg, .env, and quoted spaces MUST be caught!
	for _, badLL := range []string{
		"bwrap --ro-bind-try /tmp/sc/.airlock_secret_dir_mask /home/dev/.aws --bind /home/dev/.ssh /home/dev/.ssh -- /bin/sh\n",
		"bwrap --bind /home/dev/.airlock_secret_mask/../.ssh /home/dev/.ssh -- /bin/sh\n",
		"bwrap --ro-bind /home/dev/.ssh/.airlock_secret_mask /tmp/out -- /bin/sh\n",
		"bwrap --dev-bind / / -- /bin/sh\n",
		"bwrap --dev-bind /var/run/docker.sock /var/run/docker.sock -- /bin/sh\n",
		"path_beneath:/home/dev/.locksmith\n",
		"path_beneath:/home/dev/.gnupg\n",
		"path_beneath:/home/dev/work/.env.local\n",
		`allow_read="/Users/dev/Library/Application Support"` + "\n",
	} {
		bf, err := VetProfileStrict(nil, badLL)
		if err != nil {
			t.Fatalf("unexpected error for %q: %v", badLL, err)
		}
		if len(bf) == 0 {
			t.Errorf("FAIL-OPEN: Landlock/bwrap rule %q returned 0 findings", badLL)
		}
	}

	// Landlock clean absolute rule path_beneath:/usr and Airlock's own secret mask mounts MUST NOT false-positive,
	// while path_beneath:/, allow path=/, allow_write=/, path_beneath:/home/dev, path_beneath:/run, --bind / /mnt MUST trigger AIRLOCK-SIREN-001!
	cleanLL, err := VetProfileStrict(nil, "path_beneath:/usr\n--ro-bind-try /tmp/sc/.airlock_secret_dir_mask /home/dev/.ssh\n")
	if err != nil {
		t.Fatalf("unexpected error on clean Landlock/bwrap rules: %v", err)
	}
	if len(cleanLL) != 0 {
		t.Errorf("FALSE POSITIVE: clean Landlock/bwrap rules triggered Siren findings: %+v", cleanLL)
	}
	for _, badRoot := range []string{
		"path_beneath:/\n",
		"allow_fs=/\n",
		"allow_write=/\n",
		"allow path=/ access=0xffff\n",
		"path_beneath:/home/dev\n",
		"path_beneath:/run\n",
		"bwrap --bind / / -- /bin/sh\n",
		"bwrap --bind / /mnt -- /bin/sh\n",
		"bwrap --ro-bind /home/dev /home/dev -- /bin/sh\n",
	} {
		rf, err := VetProfileStrict(nil, badRoot)
		if err != nil {
			t.Fatalf("unexpected error for %q: %v", badRoot, err)
		}
		if !hasSirenRule(rf, "AIRLOCK-SIREN-001") {
			t.Errorf("FAIL-OPEN: expected AIRLOCK-SIREN-001 for %q, got %+v", badRoot, rf)
		}
	}

	// Regression tests for strict deny semantics:
	// 1. Narrow (deny file-write-data ...) MUST NOT satisfy .git or credential full write protection.
	narrowWriteSBPL := `
(version 1)
(deny default)
(allow file-read*)
(allow file-write* (subpath "/workspace"))
(deny file-read* file-write-data
  (subpath "/Users/dev/.ssh")
  (subpath "/Users/dev/.aws")
  (subpath "/Users/dev/.locksmith")
  (literal "/Users/dev/.zsh_history")
  (literal "/var/run/docker.sock")
  (literal "/Users/dev/.git-credentials")
  (literal "/Users/dev/.netrc")
  (literal "/Users/dev/.npmrc")
  (literal "/Users/dev/.pypirc")
  (literal "/Users/dev/.gem/credentials")
  (literal "/Users/dev/.cargo/credentials.toml")
  (subpath "/Users/dev/.cursor")
  (subpath "/Users/dev/.vscode")
  (subpath "/Users/dev/.gemini")
  (subpath "/Users/dev/.antigravity")
  (subpath "/Users/dev/Library/Application Support/Cursor")
  (subpath "/Users/dev/Library/Application Support/Code")
  (subpath "/Users/dev/Library/Application Support/Antigravity")
  (subpath "/Users/dev/.config/Cursor")
  (subpath "/Users/dev/.config/Code")
  (subpath "/workspace/.git"))
`
	narrowF, err := VetProfileStrict(nil, narrowWriteSBPL)
	if err != nil {
		t.Fatalf("unexpected error on narrowWriteSBPL: %v", err)
	}
	if !hasSirenRule(narrowF, "AIRLOCK-SIREN-007") || !hasSirenRule(narrowF, "AIRLOCK-SIREN-013") {
		t.Errorf("FAIL-OPEN: narrow (deny file-write-data ...) satisfied write denies: %+v", narrowF)
	}

	// 2. Decoy child literal and unsatisfiable require-all MUST NOT satisfy credential or .git denies.
	decoySBPL := `
(version 1)
(deny default)
(allow file-read*)
(allow file-write* (subpath "/workspace"))
(deny file-read* file-write*
  (literal "/Users/dev/.ssh/dummy")
  (require-all (subpath "/Users/dev/.aws") (literal "/nonexistent"))
  (subpath "/workspace/.git/hooks/dummy"))
`
	decoyF, err := VetProfileStrict(nil, decoySBPL)
	if err != nil {
		t.Fatalf("unexpected error on decoySBPL: %v", err)
	}
	if !hasSirenRule(decoyF, "AIRLOCK-SIREN-002") || !hasSirenRule(decoyF, "AIRLOCK-SIREN-007") {
		t.Errorf("FAIL-OPEN: decoy child or require-all satisfied denies: %+v", decoyF)
	}

	// 3. Scheme (define h user-home) alias re-allowing home MUST be caught as broad allow override.
	aliasSBPL := `
(version 1)
(deny default)
(define user-home (if (param "HOME") (param "HOME") "/Users/dev"))
(define h user-home)
(allow file-read*)
(allow file-write* (subpath "/workspace"))
(deny file-read* file-write* (subpath (string-append user-home "/.ssh")))
(allow file-read* (subpath (string-append h "/.config")))
`
	aliasF, err := VetProfileStrict(nil, aliasSBPL)
	if err != nil {
		t.Fatalf("unexpected error on aliasSBPL: %v", err)
	}
	if !hasSirenRule(aliasF, "AIRLOCK-SIREN-001") {
		t.Errorf("FAIL-OPEN: (define h user-home) alias evaded broad allow detection: %+v", aliasF)
	}
}
