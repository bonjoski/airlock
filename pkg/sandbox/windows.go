//go:build windows

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/bonjoski/airlock/pkg/cache"
	"github.com/bonjoski/airlock/pkg/env"
	"github.com/bonjoski/airlock/pkg/proxy"
	"github.com/bonjoski/airlock/pkg/pty"
	"github.com/bonjoski/airlock/pkg/scratch"
	"github.com/bonjoski/airlock/pkg/vet"
)

var (
	kernel32                     = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW         = kernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = kernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = kernel32.NewProc("AssignProcessToJobObject")
	procCloseHandle              = kernel32.NewProc("CloseHandle")
	procOpenProcess              = kernel32.NewProc("OpenProcess")
)

const (
	jobObjectExtendedLimitInformationClass = 9
	jobObjectLimitKillOnJobClose           = 0x00002000
	jobObjectLimitDieOnUnhandledException  = 0x00000400
	jobObjectLimitActiveProcess            = 0x00000008

	processSetQuota  = 0x0100
	processTerminate = 0x0001
)

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type jobObjectExtendedLimitInformation struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// WindowsEngine executes commands under Windows Job Object process confinement.
type WindowsEngine struct {
	opts     Options
	cacheMgr cache.Manager
	detector pty.Detector
}

// NewWindowsEngine creates a new Windows sandbox engine using Job Objects and proxy isolation.
func NewWindowsEngine(opts Options) (*WindowsEngine, error) {
	return &WindowsEngine{
		opts:     opts,
		cacheMgr: cache.NewManager(),
		detector: pty.NewDetector(),
	}, nil
}

// Execute runs the target command within the hardened Windows sandbox boundary.
func (w *WindowsEngine) Execute(ctx context.Context, cmdArgs []string) (int, error) {
	if len(cmdArgs) == 0 {
		return 1, errors.New("sandbox: no command specified for execution")
	}
	if err := ValidateArchiveCommandConfinement(w.opts.WorkspaceRoot, w.opts.WorkingDir, cmdArgs); err != nil {
		return 1, err
	}
	if err := w.runWindowsPreExecVet(ctx, cmdArgs); err != nil {
		return 1, err
	}
	if os.Getenv("__AIRLOCK_ACTIVE") == "1" {
		return w.runWindowsNested(ctx, cmdArgs)
	}

	_, _ = scratch.ScavengeOrphans(w.opts.ScratchBase, 24*time.Hour)
	sc, err := scratch.NewWithOptions(scratch.Options{
		BaseDir:           w.opts.ScratchBase,
		EnableHoneytokens: w.opts.EnableHoneytokens,
		ActiveProfile:     w.opts.Profile,
		SessionID:         w.opts.SessionID,
	})
	if err != nil {
		return 1, fmt.Errorf("sandbox: failed to provision ephemeral scratch directory: %w", err)
	}
	defer func() { _ = sc.Cleanup() }()

	var canaryMatcher proxy.CanaryMatcher
	if w.opts.EnableHoneytokens && len(sc.Canaries()) > 0 {
		canaryMatcher = proxy.NewSessionCanaryMatcher(sc.Canaries())
	}

	proxyURL, dnsAddr, closeProxy, err := w.startWindowsProxy(canaryMatcher)
	defer closeProxy()
	if err != nil {
		return 1, err
	}

	hJob, err := createWindowsJobObject()
	if err != nil {
		return 1, err
	}
	defer procCloseHandle.Call(hJob)

	sanitizedEnv := w.buildWindowsEnv(sc, proxyURL, dnsAddr)
	return w.runWindowsProcess(ctx, sc, hJob, cmdArgs, sanitizedEnv)
}

func (w *WindowsEngine) runWindowsNested(ctx context.Context, cmdArgs []string) (int, error) {
	cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
	if w.opts.WorkingDir != "" {
		cmd.Dir = w.opts.WorkingDir
	} else {
		cmd.Dir = w.opts.WorkspaceRoot
	}
	cmd.Stdin = w.resolveStdin()
	cmd.Stdout = w.resolveStdout()
	cmd.Stderr = w.resolveStderr()
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 1, err
	}
	return 0, nil
}

func (w *WindowsEngine) runWindowsPreExecVet(ctx context.Context, cmdArgs []string) error {
	inspector := w.opts.Inspector
	if inspector == nil && w.opts.VetEnabled {
		inspector = vet.NewEngine(vet.Config{
			StrictMode:   w.opts.VetStrict,
			ExternalTool: w.opts.VetTool,
			IgnoredRules: w.opts.IgnoredVetRules,
			Logger:       w.opts.AuditLogger,
		})
	}
	if inspector == nil {
		return nil
	}
	report, err := inspector.Inspect(ctx, cmdArgs, w.opts.WorkspaceRoot)
	if err == nil && report != nil {
		for _, f := range report.Findings {
			fmt.Fprintf(w.resolveStderr(), "airlock [argus]: [%s] %s: %s\n", f.Severity, f.RuleID, f.Description)
		}
		if report.BlockExecution {
			return fmt.Errorf("sandbox: execution blocked by Argus static analysis policy (risk: %s)", report.MaxRisk)
		}
	}
	return nil
}

func (w *WindowsEngine) startWindowsProxy(canaryMatcher proxy.CanaryMatcher) (proxyURL, dnsAddr string, cleanup func(), err error) {
	cleanup = func() {}
	if w.opts.Airgap {
		return "http://127.0.0.1:0", "", cleanup, nil
	}
	if w.opts.AllowDirectNet {
		return "", "", cleanup, nil
	}
	prx, err := proxy.NewWithOptions(proxy.Options{
		AllowedDomains: w.opts.AllowedDomains,
		Logger:         w.opts.AuditLogger,
		PromptHandler:  w.opts.PromptHandler,
		ConfigPath:     w.opts.ConfigPath,
		CanaryMatcher:  canaryMatcher,
	})
	if err != nil {
		return "", "", cleanup, fmt.Errorf("sandbox: failed to start egress proxy: %w", err)
	}
	if dp := prx.DNSPort(); dp > 0 {
		dnsAddr = fmt.Sprintf("127.0.0.1:%d", dp)
	}
	return prx.URL(), dnsAddr, func() { _ = prx.Close() }, nil
}

func createWindowsJobObject() (uintptr, error) {
	hJob, _, jobErr := procCreateJobObjectW.Call(0, 0)
	if hJob == 0 {
		return 0, fmt.Errorf("sandbox: failed to create Windows Job Object: %v", jobErr)
	}
	var info jobObjectExtendedLimitInformation
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose |
		jobObjectLimitDieOnUnhandledException |
		jobObjectLimitActiveProcess
	info.BasicLimitInformation.ActiveProcessLimit = 500
	ret, _, setErr := procSetInformationJobObject.Call(
		hJob,
		uintptr(jobObjectExtendedLimitInformationClass),
		uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Sizeof(info)),
	)
	if ret == 0 {
		procCloseHandle.Call(hJob)
		return 0, fmt.Errorf("sandbox: failed to configure Job Object limits: %v", setErr)
	}
	return hJob, nil
}

func (w *WindowsEngine) buildWindowsEnv(sc scratch.Manager, proxyURL, dnsAddr string) []string {
	sanitizedEnv := env.NewSanitizer(env.Config{
		VirtualHome:        sc.HomeDir(),
		ScratchDir:         sc.TmpDir(),
		StagingCache:       sc.CacheStagingDir(),
		ProxyURL:           proxyURL,
		DNSResolverAddress: dnsAddr,
		KeepEnv:            w.opts.KeepEnv,
		DenyEnv:            w.opts.DenyEnv,
	}).Sanitize(os.Environ())

	for _, envVar := range w.opts.ExtraEnv {
		if idx := strings.Index(envVar, "="); idx != -1 {
			prefix := envVar[:idx] + "="
			replaced := false
			for i, existing := range sanitizedEnv {
				if strings.HasPrefix(existing, prefix) {
					sanitizedEnv[i] = envVar
					replaced = true
					break
				}
			}
			if !replaced {
				sanitizedEnv = append(sanitizedEnv, envVar)
			}
		} else {
			sanitizedEnv = append(sanitizedEnv, envVar)
		}
	}
	return sanitizedEnv
}

func (w *WindowsEngine) runWindowsProcess(ctx context.Context, sc scratch.Manager, hJob uintptr, cmdArgs, sanitizedEnv []string) (int, error) {
	cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
	if w.opts.WorkingDir != "" {
		cmd.Dir = w.opts.WorkingDir
	} else {
		cmd.Dir = w.opts.WorkspaceRoot
	}
	cmd.Env = sanitizedEnv
	cmd.Stdout = w.resolveStdout()
	cmd.Stderr = w.resolveStderr()

	detector := w.detector
	if detector == nil {
		detector = pty.NewDetector()
	}
	if detector.IsTerminal(os.Stdin) && !w.opts.NonInteractive {
		cmd.Stdin = w.resolveStdin()
	} else {
		cmd.Stdin = nil
	}

	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("sandbox: failed to start sandboxed process: %w", err)
	}
	hProc, _, _ := procOpenProcess.Call(uintptr(processSetQuota|processTerminate), 0, uintptr(cmd.Process.Pid))
	if hProc != 0 {
		procAssignProcessToJobObject.Call(hJob, hProc)
		procCloseHandle.Call(hProc)
	}

	attachSignals, stopSignals := prepareProcessSignalForwarder(os.Interrupt)
	defer stopSignals()
	attachSignals(cmd.Process)

	err := cmd.Wait()
	stopSignals()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return 1, err
		}
	}

	homeDir, _ := os.UserHomeDir()
	if exitCode == 0 && homeDir != "" {
		if syncErr := w.cacheMgr.SyncBack(sc.CacheStagingDir(), homeDir); syncErr != nil {
			fmt.Fprintf(w.resolveStderr(), "airlock: warning: failed to sync staging cache: %v\n", syncErr)
		}
	}
	return exitCode, nil
}

func (w *WindowsEngine) resolveStdout() io.Writer {
	if w.opts.Stdout != nil {
		return w.opts.Stdout
	}
	return os.Stdout
}

func (w *WindowsEngine) resolveStderr() io.Writer {
	if w.opts.Stderr != nil {
		return w.opts.Stderr
	}
	return os.Stderr
}

func (w *WindowsEngine) resolveStdin() io.Reader {
	if w.opts.Stdin != nil {
		return w.opts.Stdin
	}
	return os.Stdin
}
