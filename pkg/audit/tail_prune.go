package audit

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (e *QueryEngine) Tail(ctx context.Context, n int, follow bool, w io.Writer) error {
	entries, err := e.ReadAll()
	if err != nil && !os.IsNotExist(err) {
		return err
	}

	start := 0
	if n > 0 && len(entries) > n {
		start = len(entries) - n
	}

	for _, entry := range entries[start:] {
		_, _ = fmt.Fprintln(w, FormatEntryLine(entry))
	}

	if !follow {
		return nil
	}

	file, err := os.Open(e.logPath)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()

	// Seek to end
	_, _ = file.Seek(0, io.SeekEnd)
	reader := bufio.NewReader(file)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		line, err := reader.ReadString('\n')
		if err != nil {
			if err == io.EOF {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}

		line = strings.TrimSpace(line)
		if len(line) == 0 {
			continue
		}

		entry, parseErr := parseRawLine(line)
		if parseErr == nil {
			_, _ = fmt.Fprintln(w, FormatEntryLine(entry))
		}
	}
}

// PruneResult summarizes an audit log pruning operation.
type PruneResult struct {
	LogPath     string `json:"log_path"`
	OlderThan   string `json:"older_than"`
	Cutoff      string `json:"cutoff"`
	TotalBefore int    `json:"total_before"`
	Removed     int    `json:"removed"`
	Kept        int    `json:"kept"`
	DryRun      bool   `json:"dry_run"`
}

// Prune removes audit records strictly older than olderThan using atomic temp-file replacement.
// Symlinks at the log path are refused fail-closed.
func (e *QueryEngine) Prune(olderThan time.Duration, dryRun bool) (*PruneResult, error) {
	if olderThan <= 0 {
		return nil, fmt.Errorf("audit prune: --older-than duration must be positive")
	}
	cutoff := time.Now().UTC().Add(-olderThan)
	res := &PruneResult{
		LogPath:   e.logPath,
		OlderThan: olderThan.String(),
		Cutoff:    cutoff.Format(time.RFC3339),
		DryRun:    dryRun,
	}

	fi, err := os.Lstat(e.logPath)
	if err != nil {
		if os.IsNotExist(err) {
			return res, nil
		}
		return nil, fmt.Errorf("audit prune: lstat %s: %w", e.logPath, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("audit prune: refusing non-regular or symlinked audit log %s", e.logPath)
	}

	entries, err := e.ReadAll()
	if err != nil {
		return nil, err
	}
	res.TotalBefore = len(entries)

	var keptLines []string
	for _, entry := range entries {
		if !entry.Time.IsZero() && entry.Time.Before(cutoff) {
			res.Removed++
			continue
		}
		res.Kept++
		keptLines = append(keptLines, entry.RawJSON)
	}

	if dryRun || res.Removed == 0 {
		return res, nil
	}

	logDir := filepath.Dir(e.logPath)
	logBase := filepath.Base(e.logPath)
	dirRoot, err := os.OpenRoot(logDir)
	if err != nil {
		return nil, fmt.Errorf("audit prune: open log dir root %s: %w", logDir, err)
	}
	defer func() { _ = dirRoot.Close() }()

	// Re-verify target inside os.Root before atomic replacement (refuses symlinks fail-closed).
	rootFI, err := dirRoot.Lstat(logBase)
	if err != nil {
		return nil, fmt.Errorf("audit prune: lstat %s: %w", logBase, err)
	}
	if rootFI.Mode()&os.ModeSymlink != 0 || !rootFI.Mode().IsRegular() {
		return nil, fmt.Errorf("audit prune: refusing non-regular or symlinked audit log %s", e.logPath)
	}

	randBytes := make([]byte, 8)
	if _, rErr := rand.Read(randBytes); rErr != nil {
		return nil, fmt.Errorf("audit prune: generate random suffix: %w", rErr)
	}
	tmpName := fmt.Sprintf(".%s.prune.%s.tmp", logBase, hex.EncodeToString(randBytes))
	tmpFile, err := dirRoot.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, fmt.Errorf("audit prune: create exclusive temp log: %w", err)
	}

	var content strings.Builder
	for _, line := range keptLines {
		content.WriteString(line)
		content.WriteByte('\n')
	}
	if _, err := tmpFile.WriteString(content.String()); err != nil {
		_ = tmpFile.Close()
		_ = dirRoot.Remove(tmpName)
		return nil, fmt.Errorf("audit prune: write temp log: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		_ = dirRoot.Remove(tmpName)
		return nil, fmt.Errorf("audit prune: sync temp log: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = dirRoot.Remove(tmpName)
		return nil, fmt.Errorf("audit prune: close temp log: %w", err)
	}

	tmpFullPath := filepath.Join(logDir, tmpName)
	if err := os.Rename(tmpFullPath, e.logPath); err != nil {
		_ = dirRoot.Remove(tmpName)
		return nil, fmt.Errorf("audit prune: atomic replace log: %w", err)
	}

	return res, nil
}

// FormatEntryLine formats an entry for human-readable terminal line output.
func FormatEntryLine(e Entry) string {
	ts := e.Timestamp
	if len(ts) > 19 {
		ts = ts[:19]
	}

	switch e.Type {
	case EventExecution:
		cmdStr := e.Command
		if len(e.Args) > 0 {
			cmdStr = e.Command + " " + strings.Join(e.Args, " ")
		}
		return fmt.Sprintf("[%s] EXEC     %-24s exit=%d  dur=%dms", ts, cmdStr, e.ExitCode, e.DurationMs)
	case EventNetworkEgress:
		return fmt.Sprintf("[%s] NET      %-24s action=%s (%s)", ts, fmt.Sprintf("%s:%d", e.Host, e.Port), e.Status(), e.Details)
	case EventDNSQuery:
		return fmt.Sprintf("[%s] DNS      %-24s action=%s (%s)", ts, e.Domain, e.Status(), e.Details)
	case EventSecurityViolation:
		return fmt.Sprintf("[%s] SECURITY %-24s details=%s", ts, e.Category, e.Details)
	default:
		return fmt.Sprintf("[%s] %-8s %s", ts, e.Type, e.Details)
	}
}
