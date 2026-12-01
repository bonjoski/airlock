//go:build unix

package scratch

import (
	"os"
	"syscall"
)

// isOwnedByCurrentUser verifies via syscall.Stat_t that the directory entry is owned by the current UID.
func isOwnedByCurrentUser(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return false
	}
	return st.Uid == uint32(os.Getuid())
}
