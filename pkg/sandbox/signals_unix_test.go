//go:build !windows

package sandbox

import (
	"os"
	"syscall"
)

func getTestSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM}
}
