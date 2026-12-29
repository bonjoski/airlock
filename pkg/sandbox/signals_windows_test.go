//go:build windows

package sandbox

import "os"

func getTestSignals() []os.Signal {
	return []os.Signal{os.Interrupt}
}
