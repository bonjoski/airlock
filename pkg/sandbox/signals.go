package sandbox

import (
	"os"
	"os/signal"
	"sync"
)

// prepareProcessSignalForwarder registers signal.Notify immediately (before cmd.Start())
// so signals arriving during process startup are buffered rather than terminating airlock
// under default disposition. Call attach(cmd.Process) once started, and call stop()
// immediately after cmd.Wait() (and via defer) to unregister delivery and join the forwarder goroutine.
func prepareProcessSignalForwarder(sigs ...os.Signal) (attach func(*os.Process), stop func()) {
	if len(sigs) == 0 {
		return func(*os.Process) {}, func() {}
	}
	sigChan := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(sigChan, sigs...)

	var (
		mu      sync.Mutex
		stopped bool
		exited  chan struct{}
	)

	attach = func(proc *os.Process) {
		if proc == nil {
			return
		}
		mu.Lock()
		if stopped || exited != nil {
			mu.Unlock()
			return
		}
		ch := make(chan struct{})
		exited = ch
		mu.Unlock()

		go func() {
			defer close(ch)
			for {
				select {
				case <-done:
					return
				default:
				}
				select {
				case <-done:
					return
				case sig := <-sigChan:
					_ = proc.Signal(sig)
				}
			}
		}()
	}

	var once sync.Once
	stop = func() {
		once.Do(func() {
			mu.Lock()
			stopped = true
			ch := exited
			mu.Unlock()

			signal.Stop(sigChan)
			close(done)
			if ch != nil {
				<-ch
			}
		})
	}

	return attach, stop
}
