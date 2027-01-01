//go:build !windows

package cmd

import (
	"os"
	"os/signal"
	"syscall"
)

func notifyReloadSignal(ch chan<- os.Signal) {
	signal.Notify(ch, syscall.SIGHUP)
}

func stopReloadSignal(ch chan<- os.Signal) {
	signal.Stop(ch)
}
