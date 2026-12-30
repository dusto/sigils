//go:build windows

package cmd

import "os"

func notifyReloadSignal(_ chan<- os.Signal) {}

func stopReloadSignal(_ chan<- os.Signal) {}
