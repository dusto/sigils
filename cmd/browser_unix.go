//go:build !darwin && !windows

package cmd

import "os/exec"

func openBrowser(targetURL string) error {
	return exec.Command("xdg-open", targetURL).Start()
}
