//go:build darwin

package cmd

import "os/exec"

func openBrowser(targetURL string) error {
	return exec.Command("open", targetURL).Start()
}
