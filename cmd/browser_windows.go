//go:build windows

package cmd

import "os/exec"

func openBrowser(targetURL string) error {
	return exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL).Start()
}
