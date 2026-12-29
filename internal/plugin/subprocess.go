package plugin

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// SubprocessPlugin manages a standalone local plugin binary speaking sigils.plugin.v1 over a Unix domain socket (S-0008 R1).
type SubprocessPlugin struct {
	Name       string
	BinaryPath string
	Args       []string
	Env        []string
	SocketPath string

	dir string
	cmd *exec.Cmd
}

// Start launches the plugin binary with --socket <sockPath> and SIGILS_PLUGIN_SOCKET=<sockPath> and waits until ready.
func (p *SubprocessPlugin) Start(ctx context.Context, startupTimeout time.Duration) error {
	if startupTimeout <= 0 {
		startupTimeout = 10 * time.Second
	}
	dir, err := os.MkdirTemp("", "sigils-plugin-*")
	if err != nil {
		return fmt.Errorf("create plugin socket dir: %w", err)
	}
	p.dir = dir
	p.SocketPath = filepath.Join(dir, "plugin.sock")

	args := append(append([]string(nil), p.Args...), "--socket", p.SocketPath)
	cmd := exec.CommandContext(ctx, p.BinaryPath, args...)
	cmd.Env = append(os.Environ(), append(p.Env, "SIGILS_PLUGIN_SOCKET="+p.SocketPath)...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(dir)
		return fmt.Errorf("start plugin binary %s: %w", p.BinaryPath, err)
	}
	p.cmd = cmd

	deadline := time.Now().Add(startupTimeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("unix", p.SocketPath, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			_ = p.Close()
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	_ = p.Close()
	return fmt.Errorf("plugin binary %s did not open socket %s within %s", p.BinaryPath, p.SocketPath, startupTimeout)
}

// Endpoint returns the unix:// endpoint URL suitable for NewRemoteEnricher / NewRemoteExecutor.
func (p *SubprocessPlugin) Endpoint() string {
	return "unix://" + p.SocketPath
}

// Close terminates the subprocess plugin and cleans up its Unix socket directory.
func (p *SubprocessPlugin) Close() error {
	if p.cmd != nil && p.cmd.Process != nil {
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() {
			_ = p.cmd.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = p.cmd.Process.Kill()
			<-done
		}
	}
	if p.dir != "" {
		return os.RemoveAll(p.dir)
	}
	return nil
}
