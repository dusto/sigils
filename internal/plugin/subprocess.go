package plugin

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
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

	mu       sync.Mutex
	dir      string
	cmd      *exec.Cmd
	waitDone chan struct{}
	waitErr  error
	closed   bool
}

// Start launches the plugin binary with --socket <sockPath> and SIGILS_PLUGIN_SOCKET=<sockPath> and waits until ready.
// ctx governs both process lifetime and startup cancellation; callers that want a shorter startup deadline
// than process lifetime should use StartWithStartupContext.
func (p *SubprocessPlugin) Start(ctx context.Context, startupTimeout time.Duration) error {
	return p.StartWithStartupContext(ctx, ctx, startupTimeout)
}

// StartWithStartupContext launches the plugin binary bound to lifeCtx while bounding only the
// initial Unix-socket readiness wait by startupCtx and startupTimeout.
func (p *SubprocessPlugin) StartWithStartupContext(lifeCtx, startupCtx context.Context, startupTimeout time.Duration) error {
	if lifeCtx == nil {
		lifeCtx = context.Background()
	}
	if startupCtx == nil {
		startupCtx = lifeCtx
	}
	if startupTimeout <= 0 {
		startupTimeout = 10 * time.Second
	}
	dir, err := os.MkdirTemp("", "sigils-plugin-*")
	if err != nil {
		return fmt.Errorf("create plugin socket dir: %w", err)
	}
	sockPath := filepath.Join(dir, "plugin.sock")

	args := append(append([]string(nil), p.Args...), "--socket", sockPath)
	cmd := exec.CommandContext(lifeCtx, p.BinaryPath, args...)
	cmd.Env = append(os.Environ(), append(p.Env, "SIGILS_PLUGIN_SOCKET="+sockPath)...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(dir)
		return fmt.Errorf("start plugin binary %s: %w", p.BinaryPath, err)
	}

	waitDone := make(chan struct{})
	p.mu.Lock()
	p.dir = dir
	p.SocketPath = sockPath
	p.cmd = cmd
	p.waitDone = waitDone
	p.waitErr = nil
	p.closed = false
	p.mu.Unlock()

	go func() {
		wErr := cmd.Wait()
		p.mu.Lock()
		p.waitErr = wErr
		p.mu.Unlock()
		close(waitDone)
	}()

	waitCtx, cancel := context.WithTimeout(startupCtx, startupTimeout)
	defer cancel()

	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	for {
		conn, err := net.DialTimeout("unix", sockPath, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		select {
		case <-waitDone:
			p.mu.Lock()
			exitErr := p.waitErr
			p.mu.Unlock()
			_ = p.Close()
			if exitErr != nil {
				return fmt.Errorf("plugin binary %s exited before opening socket %s: %w", p.BinaryPath, sockPath, exitErr)
			}
			return fmt.Errorf("plugin binary %s exited before opening socket %s", p.BinaryPath, sockPath)
		case <-lifeCtx.Done():
			_ = p.Close()
			return lifeCtx.Err()
		case <-waitCtx.Done():
			_ = p.Close()
			if startupCtx.Err() != nil {
				return startupCtx.Err()
			}
			return fmt.Errorf("plugin binary %s did not open socket %s within %s", p.BinaryPath, sockPath, startupTimeout)
		case <-ticker.C:
		}
	}
}

// Endpoint returns the unix:// endpoint URL suitable for NewRemoteEnricher / NewRemoteExecutor.
func (p *SubprocessPlugin) Endpoint() string {
	return "unix://" + p.SocketPath
}

// Close terminates the subprocess plugin and cleans up its Unix socket directory.
func (p *SubprocessPlugin) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	cmd := p.cmd
	waitDone := p.waitDone
	dir := p.dir
	p.cmd = nil
	p.waitDone = nil
	p.dir = ""
	p.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		if waitDone != nil {
			select {
			case <-waitDone:
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
				<-waitDone
			}
		}
	}
	if dir != "" {
		return os.RemoveAll(dir)
	}
	return nil
}
