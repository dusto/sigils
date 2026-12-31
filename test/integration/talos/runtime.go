//go:build integration

package talos

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

// RunLabel tags every container and network created by a run so aborted runs can be swept.
const RunLabel = "sigils.io/it-run"

// ContainerRuntime is a thin wrapper over the docker or podman CLI. It deliberately shells out
// instead of importing a container SDK so Sigils gains no new go.mod dependencies (S-0008 R1).
type ContainerRuntime struct {
	// Bin is the CLI binary name ("docker" or "podman").
	Bin string
	// Rootless reports rootless podman (no host-routable bridge IPs).
	Rootless bool
	// DesktopVM reports Docker Desktop (containers run inside a VM; bridge IPs are not host-routable).
	DesktopVM bool
}

// IsPodman reports whether the runtime is podman.
func (r *ContainerRuntime) IsPodman() bool { return r.Bin == "podman" }

// DetectRuntime resolves the container CLI per SIGILS_IT_CONTAINER_CLI and verifies the daemon
// or socket is usable. It skips the test with an actionable message when prerequisites are missing.
func DetectRuntime(t testing.TB, want string) *ContainerRuntime {
	t.Helper()
	candidates := []string{"docker", "podman"}
	if want != "" && want != "auto" {
		candidates = []string{want}
	}
	var problems []string
	for _, bin := range candidates {
		if _, err := exec.LookPath(bin); err != nil {
			problems = append(problems, fmt.Sprintf("%s: not found in PATH", bin))
			continue
		}
		r := &ContainerRuntime{Bin: bin}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		out, err := r.run(ctx, "info", "--format", r.infoFormat())
		cancel()
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: daemon/socket unavailable: %v", bin, err))
			continue
		}
		info := strings.TrimSpace(out)
		if r.IsPodman() {
			r.Rootless = strings.EqualFold(info, "true")
		} else {
			r.DesktopVM = strings.Contains(strings.ToLower(info), "docker desktop")
		}
		return r
	}
	t.Skipf("no usable container runtime for live Talos tests (set SIGILS_IT_CONTAINER_CLI=docker|podman): %s",
		strings.Join(problems, "; "))
	return nil
}

func (r *ContainerRuntime) infoFormat() string {
	if r.IsPodman() {
		return "{{.Host.Security.Rootless}}"
	}
	return "{{.OperatingSystem}}"
}

// ResolveNetworkMode maps SIGILS_IT_NETWORK_MODE=auto to bridge or portmap for this host.
func (r *ContainerRuntime) ResolveNetworkMode(want string) string {
	if want == NetworkModeBridge || want == NetworkModePortmap {
		return want
	}
	if runtime.GOOS != "linux" || isWSL() || r.Rootless || r.DesktopVM {
		return NetworkModePortmap
	}
	return NetworkModeBridge
}

func isWSL() bool {
	if os.Getenv("WSL_DISTRO_NAME") != "" {
		return true
	}
	raw, err := os.ReadFile("/proc/version")
	return err == nil && strings.Contains(strings.ToLower(string(raw)), "microsoft")
}

// Preflight surfaces host problems that would otherwise appear as opaque Talos boot failures.
func (r *ContainerRuntime) Preflight(t testing.TB) {
	t.Helper()
	if runtime.GOOS == "linux" && !isWSL() {
		if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
			t.Skipf("live Talos containers need a cgroups v2 host (missing /sys/fs/cgroup/cgroup.controllers): %v", err)
		}
	}
	if r.IsPodman() && r.Rootless {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := r.run(ctx, "info", "--format", "{{.Host.CgroupControllers}}")
		if err != nil {
			t.Skipf("rootless podman: cannot read delegated cgroup controllers: %v", err)
		}
		for _, ctrl := range []string{"cpu", "memory", "pids"} {
			if !strings.Contains(out, ctrl) {
				t.Skipf("rootless podman is missing delegated cgroup controller %q (have %s); enable systemd cgroup "+
					"delegation (Delegate=cpu cpuset io memory pids in user@.service) or run rootful podman", ctrl, strings.TrimSpace(out))
			}
		}
	}
}

// ContainerSpec describes one Talos container.
type ContainerSpec struct {
	Name     string
	Hostname string
	Network  string
	Image    string
	RunID    string
	Env      map[string]string
	// PublishPorts are container ports published on ephemeral 127.0.0.1 host ports (portmap mode).
	PublishPorts []int
	Labels       map[string]string
}

// RunTalos launches a Talos container with the standard PLATFORM=container mounts used by
// Talos's own docker provisioner: tmpfs /run, /system, /tmp and anonymous volumes for
// /var, /system/state, and the Talos overlay paths.
func (r *ContainerRuntime) RunTalos(ctx context.Context, spec ContainerSpec) (string, error) {
	args := []string{
		"run", "-d",
		"--name", spec.Name,
		"--hostname", spec.Hostname,
		"--network", spec.Network,
		"--privileged",
		"--security-opt", "seccomp=unconfined",
		"--read-only",
		"--label", RunLabel + "=" + spec.RunID,
		"-e", "PLATFORM=container",
		"--tmpfs", "/run",
		"--tmpfs", "/system",
		"--tmpfs", "/tmp",
		"-v", "/var",
		"-v", "/system/state",
		"-v", "/etc/cni",
		"-v", "/etc/kubernetes",
		"-v", "/usr/libexec/kubernetes",
		"-v", "/opt",
	}
	if r.IsPodman() {
		// SELinux-enforcing hosts (Fedora/RHEL) block machined mount/cgroup management otherwise.
		args = append(args, "--security-opt", "label=disable")
	}
	for k, v := range spec.Labels {
		args = append(args, "--label", k+"="+v)
	}
	for k, v := range spec.Env {
		args = append(args, "-e", k+"="+v)
	}
	for _, p := range spec.PublishPorts {
		args = append(args, "-p", fmt.Sprintf("127.0.0.1::%d", p))
	}
	args = append(args, spec.Image)
	out, err := r.run(ctx, args...)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

// CreateNetwork creates a labeled per-run bridge network.
func (r *ContainerRuntime) CreateNetwork(ctx context.Context, name, runID string) error {
	_, err := r.run(ctx, "network", "create", "--label", RunLabel+"="+runID, name)
	return err
}

// RemoveNetwork removes a network (ignoring "not found").
func (r *ContainerRuntime) RemoveNetwork(ctx context.Context, name string) error {
	_, err := r.run(ctx, "network", "rm", name)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "not found") {
		return nil
	}
	return err
}

// ContainerIP returns the container's IPv4 address on network.
func (r *ContainerRuntime) ContainerIP(ctx context.Context, container, network string) (string, error) {
	out, err := r.run(ctx, "inspect", "-f", fmt.Sprintf("{{(index .NetworkSettings.Networks %q).IPAddress}}", network), container)
	if err != nil {
		return "", err
	}
	ip := strings.TrimSpace(out)
	if ip == "" || ip == "<no value>" {
		return "", fmt.Errorf("container %s has no IPv4 address on network %s", container, network)
	}
	return ip, nil
}

// HostPort returns the 127.0.0.1 host port published for containerPort/tcp.
func (r *ContainerRuntime) HostPort(ctx context.Context, container string, containerPort int) (string, error) {
	out, err := r.run(ctx, "port", container, fmt.Sprintf("%d/tcp", containerPort))
	if err != nil {
		return "", err
	}
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if i := strings.LastIndex(line, ":"); i >= 0 && strings.HasPrefix(line, "127.0.0.1:") {
			return line[i+1:], nil
		}
	}
	return "", fmt.Errorf("no 127.0.0.1 host port published for %s %d/tcp (got %q)", container, containerPort, out)
}

// StartedAt returns the container's State.StartedAt (changes if Talos reboots and the container restarts).
func (r *ContainerRuntime) StartedAt(ctx context.Context, container string) (string, error) {
	out, err := r.run(ctx, "inspect", "-f", "{{.State.StartedAt}} running={{.State.Running}}", container)
	return strings.TrimSpace(out), err
}

// Logs returns combined container stdout/stderr (Talos logs machined to the console).
func (r *ContainerRuntime) Logs(ctx context.Context, container string, tail int) (string, error) {
	cmd := exec.CommandContext(ctx, r.Bin, "logs", "--tail", fmt.Sprint(tail), container) //nolint:gosec // test-only
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Pause freezes a container (used to simulate an unresponsive control-plane node).
func (r *ContainerRuntime) Pause(ctx context.Context, container string) error {
	_, err := r.run(ctx, "pause", container)
	return err
}

// Unpause resumes a paused container.
func (r *ContainerRuntime) Unpause(ctx context.Context, container string) error {
	_, err := r.run(ctx, "unpause", container)
	return err
}

// Remove force-removes a container and its anonymous volumes.
func (r *ContainerRuntime) Remove(ctx context.Context, container string) error {
	_, err := r.run(ctx, "rm", "-fv", container)
	return err
}

// Stats returns a one-shot `<cli> stats` table for the given containers.
func (r *ContainerRuntime) Stats(ctx context.Context, containers ...string) (string, error) {
	args := append([]string{"stats", "--no-stream", "--format", "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}"}, containers...)
	return r.run(ctx, args...)
}

// SweepRun removes every container and network tagged with runID.
func (r *ContainerRuntime) SweepRun(ctx context.Context, runID string) error {
	var errs error
	out, err := r.run(ctx, "ps", "-aq", "--filter", "label="+RunLabel+"="+runID)
	if err != nil {
		errs = errors.Join(errs, err)
	}
	for id := range strings.FieldsSeq(out) {
		errs = errors.Join(errs, r.Remove(ctx, id))
	}
	out, err = r.run(ctx, "network", "ls", "-q", "--filter", "label="+RunLabel+"="+runID)
	if err != nil {
		errs = errors.Join(errs, err)
	}
	for id := range strings.FieldsSeq(out) {
		errs = errors.Join(errs, r.RemoveNetwork(ctx, id))
	}
	return errs
}

func (r *ContainerRuntime) run(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, r.Bin, args...) //nolint:gosec // test-only CLI invocation with harness-controlled args
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("%s %s: %w: %s", r.Bin, redactArgs(args), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// redactArgs hides USERDATA payloads (machine configs carry cluster secrets) from error messages.
func redactArgs(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		if strings.HasPrefix(a, "USERDATA=") {
			a = "USERDATA=<redacted>"
		}
		out[i] = a
	}
	return strings.Join(out, " ")
}
