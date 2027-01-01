//go:build integration

package talos

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

// Network modes for host <-> Talos container connectivity.
const (
	// NetworkModeBridge dials container bridge IPs directly (native Linux rootful docker/podman).
	NetworkModeBridge = "bridge"
	// NetworkModePortmap publishes apid/kube-apiserver on ephemeral 127.0.0.1 ports
	// (macOS/Docker Desktop, WSL2, rootless podman).
	NetworkModePortmap = "portmap"
)

// DefaultTalosImage is pinned to the Talos SDK version in go.mod.
const DefaultTalosImage = "ghcr.io/siderolabs/talos:v1.14.9"

// Config captures the SIGILS_IT_* environment knobs.
type Config struct {
	Image             string
	ContainerCLI      string // "auto" | "docker" | "podman"
	NetworkMode       string // "auto" | "bridge" | "portmap"
	ControlPlanes     int
	Workers           int
	Store             string // "sqlite" | "postgres"
	PostgresDSN       string
	KeepOnFail        bool
	IncludeK8sUpgrade bool
}

// LoadConfig reads SIGILS_IT_* variables. defaultWorkers is the suite-specific worker default
// used when SIGILS_IT_WORKER_COUNT is unset.
func LoadConfig(t testing.TB, defaultWorkers int) Config {
	t.Helper()
	cfg := Config{
		Image:             envOr("SIGILS_IT_TALOS_IMAGE", DefaultTalosImage),
		ContainerCLI:      strings.ToLower(envOr("SIGILS_IT_CONTAINER_CLI", "auto")),
		NetworkMode:       strings.ToLower(envOr("SIGILS_IT_NETWORK_MODE", "auto")),
		Store:             strings.ToLower(envOr("SIGILS_IT_STORE", "sqlite")),
		PostgresDSN:       os.Getenv("SIGILS_TEST_POSTGRES_DSN"),
		KeepOnFail:        envBool("SIGILS_IT_KEEP_ON_FAIL"),
		IncludeK8sUpgrade: envBool("SIGILS_IT_INCLUDE_K8S_UPGRADE"),
	}
	var err error
	if cfg.ControlPlanes, err = envInt("SIGILS_IT_CP_COUNT", 1); err != nil {
		t.Fatal(err)
	}
	if cfg.Workers, err = envInt("SIGILS_IT_WORKER_COUNT", defaultWorkers); err != nil {
		t.Fatal(err)
	}
	if cfg.ControlPlanes < 1 {
		t.Fatalf("SIGILS_IT_CP_COUNT must be >= 1, got %d", cfg.ControlPlanes)
	}
	if cfg.Workers < 0 {
		t.Fatalf("SIGILS_IT_WORKER_COUNT must be >= 0, got %d", cfg.Workers)
	}
	switch cfg.ContainerCLI {
	case "auto", "docker", "podman":
	default:
		t.Fatalf("SIGILS_IT_CONTAINER_CLI must be auto, docker, or podman, got %q", cfg.ContainerCLI)
	}
	switch cfg.NetworkMode {
	case "auto", NetworkModeBridge, NetworkModePortmap:
	default:
		t.Fatalf("SIGILS_IT_NETWORK_MODE must be auto, bridge, or portmap, got %q", cfg.NetworkMode)
	}
	switch cfg.Store {
	case "sqlite":
	case "postgres":
		if cfg.PostgresDSN == "" {
			t.Fatal("SIGILS_IT_STORE=postgres requires SIGILS_TEST_POSTGRES_DSN")
		}
	default:
		t.Fatalf("SIGILS_IT_STORE must be sqlite or postgres, got %q", cfg.Store)
	}
	return cfg
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envBool(key string) bool {
	v, _ := strconv.ParseBool(strings.TrimSpace(os.Getenv(key)))
	return v
}

func envInt(key string, def int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer, got %q", key, raw)
	}
	return n, nil
}
