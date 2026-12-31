// Package talos contains opt-in live integration tests that drive a real Sigils control plane
// against real Talos Linux containers (PLATFORM=container) launched via the docker or podman CLI.
//
// Every test and harness file is gated by the "integration" build tag, so the default
// `go test ./...` stays fast and offline. Run the suites with:
//
//	make test-integration-smoke   # 1 control plane, Maintenance Mode -> bootstrap -> Day-2
//
// See README.md in this directory for environment knobs and host prerequisites.
package talos
