GIT_COMMIT_SHA := $(shell git rev-parse --short HEAD)
GIT_BUILD := $(shell git describe --dirty --always)
GIT_REF := $(shell git rev-parse --abbrev-ref HEAD)
VERSION := $(shell cat version)

LDFLAGS := -s -w \
	-X 'github.com/dusto/sigils/internal/version.Version=$(VERSION)' \
	-X 'github.com/dusto/sigils/internal/version.GIT_COMMIT=$(GIT_COMMIT_SHA)' \
	-X 'github.com/dusto/sigils/internal/version.GIT_BRANCH=$(GIT_REF)' \
	-X 'github.com/dusto/sigils/internal/version.GIT_BUILD=$(GIT_BUILD)'

.PHONY: build build-linux build-darwin generate test check build-docker test-integration-smoke test-integration-multi test-integration-ha \
	test-integration-scenarios test-integration-versions test-integration-rollouts test-integration-k8s-upgrade test-integration-bench

build: build-linux

build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o sigils .

build-darwin:
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o sigils-darwin-arm64 .

generate:
	buf lint
	buf generate
	sqlc generate

test:
	CGO_ENABLED=0 go test -race ./...

# Live Talos container integration tests (local-only; requires docker or podman).
# See test/integration/talos/README.md for SIGILS_IT_* knobs.
INTEGRATION_GO_TEST := CGO_ENABLED=0 go test -tags integration -count=1 -timeout 45m -v

test-integration-smoke:
	SIGILS_IT_CP_COUNT=1 SIGILS_IT_WORKER_COUNT=0 $(INTEGRATION_GO_TEST) -run 'TestSingleNode' ./test/integration/talos/

# 1 control plane + 2 workers: enricher chain, selectors, ReconcileCluster + WatchOperation.
test-integration-multi:
	SIGILS_IT_CP_COUNT=1 SIGILS_IT_WORKER_COUNT=2 $(INTEGRATION_GO_TEST) -run 'TestMultiNode' ./test/integration/talos/

# 3 control planes + 1 worker: adds the etcd quorum guard, pause, and EtcdLeave checks.
test-integration-ha:
	SIGILS_IT_CP_COUNT=3 SIGILS_IT_WORKER_COUNT=1 $(INTEGRATION_GO_TEST) -run 'TestMultiNode' ./test/integration/talos/

# Topology/pool/label precedence, multi-cluster isolation + state migration, USERDATA + Boot HTTP.
test-integration-scenarios:
	$(INTEGRATION_GO_TEST) -run 'TestTopologyPatchMatrix|TestMultiClusterIsolation|TestStagedUserData' ./test/integration/talos/

# Version policy, restore, and mirror sync through the control plane.
test-integration-versions:
	$(INTEGRATION_GO_TEST) -run '^TestVersionMatrix' ./test/integration/talos/

# Declarative rollout scenarios: the real control plane against a simulated Talos fleet (no containers).
test-integration-rollouts:
	$(INTEGRATION_GO_TEST) -run '^TestRollout' ./test/integration/talos/

# Opt-in live UpgradeKubernetes (pulls two Kubernetes releases; bridge network mode only).
test-integration-k8s-upgrade:
	SIGILS_IT_INCLUDE_K8S_UPGRADE=1 $(INTEGRATION_GO_TEST) -run 'TestKubernetesUpgradeLive' ./test/integration/talos/

# Every live suite in sequence, appending one SIGILS_IT_BENCH JSON line per test to $(SIGILS_IT_BENCH_FILE).
# -j1 keeps the suites sequential even under `make -jN`: concurrent suites distort the benchmark
# timings and PostgreSQL-backed suites would truncate each other's tables.
SIGILS_IT_BENCH_FILE ?= $(CURDIR)/sigils-it-bench.jsonl
test-integration-bench:
	SIGILS_IT_BENCH_FILE=$(SIGILS_IT_BENCH_FILE) $(MAKE) -j1 test-integration-smoke test-integration-multi test-integration-ha test-integration-scenarios

check:
	scripts/gen-adr-index.sh docs/adr --check
	scripts/check-adr-refs.sh .
	CGO_ENABLED=0 go test ./...

build-docker:
	docker build \
		--build-arg GIT_COMMIT_SHA=$(GIT_COMMIT_SHA) \
		--build-arg GIT_BUILD=$(GIT_BUILD) \
		--build-arg GIT_REF=$(GIT_REF) \
		--build-arg VERSION=$(VERSION) \
		-t dusto/sigils:local .
