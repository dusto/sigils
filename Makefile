GIT_COMMIT_SHA := $(shell git rev-parse --short HEAD)
GIT_BUILD := $(shell git describe --dirty --always)
GIT_REF := $(shell git rev-parse --abbrev-ref HEAD)
VERSION := $(shell cat version)

LDFLAGS := -s -w \
	-X 'github.com/dusto/sigils/internal/version.Version=$(VERSION)' \
	-X 'github.com/dusto/sigils/internal/version.GIT_COMMIT=$(GIT_COMMIT_SHA)' \
	-X 'github.com/dusto/sigils/internal/version.GIT_BRANCH=$(GIT_REF)' \
	-X 'github.com/dusto/sigils/internal/version.GIT_BUILD=$(GIT_BUILD)'

.PHONY: build build-linux build-darwin generate test check build-docker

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
