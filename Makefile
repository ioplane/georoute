# georoute — build, verification and packaging
SHELL := /bin/bash

BIN             := georoute
INSTANCE        ?= ru
VERSION         := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS         := -s -w -X main.version=$(VERSION)
GOFLAGS         := -trimpath -ldflags '$(LDFLAGS)'
INSTALL_BIN     := /usr/local/bin/$(BIN)
SYSTEMD_DIR     := /etc/systemd/system
PODMAN          ?= podman
COMPOSE_FILE    ?= compose.dev.yaml
DEV_IMAGE       ?= localhost/georoute-dev:go1.27.5-trixie
CONTAINERS_CONF ?= $(CURDIR)/containers.dev.conf

.PHONY: help build install install-systemd uninstall \
        fmt fmt-check lint policy vet vuln test test-race coverage \
        clean ci \
        podman-build podman-test podman-ci podman-shell

help: ## show this help
	@awk 'BEGIN{FS=":.*##"; printf "Targets:\n"} /^[a-zA-Z_-]+:.*##/ {printf "  %-20s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## compile the binary
	CGO_ENABLED=0 go build $(GOFLAGS) -o $(BIN) ./cmd/georoute

install: build ## install binary to /usr/local/bin
	install -m 0755 $(BIN) $(INSTALL_BIN)

install-systemd: ## install template service + timer units and enable INSTANCE (default ru)
	install -m 0644 deploy/systemd/$(BIN)@.service $(SYSTEMD_DIR)/$(BIN)@.service
	install -m 0644 deploy/systemd/$(BIN)@.timer   $(SYSTEMD_DIR)/$(BIN)@.timer
	systemctl daemon-reload
	systemctl enable --now $(BIN)@$(INSTANCE).timer
	@echo 'Run "systemctl status $(BIN)@$(INSTANCE).timer" to verify.'

uninstall: ## disable INSTANCE timer and remove binary + template units
	-systemctl disable --now $(BIN)@$(INSTANCE).timer
	-rm -f $(SYSTEMD_DIR)/$(BIN)@.service $(SYSTEMD_DIR)/$(BIN)@.timer
	-rm -f $(INSTALL_BIN)
	systemctl daemon-reload

fmt: ## format Go sources with golangci-lint v2 formatters (gofmt + gofumpt + goimports)
	golangci-lint fmt

fmt-check: ## verify formatting without modifying files
	golangci-lint fmt --diff

lint: ## run golangci-lint v2 maximum profile
	golangci-lint config verify
	golangci-lint run ./...

policy: ## run repository hygiene, documentation and workflow policy gate
	go run ./cmd/repoquality

vet: ## run go vet
	go vet ./...

vuln: ## check reachable vulnerabilities with govulncheck
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

test: ## run unit tests
	go test ./...

test-race: ## run unit tests with -race and goleak verification
	go test -race -shuffle=on -covermode=atomic -coverprofile=coverage.out ./...
	go run ./cmd/repoquality -coverage-profile=coverage.out

coverage: test-race ## show statement coverage by function
	go tool cover -func=coverage.out

clean: ## remove build artifacts
	rm -f $(BIN) coverage.out coverage.html *.prof

ci: fmt-check vet lint policy vuln test-race ## full non-mutating CI verification suite

podman-build: ## build reproducible Podman development image
	CONTAINERS_CONF=$(CONTAINERS_CONF) $(PODMAN) build -f Containerfile.dev -t $(DEV_IMAGE) .

podman-test: podman-build ## run unit tests inside the Podman development image
	CONTAINERS_CONF=$(CONTAINERS_CONF) $(PODMAN) run --rm \
		--memory=4g --cpus=4 --pids-limit=512 \
		-v $(CURDIR):/workspace:Z \
		-v georoute-go-build-cache:/cache/go-build:Z \
		-v georoute-go-mod-cache:/cache/go-mod:Z \
		-w /workspace \
		-e CGO_ENABLED=1 \
		-e GOCACHE=/cache/go-build \
		-e GOMODCACHE=/cache/go-mod \
		-e GOTOOLCHAIN=local \
		$(DEV_IMAGE) make test-race

podman-ci: podman-build ## run full verification suite inside the Podman development image
	CONTAINERS_CONF=$(CONTAINERS_CONF) $(PODMAN) run --rm \
		--memory=4g --cpus=4 --pids-limit=512 \
		-v $(CURDIR):/workspace:Z \
		-v georoute-go-build-cache:/cache/go-build:Z \
		-v georoute-go-mod-cache:/cache/go-mod:Z \
		-w /workspace \
		-e CGO_ENABLED=1 \
		-e GOCACHE=/cache/go-build \
		-e GOMODCACHE=/cache/go-mod \
		-e GOTOOLCHAIN=local \
		$(DEV_IMAGE) make ci

podman-shell: podman-build ## open an interactive shell in the Podman development image
	CONTAINERS_CONF=$(CONTAINERS_CONF) $(PODMAN) run --rm -it \
		--memory=4g --cpus=4 --pids-limit=512 \
		-v $(CURDIR):/workspace:Z \
		-v georoute-go-build-cache:/cache/go-build:Z \
		-v georoute-go-mod-cache:/cache/go-mod:Z \
		-w /workspace \
		-e CGO_ENABLED=1 \
		-e GOCACHE=/cache/go-build \
		-e GOMODCACHE=/cache/go-mod \
		-e GOTOOLCHAIN=local \
		$(DEV_IMAGE) bash
