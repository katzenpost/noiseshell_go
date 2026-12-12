# Works with GNU make and BSD make: no $(shell), no pattern rules, no foreach.
GO ?= go
BIN = bin
MODULE = github.com/katzenpost/noiseshell_go
BINARIES = noisesh noiseshd noisesh-agent noisesh-keygen
# Full version via -ldflags; falls back to the development default in
# internal/version when the tree is not a git checkout.
VERSION_FLAG = -X $(MODULE)/internal/version.Version=$$(git describe --tags --always --dirty 2>/dev/null || echo 0.0.0-dev)
# System-wide server directory (noiseshd's default --config, host key,
# protocols, authorized.d); packagers override it, e.g.
# make SYSCONFDIR=/usr/local/etc/noisesh on FreeBSD.
SYSCONFDIR ?= /etc/noisesh
SYSCONFDIR_FLAG = -X $(MODULE)/config.SystemConfigDir=$(SYSCONFDIR)

.PHONY: all build test vet fmt-check lint vulncheck fuzz completions clean build-pigeonhole test-pigeonhole vet-pigeonhole linux-packages

all: build

build:
	@mkdir -p $(BIN)
	@for b in $(BINARIES); do \
		echo "$(GO) build -o $(BIN)/$$b ./cmd/$$b"; \
		$(GO) build -ldflags "$(VERSION_FLAG) $(SYSCONFDIR_FLAG)" -o $(BIN)/$$b ./cmd/$$b || exit 1; \
	done

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

# The experimental pigeonhole transport and thinclient: built only with
# this tag (docs/spec section 13).
PIGEONHOLE_TAGS = -tags pigeonhole

build-pigeonhole:
	@mkdir -p $(BIN)
	@for b in $(BINARIES); do \
		echo "$(GO) build $(PIGEONHOLE_TAGS) -o $(BIN)/$$b ./cmd/$$b"; \
		$(GO) build $(PIGEONHOLE_TAGS) -ldflags "$(VERSION_FLAG)" -o $(BIN)/$$b ./cmd/$$b || exit 1; \
	done

test-pigeonhole:
	$(GO) test $(PIGEONHOLE_TAGS) ./...

vet-pigeonhole:
	$(GO) vet $(PIGEONHOLE_TAGS) ./...

fmt-check:
	@out=$$(gofmt -l . ); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

# Pinned linters, fetched by go run: no separate install. CI runs both.
STATICCHECK = honnef.co/go/tools/cmd/staticcheck@2026.2.2
GOVULNCHECK = golang.org/x/vuln/cmd/govulncheck@v1.11.0

lint:
	$(GO) run $(STATICCHECK) ./...

vulncheck:
	$(GO) run $(GOVULNCHECK) ./...

# Regenerates the checked-in completion files from the built binaries.
completions: build
	@mkdir -p completions/bash completions/zsh completions/fish
	@for b in $(BINARIES); do \
		echo "completions for $$b"; \
		$(BIN)/$$b completion bash > completions/bash/$$b || exit 1; \
		$(BIN)/$$b completion zsh  > completions/zsh/_$$b || exit 1; \
		$(BIN)/$$b completion fish > completions/fish/$$b.fish || exit 1; \
	done

# Native Go fuzzing of the peer-facing parsers, FUZZTIME per target (go
# test takes one -fuzz target at a time). Run by hand for as long as you
# like, e.g. make fuzz FUZZTIME=2h; not in CI. Plain go test still runs
# each target's seed corpus and any crashers saved under testdata/fuzz.
FUZZTIME ?= 10m
FUZZ = $(GO) test -run '^$$' -fuzztime $(FUZZTIME)

fuzz:
	$(FUZZ) -fuzz '^FuzzUnmarshal$$' ./frame
	$(FUZZ) -fuzz '^FuzzDecodeBatch$$' ./frame
	$(FUZZ) -fuzz '^FuzzReadFrame$$' ./filemode
	$(FUZZ) -fuzz '^FuzzParseHostLine$$' ./cmd/noisesh-keygen

clean:
	rm -rf ./bin ./dist

# Linux packages: a .deb and an Arch .pkg.tar.zst in dist/, from the same
# files (packaging/linux/nfpm.yaml). Needs nfpm
# (go install github.com/goreleaser/nfpm/v2/cmd/nfpm@latest). The version
# is git describe without the leading v, '-' turned into '.' (Arch allows
# no '-' in a version).
NFPM ?= nfpm
NFPM_ARCH ?= amd64
DIST = dist
LINUX_PACKAGERS = deb archlinux

linux-packages:
	$(MAKE) build SYSCONFDIR=/etc/noisesh
	@mkdir -p $(DIST)
	@v=$$(git describe --tags 2>/dev/null || echo 0.0.0-$$(git rev-parse --short HEAD)); \
	v=$$(echo "$$v" | sed -e 's/^v//' -e 's/-/./g'); \
	for p in $(LINUX_PACKAGERS); do \
		NFPM_VERSION=$$v NFPM_ARCH=$(NFPM_ARCH) $(NFPM) package --config packaging/linux/nfpm.yaml --packager $$p --target $(DIST)/ || exit 1; \
	done
