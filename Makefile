BIN      := bin
VERSION  ?= 0.1.0-dev
COMMIT   := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS  := -s -w -X github.com/erkanrzgc/firewall/internal/cli.Version=$(VERSION)

GO       ?= go

BINARIES := firewall-cli firewall-agent firewall-enforcer firewall-guard firewall-web

.PHONY: all build install test race vet lint check clean fmt

all: build

build: $(addprefix $(BIN)/,$(BINARIES))

$(BIN)/%: FORCE
	@mkdir -p $(BIN)
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $@ ./cmd/$*

FORCE:

install: build
	@install -d -m 0755 /usr/local/bin
	@for b in $(BINARIES); do install -m 0755 $(BIN)/$$b /usr/local/bin/$$b; done
	@install -d -m 0755 /usr/local/lib/firewall
	@cp -r schema examples deploy/systemd /usr/local/lib/firewall/ 2>/dev/null || true
	@echo "installed binaries to /usr/local/bin and assets to /usr/local/lib/firewall"

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

coverage:
	$(GO) test -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out

vet:
	$(GO) vet ./...

lint: vet
	@command -v staticcheck >/dev/null 2>&1 && staticcheck ./... || echo "staticcheck not installed; run: go install honnef.co/go/tools/cmd/staticcheck@latest"

check: lint race

fmt:
	$(GO) fmt ./...

clean:
	rm -rf $(BIN) coverage.out
