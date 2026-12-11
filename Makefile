APP := mc-agent
VERSION ?= $(shell git describe --tags --dirty 2>/dev/null | sed 's/^v//')
ifeq ($(VERSION),)
VERSION := 0.0.0-dev
endif

# Tools run at pinned versions; nothing is installed globally.
GORELEASER  := go run github.com/goreleaser/goreleaser/v2@v2.20.6
GOLANGCI    := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0
GOVULNCHECK := go run golang.org/x/vuln/cmd/govulncheck@v1.1.4
GOWINRES    := go run github.com/tc-hib/go-winres@v0.3.3

# Last commit of the pre-rewrite mc-agent, whose node format must stay readable.
LEGACY_SHA := 30e78a776e161dda12d803b58de14ea96c739b94

.PHONY: build test e2e compat lint fmt snapshot winres release-check clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags '-s -w -X main.version=$(VERSION)' -o $(APP) .

test:
	go test -race -count=1 ./...

# Real OpenSSH tools against a fake Moolticute. A unix socket path is limited
# to ~104 bytes, so the temporary directory must stay short.
e2e:
	@d=$$(mktemp -d $${E2E_TMPDIR:-/tmp}/mce2e.XXXXXX) && trap 'rm -rf "$$d"' EXIT && \
	TMPDIR=$$d go test -tags e2e -count=1 ./...

# Builds the legacy binary from LEGACY_SHA and checks both directions of the
# node format.
compat:
	@d=$$(mktemp -d) && trap 'rm -rf "$$d"' EXIT && mkdir "$$d/src" && \
	git archive $(LEGACY_SHA) | tar -x -C "$$d/src" && \
	(cd "$$d/src" && go build -o "$$d/mc-agent-legacy" .) && \
	MC_AGENT_LEGACY="$$d/mc-agent-legacy" go test -tags compat -count=1 -run Compat -v .

lint:
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed on:"; gofmt -l .; exit 1; }
	go vet -tags e2e,compat ./...
	$(GOLANGCI) run --build-tags e2e,compat
	$(GOVULNCHECK) ./...

fmt:
	gofmt -w .

# Regenerates the committed .syso files; GoReleaser does the same with the
# release version in its before hook.
winres:
	$(GOWINRES) make --arch amd64,arm64 --out rsrc --file-version $(VERSION) --product-version $(VERSION)

snapshot:
	$(GORELEASER) release --snapshot --clean

release-check:
	$(GORELEASER) check
	$(GORELEASER) build --snapshot --clean

clean:
	$(RM) -r dist $(APP) $(APP).exe
