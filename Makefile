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

.PHONY: build test lint fmt snapshot winres release-check clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags '-s -w -X main.version=$(VERSION)' -o $(APP) .

test:
	go test -race -count=1 ./...

lint:
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed on:"; gofmt -l .; exit 1; }
	go vet ./...
	$(GOLANGCI) run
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
