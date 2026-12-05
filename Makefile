.PHONY: build web ghostty test

build: web ghostty
	CGO_ENABLED=1 go build -trimpath -buildvcs=false -ldflags='-s -w' -o bin/openrex .

web:
	npm ci --prefix web --no-audit --no-fund
	npm run build --prefix web

# libghostty-vt for this machine, which the server links through cgo.
ghostty:
	sh tools/ghostty/build.sh

test: web ghostty
	npm test --prefix web
	CGO_ENABLED=1 go test -timeout 90s ./...
	go vet ./...

# Release archives for this machine, as the release workflow builds them,
# in bin/release. VERSION defaults to a development version naming the commit.
VERSION ?= dev-$(shell git rev-parse --short=12 HEAD)

.PHONY: release release-mac-app
release: web
	sh tools/release/build.sh $(VERSION) $$(go env GOOS) $$(go env GOARCH)

release-mac-app:
	sh tools/release/macapp.sh $(VERSION)
