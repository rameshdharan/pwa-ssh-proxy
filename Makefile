BINARY := pwa-ssh-proxy
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all web build test test-go test-web clean

all: build

web:
	cd web && npm install && npm run build

build: web
	go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/pwa-ssh-proxy

build-go:
	go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/pwa-ssh-proxy

test: test-go test-web

test-go:
	go test -v -race ./...

test-web:
	cd web && npm test

clean:
	rm -rf bin internal/webui/dist
