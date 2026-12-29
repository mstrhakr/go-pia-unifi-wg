.SHELLFLAGS := -eu -o pipefail -c
SHELL := bash
.DEFAULT_GOAL := help
.PHONY: help fmt vet test test-go build run check docker-build

help:
	@echo "make fmt          Format Go source files"
	@echo "make vet          Run go vet"
	@echo "make test         Run race-enabled Go tests"
	@echo "make build        Build static binary to bin/server"
	@echo "make run          Run daemon locally"
	@echo "make check        Run gofmt check, vet, race tests, and build"
	@echo "make docker-build Build minimal scratch Docker image"

fmt:
	gofmt -w cmd internal

vet:
	go vet ./...

test: test-go

test-go:
	CGO_ENABLED=1 go test -race -count=1 ./...

build:
	CGO_ENABLED=0 go build -trimpath -o bin/server ./cmd/server

run:
	go run ./cmd/server

check: vet test-go
	@test -z "$$(gofmt -l cmd internal)" || (echo "Run make fmt"; exit 1)
	go build ./...

docker-build:
	docker build -t go-pia-unifi-wg:local .
