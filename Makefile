GO ?= go
BIN ?= bin/nhi-census
OUT ?= demo-out
GOLANGCI ?= golangci-lint

.PHONY: all build test lint cover demo clean fmt

all: test build

build:
	$(GO) build -o $(BIN) ./cmd/nhi-census

test:
	$(GO) test ./...

cover:
	$(GO) test ./... -coverprofile=coverage.out -covermode=atomic
	$(GO) tool cover -func=coverage.out | tail -n 1

lint:
	$(GOLANGCI) run ./...

fmt:
	$(GO) fmt ./...

demo: build
	rm -rf $(OUT)
	$(BIN) scan --demo --out-dir $(OUT) --db $(OUT)/census.db
	@echo "HTML report: $(OUT)/report.html"

clean:
	rm -rf bin dist demo-out out coverage.out coverage.html
