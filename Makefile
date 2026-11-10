PREFIX ?= $(HOME)/.local/bin

.PHONY: all build install clean test

all: build

build:
	@mkdir -p bin
	go build -ldflags="-s -w" -o bin/dlp-transcript-guard ./cmd/dlp-transcript-guard
	go build -ldflags="-s -w" -o bin/sandbox-command-gate ./cmd/sandbox-command-gate
	@echo "Build complete in ./bin/"

install: build
	@mkdir -p $(PREFIX)
	install -m 755 bin/dlp-transcript-guard $(PREFIX)/dlp-transcript-guard
	install -m 755 bin/sandbox-command-gate $(PREFIX)/sandbox-command-gate
	@echo "Installed binaries to $(PREFIX)"

test:
	go test ./...
	@echo "Testing DLP clean input..."
	@echo '{"prompt":"hello world"}' | go run ./cmd/dlp-transcript-guard | grep -q '"decision": "allow"'
	@echo "Testing Command Gate clean input..."
	@echo '{"toolCall":{"name":"run_command","args":{"CommandLine":"ls -la"}}}' | go run ./cmd/sandbox-command-gate | grep -q '"decision": "allow"'
	@echo "All tests passed."

clean:
	rm -rf bin
