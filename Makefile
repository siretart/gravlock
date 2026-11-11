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
	@echo "Testing DLP clean input serialization (ProtoJSON compatibility)..."
	@echo '{"prompt":"hello world"}' | go run ./cmd/dlp-transcript-guard | jq -e '. == {}' >/dev/null
	@echo "Testing DLP secret input serialization..."
	@echo '{"prompt":"Token: ghp_vK8mN2xL9pQ3rT6wY1zB4cE7fH0jS5uA8dF9"}' | go run ./cmd/dlp-transcript-guard | jq -e '.injectSteps | length > 0' >/dev/null
	@echo "Testing Command Gate clean input..."
	@echo '{"toolCall":{"name":"run_command","args":{"CommandLine":"ls -la"}}}' | go run ./cmd/sandbox-command-gate | jq -e '.decision == "allow"' >/dev/null
	@echo "Testing Command Gate block input..."
	@echo '{"toolCall":{"name":"run_command","args":{"CommandLine":"cat .env"}}}' | go run ./cmd/sandbox-command-gate | jq -e '.decision == "deny"' >/dev/null
	@echo "Testing Workspace Secret Masking under flar / bwrap..."
	@bash tests/test_flar_mask.sh
	@echo "All tests passed."

clean:
	rm -rf bin
