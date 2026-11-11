# Contributing to GravLock

Thank you for your interest in contributing to GravLock! Feedback, bug reports, and pull requests are very welcome.

---

## Getting Started

### Prerequisites

* **Go**: latest stable Go release (1.23+)
* **Tools**: `jq` and `bubblewrap` (for running the full integration test suite)

### Building & Testing

Compile binaries locally:
```bash
make build
```

Run unit and integration test suites:
```bash
make test
```

Install binaries into `~/.local/bin`:
```bash
make install
```

---

## Where to Contribute

### 1. Hook Lifecycle & Shell Gate Logic
Contributions to `dlp-transcript-guard`, `sandbox-command-gate`, and `flar-mask.sh` are welcome.
* If you are proposing improvements to command or argument inspection in `cmd/sandbox-command-gate`, **please include matching unit test cases in `cmd/sandbox-command-gate/main_test.go`**. Tests should verify that the targeted sensitive pattern is blocked and that legitimate, harmless commands continue to pass through.

### 2. Secret & Token Detection Rules
`dlp-transcript-guard` embeds default rules from the **[Betterleaks](https://github.com/betterleaks/betterleaks)** engine. If you would like to add detection for a new token type, service credential, or improve pattern accuracy, please submit rule contributions upstream to [betterleaks/betterleaks](https://github.com/betterleaks/betterleaks). GravLock consumes the upstream catalog directly to keep rule definitions standardized and community-reviewed.

---

## Pull Request Guidelines

* Standard casual pull requests are welcome — there is no formal DCO or CLA sign-off requirement.
* Commit messages are freeform; clear and descriptive titles for your PR are appreciated.
* Please ensure `make test` and `go vet ./...` pass before submitting.
