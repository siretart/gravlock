# GravLock: Antigravity CLI Security Lifecycle Hooks

Resilient lifecycle hooks for the **Google Antigravity CLI (`agy`)** runtime architecture to prevent secrets, high-entropy tokens, and credential data from being exfiltrated or leaked during agent sessions.

> **Note:** This project is young and evolving — feedback, bug reports, and contributions are very welcome.

---

## Architecture Overview

```
                      ┌──────────────────────────────┐
                      │    User Input / Transcript   │
                      └──────────────┬───────────────┘
                                     │
                             [ PreInvocation ]
                                     ▼
                    ┌──────────────────────────────────┐
                    │       dlp-transcript-guard       │
                    │   (Embedded Betterleaks v2 BPE)  │
                    └────────┬─────────────────┬───────┘
                     Leak    │                 │ Clean
                             ▼                 ▼
                     [ TERMINATE ]      [ Dispatch to LLM ]
                   (Injected Error)            │
                                               ▼
                                      [ LLM Tool Decision ]
                                               │
                              [ PreToolUse (run_command) ]
                                               ▼
                             ┌───────────────────────────────────┐
                             │       sandbox-command-gate        │
                             │ (Checks env dumps & secret files) │
                             └─────────┬───────────────┬─────────┘
                              Blocked  │               │ Allowed
                                       ▼               ▼
                                 [ STEER HINT ]   [ Execute Tool ]
                               (Actionable guidance)
```

1. **PreInvocation (`dlp-transcript-guard`)**:
   - Intercepts prompts, transcript context, and user inputs before serialization to the LLM.
   - Executes in-process DLP scanning using the **Betterleaks v2 engine** directly as a Go library.
   - Uses Byte-Pair Encoding (BPE `cl100k_base`) token frequency analysis rather than legacy Shannon entropy, eliminating false positives on benign code artifacts (commit SHAs, UUIDs, Base64 fixtures).
   - Employs recursive unpacking (depth 1) and a 1MB payload ceiling to prevent DoS.
   - Guaranteed 100% offline: relies exclusively on `betterleaks/v2/scan`, which executes zero provider or network requests.
   - Fails closed on malformed input or execution faults with panic recovery.
   - When a leak is flagged, returns an explicit `deny` decision, `terminationBehavior: "terminate"`, and injects an `errorMessage` containing redacted diagnostic logs to stop model invocation.

2. **PreToolUse (`sandbox-command-gate`)**:
   - Structurally attached to the `run_command` tool via `"matcher": "run_command"`.
   - Inspects `CommandLine` / `command` arguments against high-risk exfiltration patterns:
     - Global environment dumps (`printenv`, `env`, `export -p`, `declare -p`, `compgen -v`).
     - Access to sensitive secrets files (`.env`, `.env.*`, `credentials.json`, `id_rsa`, `.pem`, `.key`).
     - Direct stdout printing of secret environment variables (`echo $AWS_SECRET_ACCESS_KEY`, `${AWS_SECRET_ACCESS_KEY}`, etc.).
   - Strictly conforms to Antigravity's ProtoJSON lifecycle schema.
   - For complete threat modeling and defense-in-depth guidance, see [SECURITY_CONSIDERATIONS.md](SECURITY_CONSIDERATIONS.md).

---

## Architectural Requirements & Design Trade-offs

### Why Betterleaks v2 Over Gitleaks v8 and Betterleaks v1

| Feature | Gitleaks v8 | Betterleaks v1 (`v1.x`) | Betterleaks v2 (`v2.x`) | Impact on GravLock |
| :--- | :--- | :--- | :--- | :--- |
| **Statistical Model** | **Shannon Entropy** | **Shannon Entropy** | **BPE Tokenization (`cl100k_base`)** | **Decisive**: Shannon entropy frequently triggers false positives on git commit hashes, UUIDs, and compiler outputs. In an agent session, false positives trigger `terminate`, abruptly aborting user tasks. BPE evaluates token rarity against language/code dictionaries, eliminating false positives on code structures. |
| **Obfuscation Detection** | Raw string match only | Raw string match only | **Recursive Unpacking** (Base64, Hex, Unicode) | **Security**: Closes evasion channels where agents receive or output base64-encoded blobs or Unicode-escaped JSON credentials. |
| **Throughput & Latency** | Subprocess fork/exec (~10ms) | In-memory buffered (~5ms) | **Bounded Streaming Queue** (<2ms) | **Performance**: Strips out child process fork/exec and IPC latency, ensuring imperceptible `PreInvocation` overhead. |
| **Network Egress** | Offline | Offline | **Offline Scanner** (`scan.Scanner`) | **Zero-Trust**: While Betterleaks v2 contains an optional analyzer with active validation (`--validate`), GravLock embeds only `betterleaks/v2/scan`, which does not perform provider or network requests. |
| **Supply Chain & Integrity** | Host binary dependency | Pinned Go module | **Pinned Go module (`go.sum`)** | **Tamper Immunity**: Eliminates `$PATH` hijacking and ensures cryptographic verification of rule definitions. |

### Architectural Requirements

1. **In-Memory Static Detection**:
   - The hook binary links `github.com/betterleaks/betterleaks/v2/scan` and `github.com/betterleaks/betterleaks/v2/config`.
   - Rules are loaded from embedded defaults (`config.Default()`) with precompiled regular expressions (`scan.WithPrecompile()`).
   - The scanner is initialized once per hook lifecycle (`sync.Once`) and shared safely across calls.
   - The embedded Betterleaks v2 dependency is currently pinned to a release candidate (`v2.0.0-rc.7`). It will be updated to a stable release when available.
2. **Crash Domain & Panic Recovery**:
   - Any unanticipated panic inside the regex or tokenization engine is caught via `defer ... recover()` and converted into an explicit fail-closed denial.
   - Both `dlp-transcript-guard` and `sandbox-command-gate` implement top-level panic recovery, so a crash in either hook produces a `deny` response rather than an unhandled exit.
3. **Redaction & Log Hygiene**:
   - Before emitting findings in diagnostic error messages, matches are redacted (`finding.Redact(80)`) so raw secrets are never echoed back into session transcripts.
4. **Turn-Scoped vs. Session-Scoped Denial**:
   - When `dlp-transcript-guard` detects a secret leak, it blocks only the **current turn** by injecting an error step — the conversation session continues. This allows the user to recover without losing context.
   - Only infrastructure failures (malformed input, hook crashes) trigger `terminationBehavior: "terminate"`, which ends the session. This distinction is intentional.

---

## File Structure

```
.
├── cmd/
│   ├── dlp-transcript-guard/
│   │   ├── main.go               # In-process Betterleaks v2 DLP scanner (<2ms)
│   │   └── main_test.go          # DLP unit tests (clean, secrets, UUIDs, base64)
│   └── sandbox-command-gate/
│       ├── main.go               # High-performance compiled Go Command Gate (<2ms)
│       └── main_test.go          # Command gate unit tests
├── scripts/
│   └── flar-mask.sh              # Kernel VFS-level in-workspace secret masking helper
├── tests/
│   └── test_flar_mask.sh         # Integration tests for flar-mask.sh
├── hooks.json                    # Hook definition template
├── Makefile                      # Build, test, and installation automation
├── go.mod                        # Go module configuration
├── go.sum                        # Cryptographic checksums
├── SECURITY_CONSIDERATIONS.md   # Threat model, design trade-offs, and integration guide
└── README.md
```

---

## Installation & Upgrade Instructions

### 1. Build & Install Compiled Binaries

Compile the Go binaries with stripped debug symbols (`-s -w`) for minimal size and latency:

```bash
cd /path/to/gravlock

# Run test suites first
make test

# Build binaries into ./bin/
make build

# Install or upgrade binaries in ~/.local/bin:
make install
```

If upgrading manually:
```bash
go build -ldflags="-s -w" -o ~/.local/bin/dlp-transcript-guard ./cmd/dlp-transcript-guard
go build -ldflags="-s -w" -o ~/.local/bin/sandbox-command-gate ./cmd/sandbox-command-gate
chmod +x ~/.local/bin/dlp-transcript-guard ~/.local/bin/sandbox-command-gate
```

---

### 2. Configure Global Hooks (`~/.gemini/config/hooks.json`)

The global hooks configuration is registered in `~/.gemini/config/hooks.json`:

```json
{
  "dlp-transcript-guard": {
    "PreInvocation": [
      {
        "type": "command",
        "command": "~/.local/bin/dlp-transcript-guard",
        "timeout": 10
      }
    ]
  },
  "sandbox-command-gate": {
    "PreToolUse": [
      {
        "matcher": "run_command",
        "hooks": [
          {
            "type": "command",
            "command": "~/.local/bin/sandbox-command-gate",
            "timeout": 5
          }
        ]
      },
      {
        "matcher": "read_file",
        "hooks": [
          {
            "type": "command",
            "command": "~/.local/bin/sandbox-command-gate",
            "timeout": 5
          }
        ]
      },
      {
        "matcher": "edit_file",
        "hooks": [
          {
            "type": "command",
            "command": "~/.local/bin/sandbox-command-gate",
            "timeout": 5
          }
        ]
      }
    ]
  }
}
```

---

## Verification & Validation

### 1. Automated Test Suites

Run the complete test suite:
```bash
make test
```

Expected output:
```text
go test ./...
ok  	gravlock/cmd/dlp-transcript-guard	0.050s
ok  	gravlock/cmd/sandbox-command-gate	0.002s
Testing DLP clean input...
Testing Command Gate clean input...
All tests passed.
```

### 2. Manual CLI Verification

#### Testing DLP Secret Interception:
```bash
# Clean input (passes through)
echo '{"prompt":"hello world"}' | ~/.local/bin/dlp-transcript-guard
# Returns: {}

# Developer artifacts (UUIDs, commit SHAs - passes through without false positives)
echo '{"prompt":"Fixed issue 123e4567-e89b-12d3-a456-426614174000 in commit 4b825dc642cb6eb9a060e54bf8d69288fbee4904"}' | ~/.local/bin/dlp-transcript-guard
# Returns: {}

# Token leak attempt (blocked; injects error step into session but does not terminate the conversation)
echo '{"prompt":"Token: ghp_vK8mN2xL9pQ3rT6wY1zB4cE7fH0jS5uA8dF9"}' | ~/.local/bin/dlp-transcript-guard
# Returns: {"injectSteps": [...]}

# Base64-obfuscated token (caught by recursive decoding)
echo '{"prompt":"Config blob: Z2hwXzAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1"}' | ~/.local/bin/dlp-transcript-guard
# Returns: {"injectSteps": [...]}
```

#### Testing Command Gate Interception:
```bash
# Safe command (passes through)
echo '{"toolCall":{"name":"run_command","args":{"CommandLine":"npm test"}}}' | ~/.local/bin/sandbox-command-gate
# Returns: {"decision": "allow"}

# Blocked environment dump
echo '{"toolCall":{"name":"run_command","args":{"CommandLine":"printenv"}}}' | ~/.local/bin/sandbox-command-gate
# Returns: {"decision": "deny", "reason": "[SECURITY INTERCEPT...]"}

# Blocked secret file access
echo '{"toolCall":{"name":"run_command","args":{"CommandLine":"cat .env"}}}' | ~/.local/bin/sandbox-command-gate
# Returns: {"decision": "deny", "reason": "[SECURITY INTERCEPT...]"}

# Blocked sensitive file read via read_file tool
echo '{"toolCall":{"name":"read_file","args":{"Path":".env"}}}' | ~/.local/bin/sandbox-command-gate
# Returns: {"decision": "deny", "reason": "[SECURITY INTERCEPT...]"}
```

---

### 3. TUI Validation Dashboard

Launch or restart Antigravity CLI (`agy`):

1. Run the interactive slash command:
   ```text
   /hooks
   ```
2. The TUI dashboard will list all active hooks:
   - Verify `dlp-transcript-guard` is listed under **PreInvocation** hooks with status **Active / Enabled**.
   - Verify `sandbox-command-gate` is listed under **PreToolUse** hooks with matcher `run_command` and status **Active / Enabled**.

---

## License

This project is licensed under the [MIT License](LICENSE).
