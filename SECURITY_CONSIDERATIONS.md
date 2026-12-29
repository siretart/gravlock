# Security Considerations: How GravLock Keeps AI Agents Safe (and Where Its Limits Are)

## Overview

GravLock is a set of security guardrails for **Google Antigravity CLI (`agy`)**. It runs automatically during agent sessions to protect your system from leaking credentials or running unsafe commands. It does this with two helper tools:

1. **`dlp-transcript-guard` (Prompt & Transcript Scanner):** Checks your chat prompts and conversation history before they are sent to the AI model. It uses the Betterleaks engine to spot and block leaked secrets (API keys, tokens, passwords).
2. **`sandbox-command-gate` (Command Inspector):** Looks at shell commands before the agent runs them, flagging common exfiltration patterns like dumping environment variables or reading `.env` files.

This document explains in clear, plain language how these tools protect you, what they can and cannot do on their own, and how combining them with an OS sandbox like **`flar`** creates a more complete, defense-in-depth security setup.

---

## 1. What GravLock Does Well

- **Stops Accidental Leaks Before the AI Sees Them:** If you accidentally paste an AWS secret key or GitHub token into the chat, the scanner intercepts it and stops the session before that secret is uploaded to external LLM servers.
- **Deep Scanning (Without False Alarms):** GravLock uses modern Byte-Pair Encoding (BPE) rather than simple randomness (entropy) math. This means it catches real secrets without constantly sounding false alarms on normal developer data like Git commit SHAs, UUIDs, or hashes.
- **Friendly Steer Hints:** When an agent tries to dump `.env` files or run `printenv`, GravLock stops the command and provides an actionable message advising the agent to use proper credential management instead.

---

## 2. Important Trade-offs and Inherent Limits

Security is about layers. It is important to understand why checking command text with regular expressions (regex) cannot be your only line of defense:

### A. The "Smart Attacker" / Shell Flexibility Problem
Shells like Bash are extremely flexible. A command can do the exact same thing in dozens of different ways:
- Instead of `cat .env`, an agent or script could run:
  - `< .env`
  - `dd if=.env`
  - `base64 .env`
  - `python3 -c "print(open('.env').read())"`
- Instead of `$SECRET_KEY`, Bash allows `${SECRET_KEY}` or indirect lookups.

A text-matching tool like `sandbox-command-gate` is great as a "speed bump" for honest mistakes, but it cannot guarantee that a clever prompt injection won't find an alternate way to read a file.

### B. The "Adversarial Refinement" Risk
When GravLock rejects a command with a detailed explanation (e.g., *"Access to .env blocked by rule"*), an autonomous AI agent working under a prompt injection attack can read that error and think: *"Okay, `cat` was blocked. Let me try `base64` or Python instead."* To reduce this risk, GravLock keeps steer hints general rather than detailing the exact text pattern that was tripped.

### C. Performance vs. Cold Starts
Antigravity launches hook tools as quick, separate processes for each turn. GravLock optimizes scanner initialization, limits recursive decoding and transcript scans to 1 MB, and streams files in 1 MB chunks (with a 4 MiB cap on unclosed multiline blocks) to keep responses fast and prevent runaway memory usage.

### D. Inline Suppression Markers (`betterleaks:allow` / `gitleaks:allow`)
GravLock is designed to prevent accidental secret exfiltration in repositories you own; untrusted external files require separate review and sandboxing. Both `dlp-transcript-guard` and `sandbox-command-gate` (`read_file` content scanning) intentionally honor Betterleaks' default inline allow markers (`betterleaks:allow` and `gitleaks:allow`) so repositories can keep intentional test fixtures and examples readable without disabling the scanner globally.

---

## 3. Defense-in-Depth: Combining GravLock with `flar`

To solve the limits of text inspection, you need an **Operating System-level sandbox** that blocks file access at the Linux kernel level.

A perfect partner for GravLock is **`flar` ([Fast Light Agent Restrictor](https://github.com/swelljoe/flar))**, a lightweight Go tool that runs coding agents inside **Bubblewrap (`bwrap`)** Linux containers:
- It mounts system binaries (`/usr`, `/bin`) as read-only.
- It hides sensitive home directories (`~/.ssh`, `~/.aws`, `~/.gnupg`).
- It confines read/write operations strictly to the project folder.

### Protection Matrix

| Threat / Scenario | GravLock Alone | `flar` Alone | Combined (`flar` + GravLock) |
| :--- | :---: | :---: | :---: |
| **You paste an API key in chat** | ✅ **Blocked** (DLP scans prompt) | ❌ Sent to LLM (cannot see chat) | ✅ **Blocked** (DLP protection) |
| **Tool output contains a private certificate** | ✅ **Blocked** (scans nested history) | ❌ Sent to LLM | ✅ **Blocked** (DLP protection) |
| **Agent runs `cat ~/.ssh/id_rsa`** | ⚠️ Partial (catches common patterns) | ✅ **Blocked** (file is invisible) | ✅ **Blocked** (Double protection) |
| **Agent reads in-repo `.env` or credentials** | ✅ **Blocked** (AST / tool gate) | ⚠️ Accessible (inside workspace) | ✅ **Blocked** (VFS Masking via `flar-mask.sh` + Gate) |
| **Agent runs `python3 -c "open('~/.ssh/id_rsa')"`** | ⚠️ Partial (AST walker catches `-c` scripts referencing known sensitive paths; paths outside the workspace such as `~/.ssh` remain fully blocked by `flar`) | ✅ **Blocked** (kernel denies access) | ✅ **Blocked** (Kernel boundary) |
| **Agent tries to send data over the network (`curl`)** | ❌ Not inspected | ✅ **Blocked** (network isolated) | ✅ **Blocked** (Network sandbox) |
| **Agent experience when blocked** | ⚠️ Might prompt agent to try workarounds | ❌ Generic `Permission Denied` error | ✅ **Clear steer hints + Hard OS boundary** |

---

## 4. Three Practical Integration Strategies

### Strategy 1: `flar` as the Outer Sandbox Wrapper (Recommended)
You launch Antigravity through `flar`:
```bash
flar -m agy
```
- `flar` creates an unprivileged Bubblewrap sandbox where your private SSH keys and AWS credentials do not exist.
- GravLock runs inside this sandbox as normal, checking prompts and providing helpful steering hints.
- **Why this works best:** Zero code changes required. GravLock handles intelligent chat & DLP filtering; `flar` guarantees true operating system isolation.

### Strategy 2: PreToolUse Command Wrapping (`flar exec`)
GravLock's `sandbox-command-gate` intercepts shell commands and automatically rewrites them to execute inside a lightweight `flar` container:
- The Antigravity IDE/CLI runs on your host machine.
- Every bash tool call is wrapped so it only has access to the workspace directory.

### Strategy 3: Dedicated Resident Daemon (`flar-gravlockd`)
For maximum speed, `flar` can run the Betterleaks scanner as a resident background service communicating over a local Unix domain socket (`/tmp/gravlock.sock`):
- Eliminates process cold-start overhead completely (<1ms scan time).
- Centralizes memory and rule caches across multiple concurrent agent tasks.

---

## 5. In-Workspace Secret Masking (`flar-mask.sh`)

While `flar` isolates the host filesystem by hiding `~/.ssh` or `~/.aws`, in-repository secrets—such as `.env`, `credentials.json`, private keys (`*.key`, `*.pem`), or service account tokens placed directly inside the project directory—would normally remain visible to an agent confined to the workspace.

To solve this without modifying or deleting host files, GravLock provides **`scripts/flar-mask.sh`** to implement kernel VFS-level in-workspace secret masking.

### Architecture: How `--ro-bind /dev/null` Works

Linux mount namespaces allow mounting files or pseudo-devices over existing filesystem nodes. When Bubblewrap bind-mounts `/dev/null` read-only over a sensitive file inside the container:
- **Zero-Byte Empty Read:** Any process inside the container attempting to open and read `.env` immediately receives an EOF (0 bytes read), exactly as if reading `/dev/null`.
- **Read-Only Protection:** Container processes cannot write to the masked file or use it as a scratch pad.
- **Host Integrity Untouched:** On the host machine, the file remains completely untouched with its original contents and permissions preserved.
- **Zero Tool Distortion:** The file continues to exist in directory listings (e.g., `ls` or file trees), preventing build tools or linters from crashing due to missing files.

### Usage Examples

#### 1. Launching Antigravity CLI under `flar` with Secret Masking
```bash
./scripts/flar-mask.sh /path/to/project flar -m agy
```
`flar-mask.sh` automatically scans `/path/to/project` for sensitive patterns (`.env`, `.env.*`, `*credentials*.json`, `*credentials*.yaml`, `id_rsa*`, `id_ed25519*`, `*.pem`, `*.key`) and passes `-ro-bind /dev/null:<path>` to `flar`.

#### 2. Using Raw Bubblewrap (`bwrap`)
```bash
./scripts/flar-mask.sh /path/to/project bwrap \
    --ro-bind / / \
    --dev /dev \
    --bind /path/to/project /path/to/project \
    -- /bin/bash
```
The wrapper injects `--ro-bind /dev/null <path>` arguments immediately before the inner command (`-- /bin/bash`), ensuring the masks overlay the bind-mounted workspace.

#### 3. Generating Flags for Custom Wrappers
```bash
# Print space-separated flags for evaluation
FLAGS=$(./scripts/flar-mask.sh /path/to/project --flags)

# Or map to an alternate sandbox mount destination (e.g., /sandbox):
SANDBOX_FLAGS=$(./scripts/flar-mask.sh /path/to/project --sandbox-dir /sandbox --flags)
```

