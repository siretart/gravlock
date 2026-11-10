# Security Considerations: How GravLock Keeps AI Agents Safe (and Where Its Limits Are)

## Overview

GravLock is a set of security guardrails for **Google Antigravity CLI (`agy`)**. It runs automatically during agent sessions to protect your system from leaking credentials or running unsafe commands. It does this with two helper tools:

1. **`dlp-transcript-guard` (Prompt & Transcript Scanner):** Checks your chat prompts and conversation history before they are sent to the AI model. It uses the Betterleaks engine to spot and block leaked secrets (API keys, tokens, passwords).
2. **`sandbox-command-gate` (Command Inspector):** Looks at shell commands before the agent runs them, flagging common exfiltration patterns like dumping environment variables or reading `.env` files.

This document explains in clear, plain language how these tools protect you, what they can and cannot do on their own, and how combining them with an OS sandbox like **`flar`** creates a complete, production-grade security setup.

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
Antigravity launches hook tools as quick, separate processes for each turn. GravLock optimizes scanner initialization and limits recursive decoding and scan sizes to 1 MB to keep responses fast and prevent runaway memory usage.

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
| **Agent runs `python3 -c "open('~/.ssh/id_rsa')"`** | ❌ Bypassed (regex doesn't see python) | ✅ **Blocked** (kernel denies access) | ✅ **Blocked** (Kernel boundary) |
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
