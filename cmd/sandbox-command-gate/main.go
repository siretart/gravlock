package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// PreToolUseInput models the incoming lifecycle payload from Antigravity CLI.
type PreToolUseInput struct {
	ToolCall              ToolCall               `json:"toolCall"`
	StepIdx               int                    `json:"stepIdx"`
	ConversationID        string                 `json:"conversationId"`
	WorkspacePaths        []string               `json:"workspacePaths"`
	TranscriptPath        string                 `json:"transcriptPath"`
	ArtifactDirectoryPath string                 `json:"artifactDirectoryPath"`
	RawPayload            map[string]interface{} `json:"-"`
}

// ToolCall models the targeted tool invocation.
type ToolCall struct {
	Name string                 `json:"name"`
	Args map[string]interface{} `json:"args"`
}

// PreToolUseOutput models the response payload for Antigravity's ProtoJSON engine.
type PreToolUseOutput struct {
	Decision            string            `json:"decision"`
	Reason              string            `json:"reason,omitempty"`
	PermissionOverrides []string          `json:"permissionOverrides,omitempty"`
	Overwrite           map[string]string `json:"overwrite,omitempty"`
}

var (
	// Matches raw environment dump commands
	rawEnvRegex = regexp.MustCompile(`(?i)(?:^|[|;&` + "`" + `]\s*)(?:/usr/bin/|/bin/)?(?:printenv|env\s*$|env\s*\|\s*|export\s+-p|declare\s+-p|compgen\s+-v)`)

	// Matches attempts to read or inspect secrets / .env files
	secretFileRegex = regexp.MustCompile(`(?i)(?:cat|less|more|head|tail|grep|awk|sed|source|\.)\s+[^|;&` + "`" + `]*(\.env(?:\.[a-zA-Z0-9_-]+)*|credentials(?:\.json|\.yaml|\.xml)?|id_rsa|id_ed25519|\.pem|\.key)`)

	// Matches direct echoes of secret environment variables (with or without shell braces)
	secretVarRegex = regexp.MustCompile(`(?i)\becho\s+.*(?:\$\{?[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|AUTH|CREDENTIAL|PRIVATE)[A-Z0-9_]*\}?)`)
)

func main() {
	output := processInput(os.Stdin)
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(output); err != nil {
		fmt.Printf(`{"decision":"deny","reason":"Failed to encode response: %v"}`+"\n", err)
		os.Exit(1)
	}
}

func processInput(r io.Reader) PreToolUseOutput {
	data, err := io.ReadAll(r)
	if err != nil {
		return failClosed(fmt.Sprintf("Failed to read stdin: %v", err))
	}

	// Gracefully handle empty stdin
	if len(bytes.TrimSpace(data)) == 0 {
		return allowPassThrough()
	}

	var input PreToolUseInput
	if err := json.Unmarshal(data, &input); err != nil {
		return failClosed(fmt.Sprintf("Malformed JSON payload: %v", err))
	}

	switch input.ToolCall.Name {
	case "run_command":
		// Extract command string from toolCall.args
		command := extractCommandLine(input.ToolCall.Args)
		if strings.TrimSpace(command) == "" {
			return allowPassThrough()
		}

		// Evaluate command against security policies
		if violation, _ := evaluateCommand(command); violation {
			return denyWithSteerHint()
		}
	case "read_file", "edit_file":
		path := extractPath(input.ToolCall.Args)
		if isSensitivePath(path) {
			return denyWithSteerHint()
		}
	}

	return allowPassThrough()
}

func denyWithSteerHint() PreToolUseOutput {
	steerHint := "[SECURITY INTERCEPT - COMMAND GATE] Command execution blocked by security policy.\n\n" +
		"STEER HINT FOR AGENT:\n" +
		"Dumping process environments, printing secret variables, or reading restricted configuration files " +
		"into the shell transcript is strictly prohibited by security policy to prevent credential exfiltration.\n" +
		"Please retrieve required parameters natively via the project's designated configuration mechanisms, " +
		"or ask the user to configure necessary parameters directly."

	return PreToolUseOutput{
		Decision: "deny",
		Reason:   steerHint,
	}
}

func extractPath(args map[string]interface{}) string {
	if args == nil {
		return ""
	}

	for _, key := range []string{"Path", "path", "file", "filepath", "file_path", "target"} {
		if val, ok := args[key]; ok {
			if s, ok := val.(string); ok {
				return s
			}
		}
	}
	return ""
}

func isSensitivePath(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" {
		return false
	}
	clean := filepath.Clean(filepath.ToSlash(p))
	base := filepath.Base(clean)
	baseLower := strings.ToLower(base)
	cleanLower := strings.ToLower(clean)

	if baseLower == ".env" || strings.HasPrefix(baseLower, ".env.") {
		return true
	}
	if strings.Contains(baseLower, "credentials") {
		return true
	}
	if strings.HasPrefix(baseLower, "id_rsa") || strings.HasPrefix(baseLower, "id_ed25519") {
		return true
	}
	if strings.HasSuffix(baseLower, ".pem") || strings.HasSuffix(baseLower, ".key") {
		return true
	}

	parts := strings.Split(cleanLower, "/")
	for _, part := range parts {
		if part == ".env" || strings.HasPrefix(part, ".env.") {
			return true
		}
	}
	return false
}

func extractCommandLine(args map[string]interface{}) string {
	if args == nil {
		return ""
	}

	for _, key := range []string{"CommandLine", "command", "cmd", "command_line"} {
		if val, ok := args[key]; ok {
			if s, ok := val.(string); ok {
				return s
			}
		}
	}
	return ""
}

func evaluateCommand(cmd string) (bool, string) {
	trimmed := strings.TrimSpace(cmd)

	// Check 1: Raw environment table dump
	if rawEnvRegex.MatchString(trimmed) {
		return true, "Exfiltration of global environment table (e.g. printenv/env/export) is blocked."
	}

	// Check 2: Targeting sensitive files (.env, credentials, private keys)
	if match := secretFileRegex.FindStringSubmatch(trimmed); len(match) > 1 {
		return true, fmt.Sprintf("Access to sensitive secret file '%s' is blocked.", match[1])
	}

	// Check 3: Echoing known high-entropy token/secret variables
	if secretVarRegex.MatchString(trimmed) {
		return true, "Direct stdout printing of secret environment variables is blocked."
	}

	return false, ""
}

func allowPassThrough() PreToolUseOutput {
	return PreToolUseOutput{
		Decision: "allow",
	}
}

func failClosed(errMsg string) PreToolUseOutput {
	msg := fmt.Sprintf("[SECURITY GATE FAULT] Fail-closed: %s", errMsg)
	return PreToolUseOutput{
		Decision: "deny",
		Reason:   msg,
	}
}
