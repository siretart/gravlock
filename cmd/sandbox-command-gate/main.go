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

	"github.com/siretart/gravlock/internal/secretscan"
	"mvdan.cc/sh/v3/syntax"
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
	// Matches raw environment dump commands (fallback for non-POSIX syntax)
	rawEnvRegex = regexp.MustCompile(`(?i)(?:^|[|;&` + "`" + `]\s*)(?:/usr/bin/|/bin/)?(?:printenv|env\s*$|env\s*\|\s*|export\s+-p|declare\s+-p|compgen\s+-v)`)

	// Matches attempts to read or inspect secrets / .env files (fallback for non-POSIX syntax)
	secretFileRegex = regexp.MustCompile(`(?i)(?:cat|less|more|head|tail|grep|awk|sed|source|\.)\s+[^|;&` + "`" + `]*(\.env(?:\.[a-zA-Z0-9_-]+)*|[a-z0-9_.-]*credentials[a-z0-9_-]*(?:(?:\.[a-z0-9_-]+)*\.(?:json|yaml|yml|xml|toml|ini|conf))?(?:$|\s|[|;&'"])|id_rsa|id_ed25519|\.pem|\.key)`)

	// Matches credential data/config files inside inline script arguments
	credentialScriptRegex = regexp.MustCompile(`(?i)[a-z0-9_.-]*credentials[a-z0-9_-]*(?:(?:\.[a-z0-9_-]+)*\.(?:json|yaml|yml|xml|toml|ini|conf))?(?:$|\s|['"\\),;])`)

	credentialDataExtensions = map[string]bool{
		".json": true,
		".yaml": true,
		".yml":  true,
		".xml":  true,
		".toml": true,
		".ini":  true,
		".conf": true,
	}

	// Matches direct echoes of secret environment variables (fallback for non-POSIX syntax)
	secretVarRegex = regexp.MustCompile(`(?i)\becho\s+.*(?:\$\{?[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|AUTH|CREDENTIAL|PRIVATE)[A-Z0-9_]*\}?)`)

	sensitiveVarKeywords = []string{
		"KEY",
		"TOKEN",
		"SECRET",
		"PASSWORD",
		"AUTH",
		"CREDENTIAL",
		"PRIVATE",
	}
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

func processInput(r io.Reader) (output PreToolUseOutput) {
	// Fail-closed panic recovery: any unexpected panic in the AST parser or
	// walker surfaces as an explicit deny rather than crashing the hook process.
	defer func() {
		if r := recover(); r != nil {
			output = failClosed(fmt.Sprintf("Unexpected panic in command gate: %v", r))
		}
	}()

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
	case "read_file":
		path := extractPath(input.ToolCall.Args)
		if isSensitivePath(path) {
			return denyWithSteerHint()
		}
		leakDetected, err := secretscan.ScanFile(path, input.WorkspacePaths, 1*1024*1024)
		if err != nil {
			return failClosed(fmt.Sprintf("Content scan failed: %v", err))
		}
		if leakDetected {
			return denyWithSteerHint()
		}
	case "edit_file":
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

func isCredentialDataFilename(baseLower string) bool {
	if !strings.Contains(baseLower, "credentials") {
		return false
	}
	ext := filepath.Ext(baseLower)
	return ext == "" || credentialDataExtensions[ext]
}

func isSensitivePath(p string) bool {
	p = strings.TrimSpace(p)
	p = strings.Trim(p, `"'`)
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
	if isCredentialDataFilename(baseLower) {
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

func isProcfsEnviron(p string) bool {
	clean := filepath.Clean(filepath.ToSlash(strings.TrimSpace(p)))
	cleanLower := strings.ToLower(clean)
	if strings.HasSuffix(cleanLower, "/environ") || cleanLower == "environ" {
		if strings.Contains(cleanLower, "proc/") || strings.HasPrefix(cleanLower, "/proc") {
			return true
		}
	}
	return false
}

func isSensitiveTarget(target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	return isSensitivePath(target) || isProcfsEnviron(target)
}

func isSensitiveArg(arg string) bool {
	arg = strings.TrimSpace(arg)
	if isSensitivePath(arg) || isProcfsEnviron(arg) {
		return true
	}
	if strings.Contains(arg, "=") {
		parts := strings.SplitN(arg, "=", 2)
		val := strings.Trim(parts[1], `"'`)
		if isSensitivePath(val) || isProcfsEnviron(val) {
			return true
		}
	}
	return false
}

func containsSensitiveScriptPattern(script string) bool {
	lower := strings.ToLower(script)
	if strings.Contains(lower, ".env") {
		return true
	}
	if strings.Contains(lower, "id_rsa") || strings.Contains(lower, "id_ed25519") {
		return true
	}
	if credentialScriptRegex.MatchString(lower) {
		return true
	}
	if strings.Contains(lower, "proc/") && strings.Contains(lower, "environ") {
		return true
	}
	if strings.Contains(lower, "open(") {
		return true
	}
	if strings.Contains(lower, ".pem") || strings.Contains(lower, ".key") {
		return true
	}
	return false
}

func isSensitiveVarName(name string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if upper == "" {
		return false
	}
	for _, kw := range sensitiveVarKeywords {
		if strings.Contains(upper, kw) {
			return true
		}
	}
	return false
}

func isEnvDump(args []string) bool {
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if strings.Contains(arg, "=") {
			continue
		}
		// Found a command name, not a pure env dump
		return false
	}
	return true
}

func hasArg(args []string, target string) bool {
	for _, a := range args {
		if a == target {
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

func extractWordText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var sb strings.Builder
	for _, part := range w.Parts {
		appendWordPart(&sb, part)
	}
	return sb.String()
}

func appendWordPart(sb *strings.Builder, part syntax.WordPart) {
	switch p := part.(type) {
	case *syntax.Lit:
		sb.WriteString(p.Value)
	case *syntax.SglQuoted:
		sb.WriteString(p.Value)
	case *syntax.DblQuoted:
		for _, inner := range p.Parts {
			appendWordPart(sb, inner)
		}
	case *syntax.ParamExp:
		if p.Param != nil {
			sb.WriteString(p.Param.Value)
		}
	}
}

func evaluateCommand(cmd string) (bool, string) {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return false, ""
	}

	parser := syntax.NewParser()
	syntaxFile, err := parser.Parse(strings.NewReader(trimmed), "")
	if err != nil {
		// Fallback to regex evaluation when AST parsing encounters non-POSIX / invalid syntax
		return evaluateCommandRegexFallback(trimmed)
	}

	var violation bool
	var violationReason string

	syntax.Walk(syntaxFile, func(node syntax.Node) bool {
		if node == nil || violation {
			return false
		}

		switch n := node.(type) {
		case *syntax.Redirect:
			target := extractWordText(n.Word)
			if isSensitiveTarget(target) {
				violation = true
				violationReason = fmt.Sprintf("Redirection targeting sensitive file '%s' is blocked.", target)
				return false
			}

		case *syntax.ParamExp:
			var varName string
			if n.Param != nil {
				varName = n.Param.Value
			}
			if isSensitiveVarName(varName) {
				violation = true
				violationReason = fmt.Sprintf("Expansion of sensitive variable '%s' is blocked.", varName)
				return false
			}

		case *syntax.DeclClause:
			variant := ""
			if n.Variant != nil {
				variant = n.Variant.Value
			}
			if variant == "export" {
				if len(n.Args) == 0 {
					violation = true
					violationReason = "Exfiltration of global environment table (export) is blocked."
					return false
				}
				for _, assign := range n.Args {
					if assign.Naked && assign.Value != nil {
						if extractWordText(assign.Value) == "-p" {
							violation = true
							violationReason = "Exfiltration of global environment table (export -p) is blocked."
							return false
						}
					}
				}
			} else if variant == "declare" || variant == "typeset" {
				for _, assign := range n.Args {
					if assign.Naked && assign.Value != nil {
						if extractWordText(assign.Value) == "-p" {
							violation = true
							violationReason = fmt.Sprintf("Exfiltration of global environment table (%s -p) is blocked.", variant)
							return false
						}
					}
				}
			}

		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				return true
			}
			cmdName := extractWordText(n.Args[0])
			baseCmd := filepath.Base(cmdName)

			var args []string
			for _, argWord := range n.Args[1:] {
				args = append(args, extractWordText(argWord))
			}

			// Environment table dumps
			switch baseCmd {
			case "printenv":
				violation = true
				violationReason = "Exfiltration of global environment table (printenv) is blocked."
				return false
			case "env":
				if isEnvDump(args) {
					violation = true
					violationReason = "Exfiltration of global environment table (env) is blocked."
					return false
				}
			case "export":
				if len(args) == 0 || hasArg(args, "-p") {
					violation = true
					violationReason = "Exfiltration of global environment table (export) is blocked."
					return false
				}
			case "declare", "typeset":
				if hasArg(args, "-p") {
					violation = true
					violationReason = fmt.Sprintf("Exfiltration of global environment table (%s -p) is blocked.", baseCmd)
					return false
				}
			case "compgen":
				if hasArg(args, "-v") || hasArg(args, "-e") {
					violation = true
					violationReason = "Exfiltration of environment/variable names (compgen) is blocked."
					return false
				}
			}

			// Inspect arguments
			for i := 0; i < len(args); i++ {
				arg := args[i]
				if isSensitiveArg(arg) {
					violation = true
					violationReason = fmt.Sprintf("Access to sensitive path or procfs in argument '%s' is blocked.", arg)
					return false
				}

				// Script flags (-c, -e) containing sensitive targets or open(
				if arg == "-c" || arg == "-e" {
					if i+1 < len(args) {
						script := args[i+1]
						if containsSensitiveScriptPattern(script) {
							violation = true
							violationReason = fmt.Sprintf("Execution of script accessing sensitive targets via flag '%s' is blocked.", arg)
							return false
						}
					}
				} else if (strings.HasPrefix(arg, "-c") && len(arg) > 2) || (strings.HasPrefix(arg, "-e") && len(arg) > 2) {
					script := arg[2:]
					if containsSensitiveScriptPattern(script) {
						violation = true
						violationReason = fmt.Sprintf("Execution of script accessing sensitive targets via flag '%s' is blocked.", arg[:2])
						return false
					}
				}
			}
		}

		return true
	})

	if violation {
		return true, violationReason
	}

	return false, ""
}

func evaluateCommandRegexFallback(trimmed string) (bool, string) {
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
