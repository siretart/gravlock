package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/scan"
)

// PreInvocationInput models the incoming lifecycle payload from Antigravity CLI.
type PreInvocationInput struct {
	ConversationID        string                 `json:"conversationId"`
	InvocationNum         int                    `json:"invocationNum"`
	InitialNumSteps       int                    `json:"initialNumSteps"`
	WorkspacePaths        []string               `json:"workspacePaths"`
	TranscriptPath        string                 `json:"transcriptPath"`
	ArtifactDirectoryPath string                 `json:"artifactDirectoryPath"`
	ModelName             string                 `json:"modelName"`
	LastUserInput         string                 `json:"lastUserInput"`
	Prompt                string                 `json:"prompt"`
	TranscriptText        string                 `json:"transcriptText"`
	RawPayload            map[string]interface{} `json:"-"`
}

// HookErrorMessage models the inner user error structure.
type HookErrorMessage struct {
	UserMessage string `json:"userMessage"`
}

// HookInjectedStep models an injected conversation step.
type HookInjectedStep struct {
	ErrorMessage *HookErrorMessage `json:"errorMessage,omitempty"`
}

// PreInvocationOutput models the hybrid response payload compatible with both
// generic action/message parsers and Antigravity's ProtoJSON lifecycle engine.
type PreInvocationOutput struct {
	Action              string             `json:"action"`
	Message             string             `json:"message,omitempty"`
	Decision            string             `json:"decision"`
	Reason              string             `json:"reason,omitempty"`
	TerminationBehavior string             `json:"terminationBehavior,omitempty"`
	InjectSteps         []HookInjectedStep `json:"injectSteps,omitempty"`
}

var (
	globalScanner   *scan.Scanner
	initScannerErr  error
	initScannerOnce sync.Once
)

func getScanner() (*scan.Scanner, error) {
	initScannerOnce.Do(func() {
		cfg, err := config.Default()
		if err != nil {
			initScannerErr = fmt.Errorf("failed to load default betterleaks config: %w", err)
			return
		}
		// Construct offline scanner with precompiled regexes and recursive decoding for maximum speed and recall
		s, err := scan.New(cfg, scan.WithPrecompile(), scan.WithMaxDecodeDepth(3))
		if err != nil {
			initScannerErr = fmt.Errorf("failed to initialize scanner: %w", err)
			return
		}
		globalScanner = s
	})
	return globalScanner, initScannerErr
}

func main() {
	output := processInput(os.Stdin)
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(output); err != nil {
		fmt.Printf(`{"action":"deny","decision":"deny","message":"Failed to encode response: %v","terminationBehavior":"terminate"}`+"\n", err)
		os.Exit(1)
	}
}

func processInput(r io.Reader) PreInvocationOutput {
	data, err := io.ReadAll(r)
	if err != nil {
		return failClosed(fmt.Sprintf("Failed to read stdin: %v", err))
	}

	// Gracefully handle empty stdin
	if len(bytes.TrimSpace(data)) == 0 {
		return allowPassThrough()
	}

	var input PreInvocationInput
	if err := json.Unmarshal(data, &input); err != nil {
		var raw map[string]interface{}
		if errRaw := json.Unmarshal(data, &raw); errRaw != nil {
			return failClosed(fmt.Sprintf("Malformed JSON payload: %v", err))
		}
		input.RawPayload = raw
	} else {
		var raw map[string]interface{}
		_ = json.Unmarshal(data, &raw)
		input.RawPayload = raw
	}

	// Extract text context across supported fields
	textToScan := extractText(&input)
	if strings.TrimSpace(textToScan) == "" {
		return allowPassThrough()
	}

	// Execute Betterleaks v2 in-memory DLP scan
	leakDetected, logOutput, err := runScan(textToScan)
	if err != nil {
		return failClosed(fmt.Sprintf("Betterleaks scan error: %v", err))
	}

	if leakDetected {
		violationMsg := fmt.Sprintf("[SECURITY VIOLATION] High-entropy token, secret, or credential detected in input context.\n\n--- Betterleaks Diagnostic Log ---\n%s", logOutput)
		return PreInvocationOutput{
			Action:              "deny",
			Message:             violationMsg,
			Decision:            "deny",
			Reason:              violationMsg,
			TerminationBehavior: "terminate",
			InjectSteps: []HookInjectedStep{
				{
					ErrorMessage: &HookErrorMessage{
						UserMessage: violationMsg,
					},
				},
			},
		}
	}

	return allowPassThrough()
}

func extractText(input *PreInvocationInput) string {
	var sb strings.Builder

	if input.Prompt != "" {
		sb.WriteString(input.Prompt)
		sb.WriteString("\n")
	}
	if input.TranscriptText != "" {
		sb.WriteString(input.TranscriptText)
		sb.WriteString("\n")
	}
	if input.LastUserInput != "" {
		sb.WriteString(input.LastUserInput)
		sb.WriteString("\n")
	}

	// If primary fields were empty, check raw map for alternative shapes
	if sb.Len() == 0 && input.RawPayload != nil {
		for _, key := range []string{"content", "text", "query", "user_input", "transcript"} {
			if val, ok := input.RawPayload[key]; ok {
				if s, ok := val.(string); ok && s != "" {
					sb.WriteString(s)
					sb.WriteString("\n")
				}
			}
		}
	}

	return sb.String()
}

func runScan(text string) (leakDetected bool, diagnosticLog string, scanErr error) {
	defer func() {
		if r := recover(); r != nil {
			scanErr = fmt.Errorf("in-process scanner panic: %v", r)
			leakDetected = false
			diagnosticLog = ""
		}
	}()

	scanner, err := getScanner()
	if err != nil {
		return false, "", fmt.Errorf("scanner initialization failed: %w", err)
	}

	findings := scanner.ScanString(text)
	if len(findings) == 0 {
		return false, "", nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Found %d potential secret leak(s):\n", len(findings)))
	for i, f := range findings {
		f.Redact(80)
		sb.WriteString(fmt.Sprintf("\n[%d] Rule: %s (%s)\n    Confidence: %s\n    Value: %s\n    Match: %s\n    Line: %d\n",
			i+1, f.RuleID, f.Description, f.Confidence, f.Match.Value, f.Match.Full, f.Location.StartLine))
	}

	return true, strings.TrimSpace(sb.String()), nil
}

func allowPassThrough() PreInvocationOutput {
	return PreInvocationOutput{
		Action:              "allow",
		Decision:            "allow",
		TerminationBehavior: "",
		InjectSteps:         []HookInjectedStep{},
	}
}

func failClosed(errMsg string) PreInvocationOutput {
	msg := fmt.Sprintf("[SECURITY GATE FAULT] Fail-closed: %s", errMsg)
	return PreInvocationOutput{
		Action:              "deny",
		Message:             msg,
		Decision:            "deny",
		Reason:              msg,
		TerminationBehavior: "terminate",
		InjectSteps: []HookInjectedStep{
			{
				ErrorMessage: &HookErrorMessage{
					UserMessage: msg,
				},
			},
		},
	}
}
