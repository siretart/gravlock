package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/siretart/gravlock/internal/secretscan"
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

// PreInvocationOutput models the response payload compatible with Antigravity's
// ProtoJSON lifecycle engine.
type PreInvocationOutput struct {
	Decision            string             `json:"-"`
	Reason              string             `json:"-"`
	TerminationBehavior string             `json:"terminationBehavior,omitempty"`
	InjectSteps         []HookInjectedStep `json:"injectSteps,omitempty"`
}



func main() {
	output := processInput(os.Stdin)
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(output); err != nil {
		fmt.Printf(`{"terminationBehavior":"terminate","injectSteps":[{"errorMessage":{"userMessage":"Failed to encode response: %v"}}]}`+"\n", err)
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
	leakDetected, logOutput, err := secretscan.ScanText(textToScan)
	if err != nil {
		return failClosed(fmt.Sprintf("Betterleaks scan error: %v", err))
	}

	if leakDetected {
		violationMsg := fmt.Sprintf("[SECURITY VIOLATION] High-entropy token, secret, or credential detected in input context.\n\n--- Betterleaks Diagnostic Log ---\n%s", logOutput)
		return PreInvocationOutput{
			Decision:            "deny",
			Reason:              violationMsg,
			TerminationBehavior: "",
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

// maxScanTextBytes limits total text passed to Betterleaks to 1MB to prevent DoS
const maxScanTextBytes = 1 * 1024 * 1024

func extractText(input *PreInvocationInput) string {
	var currentTurn strings.Builder

	// 1. Prioritize immediate, active context from current turn
	if input.LastUserInput != "" {
		currentTurn.WriteString(input.LastUserInput)
		currentTurn.WriteString("\n")
	}
	if input.Prompt != "" {
		currentTurn.WriteString(input.Prompt)
		currentTurn.WriteString("\n")
	}
	// Extract nested tool results and message parts from raw payload
	if input.RawPayload != nil {
		collectStringsFromJSON(input.RawPayload, &currentTurn, maxScanTextBytes)
	}

	currentText := currentTurn.String()
	// If current turn alone exceeds budget, combine head and tail to defeat both front- and back-padding evasions
	if len(currentText) >= maxScanTextBytes {
		half := maxScanTextBytes / 2
		return currentText[:half] + "\n" + currentText[len(currentText)-half:]
	}

	remainingBudget := maxScanTextBytes - len(currentText)
	var history strings.Builder

	// 2. Append in-memory transcript text if budget remains (for initial turn)
	if input.InitialNumSteps == 0 && input.TranscriptText != "" && remainingBudget > 0 {
		txt := input.TranscriptText
		if len(txt) > remainingBudget {
			txt = txt[len(txt)-remainingBudget:]
		}
		history.WriteString(txt)
		history.WriteString("\n")
		remainingBudget = maxScanTextBytes - (len(currentText) + history.Len())
	}

	// 3. Append disk transcript steps for the active turn (step_index >= initialNumSteps)
	// to prevent historical secrets from poisoning future turns.
	if input.TranscriptPath != "" && remainingBudget > 0 {
		extractNewStepsFromTranscript(input.TranscriptPath, input.InitialNumSteps, &history, remainingBudget)
	}

	full := currentText + history.String()
	if len(full) > maxScanTextBytes {
		return full[:maxScanTextBytes]
	}
	return full
}

type transcriptStep struct {
	StepIndex int             `json:"step_index"`
	Content   string          `json:"content"`
	Error     string          `json:"error"`
	ToolCalls json.RawMessage `json:"tool_calls"`
}

func extractNewStepsFromTranscript(path string, initialNumSteps int, sb *strings.Builder, maxBytes int) {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return
	}

	lines := bytes.Split(data, []byte("\n"))
	for lineIdx, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}

		if sb.Len() >= maxBytes {
			break
		}

		var step transcriptStep
		if err := json.Unmarshal(line, &step); err == nil {
			if initialNumSteps > 0 && step.StepIndex < initialNumSteps {
				continue
			}
			if step.Content != "" {
				appendStringBounded(sb, step.Content+"\n", maxBytes)
			}
			if step.Error != "" {
				appendStringBounded(sb, step.Error+"\n", maxBytes)
			}
			if len(step.ToolCalls) > 0 {
				appendBounded(sb, append(step.ToolCalls, '\n'), maxBytes)
			}
		} else {
			if initialNumSteps > 0 && lineIdx < initialNumSteps {
				continue
			}
			appendBounded(sb, append(line, '\n'), maxBytes)
		}
	}
}

func appendBounded(sb *strings.Builder, data []byte, maxBytes int) bool {
	remaining := maxBytes - sb.Len()
	if remaining <= 0 {
		return false
	}
	if len(data) > remaining {
		sb.Write(data[:remaining])
		return false
	}
	sb.Write(data)
	return true
}

func appendStringBounded(sb *strings.Builder, s string, maxBytes int) bool {
	remaining := maxBytes - sb.Len()
	if remaining <= 0 {
		return false
	}
	if len(s) > remaining {
		sb.WriteString(s[:remaining])
		return false
	}
	sb.WriteString(s)
	return true
}

func collectStringsFromJSON(v interface{}, sb *strings.Builder, maxBytes int) {
	if sb.Len() >= maxBytes {
		return
	}
	switch val := v.(type) {
	case string:
		if strings.TrimSpace(val) != "" {
			sb.WriteString(val)
			sb.WriteString("\n")
		}
	case []interface{}:
		for _, item := range val {
			collectStringsFromJSON(item, sb, maxBytes)
			if sb.Len() >= maxBytes {
				break
			}
		}
	case map[string]interface{}:
		for k, item := range val {
			// Skip internal metadata fields already extracted or irrelevant
			if k == "conversationId" || k == "modelName" || k == "workspacePaths" || k == "artifactDirectoryPath" {
				continue
			}
			collectStringsFromJSON(item, sb, maxBytes)
			if sb.Len() >= maxBytes {
				break
			}
		}
	}
}

func allowPassThrough() PreInvocationOutput {
	return PreInvocationOutput{
		Decision:            "allow",
		TerminationBehavior: "",
		InjectSteps:         []HookInjectedStep{},
	}
}

func failClosed(errMsg string) PreInvocationOutput {
	msg := fmt.Sprintf("[SECURITY GATE FAULT] Fail-closed: %s", errMsg)
	return PreInvocationOutput{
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
