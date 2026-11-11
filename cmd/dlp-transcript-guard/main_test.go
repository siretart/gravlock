package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProcessInputClean(t *testing.T) {
	inputJSON := `{"prompt": "Hello world, please help me write a function."}`
	output := processInput(strings.NewReader(inputJSON))

	if output.Decision != "allow" {
		t.Fatalf("expected decision to be 'allow', got decision=%q reason=%q", output.Decision, output.Reason)
	}
}

func TestProcessInputEmpty(t *testing.T) {
	output := processInput(strings.NewReader(""))
	if output.Decision != "allow" {
		t.Fatalf("expected empty input to pass through, got decision=%q", output.Decision)
	}
}

func TestProcessInputMalformedJSON(t *testing.T) {
	output := processInput(strings.NewReader("{not-valid-json"))
	if output.Decision != "deny" {
		t.Fatalf("expected malformed JSON to fail closed with deny, got decision=%q", output.Decision)
	}
	if output.TerminationBehavior != "terminate" {
		t.Fatalf("expected terminationBehavior to be 'terminate', got %q", output.TerminationBehavior)
	}
}

func TestProcessInputSecretDetection(t *testing.T) {
	// GitHub Personal Access Token pattern detected by default rules (high-entropy real secret)
	secretInput := `{"prompt": "My secret token is ghp_vK8mN2xL9pQ3rT6wY1zB4cE7fH0jS5uA8dF9 for repo access"}`
	output := processInput(strings.NewReader(secretInput))

	if output.Decision != "deny" {
		t.Fatalf("expected secret input to be denied, got decision=%q", output.Decision)
	}
	if output.TerminationBehavior != "" {
		t.Fatalf("expected terminationBehavior to be empty string (turn-scoped), got %q", output.TerminationBehavior)
	}
	if !strings.Contains(output.Reason, "[SECURITY VIOLATION]") {
		t.Fatalf("expected [SECURITY VIOLATION] in reason, got: %s", output.Reason)
	}
	if len(output.InjectSteps) == 0 || output.InjectSteps[0].ErrorMessage == nil {
		t.Fatalf("expected injected error step, got: %+v", output.InjectSteps)
	}
}

func TestProcessInputTurnScopedRedaction(t *testing.T) {
	testCases := []struct {
		name  string
		input string
	}{
		{
			name:  "secret in prompt",
			input: `{"prompt": "Token: ghp_vK8mN2xL9pQ3rT6wY1zB4cE7fH0jS5uA8dF9"}`,
		},
		{
			name:  "secret in lastUserInput",
			input: `{"lastUserInput": "Token: ghp_vK8mN2xL9pQ3rT6wY1zB4cE7fH0jS5uA8dF9"}`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			output := processInput(strings.NewReader(tc.input))
			if output.Decision != "deny" {
				t.Fatalf("expected decision 'deny', got %q", output.Decision)
			}
			if output.TerminationBehavior != "" {
				t.Fatalf("expected terminationBehavior to be empty (turn-scoped remediation), got %q", output.TerminationBehavior)
			}
			if len(output.InjectSteps) == 0 || output.InjectSteps[0].ErrorMessage == nil {
				t.Fatalf("expected injected error step, got %+v", output.InjectSteps)
			}
			if !strings.Contains(output.InjectSteps[0].ErrorMessage.UserMessage, "[SECURITY VIOLATION]") {
				t.Fatalf("expected security violation message in injected step, got %q", output.InjectSteps[0].ErrorMessage.UserMessage)
			}
		})
	}
}

func TestProcessInputMockTokensNotFlagged(t *testing.T) {
	mockTokens := []struct {
		name  string
		token string
	}{
		{
			name:  "sequential hex dummy token from test suite",
			token: "ghp_0123456789abcdef0123456789abcdef012345",
		},
		{
			name:  "all zeros placeholder",
			token: "ghp_000000000000000000000000000000000000",
		},
		{
			name:  "example keyword token",
			token: "ghp_EXAMPLETOKEN01234567890123456789012",
		},
		{
			name:  "dummy keyword token",
			token: "ghp_DUMMYTOKEN0123456789012345678901234",
		},
		{
			name:  "test keyword token",
			token: "ghp_TESTTOKEN01234567890123456789012345",
		},
		{
			name:  "alphabetical sequential token",
			token: "ghp_abcdefghijklmnopqrstuvwxyz1234567890",
		},
	}

	for _, tc := range mockTokens {
		t.Run(tc.name, func(t *testing.T) {
			input := fmt.Sprintf(`{"prompt": "Example mock token: %s"}`, tc.token)
			output := processInput(strings.NewReader(input))
			if output.Decision != "allow" {
				t.Fatalf("expected mock/dummy token %s to be allowed, got decision=%q reason=%q", tc.token, output.Decision, output.Reason)
			}
			if len(output.InjectSteps) != 0 {
				t.Fatalf("expected no injected steps for mock token, got %+v", output.InjectSteps)
			}
		})
	}
}

func TestProcessInputBenignUUIDAndGitCommitNotFlagged(t *testing.T) {
	// Common developer artifacts: UUIDs, git commit SHAs, and hex digests should not be false-flagged
	benignInput := `{"prompt": "Fixed bug in commit 4b825dc642cb6eb9a060e54bf8d69288fbee4904 referencing issue 123e4567-e89b-12d3-a456-426614174000"}`
	output := processInput(strings.NewReader(benignInput))

	if output.Decision != "allow" {
		t.Fatalf("expected benign git SHA and UUID to be allowed, got decision=%q reason=%q", output.Decision, output.Reason)
	}
}

func TestProcessInputBase64EncodedSecret(t *testing.T) {
	// Betterleaks v2 automatically recursively decodes Base64 payloads
	rawToken := "ghp_vK8mN2xL9pQ3rT6wY1zB4cE7fH0jS5uA8dF9"
	encodedToken := base64.StdEncoding.EncodeToString([]byte(rawToken))
	payload := fmt.Sprintf(`{"prompt": "Config blob: %s"}`, encodedToken)

	output := processInput(strings.NewReader(payload))
	if output.Decision != "deny" {
		t.Fatalf("expected base64 encoded secret to be caught by recursive decoder, got decision=%q", output.Decision)
	}
	if output.TerminationBehavior != "" {
		t.Fatalf("expected terminationBehavior to be empty string (turn-scoped), got %q", output.TerminationBehavior)
	}
	if len(output.InjectSteps) == 0 || output.InjectSteps[0].ErrorMessage == nil {
		t.Fatalf("expected injected error step, got: %+v", output.InjectSteps)
	}
}

func TestExtractText(t *testing.T) {
	input := &PreInvocationInput{
		Prompt:         "prompt text",
		TranscriptText: "transcript text",
		LastUserInput:  "last user input",
		RawPayload: map[string]interface{}{
			"messages": []interface{}{
				map[string]interface{}{
					"parts": []interface{}{
						map[string]interface{}{
							"text": "nested message part",
						},
					},
				},
			},
		},
	}
	extracted := extractText(input)
	if !strings.Contains(extracted, "prompt text") ||
		!strings.Contains(extracted, "transcript text") ||
		!strings.Contains(extracted, "last user input") ||
		!strings.Contains(extracted, "nested message part") {
		t.Fatalf("unexpected extracted text: %q", extracted)
	}
}

func TestPreInvocationOutputJSONSerialization(t *testing.T) {
	cleanOutput := allowPassThrough()
	dataClean, err := json.Marshal(cleanOutput)
	if err != nil {
		t.Fatalf("failed to marshal clean output: %v", err)
	}
	// For ProtoJSON compatibility, decision and reason must be omitted
	if strings.Contains(string(dataClean), "decision") || strings.Contains(string(dataClean), "reason") {
		t.Fatalf("expected clean output JSON to omit decision/reason for ProtoJSON compatibility, got: %s", string(dataClean))
	}
	if string(dataClean) != "{}" {
		t.Fatalf("expected clean output JSON to be '{}', got: %s", string(dataClean))
	}

	blockedOutput := failClosed("testing failure")
	dataBlocked, err := json.Marshal(blockedOutput)
	if err != nil {
		t.Fatalf("failed to marshal blocked output: %v", err)
	}
	if strings.Contains(string(dataBlocked), "decision") || strings.Contains(string(dataBlocked), "reason") {
		t.Fatalf("expected blocked output JSON to omit decision/reason for ProtoJSON compatibility, got: %s", string(dataBlocked))
	}
	if !strings.Contains(string(dataBlocked), "terminationBehavior") || !strings.Contains(string(dataBlocked), "injectSteps") {
		t.Fatalf("expected blocked output JSON to include terminationBehavior and injectSteps, got: %s", string(dataBlocked))
	}
}

func TestExtractTextPriorityAndPaddingResistance(t *testing.T) {
	// Create a large dummy transcript file (1.5 MB)
	tmpDir := t.TempDir()
	largeTranscriptPath := filepath.Join(tmpDir, "transcript.txt")
	padding := strings.Repeat("A", 1500000)
	if err := os.WriteFile(largeTranscriptPath, []byte(padding), 0600); err != nil {
		t.Fatalf("failed to write tmp file: %v", err)
	}

	// Active turn context has recent tool results and user prompt
	input := &PreInvocationInput{
		Prompt:         "active user prompt",
		TranscriptPath: largeTranscriptPath,
		RawPayload: map[string]interface{}{
			"toolResults": "active tool result",
		},
	}

	extracted := extractText(input)
	// Active turn context must NOT be starved by huge disk transcript
	if !strings.Contains(extracted, "active user prompt") {
		t.Fatalf("expected active user prompt to be preserved despite large transcript file")
	}
	if !strings.Contains(extracted, "active tool result") {
		t.Fatalf("expected active tool result to be preserved despite large transcript file")
	}
	if len(extracted) > maxScanTextBytes+100 {
		t.Fatalf("extracted text exceeds maxScanTextBytes: %d", len(extracted))
	}
}

func TestActiveTurnIsolationFromHistoricalTranscript(t *testing.T) {
	// Historical transcript on disk contains an old secret from a previous turn
	tmpDir := t.TempDir()
	transcriptPath := filepath.Join(tmpDir, "transcript.jsonl")
	historicalLine := `{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","content":"old leaked key: ghp_vK8mN2xL9pQ3rT6wY1zB4cE7fH0jS5uA8dF9"}` + "\n"
	if err := os.WriteFile(transcriptPath, []byte(historicalLine), 0600); err != nil {
		t.Fatalf("failed to write transcript: %v", err)
	}

	// Current turn (turn 2, initialNumSteps=1) is clean and remediating
	inputJSON := fmt.Sprintf(`{
		"conversationId": "conv-123",
		"invocationNum": 2,
		"initialNumSteps": 1,
		"transcriptPath": %q,
		"lastUserInput": "Please write a test function without any credentials"
	}`, transcriptPath)

	output := processInput(strings.NewReader(inputJSON))
	if output.Decision != "allow" {
		t.Fatalf("expected clean current turn to be allowed despite past history, but got decision=%q reason=%q", output.Decision, output.Reason)
	}
	if len(output.InjectSteps) != 0 {
		t.Fatalf("expected no injected steps for clean active turn, got %+v", output.InjectSteps)
	}
}
