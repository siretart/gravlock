package main

import (
	"encoding/base64"
	"fmt"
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
	// GitHub Personal Access Token pattern detected by default rules
	secretInput := `{"prompt": "My secret token is ghp_0123456789abcdef0123456789abcdef012345 for repo access"}`
	output := processInput(strings.NewReader(secretInput))

	if output.Decision != "deny" {
		t.Fatalf("expected secret input to be denied, got decision=%q", output.Decision)
	}
	if output.TerminationBehavior != "terminate" {
		t.Fatalf("expected terminationBehavior to be 'terminate', got %q", output.TerminationBehavior)
	}
	if !strings.Contains(output.Reason, "[SECURITY VIOLATION]") {
		t.Fatalf("expected [SECURITY VIOLATION] in reason, got: %s", output.Reason)
	}
	if len(output.InjectSteps) == 0 || output.InjectSteps[0].ErrorMessage == nil {
		t.Fatalf("expected injected error step, got: %+v", output.InjectSteps)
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
	rawToken := "ghp_0123456789abcdef0123456789abcdef012345"
	encodedToken := base64.StdEncoding.EncodeToString([]byte(rawToken))
	payload := fmt.Sprintf(`{"prompt": "Config blob: %s"}`, encodedToken)

	output := processInput(strings.NewReader(payload))
	if output.Decision != "deny" {
		t.Fatalf("expected base64 encoded secret to be caught by recursive decoder, got decision=%q", output.Decision)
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
