package main

import (
	"strings"
	"testing"
)

func TestProcessInputCommandGateAllow(t *testing.T) {
	inputJSON := `{"toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}}}`
	output := processInput(strings.NewReader(inputJSON))

	if output.Decision != "allow" {
		t.Fatalf("expected decision to be 'allow', got decision=%q reason=%q", output.Decision, output.Reason)
	}
}

func TestProcessInputCommandGateBlockEnv(t *testing.T) {
	testCases := []string{
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "env"}}}`,
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "printenv"}}}`,
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "export -p"}}}`,
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "cat .env"}}}`,
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "echo $MY_SECRET_KEY"}}}`,
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "echo ${MY_SECRET_KEY}"}}}`,
	}

	for _, tc := range testCases {
		output := processInput(strings.NewReader(tc))
		if output.Decision != "deny" {
			t.Fatalf("expected blocked command for %s, got decision=%q", tc, output.Decision)
		}
	}
}

func TestProcessInputCommandGateMalformed(t *testing.T) {
	output := processInput(strings.NewReader(`{invalid-json`))
	if output.Decision != "deny" {
		t.Fatalf("expected malformed JSON to be denied, got decision=%q", output.Decision)
	}
}

func TestSteerHintMuffled(t *testing.T) {
	inputJSON := `{"toolCall": {"name": "run_command", "args": {"CommandLine": "cat .env"}}}`
	output := processInput(strings.NewReader(inputJSON))

	if output.Decision != "deny" {
		t.Fatalf("expected decision to be 'deny', got: %q", output.Decision)
	}
	// Verify that specific matched filename or target command is not leaked in the reason
	if strings.Contains(output.Reason, "cat .env") || strings.Contains(output.Reason, "Target Command:") {
		t.Fatalf("expected steer hint not to leak target command or specific pattern, got: %s", output.Reason)
	}
	if !strings.Contains(output.Reason, "[SECURITY INTERCEPT - COMMAND GATE]") {
		t.Fatalf("expected generic security policy steer hint, got: %s", output.Reason)
	}
}
