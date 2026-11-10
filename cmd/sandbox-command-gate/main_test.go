package main

import (
	"strings"
	"testing"
)

func TestProcessInputCommandGateAllow(t *testing.T) {
	inputJSON := `{"toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}}}`
	output := processInput(strings.NewReader(inputJSON))

	if output.Action != "allow" || output.Decision != "allow" {
		t.Fatalf("expected git status to be allowed, got action=%q decision=%q reason=%q", output.Action, output.Decision, output.Reason)
	}
}

func TestProcessInputCommandGateBlockEnv(t *testing.T) {
	testCases := []string{
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "env"}}}`,
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "printenv"}}}`,
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "export -p"}}}`,
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "cat .env"}}}`,
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "echo $MY_SECRET_KEY"}}}`,
	}

	for _, tc := range testCases {
		output := processInput(strings.NewReader(tc))
		if output.Action != "deny" || output.Decision != "deny" {
			t.Fatalf("expected blocked command for %s, got action=%q decision=%q", tc, output.Action, output.Decision)
		}
	}
}

func TestProcessInputCommandGateMalformed(t *testing.T) {
	output := processInput(strings.NewReader(`{invalid-json`))
	if output.Action != "deny" || output.Decision != "deny" {
		t.Fatalf("expected malformed JSON to be denied, got action=%q", output.Action)
	}
}
