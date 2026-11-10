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
