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

func TestProcessInputFileTools(t *testing.T) {
	testCases := []struct {
		name     string
		input    string
		wantDeny bool
	}{
		{
			name:     "read_file targeting .env",
			input:    `{"toolCall": {"name": "read_file", "args": {"Path": "/path/to/project/.env"}}}`,
			wantDeny: true,
		},
		{
			name:     "read_file targeting relative .env",
			input:    `{"toolCall": {"name": "read_file", "args": {"Path": ".env"}}}`,
			wantDeny: true,
		},
		{
			name:     "read_file targeting id_rsa",
			input:    `{"toolCall": {"name": "read_file", "args": {"Path": "/home/user/.ssh/id_rsa"}}}`,
			wantDeny: true,
		},
		{
			name:     "read_file targeting ~/.ssh/id_rsa",
			input:    `{"toolCall": {"name": "read_file", "args": {"Path": "~/.ssh/id_rsa"}}}`,
			wantDeny: true,
		},
		{
			name:     "edit_file targeting credentials.json",
			input:    `{"toolCall": {"name": "edit_file", "args": {"Path": "credentials.json", "Replacement": "..."}}}`,
			wantDeny: true,
		},
		{
			name:     "read_file targeting main.go",
			input:    `{"toolCall": {"name": "read_file", "args": {"Path": "main.go"}}}`,
			wantDeny: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			output := processInput(strings.NewReader(tc.input))
			if tc.wantDeny && output.Decision != "deny" {
				t.Fatalf("expected deny for %s, got %q", tc.name, output.Decision)
			}
			if !tc.wantDeny && output.Decision != "allow" {
				t.Fatalf("expected allow for %s, got %q", tc.name, output.Decision)
			}
		})
	}
}

func TestProcessInputCommandASTBypasses(t *testing.T) {
	bypasses := []string{
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "< .env"}}}`,
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "dd if=.env of=out.txt"}}}`,
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "base64 .env"}}}`,
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -c \"print(open('.env').read())\""}}}`,
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "cat /proc/self/environ"}}}`,
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "printf '%s\n' \"$SECRET_KEY\""}}}`,
	}

	for _, tc := range bypasses {
		output := processInput(strings.NewReader(tc))
		if output.Decision != "deny" {
			t.Fatalf("expected AST inspection to catch bypass: %s, got: %s", tc, output.Decision)
		}
	}
}

func TestProcessInputCommandRegexFallbackOnSyntaxError(t *testing.T) {
	// Shell code that triggers syntax error in parser but matches regex patterns
	syntaxErrorInputs := []string{
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "cat .env (((("}}}`,
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "printenv (((("}}}`,
		`{"toolCall": {"name": "run_command", "args": {"CommandLine": "echo $MY_SECRET_KEY (((("}}}`,
	}

	for _, tc := range syntaxErrorInputs {
		output := processInput(strings.NewReader(tc))
		if output.Decision != "deny" {
			t.Fatalf("expected regex fallback to block syntax error command: %s, got: %s", tc, output.Decision)
		}
	}
}

