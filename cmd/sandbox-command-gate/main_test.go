package main

import (
	"fmt"
	"os"
	"path/filepath"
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

func TestStrictCredentialFilenames(t *testing.T) {
	testCases := []struct {
		name     string
		input    string
		wantDeny bool
	}{
		{
			name:     "read_file on source file with credentials in name",
			input:    `{"toolCall": {"name": "read_file", "args": {"Path": "auth/request-credentials.ts"}}}`,
			wantDeny: false,
		},
		{
			name:     "edit_file on source file with credentials in name",
			input:    `{"toolCall": {"name": "edit_file", "args": {"Path": "auth/request-credentials.ts", "Replacement": "..."}}}`,
			wantDeny: false,
		},
		{
			name:     "run_command cat on source file with credentials in name",
			input:    `{"toolCall": {"name": "run_command", "args": {"CommandLine": "cat auth/request-credentials.ts"}}}`,
			wantDeny: false,
		},
		{
			name:     "run_command syntax error fallback on source file with credentials in name",
			input:    `{"toolCall": {"name": "run_command", "args": {"CommandLine": "cat auth/request-credentials.ts (((("}}}`,
			wantDeny: false,
		},
		{
			name:     "read_file on extensionless credentials",
			input:    `{"toolCall": {"name": "read_file", "args": {"Path": "config/credentials"}}}`,
			wantDeny: true,
		},
		{
			name:     "read_file on aws-credentials.yaml",
			input:    `{"toolCall": {"name": "read_file", "args": {"Path": "aws-credentials.yaml"}}}`,
			wantDeny: true,
		},
		{
			name:     "read_file on credentials.toml",
			input:    `{"toolCall": {"name": "read_file", "args": {"Path": "credentials.toml"}}}`,
			wantDeny: true,
		},
		{
			name:     "run_command node script reading credentials-prod.json",
			input:    `{"toolCall": {"name": "run_command", "args": {"CommandLine": "node -e \"console.log(require('fs').readFileSync('credentials-prod.json','utf8'))\""}}}`,
			wantDeny: true,
		},
		{
			name:     "run_command node script reading extensionless credentials-prod",
			input:    `{"toolCall": {"name": "run_command", "args": {"CommandLine": "node -e \"console.log(require('fs').readFileSync('credentials-prod','utf8'))\""}}}`,
			wantDeny: true,
		},
		{
			name:     "run_command syntax error fallback on credentials-prod.json",
			input:    `{"toolCall": {"name": "run_command", "args": {"CommandLine": "cat credentials-prod.json (((("}}}`,
			wantDeny: true,
		},
		{
			name:     "run_command syntax error fallback on credentials-prod.ts",
			input:    `{"toolCall": {"name": "run_command", "args": {"CommandLine": "cat credentials-prod.ts (((("}}}`,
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
				t.Fatalf("expected allow for %s, got %q (reason=%q)", tc.name, output.Decision, output.Reason)
			}
		})
	}
}

func TestReadFileContentScan(t *testing.T) {
	tmpDir := t.TempDir()
	authDir := filepath.Join(tmpDir, "auth")
	if err := os.MkdirAll(authDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	cleanFile := filepath.Join(authDir, "request-credentials.ts")
	if err := os.WriteFile(cleanFile, []byte("export async function requestCredentials() { return { token: process.env.API_TOKEN }; }\n"), 0o644); err != nil {
		t.Fatalf("write clean file: %v", err)
	}

	leakyFile := filepath.Join(authDir, "leaky-credentials.ts")
	// Construct a GitHub PAT dynamically in test so it looks like a real high-entropy token
	fakeToken := "ghp_" + "9xK2mP7qL4vN8wR3tY6zB1cD5fG8hJ0kM2nP"
	if err := os.WriteFile(leakyFile, []byte(fmt.Sprintf("export const token = %q;\n", fakeToken)), 0o644); err != nil {
		t.Fatalf("write leaky file: %v", err)
	}

	t.Run("clean source file allowed via absolute path", func(t *testing.T) {
		payload := fmt.Sprintf(`{"toolCall": {"name": "read_file", "args": {"Path": %q}}}`, cleanFile)
		output := processInput(strings.NewReader(payload))
		if output.Decision != "allow" {
			t.Fatalf("expected allow for clean file, got %q (%s)", output.Decision, output.Reason)
		}
	})

	t.Run("clean source file allowed via relative workspace path", func(t *testing.T) {
		payload := fmt.Sprintf(`{"workspacePaths": [%q], "toolCall": {"name": "read_file", "args": {"Path": "auth/request-credentials.ts"}}}`, tmpDir)
		output := processInput(strings.NewReader(payload))
		if output.Decision != "allow" {
			t.Fatalf("expected allow for clean relative file, got %q (%s)", output.Decision, output.Reason)
		}
	})

	assertLeakDenied := func(t *testing.T, output PreToolUseOutput, label string) {
		t.Helper()
		if output.Decision != "deny" {
			t.Fatalf("expected deny for %s, got %q", label, output.Decision)
		}
		if !strings.Contains(output.Reason, "[SECURITY INTERCEPT - COMMAND GATE]") {
			t.Fatalf("expected leak steer hint for %s, got %q", label, output.Reason)
		}
	}

	t.Run("source file with hardcoded secret denied", func(t *testing.T) {
		payload := fmt.Sprintf(`{"toolCall": {"name": "read_file", "args": {"Path": %q}}}`, leakyFile)
		assertLeakDenied(t, processInput(strings.NewReader(payload)), "leaky file")
	})

	t.Run("leaky source file denied via relative workspace path", func(t *testing.T) {
		payload := fmt.Sprintf(`{"workspacePaths": [%q], "toolCall": {"name": "read_file", "args": {"Path": "auth/leaky-credentials.ts"}}}`, tmpDir)
		assertLeakDenied(t, processInput(strings.NewReader(payload)), "leaky relative file")
	})

	t.Run("workspace path takes priority over hook working directory", func(t *testing.T) {
		cwdDir := t.TempDir()
		cwdAuth := filepath.Join(cwdDir, "auth")
		if err := os.MkdirAll(cwdAuth, 0o755); err != nil {
			t.Fatalf("mkdir cwd: %v", err)
		}
		if err := os.WriteFile(filepath.Join(cwdAuth, "leaky-credentials.ts"), []byte("export const clean = true;\n"), 0o644); err != nil {
			t.Fatalf("write cwd clean file: %v", err)
		}
		t.Chdir(cwdDir)

		payload := fmt.Sprintf(`{"workspacePaths": [%q], "toolCall": {"name": "read_file", "args": {"Path": "auth/leaky-credentials.ts"}}}`, tmpDir)
		assertLeakDenied(t, processInput(strings.NewReader(payload)), "workspace file with secret even if CWD file is clean")
	})

	t.Run("token containing mock keyword is still denied on read_file", func(t *testing.T) {
		mockNamedFile := filepath.Join(authDir, "mock-named-credentials.ts")
		mockNamedToken := "ghp_" + "mock9xK2mP7qL4vN8wR3tY6zB1cD5fG8hJ0k"
		if err := os.WriteFile(mockNamedFile, []byte(fmt.Sprintf("export const token = %q;\n", mockNamedToken)), 0o644); err != nil {
			t.Fatalf("write mock-named file: %v", err)
		}

		payload := fmt.Sprintf(`{"toolCall": {"name": "read_file", "args": {"Path": %q}}}`, mockNamedFile)
		assertLeakDenied(t, processInput(strings.NewReader(payload)), "token containing mock keyword")
	})

	t.Run("oversized file over 1 MiB with secret past 1 MiB is denied", func(t *testing.T) {
		largeLeaky := filepath.Join(authDir, "large-credentials.ts")
		padding := strings.Repeat("// clean source line\n", 60*1024) // > 1.2 MiB
		content := padding + fmt.Sprintf("export const token = %q;\n", fakeToken)
		if err := os.WriteFile(largeLeaky, []byte(content), 0o644); err != nil {
			t.Fatalf("write large leaky file: %v", err)
		}

		payload := fmt.Sprintf(`{"toolCall": {"name": "read_file", "args": {"Path": %q}}}`, largeLeaky)
		assertLeakDenied(t, processInput(strings.NewReader(payload)), ">1 MiB file with secret past 1 MiB")
	})

	t.Run("oversized clean file over 1 MiB is allowed", func(t *testing.T) {
		largeClean := filepath.Join(authDir, "large-clean.ts")
		padding := strings.Repeat("// clean source line\n", 60*1024) // > 1.2 MiB
		if err := os.WriteFile(largeClean, []byte(padding), 0o644); err != nil {
			t.Fatalf("write large clean file: %v", err)
		}

		payload := fmt.Sprintf(`{"toolCall": {"name": "read_file", "args": {"Path": %q}}}`, largeClean)
		output := processInput(strings.NewReader(payload))
		if output.Decision != "allow" {
			t.Fatalf("expected allow for >1 MiB clean file, got %q (%s)", output.Decision, output.Reason)
		}
	})

	t.Run("inline betterleaks allow marker is honored on read_file", func(t *testing.T) {
		allowedFile := filepath.Join(authDir, "fixture-credentials.ts")
		if err := os.WriteFile(allowedFile, []byte(fmt.Sprintf("export const token = %q; // betterleaks:allow\n", fakeToken)), 0o644); err != nil {
			t.Fatalf("write allow-marked file: %v", err)
		}

		payload := fmt.Sprintf(`{"toolCall": {"name": "read_file", "args": {"Path": %q}}}`, allowedFile)
		output := processInput(strings.NewReader(payload))
		if output.Decision != "allow" {
			t.Fatalf("expected allow for betterleaks:allow line, got %q (%s)", output.Decision, output.Reason)
		}
	})

	t.Run("large multiline PEM key straddling 1 MiB chunk boundary is denied", func(t *testing.T) {
		pemBoundaryFile := filepath.Join(authDir, "pem-boundary-credentials.ts")
		padding := strings.Repeat("A", (1<<20)-5000)
		// Construct an >8 KB PEM-shaped block that straddles the 1 MiB chunk boundary
		pemBody := strings.Repeat("MIIEpAIBAAKCAQEA7xK2mP7qL4vN8wR3tY6zB1cD5fG8hJ0kM2nP9xK2mP7qL4vN\n", 128)
		pemBlock := "-----BEGIN " + "RSA PRIVATE KEY-----\n" + pemBody + "-----END " + "RSA PRIVATE KEY-----\n"
		if err := os.WriteFile(pemBoundaryFile, []byte(padding+"\n"+pemBlock), 0o644); err != nil {
			t.Fatalf("write PEM boundary file: %v", err)
		}

		payload := fmt.Sprintf(`{"toolCall": {"name": "read_file", "args": {"Path": %q}}}`, pemBoundaryFile)
		assertLeakDenied(t, processInput(strings.NewReader(payload)), "large PEM key straddling 1 MiB boundary")
	})

	t.Run("large multiline PEM key with footer split across 1 MiB boundary is denied", func(t *testing.T) {
		pemFooterSplitFile := filepath.Join(authDir, "pem-footer-split-credentials.ts")
		pemBody := strings.Repeat("MIIEpAIBAAKCAQEA7xK2mP7qL4vN8wR3tY6zB1cD5fG8hJ0kM2nP9xK2mP7qL4vN\n", 128)
		pemHeadAndBody := "-----BEGIN " + "RSA PRIVATE KEY-----\n" + pemBody + "-----END " + "RSA PRIVATE KEY"
		// Pad so "-----END RSA PRIVATE KEY" sits right at the end of the first 1 MiB chunk,
		// leaving the closing "-----" in the second chunk.
		padLen := (1 << 20) - len(pemHeadAndBody)
		if padLen < 0 {
			t.Fatalf("unexpected PEM size %d", len(pemHeadAndBody))
		}
		content := strings.Repeat("A", padLen) + pemHeadAndBody + "-----\n"
		if err := os.WriteFile(pemFooterSplitFile, []byte(content), 0o644); err != nil {
			t.Fatalf("write PEM footer-split file: %v", err)
		}

		payload := fmt.Sprintf(`{"toolCall": {"name": "read_file", "args": {"Path": %q}}}`, pemFooterSplitFile)
		assertLeakDenied(t, processInput(strings.NewReader(payload)), "large PEM key with footer split across 1 MiB boundary")
	})
}

