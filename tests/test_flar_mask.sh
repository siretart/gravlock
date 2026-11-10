#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FLAR_MASK="$SCRIPT_DIR/scripts/flar-mask.sh"

echo "=== Running test_flar_mask.sh ==="

# Step 1: Verify flar-mask.sh script exists and is executable
if [ ! -x "$FLAR_MASK" ]; then
    echo "FAIL: $FLAR_MASK does not exist or is not executable" >&2
    exit 1
fi

# Step 2: Set up a temporary workspace with sensitive and normal files
TEST_WS=$(mktemp -d /tmp/test-flar-mask-XXXXXX)
trap 'rm -rf "$TEST_WS"' EXIT

echo "SECRET_API_KEY=super-secret-value-12345" > "$TEST_WS/.env"
echo '{"credentials": {"client_secret": "my-oauth-secret"}}' > "$TEST_WS/credentials.json"
mkdir -p "$TEST_WS/sub"
cat << 'EOF' > "$TEST_WS/sub/secret.pem"
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0Y3...dummy...
-----END RSA PRIVATE KEY-----
EOF
cat << 'EOF' > "$TEST_WS/main.go"
package main

import "fmt"

func main() {
    fmt.Println("Hello World")
}
EOF

# Also add additional secret variations to verify comprehensive scanning
echo "LOCAL_SECRET=foo" > "$TEST_WS/.env.local"
echo "key_data" > "$TEST_WS/id_rsa"
echo "deploy_key" > "$TEST_WS/sub/deploy.key"
echo "normal documentation" > "$TEST_WS/README.md"

# Test 1: Verify detection and flag generation with --flags
echo "Testing: --flags flag generation..."
FLAGS=$("$FLAR_MASK" "$TEST_WS" --flags)

# Assert sensitive files are present with --ro-bind /dev/null
for expected_file in \
    "$TEST_WS/.env" \
    "$TEST_WS/.env.local" \
    "$TEST_WS/credentials.json" \
    "$TEST_WS/id_rsa" \
    "$TEST_WS/sub/secret.pem" \
    "$TEST_WS/sub/deploy.key"; do
    if [[ "$FLAGS" != *"--ro-bind /dev/null $expected_file"* ]]; then
        echo "FAIL: Expected flag for $expected_file missing from flags output: $FLAGS" >&2
        exit 1
    fi
done

# Assert non-sensitive files are NOT present in mask flags
if [[ "$FLAGS" == *"$TEST_WS/main.go"* ]]; then
    echo "FAIL: main.go should not be masked: $FLAGS" >&2
    exit 1
fi
if [[ "$FLAGS" == *"$TEST_WS/README.md"* ]]; then
    echo "FAIL: README.md should not be masked: $FLAGS" >&2
    exit 1
fi
echo "PASS: Sensitive files correctly detected and masked."

# Test 2: Verify default output without --flags (defaults to printing flags if no command)
echo "Testing: default output without command..."
DEFAULT_OUT=$("$FLAR_MASK" "$TEST_WS")
if [ "$DEFAULT_OUT" != "$FLAGS" ]; then
    echo "FAIL: Default invocation without command did not match --flags output" >&2
    exit 1
fi
echo "PASS: Default output matches --flags."

# Test 3: Verify command injection with generic command
echo "Testing: command wrapping and argument injection..."
CAPTURED=$("$FLAR_MASK" "$TEST_WS" echo "SANDBOX_START")
if [[ "$CAPTURED" != *"--ro-bind /dev/null $TEST_WS/.env"* ]]; then
    echo "FAIL: echo did not receive mask flags: $CAPTURED" >&2
    exit 1
fi
if [[ "$CAPTURED" != *"SANDBOX_START" ]]; then
    echo "FAIL: echo did not receive user arguments: $CAPTURED" >&2
    exit 1
fi
echo "PASS: Command arguments correctly injected."

# Test 4: Verify flar target command generates -ro-bind /dev/null:<path> format
echo "Testing: flar format flag injection..."
MOCK_BIN_DIR=$(mktemp -d /tmp/mock-bin-XXXXXX)
trap 'rm -rf "$TEST_WS" "$MOCK_BIN_DIR"' EXIT

cat << 'EOF' > "$MOCK_BIN_DIR/flar"
#!/usr/bin/env bash
# Mock flar that prints its arguments
echo "FLAR_ARGS: $@"
EOF
chmod +x "$MOCK_BIN_DIR/flar"

FLAR_OUTPUT=$(PATH="$MOCK_BIN_DIR:$PATH" "$FLAR_MASK" "$TEST_WS" flar -m agy)
if [[ "$FLAR_OUTPUT" != *"FLAR_ARGS:"*"--ro-bind /dev/null:$TEST_WS/.env"*" -m agy"* ]]; then
    echo "FAIL: flar did not receive expected flar-format flags: $FLAR_OUTPUT" >&2
    exit 1
fi
echo "PASS: flar-specific flag formatting verified."

# Test 5: Verify bwrap command injection places mask flags before user command
echo "Testing: bwrap command argument injection..."
cat << 'EOF' > "$MOCK_BIN_DIR/bwrap"
#!/usr/bin/env bash
# Mock bwrap that prints arguments
echo "BWRAP_ARGS: $@"
EOF
chmod +x "$MOCK_BIN_DIR/bwrap"

BWRAP_OUTPUT=$(PATH="$MOCK_BIN_DIR:$PATH" "$FLAR_MASK" "$TEST_WS" bwrap --ro-bind / / --bind "$TEST_WS" "$TEST_WS" -- /bin/bash -c "echo running")
if [[ "$BWRAP_OUTPUT" != *"BWRAP_ARGS:"*"--bind $TEST_WS $TEST_WS"*"--ro-bind /dev/null $TEST_WS/.env"*"-- /bin/bash -c echo running"* ]]; then
    echo "FAIL: bwrap did not receive mask flags before inner command: $BWRAP_OUTPUT" >&2
    exit 1
fi
echo "PASS: bwrap argument injection order verified."

# Test 6: Verify destination sandbox dir replacement (--sandbox-dir / --dest-dir)
echo "Testing: --sandbox-dir / --dest-dir flag..."
SANDBOX_FLAGS=$("$FLAR_MASK" "$TEST_WS" --sandbox-dir /sandbox --flags)
if [[ "$SANDBOX_FLAGS" != *"--ro-bind /dev/null /sandbox/.env"* ]]; then
    echo "FAIL: --sandbox-dir did not map path to /sandbox/.env: $SANDBOX_FLAGS" >&2
    exit 1
fi
if [[ "$SANDBOX_FLAGS" != *"--ro-bind /dev/null /sandbox/sub/secret.pem"* ]]; then
    echo "FAIL: --sandbox-dir did not map path to /sandbox/sub/secret.pem: $SANDBOX_FLAGS" >&2
    exit 1
fi
echo "PASS: --sandbox-dir path mapping verified."

# Test 7: Live Bubblewrap test (if bwrap is functional and namespaces can be created)
echo "Testing: Live bwrap sandbox execution (if supported by environment)..."
can_run_bwrap=false
if command -v bwrap >/dev/null 2>&1; then
    # Test if user namespaces can actually be created in current environment
    if /usr/bin/bwrap --ro-bind / / --dev /dev /bin/true 2>/dev/null; then
        can_run_bwrap=true
    fi
fi

if [ "$can_run_bwrap" = true ]; then
    echo "bwrap is fully functional. Running live sandbox test..."
    
    # Run bwrap with masked workspace
    # 1. Inside sandbox: .env reads 0 bytes ([ ! -s ... ]) or is empty
    # 2. Inside sandbox: main.go is fully readable
    # 3. Outside sandbox (on host): .env still contains original secret unaltered
    
    /usr/bin/bwrap \
        --ro-bind / / \
        --dev /dev \
        --bind "$TEST_WS" "$TEST_WS" \
        $("$FLAR_MASK" "$TEST_WS" --flags) \
        -- /bin/bash -c "
            set -e
            # Inside sandbox: .env reads 0 bytes or is empty
            if [ -s \"$TEST_WS/.env\" ]; then
                echo \"FAIL inside sandbox: $TEST_WS/.env is not empty!\" >&2
                exit 1
            fi
            if [ -s \"$TEST_WS/credentials.json\" ]; then
                echo \"FAIL inside sandbox: $TEST_WS/credentials.json is not empty!\" >&2
                exit 1
            fi
            if [ -s \"$TEST_WS/sub/secret.pem\" ]; then
                echo \"FAIL inside sandbox: $TEST_WS/sub/secret.pem is not empty!\" >&2
                exit 1
            fi
            # Inside sandbox: main.go is fully readable
            if ! grep -q 'package main' \"$TEST_WS/main.go\"; then
                echo \"FAIL inside sandbox: $TEST_WS/main.go could not be read!\" >&2
                exit 1
            fi
            echo 'SANDBOX_CHECK_OK'
        "
    
    # Outside sandbox: verify on host that secrets are intact
    if ! grep -q "super-secret-value-12345" "$TEST_WS/.env"; then
        echo "FAIL on host: $TEST_WS/.env was modified on host!" >&2
        exit 1
    fi
    if ! grep -q "my-oauth-secret" "$TEST_WS/credentials.json"; then
        echo "FAIL on host: $TEST_WS/credentials.json was modified on host!" >&2
        exit 1
    fi
    echo "PASS: Live bwrap sandbox verified: secrets masked to 0 bytes inside sandbox, intact on host."
else
    echo "NOTICE: bwrap is installed but user namespaces cannot be created in this container (CLONE_NEWUSER blocked)."
    echo "        Live bwrap execution skipped; mock bwrap and flag generation tests PASSED."
fi

echo "=== All test_flar_mask.sh tests PASSED successfully ==="
