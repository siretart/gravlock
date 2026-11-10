#!/usr/bin/env bash
# scripts/flar-mask.sh - In-Workspace Secret Masking under flar / Bubblewrap
# Scans a workspace for sensitive files (.env, credentials, private keys, certificates)
# and generates or injects Bubblewrap --ro-bind /dev/null <path> masks to protect secrets
# while preserving the host files untouched.

set -euo pipefail

print_usage() {
  cat << 'EOF'
Usage:
  flar-mask.sh [WORKSPACE] [--flags|--print-flags] [--sandbox-dir <path>]
  flar-mask.sh [WORKSPACE] flar [flar-options...]
  flar-mask.sh [WORKSPACE] bwrap [bwrap-options...] [--] [COMMAND [ARGS...]]
  flar-mask.sh [WORKSPACE] COMMAND [ARGS...]

Options:
  --flags, --print-flags     Print generated Bubblewrap mask flags space-separated
  --sandbox-dir <path>       Remap workspace paths to target sandbox destination
                             (e.g. /sandbox)
  -h, --help                 Display this help message

Examples:
  # Print mask flags for current directory:
  flar-mask.sh --flags

  # Print mask flags for a specific workspace:
  flar-mask.sh /path/to/project --flags

  # Launch flar with automatic secret masking:
  flar-mask.sh /path/to/project flar -m agy

  # Launch raw bwrap with automatic secret masking:
  flar-mask.sh /path/to/project bwrap --ro-bind / / --dev /dev -- /bin/bash
EOF
}

WORKSPACE=""
PRINT_FLAGS=false
SANDBOX_DIR=""
TARGET_CMD=()

# Parse options and positional parameters
while [ $# -gt 0 ]; do
  case "$1" in
    --flags|--print-flags)
      PRINT_FLAGS=true
      shift
      ;;
    --sandbox-dir|--dest-dir)
      if [ $# -lt 2 ]; then
        echo "Error: $1 requires an argument" >&2
        exit 1
      fi
      SANDBOX_DIR="$2"
      shift 2
      ;;
    --sandbox-dir=*|--dest-dir=*)
      SANDBOX_DIR="${1#*=}"
      shift
      ;;
    -h|--help)
      print_usage
      exit 0
      ;;
    --)
      shift
      TARGET_CMD=("$@")
      break
      ;;
    -*)
      echo "Error: unknown option: $1" >&2
      print_usage >&2
      exit 1
      ;;
    *)
      if [ -z "$WORKSPACE" ] && [ -d "$1" ]; then
        WORKSPACE="$1"
        shift
      elif [ -z "$WORKSPACE" ] && ! command -v "$1" >/dev/null 2>&1; then
        WORKSPACE="$1"
        shift
      else
        TARGET_CMD=("$@")
        break
      fi
      ;;
  esac
done

if [ -z "$WORKSPACE" ]; then
  WORKSPACE="."
fi

if [ ! -d "$WORKSPACE" ]; then
  echo "Error: workspace directory '$WORKSPACE' does not exist" >&2
  exit 1
fi

# Canonicalize workspace path
WORKSPACE="$(cd "$WORKSPACE" && pwd)"

# Scan workspace for sensitive files:
# - Names matching .env, .env.*
# - Names matching *credentials*.json, *credentials*.yaml
# - Names matching id_rsa, id_rsa.*, id_ed25519, id_ed25519.*
# - Names matching *.pem, *.key
mapfile -t SENSITIVE_FILES < <(
  find "$WORKSPACE" -name .git -prune -o \( -type f -o -type l \) \( \
    -name ".env" -o \
    -name ".env.*" -o \
    -name "*credentials*.json" -o \
    -name "*credentials*.yaml" -o \
    -name "id_rsa" -o \
    -name "id_rsa.*" -o \
    -name "id_ed25519" -o \
    -name "id_ed25519.*" -o \
    -name "*.pem" -o \
    -name "*.key" \
  \) -print | sort
)

BWRAP_FLAGS=()
FLAR_FLAGS=()

for file in "${SENSITIVE_FILES[@]}"; do
  [ -z "$file" ] && continue
  
  dest_path="$file"
  if [ -n "$SANDBOX_DIR" ]; then
    rel_path="${file#"$WORKSPACE"/}"
    dest_path="$SANDBOX_DIR/$rel_path"
  fi
  
  BWRAP_FLAGS+=(--ro-bind /dev/null "$dest_path")
  FLAR_FLAGS+=(--ro-bind "/dev/null:$dest_path")
done

# If no command is specified, or --flags / --print-flags was requested:
if [ ${#TARGET_CMD[@]} -eq 0 ] || [ "$PRINT_FLAGS" = true ]; then
  if [ ${#BWRAP_FLAGS[@]} -gt 0 ]; then
    echo "${BWRAP_FLAGS[*]}"
  fi
  exit 0
fi

# A target command is specified: exec with injected flags
TARGET_BIN="${TARGET_CMD[0]}"
TARGET_ARGS=("${TARGET_CMD[@]:1}")
BASE_BIN="$(basename "$TARGET_BIN")"

if [ "$BASE_BIN" = "flar" ]; then
  # flar expects --ro-bind src:dest syntax and accepts multiple bindings
  exec "$TARGET_BIN" "${FLAR_FLAGS[@]}" "${TARGET_ARGS[@]}"
fi

if [ "$BASE_BIN" = "bwrap" ]; then
  # For bubblewrap, options must precede the command and user command arguments.
  # We parse existing bwrap options so the mask flags are placed at the end of mounts,
  # ensuring /dev/null overlays any previous root or workspace bind mounts.
  args=("${TARGET_ARGS[@]}")
  i=0
  n=${#args[@]}
  bwrap_opts=()
  user_cmd=()

  while [ $i -lt $n ]; do
    arg="${args[$i]}"
    if [ "$arg" = "--" ]; then
      i=$((i + 1))
      while [ $i -lt $n ]; do
        user_cmd+=("${args[$i]}")
        i=$((i + 1))
      done
      break
    fi

    if [[ "$arg" =~ ^- ]]; then
      bwrap_opts+=("$arg")
      case "$arg" in
        --bind|--bind-try|--dev-bind|--dev-bind-try|--ro-bind|--ro-bind-try|\
        --bind-fd|--ro-bind-fd|--overlay-src|--perms|--size|--chmod|--setenv)
          i=$((i + 1))
          [ $i -lt $n ] && bwrap_opts+=("${args[$i]}")
          if [ "$arg" = "--setenv" ] || [[ "$arg" =~ ^--(bind|bind-try|dev-bind|dev-bind-try|ro-bind|ro-bind-try) ]]; then
            i=$((i + 1))
            [ $i -lt $n ] && bwrap_opts+=("${args[$i]}")
          fi
          ;;
        --overlay)
          i=$((i + 1))
          [ $i -lt $n ] && bwrap_opts+=("${args[$i]}")
          i=$((i + 1))
          [ $i -lt $n ] && bwrap_opts+=("${args[$i]}")
          i=$((i + 1))
          [ $i -lt $n ] && bwrap_opts+=("${args[$i]}")
          ;;
        --args|--argv0|--userns|--userns2|--pidns|--uid|--gid|--hostname|\
        --chdir|--unsetenv|--lock-file|--sync-fd|--remount-ro|--proc|--dev|\
        --tmpfs|--mqueue|--dir|--file|--bind-data|--ro-bind-data|--symlink|\
        --seccomp|--add-seccomp-fd|--block-fd|--userns-block-fd|--info-fd|\
        --json-status-fd|--cap-add|--cap-drop|--exec-label|--file-label|\
        --tmp-overlay|--ro-overlay)
          i=$((i + 1))
          [ $i -lt $n ] && bwrap_opts+=("${args[$i]}")
          ;;
        *)
          ;;
      esac
    else
      while [ $i -lt $n ]; do
        user_cmd+=("${args[$i]}")
        i=$((i + 1))
      done
      break
    fi
    i=$((i + 1))
  done

  if [ ${#user_cmd[@]} -gt 0 ]; then
    exec "$TARGET_BIN" "${bwrap_opts[@]}" "${BWRAP_FLAGS[@]}" -- "${user_cmd[@]}"
  else
    exec "$TARGET_BIN" "${bwrap_opts[@]}" "${BWRAP_FLAGS[@]}"
  fi
fi

# Generic command: inject mask flags before the command arguments
exec "$TARGET_BIN" "${BWRAP_FLAGS[@]}" "${TARGET_ARGS[@]}"
