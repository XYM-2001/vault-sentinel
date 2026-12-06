#!/usr/bin/env bash
set -euo pipefail

DEV=0
GEMINI=0
SKIP_PW=0
NO_PATH=0

for arg in "$@"; do
  case "$arg" in
    --dev) DEV=1 ;;
    --gemini) GEMINI=1 ;;
    --skip-playwright) SKIP_PW=1 ;;
    --no-path) NO_PATH=1 ;;
    -h|--help)
      echo "Usage: ./scripts/install.sh [--dev] [--gemini] [--skip-playwright] [--no-path]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
VENV_DIR="$REPO_ROOT/.venv"
VENV_PY="$VENV_DIR/bin/python"
VENV_CLI="$VENV_DIR/bin/vault-sentinel"

if [ ! -x "$VENV_PY" ]; then
  PY_BIN="${PYTHON:-python3}"
  "$PY_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)' || {
    echo "Python 3.12+ is required." >&2
    exit 1
  }
  "$PY_BIN" -m venv "$VENV_DIR"
fi

EXTRAS=""
if [ "$DEV" -eq 1 ] && [ "$GEMINI" -eq 1 ]; then
  EXTRAS="[dev,gemini]"
elif [ "$DEV" -eq 1 ]; then
  EXTRAS="[dev]"
elif [ "$GEMINI" -eq 1 ]; then
  EXTRAS="[gemini]"
fi

"$VENV_PY" -m pip install -e "$REPO_ROOT$EXTRAS"

if [ "$SKIP_PW" -eq 0 ]; then
  "$VENV_PY" -m playwright install chromium
fi

CLI_ARGS=("install-cli" "--target" "$VENV_CLI")
if [ "$NO_PATH" -eq 1 ]; then
  CLI_ARGS+=("--no-path")
fi
"$VENV_CLI" "${CLI_ARGS[@]}"

echo ""
echo "Setup complete! Run 'vault-sentinel --help' from any terminal (no venv activation needed)."
