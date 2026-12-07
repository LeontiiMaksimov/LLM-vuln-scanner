#!/bin/bash
# ============================================================
# Launches a vulnerability scan against a target codebase.
#
# This script locates the project root from its own path, so it works
# wherever the source tree lives. Override with environment variables:
#   PROJECT_ROOT  - project root (default: parent dir of this script)
#   VENV          - venv path    (default: $PROJECT_ROOT/venv)
#   CONFIG        - config file  (default: $PROJECT_ROOT/config.yaml;
#                   when it does not exist, built-in defaults are used)
#
# Usage:
#   ./scripts/run-scan.sh /path/to/codebase [scanner options]
#
# Everything after the target is passed to the scanner, e.g.:
#   --check              only report what the scan would have to work with
#   --resume             continue an interrupted or time-budgeted scan
#   --time-budget 8      stop analysing after 8 hours, then judge and report
#   --workdir ./out      keep database, reports, logs, fuzz scratch in ./out
#   --no-fuzz            LLM-only
#   --fuzz-only          fuzz existing harnesses, no model needed
#   --config other.yaml  use another config file
#
# The model server (Strata, Ollama, any OpenAI-compatible server) is
# NOT started by this script. The scanner checks the endpoint from the
# config itself and says what to do if it is not answering.
# ============================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="${PROJECT_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"
VENV="${VENV:-$PROJECT_ROOT/venv}"
CONFIG="${CONFIG:-$PROJECT_ROOT/config.yaml}"

TARGET="${1:-}"
shift || true

if [[ -z "$TARGET" || "$TARGET" == -* ]]; then
    echo "Usage: $0 <target_codebase> [scanner options]"
    echo ""
    echo "Current paths (override via env vars):"
    echo "  PROJECT_ROOT=$PROJECT_ROOT"
    echo "  VENV=$VENV"
    echo "  CONFIG=$CONFIG"
    echo ""
    echo "Scanner options: --check --resume --time-budget HOURS --workdir DIR"
    echo "                 --no-fuzz --fuzz-only --dry-run --passes N,N --config FILE"
    echo "                 --backend strata|ollama|openai --base-url URL --model NAME"
    echo "                 (all of them: $VENV/bin/python -m scanner.main --help)"
    exit 5
fi

if [[ ! -d "$TARGET" ]]; then
    echo "ERROR: Target is not a directory: $TARGET"
    exit 4
fi
TARGET="$(cd "$TARGET" && pwd)"

if [[ $EUID -eq 0 ]]; then
    echo "WARNING: running as root. Builds and fuzzers will be dropped to an"
    echo "  unprivileged user (fuzzing.sandbox.run_as_user), but the scanner"
    echo "  itself does not need root. Prefer running it as a normal user."
fi

# ─── Verify venv and config exist ────────────────────────────
if [[ ! -x "$VENV/bin/python" ]]; then
    echo "ERROR: venv not found at $VENV"
    echo "Run setup first:     sudo ./scripts/setup-debian.sh"
    echo "Or by hand:          python3 -m venv $VENV && $VENV/bin/pip install -r $PROJECT_ROOT/requirements.txt"
    echo "Or override:         VENV=/your/venv $0 $TARGET"
    exit 4
fi

# A --config among the passed options wins over $CONFIG (argparse keeps
# the last one), so only insist on $CONFIG when none was given.
# Relative paths (--workdir ./scan-out) are relative to where you run
# this script from.
CONFIG_GIVEN=0
USES_WORKDIR=0
for arg in "$@"; do
    case "$arg" in
        --config|--config=*) CONFIG_GIVEN=1 ;;
        --workdir|--workdir=*) USES_WORKDIR=1 ;;
    esac
done

CONFIG_ARGS=()
if [[ $CONFIG_GIVEN -eq 0 ]]; then
    if [[ -f "$CONFIG" ]]; then
        CONFIG_ARGS=(--config "$CONFIG")
    else
        echo "Note: no $CONFIG - using built-in defaults (Strata at"
        echo "  http://127.0.0.1:8080/v1 unless --backend/--base-url say otherwise;"
        echo "  output in ./scan-out unless --workdir says otherwise)."
        echo "  For every option: cp $PROJECT_ROOT/config.example.yaml $CONFIG"
    fi
fi

# ─── Pre-scan disk space check ───────────────────────────────
# The default config keeps the live database on /dev/shm.
if [[ $USES_WORKDIR -eq 0 && -d /dev/shm ]]; then
    SHM_AVAIL_GB=$(df -BG /dev/shm | tail -1 | awk '{print $4}' | tr -d 'G')
    if [[ "$SHM_AVAIL_GB" -lt 4 ]]; then
        echo "WARNING: /dev/shm only has ${SHM_AVAIL_GB}GB free"
        echo "  Recommend at least 4GB for a large scan. Resize with:"
        echo "  mount -o remount,size=32G /dev/shm"
        echo "  (or use --workdir DIR to keep the database elsewhere)"
    fi
fi

# ─── Launch ──────────────────────────────────────────────────
# Stay in the caller's directory so relative paths mean what they say.
export PYTHONPATH="$PROJECT_ROOT${PYTHONPATH:+:$PYTHONPATH}"
export PATH="$VENV/bin:$PATH"
# What the scanner prints as "to continue this scan" after Ctrl-C.
SCANNER_RESUME_COMMAND="$(printf '%q ' "$0" "$TARGET" "${CONFIG_ARGS[@]}" "$@")"
export SCANNER_RESUME_COMMAND

exec "$VENV/bin/python" -m scanner.main \
    "${CONFIG_ARGS[@]}" \
    --target "$TARGET" \
    "$@"
