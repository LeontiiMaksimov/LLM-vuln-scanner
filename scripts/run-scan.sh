#!/bin/bash
# ============================================================
# Launches a vulnerability scan against a target codebase.
#
# This script auto-locates the project root based on its own path —
# wherever you put the source tree, it just works. You can override
# via env vars:
#   PROJECT_ROOT  - project root (default: parent dir of this script)
#   VENV          - venv path    (default: $PROJECT_ROOT/venv)
#   CONFIG        - config file  (default: $PROJECT_ROOT/config.yaml)
#
# Usage:
#   ./scripts/run-scan.sh /path/to/codebase
#   ./scripts/run-scan.sh /path/to/codebase --config custom.yaml
#   ./scripts/run-scan.sh /path/to/codebase --resume
# ============================================================

set -euo pipefail

# Resolve where THIS script lives, then derive PROJECT_ROOT from that.
# Works regardless of whether the tree lives in /opt, $HOME, /srv, etc.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="${PROJECT_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"
VENV="${VENV:-$PROJECT_ROOT/venv}"
CONFIG="${CONFIG:-$PROJECT_ROOT/config.yaml}"

# Parse args
TARGET="${1:-}"
shift || true

if [[ -z "$TARGET" ]]; then
    echo "Usage: $0 <target_codebase> [--config path] [--resume]"
    echo ""
    echo "Current paths (override via env vars):"
    echo "  PROJECT_ROOT=$PROJECT_ROOT"
    echo "  VENV=$VENV"
    echo "  CONFIG=$CONFIG"
    exit 1
fi

if [[ ! -d "$TARGET" ]]; then
    echo "ERROR: Target is not a directory: $TARGET"
    exit 1
fi

# ─── Verify Ollama is running ────────────────────────────────
OLLAMA_URL="${OLLAMA_URL:-http://127.0.0.1:11434}"
MODEL="${MODEL:-batiai/gemma4-31b:q6}"

echo "Project root: $PROJECT_ROOT"
echo "Checking Ollama health at $OLLAMA_URL ..."
if ! curl -sf "$OLLAMA_URL/api/tags" >/dev/null; then
    echo "ERROR: Ollama not responding at $OLLAMA_URL"
    echo "Start it with: systemctl start ollama"
    echo "  or:          ollama serve"
    exit 1
fi
echo "  Ollama is healthy"

# Verify the model is pulled
if ! curl -sf "$OLLAMA_URL/api/tags" | grep -q "\"$MODEL\""; then
    echo "ERROR: Model '$MODEL' not pulled. Pull it with:"
    echo "  ollama pull $MODEL"
    exit 1
fi
echo "  Model $MODEL is available"

# ─── Verify venv and config exist ────────────────────────────
if [[ ! -x "$VENV/bin/python" ]]; then
    echo "ERROR: venv not found at $VENV"
    echo "Run setup first:     sudo ./scripts/setup-debian.sh"
    echo "Or override:         VENV=/your/venv $0 $TARGET"
    exit 1
fi

if [[ ! -f "$CONFIG" ]]; then
    echo "ERROR: Config file not found: $CONFIG"
    echo "Copy and customize: cp $PROJECT_ROOT/config.example.yaml $CONFIG"
    exit 1
fi

# ─── Pre-scan disk space check ───────────────────────────────
# /dev/shm needs at least 4GB free for the live database
SHM_AVAIL_GB=$(df -BG /dev/shm | tail -1 | awk '{print $4}' | tr -d 'G')
if [[ "$SHM_AVAIL_GB" -lt 4 ]]; then
    echo "WARNING: /dev/shm only has ${SHM_AVAIL_GB}GB free"
    echo "  Recommend at least 4GB. Resize with:"
    echo "  mount -o remount,size=32G /dev/shm"
fi

# ─── Launch ──────────────────────────────────────────────────
cd "$PROJECT_ROOT"

# Pass through any additional args to the orchestrator
exec "$VENV/bin/python" -m scanner.main \
    --target "$TARGET" \
    --config "$CONFIG" \
    "$@"
