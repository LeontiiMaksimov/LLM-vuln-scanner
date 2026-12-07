#!/bin/bash
# ============================================================
# One-shot Debian setup script for the vulnerability scanner.
#
# This installs system dependencies (including the clang/libFuzzer
# toolchain and bubblewrap for the fuzzing lane), sets up the Python
# venv, configures GPU power limits, and prepares directories.
#
# The model server is your choice (LLM_BACKEND, default "strata"):
#   LLM_BACKEND=strata  nothing is installed; the script prints how to
#                       launch a Strata model (install Strata itself from
#                       its own repository)
#   LLM_BACKEND=ollama  installs and tunes Ollama, as earlier versions
#                       of this script always did
#   LLM_BACKEND=none    skip (remote or already-running endpoint)
#
# Originally written for Debian 12 (bookworm) and Debian 13 (trixie).
# The fuzzing-toolchain and LLM_BACKEND parts added later have NOT been
# run end to end on a clean Debian install; the same packages were
# installed by hand on Ubuntu 24.04 during development.
#
# Run as root: sudo ./scripts/setup-debian.sh
#          or: sudo LLM_BACKEND=ollama ./scripts/setup-debian.sh
# ============================================================

set -euo pipefail

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log()   { echo -e "${GREEN}[setup]${NC} $1"; }
warn()  { echo -e "${YELLOW}[warn]${NC}  $1"; }
error() { echo -e "${RED}[error]${NC} $1"; exit 1; }

# ─── Sanity checks ──────────────────────────────────────────
[[ $EUID -eq 0 ]] || error "Must be run as root (sudo)"
command -v apt-get >/dev/null || error "Not a Debian-based system"

# Resolve the directory this script lives in (for finding sibling files)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

LLM_BACKEND="${LLM_BACKEND:-strata}"
case "$LLM_BACKEND" in
    strata|ollama|none) ;;
    *) error "LLM_BACKEND must be strata, ollama or none (got '$LLM_BACKEND')" ;;
esac

# ─── Detect Python ───────────────────────────────────────────
# We need Python >= 3.11 for asyncio improvements and match statements.
# Try python3.13, 3.12, 3.11, then fall back to whatever python3 is.
PYTHON=""
for candidate in python3.13 python3.12 python3.11 python3; do
    if command -v "$candidate" >/dev/null 2>&1; then
        ver=$("$candidate" -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>/dev/null || echo "0.0")
        major="${ver%%.*}"
        minor="${ver##*.}"
        if [[ "$major" -ge 3 ]] && [[ "$minor" -ge 11 ]]; then
            PYTHON="$candidate"
            break
        fi
    fi
done

if [[ -z "$PYTHON" ]]; then
    warn "No Python >= 3.11 found. Will install python3 and python3-venv."
    warn "If your Debian version ships Python < 3.11, add the deadsnakes PPA"
    warn "or install from source. The scanner requires Python >= 3.11."
fi

# Check for NVIDIA GPU
if ! command -v nvidia-smi >/dev/null; then
    warn "nvidia-smi not found. Install NVIDIA drivers first:"
    warn "  apt install nvidia-driver firmware-misc-nonfree"
    warn "Continuing anyway, but a local model will not use the GPU without drivers."
fi

# ─── System packages ────────────────────────────────────────
log "Installing system packages..."

apt-get update

# Core packages (these should exist on any Debian 12+)
apt-get install -y \
    python3 \
    python3-venv \
    python3-dev \
    python3-pip \
    build-essential \
    git \
    curl \
    wget \
    sqlite3 \
    htop \
    tmux \
    jq \
    bc

# C analysis tools - cflow is in main repos, others may vary
for pkg in cflow cppcheck; do
    if apt-get install -y "$pkg" 2>/dev/null; then
        log "  Installed $pkg"
    else
        warn "  $pkg not available via apt (optional, non-fatal)"
    fi
done

# ─── Fuzzing toolchain ──────────────────────────────────────
# clang with libFuzzer and the sanitizer runtimes, llvm-symbolizer for
# readable stack traces, bubblewrap to isolate builds and fuzzers.
# Without these the scanner still runs, LLM-only, and says so.
log "Installing the fuzzing toolchain (clang, libFuzzer, sanitizers, bubblewrap)..."
apt-get install -y clang llvm || warn "  clang/llvm not installed - fuzzing will be off"
apt-get install -y bubblewrap || warn "  bubblewrap not installed - fuzzers run with weaker isolation (unshare)"

# The libFuzzer and sanitizer runtime libraries are a separate package
# whose name carries the clang major version on some releases.
if command -v clang >/dev/null; then
    CLANG_MAJOR=$(clang -dumpversion 2>/dev/null | cut -d. -f1)
    apt-get install -y libclang-rt-dev 2>/dev/null \
        || apt-get install -y "libclang-rt-${CLANG_MAJOR}-dev" 2>/dev/null \
        || warn "  compiler-rt package not found (tried libclang-rt-dev, libclang-rt-${CLANG_MAJOR}-dev)"

    FUZZ_SMOKE=$(mktemp -d)
    echo 'int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { (void)d; (void)n; return 0; }' \
        > "$FUZZ_SMOKE/smoke.c"
    if clang -g -fsanitize=fuzzer,address,undefined "$FUZZ_SMOKE/smoke.c" -o "$FUZZ_SMOKE/smoke" 2>"$FUZZ_SMOKE/err" \
        && "$FUZZ_SMOKE/smoke" -runs=10 >/dev/null 2>&1; then
        log "  libFuzzer + ASan/UBSan work"
        FUZZ_TOOLCHAIN_OK=1
    else
        warn "  clang cannot build a libFuzzer+ASan binary - fuzzing will be off:"
        warn "    $(head -3 "$FUZZ_SMOKE/err" | tr '\n' ' ')"
        FUZZ_TOOLCHAIN_OK=0
    fi
    rm -rf "$FUZZ_SMOKE"
else
    FUZZ_TOOLCHAIN_OK=0
fi

# sparse (Linux kernel static checker) - not always available
apt-get install -y sparse 2>/dev/null || warn "  sparse not available (only needed for kernel code)"

# nvtop (GPU monitor) - may not be in all repos
apt-get install -y nvtop 2>/dev/null || warn "  nvtop not available (install manually or use nvidia-smi)"

# Optional monitoring/UPS tools
for pkg in apcupsd prometheus-node-exporter; do
    apt-get install -y "$pkg" 2>/dev/null || warn "  $pkg not available (optional)"
done

# ─── Re-detect Python after install ─────────────────────────
# We may have just installed python3 above
if [[ -z "$PYTHON" ]]; then
    for candidate in python3.13 python3.12 python3.11 python3; do
        if command -v "$candidate" >/dev/null 2>&1; then
            ver=$("$candidate" -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>/dev/null || echo "0.0")
            major="${ver%%.*}"
            minor="${ver##*.}"
            if [[ "$major" -ge 3 ]] && [[ "$minor" -ge 11 ]]; then
                PYTHON="$candidate"
                break
            fi
        fi
    done
fi

if [[ -z "$PYTHON" ]]; then
    error "Could not find Python >= 3.11. Install it and re-run this script."
fi

PYTHON_VER=$("$PYTHON" --version 2>&1)
log "Using $PYTHON ($PYTHON_VER)"

# ─── Project directories ────────────────────────────────────
log "Creating project directories..."

# By default, install IN-PLACE: PROJECT_ROOT is the source tree this
# script lives in. You can opt into a system-wide install by setting
# PROJECT_ROOT explicitly:
#   sudo PROJECT_ROOT=/opt/vuln-scanner ./scripts/setup-debian.sh
SOURCE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PROJECT_ROOT="${PROJECT_ROOT:-$SOURCE_ROOT}"
NVME_ROOT="${NVME_ROOT:-/mnt/nvme/scanner}"

# Decide which install mode we're in. This affects user creation,
# systemd install, and chown behavior.
if [[ "$SOURCE_ROOT" == "$PROJECT_ROOT" ]]; then
    INSTALL_MODE="in_place"
else
    INSTALL_MODE="system_wide"
fi

log "  Install mode:  $INSTALL_MODE"
log "  Project root:  $PROJECT_ROOT (override via PROJECT_ROOT env var)"

# ─── Decide the scanner user ────────────────────────────────
# System-wide install: create/use dedicated 'vulnscanner' user.
# In-place install:    use the invoking user (whoever owns the source tree),
#                      falling back to $SUDO_USER, then root.
if [[ "$INSTALL_MODE" == "system_wide" ]]; then
    SCANNER_USER="${SCANNER_USER:-vulnscanner}"
    if ! id "$SCANNER_USER" &>/dev/null; then
        log "Creating user '$SCANNER_USER'..."
        useradd -m -s /bin/bash "$SCANNER_USER"
        usermod -aG video "$SCANNER_USER"   # GPU access
    fi
else
    # In-place: figure out who actually owns the tree.
    if [[ -n "${SCANNER_USER:-}" ]]; then
        :   # Respect user override
    elif [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
        SCANNER_USER="$SUDO_USER"
    else
        SCANNER_USER="$(stat -c '%U' "$SOURCE_ROOT")"
    fi
    log "  Scanner user:  $SCANNER_USER (owns source tree)"

    # Make sure that user is in the video group for GPU access
    if id "$SCANNER_USER" &>/dev/null; then
        if ! id -nG "$SCANNER_USER" | grep -qw video; then
            log "  Adding $SCANNER_USER to video group for GPU access"
            usermod -aG video "$SCANNER_USER" 2>/dev/null || \
                warn "    Could not add $SCANNER_USER to video group"
        fi
    fi
fi

mkdir -p "$PROJECT_ROOT"
mkdir -p "$NVME_ROOT/snapshots"
mkdir -p "$NVME_ROOT/reports"
mkdir -p "$NVME_ROOT/logs"
mkdir -p "$NVME_ROOT/fuzz"          # fuzzing scratch: harnesses, corpora, crashes
mkdir -p "$NVME_ROOT/llm_debug"
mkdir -p /var/log/vuln-scanner

# ─── Copy project files to PROJECT_ROOT ──────────────────────
# Only copy for system-wide installs. In-place mode skips this.
if [[ "$INSTALL_MODE" == "system_wide" ]]; then
    log "Copying project files $SOURCE_ROOT -> $PROJECT_ROOT ..."
    if command -v rsync >/dev/null; then
        rsync -a --delete \
            --exclude='venv' \
            --exclude='__pycache__' \
            --exclude='.git' \
            "$SOURCE_ROOT/" "$PROJECT_ROOT/"
    else
        cp -a "$SOURCE_ROOT"/. "$PROJECT_ROOT"/
        rm -rf "$PROJECT_ROOT/venv" "$PROJECT_ROOT/.git"
    fi
    log "  Project files installed to $PROJECT_ROOT"
else
    log "  Installing in-place (no copy)."
fi

# ─── Ownership ──────────────────────────────────────────────
# System-wide: chown everything to the dedicated scanner user.
# In-place:    leave PROJECT_ROOT alone (preserve whatever the user had),
#              only chown the shared dirs (NVME_ROOT, /var/log/vuln-scanner).
if [[ "$INSTALL_MODE" == "system_wide" ]]; then
    chown -R "$SCANNER_USER:$SCANNER_USER" \
        "$PROJECT_ROOT" "$NVME_ROOT" /var/log/vuln-scanner
else
    # Shared dirs get chowned; source tree is left alone.
    chown -R "$SCANNER_USER" "$NVME_ROOT" /var/log/vuln-scanner 2>/dev/null || \
        warn "  Could not chown shared dirs to $SCANNER_USER"
fi

# ─── tmpfs for SQLite ───────────────────────────────────────
log "Checking tmpfs for SQLite database..."

if mount | grep -q "tmpfs on /dev/shm"; then
    log "  /dev/shm is already tmpfs - good"
else
    warn "  /dev/shm is NOT tmpfs - this will hurt performance"
    warn "  Add to /etc/fstab: tmpfs /dev/shm tmpfs defaults,size=32G 0 0"
fi

# Ensure /dev/shm has at least 32GB allocated
SHM_SIZE=$(df -B1 /dev/shm | tail -1 | awk '{print $2}')
if [[ $SHM_SIZE -lt 32000000000 ]]; then
    SHM_GB=$((SHM_SIZE / 1024 / 1024 / 1024))
    warn "  /dev/shm is only ${SHM_GB}GB"
    warn "  Recommend at least 32GB for the database"
    warn "  Resize with: mount -o remount,size=32G /dev/shm"
fi

# ─── Python venv ────────────────────────────────────────────
log "Setting up Python virtual environment..."

VENV_PATH="$PROJECT_ROOT/venv"

# Pick how we run pip/python for the venv:
#   system_wide: sudo -u vulnscanner (dedicated user owns PROJECT_ROOT)
#   in_place:    sudo -u $SCANNER_USER (the source tree's existing owner)
# The 'run as' prefix is captured in RUNAS[@] so each command below is uniform.
if [[ "$INSTALL_MODE" == "system_wide" ]]; then
    RUNAS=(sudo -u "$SCANNER_USER")
else
    # In-place: if the invoker IS the target user, just run directly.
    # Otherwise use sudo -u to drop privileges to the tree owner.
    if [[ "$SCANNER_USER" == "$(id -un)" ]]; then
        RUNAS=()
    else
        RUNAS=(sudo -u "$SCANNER_USER")
    fi
fi

"${RUNAS[@]}" "$PYTHON" -m venv "$VENV_PATH"

# Upgrade pip inside the venv
"${RUNAS[@]}" "$VENV_PATH/bin/pip" install --upgrade pip wheel setuptools

log "Installing Python dependencies..."
"${RUNAS[@]}" "$VENV_PATH/bin/pip" install -r "$PROJECT_ROOT/requirements.txt"

# A missing tree-sitter grammar means "zero functions found" for that
# language, so check now rather than at scan time.
MISSING_GRAMMARS=$(cd "$PROJECT_ROOT" && "${RUNAS[@]}" "$VENV_PATH/bin/python" -c \
    "from scanner.extractor import missing_grammars; print(' '.join(missing_grammars(['c','cpp','java','python','javascript','typescript','go','rust'])))" \
    2>/dev/null || echo "check-failed")
if [[ -z "$MISSING_GRAMMARS" ]]; then
    log "  tree-sitter grammars load for all supported languages"
else
    warn "  tree-sitter grammars not loading: $MISSING_GRAMMARS"
    warn "  The scanner will refuse to scan those languages until this is fixed."
fi

# ─── Install semgrep via pip ─────────────────────────────────
# Semgrep is NOT in Debian's apt repos. It's distributed as a Python
# package (which bundles a native binary). This is the official install
# method per semgrep.dev.
log "Installing Semgrep..."
if "${RUNAS[@]}" "$VENV_PATH/bin/pip" install semgrep 2>/dev/null; then
    SEMGREP_VER=$("$VENV_PATH/bin/semgrep" --version 2>/dev/null || echo "unknown")
    log "  Semgrep installed: $SEMGREP_VER"
else
    warn "  Semgrep install failed. You can install it manually later:"
    warn "    $VENV_PATH/bin/pip install semgrep"
    warn "  Or download the binary from https://semgrep.dev"
fi

# ─── Install bandit via pip (optional, for Python targets) ───
log "Installing Bandit (for scanning Python codebases)..."
"${RUNAS[@]}" "$VENV_PATH/bin/pip" install bandit 2>/dev/null \
    || warn "  Bandit install failed (only needed for Python targets)"

# ─── Model server ───────────────────────────────────────────
if [[ "$LLM_BACKEND" == "ollama" ]]; then
    log "Installing Ollama..."

    if ! command -v ollama >/dev/null; then
        curl -fsSL https://ollama.com/install.sh | sh
        log "  Ollama installed"
    else
        OLLAMA_VER=$(ollama --version 2>/dev/null || echo "unknown")
        log "  Ollama already installed: $OLLAMA_VER"
    fi

    # Configure Ollama for our workload via systemd drop-in
    log "Configuring Ollama for sustained workloads..."
    mkdir -p /etc/systemd/system/ollama.service.d
    cat > /etc/systemd/system/ollama.service.d/override.conf <<EOF
[Service]
# Allow up to 3 concurrent requests (matches scanner max_concurrent_requests).
# Each parallel slot duplicates the KV cache - if you see CPU/GPU split in
# \`ollama ps\` even with the KV optimizations below, reduce this to 2.
Environment="OLLAMA_NUM_PARALLEL=3"

# Keep models loaded indefinitely (we set keep_alive per request anyway)
Environment="OLLAMA_KEEP_ALIVE=24h"

# Flash attention is required for the q8_0 KV cache below. Also reduces
# activation memory independently.
Environment="OLLAMA_FLASH_ATTENTION=1"

# Quantize KV cache to 8-bit. Halves KV cache memory at negligible quality
# cost (<1% perplexity delta vs fp16). This is the key optimization that
# lets Q6 models fit on a 32GB GPU alongside KV cache for 3 parallel slots:
#   fp16 KV @ 3x 8K ctx  = ~4 GB   (tight with Q6)
#   q8_0 KV @ 3x 8K ctx  = ~2 GB   (comfortable)
# If you see quality regressions on complex prompts, remove this line
# and fall back to Q4 model instead.
Environment="OLLAMA_KV_CACHE_TYPE=q8_0"

# Default context length for requests that don't specify num_ctx. This
# is CRITICAL: without it, Ollama loads the model with the MODEL'S
# default context (131072 for Gemma, up to 1M for some others), which
# pre-allocates KV cache for 128K+ tokens per parallel slot and forces
# CPU offload. We cap at 16384 to match the scanner's adaptive ladder.
# Per-request num_ctx still overrides this, but at least no stray
# `ollama run ...` can blow up the allocation.
Environment="OLLAMA_CONTEXT_LENGTH=16384"

# Models live on the NVMe, not in /root
Environment="OLLAMA_MODELS=$NVME_ROOT/ollama"

# Bind to localhost only (no external access)
Environment="OLLAMA_HOST=127.0.0.1:11434"
EOF

    mkdir -p "$NVME_ROOT/ollama"
    chown -R "$SCANNER_USER:$SCANNER_USER" "$NVME_ROOT/ollama"

    systemctl daemon-reload
    systemctl restart ollama
    systemctl enable ollama

    log "  Ollama configured. Pull the model with:"
    log "    ollama pull gemma4:31b              # default Q4_K_M, ~18GB, RECOMMENDED"
    log "    ollama pull batiai/gemma4-31b:q6   # Q6 ~26GB, tight fit on 32GB GPU"
elif [[ "$LLM_BACKEND" == "strata" ]]; then
    log "Model server: Strata (not installed by this script)."
    if command -v strata >/dev/null; then
        log "  strata found: $(command -v strata)"
    else
        warn "  'strata' is not on PATH. Install it from its repository, then launch a model."
    fi
else
    log "Model server: none installed (LLM_BACKEND=none)."
fi

# ─── GPU power management ───────────────────────────────────
if command -v nvidia-smi >/dev/null; then
    log "Configuring GPU for sustained operation..."

    # Set persistence mode (driver stays loaded between idle periods)
    nvidia-smi -pm 1 2>/dev/null || warn "  Could not enable persistence mode"

    # Set power limit to 94% (~540W on a 575W 5090).
    # Monitor thermals: nvidia-smi dmon -s p
    # Reduce to 0.80 if thermal throttling or for multi-week runs.
    GPU_DEFAULT_PL=$(nvidia-smi --query-gpu=power.default_limit --format=csv,noheader,nounits 2>/dev/null | head -1)
    if [[ -n "$GPU_DEFAULT_PL" ]] && [[ "$GPU_DEFAULT_PL" != "[N/A]" ]]; then
        GPU_TARGET_PL=$(echo "$GPU_DEFAULT_PL * 0.94 / 1" | bc)
        if nvidia-smi -pl "$GPU_TARGET_PL" 2>/dev/null; then
            log "  GPU power limit: ${GPU_TARGET_PL}W (default ${GPU_DEFAULT_PL}W)"
        else
            warn "  Could not set GPU power limit (may need root or different driver)"
        fi
    fi

    # Enable persistence mode service
    systemctl enable nvidia-persistenced 2>/dev/null || true
fi

# ─── Update config to use venv paths for SAST tools ─────────
# Semgrep and bandit are in the venv, not in /usr/bin. Update
# config.example.yaml to reflect this.
log "Updating config paths for venv-installed tools..."
EXAMPLE_CFG="$PROJECT_ROOT/config.example.yaml"
if [[ -f "$EXAMPLE_CFG" ]]; then
    # Only update if the file still has the old /usr/bin paths
    sed -i "s|binary: /usr/bin/semgrep|binary: $VENV_PATH/bin/semgrep|g" "$EXAMPLE_CFG"
    sed -i "s|binary: /usr/local/bin/bandit|binary: $VENV_PATH/bin/bandit|g" "$EXAMPLE_CFG"
fi

# ─── Install systemd units ──────────────────────────────────
# Only install the scanner systemd unit for system-wide installs. For
# in-place installs, the user runs the scanner directly via run-scan.sh.
# (Set INSTALL_SYSTEMD=1 to force installation even in-place.)
if [[ "$INSTALL_MODE" == "system_wide" || "${INSTALL_SYSTEMD:-0}" == "1" ]]; then
    log "Installing systemd unit..."

    # The unit does not manage the model server; start that separately.
    cp "$PROJECT_ROOT/systemd/vuln-scanner.service" /etc/systemd/system/

    sed -i "s|@PROJECT_ROOT@|$PROJECT_ROOT|g" /etc/systemd/system/vuln-scanner.service
    sed -i "s|@SCANNER_USER@|$SCANNER_USER|g" /etc/systemd/system/vuln-scanner.service

    systemctl daemon-reload
    HAVE_SYSTEMD_UNIT=1
else
    log "Skipping systemd unit install (in-place mode). Run via scripts/run-scan.sh."
    HAVE_SYSTEMD_UNIT=0
fi

# ─── Final summary ──────────────────────────────────────────
log "Setup complete."
echo ""
echo "Install mode: $INSTALL_MODE"
echo "Project root: $PROJECT_ROOT"
echo "Venv:         $VENV_PATH"
echo "Scanner user: $SCANNER_USER"
echo ""
echo "Installed tools:"
echo "  Python:  $PYTHON_VER"
command -v cflow    >/dev/null && echo "  cflow:   $(cflow --version 2>&1 | head -1)" || echo "  cflow:   not installed"
command -v cppcheck >/dev/null && echo "  cppcheck: $(cppcheck --version 2>&1 | head -1)" || echo "  cppcheck: not installed"
[[ -x "$VENV_PATH/bin/semgrep" ]] && echo "  semgrep: $($VENV_PATH/bin/semgrep --version 2>/dev/null || echo 'installed')" || echo "  semgrep: not installed"
[[ -x "$VENV_PATH/bin/bandit" ]]  && echo "  bandit:  installed" || echo "  bandit:  not installed"
echo ""
command -v clang    >/dev/null && echo "  clang:   $(clang --version 2>&1 | head -1)" || echo "  clang:   not installed"
command -v bwrap    >/dev/null && echo "  bwrap:   $(bwrap --version 2>&1 | head -1)" || echo "  bwrap:   not installed"
if [[ "$FUZZ_TOOLCHAIN_OK" == "1" ]]; then
    echo "  fuzzing: libFuzzer + sanitizers OK"
else
    echo "  fuzzing: NOT AVAILABLE - scans will be LLM-only"
fi
echo ""
echo "Next steps:"
if [[ "$LLM_BACKEND" == "ollama" ]]; then
    echo "  1. Pull a model:          ollama pull batiai/gemma4-31b:q6   (or any other tag)"
    echo "  2. Verify GPU placement:  ollama run <model> hi && ollama ps"
    echo "                            PROCESSOR column must show '100% GPU'"
    echo "  3. Create the config:     cp $PROJECT_ROOT/config.example.yaml $PROJECT_ROOT/config.yaml"
    echo "                            then switch its llm section to the Ollama block"
    echo "                            (see the comments in that section)"
else
    echo "  1. Launch a model:        strata launch --family qwen --model iq3_s --context 128k \\"
    echo "                                --parallel 4 --port 8080 --yes --no-tui"
    echo "  2. Check it is up:        strata launch --status"
    echo "  3. Create the config:     cp $PROJECT_ROOT/config.example.yaml $PROJECT_ROOT/config.yaml"
    echo "                            (llm.context_window and llm.max_concurrent_requests"
    echo "                            should match --context and --parallel)"
fi
echo "  4. Edit config.yaml to point at your target codebase"
echo "  5. Preflight:             $PROJECT_ROOT/scripts/run-scan.sh /path/to/code --check"
if [[ "$HAVE_SYSTEMD_UNIT" == "1" ]]; then
    echo "  6. Run a scan:            systemctl start vuln-scanner"
    echo "                       or:  $PROJECT_ROOT/scripts/run-scan.sh /path/to/code"
else
    echo "  6. Run a scan:            $PROJECT_ROOT/scripts/run-scan.sh /path/to/code"
fi
echo ""
echo "Dry run (no model, validates the pipeline up to the call graph):"
echo "  $VENV_PATH/bin/python -m scanner.main --config $PROJECT_ROOT/config.yaml --dry-run"
echo ""
echo "Monitor:"
if [[ "$LLM_BACKEND" == "ollama" ]]; then
    echo "  journalctl -u ollama -f"
fi
if [[ "$HAVE_SYSTEMD_UNIT" == "1" ]]; then
    echo "  journalctl -u vuln-scanner -f"
fi
echo "  nvidia-smi dmon"
