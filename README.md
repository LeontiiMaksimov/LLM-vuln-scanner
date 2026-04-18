# Gemma4 Vulnerability Scanner

An LLM-powered static analysis tool for finding bugs, exploits, and crashes
in security-critical codebases (OpenBSD, I2P, cryptographic libraries, etc.).

## Status: FUNCTIONALLY COMPLETE

All 8 passes are implemented and the scanner can be run end-to-end.
The codebase is 7,400 lines of heavily-commented Python, SQL, Bash, and
YAML. 43 unit tests cover config loading, schema integrity, gitignore
matching, cflow parsing, prompt construction, finding deduplication,
risk scoring patterns, and reporter output.

**Not yet tested on real codebases** — the next step is running against
actual OpenBSD or I2P source trees to tune prompts and fix edge cases.

---

## Why these language choices

**Python for the orchestrator.** The bottleneck is GPU inference, not
orchestration. Python's overhead is irrelevant when each LLM call takes
~15 seconds. What matters is ecosystem: tree-sitter has first-class Python
bindings, NetworkX is the standard for call graph analysis, the `ollama`
client provides a clean async API, asyncio handles concurrent I/O cleanly,
and SQLite ships built into the standard library.

**SQLite for state, not Postgres.** Zero configuration, ACID guarantees,
runs entirely from a tmpfs ramdisk during scans (with periodic snapshots
to NVMe), single-file backups. A 400K-line scan produces maybe 50K rows
across all tables - trivial for SQLite. Postgres would add operational
complexity for zero benefit.

**Ollama for inference, not vLLM or llama.cpp directly.** Ollama gives us
a one-line install, automatic model management (pull/load/unload), and a
clean Python client. For our single-user batch workload we don't benefit
from vLLM's continuous batching, and Ollama's keep-alive mechanism keeps
the model resident in VRAM between requests. Swapping models for A/B
testing is a one-command operation (`ollama pull qwen3:32b`).

**Bash + systemd for deployment.** This is being deployed on Debian.
systemd handles process supervision, automatic restart on crash, log
rotation via journald, and resource limits via cgroups. Both Ollama and
the scanner run as systemd services - the canonical Debian pattern.

**No Docker.** Adds latency, complicates GPU passthrough, and provides
zero benefit for a single-machine deployment. Native systemd services
on Debian are simpler and faster.

---

## Project layout

```
vuln-scanner/
├── README.md                    (this file)
├── ARCHITECTURE.md              (detailed design rationale)
├── requirements.txt             (Python dependencies)
├── config.example.yaml          (configuration template)
│
├── scripts/
│   ├── setup-debian.sh          (one-shot system setup, installs Ollama)
│   └── run-scan.sh              (launch a full scan)
│
├── systemd/
│   └── vuln-scanner.service     (scanner as systemd service;
│                                 ollama.service comes from Ollama installer)
│
├── sql/
│   └── schema.sql               (SQLite schema for all tables)
│
└── scanner/
    ├── __init__.py
    ├── main.py                  (orchestrator entry point)
    ├── config.py                (config loading + validation)
    ├── db.py                    (SQLite connection + helpers)
    │
    ├── inventory.py             (Pass 0: file discovery)
    ├── sast.py                  (Pass 1: Semgrep, cflow, Bandit)
    ├── extractor.py             (Pass 2: tree-sitter function extraction)
    ├── callgraph.py             (Pass 3: call graph + risk scoring)
    │
    ├── llm_client.py            (Ollama async client wrapper)
    ├── analyzer.py              (Pass 4-6: LLM analysis passes)
    ├── verifier.py              (Pass 7: judge/verification pass)
    ├── reporter.py              (Pass 8: SARIF + HTML output)
    │
    └── prompts/
        ├── __init__.py
        ├── system_prompts.py    (system prompts per analysis lens)
        └── user_prompts.py      (user prompt templates)

tests/
├── __init__.py
└── test_scanner.py              (43 unit tests)
```

---

## Hardware target

- GPU: NVIDIA RTX 5090 (32GB GDDR7, 1,792 GB/s bandwidth)
- RAM: 128GB DDR5 6400 MHz (4x32GB, quad-channel)
- Storage: 1.5TB NVMe (PCIe 4.0+ recommended)
- OS: Debian 12 or 13

## Software stack

- Python 3.11+ (Debian 13 default)
- Ollama (installed via curl|sh from ollama.com/install.sh)
- A pulled model: `ollama pull gemma4:31b` (~20GB download)
- tree-sitter 0.23+ with language grammar packages
- Semgrep (apt or pip)
- cflow (apt, for C codebases)
- Bandit (pip, only needed for Python target codebases)
- NetworkX (pip)

---

## Quick start

```bash
# 1. Install system dependencies and Ollama
sudo ./scripts/setup-debian.sh

# 2. Pull the model (one-time, ~20GB)
ollama pull gemma4:31b

# 3. Customize config
cp config.example.yaml config.yaml
$EDITOR config.yaml   # set target.repo_root to your codebase

# 4. Run a scan
./scripts/run-scan.sh /path/to/your/codebase
```

## CLI flags

```
python -m scanner.main --config config.yaml [OPTIONS]

Required:
  --config PATH           Path to config.yaml

Optional:
  --target PATH           Override target.repo_root from config
  --resume                Resume from last checkpoint after crash
  --dry-run               Run Phase A + D only (skip GPU analysis)
  --passes 0,1,2,3       Comma-separated pass numbers to run
  --status-file PATH      Write JSON status for external monitoring
```

`--dry-run` is especially useful for validating your setup: it runs
inventory, SAST, extraction, call graph, and report generation in
minutes without touching the GPU.

## Running tests

```bash
python -m unittest tests.test_scanner -v    # 43 tests, ~1 second
```

---

## The 8-pass workflow at a glance

```
PHASE A: UNDERSTAND (CPU only, ~minutes)
  Pass 0: Inventory & fingerprint codebase
  Pass 1: Run traditional SAST (Semgrep, cflow, Bandit)
  Pass 2: Tree-sitter AST parsing & function extraction
  Pass 3: Call graph + risk scoring + function grouping

PHASE B: ANALYZE (GPU-intensive, days)
  Pass 4: Individual function analysis with multiple lenses
          (memory safety, crypto, auth, input validation)
  Pass 5: Grouped cross-function analysis (taint paths)
  Pass 6: Architecture/module-level analysis

PHASE C: VERIFY (GPU, hours)
  Pass 7: Judge pass to filter false positives

PHASE D: REPORT (CPU, minutes)
  Pass 8: Deduplicate, generate SARIF + HTML
```

For a 400K-line codebase: ~6-7 days total with all four analytical lenses.

---

## TODO before this is production-ready

See ARCHITECTURE.md for the full design rationale. Remaining items:

1. **Test on real codebases** — run end-to-end on OpenBSD source tree
   and I2P Java codebase. Tune prompts based on actual false positive rates.
2. **Return-type extraction** in `extractor.py` — currently we only extract
   parameters. Return types help the LLM understand data flow.
3. **Decorator/annotation extraction** — Python `@decorator`, Java `@Override`,
   C `__attribute__` often carry security-relevant information.
4. **Kernel macro handling** — `DEFINE_PER_CPU`, `SYSCALL_DEFINEN`, etc. define
   functions but appear as macro_invocation nodes in tree-sitter.
5. **Shared-state and auth-chain function grouping** — two additional grouping
   strategies in `callgraph.py` beyond the implemented taint-path and SCC.
6. **Additional SAST tools** — cppcheck for C/C++, CodeQL for deeper analysis,
   PMD/SpotBugs for Java/Kotlin.
7. **Prometheus metrics endpoint** for monitoring long-running scans.
8. **UPS integration** via apcupsd for graceful shutdown on power loss.
