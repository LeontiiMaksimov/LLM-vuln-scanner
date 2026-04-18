# Architecture & Design Rationale

This document explains *why* the scanner is built the way it is. Read this
before modifying anything substantial - many design choices that look
arbitrary are actually load-bearing.

---

## The core insight: rule-based + LLM is better than either alone

Pure rule-based SAST (Semgrep, CodeQL) has high recall but terrible
precision - it floods you with false positives. Pure LLM analysis has
better precision but suffers from "where do I even start?" - it wastes
GPU cycles on trivial code.

The hybrid approach: SAST runs first and cheaply identifies suspicious
regions. The LLM then performs deep analysis on those regions WITH the
SAST findings as context, plus does its own discovery on the highest-risk
functions identified by call graph analysis. The judge pass at the end
filters LLM hallucinations.

Research (IRIS, ICLR 2025; ZeroFalse 2024; SAST-Genius 2024) consistently
shows hybrid pipelines achieve ~89% precision vs 35% for SAST-alone and
65% for LLM-alone.

---

## Why we extract functions, not files

Files are an arbitrary container. A 5000-line file might contain 50
functions, of which only 3 handle untrusted input. Analyzing the whole
file at once dilutes the LLM's attention across irrelevant code.

Functions are the natural unit because:
1. They have well-defined entry/exit points (input/output)
2. They typically fit comfortably in the LLM's context window
3. Risk scoring is meaningful at function granularity
4. Call graph relationships connect functions, not files
5. Vulnerability locations in real CVEs are described per-function

---

## Why we group some functions for joint analysis

Many real vulnerabilities span multiple functions:

- **Taint flow**: input arrives in handler A, gets passed to validator B,
  then to executor C. The bug is "B doesn't actually validate, but the
  code reads as if it does." You can't see this analyzing each function
  in isolation.

- **TOCTOU**: function A checks a permission, function B acts on it. The
  race window only exists in their composition.

- **Authentication chains**: auth check in A is bypassed if the path
  through B → C → D doesn't go through A. You need the whole chain.

The call graph (Pass 3) identifies these natural groupings. Pass 5
analyzes them together with a prompt that explicitly instructs the LLM
to trace data flow across the boundaries.

---

## Why we run multiple analytical lenses

LLMs suffer from "attention anchoring" - when asked to find ALL
vulnerabilities, they fixate on the most obvious pattern in a function
and stop carefully examining the rest.

Running the same function through 4 specialized prompts (memory safety,
crypto, auth/logic, input validation) forces the model to deeply consider
each category in turn. The judge pass deduplicates findings that multiple
lenses caught (these get higher confidence).

Each lens uses the same extracted code and same call graph - we just
swap the system prompt. So 4 lenses = 4x analysis time but no setup
overhead.

---

## Why SQLite on tmpfs

The scanner makes hundreds of thousands of small writes (one per finding,
one per checkpoint, one per status update). On a normal filesystem, even
NVMe, this is bottlenecked by fsync latency.

tmpfs (RAM-backed filesystem) eliminates fsync overhead entirely. SQLite
in WAL mode + synchronous=NORMAL on tmpfs handles 100K+ writes/second.

Crash safety comes from periodic snapshots (every 5 minutes) to NVMe.
On crash, we lose at most 5 minutes of progress - acceptable for a
multi-day scan.

128GB RAM means we can dedicate 30GB to tmpfs without impacting the
rest of the system.

---

## Why we don't use Docker

- GPU passthrough adds complexity and occasional driver issues
- Adds startup latency vs native installation
- Provides no isolation we need (single-machine, single-user, single-app)
- Debian's apt-managed system Python + venv is simpler and more reliable
- systemd handles the lifecycle better than Docker for long-running services

If you ever need to deploy to multiple machines, package as a Debian
.deb file or just use ansible. Docker is the wrong tool here.

---

## Why we use Ollama, not vLLM/llama.cpp directly/SGLang

- **vs vLLM**: vLLM's killer feature is continuous batching for serving
  many concurrent users. We have one user (this scanner) running batch
  workloads. Ollama's simpler model lifecycle (pull, auto-load, keep-alive)
  is a better fit, with no meaningful throughput cost in our access pattern.
  Ollama also makes A/B model comparison trivial: `ollama pull qwen3:32b`
  and change one config string.

- **vs llama.cpp directly**: Ollama IS llama.cpp with sane defaults,
  systemd integration, automatic model fetching, and a clean HTTP API.
  Using llama.cpp directly means re-implementing all of that.

- **vs SGLang**: SGLang has excellent prefix caching, but again that
  matters most when serving many concurrent users with shared prefixes.
  Single-user analysis doesn't benefit enough to justify the operational
  complexity.

---

## Why Python 3.11+ specifically

- Better asyncio performance (significant for our concurrent I/O)
- Improved error messages (`Exception groups`, better tracebacks)
- `tomllib` in stdlib (we read pyproject.toml-style config)
- Pattern matching via `match` statement (cleaner code in `analyzer.py`)
- Debian 13 ships 3.11 by default; Debian 12 has 3.11 in backports

3.12+ is fine but 3.11 is the floor.

---

## The risk scoring algorithm

Functions are scored 0-100 based on these factors (additive, capped at 100):

| Factor | Points | Rationale |
|---|---|---|
| Handles untrusted input | 25 | Attack surface entry point |
| Contains dangerous APIs | 20 | strcpy, system, eval, deserialization |
| Network/database I/O | 15 | Often involves untrusted data |
| Auth/crypto operations | 15 | High-value target if broken |
| High in-degree (≥10 callers) | 10 | Widely-used = bug affects more code |
| Has SAST findings | 10 | Already flagged as suspicious |
| Large/complex (>500 tokens) | 5 | More complexity = more bug surface |

Functions are then analyzed in descending risk order. This means if
you stop the scan early (after 3 days instead of 7), you still get
the most valuable findings.

---

## The call graph resolution problem

This is the hardest part of the system. The simple approach - "function
named `foo` calls function named `bar`, so make an edge" - produces
many false edges because:

1. Multiple files can have functions with the same name
2. C/C++ has function pointers, virtual methods, callbacks
3. Java has interface dispatch, reflection
4. Dynamic languages (Python, JS) have monkey-patching, decorators

Our resolution strategy (in order of preference):
1. **Same-file match**: Strongest signal. `foo()` in `auth.c` calling
   `bar()` is most likely calling `bar()` defined in `auth.c`.
2. **Same-module match**: Second-best. Within the same package/directory.
3. **Import-resolved match**: If we can parse imports to determine which
   `foo` is in scope.
4. **Best-guess match**: Take the first definition found.

We mark each edge with its resolution confidence. Pass 5 (grouped
analysis) only uses high-confidence edges, while Pass 6 (architecture)
uses all edges with appropriate caveats.

For C codebases, augment with `cflow` output, which does compiler-level
resolution and is much more accurate.

---

## Why the judge pass uses the same model (not a different one)

Conventional wisdom says "use a different model for verification to
avoid the same blind spots." That works in research papers with API
access to multiple frontier models. We have one GPU and one model.

What we do instead:
- Use a much lower temperature (0.05 vs 0.1) for more deterministic
  evaluation
- Provide a much narrower prompt focused only on "true positive vs
  false positive" rather than "find vulnerabilities"
- Include cross-references: if multiple lenses caught the same issue,
  flag that to the judge as supporting evidence
- The judge sees more code context (broader window around the finding)

In practice this still removes 40-60% of false positives because the
narrow framing prevents the same anchoring bias.

---

## Memory budget on 128GB RAM

| Component | Budget |
|---|---|
| OS + system services | 4 GB |
| Ollama host process | 4-8 GB |
| Tree-sitter AST cache | 15-20 GB |
| Call graph (NetworkX) | 2-5 GB |
| SQLite tmpfs database | 20-30 GB |
| File content cache | 10-15 GB |
| Page cache + headroom | 40+ GB |

The model itself (~20GB AWQ) lives entirely in GPU VRAM, not system RAM.

---

## Storage budget on 1.5TB NVMe

| Component | Budget |
|---|---|
| Gemma 4 31B AWQ | 20 GB |
| Backup model (Qwen3.5-27B for testing) | 20 GB |
| Target codebases | 1-10 GB |
| SQLite snapshots (5min interval) | 50 GB |
| Generated reports (SARIF + HTML) | 5-10 GB |
| Free headroom | 1.3 TB |

---

## Throughput estimates

Based on Gemma 4 31B at AWQ INT4 on RTX 5090:
- Generation: ~61 tok/s at 4K context
- Prefill: ~2,500 tok/s
- Average input per function: ~4,000 tokens
- Average output per function: ~800 tokens
- Time per function: ~13.5 seconds (with prefix caching)

For a 400K-line codebase (~12,000 extractable functions, ~10,000
non-trivial after filtering):

| Pass | Items | Time |
|---|---|---|
| Pass 0-3 (CPU only) | All files | 2 minutes |
| Pass 4 × 4 lenses | 40,000 analyses | 150 hours |
| Pass 5 (grouped) | 800 groups | 5.5 hours |
| Pass 6 (architecture) | 30 modules | 23 minutes |
| Pass 7 (judge) | ~3,000 findings | 8 hours |
| Pass 8 (report) | All findings | 5 minutes |
| **Total** | | **~7 days** |

If quality is more important than coverage, run only the memory safety
and crypto lenses for an OpenBSD scan: ~3.5 days.

---

## What this scanner is NOT designed to do

- **Real-time CI/CD scanning**: Way too slow. Use Semgrep for that.
- **Whole-codebase reasoning**: Doesn't try to understand a project
  holistically. Each analysis is at function/group/module granularity.
- **Patch verification**: Doesn't verify that suggested fixes are correct.
  Treat all output as "interesting findings to investigate."
- **Replacement for human auditors**: Output goes into a queue for human
  review. The scanner finds candidates; humans confirm and triage.
- **Multi-machine distribution**: Single-machine design. Add Redis +
  workers if you ever need to scale, but that's a separate project.
