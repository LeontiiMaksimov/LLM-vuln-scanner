# gemma4-vuln-scanner

A defensive vulnerability-research tool: it reads a codebase with a
locally hosted LLM, fuzzes it in parallel, and reports what it found
ranked by how well each finding is supported.

The repository name is historical. No particular model is required: the
scanner talks to a model launched by **Strata**, to **Ollama**, or to any
**OpenAI-compatible** server.

It is a find-and-report tool. A confirmed bug comes with the crashing
input, the sanitizer report and the command that reproduces it. There is
no exploit-development functionality.

## What it does

```
Phase A  understand (CPU, minutes)
           inventory -> static analysis -> function extraction (tree-sitter)
           -> call graph -> priorities
Phase B  two lanes at the same time
           LLM lane    best target first: every function through several
                       specialised "lenses", call chains analysed together,
                       each finding judged at once, confirmed findings
                       seeding a search for the same mistake in sibling code
           fuzz lane   libFuzzer + ASan/UBSan on the CPU: harnesses from the
                       repository, harnesses the model writes for the
                       highest-priority parsers, and harnesses/inputs aimed
                       at individual LLM findings
Phase C  judge anything not judged yet
Phase D  reports: HTML, SARIF, JSON
```

The two lanes feed each other. An LLM finding becomes a fuzzing
hypothesis (trigger inputs, or a harness for that function). A crash
goes back to the model, with the harness source, to decide whether the
target or the harness is at fault, and is linked to the LLM finding that
predicted it.

### Evidence tiers

Every report is sorted by evidence first and severity second.

| Tier | Meaning |
|---|---|
| **Reproduced crash** | A sanitizer reported a fault in the project's code, the input reproduces it on every re-run, and the harness is the project's own or passed harness-fault triage. Comes with the input and the exact command. |
| **Supported by an executed check** | A deterministic crash in the project's code under a model-written harness whose validity nobody (model or rule) could establish. Look at the harness first. |
| **Judge-confirmed (not executed)** | No execution evidence. A second model pass tried to refute the finding and could not. |
| **Unverified** | Judged uncertain, or not judged yet (interim reports). |

A tier is only ever raised. Execution outranks opinion: a reproduced
crash stays at the top whatever a model says about it. Findings the
judge refuted are left out of the report (they stay in the database).

## What has and has not been validated

Read this before trusting the tool with a week of GPU time.

**Validated here**, by the test suite (see [Tests](#tests)):

- The whole pipeline end to end on a small C fixture with three planted
  memory-safety bugs and two decoys (`tests/fixtures/vulnparse`), against
  a scripted fake model server that speaks the OpenAI-compatible and
  Ollama protocols over real HTTP.
- With real clang 18, libFuzzer, ASan and UBSan: the scan finds and
  reproduces all three planted bugs, discards crashes caused by two
  deliberately faulty model-written harnesses, and the printed reproduce
  commands crash again when run by hand.
- Both build modes (`auto` and `recipe`) on that fixture.
- LLM-only operation, time budgets, resume after a time budget and after
  the model endpoint disappears mid-scan, servers without JSON mode,
  small context windows, schema migration from the previous version.
- Running as root (children drop to `nobody`) and as a normal user.

**Not validated:**

- **No real model has been used.** Neither a Strata endpoint nor a real
  Ollama server was available during development. The Strata support is
  written against its documented behaviour (OpenAI-compatible API under
  `/v1` on `127.0.0.1:8080`, reasoning in `reasoning_content`). Prompt
  quality, harness-writing success rate and judge accuracy with an actual
  model are unknown. Run `--check` and a short `--time-budget` scan first.
- **No real codebase has been scanned.** The fixture is ~250 lines.
  Throughput, memory use and false-positive rates at scale are unmeasured.
- `config.i2pd.yaml` (its fuzzing section in particular),
  `scripts/setup-debian.sh` and the systemd unit were updated but not run
  end to end.
- Fuzzing covers C and C++ only. For other languages the scan is LLM-only.

## Quick start

### 1. Install

```bash
sudo ./scripts/setup-debian.sh        # Debian/Ubuntu: packages, venv, toolchain
```

or by hand:

```bash
python3 -m venv venv && venv/bin/pip install -r requirements.txt
sudo apt install clang llvm bubblewrap cflow     # fuzzing lane + call graph
sudo apt install libclang-rt-dev                 # or libclang-rt-<N>-dev
```

Without clang/libFuzzer the scanner still works, LLM-only, and says so
at startup.

### 2. Start a model

**Strata** (default in `config.example.yaml`):

```bash
strata launch --family qwen --model iq3_s --context 128k --parallel 4 \
    --port 8080 --yes --no-tui
strata launch --status
```

Set `llm.context_window` and `llm.max_concurrent_requests` in the config
to match `--context` and `--parallel`. If the server reports a smaller
per-request window than configured (a llama.cpp-based server may split
`--context` across its `--parallel` slots), the scanner warns and sizes
prompts for the smaller number.

**Ollama**: `ollama pull <model>`, then use the Ollama block in the `llm`
section of `config.example.yaml`. Existing Ollama config files keep
working unchanged.

**Anything OpenAI-compatible**: `llm.backend: openai` and `llm.base_url`.

### 3. Configure and check

```bash
cp config.example.yaml config.yaml
$EDITOR config.yaml                    # target.repo_root, llm section
./scripts/run-scan.sh /path/to/code --workdir ./scan-out --check
```

`--check` scans nothing. It reports whether the model endpoint answers,
which model and context window will be used, whether fuzzing is
available and how it will be isolated, and every blocking problem with a
suggested fix.

`--workdir DIR` keeps the database, reports, logs and fuzzing scratch
under one directory. Without it the paths in the config are used; the
example config's defaults (`/dev/shm`, `/mnt/nvme/scanner`, `/var/log`)
suit the dedicated machine that `setup-debian.sh` prepares.

### 4. Scan

```bash
# Both lanes, stop analysing after 8 hours, then judge and report
./scripts/run-scan.sh /path/to/code --workdir ./scan-out --time-budget 8

# Continue where that left off
./scripts/run-scan.sh /path/to/code --workdir ./scan-out --resume

# LLM-only
./scripts/run-scan.sh /path/to/code --workdir ./scan-out --no-fuzz

# Fuzz the repository's own harnesses; no model needed
./scripts/run-scan.sh /path/to/code --workdir ./scan-out --fuzz-only
```

Reports appear in `<workdir>/reports/` as `<project>_latest.html`,
`.sarif` and `.json`. They are rewritten during the scan (every
`output.live_report_interval_seconds`, and at once when a crash is
reproduced) and on every way out: finished, time budget reached,
Ctrl-C, model endpoint lost. A finished scan also writes timestamped
copies.

## Reading a report

Open the HTML. If anything was reproduced, a banner at the top says so
and gives the first reproduce command. Entries follow in tier order.
Each reproduced crash shows:

- the reproduce command (`cd <target dir> && ASAN_OPTIONS=... ./fuzzer <input>`),
- how many runs reproduced it, the input size, which harness found it
  and who wrote that harness, and the harness-triage verdict,
- the symbolised stack with frames marked target / harness / runtime,
- the LLM finding that predicted it, if one did,
- other fuzz targets that reached the same defect.

`<reports>/<project>_artifacts/crash_<id>/` holds a copy of everything
needed to reproduce without the scan's scratch directory: the input, the
sanitizer log, the harness, `build.sh` and a `REPRODUCE.txt`.

The SARIF file carries the same entries, strongest first, with the
evidence tier and reproduce command in each result's properties. The
JSON adds the list of crashes that were *not* reported and why (harness
fault, not reproducible, timeout/OOM).

One entry is one root cause: findings from several lenses, the variant
search and the fuzzer that point at the same function and bug class are
merged, and the strongest evidence wins.

## Fuzz builds

The fuzzing lane has to compile the code under test with sanitizers.
There are two ways, set by `fuzzing.build.mode`.

**`auto`** (default) compiles each harness together with the source
files it needs, found from the harness's `#include`s and from
undefined-symbol linker errors, with the include directories those files
need. System libraries go in `fuzzing.build.link_args`. This works for
self-contained code. It does **not** run the project's build system, so
it fails for code that needs generated headers, a `config.h`, or
particular defines. When a harness cannot be built within
`max_fix_attempts`, that target is dropped and the scan goes on.

**`recipe`** runs your `setup_commands` once, in a copy of the
repository, with `CC`, `CXX`, `CFLAGS`, `CXXFLAGS` (sanitizer flags
included), `LIB_FUZZING_ENGINE` and `SRC` exported, the way an OSS-Fuzz
`build.sh` expects. Every harness is then linked against `link_args`:

```yaml
fuzzing:
  build:
    mode: recipe
    setup_commands:
      - ./configure --disable-shared
      - make -j"$(nproc)"
    link_args: [src/.libs/libfoo.a, -lz]
    include_dirs: [include]
```

Use `recipe` for any real project with a build system. If the recipe
fails, the lane is switched off with the command's output in the log and
the scan continues LLM-only (`--fuzz-only` exits with an error instead).

Harnesses already in the repository (any C/C++ file defining
`LLVMFuzzerTestOneInput`) are used first, together with their
`*_seed_corpus` directories and `.dict` files when present. A crash
through a project harness needs no model to be believed.

## How builds and fuzzers are run

Everything the fuzzing lane executes (compilers, your build recipe,
model-written harnesses, fuzz targets) runs:

- with a timeout and resource limits (CPU time, address space or
  libFuzzer RSS limit, file size, process count),
- in a scratch directory, with a minimal environment (no credentials or
  proxy settings are inherited),
- never as root: if the scanner runs as root, children are dropped to
  `fuzzing.sandbox.run_as_user` (default `nobody`),
- without network and with the filesystem read-only outside the scratch
  directory when **bubblewrap** is installed; with network isolation only
  when just `unshare` is available; with a clear warning when neither
  is. Set `fuzzing.sandbox.network_isolation: required` to refuse to
  fuzz without isolation.

This contains accidents and curious build scripts. It is **not** a
security boundary against hostile code. Scan repositories you do not
trust inside a VM or container.

## Time budgets, interruption, resume

- `--time-budget HOURS` (or `analysis.time_budget_hours`): analysis and
  fuzzing stop starting new work after that long; judging and reporting
  follow. Work is ordered best target first, so a short scan covers the
  most promising code. The report says how much was left.
- `--resume` continues in the existing database: finished work is kept,
  interrupted and failed items are redone. Fuzz targets keep their
  corpora.
- Without `--resume`, an existing database with results in it is moved
  aside (`scan.db.prev-<timestamp>`), never deleted.
- If the model endpoint stops answering, the scan stops after four
  consecutive unreachable calls instead of marking thousands of
  functions as failed, writes a report of what it has, and exits with
  code 7. Fix the server and `--resume`.

Exit codes: `0` finished (including "stopped at the time budget"),
`1` failed, `2` model not ready, `4` environment or configuration
problem, `5` bad arguments, `6` database schema problem, `7` model
endpoint lost mid-scan, `130` interrupted.

## Command line

```
python -m scanner.main --config config.yaml [options]

  --target PATH         override target.repo_root
  --workdir DIR         keep database, snapshots, reports, log and fuzzing
                        scratch under DIR
  --check               preflight only
  --resume              continue the scan in the existing database
  --time-budget HOURS   stop analysis and fuzzing after HOURS, then judge
                        and report
  --no-fuzz             LLM-only
  --fuzz-only           fuzzing lane only (no LLM analysis passes)
  --dry-run             Phase A + reports only: no model, no fuzzing
  --passes 0,1,2,3      run only these passes on the existing database
  --status-file PATH    write JSON status for external monitoring
```

`scripts/run-scan.sh <target> [options]` is the same with the venv and
`config.yaml` filled in.

## Configuration notes

`config.example.yaml` documents every key. The ones that matter most for
finding bugs:

- `llm.context_window`: the larger it is, the more surrounding code each
  prompt carries (file skeleton, local headers, caller and callee
  bodies) and the larger the call chains analysed together.
- `llm.roles`: route `analysis`, `judge`, `harness` and `crash_triage`
  calls to different endpoints. A judge that is a different model from
  the finder does not share its blind spots; `--check` tells you when
  they are the same.
- `passes.individual_analysis.lenses` and `lens_gating`: with gating on,
  a lens runs on a function only where the function shows some sign of
  that bug class, which is what lets a scan with many lenses reach the
  whole codebase.
- `fuzzing.slice_seconds`: crashes are processed when a fuzzing slice
  ends, so this is also the longest a found crash waits to be reported.
- `fuzzing.build`: see [Fuzz builds](#fuzz-builds).

Unknown keys are reported at startup rather than silently ignored. A few
old keys (`limits.gpu_temp_*`, `limits.ast_cache_mb`,
`logging.progress_interval_seconds`, `target.project_type`,
`passes.callgraph`, `llm.max_retries`) still load, so old config files
keep working, but nothing reads them.

## Tests

```bash
python -m unittest tests.test_scanner tests.test_upgrade tests.test_e2e
```

| Module | Tests | What |
|---|---|---|
| `tests.test_scanner` | 45 | the original unit tests: config, schema, gitignore, cflow parsing, prompts, dedup, risk patterns, reporter |
| `tests.test_upgrade` | 91 | backends over HTTP against the fake server, retry and outage handling, schema migration, evidence tiers, prioritisation, context assembly, the judge's refutation rule, report ordering and clustering, sanitizer parsing, harness parsing, sandbox, crash deduplication, toolchain detection, CLI |
| `tests.test_e2e` | 14 | whole scans of `tests/fixtures/vulnparse`: 10 LLM-only, 4 with real clang/libFuzzer |

No GPU, model or network is needed. The whole suite takes about two and a half
minutes, nearly all of it the real fuzzing runs.

The four fuzzing tests are skipped, with the reason, when clang,
libFuzzer or the sanitizer runtimes are missing. Set
`SCANNER_E2E_REQUIRE_FUZZ=1` to make that a failure instead (do this in
CI). `SCANNER_E2E_KEEP=1` keeps each test's working directory, including
the HTML report, for inspection.

## Project layout

```
config.example.yaml        every option, documented (Strata by default)
config.i2pd.yaml           example for a C++ project (Ollama; fuzzing part untested)
requirements.txt
scripts/setup-debian.sh    system packages, venv, fuzzing toolchain
scripts/run-scan.sh        launch wrapper
systemd/vuln-scanner.service
sql/schema.sql             SQLite schema (version 2; older databases are migrated)

scanner/
  main.py                  orchestrator, CLI, live reports, resume
  config.py                config loading and environment checks
  db.py                    SQLite helpers, migration, snapshots
  inventory.py             Pass 0  file discovery
  sast.py                  Pass 1  Semgrep, cflow, Bandit (all optional)
  extractor.py             Pass 2  tree-sitter function extraction
  callgraph.py             Pass 3  call graph, priorities, groups, lens gating
  context.py               what surrounding code goes into a prompt
  llm_backends.py          Ollama and OpenAI-compatible HTTP backends
  llm_client.py            retries, JSON recovery, per-role routing
  analyzer.py              Passes 4-6, inline judging, variant analysis
  verifier.py              Pass 7  the refuting judge
  evidence.py              evidence tiers, root-cause clustering keys
  reporter.py              Pass 8  HTML, SARIF, JSON, crash artifacts
  prompts/                 system and user prompts
  fuzz/
    toolchain.py           what this machine can do (clang, libFuzzer, sandbox)
    sandbox.py             rlimits, user drop, bubblewrap/unshare
    build.py               auto and recipe builds
    harness.py             finding, parsing and checking harnesses
    runner.py              libFuzzer slices, reproduction, minimisation
    sanitizer.py           ASan/UBSan report parsing, stack hashes
    lane.py                scheduling, hypotheses, crash triage

tests/
  test_scanner.py  test_upgrade.py  test_e2e.py
  fake_llm.py              scripted OpenAI-compatible + Ollama server
  fixtures/vulnparse/      small C library with planted bugs
```

[ARCHITECTURE.md](ARCHITECTURE.md) explains the design choices.

## Known limitations

- Fuzzing: C and C++ only, libFuzzer only.
- `auto` build mode is best-effort (see above). Expect to write a recipe
  for most real projects.
- A crash is processed when its fuzzing slice ends, not the moment
  libFuzzer writes it.
- A target that keeps hitting shallow crashes is given further slices
  only while each slice turns up a crash not seen before; after that it
  is retired ("saturated"). Deeper bugs behind a shallow one are not
  found by that target until the shallow one is fixed.
- When LLM analysis finishes, every fuzz target that has not run yet
  gets one slice and the scan moves on. `--fuzz-only --resume` continues
  fuzzing afterwards for as long as targets keep finding coverage.
- Crash deduplication is by a hash of the bug class and the top three
  non-runtime stack frames; the report additionally merges crashes in
  the same function and bug class. Two distinct bugs of the same class
  in one function are therefore shown as one entry (if their stacks
  differ, both inputs are kept and listed under it; if not, only the
  first is kept).
- The judge is a model. With a single endpoint it is the same model as
  the finder, asked to refute; a refutation of a finding whose quoted
  code was verified must itself quote the code that disproves it, or the
  finding is kept as uncertain.
- Token counts are estimated (characters / 4), so context budgets are
  approximate.
- Languages other than C, C++, Java, Python, JavaScript, TypeScript, Go
  and Rust are not extracted.
