# LLM vuln scanner

A defensive vulnerability-research tool: it reads a codebase with a
locally hosted LLM, fuzzes it in parallel, and reports what it found
ranked by how well each finding is supported.

**Model: Qwen4 35B-A3B.** The scanner now runs on Qwen4 35B-A3B, a
mixture-of-experts model with 35B parameters, about 3B of them active per
token (`qwen4:35b-a3b` on Ollama). It replaces Gemma 4 31B, which the
project was first built around and named after. Other models still work:
the scanner talks to a model launched by **Strata**, to **Ollama**, or to
any **OpenAI-compatible** server.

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

**Validated on real code** (December 2026, one 4-core / 15 GB machine,
clang 18; the model was always a scripted fake, see below):

- The fuzzing lane was run against three real projects at named commits:
  openssh-portable (`0b7ebf77`), c-ares (`daf7d9d2`) and i2pd
  (`55adbe6d`). Example configs are in `examples/`.
  - openssh-portable: the recipe built 18 of the 23 harnesses the
    project ships (the other 5 do not build from the upstream fuzz
    Makefile on Linux); a 36-minute `--fuzz-only` run did 25 slices and
    ~277 M executions with no crash.
  - c-ares: the recipe built both shipped harnesses; a 21-minute run did
    ~15 M executions with no crash on the unmodified tree. On scratch
    copies with planted memory-safety bugs (a heap over-read, a one-byte
    stack overflow, a use-after-free), each was reproduced 3/3 at the top
    tier within minutes, and the printed reproduce command crashed again
    by hand.
  - i2pd: the recipe built three hand-written harnesses
    (`examples/i2pd-harnesses/`); short slices reproduced a real
    null-pointer dereference in unmodified code (reported privately, not
    published).
- Phase A was run (`--dry-run`) on openssh-portable (4801 functions) and
  i2pd (3913), and the risk ranking and grouping were checked and tuned
  against those two.
- Both build modes work on all three: recipe (the project's own build)
  and auto (the scanner closes over the files a harness needs - up to
  ~90 for an i2pd harness).
- A two-lane scan of openssh-portable with a scripted model that returns
  a mix of empty, plausible, malformed, truncated, slow and 500/503
  responses: ~5100 LLM calls over 45 minutes, resident memory flat at
  ~96 MB, database ~10 MB, the time budget and resume worked.

**Not validated:**

- **No real model has been used.** Every run above used a scripted fake
  server. Neither a Strata endpoint nor a real Ollama server was
  available. The Strata support is written against its documented
  behaviour (OpenAI-compatible API under `/v1` on `127.0.0.1:8080`,
  reasoning in `reasoning_content`). Prompt quality, harness-writing
  success rate and judge accuracy with an actual model are unknown. Run
  `--check` and a short `--time-budget` scan first.
- `scripts/setup-debian.sh` and the systemd unit were updated but not run
  end to end.
- Fuzzing covers C and C++ only. For other languages the scan is LLM-only.

## Quick start

### 1. Install

```bash
sudo ./scripts/setup-debian.sh        # Debian/Ubuntu: packages, venv, toolchain
```

or by hand (Python 3.11+):

```bash
python3 -m venv venv && venv/bin/pip install -r requirements.txt
sudo apt install clang llvm bubblewrap        # fuzzing lane + its sandbox
sudo apt install libclang-rt-dev              # if --check says libFuzzer is missing
                                              # (older releases: libclang-rt-<N>-dev)
sudo apt install cflow                        # optional: better call graph
venv/bin/pip install semgrep                  # optional: SAST hints (~200 MB)
```

Without clang/libFuzzer the scanner still works, LLM-only, and says so
at startup. `scripts/run-scan.sh` expects the venv at `./venv` (override
with `VENV=/path/to/venv`).

### 2. Start a model

Pick one. Each block is complete; the scanner itself starts no server.

**Strata.** Strata serves an OpenAI-compatible API under `/v1` on
`127.0.0.1`, on the port given by `--port` (clients assume 8080 when
none is given):

```bash
strata launch --family qwen --model iq3_s --context 128k --parallel 4 \
    --port 8080 --yes --no-tui
strata launch --status
./scripts/run-scan.sh /path/to/code --backend strata --check
# another port:  --base-url http://127.0.0.1:<port>/v1
```

The Strata support has **not** been run against a real Strata server
(see [What has and has not been validated](#what-has-and-has-not-been-validated));
it uses the OpenAI-compatible endpoints `GET /v1/models` and
`POST /v1/chat/completions`, tries llama.cpp's `GET /props` for the
context size, and reads reasoning from `reasoning_content` when present. `--check` shows the model and context
window the server reports. If it reports a smaller per-request window
than `--context` (a llama.cpp-based server may split `--context` across
`--parallel` slots), prompts are sized for the smaller number.

**Ollama:**

```bash
ollama pull qwen4:35b-a3b                   # the model this project uses
./scripts/run-scan.sh /path/to/code --backend ollama \
    --model qwen4:35b-a3b --check
```

**Any other OpenAI-compatible server** (llama.cpp `llama-server`, vLLM,
LM Studio, ...):

```bash
./scripts/run-scan.sh /path/to/code --backend openai \
    --base-url http://127.0.0.1:8000/v1 --check
# with an API key: put it in an environment variable and set
# llm.api_key_env to that variable's name in config.yaml
```

### 3. Check, then scan

With no `config.yaml`, built-in defaults are used and everything the
scanner writes goes to `./scan-out`. That is enough for a first scan:

```bash
# What would be scanned, best targets first (no model, a few minutes)
./scripts/run-scan.sh /path/to/code --dry-run

# Is everything in place? Names every missing piece and how to fix it.
./scripts/run-scan.sh /path/to/code --backend strata --check

# A first, short scan: both lanes, 2 hours, then judge and report
./scripts/run-scan.sh /path/to/code --backend strata --time-budget 2
```

`--check` scans nothing. It shows the target, the model and context
window that will be used, what each lane will do, whether fuzzing is
available and how it will be isolated, where output goes, and every
blocking problem with a suggested fix. It exits 0 when a scan can start.

For anything beyond that, make a config file; every key is documented
in it, and the ones most people set are at the top:

```bash
cp config.example.yaml config.yaml
$EDITOR config.yaml                    # llm section; target is optional
./scripts/run-scan.sh /path/to/code --workdir ./scan-out --check
```

`--workdir DIR` (or `workdir:` in the config) keeps the database,
reports, log, status file and fuzzing scratch under one directory. The
example config's individual paths (`/dev/shm`, `/mnt/nvme/scanner`,
`/var/log`) suit the dedicated machine `setup-debian.sh` prepares and
need root or that machine's layout anywhere else.

### 4. While it runs

The console shows the current phase, then one progress line a minute
(`logging.progress_interval_seconds`), for example:

```
Progress [analysis] | functions 412/3155, groups 37/2557 | raw findings (before
merging): 1 reproduced crash, 0 executed check, 6 judge-confirmed, 19 unverified
| fuzz: 6/14 targets active, 48,210,333 execs in finished slices | model: 2,906
calls, 3 failed | 96 items/h, LLM lane ETA ~59.0 h | elapsed 1.2h
```

(Fuzzing executions are counted when a slice ends, so that number only
moves at slice boundaries; `elapsed` is wall-clock and always advances,
so a long slice does not look stuck.)

A reproduced crash is printed at once as a block between `====` lines
with a copy-pasteable reproduce command and the path of its
`REPRODUCE.txt`, and the `_latest` reports are rewritten. The same
numbers are written as JSON to `<workdir>/status.json` (or
`--status-file PATH`): `status`, `phase`, `pass_name`, `progress`
(functions/groups done and total, findings by tier, fuzz targets,
executions, model calls and failures, rate, ETA, elapsed seconds),
`findings_by_evidence`,
`fuzz`, `report` and `error`. The full log is in `<workdir>/scanner.log`.

Reports appear in `<workdir>/reports/` as `<project>_latest.html`,
`.sarif` and `.json` (`<project>` is the target directory's name unless
`target.project_name` says otherwise). They are rewritten during the
scan (every `output.live_report_interval_seconds`, and at once when a
crash is reproduced) and on every way out: finished, time budget
reached, Ctrl-C, model endpoint lost. A finished scan also writes
timestamped copies.

Ctrl-C (or SIGTERM) stops the fuzzers, writes an interim report and
prints the exact command that continues the scan (the same command
with `--resume`). A second Ctrl-C exits at once.

## Reading a report

Open `<project>_latest.html` in a browser. From the top:

- a red banner if anything was reproduced, with the first reproduce
  command;
- what was scanned (path, files, languages, lines, what was skipped),
  how far the LLM analysis got and what fuzzing did; **"Interim report"**
  means the scan is still running or was stopped, **"Partial scan"** means
  it finished but left work (time budget, failed model calls) that
  `--resume` will do;
- counts per evidence tier, then an index of every entry (number,
  tier, severity, CWE, file:line, function) with links;
- filter buttons and a search box (file, function, CWE, any text);
- the entries, strongest evidence first, each with a `#N` anchor.

What the tiers mean for you:

| Tier | What it means | What to do |
|---|---|---|
| **Reproduced crash** | A sanitizer caught a memory-safety or UB fault in the project's code, on every re-run of the saved input, through the project's own harness or one that passed harness triage. | Reproduce it (command in the entry), read the stack, fix it. This is a real bug in the code as built; whether it is reachable from real inputs depends on the harness. |
| **Supported by an executed check** | A deterministic crash in the project's code, but through a model-written harness nobody could vouch for, or a hang/OOM. | Read the harness first (`harness.c` in the artifacts). If it calls the code the way real callers can, treat it as a reproduced crash. |
| **Judge-confirmed (not executed)** | The finder reported it; a second pass, trying to refute it with more context, could not. Nothing was run. | A lead, not a proof. Check the quoted code and the attack path by hand. |
| **Unverified** | The judge was unsure, or has not judged it yet. | Lowest confidence; read when the tiers above are done. |

A tier is only ever raised. Findings the judge refuted are left out (the
JSON counts them; they stay in the database).

Each reproduced crash shows the reproduce command
(`cd <target dir> && ASAN_OPTIONS=... ./fuzzer <input>`), how many runs
reproduced it, the input size, which harness found it and who wrote it,
the harness-triage verdict, the symbolised stack with frames marked
target / harness / runtime, the input as a hexdump, the full sanitizer
report (collapsed), the LLM finding that predicted it, the suggested fix,
and other fuzz targets that reached the same defect.

`<reports>/<project>_artifacts/crash_<id>/` holds everything needed to
reproduce without the scan's scratch directory: `input`, `sanitizer.log`,
the harness and `build.sh` as they were when the crash was found (a later
harness repair does not change them), and `REPRODUCE.txt`, which says how to

- re-run one crash with the binary the scan built (the command above;
  works while `<workdir>/fuzz` exists), and
- rebuild from source and re-run: `sh build.sh && ./fuzzer input` in
  that directory (`build.sh` names the source tree by absolute path;
  edit it if the tree moved).

At the bottom, collapsed: fuzz targets that did not build (first error
and build script each), and crashes that were seen but not reported, with
why (harness fault, not reproducible, timeout/OOM).

The SARIF file (checked against the SARIF 2.1.0 JSON schema; not yet
tried in GitHub code scanning or the VS Code SARIF viewer) carries the same entries,
strongest first, with the evidence tier and reproduce command in each
result's `properties`, and the crash stack in `stacks`. The JSON adds
the scan overview and the list of discarded crashes.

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

**`recipe`** runs your `setup_commands` once, with bash, in a copy of
the repository (`<workdir>/fuzz/build-tree`), with `CC`, `CXX`, `CFLAGS`,
`CXXFLAGS` (sanitizer flags included; also as `FUZZ_CFLAGS` /
`FUZZ_CXXFLAGS`), `LIB_FUZZING_ENGINE`, `SRC` (the build tree) and `OUT`
(a directory for any fuzzers the recipe builds itself, OSS-Fuzz style)
exported, the way an OSS-Fuzz `build.sh` expects. Every harness is then
compiled with `include_dirs` and linked against `link_args` (paths
relative to the build tree). Use it for any real project with a build
system.

A worked example, the one the test suite runs against
`tests/fixtures/vulnparse` (whose Makefile has a `libvp.a` target):

```yaml
fuzzing:
  build:
    mode: recipe
    setup_commands:
      # Build a static library of the code under test with the
      # sanitizer flags. Pass $CC/$CFLAGS explicitly: many Makefiles
      # ignore them from the environment.
      - make libvp.a CC="$CC" CFLAGS="$CFLAGS"
    link_args: [libvp.a]      # what every harness is linked against
    include_dirs: [include]   # so harnesses can #include "vp.h"
```

The same shape for an autotools project (a template, not tested):

```yaml
fuzzing:
  build:
    mode: recipe
    setup_commands:
      - ./configure --disable-shared CC="$CC" CFLAGS="$CFLAGS"
      - make -j"$(nproc)"
    link_args: [src/.libs/libfoo.a, -lz]   # the project's library + system libs
    include_dirs: [include, src]
```

To write a recipe for your own project, start from a tested one in
`examples/`: `openssh-portable.yaml` (autotools), `c-ares.yaml` (CMake)
and `config.i2pd.yaml` (a C++ Makefile, with hand-written harnesses in
`examples/i2pd-harnesses/`). Each names the exact packages and commands
it was run with.

Try a recipe before a long scan; no model is needed:

```bash
./scripts/run-scan.sh /path/to/code --config config.yaml --test-build
./scripts/run-scan.sh /path/to/code --config config.yaml --test-build my_harness.c
```

`--test-build` runs the recipe, then builds every
`LLVMFuzzerTestOneInput` harness in the repository (or the one given),
and prints `OK` with the binary and a command to try it, or `FAIL` with
the first compiler/linker errors and the build script, which you can
rerun by hand (`sh <dir>/build.sh`). Typical fixes: an `undefined
reference` means a library is missing from `link_args`; a missing header
means `include_dirs` (or a recipe step that generates it).

During a scan, if the recipe fails the lane is switched off with the
command's output in the log and the scan continues LLM-only
(`--fuzz-only` exits with an error instead). Targets that do not build
are logged with their first error and listed at the bottom of the HTML
report.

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
- If the model endpoint stops answering (refused connections, 502/503/
  504 from a proxy, timeouts), after four failed calls in a row it is
  health-checked; if it does not come back within
  `llm.outage_grace_seconds` (default 300) the scan stops instead of
  marking thousands of functions as failed, writes a report of what it
  has, and exits with code 7. A server that answers health checks but
  fails 24 calls in a row stops the scan the same way. Fix the server
  and `--resume`.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | finished (also: stopped at the time budget; the report says what is left) |
| 1 | the scan failed unexpectedly (see the log; an interim report is written) |
| 2 | the model endpoint is not usable at startup |
| 4 | configuration or environment problem: missing/invalid config, a target that is not a directory, unwritable directory, missing toolchain when fuzzing was required, a `--test-build` that failed (the message names the key or tool) |
| 5 | bad command-line arguments |
| 6 | database schema missing or incompatible |
| 7 | the model endpoint stopped answering mid-scan (fix it, then `--resume`) |
| 130 | interrupted (Ctrl-C / SIGTERM; rerun with `--resume`) |

`--help` lists the same table.

## Command line

```
python -m scanner.main [--config FILE] --target PATH [options]
scripts/run-scan.sh PATH [options]       # the same, with ./venv and ./config.yaml

what to scan and where output goes
  --config FILE         config file; without it built-in defaults are used
                        and output goes to ./scan-out
  --target PATH         source tree (overrides target.repo_root)
  --workdir DIR         database, snapshots, reports, log, status and
                        fuzzing scratch under DIR

model endpoint (override the config's llm section)
  --backend strata|ollama|openai
  --base-url URL        e.g. http://127.0.0.1:8080/v1 (ollama: its host)
  --model NAME          optional for strata/openai (first served model)

what to run
  --check               preflight only
  --test-build [HARNESS]  run the fuzz build recipe and build harnesses only
  --resume              continue the scan in the existing database
  --time-budget HOURS   stop analysis and fuzzing after HOURS, then judge
                        and report
  --no-fuzz             LLM-only
  --fuzz-only           fuzzing lane only (no LLM analysis passes)
  --dry-run             Phase A only: what would be scanned, no model
  --passes 0,1,2,3      run only these passes on the existing database
  --status-file PATH    JSON status for monitoring (default with a workdir:
                        DIR/status.json)
```

`scripts/run-scan.sh` uses `./venv` (or `$VENV`) and `./config.yaml`
(or `$CONFIG`) when it exists, built-in defaults otherwise. Relative
paths are relative to where you run it.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `Cannot reach http://127.0.0.1:8080/v1/models: Connection refused` | No server on that port. Start it (`strata launch ... --port 8080`, `ollama serve`) or point `--base-url` / `llm.base_url` at the port it uses. |
| `Model 'x' is not served by ...` / `Ollama model 'x' is not pulled` | Set `llm.model` to one of the served models (blank works when the server serves exactly one), or `ollama pull x`. |
| `llm.context_window is 131072 but ... reports 32768 tokens per request` | The server gives each parallel slot a share of `--context`. Prompts are sized for the smaller number; relaunch with fewer `--parallel` slots or a larger `--context` for more context per call. |
| `Cannot create output.reports_dir /mnt/nvme/...` | The example config's paths are for the dedicated box. Use `--workdir ./scan-out` (or `workdir:` in the config). |
| `Fuzzing: OFF - ... libFuzzer` | `sudo apt install clang libclang-rt-dev` (or `libclang-rt-<N>-dev` for your clang version); `--check` repeats the test. |
| `network: NOT isolated` warning | `sudo apt install bubblewrap`. On systems that forbid unprivileged user namespaces (some hardened kernels, containers), set `fuzzing.sandbox.network_isolation: off` knowingly, or run in a VM. |
| `existing harness ... did not build` / few fuzz targets | `auto` mode cannot run your build system. Write a recipe and check it with `--test-build`. |
| `No functions were extracted from the N cpp file(s)` | The tree-sitter grammar is missing: `venv/bin/pip install -r requirements.txt`. |
| The scan stopped with exit code 7 | The model server went away. Restart it and run the printed command (the same one with `--resume`). |
| `semgrep not found` / `cflow not found` | Optional. Install them or set `sast.semgrep.enabled: false` / `sast.cflow.enabled: false` to silence the warning. |
| `Ignoring unknown config key ... did you mean ...` | A typo in the config; the key was ignored. |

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

Unknown keys are reported at startup, with the closest real key,
rather than silently ignored. A few old keys (`limits.gpu_temp_*`,
`limits.ast_cache_mb`, `target.project_type`, `passes.callgraph`,
`llm.max_retries`) still load, so old config files keep working, but
nothing reads them.

## Tests

```bash
SCANNER_E2E_REQUIRE_FUZZ=1 venv/bin/python -m unittest tests.test_scanner tests.test_upgrade tests.test_e2e
```

| Module | Tests | What |
|---|---|---|
| `tests.test_scanner` | 45 | the original unit tests: config, schema, gitignore, cflow parsing, prompts, dedup, risk patterns, reporter |
| `tests.test_upgrade` | 170 | backends over HTTP against the fake server, retry and outage handling, schema migration, config loading and errors, extraction and inventory, evidence tiers, prioritisation and taint groups, cflow, context assembly, prompt text, the judge's refutation rule, report content, ordering and clustering, SARIF locations, sanitizer parsing, harness parsing, sandbox, crash deduplication, toolchain detection, CLI, preflight output |
| `tests.test_e2e` | 25 | whole scans of `tests/fixtures/vulnparse`: 12 LLM-only (including exit 2 when the model endpoint is down), 12 with real clang/libFuzzer (including `--test-build` and the auto-mode closure cases drawn from openssh and i2pd), 1 Ctrl-C during Phase A in a subprocess |

240 tests. No GPU, model or network is needed. The whole suite takes
about three and a half minutes, nearly all of it the real fuzzing runs.

The fuzzing tests are skipped, with the reason, when clang,
libFuzzer or the sanitizer runtimes are missing. Set
`SCANNER_E2E_REQUIRE_FUZZ=1` to make that a failure instead (do this in
CI). `SCANNER_E2E_KEEP=1` keeps each test's working directory, including
the HTML report, for inspection.

## Project layout

```
config.example.yaml        every option, documented (Strata by default)
config.i2pd.yaml           example for a C++ project (its fuzzing recipe was run on i2pd; the Ollama LLM part was not)
examples/                  tested fuzzing recipes: openssh-portable.yaml,
                           c-ares.yaml, i2pd-harnesses/ + README-i2pd.txt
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
