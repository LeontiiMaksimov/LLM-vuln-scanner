# llm-vuln-scanner

Finds vulnerabilities in a codebase with a locally hosted LLM and a fuzzer
running side by side, and reports them ranked by how well each one is
supported.

The default model is Qwen4 35B-A3B (`qwen4:35b-a3b` on Ollama). Any model
served by Ollama, Strata or an OpenAI-compatible server works.

It finds and reports bugs. A confirmed one comes with the crashing input,
the sanitizer report and a command that reproduces it. It does not write
exploits.

## How it works

1. Inventory, optional static analysis (Semgrep, cflow), function
   extraction with tree-sitter, call graph, priorities. No model needed.
2. Two lanes run at the same time:
   - The LLM lane reads functions best target first, judges each finding
     with a second pass, and looks for the same mistake in sibling code.
   - The fuzz lane runs libFuzzer with ASan/UBSan on harnesses from the
     repository and on harnesses the model writes.

   LLM findings become fuzzing targets, and crashes go back to the model to
   decide whether the code or the harness is at fault.
3. Reports in HTML, SARIF and JSON.

Functions are extracted for C, C++, Java, Python, JavaScript, TypeScript,
Go and Rust. Fuzzing covers C and C++ only.

Findings are sorted by evidence first, severity second:

| Tier | Meaning |
|---|---|
| Reproduced crash | A sanitizer fault in the project's code that reproduces on every re-run, through the project's own harness or one that passed triage. |
| Supported by an executed check | A deterministic crash through a model-written harness nobody could vouch for. Read the harness first. |
| Judge-confirmed (not executed) | Nothing was run. A second model pass tried to refute the finding and could not. |
| Unverified | The judge was unsure, or has not judged it yet. |

## Install

Debian/Ubuntu:

```bash
sudo ./scripts/setup-debian.sh
```

Or by hand (Python 3.11+):

```bash
python3 -m venv venv && venv/bin/pip install -r requirements.txt
sudo apt install clang llvm bubblewrap libclang-rt-dev   # fuzzing lane and its sandbox
sudo apt install cflow                                   # optional
venv/bin/pip install semgrep                             # optional
```

Without clang and libFuzzer the scanner runs LLM-only.

## Start a model

The scanner does not start a server itself.

```bash
# Ollama
ollama pull qwen4:35b-a3b
./scripts/run-scan.sh /path/to/code --backend ollama --model qwen4:35b-a3b --check

# Strata
strata launch --family qwen --model iq3_s --context 128k --parallel 4 --port 8080 --yes --no-tui
./scripts/run-scan.sh /path/to/code --backend strata --check

# Any OpenAI-compatible server (llama.cpp, vLLM, LM Studio)
./scripts/run-scan.sh /path/to/code --backend openai --base-url http://127.0.0.1:8000/v1 --check
```

For an API key, put it in an environment variable and set
`llm.api_key_env` in the config to that variable's name.

## Run

```bash
./scripts/run-scan.sh /path/to/code --dry-run                          # what would be scanned, no model
./scripts/run-scan.sh /path/to/code --backend ollama --check           # preflight, names anything missing
./scripts/run-scan.sh /path/to/code --backend ollama --time-budget 2   # scan for 2 hours, then report
```

Without a config file, defaults are used and output goes to `./scan-out`.
For more control, copy `config.example.yaml` to `config.yaml`. Every key is
documented there.

Reports are written to `<workdir>/reports/<project>_latest.{html,sarif,json}`
and refreshed during the scan. Each reproduced crash gets a directory under
`<project>_artifacts/` with the input, sanitizer log, harness, `build.sh`
and `REPRODUCE.txt`. Progress goes to the console, `<workdir>/status.json`
and `<workdir>/scanner.log`.

Ctrl-C stops the fuzzers, writes an interim report and prints the command
to continue. `--resume` keeps finished work and redoes interrupted items.

## Options

```
python -m scanner.main [--config FILE] --target PATH [options]
scripts/run-scan.sh PATH [options]       # the same, with ./venv and ./config.yaml

  --config FILE           config file
  --target PATH           source tree
  --workdir DIR           database, reports, log, status and fuzzing scratch
  --backend strata|ollama|openai
  --base-url URL          e.g. http://127.0.0.1:8080/v1
  --model NAME            optional for strata/openai
  --check                 preflight only
  --dry-run               phase 1 only, no model
  --test-build [HARNESS]  run the fuzz build recipe and build harnesses only
  --resume                continue in the existing database
  --time-budget HOURS     stop new work after HOURS, then judge and report
  --no-fuzz               LLM-only
  --fuzz-only             fuzzing lane only
  --passes 0,1,2,3        run only these passes
  --status-file PATH      JSON status for monitoring
```

Exit codes:

| Code | Meaning |
|---|---|
| 0 | finished, or stopped at the time budget |
| 1 | the scan failed unexpectedly |
| 2 | the model endpoint is not usable at startup |
| 4 | configuration or environment problem |
| 5 | bad command-line arguments |
| 6 | database schema missing or incompatible |
| 7 | the model endpoint stopped answering mid-scan, fix it and `--resume` |
| 130 | interrupted |

## Fuzz builds

The fuzz lane compiles the code with sanitizers. `fuzzing.build.mode` sets
how.

`auto` (default) compiles each harness with the source files it needs,
found from its includes and from linker errors. It does not run the
project's build system, so it fails for code that needs generated headers
or a `config.h`.

`recipe` runs your `setup_commands` in a copy of the repository with `CC`,
`CXX`, `CFLAGS`, `CXXFLAGS`, `LIB_FUZZING_ENGINE`, `SRC` and `OUT` exported
the way an OSS-Fuzz `build.sh` expects, then links every harness against
`link_args`. Use it for any project with a real build system.

```yaml
fuzzing:
  build:
    mode: recipe
    setup_commands:
      - make libvp.a CC="$CC" CFLAGS="$CFLAGS"
    link_args: [libvp.a]
    include_dirs: [include]
```

Working recipes for openssh-portable, c-ares and i2pd are in `examples/`
and `config.i2pd.yaml`. Test a recipe without a model:

```bash
./scripts/run-scan.sh /path/to/code --config config.yaml --test-build
```

Harnesses already in the repository (files that define
`LLVMFuzzerTestOneInput`) are used first, with their seed corpora and
dictionaries.

## Sandbox

Builds, harnesses and fuzz targets run with timeouts and resource limits,
in a scratch directory, with a minimal environment and never as root. With
bubblewrap installed they also get no network and a read-only filesystem
outside the scratch directory. Set
`fuzzing.sandbox.network_isolation: required` to refuse to fuzz without
isolation.

This is not a security boundary against hostile code. Scan repositories you
do not trust inside a VM or container.

## What has and has not been validated

- The test suite runs the whole pipeline on a small C fixture with three
  planted bugs, with real clang 18, libFuzzer, ASan and UBSan. It finds and
  reproduces all three.
- The fuzz lane was run on openssh-portable, c-ares and i2pd. Planted bugs
  in c-ares were reproduced, and one real null-pointer dereference was
  found in i2pd and reported privately.
- No real model has been used so far. Every run used a scripted fake model
  server, so prompt quality, harness-writing success and judge accuracy
  with a real model are unknown. Start with `--check` and a short
  `--time-budget` scan.
- `scripts/setup-debian.sh` and the systemd unit have not been run end to
  end.

## Tests

```bash
SCANNER_E2E_REQUIRE_FUZZ=1 venv/bin/python -m unittest tests.test_scanner tests.test_upgrade tests.test_e2e
```

No GPU, model or network is needed. Without `SCANNER_E2E_REQUIRE_FUZZ=1`,
the fuzzing tests are skipped when clang or libFuzzer is missing.

## Limitations

- libFuzzer only.
- `auto` build mode is best effort. Expect to write a recipe for most real
  projects.
- A crash is processed when its fuzzing slice ends, not the moment it
  happens.
- Two distinct bugs of the same class in one function are shown as one
  entry.
- With a single endpoint the judge is the same model as the finder.
- Token counts are estimated as characters / 4.

[ARCHITECTURE.md](ARCHITECTURE.md) explains the design.
