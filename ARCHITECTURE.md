# Architecture and design rationale

This document explains why the scanner is built the way it is. Read it
before changing anything substantial.

One question decides every trade-off here: **does this raise the chance
that a scan of a real codebase ends with at least one real, reproducible
bug in the report, ranked above the noise?**

Numbers in this document are design estimates unless they say
"measured". The fuzzing lane has been run on real codebases
(openssh-portable, c-ares, i2pd); the LLM lane has only ever talked to a
scripted fake model, never a real one (see README, "What has and has not
been validated").

---

## The shape of a scan

```
Phase A  (CPU)   Pass 0 inventory
                 Pass 1 SAST: Semgrep, Bandit (optional)
                 Pass 2 tree-sitter function extraction, then cflow edges
                 Pass 3 call graph, risk score, priority, groups
Phase B  two lanes, concurrently
   LLM lane      Passes 4+5 as ONE best-first queue of functions and
                 call-chain groups; each finding judged inline; confirmed
                 findings seed variant analysis; then Pass 6 (modules)
   fuzz lane     scanner/fuzz: build targets, run libFuzzer slices,
                 reproduce/dedup/minimise/triage crashes
Phase C          Pass 7: judge what is still unjudged, then variant
                 analysis for findings confirmed only now
Phase D          Pass 8: HTML, SARIF, JSON, crash artifacts
```

State lives in one SQLite database (`sql/schema.sql`). The orchestrator
(`scanner/main.py`) is the only module that knows the whole sequence.

---

## Evidence, not opinion

An LLM-only scanner produces a list of claims. The reader has to decide
which to believe, and usually stops after the first few false ones. So
the central design element is an **evidence tier** on every finding
(`scanner/evidence.py`):

```
crash_reproduced  >  executed_check  >  judge_confirmed  >  unverified
```

- Reports sort by tier first, severity second. A reproduced crash is at
  the top of the HTML, first in the SARIF, and logged in a banner the
  moment it is confirmed.
- A tier is only raised. Once a sanitizer has reported a fault and the
  input reproduces it N times out of N, no model verdict can demote it.
- `crash_reproduced` is deliberately strict: fault in target code,
  reproduces every time, and the harness is the project's own or passed
  triage. A deterministic crash under a model-written harness that
  nobody could vouch for is `executed_check`, one tier down, with the
  harness shown. Calling that "confirmed" would put harness bugs at the
  top of the report.

Everything else in the design either produces more candidates for the
top tier or keeps wrong things out of it.

---

## The fuzzing lane

`scanner/fuzz/`. C and C++ only, libFuzzer with ASan and UBSan.

### Why fuzz at all, and why in parallel

The model runs on the GPU; fuzzing runs on CPU cores that would
otherwise idle for days. Fuzzing is also the one mechanism in the system
that can prove a finding without anyone's judgement. Running it
concurrently, rather than as a pass after the LLM, means early findings
get tested early and crashes can redirect the LLM (variant analysis)
while the scan is still going.

### Where targets come from

1. **Harnesses already in the repository** (`LLVMFuzzerTestOneInput`),
   with their seed corpora and dictionaries. These are the most valuable:
   the project's developers decided how the code is meant to be called,
   so a crash through one needs no harness review.
2. **Model-written harnesses for the highest-priority entry points**:
   functions that take a buffer and a length, look like parsers, and are
   reachable from input (`harness.pick_candidates`).
3. **Hypothesis targets**: when the LLM reports a memory-safety-class
   finding in a C/C++ function, that finding is attached to a fuzz target
   for the function. If a target exists and is built, the model is asked
   only for trigger inputs, which are run immediately. Otherwise a
   harness is written with the finding in the prompt.

### Getting a harness to build

A model-written harness is compiled; compiler errors go back to the
model, up to `build.max_fix_attempts` times. After a successful build a
smoke test runs the harness on trivial inputs: one that crashes before
the target is reached is sent back for one repair, then dropped.

`build.py` has two modes. `auto` compiles the harness with the source
files it needs, discovering them from `#include`s and undefined-symbol
errors, and renames a project `main` out of the way. It is honest
best-effort: no build system is run. `recipe` runs the user's commands
once in a copy of the repository with sanitizer flags exported, then
links harnesses against the result. Real projects need `recipe`; `auto`
exists so that small or self-contained code needs no setup at all.

Each target gets a generated, relocatable `build.sh`, so a reported
crash can be rebuilt without the scanner.

### Scheduling

Fuzzing time is handed out in slices (`slice_seconds`) from a pool of
`workers` jobs. After a slice a target is:

- **ready** again if it found new coverage,
- **plateau** if no new coverage for `plateau_seconds`,
- **saturated** if it is crash-bound and the slice produced no crash
  that had not been seen before (while it does, it stays ready),
- **exhausted** at `max_seconds_per_target`.

A free worker takes, in this order: trigger inputs for a hypothesis on
an already built target (seconds of work that can confirm a finding
outright); a build, highest priority first; a fuzzing slice, for targets
that have never run first, then by priority, then for whichever has had
the least time. At most two jobs that wait on the model (hypothesis
inputs, building a model-written harness) run at a time: each holds a
worker, i.e. a core, idle while it queues for the model server.
Project harnesses need no model and build whenever a worker is free.
This is a deliberately simple policy: the aim is that
every target gets a real chance and that cores are not spent on targets
that stopped progressing. It is not a tuned scheduler.

### From a crash file to a report entry

```
artifact -> run once to get its stack -> one input per distinct new stack
         -> reproduce repro_runs times -> dedup by stack hash
         -> minimise (kept only if the same stack still reproduces)
         -> triage -> finding | harness_fault | flaky | ignored
```

- **All artifacts of a slice are bucketed by stack before any is
  processed.** A shallow bug can write dozens of files in a slice;
  taking "the first few" would let it hide a rarer bug found in the
  same slice.
- **Stack hash** = bug class + the top three frames in target code
  (function and file name; no addresses or line numbers, so a recompile
  hashes alike). The harness's own frames below the target do not
  count, so one shallow bug reached through several harnesses is
  processed once. The same defect reached by a different call path can
  hash differently; those are merged later, in the report, as "also
  reproduced through ...".
- **Triage** decides whether the target or the harness is at fault.
  Rules come first (e.g. a fault whose top frames are all in the harness
  is a harness bug). Otherwise the model sees the sanitizer report, the
  harness source, the input and the target function with its context. A
  model may not overrule a project harness, and a "target bug" verdict
  on an unsymbolised stack is downgraded to "unclear".
- Timeouts and OOMs are recorded but not reported unless
  `report_timeouts_and_ooms` is set: they are real but noisy.

### Feedback in both directions

- **Findings to fuzzing**: hypothesis targets and trigger inputs, above.
- **Crashes to findings**: a crash is linked to LLM findings on any
  function in its top target frames, and raises their tier. The report
  shows "predicted by LLM finding #N".
- **Crashes to more analysis**: a crash-confirmed finding seeds variant
  analysis.

### Running untrusted builds

`sandbox.py` wraps every child process: a trampoline applies rlimits and
`no_new_privs` and drops privileges; bubblewrap, when present, gives a
read-only filesystem outside the scratch directory, a private PID
namespace and no network; `unshare -n` is the fallback for network only;
with neither, the lane runs with a loud warning (or not at all with
`network_isolation: required`). Children get a minimal environment.
Nothing runs as root: a root-owned scanner drops children to `nobody`.

This is damage limitation for build scripts and model-written C, not a
security boundary.

---

## The LLM lane

### Pluggable backends, routed by role

`llm_backends.py` has two backends behind one interface: Ollama's native
API (the original) and a generic OpenAI-compatible client written
against the standard library. "strata" is the OpenAI-compatible backend
with Strata's default endpoint and model discovery. No SDK dependency:
the surface used is one POST and two GETs, and every server deviates
from the SDK's assumptions somewhere.

The OpenAI-compatible backend adapts to what the server does rather than
requiring configuration: it tries `response_format` and stops if the
server rejects it; retries with `max_completion_tokens` if `max_tokens`
is refused; reads reasoning from `reasoning_content` or inline
`<think>` blocks; probes the context window (`/props`, then model
metadata) and falls back to 32768; and uses the *smaller* of the
configured and the reported window, because a llama.cpp-based server may
divide `--context` across `--parallel` slots.

Calls have a role: `analysis`, `judge`, `harness`, `crash_triage`.
`llm.roles` can send each to a different endpoint. The case that matters
is an independent judge. Roles that resolve to the same endpoint share
one client and its concurrency limit.

### Failure is not "no findings"

In the previous version a failed model call was stored as an empty
result, so an endpoint outage silently became "this code is clean".
Now a failed call is distinguishable (`call_failed`), the function is
marked `error` and retried on `--resume`. After four consecutive calls
that got nothing from the server (refused, 502/503/504, timeouts, other
HTTP errors) the endpoint is health-checked: if it stays down for
`llm.outage_grace_seconds` the scan stops with a report and exit code 7;
if it answers, the scan continues unless 24 calls in a row fail. A blip
costs nothing, a dead server costs minutes, not hours.

### Functions, groups, lenses

Three ideas are kept from the original design:

- **Functions are the unit of analysis.** They fit a context window,
  have clear inputs, and are what risk scoring and the call graph are
  about.
- **Some bugs only exist across functions** (taint flow, TOCTOU, auth
  chains), so high-risk call chains are also analysed as a group: the
  shortest call path from each input source to each dangerous sink
  within five calls, except a path that lies inside a longer one from
  the same source (the longer group already shows all of it, and its
  prompt names every sink on the way, not only the last). Each further
  group from the same source ranks 3% lower than the one before, so
  one `main()` that reaches 200 sinks does not queue its chains ahead
  of every other source's best one; no group is dropped for this.
- **Several specialised lenses beat one general prompt.** Asked for
  "all vulnerabilities", a model tends to report the most obvious
  pattern and stop.

What changed is how the work is ordered and what the model sees.

### Best first, one queue, concurrent

Functions and groups are in a single queue ordered by `priority`: the
0-100 risk score plus bonuses for being reachable from an input source
within three calls, looking like a parser over (buffer, length), and
having changed recently in git. A scan with a time budget, or one that
is interrupted, has by construction spent its time on the most promising
code. Workers run `llm.max_concurrent_requests` items at once (the
previous Pass 4 was sequential whatever the setting).

**Lens gating**: `core_lenses` run on every function; the others only
where the function shows some sign of that bug class. With twelve
lenses, ungated analysis spends most of its calls asking the crypto lens
about string helpers, and never reaches the end of a large codebase.

### Context

`context.py` assembles what goes around the function: its file (whole
if it fits, else a skeleton with function bodies elided; the target's
own body is never repeated there, and a skeleton still too large keeps
the top of the file and the region around the target), local headers,
bodies of its callers and callees, and SAST hits, within a budget
derived from the model's context window. Most real findings and most false positives
turn on something outside the function: whether the caller checked the
length, how big the buffer really is.

The prompt puts stable material first (a constant system prompt, then
context, then the function) and the lens-specific instructions last, so
that consecutive lens calls on one function share a long prefix that a
server with prompt caching can reuse. The judge's prompt is laid out
the same way (code first, the finding last), since the findings on one
function are judged one after another. Whether a given server does
reuse the prefix has not been measured. Below a 3000-token context budget the original
compact layout is used.

Group size scales with the window as well (`scale_to_context`).

### Quotes are checked

Each finding must quote the vulnerable code. The quote is compared with
the code the model was shown. A finding whose quote is not there is kept
but capped in confidence and marked; a finding whose quote is there is
"quote-verified", which matters to the judge below. Function bodies are
shown without line numbers, so a verified finding's `affected_lines` are
taken from where its quote sits in the file rather than from the
model's count; two different bugs of one class in one function are then
not merged as one because the model gave both the whole function.

### The judge refutes

`verifier.py`. The judge is asked to *refute* each finding, with wider
context than the finder had, and must quote the code that disproves it.
The rule that follows: a refutation of a quote-verified finding that
comes with no quote, or with a quote that is not in the code, is not
accepted, and the finding stays as UNCERTAIN. A false negative from the
judge is the most expensive error in the pipeline (a real bug silently
dropped), so refuting has to cost the judge evidence, not just an
assertion.

Findings are judged inline, as soon as their function's lenses finish,
so interim reports carry verdicts and confirmations can seed variant
analysis while the scan runs. Pass 7 judges whatever is left. Findings
with execution evidence are never sent to the judge.

A judge that is the same model as the finder shares its blind spots.
That is still the default with one endpoint; `llm.roles.judge` removes
it, and `--check` says which situation you are in.

### Variant analysis

A confirmed finding (judged CONFIRMED, or crash-reproduced) is the best
available predictor of where the next bug is: the same author made the
same mistake nearby. The model is shown the confirmed bug and asked the
specific question of each sibling (same file, callers and callees, same
name stem). Variant work jumps the queue. One generation only, unless a
variant is itself crash-confirmed. Progress is recorded per (finding,
sibling) so a resumed scan does not repeat calls.

### One entry per root cause

Several lenses, the variant pass and several fuzz targets routinely find
the same defect. The reporter clusters by (file, function, bug class)
and keeps the strongest evidence, listing the rest as corroboration. Ten
entries for one bug would push the second real bug off the first page.

---

## Anytime behaviour

A multi-day scan that only reports at the end reports nothing when it is
interrupted on day three. So:

- `<project>_latest.*` is rewritten periodically, immediately on a
  reproduced crash, and on every exit path.
- `--time-budget` stops analysis and fuzzing, then judges and reports.
- `--resume` continues: completed items are kept, interrupted and failed
  ones are reset (their unjudged partial findings are dropped and
  regenerated so they pass through the normal pipeline), fuzz targets
  keep their corpora (targets left in `error` are rebuilt and retried),
  variant work is rebuilt from the database. A function that finished
  with one failed lens reruns only that lens (`function_lens_progress`).
- Starting without `--resume` moves an existing database aside instead
  of deleting it.
- A progress line every `logging.progress_interval_seconds`, mirrored in
  the status file, keeps a running scan observable without reading the
  database; a reproduced crash is printed at once, unwrapped, with its
  reproduce command.

---

## Storage

SQLite, single file, WAL mode. The scan makes many small writes; on the
dedicated-machine setup the database lives on tmpfs with periodic
snapshots to disk, which trades at most `snapshot_interval_seconds` of
progress for not paying fsync on every write. With `--workdir` it is an
ordinary file, which is fine for anything but very large scans.

Schema changes are versioned with `PRAGMA user_version`; a database from
the previous version is migrated in place when opened.

---

## Language and deployment choices

- **Python** for the orchestrator: the bottleneck is inference and
  fuzzing, both outside the interpreter, and tree-sitter, NetworkX and
  SQLite are all first-class there.
- **No model-server lock-in.** The scanner originally required Ollama.
  It now needs only an HTTP endpoint, because which local server and
  model are best changes faster than this code should.
- **No Docker requirement.** The scanner runs from a venv. Running the
  whole thing inside a container or VM is a reasonable way to scan code
  you do not trust; nothing in the design prevents it.
- **systemd unit** is provided for the dedicated-machine setup. It does
  not manage the model server.

---

## Risk scoring

Functions are scored 0-100 (additive, capped):

| Factor | Points | Why |
|---|---|---|
| Handles untrusted input | 25 | attack surface |
| Dangerous APIs | 20 | strcpy, system, eval, deserialisation |
| Network/database I/O | 15 | usually carries untrusted data |
| Auth/crypto operations | 15 | high value if wrong |
| High in-degree (10+ callers) | 10 | a bug here affects more code |
| Has SAST findings | 10 | already flagged |
| Large (500+ tokens) | 5 | more surface |

`priority` = that score plus ordering-only bonuses: reachable from an
input source (15), parser-like (15), changed in git within
`recent_days` (10). The weights are configurable and are judgement, not
fitted values.

---

## Call graph resolution

The call graph is built from call names found by tree-sitter. A name
with several definitions is resolved to one in the same file
(confidence 1.0), else the same directory (0.7), else the first match
(0.3); the confidence is stored on the edge. For C, `cflow` edges are
added after extraction. Function pointers, virtual dispatch and
reflection are not resolved; the graph under-approximates there, which
costs context and grouping quality but not correctness of findings.

---

## What this is not

- **Not a CI scanner.** It is slow by design.
- **Not whole-program reasoning.** Analysis is per function, call chain
  and module.
- **Not a replacement for an auditor.** The top tier is evidence a human
  can check in a minute; everything below it is a ranked queue for
  review.
- **Not an exploitation tool.** Reproducers are crashing inputs and
  sanitizer reports. Nothing here assesses or builds exploitability.
- **Not distributed.** One machine.

---

## Things a maintainer should know are weak

- No real model has been through it. Prompt wording, the harness-writing
  loop and the triage prompt are first drafts validated only against a
  scripted fake. The fuzzing lane, by contrast, has been run on real
  projects (openssh-portable, c-ares, i2pd; see README, "Validated on
  real code").
- The fuzz scheduler is simple, and measured only at the scale of one
  45-minute two-lane scan.
- `auto` builds need generated headers or a config.h from a real build
  system; `fuzzing.build.setup_commands` runs that step first (a
  configure, a cmake) even in auto mode, after which the closure can
  compile. For openssh and i2pd, recipe mode (the project's own build)
  is more reliable; auto is a fallback.
- The stack hash is coarse by design; report-level clustering is
  coarser still.
- Token estimates are characters / 4.
- Several old config keys are accepted and ignored
  (`config.LEGACY_KEYS`).
