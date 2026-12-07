"""
lane.py - The fuzzing lane: a CPU-side scheduler that runs next to the
LLM passes and trades work with them.

WHY A SECOND LANE
    LLM analysis is bound by the GPU; while it runs, nearly every CPU
    core is idle. A fuzzer needs nothing but CPU, and what it finds is
    the one kind of result nobody has to take on trust: an input that
    crashes the target under AddressSanitizer. So fuzzing does not wait
    for analysis to finish - it starts when Phase B starts and runs for
    as long as analysis does.

WHAT FLOWS BETWEEN THE LANES

    LLM -> fuzz
      * harnesses for the highest-risk parsers (model-written, with a
        compile-fix loop), plus seeds and dictionary tokens
      * HYPOTHESES: every memory-safety finding on a C/C++ function
        becomes a fuzz job aimed at it - a harness for that function and
        inputs the model expects to trigger the bug. Those inputs are
        run first, directly: a finding can be confirmed seconds after it
        was made.

    fuzz -> LLM
      * every reproduced crash goes back for root-cause analysis and
        HARNESS-FAULT TRIAGE: did the harness call the target the way
        real callers do? A crash caused by a bad harness is recorded and
        never reported as a bug.
      * a confirmed crash raises the evidence tier of the LLM findings
        on the same function, and triggers variant analysis.

SCHEDULING
    `workers` jobs run at once (default: CPU count - 2). A job is one of
      prepare  build a target (existing harness, or ask the model)
      seeds    turn a hypothesis into inputs and run them
      fuzz     one time slice of libFuzzer on a ready target
    Targets that have never run go first, then by priority. After a
    slice a target is `ready` again (still finding coverage), `plateau`
    (nothing new for plateau_seconds - retired, its CPU goes elsewhere),
    `saturated` (one shallow crash keeps stopping it) or `exhausted`
    (used its max_seconds_per_target).

    When the LLM lane finishes the lane DRAINS: every target that has
    not had a slice yet gets one, then the lane stops.

STATE
    Everything is in the database (fuzz_targets, fuzz_crashes) and under
    fuzzing.scratch_dir/targets/<name>/, so an interrupted scan resumes
    with its harnesses, corpora and crashes intact.
"""

from __future__ import annotations
import asyncio
import json
import logging
import os
import re
import shlex
import shutil
import sqlite3
import time
from typing import Callable, Optional

import networkx as nx

from scanner.config import Config
from scanner.context import ContextBuilder, prompt_budget, estimate_tokens
from scanner.evidence import (
    TIER_CRASH, TIER_EXECUTED, cwe_family, families_compatible, raise_tier,
    SEVERITY_RANK,
)
from scanner.fuzz.build import Builder
from scanner.fuzz.harness import (
    HarnessProposal, discover_existing_harnesses, find_repo_samples,
    harness_assets, harness_calls, harvest_dictionary, parse_harness_response,
    pick_candidates, read_dictionary_files, write_dictionary, decode_token,
)
from scanner.fuzz.runner import ARTIFACT_PREFIXES, FuzzRunner
from scanner.fuzz.sanitizer import (
    NON_FAULT_BUG_TYPES, RESOURCE_BUG_TYPES, SanitizerReport, classify, classify_frames, describe,
    relative_frame_file, rule_triage, stack_hash,
)
from scanner.fuzz.toolchain import FuzzCapabilities, runtime_environment
from scanner.llm_client import LLMRouter, LLMUnavailableError, call_failed
from scanner.prompts.system_prompts import (
    CRASH_TRIAGE, CRASH_TRIAGE_MINIMAL, HARNESS_FIX, HARNESS_WRITER,
    HYPOTHESIS_SEEDS,
)
from scanner.prompts.user_prompts import (
    build_crash_triage_prompt, build_harness_fix_prompt, build_harness_prompt,
    build_hypothesis_seeds_prompt,
)


logger = logging.getLogger(__name__)

# CWE families a sanitizer can confirm. Findings in other families
# (crypto misuse, auth logic, ...) are not turned into fuzz hypotheses.
FUZZABLE_FAMILIES = (
    "memory-bounds", "memory-lifetime", "null-deref", "integer",
    "uninitialized", "type-confusion",
)

# At most this many new crash inputs are examined per slice. libFuzzer
# stops a slice after runner.CRASH_SATURATION crashes, but timeouts and
# OOMs do not stop it, and each of those takes a full input timeout to
# re-run. Crash inputs are examined before them, so what the cap drops
# is the class that is not reported by default.
MAX_ARTIFACTS_PER_SLICE = 40

# A stack that did not reproduce reliably is examined again when it
# turns up again, at most this many times in all.
MAX_FLAKY_RETRIES = 3

# Statuses in which a target has a usable binary.
_BUILT = ("ready", "plateau", "saturated", "exhausted")

_SAFE_NAME = re.compile(r'[^A-Za-z0-9_]+')


class FuzzLane:
    def __init__(
        self,
        config: Config,
        db: sqlite3.Connection,
        G: nx.DiGraph,
        caps: FuzzCapabilities,
        llm: Optional[LLMRouter],
        context_builder: Optional[ContextBuilder] = None,
        deadline: Optional[float] = None,
    ):
        assert caps.enabled and caps.sandbox is not None
        self.config = config
        self.cfg = config.fuzzing
        self.db = db
        self.G = G
        self.caps = caps
        self.sandbox = caps.sandbox
        self.llm = llm
        self.repo_root = config.target.repo_root
        self.scratch = self.cfg.scratch_dir
        self.context_builder = context_builder or ContextBuilder(db, G, self.repo_root)
        self.deadline = deadline          # time.time() after which no new slices start

        self.builder = Builder(self.cfg, self.sandbox, self.repo_root, db)
        self.runner = FuzzRunner(
            self.cfg, self.sandbox, runtime_environment(self.cfg, caps.symbolizer))

        self._workers: list[asyncio.Task] = []
        self._running: set[int] = set()
        # Jobs that mostly wait for the model: building a model-written
        # harness (harness writing, compile fixes) and hypothesis seeds.
        # Capped, because each holds a worker - a core - idle while it
        # queues behind the LLM lane for the same server slots, and
        # more of them would only take a larger share of those slots.
        # A project harness needs no model and builds whenever a worker
        # is free.
        self._model_jobs: set[int] = set()
        self._max_model_jobs = max(1, min(2, self.cfg.effective_workers))
        self._seed_jobs: dict[int, list[int]] = {}      # target id -> finding ids
        # Built targets with crash inputs on disk that were never
        # processed (an interrupted scan, a processing error): each gets
        # one job that runs them through the normal crash pipeline.
        self._artifact_jobs: set[int] = set()
        self._startup_task: Optional[asyncio.Task] = None
        # Stack hashes of crashes being processed right now (see
        # _is_duplicate_stack).
        self._stacks_in_flight: set[str] = set()
        self._wake = asyncio.Event()
        self._ready = asyncio.Event()
        self._draining = False
        self._stop = False
        self._llm_down = False
        self.failed_reason = ""

        # Called with the id of each finding the lane confirms by crash.
        self.on_confirmed: list[Callable[[int], None]] = []

        self.stats = {
            "targets_planned": 0, "targets_built": 0, "build_failures": 0,
            "slices": 0, "fuzz_seconds": 0.0, "crashes_reproduced": 0,
            "crashes_flaky": 0, "crashes_harness_fault": 0,
            "crashes_duplicate": 0, "crashes_ignored": 0,
            "hypotheses_received": 0, "hypotheses_confirmed": 0,
            "seed_checks": 0,
        }

    # ══ Lifecycle ════════════════════════════════════════════

    async def start(self) -> None:
        """Plan targets and start the workers. Returns immediately."""
        self.sandbox.make_writable_dir(self.scratch)
        self.sandbox.make_writable_dir(os.path.join(self.scratch, "targets"))
        self._plan_targets()
        self._find_leftover_crash_inputs()
        self._startup_task = asyncio.create_task(self._startup())
        for index in range(self.cfg.effective_workers):
            self._workers.append(asyncio.create_task(self._worker(index)))
        logger.info(
            "Fuzzing lane started: %d workers, %d targets planned (%s)",
            self.cfg.effective_workers, self.stats["targets_planned"],
            self._target_breakdown(),
        )

    async def _startup(self) -> None:
        """Recipe-mode project build; runs while LLM analysis starts."""
        try:
            ok = await self.builder.prepare(self.scratch)
        except Exception as e:      # never let a build problem kill the scan
            ok = False
            self.builder.prepare_error = f"{type(e).__name__}: {e}"
        if ok:
            harnesses = [os.path.join(self.builder.source_root, r[0]) for r in
                         self.db.execute("SELECT source_path FROM fuzz_targets "
                                         "WHERE kind = 'existing'")]
            unclaimed = self.builder.unclaimed_fuzzers(harnesses)
            if unclaimed:
                logger.warning(
                    "Fuzz build: %d executable(s) in $OUT (%s) are not named "
                    "after any harness source in the repository and are not "
                    "used: %s", len(unclaimed), self.builder.out_dir,
                    ", ".join(unclaimed[:10]))
        if not ok:
            self.failed_reason = self.builder.prepare_error
            logger.error(
                "Fuzzing lane disabled: the build recipe failed. The scan "
                "continues LLM-only.\n%s", self.failed_reason)
            self.db.execute(
                "UPDATE fuzz_targets SET status = 'build_failed', "
                "error_message = 'build recipe failed' WHERE status = 'pending'")
            self.db.commit()
        self._ready.set()
        self._wake.set()

    async def finish(self) -> dict:
        """
        Called when the LLM lane is done: give every target that has not
        run yet its first slice, then stop. Returns the lane's stats.
        """
        self._draining = True
        self._wake.set()
        if self._workers:
            await asyncio.gather(*self._workers, return_exceptions=True)
        self._workers = []
        return self.summary()

    async def run_until_idle(self) -> dict:
        """
        Fuzz-only mode: run until every target is retired (plateau,
        saturated, exhausted, failed) or the deadline passes.
        """
        while not self._stop:
            if self.deadline and time.time() >= self.deadline:
                break
            if self._ready.is_set() and not self._running and self._pick(peek=True) is None:
                break
            await asyncio.sleep(1)
        return await self.stop()

    async def stop(self) -> dict:
        """Stop now: cancel workers, which kills their subprocesses."""
        self._stop = True
        self._wake.set()
        tasks = list(self._workers)
        if self._startup_task is not None and not self._startup_task.done():
            # A recipe build may still be running; its subprocess dies
            # with the task (Sandbox.run kills the process group).
            tasks.append(self._startup_task)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._workers = []
        self.db.execute(
            "UPDATE fuzz_targets SET status = 'ready' WHERE status = 'running'")
        self.db.execute(
            "UPDATE fuzz_targets SET status = 'pending' WHERE status = 'building'")
        self.db.commit()
        return self.summary()

    def summary(self) -> dict:
        out = dict(self.stats)
        out["fuzz_seconds"] = round(out["fuzz_seconds"], 1)
        out["targets"] = self._target_breakdown()
        if self.failed_reason:
            out["failed_reason"] = self.failed_reason[:300]
        return out

    def _target_breakdown(self) -> dict:
        return {
            f"{kind}/{status}": count
            for kind, status, count in self.db.execute(
                "SELECT kind, status, COUNT(*) FROM fuzz_targets GROUP BY kind, status")
        }

    # ══ Planning ═════════════════════════════════════════════

    def _plan_targets(self) -> None:
        """
        Register targets: harnesses already in the repository, then the
        best candidates for model-written ones. Idempotent (names are
        unique), so a resumed scan keeps its targets and their progress.
        """
        covered: set[str] = set()
        if self.cfg.use_existing_harnesses:
            scratch = os.path.realpath(self.scratch).rstrip('/') + '/'
            for harness in discover_existing_harnesses(self.repo_root):
                if os.path.realpath(os.path.join(self.repo_root, harness.path)) \
                        .startswith(scratch):
                    # The scanner's own model-written harnesses, when the
                    # scratch directory is inside the repository: they
                    # must never be trusted as the project's harnesses.
                    continue
                covered |= harness_calls([os.path.join(self.repo_root, harness.path)])
                name = "repo_" + _SAFE_NAME.sub('_', os.path.splitext(harness.path)[0])[-80:]
                self._insert_target(
                    kind="existing", name=name, function_id=None,
                    source_path=harness.path, language=harness.language,
                    # Project-written harnesses are the best bet: first.
                    priority=1000.0,
                )
        if self.cfg.generate_harnesses and self.llm is not None:
            # Functions the project's harnesses already drive are not
            # given a second, model-written harness.
            for function_id, score in pick_candidates(
                    self.db, self.cfg.max_generated_targets, covered=covered):
                row = self.db.execute(
                    "SELECT f.name, fi.language FROM functions f "
                    "JOIN files fi ON f.file_id = fi.id WHERE f.id = ?",
                    (function_id,)).fetchone()
                name = f"gen_{_SAFE_NAME.sub('_', row[0])[:60]}_{function_id}"
                self._insert_target(
                    kind="generated", name=name, function_id=function_id,
                    source_path=None, language=row[1], priority=score)
        self.db.commit()
        self.stats["targets_planned"] = self.db.execute(
            "SELECT COUNT(*) FROM fuzz_targets").fetchone()[0]

    def _insert_target(self, *, kind: str, name: str, function_id: Optional[int],
                       source_path: Optional[str], language: str,
                       priority: float, hypothesis_ids: Optional[list[int]] = None,
                       ) -> Optional[int]:
        work_dir = os.path.join(self.scratch, "targets", name)
        cursor = self.db.execute(
            """
            INSERT OR IGNORE INTO fuzz_targets
                (kind, name, function_id, source_path, language, priority,
                 hypothesis_ids, work_dir)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (kind, name, function_id, source_path, language, priority,
             json.dumps(hypothesis_ids or []), work_dir),
        )
        return cursor.lastrowid if cursor.rowcount else None

    # ══ Hypotheses from the LLM lane ═════════════════════════

    def submit_hypothesis(self, finding_id: int) -> bool:
        """
        Offer an LLM finding to the lane as something to confirm by
        execution. Cheap and non-blocking; returns True if accepted.

        Accepted: findings on a C/C++ function whose CWE family a
        sanitizer can observe. The finding is attached to the fuzz
        target for that function (one is created if needed, within
        max_hypothesis_targets).
        """
        if not self.cfg.hypotheses or self.llm is None or self._stop or self.failed_reason:
            return False
        row = self.db.execute(
            """
            SELECT lf.function_id, lf.cwe, f.name, f.priority, fi.language, fi.path
            FROM llm_findings lf
            JOIN functions f ON lf.function_id = f.id
            JOIN files fi ON f.file_id = fi.id
            WHERE lf.id = ? AND lf.origin != 'fuzz'
            """,
            (finding_id,),
        ).fetchone()
        if row is None:
            return False
        function_id, cwe, name, priority, language, path = row
        if language not in ("c", "cpp") or cwe_family(cwe) not in FUZZABLE_FAMILIES:
            return False
        self.stats["hypotheses_received"] += 1
        target = self.db.execute(
            "SELECT id, status, hypothesis_ids FROM fuzz_targets "
            "WHERE function_id = ? ORDER BY id LIMIT 1", (function_id,)
        ).fetchone()
        if target is not None:
            target_id, status, ids_json = target
            ids = json.loads(ids_json or "[]")
            if finding_id not in ids:
                ids.append(finding_id)
                self.db.execute(
                    "UPDATE fuzz_targets SET hypothesis_ids = ? WHERE id = ?",
                    (json.dumps(ids), target_id))
            if status in _BUILT or status == "running":
                self._seed_jobs.setdefault(target_id, []).append(finding_id)
            # status 'pending'/'building': the harness prompt will carry it.
        else:
            existing = self.db.execute(
                "SELECT COUNT(*) FROM fuzz_targets WHERE kind = 'hypothesis'"
            ).fetchone()[0]
            if existing >= self.cfg.max_hypothesis_targets:
                return False
            self._insert_target(
                kind="hypothesis",
                name=f"hyp_{_SAFE_NAME.sub('_', name)[:60]}_{function_id}",
                function_id=function_id, source_path=None, language=language,
                # A function the model believes is buggy outranks one that
                # merely looks risky.
                priority=500.0 + float(priority or 0),
                hypothesis_ids=[finding_id],
            )
            self.stats["targets_planned"] += 1
        self.db.commit()
        self._wake.set()
        return True

    # ══ Scheduling ═══════════════════════════════════════════

    def _pick(self, peek: bool = False) -> Optional[tuple[str, int]]:
        """
        Choose the next job. Synchronous on purpose: no await between
        choosing a target and marking it running, so two workers can
        never take the same one.
        """
        if self._stop or self.failed_reason:
            return None
        past_deadline = bool(self.deadline and time.time() >= self.deadline)

        model_slot_free = len(self._model_jobs) < self._max_model_jobs

        # 1. Hypothesis seeds for an idle, built target: seconds of work
        #    that can confirm a finding outright.
        for target_id in list(self._seed_jobs) if model_slot_free else ():
            if target_id in self._running or not self._seed_jobs[target_id]:
                continue
            status = self.db.execute(
                "SELECT status FROM fuzz_targets WHERE id = ?", (target_id,)
            ).fetchone()
            if status and status[0] in _BUILT:
                return self._take("seeds", target_id, peek, model_job=True)

        # 1b. Crash inputs left unprocessed by an earlier run.
        for target_id in sorted(self._artifact_jobs):
            if target_id in self._running:
                continue
            status = self.db.execute(
                "SELECT status FROM fuzz_targets WHERE id = ?", (target_id,)
            ).fetchone()
            if status and status[0] in _BUILT:
                return self._take("artifacts", target_id, peek)
            if status is None or status[0] not in ("pending", "building"):
                # Not built and never going to be: nothing can run them.
                self._artifact_jobs.discard(target_id)

        # 2. Build something (a model-written harness only if a model job
        #    slot is free).
        if not past_deadline:
            for target_id, kind in self.db.execute(
                "SELECT id, kind FROM fuzz_targets WHERE status = 'pending' "
                "ORDER BY priority DESC, id"
            ).fetchall():
                if target_id in self._running:
                    continue
                model_job = kind != "existing"
                if model_job and (self.llm is None or self._llm_down
                                  or not model_slot_free):
                    continue
                return self._take("prepare", target_id, peek, model_job)

        # 3. Fuzz: never-run targets first, then by priority, then the
        #    one that has had the least time.
        if not past_deadline:
            for target_id, slices in self.db.execute(
                "SELECT id, slices FROM fuzz_targets WHERE status = 'ready' "
                "ORDER BY (slices > 0), priority DESC, fuzz_seconds, id"
            ).fetchall():
                if target_id in self._running:
                    continue
                if self._draining and slices > 0:
                    continue
                return self._take("fuzz", target_id, peek)
        return None

    def _take(self, kind: str, target_id: int, peek: bool,
              model_job: bool = False) -> tuple[str, int]:
        if not peek:
            self._running.add(target_id)
            if model_job:
                self._model_jobs.add(target_id)
        return kind, target_id

    def _nothing_left(self) -> bool:
        """During draining: is there no job now and none that can appear?"""
        return not self._running and self._pick(peek=True) is None

    async def _worker(self, index: int) -> None:
        await self._ready.wait()
        while not self._stop:
            job = self._pick()
            if job is None:
                if self._draining and self._nothing_left():
                    return
                if self.failed_reason:
                    return
                self._wake.clear()
                try:
                    await asyncio.wait_for(self._wake.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    pass
                continue
            kind, target_id = job
            try:
                if kind == "prepare":
                    await self._prepare(target_id)
                elif kind == "seeds":
                    await self._run_hypothesis_seeds(target_id)
                elif kind == "artifacts":
                    await self._process_leftovers(target_id)
                else:
                    await self._fuzz(target_id)
            except asyncio.CancelledError:
                raise
            except LLMUnavailableError as e:
                # The LLM lane will stop the scan; meanwhile only jobs
                # that need no model are scheduled.
                self._llm_down = True
                logger.warning("Fuzzing lane: model unavailable (%s)", e)
                if kind == "prepare":
                    self._set_target(target_id, status="pending")
                elif kind == "fuzz":
                    self._set_target(target_id, status="ready")
                # A seeds job leaves the target's status alone: it may be
                # plateau/exhausted and must not be revived by this.
            except Exception as e:
                logger.exception("Fuzz job %s on target %s failed", kind, target_id)
                if kind in ("prepare", "fuzz"):
                    self._set_target(
                        target_id, status="error",
                        error_message=f"{type(e).__name__}: {e}"[:500])
            finally:
                self._running.discard(target_id)
                self._model_jobs.discard(target_id)
                self.db.commit()
                self._wake.set()

    # ══ Small DB helpers ═════════════════════════════════════

    def _target(self, target_id: int) -> dict:
        row = self.db.execute(
            "SELECT * FROM fuzz_targets WHERE id = ?", (target_id,)).fetchone()
        keys = [d[1] for d in self.db.execute("PRAGMA table_info(fuzz_targets)")]
        return dict(zip(keys, row))

    def _set_target(self, target_id: int, **fields) -> None:
        assignments = ", ".join(f"{name} = ?" for name in fields)
        self.db.execute(
            f"UPDATE fuzz_targets SET {assignments}, updated_at = datetime('now') "
            f"WHERE id = ?", (*fields.values(), target_id))

    def _function(self, function_id: Optional[int]) -> Optional[dict]:
        if function_id is None:
            return None
        row = self.db.execute(
            """
            SELECT f.id, f.name, f.class_name, f.params, f.body, f.start_line,
                   f.end_line, f.token_count, fi.path, fi.language
            FROM functions f JOIN files fi ON f.file_id = fi.id WHERE f.id = ?
            """,
            (function_id,),
        ).fetchone()
        if row is None:
            return None
        keys = ("id", "name", "class_name", "params", "body", "start_line",
                "end_line", "token_count", "file_path", "language")
        return dict(zip(keys, row))

    def _hypothesis(self, finding_id: int) -> Optional[dict]:
        row = self.db.execute(
            "SELECT id, cwe, severity, description, exploitation_scenario, "
            "evidence, raw_llm_response, function_id FROM llm_findings WHERE id = ?",
            (finding_id,)).fetchone()
        if row is None:
            return None
        trigger = ""
        try:
            trigger = str(json.loads(row[6] or "{}").get("trigger") or "")
        except (json.JSONDecodeError, AttributeError):
            pass
        return {
            "id": row[0], "cwe": row[1], "severity": row[2],
            "description": row[3], "exploitation_scenario": row[4],
            "vulnerable_code": row[5], "trigger": trigger,
            "function_id": row[7],
        }

    def _context_budget(self, role: str, body_tokens: int) -> int:
        """Context tokens available for a fuzz-lane prompt to `role`."""
        if self.llm is None or not self.config.analysis.rich_context:
            return 0
        client = self.llm.client(role)
        sampling = self.config.llm.get_sampling(
            "harness" if role == "harness" else "judge")
        budget = prompt_budget(
            client.context_window(), sampling.num_predict,
            estimate_tokens(HARNESS_WRITER), self.config.analysis.max_context_tokens)
        return max(0, budget - body_tokens - 1500)

    # ══ Job: prepare (build a target) ════════════════════════

    async def _prepare(self, target_id: int) -> None:
        target = self._target(target_id)
        work_dir = target["work_dir"]
        self.sandbox.make_writable_dir(work_dir)
        self._set_target(target_id, status="building")
        self.db.commit()

        if target["kind"] == "existing":
            built = await self._build_existing(target)
        else:
            built = await self._build_generated(target)

        if not built:
            self.stats["build_failures"] += 1
            return
        self.stats["targets_built"] += 1
        self._set_target(target_id, status="ready")
        self.db.commit()
        logger.info("[fuzz] %s: built, ready to fuzz", target["name"])

        # Smoke run on the trivial inputs and the seeds. For a model-
        # written harness this is where a harness that crashes on its own
        # shows up, before it wastes a fuzzing slice - and it gets one
        # chance to be repaired with the sanitizer report as feedback.
        await self._check_inputs(
            target_id, self._seed_files(work_dir, include_trivial=True),
            origin="seed")
        refreshed = self._target(target_id)
        if refreshed["status"] == "harness_fault" and target["kind"] != "existing":
            fault = self.db.execute(
                "SELECT sanitizer_report, triage_reasoning FROM fuzz_crashes "
                "WHERE target_id = ? AND status = 'harness_fault' "
                "ORDER BY id DESC LIMIT 1", (target_id,)).fetchone()
            logger.info("[fuzz] %s: harness crashed on its own; asking for a repair",
                        target["name"])
            self._set_target(target_id, status="building")
            repaired = await self._build_generated(
                refreshed, runtime_fault=(fault[0] or "", fault[1] or "") if fault else None)
            if repaired:
                self._set_target(target_id, status="ready", error_message=None)
                self.db.commit()
                await self._check_inputs(
                    target_id, self._seed_files(work_dir, include_trivial=True),
                    origin="seed")
            else:
                self._set_target(
                    target_id, status="harness_fault",
                    error_message="harness crashed on its own and could not be repaired")

    def _default_sources(self, func: dict) -> list[str]:
        """
        Project files compiled with a generated harness without being
        asked for. Auto mode: the file holding the target function.
        Recipe mode: none - the function is already in the project's
        own instrumented build that the harness links against.
        """
        return [] if self.cfg.build.mode == "recipe" else [func["file_path"]]

    async def _build_existing(self, target: dict) -> bool:
        work_dir = target["work_dir"]
        harness_path = os.path.join(self.builder.source_root, target["source_path"])
        result = await self.builder.build(
            work_dir, harness_path, target["language"], sources=[])
        self._set_target(
            target["id"], build_attempts=target["build_attempts"] + 1,
            build_command=f"sh {result.script}" if result.script else None)
        if not result.ok:
            self._set_target(
                target["id"], status="build_failed",
                error_message=_tail(result.output, 1500))
            first_error = next(
                (line.strip() for line in result.output.splitlines()
                 if re.search(r'\berror\b|undefined reference|undefined symbol', line)),
                _tail(result.output, 200).strip())
            logger.warning(
                "[fuzz] existing harness %s did not build in %s mode: %s\n"
                "  build script: %s\n  %s",
                target["source_path"], self.cfg.build.mode, first_error[:300],
                result.script or "?",
                "Try the build alone with --test-build. "
                + ("" if self.cfg.build.mode == "recipe" else
                   "Project harnesses usually need a fuzzing.build recipe "
                   "(README 'Fuzz builds')."))
            return False

        # Seeds and dictionary shipped with the harness: by the OSS-Fuzz
        # naming conventions next to it, and in $OUT when the recipe
        # built the fuzzer.
        repo_harness = os.path.join(self.repo_root, target["source_path"])
        seed_dirs, dict_files = harness_assets(repo_harness)
        out_corpus, out_dict = self.builder.out_assets(harness_path)
        if out_dict:
            dict_files = [*dict_files, out_dict]
        seed_dir = os.path.join(work_dir, "seeds")
        self.sandbox.make_writable_dir(seed_dir)
        copied = 0
        for directory in seed_dirs:
            copied += _copy_seed_files(directory, seed_dir, limit=500 - copied)
        if out_corpus:
            copied += _extract_seed_zip(out_corpus, seed_dir, limit=500 - copied)
        if not copied:
            # No corpus of its own: sample inputs shipped with the project
            # (test vectors, testdata/ - for openssh-portable the keys
            # next to its fuzzers), nearest to the harness first.
            samples = find_repo_samples(os.path.dirname(repo_harness), limit=500)
            samples += [p for p in find_repo_samples(self.repo_root, limit=500)
                        if p not in samples]
            for index, sample in enumerate(samples[:500]):
                try:
                    shutil.copyfile(sample, os.path.join(seed_dir, f"repo_{index:03d}"))
                    copied += 1
                except OSError:
                    pass
        write_dictionary(os.path.join(work_dir, "fuzz.dict"),
                         read_dictionary_files(dict_files))
        self.sandbox.give(work_dir)
        logger.info("[fuzz] %s: %s; %d seed input(s)", target["name"],
                    result.output if self.builder.prebuilt_fuzzer(harness_path)
                    else "harness compiled", copied)
        return True

    async def _build_generated(
        self, target: dict,
        runtime_fault: Optional[tuple[str, str]] = None,
    ) -> bool:
        """
        Model-written harness with a bounded compile-fix loop.

        A harness left on disk by an earlier run is rebuilt as-is first;
        only if that fails (or there is none) is the model asked.

        runtime_fault: (sanitizer report, triage reasoning) when the
            previous harness built but crashed through its own fault;
            the model is shown both and asked for a corrected harness.
        """
        work_dir = target["work_dir"]
        func = self._function(target["function_id"])
        if func is None:
            self._set_target(target["id"], status="build_failed",
                             error_message="target function no longer in database")
            return False
        language = func["language"]

        for extension, lang in ((".c", "c"), (".cpp", "cpp")):
            previous = os.path.join(work_dir, "harness" + extension)
            if os.path.isfile(previous) and runtime_fault is None:
                sources = self._load_meta(work_dir).get(
                    "sources", self._default_sources(func))
                result = await self.builder.build(work_dir, previous, lang, sources)
                if result.ok:
                    self._set_target(target["id"], language=lang,
                                     build_command=f"sh {result.script}")
                    return True

        if self.llm is None or self._llm_down:
            self._set_target(target["id"], status="pending")
            return False

        hypotheses = [
            h for h in (self._hypothesis(fid) for fid in
                        json.loads(target["hypothesis_ids"] or "[]")) if h
        ]
        hypothesis = max(
            hypotheses, key=lambda h: SEVERITY_RANK.get(h["severity"] or "", 0),
            default=None)

        context = None
        budget = self._context_budget("harness", func["token_count"])
        if budget:
            context = self.context_builder.for_function(func["id"], budget)
        base_prompt = build_harness_prompt(
            func=func, file_path=func["file_path"], language=language,
            build_info=self.builder.describe_for_prompt(),
            context=context, hypothesis=hypothesis,
        )

        client = self.llm.client("harness")
        sampling = self.config.llm.get_sampling("harness")
        system_prompt = HARNESS_WRITER
        user_prompt = base_prompt
        attempts = self.cfg.build.max_fix_attempts + 1
        last_output = ""

        if runtime_fault is not None:
            try:
                with open(self._harness_file(target), "r", errors="replace") as f:
                    faulty_source = f.read()
            except OSError:
                faulty_source = ""
            user_prompt = base_prompt + (
                "\n\n## Your previous harness was faulty\n"
                "It built, but crashed because of a bug in the harness "
                "itself, not in the target. Write a corrected harness.\n\n"
                f"### Review\n{runtime_fault[1][:1500]}\n\n"
                f"### Sanitizer report\n```\n{runtime_fault[0][:4000]}\n```\n\n"
                f"### The faulty harness\n```{language}\n{faulty_source[:8000]}\n```"
            )
            base_prompt = user_prompt
            attempts = 2

        for attempt in range(1, attempts + 1):
            reply = await client.analyze(
                system_prompt=system_prompt, user_prompt=user_prompt,
                sampling=sampling, force_json=False,
                debug_tag=f"fuzz/harness/{target['name']}_try{attempt}",
            )
            self._set_target(target["id"], build_attempts=attempt)
            proposal = None if call_failed(reply) else parse_harness_response(
                reply.get("raw", ""), default_language=language)
            if proposal is None:
                last_output = (
                    "The reply contained no fenced code block defining "
                    "LLVMFuzzerTestOneInput.")
                system_prompt = HARNESS_WRITER + "\n\n" + HARNESS_FIX
                user_prompt = base_prompt + "\n\n## Problem with your last reply\n" + last_output
                continue

            harness_path = os.path.join(
                work_dir, "harness.cpp" if proposal.language == "cpp" else "harness.c")
            for stale in ("harness.c", "harness.cpp"):
                stale_path = os.path.join(work_dir, stale)
                if os.path.exists(stale_path):
                    os.remove(stale_path)
            with open(harness_path, "w") as f:
                f.write(proposal.source)

            sources = list(dict.fromkeys(
                [*self._default_sources(func), *proposal.extra_sources]))
            result = await self.builder.build(
                work_dir, harness_path, proposal.language, sources)
            if result.ok:
                self._save_proposal(work_dir, proposal, result.sources, func)
                self._set_target(target["id"], language=proposal.language,
                                 build_command=f"sh {result.script}")
                return True

            last_output = result.output
            logger.info("[fuzz] %s: harness attempt %d/%d did not build",
                        target["name"], attempt, attempts)
            system_prompt = HARNESS_WRITER + "\n\n" + HARNESS_FIX
            user_prompt = base_prompt + "\n\n" + build_harness_fix_prompt(
                proposal.source, proposal.language,
                _read_text(result.script),
                _first_errors(result.output),
            )

        self._set_target(target["id"], status="build_failed",
                         error_message=_tail(last_output, 1500))
        logger.info("[fuzz] %s: no buildable harness after %d attempts (last "
                    "build script: %s; the report lists targets that did not build)",
                    target["name"], attempts, os.path.join(work_dir, "build.sh"))
        return False

    def _save_proposal(self, work_dir: str, proposal: HarnessProposal,
                       sources: list[str], func: dict) -> None:
        """Write seeds, dictionary and build metadata next to the harness."""
        seed_dir = os.path.join(work_dir, "seeds")
        self.sandbox.make_writable_dir(seed_dir)
        for index, seed in enumerate(proposal.seeds):
            with open(os.path.join(seed_dir, f"model_{index:02d}"), "wb") as f:
                f.write(seed)
        for index, sample in enumerate(find_repo_samples(self.repo_root, limit=20)):
            try:
                shutil.copyfile(sample, os.path.join(seed_dir, f"repo_{index:02d}"))
            except OSError:
                pass

        tokens = list(proposal.dictionary)
        try:
            with open(os.path.join(self.repo_root, func["file_path"]), "r",
                      encoding="utf-8", errors="replace") as f:
                tokens += harvest_dictionary(f.read())
        except OSError:
            pass
        write_dictionary(os.path.join(work_dir, "fuzz.dict"), tokens)

        with open(os.path.join(work_dir, "meta.json"), "w") as f:
            json.dump({"sources": sources, "notes": proposal.notes,
                       "language": proposal.language}, f, indent=2)
        self.sandbox.give(work_dir)

    @staticmethod
    def _load_meta(work_dir: str) -> dict:
        try:
            with open(os.path.join(work_dir, "meta.json")) as f:
                return json.load(f)
        except (OSError, json.JSONDecodeError):
            return {}

    def _harness_file(self, target: dict) -> str:
        if target["kind"] == "existing":
            return os.path.join(self.builder.source_root, target["source_path"])
        for name in ("harness.c", "harness.cpp"):
            path = os.path.join(target["work_dir"], name)
            if os.path.isfile(path):
                return path
        return os.path.join(target["work_dir"], "harness.c")

    def _seed_files(self, work_dir: str, include_trivial: bool = False) -> list[str]:
        seed_dir = os.path.join(work_dir, "seeds")
        files = []
        if include_trivial:
            check_dir = os.path.join(work_dir, "checks")
            self.sandbox.make_writable_dir(check_dir)
            for name, data in (("empty", b""), ("one_byte", b"\x00")):
                path = os.path.join(check_dir, name)
                with open(path, "wb") as f:
                    f.write(data)
                files.append(path)
            self.sandbox.give(check_dir)
        if os.path.isdir(seed_dir):
            files += sorted(
                os.path.join(seed_dir, name) for name in os.listdir(seed_dir)
            )[:60]
        return files

    # ══ Job: hypothesis seeds ════════════════════════════════

    async def _run_hypothesis_seeds(self, target_id: int) -> None:
        """
        Ask the model for inputs that should trigger the pending
        findings on this target, and run each one. This is the fastest
        path from "the model thinks so" to "the sanitizer says so".
        """
        finding_ids = self._seed_jobs.pop(target_id, [])
        if not finding_ids or self.llm is None or self._llm_down:
            return
        target = self._target(target_id)
        func = self._function(target["function_id"])
        if func is None:
            return
        try:
            with open(self._harness_file(target), "r", errors="replace") as f:
                harness_source = f.read()
        except OSError:
            return
        work_dir = target["work_dir"]
        seed_dir = os.path.join(work_dir, "seeds")
        self.sandbox.make_writable_dir(seed_dir)

        client = self.llm.client("harness")
        for finding_id in finding_ids:
            hypothesis = self._hypothesis(finding_id)
            if hypothesis is None:
                continue
            context = None
            budget = self._context_budget(
                "harness", func["token_count"] + estimate_tokens(harness_source))
            if budget:
                context = self.context_builder.for_function(func["id"], budget)
            reply = await client.analyze(
                system_prompt=HYPOTHESIS_SEEDS,
                user_prompt=build_hypothesis_seeds_prompt(
                    hypothesis, func, func["file_path"], func["language"],
                    harness_source, context),
                sampling=self.config.llm.get_sampling("harness"),
                force_json=True,
                debug_tag=f"fuzz/seeds/{target['name']}_finding{finding_id}",
                minimal_system_prompt=HYPOTHESIS_SEEDS,
            )
            if call_failed(reply):
                continue
            paths = []
            seeds = reply.get("seeds") if isinstance(reply.get("seeds"), list) else []
            for index, seed in enumerate(seeds[:16]):
                if not isinstance(seed, str):
                    continue
                path = os.path.join(seed_dir, f"hyp{finding_id}_{index:02d}")
                with open(path, "wb") as f:
                    f.write(decode_token(seed))
                paths.append(path)
            self.sandbox.give(seed_dir)
            await self._check_inputs(target_id, paths, origin=f"hypothesis:{finding_id}")

    async def _check_inputs(self, target_id: int, paths: list[str], origin: str) -> None:
        """Run inputs one at a time; send any that crash through triage."""
        target = self._target(target_id)
        for path in paths:
            if self._stop:
                return
            self.stats["seed_checks"] += 1
            _, report = await self.runner.run_input(target["work_dir"], path)
            if report.crashed:
                classify_frames(report, self.builder.target_roots(),
                                [self._harness_file(target)])
                await self._process_crash_input(
                    target_id, path, origin=origin, first_run=report)

    # ══ Job: leftover crash inputs ═══════════════════════════

    @staticmethod
    def _pending_artifacts(work_dir: str) -> list[str]:
        directory = os.path.join(work_dir or "", "artifacts")
        try:
            names = os.listdir(directory)
        except OSError:
            return []
        return sorted(os.path.join(directory, name) for name in names
                      if name.startswith(ARTIFACT_PREFIXES))

    def _find_leftover_crash_inputs(self) -> None:
        """
        Crash inputs still on disk from an earlier run: libFuzzer wrote
        them, but the scan was interrupted (or processing failed) before
        they were reproduced and recorded. Every processed input is
        removed or moved, so whatever is left was never looked at.
        """
        for target_id, work_dir in self.db.execute(
                "SELECT id, work_dir FROM fuzz_targets").fetchall():
            if self._pending_artifacts(work_dir):
                self._artifact_jobs.add(target_id)
        if self._artifact_jobs:
            logger.info("Fuzzing lane: %d target(s) have unprocessed crash "
                        "inputs from an earlier run", len(self._artifact_jobs))

    async def _process_leftovers(self, target_id: int) -> None:
        self._artifact_jobs.discard(target_id)
        target = self._target(target_id)
        if not os.path.isfile(os.path.join(target["work_dir"], "fuzzer")):
            # The binary is gone (scratch cleaned): rebuild, then run them.
            self._set_target(target_id, status="pending")
            self._artifact_jobs.add(target_id)
            return
        leftovers = self._pending_artifacts(target["work_dir"])
        for artifact, first_run in await self._distinct_crash_inputs(target, leftovers):
            if self._stop:
                break
            await self._process_crash_input(
                target_id, artifact, origin="fuzz", first_run=first_run)

    # ══ Job: fuzz ════════════════════════════════════════════

    async def _fuzz(self, target_id: int) -> None:
        target = self._target(target_id)
        work_dir = target["work_dir"]
        if not os.path.isfile(os.path.join(work_dir, "fuzzer")):
            # Scratch was cleaned or the build is gone: build again.
            self._set_target(target_id, status="pending")
            return

        seconds = self.cfg.slice_seconds
        remaining_for_target = self.cfg.max_seconds_per_target - target["fuzz_seconds"]
        seconds = int(min(seconds, max(1, remaining_for_target)))
        if self.deadline:
            seconds = int(min(seconds, max(1, self.deadline - time.time())))

        self._set_target(target_id, status="running")
        self.db.commit()
        result = await self.runner.run_slice(
            work_dir, seconds,
            baseline_features=target["features"],
            dictionary=os.path.join(work_dir, "fuzz.dict"),
        )
        self.stats["slices"] += 1
        self.stats["fuzz_seconds"] += result.seconds

        new_crashes = 0
        for artifact, first_run in await self._distinct_crash_inputs(
                target, result.artifacts):
            if self._stop:
                break
            if await self._process_crash_input(
                    target_id, artifact, origin="fuzz",
                    first_run=first_run) is not None:
                new_crashes += 1

        total_seconds = target["fuzz_seconds"] + result.seconds
        if result.failed:
            status, note = "error", _tail(result.output_tail, 800)
        elif result.saturated and not new_crashes and not result.artifacts:
            # libFuzzer counted crashes but saved no input: the children
            # died without a report, e.g. the code under test calls
            # _exit() on bad input (openssh's fatal() in sshconfig_fuzz).
            status, note = "saturated", (
                "fuzzing processes keep exiting without a crash report (the "
                "code under test probably calls exit()/_exit() on bad "
                "input); fix the harness to get deeper")
        elif result.saturated and not new_crashes:
            status, note = "saturated", (
                "fuzzing keeps hitting the same shallow crash; fix it (or "
                "the harness) to get deeper")
        elif total_seconds >= self.cfg.max_seconds_per_target:
            status, note = "exhausted", None
        elif result.saturated:
            # Crash-bound, but this slice still turned up a crash not
            # seen before: another slice may turn up one more.
            status, note = "ready", None
        elif result.plateaued:
            status, note = "plateau", None
        else:
            status, note = "ready", None

        # A harness-fault verdict during this slice may have disabled
        # the target; do not resurrect it.
        current = self.db.execute(
            "SELECT status FROM fuzz_targets WHERE id = ?", (target_id,)).fetchone()[0]
        if current == "harness_fault":
            status, note = current, None

        fields = dict(
            status=status, slices=target["slices"] + 1, fuzz_seconds=total_seconds,
            coverage=max(target["coverage"], result.coverage),
            features=max(target["features"], result.features),
            executions=target["executions"] + result.executions,
        )
        if note is not None:
            fields["error_message"] = note
        self._set_target(target_id, **fields)
        logger.info(
            "[fuzz] %s: slice %d done in %.0fs - cov %d (+%d features), "
            "%d new crash input(s) -> %s",
            target["name"], target["slices"] + 1, result.seconds,
            fields["coverage"], result.new_features, len(result.artifacts), status,
        )

    # ══ Crash handling ═══════════════════════════════════════

    async def _distinct_crash_inputs(
            self, target: dict, artifacts: list[str]) -> list[tuple[str, SanitizerReport]]:
        """
        Reduce a slice's crash artifacts to one input per distinct, not
        yet known stack - the smallest one.

        A shallow bug can produce dozens of artifacts in a slice. Taking
        "the first N" of them would let it hide a second, rarer bug found
        in the same slice, so every artifact (up to a generous cap) is
        run once to learn its stack before any is processed in full. That
        run is returned with the input and counts as its first
        reproduction run.
        """
        roots = self.builder.target_roots()
        harness_file = self._harness_file(target)
        # Crashes before timeouts/OOMs/leaks; smallest inputs first: they
        # minimise best and read best.
        ordered = sorted(artifacts, key=lambda p: (
            not os.path.basename(p).startswith("crash-"), os.path.getsize(p), p))
        chosen: dict[str, tuple[str, SanitizerReport]] = {}
        for index, artifact in enumerate(ordered):
            if self._stop:
                break       # left on disk; picked up when the scan resumes
            if index >= MAX_ARTIFACTS_PER_SLICE:
                _remove(artifact)
                continue
            _, report = await self.runner.run_input(target["work_dir"], artifact)
            if not report.crashed:
                self.stats["crashes_flaky"] += 1
                _remove(artifact)
                continue
            classify_frames(report, roots, [harness_file])
            digest = stack_hash(report)
            if digest in chosen:
                self.stats["crashes_duplicate"] += 1
                _remove(artifact)
                continue
            if self._is_duplicate_stack(digest, target):
                _remove(artifact)
                continue
            chosen[digest] = (artifact, report)
        return list(chosen.values())

    def _is_duplicate_stack(self, digest: str, target: dict) -> bool:
        """
        True (and counted) if this stack is already recorded or is being
        processed right now by another target's job. Several harnesses
        often reach the same defect within seconds of each other, and
        the reproduce/minimise steps between "seen" and "stored" await.

        A recorded stack does not end the matter when the earlier verdict
        could be wrong or improved on, since a duplicate is dropped
        without a trace:
          * it was flaky: this occurrence may reproduce reliably;
          * another target's harness was blamed for it: this harness may
            reach the same target code legitimately;
          * it was reported only as an executed check (harness validity
            unknown) and this is the project's own harness, whose crash
            needs no harness review.
        """
        if digest in self._stacks_in_flight:
            self.stats["crashes_duplicate"] += 1
            return True
        known = self.db.execute(
            "SELECT id, status, target_id, triage_verdict FROM fuzz_crashes "
            "WHERE stack_hash = ?", (digest,)).fetchone()
        if known is None:
            return False
        _, status, known_target, verdict = known
        if status == "flaky":
            flaky_before = self.db.execute(
                "SELECT COUNT(*) FROM fuzz_crashes WHERE status = 'flaky' AND "
                "(stack_hash = ? OR stack_hash LIKE ? || '~%')",
                (digest, digest)).fetchone()[0]
            if flaky_before < MAX_FLAKY_RETRIES:
                return False
        if status == "harness_fault" and known_target != target["id"]:
            return False
        if status == "harness_fault" and target["kind"] != "existing":
            # This target's own harness was blamed for this stack before,
            # and it is crashing the same way again: the repaired harness
            # is still broken, and every slice would only rediscover it.
            self._set_target(
                target["id"], status="harness_fault",
                error_message="the repaired harness still crashes the same "
                              "way as the faulty one")
        if status == "reproduced" and verdict != "target_bug" \
                and target["kind"] == "existing" and known_target != target["id"]:
            return False
        self.db.execute(
            "UPDATE fuzz_crashes SET duplicate_count = duplicate_count + 1 "
            "WHERE id = ?", (known[0],))
        self.stats["crashes_duplicate"] += 1
        return True

    async def _process_crash_input(self, target_id: int, input_path: str,
                                   origin: str,
                                   first_run: Optional[SanitizerReport] = None,
                                   ) -> Optional[int]:
        """
        Process one crashing input; see _process_claimed_crash. Holds the
        claim on the input's stack hash for as long as that takes.
        first_run: the report of a run of this input already made (and
        classified) by the caller; it counts as reproduction run 1.
        """
        claimed: list[str] = []
        try:
            return await self._process_claimed_crash(
                target_id, input_path, origin, claimed, first_run)
        except (asyncio.CancelledError, LLMUnavailableError):
            raise
        except Exception:
            # One unprocessable input must not cost the target its other
            # crashes or its fuzzing time.
            logger.exception("[fuzz] could not process crash input %s", input_path)
            # A half-recorded crash would make every later occurrence of
            # the same stack look like a duplicate.
            for digest in claimed:
                self.db.execute(
                    "DELETE FROM fuzz_crashes WHERE status = 'new' AND stack_hash = ?",
                    (digest,))
                self._requeue_input(target_id, input_path, digest)
            self.db.commit()
            return None
        finally:
            self._stacks_in_flight.difference_update(claimed)

    def _requeue_input(self, target_id: int, input_path: str, digest: str) -> None:
        """
        After a processing failure, make sure the crashing input is still
        somewhere it will be looked at again: the target's artifacts/
        directory, which the next slice and a resumed scan examine. (By
        the time of the failure it may already have been moved into
        crashes/<hash>/.)
        """
        work_dir = self._target(target_id)["work_dir"]
        artifacts = os.path.join(work_dir, "artifacts")
        if os.path.dirname(os.path.abspath(input_path)) == os.path.abspath(artifacts) \
                and os.path.isfile(input_path):
            return
        source = input_path if os.path.isfile(input_path) else \
            os.path.join(work_dir, "crashes", digest, "input")
        if not os.path.isfile(source):
            return
        try:
            self.sandbox.make_writable_dir(artifacts)
            shutil.copyfile(source, os.path.join(artifacts, f"crash-retry-{digest}"))
            self.sandbox.give(artifacts)
        except OSError:
            logger.warning("[fuzz] could not keep crash input %s for a retry", source)

    async def _process_claimed_crash(self, target_id: int, input_path: str,
                                     origin: str, claimed: list[str],
                                     first_run: Optional[SanitizerReport] = None,
                                     ) -> Optional[int]:
        """
        Take one crashing input from "libFuzzer wrote a file" to either
        a reported finding or a recorded reason for not reporting it.

            reproduce N times -> dedup by stack -> minimise -> triage
              -> finding (crash_reproduced | executed_check)
               | harness_fault | flaky | ignored | duplicate

        Returns the fuzz_crashes id for a new crash, else None.
        """
        target = self._target(target_id)
        work_dir = target["work_dir"]
        harness_file = self._harness_file(target)
        roots = self.builder.target_roots()

        # ── Reproduce ────────────────────────────────────────
        runs = max(1, self.cfg.repro_runs)
        reports: list[SanitizerReport] = []
        for attempt in range(1, runs + 1):
            if attempt == 1 and first_run is not None:
                report = first_run
            else:
                _, report = await self.runner.run_input(work_dir, input_path)
            if report.crashed:
                classify_frames(report, roots, [harness_file])
                reports.append(report)
            if reports and self._not_reported(reports[0].bug_type):
                # Recorded as 'ignored' below whatever the re-runs show;
                # a hang costs a whole input timeout per re-run.
                runs = attempt
                break
        if not reports:
            self.stats["crashes_flaky"] += 1
            logger.info("[fuzz] %s: crash input did not reproduce (0/%d) - dropped",
                        target["name"], runs)
            if origin == "fuzz":
                _remove(input_path)
            return None
        report = reports[0]
        digest = stack_hash(report)
        consistent = len(reports) == runs and all(
            stack_hash(r) == digest for r in reports)

        # ── Dedup ────────────────────────────────────────────
        # Check and claim with no await in between.
        if self._is_duplicate_stack(digest, target):
            _remove(input_path)
            return None
        self._stacks_in_flight.add(digest)
        claimed.append(digest)

        # ── Keep the input (minimised when that preserves the bug) ──
        crash_dir = os.path.join(work_dir, "crashes", digest)
        self.sandbox.make_writable_dir(crash_dir)
        reproducer = os.path.join(crash_dir, "input")
        shutil.copyfile(input_path, reproducer)
        self._snapshot_build(target, crash_dir)
        self.sandbox.give(crash_dir)
        if consistent and report.bug_type not in NON_FAULT_BUG_TYPES:
            minimized = os.path.join(crash_dir, "input.min")
            if await self.runner.minimize(work_dir, reproducer, minimized):
                _, check = await self.runner.run_input(work_dir, minimized)
                classify_frames(check, roots, [harness_file])
                if check.crashed and stack_hash(check) == digest:
                    os.replace(minimized, reproducer)
                    report = check
            _remove(minimized)
        # The input now lives in crashes/<hash>/. Left among the seeds it
        # would crash every fuzzing child at startup.
        _remove(input_path)
        with open(os.path.join(crash_dir, "sanitizer.log"), "w") as f:
            f.write(report.raw)

        env = " ".join(f"{k}={shlex.quote(v)}" for k, v in self.runner.env.items()
                       if k in ("ASAN_OPTIONS", "UBSAN_OPTIONS"))
        repro_command = (f"cd {shlex.quote(work_dir)} && {env} ./fuzzer "
                         f"{shlex.quote(reproducer)}")

        top = report.top_target_frame()
        top_file = relative_frame_file(top, roots) if top else None
        function_id = self._resolve_function(top, top_file) if top else None
        # The sanitizer's own SUMMARY names the interceptor (memcpy, strlen)
        # when the fault is inside one; say where in the target it was.
        summary = describe(report) if top else (report.summary or describe(report))

        # An earlier record of this stack that is being re-examined (see
        # _is_duplicate_stack) keeps its history under a retired key; the
        # stack hash itself now belongs to this occurrence.
        self.db.execute(
            "UPDATE fuzz_crashes SET stack_hash = stack_hash || '~' || id "
            "WHERE stack_hash = ?", (digest,))
        cursor = self.db.execute(
            """
            INSERT INTO fuzz_crashes
                (target_id, stack_hash, bug_type, access, summary, frames,
                 top_function, top_file, top_line, function_id, status,
                 repro_runs, repro_successes, reproducer_path, input_size,
                 sanitizer_report, repro_command)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?)
            """,
            (target_id, digest, report.bug_type, report.access or None,
             summary,
             json.dumps([f.as_dict() for f in report.frames[:30]]),
             top.function if top else None, top_file,
             top.line if top else None, function_id,
             runs, len(reports), reproducer, os.path.getsize(reproducer),
             report.raw[:60000], repro_command),
        )
        crash_id = cursor.lastrowid
        self.db.execute(
            "UPDATE fuzz_targets SET crash_count = crash_count + 1 WHERE id = ?",
            (target_id,))

        # ── Outcomes that end here ───────────────────────────
        if not consistent:
            self._close_crash(crash_id, "flaky")
            self.stats["crashes_flaky"] += 1
            logger.info("[fuzz] %s: %s reproduced only %d/%d times - not reported",
                        target["name"], report.bug_type, len(reports), runs)
            return crash_id
        if self._not_reported(report.bug_type):
            self._close_crash(crash_id, "ignored")
            self.stats["crashes_ignored"] += 1
            return crash_id

        # ── Whose bug is it? ─────────────────────────────────
        verdict, reasoning, triaged_by, analysis = await self._triage(
            target, report, reproducer, function_id)
        self.db.execute(
            "UPDATE fuzz_crashes SET triage_verdict = ?, triage_reasoning = ?, "
            "triaged_by = ? WHERE id = ?",
            (verdict, reasoning[:5000], triaged_by, crash_id))

        if verdict == "harness_bug":
            self._close_crash(crash_id, "harness_fault")
            self.stats["crashes_harness_fault"] += 1
            logger.info("[fuzz] %s: %s is a HARNESS fault (%s) - not reported",
                        target["name"], report.bug_type, triaged_by)
            if target["kind"] != "existing":
                # A harness that crashes by itself finds nothing else.
                self._set_target(
                    target_id, status="harness_fault",
                    error_message=f"harness fault: {reasoning[:300]}")
            return crash_id

        # ── A reportable crash ───────────────────────────────
        tier = TIER_CRASH if verdict == "target_bug" else TIER_EXECUTED
        if report.bug_type in NON_FAULT_BUG_TYPES:
            # Reproducible, but a hang, an OOM or a leak is not the
            # memory-safety evidence the top tier stands for.
            tier = TIER_EXECUTED
        finding_id = self._store_crash_finding(
            crash_id, target, report, function_id, tier, verdict, reasoning,
            triaged_by, analysis, runs)
        self._close_crash(crash_id, "reproduced", finding_id)
        self.stats["crashes_reproduced"] += 1
        confirmed = self._link_hypotheses(crash_id, target, function_id, report, tier)
        self.db.commit()

        # One block, unwrapped on the console so the command can be
        # copied as it is (see main.setup_logging: extra={'plain': True}).
        artifacts = os.path.join(
            self.config.output.reports_dir,
            f"{self.config.target.project_name}_artifacts", f"crash_{crash_id}")
        bar = "=" * 72
        lines = [
            bar,
            f"  CRASH REPRODUCED: {summary[:160]}"
            + ("" if tier == TIER_CRASH else "  [harness validity unverified]"),
            f"  target: {target['name']}   input: {os.path.getsize(reproducer)} "
            f"bytes   reproduced {runs}/{runs}",
            f"  reproduce: {repro_command}",
            f"  details:   {artifacts}/REPRODUCE.txt (written with the next report)",
        ]
        if confirmed:
            lines.append(f"  confirms LLM finding(s): {confirmed}")
        lines.append(bar)
        logger.warning("\n".join(lines), extra={"plain": True})

        if tier == TIER_CRASH:
            for callback in self.on_confirmed:
                try:
                    callback(finding_id)
                except Exception:
                    logger.debug("on_confirmed callback failed", exc_info=True)
        return crash_id

    def _snapshot_build(self, target: dict, crash_dir: str) -> None:
        """
        Keep the harness and build script that produced this crash next
        to its input. A model-written harness may be repaired, and with it
        the work directory's harness.c and build.sh rewritten, after the
        crash was found; the exported reproducer must be the one that
        crashed.
        """
        harness = self._harness_file(target)
        for source, name in ((harness, "harness" + os.path.splitext(harness)[1]),
                             (os.path.join(target["work_dir"], "build.sh"), "build.sh")):
            if not os.path.isfile(source):
                continue
            try:
                shutil.copyfile(source, os.path.join(crash_dir, name))
            except OSError as e:
                logger.debug("could not snapshot %s: %s", source, e)

    def _not_reported(self, bug_type: str) -> bool:
        """Bug classes recorded as 'ignored' under the current config."""
        return (bug_type in RESOURCE_BUG_TYPES and not self.cfg.report_timeouts_and_ooms) \
            or (bug_type == "memory-leak" and not self.cfg.detect_leaks)

    def _close_crash(self, crash_id: int, status: str,
                     finding_id: Optional[int] = None) -> None:
        self.db.execute(
            "UPDATE fuzz_crashes SET status = ?, finding_id = ? WHERE id = ?",
            (status, finding_id, crash_id))
        self.db.commit()

    def _resolve_function(self, frame, rel_file: Optional[str]) -> Optional[int]:
        """Map a stack frame to a row of the functions table."""
        if frame is None:
            return None
        name = re.sub(r'\(.*$', '', frame.function or '').rsplit('::', 1)[-1].strip()
        # A C++ method defined outside its class is indexed as
        # "Class::Method"; the frame's own qualification may differ
        # (namespaces), so match on the last component.
        qualified = "%::" + re.sub(r'([\\%_])', r'\\\1', name)
        if rel_file:
            row = self.db.execute(
                "SELECT f.id FROM functions f JOIN files fi ON f.file_id = fi.id "
                "WHERE fi.path = ? AND (f.name = ? OR f.name LIKE ? ESCAPE '\\') ORDER BY "
                "(f.start_line <= ? AND f.end_line >= ?) DESC LIMIT 1",
                (rel_file, name, qualified, frame.line, frame.line)).fetchone()
            if row:
                return row[0]
            row = self.db.execute(
                "SELECT f.id FROM functions f JOIN files fi ON f.file_id = fi.id "
                "WHERE fi.path = ? AND f.start_line <= ? AND f.end_line >= ? "
                "ORDER BY (f.end_line - f.start_line) LIMIT 1",
                (rel_file, frame.line, frame.line)).fetchone()
            if row:
                return row[0]
        rows = self.db.execute(
            "SELECT id FROM functions WHERE name = ? OR name LIKE ? ESCAPE '\\' LIMIT 2",
            (name, qualified)).fetchall()
        return rows[0][0] if len(rows) == 1 else None

    async def _triage(self, target: dict, report: SanitizerReport,
                      reproducer: str, function_id: Optional[int],
                      ) -> tuple[str, str, str, dict]:
        """
        Decide target_bug / harness_bug / unclear.

        Order: what the stack proves; then, for a harness the project
        wrote, trust it; then ask the model to compare the harness with
        the target's real callers. Without a model the verdict for a
        model-written harness stays "unclear" (tier: executed_check).

        Returns (verdict, reasoning, triaged_by, model analysis dict).
        """
        ruled = rule_triage(report)
        if ruled is not None:
            verdict, rule, explanation = ruled
            return verdict, explanation, f"rule:{rule}", {}

        project_harness = target["kind"] == "existing"
        symbolized = report.top_target_frame() is not None
        analysis: dict = {}

        if self.llm is not None and not self._llm_down:
            func = self._function(function_id)
            try:
                with open(self._harness_file(target), "r", errors="replace") as f:
                    harness_source = f.read()
            except OSError:
                harness_source = "(harness source unavailable)"
            try:
                with open(reproducer, "rb") as f:
                    data = f.read(4096)
            except OSError:
                data = b""
            context = None
            if func is not None:
                budget = self._context_budget(
                    "crash_triage",
                    func["token_count"] + estimate_tokens(harness_source) + 2500)
                if budget:
                    context = self.context_builder.for_function(func["id"], budget)
            client = self.llm.client("crash_triage")
            reply = await self._analyze_or_none(
                client,
                system_prompt=CRASH_TRIAGE,
                user_prompt=build_crash_triage_prompt(
                    sanitizer_report=report.raw, harness_source=harness_source,
                    harness_origin="written by the project's own developers"
                    if project_harness else "written by a language model",
                    reproducer=data, func=func,
                    file_path=func["file_path"] if func else None,
                    language=func["language"] if func else target["language"],
                    context=context,
                ),
                sampling=self.config.llm.get_sampling("judge"),
                force_json=True,
                debug_tag=f"fuzz/triage/{target['name']}_{stack_hash(report)}",
                minimal_system_prompt=CRASH_TRIAGE_MINIMAL,
            )
            if not call_failed(reply) and reply.get("verdict") in (
                    "target_bug", "harness_bug", "unclear"):
                analysis = reply
                verdict = reply["verdict"]
                reasoning = str(reply.get("reasoning") or "")
                if project_harness and verdict != "target_bug":
                    # A model does not get to overrule the project's own
                    # harness; its doubt is recorded with the finding.
                    return ("target_bug",
                            f"Harness is part of the project. Model review "
                            f"({verdict}): {reasoning}",
                            "rule:project_harness", analysis)
                if verdict == "target_bug" and not symbolized:
                    return ("unclear",
                            "Model judged it a target bug, but the stack is not "
                            "symbolized, so the fault cannot be tied to target "
                            f"code. {reasoning}", f"model:{client.model}", analysis)
                return verdict, reasoning, f"model:{client.model}", analysis

        if project_harness and symbolized:
            return ("target_bug",
                    "Harness is part of the project and the faulting frame is "
                    "in target code.", "rule:project_harness", analysis)
        return ("unclear",
                "The fault is in target code, but whether this model-written "
                "harness calls the target the way real callers do has not "
                "been reviewed." if symbolized else
                "The stack trace is not symbolized; the crash could not be "
                "attributed to target or harness code.",
                "none", analysis)

    async def _analyze_or_none(self, client, **kwargs) -> Optional[dict]:
        """
        A model call that must not abort crash handling: if the endpoint
        is gone, the crash is still recorded (with an "unclear" verdict)
        instead of being left half-processed.
        """
        try:
            return await client.analyze(**kwargs)
        except LLMUnavailableError as e:
            self._llm_down = True
            logger.warning("Fuzzing lane: model unavailable during triage (%s)", e)
            return None

    def _store_crash_finding(self, crash_id: int, target: dict,
                             report: SanitizerReport, function_id: Optional[int],
                             tier: str, verdict: str, reasoning: str,
                             triaged_by: str, analysis: dict, runs: int) -> int:
        cwe, severity = classify(report)
        model_cwe = str(analysis.get("cwe_id") or "")
        if verdict == "target_bug" and re.match(r'^CWE-\d+$', model_cwe):
            cwe = model_cwe
        model_severity = str(analysis.get("severity") or "").upper()
        if verdict == "target_bug" and model_severity in SEVERITY_RANK:
            severity = model_severity
        description = str(analysis.get("description") or "").strip()
        summary = describe(report)
        description = f"{description} ({summary})" if description else summary

        top = report.top_target_frame()
        harness_note = (
            "the project's own fuzz harness" if target["kind"] == "existing"
            else "a model-written harness")
        how = (
            f"Reproduced {runs}/{runs} runs under {report.tool} through "
            f"{harness_note}. Harness triage: {verdict} ({triaged_by})."
        )
        cursor = self.db.execute(
            """
            INSERT INTO llm_findings
                (pass_number, lens, function_id, cwe, severity, confidence,
                 description, exploitation_scenario, suggested_fix,
                 affected_lines, evidence, raw_llm_response,
                 verification_status, verification_reasoning,
                 adjusted_severity, adjusted_confidence,
                 origin, evidence_tier, crash_id)
            VALUES (9, 'fuzz', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    'CONFIRMED', ?, ?, ?, 'fuzz', ?, ?)
            """,
            (function_id, cwe, severity, 100 if tier == TIER_CRASH else 85,
             description[:5000],
             f"Triggered by the attached {os.path.getsize(self._crash_input(crash_id))}"
             f"-byte input via fuzz target '{target['name']}'.",
             str(analysis.get("suggested_fix") or "")[:2000],
             f"{top.line}:{top.line}" if top else "",
             str(analysis.get("vulnerable_code") or "")[:2000],
             json.dumps(analysis)[:10000] if analysis else None,
             f"{how} {reasoning}"[:5000],
             severity, 100 if tier == TIER_CRASH else 85,
             tier, crash_id),
        )
        return cursor.lastrowid

    def _crash_input(self, crash_id: int) -> str:
        return self.db.execute(
            "SELECT reproducer_path FROM fuzz_crashes WHERE id = ?", (crash_id,)
        ).fetchone()[0]

    def _link_hypotheses(self, crash_id: int, target: dict,
                         function_id: Optional[int], report: SanitizerReport,
                         tier: str) -> list[int]:
        """
        Raise the evidence tier of LLM findings this crash confirms:
        findings whose CWE family is compatible with the crash, on a
        function near the fault - the faulting function or one of its
        two nearest callers in target code (a bad length is usually
        computed one frame above the memcpy that trips over it), or
        anywhere in the top six frames for the hypotheses this very
        target was built to test.
        """
        crash_family = cwe_family(classify(report)[0])
        stack_function_ids = {function_id} if function_id else set()
        near_fault = set(stack_function_ids)
        roots = self.builder.target_roots()
        for depth, frame in enumerate(report.target_frames()[:6]):
            resolved = self._resolve_function(frame, relative_frame_file(frame, roots))
            if resolved:
                stack_function_ids.add(resolved)
                if depth < 3:
                    near_fault.add(resolved)
        if not stack_function_ids:
            return []

        own_hypotheses = set(json.loads(target["hypothesis_ids"] or "[]"))
        placeholders = ",".join("?" * len(stack_function_ids))
        rows = self.db.execute(
            f"SELECT id, function_id, cwe FROM llm_findings "
            f"WHERE origin != 'fuzz' AND function_id IN ({placeholders})",
            tuple(stack_function_ids)).fetchall()
        confirmed = []
        for finding_id, finding_function, cwe in rows:
            if not (finding_function in near_fault or finding_id in own_hypotheses):
                continue
            if not families_compatible(cwe_family(cwe), crash_family):
                continue
            if raise_tier(self.db, finding_id, tier):
                self.db.execute(
                    "UPDATE llm_findings SET crash_id = ? WHERE id = ?",
                    (crash_id, finding_id))
                if tier == TIER_CRASH:
                    # A judge that refuted it earlier was wrong: a report
                    # must not show a reproduced crash as a false positive.
                    self.db.execute(
                        "UPDATE llm_findings SET verification_reasoning = "
                        "'[Reproduced as crash ' || ? || '; the judge had said ' "
                        "|| verification_status || '.] ' || "
                        "COALESCE(verification_reasoning, ''), "
                        "verification_status = 'CONFIRMED' "
                        "WHERE id = ? AND verification_status IN "
                        "('FALSE_POSITIVE', 'LIKELY_FALSE', 'UNCERTAIN')",
                        (crash_id, finding_id))
                confirmed.append(finding_id)
        self.stats["hypotheses_confirmed"] += len(confirmed)
        return confirmed


# ─── Module helpers ──────────────────────────────────────────

def _tail(text: str, limit: int) -> str:
    text = text or ""
    return text if len(text) <= limit else "..." + text[-limit:]


def _first_errors(output: str, limit: int = 6000) -> str:
    """
    The part of a compiler log a model should see: from the first error
    on (the first error is the cause; the rest are mostly consequences).
    """
    lines = output.splitlines()
    for index, line in enumerate(lines):
        if re.search(r'\berror\b|undefined reference|undefined symbol|'
                     r'multiple definition', line):
            start = max(0, index - 3)
            return "\n".join(lines[start:])[:limit]
    return output[-limit:]


def _read_text(path: str) -> str:
    try:
        with open(path, "r", errors="replace") as f:
            return f.read()
    except (OSError, TypeError):
        return ""


def _remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def _extract_seed_zip(path: str, dst_dir: str, limit: int,
                      max_bytes: int = 1_000_000) -> int:
    """Unpack an OSS-Fuzz <name>_seed_corpus.zip (files only, flattened,
    bounded in number and size)."""
    import zipfile
    copied = 0
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if copied >= limit:
                    break
                if info.is_dir() or info.file_size > max_bytes:
                    continue
                name = _SAFE_NAME.sub('_', os.path.basename(info.filename))[:40]
                with archive.open(info) as src, open(os.path.join(
                        dst_dir, f"zip_{copied:04d}_{name}"), "wb") as dst:
                    dst.write(src.read(max_bytes + 1)[:max_bytes])
                copied += 1
    except (OSError, zipfile.BadZipFile) as e:
        logger.warning("[fuzz] could not read seed corpus %s: %s", path, e)
    return copied


def _copy_seed_files(src_dir: str, dst_dir: str, limit: int,
                     max_bytes: int = 1_000_000) -> int:
    copied = 0
    for dirpath, _, filenames in os.walk(src_dir):
        for filename in sorted(filenames):
            if copied >= limit:
                return copied
            src = os.path.join(dirpath, filename)
            try:
                if os.path.getsize(src) > max_bytes:
                    continue
                shutil.copyfile(src, os.path.join(
                    dst_dir, f"repo_{copied:04d}_{_SAFE_NAME.sub('_', filename)[:40]}"))
                copied += 1
            except OSError:
                continue
    return copied
