"""
runner.py - Run a fuzz target: time-boxed slices, reproduction, minimisation.

SLICES
    A target is fuzzed in slices of `slice_seconds`, the corpus
    persisting between them, so the scheduler can keep moving CPU time
    to wherever coverage is still growing.

    libFuzzer runs in fork mode (-fork=1 -ignore_crashes=1): a crash
    ends one child process, is saved as an artifact, and fuzzing carries
    on - otherwise the first, shallowest crash would end the slice and
    nothing behind it would ever be reached.

    A slice ends early when
      * no new feature has been seen for `plateau_seconds` (plateau), or
      * crashes are arriving so fast that the target is evidently
        blocked by one shallow bug (crash-saturated): more time would
        only pile up duplicates.

REPRODUCTION
    Every reported crash is re-run from its saved input, `repro_runs`
    times, in a fresh process each time. Only a crash that happens every
    time, with the same stack, is reported; anything else is flaky and
    dropped.

MINIMISATION
    libFuzzer's -minimize_crash, bounded in time. The smaller input
    replaces the original only if it still produces the same stack.
"""

from __future__ import annotations
import os
import re
import shutil
import time
from dataclasses import dataclass, field
from typing import Optional

from scanner.config import FuzzingConfig
from scanner.fuzz.sandbox import Sandbox, RunResult
from scanner.fuzz.sanitizer import SanitizerReport, parse_report


# "#1234: cov: 80 ft: 100 corp: 20 exec/s: 5 oom/timeout/crash: 0/0/1 ..."
# (fork mode) and "#1234 NEW cov: 80 ft: 100 ..." (single process).
_PROGRESS = re.compile(r'^#(\d+):?\s.*?\bcov: (\d+) ft: (\d+)')
_CRASH_COUNTS = re.compile(r'oom/timeout/crash: (\d+)/(\d+)/(\d+)')

ARTIFACT_PREFIXES = ("crash-", "leak-", "timeout-", "oom-")

# A slice that has produced this many crash artifacts is being stopped
# by one shallow bug over and over.
CRASH_SATURATION = 25


@dataclass
class SliceResult:
    seconds: float = 0.0
    coverage: int = 0
    features: int = 0
    executions: int = 0
    new_features: int = 0            # growth within this slice
    artifacts: list[str] = field(default_factory=list)   # unprocessed crash inputs
    plateaued: bool = False
    saturated: bool = False
    failed: bool = False             # the fuzzer did not run at all
    output_tail: str = ""


class FuzzRunner:
    def __init__(self, config: FuzzingConfig, sandbox: Sandbox, env: dict):
        self.config = config
        self.sandbox = sandbox
        self.env = env

    def _common_args(self) -> list[str]:
        args = [
            f"-timeout={self.config.input_timeout_seconds}",
            f"-rss_limit_mb={self.config.sandbox.memory_limit_mb}",
            f"-malloc_limit_mb={self.config.sandbox.memory_limit_mb}",
        ]
        if self.config.max_input_len > 0:
            args.append(f"-max_len={self.config.max_input_len}")
        return args

    # ── Fuzzing ──────────────────────────────────────────────

    async def run_slice(
        self,
        work_dir: str,
        seconds: int,
        baseline_features: int = 0,
        dictionary: Optional[str] = None,
    ) -> SliceResult:
        """
        Fuzz <work_dir>/fuzzer for up to `seconds`.

        Layout inside work_dir (created as needed):
            corpus/     the evolving corpus (kept between slices)
            seeds/      read-only seed inputs
            artifacts/  crash inputs written by libFuzzer
        """
        for sub in ("corpus", "seeds", "artifacts"):
            self.sandbox.make_writable_dir(os.path.join(work_dir, sub))
        corpus = os.path.join(work_dir, "corpus")
        artifacts = os.path.join(work_dir, "artifacts")

        argv = [
            os.path.join(work_dir, "fuzzer"),
            "-fork=1", "-ignore_crashes=1", "-ignore_timeouts=1", "-ignore_ooms=1",
            f"-max_total_time={seconds}",
            f"-artifact_prefix={artifacts}/",
            "-print_final_stats=1",
            *self._common_args(),
        ]
        if dictionary and os.path.isfile(dictionary) and os.path.getsize(dictionary):
            argv.append(f"-dict={dictionary}")
        argv += [corpus, os.path.join(work_dir, "seeds")]

        result = SliceResult(features=baseline_features)
        plateau = self.config.plateau_seconds
        state = {"last_growth": time.monotonic(), "best": baseline_features,
                 "seen_progress": False}

        def on_line(line: str) -> Optional[bool]:
            m = _PROGRESS.match(line)
            if not m:
                return None
            state["seen_progress"] = True
            result.executions = int(m.group(1))
            result.coverage = max(result.coverage, int(m.group(2)))
            features = int(m.group(3))
            if features > state["best"]:
                state["best"] = features
                state["last_growth"] = time.monotonic()
            counts = _CRASH_COUNTS.search(line)
            if counts and int(counts.group(3)) >= CRASH_SATURATION:
                result.saturated = True
                return True
            if plateau > 0 and time.monotonic() - state["last_growth"] > plateau:
                result.plateaued = True
                return True
            return None

        run = await self.sandbox.run(
            argv,
            cwd=self._run_dir(work_dir, fresh=True),
            # With bubblewrap only these and the run directory are
            # writable: the fuzzer binary, seeds and build script are not.
            rw_paths=(corpus, artifacts),
            # libFuzzer stops itself at max_total_time; this is the backstop.
            timeout=seconds + 120,
            cpu_seconds=seconds * 2 + 300,
            env=self.env,
            on_line=on_line,
            private_tmp=True,
        )
        result.seconds = run.duration
        result.features = max(state["best"], baseline_features)
        result.new_features = max(0, state["best"] - baseline_features)
        result.output_tail = run.output[-4000:]
        result.failed = not state["seen_progress"] and run.returncode != 0
        if not result.plateaued and not result.saturated \
                and result.new_features == 0 and state["seen_progress"] \
                and plateau > 0 and run.duration >= min(seconds, plateau) * 0.9:
            # Ran its whole (short) slice without finding anything new.
            result.plateaued = True

        # Every crash input in artifacts/, not only this slice's: the lane
        # removes or moves each one it has processed, so anything older
        # was left by an interrupted run or a failed attempt and must not
        # be skipped for good.
        after = os.listdir(os.path.join(work_dir, "artifacts"))
        result.artifacts = sorted(
            os.path.join(work_dir, "artifacts", name) for name in after
            if name.startswith(ARTIFACT_PREFIXES)
        )
        return result

    def _run_dir(self, work_dir: str, fresh: bool = False) -> str:
        """
        The fuzzer's working directory: an empty directory of its own, not
        the target's work directory. Targets that do file operations with
        fuzzed names (openssh-portable's sftp-server harness creates,
        renames, truncates and removes files relative to its cwd) left
        thousands of files next to the fuzzer, and could rename or delete
        the fuzzer binary, its corpus or its seeds. Emptied before each
        slice.
        """
        run_dir = os.path.join(work_dir, "run")
        if fresh and os.path.isdir(run_dir):
            shutil.rmtree(run_dir, ignore_errors=True)
        self.sandbox.make_writable_dir(run_dir)
        return run_dir

    # ── Single executions ────────────────────────────────────

    async def run_input(self, work_dir: str, input_path: str) -> tuple[RunResult, SanitizerReport]:
        """Run the target once on one input; parse whatever it reports."""
        run = await self.sandbox.run(
            [os.path.join(work_dir, "fuzzer"), *self._common_args(),
             os.path.abspath(input_path)],
            cwd=self._run_dir(work_dir),
            timeout=self.config.input_timeout_seconds * 3 + 60,
            cpu_seconds=self.config.input_timeout_seconds * 3 + 60,
            env=self.env,
            private_tmp=True,
        )
        if run.timed_out:
            # The target hung past libFuzzer's own timeout handling.
            report = SanitizerReport(
                tool="libFuzzer", bug_type="timeout", raw=run.output,
                summary="libFuzzer: timeout (killed by the scanner)")
        else:
            report = parse_report(run.output, run.returncode)
            if run.returncode == 0:
                # Non-fatal sanitizer output only: the run did not fail.
                report.bug_type = ""
        return run, report

    async def minimize(self, work_dir: str, input_path: str, output_path: str) -> bool:
        """Try to shrink a crashing input. True if a smaller file was written."""
        if self.config.minimize_seconds <= 0:
            return False
        try:
            original_size = os.path.getsize(input_path)
        except OSError:
            return False
        if original_size <= 1:
            return False
        output_path = os.path.abspath(output_path)
        await self.sandbox.run(
            [os.path.join(work_dir, "fuzzer"), "-minimize_crash=1",
             f"-exact_artifact_path={output_path}",
             f"-max_total_time={self.config.minimize_seconds}",
             *self._common_args(), os.path.abspath(input_path)],
            cwd=self._run_dir(work_dir),
            rw_paths=(os.path.dirname(output_path),),
            timeout=self.config.minimize_seconds + 120,
            cpu_seconds=self.config.minimize_seconds * 2 + 120,
            env=self.env,
            private_tmp=True,
        )
        try:
            return 0 < os.path.getsize(output_path) < original_size
        except OSError:
            return False
