"""
main.py - Orchestrator entry point.

USAGE:
    python -m scanner.main --config config.yaml --check        # preflight only
    python -m scanner.main --config config.yaml --workdir ./scan-out
    python -m scanner.main --config config.yaml --target /path/to/code
    python -m scanner.main --config config.yaml --resume
    python -m scanner.main --config config.yaml --time-budget 6
    python -m scanner.main --config config.yaml --no-fuzz      # LLM-only
    python -m scanner.main --config config.yaml --fuzz-only --resume

THE SEQUENCE

    Phase A  (CPU)   Pass 0 inventory, 1 SAST, 2 extraction, 3 call graph
                     + priorities + groups
    Phase B  two lanes at once:
               LLM lane   Passes 4+5 as one best-first queue, each finding
                          judged inline, confirmed ones seeding variant
                          analysis; then Pass 6
               fuzz lane  harnesses, libFuzzer, crash triage (scanner/fuzz)
    Phase C  Pass 7: judge whatever is still unjudged
    Phase D  Pass 8: reports

    <project>_latest.* reports are rewritten throughout Phase B/C and on
    every exit path - finished, time budget reached, interrupted, model
    endpoint lost, crashed - so a scan never ends without a report of
    what it found.

The orchestrator is the only file that knows the full sequence. Each
pass module exposes a `run_pass_N(...)` / `run_analysis(...)` function
that returns a stats dict.

EXIT CODES
    0 complete          4 environment/config errors      7 model endpoint
    1 failed            5 bad command-line arguments       lost mid-scan
    2 model not ready   6 schema missing/incompatible  130 interrupted
"""

from __future__ import annotations
import argparse
import asyncio
import json
import logging
import os
import re
import shutil
import signal
import sqlite3
import sys
import time
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.logging import RichHandler
from rich.markup import escape

from scanner.config import (
    LLM_ROLES,
    Config, apply_workdir, load_config, validate_environment,
)
from scanner.db import (
    SchemaError, cleanup_old_snapshots, init_database, open_db,
    reset_interrupted_work, snapshot_database,
)
from scanner.inventory import run_inventory
from scanner.sast import run_all_sast, run_cflow
from scanner.extractor import (
    grammar_install_hint, missing_grammars, run_extraction,
)
from scanner.callgraph import (
    build_call_graph, compute_risk_scores, effective_max_group_tokens,
    form_function_groups,
)
from scanner.context import ContextBuilder
from scanner.llm_client import LLMRouter, LLMUnavailableError
from scanner.analyzer import run_analysis, run_pass_6
from scanner.verifier import run_pass_7
from scanner.reporter import run_pass_8, write_reports
from scanner.fuzz import toolchain
from scanner.fuzz.sandbox import kill_all_children
from scanner.fuzz.lane import FuzzLane
from scanner.fuzz.toolchain import FuzzCapabilities


console = Console()
logger = logging.getLogger("scanner")


# ─── Logging setup ───────────────────────────────────────────

class _PlainConsoleHandler(logging.Handler):
    """Writes a record to the console as-is: no wrapping, no columns."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            console.print(self.format(record), markup=False, highlight=False,
                          soft_wrap=True, style="bold red")
        except Exception:
            self.handleError(record)


def setup_logging(level: str, log_file: str) -> None:
    """Configure logging with both Rich console output and file output."""
    log_level = getattr(logging, level.upper(), logging.INFO)

    handlers: list[logging.Handler] = []
    try:
        # File handler (rotation is handled externally by logrotate/systemd)
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(log_level)
        file_handler.setFormatter(logging.Formatter(
            '%(asctime)s [%(levelname)s] %(name)s: %(message)s'
        ))
        handlers.append(file_handler)
        file_error = None
    except OSError as e:
        file_error = e

    rich_handler = RichHandler(
        console=console, show_time=True, show_path=False,
        # Log lines carry source code and paths; "[...]" in them is not markup.
        markup=False,
    )
    rich_handler.setLevel(log_level)
    # Messages logged with extra={'plain': True} (a reproduced crash, with
    # its reproduce command) bypass Rich's column layout, which would
    # wrap the command mid-word and make it impossible to copy.
    rich_handler.addFilter(lambda record: not getattr(record, 'plain', False))
    plain_handler = _PlainConsoleHandler()
    plain_handler.setLevel(log_level)
    plain_handler.addFilter(lambda record: getattr(record, 'plain', False))
    handlers.append(rich_handler)
    handlers.append(plain_handler)

    root = logging.getLogger()
    root.setLevel(log_level)
    root.handlers.clear()
    for handler in handlers:
        root.addHandler(handler)
    if file_error is not None:
        logger.warning(
            "Cannot write the log file %s (%s); logging to the console only. "
            "Use --workdir DIR to keep all scanner output under a directory "
            "you own.", log_file, file_error)


# ─── Background helpers ──────────────────────────────────────

class _Periodic:
    """A background task that calls tick() every `interval` seconds and
    whenever poke() is called."""

    def __init__(self, interval_seconds: float):
        self.interval = interval_seconds
        self._task: Optional[asyncio.Task] = None
        self._stop = asyncio.Event()
        self._poke = asyncio.Event()

    def tick(self) -> None:
        raise NotImplementedError

    async def _run(self) -> None:
        while not self._stop.is_set():
            try:
                await asyncio.wait_for(self._poke.wait(), timeout=self.interval)
            except asyncio.TimeoutError:
                pass
            if self._stop.is_set():
                return
            self._poke.clear()
            try:
                self.tick()
            except Exception:       # a reporting hiccup must not end a scan
                logger.exception("%s failed", type(self).__name__)

    def start(self) -> None:
        if self.interval > 0:
            self._task = asyncio.create_task(self._run())

    def poke(self, *_args) -> None:
        self._poke.set()

    async def stop(self) -> None:
        self._stop.set()
        self._poke.set()
        if self._task:
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None


class SnapshotDaemon(_Periodic):
    """
    Periodically snapshots the (tmpfs) database to durable storage.
    Provides crash recovery for long scans.
    """

    def __init__(self, db_path: str, snapshot_dir: str, interval_seconds: int = 300):
        super().__init__(interval_seconds)
        self.db_path = db_path
        self.snapshot_dir = snapshot_dir

    def tick(self) -> None:
        path = snapshot_database(self.db_path, self.snapshot_dir)
        if path:
            logger.debug(f"Snapshot: {path}")
        cleanup_old_snapshots(self.snapshot_dir, keep_count=20)

    async def stop(self) -> None:
        await super().stop()
        # Final snapshot on shutdown
        snapshot_database(self.db_path, self.snapshot_dir)


class StatusWriter:
    """
    Writes JSON status to a file for external monitoring.

    JSON format (keys appear as the scan reaches them):
    {
      "phase": "B", "pass_num": 4, "pass_name": "analysis",
      "findings_by_evidence": {"crash_reproduced": 1, ...},
      "fuzz": {...}, "llm": "...",
      "report": "/path/to/<project>_latest.html",
      "status": "running", "updated_at": "2026-04-16T10:30:00"
    }
    """

    def __init__(self, path: str | None):
        self.path = path
        self._data: dict = {}

    def update(self, **kwargs) -> None:
        """Merge new data into the status dict and write to disk."""
        self._data.update(kwargs)
        self._data['updated_at'] = time.strftime('%Y-%m-%dT%H:%M:%S')
        if self.path:
            try:
                Path(self.path).parent.mkdir(parents=True, exist_ok=True)
                tmp = self.path + '.tmp'
                with open(tmp, 'w') as f:
                    json.dump(self._data, f, indent=2, default=str)
                os.replace(tmp, self.path)  # Atomic rename
            except OSError:
                pass  # Non-critical, don't crash the scan


class ReportDaemon(_Periodic):
    """
    Rewrites the <project>_latest.* reports while the scan runs, and at
    once when the fuzzing lane confirms a crash.
    """

    def __init__(self, db: sqlite3.Connection, config: Config,
                 status: StatusWriter, llm: Optional[LLMRouter]):
        super().__init__(config.output.live_report_interval_seconds
                         if config.passes.reporting else 0)
        self.db = db
        self.config = config
        self.status = status
        self.llm = llm
        self.lane: Optional[FuzzLane] = None

    def tick(self) -> None:
        self.db.commit()
        result = write_reports(self.db, self.config, final=False)
        self.status.update(
            findings_by_evidence=result['by_tier'],
            report=result['paths'].get('html') or next(iter(result['paths'].values()), None),
            fuzz=self.lane.summary() if self.lane else None,
            llm=self.llm.stats_summary() if self.llm else None,
        )


class ProgressDaemon(_Periodic):
    """
    One readable line every logging.progress_interval_seconds: what is
    being done, how far it got, what was found, and a rough ETA. The same
    numbers go to the status file under "progress".
    """

    def __init__(self, db: sqlite3.Connection, config: Config,
                 status: StatusWriter, llm: Optional[LLMRouter]):
        super().__init__(config.logging.progress_interval_seconds)
        self.db = db
        self.config = config
        self.status = status
        self.llm = llm
        self.lane: Optional[FuzzLane] = None
        self._started = time.time()
        self._done_at_start: Optional[int] = None

    def snapshot(self) -> dict:
        db = self.db
        min_tokens = self.config.filtering.min_function_tokens
        f_total, f_done, f_failed = db.execute(
            "SELECT COUNT(*), COALESCE(SUM(f.scan_status NOT IN ('pending', 'analyzing')), 0), "
            "COALESCE(SUM(f.scan_status = 'error'), 0) "
            "FROM functions f JOIN files fi ON f.file_id = fi.id "
            "WHERE fi.is_generated = 0 AND fi.is_test = 0 AND f.token_count >= ?",
            (min_tokens,)).fetchone()
        g_total, g_done = db.execute(
            "SELECT COUNT(*), COALESCE(SUM(scan_status NOT IN ('pending', 'analyzing')), 0) "
            "FROM function_groups").fetchone()
        tiers = {tier: 0 for tier in ('crash_reproduced', 'executed_check',
                                      'judge_confirmed', 'unverified')}
        for tier, n in db.execute(
                "SELECT evidence_tier, COUNT(*) FROM llm_findings "
                "WHERE evidence_tier IN ('crash_reproduced', 'executed_check') "
                "OR COALESCE(verification_status, '') NOT IN ('FALSE_POSITIVE', 'LIKELY_FALSE') "
                "GROUP BY evidence_tier"):
            if tier in tiers:
                tiers[tier] = n
        fuzz = db.execute(
            "SELECT COUNT(*), COALESCE(SUM(status IN ('ready', 'running')), 0), "
            "COALESCE(SUM(executions), 0) FROM fuzz_targets").fetchone()
        crashes = db.execute(
            "SELECT COUNT(*) FROM fuzz_crashes WHERE status = 'reproduced'").fetchone()[0]

        done = f_done + g_done
        remaining = (f_total - f_done) + (g_total - g_done)
        if self._done_at_start is None:
            self._done_at_start = done
        elapsed = max(1.0, time.time() - self._started)
        rate = (done - self._done_at_start) / elapsed * 3600   # items/hour
        snap = {
            'phase': self.status._data.get('phase'),
            'step': self.status._data.get('pass_name'),
            'functions_done': f_done, 'functions_total': f_total,
            'functions_failed': f_failed,
            'groups_done': g_done, 'groups_total': g_total,
            'items_per_hour': round(rate, 1),
            'eta_hours': round(remaining / rate, 2) if rate > 0 and remaining else None,
            'findings_by_tier': tiers,
            'fuzz_targets': fuzz[0], 'fuzz_targets_active': fuzz[1],
            'fuzz_executions': int(fuzz[2]), 'crashes_reproduced': crashes,
            'elapsed_seconds': int(elapsed),
        }
        if self.llm is not None:
            snap['model_calls'] = sum(c.stats.total_requests for c in self.llm.clients())
            snap['model_failures'] = sum(c.stats.failed_requests for c in self.llm.clients())
        return snap

    @staticmethod
    def format(snap: dict) -> str:
        parts = [f"Progress [{snap.get('step') or snap.get('phase') or '?'}]"]
        # --fuzz-only analyses nothing: "functions 0/4215" read as stuck.
        if snap['functions_total'] and snap.get('step') != 'fuzz_only':
            parts.append(
                f"functions {snap['functions_done']}/{snap['functions_total']}"
                + (f" ({snap['functions_failed']} failed)" if snap['functions_failed'] else "")
                + f", groups {snap['groups_done']}/{snap['groups_total']}")
        t = snap['findings_by_tier']
        parts.append(
            f"raw findings (before merging): {t['crash_reproduced']} reproduced crash, "
            f"{t['executed_check']} executed check, {t['judge_confirmed']} "
            f"judge-confirmed, {t['unverified']} unverified")
        if snap['fuzz_targets']:
            # Executions are counted when a slice ends, so this number only
            # moves at slice boundaries; the wall-clock "elapsed" below
            # keeps advancing so a long slice does not look hung.
            parts.append(
                f"fuzz: {snap['fuzz_targets_active']}/{snap['fuzz_targets']} targets "
                f"active, {snap['fuzz_executions']:,} execs in finished slices")
        if 'model_calls' in snap:
            parts.append(f"model: {snap['model_calls']} calls"
                         + (f", {snap['model_failures']} failed" if snap['model_failures'] else ""))
        if snap['eta_hours'] is not None:
            parts.append(f"{snap['items_per_hour']:.0f} items/h, LLM lane ETA "
                         f"~{snap['eta_hours']:.1f} h")
        el = snap.get('elapsed_seconds')
        if el:
            if el < 90:
                shown = f"{el}s"
            elif el < 5400:
                shown = f"{el // 60}m"
            else:
                shown = f"{el / 3600:.1f}h"
            parts.append(f"elapsed {shown}")
        return " | ".join(parts)

    def tick(self) -> None:
        snap = self.snapshot()
        logger.info("%s", self.format(snap))
        self.status.update(progress=snap)


# ─── Signals ─────────────────────────────────────────────────

# Shared by the event-loop signal handler (main()) and the one used while
# the loop is blocked (_interruptible_while_blocking).
_SIGNALS = {"interrupted": False}


class _interruptible_while_blocking:
    """
    Phase A is synchronous and can run for many minutes on a large tree.
    While it runs the event loop does not, so the loop's SIGINT/SIGTERM
    handler cannot run either: a Ctrl-C or a systemd stop was ignored
    until Phase A finished. Inside this block a signal raises
    KeyboardInterrupt instead (run_scan handles it as an interruption);
    the loop's handling is restored afterwards.
    """

    _SIGNALS = (signal.SIGINT, signal.SIGTERM)

    def __enter__(self):
        self._saved = {}
        self._wakeup = None
        try:
            # The loop's handler is driven by the wakeup fd; a signal
            # handled here must not be handled a second time there.
            self._wakeup = signal.set_wakeup_fd(-1)
            for signum in self._SIGNALS:
                self._saved[signum] = signal.signal(signum, self._raise)
        except ValueError:          # not the main thread: leave things be
            pass
        return self

    @staticmethod
    def _raise(signum, frame):
        if _SIGNALS["interrupted"]:
            kill_all_children()
            os._exit(130)
        _SIGNALS["interrupted"] = True
        raise KeyboardInterrupt

    def __exit__(self, *exc):
        for signum, handler in self._saved.items():
            signal.signal(signum, handler)
        if self._wakeup is not None:
            signal.set_wakeup_fd(self._wakeup)
        return False


# ─── Pieces of the scan ──────────────────────────────────────

def _database_populated(db_path: str) -> bool:
    if db_path == ':memory:' or not os.path.isfile(db_path):
        return False
    try:
        probe = sqlite3.connect(db_path)
        try:
            return probe.execute("SELECT COUNT(*) FROM files").fetchone()[0] > 0
        finally:
            probe.close()
    except sqlite3.Error:
        return False


def _latest_snapshot(snapshot_dir: str) -> Optional[Path]:
    try:
        snapshots = sorted(Path(snapshot_dir).glob("scan_*.db"))
    except OSError:
        return None
    for snapshot in reversed(snapshots):
        if _database_populated(str(snapshot)):
            return snapshot
    return None


def _restore_from_snapshot(db_path: str, snapshot_dir: str) -> bool:
    """
    --resume with no usable live database (the default config keeps it
    on /dev/shm, which a reboot empties): continue from the newest
    snapshot instead of silently starting over. Returns True if restored.
    """
    if db_path == ':memory:' or _database_populated(db_path):
        return False
    snapshot = _latest_snapshot(snapshot_dir)
    if snapshot is None:
        return False
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    for suffix in ('', '-wal', '-shm'):
        if os.path.exists(db_path + suffix):
            os.remove(db_path + suffix)
    shutil.copyfile(snapshot, db_path)
    logger.warning(
        "--resume: no live database at %s; restored the latest snapshot %s "
        "(progress after it is redone).", db_path, snapshot)
    return True


def _protect_previous_snapshots(db_path: str, snapshot_dir: str) -> None:
    """
    A new scan prunes the snapshot directory down to its own latest 20
    within a couple of hours. If the live database of an earlier scan is
    gone (tmpfs after a reboot), its snapshots are all that is left of it:
    keep the newest under a name the pruning does not touch.
    """
    if _database_populated(db_path):
        return          # _archive_previous_database keeps that one
    snapshot = _latest_snapshot(snapshot_dir)
    if snapshot is None:
        return
    kept = snapshot.with_name(f"previous-{snapshot.name}")
    try:
        os.replace(snapshot, kept)
    except OSError:
        return
    logger.warning(
        "Starting a new scan; the latest snapshot of the previous one was "
        "kept as %s. (To continue that scan instead, stop now and rerun "
        "with --resume after renaming it back to %s.)", kept, snapshot.name)


def _archive_previous_database(db_path: str) -> None:
    """
    A scan without --resume starts from an empty database. If one is
    left from an earlier scan it is moved aside, not deleted and not
    silently mixed into the new scan.
    """
    if db_path == ':memory:' or not os.path.isfile(db_path):
        return
    try:
        probe = sqlite3.connect(db_path)
        try:
            populated = probe.execute("SELECT COUNT(*) FROM files").fetchone()[0] > 0
        finally:
            probe.close()
    except sqlite3.Error:
        populated = os.path.getsize(db_path) > 0
    if not populated:
        return
    archived = f"{db_path}.prev-{time.strftime('%Y%m%d_%H%M%S')}"
    os.replace(db_path, archived)
    for suffix in ('-wal', '-shm'):
        if os.path.exists(db_path + suffix):
            os.remove(db_path + suffix)
    logger.warning(
        "A database from an earlier scan was found. Starting fresh; the old "
        "one was moved to %s. (To continue that scan instead, stop now, move "
        "it back and rerun with --resume.)", archived)


def _phase_a(config: Config, db: sqlite3.Connection, status: StatusWriter,
             should_run_pass, llm: Optional[LLMRouter], skip_understanding: bool):
    """Passes 0-3. Returns the call graph."""
    status.update(phase='A')

    if skip_understanding:
        logger.info(
            "Resuming: the database already holds %d functions; skipping "
            "Passes 0-2.",
            db.execute("SELECT COUNT(*) FROM functions").fetchone()[0])
    else:
        if should_run_pass(0) and config.passes.inventory:
            logger.info("Pass 0: Inventory and fingerprinting...")
            status.update(pass_num=0, pass_name='inventory')
            t0 = time.time()
            stats = run_inventory(
                config.target.repo_root, db,
                config.filtering, config.target.languages
            )
            logger.info(
                f"Pass 0 done in {time.time()-t0:.1f}s: "
                f"{stats['total_files']} files, "
                f"{stats['total_loc']:,} LOC, "
                f"frameworks={stats['frameworks']}"
            )
            status.update(pass_0_stats=stats)

        if should_run_pass(1) and config.passes.sast:
            logger.info("Pass 1: SAST pre-scan...")
            status.update(pass_num=1, pass_name='sast')
            t0 = time.time()
            stats = run_all_sast(config.target.repo_root, db, config.sast)
            logger.info(f"Pass 1 done in {time.time()-t0:.1f}s: {stats}")
            status.update(pass_1_stats=stats)

        if should_run_pass(2) and config.passes.extraction:
            logger.info("Pass 2: Tree-sitter function extraction...")
            status.update(pass_num=2, pass_name='extraction')
            t0 = time.time()
            stats = run_extraction(
                config.target.repo_root, db,
                parallel=config.limits.parser_threads,
            )
            # cflow's edges connect rows of the functions table, so it
            # can only run once extraction has filled it.
            if config.passes.sast and config.sast.cflow.enabled:
                stats['cflow_edges'] = run_cflow(config.target.repo_root, db, config.sast)
            logger.info(f"Pass 2 done in {time.time()-t0:.1f}s: {stats}")
            status.update(pass_2_stats=stats)

    # A language with files but no functions means its grammar did not
    # load or its files did not parse: say so rather than report "clean".
    for language, files, functions in db.execute(
        """
        SELECT fi.language, COUNT(DISTINCT fi.id), COUNT(f.id)
        FROM files fi LEFT JOIN functions f ON f.file_id = fi.id
        WHERE fi.is_generated = 0 GROUP BY fi.language
        """
    ).fetchall():
        if files and not functions:
            hint = ""
            if missing_grammars([language]):
                hint = f" No tree-sitter grammar is installed for it: {grammar_install_hint([language])}"
            logger.error(
                "No functions were extracted from the %d %s file(s); they "
                "will not be analysed.%s", files, language, hint)

    if not should_run_pass(3):
        # Even if skipped, downstream code needs a graph object.
        return build_call_graph(db)

    logger.info("Pass 3: Call graph + priorities + grouping...")
    status.update(pass_num=3, pass_name='callgraph')
    t0 = time.time()
    G = build_call_graph(db)
    compute_risk_scores(db, G, config.risk_scoring)

    grouped = config.passes.grouped_analysis
    max_group_tokens = grouped.max_group_tokens
    if llm is not None:
        max_group_tokens = effective_max_group_tokens(
            grouped.max_group_tokens,
            llm.client("analysis").context_window(),
            config.llm.get_sampling("grouped").num_predict,
            scale=grouped.scale_to_context,
        )
    group_stats = form_function_groups(G, db, max_group_tokens)
    logger.info(
        f"Pass 3 done in {time.time()-t0:.1f}s: "
        f"{G.number_of_nodes()} nodes, {G.number_of_edges()} edges, "
        f"groups (<= {max_group_tokens} tokens each): {group_stats}"
    )
    status.update(pass_3_stats={
        'nodes': G.number_of_nodes(),
        'edges': G.number_of_edges(),
        'groups': group_stats,
    })
    return G


def _log_fuzz_state(caps: FuzzCapabilities, wanted: bool, why_not: str) -> None:
    """Say up front, unmissably, whether this scan can confirm by execution."""
    if not wanted:
        console.print(f"Fuzzing: [yellow]OFF - {escape(why_not)}")
        return
    if caps.enabled:
        console.print(f"Fuzzing: [green]{escape(caps.summary())}")
    else:
        console.print(f"Fuzzing: [bold red]{escape(caps.summary())}")
        logger.warning(
            "FUZZING IS OFF: %s\nThis scan is LLM-only. Findings will be "
            "judged but none can be confirmed by execution, so the report's "
            "top evidence tier will be empty.", caps.reason)
    for warning in caps.warnings:
        logger.warning("Fuzzing: %s", warning)


def _human_duration(seconds: float) -> str:
    if seconds < 120:
        return f"{seconds:.0f} s"
    if seconds < 7200:
        return f"{seconds / 60:.0f} min"
    return f"{seconds / 3600:.1f} h"


def _dry_run_summary(db: sqlite3.Connection, config: Config) -> None:
    """What a real scan of this tree would work on, best target first."""
    from scanner.fuzz.harness import discover_existing_harnesses
    min_tokens = config.filtering.min_function_tokens
    languages = db.execute(
        "SELECT language, COUNT(*), SUM(loc) FROM files WHERE is_generated = 0 "
        "AND is_test = 0 GROUP BY language ORDER BY 2 DESC").fetchall()
    skipped = db.execute(
        "SELECT COALESCE(SUM(is_test), 0), COALESCE(SUM(is_generated), 0) FROM files").fetchone()
    eligible = db.execute(
        "SELECT COUNT(*) FROM functions f JOIN files fi ON f.file_id = fi.id "
        "WHERE fi.is_generated = 0 AND fi.is_test = 0 AND f.token_count >= ?",
        (min_tokens,)).fetchone()[0]
    groups = db.execute("SELECT COUNT(*) FROM function_groups").fetchone()[0]
    top = db.execute(
        "SELECT f.name, fi.path, f.start_line, f.priority FROM functions f "
        "JOIN files fi ON f.file_id = fi.id WHERE fi.is_generated = 0 "
        "AND fi.is_test = 0 AND f.token_count >= ? "
        "ORDER BY f.priority DESC LIMIT 15", (min_tokens,)).fetchall()
    console.rule("[bold]Dry run: what a scan would cover")
    console.print("Source:  " + ", ".join(
        f"{lang} {n} files / {loc or 0:,} lines" for lang, n, loc in languages)
        + (f"  (skipped: {skipped[0]} test, {skipped[1]} generated files)"
           if any(skipped) else ""), highlight=False)
    individual = config.passes.individual_analysis
    console.print(
        f"LLM lane: {eligible:,} functions (of >= {min_tokens} tokens) and "
        f"{groups:,} call chains, up to {len(individual.lenses)} lenses each"
        + (" (gated by relevance)" if individual.lens_gating else ""),
        highlight=False)
    harnesses = discover_existing_harnesses(config.target.repo_root)
    console.print(
        f"Fuzz lane: {len(harnesses)} fuzz harness(es) found in the repository"
        + (": " + ", ".join(h.path for h in harnesses[:5])
           + (" ..." if len(harnesses) > 5 else "") if harnesses else
           " (the model will write some; fuzzing.build decides how they are built)"),
        highlight=False)
    if top:
        console.print("Analysed first (highest priority):")
        for name, path, line, priority in top:
            console.print(f"  {priority:6.1f}  {name}  {path}:{line}",
                          highlight=False, markup=False)


def _final_summary(stats: dict) -> None:
    by_tier = stats.get('by_tier') or {}
    if not by_tier:
        return
    console.print(
        f"Findings:   [bold red]{by_tier.get('crash_reproduced', 0)} reproduced "
        f"crash(es)[/], {by_tier.get('executed_check', 0)} supported by an "
        f"executed check, {by_tier.get('judge_confirmed', 0)} judge-confirmed, "
        f"{by_tier.get('unverified', 0)} unverified")
    for fmt, path in (stats.get('paths') or {}).items():
        console.print(f"  {fmt.upper():5} [yellow]{escape(str(path))}")


# ─── Main orchestration ──────────────────────────────────────

async def run_scan(
    config: Config,
    resume: bool = False,
    dry_run: bool = False,
    pass_filter: str | None = None,
    status_file: str | None = None,
    no_fuzz: bool = False,
    fuzz_only: bool = False,
) -> int:
    """
    Run the scan.

    Args:
        config: validated Config object
        resume: continue the scan in the existing database
        dry_run: skip everything that needs a model or a fuzzer
        pass_filter: comma-separated pass numbers to run (e.g. "0,1,2,3")
        status_file: path to write JSON status for monitoring
        no_fuzz: do not start the fuzzing lane (LLM-only scan)
        fuzz_only: run the fuzzing lane without Passes 4-7

    Returns the exit code (see the module docstring).
    """
    start_time = time.time()

    allowed_passes: set[int] | None = None
    if pass_filter:
        try:
            allowed_passes = {int(p.strip()) for p in pass_filter.split(',')}
        except ValueError:
            logger.error(f"Invalid --passes value: {pass_filter!r}. Use comma-separated ints.")
            return 5
    if fuzz_only and (dry_run or no_fuzz):
        logger.error("--fuzz-only cannot be combined with --dry-run or --no-fuzz.")
        return 5

    def should_run_pass(pass_num: int) -> bool:
        """Whether a pass should run, considering dry-run, fuzz-only and the filter."""
        if allowed_passes is not None:
            return pass_num in allowed_passes
        if (dry_run or fuzz_only) and pass_num in (4, 5, 6, 7):
            return False
        return True

    status = StatusWriter(status_file)
    status.update(status='starting')
    if dry_run:
        console.print("[bold yellow]DRY RUN: no model, no fuzzing (Passes 4-7 skipped)")
        status.update(mode='dry_run')

    analysis_wanted = any(should_run_pass(p) for p in (4, 5))
    llm_passes_wanted = any(should_run_pass(p) for p in (4, 5, 6, 7))
    fuzz_wanted = (analysis_wanted or fuzz_only) and not dry_run and not no_fuzz
    fuzz_off_reason = (
        "dry run" if dry_run else "--no-fuzz" if no_fuzz
        else "Passes 4/5 are not selected")

    # ─── Validate environment before doing any work ──────────
    errors, warnings, llm_errors = validate_environment(
        config, check_llm=llm_passes_wanted, split_llm=True)
    llm_for_fuzz_only = False
    if fuzz_only and not errors:
        # Fuzz-only can use a model (to write harnesses and triage
        # crashes) but does not need one: a missing endpoint is a warning,
        # not a blocking error.
        _, fuzz_llm_warnings, fuzz_llm_errors = validate_environment(
            config, check_llm=True, split_llm=True)
        if fuzz_llm_errors:
            warnings.append(
                "no usable model endpoint, so --fuzz-only will run only "
                "harnesses that already exist and triage crashes by rule: "
                + fuzz_llm_errors[0])
        else:
            llm_for_fuzz_only = True
            warnings = fuzz_llm_warnings
    for w in warnings:
        logger.warning(f"Environment warning: {w}")
    if errors:
        for e in errors:
            logger.error(f"Environment error: {e}")
        logger.error(f"{len(errors)} blocking environment error(s). Fix them and rerun.")
        status.update(status='failed', error=errors[0][:500])
        return 4
    if llm_errors:
        # The model is needed (analysis passes) but its endpoint is
        # unreachable or not serving the configured model. Exit 2, the
        # documented "model endpoint not usable at startup".
        for e in llm_errors:
            logger.error(f"Model endpoint error: {e}")
        logger.error(
            "The model endpoint is not usable at startup. Start the server "
            "and load the model, then rerun (--check shows what the scanner "
            "sees). To run without a model: --fuzz-only (fuzzing lane only) "
            "or --dry-run (Phase A only).")
        status.update(status='failed', error=llm_errors[0][:500])
        return 2

    # ─── Model endpoints ─────────────────────────────────────
    llm: Optional[LLMRouter] = None
    if llm_passes_wanted or llm_for_fuzz_only:
        llm = LLMRouter(config.llm, debug=config.debug)
        problem = await llm.startup()
        if problem:
            logger.error(
                "The model endpoint is not usable: %s. Check that the server "
                "is running and the model is loaded (--check shows what the "
                "scanner sees).", problem)
            status.update(status='failed', error=problem[:500])
            return 2

    # ─── Fuzzing toolchain ───────────────────────────────────
    caps = FuzzCapabilities(False, fuzz_off_reason)
    if fuzz_wanted:
        caps = await toolchain.detect(
            config.fuzzing, config.target.repo_root, config.target.languages)
        if not caps.enabled and (config.fuzzing.enabled is True or fuzz_only):
            logger.error(
                "Fuzzing was requested (%s) but cannot run: %s",
                "--fuzz-only" if fuzz_only else "fuzzing.enabled: true", caps.reason)
            status.update(status='failed', error=caps.reason[:500])
            return 4

    # ─── Initialize database ─────────────────────────────────
    if resume or fuzz_only:
        _restore_from_snapshot(config.database.path, config.database.snapshot_dir)
    elif allowed_passes is None:
        _protect_previous_snapshots(config.database.path, config.database.snapshot_dir)
        _archive_previous_database(config.database.path)
    db = open_db(config.database.path)

    # Find schema.sql relative to this file (works for any install location)
    schema_path = Path(__file__).parent.parent / 'sql' / 'schema.sql'
    if not schema_path.is_file():
        logger.error(
            f"schema.sql not found at {schema_path}. "
            f"The scanner package appears to be installed without the "
            f"sql/ directory. Re-run setup or reinstall from the source tree."
        )
        db.close()
        return 6
    try:
        init_database(db, str(schema_path))
    except SchemaError as e:
        logger.error(str(e))
        db.close()
        return 6

    populated = db.execute("SELECT COUNT(*) FROM functions").fetchone()[0] > 0
    if (resume or fuzz_only) and populated:
        reset = reset_interrupted_work(db)
        if any(reset.values()):
            logger.info("Resuming: interrupted work reset to pending: %s", reset)
    elif resume:
        logger.warning("--resume: the database is empty; starting a new scan.")

    cursor = db.cursor()
    cursor.execute(
        "INSERT INTO scan_runs (repo_root, project_name, status, notes) "
        "VALUES (?, ?, 'running', ?)",
        (config.target.repo_root, config.target.project_name,
         'resume' if resume else None)
    )
    run_id = cursor.lastrowid
    db.commit()

    def end_run(state: str, note: str = "") -> None:
        db.execute(
            "UPDATE scan_runs SET completed_at = datetime('now'), status = ?, "
            "notes = COALESCE(?, notes) WHERE id = ?",
            (state, note or None, run_id))
        db.commit()

    snapshot_daemon = SnapshotDaemon(
        config.database.path,
        config.database.snapshot_dir,
        config.database.snapshot_interval_seconds,
    )
    snapshot_daemon.start()
    report_daemon = ReportDaemon(db, config, status, llm)
    progress_daemon = ProgressDaemon(db, config, status, llm)
    lane: Optional[FuzzLane] = None

    # ─── Header ──────────────────────────────────────────────
    console.rule("[bold cyan]Vulnerability Scanner")
    console.print(f"Target:  [yellow]{escape(config.target.repo_root)}")
    console.print(f"Project: [yellow]{escape(config.target.project_name)}")
    if llm is not None:
        for client in llm.clients():
            console.print(
                f"Model:   [yellow]{escape(client.backend.describe())}[/] "
                f"(context window {client.context_window():,} tokens, "
                f"{client.config.max_concurrent_requests} concurrent)")
        if not llm.judge_is_independent() and config.passes.judge_verification:
            console.print(
                "         judge = same model as the finder "
                "(set llm.roles.judge for an independent one)")
    else:
        console.print("Model:   [yellow]none (not needed for this run)")
    _log_fuzz_state(caps, fuzz_wanted, fuzz_off_reason)
    console.print(f"DB:      [yellow]{escape(config.database.path)}")
    console.print(f"Reports: [yellow]{escape(config.output.reports_dir)}[/] "
                  f"({escape(config.target.project_name)}_latest.html is "
                  f"rewritten as the scan runs)")
    console.print(f"Log:     [yellow]{escape(config.logging.log_file)}")
    if status_file:
        console.print(f"Status:  [yellow]{escape(status_file)}")
    console.print()

    def interim_report(reason: str) -> None:
        """Best-effort report on an abnormal exit."""
        if not config.passes.reporting:
            return
        try:
            db.commit()
            result = write_reports(db, config, final=False)
            logger.warning(
                "%s - interim report written: %s (%s)", reason,
                result['paths'].get('html') or result['paths'], result['by_tier'])
        except Exception:
            logger.exception("Could not write the interim report")

    try:
        # ─── PHASE A: UNDERSTAND (CPU only) ──────────────────
        console.rule("[bold]Phase A: Understand the codebase")
        with _interruptible_while_blocking():
            G = _phase_a(config, db, status, should_run_pass, llm,
                         skip_understanding=(resume or fuzz_only) and populated)

        has_native = db.execute(
            "SELECT COUNT(*) FROM files WHERE language IN ('c', 'cpp') "
            "AND is_generated = 0").fetchone()[0] > 0
        if caps.enabled and not has_native:
            caps = FuzzCapabilities(
                False, "the target has no C or C++ source files (the only "
                       "languages the fuzzing lane supports so far)")
            logger.warning("FUZZING IS OFF: %s. This scan is LLM-only.", caps.reason)

        # ─── PHASE B: ANALYZE (two lanes) ────────────────────
        console.rule("[bold]Phase B: LLM analysis + fuzzing")
        status.update(phase='B', status='running')
        budget_hours = config.analysis.time_budget_hours
        deadline = time.time() + budget_hours * 3600 if budget_hours > 0 else None
        if deadline:
            logger.info(
                "Time budget: %.2f h for analysis and fuzzing, best targets "
                "first. Judging of what is left and reporting follow.", budget_hours)
        context_builder = ContextBuilder(db, G, config.target.repo_root)

        if caps.enabled:
            lane = FuzzLane(config, db, G, caps, llm,
                            context_builder=context_builder, deadline=deadline)
            lane.on_confirmed.append(report_daemon.poke)
            report_daemon.lane = lane
            await lane.start()
        report_daemon.start()
        progress_daemon.start()

        engine = None
        if fuzz_only:
            status.update(pass_name='fuzz_only')
            fuzz_stats = await lane.run_until_idle()
            logger.info(f"Fuzzing done: {fuzz_stats}")
            status.update(fuzz=fuzz_stats)
            if lane.failed_reason:
                # Fuzzing was the whole point of this run.
                logger.error(
                    "Fuzz-only run could not fuzz: %s\nFix "
                    "fuzzing.build in the config and rerun.", lane.failed_reason)
                end_run('failed', f"fuzz build failed: {lane.failed_reason}"[:500])
                status.update(status='failed', error=lane.failed_reason[:500])
                return 4

        elif analysis_wanted:
            status.update(pass_num=4, pass_name='analysis')
            stats, engine = await run_analysis(
                db, llm, G, config, lane=lane, deadline=deadline,
                functions=should_run_pass(4), groups=should_run_pass(5),
                context_builder=context_builder)
            logger.info(f"Passes 4+5 done: {stats}")
            status.update(pass_4_stats=stats)

            if lane is not None:
                # Let every built-but-never-run target have its slice;
                # crashes confirmed meanwhile still seed variant analysis.
                waiting = db.execute(
                    "SELECT COUNT(*) FROM fuzz_targets WHERE status IN "
                    "('pending', 'building') OR (status = 'ready' AND slices = 0)"
                ).fetchone()[0]
                if waiting and not (deadline and time.time() >= deadline):
                    logger.info(
                        "LLM analysis finished; %d fuzz target(s) still to "
                        "build or run - giving each one slice (%ds).",
                        waiting, config.fuzzing.slice_seconds)
                status.update(pass_name='fuzzing_remaining_targets')
                finishing = asyncio.create_task(lane.finish())
                while not finishing.done():
                    await engine.run_pending_variants()
                    await asyncio.wait([finishing], timeout=2)
                await finishing
                fuzz_stats = await lane.stop()
                await engine.run_pending_variants()
                logger.info(f"Fuzzing done: {fuzz_stats}")
                status.update(fuzz=fuzz_stats)

        if should_run_pass(6) and config.passes.architecture_analysis:
            if deadline and time.time() >= deadline:
                logger.info("Pass 6: skipped (time budget used up)")
            else:
                logger.info("Pass 6: Architecture analysis...")
                status.update(pass_num=6, pass_name='architecture_analysis')
                stats = await run_pass_6(db, llm, G, config, deadline=deadline)
                logger.info(f"Pass 6 done: {stats}")
                status.update(pass_6_stats=stats)

        # ─── PHASE C: VERIFY ─────────────────────────────────
        console.rule("[bold]Phase C: Verify findings")
        status.update(phase='C')

        if should_run_pass(7) and config.passes.judge_verification:
            logger.info("Pass 7: judging findings not judged inline...")
            status.update(pass_num=7, pass_name='judge_verification')
            stats = await run_pass_7(db, llm, config, context_builder)
            logger.info(f"Pass 7 done: {stats}")
            status.update(pass_7_stats=stats)

            # A finding confirmed only now is as good a seed for variant
            # analysis as one confirmed inline; what that turns up is
            # judged in turn. One round: variants do not seed variants.
            if engine is not None and not (deadline and time.time() >= deadline):
                engine.reschedule_variants()
                if await engine.run_pending_variants():
                    stats = await run_pass_7(db, llm, config, context_builder)
                    logger.info(
                        f"Variant analysis of late-confirmed findings done: "
                        f"{engine.stats['variant_findings']} variant finding(s) "
                        f"in total; judged: {stats}")

        # ─── PHASE D: REPORT ─────────────────────────────────
        await progress_daemon.stop()
        await report_daemon.stop()
        console.rule("[bold]Phase D: Generate reports")
        status.update(phase='D')

        if dry_run:
            _dry_run_summary(db, config)

        pending, failed = db.execute(
            "SELECT COALESCE(SUM(f.scan_status = 'pending'), 0), "
            "COALESCE(SUM(f.scan_status = 'error'), 0) "
            "FROM functions f JOIN files fi ON f.file_id = fi.id "
            "WHERE fi.is_generated = 0 AND fi.is_test = 0 "
            "AND f.token_count >= ?", (config.filtering.min_function_tokens,)
        ).fetchone()
        groups_pending = groups_failed = 0
        if should_run_pass(5) and not fuzz_only:
            groups_pending, groups_failed = db.execute(
                "SELECT COALESCE(SUM(scan_status = 'pending'), 0), "
                "COALESCE(SUM(scan_status = 'error'), 0) FROM function_groups"
            ).fetchone()
        # A function whose model calls failed has not been analysed
        # either: the run is not complete until --resume has retried it.
        complete = not (analysis_wanted and (
            pending or failed or groups_pending or groups_failed))
        problems = []
        if pending:
            problems.append(f"{pending} functions not analysed (time budget)")
        if failed:
            problems.append(f"{failed} functions whose model calls failed")
        if groups_pending:
            problems.append(f"{groups_pending} function groups not analysed (time budget)")
        if groups_failed:
            problems.append(f"{groups_failed} function groups whose model calls failed")
        end_run('complete' if complete else 'partial',
                "" if complete else "; ".join(problems))

        report_stats: dict = {}
        if should_run_pass(8) and config.passes.reporting:
            status.update(pass_num=8, pass_name='reporting')
            report_stats = run_pass_8(db, config, final=True)
            status.update(pass_8_stats=report_stats)

        elapsed = time.time() - start_time
        console.rule("[bold green]Dry run complete" if dry_run
                     else "[bold green]Scan complete" if complete
                     else "[bold yellow]Scan incomplete")
        console.print(f"Total time: [yellow]{_human_duration(elapsed)}")
        if pending and analysis_wanted:
            console.print(
                f"[yellow]{pending} lower-priority functions were not analysed "
                f"(time budget). Rerun with --resume to continue.")
        if failed and analysis_wanted:
            console.print(
                f"[yellow]{failed} functions were not fully analysed because "
                f"model calls failed. Rerun with --resume to retry them.")
        if (groups_pending or groups_failed) and analysis_wanted:
            console.print(
                f"[yellow]{groups_pending + groups_failed} function groups were "
                f"not analysed (time budget or failed model calls). Rerun "
                f"with --resume to continue.")
        _final_summary(report_stats)
        status.update(
            phase='done', elapsed_hours=elapsed / 3600,
            status='complete' if complete else 'partial',
            findings_by_evidence=report_stats.get('by_tier'),
        )
        return 0

    except (asyncio.CancelledError, KeyboardInterrupt):
        logger.warning("Scan interrupted. Rerun with --resume to continue it.")
        if lane is not None:
            await lane.stop()
        end_run('aborted')
        interim_report("Interrupted")
        status.update(status='aborted', elapsed_hours=(time.time() - start_time) / 3600)
        return 130

    except LLMUnavailableError as e:
        logger.error(
            "The model endpoint stopped answering: %s\nThe scan cannot "
            "continue. Everything found so far is kept; restart the model "
            "server and rerun with --resume.", e)
        if lane is not None:
            await lane.stop()
        end_run('failed', f"model endpoint unavailable: {e}"[:500])
        interim_report("Model endpoint lost")
        status.update(status='failed', error=str(e)[:500])
        return 7

    except Exception as e:
        logger.exception(f"Scan failed: {e}")
        if lane is not None:
            try:
                await lane.stop()
            except Exception:
                logger.exception("Could not stop the fuzzing lane cleanly")
        end_run('failed', str(e)[:500])
        interim_report("Scan failed")
        status.update(status='failed', error=str(e)[:500])
        return 1

    finally:
        await progress_daemon.stop()
        await report_daemon.stop()
        await snapshot_daemon.stop()
        db.close()


def _lane_plan(config: Config) -> list[str]:
    """One line per lane: what a scan with this config will do."""
    individual = config.passes.individual_analysis
    llm_parts = []
    if individual.enabled:
        gating = (f", gated by relevance (always: {', '.join(individual.core_lenses)})"
                  if individual.lens_gating else "")
        llm_parts.append(f"{len(individual.lenses)} lenses per function{gating}")
    if config.passes.grouped_analysis.enabled:
        llm_parts.append("call chains analysed together")
    if config.analysis.variant_analysis:
        llm_parts.append("variant search after each confirmed bug")
    if config.passes.architecture_analysis:
        llm_parts.append("per-module architecture review")
    if config.passes.judge_verification:
        llm_parts.append("every finding judged")
    fuzz = config.fuzzing
    fuzz_parts = []
    if fuzz.use_existing_harnesses:
        fuzz_parts.append("harnesses found in the repository")
    if fuzz.generate_harnesses:
        fuzz_parts.append(f"up to {fuzz.max_generated_targets} model-written harnesses")
    if fuzz.hypotheses:
        fuzz_parts.append(f"up to {fuzz.max_hypothesis_targets} targets aimed at LLM findings")
    budget = config.analysis.time_budget_hours
    return [
        "LLM lane:  " + ("; ".join(llm_parts) or "nothing enabled"),
        "Fuzz lane: " + ("; ".join(fuzz_parts) or "nothing enabled")
        + f"; {fuzz.slice_seconds}s slices, at most "
          f"{fuzz.max_seconds_per_target / 3600:g} h per target",
        "Budget:    " + (f"{budget:g} h, best targets first, then judge and report"
                         if budget else "none (runs until everything is analysed; "
                         "--time-budget HOURS to cap it)"),
    ]


async def run_check(config: Config, no_fuzz: bool = False) -> int:
    """
    --check: report what a scan with this config would have to work
    with - model endpoints, context windows, fuzzing toolchain, sandbox
    - without scanning anything.
    """
    console.rule("[bold cyan]Preflight check")
    console.print(f"Target:  {escape(config.target.repo_root)} "
                  f"(project name {escape(config.target.project_name)!r}, "
                  f"languages {', '.join(config.target.languages)})")
    errors, warnings = validate_environment(config, check_llm=True)

    if not errors:
        try:
            llm = LLMRouter(config.llm, debug=config.debug)
            for client in llm.clients():
                try:
                    # Show the model a blank llm.model resolves to.
                    await asyncio.to_thread(client.backend.resolve_model)
                except Exception:
                    pass
                roles = [role for role in LLM_ROLES if llm.client(role) is client]
                console.print(
                    f"Model:   [green]{escape(client.backend.describe())}[/] "
                    f"(context window {client.context_window():,} tokens, "
                    f"{client.config.max_concurrent_requests} concurrent requests)"
                    + ("" if len(roles) == len(LLM_ROLES)
                       else f" for {', '.join(roles)}"))
            if not llm.judge_is_independent():
                console.print(
                    "         judge = same model as the finder; an independent "
                    "judge (llm.roles.judge) filters false positives better")
        except Exception as e:      # a config the router cannot be built from
            errors.append(f"LLM configuration: {e}")

    if no_fuzz or config.fuzzing.enabled is False:
        console.print("Fuzzing: [yellow]OFF (disabled)")
    else:
        caps = await toolchain.detect(
            config.fuzzing, config.target.repo_root, config.target.languages)
        _log_fuzz_state(caps, True, "")
        if not caps.enabled and config.fuzzing.enabled is True:
            errors.append(f"fuzzing.enabled is true but fuzzing cannot run: {caps.reason}")
        if caps.enabled:
            mode = config.fuzzing.build.mode
            console.print(
                f"         build mode: {mode}"
                + (" (best-effort per-file compilation; see README "
                   "'Fuzz builds')" if mode == 'auto' else ''))
            console.print(
                f"         {config.fuzzing.effective_workers} fuzz workers, "
                f"scratch dir {config.fuzzing.scratch_dir}")

    for line in _lane_plan(config):
        console.print(escape(line), highlight=False)
    console.print(f"DB:      {escape(config.database.path)}")
    console.print(f"Reports: {escape(config.output.reports_dir)}")
    console.print(f"Log:     {escape(config.logging.log_file)}")
    for w in warnings:
        console.print(f"[yellow]warning:[/] {escape(w)}", highlight=False)
    for e in errors:
        console.print(f"[bold red]error:[/] {escape(e)}", highlight=False)
    if errors:
        console.print(f"[bold red]{len(errors)} blocking problem(s).")
        return 4
    console.print("[bold green]Ready to scan.")
    return 0


async def run_test_build(config: Config, harness: str = "") -> int:
    """
    --test-build [HARNESS]: try the fuzz build without scanning. Runs the
    recipe (recipe mode), then builds the given harness, or every
    LLVMFuzzerTestOneInput harness in the repository, and prints for
    each one the binary or the first compiler errors. No model needed.
    """
    from scanner.fuzz.build import Builder
    from scanner.fuzz.harness import discover_existing_harnesses

    console.rule("[bold cyan]Fuzz build test")
    caps = await toolchain.detect(
        config.fuzzing, config.target.repo_root, config.target.languages)
    _log_fuzz_state(caps, True, "")
    if not caps.enabled:
        return 4
    repo = config.target.repo_root
    if harness:
        path = os.path.abspath(harness)
        if not os.path.isfile(path):
            console.print(f"[bold red]error:[/] no such harness file: {escape(harness)}")
            return 5
        language = 'cpp' if path.lower().endswith(('.cc', '.cpp', '.cxx', '.c++')) else 'c'
        harnesses = [(os.path.basename(path), path, language)]
    else:
        harnesses = [(h.path, os.path.join(repo, h.path), h.language)
                     for h in discover_existing_harnesses(repo)]

    # Auto mode finds the sources a harness needs through the function
    # index, so build one (Phase A without SAST: seconds to minutes).
    db = sqlite3.connect(":memory:")
    init_database(db, str(Path(__file__).parent.parent / 'sql' / 'schema.sql'))
    run_inventory(repo, db, config.filtering, config.target.languages)
    run_extraction(repo, db, parallel=config.limits.parser_threads)

    scratch = os.path.join(config.fuzzing.scratch_dir, "build-test")
    caps.sandbox.make_writable_dir(scratch)
    builder = Builder(config.fuzzing, caps.sandbox, repo, db)
    console.print(f"Build mode: {config.fuzzing.build.mode}; output under {escape(scratch)}")
    if not await builder.prepare(scratch):
        console.print("[bold red]The build recipe failed:[/]")
        console.print(escape(builder.prepare_error), markup=False, highlight=False)
        console.print("Fix fuzzing.build.setup_commands and rerun --test-build.")
        return 4
    if config.fuzzing.build.mode == 'recipe' or config.fuzzing.build.setup_commands:
        console.print(f"[green]Recipe OK[/] (build tree: {escape(builder.source_root)})")
    if not harnesses:
        console.print(
            "No LLVMFuzzerTestOneInput harness found in the repository. Give one "
            "to try: --test-build path/to/harness.c (during a scan the model "
            "writes harnesses and builds them the same way).")
        return 0

    failures = 0
    for name, path, language in harnesses[:30]:
        work_dir = os.path.join(scratch, re.sub(r'[^A-Za-z0-9_.-]+', '_', name))
        caps.sandbox.make_writable_dir(work_dir)
        result = await builder.build(work_dir, path, language, sources=[])
        if result.ok:
            console.print(f"[green]OK  [/] {escape(name)} -> {escape(result.binary)}",
                          soft_wrap=True)
            console.print(f"      try it: cd {escape(work_dir)} && ./fuzzer -runs=10000",
                          highlight=False, soft_wrap=True)
        else:
            failures += 1
            errors = [line for line in result.output.splitlines()
                      if re.search(r'\berror\b|undefined reference|undefined symbol', line)]
            console.print(f"[bold red]FAIL[/] {escape(name)}  (build script: "
                          f"{escape(result.script or '?')})")
            for line in (errors or result.output.splitlines()[-5:])[:6]:
                console.print(f"      {line}", markup=False, highlight=False)
    if len(harnesses) > 30:
        console.print(f"(only the first 30 of {len(harnesses)} harnesses were tried)")
    if failures:
        console.print(
            f"[bold red]{failures} of {min(len(harnesses), 30)} harness(es) did not build.[/] "
            + ("Auto mode compiles single files and cannot run the project's "
               "build system: write a fuzzing.build recipe (README 'Fuzz builds')."
               if config.fuzzing.build.mode == 'auto' else
               "Check fuzzing.build.link_args and include_dirs against the "
               "errors above."))
        return 4
    console.print("[bold green]Every harness built.")
    return 0


# ─── CLI entry ───────────────────────────────────────────────

EXIT_CODES_HELP = """\
exit codes:
  0    finished (also: stopped at the time budget; see the report for what is left)
  1    the scan failed unexpectedly (see the log; an interim report is written)
  2    the model endpoint is not usable at startup
  4    configuration or environment problem (the message names the key or tool)
  5    bad command-line arguments
  6    database schema missing or incompatible
  7    the model endpoint stopped answering mid-scan (fix it, then --resume)
  130  interrupted (Ctrl-C / SIGTERM; rerun with --resume to continue)

shortest path, no config file (writes everything under ./scan-out):
  python -m scanner.main --target /path/to/code --backend strata --check
  python -m scanner.main --target /path/to/code --backend strata --time-budget 2
"""


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m scanner.main",
        description="LLM + fuzzing vulnerability scanner. Reads a C/C++ (or "
                    "other) codebase with a local model, fuzzes it with "
                    "libFuzzer at the same time, and writes HTML/SARIF/JSON "
                    "reports ranked by evidence.",
        epilog=EXIT_CODES_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    where = parser.add_argument_group("what to scan and where output goes")
    where.add_argument(
        '--config', metavar='FILE',
        help='Config file (see config.example.yaml). Optional: without it '
             'built-in defaults are used, --target is required and output '
             'goes to ./scan-out unless --workdir says otherwise.'
    )
    where.add_argument(
        '--target', metavar='PATH',
        help='Source tree to scan; overrides target.repo_root.'
    )
    where.add_argument(
        '--workdir', metavar='DIR',
        help='Keep everything the scanner writes (database, snapshots, '
             'reports, log, fuzzing scratch) under this directory, '
             'overriding the paths in the config.'
    )
    model = parser.add_argument_group(
        "model endpoint (override the config's llm section)")
    model.add_argument(
        '--backend', choices=('strata', 'ollama', 'openai'),
        help='strata: a Strata-launched server (default URL '
             'http://127.0.0.1:8080/v1); ollama: the Ollama API '
             '(http://127.0.0.1:11434); openai: any OpenAI-compatible '
             'server (give --base-url).'
    )
    model.add_argument(
        '--base-url', metavar='URL',
        help='Model server URL, e.g. http://127.0.0.1:8080/v1 (for ollama: '
             'its host, e.g. http://127.0.0.1:11434).'
    )
    model.add_argument(
        '--model', metavar='NAME',
        help='Model name. Optional for strata/openai (the first model the '
             'server lists is used); required for ollama.'
    )
    mode = parser.add_argument_group("what to run")
    mode.add_argument(
        '--check', action='store_true',
        help='Preflight only: verify the model endpoint(s) and the fuzzing '
             'toolchain, print what the scan would use, and exit.'
    )
    mode.add_argument(
        '--test-build', nargs='?', const='', default=None, metavar='HARNESS',
        help='Try the fuzz build only: run the fuzzing.build recipe, then '
             'build HARNESS (a file defining LLVMFuzzerTestOneInput) or, '
             'without it, every such harness in the repository, and show '
             'what failed. No model needed.'
    )
    mode.add_argument(
        '--resume', action='store_true',
        help='Continue the scan in the existing database: finished work is '
             'kept, interrupted and failed items are retried. Without this '
             'flag an existing database is moved aside and a new scan starts.'
    )
    mode.add_argument(
        '--time-budget', type=float, default=None, metavar='HOURS',
        help='Stop analysis and fuzzing after this many hours (best targets '
             'are done first), then judge and report. Overrides '
             'analysis.time_budget_hours. Continue later with --resume.'
    )
    mode.add_argument(
        '--no-fuzz', action='store_true',
        help='LLM-only scan: do not start the fuzzing lane.'
    )
    mode.add_argument(
        '--fuzz-only', action='store_true',
        help='Run the fuzzing lane without LLM analysis passes. With '
             '--resume this keeps fuzzing the targets of an earlier scan.'
    )
    mode.add_argument(
        '--dry-run', action='store_true',
        help='Run Phase A (understand) + Phase D (report) only: no model, '
             'no fuzzing. Shows what would be scanned (files, functions, '
             'priorities) in minutes.'
    )
    mode.add_argument(
        '--passes', type=str, default=None, metavar='N,N',
        help='Comma-separated list of pass numbers to run (e.g. "0,1,2,3"). '
             'Operates on the existing database; later passes require the '
             'earlier ones to have been run.'
    )
    mode.add_argument(
        '--status-file', type=str, default=None, metavar='PATH',
        help='Write JSON status (phase, progress, findings by tier, fuzzing '
             'counters, report path) here for external monitoring. Default '
             'with --workdir: DIR/status.json.'
    )
    return parser.parse_args(argv)


def _cli_overrides(args: argparse.Namespace, have_config: bool) -> dict:
    """The llm settings given on the command line, as config overrides."""
    llm: dict = {}
    backend = args.backend or (None if have_config else 'strata')
    if backend:
        llm['backend'] = backend
    if args.base_url:
        if (backend or '') == 'ollama':
            llm['host'] = args.base_url
        else:
            llm['base_url'] = args.base_url
    if args.model is not None:
        llm['model'] = args.model
    return {'llm': llm} if llm else {}


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)

    if args.config is None and not args.target:
        print("error: give --target PATH (and optionally --config FILE). "
              "Run with --help for an example.", file=sys.stderr)
        return 5
    try:
        config = load_config(args.config, target=args.target,
                             overrides=_cli_overrides(args, args.config is not None))
    except (FileNotFoundError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 4

    workdir = args.workdir
    if workdir is None and args.config is None:
        workdir = 'scan-out'
    if workdir:
        apply_workdir(config, workdir)
    if config.workdir and args.status_file is None:
        args.status_file = str(Path(config.workdir) / 'status.json')
    if args.time_budget is not None:
        config.analysis.time_budget_hours = max(0.0, args.time_budget)

    setup_logging(config.logging.level, config.logging.log_file)

    if args.check:
        return asyncio.run(run_check(config, no_fuzz=args.no_fuzz))
    if args.test_build is not None:
        return asyncio.run(run_test_build(config, args.test_build))

    # SIGINT and SIGTERM (systemd stop) cancel the scan task; run_scan
    # then stops the fuzzers, writes an interim report and returns 130.
    # A second signal skips the orderly shutdown: every sandboxed process
    # group is killed and the process exits at once.
    loop = asyncio.new_event_loop()
    code = 1
    try:
        task = loop.create_task(run_scan(
            config,
            resume=args.resume,
            dry_run=args.dry_run,
            pass_filter=args.passes,
            status_file=args.status_file,
            no_fuzz=args.no_fuzz,
            fuzz_only=args.fuzz_only,
        ))

        def on_signal() -> None:
            if _SIGNALS["interrupted"]:
                logger.warning("Second interrupt: killing child processes and exiting now.")
                kill_all_children()
                logging.shutdown()
                os._exit(130)
            _SIGNALS["interrupted"] = True
            task.cancel()

        for signum in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(signum, on_signal)
            except (NotImplementedError, RuntimeError):
                pass
        try:
            code = loop.run_until_complete(task)
        except asyncio.CancelledError:
            code = 130
        if code in (7, 130) and not args.dry_run:
            console.print(f"To continue this scan: [bold]{escape(_resume_command(argv))}",
                          soft_wrap=True)
        return code
    finally:
        try:
            _cancel_remaining_tasks(loop)
            loop.run_until_complete(loop.shutdown_asyncgens())
        finally:
            loop.close()
            kill_all_children()
        if _SIGNALS["interrupted"]:
            # Model requests run in worker threads that cannot be
            # cancelled; a normal interpreter exit would wait for each of
            # them to time out (llm.request_timeout_seconds) before the
            # process ends. Everything worth keeping is written by now.
            logging.shutdown()
            sys.stdout.flush()
            sys.stderr.flush()
            os._exit(code)


def _resume_command(argv: Optional[list[str]]) -> str:
    """The command line that continues the scan just stopped."""
    import shlex
    wrapper = os.environ.get('SCANNER_RESUME_COMMAND')   # scripts/run-scan.sh
    if wrapper:
        return wrapper.strip() + ("" if "--resume" in wrapper.split() else " --resume")
    args = list(sys.argv[1:] if argv is None else argv)
    if '--resume' not in args:
        args.append('--resume')
    return " ".join([sys.executable, "-m", "scanner.main"]
                    + [shlex.quote(a) for a in args])


def _cancel_remaining_tasks(loop: asyncio.AbstractEventLoop) -> None:
    """
    Cancel and wait for tasks the scan left behind (as asyncio.run does):
    a task destroyed while pending never runs the cleanup that kills its
    subprocess.
    """
    pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
    if not pending:
        return
    for t in pending:
        t.cancel()
    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))


if __name__ == '__main__':
    sys.exit(main())
