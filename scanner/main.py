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
    handlers.append(rich_handler)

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

    def __init__(self, path: str | None, interval: int = 30):
        self.path = path
        self.interval = interval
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


def _final_summary(stats: dict, config: Config) -> None:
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
    errors, warnings = validate_environment(config, check_llm=llm_passes_wanted)
    llm_for_fuzz_only = False
    if fuzz_only and not errors:
        # Fuzz-only can use a model (to write harnesses and triage
        # crashes) but does not need one.
        fuzz_llm_errors, fuzz_llm_warnings = validate_environment(config, check_llm=True)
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
    console.print(f"Reports: [yellow]{escape(config.output.reports_dir)}")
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
                functions=should_run_pass(4), groups=should_run_pass(5))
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
        await report_daemon.stop()
        console.rule("[bold]Phase D: Generate reports")
        status.update(phase='D')

        pending, failed = db.execute(
            "SELECT COALESCE(SUM(f.scan_status = 'pending'), 0), "
            "COALESCE(SUM(f.scan_status = 'error'), 0) "
            "FROM functions f JOIN files fi ON f.file_id = fi.id "
            "WHERE fi.is_generated = 0 AND fi.is_test = 0 "
            "AND f.token_count >= ?", (config.filtering.min_function_tokens,)
        ).fetchone()
        # A function whose model calls failed has not been analysed
        # either: the run is not complete until --resume has retried it.
        complete = not (analysis_wanted and (pending or failed))
        problems = []
        if pending:
            problems.append(f"{pending} functions not analysed (time budget)")
        if failed:
            problems.append(f"{failed} functions whose model calls failed")
        end_run('complete' if complete else 'partial',
                "" if complete else "; ".join(problems))

        report_stats: dict = {}
        if should_run_pass(8) and config.passes.reporting:
            status.update(pass_num=8, pass_name='reporting')
            report_stats = run_pass_8(db, config, final=True)
            status.update(pass_8_stats=report_stats)

        elapsed = time.time() - start_time
        console.rule("[bold green]Scan complete" if complete
                     else "[bold yellow]Scan incomplete")
        console.print(f"Total time: [yellow]{elapsed/3600:.2f} hours")
        if pending:
            console.print(
                f"[yellow]{pending} lower-priority functions were not analysed "
                f"(time budget). Rerun with --resume to continue.")
        if failed:
            console.print(
                f"[yellow]{failed} functions were not fully analysed because "
                f"model calls failed. Rerun with --resume to retry them.")
        _final_summary(report_stats, config)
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
        await report_daemon.stop()
        await snapshot_daemon.stop()
        db.close()


async def run_check(config: Config, no_fuzz: bool = False) -> int:
    """
    --check: report what a scan with this config would have to work
    with - model endpoints, context windows, fuzzing toolchain, sandbox
    - without scanning anything.
    """
    console.rule("[bold cyan]Preflight check")
    errors, warnings = validate_environment(config, check_llm=True)

    if not errors:
        try:
            llm = LLMRouter(config.llm, debug=config.debug)
            for client in llm.clients():
                console.print(
                    f"Model:   [green]{escape(client.backend.describe())}[/] "
                    f"(context window {client.context_window():,} tokens, "
                    f"{client.config.max_concurrent_requests} concurrent requests)")
            console.print(f"Roles:   {escape(llm.describe())}")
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

    console.print(f"DB:      {escape(config.database.path)}")
    console.print(f"Reports: {escape(config.output.reports_dir)}")
    for w in warnings:
        console.print(f"[yellow]warning:[/] {escape(w)}", highlight=False)
    for e in errors:
        console.print(f"[bold red]error:[/] {escape(e)}", highlight=False)
    if errors:
        console.print(f"[bold red]{len(errors)} blocking problem(s).")
        return 4
    console.print("[bold green]Ready to scan.")
    return 0


# ─── CLI entry ───────────────────────────────────────────────

def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m scanner.main",
        description="LLM + fuzzing vulnerability scanner"
    )
    parser.add_argument(
        '--config', required=True,
        help='Path to config.yaml'
    )
    parser.add_argument(
        '--target',
        help='Override target.repo_root from config'
    )
    parser.add_argument(
        '--workdir',
        help='Keep everything the scanner writes (database, snapshots, '
             'reports, log, fuzzing scratch) under this directory, '
             'overriding the paths in the config.'
    )
    parser.add_argument(
        '--check', action='store_true',
        help='Preflight only: verify the model endpoint(s) and the fuzzing '
             'toolchain, print what the scan would use, and exit.'
    )
    parser.add_argument(
        '--resume', action='store_true',
        help='Continue the scan in the existing database: finished work is '
             'kept, interrupted and failed items are retried. Without this '
             'flag an existing database is moved aside and a new scan starts.'
    )
    parser.add_argument(
        '--time-budget', type=float, default=None, metavar='HOURS',
        help='Stop analysis and fuzzing after this many hours (best targets '
             'are done first), then judge and report. Overrides '
             'analysis.time_budget_hours. Continue later with --resume.'
    )
    parser.add_argument(
        '--no-fuzz', action='store_true',
        help='LLM-only scan: do not start the fuzzing lane.'
    )
    parser.add_argument(
        '--fuzz-only', action='store_true',
        help='Run the fuzzing lane without LLM analysis passes. With '
             '--resume this keeps fuzzing the targets of an earlier scan.'
    )
    parser.add_argument(
        '--dry-run', action='store_true',
        help='Run Phase A (understand) + Phase D (report) only: no model, '
             'no fuzzing. Useful for testing the pipeline, config and SAST '
             'integration.'
    )
    parser.add_argument(
        '--passes', type=str, default=None,
        help='Comma-separated list of pass numbers to run (e.g. "0,1,2,3"). '
             'Operates on the existing database; later passes require the '
             'earlier ones to have been run.'
    )
    parser.add_argument(
        '--status-file', type=str, default=None,
        help='Path to write JSON status (e.g. /run/vuln-scanner/status.json) '
             'for external monitoring.'
    )
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)

    try:
        config = load_config(args.config)
    except (FileNotFoundError, ValueError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1

    if args.target:
        config.target.repo_root = str(Path(args.target).resolve())
    if args.workdir:
        apply_workdir(config, args.workdir)
    if args.time_budget is not None:
        config.analysis.time_budget_hours = max(0.0, args.time_budget)

    setup_logging(config.logging.level, config.logging.log_file)

    if args.check:
        return asyncio.run(run_check(config, no_fuzz=args.no_fuzz))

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
