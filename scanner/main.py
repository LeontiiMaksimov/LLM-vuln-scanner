"""
main.py - Orchestrator entry point.

Runs the 8-pass workflow end-to-end. Each pass is independently
checkpointed, so a crashed scan can be resumed from where it stopped.

USAGE:
    python -m scanner.main --config config.yaml
    python -m scanner.main --config config.yaml --target /path/to/code
    python -m scanner.main --config config.yaml --resume

The orchestrator is the only file that knows the full pass sequence.
Each pass module exposes a single `run_pass_N(...)` function and returns
a stats dict; orchestrator logs and aggregates them.
"""

from __future__ import annotations
import argparse
import asyncio
import logging
import os
import shutil
import signal
import sqlite3
import sys
import time
from pathlib import Path

from rich.console import Console
from rich.logging import RichHandler

from scanner.config import load_config, Config, validate_environment
from scanner.db import (
    open_db, init_database, snapshot_database, cleanup_old_snapshots
)
from scanner.inventory import run_inventory
from scanner.sast import run_all_sast
from scanner.extractor import run_extraction
from scanner.callgraph import (
    build_call_graph, compute_risk_scores, form_function_groups
)
from scanner.llm_client import OllamaClient
from scanner.analyzer import run_pass_4, run_pass_5, run_pass_6
from scanner.verifier import run_pass_7
from scanner.reporter import run_pass_8


console = Console()
logger = logging.getLogger("scanner")


# ─── Logging setup ───────────────────────────────────────────

def setup_logging(level: str, log_file: str) -> None:
    """Configure logging with both Rich console output and file output."""
    log_level = getattr(logging, level.upper(), logging.INFO)

    # File handler (with rotation handled externally by logrotate/systemd)
    Path(log_file).parent.mkdir(parents=True, exist_ok=True)
    file_handler = logging.FileHandler(log_file)
    file_handler.setLevel(log_level)
    file_handler.setFormatter(logging.Formatter(
        '%(asctime)s [%(levelname)s] %(name)s: %(message)s'
    ))

    # Rich console handler
    rich_handler = RichHandler(
        console=console,
        show_time=True,
        show_path=False,
        markup=True,
    )
    rich_handler.setLevel(log_level)

    root = logging.getLogger()
    root.setLevel(log_level)
    # Clear existing handlers (in case of re-setup)
    root.handlers.clear()
    root.addHandler(file_handler)
    root.addHandler(rich_handler)


# ─── Snapshot daemon ─────────────────────────────────────────

class SnapshotDaemon:
    """
    Background task that periodically snapshots the tmpfs DB to NVMe.
    Provides crash recovery for weeks-long scans.
    """

    def __init__(
        self,
        db_path: str,
        snapshot_dir: str,
        interval_seconds: int = 300,
    ):
        self.db_path = db_path
        self.snapshot_dir = snapshot_dir
        self.interval = interval_seconds
        self._task: asyncio.Task | None = None
        self._stop = asyncio.Event()

    async def run(self):
        """Run the snapshot loop until cancelled."""
        logger.info(
            f"Snapshot daemon started (every {self.interval}s -> {self.snapshot_dir})"
        )
        while not self._stop.is_set():
            try:
                await asyncio.wait_for(
                    self._stop.wait(), timeout=self.interval
                )
                break  # _stop was set
            except asyncio.TimeoutError:
                # Time to snapshot
                path = snapshot_database(self.db_path, self.snapshot_dir)
                if path:
                    logger.debug(f"Snapshot: {path}")
                cleanup_old_snapshots(self.snapshot_dir, keep_count=20)

    def start(self):
        self._task = asyncio.create_task(self.run())

    async def stop(self):
        self._stop.set()
        if self._task:
            await self._task
        # Final snapshot on shutdown
        snapshot_database(self.db_path, self.snapshot_dir)


# ─── Status file writer ──────────────────────────────────────

class StatusWriter:
    """
    Periodically writes JSON status to a file for external monitoring.

    JSON format:
    {
      "phase": "B", "pass": 4, "pass_name": "individual_analysis",
      "progress": {"completed": 1234, "total": 10000, "pct": 12.3},
      "llm_stats": {"requests": 5000, "findings": 42, "rate_per_hour": 180.5},
      "elapsed_hours": 2.3, "eta_hours": 14.2,
      "updated_at": "2026-04-16T10:30:00"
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
                import json as _json
                Path(self.path).parent.mkdir(parents=True, exist_ok=True)
                tmp = self.path + '.tmp'
                with open(tmp, 'w') as f:
                    _json.dump(self._data, f, indent=2, default=str)
                os.replace(tmp, self.path)  # Atomic rename
            except OSError:
                pass  # Non-critical, don't crash the scan


# ─── Main orchestration ──────────────────────────────────────

async def run_scan(
    config: Config,
    resume: bool = False,
    dry_run: bool = False,
    pass_filter: str | None = None,
    status_file: str | None = None,
) -> int:
    """
    Run the complete 8-pass scan.

    Args:
        config: validated Config object
        resume: if True, resume from last checkpoint
        dry_run: if True, skip GPU-intensive phases B and C
        pass_filter: if set, comma-separated pass numbers to run (e.g. "0,1,2,3")
        status_file: path to write periodic JSON status for monitoring

    Returns exit code: 0 on success, non-zero on failure.
    """
    start_time = time.time()

    # Parse pass filter (if specified)
    allowed_passes: set[int] | None = None
    if pass_filter:
        try:
            allowed_passes = {int(p.strip()) for p in pass_filter.split(',')}
        except ValueError:
            logger.error(f"Invalid --passes value: {pass_filter!r}. Use comma-separated ints.")
            return 5

    def should_run_pass(pass_num: int) -> bool:
        """Check whether a given pass should run considering dry-run and filter."""
        if allowed_passes is not None:
            return pass_num in allowed_passes
        if dry_run and pass_num in (4, 5, 6, 7):
            return False
        return True

    status = StatusWriter(status_file)

    if dry_run:
        console.print("[bold yellow]DRY RUN: skipping GPU phases (Passes 4-7)")
        status.update(mode='dry_run')

    # ─── Validate environment before doing any work ──────────
    errors, warnings = validate_environment(config)
    for w in warnings:
        logger.warning(f"Environment warning: {w}")
    if errors:
        for e in errors:
            logger.error(f"Environment error: {e}")
        logger.error(
            f"{len(errors)} blocking environment error(s). "
            f"Fix them and rerun."
        )
        return 4

    # ─── Initialize database ─────────────────────────────────
    db = open_db(config.database.path)

    # Find schema.sql relative to this file (works for any install location)
    schema_path = Path(__file__).parent.parent / 'sql' / 'schema.sql'
    if not schema_path.is_file():
        logger.error(
            f"schema.sql not found at {schema_path}. "
            f"The scanner package appears to be installed without the "
            f"sql/ directory. Re-run setup or reinstall from the source tree."
        )
        return 6
    init_database(db, str(schema_path))

    # Record this scan run
    cursor = db.cursor()
    cursor.execute(
        """
        INSERT INTO scan_runs (repo_root, project_name, status)
        VALUES (?, ?, 'running')
        """,
        (config.target.repo_root, config.target.project_name)
    )
    run_id = cursor.lastrowid
    db.commit()

    # ─── Start snapshot daemon ───────────────────────────────
    snapshot_daemon = SnapshotDaemon(
        config.database.path,
        config.database.snapshot_dir,
        config.database.snapshot_interval_seconds,
    )
    snapshot_daemon.start()

    # ─── Header ──────────────────────────────────────────────
    console.rule(f"[bold cyan]Vulnerability Scanner")
    console.print(f"Target:  [yellow]{config.target.repo_root}")
    console.print(f"Project: [yellow]{config.target.project_name}")
    console.print(f"Model:   [yellow]{config.llm.model}")
    console.print(f"DB:      [yellow]{config.database.path}")
    console.print()

    try:
        # ─── PHASE A: UNDERSTAND (CPU only) ──────────────────
        console.rule("[bold]Phase A: Understand the codebase")
        status.update(phase='A')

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
            logger.info(f"Pass 2 done in {time.time()-t0:.1f}s: {stats}")
            status.update(pass_2_stats=stats)

        if should_run_pass(3):
            # Pass 3 always needed by later passes (in-memory call graph)
            logger.info("Pass 3: Call graph + risk scoring + grouping...")
            status.update(pass_num=3, pass_name='callgraph')
            t0 = time.time()
            G = build_call_graph(db)
            scores = compute_risk_scores(db, G, config.risk_scoring)
            group_stats = form_function_groups(
                G, db, config.passes.grouped_analysis.max_group_tokens
            )
            logger.info(
                f"Pass 3 done in {time.time()-t0:.1f}s: "
                f"{G.number_of_nodes()} nodes, "
                f"{G.number_of_edges()} edges, "
                f"{group_stats}"
            )
            status.update(pass_3_stats={
                'nodes': G.number_of_nodes(),
                'edges': G.number_of_edges(),
                'groups': group_stats,
            })
        else:
            # Even if skipped, we need a graph object for downstream code
            G = build_call_graph(db)

        # ─── PHASE B: ANALYZE (GPU-intensive) ────────────────
        console.rule("[bold]Phase B: LLM analysis")
        status.update(phase='B')

        # Only initialize the LLM client if we actually need it
        client = None
        if any(should_run_pass(p) for p in (4, 5, 6, 7)):
            client = OllamaClient(config.llm, debug=config.debug)

            # Health check + warmup
            if not await client.health_check():
                logger.error(
                    f"Ollama health check failed. Is Ollama running? "
                    f"Is model '{config.llm.model}' pulled?"
                )
                return 2

            if not await client.warmup():
                logger.error("Model warmup failed")
                return 3

            # Now that the model is loaded, check WHERE it loaded.
            # If any portion is on CPU, this will log a loud ERROR
            # with remediation steps.
            await client.check_gpu_placement()

        # Pass 4: individual function analysis with multiple lenses
        if should_run_pass(4) and config.passes.individual_analysis.enabled:
            logger.info(
                f"Pass 4: Individual analysis with lenses: "
                f"{config.passes.individual_analysis.lenses}"
            )
            status.update(pass_num=4, pass_name='individual_analysis')
            stats = await run_pass_4(db, client, G, config)
            logger.info(f"Pass 4 done: {stats}")
            status.update(pass_4_stats=stats)

        # Pass 5: cross-function (grouped) analysis
        if should_run_pass(5) and config.passes.grouped_analysis.enabled:
            logger.info("Pass 5: Grouped analysis...")
            status.update(pass_num=5, pass_name='grouped_analysis')
            stats = await run_pass_5(db, client, config)
            logger.info(f"Pass 5 done: {stats}")
            status.update(pass_5_stats=stats)

        # Pass 6: architecture-level analysis
        if should_run_pass(6) and config.passes.architecture_analysis:
            logger.info("Pass 6: Architecture analysis...")
            status.update(pass_num=6, pass_name='architecture_analysis')
            stats = await run_pass_6(db, client, G, config)
            logger.info(f"Pass 6 done: {stats}")
            status.update(pass_6_stats=stats)

        # ─── PHASE C: VERIFY ─────────────────────────────────
        console.rule("[bold]Phase C: Verify findings")
        status.update(phase='C')

        if should_run_pass(7) and config.passes.judge_verification:
            logger.info("Pass 7: Judge verification...")
            status.update(pass_num=7, pass_name='judge_verification')
            stats = await run_pass_7(db, client, config)
            logger.info(f"Pass 7 done: {stats}")
            status.update(pass_7_stats=stats)

        # ─── PHASE D: REPORT ─────────────────────────────────
        console.rule("[bold]Phase D: Generate reports")
        status.update(phase='D')

        if should_run_pass(8) and config.passes.reporting:
            status.update(pass_num=8, pass_name='reporting')
            stats = run_pass_8(db, config)
            logger.info(f"Pass 8 done: {stats}")
            status.update(pass_8_stats=stats)

        # ─── Mark scan complete ──────────────────────────────
        elapsed = time.time() - start_time
        db.execute(
            """
            UPDATE scan_runs
            SET completed_at = datetime('now'), status = 'complete'
            WHERE id = ?
            """,
            (run_id,)
        )
        db.commit()

        console.rule("[bold green]Scan complete")
        console.print(f"Total time: [yellow]{elapsed/3600:.2f} hours")
        console.print(f"Reports:    [yellow]{config.output.reports_dir}")
        status.update(
            phase='done', elapsed_hours=elapsed / 3600,
            status='complete',
        )

        return 0

    except KeyboardInterrupt:
        logger.warning("Scan interrupted by user (SIGINT)")
        db.execute(
            "UPDATE scan_runs SET status='aborted', completed_at=datetime('now') WHERE id=?",
            (run_id,)
        )
        db.commit()
        status.update(status='aborted', elapsed_hours=(time.time() - start_time) / 3600)
        return 130

    except Exception as e:
        logger.exception(f"Scan failed: {e}")
        db.execute(
            "UPDATE scan_runs SET status='failed', completed_at=datetime('now') WHERE id=?",
            (run_id,)
        )
        db.commit()
        status.update(status='failed', error=str(e)[:500])
        return 1

    finally:
        await snapshot_daemon.stop()
        db.close()


# ─── CLI entry ───────────────────────────────────────────────

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="LLM-powered vulnerability scanner"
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
        '--resume', action='store_true',
        help='Resume from last checkpoint instead of starting fresh'
    )
    parser.add_argument(
        '--dry-run', action='store_true',
        help='Run Phase A (understand) + Phase D (report) only. '
             'Skips all GPU-intensive LLM analysis. Useful for testing '
             'the pipeline, config, SAST integration, and report generation '
             'without waiting days for the LLM passes.'
    )
    parser.add_argument(
        '--passes', type=str, default=None,
        help='Comma-separated list of pass numbers to run (e.g. "0,1,2,3"). '
             'Overrides config. Requires prior passes to have been run already.'
    )
    parser.add_argument(
        '--status-file', type=str, default=None,
        help='Path to write periodic JSON status (e.g. /run/vuln-scanner/status.json). '
             'Updated every progress_interval_seconds. Allows external monitoring.'
    )
    return parser.parse_args()


def main():
    args = parse_args()

    try:
        config = load_config(args.config)
    except (FileNotFoundError, ValueError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)

    # CLI override of target
    if args.target:
        config.target.repo_root = str(Path(args.target).resolve())

    setup_logging(config.logging.level, config.logging.log_file)

    # Run the async scan
    exit_code = asyncio.run(run_scan(
        config,
        resume=args.resume,
        dry_run=args.dry_run,
        pass_filter=args.passes,
        status_file=args.status_file,
    ))
    sys.exit(exit_code)


if __name__ == '__main__':
    main()
