"""
db.py - SQLite database connection and helpers.

Why we use the standard library sqlite3 instead of an ORM:
- The schema is small and hand-tuned for our access patterns
- We need fine control over WAL mode, synchronous level, cache size
- No multi-database support needed
- Lower overhead per query (matters when checkpointing every 50 functions)

The connection is configured for maximum throughput on tmpfs:
- WAL mode: concurrent readers don't block writers
- synchronous=NORMAL: skip fsync after every write (we're on tmpfs anyway)
- cache_size=-500000: 500MB page cache (negative = KB, positive = pages)
- mmap_size=2GB: memory-mapped I/O for large reads
"""

from __future__ import annotations
import logging
import sqlite3
import os
import shutil
import threading
import time
from pathlib import Path
from typing import Optional


logger = logging.getLogger(__name__)

# Module-level lock for snapshot operations.
# SQLite handles its own concurrency for queries, but we serialize
# snapshot copies to avoid corrupting the WAL.
_snapshot_lock = threading.Lock()


# Version of sql/schema.sql. Stored in PRAGMA user_version.
SCHEMA_VERSION = 2

# Columns added to pre-existing tables, per schema version:
#   version -> [(table, column, column definition)]
# New *tables* need no entry: schema.sql creates them (IF NOT EXISTS).
MIGRATIONS: dict[int, list[tuple[str, str, str]]] = {
    2: [
        ("functions", "priority", "REAL DEFAULT 0"),
        ("llm_findings", "origin", "TEXT NOT NULL DEFAULT 'llm'"),
        ("llm_findings", "evidence_tier", "TEXT NOT NULL DEFAULT 'unverified'"),
        ("llm_findings", "crash_id", "INTEGER"),
        ("llm_findings", "quote_verified", "INTEGER"),
        ("llm_findings", "parent_finding_id", "INTEGER"),
    ],
}


class SchemaError(RuntimeError):
    """The database cannot be used with this version of the scanner."""


def _table_exists(db: sqlite3.Connection, table: str) -> bool:
    return db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone() is not None


def _columns(db: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in db.execute(f"PRAGMA table_info({table})")}


def init_database(db: sqlite3.Connection, schema_path: str) -> None:
    """
    Create the schema, or bring an existing database up to date.

    Idempotent. A database written by the v1 (LLM-only) scanner is
    upgraded in place: its rows are kept, new columns get their defaults,
    and already-judged findings are assigned their evidence tier.

    Raises SchemaError for a database written by a newer scanner.
    """
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version > SCHEMA_VERSION:
        raise SchemaError(
            f"Database schema version {version} is newer than this "
            f"scanner understands ({SCHEMA_VERSION}). Update the scanner, "
            f"or point database.path at a new file."
        )

    # A v1 database has tables but user_version 0.
    existing = _table_exists(db, "llm_findings")
    upgraded_from = None
    if existing and version < SCHEMA_VERSION:
        upgraded_from = max(version, 1)
        for target_version in range(upgraded_from + 1, SCHEMA_VERSION + 1):
            for table, column, definition in MIGRATIONS.get(target_version, []):
                if _table_exists(db, table) and column not in _columns(db, table):
                    db.execute(
                        f"ALTER TABLE {table} ADD COLUMN {column} {definition}"
                    )

    schema = Path(schema_path).read_text()
    db.executescript(schema)

    if upgraded_from is not None and upgraded_from < 2:
        # Rows judged by the v1 scanner get the tier their verdict earns.
        db.execute(
            "UPDATE llm_findings SET evidence_tier = 'judge_confirmed' "
            "WHERE verification_status IN ('CONFIRMED', 'LIKELY_TRUE')"
        )
        db.execute("UPDATE functions SET priority = risk_score")

    db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    db.commit()


def reset_interrupted_work(db: sqlite3.Connection) -> dict:
    """
    Make a database left behind by an interrupted scan resumable.

    Items that were mid-flight ('analyzing', 'running', 'building') or
    failed ('error') go back to 'pending'. Their partial, not-yet-judged
    findings are removed first: the re-run produces them again, and as
    new findings they go through hypothesis submission, the inline judge
    and variant analysis like any other.
    """
    stats = {}
    # A function cut off mid-analysis never had its findings judged or
    # turned into hypotheses: all its lenses run again. One that finished
    # with a failed lens did process the findings of the lenses that
    # worked (recorded in function_lens_progress): those are kept, and
    # only the missing lenses run again.
    db.execute(
        "DELETE FROM function_lens_progress WHERE function_id IN "
        "(SELECT id FROM functions WHERE scan_status = 'analyzing')")
    db.execute(
        """
        DELETE FROM llm_findings
        WHERE verification_status IS NULL AND origin = 'llm'
          AND evidence_tier = 'unverified'
          AND ((function_id IN (SELECT id FROM functions
                                WHERE scan_status IN ('analyzing', 'error'))
                AND NOT EXISTS (SELECT 1 FROM function_lens_progress p
                                WHERE p.function_id = llm_findings.function_id
                                  AND p.lens = llm_findings.lens))
               OR group_id IN (SELECT id FROM function_groups
                               WHERE scan_status IN ('analyzing', 'error')))
        """
    )
    # 'error' items are retried too: the usual cause is a model endpoint
    # that was down, which is exactly when a scan gets resumed.
    stats['functions'] = db.execute(
        "UPDATE functions SET scan_status = 'pending', error_message = NULL "
        "WHERE scan_status IN ('analyzing', 'error')"
    ).rowcount
    stats['groups'] = db.execute(
        "UPDATE function_groups SET scan_status = 'pending', error_message = NULL "
        "WHERE scan_status IN ('analyzing', 'error')"
    ).rowcount
    # A target in 'error' hit an unexpected failure (a crashed slice, an
    # exception while building): retried like the LLM items. 'pending'
    # rebuilds it, without a model call when its harness is on disk.
    stats['fuzz_targets'] = db.execute(
        "UPDATE fuzz_targets SET status = CASE status "
        "WHEN 'running' THEN 'ready' ELSE 'pending' END "
        "WHERE status IN ('running', 'building', 'error')"
    ).rowcount
    # Variant checks that were claimed but never completed.
    stats['variant_tasks'] = db.execute(
        "DELETE FROM variant_tasks WHERE status != 'complete'"
    ).rowcount
    # Crashes whose processing was cut short would otherwise be taken
    # for duplicates when found again, and never reported. Their input
    # had already been moved out of the target's artifacts/ directory;
    # put it back there, where the fuzzing lane picks up unprocessed
    # inputs, so the crash is processed again rather than lost.
    for crash_id, stack_hash, reproducer, work_dir in db.execute(
        "SELECT c.id, c.stack_hash, c.reproducer_path, t.work_dir "
        "FROM fuzz_crashes c JOIN fuzz_targets t ON c.target_id = t.id "
        "WHERE c.status = 'new'"
    ).fetchall():
        if not reproducer or not work_dir or not os.path.isfile(reproducer):
            continue
        artifacts = os.path.join(work_dir, "artifacts")
        try:
            os.makedirs(artifacts, exist_ok=True)
            shutil.copyfile(reproducer, os.path.join(
                artifacts, f"crash-resumed-{stack_hash}"))
        except OSError:
            pass
    stats['fuzz_crashes'] = db.execute(
        "DELETE FROM fuzz_crashes WHERE status = 'new'"
    ).rowcount
    db.commit()
    return stats


def open_db(db_path: str) -> sqlite3.Connection:
    """
    Open a SQLite connection with our standard performance settings.

    The check_same_thread=False is necessary because we use the same
    connection across asyncio tasks (which may run on different threads
    in the future). SQLite is thread-safe for serialized access.
    """
    # Ensure parent directory exists
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)

    db = sqlite3.connect(db_path, check_same_thread=False)
    db.row_factory = sqlite3.Row  # Access columns by name

    # Performance pragmas - apply in this exact order
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.execute("PRAGMA cache_size=-500000")  # 500MB page cache
    db.execute("PRAGMA mmap_size=2147483648")  # 2GB memory-mapped I/O
    db.execute("PRAGMA temp_store=MEMORY")
    db.execute("PRAGMA foreign_keys=ON")

    # busy_timeout: if another connection is writing, wait up to 30s
    # rather than failing immediately
    db.execute("PRAGMA busy_timeout=30000")

    return db


def snapshot_database(db_path: str, snapshot_dir: str) -> Optional[str]:
    """
    Create a point-in-time snapshot of the database to NVMe.
    Uses SQLite's online backup API (safe to call while DB is in use).

    Returns the snapshot file path on success, None on failure.
    """
    with _snapshot_lock:
        try:
            Path(snapshot_dir).mkdir(parents=True, exist_ok=True)
            timestamp = time.strftime("%Y%m%d_%H%M%S")
            snapshot_path = os.path.join(snapshot_dir, f"scan_{timestamp}.db")

            # Use SQLite's backup API for a consistent snapshot
            source = sqlite3.connect(db_path)
            dest = sqlite3.connect(snapshot_path)
            with dest:
                source.backup(dest)
            source.close()
            dest.close()

            return snapshot_path
        except Exception as e:
            # A failed snapshot must never end the scan.
            logger.warning("Could not snapshot the database to %s: %s", snapshot_dir, e)
            return None


def cleanup_old_snapshots(snapshot_dir: str, keep_count: int = 10) -> int:
    """
    Delete old snapshots, keeping only the N most recent.
    Returns the number of snapshots deleted.
    """
    try:
        snapshots = sorted(Path(snapshot_dir).glob("scan_*.db"))
        to_delete = snapshots[:-keep_count] if len(snapshots) > keep_count else []
        for p in to_delete:
            p.unlink()
        return len(to_delete)
    except Exception:
        return 0


class CheckpointTracker:
    """
    Tracks checkpoint state for a long-running pass.
    Writes to scan_checkpoints table at configured intervals so that
    crashed scans can resume without re-doing completed work.

    Usage:
        ckpt = CheckpointTracker(db, pass_number=4, lens="memory_safety")
        for func in functions:
            analyze(func)
            ckpt.advance(func.id)
            if ckpt.should_persist():
                ckpt.persist()
    """

    def __init__(
        self,
        db: sqlite3.Connection,
        pass_number: int,
        lens: Optional[str] = None,
        items_total: int = 0,
        persist_every_n: int = 50,
    ):
        self.db = db
        self.pass_number = pass_number
        self.lens = lens
        self.items_total = items_total
        self.persist_every_n = persist_every_n

        self.last_id: Optional[int] = None
        self.completed = 0
        self._since_persist = 0

    def advance(self, item_id: int) -> None:
        self.last_id = item_id
        self.completed += 1
        self._since_persist += 1

    def should_persist(self) -> bool:
        return self._since_persist >= self.persist_every_n

    def persist(self) -> None:
        self.db.execute(
            """
            INSERT INTO scan_checkpoints
                (pass_number, lens, last_processed_id,
                 items_completed, items_total, timestamp)
            VALUES (?, ?, ?, ?, ?, datetime('now'))
            """,
            (self.pass_number, self.lens, self.last_id,
             self.completed, self.items_total)
        )
        self.db.commit()
        self._since_persist = 0


# NOTE: The SnapshotDaemon lives in main.py (not here) because it's an
# async task tied to the orchestrator lifecycle, not a DB primitive.
