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
import sqlite3
import os
import shutil
import threading
import time
from pathlib import Path
from typing import Optional


# Module-level lock for snapshot operations.
# SQLite handles its own concurrency for queries, but we serialize
# snapshot copies to avoid corrupting the WAL.
_snapshot_lock = threading.Lock()


def init_database(db: sqlite3.Connection, schema_path: str) -> None:
    """
    Initialize the database from the schema file.
    Idempotent: safe to call on existing databases (uses CREATE IF NOT EXISTS).
    """
    schema = Path(schema_path).read_text()
    db.executescript(schema)
    db.commit()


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
            # Snapshot failures should never crash the scanner
            # Log and continue
            print(f"[snapshot] WARNING: failed to snapshot DB: {e}")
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

    @classmethod
    def get_resume_point(
        cls,
        db: sqlite3.Connection,
        pass_number: int,
        lens: Optional[str] = None
    ) -> Optional[int]:
        """
        Get the last processed item ID for a given pass + lens.
        Returns None if no checkpoint exists (start from scratch).
        """
        row = db.execute(
            """
            SELECT last_processed_id FROM scan_checkpoints
            WHERE pass_number = ? AND (lens = ? OR (lens IS NULL AND ? IS NULL))
            ORDER BY timestamp DESC LIMIT 1
            """,
            (pass_number, lens, lens)
        ).fetchone()
        return row[0] if row else None


# NOTE: The SnapshotDaemon lives in main.py (not here) because it's an
# async task tied to the orchestrator lifecycle, not a DB primitive.
