"""
sast.py - Pass 1: Traditional SAST tool integration.

WHAT THIS DOES:
    Runs Semgrep, cflow, and (optionally) Bandit / cppcheck against the
    target codebase. Stores findings in the `sast_findings` table.

WHY BEFORE LLM ANALYSIS:
    Two reasons:
    1. SAST is ~1000x cheaper than LLM inference. Bugs it catches don't
       need LLM cycles to rediscover.
    2. SAST findings serve as CONTEXT in LLM prompts. The LLM is told
       "Semgrep flagged these issues - look for related bugs that
       Semgrep missed." This focuses LLM attention on uncovered code.

    The IRIS paper (ICLR 2025) showed this hybrid approach achieves
    ~89% precision vs 35% for SAST alone and 65% for LLM alone.

INPUTS:
    - Configured SAST tools (Semgrep always; cflow for C; Bandit for Python)
    - The `files` table from Pass 0

OUTPUTS:
    - Populated `sast_findings` table
    - For C codebases: also populates `call_edges` from cflow output
"""

from __future__ import annotations
import json
import logging
import os
import re
import sqlite3
import subprocess
from typing import Optional

from scanner.config import SastConfig

logger = logging.getLogger(__name__)


import shutil


def _resolve_binary(configured_path: str, tool_name: str) -> Optional[str]:
    """
    Resolve a SAST tool binary, trying multiple strategies:
    1. Configured path as-is (if the file exists and is executable)
    2. shutil.which() to find it anywhere in PATH
    3. Common venv locations

    Returns the resolved path, or None if not found.
    """
    # Try configured path directly
    if os.path.isfile(configured_path) and os.access(configured_path, os.X_OK):
        return configured_path

    # Try which() — handles cases where the tool is on PATH via any
    # install method (apt, pip --user, snap, brew, etc.)
    found = shutil.which(tool_name)
    if found:
        return found

    # Try the basename of the configured path via which()
    basename = os.path.basename(configured_path)
    if basename != tool_name:
        found = shutil.which(basename)
        if found:
            return found

    return None


def run_semgrep(
    repo_root: str,
    db: sqlite3.Connection,
    config: SastConfig,
) -> int:
    """
    Run Semgrep with the configured rulesets.

    Returns the count of findings stored.

    Why these specific config flags:
    - --config=auto: Semgrep auto-detects relevant rules per language
    - p/security-audit: Curated security rules across all languages
    - p/owasp-top-ten: OWASP Top 10 patterns
    - --severity=WARNING: Skip INFO-level (too noisy)
    - --max-target-bytes=5000000: Skip massive generated/minified files
    - --no-git-ignore: We handle exclusions ourselves in Pass 0
    """
    if not config.semgrep.enabled:
        return 0

    binary = _resolve_binary(config.semgrep.binary, 'semgrep')
    if not binary:
        logger.info(f"Semgrep not found at {config.semgrep.binary} or in PATH; skipping it.")
        return 0

    cmd = [binary, 'scan']
    for cfg in config.semgrep.configs:
        cmd.extend(['--config', cfg])
    cmd.extend([
        '--json',
        '--severity=WARNING',
        f'--timeout={config.semgrep.timeout_seconds}',
        f'--max-target-bytes={config.semgrep.max_target_bytes}',
        '--no-git-ignore',
        '--quiet',
        repo_root,
    ])

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=config.semgrep.timeout_seconds + 60,
        )
    except subprocess.TimeoutExpired:
        logger.warning(f"Semgrep timed out after {config.semgrep.timeout_seconds}s")
        return 0
    except OSError as e:
        logger.warning(f"Semgrep could not be run: {e}")
        return 0

    # Semgrep returns non-zero on findings; only fail on actual errors
    if result.returncode not in (0, 1):
        logger.warning(f"Semgrep error: {result.stderr[:500]}")
        return 0

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as e:
        logger.warning(f"Could not parse Semgrep output: {e}")
        return 0

    findings = data.get('results', [])
    count = _store_semgrep_findings(findings, repo_root, db)
    return count


def _store_semgrep_findings(
    findings: list[dict],
    repo_root: str,
    db: sqlite3.Connection
) -> int:
    """Insert Semgrep findings into sast_findings, joining by file path."""
    cursor = db.cursor()
    # A re-run replaces the tool's earlier results instead of doubling them.
    cursor.execute("DELETE FROM sast_findings WHERE tool = 'semgrep'")
    stored = 0

    for f in findings:
        # Path may be absolute; convert to repo-relative
        abs_path = f.get('path', '')
        try:
            rel_path = os.path.relpath(abs_path, repo_root)
        except ValueError:
            continue

        # Look up the file_id from inventory
        row = cursor.execute(
            'SELECT id FROM files WHERE path = ?',
            (rel_path,)
        ).fetchone()
        if not row:
            continue
        file_id = row[0]

        extra = f.get('extra', {})
        metadata = extra.get('metadata', {})

        cursor.execute(
            """
            INSERT INTO sast_findings
                (tool, rule_id, file_id, line_start, line_end,
                 severity, message, cwe, snippet)
            VALUES ('semgrep', ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f.get('check_id', ''),
                file_id,
                f.get('start', {}).get('line', 0),
                f.get('end', {}).get('line', 0),
                extra.get('severity', 'WARNING'),
                extra.get('message', '')[:2000],
                _extract_cwe(metadata),
                (extra.get('lines', '') or '')[:1000],
            )
        )
        stored += 1

    db.commit()
    return stored


def _extract_cwe(metadata: dict) -> str:
    """Extract CWE identifiers from Semgrep metadata."""
    cwe = metadata.get('cwe', [])
    if isinstance(cwe, list):
        return ','.join(str(c) for c in cwe[:3])
    return str(cwe) if cwe else ''


def run_cflow(
    repo_root: str,
    db: sqlite3.Connection,
    config: SastConfig,
) -> int:
    """
    Run GNU cflow on C source files to extract a call graph.

    Why cflow specifically:
    - Compiler-level resolution (knows about preprocessor, headers)
    - Much more accurate than tree-sitter for indirect calls
    - Free, fast, simple POSIX output format
    - Standard on Debian (`apt install cflow`)

    Stored as edges in call_edges with source='cflow' for traceability.
    """
    if not config.cflow.enabled:
        return 0

    binary = _resolve_binary(config.cflow.binary, 'cflow')
    if not binary:
        logger.info(f"cflow not found at {config.cflow.binary} or in PATH; skipping it.")
        return 0

    cursor = db.cursor()

    # Get all non-test, non-generated C files
    c_files = [
        os.path.join(repo_root, row[0])
        for row in cursor.execute(
            "SELECT path FROM files WHERE language = 'c' "
            "AND is_generated = 0 AND is_test = 0"
        ).fetchall()
    ]

    if not c_files:
        return 0

    edges = 0

    # Process in batches to avoid command-line length limits
    BATCH = 200
    for i in range(0, len(c_files), BATCH):
        batch = c_files[i:i + BATCH]
        # GNU output format (cflow's default), which is what
        # _parse_cflow_output reads; --format=posix prints
        # "1 main: int (void), <a.c 3>", which it does not.
        cmd = [binary, '--all'] + batch

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=300
            )
        except subprocess.TimeoutExpired:
            continue
        except OSError as e:
            logger.warning(f"cflow could not be run: {e}")
            break

        if result.returncode == 0:
            edges += _parse_cflow_output(result.stdout, db)
        else:
            logger.warning("cflow failed on %d files: %s", len(batch),
                           result.stderr.strip()[:300])

    db.commit()
    return edges


def _parse_cflow_output(output: str, db: sqlite3.Connection) -> int:
    """
    Parse cflow POSIX output format and insert resolved edges.

    GNU format (cflow's default):
        main() <int main (int argc, char **argv) at main.c:10>:
            init_logging() <void init_logging () at log.c:42>
            parse_args() <int parse_args (int, char **) at args.c:55>
                validate_arg() <int validate_arg (char *) at args.c:23>
            walk() <int walk (int n) at w.c:5> (R):
                walk() <int walk (int n) at w.c:5> (recursive: see 5)

    Indentation indicates call depth (4 spaces per level by default).
    Each line is "callee_name() <signature at file:line>" optionally
    suffixed with ":" if it's a function being defined.

    We resolve callee names + their file:line annotations against the
    `functions` table to produce real call_edges. Edges resolved by cflow
    are higher-confidence (1.0) than tree-sitter's heuristic resolution
    because cflow uses the actual preprocessor.

    Returns the count of edges inserted.
    """
    cursor = db.cursor()

    # Build a (name, file_basename) -> function_id index for resolution.
    # cflow gives us file:line annotations so we can be precise.
    name_index: dict[tuple[str, str], list[tuple[int, int, int]]] = {}
    for fid, name, path, start, end in cursor.execute(
        """
        SELECT f.id, f.name, fi.path, f.start_line, f.end_line
        FROM functions f JOIN files fi ON f.file_id = fi.id
        WHERE fi.language IN ('c', 'cpp')
        """
    ).fetchall():
        basename = os.path.basename(path)
        entry = (fid, start or 0, end or 0)
        name_index.setdefault((name, basename), []).append(entry)
        # Also index by (name, '') for fallback when cflow can't
        # determine the file (a function defined in another batch)
        name_index.setdefault((name, ''), []).append(entry)

    def resolve(name: str, basename: str, line: int) -> Optional[int]:
        if basename:
            candidates = name_index.get((name, basename), [])
            for fid, start, end in candidates:
                if start <= line <= end:
                    return fid
            if candidates:
                return candidates[0][0]
        # By name alone only when the name is unambiguous: these edges
        # get confidence 1.0, and picking one of several static
        # functions called `init` would invent a call chain.
        candidates = name_index.get((name, ''), [])
        return candidates[0][0] if len(candidates) == 1 else None

    # Regex extracts: leading whitespace, the bare function name, and
    # (optionally) the "at file.c:LINE" location annotation.
    # Examples this must handle:
    #   "main() <int main (int argc, char **argv) at main.c:10>:"
    #   "    init_logging() <void init_logging () at log.c:42>"
    #   "        printf()"                              <- library call, no annotation
    line_re = re.compile(
        r'^(?P<indent>\s*)'
        r'(?P<name>[A-Za-z_][A-Za-z0-9_]*)'
        r'\(\)'
        r'(?:\s*<.*?\s+at\s+(?P<file>[^:<>]+):(?P<line>\d+)>)?'
        r'(?:\s*\((?:R|recursive: see \d+)\))?'
        r':?\s*$'
    )

    # Stack of (function_id, indent_width) representing the active
    # call chain. Top of stack is the immediate caller for new entries
    # at deeper indent.
    stack: list[tuple[int, int]] = []
    edges: set[tuple[int, int]] = set()  # dedupe (caller, callee) pairs

    for raw_line in output.splitlines():
        m = line_re.match(raw_line)
        if not m:
            continue

        indent = len(m.group('indent'))
        name = m.group('name')
        cflow_file = m.group('file') or ''
        cflow_basename = os.path.basename(cflow_file) if cflow_file else ''

        # Pop stack frames at or beyond this indent level (we've ascended)
        while stack and stack[-1][1] >= indent:
            stack.pop()

        # Resolve this name to a function_id. Try with file basename
        # first (most precise), fall back to name-only.
        callee_id = resolve(name, cflow_basename, int(m.group('line') or 0))

        # If we have a caller on the stack and a resolved callee,
        # record the edge.
        if stack and callee_id is not None:
            caller_id = stack[-1][0]
            if caller_id != callee_id:  # No self-edges
                edges.add((caller_id, callee_id))

        # Push this entry onto the stack (whether resolved or not -
        # we use the name as the key for unresolved entries' children)
        if callee_id is not None:
            stack.append((callee_id, indent))

    if not edges:
        return 0

    # Bulk insert. INSERT OR IGNORE so we don't conflict with
    # tree-sitter edges already present (which we may want to keep
    # for confidence comparison).
    cursor.executemany(
        """
        INSERT OR IGNORE INTO call_edges
            (caller_id, callee_id, call_type, confidence, source)
        VALUES (?, ?, 'direct', 1.0, 'cflow')
        """,
        [(c, e) for c, e in edges]
    )

    return len(edges)


def run_bandit(
    repo_root: str,
    db: sqlite3.Connection,
    config: SastConfig,
) -> int:
    """
    Run Bandit on Python source files.
    Only useful if the target codebase contains Python.
    """
    if not config.bandit.enabled:
        return 0

    binary = _resolve_binary(config.bandit.binary, 'bandit')
    if not binary:
        logger.info(f"Bandit not found at {config.bandit.binary} or in PATH; skipping it.")
        return 0

    cursor = db.cursor()
    has_python = cursor.execute(
        "SELECT COUNT(*) FROM files WHERE language = 'python' AND is_generated = 0"
    ).fetchone()[0] > 0

    if not has_python:
        return 0

    cmd = [
        binary,
        '-r', repo_root,
        '-f', 'json',
        '-ll',  # Medium confidence and above
        '-q',   # Quiet
    ]

    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=1800
        )
    except (subprocess.TimeoutExpired, OSError):
        return 0

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return 0

    findings = data.get('results', [])
    stored = 0
    cursor.execute("DELETE FROM sast_findings WHERE tool = 'bandit'")

    for f in findings:
        try:
            rel_path = os.path.relpath(f['filename'], repo_root)
        except (KeyError, ValueError):
            continue

        row = cursor.execute(
            'SELECT id FROM files WHERE path = ?', (rel_path,)
        ).fetchone()
        if not row:
            continue

        cursor.execute(
            """
            INSERT INTO sast_findings
                (tool, rule_id, file_id, line_start, line_end,
                 severity, message, cwe, snippet)
            VALUES ('bandit', ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f.get('test_id', ''),
                row[0],
                f.get('line_number', 0),
                f.get('line_number', 0),  # Bandit doesn't give line_end
                f.get('issue_severity', ''),
                f.get('issue_text', '')[:2000],
                str(f.get('issue_cwe', {}).get('id', '')),
                f.get('code', '')[:1000],
            )
        )
        stored += 1

    db.commit()
    return stored


def run_all_sast(
    repo_root: str,
    db: sqlite3.Connection,
    config: SastConfig,
) -> dict:
    """
    Pass 1: Run all enabled SAST tools.

    Returns stats dict with counts per tool.
    """
    stats = {}

    if config.semgrep.enabled:
        stats['semgrep'] = run_semgrep(repo_root, db, config)

    # cflow is not run here: its output is call edges between functions,
    # and functions only exist after Pass 2. The orchestrator calls
    # run_cflow() after extraction.

    if config.bandit.enabled:
        stats['bandit'] = run_bandit(repo_root, db, config)

    return stats


# TODO: Add cppcheck for C/C++ codebases (catches different patterns than Semgrep)
# TODO: Add support for CodeQL (much more powerful than Semgrep but heavier)
# TODO: Add a Kotlin/Java-specific SAST (PMD, SpotBugs, or Snyk Code)
