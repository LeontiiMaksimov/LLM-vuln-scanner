"""
analyzer.py - Passes 4, 5, 6: LLM analysis (the GPU-intensive phase).

PASS 4 (individual): Analyze each function in isolation, with multiple
    "lenses" (memory_safety, crypto, auth_logic, input_validation). Each
    lens uses a specialized system prompt forcing the LLM to deeply
    consider one vulnerability category at a time.

PASS 5 (grouped): Analyze function groups together to catch cross-function
    vulnerabilities (taint flow, TOCTOU, auth bypass paths).

PASS 6 (architecture): Analyze whole modules for architectural issues
    (trust boundary violations, validation consistency, privilege design).

ALL PASSES CHECKPOINT FREQUENTLY:
    The CheckpointTracker writes progress to scan_checkpoints every N
    items. On crash/restart, the orchestrator resumes from the last
    checkpoint - no work is repeated.
"""

from __future__ import annotations
import asyncio
import json
import logging
import sqlite3
from typing import Optional

import networkx as nx

from scanner.config import Config, IndividualAnalysisConfig
from scanner.db import CheckpointTracker
from scanner.llm_client import OllamaClient
from scanner.callgraph import get_neighbor_signatures
from scanner.prompts.system_prompts import (
    get_lens_prompt, GROUPED, ARCHITECTURE
)
from scanner.prompts.user_prompts import (
    build_individual_prompt, build_grouped_prompt, build_architecture_prompt
)


logger = logging.getLogger(__name__)


# ─── Helpers ─────────────────────────────────────────────────

def _store_findings(
    db: sqlite3.Connection,
    pass_number: int,
    lens: Optional[str],
    function_id: Optional[int],
    group_id: Optional[int],
    result: dict,
) -> int:
    """
    Store findings from an LLM response in the llm_findings table.
    Returns count of findings stored.
    """
    if not isinstance(result, dict) or 'findings' not in result:
        return 0

    findings = result.get('findings', [])
    if not findings:
        return 0

    cursor = db.cursor()
    stored = 0

    for f in findings:
        if not isinstance(f, dict):
            continue

        # Coerce confidence to 0-100 int (LLM returns 0.0-1.0 float)
        confidence = f.get('confidence', 0.5)
        if isinstance(confidence, float) and confidence <= 1.0:
            confidence = int(confidence * 100)
        elif isinstance(confidence, (int, float)):
            confidence = int(confidence)
        else:
            confidence = 50

        cursor.execute(
            """
            INSERT INTO llm_findings
                (pass_number, lens, function_id, group_id,
                 cwe, severity, confidence, description,
                 exploitation_scenario, suggested_fix, affected_lines,
                 raw_llm_response)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                pass_number, lens, function_id, group_id,
                str(f.get('cwe_id', f.get('cwe', '')))[:50],
                str(f.get('severity', 'MEDIUM'))[:20],
                confidence,
                str(f.get('description', ''))[:5000],
                str(f.get('exploit_scenario',
                          f.get('exploitation_scenario', '')))[:5000],
                str(f.get('suggested_fix', f.get('recommendation', '')))[:2000],
                str(f.get('affected_lines', ''))[:100],
                json.dumps(f)[:10000],
            )
        )
        stored += 1

    return stored


# ─── PASS 4: Individual function analysis (multi-lens) ───────

async def run_pass_4(
    db: sqlite3.Connection,
    client: OllamaClient,
    G: nx.DiGraph,
    config: Config,
) -> dict:
    """
    Pass 4: For each function, run analysis through every configured lens.

    Order of operations:
    1. Get all pending functions, sorted by risk_score DESC
    2. For each function:
       a. Build the user prompt with all context (SAST findings, callers,
          callees, imports)
       b. For each lens in config.passes.individual_analysis.lenses:
          - Run the LLM with that lens's system prompt
          - Store any findings
          - Add findings to "previous_findings" so subsequent lenses see them
       c. Mark function as scan_status='complete'
    3. Checkpoint every 50 functions
    """
    lens_config = config.passes.individual_analysis
    if not lens_config.enabled:
        logger.info("Pass 4: skipped (disabled in config)")
        return {'analyzed': 0, 'findings': 0}

    cursor = db.cursor()

    # Find total work for progress reporting
    total_pending = cursor.execute(
        """
        SELECT COUNT(*) FROM functions f
        JOIN files fi ON f.file_id = fi.id
        WHERE f.scan_status = 'pending'
        AND fi.is_generated = 0
        AND fi.is_test = 0
        AND f.token_count >= ?
        """,
        (config.filtering.min_function_tokens,)
    ).fetchone()[0]

    logger.info(
        f"Pass 4: starting individual analysis of {total_pending} functions "
        f"with {len(lens_config.lenses)} lenses each "
        f"({total_pending * len(lens_config.lenses)} total LLM calls)"
    )

    # Sampling params for individual analysis
    sampling = config.llm.get_sampling("individual")

    # Process functions in priority order
    cursor.execute(
        """
        SELECT f.id, f.name, f.class_name, f.body, f.start_line, f.end_line,
               f.token_count, f.risk_score, f.params, f.file_id,
               fi.path, fi.language, fi.imports
        FROM functions f
        JOIN files fi ON f.file_id = fi.id
        WHERE f.scan_status = 'pending'
        AND fi.is_generated = 0
        AND fi.is_test = 0
        AND f.token_count >= ?
        ORDER BY f.risk_score DESC, f.id ASC
        """,
        (config.filtering.min_function_tokens,)
    )
    functions = cursor.fetchall()

    ckpt = CheckpointTracker(
        db, pass_number=4, items_total=total_pending, persist_every_n=50
    )
    total_findings = 0

    for row in functions:
        func_id = row[0]

        func = {
            'id': func_id,
            'name': row[1],
            'class_name': row[2],
            'body': row[3],
            'start_line': row[4],
            'end_line': row[5],
            'token_count': row[6],
            'risk_score': row[7],
            'params': row[8],
        }
        file_id = row[9]
        file_path = row[10]
        language = row[11]
        imports = row[12] or ''

        # Mark as in-progress so a crash mid-analysis is recoverable
        cursor.execute(
            "UPDATE functions SET scan_status='analyzing' WHERE id=?",
            (func_id,)
        )
        db.commit()

        # Gather context: SAST findings within this function's line range
        sast_rows = cursor.execute(
            """
            SELECT tool, rule_id, message, line_start, severity
            FROM sast_findings
            WHERE file_id = ?
            AND line_start >= ?
            AND line_start <= ?
            """,
            (file_id, func['start_line'], func['end_line'])
        ).fetchall()
        sast_findings = [
            {'tool': r[0], 'rule_id': r[1], 'message': r[2],
             'line_start': r[3], 'severity': r[4]}
            for r in sast_rows
        ]

        # Gather context: callers and callees from the call graph
        callers = get_neighbor_signatures(db, G, func_id, 'callers', limit=5)
        callees = get_neighbor_signatures(db, G, func_id, 'callees', limit=5)

        # Track findings across lenses for this function (so later lenses
        # can see what earlier ones found)
        findings_so_far: list[dict] = []

        lens_count = len(lens_config.lenses)

        # Run each configured lens
        for lens_idx, lens_name in enumerate(lens_config.lenses, 1):
            try:
                system_prompt = get_lens_prompt(lens_name)
            except ValueError as e:
                logger.error(f"Bad lens config: {e}")
                continue

            logger.info(
                f"[{ckpt.completed + 1}/{total_pending}] "
                f"{file_path}::{func['name']}() "
                f"lens {lens_idx}/{lens_count}: {lens_name} "
                f"(risk={func['risk_score']}, tokens={func['token_count']})"
            )

            user_prompt = build_individual_prompt(
                func=func,
                file_path=file_path,
                language=language,
                imports=imports,
                sast_findings=sast_findings,
                callers=callers,
                callees=callees,
                previous_findings=findings_so_far if findings_so_far else None,
            )

            result = await client.analyze(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                sampling=sampling,
                force_json=True,
                debug_tag=f"pass4/{lens_name}/func_{func_id}",
            )

            if result is not None:
                stored = _store_findings(
                    db, pass_number=4, lens=lens_name,
                    function_id=func_id, group_id=None,
                    result=result,
                )
                total_findings += stored

                # Add to "findings_so_far" so next lens sees them
                for f in result.get('findings', []):
                    if isinstance(f, dict):
                        f_with_lens = dict(f)
                        f_with_lens['lens'] = lens_name
                        findings_so_far.append(f_with_lens)

        # Mark function complete
        cursor.execute(
            "UPDATE functions SET scan_status='complete' WHERE id=?",
            (func_id,)
        )

        ckpt.advance(func_id)
        if ckpt.should_persist():
            db.commit()
            ckpt.persist()
            logger.info(
                f"Pass 4 progress: {ckpt.completed}/{total_pending} | "
                f"{total_findings} findings | {client.stats.summary()}"
            )

    db.commit()
    ckpt.persist()

    return {
        'analyzed': ckpt.completed,
        'findings': total_findings,
        'lenses_used': lens_config.lenses,
    }


# ─── PASS 5: Grouped (cross-function) analysis ───────────────

async def run_pass_5(
    db: sqlite3.Connection,
    client: OllamaClient,
    config: Config,
) -> dict:
    """
    Pass 5: Analyze function groups together to catch cross-function bugs.

    Groups were formed in Pass 3. Each group is a set of functions with a
    semantic relationship (taint path, mutual recursion, etc.).
    """
    if not config.passes.grouped_analysis.enabled:
        logger.info("Pass 5: skipped (disabled in config)")
        return {'analyzed': 0, 'findings': 0}

    cursor = db.cursor()

    cursor.execute(
        """
        SELECT id, group_type, function_ids, metadata, total_tokens
        FROM function_groups
        WHERE scan_status = 'pending'
        ORDER BY total_tokens ASC
        """
    )
    groups = cursor.fetchall()
    total_groups = len(groups)

    logger.info(f"Pass 5: starting grouped analysis of {total_groups} groups")

    sampling = config.llm.get_sampling("grouped")
    ckpt = CheckpointTracker(
        db, pass_number=5, items_total=total_groups, persist_every_n=20
    )
    total_findings = 0

    for group_id, group_type, func_ids_json, metadata_json, total_tokens in groups:
        try:
            func_ids = json.loads(func_ids_json)
            metadata = json.loads(metadata_json) if metadata_json else None
        except json.JSONDecodeError:
            continue

        # Mark in-progress
        cursor.execute(
            "UPDATE function_groups SET scan_status='analyzing' WHERE id=?",
            (group_id,)
        )
        db.commit()

        # Fetch each function's full data
        if not func_ids:
            continue

        placeholders = ','.join('?' * len(func_ids))
        rows = cursor.execute(
            f"""
            SELECT f.id, f.name, f.body, f.start_line, f.end_line,
                   fi.path, fi.language
            FROM functions f
            JOIN files fi ON f.file_id = fi.id
            WHERE f.id IN ({placeholders})
            """,
            func_ids
        ).fetchall()

        # Preserve order from func_ids
        functions_by_id = {r[0]: r for r in rows}
        functions = []
        for fid in func_ids:
            if fid in functions_by_id:
                r = functions_by_id[fid]
                functions.append({
                    'id': r[0], 'name': r[1], 'body': r[2],
                    'start_line': r[3], 'end_line': r[4],
                    'file_path': r[5], 'language': r[6],
                })

        if not functions:
            cursor.execute(
                "UPDATE function_groups SET scan_status='error' WHERE id=?",
                (group_id,)
            )
            continue

        user_prompt = build_grouped_prompt(
            group_type=group_type,
            functions=functions,
            metadata=metadata,
        )

        result = await client.analyze(
            system_prompt=GROUPED,
            user_prompt=user_prompt,
            sampling=sampling,
            force_json=True,
            debug_tag=f"pass5/group_{group_id}_{group_type}",
        )

        if result is not None:
            stored = _store_findings(
                db, pass_number=5, lens=None,
                function_id=None, group_id=group_id,
                result=result,
            )
            total_findings += stored

        cursor.execute(
            "UPDATE function_groups SET scan_status='complete' WHERE id=?",
            (group_id,)
        )

        ckpt.advance(group_id)
        if ckpt.should_persist():
            db.commit()
            ckpt.persist()
            logger.info(
                f"Pass 5 progress: {ckpt.completed}/{total_groups} | "
                f"{total_findings} findings"
            )

    db.commit()
    ckpt.persist()

    return {
        'analyzed': ckpt.completed,
        'findings': total_findings,
    }


# ─── PASS 6: Architecture-level analysis ─────────────────────

async def run_pass_6(
    db: sqlite3.Connection,
    client: OllamaClient,
    G: nx.DiGraph,
    config: Config,
) -> dict:
    """
    Pass 6: Per-module architectural review.

    Modules are determined by directory structure (one module per
    immediate subdirectory of the source root).
    """
    if not config.passes.architecture_analysis:
        logger.info("Pass 6: skipped (disabled in config)")
        return {'analyzed': 0, 'findings': 0}

    cursor = db.cursor()

    # Group functions by module (top-level directory)
    cursor.execute(
        """
        SELECT fi.path, f.id, f.name, f.params, f.risk_score
        FROM functions f
        JOIN files fi ON f.file_id = fi.id
        WHERE fi.is_generated = 0 AND fi.is_test = 0
        """
    )

    modules: dict[str, list[dict]] = {}
    for path, fid, name, params, risk in cursor.fetchall():
        # Module = first path component (e.g. "sys", "usr.bin")
        parts = path.split('/')
        if len(parts) >= 2:
            module = parts[0] + '/' + parts[1]
        else:
            module = parts[0] if parts else 'root'

        modules.setdefault(module, []).append({
            'id': fid, 'name': name,
            'signature': f"{name}{params or '()'}",
            'risk_score': risk or 0,
        })

    # Filter to substantive modules (>= 10 functions)
    modules = {k: v for k, v in modules.items() if len(v) >= 10}

    logger.info(f"Pass 6: analyzing {len(modules)} modules")

    sampling = config.llm.get_sampling("architecture")
    total_findings = 0

    for module_name, functions_summary in modules.items():
        # Identify external entry points (functions with no callers within module)
        module_func_ids = {f['id'] for f in functions_summary}
        entry_points = []
        for f in functions_summary:
            if f['id'] not in G:
                continue
            callers = set(G.predecessors(f['id']))
            if not callers or not callers.intersection(module_func_ids):
                entry_points.append(f['signature'])

        # SAST findings summary
        sast_rows = cursor.execute(
            """
            SELECT cwe, COUNT(*) FROM sast_findings sf
            JOIN files fi ON sf.file_id = fi.id
            WHERE fi.path LIKE ?
            GROUP BY cwe
            """,
            (f'{module_name}%',)
        ).fetchall()
        sast_summary = {r[0] or 'unknown': r[1] for r in sast_rows}

        # Project name from config
        arch_system = ARCHITECTURE.replace(
            '{project_name}', config.target.project_name
        )

        user_prompt = build_architecture_prompt(
            module_name=module_name,
            project_name=config.target.project_name,
            functions_summary=functions_summary,
            entry_points=entry_points,
            sast_findings_summary=sast_summary,
        )

        # Sanitize module_name for filesystem (paths contain slashes,
        # which we want treated as subdir separators in debug_tag)
        safe_module = module_name.replace('/', '__')

        result = await client.analyze(
            system_prompt=arch_system,
            user_prompt=user_prompt,
            sampling=sampling,
            force_json=True,
            debug_tag=f"pass6/module_{safe_module}",
        )

        if result is not None:
            # Architecture findings don't have a function_id - store with both nulls
            stored = _store_findings(
                db, pass_number=6, lens=None,
                function_id=None, group_id=None,
                result=result,
            )
            total_findings += stored
            logger.info(
                f"Pass 6: {module_name} - {stored} architectural findings"
            )

        db.commit()

    return {
        'modules_analyzed': len(modules),
        'findings': total_findings,
    }
