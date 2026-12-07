"""
analyzer.py - Passes 4, 5, 6: LLM analysis (the GPU-intensive phase).

PASS 4 (individual): Analyze each function through "lenses"
    (memory_safety, crypto, auth_logic, ...). Each lens is a specialized
    prompt forcing the model to consider one vulnerability category.

PASS 5 (grouped): Analyze function groups together to catch
    cross-function vulnerabilities (taint flow, TOCTOU, auth bypass).

PASS 6 (architecture): Analyze whole modules for architectural issues.

HOW THE WORK IS ORDERED (and why)
    Passes 4 and 5 share one queue, sorted by priority - attack-surface
    reachability, dangerous APIs, parser-likeness, SAST hits, recency -
    so that at any moment the scan has spent its GPU time on the most
    promising code it knows of. A scan stopped after two hours, or run
    with --time-budget, has done the best two hours of work available,
    not the alphabetically first two hours.

    `analysis.workers` items are in flight at once (the lenses of one
    function run in sequence so later lenses see earlier findings; the
    functions run concurrently, bounded by the endpoint's slots).

WHAT HAPPENS TO A FINDING THE MOMENT IT IS STORED
    1. Its quoted code is checked against the source (anti-hallucination).
    2. It is offered to the fuzzing lane as a hypothesis to confirm by
       execution.
    3. It is judged immediately (inline judge), so interim reports carry
       verdicts instead of waiting days for Pass 7.
    4. If the judge - or later a reproduced crash - confirms it, sibling
       functions are examined for the same mistake (variant analysis).

RESUMING
    Functions and groups move pending -> analyzing -> complete. An
    interrupted scan resets 'analyzing' to 'pending' (db.reset_interrupted_work)
    and continues; completed items are never redone.
"""

from __future__ import annotations
import asyncio
import json
import logging
import re
import sqlite3
import time
from typing import Optional

import networkx as nx

from scanner.callgraph import get_neighbor_signatures, select_lenses
from scanner.config import Config
from scanner.context import (
    COMPACT_THRESHOLD, ContextBuilder, estimate_tokens, prompt_budget,
)
from scanner.db import CheckpointTracker
from scanner.evidence import (
    SEVERITY_RANK, cwe_family, parse_line_range, quote_in_code, quote_line_range,
)
from scanner.llm_client import LLMRouter, LLMUnavailableError, call_failed
from scanner.prompts.system_prompts import (
    get_lens_prompt, GROUPED, ARCHITECTURE, VARIANT, ANALYSIS_SYSTEM,
)
from scanner.prompts.user_prompts import (
    build_individual_prompt, build_grouped_prompt, build_architecture_prompt,
    build_variant_prompt,
)


logger = logging.getLogger(__name__)

# Confidence given to a finding whose quoted code does not occur in the
# code the model was shown. Kept (models do paraphrase), but ranked last.
UNVERIFIED_QUOTE_CONFIDENCE = 30


# ─── Storing findings ────────────────────────────────────────

def _coerce_confidence(value) -> int:
    """Models return 0.0-1.0 numbers (JSON `1` as well as `1.0`, and
    sometimes as a string) or 0-100 numbers; store 0-100 ints."""
    if isinstance(value, bool) or value is None:
        return 50
    try:
        number = float(str(value).strip().rstrip('%'))
    except ValueError:
        return 50
    if number != number:          # NaN
        return 50
    if number <= 1.0:
        number *= 100
    return max(0, min(100, int(number)))


def _coerce_severity(value) -> str:
    severity = str(value or 'MEDIUM').strip().upper()
    return severity if severity in SEVERITY_RANK else 'MEDIUM'


def _find_duplicate(
    db: sqlite3.Connection,
    function_id: Optional[int],
    cwe: str,
    affected_lines: str,
    quote: str,
) -> Optional[int]:
    """
    An earlier finding on the same function that describes the same
    defect: same CWE family and overlapping lines (or the same quoted
    code). Different lenses routinely rediscover one bug; storing it
    once saves a judge call and a fuzz hypothesis per rediscovery.
    """
    if function_id is None:
        return None
    family = cwe_family(cwe)
    lines = parse_line_range(affected_lines)
    normalized_quote = re.sub(r'\s+', '', quote or '')
    for other_id, other_cwe, other_lines, other_quote in db.execute(
        "SELECT id, cwe, affected_lines, evidence FROM llm_findings "
        "WHERE function_id = ? AND origin != 'fuzz'", (function_id,)
    ).fetchall():
        if cwe_family(other_cwe) != family:
            continue
        if normalized_quote and normalized_quote == re.sub(r'\s+', '', other_quote or ''):
            return other_id
        other_range = parse_line_range(other_lines)
        if lines and other_range:
            if lines[0] <= other_range[1] and other_range[0] <= lines[1]:
                return other_id
        elif not normalized_quote:
            # Nothing to tell them apart by.
            return other_id
    return None


def store_findings(
    db: sqlite3.Connection,
    pass_number: int,
    lens: Optional[str],
    function_id: Optional[int],
    group_id: Optional[int],
    result: dict,
    *,
    code_shown: Optional[str] = None,
    origin: str = 'llm',
    parent_finding_id: Optional[int] = None,
    group_functions: Optional[dict[str, tuple[int, str]]] = None,
) -> list[int]:
    """
    Store the findings of one LLM response. Returns the ids of the rows
    inserted (duplicates of an existing finding are merged into it and
    not returned).

    code_shown: the target function's body. When given, each finding's
        "vulnerable_code" quote is checked against it.
    group_functions: for Pass 5, {function name: (id, body)} of the
        group's members, used to attribute a finding to the function the
        model names.
    """
    if not isinstance(result, dict) or 'findings' not in result:
        return []
    findings = result.get('findings') or []
    if not isinstance(findings, list):
        return []

    cursor = db.cursor()
    stored: list[int] = []

    for f in findings:
        if not isinstance(f, dict):
            continue

        quote = str(f.get('vulnerable_code') or '')[:2000]
        finding_function = function_id
        finding_code = code_shown
        if group_functions and f.get('function'):
            name = re.sub(r'\(.*$', '', str(f['function'])).strip()
            member = group_functions.get(name) or group_functions.get(
                name.rsplit('::', 1)[-1])
            if member:
                finding_function, finding_code = member
        if group_functions and finding_code is None:
            # No member named (or a name not in the group): the quote
            # says where the finding is. Without this, a grouped finding
            # from a model that left out "function" had no function, no
            # file and no quote check at all.
            for member_id, body in group_functions.values():
                if quote_in_code(quote, body):
                    finding_function, finding_code = member_id, body
                    break
            else:
                # Checked against the whole group: a quote found in none
                # of it is not verified.
                finding_code = "\n".join(body for _, body in group_functions.values())

        cwe = str(f.get('cwe_id', f.get('cwe', '')))[:50]
        affected_lines = str(f.get('affected_lines', ''))[:100]
        confidence = _coerce_confidence(f.get('confidence', 0.5))

        quote_ok = quote_in_code(quote, finding_code)
        if quote_ok is False:
            confidence = min(confidence, UNVERIFIED_QUOTE_CONFIDENCE)
        elif quote_ok and finding_function is not None:
            # Where the verified quote sits beats the model's count of
            # lines it was shown without numbers.
            row = db.execute("SELECT start_line FROM functions WHERE id = ?",
                             (finding_function,)).fetchone()
            placed = row and row[0] and quote_line_range(quote, finding_code, row[0])
            if placed:
                affected_lines = f"{placed[0]}:{placed[1]}"

        duplicate = _find_duplicate(db, finding_function, cwe, affected_lines, quote)
        if duplicate is not None and origin == 'llm':
            cursor.execute(
                "UPDATE llm_findings SET confirmed_by_multiple_lenses = 1 "
                "WHERE id = ? AND COALESCE(lens, '') != COALESCE(?, '')",
                (duplicate, lens))
            continue

        cursor.execute(
            """
            INSERT INTO llm_findings
                (pass_number, lens, function_id, group_id,
                 cwe, severity, confidence, description,
                 exploitation_scenario, suggested_fix, affected_lines,
                 evidence, raw_llm_response,
                 origin, quote_verified, parent_finding_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                pass_number, lens, finding_function, group_id,
                cwe,
                _coerce_severity(f.get('severity')),
                confidence,
                str(f.get('description', ''))[:5000],
                str(f.get('exploit_scenario',
                          f.get('exploitation_scenario',
                                f.get('attack_path', ''))))[:5000],
                str(f.get('suggested_fix', f.get('recommendation', '')))[:2000],
                affected_lines,
                quote or None,
                json.dumps(f)[:10000],
                origin,
                None if quote_ok is None else int(quote_ok),
                parent_finding_id,
            )
        )
        stored.append(cursor.lastrowid)

    return stored


# ─── The engine shared by Passes 4 and 5 ─────────────────────

class AnalysisEngine:
    """
    Runs the prioritised function/group queue and everything that hangs
    off a new finding (hypotheses, inline judge, variant analysis).
    """

    def __init__(
        self,
        db: sqlite3.Connection,
        llm: LLMRouter,
        G: nx.DiGraph,
        config: Config,
        lane=None,                       # Optional[scanner.fuzz.lane.FuzzLane]
        deadline: Optional[float] = None,
        context_builder: Optional[ContextBuilder] = None,
    ):
        self.db = db
        self.llm = llm
        self.G = G
        self.config = config
        self.lane = lane
        self.deadline = deadline
        self.context = context_builder or ContextBuilder(db, G, config.target.repo_root)
        self.client = llm.client("analysis")
        self.stats = {
            'functions_analyzed': 0, 'groups_analyzed': 0, 'llm_calls': 0,
            'findings': 0, 'hypotheses_submitted': 0, 'variant_candidates': 0,
            'variant_findings': 0, 'skipped_too_large': 0, 'failed_items': 0,
            'stopped_by_time_budget': False,
        }
        self._variant_pending: list[int] = []
        self._variant_seen: set[int] = set()
        self._queue: list[tuple[str, int]] = []
        self._total = 0
        self._started = time.time()
        if lane is not None:
            lane.on_confirmed.append(self.schedule_variants)

    # ── Budgets ──────────────────────────────────────────────

    def _context_budget(self, sampling_kind: str, body_tokens: int) -> int:
        """Tokens available for surrounding context in one prompt."""
        if not self.config.analysis.rich_context:
            return 0
        sampling = self.config.llm.get_sampling(sampling_kind)
        budget = prompt_budget(
            self.client.context_window(), sampling.num_predict,
            # In the rich layout the lens instructions ride in the user
            # prompt; reserve room for the longest of them.
            2500, self.config.analysis.max_context_tokens,
        )
        return max(0, budget - body_tokens - 600)

    def _fits(self, body_tokens: int, sampling_kind: str) -> bool:
        """Can a prompt around this much code be sent at all?"""
        sampling = self.config.llm.get_sampling(sampling_kind)
        window = self.client.context_window()
        if self.client.backend.per_request_context:
            window = max(window, 60000)     # Ollama can grow num_ctx
        return body_tokens + 3000 + min(sampling.num_predict, 2048) <= window

    # ── Queue ────────────────────────────────────────────────

    def load_queue(self, functions: bool, groups: bool) -> int:
        """Fill the work queue with pending items, best first."""
        items: list[tuple[float, int, str, int]] = []
        if functions:
            for fid, priority in self.db.execute(
                """
                SELECT f.id, COALESCE(f.priority, f.risk_score, 0)
                FROM functions f JOIN files fi ON f.file_id = fi.id
                WHERE f.scan_status = 'pending'
                  AND fi.is_generated = 0 AND fi.is_test = 0
                  AND f.token_count >= ?
                """,
                (self.config.filtering.min_function_tokens,),
            ).fetchall():
                items.append((-(priority or 0), 0, 'function', fid))
        if groups:
            for gid, risk in self.db.execute(
                "SELECT id, COALESCE(risk_score, 0) FROM function_groups "
                "WHERE scan_status = 'pending'"
            ).fetchall():
                # A group ranks just below the best function in it: the
                # single-function pass on that function is cheaper and
                # feeds the fuzzing lane sooner.
                items.append((-(risk or 0), 1, 'group', gid))
        items.sort()
        self._queue = [(kind, item_id) for _, _, kind, item_id in reversed(items)]
        self._total = len(self._queue)
        self.reschedule_variants()
        return self._total

    def reschedule_variants(self) -> None:
        """
        Queue variant analysis for every confirmed finding that has not
        had it in this process. Used after a restart (the queue lives in
        memory) and after Pass 7, which confirms findings that were not
        judged inline. Siblings already examined are skipped by their
        variant_tasks row, so finished work costs no model calls.
        """
        for (finding_id,) in self.db.execute(
            "SELECT id FROM llm_findings WHERE verification_status = 'CONFIRMED' "
            "OR evidence_tier = 'crash_reproduced' ORDER BY id"
        ).fetchall():
            self.schedule_variants(finding_id)

    def _next(self) -> Optional[tuple[str, int]]:
        if self.deadline and time.time() >= self.deadline:
            if self._queue or self._variant_pending:
                self.stats['stopped_by_time_budget'] = True
            return None
        # Variant analysis of a just-confirmed bug outranks everything:
        # it is the most likely place to find the next one.
        if self._variant_pending:
            return 'variant', self._variant_pending.pop(0)
        if self._queue:
            return self._queue.pop()
        return None

    async def run(self) -> dict:
        """Process the loaded queue with `analysis.workers` workers."""
        workers = self.config.analysis.workers or \
            self.client.config.max_concurrent_requests
        workers = max(1, workers)
        self._started = time.time()
        tasks = [asyncio.create_task(self._worker()) for _ in range(workers)]
        try:
            await asyncio.gather(*tasks)
        except BaseException:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            self.db.commit()
            raise
        self.db.commit()
        if self.stats['stopped_by_time_budget']:
            logger.warning(
                "Analysis stopped by the time budget with %d of %d items "
                "left (lowest priority). Rerun with --resume to continue.",
                len(self._queue), self._total)
        return dict(self.stats)

    async def _worker(self) -> None:
        while True:
            item = self._next()
            if item is None:
                return
            kind, item_id = item
            try:
                if kind == 'function':
                    await self._analyze_function(item_id)
                elif kind == 'group':
                    await self._analyze_group(item_id)
                else:
                    await self._analyze_variants(item_id)
            except (asyncio.CancelledError, LLMUnavailableError):
                raise
            except Exception as e:
                # One item that trips over something unexpected (a reply
                # of an odd shape, a row that does not fit an assumption)
                # must not end a multi-day scan. It is marked 'error' and
                # retried by --resume.
                logger.exception("Analysis of %s %s failed", kind, item_id)
                self.stats['failed_items'] += 1
                message = f"{type(e).__name__}: {e}"[:500]
                if kind == 'function':
                    self.db.execute(
                        "UPDATE functions SET scan_status='error', error_message=? "
                        "WHERE id=?", (message, item_id))
                elif kind == 'group':
                    self.db.execute(
                        "UPDATE function_groups SET scan_status='error', error_message=? "
                        "WHERE id=?", (message, item_id))
                self.db.commit()
            done = self.stats['functions_analyzed'] + self.stats['groups_analyzed']
            if kind != 'variant' and done % 25 == 0 and done:
                self.db.commit()
                elapsed = max(1.0, time.time() - self._started)
                logger.info(
                    "Analysis progress: %d/%d items | %d findings | "
                    "%.0f items/h | %s",
                    done, self._total, self.stats['findings'],
                    done / elapsed * 3600, self.llm.stats_summary())

    async def run_pending_variants(self) -> int:
        """Variant analysis queued after the main queue finished (crashes
        confirmed while the fuzzing lane was draining)."""
        ran = 0
        while self._variant_pending:
            if self.deadline and time.time() >= self.deadline:
                break       # rebuilt from the database on --resume
            await self._analyze_variants(self._variant_pending.pop(0))
            ran += 1
        self.db.commit()
        return ran

    # ── Pass 4: one function ─────────────────────────────────

    def _load_function(self, func_id: int) -> Optional[dict]:
        row = self.db.execute(
            """
            SELECT f.id, f.name, f.class_name, f.body, f.start_line, f.end_line,
                   f.token_count, f.risk_score, f.params, f.file_id,
                   fi.path, fi.language, fi.imports
            FROM functions f JOIN files fi ON f.file_id = fi.id
            WHERE f.id = ?
            """,
            (func_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            'id': row[0], 'name': row[1], 'class_name': row[2], 'body': row[3],
            'start_line': row[4], 'end_line': row[5], 'token_count': row[6],
            'risk_score': row[7], 'params': row[8], 'file_id': row[9],
            'file_path': row[10], 'language': row[11], 'imports': row[12] or '',
        }

    async def _analyze_function(self, func_id: int) -> None:
        func = self._load_function(func_id)
        if func is None:
            return
        db = self.db
        lens_config = self.config.passes.individual_analysis

        if not self._fits(func['token_count'], 'individual'):
            db.execute(
                "UPDATE functions SET scan_status='skipped', error_message=? WHERE id=?",
                ("function is larger than the model's context window", func_id))
            self.stats['skipped_too_large'] += 1
            return

        lenses = select_lenses(
            func['body'], func['language'], lens_config.lenses,
            lens_config.core_lenses, gating=lens_config.lens_gating)
        if not lenses:
            db.execute(
                "UPDATE functions SET scan_status='skipped', error_message=? WHERE id=?",
                ("no configured lens applies to this function", func_id))
            return

        # Mark as in-progress so a crash mid-analysis is recoverable
        db.execute("UPDATE functions SET scan_status='analyzing' WHERE id=?", (func_id,))
        db.commit()

        sast_findings = [
            {'tool': r[0], 'rule_id': r[1], 'message': r[2],
             'line_start': r[3], 'severity': r[4]}
            for r in db.execute(
                """
                SELECT tool, rule_id, message, line_start, severity
                FROM sast_findings
                WHERE file_id = ? AND line_start >= ? AND line_start <= ?
                """,
                (func['file_id'], func['start_line'], func['end_line'])
            ).fetchall()
        ]
        callers = get_neighbor_signatures(db, self.G, func_id, 'callers', limit=5)
        callees = get_neighbor_signatures(db, self.G, func_id, 'callees', limit=5)

        budget = self._context_budget('individual', func['token_count'])
        context = None
        if budget >= COMPACT_THRESHOLD:
            context = self.context.for_function(func_id, budget)
        rich = context is not None

        sampling = self.config.llm.get_sampling("individual")
        findings_so_far: list[dict] = []
        new_ids: list[int] = []
        failed_lenses: list[str] = []

        # Lenses that already ran in an earlier attempt at this function
        # (one whose other lens failed): not run again. Their findings
        # are kept and shown to the remaining lenses as already reported.
        done_lenses = {r[0] for r in db.execute(
            "SELECT lens FROM function_lens_progress WHERE function_id = ?",
            (func_id,))}
        if done_lenses:
            for lens, cwe, severity, description in db.execute(
                    "SELECT lens, cwe, severity, description FROM llm_findings "
                    "WHERE function_id = ? AND origin = 'llm' AND pass_number = 4",
                    (func_id,)).fetchall():
                if lens in done_lenses:
                    findings_so_far.append({'lens': lens, 'cwe_id': cwe,
                                            'severity': severity,
                                            'description': description or ''})

        for lens_name in lenses:
            if lens_name in done_lenses:
                continue
            try:
                lens_prompt = get_lens_prompt(lens_name)
            except ValueError as e:
                logger.error(f"Bad lens config: {e}")
                continue

            logger.debug(
                f"{func['file_path']}::{func['name']}() lens {lens_name} "
                f"(priority order, risk={func['risk_score']}, "
                f"tokens={func['token_count']}, context={'rich' if rich else 'compact'})"
            )
            user_prompt = build_individual_prompt(
                func=func,
                file_path=func['file_path'],
                language=func['language'],
                imports=func['imports'],
                sast_findings=sast_findings,
                callers=callers,
                callees=callees,
                previous_findings=findings_so_far or None,
                context=context,
                lens_instructions=lens_prompt if rich else None,
            )
            result = await self.client.analyze(
                system_prompt=ANALYSIS_SYSTEM if rich else lens_prompt,
                user_prompt=user_prompt,
                sampling=sampling,
                force_json=True,
                debug_tag=f"pass4/{lens_name}/func_{func_id}",
            )
            self.stats['llm_calls'] += 1
            if call_failed(result):
                failed_lenses.append(lens_name)
                continue

            new_ids += store_findings(
                db, pass_number=4, lens=lens_name,
                function_id=func_id, group_id=None, result=result,
                code_shown=func['body'],
            )
            db.execute(
                "INSERT OR IGNORE INTO function_lens_progress (function_id, lens) "
                "VALUES (?, ?)", (func_id, lens_name))
            db.commit()
            for f in result.get('findings', []) or []:
                if isinstance(f, dict):
                    f_with_lens = dict(f)
                    f_with_lens['lens'] = lens_name
                    findings_so_far.append(f_with_lens)

        if failed_lenses:
            # Not 'complete': a lens whose call failed has not looked at
            # this function, and 'complete' would never be revisited. An
            # 'error' item is retried on --resume (findings already judged
            # are kept; rediscoveries merge into them).
            db.execute(
                "UPDATE functions SET scan_status='error', error_message=? WHERE id=?",
                ("the LLM call failed for lens(es): " + ", ".join(failed_lenses),
                 func_id))
            self.stats['failed_items'] += 1
        else:
            db.execute(
                "UPDATE functions SET scan_status='complete' WHERE id=?", (func_id,))
            db.execute("DELETE FROM function_lens_progress WHERE function_id = ?",
                       (func_id,))
        db.commit()
        self.stats['functions_analyzed'] += 1
        await self._after_findings(new_ids)

    # ── Pass 5: one group ────────────────────────────────────

    async def _analyze_group(self, group_id: int) -> None:
        db = self.db
        row = db.execute(
            "SELECT group_type, function_ids, metadata FROM function_groups WHERE id = ?",
            (group_id,)).fetchone()
        if row is None:
            return
        group_type, func_ids_json, metadata_json = row
        try:
            func_ids = json.loads(func_ids_json)
            metadata = json.loads(metadata_json) if metadata_json else None
        except json.JSONDecodeError:
            func_ids, metadata = [], None

        functions = []
        if func_ids:
            placeholders = ','.join('?' * len(func_ids))
            by_id = {
                r[0]: r for r in db.execute(
                    f"""
                    SELECT f.id, f.name, f.body, f.start_line, f.end_line,
                           fi.path, fi.language
                    FROM functions f JOIN files fi ON f.file_id = fi.id
                    WHERE f.id IN ({placeholders})
                    """,
                    func_ids).fetchall()
            }
            for fid in func_ids:          # preserve the call-chain order
                if fid in by_id:
                    r = by_id[fid]
                    functions.append({
                        'id': r[0], 'name': r[1], 'body': r[2],
                        'start_line': r[3], 'end_line': r[4],
                        'file_path': r[5], 'language': r[6],
                    })
        if not functions:
            db.execute(
                "UPDATE function_groups SET scan_status='error' WHERE id=?", (group_id,))
            return

        db.execute(
            "UPDATE function_groups SET scan_status='analyzing' WHERE id=?", (group_id,))
        db.commit()

        result = await self.client.analyze(
            system_prompt=GROUPED,
            user_prompt=build_grouped_prompt(
                group_type=group_type, functions=functions, metadata=metadata),
            sampling=self.config.llm.get_sampling("grouped"),
            force_json=True,
            debug_tag=f"pass5/group_{group_id}_{group_type}",
        )
        self.stats['llm_calls'] += 1
        new_ids: list[int] = []
        if call_failed(result):
            db.execute(
                "UPDATE function_groups SET scan_status='error', "
                "error_message='LLM call failed' WHERE id=?", (group_id,))
            self.stats['failed_items'] += 1
        else:
            new_ids = store_findings(
                db, pass_number=5, lens=None,
                function_id=None, group_id=group_id, result=result,
                group_functions={f['name']: (f['id'], f['body']) for f in functions},
            )
            db.execute(
                "UPDATE function_groups SET scan_status='complete' WHERE id=?",
                (group_id,))
        db.commit()
        self.stats['groups_analyzed'] += 1
        await self._after_findings(new_ids)

    # ── What happens to new findings ─────────────────────────

    async def _after_findings(self, finding_ids: list[int]) -> None:
        if not finding_ids:
            return
        self.stats['findings'] += len(finding_ids)
        if self.config.logging.log_individual_findings:
            for fid in finding_ids:
                row = self.db.execute(
                    "SELECT cwe, severity, description FROM llm_findings WHERE id = ?",
                    (fid,)).fetchone()
                logger.info("Finding #%d: %s %s - %s", fid, row[1], row[0], row[2][:160])

        if self.lane is not None:
            for fid in finding_ids:
                if self.lane.submit_hypothesis(fid):
                    self.stats['hypotheses_submitted'] += 1

        if self.config.analysis.inline_judge and self.config.passes.judge_verification:
            # Imported here: verifier imports store helpers from this module.
            from scanner.verifier import judge_finding
            for fid in finding_ids:
                verdict = await judge_finding(
                    self.db, self.llm, self.config, self.context, fid)
                if verdict == 'CONFIRMED':
                    self.schedule_variants(fid)
            self.db.commit()

    # ── Variant analysis ─────────────────────────────────────

    def schedule_variants(self, finding_id: int) -> None:
        """
        Queue variant analysis for a confirmed finding. Called by the
        inline judge and by the fuzzing lane (crash confirmed). Only
        first-generation findings seed variants; a variant must itself
        be crash-confirmed to seed more. Idempotent.
        """
        if not self.config.analysis.variant_analysis:
            return
        if finding_id in self._variant_seen:
            return
        row = self.db.execute(
            "SELECT origin, evidence_tier FROM llm_findings WHERE id = ?",
            (finding_id,)).fetchone()
        if row is None:
            return
        if row[0] == 'variant' and row[1] != 'crash_reproduced':
            return
        self._variant_seen.add(finding_id)
        self._variant_pending.append(finding_id)

    def _variant_candidates(self, function_id: int, file_id: int, name: str,
                            family: str) -> list[int]:
        """
        Siblings most likely to repeat a mistake made in `function_id`:
        its direct callers and callees, functions in the same file, and
        functions elsewhere that share its name stem (parse_foo ->
        parse_bar). Functions already carrying a finding of the same
        family are skipped. Best `variant_max_siblings` by priority.
        """
        candidates: dict[int, float] = {}

        def consider(fid: int, bonus: float) -> None:
            if fid != function_id:
                candidates[fid] = max(candidates.get(fid, 0), bonus)

        if function_id in self.G:
            for neighbour in list(self.G.predecessors(function_id)) + \
                    list(self.G.successors(function_id)):
                consider(neighbour, 20)
        for (fid,) in self.db.execute(
                "SELECT id FROM functions WHERE file_id = ?", (file_id,)):
            consider(fid, 30)
        stem = re.split(r'(?<=[a-z0-9])(?=[A-Z])|_', name or '', maxsplit=1)[0]
        if len(stem) >= 4:
            for (fid,) in self.db.execute(
                "SELECT f.id FROM functions f JOIN files fi ON f.file_id = fi.id "
                "WHERE f.name LIKE ? AND fi.is_test = 0 AND fi.is_generated = 0 "
                "LIMIT 200", (stem + '%',)):
                consider(fid, 10)
        if not candidates:
            return []

        placeholders = ','.join('?' * len(candidates))
        already = {
            fid for fid, cwe in self.db.execute(
                f"SELECT function_id, cwe FROM llm_findings "
                f"WHERE function_id IN ({placeholders})", tuple(candidates))
            if cwe_family(cwe) == family
        }
        priorities = dict(self.db.execute(
            f"SELECT id, COALESCE(priority, 0) FROM functions "
            f"WHERE id IN ({placeholders}) AND token_count >= ?",
            (*candidates, self.config.filtering.min_function_tokens)).fetchall())
        ranked = sorted(
            (fid for fid in priorities if fid not in already),
            key=lambda fid: -(priorities[fid] + candidates[fid]))
        return ranked[:self.config.analysis.variant_max_siblings]

    async def _analyze_variants(self, finding_id: int) -> None:
        db = self.db
        row = db.execute(
            """
            SELECT lf.cwe, lf.description, lf.evidence, lf.evidence_tier,
                   lf.function_id, f.name, f.body, f.file_id, fi.path, fi.language
            FROM llm_findings lf
            JOIN functions f ON lf.function_id = f.id
            JOIN files fi ON f.file_id = fi.id
            WHERE lf.id = ?
            """,
            (finding_id,),
        ).fetchone()
        if row is None:
            return        # no function to anchor siblings on
        (cwe, description, quote, tier, function_id, name, body,
         file_id, path, language) = row
        confirmed = {
            'cwe': cwe, 'description': description, 'vulnerable_code': quote,
            'function_name': name, 'file_path': path,
            'function_body': body if estimate_tokens(body) <= 4000 else None,
            'how_confirmed': (
                'reproduced as a sanitizer crash by fuzzing'
                if tier == 'crash_reproduced' else 'confirmed by the judge pass'),
        }
        family = cwe_family(cwe)
        sampling = self.config.llm.get_sampling("individual")

        for candidate_id in self._variant_candidates(function_id, file_id, name, family):
            claimed = db.execute(
                "INSERT OR IGNORE INTO variant_tasks (origin_finding_id, function_id) "
                "VALUES (?, ?)", (finding_id, candidate_id)).rowcount
            if not claimed:
                continue
            candidate = self._load_function(candidate_id)
            if candidate is None or not self._fits(
                    candidate['token_count'] + estimate_tokens(body), 'individual'):
                continue
            budget = self._context_budget(
                'individual', candidate['token_count'] + estimate_tokens(body))
            context = self.context.for_function(candidate_id, budget) \
                if budget >= COMPACT_THRESHOLD else None
            result = await self.client.analyze(
                system_prompt=VARIANT,
                user_prompt=build_variant_prompt(
                    confirmed, candidate, candidate['file_path'],
                    candidate['language'], context),
                sampling=sampling,
                force_json=True,
                debug_tag=f"variant/finding_{finding_id}/func_{candidate_id}",
            )
            self.stats['llm_calls'] += 1
            self.stats['variant_candidates'] += 1
            if call_failed(result):
                # Release the claim so a later run can try again.
                db.execute(
                    "DELETE FROM variant_tasks "
                    "WHERE origin_finding_id = ? AND function_id = ?",
                    (finding_id, candidate_id))
                continue
            db.execute(
                "UPDATE variant_tasks SET status = 'complete' "
                "WHERE origin_finding_id = ? AND function_id = ?",
                (finding_id, candidate_id))
            new_ids = store_findings(
                db, pass_number=4, lens='variant',
                function_id=candidate_id, group_id=None, result=result,
                code_shown=candidate['body'], origin='variant',
                parent_finding_id=finding_id,
            )
            self.stats['variant_findings'] += len(new_ids)
            db.commit()
            await self._after_findings(new_ids)


# ─── Pass entry points ───────────────────────────────────────

async def run_analysis(
    db: sqlite3.Connection,
    llm: LLMRouter,
    G: nx.DiGraph,
    config: Config,
    lane=None,
    deadline: Optional[float] = None,
    functions: bool = True,
    groups: bool = True,
    context_builder: Optional[ContextBuilder] = None,
) -> tuple[dict, AnalysisEngine]:
    """
    Passes 4 and 5 as one prioritised run. Returns (stats, engine); the
    engine is kept by the orchestrator so variant analysis triggered by
    late crashes can still run.
    """
    functions = functions and config.passes.individual_analysis.enabled
    groups = groups and config.passes.grouped_analysis.enabled
    engine = AnalysisEngine(db, llm, G, config, lane=lane, deadline=deadline,
                            context_builder=context_builder)
    total = engine.load_queue(functions, groups)
    lens_config = config.passes.individual_analysis
    logger.info(
        "Analysis queue: %d items (functions: %s, groups: %s), best first. "
        "Lenses: %s (%s). Context per prompt: up to %d tokens (%s).",
        total, 'yes' if functions else 'no', 'yes' if groups else 'no',
        lens_config.lenses,
        'gated by relevance' if lens_config.lens_gating else 'all on every function',
        engine._context_budget('individual', 0),
        'rich' if engine._context_budget('individual', 0) >= COMPACT_THRESHOLD
        else 'compact v1 layout',
    )
    ckpt = CheckpointTracker(db, pass_number=4, items_total=total)
    stats = await engine.run()
    ckpt.completed = stats['functions_analyzed'] + stats['groups_analyzed']
    ckpt.persist()
    return stats, engine


# ─── PASS 6: Architecture-level analysis ─────────────────────

async def run_pass_6(
    db: sqlite3.Connection,
    llm: LLMRouter,
    G: nx.DiGraph,
    config: Config,
    deadline: Optional[float] = None,
) -> dict:
    """
    Pass 6: Per-module architectural review.

    Modules are determined by directory structure (one module per
    two-component path prefix). Runs last and only if the time budget
    allows: its findings name no line of code, so they can be neither
    quoted, judged against source, nor fuzzed - useful reading, but the
    weakest evidence the scanner produces.
    """
    if not config.passes.architecture_analysis:
        logger.info("Pass 6: skipped (disabled in config)")
        return {'modules_analyzed': 0, 'findings': 0}

    client = llm.client("analysis")
    cursor = db.cursor()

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
        # Module = first two path components (e.g. "sys/net", "usr.bin/ssh")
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

    # Already reviewed on an earlier run of this database?
    done_modules = {
        row[0] for row in cursor.execute(
            "SELECT lens FROM scan_checkpoints WHERE pass_number = 6 AND lens IS NOT NULL")
    }

    logger.info(f"Pass 6: analyzing {len(modules)} modules")

    sampling = config.llm.get_sampling("architecture")
    total_findings = 0
    analyzed = 0

    # Riskiest modules first.
    ordered = sorted(
        modules.items(),
        key=lambda item: -max(f['risk_score'] for f in item[1]))

    for module_name, functions_summary in ordered:
        if module_name in done_modules:
            continue
        if deadline and time.time() >= deadline:
            logger.warning("Pass 6: stopped by the time budget")
            break

        # Identify external entry points (functions with no callers within module)
        module_func_ids = {f['id'] for f in functions_summary}
        entry_points = []
        for f in functions_summary:
            if f['id'] not in G:
                continue
            callers = set(G.predecessors(f['id']))
            if not callers or not callers.intersection(module_func_ids):
                entry_points.append(f['signature'])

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

        # Paths contain slashes; keep one debug file per module.
        safe_module = module_name.replace('/', '__')
        result = await client.analyze(
            system_prompt=arch_system,
            user_prompt=user_prompt,
            sampling=sampling,
            force_json=True,
            debug_tag=f"pass6/module_{safe_module}",
        )
        analyzed += 1

        if not call_failed(result):
            stored = len(store_findings(
                db, pass_number=6, lens=None,
                function_id=None, group_id=None, result=result,
            ))
            total_findings += stored
            logger.info(
                f"Pass 6: {module_name} - {stored} architectural findings"
            )
            db.execute(
                "INSERT INTO scan_checkpoints (pass_number, lens, items_completed) "
                "VALUES (6, ?, ?)", (module_name, analyzed))
        db.commit()

    return {
        'modules_analyzed': analyzed,
        'findings': total_findings,
    }
