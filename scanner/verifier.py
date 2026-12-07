"""
verifier.py - Pass 7: the judge.

WHAT THIS DOES
    Re-examines an LLM finding and tries to REFUTE it, with more code in
    view than the finder had (the file, local headers, callers and
    callees in full, up to 1.5x the finder's context budget). Writes
    llm_findings.verification_status / .verification_reasoning /
    .adjusted_severity / .adjusted_confidence and raises the finding's
    evidence tier when the verdict earns it.

WHEN IT RUNS
    Inline: the analysis engine calls judge_finding() the moment a
    finding is stored, so interim reports already carry verdicts and a
    confirmed finding can seed variant analysis while the scan is young.
    Pass 7 (run_pass_7) is the mop-up for whatever is still unjudged -
    architecture findings, findings from a run with the inline judge
    off, and calls that failed the first time.

WHAT KEEPS THE JUDGE HONEST
    - Both sides must cite code. The finder quotes the vulnerable line;
      the judge, to refute, must quote the guard ("refuting_code"). Both
      quotes are checked mechanically against the code that was shown.
      A refutation that quotes nothing, or quotes code that is not
      there, does not remove a finding whose own quote checked out: the
      finding is kept as UNCERTAIN (lowest tier) instead. A real bug
      dropped by a hallucinated guard is the costliest mistake this
      pass can make; a low-ranked extra entry is the cheapest.
    - Execution outranks opinion. Findings created or confirmed by a
      reproduced sanitizer crash are never sent to the judge, and a
      later crash raises the tier of a finding whatever the judge said.
    - The judge can run on a different model than the finder
      (llm.roles.judge). When it does not, it still differs in stance
      (refute vs find), temperature and the amount of code it sees.
"""

from __future__ import annotations
import asyncio
import json
import logging
import sqlite3
import time
from typing import Optional

from scanner.config import Config
from scanner.context import (
    COMPACT_THRESHOLD, ContextBuilder, estimate_tokens, prompt_budget,
)
from scanner.db import CheckpointTracker
from scanner.evidence import (
    SEVERITY_RANK, TIER_CRASH, TIER_EXECUTED, quote_in_code, raise_tier,
    tier_for_verdict,
)
from scanner.llm_client import LLMRouter, LLMUnavailableError, call_failed
from scanner.prompts.system_prompts import JUDGE, JUDGE_MINIMAL
from scanner.prompts.user_prompts import build_judge_prompt


logger = logging.getLogger(__name__)

VERDICTS = (
    'CONFIRMED', 'LIKELY_TRUE', 'UNCERTAIN', 'LIKELY_FALSE', 'FALSE_POSITIVE',
)
REFUTING_VERDICTS = ('LIKELY_FALSE', 'FALSE_POSITIVE')

# The judge may see this much more context than the finder did.
JUDGE_CONTEXT_FACTOR = 1.5

# Body size shown when the window is too small for assembled context
# (the v1 behaviour).
COMPACT_BODY_CHARS = 5000


def _coerce_confidence(value, default: int) -> int:
    if isinstance(value, bool) or value is None:
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number <= 1.0:
        number *= 100
    return max(0, min(100, int(number)))


def _group_members(db: sqlite3.Connection, group_id: int) -> list[tuple]:
    """(id, name, body, path, language) of a group's functions, in order."""
    row = db.execute(
        "SELECT function_ids FROM function_groups WHERE id = ?", (group_id,)
    ).fetchone()
    if row is None:
        return []
    try:
        ids = [int(i) for i in json.loads(row[0])]
    except (TypeError, ValueError, json.JSONDecodeError):
        return []
    if not ids:
        return []
    placeholders = ','.join('?' * len(ids))
    by_id = {
        r[0]: r for r in db.execute(
            f"SELECT f.id, f.name, f.body, fi.path, fi.language "
            f"FROM functions f JOIN files fi ON f.file_id = fi.id "
            f"WHERE f.id IN ({placeholders})", ids)
    }
    return [by_id[i] for i in ids if i in by_id]


async def judge_finding(
    db: sqlite3.Connection,
    llm: LLMRouter,
    config: Config,
    context_builder: Optional[ContextBuilder],
    finding_id: int,
) -> Optional[str]:
    """
    Judge one finding and store the verdict. Returns the verdict stored,
    or None if the finding does not exist.

    Findings already backed by execution (a reproduced crash) are left
    alone and their existing status is returned.
    """
    row = db.execute(
        """
        SELECT lf.pass_number, lf.lens, lf.function_id, lf.group_id,
               lf.cwe, lf.severity, lf.confidence, lf.description,
               lf.exploitation_scenario, lf.affected_lines, lf.evidence,
               lf.quote_verified, lf.origin, lf.evidence_tier,
               lf.verification_status,
               f.body, f.name, fi.path, fi.imports, fi.language
        FROM llm_findings lf
        LEFT JOIN functions f ON lf.function_id = f.id
        LEFT JOIN files fi ON f.file_id = fi.id
        WHERE lf.id = ?
        """,
        (finding_id,),
    ).fetchone()
    if row is None:
        return None
    (pass_number, lens, function_id, group_id, cwe, severity, confidence,
     description, scenario, affected_lines, quote, quote_verified, origin,
     tier, existing_status, body, function_name, file_path, imports,
     language) = row

    if origin == 'fuzz' or tier in (TIER_CRASH, TIER_EXECUTED):
        return existing_status

    finding = {
        'pass_number': pass_number, 'lens': lens, 'cwe': cwe,
        'severity': severity, 'confidence': confidence,
        'description': description, 'exploitation_scenario': scenario,
        'affected_lines': affected_lines, 'vulnerable_code': quote,
    }

    # A grouped finding the model did not attribute to one function is
    # judged against the whole chain it was derived from.
    if body is None and group_id is not None:
        members = _group_members(db, group_id)
        if members:
            body = "\n\n".join(
                f"// {path} :: {name}()\n{member_body}"
                for _, name, member_body, path, _ in members)
            function_name = ", ".join(m[1] for m in members)
            file_path = members[0][3]
            language = members[0][4]

    client = llm.client("judge")
    sampling = config.llm.get_sampling("judge")
    body_tokens = estimate_tokens(body) if body else 0

    context = None
    max_body_chars = COMPACT_BODY_CHARS
    if config.analysis.rich_context:
        budget = prompt_budget(
            client.context_window(), sampling.num_predict,
            estimate_tokens(JUDGE),
            int(config.analysis.max_context_tokens * JUDGE_CONTEXT_FACTOR),
        ) - body_tokens - 800
        if budget >= COMPACT_THRESHOLD:
            max_body_chars = max(COMPACT_BODY_CHARS, len(body or ''))
            if function_id is not None and context_builder is not None:
                context = context_builder.for_function(function_id, budget)

    other_findings = []
    if function_id is not None:
        other_findings = [
            {'lens': r[0], 'cwe': r[1], 'description': r[2]}
            for r in db.execute(
                "SELECT lens, cwe, description FROM llm_findings "
                "WHERE function_id = ? AND id != ? AND lens IS NOT NULL "
                "AND origin != 'fuzz' LIMIT 5", (function_id, finding_id))
        ]

    result = await client.analyze(
        system_prompt=JUDGE,
        user_prompt=build_judge_prompt(
            finding=finding,
            function_body=body,
            file_path=file_path,
            imports=imports,
            other_findings_on_function=other_findings or None,
            context=context,
            language=language or "",
            function_name=function_name,
            max_body_chars=max_body_chars,
        ),
        sampling=sampling,
        force_json=True,
        debug_tag=f"pass7/finding_{finding_id}",
        minimal_system_prompt=JUDGE_MINIMAL,
    )

    if call_failed(result) or 'verdict' not in result:
        verdict = 'PARSE_ERROR'
        reasoning = 'The judge call failed or returned no verdict.'
        adjusted_severity = severity
        adjusted_confidence = confidence
    else:
        verdict = str(result.get('verdict', '')).strip().upper().replace(' ', '_')
        if verdict not in VERDICTS:
            verdict = 'UNCERTAIN'
        reasoning = str(result.get('reasoning', ''))[:5000]
        adjusted_severity = str(
            result.get('adjusted_severity') or severity).strip().upper()
        if adjusted_severity not in SEVERITY_RANK:
            adjusted_severity = severity
        adjusted_confidence = _coerce_confidence(
            result.get('adjusted_confidence'), confidence)

        if verdict in REFUTING_VERDICTS and quote_verified == 1:
            # The finder pointed at real code; the refutation must too.
            shown = (body or '')[:max_body_chars]
            if context is not None:
                shown += "\n" + context.all_text()
            guard = str(result.get('refuting_code') or '')
            guard_found = quote_in_code(guard, shown)
            if not guard_found:
                why = ("quoted a guard that does not appear in the code it "
                       "was shown" if guard_found is False
                       else "quoted no code to support the refutation")
                reasoning = (
                    f"[Kept as UNCERTAIN: the judge said {verdict} but {why}.]\n"
                    + reasoning)
                verdict = 'UNCERTAIN'
                adjusted_confidence = min(adjusted_confidence, 50)

    # The fuzzing lane may have reproduced this finding as a crash while
    # the judge was thinking: execution outranks opinion, so the verdict
    # is not written over it.
    written = db.execute(
        """
        UPDATE llm_findings
        SET verification_status = ?, verification_reasoning = ?,
            adjusted_severity = ?, adjusted_confidence = ?
        WHERE id = ? AND evidence_tier NOT IN (?, ?)
        """,
        (verdict, reasoning, adjusted_severity, adjusted_confidence, finding_id,
         TIER_CRASH, TIER_EXECUTED),
    ).rowcount
    if not written:
        return db.execute(
            "SELECT verification_status FROM llm_findings WHERE id = ?",
            (finding_id,)).fetchone()[0]
    raise_tier(db, finding_id, tier_for_verdict(verdict))
    return verdict


async def run_pass_7(
    db: sqlite3.Connection,
    llm: LLMRouter,
    config: Config,
    context_builder: Optional[ContextBuilder] = None,
    deadline: Optional[float] = None,
) -> dict:
    """
    Pass 7: judge every finding that has no verdict yet (and retry those
    whose judge call failed). Most severe first, so a run cut short has
    judged what matters most.
    """
    verdicts: dict[str, int] = {v: 0 for v in VERDICTS + ('PARSE_ERROR',)}
    if not config.passes.judge_verification:
        logger.info("Pass 7: skipped (disabled in config)")
        return {'verified': 0, 'verdicts': verdicts}

    pending = [
        r[0] for r in db.execute(
            """
            SELECT id FROM llm_findings
            WHERE (verification_status IS NULL OR verification_status = 'PARSE_ERROR')
              AND origin != 'fuzz'
              AND evidence_tier NOT IN (?, ?)
            ORDER BY
                CASE severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2
                              WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END,
                confidence DESC, id
            """,
            (TIER_CRASH, TIER_EXECUTED),
        )
    ]
    total = len(pending)
    logger.info(
        "Pass 7: %d findings to judge (%s)", total,
        "independent judge model" if llm.judge_is_independent()
        else "same model as the finder, refutation stance")

    ckpt = CheckpointTracker(db, pass_number=7, items_total=total, persist_every_n=20)
    queue = list(reversed(pending))
    stopped = False

    async def worker() -> None:
        nonlocal stopped
        while queue:
            if deadline and time.time() >= deadline:
                stopped = True
                return
            finding_id = queue.pop()
            try:
                verdict = await judge_finding(db, llm, config, context_builder, finding_id)
            except (asyncio.CancelledError, LLMUnavailableError):
                raise
            except Exception:
                # One finding that cannot be judged must not stop Pass 7
                # (and with it the final report) for all the others. It
                # stays unjudged, i.e. reported as unverified.
                logger.exception("Pass 7: judging finding %d failed", finding_id)
                continue
            if verdict in verdicts:
                verdicts[verdict] += 1
            ckpt.advance(finding_id)
            if ckpt.should_persist():
                db.commit()
                ckpt.persist()
                logger.info("Pass 7 progress: %d/%d | verdicts so far: %s",
                            ckpt.completed, total, verdicts)

    workers = max(1, llm.client("judge").config.max_concurrent_requests)
    tasks = [asyncio.create_task(worker()) for _ in range(min(workers, max(1, total)))]
    try:
        await asyncio.gather(*tasks)
    except BaseException:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        db.commit()
        raise

    db.commit()
    ckpt.persist()
    if stopped:
        logger.warning(
            "Pass 7: stopped by the time budget with %d findings unjudged; "
            "they are reported as unverified.", len(queue))

    _set_cross_reference_flags(db)
    return {'verified': ckpt.completed, 'verdicts': verdicts}


def _set_cross_reference_flags(db: sqlite3.Connection) -> None:
    """
    Set the confirmed_by_sast and confirmed_by_multiple_lenses flags
    on llm_findings. Shown in the report as supporting signals; they do
    not change a finding's evidence tier.
    """
    cursor = db.cursor()

    # confirmed_by_sast: a SAST finding lies inside the function the LLM
    # finding is about.
    cursor.execute(
        """
        UPDATE llm_findings
        SET confirmed_by_sast = 1
        WHERE id IN (
            SELECT lf.id FROM llm_findings lf
            JOIN functions f ON lf.function_id = f.id
            JOIN sast_findings sf ON sf.file_id = f.file_id
            WHERE sf.line_start >= f.start_line
            AND sf.line_start <= f.end_line
        )
        """
    )

    # confirmed_by_multiple_lenses: several lenses reported the same CWE
    # on the same function. (store_findings also sets this flag when it
    # merges a rediscovery into an existing finding.)
    cursor.execute(
        """
        UPDATE llm_findings
        SET confirmed_by_multiple_lenses = 1
        WHERE id IN (
            SELECT lf1.id FROM llm_findings lf1
            WHERE lf1.function_id IS NOT NULL
            AND lf1.lens IS NOT NULL
            AND EXISTS (
                SELECT 1 FROM llm_findings lf2
                WHERE lf2.function_id = lf1.function_id
                AND lf2.cwe = lf1.cwe
                AND lf2.lens != lf1.lens
                AND lf2.id != lf1.id
            )
        )
        """
    )

    db.commit()
