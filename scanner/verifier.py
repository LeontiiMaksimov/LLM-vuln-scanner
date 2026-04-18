"""
verifier.py - Pass 7: Judge pass to filter false positives.

WHAT THIS DOES:
    Re-examines every LLM finding from Passes 4-6 with a dedicated
    verification prompt. Updates llm_findings.verification_status,
    .verification_reasoning, .adjusted_severity, .adjusted_confidence.

WHY IT EXISTS:
    LLMs hallucinate. Without a judge pass, the report is full of false
    positives that destroy the value of the scanner. Research shows
    the judge pass reduces false positives by 40-60%.

WHY THE SAME MODEL:
    Conventional wisdom says "use a different model for verification."
    That works in research papers with API access to multiple models.
    On a single GPU we have one model, so we instead vary:
    - Lower temperature (0.05 vs 0.1) for more deterministic verdicts
    - Narrower prompt focused only on TP-vs-FP, not finding new issues
    - Cross-references when multiple lenses caught the same issue
"""

from __future__ import annotations
import asyncio
import logging
import sqlite3
from typing import Optional

from scanner.config import Config
from scanner.db import CheckpointTracker
from scanner.llm_client import OllamaClient
from scanner.prompts.system_prompts import JUDGE
from scanner.prompts.user_prompts import build_judge_prompt


logger = logging.getLogger(__name__)


async def run_pass_7(
    db: sqlite3.Connection,
    client: OllamaClient,
    config: Config,
) -> dict:
    """
    Pass 7: Verify every unverified LLM finding.

    Order: highest-severity findings first (so if we stop early, the
    most important ones are already verified).
    """
    if not config.passes.judge_verification:
        logger.info("Pass 7: skipped (disabled in config)")
        return {'verified': 0, 'verdicts': {}}

    cursor = db.cursor()

    # Count unverified findings
    total = cursor.execute(
        """
        SELECT COUNT(*) FROM llm_findings WHERE verification_status IS NULL
        """
    ).fetchone()[0]

    logger.info(f"Pass 7: verifying {total} findings")

    # Process findings ordered by severity (worst first)
    cursor.execute(
        """
        SELECT lf.id, lf.pass_number, lf.lens, lf.function_id, lf.group_id,
               lf.cwe, lf.severity, lf.confidence, lf.description,
               lf.exploitation_scenario, lf.affected_lines,
               f.body, f.name, fi.path, fi.imports
        FROM llm_findings lf
        LEFT JOIN functions f ON lf.function_id = f.id
        LEFT JOIN files fi ON f.file_id = fi.id
        WHERE lf.verification_status IS NULL
        ORDER BY
            CASE lf.severity
                WHEN 'CRITICAL' THEN 1
                WHEN 'HIGH' THEN 2
                WHEN 'MEDIUM' THEN 3
                WHEN 'LOW' THEN 4
                ELSE 5
            END,
            lf.confidence DESC
        """
    )
    findings = cursor.fetchall()

    sampling = config.llm.get_sampling("judge")
    ckpt = CheckpointTracker(
        db, pass_number=7, items_total=total, persist_every_n=20
    )

    verdicts: dict[str, int] = {
        'CONFIRMED': 0, 'LIKELY_TRUE': 0, 'UNCERTAIN': 0,
        'LIKELY_FALSE': 0, 'FALSE_POSITIVE': 0, 'PARSE_ERROR': 0,
    }

    for row in findings:
        finding_id = row[0]

        finding = {
            'pass_number': row[1],
            'lens': row[2],
            'cwe': row[5],
            'severity': row[6],
            'confidence': row[7],
            'description': row[8],
            'exploitation_scenario': row[9],
            'affected_lines': row[10],
        }
        function_body = row[11]
        function_name = row[12]
        file_path = row[13]
        imports = row[14]

        # If multiple lenses found issues on this function, that's signal
        other_findings_on_func = []
        if row[3]:  # function_id is not None
            other_rows = cursor.execute(
                """
                SELECT lens, cwe, description FROM llm_findings
                WHERE function_id = ? AND id != ? AND lens IS NOT NULL
                LIMIT 5
                """,
                (row[3], finding_id)
            ).fetchall()
            other_findings_on_func = [
                {'lens': r[0], 'cwe': r[1], 'description': r[2]}
                for r in other_rows
            ]

        user_prompt = build_judge_prompt(
            finding=finding,
            function_body=function_body,
            file_path=file_path,
            imports=imports,
            other_findings_on_function=other_findings_on_func or None,
        )

        result = await client.analyze(
            system_prompt=JUDGE,
            user_prompt=user_prompt,
            sampling=sampling,
            force_json=True,
            debug_tag=f"pass7/finding_{finding_id}",
        )

        if result is None:
            verdict = 'PARSE_ERROR'
            reasoning = 'LLM verification failed'
            adj_severity = finding['severity']
            adj_confidence = finding['confidence']
        else:
            verdict = result.get('verdict', 'UNCERTAIN')
            if verdict not in verdicts:
                verdict = 'UNCERTAIN'
            reasoning = str(result.get('reasoning', ''))[:5000]
            adj_severity = str(
                result.get('adjusted_severity', finding['severity'])
            )[:20]
            # adjusted_confidence may be 0.0-1.0 or 0-100
            adj_conf_raw = result.get('adjusted_confidence', 0.5)
            if isinstance(adj_conf_raw, float) and adj_conf_raw <= 1.0:
                adj_confidence = int(adj_conf_raw * 100)
            else:
                adj_confidence = int(adj_conf_raw)

        verdicts[verdict] += 1

        cursor.execute(
            """
            UPDATE llm_findings
            SET verification_status = ?,
                verification_reasoning = ?,
                adjusted_severity = ?,
                adjusted_confidence = ?
            WHERE id = ?
            """,
            (verdict, reasoning, adj_severity, adj_confidence, finding_id)
        )

        ckpt.advance(finding_id)
        if ckpt.should_persist():
            db.commit()
            ckpt.persist()
            logger.info(
                f"Pass 7 progress: {ckpt.completed}/{total} | "
                f"verdicts so far: {verdicts}"
            )

    db.commit()
    ckpt.persist()

    # Set cross-reference flags for the report
    _set_cross_reference_flags(db)

    return {
        'verified': ckpt.completed,
        'verdicts': verdicts,
    }


def _set_cross_reference_flags(db: sqlite3.Connection) -> None:
    """
    Set the confirmed_by_sast and confirmed_by_multiple_lenses flags
    on llm_findings. These boost confidence in the final report.
    """
    cursor = db.cursor()

    # confirmed_by_sast: an LLM finding overlaps with a SAST finding
    # in the same file, within a few lines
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

    # confirmed_by_multiple_lenses: multiple Pass 4 lenses found
    # something on the same function with the same CWE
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
