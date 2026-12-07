"""
reporter.py - Pass 8: Report generation in SARIF, HTML, and JSON.

WHAT A REPORT IS FOR
    The first screen must answer "did the scan find a real bug, and how
    do I see it happen?". So findings are ordered by how strongly they
    are supported, then by severity:

        1. crash_reproduced  a sanitizer crash, with the input and the
                             exact command that reproduces it
        2. executed_check    an executed run supports it (see evidence.py)
        3. judge_confirmed   argued and judge-confirmed, never executed
        4. unverified        model output nobody has checked

    A reproduced crash is rendered first, in its own section, in all
    three formats.

WHAT IS INCLUDED
    - Everything with execution evidence (tiers 1-2), whatever a judge
      said about it.
    - Findings the judge kept (CONFIRMED, LIKELY_TRUE, UNCERTAIN) and
      findings whose judge call failed (PARSE_ERROR).
    - Findings not judged yet. Interim reports are written while the
      scan runs, and an interrupted scan must not hide what it found;
      these are listed last, as unverified.
    Findings the judge refuted (FALSE_POSITIVE, LIKELY_FALSE) are left
    out unless execution confirmed them.

ONE ROOT CAUSE, ONE ENTRY
    Several lenses, the variant pass and the fuzzer report the same
    defect. Findings are clustered: everything tied to one crash is one
    entry; otherwise findings on the same function in the same CWE
    family are one entry (evidence.cluster_key). The entry shows the
    best-supported member and lists the others.

FILES
    <project>_<timestamp>.{html,json,sarif}   final reports
    <project>_latest.{html,json,sarif}        rewritten during the scan
    <project>_artifacts/crash_<id>/           reproducer input, sanitizer
                                              log, harness, build script
"""

from __future__ import annotations
import hashlib
import json
import logging
import os
import re
import shutil
import sqlite3
import time
from collections import defaultdict
from pathlib import Path
from typing import Optional
from urllib.parse import quote

from scanner import __version__
from scanner.config import Config
from scanner.evidence import (
    REPORTABLE_VERDICTS, SEVERITY_RANK, TIER_CRASH, TIER_EXECUTED, TIER_JUDGE,
    TIER_LABELS, TIER_RANK, TIER_UNVERIFIED, TIERS, cluster_key, hexdump,
    parse_line_range,
)


logger = logging.getLogger(__name__)

TOOL_NAME = "gemma4-vuln-scanner"

# Severity to SARIF level mapping
SARIF_LEVELS = {
    'CRITICAL': 'error',
    'HIGH': 'error',
    'MEDIUM': 'warning',
    'LOW': 'note',
}

# SARIF "rank" (0-100, priority for triage) by evidence tier; severity
# moves a result within its tier's band.
_TIER_RANK_BASE = {
    TIER_CRASH: 90.0, TIER_EXECUTED: 70.0, TIER_JUDGE: 40.0, TIER_UNVERIFIED: 10.0,
}


# ─── Collecting what to report ───────────────────────────────

def _severity(f: dict) -> str:
    severity = (f.get('adjusted_severity') or f.get('severity') or 'MEDIUM').upper()
    return severity if severity in SEVERITY_RANK else 'MEDIUM'


def _confidence(f: dict) -> int:
    value = f.get('adjusted_confidence')
    if value is None:
        value = f.get('confidence')
    return int(value or 0)


def _strength(f: dict) -> tuple:
    """Sort key: better-supported, more severe, more confident first."""
    return (
        TIER_RANK.get(f.get('evidence_tier'), 0),
        1 if f.get('origin') == 'fuzz' else 0,
        SEVERITY_RANK[_severity(f)],
        _confidence(f),
        -int(f.get('id') or 0),
    )


def _load_crashes(db: sqlite3.Connection) -> dict[int, dict]:
    """All fuzz crashes with their target, keyed by crash id."""
    cursor = db.execute(
        """
        SELECT c.id, c.stack_hash, c.bug_type, c.access, c.summary, c.frames,
               c.top_function, c.top_file, c.top_line, c.status,
               c.repro_runs, c.repro_successes, c.reproducer_path,
               c.input_size, c.sanitizer_report, c.repro_command,
               c.triage_verdict, c.triage_reasoning, c.triaged_by,
               c.duplicate_count, c.finding_id,
               t.name AS target_name, t.kind AS target_kind,
               t.work_dir, t.source_path AS harness_source_path,
               t.build_command
        FROM fuzz_crashes c JOIN fuzz_targets t ON c.target_id = t.id
        """
    )
    columns = [d[0] for d in cursor.description]
    crashes = {}
    for row in cursor.fetchall():
        crash = dict(zip(columns, row))
        try:
            crash['frames'] = json.loads(crash['frames'] or '[]')
        except json.JSONDecodeError:
            crash['frames'] = []
        crashes[crash['id']] = crash
    return crashes


def fetch_report(db: sqlite3.Connection) -> list[dict]:
    """
    The report's entries: reportable findings clustered by root cause,
    strongest evidence first. Each entry is the best-supported finding of
    its cluster plus:

        evidence_tier   the strongest tier in the cluster
        members         [{id, lens, origin, cwe, verification_status}, ...]
        crash           fuzz crash details (dict) or None
    """
    cursor = db.execute(
        """
        SELECT
            lf.id, lf.pass_number, lf.lens, lf.cwe,
            lf.severity, lf.confidence, lf.description,
            lf.exploitation_scenario, lf.suggested_fix,
            lf.affected_lines, lf.evidence AS vulnerable_code,
            lf.verification_status, lf.verification_reasoning,
            lf.adjusted_severity, lf.adjusted_confidence,
            lf.confirmed_by_sast, lf.confirmed_by_multiple_lenses,
            lf.origin, lf.evidence_tier, lf.crash_id, lf.quote_verified,
            lf.parent_finding_id,
            f.name AS function_name, f.start_line, f.end_line,
            fi.path AS file_path,
            fg.group_type
        FROM llm_findings lf
        LEFT JOIN functions f ON lf.function_id = f.id
        LEFT JOIN files fi ON f.file_id = fi.id
        LEFT JOIN function_groups fg ON lf.group_id = fg.id
        """
    )
    columns = [d[0] for d in cursor.description]
    crashes = _load_crashes(db)

    reportable = []
    for row in cursor.fetchall():
        f = dict(zip(columns, row))
        executed = f['evidence_tier'] in (TIER_CRASH, TIER_EXECUTED)
        status = f['verification_status']
        if executed or status is None or status in REPORTABLE_VERDICTS:
            reportable.append(f)

    def own_key(f: dict) -> tuple:
        if f['function_name']:
            return cluster_key(f['file_path'], f['function_name'], f['cwe'])
        if f['crash_id'] is not None:
            return ('crash', f['crash_id'])
        return ('finding', f['id'])         # nothing to cluster on

    # A crash's own finding decides where the crash belongs; LLM findings
    # the crash confirmed follow it there, even when they sit one frame
    # up the stack or name a different (compatible) CWE.
    crash_cluster = {
        f['crash_id']: own_key(f) for f in reportable
        if f['origin'] == 'fuzz' and f['crash_id'] in crashes
    }
    clusters: dict[tuple, list[dict]] = defaultdict(list)
    for f in reportable:
        clusters[crash_cluster.get(f['crash_id']) or own_key(f)].append(f)

    entries = []
    for members in clusters.values():
        members.sort(key=_strength, reverse=True)
        entry = dict(members[0])
        entry['confirmed_by_sast'] = max(m['confirmed_by_sast'] or 0 for m in members)
        entry['confirmed_by_multiple_lenses'] = int(
            any(m['confirmed_by_multiple_lenses'] for m in members)
            or len({m['lens'] for m in members if m['origin'] == 'llm'}) > 1)
        entry['members'] = [
            {'id': m['id'], 'lens': m['lens'], 'origin': m['origin'],
             'cwe': m['cwe'], 'verification_status': m['verification_status']}
            for m in members
        ]
        entry['crash'] = crashes.get(entry['crash_id']) if entry['crash_id'] else None
        # The same defect reached through other harnesses or call paths.
        entry['other_crashes'] = [
            {k: crashes[cid].get(k) for k in
             ('id', 'target_name', 'target_kind', 'summary', 'repro_command')}
            for cid in dict.fromkeys(
                m['crash_id'] for m in members
                if m['crash_id'] in crashes and m['crash_id'] != entry['crash_id'])
        ]
        # A fuzz finding names no function when the stack could not be
        # mapped to the index; fall back to what the sanitizer said.
        crash = entry['crash']
        if crash and not entry.get('file_path'):
            entry['file_path'] = crash.get('top_file')
            entry['function_name'] = crash.get('top_function')
            entry['start_line'] = entry['end_line'] = crash.get('top_line')
        # The exploitation narrative of an LLM member is worth keeping
        # next to a crash whose own text is the sanitizer's.
        if entry['origin'] == 'fuzz':
            for m in members[1:]:
                if m['origin'] != 'fuzz' and m.get('exploitation_scenario'):
                    entry['llm_analysis'] = {
                        'finding_id': m['id'], 'description': m['description'],
                        'exploitation_scenario': m['exploitation_scenario'],
                        'suggested_fix': m.get('suggested_fix'),
                    }
                    if not entry.get('suggested_fix'):
                        entry['suggested_fix'] = m.get('suggested_fix')
                    break
        entries.append(entry)

    entries.sort(key=_strength, reverse=True)
    return entries


def _unbuilt_targets(db: sqlite3.Connection) -> list[dict]:
    """Fuzz targets that never built, with the compiler's first error."""
    rows = db.execute(
        "SELECT name, kind, source_path, work_dir, error_message FROM fuzz_targets "
        "WHERE status = 'build_failed' ORDER BY kind, name").fetchall()
    out = []
    for name, kind, source_path, work_dir, error in rows:
        lines = (error or '').splitlines()
        first = next((l for l in lines if re.search(
            r'\berror\b|undefined reference|undefined symbol|failed', l)), lines[-1] if lines else '')
        out.append({'name': name, 'kind': kind, 'source_path': source_path,
                    'build_script': os.path.join(work_dir or '', 'build.sh'),
                    'first_error': first.strip()[:300]})
    return out


def _discarded_crashes(db: sqlite3.Connection) -> list[dict]:
    """Crashes the fuzzing lane saw and decided not to report, with why."""
    return [
        c for c in _load_crashes(db).values()
        if c['status'] in ('harness_fault', 'flaky', 'ignored')
    ]


def scan_overview(db: sqlite3.Connection) -> dict:
    """How far the scan got - shown on every report so that an interim
    or interrupted report cannot be mistaken for a complete one."""
    def count(sql: str, *args) -> int:
        return db.execute(sql, args).fetchone()[0]

    function_states = dict(db.execute(
        "SELECT scan_status, COUNT(*) FROM functions GROUP BY scan_status").fetchall())
    targets = defaultdict(int)
    for kind, status, n in db.execute(
            "SELECT kind, status, COUNT(*) FROM fuzz_targets GROUP BY kind, status"):
        targets[status] += n
    fuzz = db.execute(
        "SELECT COALESCE(SUM(fuzz_seconds), 0), COALESCE(SUM(executions), 0) "
        "FROM fuzz_targets").fetchone()
    run = db.execute(
        "SELECT status, repo_root, notes FROM scan_runs ORDER BY id DESC LIMIT 1").fetchone()
    files = db.execute(
        "SELECT COUNT(*), COALESCE(SUM(loc), 0), COALESCE(SUM(is_test), 0), "
        "COALESCE(SUM(is_generated), 0), GROUP_CONCAT(DISTINCT language) FROM files").fetchone()
    return {
        'run_status': run[0] if run else 'unknown',
        'run_notes': (run[2] if run else None) or '',
        'repo_root': run[1] if run else '',
        'files': files[0], 'loc': files[1],
        'files_test_skipped': files[2], 'files_generated_skipped': files[3],
        'languages': sorted((files[4] or '').split(',')) if files[4] else [],
        'functions_total': sum(function_states.values()),
        'functions_analyzed': function_states.get('complete', 0),
        'functions_pending': function_states.get('pending', 0)
        + function_states.get('analyzing', 0),
        'functions_failed': function_states.get('error', 0),
        'findings_raw': count("SELECT COUNT(*) FROM llm_findings"),
        'findings_refuted': count(
            "SELECT COUNT(*) FROM llm_findings WHERE verification_status IN "
            "('FALSE_POSITIVE', 'LIKELY_FALSE') AND evidence_tier NOT IN (?, ?)",
            TIER_CRASH, TIER_EXECUTED),
        'findings_unjudged': count(
            "SELECT COUNT(*) FROM llm_findings WHERE verification_status IS NULL"),
        'fuzz_targets': dict(targets),
        'fuzz_cpu_seconds': round(fuzz[0], 1),
        'fuzz_executions': int(fuzz[1]),
        'crashes_reproduced': count(
            "SELECT COUNT(*) FROM fuzz_crashes WHERE status = 'reproduced'"),
        'unbuilt_targets': _unbuilt_targets(db),
        'crashes_discarded': count(
            "SELECT COUNT(*) FROM fuzz_crashes WHERE status IN "
            "('harness_fault', 'flaky', 'ignored')"),
    }


# ─── Crash artefacts ─────────────────────────────────────────

def _snapshot_dir(crash: dict) -> str:
    """crashes/<hash>/ in the work dir: the input, and the harness and
    build script as they were when the crash was found."""
    return os.path.dirname(crash.get('reproducer_path') or '')


def _harness_path(crash: dict, repo_root: str) -> Optional[str]:
    snapshot = _snapshot_dir(crash)
    if snapshot:
        for name in ('harness.c', 'harness.cpp', 'harness.cc', 'harness.cxx'):
            path = os.path.join(snapshot, name)
            if os.path.isfile(path):
                return path
    if crash.get('target_kind') == 'existing' and crash.get('harness_source_path'):
        path = os.path.join(repo_root, crash['harness_source_path'])
        return path if os.path.isfile(path) else None
    for name in ('harness.c', 'harness.cpp'):
        path = os.path.join(crash.get('work_dir') or '', name)
        if os.path.isfile(path):
            return path
    return None


def export_crash_artifacts(entries: list[dict], artifacts_dir: str,
                           repo_root: str) -> None:
    """
    Copy what is needed to reproduce each reported crash next to the
    report: the crashing input, the sanitizer log, the harness and the
    build script. The scratch directory is the fast way to reproduce
    (the binary is there); these copies survive its cleanup.

    Adds crash['artifacts'] = {name: path} to each entry that has a crash.
    """
    for entry in entries:
        crash = entry.get('crash')
        if not crash:
            continue
        out_dir = os.path.join(artifacts_dir, f"crash_{crash['id']}")
        artifacts: dict[str, str] = {}
        try:
            os.makedirs(out_dir, exist_ok=True)
            sources = {'input': crash.get('reproducer_path')}
            harness = _harness_path(crash, repo_root)
            if harness:
                sources['harness' + os.path.splitext(harness)[1]] = harness
            build_script = os.path.join(_snapshot_dir(crash), 'build.sh')
            if not _snapshot_dir(crash) or not os.path.isfile(build_script):
                # Crashes recorded before snapshots were kept.
                build_script = os.path.join(crash.get('work_dir') or '', 'build.sh')
            if os.path.isfile(build_script):
                sources['build.sh'] = build_script
            for name, src in sources.items():
                if not src or not os.path.isfile(src):
                    continue
                dst = os.path.join(out_dir, name)
                if not os.path.isfile(dst) or \
                        os.path.getmtime(dst) < os.path.getmtime(src):
                    shutil.copyfile(src, dst)
                artifacts[name] = dst
            log_path = os.path.join(out_dir, 'sanitizer.log')
            with open(log_path, 'w') as f:
                f.write(crash.get('sanitizer_report') or '')
            artifacts['sanitizer.log'] = log_path

            readme = os.path.join(out_dir, 'REPRODUCE.txt')
            with open(readme, 'w') as f:
                f.write(_reproduce_text(entry, crash, artifacts))
            artifacts['REPRODUCE.txt'] = readme
        except OSError as e:
            logger.warning("Could not export artefacts of crash %s: %s", crash['id'], e)
        crash['artifacts'] = artifacts

        input_path = artifacts.get('input') or crash.get('reproducer_path')
        try:
            with open(input_path, 'rb') as f:
                crash['input_hexdump'] = hexdump(f.read(4096))
        except (OSError, TypeError):
            crash['input_hexdump'] = None


def _reproduce_text(entry: dict, crash: dict, artifacts: dict) -> str:
    lines = [
        f"{crash.get('summary') or crash.get('bug_type')}",
        "",
        f"Location:  {entry.get('file_path') or '?'}:{crash.get('top_line') or '?'}"
        f"  in {crash.get('top_function') or '?'}()",
        f"Fuzz target: {crash.get('target_name')} "
        f"({'harness from the repository' if crash.get('target_kind') == 'existing' else 'model-written harness'})",
        f"Reproduced: {crash.get('repro_successes')}/{crash.get('repro_runs')} runs",
        "",
        "1. Reproduce with the binary the scanner built (while the scratch",
        "   directory still exists):",
        "",
        f"     {crash.get('repro_command')}",
        "",
    ]
    if 'build.sh' in artifacts:
        lines += [
            "2. Rebuild from source and reproduce, in this directory. build.sh",
            "   is the exact build the scanner ran; it compiles the harness next",
            "   to it against the source tree, which it names by absolute path",
            "   (edit that path if the tree has moved):",
            "",
            "     sh build.sh && ./fuzzer input",
            "",
        ]
    elif crash.get('build_command'):
        lines += ["2. The fuzz target was built with:", "",
                  f"     {crash['build_command']}", ""]
    lines += [
        "Files here:",
        "  input          the crashing input (minimised when that kept the crash)",
        "  sanitizer.log  the sanitizer's report from a reproduction run",
        "  harness.*      the fuzz harness that feeds the input to the code",
        "",
        "This is a crash reproducer for fixing the bug. Whether and how the",
        "bug is exploitable has not been assessed by executing anything.",
        "",
    ]
    return "\n".join(lines)


# ─── SARIF output ────────────────────────────────────────────

def _region(f: dict) -> dict:
    """Best line range: the lines the finding names if they fall inside
    the function, else the function."""
    start, end = f.get('start_line'), f.get('end_line')
    crash = f.get('crash')
    if crash and crash.get('top_line') and f.get('origin') == 'fuzz':
        return {"startLine": int(crash['top_line'])}
    named = parse_line_range(f.get('affected_lines'))
    if named and start and end and start <= named[0] <= named[1] <= end:
        return {"startLine": named[0], "endLine": named[1]}
    region = {"startLine": int(start or 1)}
    if end and end >= region["startLine"]:
        region["endLine"] = int(end)
    return region


def _sarif_rank(f: dict) -> float:
    base = _TIER_RANK_BASE.get(f.get('evidence_tier'), 10.0)
    return round(base + SEVERITY_RANK[_severity(f)] * 2.0, 1)


def _fingerprint(f: dict) -> str:
    crash = f.get('crash')
    if crash:
        basis = f"crash:{crash['stack_hash']}"
    else:
        basis = "|".join(str(part) for part in cluster_key(
            f.get('file_path'), f.get('function_name'), f.get('cwe'))) \
            or f"finding:{f['id']}"
    return hashlib.sha256(basis.encode()).hexdigest()[:32]


def _artifact_location(path: str, repo_root: str, in_target: bool = False) -> dict:
    """
    A SARIF artifactLocation. SARIF wants URI references: a path in the
    repository is made relative to %SRCROOT% (so viewers resolve it
    against a checkout), another absolute path becomes a file: URI, and
    anything else (a toolchain's "csu/../csu/libc-start.c") is
    percent-encoded as it stands.

    in_target: the frame is in code under test. A recipe build compiles
    a copy of the repository, so its path is mapped back to the
    repository file it was copied from.
    """
    if os.path.isabs(path) and repo_root:
        root = os.path.abspath(repo_root)
        absolute = os.path.abspath(path)
        relative = None
        if absolute.startswith(root + os.sep):
            relative = os.path.relpath(absolute, root)
        elif in_target:
            parts = absolute.strip(os.sep).split(os.sep)
            for i in range(1, len(parts)):
                tail = os.path.join(*parts[i:])
                if os.path.isfile(os.path.join(root, tail)):
                    relative = tail
                    break
        if relative is not None:
            return {"uri": quote(relative.replace(os.sep, '/')),
                    "uriBaseId": "%SRCROOT%"}
        return {"uri": Path(absolute).as_uri()}
    return {"uri": quote(path.replace(os.sep, '/'))}


def build_sarif(entries: list[dict], project_name: str, repo_root: str) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in entries:
        cwe = f.get('cwe') or 'UNKNOWN'
        severity = _severity(f)
        if cwe not in rules:
            rule = {
                "id": cwe, "name": cwe,
                "shortDescription": {"text": cwe},
                "defaultConfiguration": {"level": SARIF_LEVELS.get(severity, 'warning')},
            }
            if cwe.startswith('CWE-') and cwe[4:].isdigit():
                rule["helpUri"] = f"https://cwe.mitre.org/data/definitions/{cwe[4:]}.html"
            rules[cwe] = rule

        tier = f.get('evidence_tier') or TIER_UNVERIFIED
        crash = f.get('crash')
        text = f.get('description') or 'No description provided'
        if crash:
            text = (f"[REPRODUCED CRASH] {text}\n"
                    f"Reproduce: {crash.get('repro_command')}")
        properties = {
            "evidence_tier": tier,
            "evidence": TIER_LABELS.get(tier, tier),
            "severity": severity,
            "confidence": _confidence(f),
            "verification_status": f.get('verification_status'),
            "origin": f.get('origin'),
            "lens": f.get('lens'),
            "pass_number": f.get('pass_number'),
            "confirmed_by_sast": bool(f.get('confirmed_by_sast')),
            "confirmed_by_multiple_lenses": bool(f.get('confirmed_by_multiple_lenses')),
            "exploitation_scenario": f.get('exploitation_scenario'),
            "suggested_fix": f.get('suggested_fix'),
            "merged_finding_ids": [m['id'] for m in f.get('members', [])],
        }
        if crash:
            properties.update({
                "reproduce_command": crash.get('repro_command'),
                "reproducer_path": (crash.get('artifacts') or {}).get('input')
                or crash.get('reproducer_path'),
                "reproducer_size": crash.get('input_size'),
                "reproduced_runs": f"{crash.get('repro_successes')}/{crash.get('repro_runs')}",
                "sanitizer_summary": crash.get('summary'),
                "fuzz_target": crash.get('target_name'),
                "harness_origin": crash.get('target_kind'),
                "harness_triage": crash.get('triage_verdict'),
            })
        result = {
            "ruleId": cwe,
            "level": SARIF_LEVELS.get(severity, 'warning'),
            "rank": _sarif_rank(f),
            "message": {"text": text},
            "partialFingerprints": {"rootCause/v1": _fingerprint(f)},
            "properties": {k: v for k, v in properties.items() if v is not None},
        }
        if f.get('file_path'):
            result["locations"] = [{
                "physicalLocation": {
                    "artifactLocation": {"uri": quote(f['file_path']),
                                         "uriBaseId": "%SRCROOT%"},
                    "region": _region(f),
                },
                "logicalLocations": [{
                    "name": f.get('function_name') or 'unknown', "kind": "function",
                }],
            }]
        if crash and crash.get('frames'):
            frames = []
            for frame in crash['frames'][:20]:
                location: dict = {"message": {"text": frame.get('function') or '?'}}
                if frame.get('file') and frame.get('line'):
                    location["physicalLocation"] = {
                        "artifactLocation": _artifact_location(
                            frame['file'], repo_root, frame.get('origin') == 'target'),
                        "region": {"startLine": int(frame['line'])},
                    }
                frames.append({"location": location})
            result["stacks"] = [{
                "message": {"text": crash.get('summary') or crash.get('bug_type') or ''},
                "frames": frames,
            }]
        results.append(result)

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": TOOL_NAME, "version": __version__,
                "rules": list(rules.values()),
            }},
            "originalUriBaseIds": {"%SRCROOT%": {
                "uri": Path(os.path.abspath(repo_root or '.')).as_uri().rstrip('/') + '/'}},
            "automationDetails": {"id": f"{project_name}/{int(time.time())}"},
            "results": results,
        }],
    }


# ─── JSON output ─────────────────────────────────────────────

def build_json(entries: list[dict], overview: dict, discarded: list[dict],
               project_name: str, final: bool) -> dict:
    by_tier = {tier: 0 for tier in TIERS}
    by_severity = {severity: 0 for severity in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')}
    for f in entries:
        by_tier[f.get('evidence_tier') or TIER_UNVERIFIED] += 1
        by_severity[_severity(f)] += 1
    return {
        'project_name': project_name,
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%S'),
        'tool': {'name': TOOL_NAME, 'version': __version__},
        'report_kind': 'final' if final else 'interim',
        'scan': overview,
        'finding_count': len(entries),
        'summary': {'by_evidence_tier': by_tier, 'by_severity': by_severity},
        'evidence_tiers': [
            {'tier': tier, 'label': TIER_LABELS[tier], 'meaning': _TIER_NOTES[tier]}
            for tier in TIERS],
        # Strongest evidence first: findings[0] is the best the scan has.
        'findings': entries,
        'discarded_crashes': [
            {k: c.get(k) for k in (
                'id', 'status', 'bug_type', 'summary', 'target_name',
                'target_kind', 'repro_runs', 'repro_successes',
                'triage_verdict', 'triage_reasoning', 'triaged_by',
                'reproducer_path')}
            for c in discarded
        ],
    }


# ─── HTML output ─────────────────────────────────────────────

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Vulnerability Scan Report - {project_name}</title>
<style>
  :root {{
    --bg: #0d1117; --fg: #e6edf3; --muted: #8b949e;
    --critical: #f85149; --high: #fd7e14; --medium: #d29922;
    --low: #7ee787; --link: #58a6ff;
    --card: #161b22; --border: #30363d;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    background: var(--bg); color: var(--fg); margin: 0;
    font-family: ui-monospace, 'JetBrains Mono', Menlo, monospace;
    line-height: 1.5;
  }}
  .container {{ max-width: 1400px; margin: 0 auto; padding: 32px; }}
  h1 {{ font-size: 28px; margin: 0 0 8px; }}
  h2 {{ font-size: 20px; margin: 36px 0 6px; }}
  .tier-note {{ color: var(--muted); font-size: 13px; margin: 0 0 14px; }}
  .subtitle {{ color: var(--muted); margin-bottom: 20px; }}
  .banner {{ border-radius: 6px; padding: 14px 18px; margin-bottom: 24px;
             border: 1px solid var(--border); background: var(--card); }}
  .banner.crash {{ border: 2px solid var(--critical); }}
  .banner.interim {{ border-color: var(--medium); }}
  .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 16px; margin-bottom: 24px; }}
  .stat {{ background: var(--card); border: 1px solid var(--border);
           border-radius: 6px; padding: 16px; }}
  .stat-num {{ font-size: 32px; font-weight: bold; }}
  .stat-label {{ color: var(--muted); font-size: 14px; }}
  .filters {{ background: var(--card); border: 1px solid var(--border);
              border-radius: 6px; padding: 16px; margin-bottom: 8px; }}
  .filter-btn {{ padding: 6px 12px; margin-right: 8px; border: 1px solid var(--border);
                 background: transparent; color: var(--fg); cursor: pointer;
                 border-radius: 4px; font-family: inherit; }}
  .filter-btn.active {{ background: var(--link); border-color: var(--link); color: #fff; }}
  .finding {{ background: var(--card); border: 1px solid var(--border);
              border-radius: 6px; padding: 20px; margin-bottom: 16px; }}
  .finding.tier-crash_reproduced {{ border: 2px solid var(--critical); }}
  .finding.tier-executed_check {{ border: 2px solid var(--high); }}
  .finding-header {{ display: flex; align-items: center; gap: 12px;
                     margin-bottom: 12px; flex-wrap: wrap; }}
  .severity {{ display: inline-block; padding: 4px 10px; border-radius: 12px;
               font-size: 12px; font-weight: bold; text-transform: uppercase; }}
  .severity-critical {{ background: var(--critical); color: #fff; }}
  .severity-high {{ background: var(--high); color: #fff; }}
  .severity-medium {{ background: var(--medium); color: #000; }}
  .severity-low {{ background: var(--low); color: #000; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 12px;
            font-size: 11px; background: var(--border); color: var(--muted); }}
  .badge.proof {{ background: var(--critical); color: #fff; font-weight: bold; }}
  .cwe {{ color: var(--link); font-weight: bold; }}
  .file {{ color: var(--muted); font-size: 14px; }}
  .description {{ margin: 12px 0; }}
  .exploit, .fix, .repro {{ background: rgba(255,255,255,0.03); padding: 12px;
                    border-left: 3px solid var(--link); margin: 8px 0;
                    font-size: 14px; }}
  .fix {{ border-left-color: var(--low); }}
  .repro {{ border-left-color: var(--critical); }}
  pre {{ background: #010409; border: 1px solid var(--border); border-radius: 4px;
         padding: 10px; overflow-x: auto; font-size: 13px; margin: 6px 0;
         white-space: pre-wrap; word-break: break-all; }}
  details {{ margin: 8px 0; }}
  summary {{ cursor: pointer; color: var(--link); font-size: 14px; }}
  .reasoning {{ color: var(--muted); font-size: 13px; font-style: italic;
                margin-top: 12px; }}
  table {{ border-collapse: collapse; font-size: 13px; }}
  td, th {{ border: 1px solid var(--border); padding: 4px 10px; text-align: left; }}
  .footer {{ color: var(--muted); font-size: 13px; margin-top: 40px; }}
  .anchor {{ color: var(--muted); text-decoration: none; font-size: 13px; }}
  .index {{ margin-bottom: 16px; }}
  .index td {{ vertical-align: top; }}
  #search {{ margin-left: 8px; padding: 6px 10px; width: 320px; background: var(--bg);
             color: var(--fg); border: 1px solid var(--border); border-radius: 4px;
             font-family: inherit; }}
</style>
</head>
<body>
<div class="container">
  <h1>Vulnerability Scan Report</h1>
  <div class="subtitle">{project_name} · Generated {generated_at} · {report_kind}</div>

{banner_html}

  <div class="stats">
    <div class="stat"><div class="stat-num" style="color: var(--critical)">{count_crash}</div>
                      <div class="stat-label">Reproduced crashes</div></div>
    <div class="stat"><div class="stat-num" style="color: var(--high)">{count_executed}</div>
                      <div class="stat-label">Supported by an executed check</div></div>
    <div class="stat"><div class="stat-num">{count_judge}</div>
                      <div class="stat-label">Judge-confirmed (not executed)</div></div>
    <div class="stat"><div class="stat-num" style="color: var(--muted)">{count_unverified}</div>
                      <div class="stat-label">Unverified</div></div>
    <div class="stat"><div class="stat-num">{count_total}</div>
                      <div class="stat-label">Total entries ({count_critical} critical, {count_high} high)</div></div>
  </div>

{index_html}

  <div class="filters">
    <strong>Filter:</strong>
    <button class="filter-btn active" onclick="filterFindings(event, 'all')">All</button>
    <button class="filter-btn" onclick="filterFindings(event, 'executed')">Execution evidence only</button>
    <button class="filter-btn" onclick="filterFindings(event, 'CRITICAL')">Critical</button>
    <button class="filter-btn" onclick="filterFindings(event, 'HIGH')">High</button>
    <button class="filter-btn" onclick="filterFindings(event, 'verified')">Hide unverified</button>
    <input id="search" type="search" placeholder="search file, function, CWE, text"
           oninput="applyFilters()">
  </div>

  <div id="findings">
{findings_html}
  </div>

{appendix_html}

  <div class="footer">
    Entries are ordered by strength of evidence, then severity. A
    <em>reproduced crash</em> was observed under a sanitizer on every re-run
    with the input shown. Everything below that tier is a model's reading of
    the code and needs a human before it is called a vulnerability.
    Reproducers are crashing inputs for fixing bugs; exploitability was not
    assessed by execution.
  </div>
</div>

<script>
let currentFilter = 'all';
function filterFindings(event, filter) {{
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  event.target.classList.add('active');
  currentFilter = filter;
  applyFilters();
}}
function applyFilters() {{
  const text = (document.getElementById('search').value || '').toLowerCase();
  document.querySelectorAll('.finding, tr.idx').forEach(el => {{
    const sev = el.dataset.severity;
    const tier = el.dataset.tier;
    let show = false;
    if (currentFilter === 'all') show = true;
    else if (currentFilter === 'executed') show = (tier === 'crash_reproduced' || tier === 'executed_check');
    else if (currentFilter === 'verified') show = (tier !== 'unverified');
    else show = (sev === currentFilter);
    if (show && text) show = el.textContent.toLowerCase().includes(text);
    el.style.display = show ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"""

_TIER_NOTES = {
    TIER_CRASH: "A sanitizer reported a fault in the project's code, and the "
                "input below reproduces it on every re-run. Start here.",
    TIER_EXECUTED: "A deterministic sanitizer crash in the project's code, through "
                   "a model-written harness whose validity could not be "
                   "established. Check that the harness calls the code the way "
                   "real callers can.",
    TIER_JUDGE: "The finder reported it and the judge, trying to refute it with "
                "wider context, could not. Nothing was executed.",
    TIER_UNVERIFIED: "Model output that is unconfirmed: judged uncertain, or not "
                     "judged yet.",
}


TIER_SHORT = {TIER_CRASH: 'reproduced crash', TIER_EXECUTED: 'executed check',
              TIER_JUDGE: 'judge-confirmed', TIER_UNVERIFIED: 'unverified'}


def _duration(seconds: float) -> str:
    """12 s / 7 min / 3.4 h"""
    seconds = float(seconds or 0)
    if seconds < 120:
        return f"{seconds:.0f} s"
    if seconds < 7200:
        return f"{seconds / 60:.0f} min"
    return f"{seconds / 3600:.1f} h"


def _html_escape(s) -> str:
    if s is None or s == '':
        return ''
    return (str(s)
            .replace('&', '&amp;')
            .replace('<', '&lt;')
            .replace('>', '&gt;')
            .replace('"', '&quot;'))


def _render_crash_html(f: dict) -> str:
    crash = f['crash']
    e = _html_escape
    parts = ['<div class="repro"><strong>Reproduce:</strong>',
             f'<pre>{e(crash.get("repro_command"))}</pre>']
    artifacts = crash.get('artifacts') or {}
    if artifacts.get('REPRODUCE.txt'):
        parts.append(
            f'Reproducer, sanitizer log, harness and build script: '
            f'<code>{e(os.path.dirname(artifacts["REPRODUCE.txt"]))}</code><br>')
    harness = ("the project's own fuzz harness" if crash.get('target_kind') == 'existing'
               else 'a model-written harness')
    parts.append(
        f'Reproduced {e(crash.get("repro_successes"))}/{e(crash.get("repro_runs"))} runs '
        f'· input {e(crash.get("input_size"))} bytes · fuzz target '
        f'<code>{e(crash.get("target_name"))}</code> ({harness}) '
        f'· harness triage: {e(crash.get("triage_verdict") or "n/a")} '
        f'({e(crash.get("triaged_by") or "n/a")})')
    if crash.get('duplicate_count'):
        parts.append(f' · reached {e(crash["duplicate_count"])} more time(s)')
    for other in f.get('other_crashes') or []:
        parts.append(
            f'<br>Also reproduced through fuzz target '
            f'<code>{e(other.get("target_name"))}</code>:'
            f'<pre>{e(other.get("repro_command"))}</pre>')
    parts.append('</div>')

    frames = crash.get('frames') or []
    if frames:
        stack = "\n".join(
            f"#{i} {fr.get('function') or '?'}  "
            f"{fr.get('file') or '?'}:{fr.get('line') or '?'}"
            f"{'' if fr.get('origin') in ('target', '', None) else '  [' + fr['origin'] + ']'}"
            for i, fr in enumerate(frames[:12]))
        parts.append(f'<strong>{e(crash.get("summary"))}</strong><pre>{e(stack)}</pre>')
    if crash.get('input_hexdump'):
        parts.append(
            f'<details><summary>Crashing input (hexdump)</summary>'
            f'<pre>{e(crash["input_hexdump"])}</pre></details>')
    if crash.get('sanitizer_report'):
        parts.append(
            f'<details><summary>Full sanitizer report</summary>'
            f'<pre>{e(crash["sanitizer_report"][:20000])}</pre></details>')
    return "\n".join(parts)


def _render_finding_html(f: dict, number: int = 0) -> str:
    """Render a single report entry as HTML; `number` is its anchor."""
    e = _html_escape
    severity = _severity(f)
    tier = f.get('evidence_tier') or TIER_UNVERIFIED
    verdict = f.get('verification_status') or 'not judged yet'
    cwe = f.get('cwe') or 'UNKNOWN'

    badges = []
    if tier == TIER_CRASH:
        badges.append('<span class="badge proof">REPRODUCED CRASH</span>')
    elif tier == TIER_EXECUTED:
        badges.append('<span class="badge proof">EXECUTED CHECK</span>')
    if f.get('confirmed_by_sast'):
        badges.append('<span class="badge">SAST-confirmed</span>')
    if f.get('confirmed_by_multiple_lenses'):
        badges.append('<span class="badge">multi-lens</span>')
    if f.get('origin') == 'variant':
        badges.append('<span class="badge">variant of a confirmed bug</span>')
    if f.get('lens'):
        badges.append(f'<span class="badge">{e(f["lens"])}</span>')
    if tier in (TIER_JUDGE, TIER_UNVERIFIED):
        badges.append(f'<span class="badge" title="{e(_TIER_NOTES[tier])}">'
                      f'{e(TIER_LABELS[tier])}</span>')
    if f.get('origin') != 'fuzz':
        badges.append(f'<span class="badge">judge: {e(verdict)}</span>')
        if f.get('quote_verified') == 0:
            badges.append('<span class="badge">quoted code not found in source</span>')
    badges.append(f'<span class="badge">conf: {_confidence(f)}%</span>')
    if len(f.get('members') or []) > 1:
        badges.append(
            f'<span class="badge">{len(f["members"])} findings merged</span>')

    file_loc = ''
    if f.get('file_path'):
        file_loc = (
            f'<div class="file">'
            f'{e(f["file_path"])}:{e(f.get("start_line") or "?")}-{e(f.get("end_line") or "?")} '
            f'· <code>{e(f.get("function_name") or "?")}()</code>'
            f'</div>'
        )

    body = [f'<div class="description">{e(f.get("description", ""))}</div>']
    if f.get('crash'):
        body.append(_render_crash_html(f))
    if f.get('vulnerable_code') and f.get('quote_verified') != 0:
        body.append(f'<pre>{e(f["vulnerable_code"])}</pre>')
    analysis = f.get('llm_analysis')
    if analysis:
        body.append(
            f'<div class="exploit"><strong>Predicted by LLM finding '
            f'#{e(analysis["finding_id"])} before the crash:</strong> '
            f'{e(analysis["description"])}<br>'
            f'{e(analysis["exploitation_scenario"])}</div>')
    elif f.get('exploitation_scenario'):
        label = 'Trigger' if f.get('origin') == 'fuzz' else 'Attack path (model\'s claim)'
        body.append(
            f'<div class="exploit"><strong>{label}:</strong> '
            f'{e(f["exploitation_scenario"])}</div>')
    if f.get('suggested_fix'):
        body.append(
            f'<div class="fix"><strong>Suggested fix:</strong> '
            f'{e(f["suggested_fix"])}</div>')
    if f.get('verification_reasoning'):
        label = 'How it was confirmed' if f.get('origin') == 'fuzz' else 'Judge reasoning'
        body.append(
            f'<div class="reasoning">{label}: {e(f["verification_reasoning"])}</div>')

    return f"""
    <div class="finding tier-{tier}" id="F{number}" data-severity="{severity}" data-tier="{tier}">
      <div class="finding-header">
        <a class="anchor" href="#F{number}">#{number}</a>
        <span class="severity severity-{severity.lower()}">{severity}</span>
        <span class="cwe">{e(cwe)}</span>
        {' '.join(badges)}
      </div>
      {file_loc}
      {''.join(body)}
    </div>
    """


def build_html(entries: list[dict], overview: dict, discarded: list[dict],
               project_name: str, final: bool) -> str:
    e = _html_escape
    counts: dict[str, int] = defaultdict(int)
    for f in entries:
        counts[_severity(f)] += 1
        counts[f.get('evidence_tier') or TIER_UNVERIFIED] += 1

    sections = []
    index_rows = []
    number = 0
    for tier in TIERS:
        in_tier = [f for f in entries if (f.get('evidence_tier') or TIER_UNVERIFIED) == tier]
        if not in_tier:
            continue
        sections.append(
            f'<h2 id="tier-{tier}">{e(TIER_LABELS[tier])} ({len(in_tier)})</h2>'
            f'<p class="tier-note">{e(_TIER_NOTES[tier])}</p>')
        for f in in_tier:
            number += 1
            sections.append(_render_finding_html(f, number))
            severity = _severity(f)
            crash = f.get('crash') or {}
            summary = crash.get('summary') or f.get('description') or ''
            line = crash.get('top_line') or f.get('start_line') or ''
            index_rows.append(
                f'<tr class="idx" data-severity="{severity}" data-tier="{tier}">'
                f'<td><a href="#F{number}">#{number}</a></td>'
                f'<td>{e(TIER_SHORT.get(tier, tier))}</td><td>{e(severity)}</td>'
                f'<td>{e(f.get("cwe") or "")}</td>'
                f'<td>{e(f.get("file_path") or "")}:{e(line)}</td>'
                f'<td><code>{e(f.get("function_name") or "")}</code></td>'
                f'<td>{e(summary[:140])}</td></tr>')
    if not entries:
        sections.append('<p>No findings to report.</p>')
    index_html = ''
    if index_rows:
        index_html = (
            f'<details class="index"{" open" if len(index_rows) <= 60 else ""}>'
            f'<summary>Index of all {len(index_rows)} entries (click a number to jump)</summary>'
            '<table><tr><th>#</th><th>Evidence</th><th>Severity</th><th>CWE</th>'
            '<th>Location</th><th>Function</th><th>Summary</th></tr>'
            + "".join(index_rows) + '</table></details>')

    banners = []
    if counts[TIER_CRASH]:
        first = next(f for f in entries if f.get('evidence_tier') == TIER_CRASH)
        banners.append(
            f'<div class="banner crash"><strong>{counts[TIER_CRASH]} reproduced '
            f'crash{"es" if counts[TIER_CRASH] != 1 else ""}.</strong> '
            f'First: {e((first.get("crash") or {}).get("summary") or first.get("description"))}'
            f'<pre>{e((first.get("crash") or {}).get("repro_command"))}</pre></div>')
    analyzed, total = overview['functions_analyzed'], overview['functions_total']
    scope = (f"Scanned: {overview.get('repo_root') or '?'} - {overview.get('files', 0)} "
             f"files ({', '.join(overview.get('languages') or []) or 'no languages'}), "
             f"{overview.get('loc', 0):,} lines")
    skipped = [f"{n} {what}" for n, what in (
        (overview.get('files_test_skipped'), 'test files'),
        (overview.get('files_generated_skipped'), 'generated files')) if n]
    if skipped:
        scope += f"; not analysed: {', '.join(skipped)}"
    status_bits = [scope,
        f"LLM analysis: {analyzed} of {total} functions analysed"
        + (f", {overview['functions_pending']} still queued"
           if overview['functions_pending'] else "")
        + (f", {overview['functions_failed']} failed" if overview['functions_failed'] else ""),
        f"{overview['findings_raw']} raw findings, {overview['findings_refuted']} "
        f"refuted by the judge, {overview['findings_unjudged']} not judged yet",
    ]
    if overview['fuzz_targets']:
        targets = ", ".join(f"{n} {status}" for status, n in sorted(
            overview['fuzz_targets'].items()))
        status_bits.append(
            f"Fuzzing: targets {targets}; {overview['fuzz_executions']:,} executions "
            f"in {_duration(overview['fuzz_cpu_seconds'])} of fuzzing; "
            f"{overview['crashes_reproduced']} crash(es) reproduced, "
            f"{overview['crashes_discarded']} discarded")
    else:
        status_bits.append("Fuzzing: did not run (LLM-only scan)")
    partial = overview.get('run_status') == 'partial'
    kind = '' if final and not partial else ' interim'
    heading = ''
    if not final:
        heading = ('<strong>Interim report - the scan is still running or was '
                   'interrupted.</strong><br>')
    elif partial:
        heading = ('<strong>Partial scan: ' + e(overview.get('run_notes') or
                   'not everything was analysed') + '. Rerun with --resume to '
                   'finish it.</strong><br>')
    banners.append(
        f'<div class="banner{kind}">' + heading
        + '<br>'.join(e(bit) for bit in status_bits) + '</div>')

    appendix = ''
    unbuilt = overview.get('unbuilt_targets') or []
    if unbuilt:
        rows = "".join(
            f'<tr><td>{e(t["name"])}</td><td>{e(t["kind"])}</td>'
            f'<td><code>{e(t["first_error"])}</code></td>'
            f'<td><code>{e(t["build_script"])}</code></td></tr>' for t in unbuilt)
        appendix += (
            f'<details><summary>Fuzz targets that did not build ({len(unbuilt)}): '
            f'their code was not fuzzed</summary><p>Rerun the build alone with '
            f'<code>--test-build</code>; real projects usually need a '
            f'<code>fuzzing.build</code> recipe (README "Fuzz builds").</p>'
            f'<table><tr><th>Target</th><th>Kind</th><th>First error</th>'
            f'<th>Build script</th></tr>{rows}</table></details>')
    if discarded:
        rows = "".join(
            f'<tr><td>{e(c["status"])}</td><td>{e(c.get("target_name"))}</td>'
            f'<td>{e(c.get("summary") or c.get("bug_type"))}</td>'
            f'<td>{e(c.get("repro_successes"))}/{e(c.get("repro_runs"))}</td>'
            f'<td>{e((c.get("triage_reasoning") or "")[:300])}</td></tr>'
            for c in discarded)
        appendix += (
            f'<details><summary>Crashes seen but not reported ({len(discarded)}): '
            f'harness faults, flaky inputs, timeouts/OOMs</summary>'
            f'<table><tr><th>Why</th><th>Fuzz target</th><th>Sanitizer summary</th>'
            f'<th>Reproduced</th><th>Triage</th></tr>{rows}</table></details>')

    return HTML_TEMPLATE.format(
        project_name=e(project_name),
        generated_at=time.strftime('%Y-%m-%d %H:%M:%S'),
        report_kind='final report' if final else 'INTERIM report',
        banner_html="\n".join(banners),
        index_html=index_html,
        count_crash=counts[TIER_CRASH],
        count_executed=counts[TIER_EXECUTED],
        count_judge=counts[TIER_JUDGE],
        count_unverified=counts[TIER_UNVERIFIED],
        count_critical=counts['CRITICAL'],
        count_high=counts['HIGH'],
        count_total=len(entries),
        findings_html="\n".join(sections),
        appendix_html=appendix,
    )


# ─── Writing files ───────────────────────────────────────────

def _write_atomic(path: str, text: str) -> None:
    """Write via a temp file so a reader never sees half a report."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    tmp = f"{path}.tmp{os.getpid()}"
    with open(tmp, 'w') as out:
        out.write(text)
    os.replace(tmp, path)


def write_reports(db: sqlite3.Connection, config: Config, final: bool) -> dict:
    """
    Write every configured format. Interim reports (final=False) go to
    <project>_latest.*; a final report is written under a timestamped
    name as well.

    Returns {'entries': n, 'by_tier': {...}, 'paths': {format: path}}.
    """
    reports_dir = config.output.reports_dir
    project = config.target.project_name
    Path(reports_dir).mkdir(parents=True, exist_ok=True)

    entries = fetch_report(db)
    export_crash_artifacts(
        entries, os.path.join(reports_dir, f"{project}_artifacts"),
        config.target.repo_root)
    overview = scan_overview(db)
    discarded = _discarded_crashes(db)

    documents = {}
    if config.output.formats.get('sarif'):
        documents['sarif'] = json.dumps(
            build_sarif(entries, project, config.target.repo_root), indent=2)
    if config.output.formats.get('html'):
        documents['html'] = build_html(entries, overview, discarded, project, final)
    if config.output.formats.get('json'):
        documents['json'] = json.dumps(
            build_json(entries, overview, discarded, project, final),
            indent=2, default=str)

    bases = [os.path.join(reports_dir, f"{project}_latest")]
    if final:
        bases.insert(0, os.path.join(
            reports_dir, f"{project}_{time.strftime('%Y%m%d_%H%M%S')}"))
    paths = {}
    for fmt, text in documents.items():
        for base in bases:
            _write_atomic(f"{base}.{fmt}", text)
        paths[fmt] = f"{bases[0]}.{fmt}"

    by_tier = {tier: 0 for tier in TIERS}
    for f in entries:
        by_tier[f.get('evidence_tier') or TIER_UNVERIFIED] += 1
    return {'entries': len(entries), 'by_tier': by_tier, 'paths': paths}


def run_pass_8(db: sqlite3.Connection, config: Config, final: bool = True) -> dict:
    """
    Pass 8: Generate all configured output formats.
    Returns stats: one count per format (as in v1) plus 'by_tier' and 'paths'.
    """
    if not config.passes.reporting:
        logger.info("Pass 8: skipped (disabled in config)")
        return {}

    result = write_reports(db, config, final=final)
    stats: dict = {fmt: result['entries'] for fmt in result['paths']}
    stats['by_tier'] = result['by_tier']
    stats['paths'] = result['paths']
    for fmt, path in result['paths'].items():
        logger.info("%s report: %s (%d entries)", fmt.upper(), path, result['entries'])
    return stats
