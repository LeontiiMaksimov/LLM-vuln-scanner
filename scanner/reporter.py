"""
reporter.py - Pass 8: Report generation in SARIF, HTML, and JSON.

WHAT THIS DOES:
    Reads verified findings from the database and generates output files
    in three formats:

    SARIF: Standard format for tool integration (GitHub Code Scanning,
        VS Code, Azure DevOps, etc.). The canonical machine-readable format.
    HTML: Human-friendly browseable report with severity breakdown, code
        snippets, and filtering.
    JSON: Raw findings dump for downstream processing/scripting.

REPORT INCLUSION CRITERIA:
    Only findings with verification_status in {CONFIRMED, LIKELY_TRUE,
    UNCERTAIN} are included. FALSE_POSITIVE and LIKELY_FALSE are filtered
    out. PARSE_ERROR findings get a warning but are still included.

DEDUPLICATION:
    Same file + line + CWE = duplicate. We keep the highest-confidence
    finding and merge cross-reference flags from duplicates.
"""

from __future__ import annotations
import json
import logging
import os
import sqlite3
import time
from collections import defaultdict
from pathlib import Path
from typing import Optional

from scanner.config import Config


logger = logging.getLogger(__name__)


# Severity to SARIF level mapping
SARIF_LEVELS = {
    'CRITICAL': 'error',
    'HIGH': 'error',
    'MEDIUM': 'warning',
    'LOW': 'note',
}


def _fetch_reportable_findings(db: sqlite3.Connection) -> list[dict]:
    """
    Fetch all findings that should appear in the report.
    Includes deduplication by (file, line, cwe).
    """
    cursor = db.cursor()

    # Pull findings with all needed context for the report
    rows = cursor.execute(
        """
        SELECT
            lf.id, lf.pass_number, lf.lens, lf.cwe,
            lf.severity, lf.confidence, lf.description,
            lf.exploitation_scenario, lf.suggested_fix,
            lf.affected_lines,
            lf.verification_status, lf.verification_reasoning,
            lf.adjusted_severity, lf.adjusted_confidence,
            lf.confirmed_by_sast, lf.confirmed_by_multiple_lenses,
            f.name AS function_name, f.start_line, f.end_line,
            fi.path AS file_path,
            fg.group_type
        FROM llm_findings lf
        LEFT JOIN functions f ON lf.function_id = f.id
        LEFT JOIN files fi ON f.file_id = fi.id
        LEFT JOIN function_groups fg ON lf.group_id = fg.id
        WHERE lf.verification_status IN
              ('CONFIRMED', 'LIKELY_TRUE', 'UNCERTAIN', 'PARSE_ERROR')
        """
    ).fetchall()

    # Convert to dicts and dedupe
    findings_by_key: dict[tuple, dict] = {}

    for row in rows:
        finding = dict(row)
        # Dedup key: (file_path, function_name, cwe, severity)
        key = (
            finding.get('file_path') or '',
            finding.get('function_name') or '',
            finding.get('cwe') or '',
            finding.get('adjusted_severity') or finding.get('severity') or '',
        )

        existing = findings_by_key.get(key)
        if existing is None:
            findings_by_key[key] = finding
        else:
            # Keep the one with higher adjusted_confidence
            existing_conf = existing.get('adjusted_confidence') or 0
            new_conf = finding.get('adjusted_confidence') or 0
            if new_conf > existing_conf:
                findings_by_key[key] = finding

            # Merge cross-reference flags
            findings_by_key[key]['confirmed_by_sast'] = max(
                existing.get('confirmed_by_sast', 0) or 0,
                finding.get('confirmed_by_sast', 0) or 0,
            )
            findings_by_key[key]['confirmed_by_multiple_lenses'] = max(
                existing.get('confirmed_by_multiple_lenses', 0) or 0,
                finding.get('confirmed_by_multiple_lenses', 0) or 0,
            )

    return list(findings_by_key.values())


# ─── SARIF output ────────────────────────────────────────────

def generate_sarif(
    db: sqlite3.Connection,
    output_path: str,
    project_name: str,
    repo_root: str,
) -> int:
    """
    Generate SARIF 2.1.0 output. Returns count of findings written.

    SARIF spec: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
    """
    findings = _fetch_reportable_findings(db)

    # Build the rules registry (one per unique CWE)
    rules: dict[str, dict] = {}
    for f in findings:
        cwe = f.get('cwe') or 'UNKNOWN'
        if cwe not in rules:
            rules[cwe] = {
                "id": cwe,
                "name": cwe,
                "shortDescription": {"text": cwe},
                "defaultConfiguration": {
                    "level": SARIF_LEVELS.get(
                        f.get('adjusted_severity') or f.get('severity'),
                        'warning'
                    )
                },
                "helpUri": (
                    f"https://cwe.mitre.org/data/definitions/{cwe.replace('CWE-', '')}.html"
                    if cwe.startswith('CWE-') else None
                ),
            }

    # Build results
    results = []
    for f in findings:
        cwe = f.get('cwe') or 'UNKNOWN'
        severity = f.get('adjusted_severity') or f.get('severity') or 'MEDIUM'

        result = {
            "ruleId": cwe,
            "level": SARIF_LEVELS.get(severity, 'warning'),
            "message": {
                "text": f.get('description') or 'No description provided',
            },
            "properties": {
                "severity": severity,
                "confidence": f.get('adjusted_confidence') or f.get('confidence'),
                "verification_status": f.get('verification_status'),
                "lens": f.get('lens'),
                "pass_number": f.get('pass_number'),
                "confirmed_by_sast": bool(f.get('confirmed_by_sast')),
                "confirmed_by_multiple_lenses": bool(
                    f.get('confirmed_by_multiple_lenses')
                ),
                "exploitation_scenario": f.get('exploitation_scenario'),
                "suggested_fix": f.get('suggested_fix'),
            },
        }

        # Location info (only if we have a file path)
        if f.get('file_path'):
            result["locations"] = [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": f['file_path'],
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": {
                        "startLine": f.get('start_line') or 1,
                        "endLine": f.get('end_line') or f.get('start_line') or 1,
                    },
                },
                "logicalLocations": [{
                    "name": f.get('function_name') or 'unknown',
                    "kind": "function",
                }],
            }]

        # Add fix suggestion if present
        if f.get('suggested_fix'):
            result["fixes"] = [{
                "description": {"text": f['suggested_fix']},
            }]

        results.append(result)

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "gemma4-vuln-scanner",
                    "version": "0.1.0",
                    "informationUri": "https://github.com/your/scanner",
                    "rules": list(rules.values()),
                },
            },
            "originalUriBaseIds": {
                "%SRCROOT%": {"uri": f"file://{repo_root}/"},
            },
            "automationDetails": {
                "id": f"{project_name}/{int(time.time())}",
            },
            "results": results,
        }],
    }

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w') as out:
        json.dump(sarif, out, indent=2)

    return len(results)


# ─── JSON output ─────────────────────────────────────────────

def generate_json(
    db: sqlite3.Connection,
    output_path: str,
    project_name: str,
) -> int:
    """Dump findings as JSON for downstream processing."""
    findings = _fetch_reportable_findings(db)

    # Convert sqlite3.Row to dicts (ensure JSON-serializable)
    serializable = []
    for f in findings:
        d = {k: v for k, v in dict(f).items()}
        serializable.append(d)

    output = {
        'project_name': project_name,
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%S'),
        'finding_count': len(serializable),
        'findings': serializable,
    }

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w') as out:
        json.dump(output, out, indent=2, default=str)

    return len(serializable)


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
  .subtitle {{ color: var(--muted); margin-bottom: 32px; }}
  .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 16px; margin-bottom: 32px; }}
  .stat {{ background: var(--card); border: 1px solid var(--border);
           border-radius: 6px; padding: 16px; }}
  .stat-num {{ font-size: 32px; font-weight: bold; }}
  .stat-label {{ color: var(--muted); font-size: 14px; }}
  .filters {{ background: var(--card); border: 1px solid var(--border);
              border-radius: 6px; padding: 16px; margin-bottom: 24px; }}
  .filter-btn {{ padding: 6px 12px; margin-right: 8px; border: 1px solid var(--border);
                 background: transparent; color: var(--fg); cursor: pointer;
                 border-radius: 4px; font-family: inherit; }}
  .filter-btn.active {{ background: var(--link); border-color: var(--link); color: #fff; }}
  .finding {{ background: var(--card); border: 1px solid var(--border);
              border-radius: 6px; padding: 20px; margin-bottom: 16px; }}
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
  .cwe {{ color: var(--link); font-weight: bold; }}
  .file {{ color: var(--muted); font-size: 14px; }}
  .description {{ margin: 12px 0; }}
  .exploit, .fix {{ background: rgba(255,255,255,0.03); padding: 12px;
                    border-left: 3px solid var(--link); margin: 8px 0;
                    font-size: 14px; }}
  .fix {{ border-left-color: var(--low); }}
  .reasoning {{ color: var(--muted); font-size: 13px; font-style: italic;
                margin-top: 12px; }}
</style>
</head>
<body>
<div class="container">
  <h1>Vulnerability Scan Report</h1>
  <div class="subtitle">{project_name} · Generated {generated_at}</div>

  <div class="stats">
    <div class="stat"><div class="stat-num" style="color: var(--critical)">{count_critical}</div>
                      <div class="stat-label">Critical</div></div>
    <div class="stat"><div class="stat-num" style="color: var(--high)">{count_high}</div>
                      <div class="stat-label">High</div></div>
    <div class="stat"><div class="stat-num" style="color: var(--medium)">{count_medium}</div>
                      <div class="stat-label">Medium</div></div>
    <div class="stat"><div class="stat-num" style="color: var(--low)">{count_low}</div>
                      <div class="stat-label">Low</div></div>
    <div class="stat"><div class="stat-num">{count_confirmed}</div>
                      <div class="stat-label">Confirmed</div></div>
    <div class="stat"><div class="stat-num">{count_total}</div>
                      <div class="stat-label">Total Findings</div></div>
  </div>

  <div class="filters">
    <strong>Filter:</strong>
    <button class="filter-btn active" onclick="filterFindings('all')">All</button>
    <button class="filter-btn" onclick="filterFindings('CRITICAL')">Critical</button>
    <button class="filter-btn" onclick="filterFindings('HIGH')">High</button>
    <button class="filter-btn" onclick="filterFindings('CONFIRMED')">Confirmed only</button>
  </div>

  <div id="findings">
{findings_html}
  </div>
</div>

<script>
function filterFindings(filter) {{
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  event.target.classList.add('active');
  document.querySelectorAll('.finding').forEach(el => {{
    const sev = el.dataset.severity;
    const verdict = el.dataset.verdict;
    let show = false;
    if (filter === 'all') show = true;
    else if (filter === 'CONFIRMED') show = (verdict === 'CONFIRMED');
    else show = (sev === filter);
    el.style.display = show ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"""


def _render_finding_html(f: dict) -> str:
    """Render a single finding as HTML."""
    severity = (f.get('adjusted_severity') or f.get('severity') or 'MEDIUM').upper()
    verdict = f.get('verification_status') or 'UNCERTAIN'
    cwe = f.get('cwe') or 'UNKNOWN'

    badges = []
    if f.get('confirmed_by_sast'):
        badges.append('<span class="badge">SAST-confirmed</span>')
    if f.get('confirmed_by_multiple_lenses'):
        badges.append('<span class="badge">multi-lens</span>')
    if f.get('lens'):
        badges.append(f'<span class="badge">{f["lens"]}</span>')
    badges.append(f'<span class="badge">verdict: {verdict}</span>')
    badges.append(
        f'<span class="badge">conf: '
        f'{f.get("adjusted_confidence") or f.get("confidence") or 0}%</span>'
    )

    file_loc = ''
    if f.get('file_path'):
        file_loc = (
            f'<div class="file">'
            f'{f["file_path"]}:{f.get("start_line", "?")}-{f.get("end_line", "?")} '
            f'· <code>{f.get("function_name", "?")}()</code>'
            f'</div>'
        )

    exploit_html = ''
    if f.get('exploitation_scenario'):
        exploit_html = (
            f'<div class="exploit"><strong>Exploit:</strong> '
            f'{_html_escape(f["exploitation_scenario"])}</div>'
        )

    fix_html = ''
    if f.get('suggested_fix'):
        fix_html = (
            f'<div class="fix"><strong>Suggested fix:</strong> '
            f'{_html_escape(f["suggested_fix"])}</div>'
        )

    reasoning_html = ''
    if f.get('verification_reasoning'):
        reasoning_html = (
            f'<div class="reasoning">Judge reasoning: '
            f'{_html_escape(f["verification_reasoning"])}</div>'
        )

    return f"""
    <div class="finding" data-severity="{severity}" data-verdict="{verdict}">
      <div class="finding-header">
        <span class="severity severity-{severity.lower()}">{severity}</span>
        <span class="cwe">{cwe}</span>
        {' '.join(badges)}
      </div>
      {file_loc}
      <div class="description">{_html_escape(f.get('description', ''))}</div>
      {exploit_html}
      {fix_html}
      {reasoning_html}
    </div>
    """


def _html_escape(s: str) -> str:
    if not s:
        return ''
    return (str(s)
            .replace('&', '&amp;')
            .replace('<', '&lt;')
            .replace('>', '&gt;')
            .replace('"', '&quot;'))


def generate_html(
    db: sqlite3.Connection,
    output_path: str,
    project_name: str,
) -> int:
    """Generate human-friendly HTML report."""
    findings = _fetch_reportable_findings(db)

    # Sort by severity then confidence
    sev_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
    findings.sort(key=lambda f: (
        sev_order.get(
            f.get('adjusted_severity') or f.get('severity') or 'MEDIUM', 4
        ),
        -(f.get('adjusted_confidence') or f.get('confidence') or 0),
    ))

    # Counts for the dashboard
    counts = defaultdict(int)
    for f in findings:
        sev = (f.get('adjusted_severity') or f.get('severity') or 'MEDIUM').upper()
        counts[sev] += 1
        if f.get('verification_status') == 'CONFIRMED':
            counts['CONFIRMED'] += 1

    findings_html = '\n'.join(_render_finding_html(f) for f in findings)

    html = HTML_TEMPLATE.format(
        project_name=_html_escape(project_name),
        generated_at=time.strftime('%Y-%m-%d %H:%M:%S'),
        count_critical=counts['CRITICAL'],
        count_high=counts['HIGH'],
        count_medium=counts['MEDIUM'],
        count_low=counts['LOW'],
        count_confirmed=counts['CONFIRMED'],
        count_total=len(findings),
        findings_html=findings_html,
    )

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w') as out:
        out.write(html)

    return len(findings)


def run_pass_8(db: sqlite3.Connection, config: Config) -> dict:
    """
    Pass 8: Generate all configured output formats.
    Returns stats dict with counts per format.
    """
    if not config.passes.reporting:
        logger.info("Pass 8: skipped (disabled in config)")
        return {}

    Path(config.output.reports_dir).mkdir(parents=True, exist_ok=True)
    timestamp = time.strftime('%Y%m%d_%H%M%S')
    base = os.path.join(
        config.output.reports_dir,
        f"{config.target.project_name}_{timestamp}"
    )

    stats = {}

    if config.output.formats.get('sarif'):
        stats['sarif'] = generate_sarif(
            db, base + '.sarif',
            config.target.project_name,
            config.target.repo_root,
        )
        logger.info(f"SARIF: {base}.sarif ({stats['sarif']} findings)")

    if config.output.formats.get('html'):
        stats['html'] = generate_html(
            db, base + '.html', config.target.project_name
        )
        logger.info(f"HTML: {base}.html ({stats['html']} findings)")

    if config.output.formats.get('json'):
        stats['json'] = generate_json(
            db, base + '.json', config.target.project_name
        )
        logger.info(f"JSON: {base}.json ({stats['json']} findings)")

    return stats
