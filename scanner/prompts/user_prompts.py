"""
user_prompts.py - Builders for the user-facing prompt content.

Separated from system_prompts.py because:
- System prompts are static text
- User prompts are constructed per-request from DB data
- Different functions for different passes (individual / grouped / judge)
"""

from __future__ import annotations
from typing import Optional


def build_individual_prompt(
    func: dict,
    file_path: str,
    language: str,
    imports: str,
    sast_findings: list[dict],
    callers: list[dict],
    callees: list[dict],
    previous_findings: Optional[list[dict]] = None,
) -> str:
    """
    Build the user prompt for Pass 4 (individual function analysis).

    Token budget for this prompt: ~3000-6000 tokens including the function
    body. The system prompt adds another ~1500 tokens.

    Args:
        func: dict with name, body, start_line, end_line, etc.
        file_path: relative path to source file
        language: source language identifier
        imports: file-level imports/includes (truncated to ~500 tokens)
        sast_findings: pre-existing SAST findings within this function
        callers: signatures of functions that call this one (max ~5)
        callees: signatures of functions this one calls (max ~5)
        previous_findings: findings from earlier lenses on this function.
            Used in 2nd/3rd/4th lens passes to avoid re-reporting.
    """
    parts: list[str] = []

    # File context header
    parts.append(
        f"## Target Function\n"
        f"File: `{file_path}`\n"
        f"Lines: {func['start_line']}-{func['end_line']}\n"
        f"Function: `{func.get('name', '<unknown>')}"
        f"{func.get('params', '()')}`"
    )
    if func.get('class_name'):
        parts.append(f"Class/Struct: `{func['class_name']}`")

    # Existing SAST findings (if any) - guides LLM attention
    if sast_findings:
        parts.append("\n## Existing SAST Findings on This Function")
        parts.append(
            "Semgrep/Bandit have already identified these issues. "
            "Do NOT re-report them. Look for ADDITIONAL issues."
        )
        for sf in sast_findings[:5]:
            parts.append(
                f"- [{sf['tool']} {sf['rule_id']}] line {sf['line_start']}: "
                f"{sf['message'][:200]}"
            )

    # Findings from earlier lens passes - prevent duplicate reporting
    if previous_findings:
        parts.append("\n## Findings From Previous Analysis Lenses")
        parts.append(
            "Earlier passes already found these issues. Do NOT re-report. "
            "Focus on issues of the CURRENT category that they may have missed."
        )
        for pf in previous_findings[:5]:
            parts.append(
                f"- [{pf.get('lens', '?')}] {pf.get('cwe', '')} "
                f"({pf.get('severity', '?')}): {pf.get('description', '')[:200]}"
            )

    # File imports for context
    if imports:
        parts.append(
            f"\n## File Imports / Includes\n"
            f"```\n{imports[:1500]}\n```"
        )

    # The function body itself
    parts.append(
        f"\n## Function Body\n"
        f"```{language}\n{func['body']}\n```"
    )

    # Callers - critical for understanding context
    if callers:
        parts.append("\n## Functions That Call This One")
        parts.append(
            "These are the contexts in which this function is invoked. "
            "If callers validate input first, apparent vulnerabilities "
            "in this function may not be reachable."
        )
        for c in callers:
            parts.append(
                f"- `{c['name']}{c.get('params', '()')}`:\n"
                f"  ```\n  {c['excerpt']}\n  ```"
            )

    # Callees - what this function depends on
    if callees:
        parts.append("\n## Functions This One Calls")
        for c in callees:
            parts.append(f"- `{c['name']}{c.get('params', '()')}`")

    # Closing instruction
    parts.append(
        "\n## Your Task\n"
        "Analyze the function above for vulnerabilities matching the "
        "category in your system prompt. Return JSON per the specified "
        "schema. Be precise - false positives waste reviewer time."
    )

    return "\n".join(parts)


def build_grouped_prompt(
    group_type: str,
    functions: list[dict],
    metadata: Optional[dict] = None,
) -> str:
    """
    Build user prompt for Pass 5 (cross-function analysis).

    Args:
        group_type: 'taint_path', 'mutual_recursion', 'shared_state', etc.
        functions: list of dicts with name, body, file_path, lines, language
        metadata: type-specific metadata (e.g. source_id/sink_id for taint)
    """
    parts: list[str] = []

    parts.append(f"## Function Group Analysis\n")
    parts.append(f"Group type: **{group_type}**")
    parts.append(f"Function count: **{len(functions)}**")

    if group_type == 'taint_path' and metadata:
        parts.append(
            "\nThis is a TAINT PATH from an input source to a dangerous sink. "
            "Trace the data flow from the first function (source) through the "
            "intermediate functions to the last function (sink). Identify "
            "where validation is missing or insufficient."
        )
    elif group_type == 'mutual_recursion':
        parts.append(
            "\nThese functions form a STRONGLY CONNECTED COMPONENT - they "
            "call each other (directly or transitively). Analyze how their "
            "shared state and recursive calls might violate invariants."
        )
    elif group_type == 'shared_state':
        parts.append(
            "\nThese functions all modify SHARED STATE. Look for race "
            "conditions, ordering violations, and incomplete updates."
        )

    parts.append("\n---\n")

    # Each function's body in order
    for i, f in enumerate(functions, 1):
        parts.append(
            f"\n### Function {i}/{len(functions)}: `{f['name']}`\n"
            f"Location: `{f.get('file_path', '?')}`:"
            f"{f.get('start_line', '?')}-{f.get('end_line', '?')}\n"
            f"```{f.get('language', '')}\n{f['body']}\n```"
        )

    parts.append(
        "\n## Your Task\n"
        "Analyze the FLOW between these functions. Look for vulnerabilities "
        "that only manifest in their interaction - NOT issues in individual "
        "functions (those are handled separately).\n\n"
        "Return JSON with cross-function findings, each including a "
        "data_flow_trace showing the chain."
    )

    return "\n".join(parts)


def build_architecture_prompt(
    module_name: str,
    project_name: str,
    functions_summary: list[dict],
    entry_points: list[str],
    sast_findings_summary: dict,
) -> str:
    """
    Build user prompt for Pass 6 (architecture analysis).

    Args:
        module_name: e.g. "sys/net/", "router/transport/"
        project_name: e.g. "OpenBSD", "I2P"
        functions_summary: list of {name, signature, risk_score} dicts
        entry_points: function names called from outside the module
        sast_findings_summary: dict of {category: count}
    """
    parts: list[str] = []

    parts.append(
        f"## Architecture Review: `{module_name}` in {project_name}\n"
    )

    parts.append(f"### Module Overview")
    parts.append(f"Total functions: {len(functions_summary)}")
    parts.append(f"External entry points: {len(entry_points)}")

    if sast_findings_summary:
        parts.append("\n### SAST Findings Summary")
        for category, count in sast_findings_summary.items():
            parts.append(f"- {category}: {count}")

    parts.append("\n### External Entry Points")
    parts.append(
        "These functions are called from outside this module - they form "
        "the module's attack surface."
    )
    for ep in entry_points[:30]:
        parts.append(f"- `{ep}`")

    parts.append("\n### Highest-Risk Functions in Module")
    # Take top 30 by risk score
    top_risk = sorted(
        functions_summary, key=lambda f: f.get('risk_score', 0), reverse=True
    )[:30]
    for f in top_risk:
        parts.append(
            f"- `{f['name']}` (risk={f.get('risk_score', 0):.0f}): "
            f"{f.get('signature', '')[:100]}"
        )

    parts.append(
        "\n## Your Task\n"
        "Identify architectural security issues in this module. Focus on "
        "trust boundaries, validation consistency, privilege handling, "
        "and protocol design - NOT individual function bugs.\n\n"
        "Return JSON per the architecture finding schema."
    )

    return "\n".join(parts)


def build_judge_prompt(
    finding: dict,
    function_body: Optional[str],
    file_path: Optional[str],
    imports: Optional[str],
    other_findings_on_function: Optional[list[dict]] = None,
) -> str:
    """
    Build user prompt for Pass 7 (verification).

    Args:
        finding: the LLM finding to verify (cwe, severity, description, etc.)
        function_body: the function the finding is about (if applicable)
        file_path: the file location
        imports: file imports (provides context)
        other_findings_on_function: other findings on the same function -
            if multiple lenses agree, that's evidence of a real issue
    """
    parts: list[str] = []

    parts.append("## Finding to Verify\n")
    parts.append(f"**CWE:** {finding.get('cwe', 'N/A')}")
    parts.append(f"**Severity (claimed):** {finding.get('severity', 'N/A')}")
    parts.append(f"**Confidence (claimed):** {finding.get('confidence', 0)}%")
    parts.append(
        f"**Affected lines:** {finding.get('affected_lines', 'N/A')}"
    )

    parts.append(f"\n**Description:**\n{finding.get('description', '')}")

    if finding.get('exploitation_scenario'):
        parts.append(
            f"\n**Claimed exploitation:**\n"
            f"{finding['exploitation_scenario']}"
        )

    if file_path:
        parts.append(f"\n## Code Context\nFile: `{file_path}`")

    if function_body:
        parts.append(f"\n```\n{function_body[:5000]}\n```")

    if imports:
        parts.append(f"\n## File Imports\n```\n{imports[:1000]}\n```")

    # Cross-reference: did other lenses find related issues?
    if other_findings_on_function:
        parts.append(
            "\n## Other Findings on This Function\n"
            "Multiple analysis lenses examined this function. Their findings:"
        )
        for of in other_findings_on_function[:10]:
            parts.append(
                f"- [{of.get('lens', '?')}] {of.get('cwe', '')}: "
                f"{of.get('description', '')[:150]}"
            )
        parts.append(
            "\nFindings confirmed by MULTIPLE lenses are more likely real."
        )

    parts.append(
        "\n## Your Task\n"
        "Decide if this finding is a true positive worth a human reviewer's "
        "time, or a false positive that should be filtered. Consider "
        "mitigating controls, exploitation realism, and pattern-matching "
        "false positives.\n\n"
        "Return JSON with verdict, reasoning, and adjusted severity/confidence."
    )

    return "\n".join(parts)
