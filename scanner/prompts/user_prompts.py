"""
user_prompts.py - Builders for the user-facing prompt content.

Separated from system_prompts.py because:
- System prompts are static text
- User prompts are constructed per-request from DB data
- Different functions for different passes (individual / grouped / judge)
"""

from __future__ import annotations
from typing import TYPE_CHECKING, Optional

from scanner.evidence import hexdump

if TYPE_CHECKING:   # avoid importing networkx/sqlite machinery for prompts
    from scanner.context import FunctionContext


def render_context(context: Optional["FunctionContext"], language: str = "") -> str:
    """
    Render the surrounding-code sections built by scanner/context.py.
    Returns "" when there is no context (compact prompts).
    """
    if context is None or context.is_empty():
        return ""
    parts: list[str] = [
        "## Surrounding Context",
        "Reference material: real definitions to check your reasoning "
        "against. Bugs are reported only for the target function below.",
    ]
    if context.file_text:
        detail = (
            "the complete file; the target's body is shown below"
            if context.file_kind == "full file" else
            "declarations, types, macros and globals; function bodies "
            "are elided"
        )
        parts.append(
            f"\n### The file containing the target ({detail})\n"
            f"```{language}\n{context.file_text}\n```"
        )
    for title, blocks in (
        ("Local headers it includes", context.headers),
        ("Functions the target calls", context.callees),
        ("Functions that call the target", context.callers),
    ):
        if not blocks:
            continue
        parts.append(f"\n### {title}")
        for block in blocks:
            note = f" ({block.note})" if block.note else ""
            parts.append(
                f"\n`{block.title}`{note}\n```{language}\n{block.code}\n```"
            )
    return "\n".join(parts)


def build_individual_prompt(
    func: dict,
    file_path: str,
    language: str,
    imports: str,
    sast_findings: list[dict],
    callers: list[dict],
    callees: list[dict],
    previous_findings: Optional[list[dict]] = None,
    context: Optional["FunctionContext"] = None,
    lens_instructions: Optional[str] = None,
) -> str:
    """
    Build the user prompt for Pass 4 (individual function analysis).

    Two layouts:

    COMPACT (context is None and lens_instructions is None) - the v1
        layout for small context windows: signatures and short excerpts
        of the neighbours, lens instructions in the system prompt.

    RICH - surrounding code first, then the target function, then
        everything that varies per lens (previous findings, the lens
        instructions) LAST. Keeping the long, identical part at the
        front lets servers with prompt caching (llama.cpp and
        derivatives) reuse it across the lenses run on one function, so
        N lenses cost one prefill of the context instead of N.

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
    if context is not None or lens_instructions is not None:
        return _build_rich_individual_prompt(
            func, file_path, language, sast_findings, callers, callees,
            previous_findings, context, lens_instructions,
        )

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


def _target_header(func: dict, file_path: str) -> str:
    header = (
        f"## Target Function\n"
        f"File: `{file_path}`\n"
        f"Lines: {func.get('start_line', '?')}-{func.get('end_line', '?')}\n"
        f"Function: `{func.get('name', '<unknown>')}"
        f"{func.get('params') or '()'}`"
    )
    if func.get('class_name'):
        header += f"\nClass/Struct: `{func['class_name']}`"
    return header


def _build_rich_individual_prompt(
    func: dict,
    file_path: str,
    language: str,
    sast_findings: list[dict],
    callers: list[dict],
    callees: list[dict],
    previous_findings: Optional[list[dict]],
    context: Optional["FunctionContext"],
    lens_instructions: Optional[str],
) -> str:
    parts: list[str] = []

    # ── Stable prefix: identical for every lens on this function ──
    rendered = render_context(context, language)
    if rendered:
        parts.append(rendered + "\n")
    parts.append(_target_header(func, file_path))

    if sast_findings:
        parts.append("\n## Existing SAST Findings on This Function")
        parts.append(
            "Static analysis already reported these. Do NOT re-report "
            "them. Look for ADDITIONAL issues."
        )
        for sf in sast_findings[:5]:
            parts.append(
                f"- [{sf['tool']} {sf['rule_id']}] line {sf['line_start']}: "
                f"{sf['message'][:200]}"
            )

    parts.append(f"\n## Function Body\n```{language}\n{func['body']}\n```")

    # Without assembled context, fall back to neighbour signatures.
    if context is None or not context.callers:
        if callers:
            parts.append("\n## Functions That Call This One")
            for c in callers:
                parts.append(
                    f"- `{c['name']}{c.get('params', '()')}`:\n"
                    f"  ```\n  {c['excerpt']}\n  ```"
                )
    if context is None or not context.callees:
        if callees:
            parts.append("\n## Functions This One Calls")
            for c in callees:
                parts.append(f"- `{c['name']}{c.get('params', '()')}`")

    # ── Per-lens tail ──
    if previous_findings:
        parts.append("\n## Findings From Previous Analysis Lenses")
        parts.append(
            "Earlier passes already found these issues. Do NOT re-report. "
            "Focus on issues of the CURRENT category that they may have missed."
        )
        for pf in previous_findings[:5]:
            parts.append(
                f"- [{pf.get('lens', '?')}] "
                f"{pf.get('cwe_id', pf.get('cwe', ''))} "
                f"({pf.get('severity', '?')}): "
                f"{str(pf.get('description', ''))[:200]}"
            )

    if lens_instructions:
        parts.append(
            "\n## Your Task\n"
            f"Analyze the target function `{func.get('name', '<unknown>')}` "
            "shown above, following these instructions.\n\n"
            + lens_instructions.strip()
        )
    else:
        parts.append(
            "\n## Your Task\n"
            "Analyze the target function above for vulnerabilities matching "
            "the category in your system prompt. Return JSON per the "
            "specified schema. Be precise - false positives waste reviewer time."
        )
    return "\n".join(parts)


def build_variant_prompt(
    confirmed: dict,
    candidate: dict,
    file_path: str,
    language: str,
    context: Optional["FunctionContext"] = None,
) -> str:
    """
    Build the user prompt for variant analysis.

    Args:
        confirmed: the confirmed finding - cwe, description, function_name,
            file_path, vulnerable_code (optional), how_confirmed
        candidate: the sibling function (name, params, body, lines)
    """
    parts: list[str] = ["## Confirmed Bug (the pattern to look for)"]
    parts.append(f"**Class:** {confirmed.get('cwe') or 'N/A'}")
    parts.append(
        f"**Where:** `{confirmed.get('function_name', '?')}` in "
        f"`{confirmed.get('file_path', '?')}`"
    )
    parts.append(f"**How it was confirmed:** {confirmed.get('how_confirmed', 'judge')}")
    parts.append(f"**Root cause:**\n{confirmed.get('description', '')}")
    if confirmed.get('vulnerable_code'):
        parts.append(f"**Faulty code:**\n```\n{confirmed['vulnerable_code']}\n```")
    if confirmed.get('function_body'):
        parts.append(
            f"**The function it was found in:**\n"
            f"```{language}\n{confirmed['function_body']}\n```"
        )
    parts.append("\n---\n\n# Candidate")
    rendered = render_context(context, language)
    if rendered:
        parts.append(rendered + "\n")
    parts.append(_target_header(candidate, file_path))
    parts.append(f"\n## Function Body\n```{language}\n{candidate['body']}\n```")
    parts.append(
        "\n## Your Task\n"
        "Does the candidate function contain the same kind of mistake as "
        "the confirmed bug? Report it only if it does. Return JSON per "
        "the specified schema."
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
        inner = set(metadata.get('inner_sink_ids') or ())
        inner_names = [f"`{f['name']}`" for f in functions if f.get('id') in inner]
        if inner_names:
            parts.append(
                "The last function is not the only sink: "
                + ", ".join(inner_names)
                + " also perform dangerous operations on the way. Check the "
                "data reaching each of them, not only the last."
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
    context: Optional["FunctionContext"] = None,
    language: str = "",
    function_name: Optional[str] = None,
    max_body_chars: int = 5000,
) -> str:
    """
    Build user prompt for Pass 7 (verification).

    `context` is the judge's wider view (file, headers, callers and
    callees in full) - what it needs to find the guard that refutes a
    finding. `max_body_chars` keeps the compact v1 behaviour for small
    context windows; pass a large value when the window allows.

    The code comes first and the finding after it: the code is the same
    for every finding on a function (they are judged one after another
    as soon as its lenses finish), so a server with prompt caching
    prefills it once.

    Args:
        finding: the LLM finding to verify (cwe, severity, description, etc.)
        function_body: the function the finding is about (if applicable)
        file_path: the file location
        imports: file imports (provides context)
        other_findings_on_function: other findings on the same function -
            listed to keep the judge on this finding (agreement between
            lenses is weak evidence; the JUDGE system prompt says so too)
    """
    parts: list[str] = []

    rendered = render_context(context, language)
    if rendered:
        parts.append(rendered + "\n")
    elif imports:
        parts.append(f"## File Imports\n```\n{imports[:1000]}\n```\n")

    if file_path:
        parts.append(f"## Code Context\nFile: `{file_path}`")
        if function_name:
            parts.append(f"Function: `{function_name}`")

    if function_body:
        parts.append(
            f"\n## Function Body\n```{language}\n"
            f"{function_body[:max_body_chars]}\n```"
        )

    parts.append("\n## Finding to Verify\n")
    parts.append(f"**CWE:** {finding.get('cwe', 'N/A')}")
    parts.append(f"**Severity (claimed):** {finding.get('severity', 'N/A')}")
    parts.append(f"**Confidence (claimed):** {finding.get('confidence', 0)}%")
    parts.append(
        f"**Affected lines:** {finding.get('affected_lines', 'N/A')}"
    )

    parts.append(f"\n**Description:**\n{finding.get('description', '')}")

    if finding.get('vulnerable_code'):
        parts.append(
            f"\n**Code the analyzer blames:**\n```\n{finding['vulnerable_code']}\n```"
        )

    if finding.get('exploitation_scenario'):
        parts.append(
            f"\n**Claimed exploitation:**\n"
            f"{finding['exploitation_scenario']}"
        )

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
            "\nThey are listed so that you judge THIS finding and not a "
            "neighbouring one. Agreement between lenses is weak evidence: "
            "they read the same code with the same blind spots."
        )

    parts.append(
        "\n## Your Task\n"
        "Try to refute this finding: look for the guard, in the function, "
        "its callers and its callees, that makes the blamed code safe. "
        "Decide if it is a true positive worth a human reviewer's "
        "time, or a false positive that should be filtered. Consider "
        "mitigating controls, exploitation realism, and pattern-matching "
        "false positives.\n\n"
        "Return JSON with verdict, reasoning, refuting_code and adjusted "
        "severity/confidence."
    )

    return "\n".join(parts)


# ─── Fuzzing lane prompts ────────────────────────────────────

def _hypothesis_block(hypothesis: dict) -> str:
    parts = [
        f"**Suspected bug:** {hypothesis.get('cwe') or 'N/A'} "
        f"({hypothesis.get('severity') or '?'})",
        str(hypothesis.get('description') or ''),
    ]
    if hypothesis.get('vulnerable_code'):
        parts.append(f"Blamed code:\n```\n{hypothesis['vulnerable_code']}\n```")
    if hypothesis.get('trigger'):
        parts.append(f"Suggested trigger: {hypothesis['trigger']}")
    if hypothesis.get('exploitation_scenario'):
        parts.append(f"Scenario: {hypothesis['exploitation_scenario']}")
    return "\n".join(parts)


def build_harness_prompt(
    func: dict,
    file_path: str,
    language: str,
    build_info: dict,
    context: Optional["FunctionContext"] = None,
    hypothesis: Optional[dict] = None,
    callers: Optional[list[dict]] = None,
) -> str:
    """
    Build the user prompt asking for a libFuzzer harness.

    Args:
        func: target function (name, params, body, start_line, end_line)
        build_info: how the harness will be built -
            mode ('auto' | 'recipe'), compiler, include_dirs (list),
            linked_with (list, recipe mode), project_sources (list of
            repo-relative source paths the model may ask to compile in)
        hypothesis: an LLM finding this harness should try to confirm
    """
    parts: list[str] = []
    rendered = render_context(context, language)
    if rendered:
        parts.append(rendered + "\n")
    elif callers:
        parts.append("## Functions That Call The Target")
        for c in callers:
            parts.append(f"- `{c['name']}{c.get('params', '()')}`")

    parts.append(_target_header(func, file_path))
    first_line = str(func.get('body', '')).lstrip().split('\n', 1)[0]
    if language in ('c', 'cpp') and 'static' in first_line.split('(')[0].split():
        parts.append(
            "Linkage: `static` - reachable only by #including "
            f'"{file_path}" from the harness.'
        )
    parts.append(f"\n## Function Body\n```{language}\n{func['body']}\n```")

    parts.append("\n## BUILD")
    parts.append(f"Compiler: `{build_info.get('compiler', 'clang')}`")
    parts.append(
        "The repository root is on the include path, so any project file "
        'can be included by its repository-relative path, e.g. '
        f'`#include "{file_path}"`.'
    )
    include_dirs = build_info.get('include_dirs') or []
    if include_dirs:
        parts.append("Additional include directories: "
                     + ", ".join(f"`{d}`" for d in include_dirs))
    if build_info.get('mode') == 'recipe':
        parts.append(
            "The harness is linked against the project's own instrumented "
            "build: " + " ".join(f"`{a}`" for a in build_info.get('linked_with', []))
            + ". Call the target through the project's headers; leave "
            "`includes_sources` and `extra_sources` empty unless the target "
            "is static."
        )
    else:
        parts.append(
            f"Unless your harness #includes it, `{file_path}` is compiled "
            "and linked with your harness automatically. Other project "
            "files are compiled in only if you list them in "
            "`extra_sources` (files defining symbols that turn out to be "
            "undefined at link time are added automatically when they can "
            "be found)."
        )
        if build_info.get('linked_with'):
            parts.append("Also linked: " + " ".join(
                f"`{a}`" for a in build_info['linked_with']))
        sources = build_info.get('project_sources') or []
        if sources:
            parts.append("Project source files: " + ", ".join(
                f"`{p}`" for p in sources))

    if hypothesis:
        parts.append("\n## HYPOTHESIS")
        parts.append(
            "An analysis pass suspects the bug below. Write the harness so "
            "that it can reach it, and include seeds you expect to trigger it."
        )
        parts.append(_hypothesis_block(hypothesis))

    parts.append(
        "\n## Your Task\n"
        f"Write the libFuzzer harness for `{func.get('name', '<unknown>')}` "
        "and the JSON block with seeds and dictionary, in the required "
        "two-block format."
    )
    return "\n".join(parts)


def build_harness_fix_prompt(
    harness_source: str,
    language: str,
    build_command: str,
    compiler_output: str,
) -> str:
    """Follow-up user message for the compile-fix loop."""
    return (
        "## Build command\n"
        f"```\n{build_command}\n```\n\n"
        "## Compiler / linker output\n"
        f"```\n{compiler_output[-6000:]}\n```\n\n"
        "## The harness that failed\n"
        f"```{language}\n{harness_source}\n```\n\n"
        "Fix it and reply in the two-block format."
    )


def build_hypothesis_seeds_prompt(
    hypothesis: dict,
    func: dict,
    file_path: str,
    language: str,
    harness_source: str,
    context: Optional["FunctionContext"] = None,
) -> str:
    """Ask for inputs that drive an existing harness into a suspected bug."""
    parts: list[str] = []
    rendered = render_context(context, language)
    if rendered:
        parts.append(rendered + "\n")
    parts.append(_target_header(func, file_path))
    parts.append(f"\n## Function Body\n```{language}\n{func['body']}\n```")
    parts.append(f"\n## HARNESS\n```{language}\n{harness_source}\n```")
    parts.append("\n## SUSPECTED BUG")
    parts.append(_hypothesis_block(hypothesis))
    parts.append(
        "\n## Your Task\n"
        "Give the inputs that make this harness trigger the suspected bug."
    )
    return "\n".join(parts)


def build_crash_triage_prompt(
    sanitizer_report: str,
    harness_source: str,
    harness_origin: str,
    reproducer: bytes,
    func: Optional[dict],
    file_path: Optional[str],
    language: str,
    context: Optional["FunctionContext"] = None,
) -> str:
    """
    Build the user prompt for crash root-cause / harness-fault triage.

    Args:
        harness_origin: "written by the project" or "written by a model"
        func: the target-code function at the top of the stack (if it
            could be resolved), with name, params, body, lines
    """
    parts: list[str] = [
        "## SANITIZER REPORT",
        f"```\n{sanitizer_report[:8000]}\n```",
        f"\n## CRASHING INPUT ({len(reproducer)} bytes)",
        f"```\n{hexdump(reproducer)}\n```",
        f"\n## HARNESS ({harness_origin})",
        f"```{language}\n{harness_source[:12000]}\n```",
    ]
    if func is not None:
        parts.append("\n## TARGET CODE AT THE FAULT")
        parts.append(_target_header(func, file_path or '?'))
        parts.append(f"\n## Function Body\n```{language}\n{func['body']}\n```")
        rendered = render_context(context, language)
        if rendered:
            parts.append("\n" + rendered)
    parts.append(
        "\n## Your Task\n"
        "Decide whether this is a bug in the target or an artefact of the "
        "harness, and explain the root cause. Return the JSON object."
    )
    return "\n".join(parts)
