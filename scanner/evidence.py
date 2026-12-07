"""
evidence.py - How strongly a finding is supported, and what counts as
"the same bug".

EVIDENCE TIERS (strongest first)

    crash_reproduced
        A sanitizer (ASan/UBSan) reported a fault in target code, the
        crashing input reproduces it on every one of N re-runs, and the
        harness was either written by the project itself or passed
        harness-fault triage (the crash is not an artefact of a bad
        harness). The report carries the input and the exact command.
        This is the gold standard: it needs no opinion to be believed.

    executed_check
        An executed sanitizer run supports the finding but falls short
        of the above - in practice: a deterministic crash in target code
        under a model-written harness whose validity could not be
        established (triage verdict "unclear", or no model available to
        triage). Worth a human's time before anything merely argued.

    judge_confirmed
        No execution evidence; the judge tried to refute the finding and
        concluded CONFIRMED or LIKELY_TRUE.

    unverified
        Everything else that is still reportable: judged UNCERTAIN, or
        not judged yet (interim reports, interrupted scans).

A tier is only ever raised, never lowered: execution outranks opinion,
so a crash-reproduced finding stays at the top even if a judge call
called it a false positive.

ROOT-CAUSE CLUSTERING
    Several lenses, the variant pass and the fuzzer routinely report the
    same defect. `cluster_key` maps a finding to (file, function, CWE
    family); the reporter keeps one entry per key.
"""

from __future__ import annotations
import re
import sqlite3
from typing import Optional


TIER_CRASH = "crash_reproduced"
TIER_EXECUTED = "executed_check"
TIER_JUDGE = "judge_confirmed"
TIER_UNVERIFIED = "unverified"

# Strongest first; the order reports are sorted in.
TIERS = (TIER_CRASH, TIER_EXECUTED, TIER_JUDGE, TIER_UNVERIFIED)

TIER_RANK = {tier: len(TIERS) - 1 - i for i, tier in enumerate(TIERS)}

TIER_LABELS = {
    TIER_CRASH: "Reproduced crash",
    TIER_EXECUTED: "Supported by an executed check",
    TIER_JUDGE: "Judge-confirmed (not executed)",
    TIER_UNVERIFIED: "Unverified",
}

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

# Judge verdicts that keep a finding in the report at all.
REPORTABLE_VERDICTS = ("CONFIRMED", "LIKELY_TRUE", "UNCERTAIN", "PARSE_ERROR")


def tier_for_verdict(verdict: Optional[str]) -> str:
    """The tier a judge verdict alone earns."""
    if verdict in ("CONFIRMED", "LIKELY_TRUE"):
        return TIER_JUDGE
    return TIER_UNVERIFIED


def raise_tier(db: sqlite3.Connection, finding_id: int, tier: str) -> bool:
    """
    Raise a finding's evidence tier to `tier` if that is stronger than
    what it has. Returns True if the row changed.
    """
    row = db.execute(
        "SELECT evidence_tier FROM llm_findings WHERE id = ?", (finding_id,)
    ).fetchone()
    if row is None:
        return False
    if TIER_RANK[tier] <= TIER_RANK.get(row[0], 0):
        return False
    db.execute(
        "UPDATE llm_findings SET evidence_tier = ? WHERE id = ?",
        (tier, finding_id),
    )
    return True


# ─── CWE families ────────────────────────────────────────────
# Coarse classes used for clustering and for matching a crash to the
# LLM findings it confirms. Two findings on one function whose CWEs
# fall in the same family are treated as one root cause.

_CWE_FAMILIES = {
    "memory-bounds": (
        119, 120, 121, 122, 123, 124, 125, 126, 127, 129, 130, 131, 170,
        193, 466, 680, 787, 788, 805, 806, 823,
    ),
    "memory-lifetime": (415, 416, 562, 590, 761, 763, 825),
    "null-deref": (476, 690),
    "integer": (128, 190, 191, 192, 194, 195, 196, 197, 369, 681, 682, 1335),
    "uninitialized": (456, 457, 824, 908, 909),
    "type-confusion": (704, 843),
    "resource": (400, 401, 404, 674, 770, 772, 775, 789, 835),
    "injection": (74, 77, 78, 88, 89, 90, 94, 95, 134),
    "path": (22, 23, 36, 59, 73),
    "race": (362, 364, 366, 367, 667, 833),
    "crypto": (295, 310, 319, 321, 326, 327, 328, 329, 330, 331, 338, 347, 759, 760, 916),
    "timing": (203, 208, 385),
    "auth": (284, 285, 287, 288, 290, 306, 862, 863),
    "deserialization": (502,),
}
_CWE_TO_FAMILY = {
    number: family
    for family, numbers in _CWE_FAMILIES.items()
    for number in numbers
}

# Families a sanitizer crash can speak to. An integer bug typically
# surfaces as an out-of-bounds access, so those two corroborate each
# other. (Lifetime and resource do not: a leak, a timeout or a stack
# overflow from recursion is no evidence of a use-after-free, nor the
# other way round.)
_COMPATIBLE = {
    frozenset(("memory-bounds", "integer")),
    frozenset(("memory-bounds", "uninitialized")),
}

_CWE_NUMBER = re.compile(r'(\d+)')


def cwe_family(cwe: Optional[str]) -> str:
    """Map 'CWE-787' (or '787', 'cwe-787: ...') to its family name."""
    if not cwe:
        return "other"
    m = _CWE_NUMBER.search(str(cwe))
    if not m:
        return "other"
    return _CWE_TO_FAMILY.get(int(m.group(1)), f"cwe-{m.group(1)}")


def families_compatible(a: str, b: str) -> bool:
    """True if findings of these two families plausibly share a root cause."""
    return a == b or frozenset((a, b)) in _COMPATIBLE


def cluster_key(file_path: Optional[str], function_name: Optional[str],
                cwe: Optional[str]) -> tuple:
    return (file_path or "", function_name or "", cwe_family(cwe))


# ─── Anti-hallucination check ────────────────────────────────

_WS = re.compile(r'\s+')


def _normalize(text: str) -> str:
    return _WS.sub('', text)


def quote_in_code(quote: Optional[str], code: Optional[str]) -> Optional[bool]:
    """
    Does the code the model quoted actually occur in the code it was
    shown? Whitespace-insensitive, and any single quoted line of
    reasonable length matching is enough (models re-wrap and abbreviate).

    Returns None when there is nothing to check.
    """
    if not quote or not code:
        return None
    quote = quote.strip().strip('`')
    haystack = _normalize(code)
    if not haystack:
        return None
    whole = _normalize(quote)
    if len(whole) >= 4 and whole in haystack:
        return True
    lines = [_normalize(ln) for ln in quote.splitlines()]
    lines = [ln for ln in lines if len(ln) >= 8 and ln not in ('...', '/*...*/')]
    if not lines:
        return None if len(whole) < 4 else False
    return any(ln in haystack for ln in lines)


def quote_line_range(quote: Optional[str], code: Optional[str],
                     first_line: int) -> Optional[tuple[int, int]]:
    """
    The source lines a quote occupies in `code`, whose first line is
    `first_line` in the file; None when the quote cannot be placed.

    The model is shown function bodies without line numbers, so the
    numbers it gives are counted (often miscounted) by hand. The quote
    is checked against the code anyway, and where it sits gives the
    lines for certain. Matching follows quote_in_code: whitespace does
    not count, and with a multi-line quote any of its lines that occur
    are used.
    """
    if not quote or not code:
        return None
    quote = quote.strip().strip('`')
    # Normalised code, and the line each of its characters is on.
    chars: list[str] = []
    line_of: list[int] = []
    for number, text in enumerate(code.split('\n')):
        for ch in _normalize(text):
            chars.append(ch)
            line_of.append(number)
    haystack = ''.join(chars)
    if not haystack:
        return None

    def span(needle: str, start: int = 0) -> Optional[tuple[int, int]]:
        at = haystack.find(needle, start)
        if at < 0:
            return None
        return at, at + len(needle) - 1

    whole = _normalize(quote)
    found = span(whole) if len(whole) >= 4 else None
    if found is None:
        hits = []
        pos = 0
        for ln in quote.splitlines():
            ln = _normalize(ln)
            if len(ln) < 8 or ln in ('...', '/*...*/'):
                continue
            hit = span(ln, pos) or span(ln)
            if hit:
                hits.append(hit)
                pos = hit[1] + 1
        if not hits:
            return None
        found = min(h[0] for h in hits), max(h[1] for h in hits)
    return first_line + line_of[found[0]], first_line + line_of[found[1]]


def parse_line_range(text: Optional[str]) -> Optional[tuple[int, int]]:
    """Parse the model's "START:END" / "START-END" / "N" line references."""
    if not text:
        return None
    numbers = [int(n) for n in re.findall(r'\d+', str(text))[:2]]
    if not numbers:
        return None
    if len(numbers) == 1:
        return numbers[0], numbers[0]
    return min(numbers), max(numbers)


def hexdump(data: bytes, limit: int = 256) -> str:
    """Classic 16-byte-per-line hexdump of the first `limit` bytes of a
    crashing input (shown in crash-triage prompts and in reports)."""
    lines = []
    for offset in range(0, min(len(data), limit), 16):
        chunk = data[offset:offset + 16]
        hexpart = ' '.join(f'{b:02x}' for b in chunk)
        text = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f"{offset:08x}  {hexpart:<47}  |{text}|")
    if len(data) > limit:
        lines.append(f"... ({len(data)} bytes total)")
    return "\n".join(lines) or "(empty input)"
