"""
context.py - Assemble the code a model sees around a target function.

WHY THIS EXISTS
    The v1 scanner showed the model one function plus five-line excerpts
    of its callers. That was dictated by a 16K context, and it is the
    main source of both failure modes of LLM bug-finding:

      * false positives - the bounds check lives in the caller, the
        buffer size in a struct definition, the "unchecked" length in a
        macro the model never saw;
      * false negatives - a memcpy is only wrong given the size of a
        field declared in a header.

    With a large-context model the fix is cheap: show the code. This
    module builds, within a token budget:

      1. the FILE around the function - the whole file when it is small,
         otherwise a skeleton: everything outside function bodies
         (includes, macros, types, globals, prototypes) with the other
         functions' bodies elided;
      2. LOCAL HEADERS the file includes ("foo.h" resolved inside the
         repository), where the struct layouts and macros live;
      3. full bodies of CALLEES (does the helper validate?);
      4. full bodies of CALLERS, or the region around the call site for
         long ones (did the caller validate?).

    No new parsing is needed: Pass 2 already recorded every function's
    line range, so "everything outside function bodies" is just the
    complement.

BUDGET
    The budget comes from the endpoint's context window (see
    `prompt_budget`). Below COMPACT_THRESHOLD tokens there is no room
    for any of this and callers fall back to the v1 compact prompt, so
    small-context Ollama setups behave as before.

Token counts are the same len/4 estimate used everywhere else.
"""

from __future__ import annotations
import os
import re
import sqlite3
from dataclasses import dataclass, field
from typing import Optional

import networkx as nx


# Below this many tokens of budget, rich context is not attempted.
COMPACT_THRESHOLD = 3000

# Shares of the budget each section may use. Unused share rolls forward
# to the next section, so these are caps, not reservations.
_SHARES = (("file", 0.40), ("headers", 0.20), ("callees", 0.20), ("callers", 0.20))

_LOCAL_INCLUDE = re.compile(r'^\s*#\s*include\s*"([^"]+)"', re.MULTILINE)


# Real tokenizers cut C and C++ finer than len/4: about 3-3.5 characters
# per token is typical, less for dense code full of short identifiers and
# operators. Budgets that must fit the server's window assume the real
# count may be this much higher than the estimate (LLMClient raises it
# further when the server's own usage figures show more).
TOKEN_ESTIMATE_SAFETY = 1.3


def estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)


def prompt_budget(
    context_window: int,
    max_output_tokens: int,
    system_prompt_tokens: int,
    cap: int,
) -> int:
    """
    Tokens (estimated, len/4) available for the user prompt: what the
    window leaves after the output budget and a margin, converted to
    estimated tokens with TOKEN_ESTIMATE_SAFETY, minus the system prompt -
    capped, because a prompt that fills a 128K window is slow and
    unfocused.
    """
    room = int((context_window - max_output_tokens - 1024)
               / TOKEN_ESTIMATE_SAFETY) - system_prompt_tokens
    return max(0, min(cap, room))


@dataclass
class CodeBlock:
    title: str          # e.g. "parse_header() - src/parser.c:40-88"
    code: str
    note: str = ""      # e.g. "region around the call site"


@dataclass
class FunctionContext:
    file_kind: str = ""                  # "full file" | "file skeleton" | ""
    file_text: str = ""
    headers: list[CodeBlock] = field(default_factory=list)
    callees: list[CodeBlock] = field(default_factory=list)
    callers: list[CodeBlock] = field(default_factory=list)

    def all_text(self) -> str:
        """Everything the model was shown (for quote verification)."""
        parts = [self.file_text]
        for blocks in (self.headers, self.callees, self.callers):
            parts.extend(b.code for b in blocks)
        return "\n".join(parts)

    def is_empty(self) -> bool:
        return not (self.file_text or self.headers or self.callees or self.callers)


class ContextBuilder:
    def __init__(self, db: sqlite3.Connection, G: nx.DiGraph, repo_root: str):
        self.db = db
        self.G = G
        self.repo_root = repo_root
        self._file_cache: dict[str, Optional[str]] = {}
        self._path_by_basename: Optional[dict[str, list[str]]] = None

    # ── Public ───────────────────────────────────────────────

    def for_function(self, func_id: int, budget_tokens: int) -> Optional[FunctionContext]:
        """
        Build the context for one function within `budget_tokens`
        (the budget for context only - the caller has already set aside
        room for the function body and the fixed parts of the prompt).
        Returns None if the budget is too small to be worth it.
        """
        if budget_tokens < COMPACT_THRESHOLD:
            return None
        row = self.db.execute(
            """
            SELECT f.id, f.name, f.start_line, f.end_line, f.file_id,
                   fi.path, fi.language
            FROM functions f JOIN files fi ON f.file_id = fi.id
            WHERE f.id = ?
            """,
            (func_id,),
        ).fetchone()
        if row is None:
            return None
        _, name, start, end, file_id, path, language = row

        ctx = FunctionContext()
        carry = 0
        for section, share in _SHARES:
            allowance = int(budget_tokens * share) + carry
            if section == "file":
                used = self._add_file(ctx, file_id, path, start, end, allowance)
            elif section == "headers":
                used = self._add_headers(ctx, path, language, allowance)
            elif section == "callees":
                used = self._add_neighbours(
                    ctx.callees, func_id, name, "callees", allowance)
            else:
                used = self._add_neighbours(
                    ctx.callers, func_id, name, "callers", allowance)
            carry = max(0, allowance - used)
        return None if ctx.is_empty() else ctx

    # ── File / skeleton ──────────────────────────────────────

    def _read(self, rel_path: str) -> Optional[str]:
        if rel_path not in self._file_cache:
            if len(self._file_cache) > 256:
                self._file_cache.clear()
            try:
                with open(os.path.join(self.repo_root, rel_path), 'r',
                          encoding='utf-8', errors='replace') as f:
                    self._file_cache[rel_path] = f.read()
            except OSError:
                self._file_cache[rel_path] = None
        return self._file_cache[rel_path]

    def _add_file(self, ctx: FunctionContext, file_id: int, path: str,
                  start: int, end: int, allowance: int) -> int:
        text = self._read(path)
        if not text:
            return 0
        # The target's own body is shown separately, in full: in the
        # file it would only be paid for twice.
        whole = _elide_lines(text, start, end, TARGET_MARKER)
        if estimate_tokens(whole) <= allowance:
            ctx.file_kind = "full file"
            ctx.file_text = whole
            return estimate_tokens(whole)
        skeleton = self._skeleton(text, file_id, start, end)
        if estimate_tokens(skeleton) > allowance:
            skeleton = _truncate_around(skeleton, allowance, TARGET_MARKER)
        ctx.file_kind = "file skeleton"
        ctx.file_text = skeleton
        return estimate_tokens(skeleton)

    def _skeleton(self, text: str, file_id: int, target_start: int,
                  target_end: int) -> str:
        """
        The file with function bodies elided: what is left is exactly
        the declarations, types, macros and globals. The target function
        is elided too (it is shown separately, in full).
        """
        lines = text.split('\n')
        ranges = self.db.execute(
            "SELECT start_line, end_line, name FROM functions "
            "WHERE file_id = ? ORDER BY start_line, end_line DESC",
            (file_id,),
        ).fetchall()
        out: list[str] = []
        cursor = 1   # next 1-based line not yet emitted
        for start, end, name in ranges:
            if start < cursor:
                continue   # nested inside a function already handled
            out.extend(lines[cursor - 1:start - 1])
            target = (start, end) == (target_start, target_end)
            out.extend(_elided_body(
                lines[start - 1:end], name,
                TARGET_MARKER if target else None))
            cursor = end + 1
        out.extend(lines[cursor - 1:])
        return '\n'.join(out)

    # ── Headers ──────────────────────────────────────────────

    def _resolve_include(self, including_path: str, include: str) -> Optional[str]:
        """Resolve `#include "x.h"` to a repository-relative path."""
        base_dir = os.path.dirname(including_path)
        candidate = os.path.normpath(os.path.join(base_dir, include))
        if not candidate.startswith('..') and os.path.isfile(
                os.path.join(self.repo_root, candidate)):
            return candidate
        if os.path.isfile(os.path.join(self.repo_root, include)):
            return os.path.normpath(include)
        if self._path_by_basename is None:
            self._path_by_basename = {}
            for (p,) in self.db.execute("SELECT path FROM files"):
                self._path_by_basename.setdefault(os.path.basename(p), []).append(p)
        matches = self._path_by_basename.get(os.path.basename(include), [])
        suffix_matches = [m for m in matches if m.endswith(include)]
        if len(suffix_matches) == 1:
            return suffix_matches[0]
        if len(matches) == 1:
            return matches[0]
        return None

    def _add_headers(self, ctx: FunctionContext, path: str, language: str,
                     allowance: int) -> int:
        if language not in ('c', 'cpp'):
            return 0
        text = self._read(path)
        if not text:
            return 0
        stem = os.path.splitext(os.path.basename(path))[0]
        resolved: list[str] = []
        for include in _LOCAL_INCLUDE.findall(text):
            target = self._resolve_include(path, include)
            if target and target != path and target not in resolved:
                resolved.append(target)
        # The header that belongs to this file first, then smaller first.
        resolved.sort(key=lambda p: (
            os.path.splitext(os.path.basename(p))[0] != stem,
            len(self._read(p) or ''),
        ))
        used = 0
        for header in resolved:
            body = self._read(header)
            if not body:
                continue
            remaining = allowance - used
            if remaining < 200:
                break
            note = ""
            if estimate_tokens(body) > remaining:
                body = _truncate(body, remaining)
                note = "truncated"
            ctx.headers.append(CodeBlock(title=header, code=body, note=note))
            used += estimate_tokens(body)
        return used

    # ── Callers / callees ────────────────────────────────────

    def _add_neighbours(self, out: list[CodeBlock], func_id: int, func_name: str,
                        direction: str, allowance: int) -> int:
        if func_id not in self.G:
            return 0
        if direction == "callees":
            pairs = [(n, self.G.edges[func_id, n].get('confidence', 0))
                     for n in self.G.successors(func_id)]
        else:
            pairs = [(n, self.G.edges[n, func_id].get('confidence', 0))
                     for n in self.G.predecessors(func_id)]
        if not pairs:
            return 0
        ids = [p[0] for p in pairs]
        confidence = dict(pairs)
        placeholders = ','.join('?' * len(ids))
        rows = self.db.execute(
            f"""
            SELECT f.id, f.name, f.body, f.start_line, f.end_line,
                   f.token_count, fi.path
            FROM functions f JOIN files fi ON f.file_id = fi.id
            WHERE f.id IN ({placeholders})
            """,
            ids,
        ).fetchall()
        # Best-resolved edges first; among equals, small bodies first so
        # more of them fit.
        rows.sort(key=lambda r: (-confidence.get(r[0], 0), r[5]))
        used = 0
        for fid, name, body, start, end, tokens, path in rows:
            remaining = allowance - used
            if remaining < 150:
                break
            note = ""
            if tokens > remaining:
                if direction == "callers":
                    # Calls name a C++ method without its "Class::".
                    body = _window_around(
                        body, func_name.rsplit('::', 1)[-1], remaining)
                    note = "region around the call site"
                else:
                    body = _truncate(body, remaining)
                    note = "truncated"
            out.append(CodeBlock(
                title=f"{name}() - {path}:{start}-{end}", code=body, note=note))
            used += estimate_tokens(body)
        return used


TARGET_MARKER = "TARGET FUNCTION, shown in full below"


def _elided_body(body: list[str], name: str, marker: Optional[str]) -> list[str]:
    """A function's lines with everything after its signature elided."""
    head_len = 1
    for i, ln in enumerate(body[:6]):
        if '{' in ln or ln.rstrip().endswith(':'):
            head_len = i + 1
            break
    elided = len(body) - head_len
    if elided <= 0:
        return body
    note = marker or f"{elided} lines elided"
    return body[:head_len] + [f"    /* ... {name}: {note} ... */"]


def _elide_lines(text: str, start: int, end: int, marker: str) -> str:
    """`text` with the body of the function on lines start-end elided."""
    lines = text.split('\n')
    if not (1 <= start <= end <= len(lines)):
        return text
    return '\n'.join(lines[:start - 1]
                     + _elided_body(lines[start - 1:end], "", marker)
                     + lines[end:])


def _truncate_around(text: str, max_tokens: int, marker: str) -> str:
    """
    Cut `text` to `max_tokens`, keeping the top of the file (includes,
    types, macros) and the region around the line containing `marker`
    (the target's neighbours: its static tables, the helpers next to
    it). Plain truncation kept only the top, which in a large file
    never reaches the target.
    """
    limit = max(0, max_tokens * 4 - 120)
    if len(text) <= limit:
        return text
    lines = text.split('\n')
    hit = next((i for i, ln in enumerate(lines) if marker in ln), None)
    if hit is None or sum(len(ln) + 1 for ln in lines[:hit + 1]) <= limit:
        return _truncate(text, max_tokens)
    head: list[str] = []
    size = 0
    for ln in lines:
        if size + len(ln) + 1 > limit * 0.4:
            break
        head.append(ln)
        size += len(ln) + 1
    lo = hi = hit
    size += len(lines[hit]) + 1
    while size < limit and (lo > len(head) or hi < len(lines) - 1):
        grew = False
        if lo > len(head) and size + len(lines[lo - 1]) + 1 <= limit:
            lo -= 1
            size += len(lines[lo]) + 1
            grew = True
        if hi < len(lines) - 1 and size + len(lines[hi + 1]) + 1 <= limit:
            hi += 1
            size += len(lines[hi]) + 1
            grew = True
        if not grew:
            break
    parts = head
    if lo > len(head):
        parts = parts + [f"/* ... {lo - len(head)} lines omitted ... */"]
    parts = parts + lines[lo:hi + 1]
    if hi < len(lines) - 1:
        parts.append("/* ... truncated ... */")
    return '\n'.join(parts)


def _truncate(text: str, max_tokens: int) -> str:
    limit = max(0, max_tokens * 4 - 40)
    if len(text) <= limit:
        return text
    cut = text.rfind('\n', 0, limit)
    return text[:cut if cut > 0 else limit] + "\n/* ... truncated ... */"


def _window_around(body: str, needle: str, max_tokens: int) -> str:
    """The part of `body` centred on the first call to `needle`."""
    lines = body.split('\n')
    hit = next(
        (i for i, ln in enumerate(lines)
         if re.search(r'\b' + re.escape(needle) + r'\s*\(', ln)),
        0,
    )
    budget_chars = max_tokens * 4 - 80
    lo = hi = hit
    size = len(lines[hit])
    while size < budget_chars and (lo > 0 or hi < len(lines) - 1):
        if lo > 0:
            lo -= 1
            size += len(lines[lo]) + 1
        if hi < len(lines) - 1 and size < budget_chars:
            hi += 1
            size += len(lines[hi]) + 1
    head = lines[0] if lo > 0 else None
    parts = []
    if head is not None:
        parts += [head, "    /* ... */"]
    parts += lines[lo:hi + 1]
    if hi < len(lines) - 1:
        parts.append("    /* ... */")
    return '\n'.join(parts)
