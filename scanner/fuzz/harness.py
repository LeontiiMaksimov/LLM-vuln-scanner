"""
harness.py - Where fuzz harnesses, seeds and dictionaries come from.

Three sources of harnesses, in order of how likely they are to build and
to be valid:

    1. EXISTING: files in the repository that already define
       LLVMFuzzerTestOneInput (OSS-Fuzz style). Written by people who
       know the API; reused as they are.
    2. GENERATED: the model writes one for a high-risk function chosen
       by `pick_candidates`.
    3. HYPOTHESIS: the model writes one aimed at a specific finding.

This module is the model-free part: discovery, candidate selection, and
turning the model's reply (two fenced blocks, see HARNESS_WRITER) into
bytes on disk. Talking to the model happens in lane.py.
"""

from __future__ import annotations
import json
import os
import re
import sqlite3
from dataclasses import dataclass, field
from typing import Optional

from scanner.callgraph import BUFFER_PARAMS_PATTERN, PARSER_NAME_PATTERN


C_EXTENSIONS = ('.c',)
CPP_EXTENSIONS = ('.cc', '.cpp', '.cxx', '.c++')
SOURCE_EXTENSIONS = C_EXTENSIONS + CPP_EXTENSIONS

_ENTRY_POINT = re.compile(r'\bLLVMFuzzerTestOneInput\s*\(')
# A definition, not a declaration or a call: a standalone driver that
# declares the entry point and calls it from main() (c-ares's
# test/ares-fuzz.c, AFL drivers) is not a harness.
_ENTRY_POINT_DEFINITION = re.compile(
    r'\bLLVMFuzzerTestOneInput\s*\([^;{}()]*\)\s*(?:noexcept\s*)?\{')
_SOURCE_INCLUDE = re.compile(
    r'^\s*#\s*include\s*"([^"]+\.(?:c|cc|cpp|cxx))"', re.MULTILINE)

# Directories never worth walking for harnesses or sample inputs.
_ALWAYS_SKIP = {'.git', '.hg', '.svn', 'node_modules', '__pycache__'}


# ─── Existing harnesses ──────────────────────────────────────

@dataclass
class ExistingHarness:
    path: str                      # repository-relative
    language: str                  # "c" | "cpp"
    seed_dirs: list[str] = field(default_factory=list)   # absolute
    dict_files: list[str] = field(default_factory=list)  # absolute


def discover_existing_harnesses(repo_root: str, limit: int = 200) -> list[ExistingHarness]:
    """
    Find LLVMFuzzerTestOneInput definitions anywhere in the repository,
    including test and fuzz directories that the analysis passes skip.

    Seed corpora and dictionaries are picked up by the OSS-Fuzz naming
    conventions: `<name>_seed_corpus/`, `corpus/<name>/`, a sibling
    `corpus/` or `seeds/` directory, `<name>.dict`.
    """
    found: list[ExistingHarness] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in _ALWAYS_SKIP)
        for filename in sorted(filenames):
            ext = os.path.splitext(filename)[1].lower()
            if ext not in SOURCE_EXTENSIONS:
                continue
            full = os.path.join(dirpath, filename)
            try:
                if os.path.getsize(full) > 1_000_000:
                    continue
                with open(full, 'r', encoding='utf-8', errors='replace') as f:
                    text = f.read()
            except OSError:
                continue
            if not _ENTRY_POINT_DEFINITION.search(text):
                continue
            seed_dirs, dict_files = harness_assets(full)
            found.append(ExistingHarness(
                path=os.path.relpath(full, repo_root).replace(os.sep, '/'),
                language='c' if ext in C_EXTENSIONS else 'cpp',
                seed_dirs=seed_dirs, dict_files=dict_files,
            ))
            if len(found) >= limit:
                return found
    return found


def harness_assets(harness_path: str) -> tuple[list[str], list[str]]:
    """Seed directories and dictionary files that belong to a harness file."""
    dirpath = os.path.dirname(harness_path)
    stem = os.path.splitext(os.path.basename(harness_path))[0]
    seed_dirs = [
        candidate for candidate in (
            os.path.join(dirpath, f"{stem}_seed_corpus"),
            os.path.join(dirpath, "corpus", stem),
            os.path.join(dirpath, f"{stem}_corpus"),
            os.path.join(dirpath, "corpus"),
            os.path.join(dirpath, "seeds"),
            os.path.join(dirpath, "seed_corpus"),
        ) if os.path.isdir(candidate)
    ]
    specific = os.path.join(dirpath, f"{stem}.dict")
    if os.path.isfile(specific):
        dict_files = [specific]
    else:
        try:
            dict_files = sorted(
                os.path.join(dirpath, name) for name in os.listdir(dirpath)
                if name.endswith('.dict'))
        except OSError:
            dict_files = []
    return seed_dirs, dict_files


def included_sources(harness_text: str) -> list[str]:
    """Source files a harness pulls in with #include "x.c"."""
    return _SOURCE_INCLUDE.findall(harness_text)


# ─── Candidate selection for generated harnesses ─────────────

# A parameter that is a buffer object the harness can fill from the
# fuzz input: OpenSSH's struct sshbuf *, OpenBSD's struct ibuf *,
# c-ares's ares_buf_t *, ...
BUFFER_OBJECT_PARAM = re.compile(
    r'\b(?:struct\s+)?\w*(?:buf|buffer)\w*\s*\*', re.IGNORECASE)
# Something a harness can make out of raw bytes: a string, a byte
# pointer, a buffer object, a stream.
_BYTES_PARAM = re.compile(
    r'\b(?:char|u_char|uchar|uint8_t|unsigned\s+char|byte|u8|void)\s*(?:const\s*)?\*'
    r'|\bFILE\s*\*|std::(?:string|vector|span)|string_view', re.IGNORECASE)


def harness_calls(paths: list[str]) -> set[str]:
    """Names of the functions the given harness files call directly."""
    names: set[str] = set()
    for path in paths:
        try:
            with open(path, 'r', encoding='utf-8', errors='replace') as f:
                text = f.read(1_000_000)
        except OSError:
            continue
        names.update(re.findall(r'\b([A-Za-z_]\w*)\s*\(', text))
    return names


def pick_candidates(db: sqlite3.Connection, limit: int,
                    per_file: int = 2,
                    covered: Optional[set[str]] = None) -> list[tuple[int, float]]:
    """
    Choose the functions worth writing a harness for.

    Returns [(function_id, score)], best first. A candidate must look
    drivable from raw bytes: it takes a (buffer, length) pair, or its
    name says it parses/decodes something. Among those the analysis
    priority (attack-surface reachability, dangerous APIs, recency, ...)
    decides. At most `per_file` per source file, so that twenty targets
    cover twenty parsers rather than one file's helpers.

    A buffer object parameter (struct sshbuf *, ares_buf_t *) counts as
    a buffer. A function chosen for its name alone must at least take
    something bytes can be turned into (a string, a byte pointer, a
    stream): on openssh-portable `process_sign_request2(SocketEntry *e)`
    and `sftp_upload` ("load") were picked before any key-blob parser.
    covered: names the project's own harnesses already call; those
    functions are fuzzed already and are not picked again.
    """
    rows = db.execute(
        """
        SELECT f.id, f.name, f.params, f.class_name, f.priority,
               f.token_count, fi.path, fi.language
        FROM functions f JOIN files fi ON f.file_id = fi.id
        WHERE fi.language IN ('c', 'cpp')
          AND fi.is_test = 0 AND fi.is_generated = 0
          AND f.token_count >= 30
          AND f.name NOT IN ('main', '<anonymous>', 'LLVMFuzzerTestOneInput')
        """
    ).fetchall()
    scored: list[tuple[float, int, str]] = []
    for fid, name, params, class_name, priority, tokens, path, language in rows:
        if path.endswith(('.h', '.hpp', '.hh', '.hxx')):
            continue
        bare_name = (name or '').rsplit('::', 1)[-1]
        if covered and (name in covered or bare_name in covered):
            continue
        takes_buffer = bool(BUFFER_PARAMS_PATTERN.search(params or '')
                            or BUFFER_OBJECT_PARAM.search(params or ''))
        parser_name = bool(PARSER_NAME_PATTERN.search(name or ''))
        if not (takes_buffer or parser_name):
            continue
        if not takes_buffer and not _BYTES_PARAM.search(params or ''):
            continue
        score = float(priority or 0)
        score += 30 if takes_buffer else 0
        score += 15 if parser_name else 0
        if class_name:
            score -= 10      # needs an object: harder to drive correctly
        scored.append((score, fid, path))
    scored.sort(key=lambda item: (-item[0], item[1]))
    chosen: list[tuple[int, float]] = []
    per_file_count: dict[str, int] = {}
    for score, fid, path in scored:
        if per_file_count.get(path, 0) >= per_file:
            continue
        per_file_count[path] = per_file_count.get(path, 0) + 1
        chosen.append((fid, score))
        if len(chosen) >= limit:
            break
    return chosen


# ─── Parsing the model's harness reply ───────────────────────

@dataclass
class HarnessProposal:
    source: str
    language: str = "c"
    includes_sources: list[str] = field(default_factory=list)
    extra_sources: list[str] = field(default_factory=list)
    seeds: list[bytes] = field(default_factory=list)
    dictionary: list[bytes] = field(default_factory=list)
    notes: str = ""


_FENCE = re.compile(r'```([A-Za-z0-9_+-]*)[ \t]*\r?\n(.*?)```', re.DOTALL)
_CODE_LANGS = {'c': 'c', 'h': 'c', 'cpp': 'cpp', 'c++': 'cpp', 'cc': 'cpp',
               'cxx': 'cpp'}


def parse_harness_response(text: str, default_language: str = "c") -> Optional[HarnessProposal]:
    """
    Extract the harness source and its metadata from a model reply.

    Lenient by design: the source is the fenced block that defines
    LLVMFuzzerTestOneInput (whatever its label), the metadata is the
    first block that parses as a JSON object. Returns None if no
    harness can be found.
    """
    if not text:
        return None
    source = None
    language = default_language
    meta: dict = {}
    for label, body in _FENCE.findall(text):
        label = label.lower()
        if source is None and _ENTRY_POINT.search(body) and label != 'json':
            source = body.strip() + "\n"
            language = _CODE_LANGS.get(label, default_language)
            continue
        if not meta and (label == 'json' or body.lstrip().startswith('{')):
            try:
                parsed = json.loads(body)
                if isinstance(parsed, dict):
                    meta = parsed
            except json.JSONDecodeError:
                pass
    if source is None:
        # No fences at all: accept a bare source file.
        if _ENTRY_POINT.search(text) and '```' not in text:
            source = text.strip() + "\n"
        else:
            return None

    if str(meta.get('language', '')).lower() in _CODE_LANGS:
        language = _CODE_LANGS[str(meta['language']).lower()]
    if 'extern "C"' in source or re.search(r'#\s*include\s*<(c\w+|string|vector|memory)>', source):
        language = 'cpp'

    declared = _string_list(meta.get('includes_sources'))
    for path in included_sources(source):
        if path not in declared:
            declared.append(path)

    return HarnessProposal(
        source=source,
        language=language,
        includes_sources=declared,
        extra_sources=_string_list(meta.get('extra_sources')),
        seeds=[decode_token(s) for s in _string_list(meta.get('seeds'))][:32],
        dictionary=[t for t in (decode_token(s) for s in
                                _string_list(meta.get('dictionary'))) if t][:128],
        notes=str(meta.get('notes') or '')[:500],
    )


def _string_list(value) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(v) for v in value if isinstance(v, (str, int, float))]


_C_ESCAPE = re.compile(
    rb'\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|[abfnrtv\\\'"?])')
_SIMPLE_ESCAPES = {b'a': b'\a', b'b': b'\b', b'f': b'\f', b'n': b'\n',
                   b'r': b'\r', b't': b'\t', b'v': b'\v', b'\\': b'\\',
                   b"'": b"'", b'"': b'"', b'?': b'?'}


def decode_token(text: str) -> bytes:
    """
    Decode a seed or dictionary entry from the model:
        "hex:504b0304"      -> raw bytes
        "GET /\\r\\n\\x00"  -> text with C escapes
    """
    if text.lower().startswith('hex:'):
        digits = re.sub(r'[^0-9a-fA-F]', '', text[4:])
        if len(digits) % 2:
            digits = digits[:-1]
        return bytes.fromhex(digits)

    def replace(match: re.Match) -> bytes:
        body = match.group(1)
        if body[:1] == b'x':
            return bytes([int(body[1:], 16)])
        if body[:1].isdigit():
            return bytes([int(body, 8) & 0xFF])
        return _SIMPLE_ESCAPES[body]

    return _C_ESCAPE.sub(replace, text.encode('utf-8', errors='surrogateescape'))


# ─── Dictionaries and sample inputs ──────────────────────────

_STRING_LITERAL = re.compile(r'"((?:[^"\\\n]|\\.){2,32})"')
_CHAR_COMPARE = re.compile(r"""(?:==|!=|case)\s*'((?:[^'\\]|\\.))'""")
_HEX_CONSTANT = re.compile(r'\b0x([0-9a-fA-F]{4}|[0-9a-fA-F]{8})\b')


def harvest_dictionary(source_text: str, limit: int = 64) -> list[bytes]:
    """
    Dictionary tokens read straight out of the target's source: the
    string literals it compares against and its multi-byte magic
    constants (in both byte orders). This is what gets a fuzzer past
    `if (memcmp(buf, "MAGIC", 5))` without any model involved.
    """
    tokens: list[bytes] = []
    seen: set[bytes] = set()

    def add(token: bytes) -> None:
        if token and token not in seen and len(tokens) < limit:
            seen.add(token)
            tokens.append(token)

    for literal in _STRING_LITERAL.findall(source_text):
        if '%' in literal and len(literal) > 6:
            continue      # format strings are rarely input tokens
        add(decode_token(literal))
    for constant in _HEX_CONSTANT.findall(source_text):
        raw = bytes.fromhex(constant)
        if raw.strip(b'\x00') and raw.strip(b'\xff'):
            add(raw)
            add(raw[::-1])
    return tokens


def write_dictionary(path: str, tokens: list[bytes]) -> int:
    """Write tokens in libFuzzer/AFL dictionary syntax. Returns the count."""
    lines = []
    seen: set[bytes] = set()
    for token in tokens:
        if not token or len(token) > 128 or token in seen:
            continue
        seen.add(token)
        lines.append('"' + ''.join(f'\\x{b:02x}' for b in token) + '"')
    with open(path, 'w') as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))
    return len(lines)


def read_dictionary_files(paths: list[str]) -> list[bytes]:
    """Read tokens back out of existing .dict files (best effort)."""
    tokens: list[bytes] = []
    entry = re.compile(r'^\s*(?:[\w.-]+\s*=\s*)?"((?:[^"\\]|\\.)*)"\s*$')
    for path in paths:
        try:
            with open(path, 'r', encoding='utf-8', errors='replace') as f:
                for line in f:
                    m = entry.match(line)
                    if m:
                        tokens.append(decode_token(m.group(1)))
        except OSError:
            continue
    return tokens


_SAMPLE_DIR = re.compile(
    r'^(corpus|corpora|seeds?|seed_corpus|testdata|test[-_]data|samples?|'
    r'fixtures?|examples?|testcases?|test[-_]vectors?|vectors|'
    # fuzzer inputs kept under their own name (c-ares: test/fuzzinput,
    # test/fuzznames)
    r'fuzz[-_]?(?:inputs?|names|corpus|cases|data|seeds?))$', re.IGNORECASE)
_NOT_A_SAMPLE = SOURCE_EXTENSIONS + (
    '.h', '.hpp', '.py', '.sh', '.md', '.txt', '.cmake', '.mk', '.am',
    '.in', '.o', '.a', '.so', '.yml', '.yaml', '.toml', '.rst', '.java',
    '.go', '.rs', '.js', '.ts',
)


def find_repo_samples(repo_root: str, limit: int = 40,
                      max_bytes: int = 65536) -> list[str]:
    """
    Sample input files shipped with the project (test vectors, example
    documents): files up to `max_bytes` in directories with a
    conventional name. Real inputs are the best seeds there are.
    """
    samples: list[str] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in _ALWAYS_SKIP)
        rel_parts = os.path.relpath(dirpath, repo_root).split(os.sep)
        if not any(_SAMPLE_DIR.match(part) for part in rel_parts):
            continue
        for filename in sorted(filenames):
            if filename.lower().endswith(_NOT_A_SAMPLE) or filename.startswith('.'):
                continue
            full = os.path.join(dirpath, filename)
            try:
                if 0 < os.path.getsize(full) <= max_bytes:
                    samples.append(full)
            except OSError:
                continue
            if len(samples) >= limit:
                return samples
    return samples
