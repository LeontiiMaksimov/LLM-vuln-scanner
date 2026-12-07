"""
sanitizer.py - Read ASan / UBSan / libFuzzer crash reports.

Turns the text a crashing fuzz target prints into:
    * a bug type and the faulting stack           (parse_report)
    * the first frame that is in *target* code     (classify_frames)
    * a stack hash for de-duplication              (stack_hash)
    * a CWE and a default severity                 (classify)
    * a deterministic harness-fault verdict where
      the stack alone settles it                   (rule_triage)

Nothing here needs a model. A model is consulted only for what a stack
trace cannot tell: whether a harness that crashed *inside target code*
called that code the way real callers do (see lane.py).
"""

from __future__ import annotations
import hashlib
import os
import re
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Frame:
    index: int
    function: str
    file: str = ""        # source path, when symbolized
    line: int = 0
    module: str = ""      # binary/library, when not symbolized
    origin: str = ""      # "target" | "harness" | "runtime" | "unknown"

    def as_dict(self) -> dict:
        return {"function": self.function, "file": self.file,
                "line": self.line, "origin": self.origin}


@dataclass
class SanitizerReport:
    tool: str = ""            # AddressSanitizer | UndefinedBehaviorSanitizer | libFuzzer | ...
    bug_type: str = ""        # heap-buffer-overflow, SEGV, timeout, ...
    access: str = ""          # READ | WRITE
    summary: str = ""
    frames: list[Frame] = field(default_factory=list)
    raw: str = ""

    @property
    def crashed(self) -> bool:
        return bool(self.bug_type)

    def target_frames(self) -> list[Frame]:
        return [f for f in self.frames if f.origin == "target"]

    def top_target_frame(self) -> Optional[Frame]:
        frames = self.target_frames()
        return frames[0] if frames else None

    def is_symbolized(self) -> bool:
        return any(f.file for f in self.frames)


# ─── Parsing ─────────────────────────────────────────────────

_ERROR_LINE = re.compile(
    r'==\d+==\s*ERROR:\s*(?P<tool>\w+):\s*(?P<what>.*)$'
)
_UBSAN_LINE = re.compile(
    r'^(?P<loc>\S+?:\d+(?::\d+)?):\s*runtime error:\s*(?P<what>.*)$'
)
_ACCESS_LINE = re.compile(r'^(READ|WRITE) of size \d+')
_FRAME_START = re.compile(r'^\s*#(?P<index>\d+)\s+0x[0-9a-fA-F]+\s+(?:in\s+)?(?P<rest>.*)$')
_SUMMARY_LINE = re.compile(r'^SUMMARY:\s*(?P<tool>\w+):\s*(?P<rest>.*)$')
_BUILD_ID = re.compile(r'\s*\(BuildId: [0-9a-fA-F]+\)\s*$')
_LOCATION = re.compile(r'^(?P<file>.+?):(?P<line>\d+)(?::\d+)?$')

# UBSan message -> short stable bug type.
_UBSAN_KINDS = (
    # Order matters: the first needle found wins, so the specific
    # phrases come before the generic "index" / "null pointer" ones
    # ("pointer index expression ..." is pointer arithmetic overflow, not
    # an array index; "applying non-zero offset 8 to null pointer" too).
    ("pointer index expression", "pointer-overflow"),
    ("applying non-zero offset", "pointer-overflow"),
    ("applying zero offset to null pointer", "pointer-overflow"),
    ("signed integer overflow", "signed-integer-overflow"),
    ("unsigned integer overflow", "unsigned-integer-overflow"),
    ("division by zero", "integer-divide-by-zero"),
    ("shift exponent", "invalid-shift"),
    ("left shift of", "invalid-shift"),
    ("index", "index-out-of-bounds"),
    ("out of bounds", "index-out-of-bounds"),
    ("null pointer", "null-pointer-use"),
    ("misaligned address", "misaligned-pointer-use"),
    ("variable length array", "vla-bound"),
    ("execution reached", "unreachable-or-missing-return"),
    ("load of value", "invalid-value-load"),
)


def _parse_frame(index: int, rest: str) -> Frame:
    rest = _BUILD_ID.sub('', rest.strip())
    # Unsymbolized: "func (/path/to/module+0x1234)" or "(/path+0x1234)"
    if rest.endswith(')') and '+0x' in rest:
        cut = rest.rfind(' (')
        if cut == -1 and rest.startswith('('):
            return Frame(index, "", module=rest[1:rest.rfind('+0x')])
        if cut != -1:
            module = rest[cut + 2:rest.rfind('+0x')]
            return Frame(index, rest[:cut].strip(), module=module)
    # Symbolized: "func /path/file.c:12:3" - the function name may itself
    # contain spaces (C++ signatures), the location never does.
    cut = rest.rfind(' ')
    if cut != -1:
        m = _LOCATION.match(rest[cut + 1:])
        if m:
            return Frame(index, rest[:cut].strip(), file=m.group('file'),
                         line=int(m.group('line')))
    return Frame(index, rest)


def parse_report(output: str, exit_code: int = 1) -> SanitizerReport:
    """
    Parse the error that ended a fuzz target's run.

    Which error "ended the run" matters, because UBSan checks that are
    not fatal (see build.FATAL_UBSAN_CHECKS) print a report and carry
    on:
      1. an ASan-style "==PID==ERROR: <Sanitizer>:" line, if any;
      2. else a libFuzzer error (timeout, out-of-memory, deadly signal);
      3. else, only if the process exited non-zero, the LAST UBSan
         "runtime error" - the fatal one is the one it died on.

    Returns a report with an empty bug_type when the run did not fail.
    """
    report = SanitizerReport(raw=output)
    lines = output.splitlines()
    start = None

    fuzzer_error = None
    for i, line in enumerate(lines):
        m = _ERROR_LINE.search(line)
        if not m:
            continue
        if m.group('tool') == 'libFuzzer':
            if fuzzer_error is None:
                fuzzer_error = (i, m)
            continue
        report.tool = m.group('tool')
        what = m.group('what').strip()
        # "heap-buffer-overflow on address ...", "SEGV on unknown address
        # ...", "attempting double-free on ..."
        if what.startswith('attempting '):
            what = what[len('attempting '):]
        if report.tool == 'LeakSanitizer' or what.startswith('detected memory leaks'):
            # "LeakSanitizer: detected memory leaks": a leak, not a fault.
            report.bug_type = 'memory-leak'
        elif 'out of memory' in what or what.startswith('allocator is out of'):
            # "AddressSanitizer: out of memory: allocator is trying to
            # allocate 0x... bytes" - resource exhaustion, not corruption.
            report.bug_type = 'out-of-memory'
        else:
            report.bug_type = re.split(r'[ :(]', what, maxsplit=1)[0] or what
        start = i
        break

    if start is None and fuzzer_error is not None:
        start, m = fuzzer_error
        report.tool = 'libFuzzer'
        what = m.group('what').strip()
        # "timeout after 12 seconds", "out-of-memory (used: ...)",
        # "deadly signal", "fuzz target exited"
        if what.startswith('deadly signal'):
            report.bug_type = 'deadly-signal'
        elif what.startswith('fuzz target exited'):
            report.bug_type = 'unexpected-exit'
        elif what.startswith('file size exceeded'):
            # SIGXFSZ: the target wrote (or truncated a file to) more
            # than the sandbox's file-size limit - openssh-portable's
            # sftp-server harness does real file operations with fuzzed
            # names and sizes. The limit, not a memory-safety fault.
            report.bug_type = 'file-size-exceeded'
        else:
            report.bug_type = re.split(r'[ (]', what, maxsplit=1)[0] or what

    if start is None and exit_code != 0:
        for i in range(len(lines) - 1, -1, -1):
            m = _UBSAN_LINE.match(lines[i].strip())
            if m:
                report.tool = 'UndefinedBehaviorSanitizer'
                message = m.group('what')
                report.bug_type = next(
                    (kind for needle, kind in _UBSAN_KINDS if needle in message),
                    'undefined-behavior',
                )
                report.summary = (
                    f"UndefinedBehaviorSanitizer: {message} at {m.group('loc')}")
                start = i
                break

    if start is None:
        return report

    # The fault stack is the first block of "#N" lines after the error.
    in_stack = False
    for line in lines[start + 1:]:
        stripped = line.strip()
        if not report.access:
            m = _ACCESS_LINE.match(stripped)
            if m:
                report.access = m.group(1)
        m = _FRAME_START.match(line)
        if m:
            in_stack = True
            report.frames.append(
                _parse_frame(int(m.group('index')), m.group('rest')))
        elif in_stack:
            break

    if not report.summary:
        for line in lines[start:]:
            m = _SUMMARY_LINE.match(line.strip())
            if m:
                report.summary = f"{m.group('tool')}: {m.group('rest').strip()}"
                break
    if not report.summary:
        report.summary = f"{report.tool}: {report.bug_type}"

    # A UBSan report without a stack (print_stacktrace off) still has a
    # location in its first line.
    if not report.frames and report.tool == 'UndefinedBehaviorSanitizer':
        m = _UBSAN_LINE.match(lines[start].strip())
        loc = _LOCATION.match(m.group('loc')) if m else None
        if loc:
            report.frames.append(Frame(0, "", file=loc.group('file'),
                                       line=int(loc.group('line'))))
    return report


# ─── Frame classification ────────────────────────────────────

_RUNTIME_FUNCTION = re.compile(
    r'^(__asan|__interceptor_|__sanitizer|__ubsan|__msan|__lsan|__tsan|'
    r'__sancov|__libc_|_start$|fuzzer::|__GI_|__restore_rt|'
    r'operator new|operator delete)'
)
_RUNTIME_PATH = re.compile(
    r'(compiler-rt|/sanitizer_common/|/asan/|/ubsan/|/fuzzer/Fuzzer|'
    r'libFuzzer|/glibc|/sysdeps/|/libio/|/csu/|/nptl/|/usr/include/|'
    r'/usr/lib/|^/lib/|^/lib64/|/lib/gcc/|/c\+\+/|libc\.so|libstdc\+\+)'
)


def classify_frames(
    report: SanitizerReport,
    target_roots: list[str],
    harness_paths: list[str],
) -> None:
    """
    Label every frame's origin in place.

    target_roots:  directories whose files are the code under test (the
                   repository, and the build copy in recipe mode)
    harness_paths: the harness source file(s); these win over
                   target_roots, since an in-repo harness lives inside
                   the repository
    """
    roots = [os.path.realpath(r).rstrip('/') + '/' for r in target_roots if r]
    harness = {os.path.realpath(p) for p in harness_paths if p}
    for frame in report.frames:
        if frame.function == 'LLVMFuzzerTestOneInput':
            frame.origin = "harness"
            continue
        if _RUNTIME_FUNCTION.match(frame.function or ''):
            frame.origin = "runtime"
            continue
        if not frame.file:
            frame.origin = "unknown" if not frame.module or \
                not _RUNTIME_PATH.search(frame.module) else "runtime"
            continue
        if not os.path.isabs(frame.file):
            # Our own builds always record absolute paths; a relative one
            # comes from a prebuilt library (libc's "csu/../csu/...").
            frame.origin = "runtime" if _RUNTIME_PATH.search('/' + frame.file) \
                else "unknown"
            continue
        real = os.path.realpath(frame.file)
        if real in harness:
            frame.origin = "harness"
        elif _RUNTIME_PATH.search(frame.file):
            frame.origin = "runtime"
        elif any(real.startswith(root) for root in roots):
            frame.origin = "target"
        else:
            frame.origin = "unknown"


def relative_frame_file(frame: Frame, target_roots: list[str]) -> str:
    """The frame's file relative to whichever target root contains it."""
    real = os.path.realpath(frame.file) if frame.file else ""
    for root in target_roots:
        prefix = os.path.realpath(root).rstrip('/') + '/'
        if real.startswith(prefix):
            return real[len(prefix):]
    return frame.file


# ─── De-duplication ──────────────────────────────────────────

# Bug types that describe the same defect seen through a different lens.
_TYPE_CLASS = {
    'heap-buffer-overflow': 'overflow', 'stack-buffer-overflow': 'overflow',
    'global-buffer-overflow': 'overflow', 'dynamic-stack-buffer-overflow': 'overflow',
    'stack-buffer-underflow': 'overflow', 'container-overflow': 'overflow',
    'index-out-of-bounds': 'overflow', 'negative-size-param': 'overflow',
    'heap-use-after-free': 'lifetime', 'double-free': 'lifetime',
    'stack-use-after-return': 'lifetime', 'stack-use-after-scope': 'lifetime',
    'bad-free': 'lifetime', 'alloc-dealloc-mismatch': 'lifetime',
}


def stack_hash(report: SanitizerReport, depth: int = 3) -> str:
    """
    Identity of a crash: bug class plus the top `depth` frames in target
    code (function name and file name; no line numbers or addresses, so
    recompiles and neighbouring statements hash alike).

    Harness frames below the first target frame (the harness's call into
    the target) do not count: with them, a shallow bug reached through
    two harnesses (every generated one has an LLVMFuzzerTestOneInput in
    a harness.c) hashed differently per harness, and each copy was
    reproduced, minimised and triaged again. A same-stack crash through
    another harness is still re-examined where that can change the
    verdict (see FuzzLane._is_duplicate_stack). Harness frames above
    the target, where the fault is in harness code the target called
    back, still count. Falls back to whatever frames exist.
    """
    frames = [f for f in report.frames if f.origin in ("target", "harness")]
    first_target = next(
        (i for i, f in enumerate(frames) if f.origin == "target"), None)
    if first_target is not None:
        frames = frames[:first_target] + [
            f for f in frames[first_target:] if f.origin == "target"]
    if not frames:
        frames = [f for f in report.frames if f.origin != "runtime"] or report.frames
    parts = [_TYPE_CLASS.get(report.bug_type, report.bug_type)]
    for frame in frames[:depth]:
        parts.append(f"{frame.function}@{os.path.basename(frame.file or frame.module)}")
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:16]


# ─── Classification ──────────────────────────────────────────

# bug type -> (CWE for WRITE or unknown access, CWE for READ, severity WRITE, severity READ)
_MEMORY_TYPES = {
    'heap-buffer-overflow': ('CWE-122', 'CWE-125', 'CRITICAL', 'HIGH'),
    'stack-buffer-overflow': ('CWE-121', 'CWE-125', 'CRITICAL', 'HIGH'),
    'dynamic-stack-buffer-overflow': ('CWE-121', 'CWE-125', 'CRITICAL', 'HIGH'),
    'global-buffer-overflow': ('CWE-787', 'CWE-125', 'HIGH', 'HIGH'),
    'stack-buffer-underflow': ('CWE-124', 'CWE-127', 'CRITICAL', 'HIGH'),
    'container-overflow': ('CWE-787', 'CWE-125', 'HIGH', 'MEDIUM'),
    'heap-use-after-free': ('CWE-416', 'CWE-416', 'CRITICAL', 'HIGH'),
    'stack-use-after-return': ('CWE-562', 'CWE-562', 'HIGH', 'HIGH'),
    'stack-use-after-scope': ('CWE-562', 'CWE-562', 'HIGH', 'HIGH'),
    'double-free': ('CWE-415', 'CWE-415', 'HIGH', 'HIGH'),
    'bad-free': ('CWE-763', 'CWE-763', 'HIGH', 'HIGH'),
    'alloc-dealloc-mismatch': ('CWE-762', 'CWE-762', 'MEDIUM', 'MEDIUM'),
    'negative-size-param': ('CWE-787', 'CWE-125', 'HIGH', 'HIGH'),
    'memcpy-param-overlap': ('CWE-475', 'CWE-475', 'MEDIUM', 'MEDIUM'),
    'strcpy-param-overlap': ('CWE-475', 'CWE-475', 'MEDIUM', 'MEDIUM'),
    'unknown-crash': ('CWE-119', 'CWE-119', 'HIGH', 'MEDIUM'),
}
_OTHER_TYPES = {
    'SEGV': ('CWE-476', 'MEDIUM'),
    'FPE': ('CWE-369', 'MEDIUM'),
    'ABRT': ('CWE-617', 'LOW'),
    'BUS': ('CWE-119', 'MEDIUM'),
    'ILL': ('CWE-119', 'MEDIUM'),
    'stack-overflow': ('CWE-674', 'MEDIUM'),
    'allocation-size-too-big': ('CWE-789', 'MEDIUM'),
    'calloc-overflow': ('CWE-190', 'MEDIUM'),
    'requested': ('CWE-789', 'MEDIUM'),
    'deadly-signal': ('CWE-617', 'LOW'),
    'unexpected-exit': ('CWE-705', 'LOW'),
    'file-size-exceeded': ('CWE-400', 'LOW'),
    'timeout': ('CWE-835', 'LOW'),
    'out-of-memory': ('CWE-789', 'LOW'),
    'memory-leak': ('CWE-401', 'LOW'),
    'signed-integer-overflow': ('CWE-190', 'LOW'),
    'unsigned-integer-overflow': ('CWE-190', 'LOW'),
    'integer-divide-by-zero': ('CWE-369', 'MEDIUM'),
    'invalid-shift': ('CWE-1335', 'LOW'),
    'index-out-of-bounds': ('CWE-129', 'HIGH'),
    'null-pointer-use': ('CWE-476', 'MEDIUM'),
    'misaligned-pointer-use': ('CWE-704', 'LOW'),
    'vla-bound': ('CWE-789', 'MEDIUM'),
    'pointer-overflow': ('CWE-823', 'MEDIUM'),
    'invalid-value-load': ('CWE-843', 'LOW'),
    'unreachable-or-missing-return': ('CWE-758', 'LOW'),
    'undefined-behavior': ('CWE-758', 'LOW'),
}

# Resource-exhaustion results; reported only on request
# (fuzzing.report_timeouts_and_ooms).
RESOURCE_BUG_TYPES = ('timeout', 'out-of-memory', 'file-size-exceeded')

# Results that are real and reproducible but are not memory corruption:
# even when reported they never reach the crash_reproduced tier, never
# raise the tier of an LLM finding about memory safety, and are not
# minimised as crashes. A target that calls exit() (OpenSSH's fatal())
# is one: worth a look, not a reproduced memory-safety crash.
NON_FAULT_BUG_TYPES = RESOURCE_BUG_TYPES + ('memory-leak', 'unexpected-exit')


def classify(report: SanitizerReport) -> tuple[str, str]:
    """(CWE id, default severity) for a parsed report."""
    entry = _MEMORY_TYPES.get(report.bug_type)
    if entry:
        if report.access == 'READ':
            return entry[1], entry[3]
        return entry[0], entry[2]
    if report.bug_type == 'SEGV' and report.access == 'WRITE':
        return 'CWE-787', 'HIGH'
    return _OTHER_TYPES.get(report.bug_type, ('CWE-119', 'MEDIUM'))


def describe(report: SanitizerReport) -> str:
    """One deterministic sentence, for when no model explains the crash."""
    access = f" ({report.access.lower()})" if report.access else ""
    top = report.top_target_frame()
    where = (
        f" in {top.function or '?'}() at {os.path.basename(top.file)}:{top.line}"
        if top else ""
    )
    return f"{report.tool} reported {report.bug_type}{access}{where}."


# ─── Deterministic harness-fault rules ───────────────────────

def rule_triage(report: SanitizerReport) -> Optional[tuple[str, str, str]]:
    """
    Verdicts a stack trace settles on its own.

    Returns (verdict, rule name, explanation) or None when the stack is
    not enough and the harness has to be reviewed.

    Requires classify_frames() to have run. Never concludes anything
    from an unsymbolized stack.
    """
    if not report.is_symbolized():
        return None
    relevant = [f for f in report.frames if f.origin in ("target", "harness")]
    if not relevant:
        # Symbolized, yet nothing from target or harness: a fault with
        # only runtime/libc frames carries no information about either.
        return None
    first_harness = next(
        (i for i, f in enumerate(report.frames) if f.origin == "harness"), None)
    if first_harness is not None and any(
            f.origin == "unknown" for f in report.frames[:first_harness]):
        # Frames above the harness that could not be attributed (a
        # relative debug path from a project build, an unsymbolised
        # library): they may well be target code. Not provable either way.
        return None
    if not any(f.origin == "target" for f in relevant):
        return (
            "harness_bug", "no_target_frame",
            "No frame of the faulting stack is in target code: the fault "
            "is in the harness or in a library call the harness made "
            "directly.",
        )
    if relevant[0].origin == "harness":
        return (
            "harness_bug", "fault_in_harness",
            f"The faulting statement is in the harness itself "
            f"({os.path.basename(relevant[0].file)}:{relevant[0].line}), "
            f"not in target code.",
        )
    return None
