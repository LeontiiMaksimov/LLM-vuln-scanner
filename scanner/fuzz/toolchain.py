"""
toolchain.py - Can this machine fuzz? Decide once, up front, and say why.

The scan must never fail halfway because clang is missing, and must
never silently skip fuzzing either. `detect()` runs the whole chain once
- sandbox, compiler, libFuzzer + sanitizer runtimes, an actual run of a
trivial fuzzer as the user the real jobs will run as - and returns either
"enabled" or the specific reason fuzzing is off and how to fix it.
"""

from __future__ import annotations
import logging
import os
import platform
import shutil
from dataclasses import dataclass, field
from typing import Optional

from scanner.config import FuzzingConfig
from scanner.fuzz.build import COMMON_FLAGS, FATAL_UBSAN_CHECKS
from scanner.fuzz.sandbox import Sandbox


logger = logging.getLogger(__name__)

_PROBE_SOURCE = """\
#include <stddef.h>
#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    (void)data; (void)size;
    return 0;
}
"""


@dataclass
class FuzzCapabilities:
    enabled: bool
    reason: str = ""                       # why not, when disabled
    warnings: list[str] = field(default_factory=list)
    sandbox: Optional[Sandbox] = None
    cc: str = ""
    cxx: str = ""
    symbolizer: str = ""

    def summary(self) -> str:
        if not self.enabled:
            return f"OFF - {self.reason}"
        return (
            f"ON - {self.cc}, sandbox: {self.sandbox.describe()}"
            + ("" if self.symbolizer else "; NO SYMBOLIZER")
        )


def _find_symbolizer() -> str:
    found = shutil.which("llvm-symbolizer")
    if found:
        return found
    for version in range(22, 11, -1):
        found = shutil.which(f"llvm-symbolizer-{version}")
        if found:
            return found
    return ""


async def detect(config: FuzzingConfig, repo_root: str,
                 languages: list[str]) -> FuzzCapabilities:
    """Probe the fuzzing toolchain. Never raises."""
    if config.enabled is False:
        return FuzzCapabilities(False, "fuzzing.enabled is false in the config")

    if platform.system() != "Linux":
        return FuzzCapabilities(
            False, f"the fuzzing lane supports Linux only (this is {platform.system()})")

    if not any(lang in ("c", "cpp") for lang in languages):
        return FuzzCapabilities(
            False, "no C or C++ in target.languages (the only languages the "
                   "fuzzing lane supports so far)")

    cc = shutil.which(config.build.cc)
    if not cc:
        return FuzzCapabilities(
            False, f"compiler {config.build.cc!r} not found. Install clang "
                   f"(Debian/Ubuntu: apt install clang) or set fuzzing.build.cc")
    cxx = shutil.which(config.build.cxx) or ""

    sandbox = Sandbox.detect(config.sandbox)
    if sandbox.unusable_reason:
        return FuzzCapabilities(False, sandbox.unusable_reason)

    # Targets run with a private /tmp; these must stay readable in it.
    sandbox.read_paths = [os.path.abspath(config.scratch_dir),
                          os.path.abspath(repo_root)]

    caps = FuzzCapabilities(True, sandbox=sandbox, cc=cc, cxx=cxx,
                            warnings=list(sandbox.warnings))

    probe_dir = os.path.join(config.scratch_dir, ".probe")
    try:
        sandbox.make_writable_dir(config.scratch_dir)
        sandbox.make_writable_dir(probe_dir)
        with open(os.path.join(probe_dir, "probe.c"), "w") as f:
            f.write(_PROBE_SOURCE)
        sandbox.give(probe_dir)
    except OSError as e:
        return FuzzCapabilities(
            False, f"cannot use fuzzing.scratch_dir {config.scratch_dir}: {e}")

    sanitizers = ",".join(config.build.sanitizers)
    flags = COMMON_FLAGS + [f"-fsanitize=fuzzer,{sanitizers}"]
    if "undefined" in config.build.sanitizers:
        flags.append(f"-fno-sanitize-recover={FATAL_UBSAN_CHECKS}")
    build = await sandbox.run(
        [cc, *flags, "probe.c", "-o", "probe"], cwd=probe_dir, timeout=120,
        address_space_mb=config.sandbox.build_memory_limit_mb,
    )
    if not build.ok:
        first_error = next(
            (ln for ln in build.output.splitlines() if "error" in ln.lower()),
            build.output.strip()[:300],
        )
        if "trampoline" in build.output:
            reason = f"the sandbox could not start the compiler: {first_error}"
        else:
            reason = (
                f"{cc} cannot build a libFuzzer + {sanitizers} binary: "
                f"{first_error.strip()}. The compiler-rt runtime libraries "
                f"are probably missing (Debian/Ubuntu: apt install "
                f"libclang-rt-<version>-dev, e.g. libclang-rt-18-dev)."
            )
        return FuzzCapabilities(False, reason, sandbox=sandbox, cc=cc, cxx=cxx)

    run = await sandbox.run(
        ["./probe", "-runs=20"], cwd=probe_dir, timeout=60,
        env=runtime_environment(config, ""),
    )
    if not run.ok:
        return FuzzCapabilities(
            False,
            "a trivial fuzzer builds but does not run in the sandbox "
            f"(exit {run.returncode}): {run.output.strip()[-300:]}",
            sandbox=sandbox, cc=cc, cxx=cxx,
        )

    readable = await sandbox.run(["ls", repo_root], cwd=probe_dir, timeout=20)
    if not readable.ok:
        who = f"user {sandbox.drop_user!r}" if sandbox.drop_user else "the sandbox"
        return FuzzCapabilities(
            False,
            f"{who} cannot read the target repository {repo_root}. Builds "
            f"never run as root; make the repository readable to that "
            f"user, or run the scanner as a normal user who owns it.",
            sandbox=sandbox, cc=cc, cxx=cxx,
        )

    caps.symbolizer = _find_symbolizer()
    if not caps.symbolizer:
        caps.warnings.append(
            "llvm-symbolizer not found: sanitizer stack traces will have "
            "no file/line, so crashes cannot be attributed to target code "
            "and stay below the crash-reproduced tier. Install llvm "
            "(apt install llvm)."
        )
    if "cpp" in languages and not cxx:
        caps.warnings.append(
            f"C++ compiler {config.build.cxx!r} not found: C++ harnesses "
            f"will fail to build.")
    return caps


def runtime_environment(config: FuzzingConfig, symbolizer: str) -> dict:
    """Sanitizer runtime options for every run of a fuzz binary."""
    asan = [
        "abort_on_error=0",
        f"detect_leaks={1 if config.detect_leaks else 0}",
        "symbolize=1",
        "allocator_may_return_null=1",
        "handle_abort=1",
        "print_summary=1",
        "detect_odr_violation=0",
    ]
    env = {
        "ASAN_OPTIONS": ":".join(asan),
        "UBSAN_OPTIONS": "print_stacktrace=1:print_summary=1",
    }
    if symbolizer:
        env["ASAN_SYMBOLIZER_PATH"] = symbolizer
        env["UBSAN_SYMBOLIZER_PATH"] = symbolizer
        env["LLVM_SYMBOLIZER_PATH"] = symbolizer
    return env
