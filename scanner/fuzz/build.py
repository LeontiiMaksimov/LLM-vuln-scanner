"""
build.py - Compile a fuzz harness and link it against the target.

Linking a harness against real project code is the hard part of fuzzing
anything, and no automatic scheme handles every project. Two modes:

AUTO (default) - no project build system involved
    Each needed source file is compiled on its own with the sanitizers
    and linked with the harness. Which files are "needed" is discovered:
      * the file containing the target function
      * files the model listed as extra_sources
      * for every "undefined reference to X" from the linker, the file
        that defines X (looked up in the functions table from Pass 2)
      * for every "'foo.h' file not found", the directory that makes
        that include resolve
    and the build is retried until it links or stops making progress.

    This works when the code compiles with plain `clang -I...`: small
    and medium C libraries, self-contained parsers. It does NOT work
    when the build needs generated headers (config.h), feature macros
    from ./configure, special flags, or external libraries. Add what is
    missing via fuzzing.build.cflags / include_dirs, or use:

RECIPE - you supply the project build
    `setup_commands` run once (in a copy of the repository by default),
    with CC/CXX/CFLAGS/CXXFLAGS (also FUZZ_CFLAGS/FUZZ_CXXFLAGS) /
    LIB_FUZZING_ENGINE/SRC/OUT exported the way
    OSS-Fuzz does, and must leave sanitizer-instrumented libraries or
    objects behind. Every harness is then compiled alone and linked
    against `link_args`.

    Most real projects link each fuzzer differently (extra objects,
    helper files, -Wl,--wrap), which one `link_args` cannot express. So,
    as in OSS-Fuzz, the commands may also build the fuzzers themselves
    and put them in $OUT: a repository harness `fuzz/foo_fuzz.cc` then
    uses the executable `$OUT/foo_fuzz` as it is (with
    `$OUT/foo_fuzz_seed_corpus.zip` and `$OUT/foo_fuzz.dict` when
    present), and is compiled by the scanner only when there is none.

Either way the build is written to <work_dir>/build.sh first and that
script is what runs - so the exact, re-runnable build of every fuzz
target is on disk next to it, and is what a crash report points to.
"""

from __future__ import annotations
import asyncio
import hashlib
import logging
import os
import re
import shlex
import shutil
import sqlite3
from dataclasses import dataclass, field
from typing import Optional

from scanner.config import FuzzingConfig
from scanner.fuzz.harness import CPP_EXTENSIONS, SOURCE_EXTENSIONS, included_sources
from scanner.fuzz.sandbox import Sandbox


logger = logging.getLogger(__name__)

# UBSan checks that abort the run. The rest of -fsanitize=undefined
# stays in report-and-continue mode: signed overflow or an odd shift
# early in a parser is worth a line in the log, but must not stop every
# execution there and hide the memory-safety bug behind it.
FATAL_UBSAN_CHECKS = "bounds,vla-bound,integer-divide-by-zero,unreachable,builtin"

COMMON_FLAGS = ["-g", "-O1", "-fno-omit-frame-pointer",
                "-fno-optimize-sibling-calls"]

MAX_CLOSURE_ROUNDS = 16
# Project files an auto-mode build.sh compiles at once.
PARALLEL_COMPILES = max(1, min(os.cpu_count() or 1, 8))
# Files the closure may add. i2pd's three hand-written harnesses each
# need about 90 (libi2pd's singletons reach most of the tree); they took
# 7 rounds. With the object cache, the size costs time once per scan.
MAX_SOURCES = 200

_UNDEFINED_SYMBOL = re.compile(
    r"undefined (?:reference to|symbol:?)\s+[`']?([^'`\n]+?)'?\s*$", re.MULTILINE)
_MULTIPLE_DEFINITION = re.compile(r"multiple definition of [`']([^'`\n]+)'")
_MISSING_HEADER = re.compile(
    r"fatal error: '([^']+)' file not found")
_HEADER_EXTENSIONS = ('.h', '.hpp', '.hh', '.hxx', '.inc', '.def')
# build.sh's own message for a project object whose compile failed.
_NOT_BUILT = re.compile(r"error: (\S+) was not built")


@dataclass
class BuildResult:
    ok: bool
    binary: str = ""
    script: str = ""                 # path of build.sh
    output: str = ""                 # compiler/linker output of the last attempt
    sources: list[str] = field(default_factory=list)       # root-relative
    include_dirs: list[str] = field(default_factory=list)  # root-relative
    timed_out: bool = False


class Builder:
    def __init__(
        self,
        config: FuzzingConfig,
        sandbox: Sandbox,
        repo_root: str,
        db: sqlite3.Connection,
    ):
        self.config = config
        self.cfg = config.build
        self.sandbox = sandbox
        self.repo_root = repo_root
        self.db = db
        # Where sources are compiled from: the repository itself, or the
        # build copy once prepare() has made one (recipe mode).
        self.source_root = repo_root
        self.cc = shutil.which(self.cfg.cc) or self.cfg.cc
        self.cxx = shutil.which(self.cfg.cxx) or self.cfg.cxx
        self._header_index: Optional[dict[str, list[str]]] = None
        self._source_texts: Optional[dict[str, str]] = None
        self._newest_header: Optional[int] = None
        # build.sh object path -> root-relative source, for _NOT_BUILT.
        self._object_sources: dict[str, str] = {}
        self._prepared = False
        self.prepare_error = ""
        # Recipe mode: where setup commands may leave finished fuzzers
        # ($OUT, OSS-Fuzz style). Set by prepare().
        self.out_dir = ""

    # ── Flags ────────────────────────────────────────────────

    @property
    def sanitizer_list(self) -> str:
        return ",".join(self.cfg.sanitizers)

    def compile_flags(self, cpp: bool) -> list[str]:
        flags = COMMON_FLAGS + [f"-fsanitize=fuzzer-no-link,{self.sanitizer_list}"]
        if "undefined" in self.cfg.sanitizers:
            flags.append(f"-fno-sanitize-recover={FATAL_UBSAN_CHECKS}")
        flags += self.cfg.cflags
        if cpp:
            flags += self.cfg.cxxflags
        return flags

    def link_flags(self) -> list[str]:
        return COMMON_FLAGS + [f"-fsanitize=fuzzer,{self.sanitizer_list}"]

    def target_roots(self) -> list[str]:
        """Directories whose files count as code under test."""
        roots = [self.repo_root]
        if self.source_root != self.repo_root:
            roots.append(self.source_root)
        return roots

    def describe_for_prompt(self) -> dict:
        """What the harness writer is told about the build."""
        info = {
            "mode": self.cfg.mode,
            "compiler": f"clang -fsanitize=fuzzer,{self.sanitizer_list} "
                        + " ".join(self.cfg.cflags),
            "include_dirs": list(self.cfg.include_dirs),
        }
        info["linked_with"] = list(self.cfg.link_args)
        if self.cfg.mode != "recipe":
            info["project_sources"] = self._project_sources(limit=150)
        return info

    def _project_sources(self, limit: int) -> list[str]:
        rows = self.db.execute(
            "SELECT path FROM files WHERE language IN ('c', 'cpp') "
            "AND is_test = 0 AND is_generated = 0 ORDER BY path"
        ).fetchall()
        return [r[0] for r in rows
                if r[0].lower().endswith(SOURCE_EXTENSIONS)][:limit]

    # ── Recipe mode: one-time project build ──────────────────

    async def prepare(self, scratch_dir: str) -> bool:
        """
        Recipe mode, or auto mode with setup_commands: copy the
        repository (unless copy_repo is off) and run the setup commands
        once. In auto mode that is typically just the configure step: it
        generates config.h and friends, and the closure then compiles
        the sources it needs from the configured copy. A stamp file
        makes this a no-op on a resumed scan with unchanged commands.
        Returns False (with prepare_error set) if a command fails.
        """
        if self._prepared or (self.cfg.mode != "recipe" and not self.cfg.setup_commands):
            self._prepared = True
            return True

        tree = self.repo_root
        if self.cfg.copy_repo:
            tree = os.path.join(scratch_dir, "build-tree")
        stamp = os.path.join(scratch_dir, ".recipe-stamp")
        # Everything that changes what the setup commands produce: objects
        # built by another compiler (or another version of it, behind the
        # same name) do not link with this one's sanitizer runtime.
        fingerprint = hashlib.sha256(
            "\n".join(self.cfg.setup_commands + self.cfg.cflags
                      + self.cfg.cxxflags + self.cfg.sanitizers
                      + [self.cc, self.cxx, _tool_identity(self.cc),
                         _tool_identity(self.cxx), str(self.cfg.copy_repo)]).encode()
        ).hexdigest()

        self.source_root = tree
        self.out_dir = os.path.join(scratch_dir, "out")
        if os.path.isfile(stamp) and _read(stamp).strip() == fingerprint \
                and os.path.isdir(tree):
            logger.info("Fuzz build recipe already applied (%s)", tree)
            self._prepared = True
            return True

        if self.cfg.copy_repo:
            logger.info("Fuzz build: copying repository to %s", tree)
            await asyncio.to_thread(_copy_tree, self.repo_root, tree)
            await asyncio.to_thread(self.sandbox.give, tree)
        # Fuzzers from an earlier version of the recipe must not be
        # mistaken for this one's.
        shutil.rmtree(self.out_dir, ignore_errors=True)
        self.sandbox.make_writable_dir(self.out_dir)

        env = self._recipe_environment()
        for command in self.cfg.setup_commands:
            logger.info("Fuzz build: running setup command: %s", command)
            result = await self.sandbox.run(
                ["bash", "-c", command],
                cwd=tree,
                rw_paths=(tree, self.out_dir),
                timeout=self.cfg.setup_timeout_seconds,
                # No address-space cap: the commands are compiled with
                # the sanitizer flags, and the programs a build runs
                # (every ./configure test, code generators) then reserve
                # terabytes of shadow address space at startup. Under
                # the cap every autoconf project failed with "cannot run
                # C compiled programs". The timeout and process limit
                # still apply.
                env=env,
            )
            if not result.ok:
                self.prepare_error = (
                    f"fuzzing.build.setup_commands failed "
                    f"({'timed out' if result.timed_out else 'exit ' + str(result.returncode)}): "
                    f"{command}\n{result.output[-3000:]}"
                )
                return False
        with open(stamp, "w") as f:
            f.write(fingerprint)
        self._prepared = True
        return True

    def _recipe_environment(self) -> dict:
        """CC/CFLAGS/... exported to setup commands, OSS-Fuzz style."""
        cflags = " ".join(self.compile_flags(cpp=False))
        cxxflags = " ".join(self.compile_flags(cpp=True))
        return {
            "CC": self.cc, "CXX": self.cxx,
            "CFLAGS": cflags, "CXXFLAGS": cxxflags,
            "FUZZ_CFLAGS": cflags, "FUZZ_CXXFLAGS": cxxflags,
            "LIB_FUZZING_ENGINE": "-fsanitize=fuzzer",
            "SRC": self.source_root,
            "OUT": self.out_dir,
            # Programs the build runs are sanitizer-instrumented too.
            # LeakSanitizer must be off for them: a ./configure test
            # program that leaks would "fail" and turn a feature off, and
            # one that lowers RLIMIT_NOFILE to 0 (openssh-portable's
            # select/poll check) hangs forever in LeakSanitizer at exit.
            "ASAN_OPTIONS": "detect_leaks=0",
        }

    # ── Recipe mode: fuzzers the recipe built itself ($OUT) ──

    def prebuilt_fuzzer(self, harness_path: str) -> Optional[str]:
        """
        `$OUT/<harness stem>` if the recipe left an executable there for
        this repository harness, else None. Only harnesses in the
        repository (or its build copy) qualify: a model-written harness
        is always compiled.
        """
        if self.cfg.mode != "recipe" or not self.out_dir:
            return None
        real = os.path.realpath(harness_path)
        if not any(real.startswith(os.path.realpath(root).rstrip(os.sep) + os.sep)
                   for root in self.target_roots()):
            return None
        stem = os.path.splitext(os.path.basename(harness_path))[0]
        candidate = os.path.join(self.out_dir, stem)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
        return None

    def out_assets(self, harness_path: str) -> tuple[Optional[str], Optional[str]]:
        """(`$OUT/<stem>_seed_corpus.zip`, `$OUT/<stem>.dict`), each or None."""
        if not self.out_dir:
            return None, None
        stem = os.path.splitext(os.path.basename(harness_path))[0]
        corpus = os.path.join(self.out_dir, f"{stem}_seed_corpus.zip")
        dictionary = os.path.join(self.out_dir, f"{stem}.dict")
        return (corpus if os.path.isfile(corpus) else None,
                dictionary if os.path.isfile(dictionary) else None)

    def unclaimed_fuzzers(self, harness_paths: list[str]) -> list[str]:
        """Executables in $OUT that no repository harness is named after."""
        if not self.out_dir or not os.path.isdir(self.out_dir):
            return []
        stems = {os.path.splitext(os.path.basename(p))[0] for p in harness_paths}
        return sorted(
            name for name in os.listdir(self.out_dir)
            if name not in stems and os.path.isfile(os.path.join(self.out_dir, name))
            and os.access(os.path.join(self.out_dir, name), os.X_OK))

    def _install_prebuilt(self, work_dir: str, harness_path: str,
                          prebuilt: str) -> BuildResult:
        """
        Use a fuzzer the recipe built: link it into the work directory as
        `fuzzer` and write a build.sh that rebuilds it the same way (runs
        the recipe in the build tree, then copies $OUT/<stem> back here).
        """
        os.makedirs(work_dir, exist_ok=True)
        binary = os.path.join(work_dir, "fuzzer")
        try:
            if os.path.lexists(binary):
                os.remove(binary)
            try:
                os.link(prebuilt, binary)
            except OSError:
                shutil.copy2(prebuilt, binary)
        except OSError as e:
            return BuildResult(False, output=f"cannot install {prebuilt}: {e}")
        env = self._recipe_environment()
        lines = [
            "#!/bin/sh",
            "# Generated by gemma4-vuln-scanner. This fuzz target was built by the",
            "# fuzzing.build recipe (setup_commands), which left it in $OUT. This",
            "# script reruns the recipe in the build tree and copies the fuzzer",
            "# next to itself as ./fuzzer.",
            f"# Sanitizers: {self.sanitizer_list}. Harness: {harness_path}",
            "set -e",
            'HERE="$(cd "$(dirname "$0")" && pwd)"',
        ]
        lines += [f"export {key}={shlex.quote(value)}" for key, value in env.items()]
        lines += ['mkdir -p "$OUT"', f"cd {shlex.quote(self.source_root)}"]
        lines += [f"bash -c {shlex.quote(command)}" for command in self.cfg.setup_commands]
        lines.append(f'cp "$OUT"/{shlex.quote(os.path.basename(prebuilt))} "$HERE/fuzzer"')
        script = os.path.join(work_dir, "build.sh")
        with open(script, "w") as f:
            f.write("\n".join(lines) + "\n")
        self.sandbox.give(work_dir)
        return BuildResult(True, binary, script,
                           f"using {prebuilt}, built by the recipe")

    # ── Building one harness ─────────────────────────────────

    async def build(
        self,
        work_dir: str,
        harness_path: str,
        language: str,
        sources: list[str],
    ) -> BuildResult:
        """
        Build <work_dir>/fuzzer from `harness_path` plus `sources`
        (paths relative to the source root).

        Sources the harness #includes textually are dropped from the
        compile list automatically - compiling them again would define
        everything twice. In auto mode, link and include failures that
        can be resolved from the repository are resolved and the build
        retried.
        """
        prebuilt = self.prebuilt_fuzzer(harness_path)
        if prebuilt is not None:
            return self._install_prebuilt(work_dir, harness_path, prebuilt)
        try:
            with open(harness_path, 'r', encoding='utf-8', errors='replace') as f:
                harness_text = f.read()
        except OSError as e:
            return BuildResult(False, output=f"cannot read harness: {e}")

        harness_dir = os.path.dirname(harness_path)
        textual = set()
        for include in included_sources(harness_text):
            for base in (self.source_root, harness_dir):
                candidate = os.path.normpath(os.path.join(base, include))
                if os.path.isfile(candidate):
                    textual.add(os.path.relpath(candidate, self.source_root))
                    break

        # Sources are repository-relative. One that resolves outside the
        # source tree (an absolute path or ../ from a model's
        # extra_sources) is not compiled into the target: it is not code
        # under test, and frames in it would be misattributed.
        root = os.path.realpath(self.source_root).rstrip(os.sep) + os.sep
        outside = [s for s in dict.fromkeys([*sources, *self.cfg.extra_sources])
                   if not os.path.realpath(os.path.join(self.source_root, s)).startswith(root)]
        wanted = [s for s in dict.fromkeys([*sources, *self.cfg.extra_sources])
                  if s not in outside]
        compile_list = [
            s for s in wanted
            if s not in textual and os.path.isfile(os.path.join(self.source_root, s))
            and os.path.realpath(os.path.join(self.source_root, s))
            != os.path.realpath(harness_path)
        ]
        missing = [s for s in wanted if not os.path.isfile(
            os.path.join(self.source_root, s))]

        include_dirs = self._initial_include_dirs(compile_list, textual, harness_path)
        # Project objects compiled in an earlier round of this build are
        # reused (build.sh skips an object that exists); none survive
        # from an earlier build, whose tree or flags may differ.
        shutil.rmtree(os.path.join(work_dir, "obj"), ignore_errors=True)
        initial = len(compile_list)
        excluded: set[str] = set()
        result = BuildResult(False)
        cached = self._cached_objects()
        for _ in range(MAX_CLOSURE_ROUNDS):
            result = await self._run_build(
                work_dir, harness_path, language, compile_list, include_dirs)
            if result.ok or self.cfg.mode != "auto":
                break
            if result.timed_out:
                # Objects finished before the timeout are kept in the
                # cache: while the round gets further each time, run it
                # again rather than give up on a large C++ closure.
                now = self._cached_objects()
                if now > cached:
                    cached = now
                    continue
                break
            progressed = False
            # A file the closure added that does not compile here
            # (i2pd's Win32/Win32Service.cpp needs windows.h): take it out
            # and let the symbol resolve to another definition.
            for obj in _NOT_BUILT.findall(result.output):
                source = self._object_sources.get(obj)
                if source in compile_list[initial:]:
                    compile_list.remove(source)
                    excluded.add(source)
                    progressed = True
            for header in _MISSING_HEADER.findall(result.output):
                directory = self._dir_for_header(header)
                if directory is not None and directory not in include_dirs:
                    include_dirs.append(directory)
                    progressed = True
            if not progressed:
                # A file the closure added defines something a file
                # already in the build does too (two implementations of
                # one interface): take the later one out again.
                for symbol in dict.fromkeys(_MULTIPLE_DEFINITION.findall(result.output)):
                    added = [src for src in compile_list[initial:]
                             if src in self._files_defining(symbol)]
                    if added and len([src for src in compile_list
                                      if src in self._files_defining(symbol)]) > 1:
                        compile_list.remove(added[-1])
                        excluded.add(added[-1])
                        progressed = True
            if not progressed:
                for symbol in dict.fromkeys(_UNDEFINED_SYMBOL.findall(result.output)):
                    source = self._source_defining(symbol, compile_list,
                                                   textual | excluded)
                    if source and source not in compile_list \
                            and len(compile_list) < MAX_SOURCES:
                        compile_list.append(source)
                        # Its own directory, as for the initial sources:
                        # otherwise each such file costs a round just to
                        # find its "foo.h" next to it.
                        directory = os.path.dirname(source) or "."
                        if directory not in include_dirs:
                            include_dirs.append(directory)
                        progressed = True
            if not progressed:
                break

        if missing and not result.ok:
            result.output = (
                "note: these listed source files do not exist in the "
                f"project: {', '.join(missing)}\n" + result.output
            )
        if outside:
            result.output = (
                "note: these listed source files are outside the project "
                f"and were not compiled: {', '.join(outside)}\n" + result.output
            )
        return result

    def _initial_include_dirs(self, sources: list[str], textual: set[str],
                              harness_path: str) -> list[str]:
        dirs: list[str] = ["."]
        for configured in self.cfg.include_dirs:
            if configured not in dirs:
                dirs.append(configured)
        for source in [*sources, *textual]:
            directory = os.path.dirname(source) or "."
            if directory not in dirs:
                dirs.append(directory)
        if os.path.realpath(harness_path).startswith(
                os.path.realpath(self.source_root) + os.sep):
            directory = os.path.relpath(os.path.dirname(harness_path), self.source_root)
            if directory not in dirs:
                dirs.append(directory)
        for conventional in ("include", "src", "inc", "lib"):
            if conventional not in dirs and os.path.isdir(
                    os.path.join(self.source_root, conventional)):
                dirs.append(conventional)
        return dirs

    async def _run_build(self, work_dir: str, harness_path: str, language: str,
                         sources: list[str], include_dirs: list[str]) -> BuildResult:
        script = self._write_script(work_dir, harness_path, language,
                                    sources, include_dirs)
        self.sandbox.give(work_dir)
        cache = self.object_cache_dir()
        if cache:
            self.sandbox.make_writable_dir(cache)
        run = await self.sandbox.run(
            ["sh", script],
            cwd=work_dir,
            rw_paths=(cache,) if cache else (),
            timeout=self.cfg.compile_timeout_seconds,
            address_space_mb=self.config.sandbox.build_memory_limit_mb,
        )
        binary = os.path.join(work_dir, "fuzzer")
        ok = run.ok and os.path.isfile(binary)
        output = run.output
        if run.timed_out:
            output += (f"\nbuild timed out after "
                       f"{self.cfg.compile_timeout_seconds}s")
        return BuildResult(ok, binary if ok else "", script, output,
                           list(sources), list(include_dirs), run.timed_out)

    def _write_script(self, work_dir: str, harness_path: str, language: str,
                      sources: list[str], include_dirs: list[str]) -> str:
        root = self.source_root
        any_cpp = language == "cpp" or any(
            s.lower().endswith(CPP_EXTENSIONS) for s in sources)
        includes: list[str] = []
        for directory in include_dirs:
            includes += ["-I", os.path.normpath(os.path.join(root, directory))]

        lines = [
            "#!/bin/sh",
            "# Generated by gemma4-vuln-scanner: rebuilds this fuzz target in the",
            "# directory this script is in (the harness must be next to it).",
            f"# Sanitizers: {self.sanitizer_list}. Source root: {root}",
            "set -e",
            'cd "$(dirname "$0")"',
            "mkdir -p obj",
        ]
        objects: list[str] = []
        # A harness inside the work dir is named relatively, so that the
        # script still works when copied elsewhere together with it.
        if os.path.dirname(os.path.abspath(harness_path)) == os.path.abspath(work_dir):
            harness_path = os.path.basename(harness_path)
        units = [(harness_path, language == "cpp", False)]
        for source in sources:
            units.append((os.path.join(root, source),
                          source.lower().endswith(CPP_EXTENSIONS), True))
        cache = self.object_cache_dir()
        if cache:
            lines.append(f"mkdir -p {shlex.quote(cache)}")
        project_objects: list[str] = []
        jobs = 0
        for index, (path, cpp, is_project) in enumerate(units):
            safe = re.sub(r'[^A-Za-z0-9_.-]', '_', os.path.basename(path))
            command = [self.cxx if cpp else self.cc, *self.compile_flags(cpp)]
            if is_project and self._defines_main(os.path.relpath(path, root)):
                # libFuzzer provides main(); the project's own must not clash.
                ident = re.sub(r'\W', '_', os.path.relpath(path, root))
                command.append(f"-Dmain=scanner_renamed_main_{ident}")
            obj = f"obj/{index}_{safe}.o"
            if is_project and cache:
                obj = os.path.join(cache, f"{self._object_key(command, path)}_{safe}.o")
            command += [*includes, "-c", path, "-o", obj]
            line = " ".join(shlex.quote(part) for part in command)
            if not is_project:
                # The harness is always compiled.
                lines.append(line)
            else:
                # A project object compiled before (an earlier closure
                # round, another target, an earlier run of this script)
                # is reused. The rest compile in parallel, nproc at a
                # time: C++ projects otherwise outran the build timeout.
                lines.append(f"test -f {shlex.quote(obj)} || {line} &")
                project_objects.append(obj)
                self._object_sources[obj] = os.path.relpath(path, root)
                jobs += 1
                if jobs % PARALLEL_COMPILES == 0:
                    lines.append("wait")
            objects.append(obj)
        if project_objects:
            lines.append("wait")
            # A failed compile leaves no object (clang removes it).
            lines.append(
                "for o in " + " ".join(shlex.quote(o) for o in project_objects)
                + '; do test -f "$o" || { echo "error: $o was not built" >&2; '
                  "exit 1; }; done")

        link = [self.cxx if any_cpp else self.cc, *self.link_flags(), *objects]
        # Recipe mode: the project's own libraries. Auto mode: system
        # libraries the project needs (-lz, -lssl, ...).
        for arg in self.cfg.link_args:
            candidate = os.path.join(root, arg)
            link.append(candidate if not arg.startswith("-")
                        and os.path.exists(candidate) else arg)
        link += ["-o", "fuzzer"]
        lines.append(" ".join(shlex.quote(part) for part in link))

        os.makedirs(work_dir, exist_ok=True)
        script = os.path.join(work_dir, "build.sh")
        with open(script, "w") as f:
            f.write("\n".join(lines) + "\n")
        return script

    # ── Shared object cache (auto mode) ──────────────────────

    def object_cache_dir(self) -> str:
        """
        Where auto mode keeps compiled project objects, shared by every
        target of the scan: each i2pd harness needs the same few dozen
        C++ files, at 20-40 s each with sanitizers.
        """
        if self.cfg.mode != "auto" or not self.config.scratch_dir:
            return ""
        return os.path.join(os.path.abspath(self.config.scratch_dir), "objcache")

    def _cached_objects(self) -> int:
        cache = self.object_cache_dir()
        try:
            # Only finished objects: a compile killed by the timeout can
            # leave a temporary file behind.
            return sum(1 for name in os.listdir(cache)
                       if name.endswith(".o")) if cache else 0
        except OSError:
            return 0

    def _object_key(self, command: list[str], path: str) -> str:
        """
        Identity of a project object: compiler and flags, the source and
        its size and mtime, and the newest header in the tree (a header
        edit between --resume runs invalidates everything). Include
        directories are left out on purpose: the closure adds them round
        by round, and a file that compiled with fewer of them compiles
        the same with more.
        """
        try:
            st = os.stat(path)
            stamp = f"{st.st_size}:{st.st_mtime_ns}"
        except OSError:
            stamp = "missing"
        text = "\0".join([*command, os.path.abspath(path), stamp,
                          str(self._header_stamp())])
        return hashlib.sha1(text.encode()).hexdigest()[:16]

    def _header_stamp(self) -> int:
        if self._newest_header is None:
            newest = 0
            for directory, dirs, files in os.walk(self.source_root):
                dirs[:] = [d for d in dirs if not d.startswith(".")]
                for name in files:
                    if name.lower().endswith(_HEADER_EXTENSIONS):
                        try:
                            newest = max(newest, os.stat(
                                os.path.join(directory, name)).st_mtime_ns)
                        except OSError:
                            pass
            self._newest_header = newest
        return self._newest_header

    # ── Repository lookups for the closure ───────────────────

    def _defines_main(self, rel_path: str) -> bool:
        return self.db.execute(
            "SELECT 1 FROM functions f JOIN files fi ON f.file_id = fi.id "
            "WHERE fi.path = ? AND f.name = 'main' LIMIT 1", (rel_path,)
        ).fetchone() is not None

    def _source_defining(self, symbol: str, have: list[str],
                         textual: set[str]) -> Optional[str]:
        """The project source file that defines an undefined symbol."""
        # C++ "vtable for ns::Class" / "typeinfo for ns::Class": emitted
        # with the class's first out-of-line virtual method, so any file
        # defining Class:: methods is the place to look; the one with the
        # most of them is most likely the class's own.
        special = re.match(
            r'(?:vtable|typeinfo|typeinfo name|VTT|construction vtable) for (.+)$',
            symbol.strip())
        if special:
            scope = self._symbol_scope(special.group(1) + "::x")
            if not scope:
                return None
            counts: dict[str, int] = {}
            for (path,) in self.db.execute(
                    "SELECT fi.path FROM functions f JOIN files fi ON f.file_id = fi.id "
                    "WHERE f.name LIKE ? AND fi.is_test = 0 AND fi.is_generated = 0",
                    (scope + "::%",)):
                if path.lower().endswith(SOURCE_EXTENSIONS) and path not in have \
                        and path not in textual:
                    counts[path] = counts.get(path, 0) + 1
            return max(sorted(counts), key=counts.get) if counts else None
        # C++: "ns::Class::method(int, char const*)" -> "method"
        name = re.sub(r'\(.*$', '', symbol).strip()
        name = name.rsplit('::', 1)[-1].strip()
        if not re.fullmatch(r'[A-Za-z_~]\w*', name or ''):
            return None
        rows = self.db.execute(
            """
            SELECT fi.path, f.name FROM functions f JOIN files fi ON f.file_id = fi.id
            WHERE (f.name = ? OR substr(f.name, -length(?) - 2) = '::' || ?)
              AND fi.language IN ('c', 'cpp')
              AND fi.is_test = 0 AND fi.is_generated = 0
            """,
            (name, name, name),
        ).fetchall()
        rows = [
            r for r in rows
            if r[0].lower().endswith(SOURCE_EXTENSIONS)
            and r[0] not in textual and r[0] not in have
            and os.path.isfile(os.path.join(self.source_root, r[0]))
        ]
        # C++: "i2p::stream::Stream::Send(...)" names its class or
        # namespace. With a bare-name match, i2pd's Send resolved to
        # whichever of 18 Send methods sat nearest, and each of its 30
        # i18n/*.cpp GetLocale() files was as good as any other: the
        # closure pulled in unrelated files (and their dependencies)
        # until it ran out of rounds. Definitions in that scope win.
        scope = self._symbol_scope(symbol)
        if scope:
            scored = [(self._scope_score(path, defined, scope), path)
                      for path, defined in rows]
            best = max((score for score, _ in scored), default=0)
            rows = [(path, None) for score, path in scored if score == best]
        candidates = list(dict.fromkeys(r[0] for r in rows))
        if not candidates:
            # Not a function: a global variable (openssh-portable's
            # sshkey_*_impl tables, a C++ static member).
            candidates = [p for p in self._files_defining_variable(name)
                          if p not in textual]
        # A file already compiled in that "defines" the name did not
        # provide the symbol: its definition is #ifdef'd out in this
        # configuration (openssh-portable: ssh_digest_alg_name is in both
        # digest-libc.c and digest-openssl.c, one of them compiled empty),
        # or it is static there. Try another definition instead of
        # giving up.
        candidates = [c for c in candidates if c not in have]
        if not candidates:
            return None
        # Prefer the definition nearest to what is already being built.
        anchors = [os.path.dirname(p) for p in [*have, *textual]] or [""]

        def closeness(path: str) -> int:
            directory = os.path.dirname(path)
            return max(len(os.path.commonpath([directory or ".", a or "."]))
                       if directory and a else 0 for a in anchors)

        return max(sorted(candidates), key=closeness)

    @staticmethod
    def _symbol_scope(symbol: str) -> str:
        """The innermost class or namespace of a demangled C++ symbol."""
        qualified = re.sub(r'\(.*$', '', symbol).strip()
        # Template arguments may contain "::" themselves.
        while re.search(r'<[^<>]*>', qualified):
            qualified = re.sub(r'<[^<>]*>', '', qualified)
        parts = [p.strip() for p in qualified.split('::')]
        if len(parts) < 2 or not re.fullmatch(r'[A-Za-z_]\w*', parts[-2]):
            return ""
        return parts[-2]

    def _scope_score(self, path: str, defined: str, scope: str) -> int:
        """2: defined as scope::name; 1: the file opens that namespace or
        class; 0: neither."""
        if defined.split('::')[-2:-1] == [scope]:
            return 2
        text = self._source_text(path)
        return 1 if re.search(
            rf'\b(?:namespace|class|struct)\s+{re.escape(scope)}\b', text) else 0

    def _source_text(self, path: str) -> str:
        try:
            with open(os.path.join(self.source_root, path), 'r',
                      encoding='utf-8', errors='replace') as f:
                return f.read()
        except OSError:
            return ""

    def _files_defining(self, symbol: str) -> set[str]:
        """Project sources that define function `symbol` (bare name)."""
        name = re.sub(r'\(.*$', '', symbol).strip().rsplit('::', 1)[-1].strip()
        return {r[0] for r in self.db.execute(
            "SELECT fi.path FROM functions f JOIN files fi ON f.file_id = fi.id "
            "WHERE f.name = ? OR substr(f.name, -length(?) - 2) = '::' || ?",
            (name, name, name))}

    def _files_defining_variable(self, name: str) -> list[str]:
        """Project sources with a file-scope definition of variable `name`."""
        if self._source_texts is None:
            self._source_texts = {}
            for (path,) in self.db.execute(
                    "SELECT path FROM files WHERE language IN ('c', 'cpp') "
                    "AND is_test = 0 AND is_generated = 0"):
                if not path.lower().endswith(SOURCE_EXTENSIONS):
                    continue
                try:
                    with open(os.path.join(self.source_root, path), 'r',
                              encoding='utf-8', errors='replace') as f:
                        self._source_texts[path] = f.read(2_000_000)
                except OSError:
                    continue
        # At the start of a line, not extern, then the name followed by
        # an initialiser, an array bound or the end of the declaration.
        definition = re.compile(
            r'^(?!extern\b|static\b|typedef\b|#)[A-Za-z_][\w \t\*:<>,]*?\b'
            + re.escape(name) + r'\s*(?:=|\[|;|\{)', re.MULTILINE)
        return sorted(path for path, text in self._source_texts.items()
                      if name in text and definition.search(text))

    def _dir_for_header(self, header: str) -> Optional[str]:
        """The include directory that makes `#include "<header>"` resolve."""
        if self._header_index is None:
            self._header_index = {}
            for dirpath, dirnames, filenames in os.walk(self.source_root):
                dirnames[:] = [d for d in dirnames if d not in ('.git',)]
                for filename in filenames:
                    if filename.lower().endswith(_HEADER_EXTENSIONS):
                        rel = os.path.relpath(
                            os.path.join(dirpath, filename), self.source_root)
                        self._header_index.setdefault(filename, []).append(
                            rel.replace(os.sep, '/'))
        matches = [
            path for path in self._header_index.get(os.path.basename(header), [])
            if path == header or path.endswith('/' + header)
        ]
        if not matches:
            return None
        best = min(matches, key=len)
        directory = best[:len(best) - len(header)].rstrip('/')
        return directory or "."


def _tool_identity(path: str) -> str:
    """Size and mtime of the compiler binary a name resolves to: changes
    when the compiler is upgraded in place."""
    try:
        st = os.stat(os.path.realpath(path))
    except OSError:
        return ""
    return f"{st.st_size}:{int(st.st_mtime)}"


def _read(path: str) -> str:
    try:
        with open(path, "r", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _copy_tree(src: str, dst: str) -> None:
    if os.path.isdir(dst):
        shutil.rmtree(dst)
    shutil.copytree(src, dst, symlinks=True,
                    ignore=shutil.ignore_patterns('.git', '.hg', '.svn'))
