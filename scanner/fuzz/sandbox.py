"""
sandbox.py - Run builds and fuzzers with as little authority as the host allows.

WHAT RUNS IN HERE
    Compilers, user-supplied build commands and fuzz targets. The target
    is code being audited for memory-safety bugs, driven by a harness
    that a language model wrote. Neither should be trusted with the
    machine.

WHAT IS APPLIED (every command, via _trampoline.py)
    * never root: if the scanner runs as root, children are switched to
      an unprivileged user first; if that is impossible, nothing runs
    * rlimits: CPU seconds, file size, process count, no core dumps, and
      for non-sanitizer processes an address-space cap
    * PR_SET_NO_NEW_PRIVS
    * a wall-clock timeout that kills the whole process group
    * a minimal environment (no credentials or proxies inherited)

WHAT IS APPLIED WHEN THE HOST HAS IT
    * bubblewrap (preferred): no network, and the whole filesystem
      read-only except the directories the job needs to write
    * otherwise `unshare`: no network only
    * otherwise: neither, with a warning at startup (or a refusal, if
      fuzzing.sandbox.*_isolation is "required")

WHAT THIS IS NOT
    A security boundary against a deliberately malicious target. It
    contains accidents and the ordinary misbehaviour of fuzzed code; it
    is not a VM. Scan untrusted repositories inside one.
"""

from __future__ import annotations
import asyncio
import atexit
import logging
import os
import pwd
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from scanner.config import FuzzSandboxConfig


logger = logging.getLogger(__name__)

TRAMPOLINE = str(Path(__file__).with_name("_trampoline.py"))

# Process groups started by Sandbox.run and not yet reaped. Normally a
# group is killed by the coroutine that started it (on timeout or
# cancellation); this registry is the backstop for exits that never
# reach that code (a second Ctrl-C, an exception during shutdown):
# without bubblewrap's --die-with-parent nothing else would stop a
# fuzzer from outliving the scanner.
_LIVE_GROUPS: set[int] = set()


def _tasks_of(uid: int) -> int:
    """Processes and threads of `uid` on the host: what RLIMIT_NPROC counts."""
    count = 0
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return 0
    for pid in pids:
        try:
            if os.stat(f"/proc/{pid}").st_uid != uid:
                continue
            count += len(os.listdir(f"/proc/{pid}/task"))
        except OSError:
            continue
    return count


def _tmp_parents(paths: list[str]) -> list[str]:
    """The directories between /tmp and each path under it, parents first."""
    parents: dict[str, None] = {}
    for path in paths:
        path = os.path.abspath(path)
        if not path.startswith("/tmp/"):
            continue
        parts = path.split("/")[2:-1]
        for i in range(1, len(parts) + 1):
            parents["/tmp/" + "/".join(parts[:i])] = None
    return list(parents)


def kill_all_children() -> None:
    """SIGKILL every process group the sandbox started that is still live."""
    for pid in list(_LIVE_GROUPS):
        _kill_group(pid)
    _LIVE_GROUPS.clear()


atexit.register(kill_all_children)

# Captured output is bounded: a chatty fuzzer must not exhaust memory.
_HEAD_BYTES = 64 * 1024
_TAIL_BYTES = 512 * 1024


@dataclass
class RunResult:
    returncode: int
    output: str            # stdout+stderr, middle elided when very long
    timed_out: bool
    duration: float

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out


@dataclass
class Sandbox:
    config: FuzzSandboxConfig
    network: str = "none"          # "bwrap" | "unshare" | "none"
    filesystem: str = "none"       # "bwrap" | "none"
    drop_uid: Optional[int] = None
    drop_gid: Optional[int] = None
    drop_user: str = ""
    warnings: list[str] = field(default_factory=list)
    # Set when sandboxing requirements cannot be met; fuzzing is then off.
    unusable_reason: str = ""
    # (time, count) of the last _tasks_of() for the job user.
    _task_count: tuple[float, int] = (0.0, 0)
    # Paths under /tmp that jobs with a private /tmp still need to read
    # (the scratch directory, the target repository): see wrap().
    read_paths: list[str] = field(default_factory=list)

    # ── Construction ─────────────────────────────────────────

    @classmethod
    def detect(cls, config: FuzzSandboxConfig) -> "Sandbox":
        """Work out which mechanisms this host offers (runs tiny probes)."""
        sb = cls(config=config)

        if os.geteuid() == 0:
            try:
                entry = pwd.getpwnam(config.run_as_user)
            except KeyError:
                sb.unusable_reason = (
                    f"the scanner is running as root and user "
                    f"{config.run_as_user!r} (fuzzing.sandbox.run_as_user) "
                    f"does not exist. Run the scanner as a normal user."
                )
                return sb
            if entry.pw_uid == 0:
                sb.unusable_reason = (
                    "fuzzing.sandbox.run_as_user resolves to uid 0; builds "
                    "and fuzzers are never run as root."
                )
                return sb
            sb.drop_uid, sb.drop_gid, sb.drop_user = (
                entry.pw_uid, entry.pw_gid, config.run_as_user)

        want_fs = config.filesystem_isolation != "off"
        want_net = config.network_isolation != "off"

        if (want_fs or want_net) and shutil.which("bwrap"):
            if cls._probe(["bwrap", "--ro-bind", "/", "/", "--dev", "/dev",
                           "--proc", "/proc", "--unshare-net", "--unshare-pid",
                           "--die-with-parent", "true"]):
                if want_fs:
                    sb.filesystem = "bwrap"
                if want_net:
                    sb.network = "bwrap"

        if want_net and sb.network == "none" and shutil.which("unshare"):
            flags = ["-n"] if os.geteuid() == 0 else ["-r", "-n"]
            if cls._probe(["unshare", *flags, "true"]):
                sb.network = "unshare"

        if want_net and sb.network == "none":
            message = (
                "no network isolation available (neither bubblewrap nor "
                "`unshare -n` works here): fuzz targets could open "
                "network connections. Install bubblewrap (apt install "
                "bubblewrap) to fix."
            )
            if config.network_isolation == "required":
                sb.unusable_reason = message
                return sb
            sb.warnings.append(message)
        if want_fs and sb.filesystem == "none":
            message = (
                "no filesystem isolation (bubblewrap not usable): builds "
                "and fuzz targets can write wherever the "
                f"{'user ' + sb.drop_user if sb.drop_user else 'scanner user'} "
                "can. Install bubblewrap (apt install bubblewrap) to fix."
            )
            if config.filesystem_isolation == "required":
                sb.unusable_reason = message
                return sb
            sb.warnings.append(message)
        return sb

    @staticmethod
    def _probe(argv: list[str]) -> bool:
        try:
            return subprocess.run(
                argv, capture_output=True, timeout=20
            ).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def describe(self) -> str:
        user = f"as user {self.drop_user}" if self.drop_user else "as the scanner's (non-root) user"
        return (
            f"{user}; network: "
            f"{'isolated (' + self.network + ')' if self.network != 'none' else 'NOT isolated'}; "
            f"filesystem: "
            f"{'read-only outside scratch (bwrap)' if self.filesystem == 'bwrap' else 'not isolated'}"
        )

    # ── Filesystem preparation ───────────────────────────────

    def make_writable_dir(self, path: str) -> None:
        """Create a directory the sandboxed user can write to."""
        os.makedirs(path, exist_ok=True)
        self.give(path)

    def give(self, path: str) -> None:
        """Hand a file or directory tree to the sandboxed user (root only)."""
        if self.drop_uid is None:
            return
        try:
            os.chown(path, self.drop_uid, self.drop_gid)
            if os.path.isdir(path):
                for root, dirs, files in os.walk(path):
                    for name in dirs + files:
                        try:
                            os.lchown(os.path.join(root, name),
                                      self.drop_uid, self.drop_gid)
                        except OSError:
                            pass
        except OSError as e:
            logger.debug("chown %s failed: %s", path, e)

    # ── Command construction ─────────────────────────────────

    def wrap(
        self,
        argv: list[str],
        *,
        cwd: str,
        rw_paths: tuple[str, ...] = (),
        cpu_seconds: int = 0,
        address_space_mb: int = 0,
        private_tmp: bool = False,
    ) -> list[str]:
        """
        The full command line: isolation wrapper + trampoline + argv.

        private_tmp (bubblewrap only): the job gets an empty, writable /tmp
        of its own instead of the host's read-only one. Fuzz targets
        often write scratch files to a hard-coded /tmp (openssh-portable's
        sshconfig harness writes each input to /tmp/sshconfig_fuzz_XXXXXX
        with mkstemp, ignoring TMPDIR): with a read-only /tmp every input
        failed before reaching the parser. What the job must still read
        under /tmp (read_paths, the interpreter, paths in argv) is
        mounted back read-only; cwd and rw_paths stay writable.
        """
        trampoline = [
            sys.executable, "-I", TRAMPOLINE,
            "--file-size-mb", str(self.config.max_file_size_mb),
            "--processes", str(self.process_limit()),
            "--cwd", cwd,
        ]
        if cpu_seconds:
            trampoline += ["--cpu-seconds", str(cpu_seconds)]
        if address_space_mb:
            trampoline += ["--address-space-mb", str(address_space_mb)]
        if self.drop_uid is not None:
            trampoline += ["--uid", str(self.drop_uid), "--gid", str(self.drop_gid)]
        trampoline += ["--", *argv]

        if self.filesystem == "bwrap" or self.network == "bwrap":
            wrapper = ["bwrap", "--die-with-parent", "--unshare-pid",
                       "--dev-bind" if self.filesystem != "bwrap" else "--ro-bind",
                       "/", "/"]
            if self.filesystem == "bwrap":
                wrapper += ["--dev", "/dev", "--proc", "/proc"]
                if private_tmp:
                    keep = self._tmp_paths_to_keep(argv)
                    wrapper += ["--perms", "01777", "--tmpfs", "/tmp"]
                    # Mount points bubblewrap would create as root-only
                    # directories: make them traversable by the job user.
                    for parent in _tmp_parents([*keep, cwd, *rw_paths]):
                        wrapper += ["--perms", "0755", "--dir", parent]
                    for path in keep:
                        wrapper += ["--ro-bind-try", path, path]
                for path in dict.fromkeys((cwd, *rw_paths)):
                    wrapper += ["--bind", path, path]
            if self.network == "bwrap":
                wrapper += ["--unshare-net"]
            return wrapper + ["--", *trampoline]
        if self.network == "unshare":
            flags = ["-n"] if os.geteuid() == 0 else ["-r", "-n"]
            return ["unshare", *flags, "--", *trampoline]
        return trampoline

    def _tmp_paths_to_keep(self, argv: list[str]) -> list[str]:
        """Paths under /tmp a job with a private /tmp must still see."""
        candidates = [*self.read_paths, os.path.dirname(TRAMPOLINE),
                      sys.prefix, os.path.dirname(sys.executable)]
        for arg in argv:
            # A path argument, or the value of -flag=/path.
            value = arg.split("=", 1)[1] if arg.startswith("-") and "=" in arg else arg
            if value.startswith("/"):
                candidates.append(value)
        keep: list[str] = []
        for path in candidates:
            for form in dict.fromkeys((os.path.abspath(path), os.path.realpath(path))):
                if form.startswith("/tmp/") and os.path.exists(form) \
                        and not any(form == k or form.startswith(k + "/") for k in keep):
                    keep = [k for k in keep if not k.startswith(form + "/")] + [form]
        return sorted(keep)

    def process_limit(self) -> int:
        """
        RLIMIT_NPROC for a job. The kernel counts every process and
        thread of the user, not just this job's, so max_processes is
        applied as a budget on top of what the user already runs: a
        scanner run as an ordinary desktop user (browser, IDE: thousands
        of threads) would otherwise leave fuzzers unable to fork at all.
        Counted here, on the host: inside bubblewrap's PID namespace the
        user's other processes are invisible but still count.
        """
        if self.config.max_processes <= 0:
            return 0
        uid = self.drop_uid if self.drop_uid is not None else os.getuid()
        checked, count = self._task_count
        now = time.monotonic()
        if now - checked > 10:
            count = _tasks_of(uid)
            self._task_count = (now, count)
        return count + self.config.max_processes

    def environment(self, cwd: str, extra: Optional[dict] = None) -> dict:
        """A minimal environment: nothing sensitive is inherited."""
        tmp = os.path.join(cwd, ".tmp")
        self.make_writable_dir(tmp)
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": cwd,
            "TMPDIR": tmp,
            "LANG": "C.UTF-8",
        }
        if os.geteuid() != 0 and (self.network == "unshare"):
            # `unshare -r` makes the command appear as uid 0 inside an
            # unprivileged user namespace; tell the trampoline that this
            # is not real root.
            env["SCANNER_SANDBOX_USERNS"] = "1"
        if extra:
            env.update(extra)
        return env

    # ── Execution ────────────────────────────────────────────

    async def run(
        self,
        argv: list[str],
        *,
        cwd: str,
        timeout: float,
        rw_paths: tuple[str, ...] = (),
        cpu_seconds: int = 0,
        address_space_mb: int = 0,
        env: Optional[dict] = None,
        on_line: Optional[Callable[[str], Optional[bool]]] = None,
        private_tmp: bool = False,
    ) -> RunResult:
        """
        Run `argv` sandboxed and wait for it.

        on_line: called with each output line as it arrives. Returning
            True stops the process early (used for plateau detection);
            that is reported as a normal, non-timeout result.
        """
        command = self.wrap(
            argv, cwd=cwd, rw_paths=rw_paths,
            cpu_seconds=cpu_seconds, address_space_mb=address_space_mb,
            private_tmp=private_tmp,
        )
        started = time.monotonic()
        try:
            proc = await asyncio.create_subprocess_exec(
                *command,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                cwd=cwd,
                env=self.environment(cwd, env),
                start_new_session=True,
                limit=1024 * 1024,
            )
        except OSError as e:
            return RunResult(126, f"cannot start {command[0]}: {e}", False, 0.0)
        _LIVE_GROUPS.add(proc.pid)
        try:
            return await self._collect(proc, timeout, on_line, started)
        finally:
            # Also after a normal exit: whatever the leader left running in
            # its group (a backgrounded build step, a fuzz child) goes too.
            _kill_group(proc.pid)
            _LIVE_GROUPS.discard(proc.pid)

    async def _collect(self, proc, timeout: float,
                       on_line: Optional[Callable[[str], Optional[bool]]],
                       started: float) -> RunResult:
        head = bytearray()
        tail = bytearray()
        dropped = 0
        stopped_early = False

        async def pump():
            nonlocal dropped, stopped_early
            assert proc.stdout is not None
            while True:
                try:
                    line = await proc.stdout.readline()
                except ValueError:
                    # A single line longer than the stream limit.
                    line = await proc.stdout.read(65536)
                if not line:
                    return
                if len(head) < _HEAD_BYTES:
                    head.extend(line)
                else:
                    tail.extend(line)
                    if len(tail) > 2 * _TAIL_BYTES:
                        dropped += len(tail) - _TAIL_BYTES
                        del tail[:len(tail) - _TAIL_BYTES]
                if on_line is not None:
                    try:
                        if on_line(line.decode("utf-8", errors="replace").rstrip("\n")):
                            stopped_early = True
                            return
                    except Exception:
                        logger.debug("on_line callback failed", exc_info=True)

        timed_out = False
        try:
            await asyncio.wait_for(pump(), timeout=timeout)
            if stopped_early:
                _kill_group(proc.pid)
            await asyncio.wait_for(proc.wait(), timeout=30)
        except asyncio.TimeoutError:
            timed_out = not stopped_early
            _kill_group(proc.pid)
            try:
                await asyncio.wait_for(proc.wait(), timeout=10)
            except asyncio.TimeoutError:
                pass
        except asyncio.CancelledError:
            _kill_group(proc.pid)
            raise

        # After a kill the pipe has not been read to its end; do that so
        # its transport is closed rather than left to the garbage collector.
        if proc.stdout is not None and not proc.stdout.at_eof():
            try:
                await asyncio.wait_for(proc.stdout.read(), timeout=5)
            except (asyncio.TimeoutError, ValueError, OSError):
                pass

        text = head.decode("utf-8", errors="replace")
        if tail:
            if dropped:
                text += f"\n[... {dropped} bytes of output elided ...]\n"
            text += tail.decode("utf-8", errors="replace")
        returncode = proc.returncode if proc.returncode is not None else -9
        if stopped_early:
            returncode = 0
        return RunResult(returncode, text, timed_out, time.monotonic() - started)


def _kill_group(pid: int) -> None:
    """SIGKILL the process group started with start_new_session=True."""
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
