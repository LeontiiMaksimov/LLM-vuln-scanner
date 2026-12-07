#!/usr/bin/env python3
"""
_trampoline.py - apply resource limits, drop privileges, then exec.

Run as a separate process (never imported) between the scanner and every
compiler, build command and fuzzer it starts:

    python3 -I _trampoline.py [limits] [--uid N --gid N] -- command args...

Why a trampoline instead of subprocess's preexec_fn: the scanner is a
multi-threaded asyncio program, and running Python code between fork and
exec in such a process can deadlock. A fresh interpreter has no such
problem, and needs nothing but the standard library.

Standalone on purpose: it must work when started with `python3 -I` from
any directory, including after its privileges are gone.

Exit status 126 means the trampoline itself refused or failed (the
command was not run); anything else is the command's own status.
"""

import argparse
import os
import resource
import sys


def _limit(kind, value):
    try:
        resource.setrlimit(kind, (value, value))
    except (ValueError, OSError) as e:
        print(f"trampoline: cannot set rlimit {kind}: {e}", file=sys.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--cpu-seconds", type=int, default=0)
    parser.add_argument("--address-space-mb", type=int, default=0)
    parser.add_argument("--file-size-mb", type=int, default=0)
    parser.add_argument("--processes", type=int, default=0)
    parser.add_argument("--uid", type=int, default=-1)
    parser.add_argument("--gid", type=int, default=-1)
    parser.add_argument("--cwd", default="")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()

    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("trampoline: no command given", file=sys.stderr)
        return 126

    # Never leave core files of crashing fuzz targets around.
    _limit(resource.RLIMIT_CORE, 0)
    if args.cpu_seconds > 0:
        _limit(resource.RLIMIT_CPU, args.cpu_seconds)
    if args.address_space_mb > 0:
        # Not for sanitizer binaries: ASan reserves terabytes of address
        # space. The caller only passes this for compilers and builds.
        _limit(resource.RLIMIT_AS, args.address_space_mb * 1024 * 1024)
    if args.file_size_mb > 0:
        _limit(resource.RLIMIT_FSIZE, args.file_size_mb * 1024 * 1024)

    # Drop privileges before RLIMIT_NPROC so the limit counts the
    # unprivileged user's processes, not root's.
    if args.uid >= 0:
        try:
            os.setgroups([])
            os.setgid(args.gid if args.gid >= 0 else args.uid)
            os.setuid(args.uid)
        except OSError as e:
            print(f"trampoline: cannot drop privileges: {e}", file=sys.stderr)
            return 126
    if os.geteuid() == 0 and not os.environ.get("SCANNER_SANDBOX_USERNS"):
        # Belt and braces: the scanner never runs target code as root.
        # (Inside an unprivileged user namespace uid 0 is not root; the
        # sandbox marks that case explicitly.)
        print("trampoline: refusing to run the command as root", file=sys.stderr)
        return 126

    if args.processes > 0:
        _limit(resource.RLIMIT_NPROC, args.processes)

    # No setuid binary may hand privileges back.
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        PR_SET_NO_NEW_PRIVS = 38
        libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    except Exception:
        pass

    if args.cwd:
        try:
            os.chdir(args.cwd)
        except OSError as e:
            print(f"trampoline: cannot chdir to {args.cwd}: {e}", file=sys.stderr)
            return 126

    try:
        os.execvp(command[0], command)
    except OSError as e:
        print(f"trampoline: cannot execute {command[0]}: {e}", file=sys.stderr)
        return 126


if __name__ == "__main__":
    sys.exit(main())
