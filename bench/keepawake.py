#!/usr/bin/env python3
"""Keep-awake loops: one PAUSE loop (bench/keepawake.c) on every online CPU, pinned to it and at the SCHED_IDLE class, so that no
virtual CPU of the measuring VM halts while a run, a capture or a speed probe is under way.

The program is built with gcc into a cache directory keyed by the source's sha256 (default /var/tmp/keepawake-<uid>, or
$KEEPAWAKE_CACHE); the record keeps the sha256 of the source and of the program. A loop is stopped by its recorded process id and by
nothing else. The operations (the compiler, the processes, the clock) are an object, so the tests give a fake one and start nothing.

    python3 -I bench/keepawake.py run --record FILE [--cpus 0,1] [--cache DIR] -- ARGV...

starts the loops, runs ARGV, stops the loops, writes the record (with ARGV and its exit code) and exits with ARGV's code; 3 when the
loops did not start (ARGV is then not run), 127 when ARGV could not be started. The P1 and P4 runners and the P3 capture take
--keep-awake and start and stop the loops themselves.
"""
import argparse
import datetime
import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(HERE, "keepawake.c")
CACHE_ENV = "KEEPAWAKE_CACHE"
COMPILER = ["gcc", "-O2"]
PROGRAM = "keepawake"
STOP_WAIT_S = 5.0
EXIT_NOT_STARTED, EXIT_NO_COMMAND = 3, 127
SETTINGLESS = ("smoke",)         # the phases whose blocks say nothing about a root's setting


class KeepAwakeError(Exception):
    pass


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def default_cache_dir():
    return os.environ.get(CACHE_ENV) or f"/var/tmp/keepawake-{os.getuid()}"


def utc(t):
    return datetime.datetime.fromtimestamp(t, datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _private_dir(path):
    """`path`, made if need be, owned by the caller and not writable by others: a program in it is run, often as root."""
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.stat(path)
    if st.st_uid != os.geteuid():
        raise KeepAwakeError(f"{path} is not owned by this user")
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise KeepAwakeError(f"{path} is writable by others")
    return path


class RealOps:
    """The operations on the machine: the compiler, the processes (by their pids) and the clock."""

    def __init__(self, compiler=None):
        self.compiler, self.procs = list(compiler or COMPILER), {}

    def online_cpus(self):
        with open("/sys/devices/system/cpu/online", encoding="ascii") as fh:
            text = fh.read().strip()
        cpus = []
        for part in text.split(","):
            lo, _dash, hi = part.partition("-")
            cpus += range(int(lo), int(hi or lo) + 1)
        return cpus

    def build(self, source, cache):
        """The program built from `source`, in `cache`/<sha256 of the source>/; one that is there is reused."""
        folder = _private_dir(os.path.join(_private_dir(cache), sha256_file(source)))
        path = os.path.join(folder, PROGRAM)
        if os.access(path, os.X_OK):
            return path
        fd, partial = tempfile.mkstemp(dir=folder, prefix=PROGRAM + ".")
        os.close(fd)
        try:
            done = subprocess.run([*self.compiler, "-o", partial, source], capture_output=True, text=True, check=False)
            if done.returncode != 0:
                raise KeepAwakeError(f"the compiler failed ({done.returncode}): {(done.stderr or done.stdout).strip()[:300]}")
            os.chmod(partial, 0o700)
            os.replace(partial, path)
        finally:
            if os.path.exists(partial):
                os.remove(partial)
        return path

    def spawn(self, argv):
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,   # noqa: SIM115
                                start_new_session=True)
        self.procs[proc.pid] = proc
        return proc.pid

    def alive(self, pid):
        proc = self.procs.get(pid)
        return proc is not None and proc.poll() is None

    def stop(self, pid):
        proc = self.procs.get(pid)
        if proc is None or proc.poll() is not None:
            return
        for send in (proc.terminate, proc.kill):
            send()
            try:
                proc.wait(STOP_WAIT_S)
                return
            except subprocess.TimeoutExpired:
                continue

    def now(self):
        return time.time()


class Loops:
    """The running loops: `cpus`, `pids` (the same order), when they started. `stop()` is for once; the second call gives the first's
    record."""

    def __init__(self, ops, cpus, pids, started, source_sha256, program_sha256):
        self.ops, self.cpus, self.pids, self.started = ops, list(cpus), list(pids), started
        self.source_sha256, self.program_sha256, self._record = source_sha256, program_sha256, None

    def stop(self):
        """Stop every loop by its pid, and say whether each was still running when the stop began."""
        if self._record is None:
            dead = [pid for pid in self.pids if not self.ops.alive(pid)]
            stopped = self.ops.now()
            for pid in self.pids:
                self.ops.stop(pid)
            self._record = {"cpus": self.cpus, "pids": self.pids, "source_sha256": self.source_sha256,
                            "program_sha256": self.program_sha256, "started_utc": utc(self.started), "stopped_utc": utc(stopped),
                            "all_alive_at_stop": not dead, "dead_at_stop": dead}
        return self._record


def start(ops=None, cache_dir=None, cpus=None, source=SOURCE):
    """Build the program and start one loop on each of `cpus` (default: every online CPU). Raises KeepAwakeError, with no loop left
    running, when it cannot. Only the main thread may start them: a loop's parent-death signal follows the thread that started it,
    so a loop started by another thread would end with that thread, not with the process."""
    if threading.current_thread() is not threading.main_thread():
        raise KeepAwakeError("the loops are started by the main thread only: a loop ends with the thread that started it")
    ops = ops or RealOps()
    cache = cache_dir or default_cache_dir()
    try:
        program = ops.build(source, cache)
        program_sha = sha256_file(program)
        cpus = list(ops.online_cpus() if cpus is None else cpus)
    except (OSError, ValueError) as exc:
        raise KeepAwakeError(str(exc)) from exc
    if not cpus:
        raise KeepAwakeError("no CPU to run a loop on")
    started, pids = ops.now(), []
    try:
        for cpu in cpus:
            pids.append(ops.spawn(["chrt", "--idle", "0", "taskset", "-c", str(cpu), program]))
    except OSError as exc:
        for pid in pids:
            ops.stop(pid)
        raise KeepAwakeError(f"cpu {cpu}: {exc}") from exc
    return Loops(ops, cpus, pids, started, sha256_file(source), program_sha)


def problems(record):
    """The reasons a run or a capture with this record (Loops.stop's) is not sound: a loop that was not running at its end."""
    if not record or record.get("all_alive_at_stop"):
        return []
    dead = record.get("dead_at_stop") or []
    return [f"keep-awake loops: {len(dead)} of {len(record.get('pids') or [])} were not running at the run's end "
            f"(pids {', '.join(map(str, dead))})"]


def ops_for(host):
    """The operations a runner starts its loops with: the host's own (a test's fake), else the real ones, which a simulated host
    must never get."""
    ops = getattr(host, "keepawake_ops", None)
    if ops is not None:
        return ops
    if getattr(host, "simulated", False):
        raise KeepAwakeError("a simulated host measures nothing: it has no keep-awake operations (host.keepawake_ops)")
    return RealOps()


class RunLoops:
    """The loops of one run, for a runner: `start()` before its timer gate (None, or the refusal's text), `stop()` after its last
    process, and again in its `finally`, which then does nothing. Without `enabled` both do nothing."""

    def __init__(self, host, enabled, cache_dir=None):
        self.host, self.enabled, self.cache_dir, self.loops, self.record = host, bool(enabled), cache_dir, None, None

    def start(self):
        if not self.enabled:
            return None
        try:
            self.loops = start(ops=ops_for(self.host), cache_dir=self.cache_dir)
        except KeepAwakeError as exc:
            return f"keep-awake loops did not start: {exc}"
        return None

    def stop(self):
        if self.loops is None:
            return None
        self.record = self.loops.stop()
        return self.record


def mixed_with(root, wanted):
    """Why a block with keep-awake `wanted` may not run in `root`, or None: another block of the root (ladder, health step, validation
    or campaign; a smoke says nothing) was made the other way. Both ways: a block's settings carry "keep_awake": true when it ran with
    the loops and nothing when it did not."""
    if not os.path.isdir(root):
        return None
    for phase in sorted(os.listdir(root)):
        base = os.path.join(root, phase)
        if phase in SETTINGLESS or not os.path.isdir(base):
            continue
        for name in sorted(os.listdir(base)):
            path = os.path.join(base, name, "block.json")
            if not os.path.isfile(path):
                continue
            try:
                with open(path, encoding="utf-8") as fh:
                    theirs = bool((json.load(fh).get("settings") or {}).get("keep_awake"))
            except (OSError, ValueError, AttributeError) as exc:
                return f"{path} cannot be read ({exc}): its keep-awake setting is not known"
            if theirs != bool(wanted):
                return (f"keep_awake is {'on' if wanted else 'off'}, but {phase}/{name} ran {'with the loops' if theirs else 'without the loops'}: "
                        "a ladder, a health step and a campaign share one setting, and a root holds one")
    return None


# --- the command line ---------------------------------------------------------------------------

def _raise_interrupt(signum, _frame):
    raise KeyboardInterrupt(signal.Signals(signum).name)


def run_command(args, ops):
    argv = list(args.command)
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        raise SystemExit("[-] run: name the command after --")
    cpus = [int(c) for c in args.cpus.split(",")] if args.cpus else None
    try:
        loops = start(ops=ops, cache_dir=args.cache, cpus=cpus)
    except KeepAwakeError as exc:
        print(f"[-] keep-awake loops did not start: {exc}", file=sys.stderr)
        return EXIT_NOT_STARTED
    code, saved = EXIT_NO_COMMAND, {}
    try:
        for sig in (signal.SIGTERM, signal.SIGHUP):
            saved[sig] = signal.signal(sig, _raise_interrupt)
        try:
            rc = subprocess.run(argv, check=False).returncode
            code = rc if rc >= 0 else 128 - rc
        except OSError as exc:
            print(f"[-] {argv[0]}: {exc}", file=sys.stderr)
        except KeyboardInterrupt:
            code = 130
    finally:
        record = loops.stop()
        for sig, old in saved.items():
            signal.signal(sig, old)
    record = {**record, "argv": argv, "exit_code": code}
    with open(args.record, "w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=1, sort_keys=True)
        fh.write("\n")
    for reason in problems(record):
        print(f"[!] {reason}", file=sys.stderr)
    return code


def main(argv=None, ops=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run", help="run a command with the loops up")
    run.add_argument("--record", required=True, help="where the loops' record (and the command's exit code) is written")
    run.add_argument("--cache", help=f"where the program is built (default ${CACHE_ENV}, else /var/tmp/keepawake-<uid>)")
    run.add_argument("--cpus", help="the CPUs to run a loop on, comma-separated (default: every online CPU)")
    run.add_argument("command", nargs=argparse.REMAINDER, help="-- ARGV...")
    args = ap.parse_args(argv)
    return run_command(args, ops)


if __name__ == "__main__":
    sys.exit(main())
