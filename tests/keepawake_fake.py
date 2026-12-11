"""Fake operations for bench/keepawake.py, for the tests of the loops, of the P1 and P4 runners and of the P3 capture: no program
is built and no process is started. Not a test module itself."""
import itertools
import os
import tempfile


class FakeOps:
    """What bench/keepawake.RealOps does, on paper. `events` is the order of what happened ("build", "spawn:<cpu>", "stop:<pid>"),
    and a test may append its own marks to it; `clock` gives the time (the host's, in a runner test)."""

    def __init__(self, cpus=range(8), clock=None, dies_after_spawn=(), spawn_fails_at=None, build_fails=False):
        self.cpus, self.clock = list(cpus), clock
        self.dies_after_spawn, self.spawn_fails_at, self.build_fails = set(dies_after_spawn), spawn_fails_at, build_fails
        self.events, self.spawned, self.stopped, self.running = [], [], [], set()
        self.pids, self.ticks = itertools.count(5000), itertools.count()
        self._tmp = None

    def online_cpus(self):
        return list(self.cpus)

    def build(self, source, cache_dir):
        """A stand-in file in a temporary directory of its own, never in `cache_dir`: a runner test leaves the default directory,
        where real loops are built, untouched."""
        self.events.append("build")
        if self.build_fails:
            raise OSError("no compiler")
        if self._tmp is None:
            self._tmp = tempfile.TemporaryDirectory(prefix="fake-keepawake-")
        path = os.path.join(self._tmp.name, "fake-keepawake")
        with open(path, "wb") as fh:
            fh.write(b"fake program")
        return path

    def spawn(self, argv):
        if self.spawn_fails_at is not None and len(self.spawned) == self.spawn_fails_at:
            raise OSError("chrt: not found")
        pid = next(self.pids)
        cpu = int(argv[argv.index("-c") + 1])
        self.spawned.append(list(argv))
        self.running.add(pid)
        self.events.append(f"spawn:{cpu}")
        if cpu in self.dies_after_spawn:
            self.running.discard(pid)
        return pid

    def alive(self, pid):
        return pid in self.running

    def die(self, pid):
        self.running.discard(pid)

    def stop(self, pid):
        self.stopped.append(pid)
        self.events.append(f"stop:{pid}")
        self.running.discard(pid)

    def now(self):
        return self.clock() if self.clock else 1_800_000_000.0 + next(self.ticks)
