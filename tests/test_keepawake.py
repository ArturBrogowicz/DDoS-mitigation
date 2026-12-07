"""The keep-awake loops (bench/keepawake.py, bench/keepawake.c) and the P3 capture's use of them, offline: the operations are fakes
(tests/keepawake_fake.py), so no loop runs. One test builds the program with the compiler and does not run it."""
import contextlib
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (HERE, REPO, os.path.join(REPO, "bench"), os.path.join(REPO, "ml")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import capture_l7 as CAP
import keepawake as KA
import keepawake_fake as KF
import p3_fixtures as PF

import l7_dataset as D


class TempCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = self.tmp.name
        self.cache = os.path.join(self.dir, "cache")


class BuildTest(TempCase):
    @unittest.skipUnless(shutil.which("gcc"), "needs gcc")
    def test_the_program_is_built_once_into_a_directory_keyed_by_its_source(self):
        ops = KA.RealOps()
        path = ops.build(KA.SOURCE, self.cache)
        self.assertTrue(os.access(path, os.X_OK))
        self.assertIn(KA.sha256_file(KA.SOURCE), path)
        mtime = os.stat(path).st_mtime_ns
        self.assertEqual(ops.build(KA.SOURCE, self.cache), path)
        self.assertEqual(os.stat(path).st_mtime_ns, mtime, "a built program is reused")
        self.assertEqual(stat.S_IMODE(os.stat(self.cache).st_mode) & 0o077, 0, "the cache is private to its owner")

    def test_a_compiler_that_fails_is_an_error_with_its_output(self):
        ops = KA.RealOps(compiler=[sys.executable, "-c", "import sys; sys.stderr.write('boom'); sys.exit(1)"])
        with self.assertRaisesRegex(KA.KeepAwakeError, "boom"):
            ops.build(KA.SOURCE, self.cache)
        self.assertEqual([n for n in os.listdir(self.cache) if os.listdir(os.path.join(self.cache, n))], [], "no half-built program stays")

    def test_a_cache_directory_that_others_can_write_is_refused(self):
        os.makedirs(self.cache, mode=0o777)
        os.chmod(self.cache, 0o777)
        with self.assertRaisesRegex(KA.KeepAwakeError, "writable by others"):
            KA.RealOps(compiler=["true"]).build(KA.SOURCE, self.cache)

    def test_the_source_is_a_pause_loop(self):
        with open(KA.SOURCE, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("__builtin_ia32_pause", text)
        self.assertTrue(text.lstrip().startswith("/*"), "a comment says what it is for")


class StartStopTest(TempCase):
    def start(self, **kw):
        self.ops = KF.FakeOps(**{k: v for k, v in kw.items() if k not in ("cpus_arg",)})
        return KA.start(ops=self.ops, cache_dir=self.cache, cpus=kw.get("cpus_arg"))

    def test_one_loop_per_online_cpu_pinned_and_at_idle_priority(self):
        loops = self.start()
        self.assertEqual(loops.cpus, list(range(8)))
        self.assertEqual(len(loops.pids), 8)
        for cpu, argv in zip(range(8), self.ops.spawned):
            self.assertEqual(argv[:6], ["chrt", "--idle", "0", "taskset", "-c", str(cpu)])
            self.assertTrue(argv[6].endswith("fake-keepawake"))

    def test_the_cpus_can_be_named(self):
        loops = self.start(cpus_arg=[0, 1])
        self.assertEqual((loops.cpus, len(loops.pids)), ([0, 1], 2))

    def test_the_record_names_cpus_pids_hashes_and_times(self):
        loops = self.start()
        rec = loops.stop()
        self.assertEqual(rec["cpus"], list(range(8)))
        self.assertEqual(rec["pids"], loops.pids)
        self.assertEqual(rec["source_sha256"], KA.sha256_file(KA.SOURCE))
        self.assertRegex(rec["program_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(rec["started_utc"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertRegex(rec["stopped_utc"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual((rec["all_alive_at_stop"], rec["dead_at_stop"]), (True, []))
        self.assertEqual(json.loads(json.dumps(rec)), rec)

    def test_stop_signals_exactly_the_recorded_pids_and_only_once(self):
        loops = self.start()
        first = loops.stop()
        self.assertEqual(sorted(self.ops.stopped), sorted(loops.pids))
        self.assertEqual(loops.stop(), first)
        self.assertEqual(len(self.ops.stopped), 8, "a second stop signals nothing")

    def test_a_loop_that_died_is_in_the_record_and_the_others_are_still_stopped(self):
        loops = self.start()
        self.ops.die(loops.pids[3])
        rec = loops.stop()
        self.assertEqual((rec["all_alive_at_stop"], rec["dead_at_stop"]), (False, [loops.pids[3]]))
        self.assertEqual(len(self.ops.stopped), 8)
        self.assertTrue(KA.problems(rec))

    def test_a_loop_that_never_ran_is_found_dead_at_stop(self):
        loops = self.start(dies_after_spawn=(2,))
        self.assertEqual(loops.stop()["dead_at_stop"], [loops.pids[2]])

    def test_a_failed_spawn_stops_the_loops_already_started_and_raises(self):
        ops = KF.FakeOps(spawn_fails_at=3)
        with self.assertRaisesRegex(KA.KeepAwakeError, "chrt: not found"):
            KA.start(ops=ops, cache_dir=self.cache)
        self.assertEqual(len(ops.stopped), 3)
        self.assertEqual(ops.running, set())

    def test_a_failed_build_raises_and_starts_nothing(self):
        ops = KF.FakeOps(build_fails=True)
        with self.assertRaisesRegex(KA.KeepAwakeError, "no compiler"):
            KA.start(ops=ops, cache_dir=self.cache)
        self.assertEqual(ops.spawned, [])

    def test_no_cpu_is_an_error(self):
        with self.assertRaisesRegex(KA.KeepAwakeError, "no CPU"):
            KA.start(ops=KF.FakeOps(cpus=[]), cache_dir=self.cache)

    def test_a_thread_other_than_the_main_one_cannot_start_loops(self):
        ops, raised = KF.FakeOps(), []

        def worker():
            try:
                KA.start(ops=ops, cache_dir=self.cache)
            except KA.KeepAwakeError as exc:
                raised.append(str(exc))

        t = threading.Thread(target=worker)
        t.start()
        t.join()
        self.assertEqual(len(raised), 1)
        self.assertIn("main thread", raised[0])
        self.assertEqual((ops.events, ops.spawned), ([], []))

    def test_the_cache_defaults_to_the_variable_and_then_to_var_tmp(self):
        with mock_env({KA.CACHE_ENV: "/somewhere"}):
            self.assertEqual(KA.default_cache_dir(), "/somewhere")
        with mock_env({KA.CACHE_ENV: None}):
            self.assertTrue(KA.default_cache_dir().startswith("/var/tmp/"))


class ProblemsTest(unittest.TestCase):
    def test_a_record_with_every_loop_alive_has_no_problem(self):
        self.assertEqual(KA.problems({"all_alive_at_stop": True, "dead_at_stop": [], "pids": [1, 2]}), [])

    def test_a_dead_loop_is_one_reason_naming_the_count(self):
        reasons = KA.problems({"all_alive_at_stop": False, "dead_at_stop": [7], "pids": [6, 7, 8]})
        self.assertEqual(len(reasons), 1)
        self.assertRegex(reasons[0], r"keep-awake loops: 1 of 3 .*not running at the run's end")


class RunLoopsTest(TempCase):
    class Host:
        simulated = True

    def test_a_run_without_the_option_starts_nothing_and_records_nothing(self):
        host = self.Host()
        host.keepawake_ops = KF.FakeOps()
        run = KA.RunLoops(host, False, cache_dir=self.cache)
        self.assertIsNone(run.start())
        self.assertIsNone(run.stop())
        self.assertEqual(host.keepawake_ops.events, [])

    def test_a_simulated_host_without_operations_never_gets_real_loops(self):
        run = KA.RunLoops(self.Host(), True, cache_dir=self.cache)
        refusal = run.start()
        self.assertRegex(refusal, "keep-awake loops did not start")
        self.assertIsNone(run.stop())

    def test_start_failure_is_the_refusal_text_and_stop_has_nothing_to_do(self):
        host = self.Host()
        host.keepawake_ops = KF.FakeOps(build_fails=True)
        run = KA.RunLoops(host, True, cache_dir=self.cache)
        self.assertRegex(run.start(), r"keep-awake loops did not start: .*no compiler")
        self.assertIsNone(run.stop())

    def test_the_fake_operations_write_nothing_where_real_loops_are_built(self):
        target = os.path.join(self.dir, "default-cache")      # a runner's loops use the default directory (no cache_dir)
        host = self.Host()
        host.keepawake_ops = KF.FakeOps()
        with mock_env({KA.CACHE_ENV: target}):
            run = KA.RunLoops(host, True)
            self.assertIsNone(run.start())
            run.stop()
        self.assertFalse(os.path.exists(target))

    def test_stop_before_start_is_nothing_and_a_started_run_stops_once(self):
        host = self.Host()
        host.keepawake_ops = ops = KF.FakeOps()
        run = KA.RunLoops(host, True, cache_dir=self.cache)
        self.assertIsNone(run.stop())
        self.assertIsNone(run.start())
        rec = run.stop()
        self.assertEqual(run.stop(), rec)
        self.assertEqual(len(ops.stopped), 8)


class MixedSettingsTest(TempCase):
    def block(self, phase, name, keep=None):
        d = os.path.join(self.dir, phase, name)
        os.makedirs(d)
        settings = {"halvings": 0}
        if keep is not None:
            settings["keep_awake"] = keep
        with open(os.path.join(d, "block.json"), "w", encoding="utf-8") as fh:
            json.dump({"settings": settings}, fh)

    def test_blocks_of_one_setting_are_not_mixed_either_way(self):
        self.block("ladder", "b1_a1")
        self.assertIsNone(KA.mixed_with(self.dir, False))
        self.assertRegex(KA.mixed_with(self.dir, True), r"keep_awake.*b1_a1.*without")
        self.block("ladder", "b2_a1", True)
        self.assertRegex(KA.mixed_with(self.dir, False), r"keep_awake.*b2_a1.*with the loops")

    def test_a_root_of_blocks_with_the_loops_takes_a_block_with_them(self):
        self.block("health", "b1_a1", True)
        self.block("ladder", "b2_a1", True)
        self.assertIsNone(KA.mixed_with(self.dir, True))

    def test_smoke_blocks_do_not_count_and_an_empty_root_is_fine(self):
        self.assertIsNone(KA.mixed_with(self.dir, True))
        self.assertIsNone(KA.mixed_with(os.path.join(self.dir, "nowhere"), True))
        self.block("smoke", "b9_a1")
        self.assertIsNone(KA.mixed_with(self.dir, True))

    def test_a_block_file_that_cannot_be_read_is_not_taken_for_a_setting(self):
        os.makedirs(os.path.join(self.dir, "ladder", "b1_a1"))
        with open(os.path.join(self.dir, "ladder", "b1_a1", "block.json"), "w", encoding="utf-8") as fh:
            fh.write("{")
        self.assertRegex(KA.mixed_with(self.dir, True), "block.json")


class CliTest(TempCase):
    def run_cli(self, *argv, ops=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = KA.main(list(argv), ops=ops)
        return code, out.getvalue(), err.getvalue()

    def test_run_starts_the_loops_runs_the_command_stops_them_and_writes_the_record(self):
        ops, record = KF.FakeOps(), os.path.join(self.dir, "rec.json")
        mark = os.path.join(self.dir, "ran")
        code, _o, _e = self.run_cli("run", "--record", record, "--cache", self.cache, "--",
                                    sys.executable, "-c", f"open({mark!r}, 'w').write('x')", ops=ops)
        self.assertEqual(code, 0)
        self.assertTrue(os.path.isfile(mark))
        with open(record, encoding="utf-8") as fh:
            rec = json.load(fh)
        self.assertEqual((len(rec["pids"]), rec["all_alive_at_stop"], rec["exit_code"]), (8, True, 0))
        self.assertEqual(rec["argv"][0], sys.executable)
        self.assertEqual(len(ops.stopped), 8)
        self.assertEqual(ops.events.index("build") < ops.events.index("spawn:0") < ops.events.index(f"stop:{rec['pids'][0]}"), True)

    def test_the_exit_code_is_the_commands(self):
        ops, record = KF.FakeOps(), os.path.join(self.dir, "rec.json")
        code, _o, _e = self.run_cli("run", "--record", record, "--cache", self.cache, "--", sys.executable, "-c", "raise SystemExit(7)", ops=ops)
        self.assertEqual(code, 7)
        with open(record, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["exit_code"], 7)
        self.assertEqual(len(ops.stopped), 8)

    def test_a_command_that_cannot_start_still_has_its_loops_stopped(self):
        ops, record = KF.FakeOps(), os.path.join(self.dir, "rec.json")
        code, _o, err = self.run_cli("run", "--record", record, "--cache", self.cache, "--", "/nonexistent/command", ops=ops)
        self.assertEqual(code, 127)
        self.assertEqual(len(ops.stopped), 8)
        self.assertIn("/nonexistent/command", err)
        self.assertTrue(os.path.isfile(record))

    def test_loops_that_failed_to_start_mean_the_command_does_not_run(self):
        ops, record = KF.FakeOps(build_fails=True), os.path.join(self.dir, "rec.json")
        mark = os.path.join(self.dir, "ran")
        code, _o, err = self.run_cli("run", "--record", record, "--cache", self.cache, "--",
                                     sys.executable, "-c", f"open({mark!r}, 'w').write('x')", ops=ops)
        self.assertEqual(code, 3)
        self.assertFalse(os.path.exists(mark))
        self.assertIn("did not start", err)

    def test_a_dead_loop_is_said_on_stderr_and_in_the_record_and_the_code_stays_the_commands(self):
        ops, record = KF.FakeOps(dies_after_spawn=(1,)), os.path.join(self.dir, "rec.json")
        code, _o, err = self.run_cli("run", "--record", record, "--cache", self.cache, "--", sys.executable, "-c", "pass", ops=ops)
        self.assertEqual(code, 0)
        self.assertIn("not running", err)
        with open(record, encoding="utf-8") as fh:
            self.assertFalse(json.load(fh)["all_alive_at_stop"])

    def test_cpus_can_be_named_and_a_command_is_needed(self):
        ops, record = KF.FakeOps(), os.path.join(self.dir, "rec.json")
        code, _o, _e = self.run_cli("run", "--record", record, "--cache", self.cache, "--cpus", "0,1", "--", sys.executable, "-c", "pass", ops=ops)
        self.assertEqual((code, len(ops.stopped)), (0, 2))
        with self.assertRaises(SystemExit):
            self.run_cli("run", "--record", record, "--cache", self.cache, ops=ops)


class CaptureTest(TempCase):
    def record(self):
        loops = KA.start(ops=KF.FakeOps(), cache_dir=self.cache)
        return loops.stop()

    def test_the_host_block_carries_the_record_only_when_there_is_one(self):
        self.assertNotIn("keep_awake", CAP.host_record(2, 8, "0" * 64))
        rec = self.record()
        self.assertEqual(CAP.host_record(2, 8, "0" * 64, keep_awake=rec)["keep_awake"], rec)

    def test_a_manifest_with_the_record_in_its_host_block_passes_the_manifest_checks(self):
        ents = PF.entities("2026-12-test", 9201)
        _d, m = PF.capture(self.dir, "2026-12-test", 9201, "pilot", ents)
        self.assertEqual(D.manifest_problems(m), [])
        m["host"] = dict(m["host"], keep_awake=self.record())
        PF.resign(m)
        self.assertEqual(D.manifest_problems(m), [])

    def test_the_capture_is_good_only_when_every_loop_ran(self):
        rec = self.record()
        self.assertTrue(CAP.loops_sound(None))
        self.assertTrue(CAP.loops_sound(rec))
        self.assertFalse(CAP.loops_sound({**rec, "all_alive_at_stop": False, "dead_at_stop": rec["pids"][:1]}))

    def test_the_option_is_a_p3_option(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
            sys.argv, saved = ["capture_l7.py", "--pipeline", "legacy", "--keep-awake", "--plan"], sys.argv
            try:
                CAP.main()
            finally:
                sys.argv = saved
        self.assertIn("keep-awake", err.getvalue())

    def test_the_plan_takes_the_option_and_starts_nothing(self):
        out = io.StringIO()
        saved = sys.argv
        sys.argv = ["capture_l7.py", "--plan", "--version", "2026-11-v1", "--seed", "9201", "--seed-role", "pilot", "--keep-awake"]
        try:
            with contextlib.redirect_stdout(out):
                code = CAP.main()
        finally:
            sys.argv = saved
        self.assertEqual(code, 0)


class CaptureLoopsStopTest(TempCase):
    """run_p3 stops the loops it started on every path out, also when the capture fails before its testbed exists or its clean-up
    raises. The store, the root check, the testbed suite and the capture are stand-ins: nothing is captured."""

    def run_p3(self, make_capture_dir=None, capture=None):
        import l7_store
        loops = mock.Mock()
        loops.stop.return_value = {"all_alive_at_stop": True, "pids": [1], "dead_at_stop": []}
        suite = types.ModuleType("test_distributed_suite")
        for name in ("cleanup_all", "create_host_bridge", "create_server_ns"):
            setattr(suite, name, mock.Mock())
        args = types.SimpleNamespace(store=self.dir, version="2026-12-test", keep_awake=True)
        plan = {"seed": 9201, "seed_role": "pilot", "entities": [], "duration_s": 1.0}
        with contextlib.ExitStack() as st:
            st.enter_context(mock.patch.object(l7_store, "version_dir", return_value=self.dir))
            st.enter_context(mock.patch.object(l7_store, "refused_roots", return_value=[]))
            st.enter_context(mock.patch.object(l7_store, "store_owner", return_value=(0, 0)))
            st.enter_context(mock.patch.object(l7_store, "capture_id", return_value="cid"))
            st.enter_context(mock.patch.object(l7_store, "make_capture_dir",
                                               side_effect=make_capture_dir or (lambda vdir, cid: (self.dir, self.dir))))
            st.enter_context(mock.patch.object(CAP.os, "geteuid", return_value=0))
            st.enter_context(mock.patch.object(CAP.os, "access", return_value=True))
            st.enter_context(mock.patch.object(CAP, "require_clean_tree", return_value={"dirty": False}))
            st.enter_context(mock.patch.object(CAP, "cleanup_l7_topology"))
            st.enter_context(mock.patch.object(CAP, "P3Capture", return_value=capture or mock.Mock()))
            st.enter_context(mock.patch.object(CAP.KA, "start", return_value=loops))
            st.enter_context(mock.patch.dict(sys.modules, {"test_distributed_suite": suite}))
            st.enter_context(mock.patch.object(CAP, "S", None, create=True))     # run_p3 sets the module's S: it does not outlive the test
            st.enter_context(contextlib.redirect_stdout(io.StringIO()))
            try:
                CAP.run_p3(args, plan)
            except Exception as exc:
                return loops, exc
        return loops, None

    def test_a_failure_before_the_testbed_exists_still_stops_the_loops(self):
        loops, exc = self.run_p3(make_capture_dir=OSError("the store is full"))
        self.assertIsInstance(exc, OSError)
        loops.stop.assert_called_once_with()

    def test_a_clean_up_that_raises_still_stops_the_loops(self):
        cap = mock.Mock()
        cap.topology.side_effect = ValueError("no bridge")
        cap.kill_all.side_effect = RuntimeError("kill failed")
        loops, exc = self.run_p3(capture=cap)
        self.assertIsInstance(exc, RuntimeError)
        loops.stop.assert_called_once_with()


@contextlib.contextmanager
def mock_env(changes):
    saved = {k: os.environ.get(k) for k in changes}
    try:
        for k, v in changes.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        yield
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
