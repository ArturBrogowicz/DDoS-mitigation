"""eval/p4b_report.py: the figures of docs/P4B_DESIGN.md section 8, per run and arm, reported and never judged; offline, on runs of the fake host."""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (HERE, REPO, os.path.join(REPO, "eval"), os.path.join(REPO, "ml")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import p4_fake_host as F
import p4_runner as R
import p4_smoke as S
import p4b_report as REP
import p4b_traffic as PB


def block(root, arms, label, sources, **kw):
    return R.plan_block("smoke", 9101, root, arms=arms, sources={"loris": sources}, label=label, families=("loris",), study="p4b", **kw)


class ReportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp()
        R.run_block(F.FakeHost(modelled_attackers=6), block(cls.root, ["C"], "t1", 0))
        R.run_block(F.FakeHost(modelled_attackers=6), block(cls.root, ["M_pc_loris"], "t2", 250, thresholds=PB.SMOKE_POINT))
        R.run_block(F.FakeHost(modelled_attackers=6, root=False), block(cls.root, ["U_loris"], "t3", 500))
        cls.rows = R.read_index(cls.root)
        cls.m = next(x for x in cls.rows if x["arm"] == "M_pc_loris")
        with open(os.path.join(cls.root, cls.m["dir"], "gunicorn.log"), "a", encoding="utf-8") as fh:
            fh.write((S.WORKER_KILL + "\n") * 3)
        with open(os.path.join(cls.root, cls.m["dir"], "ban_events.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"kind": "slow_pc_capped", "what": "ban", "n": 7, "cap": 500}) + "\n")
            fh.write(json.dumps({"kind": "slow_pc_capped", "what": "close", "n": 4, "cap": 50}) + "\n")
        cls.rep = REP.report(cls.root)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, True)

    def run_of(self, arm):
        return next(r for r in self.rep["runs"] if r["arm"] == arm)

    def test_every_run_of_the_index_has_its_figures(self):
        self.assertEqual([r["dir"] for r in self.rep["runs"]], [x["dir"] for x in self.rows])
        self.assertEqual(self.rep["study"], "p4b")
        self.assertEqual(sorted(self.rep["arms"]), ["C", "M_pc_loris", "U_loris"])

    def test_the_figures_of_the_runs(self):
        m = self.run_of("M_pc_loris")
        self.assertEqual(m["worker_timeouts"], 3)
        self.assertEqual(m["held_back_by_the_cap"], {"bans_held_back": 7, "closes_held_back": 4, "events": 2})
        self.assertEqual(sorted(m["cgnat"]), ["CGNAT-12", "CGNAT-24"])
        for c in m["cgnat"].values():
            self.assertGreater(c["requests"], 0)
            self.assertEqual(c["answered"], sum(n for s, n in c["by_status"].items() if int(s) < 400))
        self.assertTrue(all(k.startswith("l4_slowconn_pc/") for k in m["bans_by_engine_and_role"]))
        self.assertIn("l4_slowconn_pc/attack", m["bans_by_engine_and_role"])
        self.assertGreater(m["connections_closed_by_role"]["attack"], 0)
        self.assertIsNotNone(m["launch_lag_s"])
        self.assertEqual(m["timer"]["probes"], len(m["timer"]["p99_ms"]))
        c = self.run_of("C")
        self.assertEqual((c["worker_timeouts"], c["bans_by_engine_and_role"], c["held_back_by_the_cap"]["events"]), (0, {}, 0))

    def test_an_arm_sums_its_runs(self):
        m = self.rep["arms"]["M_pc_loris"]
        r = self.run_of("M_pc_loris")
        self.assertEqual((m["runs"], m["worker_timeouts"], m["held_back_by_the_cap"]["bans_held_back"]), (1, 3, 7))
        self.assertEqual(m["cgnat"]["CGNAT-12"]["requests"], r["cgnat"]["CGNAT-12"]["requests"])
        self.assertEqual(m["largest_launch_lag_s"], r["launch_lag_s"])

    def test_every_invalid_run_is_listed_with_its_reasons(self):
        bad = [r for r in self.rep["runs"] if not r["valid"]]
        self.assertTrue(bad, "the run on a host without root is invalid")
        self.assertEqual([x["dir"] for x in self.rep["invalid_runs"]], [r["dir"] for r in bad])
        for x in self.rep["invalid_runs"]:
            self.assertTrue(x["reasons"])
        text = "\n".join(REP.lines(self.rep))
        for x in self.rep["invalid_runs"]:
            for why in x["reasons"]:
                self.assertIn(why, text)
        self.assertEqual(self.rep["arms"]["U_loris"]["invalid_runs"], 1)

    def test_it_judges_nothing(self):
        def keys(x):
            if isinstance(x, dict):
                for k, v in x.items():
                    yield str(k)
                    yield from keys(v)
            elif isinstance(x, list):
                for v in x:
                    yield from keys(v)
        names = {k.lower() for k in keys(self.rep)}
        for word in ("q", "verdict", "harm", "decision", "knee"):
            self.assertFalse([n for n in names if word in n.split("_")], word)
        text = "\n".join(REP.lines(self.rep))
        for word in ("verdict", "harm", "Q(", "met", "supported"):
            self.assertNotIn(word, text.replace("not judged", ""))

    def test_a_run_that_left_nothing_has_only_what_the_index_holds(self):
        with tempfile.TemporaryDirectory() as root:
            R.run_block(F.FakeHost(modelled_attackers=6), block(root, ["C"], "t1", 0))
            row = R.read_index(root)[0]
            shutil.rmtree(os.path.join(root, row["dir"]))
            r = REP.report(root)["runs"][0]
            self.assertEqual((r["worker_timeouts"], r["cgnat"], r["bans_by_engine_and_role"], r["launch_lag_s"]), (0, {}, {}, None))

    def test_a_root_of_p4_or_without_blocks_is_refused(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaisesRegex(ValueError, "not a root of P4b"):
                REP.report(root)
            R.run_block(F.FakeHost(modelled_attackers=6), R.plan_block("smoke", 9101, root, arms=["C"], families=("loris",)))
            with self.assertRaisesRegex(ValueError, "not a root of P4b|holds blocks of the study"):
                REP.report(root)

    def test_the_command_line(self):
        out = os.path.join(self.root, "figures.json")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(REP.main([self.root, "--json", out]), 0)
        self.assertIn("worker timeouts 3", buf.getvalue())
        with open(out, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["study"], "p4b")
        os.remove(out)
        with tempfile.TemporaryDirectory() as empty, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(REP.main([empty]), 2)


if __name__ == "__main__":
    unittest.main()
