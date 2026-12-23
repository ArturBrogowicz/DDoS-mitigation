"""P4b's ladder (eval/p4_ladder.py; docs/P4B_DESIGN.md sections 5 and 6, phase 3), on the fake host's runs: the same reading of a root as P4's,
a record that names the study, no mixture of studies, and `--unreachable 500` from the trial's run."""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (HERE, REPO, os.path.join(REPO, "eval"), os.path.join(REPO, "ml")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import p4_fake_host as F
import p4_ladder as L
import p4_outcome as OUT
import p4_runner as R
import p4b_traffic as PB
import test_p4_ladder as TL
import test_p4b_runner as BR

REC = R.PLACEHOLDER
LORIS = ("loris",)


class LadderRoot(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def run_level(self, level, repeat, harms=TL.ATTACK, attempt=1, study="p4b", **host):
        seed = PB.ladder_seed(PB.FAMILIES["loris"]["levels"].index(level), repeat) if study == "p4b" else 9101
        block = R.plan_block("ladder", seed, self.root, sources={"loris": level}, family="loris", label=f"l{level}r{repeat}", attempt=attempt,
                             families=LORIS, study=study)
        return R.run_block(F.FakeHost(modelled_attackers=harms, **host), block)


class KneeTest(LadderRoot):
    def test_the_knee_of_a_p4b_root_and_the_study_in_the_record(self):
        self.run_level(100, 1)
        self.run_level(100, 2)
        rec = L.knees(self.root, REC)
        self.assertEqual((rec["levels"], rec["halvings"], rec["family_set"]), ({"loris": 100}, 0, ["loris"]))
        self.assertEqual((rec["study"], rec["max_bans_per_min"]), ("p4b", 500))
        self.assertEqual(rec["results"]["loris"]["status"], "knee")

    def test_the_runner_takes_that_record_for_p4b_only(self):
        self.run_level(100, 1)
        self.run_level(100, 2)
        out = os.path.join(self.root, "knees.json")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(L.main([self.root, "--calibration", REC, "--out", out]), 0)
        block = BR.plan("validation", 4001, self.root, sources=BR.KNEE, knees=out)
        R.check_knees(block, F.FakeHost())
        with self.assertRaisesRegex(R.PlanError, "study p4b"):
            R.check_knees(R.plan_block("validation", 4001, self.root, sources=BR.KNEE, knees=out, families=LORIS), F.FakeHost())

    def test_a_level_above_the_third_waits_for_the_lower_ones_as_in_p4(self):
        self.run_level(100, 1, TL.NO_ATTACK)
        with self.assertRaisesRegex(R.PlanError, "runs only once every lower level has 2 sound repeats"):
            R.check_ladder_order(BR.plan("ladder", 9101, self.root, sources={"loris": 300}, family="loris", label="l300r1"))

    def test_p4s_record_names_no_study(self):
        other = tempfile.mkdtemp()
        for repeat in (1, 2):
            R.run_block(F.FakeHost(modelled_attackers=1), R.plan_block("ladder", 9101, other, sources={"loris": 100}, family="loris",
                                                                      label=f"l100r{repeat}", families=LORIS))
        rec = L.knees(other, REC)
        self.assertFalse({"study", "max_bans_per_min"} & set(rec))

    def test_a_mixture_of_studies_is_refused(self):
        self.run_level(100, 1)
        self.run_level(100, 2)
        os.makedirs(os.path.join(self.root, "smoke", "b9101_a1"))
        with open(os.path.join(self.root, "smoke", "b9101_a1", "block.json"), "w", encoding="utf-8") as fh:
            json.dump({"block": 9101, "settings": {}}, fh)                  # a P4 block: no study
        with self.assertRaisesRegex(ValueError, "a root holds one study"):
            L.knees(self.root, REC)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(L.main([self.root, "--calibration", REC, "--out", os.path.join(self.root, "k.json")]), 2)

    def test_a_ladder_that_ran_both_ways_in_one_root_cannot_be_run(self):
        self.run_level(100, 1)
        with self.assertRaisesRegex(R.PlanError, "holds blocks of the study p4b"):
            self.run_level(100, 2, study="p4")


class UnreachableTest(LadderRoot):
    """--unreachable 500 takes the trial's U_loris run at 500 sources and reads its conditions; the harm of the ladder is mocked, the record is
    read as it is."""

    def smoke_run(self, name="b9101_a1_s2", arm="U_loris", sources=500, study="p4b", started="2026-12-23T09:00:00Z", lag=2.0, opened=2900,
                  block_study="p4b", other_reasons=()):
        d = os.path.join(self.root, "smoke", name, arm)
        os.makedirs(d)
        man = {"phase": "smoke", "arm": arm, "sources": {"loris": sources, "post": 0}, **({"study": study} if study != "p4" else {})}
        with open(os.path.join(d, "manifest.json"), "w", encoding="utf-8") as fh:
            json.dump(man, fh)
        with open(os.path.join(d, "run.json"), "w", encoding="utf-8") as fh:
            json.dump({"started_utc": started, "arm": arm, "checks": {"ok": True, "reasons": []}, "stall": {"largest_launch_lag_s": lag},
                       "attack": {"planned": 3000, "opened": opened}}, fh)
        with open(os.path.join(self.root, "smoke", name, "block.json"), "w", encoding="utf-8") as fh:
            json.dump({"block": 9101, "study": block_study, "settings": {"study": block_study}}, fh)
        reasons = [*([f"x was launched {lag:.1f} s late (more than 10 s)"] if lag > 10 else []),
                   *([f"the attack opened {opened} of its 3000 connections, under the floor of 900"] if opened < 900 else []), *other_reasons]
        row = {"phase": "smoke", "block": 9101, "attempt": 1, "label": name, "arm": arm, "dir": f"smoke/{name}/{arm}", "block_dir": f"smoke/{name}"}
        with open(os.path.join(self.root, "index.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"event": "started", **row, "started_utc": started}) + "\n")
            fh.write(json.dumps({"event": "ended", **row, "valid": not reasons, "reasons": reasons, "ended_utc": started}) + "\n")
        return d

    def knees(self, s2, oom=None, **kw):
        harms = {"loris": {n: [0.0, 0.0] for n in (100, 175, 250, 300, 400)}}
        why = kw.pop("why", "2026-12-23: the trial's U_loris at 500 sources")
        spec = {"levels": [500], "why": why, "s2": s2, **({"oom": oom} if oom else {})}
        with mock.patch.object(L, "_ladder", return_value=("frozen", "x", 0, ("loris",), harms, {"loris": {}}, [])):
            return L.knees(self.root, REC, {"loris": spec})

    def test_a_run_that_was_not_reachable_makes_500_not_reachable(self):
        for kw in ({"lag": 10.5}, {"opened": 899}, {"lag": 14.0, "opened": 100}):
            self.root = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, self.root, True)
            d = self.smoke_run(**kw)
            rec = self.knees(d)
            res = rec["results"]["loris"]
            self.assertEqual((res["status"], res["top"], res["not_reachable"]), ("no knee", 400, [500]), kw)
            self.assertEqual((rec["study"], res["s2_started"]), ("p4b", "2026-12-23T09:00:00Z"))
            self.assertIn("not reachable", L.said("loris", res, "p4b"))
            reading = rec["unreachable"]["loris"]["reading"]
            self.assertEqual((reading["largest_launch_lag_s"], reading["connections_opened"], reading["both_hold"], reading["oom_note"]),
                             (kw.get("lag", 2.0), kw.get("opened", 2900), False, None))

    def test_a_run_that_reads_reachable_needs_a_dated_out_of_memory_note(self):
        d = self.smoke_run()
        with self.assertRaisesRegex(ValueError, "reads reachable.*out-of-memory"):
            self.knees(d)
        for bad in ("the kernel killed gunicorn", ""):
            with self.assertRaisesRegex(ValueError, "reads reachable"):
                self.knees(d, oom=bad)
        note = "2026-12-23: oom-killer took gunicorn at 140 s into the run"
        rec = self.knees(d, oom=note)
        reading = rec["unreachable"]["loris"]["reading"]
        self.assertEqual((reading["both_hold"], reading["oom_note"], reading["largest_launch_lag_s"], reading["connections_opened"]),
                         (True, note, 2.0, 2900))
        self.assertEqual(rec["results"]["loris"]["not_reachable"], [500])

    def test_a_run_invalid_for_another_reason_too_does_not_say_not_reachable(self):
        d = self.smoke_run(lag=11.0, other_reasons=["nginx was not alive at the end of the run"])
        with self.assertRaisesRegex(ValueError, "invalid for more than"):
            self.knees(d)

    def test_only_the_newest_trial_run_is_read(self):
        old = self.smoke_run(name="b9101_a1_s2", lag=11.0)
        new = self.smoke_run(name="b9101_a1_s2b", lag=12.0)
        with self.assertRaisesRegex(ValueError, "not the newest"):
            self.knees(old)
        self.assertEqual(self.knees(new)["results"]["loris"]["not_reachable"], [500])

    def test_the_note_is_p4bs_only(self):
        other = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other, True)
        for repeat in (1, 2):
            R.run_block(F.FakeHost(modelled_attackers=1), R.plan_block("ladder", 9101, other, sources={"loris": 100}, family="loris",
                                                                      label=f"l100r{repeat}", families=LORIS))
        with self.assertRaisesRegex(ValueError, "P4b's"):
            L.knees(other, REC, {"loris": {"levels": [500], "why": "2026-12-23: x", "s2": "x", "oom": "2026-12-23: y"}})

    def test_only_a_trial_run_at_500_of_this_root_is_taken(self):
        for k, kw in enumerate(({"arm": "M_pc_loris"}, {"sources": 250}, {"study": "p4"})):
            self.root = tempfile.mkdtemp()                       # a root of its own for each case
            self.addCleanup(shutil.rmtree, self.root, True)
            d = self.smoke_run(**kw)
            with self.assertRaisesRegex(ValueError, "--s2"):
                self.knees(d)
        outside = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, outside, True)
        os.makedirs(os.path.join(outside, "U_loris"))
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.smoke_run()
        with self.assertRaisesRegex(ValueError, "under"):
            self.knees(os.path.join(outside, "U_loris"))

    def test_a_mixed_root_is_refused_whichever_study_a_set_would_give_first(self):
        d = self.smoke_run(lag=11.0)
        os.makedirs(os.path.join(self.root, "validation", "b4001_a1"))
        with open(os.path.join(self.root, "validation", "b4001_a1", "block.json"), "w", encoding="utf-8") as fh:
            json.dump({"block": 4001, "settings": {}}, fh)               # a block of P4
        with self.assertRaisesRegex(ValueError, "a root holds one study"):
            self.knees(d)

    def test_the_reading_must_be_dated_before_the_ladder(self):
        d = self.smoke_run(started="2026-12-25T09:00:00Z", lag=11.0)
        with open(os.path.join(self.root, "index.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"event": "started", "phase": "ladder", "block": 9101, "attempt": 1, "label": "l100r1", "arm": "C",
                                 "dir": "x", "block_dir": "x", "started_utc": "2026-12-24T10:00:00Z"}) + "\n")
        with self.assertRaisesRegex(ValueError, "after the ladder's first run"):
            self.knees(d)

    def test_the_command_line_takes_the_note(self):
        with mock.patch.object(L, "knees", return_value={"levels": {}, "halvings": 0, "calibration_status": "x", "study": "p4b",
                                                                  "results": {"loris": {"status": "knee", "level": 100, "next_level": None, "top": None,
                                                                                        "not_reachable": []}}}) as knees, \
                contextlib.redirect_stdout(io.StringIO()):
            L.main([self.root, "--calibration", REC, "--out", os.path.join(self.root, "k.json"), "--unreachable", "500", "--s2", "x",
                    "--why", "2026-12-23: a", "--oom", "2026-12-23: b"])
        self.assertEqual(knees.call_args.args[2]["loris"]["oom"], "2026-12-23: b")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            L.main([self.root, "--calibration", REC, "--out", "k", "--oom", "2026-12-23: b"])


class SaidTest(unittest.TestCase):
    RES = {"status": "no knee", "top": 400, "not_reachable": [], "level": None, "next_level": None}

    def test_p4b_names_profile_r_with_buffered_uploads(self):
        text = L.said("loris", dict(self.RES), "p4b")
        self.assertIn("did not harm profile R with buffered uploads up to 400 sources", text)
        self.assertIn(OUT.NO_HARM_P4B.format(name="Slowloris", top=400), text)

    def test_p4_says_what_it_said(self):
        text = L.said("loris", dict(self.RES))
        self.assertIn("did not harm profile R up to 400 sources", text)
        self.assertNotIn("buffered", text)
        self.assertEqual(text, L.said("loris", dict(self.RES), "p4"))


class RepeatCapTest(unittest.TestCase):
    def test_a_repeat_whose_control_stays_unhealthy_is_named(self):
        rows = [{"phase": "ladder", "block": 9101, "attempt": a, "label": "l100r1", "arm": arm, "valid": True,
                 "dir": f"ladder/b9101_a{a}_l100r1/{arm}"} for a in (1, 2, 3) for arm in ("C", "U_loris")]
        block = BR.plan("ladder", 9101, "/r", sources=BR.KNEE, family="loris", label="l100r1", attempt=4)
        with mock.patch.object(R, "read_index", return_value=rows), mock.patch.object(R, "run_record", return_value={"control_reasons": ["x"]}):
            with self.assertRaisesRegex(R.PlanError, "not completed: control health"):
                R.check_attempt(block)
            old = R.plan_block("ladder", 9101, "/r", sources=BR.KNEE, family="loris", label="l100r1", attempt=4, families=LORIS)
            with self.assertRaises(R.PlanError) as why:
                R.check_attempt(old)
        self.assertNotIn("not completed", str(why.exception))


if __name__ == "__main__":
    unittest.main()
