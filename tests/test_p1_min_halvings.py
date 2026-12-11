"""P1's minimum of one benign halving and its address limit of 174 (docs/P1_MEMORY_DEPARTURE_2026-12.md): the option --min-halvings in
ml/p1_traffic.py next_step, eval/p1_analysis.py and eval/p1_runner.py, and ml/p1_address_limit.json. Offline. Without the option
the rule and the plans are those the registration files give, which the other P1 test modules pin."""
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (HERE, REPO, os.path.join(REPO, "eval"), os.path.join(REPO, "ml"), os.path.join(REPO, "bench")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import p1_analysis as A
import p1_fake_host as F
import p1_records as REC
import p1_runner as R
import p1_traffic as PT

import l7_backend

SICK = (["Q(C) is 98.00 %"], [])
LEAN = {"tpcw_browsing": 4, "search_user": 2, "exporter": 1, "flash_crowd": 1, "api_bulk": 1}
NO_LIMIT_FILE = os.path.join(tempfile.gettempdir(), "no-p1-address-limit", "p1_address_limit.json")      # never created
RECORD = os.path.join(REPO, "bench", "calibration", "ddos-mitigation-2026-11-16.json")      # the record in use, read only
NOTE = "docs/P1_MEMORY_DEPARTURE_2026-12.md"


def step(h, *reasons, sound=True):
    return {"halvings": h, "sound": sound, "reasons": list(reasons) if reasons else [[], []]}


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class NextStepMinimumTest(unittest.TestCase):
    """ml/p1_traffic.py next_step(minimum): the rule starts at the minimum, and nothing else of it moves."""

    def test_the_first_step_runs_at_the_minimum_and_a_healthy_one_freezes_it(self):
        got = PT.next_step([], minimum=1)
        self.assertEqual((got["decision"], got["next_halvings"]), ("run", 1))
        got = PT.next_step([step(1)], minimum=1)
        self.assertEqual((got["decision"], got["benign_halvings"]), ("frozen", 1))
        self.assertIn("1 halvings", got["why"])

    def test_an_unhealthy_control_fires_the_rule_once_more_and_the_floor_stays(self):
        got = PT.next_step([step(1, *SICK)], minimum=1)
        self.assertEqual((got["decision"], got["next_halvings"]), ("run", 2))
        got = PT.next_step([step(1, *SICK), step(2)], minimum=1)
        self.assertEqual((got["decision"], got["benign_halvings"]), ("frozen", 2))
        got = PT.next_step([step(1, *SICK), step(2, *SICK)], minimum=1)
        self.assertEqual((got["decision"], got["benign_halvings"]), ("refused", None))
        self.assertIn("does not reach health at the floor of 2 halvings", got["why"])

    def test_no_step_runs_at_0_halvings_under_the_minimum(self):
        for steps in ([step(0)], [step(0, *SICK), step(1)], [step(1), step(2)], [step(2)]):
            with self.subTest(steps=steps):
                got = PT.next_step(steps, minimum=1)
                self.assertEqual(got["decision"], "refused")
        self.assertIn("ran at 0 halvings while the rule stood at 1", PT.next_step([step(0)], minimum=1)["why"])

    def test_an_unsound_step_is_re_run_at_the_minimum_within_the_limit(self):
        unsound = step(1, sound=False)
        got = PT.next_step([unsound], minimum=1)
        self.assertEqual((got["decision"], got["next_halvings"]), ("run", 1))
        self.assertEqual(PT.next_step([unsound, unsound, step(1)], minimum=1)["benign_halvings"], 1)
        got = PT.next_step([unsound, unsound, unsound], minimum=1)
        self.assertEqual(got["decision"], "refused")
        self.assertIn("no reading", got["why"])

    def test_a_client_side_limit_stops_the_rule_at_the_minimum_as_before(self):
        sick = {"dir": "health/h1", "halvings": 1, "sound": True, "reasons": [["Q(C) is 98.00 %"], []], "server_q": [99.5, 100.0]}
        got = PT.next_step([sick], minimum=1)
        self.assertEqual((got["decision"], got["stopped_step"]), ("stopped", "health/h1"))
        fire = PT.next_step([sick], {"health/h1": {"action": "fire", "text": "decision of 2026-11-05"}}, minimum=1)
        self.assertEqual((fire["decision"], fire["next_halvings"]), ("run", 2))
        again = PT.next_step([sick], {"health/h1": {"action": "repeat", "text": "decision of 2026-11-05"}}, minimum=1)
        self.assertEqual((again["decision"], again["next_halvings"]), ("run", 1))

    def test_without_the_option_the_rule_is_the_registered_one(self):
        sequences = ([], [step(0)], [step(0, *SICK)], [step(0, *SICK), step(1)], [step(0, *SICK), step(1, *SICK), step(2)],
                     [step(0, *SICK), step(1, *SICK), step(2, *SICK)], [step(1)], [step(0, sound=False)])
        for steps in sequences:
            with self.subTest(steps=steps):
                self.assertEqual(PT.next_step(steps, minimum=0), PT.next_step(steps))
        self.assertEqual(PT.next_step([])["next_halvings"], 0)
        self.assertEqual(PT.next_step([step(1)])["decision"], "refused")

    def test_the_minimum_is_an_int_up_to_the_floor(self):
        for bad in (-1, 3, True, 1.0, "1", None):
            with self.subTest(bad=bad), self.assertRaisesRegex(PT.PlanError, "min_halvings"):
                PT.next_step([], minimum=bad)
        self.assertEqual(PT.next_step([], minimum=2)["next_halvings"], 2)
        self.assertEqual(PT.next_step([step(2, *SICK)], minimum=2)["decision"], "refused")


class AddressLimitDecisionTest(unittest.TestCase):
    """ml/p1_address_limit.json: the dated decision on the smoke's read (ml/p1_prereg_5.json address_limit)."""

    def test_the_decision_file_gives_174_and_names_its_note(self):
        got = read_json(PT.ADDRESS_LIMIT_FILE)
        self.assertEqual(PT.address_limit(), 174)
        self.assertEqual(got["limit"], 174)
        self.assertLessEqual(got["limit"], PT.prereg_5()["address_limit"]["ceiling"])
        self.assertRegex(got["decision"], r"2026-12-05 20:18 UTC")
        self.assertRegex(got["approved"], r"2026-12-05 20:46 UTC")
        self.assertEqual(got["note"], NOTE)
        self.assertTrue(os.path.isfile(os.path.join(REPO, NOTE)))
        self.assertEqual(got["proxy"]["run"], "M_default_rules_C3b")
        self.assertEqual(got["proxy"]["in_place_of"], "M_gru_C3b")
        self.assertIn("confirmation", got)
        self.assertEqual({(r["count"], r["run"]): r["read"] for r in got["reads"]},
                         {(154, "M_default_rules_C3b"): "passed", (174, "U_C2"): "passed", (204, "U_C3b"): "failed",
                          (204, "M_default_rules_C3b"): "failed"})

    def test_without_the_file_the_verified_300_stands(self):
        with mock.patch.object(PT, "ADDRESS_LIMIT_FILE", NO_LIMIT_FILE):
            self.assertEqual(PT.address_limit(), 300)

    def test_the_plan_refuses_a_count_above_174_at_1_halving(self):
        """The note's table, from the plan on seed 9002: reachable counts are planned whole, the others are not reachable, never 'no harm'."""
        for levels, count in (({"C3b": 50}, 154), ({"C3a": 2}, 154), ({"C2": 4.0}, 174), ({"C2": 16.0}, 174)):
            with self.subTest(levels=levels):
                b = PT.build_block(9002, "pilot", levels, record_path=RECORD, halvings=1)
                self.assertEqual(b["pool"]["address_limit"], 174)
                self.assertEqual(len({e["address"] for e in PT.run_entities(b, next(iter(levels)))}), count)
        for levels, count in (({"C3b": 100}, 204), ({"C3a": 4}, 234)):
            with self.subTest(levels=levels):
                b = PT.build_block(9002, "pilot", levels, record_path=RECORD, halvings=1)
                with self.assertRaisesRegex(PT.Unreachable, rf"{count} addresses exceed the verified limit of 174.*not reachable"):
                    PT.run_entities(b, next(iter(levels)))

    def test_c3b_100_is_under_the_limit_at_2_halvings_and_c3a_4_is_not(self):
        b = PT.build_block(9002, "pilot", {"C3b": 100}, record_path=RECORD, halvings=2)
        self.assertEqual(len({e["address"] for e in PT.run_entities(b, "C3b")}), 171)
        b = PT.build_block(9002, "pilot", {"C3a": 4}, record_path=RECORD, halvings=2)
        with self.assertRaisesRegex(PT.Unreachable, "201 addresses exceed the verified limit of 174"):
            PT.run_entities(b, "C3a")

    def test_the_old_limit_would_have_let_204_and_234_through(self):
        with mock.patch.object(PT, "ADDRESS_LIMIT_FILE", NO_LIMIT_FILE):
            for levels, count in (({"C3b": 100}, 204), ({"C3a": 4}, 234)):
                b = PT.build_block(9002, "pilot", levels, record_path=RECORD, halvings=1)
                self.assertEqual(len({e["address"] for e in PT.run_entities(b, next(iter(levels)))}), count)


class RunnerMinimumTest(unittest.TestCase):
    """eval/p1_runner.py --min-halvings: plans, health file, block settings and run.json."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.frozen = F.frozen_inputs(os.path.join(cls.tmp.name, "frozen"))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.root = tempfile.mkdtemp(dir=self.tmp.name)

    def health_file(self, **fields):
        d = tempfile.mkdtemp(dir=self.tmp.name)
        path = os.path.join(d, "health.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({**read_json(self.frozen["health"]), **fields}, fh)
        return {**self.frozen, "health": path}

    def health(self, **kw):
        return R.plan_block("health", 9001, self.root, frozen=self.frozen, benign_specs=F.thin_benign(), **kw)

    def ladder(self, frozen, **kw):
        return R.plan_block("ladder", 9001, self.root, frozen=frozen, levels={"C2": 1.0}, runs=["C", "U_C2"], label="C2_L1_r1",
                            benign_specs=F.thin_benign(), max_sources=3, **kw)

    def test_a_health_step_plans_at_the_minimum_when_no_halvings_are_named(self):
        block = self.health(min_halvings=1)
        self.assertEqual((block["halvings"], block["min_halvings"], block["label"]), (1, 1, "h1"))
        self.assertTrue(all(r["min_halvings"] == 1 and r["halvings"] == 1 for r in block["runs"]))
        self.assertEqual(self.health(min_halvings=1, halvings=2)["halvings"], 2)
        self.assertEqual(self.health(min_halvings=2)["halvings"], 2)

    def test_no_step_plans_below_the_minimum(self):
        with self.assertRaisesRegex(R.PlanError, r"--halvings 0.*--min-halvings 1.*at least"):
            self.health(min_halvings=1, halvings=0)

    def test_the_minimum_is_an_int_up_to_the_floor(self):
        for bad in (-1, 3, True):
            with self.subTest(bad=bad), self.assertRaisesRegex(R.PlanError, "min_halvings"):
                self.health(min_halvings=bad)

    def test_only_a_health_step_takes_the_option(self):
        with self.assertRaisesRegex(R.PlanError, "--min-halvings.*health"):
            R.plan_block("smoke", 9001, self.root, frozen=self.frozen, runs=["C"], levels={}, min_halvings=1,
                         benign_specs=F.thin_benign())
        with self.assertRaisesRegex(R.PlanError, "--min-halvings.*health"):
            self.ladder(self.frozen, min_halvings=1)
        with self.assertRaisesRegex(R.PlanError, "--min-halvings.*health"):
            R.plan_block("campaign", 3001, self.root, frozen=self.frozen, benign_specs=F.thin_benign(), max_sources=3, min_halvings=1)

    def test_a_smoke_may_still_plan_at_any_halvings(self):
        for h in (0, 1, 2):
            block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, runs=["C"], levels={}, halvings=h,
                                 benign_specs=F.thin_benign())
            self.assertEqual((block["halvings"], block["min_halvings"]), (h, 0))

    def test_without_the_option_a_health_step_plans_at_0_as_before(self):
        block = self.health()
        self.assertEqual((block["halvings"], block["min_halvings"], block["label"]), (0, 0, "h0"))
        self.assertEqual(self.health(halvings=1)["halvings"], 1)
        self.assertEqual(self.ladder(self.frozen)["min_halvings"], 0)
        self.assertNotIn("minimum", R.describe(block))

    def test_the_plan_names_the_minimum(self):
        text = R.describe(self.health(min_halvings=1))
        self.assertRegex(text, rf"benign halvings 1 \(minimum 1, set by --min-halvings; {re.escape(NOTE)}\)")

    def test_a_ladder_takes_the_minimum_from_the_health_file(self):
        block = self.ladder(self.health_file(benign_halvings=1, min_halvings=1))
        self.assertEqual((block["halvings"], block["min_halvings"]), (1, 1))
        self.assertRegex(R.describe(block), r"benign halvings 1 \(minimum 1, from the health file")
        older = self.ladder(self.health_file(benign_halvings=1))
        self.assertEqual((older["halvings"], older["min_halvings"]), (1, 0), "a file without the field reads as 0")

    def test_a_factor_below_the_file_s_minimum_is_refused(self):
        with self.assertRaisesRegex(R.PlanError, r"benign_halvings 0.*min_halvings 1"):
            self.ladder(self.health_file(benign_halvings=0, min_halvings=1))
        for bad in (3, -1, True, "1"):
            with self.subTest(bad=bad), self.assertRaisesRegex(R.PlanError, "min_halvings"):
                self.ladder(self.health_file(benign_halvings=2, min_halvings=bad))

    def test_the_minimum_is_recorded_beside_halvings_in_the_block_every_run_and_the_settings(self):
        frozen = self.health_file(benign_halvings=1, min_halvings=1)
        block = self.ladder(frozen)
        R.run_block(F.P1FakeHost(), block)
        meta = read_json(os.path.join(block["dir"], "block.json"))
        self.assertEqual((meta["halvings"], meta["min_halvings"], meta["settings"]["min_halvings"]), (1, 1, 1))
        for run in block["runs"]:
            run_json = read_json(os.path.join(run["out"], "run.json"))
            self.assertEqual((run_json["halvings"], run_json["min_halvings"]), (1, 1))

    def test_a_block_at_another_minimum_is_not_the_same_setting(self):
        with_min = R.block_settings(self.ladder(self.health_file(benign_halvings=1, min_halvings=1)))
        without = R.block_settings(self.ladder(self.health_file(benign_halvings=1)))
        self.assertEqual((with_min["min_halvings"], without["min_halvings"]), (1, 0))
        self.assertEqual(with_min["halvings"], without["halvings"])

    def test_the_command_line(self):
        def run(*argv):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = R.main(["--phase", "health", "--seed", "9001", "--plan", "--calibration", self.frozen["calibration"],
                               "--root", self.root, *argv])
            return code, out.getvalue(), err.getvalue()
        code, out, _err = run("--min-halvings", "1")
        self.assertEqual(code, 0)
        self.assertIn("benign halvings 1 (minimum 1, set by --min-halvings", out)
        self.assertIn("health/b9001_a1_h1", out)
        code, out, _err = run()
        self.assertEqual((code, "benign halvings 0;" in out), (0, True))
        for argv in (("--min-halvings", "3"), ("--min-halvings", "-1"), ("--min-halvings", "1", "--halvings", "0")):
            with self.subTest(argv=argv):
                code, _out, err = run(*argv)
                self.assertEqual(code, 2)
                self.assertRegex(err, r"min.halvings")


class HealthRuleMinimumTest(unittest.TestCase):
    """The rule on fake runs at a minimum of 1: the health file, the ladder and the campaign take the minimum from it."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.frozen = F.frozen_inputs(os.path.join(tmp.name, "frozen"))
        self.cal = l7_backend.load_record(self.frozen["calibration"])[0]
        self.root = os.path.join(tmp.name, "runs")

    def step(self, halvings, attempt=1, **host):
        block = R.plan_block("health", 9001, self.root, frozen=self.frozen, halvings=halvings, attempt=attempt,
                             benign_specs=F.thin_benign(LEAN), min_halvings=1)
        R.run_block(F.P1FakeHost(**host), block)

    def result_file(self, *extra, code=0):
        out = os.path.join(self.tmp, "health.json")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(A.main([self.root, "--calibration", self.frozen["calibration"], "--health", "--out", out, *extra]), code)
        return out

    @staticmethod
    def sick_until(h):
        return lambda _run, block_dir, _t: 0.05 if int(re.search(r"_h(\d)", os.path.basename(block_dir)).group(1)) < h else 0.0

    def test_a_healthy_step_at_1_freezes_the_factor_1_and_the_file_records_the_minimum(self):
        self.step(1)
        got = A.health_result(self.root, self.cal, minimum=1)
        self.assertEqual((got["decision"], got["benign_halvings"], got["min_halvings"]), ("frozen", 1, 1))
        health = self.result_file("--min-halvings", "1")
        self.assertEqual((read_json(health)["benign_halvings"], read_json(health)["min_halvings"]), (1, 1))
        block = R.plan_block("ladder", 9001, self.root, frozen={**self.frozen, "health": health}, levels={"C2": 1.0},
                             runs=["C", "U_C2"], label="C2_L1_r1", benign_specs=F.thin_benign(LEAN), max_sources=2)
        self.assertEqual((block["halvings"], block["min_halvings"]), (1, 1))

    def test_an_unhealthy_control_at_1_fires_the_rule_to_2(self):
        self.step(1, fail_share=self.sick_until(2))
        got = A.health_result(self.root, self.cal, minimum=1)
        self.assertEqual((got["decision"], got["next_halvings"]), ("run", 2))
        self.step(2, fail_share=self.sick_until(2))
        got = A.health_result(self.root, self.cal, minimum=1)
        self.assertEqual((got["decision"], got["benign_halvings"], got["min_halvings"]), ("frozen", 2, 1))

    def test_a_step_at_0_is_refused_under_the_minimum_and_accepted_without_it(self):
        block = R.plan_block("health", 9001, self.root, frozen=self.frozen, halvings=0, benign_specs=F.thin_benign(LEAN))
        R.run_block(F.P1FakeHost(), block)
        got = A.health_result(self.root, self.cal, minimum=1)
        self.assertEqual(got["decision"], "refused")
        self.assertIn("ran at 0 halvings while the rule stood at 1", got["why"])
        self.result_file("--min-halvings", "1", code=1)
        plain = A.health_result(self.root, self.cal)
        self.assertEqual((plain["decision"], plain["benign_halvings"]), ("frozen", 0))

    def test_the_file_without_the_option_records_a_minimum_of_0(self):
        self.assertEqual(A.health_result(self.root, self.cal)["min_halvings"], 0)

    def test_the_option_is_checked_on_the_command_line(self):
        for argv in (["--health", "--min-halvings", "3"], ["--health", "--min-halvings", "-1"], ["--ladder", "--min-halvings", "1"],
                     ["--min-halvings", "1"]):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as ctx:
                A.main([self.root, "--calibration", self.frozen["calibration"], *argv, "--out", os.path.join(self.tmp, "x.json")])
            self.assertEqual(ctx.exception.code, 2)
            self.assertIn("min-halvings", err.getvalue())

    def test_the_point_check_reads_the_factor_under_the_same_minimum(self):
        block = R.plan_block("health", 9001, self.root, frozen=self.frozen, halvings=0, benign_specs=F.thin_benign(LEAN))
        R.run_block(F.P1FakeHost(), block)
        out = os.path.join(self.tmp, "points.json")
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = A.main([self.root, "--calibration", self.frozen["calibration"], "--points", "--min-halvings", "1", "--out", out])
        self.assertEqual(code, 1)
        self.assertIn("no point check without a frozen factor", err.getvalue())


if __name__ == "__main__":
    unittest.main()
