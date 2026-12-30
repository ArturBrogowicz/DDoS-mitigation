"""eval/p1b_report.py: the statement table of section 8, the gate on the campaign's end, both limits for each arm and the kinds of client, the
contrasts with fewer than ten valid runs of R*-1 %, the one-rule case, an INVALID campaign and a repeat, the control readings, and the refused starts.
A fake host makes the runs; the figures are the fixtures'."""
import copy
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (HERE, REPO, os.path.join(REPO, "ml"), os.path.join(REPO, "eval"), os.path.join(REPO, "bench")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import p1_fake_host as F
import p1b_fixtures as FX
import p1b_report as RP
import p1b_runner as RN

import l7_backend

LOG = "[2026-12-25 12:34:47 +0000] [1] [INFO] Starting gunicorn\nCalibrationError: C0: 0.00717 ms against 0.00555 ms frozen\n"
S = RP.STATEMENTS


class StatementTest(unittest.TestCase):
    """The table of section 8, row by row: statement(gru_vs_5, gru_vs_1, rstar_meets_5, rstar1_meets_1, gru_meets_1)."""

    def test_better_at_both_limits(self):
        self.assertEqual(RP.statement("beats", "beats", True, True, True), S["both_better"])
        self.assertEqual(RP.statement("beats", "beats", False, False, True), S["both_better"])

    def test_rules_suffice_at_five_percent_and_not_at_one(self):
        for worse in ("equivalent", "loses"):
            self.assertEqual(RP.statement(worse, "beats", True, False, True), S["five_only"])
            self.assertEqual(RP.statement(worse, "beats", True, True, True), S["five_only"])

    def test_rules_suffice_at_both_limits_only_if_both_keep_theirs(self):
        for a in ("equivalent", "loses"):
            for b in ("equivalent", "loses"):
                self.assertEqual(RP.statement(a, b, True, True, True), S["both_suffice"], (a, b))
                self.assertIsNone(RP.statement(a, b, True, False, True), "R*-1 % misses 1 %")
                self.assertIsNone(RP.statement(a, b, False, True, True), "R*-5 % misses 5 %")

    def test_any_other_combination_has_no_common_statement(self):
        self.assertIsNone(RP.statement("beats", "equivalent", True, True, True))
        self.assertIsNone(RP.statement("beats", "loses", True, True, True))
        self.assertIsNone(RP.statement("equivalent", "beats", False, True, True))
        self.assertIsNone(RP.statement("not shown", "beats", True, True, True))
        self.assertIsNone(RP.statement("beats", "not shown", True, True, True))
        self.assertIn("without a common statement", RP.NO_COMMON)

    def test_a_statement_about_one_percent_needs_the_gru_to_keep_it(self):
        for row in (("beats", "beats"), ("equivalent", "beats"), ("loses", "loses")):
            self.assertIsNone(RP.statement(*row, True, True, False), row)

    def test_with_fewer_than_ten_valid_runs_of_the_one_percent_arm_there_is_none(self):
        self.assertIsNone(RP.statement("beats", None, True, True, True))
        self.assertIsNone(RP.statement("equivalent", None, True, True, True))

    def test_every_statement_is_one_of_the_three_texts(self):
        got = {RP.statement(a, b, m5, m1, g)
               for a in ("beats", "equivalent", "loses", "not shown") for b in ("beats", "equivalent", "loses", "not shown", None)
               for m5 in (True, False) for m1 in (True, False) for g in (True, False)}
        self.assertEqual(got, {None, *S.values()})


class RangeTest(unittest.TestCase):
    def test_mean_and_range_of_the_block_differences(self):
        got = RP.range_only({1: 90.0, 2: 80.0, 3: 70.0}, {1: 85.0, 2: 85.0, 3: 85.0}, [1, 2, 3])
        self.assertEqual(got, {"n": 3, "mean_pp": -5.0, "min_pp": -15.0, "max_pp": 5.0})

    def test_nothing_to_read(self):
        self.assertIsNone(RP.range_only({}, {}, []))


class CampaignBase(unittest.TestCase):
    same_rule = False

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.frozen, cls.pre = FX.frozen_items(os.path.join(cls.tmp.name, "items"), same_rule=cls.same_rule)
        cls.cal = l7_backend.load_record(cls.frozen["calibration"])[0]
        cls.root = os.path.join(cls.tmp.name, "runs")
        cls.refusals = {3303: [LOG, None]}
        with mock.patch.object(RN, "PRE", cls.pre), mock.patch.object(RP, "PRE", cls.pre), mock.patch.object(RN, "check_order"):
            for seed in cls.pre["seeds"]["eval"]:
                block = RN.R.plan_block("campaign", seed, cls.root, frozen=cls.frozen, benign_specs=F.thin_benign(FX.LEAN), max_sources=3,
                                        timer_limit_ms=100.0, keep_awake=False)
                RN.run_block(F.P1FakeHost(gunicorn_start_texts=cls.refusals.get(seed, ()), timer_p99=2.0), block)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        for module in (RN, RP):
            patch = mock.patch.object(module, "PRE", self.pre)
            patch.start()
            self.addCleanup(patch.stop)

    def copy(self):
        root = tempfile.mkdtemp(dir=self.tmp.name)
        shutil.rmtree(root)
        shutil.copytree(self.root, root)
        return root


class ReportTest(CampaignBase):
    def test_the_report_of_a_campaign_that_has_ended(self):
        rep = RP.report(self.root, self.cal)
        self.assertEqual(rep["study"], "p1b")
        self.assertEqual(rep["blocks_judged"], self.pre["seeds"]["eval"])
        self.assertTrue(rep["one_pct_run"])
        self.assertEqual(rep["valid_one_pct_runs"], 10)
        self.assertEqual(sorted(rep["contrasts"]), ["R* vs R*1pct", "R*1pct vs U", "view_gru vs R*", "view_gru vs R*1pct"])
        self.assertEqual(sorted(rep["acted_on"]), ["R*", "R*1pct", "view_gru"])
        for arm, a in rep["acted_on"].items():
            self.assertEqual(sorted(a), ["by_kind", "flagged", "limits", "users"], arm)
            self.assertGreater(a["users"], 0, arm)
            self.assertEqual(sorted(a["limits"]), ["1pct", "5pct"], arm)
            for name, x in a["limits"].items():
                self.assertEqual(sorted(x), ["allowed", "limit", "meets"], (arm, name))
            self.assertEqual(sum(k["users"] for k in a["by_kind"].values()), a["users"], arm)
            self.assertEqual(sum(k["flagged"] for k in a["by_kind"].values()), a["flagged"], arm)
            self.assertEqual(sorted(a["by_kind"]), ["api_bulk", "exporter", "flash_crowd", "search_user", "tpcw_browsing"], arm)
        text = "\n".join(RP.lines(rep))
        self.assertIn("R*1pct", text)
        self.assertIn("statement:", text)

    def test_the_refused_start_is_reported_with_its_error(self):
        rep = RP.report(self.root, self.cal)
        [one] = rep["refused_starts"]
        self.assertIn("b3303_a1", one["dir"])
        self.assertEqual((one["starts"], len(one["refusals"])), (2, 1))
        self.assertIn("CalibrationError", one["refusals"][0]["error"])
        self.assertIn("refused starts: 1", "\n".join(RP.lines(rep)))

    def test_the_number_of_web_server_starts_of_every_run_is_reported(self):
        rep = RP.report(self.root, self.cal)
        runs = rep["server_starts"]
        self.assertEqual(len(runs), 60)                      # ten blocks of six runs, the frozen runs among them
        counts = {x["dir"]: x["starts"] for x in runs}
        self.assertEqual(sorted(set(counts.values())), [1, 2])
        self.assertEqual([d for d, n in counts.items() if n == 2][0].split(os.sep)[1], "b3303_a1")
        self.assertEqual(sum(1 for n in counts.values() if n == 2), 1)
        self.assertTrue(any("rstar_1pct" in d for d in counts))
        text = "\n".join(RP.lines(rep))
        self.assertIn("web server starts per run (60 runs; 1 start: 59, 2 starts: 1)", text)
        self.assertIn(f"{os.path.join('campaign', 'b3301_a1', 'C')}: 1 start", text)
        self.assertRegex(text, r"b3303_a1/\w+: 2 starts \(1 refused\)")

    def test_the_one_percent_run_is_read_from_its_own_directory(self):
        block = f"b{self.pre['seeds']['eval'][0]}_a1"
        self.assertTrue(os.path.isdir(RP.one_pct_run_dir(self.root, block)))
        self.assertEqual(len(RP.one_pct_rows(self.root)), 10)

    def test_fewer_than_ten_valid_one_pct_runs_give_mean_and_range_only(self):
        root = self.copy()
        index = os.path.join(root, "index_rstar_1pct.jsonl")
        with open(index, encoding="utf-8") as fh:
            rows = [json.loads(x) for x in fh]
        bad = {f"campaign/b{s}_a1" for s in self.pre["seeds"]["eval"][:2]}
        for x in rows:
            if x["event"] == "ended" and x["block_dir"] in bad:
                x["valid"], x["reasons"] = False, ["the web server refused its calibration record"]
        with open(index, "w", encoding="utf-8") as fh:
            fh.write("".join(json.dumps(x) + "\n" for x in rows))
        rep = RP.report(root, self.cal)
        self.assertEqual(rep["valid_one_pct_runs"], 8)
        for name in ("view_gru vs R*1pct", "R*1pct vs U", "R* vs R*1pct"):
            self.assertEqual(sorted(rep["contrasts"][name]), ["max_pp", "mean_pp", "min_pp", "n"], name)
            self.assertEqual(rep["contrasts"][name]["n"], 8)
        self.assertIn("view_gru vs R*", rep["contrasts"])
        self.assertIn("outcome", rep["contrasts"]["view_gru vs R*"])
        self.assertIn("fewer than 10", "\n".join(RP.lines(rep)))
        self.assertEqual(len(rep["invalid_runs"]), 2)

    def test_the_same_rule_case_makes_no_statement_about_the_frozen_rule(self):
        root = self.copy()
        shutil.rmtree(os.path.join(root, "campaign_rstar_1pct"))
        os.remove(os.path.join(root, "index_rstar_1pct.jsonl"))
        for seed in self.pre["seeds"]["eval"]:
            path = os.path.join(root, "campaign", f"b{seed}_a1", "block.json")
            with open(path, encoding="utf-8") as fh:
                meta = json.load(fh)
            meta["settings"]["one_pct_run"] = False
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(meta, fh)
        rep = RP.report(root, self.cal)
        self.assertFalse(rep["one_pct_run"])
        self.assertEqual(sorted(rep["contrasts"]), ["view_gru vs R*"])
        self.assertEqual(sorted(rep["acted_on"]), ["R*", "view_gru"])
        text = "\n".join(RP.lines(rep))
        self.assertIn("R*-1 %: left out (one rule with R*-5 %): the runs of R*-5 % stand for it", text)
        self.assertEqual(rep["limits"], {"5pct": 0.05, "1pct": 0.01})
        self.assertIn(rep["statement"], (None, *RP.STATEMENTS.values()))

    def test_a_root_of_p1_is_not_read(self):
        root = self.copy()
        for name in ("index.jsonl", "index_rstar_1pct.jsonl"):
            path = os.path.join(root, name)
            with open(path, encoding="utf-8") as fh:
                rows = [json.loads(x) for x in fh]
            for x in rows:
                x.pop("study")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("".join(json.dumps(x) + "\n" for x in rows))
        with self.assertRaisesRegex(ValueError, "not a root of P1b"):
            RP.report(root, self.cal)


class ReRunsAndRepeatTest(CampaignBase):
    def add_attempts(self, root, seed, attempts, campaign=1):
        with open(os.path.join(root, "index.jsonl"), "a", encoding="utf-8") as fh:
            for k in attempts:
                base = {"study": "p1b", "campaign": campaign, "phase": "campaign", "block": seed, "attempt": k, "label": "", "run": "C",
                        "dir": f"campaign/b{seed}_a{k}/C", "block_dir": f"campaign/b{seed}_a{k}"}
                fh.write(json.dumps({**base, "event": "started", "started_utc": "x"}) + "\n")

    def test_the_re_runs_are_counted_beyond_each_blocks_first_attempt(self):
        root = tempfile.mkdtemp(dir=self.tmp.name)
        self.add_attempts(root, 3301, [1, 2, 3])
        self.add_attempts(root, 3302, [1])
        self.add_attempts(root, 3303, [1, 2])
        got = RP.rerun_reading(root)
        self.assertEqual(got, {"attempts": {3301: 3, 3302: 1, 3303: 2}, "re_run_attempts": 3, "blocks_re_run": [3301, 3303]})
        self.assertEqual(RP.rerun_reading(self.root), {"attempts": {s: 1 for s in self.pre["seeds"]["eval"]}, "re_run_attempts": 0, "blocks_re_run": []})

    def test_the_run_of_the_one_percent_arm_is_not_a_re_run(self):
        root = tempfile.mkdtemp(dir=self.tmp.name)
        self.add_attempts(root, 3301, [1])
        with open(os.path.join(root, "index_rstar_1pct.jsonl"), "w", encoding="utf-8") as fh:
            for k in (1, 2, 3):
                fh.write(json.dumps({"study": "p1b", "campaign": 1, "phase": "campaign", "block": 3301, "attempt": k, "label": "", "run": "M_rstar1pct_C2",
                                     "event": "started"}) + "\n")
        self.assertEqual(RP.rerun_reading(root)["re_run_attempts"], 0)

    def test_the_text_names_the_re_runs_and_the_first_campaign_of_a_repeat(self):
        rep = RP.report(self.root, self.cal)
        rep = {**rep, "campaign": 2, "re_runs": {"attempts": {3311: 3}, "re_run_attempts": 2, "blocks_re_run": [3311]},
               "repeat": {"first_root": "FIRST", "first": {"blocks_valid": 7, "blocks_total": 10, "reasons": ["7 valid blocks for C2, fewer than 10"]}}}
        text = "\n".join(RP.lines(rep))
        self.assertIn("campaign 2", text)
        self.assertIn("this is the repeat of the first campaign in FIRST, which read INVALID: 7 of 10 blocks valid; 7 valid blocks for C2, fewer than 10", text)
        self.assertIn("re-runs: 2 re-run attempts in all, in blocks [3311]", text)

    def test_the_repeat_roots_blocks_name_the_first_campaign_to_the_report(self):
        root = self.copy()
        path = os.path.join(root, "campaign", "b3301_a1", "block.json")
        meta = read_json(path)
        meta["repeat"] = {"first_root": "FIRST", "first": {"blocks_valid": 7, "blocks_total": 10}}
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(meta, fh)
        self.assertEqual(RP.repeat_of(root)["first_root"], "FIRST")
        self.assertIsNone(RP.repeat_of(self.root))

    def test_a_root_of_two_campaigns_is_not_read(self):
        root = self.copy()
        self.add_attempts(root, 3311, [1], campaign=2)
        with self.assertRaisesRegex(ValueError, "holds records of campaigns \\[1, 2\\]"):
            RP.report(root, self.cal)

    def test_the_report_names_its_campaign(self):
        self.assertEqual(RP.report(self.root, self.cal)["campaign"], 1)


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class EndedGateTest(CampaignBase):
    def without_last_block(self):
        root = self.copy()
        last = self.pre["seeds"]["eval"][-1]
        shutil.rmtree(os.path.join(root, "campaign", f"b{last}_a1"))
        shutil.rmtree(os.path.join(root, "campaign_rstar_1pct", f"b{last}_a1"))
        for name in ("index.jsonl", "index_rstar_1pct.jsonl"):
            path = os.path.join(root, name)
            with open(path, encoding="utf-8") as fh:
                rows = [x for x in fh if f'"block": {last},' not in x]
            with open(path, "w", encoding="utf-8") as fh:
                fh.writelines(rows)
        return root, last

    def test_a_campaign_whose_last_block_has_not_begun_is_not_read(self):
        root, last = self.without_last_block()
        with self.assertRaisesRegex(RP.NotEnded, f"seed {last}: no block has begun"):
            RP.report(root, self.cal)

    def test_a_campaign_with_a_block_missing_gives_nothing_but_validity(self):
        root, last = self.without_last_block()
        try:
            RP.report(root, self.cal)
        except RP.NotEnded as exc:
            self.assertEqual(str(exc), f"the campaign's last block has not ended: seed {last}: no block has begun")
        else:
            self.fail("the report was made")
        self.assertFalse(RP.campaign_state(root, self.cal)["ended"])

    def test_a_run_that_did_not_end_is_not_an_ended_block(self):
        root = self.copy()
        index = os.path.join(root, "index_rstar_1pct.jsonl")
        with open(index, encoding="utf-8") as fh:
            rows = fh.readlines()
        with open(index, "w", encoding="utf-8") as fh:
            fh.writelines(rows[:-1])
        state = RP.campaign_state(root, self.cal)
        self.assertFalse(state["ended"])
        self.assertIn("did not end", state["why"][0])

    def unended(self):
        """A copy whose last run of the last block has begun and not ended."""
        root = self.copy()
        index = os.path.join(root, "index.jsonl")
        with open(index, encoding="utf-8") as fh:
            rows = fh.readlines()
        with open(index, "w", encoding="utf-8") as fh:
            fh.writelines(rows[:-1])
        return root

    def test_the_gate_names_no_figure(self):
        root = self.unended()
        try:
            RP.report(root, self.cal)
        except RP.NotEnded as exc:
            self.assertNotRegex(str(exc), r"\d+\.\d+")
        else:
            self.fail("the report was made")

    def test_the_command_exits_2_and_prints_nothing_of_the_arms(self):
        import contextlib
        import io
        root = self.unended()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = RP.main([root, "--calibration", self.frozen["calibration"]])
        self.assertEqual((code, out.getvalue()), (2, ""))
        self.assertIn("has not ended", err.getvalue())

    def test_no_option_declares_the_campaign_ended(self):
        import contextlib
        import io
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            RP.main([self.unended(), "--calibration", self.frozen["calibration"], "--closed", "2027-01-10: the host lost power"])

    def test_a_run_without_an_end_in_the_index_is_invalid_and_the_campaign_has_not_ended(self):
        root = self.unended()
        state = RP.campaign_state(root, self.cal)
        self.assertFalse(state["ended"])
        self.assertIn("has runs that did not end", state["why"][0])
        with self.assertRaises(RP.NotEnded):
            RP.report(root, self.cal)


class ControlsTest(unittest.TestCase):
    """controls_reading: the first valid and healthy control of each registered seed counts."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.frozen, cls.pre = FX.frozen_items(os.path.join(cls.tmp.name, "items"))
        cls.cal = l7_backend.load_record(cls.frozen["calibration"])[0]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        for module in (RN, RP):
            patch = mock.patch.object(module, "PRE", self.pre)
            patch.start()
            self.addCleanup(patch.stop)
        self.root = tempfile.mkdtemp(dir=self.tmp.name)

    def lines(self, seed, attempt, valid):
        base = {"study": "p1b", "phase": "controls", "block": seed, "attempt": attempt, "label": "", "run": "C",
                "dir": f"controls/b{seed}_a{attempt}/C", "block_dir": f"controls/b{seed}_a{attempt}"}
        os.makedirs(os.path.join(self.root, base["block_dir"], "C"), exist_ok=True)
        with open(os.path.join(self.root, base["block_dir"], "block.json"), "w", encoding="utf-8") as fh:
            json.dump({"timeline": {"baseline_s": 1, "attack_s": 1, "recovery_s": 1}}, fh)
        with open(os.path.join(self.root, "index.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps({**base, "event": "started", "started_utc": "x"}) + "\n")
            fh.write(json.dumps({**base, "event": "ended", "valid": valid, "reasons": [], "ended_utc": "y"}) + "\n")

    def test_the_first_valid_and_healthy_control_of_a_seed_counts(self):
        healthy = {"controls/b9301_a2/C": True, "controls/b9301_a1/C": False, "controls/b9301_a3/C": True}
        for attempt, valid in ((1, True), (2, True), (3, True)):
            self.lines(9301, attempt, valid)
        self.lines(9302, 1, False)
        with mock.patch.object(RP, "control_reading", lambda run_dir, cal, timeline: (healthy[os.path.relpath(run_dir, self.root)], [])):
            got = RP.controls_reading(self.root, self.cal)
        self.assertEqual(got["run_dirs"], {9301: os.path.join(self.root, "controls/b9301_a2/C")})
        self.assertEqual(got["attempts"], {9301: 2})
        self.assertEqual(got["missing"], [s for s in self.pre["seeds"]["controls"] if s != 9301])

    def test_a_seed_with_no_valid_control_is_missing(self):
        self.lines(9301, 1, False)
        with mock.patch.object(RP, "control_reading", lambda *a: (True, [])):
            got = RP.controls_reading(self.root, self.cal)
        self.assertIn(9301, got["missing"])
        self.assertEqual(got["run_dirs"], {})


if __name__ == "__main__":
    unittest.main()
