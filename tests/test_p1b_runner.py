"""eval/p1b_runner.py on a fake host (tests/p1_fake_host.py): the plans of the three phases, the study in every record, the roots of two studies,
the six runs of a block and the five of the same-rule case, the order drawn from the seed, the repeated start of the web server, the registered
files bound by their sha256, the attempt limits, the last start date, and that the run of R*-1 % is not seen by the unchanged reader."""
import contextlib
import copy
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
for _p in (HERE, REPO, os.path.join(REPO, "ml"), os.path.join(REPO, "eval"), os.path.join(REPO, "bench")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import calibration_fixtures
import l7v2_harm as LH
import p1_fake_host as F
import p1_records as REC
import p1_runner as P1
import p1b_fixtures as FX
import p1b_runner as RN
import p1b_traffic as PB

import l7_backend

LOG = "[2026-12-25 12:34:47 +0000] [1] [INFO] Starting gunicorn\nCalibrationError: C0: 0.00717 ms against 0.00555 ms frozen\n"
OTHER = "[2026-12-25 12:34:47 +0000] [1] [INFO] Starting gunicorn\nImportError: no module named nothing\n"


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class Base(unittest.TestCase):
    same_rule = False
    check_phase_order = False          # the tests of the runs themselves leave the order of the phases to OrderTest

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.frozen, cls.pre = FX.frozen_items(os.path.join(cls.tmp.name, "items"), same_rule=cls.same_rule)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        patch = mock.patch.object(RN, "PRE", self.pre)
        patch.start()
        self.addCleanup(patch.stop)
        if not self.check_phase_order:
            order = mock.patch.object(RN, "check_order")
            order.start()
            self.addCleanup(order.stop)
        self.root = tempfile.mkdtemp(dir=self.tmp.name)

    def plan(self, phase="campaign", seed=3301, root=None, attempt=1, **kw):
        extra = dict(runs=["C"], levels={}) if phase == "controls" else {}
        if phase == "trial":
            extra = dict(runs=list(self.pre["runs"]["base_order"]), levels={"C2": 4.0})
        return RN.R.plan_block(phase, seed, root or self.root, frozen=self.frozen, benign_specs=F.thin_benign(FX.LEAN), max_sources=3,
                               timer_limit_ms=100.0, keep_awake=False, attempt=attempt, **extra, **kw)

    def run_block(self, block, host=None):
        return RN.run_block(host or F.P1FakeHost(), block)


class PlanTest(Base):
    def test_six_runs_with_the_one_percent_run_beside_the_block(self):
        block = self.plan()
        self.assertEqual(sorted(block["order"]), sorted(self.pre["runs"]["base_order"]))
        self.assertEqual(block["study"], "p1b")
        self.assertTrue(block["one_pct"])
        outs = {r["name"]: r["out"] for r in block["runs"]}
        self.assertEqual(os.path.dirname(outs["M_rstar_C2"]), block["dir"])
        self.assertNotEqual(os.path.dirname(outs["M_rstar1pct_C2"]), block["dir"])
        self.assertTrue(outs["M_rstar1pct_C2"].startswith(os.path.join(self.root, "campaign_rstar_1pct")))
        self.assertTrue(all(r["study"] == "p1b" for r in block["runs"]))

    def test_the_two_rule_arms_read_their_own_files(self):
        plans = {r["name"]: r for r in self.plan()["runs"]}
        self.assertEqual((plans["M_rstar_C2"]["arm"], plans["M_rstar1pct_C2"]["arm"]), ("R*", "R*1pct"))
        for name, rules, sha in (("M_rstar_C2", self.frozen["rules"], self.frozen["rules_sha256"]),
                                 ("M_rstar1pct_C2", self.frozen["rules_1pct"], self.frozen["rules_1pct_sha256"])):
            env = plans[name]["daemon"]["env"]
            self.assertEqual((env["L7_SELECTION"], env["L7_SELECTION_SHA256"]), (rules, sha), name)
        self.assertNotEqual(self.frozen["rules"], self.frozen["rules_1pct"])

    def test_the_order_is_drawn_from_the_seed_and_repeats(self):
        orders = {s: self.plan(seed=s)["order"] for s in self.pre["seeds"]["eval"]}
        self.assertEqual(orders[3301], self.plan(seed=3301, root=tempfile.mkdtemp(dir=self.tmp.name))["order"])
        self.assertGreater(len({tuple(o) for o in orders.values()}), 1)
        self.assertTrue(all(sorted(o) == sorted(self.pre["runs"]["base_order"]) for o in orders.values()))

    def test_settings_carry_the_study_and_the_registered_hashes(self):
        settings = RN.block_settings(self.plan())
        self.assertEqual(settings["study"], "p1b")
        self.assertEqual(settings["rules_sha256"], self.frozen["rules_sha256"])
        self.assertEqual(settings["rules_1pct_sha256"], self.frozen["rules_1pct_sha256"])
        self.assertTrue(settings["one_pct_run"])
        self.assertEqual(len(settings["prereg_sha256"]), 64)

    def test_a_phase_takes_only_its_seeds(self):
        for phase, seed in (("campaign", 3001), ("campaign", 9301), ("controls", 3301), ("trial", 9301), ("controls", 9001)):
            with self.subTest(phase=phase, seed=seed), self.assertRaises(RN.PlanError):
                self.plan(phase, seed)

    def test_a_campaign_needs_the_points_file(self):
        frozen = {k: v for k, v in self.frozen.items() if k != "points"}
        with self.assertRaisesRegex(RN.PlanError, "points"):
            RN.R.plan_block("campaign", 3301, self.root, frozen=frozen, benign_specs=F.thin_benign(FX.LEAN), max_sources=3)

    def test_the_trial_has_six_runs_on_its_own_seed(self):
        block = self.plan("trial", 9321)
        self.assertEqual(len(block["runs"]), 6)
        self.assertTrue(block["one_pct"])

    def test_a_control_block_is_one_run_c(self):
        block = self.plan("controls", 9301)
        self.assertEqual([r["name"] for r in block["runs"]], ["C"])
        self.assertFalse(block["one_pct"])


class PointsFileTest(Base):
    def test_an_arm_over_the_budget_does_not_stop_the_campaign_and_the_decision_is_the_registered_one(self):
        frozen, pre = FX.frozen_items(tempfile.mkdtemp(dir=self.tmp.name), status="over_budget", over=["R*"])
        with mock.patch.object(RN, "PRE", pre):
            block = RN.R.plan_block("campaign", 3301, self.root, frozen=frozen, benign_specs=F.thin_benign(FX.LEAN), max_sources=3)
        self.assertEqual(block["frozen"]["points"]["status"], "over_budget")
        self.assertEqual(block["frozen"]["points"]["decision"], pre["campaign"]["points_decision"])
        self.assertRegex(block["frozen"]["points"]["decision"], r"\d{4}-\d{2}-\d{2}")

    def test_a_points_file_of_another_study_is_refused(self):
        with open(self.frozen["points"], encoding="utf-8") as fh:
            points = json.load(fh)
        points["study"] = "p1"
        path = os.path.join(self.tmp.name, "points_p1.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(points, fh)
        with self.assertRaisesRegex(RN.PlanError, "not a points file of P1b"):
            RN.R.plan_block("campaign", 3301, self.root, frozen={**self.frozen, "points": path}, benign_specs=F.thin_benign(FX.LEAN), max_sources=3)

    def test_a_points_file_read_on_other_rules_is_refused(self):
        with open(self.frozen["points"], encoding="utf-8") as fh:
            points = json.load(fh)
        points["rules_sha256"] = "3" * 64
        path = os.path.join(self.tmp.name, "points_other.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(points, fh)
        with self.assertRaisesRegex(RN.PlanError, "other frozen items"):
            RN.R.plan_block("campaign", 3301, self.root, frozen={**self.frozen, "points": path}, benign_specs=F.thin_benign(FX.LEAN), max_sources=3)


class SameRuleTest(Base):
    same_rule = True

    def test_five_runs_and_no_one_percent_directory(self):
        block = self.plan()
        self.assertEqual(len(block["runs"]), 5)
        self.assertNotIn("M_rstar1pct_C2", block["order"])
        self.assertFalse(block["one_pct"])
        self.run_block(block)
        self.assertFalse(os.path.exists(os.path.join(self.root, "campaign_rstar_1pct")))
        meta = read_json(os.path.join(block["dir"], "block.json"))
        self.assertEqual(meta["order"], meta["order_all"])
        self.assertFalse(meta["one_pct"]["made"])

    def test_rules_1pct_is_refused_when_it_is_one_rule(self):
        with self.assertRaisesRegex(RN.PlanError, "one rule"):
            RN.R.plan_block("campaign", 3301, self.root, frozen={**self.frozen, "rules_1pct": self.frozen["rules"],
                                                                  "rules_1pct_sha256": self.frozen["rules_sha256"]},
                            benign_specs=F.thin_benign(FX.LEAN), max_sources=3)

    def test_two_rules_without_rules_1pct_are_refused(self):
        frozen, pre = FX.frozen_items(tempfile.mkdtemp(dir=self.tmp.name), same_rule=False)
        frozen = {k: v for k, v in frozen.items() if not k.startswith("rules_1pct")}
        with mock.patch.object(RN, "PRE", pre), self.assertRaisesRegex(RN.PlanError, "needs --rules-1pct"):
            RN.R.plan_block("campaign", 3301, self.root, frozen=frozen, benign_specs=F.thin_benign(FX.LEAN), max_sources=3)


class RecordsTest(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.root = os.path.join(cls.tmp.name, "recorded")
        with mock.patch.object(RN, "PRE", cls.pre), mock.patch.object(RN, "check_order"):
            cls.block = RN.R.plan_block("campaign", 3301, cls.root, frozen=cls.frozen, benign_specs=F.thin_benign(FX.LEAN), max_sources=3,
                                        timer_limit_ms=100.0, keep_awake=False)
            cls.results = RN.run_block(F.P1FakeHost(), cls.block)

    def setUp(self):
        patch = mock.patch.object(RN, "PRE", self.pre)
        patch.start()
        self.addCleanup(patch.stop)

    def test_every_run_ended_valid(self):
        self.assertEqual(sorted(n for n, _ in self.results), sorted(self.pre["runs"]["base_order"]))
        self.assertEqual([(n, r["reasons"]) for n, r in self.results if not r["ok"]], [])

    def test_the_study_is_in_every_record(self):
        meta = read_json(os.path.join(self.block["dir"], "block.json"))
        self.assertEqual((meta["study"], meta["settings"]["study"]), ("p1b", "p1b"))
        for run in self.block["runs"]:
            self.assertEqual(read_json(os.path.join(run["out"], "plan.json"))["study"], "p1b")
            self.assertEqual(read_json(os.path.join(run["out"], "run.json"))["study"], "p1b")
        for name in ("index.jsonl", "index_rstar_1pct.jsonl"):
            with open(os.path.join(self.root, name), encoding="utf-8") as fh:
                rows = [json.loads(x) for x in fh]
            self.assertTrue(rows and all(x["study"] == "p1b" for x in rows), name)

    def test_the_one_percent_run_is_in_its_own_index_and_directory_only(self):
        with open(os.path.join(self.root, "index.jsonl"), encoding="utf-8") as fh:
            main = {json.loads(x)["run"] for x in fh}
        with open(os.path.join(self.root, "index_rstar_1pct.jsonl"), encoding="utf-8") as fh:
            frozen = {json.loads(x)["run"] for x in fh}
        self.assertEqual(frozen, {"M_rstar1pct_C2"})
        self.assertEqual(main, set(self.pre["runs"]["base_order"]) - {"M_rstar1pct_C2"})
        self.assertEqual(sorted(os.listdir(self.block["dir"])), sorted(["block.json", *main]))
        self.assertTrue(os.path.isfile(os.path.join(self.root, "campaign_rstar_1pct", os.path.basename(self.block["dir"]), "M_rstar1pct_C2", "run.json")))

    def test_block_json_lists_what_the_reader_sees_and_all(self):
        meta = read_json(os.path.join(self.block["dir"], "block.json"))
        self.assertNotIn("M_rstar1pct_C2", meta["order"])
        self.assertIn("M_rstar1pct_C2", meta["order_all"])
        self.assertEqual(len(meta["order"]), 5)
        self.assertEqual(sorted(meta["order_all"]), sorted(self.pre["runs"]["base_order"]))

    def test_the_one_percent_run_reads_its_own_rule_selection(self):
        meta = read_json(os.path.join(self.root, "campaign_rstar_1pct", os.path.basename(self.block["dir"]), "M_rstar1pct_C2", "plan.json"))
        self.assertIn(self.frozen["rules_1pct_sha256"], json.dumps(meta))

    def test_the_unchanged_readers_root_is_that_of_p1(self):
        rows = REC.index_lines(self.root)
        self.assertEqual(len(rows), 5)
        self.assertTrue(all(x["run"] != "M_rstar1pct_C2" for x in rows))
        self.assertEqual({x["block_dir"] for x in rows}, {os.path.relpath(self.block["dir"], self.root)})


class ReaderInvisibleTest(Base):
    """The unchanged reader (eval/l7v2_harm.assess_block, p1_analysis.assess_attempts, p1_runner.check_attempt) is not changed by the run of R*-1 %,
    valid or not, present or not."""

    def setUp(self):
        super().setUp()
        self.cal = l7_backend.load_record(self.frozen["calibration"])[0]

    def made(self, tweak):
        root = tempfile.mkdtemp(dir=self.tmp.name)
        block = self.plan(root=root)
        self.run_block(block)
        tweak(root, block)
        return root, block

    @staticmethod
    def spoil(root, block):
        path = os.path.join(root, "campaign_rstar_1pct", os.path.basename(block["dir"]), "M_rstar1pct_C2", "run.json")
        meta = read_json(path)
        meta["checks"] = {"ok": False, "reasons": ["spoiled by the test"]}
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(meta, fh)
        index = os.path.join(root, "index_rstar_1pct.jsonl")
        with open(index, encoding="utf-8") as fh:
            rows = [json.loads(x) for x in fh]
        for x in rows:
            if x["event"] == "ended":
                x["valid"], x["reasons"] = False, ["spoiled by the test"]
        with open(index, "w", encoding="utf-8") as fh:
            fh.write("".join(json.dumps(x) + "\n" for x in rows))

    @staticmethod
    def remove(root, block):
        shutil.rmtree(os.path.join(root, "campaign_rstar_1pct"))
        os.remove(os.path.join(root, "index_rstar_1pct.jsonl"))

    def test_assessment_is_the_same_valid_invalid_or_absent(self):
        figures = []
        for tweak in (lambda r, b: None, self.spoil, self.remove):
            root, block = self.made(tweak)
            got = LH.assess_block(block["dir"], self.cal)
            figures.append(json.dumps({k: v for k, v in got.items() if k != "dir"}, sort_keys=True, default=str))
        self.assertEqual(figures[0], figures[1])
        self.assertEqual(figures[0], figures[2])
        self.assertTrue(json.loads(figures[0])["runs"])

    def test_no_rerun_reason_comes_from_the_one_percent_run(self):
        outcomes = []
        for tweak in (lambda r, b: None, self.spoil, self.remove):
            root, block = self.made(tweak)
            again = self.plan(root=root, attempt=2)
            try:
                RN.R.check_attempt(again)
                outcomes.append("allowed")
            except RN.PlanError as exc:
                outcomes.append(str(exc).replace(root, "ROOT"))
        self.assertEqual(outcomes[0], outcomes[1])
        self.assertEqual(outcomes[0], outcomes[2])
        self.assertNotIn("M_rstar1pct", outcomes[0])

    def test_the_reader_sees_five_runs_and_not_the_one_percent_run(self):
        root, block = self.made(lambda r, b: None)
        got = LH.assess_block(block["dir"], self.cal)
        self.assertEqual(sorted(got["runs"]), sorted(set(self.pre["runs"]["base_order"]) - {"M_rstar1pct_C2"}))

    def test_the_same_run_inside_the_block_would_be_seen(self):
        """The control of the tests above: an invalid run inside the block directory changes what the reader says, so the place matters."""
        root, block = self.made(self.spoil)
        before = LH.assess_block(block["dir"], self.cal)
        shutil.copytree(os.path.join(root, "campaign_rstar_1pct", os.path.basename(block["dir"]), "M_rstar1pct_C2"),
                        os.path.join(block["dir"], "M_rstar1pct_C2"))
        after = LH.assess_block(block["dir"], self.cal)
        self.assertIn("M_rstar1pct_C2", after["runs"])
        self.assertFalse(after["valid_all"])
        self.assertNotIn("M_rstar1pct_C2", before["runs"])


class RootTest(Base):
    def test_a_root_of_p1_is_refused(self):
        block = self.plan()
        os.makedirs(os.path.join(self.root, "campaign", "b3001_a1"))
        with open(os.path.join(self.root, "campaign", "b3001_a1", "block.json"), "w", encoding="utf-8") as fh:
            json.dump({"block": 3001}, fh)
        with self.assertRaisesRegex(RN.PlanError, "holds blocks or runs of the study p1"):
            self.plan(seed=3302)
        with self.assertRaisesRegex(RN.PlanError, "study p1"):
            RN.run_block(F.P1FakeHost(), block)

    def test_an_index_of_p1_is_refused(self):
        with open(os.path.join(self.root, "index.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"event": "started", "phase": "campaign"}) + "\n")
        with self.assertRaisesRegex(RN.PlanError, "study p1"):
            self.plan()

    def test_p1s_own_runner_refuses_the_seeds_of_p1b(self):
        with self.assertRaises(P1.PlanError):
            P1.plan_block("campaign", 3301, self.root, frozen=self.frozen, benign_specs=F.thin_benign(FX.LEAN), max_sources=3)

    def test_the_root_is_required(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            RN.main(["--phase", "controls", "--seed", "9301", "--plan"])
        self.assertEqual(cm.exception.code, 2)


class StandInTest(Base):
    """The trial's --rules and --rules-1pct are the stand-ins: the first points of the registered 5 % and 1 % lists."""

    def trial(self, frozen, pre=None):
        with mock.patch.object(RN, "PRE", pre or self.pre):
            return RN.R.plan_block("trial", 9321, self.root, frozen=frozen, benign_specs=F.thin_benign(FX.LEAN), max_sources=3,
                                   runs=list((pre or self.pre)["runs"]["base_order"]), levels={"C2": 4.0})

    def test_the_first_points_of_the_two_lists_are_accepted(self):
        self.assertTrue(self.trial(self.frozen)["one_pct"])

    def test_another_point_is_refused_with_what_differs(self):
        frozen, pre = FX.frozen_items(tempfile.mkdtemp(dir=self.tmp.name), entry=2)
        with self.assertRaisesRegex(RN.PlanError, r"--rules is not the stand-in.*list of 5 %.*operating point has params"):
            self.trial(frozen, pre)

    def test_the_one_percent_stand_in_is_checked_against_its_own_list(self):
        frozen = {**self.frozen, "rules_1pct": self.frozen["rules"], "rules_1pct_sha256": self.frozen["rules_sha256"]}
        with self.assertRaisesRegex(RN.PlanError, r"--rules-1pct is not the stand-in.*list of 1 %"):
            self.trial(frozen)

    def test_the_two_stand_ins_are_not_the_same_point(self):
        self.assertNotEqual(self.frozen["rules_sha256"], self.frozen["rules_1pct_sha256"])

    def test_the_trial_needs_both_rule_selections(self):
        frozen = {k: v for k, v in self.frozen.items() if not k.startswith("rules_1pct")}
        with self.assertRaisesRegex(RN.PlanError, "needs the stand-in rule selections"):
            self.trial(frozen)

    def test_the_stand_in_is_the_first_point_of_the_registered_list_not_a_position_in_the_files(self):
        """With the 5 % list's order changed, the point the fixture wrote is no longer the first and the trial refuses it."""
        pre = copy.deepcopy(self.pre)
        listed = pre["lists"]["5pct"]["points"]
        pre["lists"]["5pct"]["points"] = [listed[2], listed[0], listed[1], *listed[3:]]
        with self.assertRaisesRegex(RN.PlanError, "not the stand-in"):
            self.trial(self.frozen, pre)
        frozen, pre2 = FX.frozen_items(tempfile.mkdtemp(dir=self.tmp.name), entry=2)
        pre2["lists"]["5pct"]["points"] = pre["lists"]["5pct"]["points"]
        self.assertTrue(self.trial(frozen, pre2))

    def test_a_rule_selection_from_another_base_is_refused(self):
        copy_dir = os.path.join(tempfile.mkdtemp(dir=self.tmp.name), "other")
        shutil.copytree(os.path.dirname(self.frozen["rules"]), copy_dir)
        other = os.path.join(copy_dir, "rules_selection.json")
        data = read_json(other)
        data["p1b"]["base_selection_sha256"] = "9" * 64
        with open(other, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        import train_l7v2 as V
        with self.assertRaisesRegex(RN.PlanError, "descend"):
            self.trial({**self.frozen, "rules": other, "rules_sha256": V._sha_file(other)})


class OrderTest(Base):
    """Controls and campaign need a trial that passed in the root; the campaign needs the points file of `choose` over this root's controls."""
    check_phase_order = True

    def passed_trial(self):
        """A trial block run on the fake host in self.root (it passes)."""
        block = self.plan("trial", 9321)
        with mock.patch.object(RN, "check_order"):
            RN.run_block(F.P1FakeHost(), block)

    def points_naming(self, controls, root=None):
        with open(self.frozen["points"], encoding="utf-8") as fh:
            points = json.load(fh)
        points["controls"] = controls
        path = os.path.join(tempfile.mkdtemp(dir=self.tmp.name), "points.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(points, fh)
        return path

    def control_dirs(self):
        """Twenty control run directories with a run.json each, and what a points file names of them."""
        named, dirs = {}, {}
        for seed in self.pre["seeds"]["controls"]:
            run = os.path.join(self.root, "controls", f"b{seed}_a1", "C")
            os.makedirs(run)
            with open(os.path.join(run, "run.json"), "w", encoding="utf-8") as fh:
                json.dump({"seed": seed}, fh)
            dirs[seed] = run
            named[str(seed)] = {"dir": os.path.relpath(run, self.root), "run_json_sha256": RN.R.sha256_file(os.path.join(run, "run.json"))}
        return named, dirs

    def campaign(self, points):
        return RN.R.plan_block("campaign", 3301, self.root, frozen={**self.frozen, "points": points}, benign_specs=F.thin_benign(FX.LEAN), max_sources=3)

    def test_controls_are_refused_without_a_trial(self):
        with self.assertRaisesRegex(RN.PlanError, "controls: no attempt of the trial has passed.*order trial, controls, campaign"):
            RN.run_block(F.P1FakeHost(), self.plan("controls", 9301))
        self.assertFalse(os.path.exists(os.path.join(self.root, "controls")))

    def test_a_failed_trial_does_not_open_the_next_phase(self):
        trial_dir = os.path.join(self.root, "trial", "b9321_a1")
        os.makedirs(trial_dir)
        base = {"study": "p1b", "phase": "trial", "block": 9321, "attempt": 1, "label": "", "run": "C", "dir": "trial/b9321_a1/C", "block_dir": "trial/b9321_a1"}
        with open(os.path.join(self.root, "index.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps({**base, "event": "started", "started_utc": "x"}) + "\n")
            fh.write(json.dumps({**base, "event": "ended", "valid": False, "reasons": ["server"], "ended_utc": "y"}) + "\n")
        with self.assertRaisesRegex(RN.PlanError, "no attempt of the trial has passed"):
            RN.run_block(F.P1FakeHost(), self.plan("controls", 9301))

    def test_controls_run_after_a_trial_that_passed(self):
        self.passed_trial()
        [(name, res)] = RN.run_block(F.P1FakeHost(), self.plan("controls", 9301))
        self.assertEqual((name, res["ok"]), ("C", True))

    def test_the_campaign_is_refused_without_a_trial(self):
        with self.assertRaisesRegex(RN.PlanError, "campaign: no attempt of the trial has passed"):
            RN.R.run_block(F.P1FakeHost(), self.plan())

    def test_a_points_file_that_names_no_control_runs_is_refused(self):
        self.passed_trial()
        with self.assertRaisesRegex(RN.PlanError, "does not name the control runs of seeds 9301-9320.*output of `ml/p1b_rules.py choose`"):
            RN.run_block(F.P1FakeHost(), self.plan("campaign", 3301))

    def test_a_points_file_over_fewer_than_twenty_seeds_is_refused(self):
        self.passed_trial()
        named, _dirs = self.control_dirs()
        del named["9320"]
        with self.assertRaisesRegex(RN.PlanError, "does not name the control runs"):
            RN.run_block(F.P1FakeHost(), self.campaign(self.points_naming(named)))

    def test_the_points_file_of_this_roots_controls_is_accepted(self):
        self.passed_trial()
        named, dirs = self.control_dirs()
        reading = {"run_dirs": dirs, "attempts": {s: 1 for s in dirs}, "missing": []}
        with mock.patch("p1b_report.controls_reading", return_value=reading):
            RN.check_order(self.campaign(self.points_naming(named)))

    def test_a_points_file_read_on_other_runs_is_refused(self):
        self.passed_trial()
        named, dirs = self.control_dirs()
        named["9305"]["run_json_sha256"] = "0" * 64
        reading = {"run_dirs": dirs, "attempts": {s: 1 for s in dirs}, "missing": []}
        with mock.patch("p1b_report.controls_reading", return_value=reading), self.assertRaisesRegex(RN.PlanError, "another control run for seed 9305"):
            RN.check_order(self.campaign(self.points_naming(named)))

    def test_a_points_file_of_another_root_is_refused(self):
        self.passed_trial()
        named, dirs = self.control_dirs()
        named["9301"]["dir"] = "elsewhere/b9301_a1/C"
        reading = {"run_dirs": dirs, "attempts": {s: 1 for s in dirs}, "missing": []}
        with mock.patch("p1b_report.controls_reading", return_value=reading), self.assertRaisesRegex(RN.PlanError, "another control run for seed 9301"):
            RN.check_order(self.campaign(self.points_naming(named)))

    def test_a_root_without_its_twenty_controls_is_refused(self):
        self.passed_trial()
        named, dirs = self.control_dirs()
        reading = {"run_dirs": {s: d for s, d in dirs.items() if s != 9310}, "attempts": {}, "missing": [9310]}
        with mock.patch("p1b_report.controls_reading", return_value=reading), self.assertRaisesRegex(RN.PlanError, r"no valid, healthy control run for the seeds \[9310\]"):
            RN.check_order(self.campaign(self.points_naming(named)))


class DryRunTest(Base):
    """--plan prints what each phase would do and starts nothing, at the registered factor (the real population)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.frozen, cls.pre = FX.frozen_items(os.path.join(cls.tmp.name, "items"), halvings=1)

    def args(self, phase, seed):
        a = ["--phase", phase, "--seed", str(seed), "--calibration", self.frozen["calibration"], "--health", self.frozen["health"],
             "--root", self.root, "--plan"]
        if phase != "controls":
            a += ["--knees", self.frozen["knees"]]
        if phase == "campaign":
            a += ["--points", self.frozen["points"], "--selection", self.frozen["selection"], "--selection-sha256", self.frozen["selection_sha256"],
                  "--rules", self.frozen["rules"], "--rules-sha256", self.frozen["rules_sha256"],
                  "--rules-1pct", self.frozen["rules_1pct"], "--rules-1pct-sha256", self.frozen["rules_1pct_sha256"]]
        if phase == "trial":
            a += ["--selection", self.frozen["selection"], "--selection-sha256", self.frozen["selection_sha256"],
                  "--rules", self.frozen["rules"], "--rules-sha256", self.frozen["rules_sha256"],
                  "--rules-1pct", self.frozen["rules_1pct"], "--rules-1pct-sha256", self.frozen["rules_1pct_sha256"]]
        return a

    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = RN.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_each_phase_prints_its_plan(self):
        for phase, seed, runs in (("trial", 9321, 6), ("controls", 9301, 1), ("campaign", 3301, 6)):
            with self.subTest(phase=phase):
                code, out, err = self.run_main(self.args(phase, seed))
                self.assertEqual((code, err), (0, ""), err)
                self.assertIn(f"P1b {phase} block", out)
                self.assertIn("timer limit 100 ms", out)
                self.assertIn("keep-awake", out)
                self.assertFalse(os.path.exists(os.path.join(self.root, phase)))

    def test_a_plan_says_what_it_did_not_check(self):
        said = {}
        for phase, seed in (("trial", 9321), ("controls", 9301), ("campaign", 3301)):
            said[phase] = self.run_main(self.args(phase, seed))[1]
        self.assertNotIn("plan only", said["trial"])
        self.assertIn("plan only: not checked here: that an attempt of the trial has passed in the root\n", said["controls"])
        self.assertIn("that an attempt of the trial has passed in the root, and that the points file comes from `choose` over the root's twenty control runs",
                      said["campaign"])

    def test_a_plan_that_cannot_be_made_exits_2_with_its_reason(self):
        code, out, err = self.run_main(self.args("campaign", 3001))
        self.assertEqual(code, 2)
        self.assertIn("not registered", err)

    def test_the_repeat_is_planned_with_its_options_and_says_what_it_did_not_check(self):
        first = tempfile.mkdtemp(dir=self.tmp.name)
        argv = [*self.args("campaign", 3311), "--campaign", "2", "--first-root", first]
        code, out, err = self.run_main(argv)
        self.assertEqual((code, err), (0, ""), err)
        self.assertIn("campaign 2", out)
        self.assertIn(f"the repeat of the campaign in {first}", out)
        self.assertIn("that the first campaign ended and reads INVALID", out)
        with self.assertRaises(SystemExit):
            self.run_main([*argv, "--first-closed", "2027-01-10: the host lost power"])

    def test_the_repeat_options_are_refused_where_they_do_not_belong(self):
        first = tempfile.mkdtemp(dir=self.tmp.name)
        for argv, word in (([*self.args("campaign", 3311), "--campaign", "2"], "names the first campaign's root"),
                           ([*self.args("campaign", 3301), "--first-root", first], "belongs to the repeat"),
                           ([*self.args("campaign", 3301), "--campaign", "2", "--first-root", first], "not registered"),
                           ([*self.args("trial", 9321), "--campaign", "2", "--first-root", first], "is a campaign phase"),
                           ([*self.args("campaign", 3311), "--campaign", "3"], None)):
            with self.subTest(argv=argv[-3:]):
                if word is None:
                    with self.assertRaises(SystemExit):
                        self.run_main(argv)
                    continue
                code, _out, err = self.run_main(argv)
                self.assertEqual(code, 2)
                self.assertIn(word, err)

    def test_a_control_run_takes_no_rule_files(self):
        code, out, err = self.run_main([*self.args("controls", 9301), "--rules", self.frozen["rules"]])
        self.assertEqual(code, 2)
        self.assertIn("takes no", err)


class FrozenItemsTest(Base):
    def test_a_health_file_that_is_not_the_registered_one_is_refused(self):
        pre = copy.deepcopy(self.pre)
        pre["frozen_inputs"]["health_sha256"] = "0" * 64
        with mock.patch.object(RN, "PRE", pre), self.assertRaisesRegex(RN.PlanError, "not the factor file of the registration"):
            self.plan()

    def test_a_knees_file_that_is_not_the_registered_one_is_refused(self):
        pre = copy.deepcopy(self.pre)
        pre["frozen_inputs"]["knees_sha256"] = "0" * 64
        with mock.patch.object(RN, "PRE", pre), self.assertRaisesRegex(RN.PlanError, "knees"):
            self.plan()

    def test_a_factor_that_is_not_the_registered_one_is_refused(self):
        pre = copy.deepcopy(self.pre)
        pre["factor"]["benign_halvings"] = 1
        with mock.patch.object(RN, "PRE", pre), self.assertRaises(RN.PlanError):
            self.plan()

    def test_the_halvings_are_not_taken_from_the_command_line(self):
        with self.assertRaisesRegex(RN.PlanError, "registered factor"):
            self.plan(halvings=0)

    def test_a_record_that_is_not_the_registered_one_is_refused(self):
        pre = copy.deepcopy(self.pre)
        pre["frozen_inputs"]["calibration_record_digest"] = "2" * 64
        with mock.patch.object(RN, "PRE", pre), self.assertRaisesRegex(RN.PlanError, "calibration record"):
            self.plan()


class ServerStartTest(Base):
    """A start the calibration record refuses is repeated after 300 s: at most three starts, the timer gate taken again; nothing else is retried."""

    def run_c(self, host):
        root = tempfile.mkdtemp(dir=self.tmp.name)
        block = self.plan("controls", 9301, root=root)
        sleeps, real = [], host.sleep

        def sleep(seconds):
            sleeps.append(seconds)
            real(seconds)
        host.sleep = sleep
        try:
            [(_name, res)] = RN.run_block(host, block)
        finally:
            host.sleep = real
        return res, sleeps, block["runs"][0]["out"], root

    @staticmethod
    def gunicorns(host):
        return [p for p in host.procs if "gunicorn" in p.argv]

    def test_a_run_with_no_refusal_starts_once_and_settles(self):
        host = F.P1FakeHost()
        res, sleeps, run, _root = self.run_c(host)
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(self.gunicorns(host)), 1)
        self.assertIn(15.0, sleeps)
        self.assertNotIn(300.0, sleeps)
        meta = read_json(os.path.join(run, "run.json"))
        self.assertEqual((meta["server_starts"]["starts"], meta["server_starts"]["refusals"]), (1, []))

    def test_a_refusal_then_a_start_that_serves(self):
        host = F.P1FakeHost(gunicorn_start_texts=[LOG, None], timer_p99=[2.0, 3.0])
        res, sleeps, run, root = self.run_c(host)
        self.assertEqual((res["ok"], res["reasons"]), (True, []))
        first, second = self.gunicorns(host)
        self.assertEqual(sleeps.count(300.0), 1)
        self.assertGreaterEqual(second.started_at - first.started_at, 300.0)
        meta = read_json(os.path.join(run, "run.json"))
        [refusal] = meta["server_starts"]["refusals"]
        self.assertEqual(meta["server_starts"]["starts"], 2)
        self.assertEqual((refusal["start"], refusal["log"]), (1, "gunicorn_start1.log"))
        self.assertIn("CalibrationError", refusal["error"])
        self.assertRegex(refusal["utc"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual([p["p99_ms"] for p in refusal["timer_before_start"]["timer_probes"]], [2.0])
        self.assertEqual([p["p99_ms"] for p in meta["timer"]["timer_probes"]], [3.0])
        with open(os.path.join(run, "gunicorn_start1.log"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), LOG)
        with open(os.path.join(run, "gunicorn.log"), encoding="utf-8") as fh:
            self.assertNotIn("CalibrationError", fh.read())
        self.assertEqual(read_json(os.path.join(run, "server_starts.json"))["starts"], 2)
        nginx = [c for c in host.commands if c[2] == "popen" and "nginx" in c[1] and "-s" not in c[1]]
        self.assertEqual(len(nginx), 1, "nginx stays up through the wait and is not started twice")
        self.assertTrue(REC.index_lines(root)[0]["valid"])

    def test_three_refusals_make_the_run_invalid(self):
        host = F.P1FakeHost(gunicorn_start_texts=[LOG, LOG, LOG], timer_p99=2.0)
        res, sleeps, run, _root = self.run_c(host)
        self.assertFalse(res["ok"])
        self.assertEqual(len(self.gunicorns(host)), 3)
        self.assertEqual(sleeps.count(300.0), 2)
        meta = read_json(os.path.join(run, "run.json"))
        self.assertEqual((meta["server_starts"]["starts"], len(meta["server_starts"]["refusals"])), (3, 3))
        self.assertTrue(any("gunicorn" in r for r in res["reasons"]), res["reasons"])
        self.assertTrue(all(os.path.isfile(os.path.join(run, f"gunicorn_start{n}.log")) for n in (1, 2)))

    def test_any_other_end_of_a_start_is_not_retried(self):
        host = F.P1FakeHost(gunicorn_start_texts=[OTHER, None])
        res, sleeps, run, _root = self.run_c(host)
        self.assertFalse(res["ok"])
        self.assertEqual(len(self.gunicorns(host)), 1)
        self.assertNotIn(300.0, sleeps)
        self.assertEqual(read_json(os.path.join(run, "run.json"))["server_starts"], {"study": "p1b", "campaign": 1, "starts": 1, "refusals": []})

    def test_the_timer_gate_is_taken_again_and_a_refusal_ends_the_run_cleanly(self):
        host = F.P1FakeHost(gunicorn_start_texts=[LOG, None], timer_p99=[2.0, 500.0])
        asked = []
        real = host.run
        host.run = lambda argv, *a, **k: (asked.append(list(argv)), real(argv, *a, **k))[1]
        res, sleeps, run, _root = self.run_c(host)
        self.assertFalse(res["ok"])
        self.assertEqual(len(self.gunicorns(host)), 1, "no second start after the gate refused")
        self.assertTrue(any("timer gate" in r and "start 2" in r.replace("start 2 of", "start 2") or "timer gate" in r for r in res["reasons"]), res["reasons"])
        quits = [a for a in asked if "nginx" in a and a[-2:] == ["-s", "quit"]]
        self.assertEqual(len(quits), 1, "nginx was stopped once")
        self.assertEqual(read_json(os.path.join(run, "run.json"))["server_starts"]["starts"], 1)

    def test_the_settle_time_is_the_registered_one(self):
        pre = copy.deepcopy(self.pre)
        pre["server_start"]["settle_s"] = 7.0
        host = F.P1FakeHost()
        with mock.patch.object(RN, "PRE", pre):
            _res, sleeps, _run, _root = self.run_c(host)
        self.assertIn(7.0, sleeps)
        self.assertNotIn(15.0, sleeps)


class AttemptTest(Base):
    def write_attempt(self, phase, seed, attempt, valid=True):
        block_dir = os.path.join(self.root, phase, f"b{seed}_a{attempt}")
        os.makedirs(block_dir, exist_ok=True)
        with open(os.path.join(block_dir, "block.json"), "w", encoding="utf-8") as fh:
            json.dump({"study": "p1b", "block": seed, "attempt": attempt}, fh)
        with open(os.path.join(self.root, "index.jsonl"), "a", encoding="utf-8") as fh:
            base = {"study": "p1b", "phase": phase, "block": seed, "attempt": attempt, "label": "", "run": "C", "dir": f"{phase}/b{seed}_a{attempt}/C",
                    "block_dir": f"{phase}/b{seed}_a{attempt}"}
            fh.write(json.dumps({**base, "event": "started", "started_utc": "x"}) + "\n")
            fh.write(json.dumps({**base, "event": "ended", "valid": valid, "reasons": [] if valid else ["server"], "ended_utc": "y"}) + "\n")

    def test_the_first_attempt_must_be_attempt_one(self):
        with self.assertRaisesRegex(RN.PlanError, "next is 1"):
            RN.R.check_attempt(self.plan("controls", 9301, attempt=2))

    def test_a_control_run_is_repeated_at_most_twice(self):
        for n in (1, 2, 3):
            self.write_attempt("controls", 9301, n, valid=False)
        with self.assertRaisesRegex(RN.PlanError, "at most 2"):
            RN.R.check_attempt(self.plan("controls", 9301, attempt=4))

    def test_a_trial_is_repeated_at_most_twice(self):
        for n in (1, 2, 3):
            self.write_attempt("trial", 9321, n, valid=False)
        with self.assertRaisesRegex(RN.PlanError, "at most 2"):
            RN.R.check_attempt(self.plan("trial", 9321, attempt=4))

    def test_a_repeat_after_an_invalid_attempt_is_allowed(self):
        self.write_attempt("controls", 9301, 1, valid=False)
        RN.R.check_attempt(self.plan("controls", 9301, attempt=2))

    def attempts(self, groups):
        """`groups` {seed: attempts}: every attempt but the last of a block is invalid, the last one too (an unsound block)."""
        for seed, n in groups.items():
            for k in range(1, n + 1):
                self.write_attempt("campaign", seed, k, valid=False)

    def test_a_block_may_be_re_run_twice(self):
        self.attempts({3301: 2})
        RN.R.check_attempt(self.plan("campaign", 3301, attempt=3))
        self.attempts({3302: 1})
        RN.R.check_attempt(self.plan("campaign", 3302, attempt=2))

    def test_a_third_re_run_of_a_block_is_refused(self):
        self.attempts({3301: 3})
        with self.assertRaisesRegex(RN.PlanError, "at most 2 per block"):
            RN.R.check_attempt(self.plan("campaign", 3301, attempt=4))

    def test_four_re_run_attempts_in_all_are_allowed_a_fifth_is_not(self):
        self.attempts({3301: 3, 3302: 2, 3303: 1})                     # three held
        RN.R.check_attempt(self.plan("campaign", 3303, attempt=2))     # the fourth
        self.attempts({3304: 1})
        self.write_attempt("campaign", 3303, 2, valid=False)           # four held
        with self.assertRaisesRegex(RN.PlanError, "already holds 4 re-run attempts, at most 4"):
            RN.R.check_attempt(self.plan("campaign", 3304, attempt=2))
        with self.assertRaisesRegex(RN.PlanError, "already holds 4 re-run attempts"):
            RN.R.check_attempt(self.plan("campaign", 3303, attempt=3))

    def test_the_one_percent_run_is_in_no_index_the_rule_reads(self):
        self.attempts({3301: 2})
        with open(os.path.join(self.root, RN.PRE["runs"]["one_pct_index"]), "w", encoding="utf-8") as fh:
            for k in range(1, 6):
                fh.write(json.dumps({"study": "p1b", "phase": "campaign", "block": 3305, "attempt": k, "label": "", "run": "M_rstar1pct_C2",
                                     "event": "started"}) + "\n")
        RN.R.check_attempt(self.plan("campaign", 3301, attempt=3))

    def test_a_re_run_follows_an_attempt_that_was_not_valid_only(self):
        self.write_attempt("campaign", 3301, 1, valid=True)
        with mock.patch("p1b_verdict.build") as build:
            build.return_value.LH.assess_block.return_value = {"valid_all": True}
            build.return_value.LH.HarmError = ValueError
            with self.assertRaisesRegex(RN.PlanError, "only after an attempt that was not valid"):
                RN.R.check_attempt(self.plan("campaign", 3301, attempt=2))
            build.return_value.LH.assess_block.return_value = {"valid_all": False}
            RN.R.check_attempt(self.plan("campaign", 3301, attempt=2))

    def test_a_block_may_not_skip_an_attempt(self):
        self.attempts({3301: 1})
        with self.assertRaisesRegex(RN.PlanError, "next is 2"):
            RN.R.check_attempt(self.plan("campaign", 3301, attempt=3))


class StartDateTest(Base):
    def test_the_first_campaign_block_starts_by_the_registered_date(self):
        block = self.plan()
        host = F.P1FakeHost()
        with mock.patch.object(PB, "LAST_CAMPAIGN_START", "2027-01-01T00:00:00Z"), self.assertRaisesRegex(RN.PlanError, "after 2027-01-01"):
            RN.run_block(host, block)
        self.assertFalse(os.path.exists(block["dir"]))

    def test_a_block_on_the_last_day_may_start(self):
        block = self.plan()
        with mock.patch.object(PB, "LAST_CAMPAIGN_START", "2027-01-17T23:59:59Z"):
            RN.check_start_date(block, F.P1FakeHost().time())

    def test_a_later_block_may_start_after_it(self):
        self.write_started()
        block = self.plan(seed=3302)
        with mock.patch.object(PB, "LAST_CAMPAIGN_START", "2027-01-01T00:00:00Z"):
            RN.check_start_date(block, F.P1FakeHost().time())

    def write_started(self):
        with open(os.path.join(self.root, "index.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"study": "p1b", "event": "started", "phase": "campaign", "block": 3301, "attempt": 1, "label": "", "run": "C"}) + "\n")


class RepeatTest(Base):
    """The repeat of the campaign: seeds 3311-3320, a root of its own, refused unless the first campaign ended INVALID, under the first campaign's files."""
    check_phase_order = True

    def first_root(self, shas=None, prereg_sha=None):
        """A first campaign's root: its first block names the frozen items of a planned block."""
        root = tempfile.mkdtemp(dir=self.tmp.name)
        block = RN.R.plan_block("campaign", 3301, root, frozen=self.frozen, benign_specs=F.thin_benign(FX.LEAN), max_sources=3)
        frozen = copy.deepcopy(block["frozen"])
        for key, sha in (shas or {}).items():
            frozen[key]["sha256"] = sha
        block_dir = os.path.join(root, "campaign", "b3301_a1")
        os.makedirs(block_dir)
        with open(os.path.join(block_dir, "block.json"), "w", encoding="utf-8") as fh:
            json.dump({"study": "p1b", "campaign": 1, "frozen": frozen, "levels": block["levels"], "halvings": block["halvings"],
                       "min_halvings": block["min_halvings"], "settings": {"prereg_sha256": prereg_sha if prereg_sha else RN.block_settings(block)["prereg_sha256"]}}, fh)
        base = {"study": "p1b", "campaign": 1, "phase": "campaign", "block": 3301, "attempt": 1, "label": "", "run": "C", "dir": "campaign/b3301_a1/C",
                "block_dir": "campaign/b3301_a1"}
        with open(os.path.join(root, "index.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps({**base, "event": "started", "started_utc": "x"}) + "\n")
            fh.write(json.dumps({**base, "event": "ended", "valid": False, "reasons": ["server"], "ended_utc": "y"}) + "\n")
        return root

    def repeat(self, first, seed=3311, root=None):
        return RN.R.plan_block("campaign", seed, root or self.root, frozen={**self.frozen, "campaign": 2, "first_root": first},
                               benign_specs=F.thin_benign(FX.LEAN), max_sources=3)

    def checked(self, block, state=None):
        state = state or {"ended": True, "why": [], "invalid": True, "reasons": ["0 valid blocks for C2, fewer than 10"], "blocks_valid": 7,
                          "blocks_total": 10}
        with mock.patch.object(RN, "trial_passed", return_value=True), mock.patch.object(RN, "check_controls"), \
                mock.patch("p1b_verdict.first_campaign", return_value=state):
            return RN.check_order(block)

    def test_the_repeat_takes_the_seeds_of_the_repeat_only(self):
        first = self.first_root()
        self.assertEqual(self.repeat(first)["campaign"], 2)
        self.assertEqual(self.repeat(first, 3320)["seed"], 3320)
        for seed in (3301, 3310, 9301, 3321):
            with self.subTest(seed=seed), self.assertRaisesRegex(RN.PlanError, "not registered"):
                self.repeat(first, seed)
        with self.assertRaisesRegex(RN.PlanError, "not registered"):
            self.plan("campaign", 3311)

    def test_the_repeat_names_the_first_root_and_is_a_campaign_phase(self):
        with self.assertRaisesRegex(RN.PlanError, "names the first campaign's root"):
            RN.R.plan_block("campaign", 3311, self.root, frozen={**self.frozen, "campaign": 2}, benign_specs=F.thin_benign(FX.LEAN), max_sources=3)
        with self.assertRaisesRegex(RN.PlanError, "is a campaign phase"):
            RN.R.plan_block("trial", 9321, self.root, frozen={**self.frozen, "campaign": 2, "first_root": self.root}, benign_specs=F.thin_benign(FX.LEAN),
                            max_sources=3, runs=list(self.pre["runs"]["base_order"]), levels={"C2": 4.0})
        with self.assertRaisesRegex(RN.PlanError, "belongs to the repeat"):
            RN.R.plan_block("campaign", 3301, self.root, frozen={**self.frozen, "first_root": "x"}, benign_specs=F.thin_benign(FX.LEAN), max_sources=3)
        with self.assertRaisesRegex(RN.PlanError, "P1b has the campaign"):
            RN.R.plan_block("campaign", 3311, self.root, frozen={**self.frozen, "campaign": 3, "first_root": "x"}, benign_specs=F.thin_benign(FX.LEAN),
                            max_sources=3)

    def test_a_root_holds_one_campaign(self):
        first = self.first_root()
        with self.assertRaisesRegex(RN.PlanError, "holds records of campaign 1, and this is campaign 2"):
            self.repeat(first, root=first)
        repeat_root = tempfile.mkdtemp(dir=self.tmp.name)
        with open(os.path.join(repeat_root, "index.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"study": "p1b", "campaign": 2, "event": "started", "phase": "campaign", "block": 3311, "attempt": 1, "label": "", "run": "C"}) + "\n")
        with self.assertRaisesRegex(RN.PlanError, "holds records of campaign 2, and this is campaign 1"):
            self.plan("campaign", 3301, root=repeat_root)
        self.assertTrue(self.repeat(self.first_root(), root=repeat_root))

    def test_an_invalid_first_campaign_that_ended_is_repeated(self):
        block = self.repeat(self.first_root())
        self.checked(block)
        self.assertEqual(block["repeat"]["first"]["blocks_valid"], 7)

    def test_a_campaign_that_has_not_ended_is_not_repeated(self):
        block = self.repeat(self.first_root())
        with self.assertRaisesRegex(RN.PlanError, "has not ended: seed 3302: no block has begun"):
            self.checked(block, {"ended": False, "why": ["seed 3302: no block has begun"], "invalid": None})

    def test_a_campaign_that_is_not_invalid_is_never_repeated(self):
        block = self.repeat(self.first_root())
        with self.assertRaisesRegex(RN.PlanError, "does not read INVALID"):
            self.checked(block, {"ended": True, "why": [], "invalid": False, "reasons": [], "blocks_valid": 10, "blocks_total": 10})

    def test_the_block_records_the_first_campaign_it_repeats(self):
        block = self.repeat(self.first_root())
        self.checked(block)
        self.assertEqual(RN.R.PT.__name__, "p1_traffic_p1b_copy")
        meta = RN._block_json(block, [r["name"] for r in RN.visible(block)])
        self.assertEqual(meta["campaign"], 2)
        self.assertEqual(sorted(meta["repeat"]), ["first", "first_root"])
        self.assertEqual(meta["repeat"]["first"]["blocks_valid"], 7)

    def test_the_first_campaigns_trial_and_controls_are_read_in_its_root(self):
        first = self.first_root()
        block = self.repeat(first)
        asked = []
        with mock.patch.object(RN, "trial_passed", side_effect=lambda root, cal: asked.append(root) or True), \
                mock.patch.object(RN, "check_controls", side_effect=lambda root, points, cal: asked.append(root)), \
                mock.patch("p1b_verdict.first_campaign", return_value={"ended": True, "why": [], "invalid": True, "reasons": [], "blocks_valid": 7,
                                                                      "blocks_total": 10}):
            RN.check_order(block)
        self.assertEqual(asked, [first, first])

    def test_the_files_must_be_the_first_campaigns(self):
        for key in ("rules", "selection", "points", "knees", "health", "calibration"):
            with self.subTest(key=key):
                block = self.repeat(self.first_root(shas={key: "5" * 64}))
                with self.assertRaisesRegex(RN.PlanError, f"{key} is not the first campaign's"):
                    self.checked(block)
        block = self.repeat(self.first_root(shas={"rules_1pct": "5" * 64}))
        with self.assertRaisesRegex(RN.PlanError, "rules_1pct is not the first campaign's"):
            self.checked(block)

    def test_the_constants_file_must_be_the_first_campaigns(self):
        block = self.repeat(self.first_root(prereg_sha="7" * 64))
        with self.assertRaisesRegex(RN.PlanError, "constants file is not the first campaign's"):
            self.checked(block)
        self.checked(self.repeat(self.first_root()))

    def test_a_first_campaign_that_recorded_no_constants_file_is_refused(self):
        root = self.first_root()
        path = os.path.join(root, "campaign", "b3301_a1", "block.json")
        meta = read_json(path)
        del meta["settings"]
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(meta, fh)
        with self.assertRaisesRegex(RN.PlanError, "constants file is not the first campaign's"):
            self.checked(self.repeat(root))

    def test_the_repeat_has_a_root_of_its_own(self):
        first = self.first_root()
        block = RN.R.plan_block("campaign", 3311, tempfile.mkdtemp(dir=self.tmp.name), frozen={**self.frozen, "campaign": 2, "first_root": first},
                                benign_specs=F.thin_benign(FX.LEAN), max_sources=3)
        block["repeat"]["first_root"] = block["root"]
        with mock.patch.object(RN, "trial_passed", return_value=True), self.assertRaisesRegex(RN.PlanError, "run root of its own"):
            RN.check_order(block)

    def test_the_first_block_of_the_repeat_starts_by_its_date(self):
        block = self.repeat(self.first_root())
        late = F.P1FakeHost().time()
        with mock.patch.object(PB, "LAST_REPEAT_START", "2027-01-01T00:00:00Z"), self.assertRaisesRegex(RN.PlanError, "campaign 2 starts after 2027-01-01"):
            RN.check_start_date(block, late)
        with mock.patch.object(PB, "LAST_CAMPAIGN_START", "2027-01-01T00:00:00Z"), mock.patch.object(PB, "LAST_REPEAT_START", "2027-01-21T23:59:59Z"):
            RN.check_start_date(block, late)                    # the first campaign's date is not the repeat's
        self.assertEqual(PB.LAST_REPEAT_START, "2027-01-21T23:59:59Z")

    def test_every_record_of_the_repeat_names_the_campaign(self):
        first = self.first_root()
        block = self.repeat(first)
        with mock.patch.object(RN, "check_order"):
            RN.run_block(F.P1FakeHost(), block)
        meta = read_json(os.path.join(block["dir"], "block.json"))
        self.assertEqual((meta["study"], meta["campaign"]), ("p1b", 2))
        self.assertEqual(RN.block_settings(block)["campaign"], 2)
        with open(os.path.join(self.root, "index.jsonl"), encoding="utf-8") as fh:
            self.assertEqual({json.loads(x)["campaign"] for x in fh}, {2})
        for name in ("M_rstar_C2", "C"):
            run = os.path.join(block["dir"], name)
            for f in ("run.json", "plan.json", "manifest.json", "server_starts.json"):
                if os.path.isfile(os.path.join(run, f)):
                    self.assertEqual(read_json(os.path.join(run, f)).get("campaign"), 2, f"{name}/{f}")

    def test_a_first_campaign_record_names_campaign_one(self):
        block = self.plan("campaign", 3301)
        with mock.patch.object(RN, "check_order"):
            RN.run_block(F.P1FakeHost(), block)
        self.assertEqual(read_json(os.path.join(block["dir"], "block.json"))["campaign"], 1)
        with open(os.path.join(self.root, "index.jsonl"), encoding="utf-8") as fh:
            self.assertEqual({json.loads(x)["campaign"] for x in fh}, {1})


if __name__ == "__main__":
    unittest.main()
