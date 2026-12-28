"""eval/p1b_verdict.py: the reader of P1 through private copies, with the limit of the budget step and the re-run rule replaced and nothing else.
The originals are untouched after the copies are made; with the constants of P1 the copies give P1's reading, on synthetic inputs and, byte for byte,
on the published campaign of 2026-12-11 (hashes only: nothing the entry holds is read, printed or put into a failure message)."""
import copy
import hashlib
import json
import os
import subprocess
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
import p1b_verdict as V
import test_l7v2_verdict as TV

ENTRY = os.path.join(REPO, "results", "2026-12-11_p1-campaign-c2")
P3 = os.path.join(REPO, "results", "2026-12-09_p3-learning-curves")


def attempts(*groups, valid_all=None):
    """Synthetic attempt records of the harm gate: `groups` {block: number of attempts}; the attempts before a block's last are invalid unless
    `valid_all` says {(block, attempt): True}."""
    cal = calibration_fixtures.frozen()
    out = []
    for block, n in groups[0].items():
        for k in range(1, n + 1):
            ok = (valid_all or {}).get((block, k), k == n)
            out.append({"scenario": "l7v2-C2", "seed_namespace": "p1_live_eval", "block": block, "attempt": k, "seed": block,
                        "calibration_sha256": cal["sha256"], "valid": ok, "valid_all": ok})
    return out, cal


class OriginalsTest(unittest.TestCase):
    def test_the_originals_are_not_changed_by_building_the_copies(self):
        V.build()
        V.build(original=True)
        self.assertEqual(V.J0.MPRE.selection()["budget"], 0.01)
        self.assertEqual((V.J0._meets((11, 1140)), V.J0._meets((12, 1140))), (True, False))
        self.assertEqual(V.HG0.protocol_problems.__module__, "harm_gate")
        self.assertIs(V.LH0.HG, V.HG0)
        self.assertIs(V.A0.LH, V.LH0)
        self.assertIs(V.A0.J, V.J0)
        self.assertIs(sys.modules["l7v2_verdict"], V.J0)
        self.assertEqual(V.HG0.protocol_problems(*attempts({1: 3})), (["block 1: 3 attempts; a failed block is re-run once"], 1))

    def test_the_copies_are_other_modules_wired_to_each_other(self):
        r = V.build()
        self.assertTrue(all(m is not o for m, o in ((r.HG, V.HG0), (r.LH, V.LH0), (r.J, V.J0), (r.A, V.A0))))
        self.assertIs(r.A.LH, r.LH)
        self.assertIs(r.A.J, r.J)
        self.assertIs(r.LH.HG, r.HG)
        self.assertIsNot(r.HG.protocol_problems, V.HG0.protocol_problems)


class LimitTest(unittest.TestCase):
    """The budget step: floor(limit x users) of the users of the arm's own runs, at 5 % and, with the constants of P1, at 1 %."""

    def test_five_percent_of_1140_users_is_57(self):
        r = V.build()
        self.assertEqual(r.budget, 0.05)
        self.assertEqual((r.J._meets((56, 1140)), r.J._meets((57, 1140)), r.J._meets((58, 1140))), (True, True, False))

    def test_one_percent_of_1140_users_is_11_with_the_constants_of_p1(self):
        o = V.build(original=True)
        self.assertEqual((o.J._meets((11, 1140)), o.J._meets((12, 1140))), (True, False))

    def test_the_rounding_is_down(self):
        r = V.build()
        self.assertEqual((r.J._meets((5, 100)), r.J._meets((6, 100)), r.J._meets((0, 19)), r.J._meets((1, 19))), (True, False, True, False))

    def test_the_verdict_reads_the_limit_of_its_own_copy(self):
        for budget, flagged, ok_five in (("5pct", 57, True), ("5pct", 58, False)):
            inputs = TV.fixture("C2", q={"U": 40.0}, budget={"live": {a: (flagged, 1140) for a in ("R*", "hgb", "view_gru")},
                                                           "replay": {a: (0, 1140) for a in ("R*", "hgb", "view_gru")}})
            five = V.build().J.judge("C2", inputs, V.build().J.PRE.load())
            one = V.build(original=True).J.judge("C2", copy.deepcopy(inputs), V.build().J.PRE.load())
            self.assertEqual(five["budget"]["live"]["R*"]["meets"], ok_five, flagged)
            self.assertFalse(one["budget"]["live"]["R*"]["meets"], flagged)
            original = V.J0.judge("C2", copy.deepcopy(inputs), V.J0.PRE.load())
            self.assertEqual(json.dumps(original, sort_keys=True, default=str), json.dumps(one, sort_keys=True, default=str))

    def test_an_arm_between_the_limits_changes_the_verdict_path(self):
        """20 of 1140 users: over 1 %, within 5 %: an arm the copy of P1 would stop at the budget step is a contender at 5 %."""
        inputs = TV.fixture("C2", budget={"live": {a: (20, 1140) for a in ("R*", "hgb", "view_gru")}, "replay": {a: (0, 1140) for a in ("R*", "hgb", "view_gru")}})
        pre = V.J0.PRE.load()
        five = V.build().J.judge("C2", copy.deepcopy(inputs), pre)
        one = V.build(original=True).J.judge("C2", copy.deepcopy(inputs), pre)
        self.assertEqual(one["verdict"], "V-D")
        self.assertNotEqual(five["verdict"], "V-D")


class RerunRuleTest(unittest.TestCase):
    def test_with_the_constants_of_p1_the_function_is_the_gates_text_for_text(self):
        cases = ({1: 1}, {1: 2}, {1: 3}, {1: 2, 2: 2, 3: 2}, {1: 2, 2: 2}, {1: 1, 2: 3})
        for groups in cases:
            for valid in (None, {(1, 1): True}, {(1, 1): True, (1, 2): True}, {(2, 1): True}):
                with self.subTest(groups=groups, valid=valid):
                    a, cal = attempts(groups, valid_all=valid)
                    self.assertEqual(V.protocol_problems(a, cal, per_block=1, total=None, count="blocks"), V.HG0.protocol_problems(a, cal))
        a, cal = attempts({1: 1})
        a[0]["seed"], a[0]["scenario"] = 7, "x"
        a.append({**a[0], "scenario": "y", "attempt": 2, "seed": 8, "calibration_sha256": "f" * 64})
        self.assertEqual(V.protocol_problems(a, cal, per_block=1, total=None, count="blocks"), V.HG0.protocol_problems(a, cal))

    def test_two_re_runs_of_a_block_are_allowed_three_are_not(self):
        a, cal = attempts({1: 3})
        self.assertEqual(V.protocol_problems(a, cal), ([], 2))
        a, cal = attempts({1: 4})
        problems, reruns = V.protocol_problems(a, cal)
        self.assertEqual(problems, ["block 1: 4 attempts; a failed block is re-run at most 2 times"])
        self.assertEqual(reruns, 3)

    def test_four_re_run_attempts_in_all_are_allowed_five_are_not(self):
        a, cal = attempts({1: 3, 2: 3})
        self.assertEqual(V.protocol_problems(a, cal), ([], 4))
        a, cal = attempts({1: 3, 2: 2, 3: 2})
        self.assertEqual(V.protocol_problems(a, cal), ([], 4))
        a, cal = attempts({1: 3, 2: 3, 3: 2})
        self.assertEqual(V.protocol_problems(a, cal), (["5 re-run attempts were made; at most 4 in a campaign"], 5))
        a, cal = attempts({1: 2, 2: 2, 3: 2, 4: 2, 5: 2})
        self.assertEqual(V.protocol_problems(a, cal)[1], 5)
        self.assertTrue(V.protocol_problems(a, cal)[0])

    def test_a_re_run_only_follows_an_attempt_that_was_not_valid(self):
        a, cal = attempts({1: 3}, valid_all={(1, 1): True})
        self.assertEqual(V.protocol_problems(a, cal)[0], ["block 1: re-run although attempt 1 was valid"])
        a, cal = attempts({1: 3}, valid_all={(1, 2): True})
        self.assertEqual(V.protocol_problems(a, cal)[0], ["block 1: re-run although attempt 2 was valid"])
        a, cal = attempts({1: 2}, valid_all={(1, 2): False})
        self.assertEqual(V.protocol_problems(a, cal), ([], 1))

    def test_a_re_run_on_another_seed_is_refused_as_before(self):
        a, cal = attempts({1: 2})
        a[1]["seed"] = 99
        self.assertEqual(V.protocol_problems(a, cal)[0], ["block 1: the re-run used another seed"])

    def test_the_admission_of_the_copy_uses_the_rule_and_the_original_does_not(self):
        cal = calibration_fixtures.frozen()
        classes = {"C2": {"valid": True, "dQ": 30.0, "dL": 1.0, "dQ_placebo": 0.0, "dL_placebo": 0.0}}
        blocks = []
        for seed in range(1, 11):
            for k in range(1, (3 if seed == 1 else 1) + 1):
                ok = k == (3 if seed == 1 else 1)
                blocks.append({"block": seed, "attempt": k, "seed": seed, "calibration_sha256": cal["sha256"], "valid_all": ok,
                               "classes": {"C2": {**classes["C2"], "valid": ok}}})
        mine = V.build().LH.admission(blocks, cal, "C2")
        theirs = V.build(original=True).LH.admission(blocks, cal, "C2")
        self.assertFalse([r for r in mine["reasons"] if "attempts" in r or "re-run" in r], mine["reasons"])
        self.assertIn("block 1: 3 attempts; a failed block is re-run once", theirs["reasons"])
        self.assertEqual(mine["reruns"], 2)

    def test_the_rule_of_permission(self):
        self.assertTrue(V.rerun_permitted({1: 1}, 1))
        self.assertTrue(V.rerun_permitted({1: 2}, 1))
        self.assertFalse(V.rerun_permitted({1: 3}, 1))
        self.assertFalse(V.rerun_permitted({1: 0}, 1))
        self.assertTrue(V.rerun_permitted({1: 3, 2: 2, 3: 1}, 3))             # 3 re-run attempts held
        self.assertFalse(V.rerun_permitted({1: 3, 2: 3, 3: 1}, 3))            # 4 held
        self.assertTrue(V.rerun_permitted({1: 3, 2: 3, 3: 1}, 3, total=5))


class ReadingTest(unittest.TestCase):
    def test_a_campaign_that_has_not_ended_is_not_read(self):
        reader = V.build()
        with mock.patch.object(V, "campaign_state", return_value={"ended": False, "why": ["seed 3301: no block has begun"]}), \
                mock.patch.object(reader.A, "assess_attempts", side_effect=AssertionError("a figure was computed")):
            with self.assertRaisesRegex(V.NotEnded, "no block has begun"):
                V.read("/x", {}, {}, reader=reader)

    def test_an_invalid_campaign_gives_validity_and_the_harm_of_u_only(self):
        reader = V.build()
        block = {"block": 3301, "attempt": 1, "seed": 3301, "dir": "b3301_a1", "valid_all": False, "shared_reasons": [],
                 "classes": {"C2": {"valid": False, "reasons": ["a run is invalid"]}}, "runs": {"M_gru_C2": {"checks": {"ok": False}, "metrics": {"Q": 12.3}}}}
        adm = {"verdict": "INVALID", "reasons": ["0 valid blocks for C2, fewer than 10"], "blocks_valid": 0, "blocks_total": 1, "reruns": 0, "criteria": {"Q": {"n": 0}},
               "placebo": {"criteria": {}, "passed": False}}
        with mock.patch.object(V, "campaign_state", return_value={"ended": True, "why": []}), mock.patch.object(reader.A, "assess_attempts", return_value=[block]), \
                mock.patch.object(reader.LH, "admission", return_value=adm), mock.patch.object(reader.A, "analyse", side_effect=AssertionError("judged")):
            res = V.read("/x", {}, {}, reader=reader)
        self.assertEqual(res["campaign"], "INVALID")
        self.assertEqual(res["validity"][0]["runs_not_sound"], ["M_gru_C2"])
        self.assertNotIn("12.3", json.dumps(res))
        self.assertIn("harm_of_U", res)
        self.assertNotIn("classes", res)

    def test_the_command_refuses_before_the_end_and_writes_nothing(self):
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stderr(io.StringIO()) as err:
            out = os.path.join(d, "o.json")
            cal = os.path.join(REPO, "bench", "calibration", "ddos-mitigation-2026-11-16.json")
            with mock.patch.object(V, "campaign_state", return_value={"ended": False, "why": ["x"]}), \
                    mock.patch("p1_analysis.check_campaign", create=True):
                reader = V.build()
                with mock.patch.object(V, "build", return_value=reader), mock.patch.object(reader.A, "check_campaign", return_value={}):
                    code = V.main([d, "--calibration", cal, "--selection", "s", "--selection-sha256", "0" * 64, "--rules", "r", "--rules-sha256", "0" * 64, "--out", out])
            self.assertEqual(code, 2)
            self.assertFalse(os.path.exists(out))
        self.assertIn("has not ended", err.getvalue())


class FirstCampaignTest(unittest.TestCase):
    """What the repeat reads of the first campaign: whether it ended and whether it is INVALID, from validity alone."""

    def with_admission(self, verdict, state=None):
        reader = V.build()
        adm = {"verdict": verdict, "reasons": ["7 valid blocks for C2, fewer than 10"] if verdict == "INVALID" else [], "blocks_valid": 7, "blocks_total": 10,
               "criteria": {"Q": {"passed": True}}, "placebo": {"criteria": {}, "passed": False}}
        with mock.patch.object(V, "campaign_state", return_value=state or {"ended": True, "why": []}), \
                mock.patch.object(reader.A, "assess_attempts", return_value=[]), mock.patch.object(reader.LH, "admission", return_value=adm), \
                mock.patch.object(reader.A, "analyse", side_effect=AssertionError("judged")):
            return V.first_campaign("/x", {}, reader=reader)

    def test_an_invalid_campaign(self):
        got = self.with_admission("INVALID")
        self.assertEqual((got["ended"], got["invalid"], got["blocks_valid"], got["blocks_total"]), (True, True, 7, 10))
        self.assertEqual(got["reasons"], ["7 valid blocks for C2, fewer than 10"])

    def test_a_campaign_that_is_not_invalid_gives_no_reasons_and_no_figure(self):
        for verdict in ("ADMITTED", "V-D: no harm"):
            got = self.with_admission(verdict)
            self.assertEqual((got["invalid"], got["reasons"]), (False, []), verdict)
            self.assertNotIn("criteria", got)

    def test_a_campaign_that_has_not_ended_is_not_read_at_all(self):
        reader = V.build()
        with mock.patch.object(V, "campaign_state", return_value={"ended": False, "why": ["seed 3302: no block has begun"]}), \
                mock.patch.object(reader.A, "assess_attempts", side_effect=AssertionError("read")):
            got = V.first_campaign("/x", {}, reader=reader)
        self.assertEqual((got["ended"], got["invalid"]), (False, None))

    def test_a_root_with_no_block_has_not_ended(self):
        with tempfile.TemporaryDirectory() as d:
            state = V.campaign_state(d, {})
        self.assertFalse(state["ended"])
        self.assertIn("seed 3301: no block has begun", state["why"][0])
        self.assertEqual(len(state["why"]), 10)

    def test_no_option_ends_a_campaign_that_has_not_ended(self):
        import inspect
        for fn in (V.campaign_state, V.first_campaign, V.read):
            self.assertNotIn("closed", inspect.signature(fn).parameters, fn.__name__)
        with self.assertRaises(SystemExit):
            V.main(["/x", "--calibration", "c", "--selection", "s", "--selection-sha256", "0", "--rules", "r", "--rules-sha256", "0", "--out", "o",
                    "--closed", "2027-01-10: the host lost power"])


class EndOfCampaignTest(unittest.TestCase):
    """A campaign has ended only when each of its ten blocks has a final attempt whose runs all ended, and that is sound or may not be re-run any more."""

    def rows(self, attempts, unended=None, valid=True):
        """Index lines of the campaign: `attempts` {seed: number of attempts}; the run (seed, attempt) in `unended` has a start and no end."""
        out = []
        for seed, n in attempts.items():
            for k in range(1, n + 1):
                out.append({"phase": "campaign", "block": seed, "attempt": k, "block_dir": f"campaign/b{seed}_a{k}", "run": "C",
                            "ended": (seed, k) != unended, "valid": valid})
        return out

    def state(self, attempts, sound=True, unended=None):
        reader = V.build()
        seeds = {s: 1 for s in range(3301, 3311)}
        seeds.update(attempts)
        rows = self.rows(seeds, unended)
        with mock.patch.object(V.A0.REC, "index_lines", return_value=rows), mock.patch.object(V, "read_index_file", return_value=[]), \
                mock.patch.object(reader.LH, "assess_block", return_value={"valid_all": sound}):
            return V.campaign_state("/x", {}, reader=reader)

    def test_every_block_sound_ends_it(self):
        self.assertEqual(self.state({}), {"ended": True, "why": []})

    def test_a_run_that_started_and_has_no_end_does_not_end_it(self):
        state = self.state({3305: 1}, unended=(3305, 1))
        self.assertFalse(state["ended"])
        self.assertEqual(state["why"], ["seed 3305: campaign/b3305_a1 has runs that did not end"])

    def test_a_block_that_never_began_does_not_end_it(self):
        reader = V.build()
        rows = [x for x in self.rows({s: 1 for s in range(3301, 3311)}) if x["block"] != 3310]
        with mock.patch.object(V.A0.REC, "index_lines", return_value=rows), mock.patch.object(V, "read_index_file", return_value=[]), \
                mock.patch.object(reader.LH, "assess_block", return_value={"valid_all": True}):
            state = V.campaign_state("/x", {}, reader=reader)
        self.assertFalse(state["ended"])
        self.assertEqual(state["why"], ["seed 3310: no block has begun"])

    def test_a_block_with_an_invalid_attempt_and_re_runs_left_does_not_end_it(self):
        state = self.state({3302: 1}, sound=False)
        self.assertFalse(state["ended"])
        self.assertEqual(len(state["why"]), 10)                 # every block's last attempt is unsound and may still be re-run
        state = self.state({3302: 2}, sound=False)
        self.assertIn("seed 3302: campaign/b3302_a2 is not sound and may still be re-run", state["why"][1])

    def test_it_ends_when_no_re_run_is_permitted_any_more(self):
        reader = V.build()
        attempts = {s: 1 for s in range(3301, 3311)}
        attempts[3301] = 3                                         # two re-runs of the block: none left for it
        rows = self.rows(attempts)
        sound = lambda path, cal: {"valid_all": not path.endswith("b3301_a3")}
        with mock.patch.object(V.A0.REC, "index_lines", return_value=rows), mock.patch.object(V, "read_index_file", return_value=[]), \
                mock.patch.object(reader.LH, "assess_block", side_effect=sound):
            state = V.campaign_state("/x", {}, reader=reader)
        self.assertEqual(state, {"ended": True, "why": []})

    def test_it_ends_for_a_block_when_the_campaign_holds_four_re_run_attempts(self):
        reader = V.build()
        attempts = {s: 1 for s in range(3301, 3311)}
        attempts.update({3301: 3, 3302: 3})                         # four re-run attempts held
        rows = self.rows(attempts)
        sound = lambda path, cal: {"valid_all": not path.endswith(("b3301_a3", "b3302_a3", "b3303_a1"))}
        with mock.patch.object(V.A0.REC, "index_lines", return_value=rows), mock.patch.object(V, "read_index_file", return_value=[]), \
                mock.patch.object(reader.LH, "assess_block", side_effect=sound):
            state = V.campaign_state("/x", {}, reader=reader)
        self.assertEqual(state, {"ended": True, "why": []}, "the unsound block 3303 may not be re-run: four attempts are held")

    def test_the_repeat_is_not_read_for_a_campaign_that_has_not_ended(self):
        reader = V.build()
        with mock.patch.object(V, "campaign_state", return_value={"ended": False, "why": ["seed 3310: no block has begun"]}), \
                mock.patch.object(reader.A, "assess_attempts", side_effect=AssertionError("read")):
            got = V.first_campaign("/x", {}, reader=reader)
        self.assertEqual((got["ended"], got["invalid"], got["blocks_valid"], got["reasons"]), (False, None, None, []))


class SyntheticCampaignTest(unittest.TestCase):
    """A campaign of the fake host read by P1's reader and by the copy with P1's constants: the same bytes. Read with P1b's constants it is read too."""

    @classmethod
    def setUpClass(cls):
        import p1_fake_host as F
        import p1b_fixtures as FX
        import p1b_runner as RN
        cls.tmp = tempfile.TemporaryDirectory()
        cls.frozen, cls.pre = FX.frozen_items(os.path.join(cls.tmp.name, "items"))
        cls.root = os.path.join(cls.tmp.name, "runs")
        with mock.patch.object(RN, "PRE", cls.pre), mock.patch.object(RN, "check_order"):
            for seed in cls.pre["seeds"]["eval"]:
                block = RN.R.plan_block("campaign", seed, cls.root, frozen=cls.frozen, benign_specs=F.thin_benign(FX.LEAN), max_sources=3,
                                        timer_limit_ms=100.0, keep_awake=False)
                RN.run_block(F.P1FakeHost(), block)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def read(self, analyse, cal):
        import test_p1_analysis as TA
        frozen = {k: self.frozen[k] for k in ("selection", "selection_sha256", "rules", "rules_sha256")}
        return json.dumps(analyse(self.root, cal, frozen, arms_factory=TA.factory({}), cut=False, dry_run=True), sort_keys=True, default=str)

    def test_the_copy_with_the_constants_of_p1_gives_the_bytes_of_the_original(self):
        import l7_backend
        cal = l7_backend.load_record(self.frozen["calibration"])[0]
        original = self.read(V.A0.analyse, cal)
        copy_of_p1 = self.read(V.build(original=True).A.analyse, cal)
        self.assertTrue(original == copy_of_p1, "the copy with the constants of P1 does not give P1's reading")
        self.assertIn("admission", original)

    def test_the_copy_with_the_constants_of_p1b_reads_the_same_campaign(self):
        import l7_backend
        cal = l7_backend.load_record(self.frozen["calibration"])[0]
        mine = json.loads(self.read(V.build().A.analyse, cal))
        self.assertIn("C2", mine)
        self.assertEqual(mine["C2"]["admission"]["reruns"], 0)
        self.assertEqual(V.build().LH.admission.__module__, "l7v2_harm_p1b_copy")

    def test_the_state_of_the_campaign_and_its_reading(self):
        import l7_backend
        cal = l7_backend.load_record(self.frozen["calibration"])[0]
        with mock.patch.object(V, "prereg", return_value=self.pre):
            state = V.campaign_state(self.root, cal)
            self.assertEqual(state, {"ended": True, "why": []})
            res = V.read(self.root, cal, {k: self.frozen[k] for k in ("selection", "selection_sha256", "rules", "rules_sha256")},
                         arms_factory=__import__("test_p1_analysis").factory({}), dry_run=True)
        self.assertEqual(res["campaign"], "ended")
        self.assertEqual(res["limit"], 0.05)


READER = r"""
import contextlib, hashlib, os, sys
for p in (%(repo)r, %(ml)r, %(eval)r, %(bench)r):
    sys.path.insert(0, p)
import p1b_verdict as V
mode, out = sys.argv[1], sys.argv[2]
args = ["%(entry)s/p1_runs_ka", "--calibration", "bench/calibration/ddos-mitigation-2026-11-16.json",
        "--selection", "%(p3)s/sel_l7v2/selection.json", "--selection-sha256", "cbbb751c2d47c60f01de29468e440d2f1a679f735cc3aa1d7c17ad783a35350b",
        "--rules", "%(p3)s/rules/rules_selection.json", "--rules-sha256", "0574ebe8aa0b7b6797db632cd6b4844e735a0ab3f395c6ec32492d9464a429e1", "--out", out]
reader = V.build(original=True)
main = reader.A.main if mode == "copy" else V.A0.main        # "original": the unchanged module, after the copies exist
with open(os.devnull, "w") as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
    main(args)
print(hashlib.sha256(open(out, "rb").read()).hexdigest() if os.path.isfile(out) else "none")
"""


class PublishedReadingTest(unittest.TestCase):
    """With the constants of P1 the copy reads the campaign of 2026-12-11 as P1's reader did, byte for byte; the original, run after the copies were
    made, still does. Only sha256 are compared."""

    def published(self):
        with open(os.path.join(ENTRY, "SHA256SUMS"), encoding="utf-8") as fh:
            for line in fh:
                digest, name = line.rstrip("\n").split("  ", 1)
                if name == "recomputation/p1_verdicts.json":
                    return digest
        return None

    def run_reader(self, mode):
        script = READER % {"repo": REPO, "ml": os.path.join(REPO, "ml"), "eval": os.path.join(REPO, "eval"), "bench": os.path.join(REPO, "bench"),
                           "entry": os.path.relpath(ENTRY, REPO), "p3": os.path.relpath(P3, REPO)}
        with tempfile.TemporaryDirectory() as d:
            done = subprocess.run([sys.executable, "-B", "-c", script, mode, os.path.join(d, "v.json")], cwd=REPO, capture_output=True, text=True,
                                  timeout=900, check=False)
            return done.stdout.strip().split("\n")[-1] if done.returncode == 0 else "failed"

    @unittest.skipUnless(os.path.isdir(ENTRY) and os.path.isdir(P3), "the published entries are not present")
    def test_the_copy_with_the_constants_of_p1_reproduces_the_published_reading(self):
        want = self.published()
        self.assertIsNotNone(want)
        for mode in ("copy", "original"):
            with self.subTest(mode=mode):
                self.assertTrue(self.run_reader(mode) == want, "the reading is not the published one")


if __name__ == "__main__":
    unittest.main()
