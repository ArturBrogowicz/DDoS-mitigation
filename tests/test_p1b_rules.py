"""ml/p1b_rules.py: the registered ordered list of points, the choice of R*-1 % from the control runs, the rule selection it writes, and the
arithmetic of the figures of section 9 on small data. No evaluation capture is read."""
import json
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (HERE, REPO, os.path.join(REPO, "ml"), os.path.join(REPO, "eval")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import l7v2_replay as RP
import p1b_rules as RL
import train_l7v2 as V

P3 = os.path.join(REPO, "results", "2026-12-09_p3-learning-curves")
RULES = os.path.join(P3, "rules", "rules_selection.json")
FROZEN_SHA = "0574ebe8aa0b7b6797db632cd6b4844e735a0ab3f395c6ec32492d9464a429e1"
FROZEN_THRESHOLD = 857.8009207109731


def entry(grid_index, caught=5, flagged=0, ttd=10.0, k=1, threshold=100.0, c2=0):
    return {"grid_index": grid_index, "consecutive": k, "params": {"window_s": 60, "level": "q_0.995"}, "columns": ["key:cost_60"],
            "thresholds": [threshold + grid_index], "threshold": 0.5, "caught": caught, "benign_units_flagged": flagged, "median_ttd_s": ttd,
            "recall": 0.5, "c2_caught_90s": c2, "c2_attackers": 200}


def registered_info():
    with open(RL.PREREG, encoding="utf-8") as fh:
        return json.load(fh)


def registered(name="1pct"):
    return registered_info()["lists"][name]["points"]


def both():
    return {n: registered(n) for n in RL.LISTS}


class RegisteredListsTest(unittest.TestCase):
    def test_the_limits_and_the_sizes_of_the_lists(self):
        info = registered_info()
        self.assertEqual(RL.LISTS, {"5pct": 0.05, "1pct": 0.01})
        self.assertEqual(info["limits"], {"verdict": 0.05, "beside": 0.01, "lists": {"5pct": 0.05, "1pct": 0.01}})
        self.assertEqual((len(registered("5pct")), len(registered("1pct"))), (105, 65))
        self.assertEqual((info["lists"]["5pct"]["allowed"], info["lists"]["1pct"]["allowed"]), (25, 5))
        for name, want in (("5pct", 105), ("1pct", 65)):
            self.assertEqual((info["lists"][name]["within_budget"], info["lists"][name]["grid_size"]), (want, 180))

    def test_the_first_point_of_the_one_percent_list_is_the_published_rule(self):
        points = registered("1pct")
        with open(RULES, encoding="utf-8") as fh:
            published = json.load(fh)["arms"]["cost_budget"]["operating_point"]
        self.assertEqual((points[0]["grid_index"], points[0]["thresholds"][0]), (13, FROZEN_THRESHOLD))
        for key in ("grid_index", "consecutive", "thresholds", "caught", "benign_units_flagged", "median_ttd_s"):
            self.assertEqual(points[0][key], published[key], key)

    def test_the_first_point_of_the_five_percent_list(self):
        first = registered("5pct")[0]
        self.assertEqual((first["params"]["window_s"], first["params"]["level"], first["consecutive"]), (60, "q_0.995", 1))
        self.assertAlmostEqual(first["thresholds"][0], 673.3, delta=0.1)
        self.assertEqual((first["c2_caught_90s"], first["c2_attackers"], first["benign_units_flagged"]), (198, 200, 19))

    def test_each_list_is_in_the_order_of_the_c2_count_then_the_registered_order(self):
        for name, points in both().items():
            with self.subTest(list=name):
                self.assertEqual([RL.rank(p) for p in points], sorted(RL.rank(p) for p in points))
                counts = [p["c2_caught_90s"] for p in points]
                self.assertEqual(counts, sorted(counts, reverse=True))
                self.assertEqual(len({RL.key_of(p) for p in points}), len(points))

    def test_the_one_percent_list_is_inside_the_five_percent_list(self):
        five = {RL.key_of(p) for p in registered("5pct")}
        self.assertTrue({RL.key_of(p) for p in registered("1pct")} <= five)

    def test_every_point_keeps_its_limit_on_the_validation_captures(self):
        info = registered_info()["lists"]
        for name, doc in info.items():
            self.assertTrue(all(p["benign_units_flagged"] <= doc["allowed"] for p in doc["points"]), name)
            self.assertEqual(len(doc["captures"]), 4)
            self.assertTrue(all(c.startswith("s20") for c in doc["captures"]), "validation captures only")
            self.assertEqual((doc["c2_attackers"], doc["c2_window_s"]), (200, 90.0))
            self.assertIn("within 90 s of their first request", doc["order"])

    def test_the_window_is_the_verdicts_level_window(self):
        with open(os.path.join(REPO, "ml", "l7v2_verdict_prereg_v4.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["level_window"]["from_attack_start_s"], registered_info()["lists"]["5pct"]["c2_window_s"])
        self.assertEqual(RL.level_window_s(), 90.0)

    def test_another_level_window_is_refused_not_ignored(self):
        with mock.patch.object(RL.VP, "load", lambda: {"level_window": {"from_attack_start_s": 60.0}}), self.assertRaisesRegex(RL.ChoiceError, "says 90 s"):
            RL.level_window_s()

    def test_the_points_with_a_300_s_window_decide_late(self):
        late = [p for p in registered("5pct") if p["params"]["window_s"] == 300]
        self.assertTrue(late)
        self.assertGreater(min(p["median_ttd_s"] for p in late), 120.0)


class RankTest(unittest.TestCase):
    def test_more_c2_attackers_within_the_window_first_then_the_registered_order(self):
        a = entry(9, caught=1, flagged=9, ttd=99.0, c2=150)
        b, c, d = entry(1, caught=8, flagged=0, c2=100), entry(2, caught=8, flagged=1, c2=100), entry(3, caught=8, flagged=1, ttd=5.0, c2=100)
        e, f = entry(0, caught=8, flagged=1, ttd=5.0, c2=100), entry(4, caught=9, c2=100)
        self.assertEqual([x["grid_index"] for x in sorted([c, d, b, a, e, f], key=RL.rank)], [9, 4, 1, 0, 3, 2])

    def test_a_missing_median_is_the_slowest(self):
        self.assertGreater(RL.rank(entry(1, ttd=None)), RL.rank(entry(2, ttd=1e9)))


class C2TimesTest(unittest.TestCase):
    """c2_times on a small Runs-like object: the decision time minus the entity's first request, for the attackers of class C2 only."""

    def runs(self):
        import numpy as np
        names = ["a", "b", "c", "d"]
        return types.SimpleNamespace(
            names=names, n_ent=4, attack=np.asarray([True, True, True, False]), first=np.asarray([10.0, 20.0, 30.0, 5.0]),
            gent=np.asarray([0, 1, 2, 3]),
            split=types.SimpleNamespace(kind={"a": "C2", "b": "C2", "c": "C1", "d": None}),
            decided=lambda p, k, thr: (np.asarray([0, 2, 3]), np.asarray([100.0, 50.0, 40.0])))

    def test_the_times_of_the_c2_attackers_only(self):
        got = RL.c2_times(self.runs(), None, 1, 0.5)
        self.assertEqual(list(got), [90.0, float("inf")])

    def test_summary(self):
        got = RL.time_summary([40.0, 90.0, 91.0, float("inf")], 90.0)
        self.assertEqual(got, {"attackers": 4, "caught": 3, "median_decision_s": 90.0, "share_within_window_percent": 50.0})
        self.assertEqual(RL.time_summary([], 90.0)["share_within_window_percent"], None)


class PickTest(unittest.TestCase):
    ordered = [entry(i) for i in range(6)]

    def test_the_first_entry_that_meets_the_budget(self):
        flagged = {0: 5, 1: 3, 2: 1, 3: 0, 4: 0, 5: 0}
        index, status, readings = RL.pick(self.ordered, flagged.get, 100, 0.01)
        self.assertEqual((index, status, [r["index"] for r in readings]), (2, "met", [0, 1, 2]))

    def test_the_first_entry_may_qualify(self):
        index, status, readings = RL.pick(self.ordered, lambda i: 1, 100, 0.01)
        self.assertEqual((index, status, len(readings)), (0, "met", 1))

    def test_none_qualifies_takes_the_fewest_flagged_first_in_the_list(self):
        flagged = {0: 5, 1: 3, 2: 4, 3: 3, 4: 9, 5: 3}
        index, status, readings = RL.pick(self.ordered, flagged.get, 100, 0.01)
        self.assertEqual((index, status, len(readings)), (1, "not_met", 6))

    def test_the_budget_is_a_share_of_the_users_rounded_down(self):
        self.assertEqual((RL.allowed(0.01, 99), RL.allowed(0.01, 100), RL.allowed(0.01, 1160)), (0, 1, 11))


def fake_scorer(package, ent):
    return types.SimpleNamespace(threshold=0.5, consecutive=ent["consecutive"], sha256="x", grid_index=ent["grid_index"])


class ChoiceTest(unittest.TestCase):
    """choose() with a reader that answers from a table instead of replaying a run; the rule selections it writes are real ones."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.lists = both()
        cls.five, cls.one = cls.lists["5pct"], cls.lists["1pct"]
        cls.controls = {9301: "run_a", 9302: "run_b"}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @staticmethod
    def points(out):
        with open(os.path.join(out, "p1b_points.json"), encoding="utf-8") as fh:
            return json.load(fh)

    def reader(self, flagged_of, gru=0, hgb=0, users=100):
        def read(run_dir, arms):
            out = {}
            for name, arm in arms.items():
                out[name] = flagged_of(RL.key_of(arm.rule.entry)) if name == "R*" else {"view_gru": gru, "hgb": hgb}[name]
            return users, out
        return read

    def choose(self, flagged_of, lists=None, controls=None, root=None, **kw):
        out = tempfile.mkdtemp(dir=self.tmp.name)
        rule_scorer = lambda package, ent: types.SimpleNamespace(threshold=0.5, consecutive=ent["consecutive"], sha256="x", entry=ent)
        with mock.patch.object(RL, "rule_scorer", rule_scorer), mock.patch.object(RP, "RulePath", lambda s: types.SimpleNamespace(rule=s)):
            choice = RL.choose(lists or self.lists, controls or self.controls, base_rules=RULES, base_sha256=FROZEN_SHA, selection="s",
                               selection_sha256="a" * 64, record_sha256="b" * 64, factor=1, out_dir=out, learned_arms=lambda: {"hgb": object(), "view_gru": object()},
                               reader=self.reader(flagged_of, **kw), expect_seeds=sorted(controls or self.controls), root=root)
        return choice, out

    def table(self, default, **by_key):
        return lambda key: by_key.get(key, default)

    def test_each_list_gives_its_own_first_point_that_keeps_its_limit(self):
        # two control runs of 100 users: 200 pooled, 5 % allows 10, 1 % allows 2. The reader gives the same count for both runs.
        flagged = {RL.key_of(self.five[0]): 5, RL.key_of(self.one[0]): 4}
        choice, out = self.choose(lambda k: flagged.get(k, 1))
        five, one = choice["lists"]["5pct"], choice["lists"]["1pct"]
        self.assertEqual((five["status"], five["chosen_index"], five["allowed"]), ("met", 0, 10))
        self.assertEqual((one["status"], one["chosen_index"], one["allowed"]), ("met", 1, 2))
        self.assertFalse(choice["same_rule"])
        self.assertTrue(choice["one_pct_run"])
        p = self.points(out)
        self.assertEqual((p["format"], p["study"], p["status"], p["same_rule"], p["limits"]), ("p1-points/1", "p1b", "pass", False, {"5pct": 0.05, "1pct": 0.01}))
        self.assertNotEqual(p["rules_sha256"], p["rules_1pct_sha256"])
        for name, sha in (("5pct", p["rules_sha256"]), ("1pct", p["rules_1pct_sha256"])):
            path = os.path.join(out, f"rules_{name}", "rules_selection.json")
            self.assertEqual(V._sha_file(path), sha)
            arms, r_star = RP.load_rules(path, sha)
            self.assertEqual(r_star, "cost_budget")
            self.assertEqual(list(arms["cost_budget"].cfg["thresholds"]), choice["lists"][name]["chosen"]["thresholds"])

    def test_the_same_point_from_both_lists_is_one_rule_arm(self):
        shared = self.five[3]
        lists = {"5pct": [shared, *self.five[:3], *self.five[4:]], "1pct": [shared, *self.one[1:]]}
        choice, out = self.choose(lambda k: 0, lists=lists)
        self.assertTrue(choice["same_rule"])
        self.assertFalse(choice["one_pct_run"])
        p = self.points(out)
        self.assertEqual((p["same_rule"], p["one_pct_run"], p["rules_1pct_sha256"]), (True, False, None))
        self.assertTrue(os.path.isfile(os.path.join(out, "rules_5pct", "rules_selection.json")))
        self.assertFalse(os.path.exists(os.path.join(out, "rules_1pct")), "one rule, one file")
        self.assertEqual(choice["lists"]["5pct"]["rules_selection"], choice["lists"]["1pct"]["rules_selection"])

    def test_the_same_point_by_step_four_is_one_rule_and_stays_over_its_limit(self):
        shared = self.five[1]
        lists = {"5pct": [self.five[0], shared, *self.five[2:4]], "1pct": [self.one[0], shared, *self.one[2:4]]}
        flagged = {RL.key_of(shared): 30}
        choice, out = self.choose(lambda k: flagged.get(k, 40), lists=lists)
        self.assertEqual({n: (v["status"], v["chosen_index"]) for n, v in choice["lists"].items()}, {"5pct": ("not_met", 1), "1pct": ("not_met", 1)})
        self.assertTrue(choice["same_rule"])
        p = self.points(out)
        self.assertEqual((p["status"], p["over_budget"], p["same_rule"]), ("over_budget", ["R*"], True))

    def test_no_point_keeps_the_limit_takes_the_fewest_flagged_and_counts_it_over(self):
        table = {RL.key_of(e): 50 + i for i, e in enumerate(self.five)}
        table[RL.key_of(self.five[7])] = 30
        table[RL.key_of(self.one[4])] = 31
        choice, out = self.choose(lambda k: table.get(k, 99))
        for name in RL.LISTS:
            ordered = self.lists[name]
            want = min(range(len(ordered)), key=lambda i: (table.get(RL.key_of(ordered[i]), 99), i))
            got = choice["lists"][name]
            self.assertEqual((got["status"], got["chosen_index"], len(got["readings"])), ("not_met", want, len(ordered)), name)
        self.assertEqual(self.points(out)["status"], "over_budget")

    def test_the_learned_arms_are_read_against_both_limits(self):
        choice, _out = self.choose(lambda k: 0, gru=3, hgb=1)
        self.assertEqual(choice["units"], 200)
        gru = {n: choice["arms"][n]["view_gru"] for n in RL.LISTS}
        self.assertEqual(gru["5pct"], {"flagged": 6, "units": 200, "allowed": 10, "meets": True})
        self.assertEqual(gru["1pct"], {"flagged": 6, "units": 200, "allowed": 2, "meets": False})
        self.assertEqual({n: choice["arms"][n]["hgb"]["meets"] for n in RL.LISTS}, {"5pct": True, "1pct": True})
        self.assertEqual(choice["arms"]["5pct"]["R*"]["allowed"], 10)

    def test_a_point_that_stands_in_both_lists_is_read_once(self):
        reads = []
        choice, _out = self.choose(lambda k: reads.append(k) or 0, lists={"5pct": [self.five[0], self.five[1]], "1pct": [self.five[0], self.one[1]]})
        self.assertEqual(reads.count(RL.key_of(self.five[0])), 2)               # once for each of the two control runs

    def test_the_points_file_records_which_control_runs_it_was_read_on(self):
        root = tempfile.mkdtemp(dir=self.tmp.name)
        controls = {}
        for seed in (9301, 9302):
            run = os.path.join(root, "controls", f"b{seed}_a1", "C")
            os.makedirs(run)
            with open(os.path.join(run, "run.json"), "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"seed": seed}))
            controls[seed] = run
        _choice, out = self.choose(lambda k: 0, controls=controls, root=root)
        p = self.points(out)
        self.assertEqual(sorted(p["controls"]), ["9301", "9302"])
        self.assertEqual(p["controls"]["9301"], {"dir": "controls/b9301_a1/C", "run_json_sha256": V._sha_file(os.path.join(controls[9301], "run.json"))})

    def test_the_controls_must_be_the_registered_seeds(self):
        with self.assertRaisesRegex(RL.ChoiceError, "not the registered"):
            RL.choose(self.lists, {9301: "a"}, base_rules=RULES, base_sha256=FROZEN_SHA, selection="s", selection_sha256="a", record_sha256="b", factor=1,
                      out_dir=self.tmp.name, expect_seeds=[9301, 9302])

    def test_a_directory_with_a_selection_is_not_overwritten(self):
        _choice, out = self.choose(lambda k: 0)
        with self.assertRaisesRegex(RL.ChoiceError, "overwrite"):
            RL.build_selection(RULES, FROZEN_SHA, self.five[1], os.path.join(out, "rules_5pct"), "x")

    def test_a_base_selection_that_is_not_the_recorded_one_is_refused(self):
        with self.assertRaisesRegex(RL.ChoiceError, "not the recorded"):
            RL.build_selection(RULES, "0" * 64, self.five[1], tempfile.mkdtemp(dir=self.tmp.name), "x")


class SelectionTest(unittest.TestCase):
    def test_the_selection_is_accepted_by_the_loaders_of_the_daemon_and_the_replay(self):
        import l7_arms
        lists = both()
        with tempfile.TemporaryDirectory() as d:
            got = RL.standin(lists, RULES, FROZEN_SHA, d)
            for name, (path, sha) in got.items():
                first = lists[name][0]
                self.assertEqual(sha, V._sha_file(path))
                with open(os.path.join(os.path.dirname(path), "rules_selection.sha256"), encoding="utf-8") as fh:
                    self.assertEqual(fh.read().split()[0], sha)
                arms, r_star = RP.load_rules(path, sha)
                self.assertEqual(r_star, "cost_budget")
                self.assertEqual(arms["cost_budget"].consecutive, first["consecutive"])
                with open(path, encoding="utf-8") as fh:
                    sel = json.load(fh)
                self.assertEqual(sel["arms"]["cost_budget"]["operating_point"]["grid_index"], first["grid_index"])
                self.assertEqual(sel["p1b"]["base_selection_sha256"], FROZEN_SHA)
                self.assertTrue(sel["valid_for_claims"])
                self.assertIsNotNone(l7_arms.load(path, sha, "R*"))
                with open(RULES, encoding="utf-8") as fh:
                    base = json.load(fh)
                for other, arm in base["arms"].items():
                    if other != "cost_budget" and "artifact" in arm:
                        self.assertEqual(V._sha_file(os.path.join(os.path.dirname(path), arm["artifact"])), arm["artifact_sha256"], other)

    def test_the_standins_are_the_first_points_of_the_two_lists(self):
        lists = both()
        with tempfile.TemporaryDirectory() as d:
            got = RL.standin(lists, RULES, FROZEN_SHA, d)
            self.assertEqual({n: os.path.basename(os.path.dirname(p)) for n, (p, _s) in got.items()}, {"5pct": "rules_5pct", "1pct": "rules_1pct"})
            with open(got["1pct"][0], encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["p1b"]["grid_index"], 13)
            with open(got["5pct"][0], encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["p1b"]["grid_index"], lists["5pct"][0]["grid_index"])
        self.assertNotEqual(RL.key_of(lists["5pct"][0]), RL.key_of(lists["1pct"][0]))

    def test_the_published_selection_is_left_as_it_is(self):
        with open(RULES, "rb") as fh:
            before = fh.read()
        with tempfile.TemporaryDirectory() as d:
            RL.standin(both(), RULES, FROZEN_SHA, d)
        with open(RULES, "rb") as fh:
            self.assertEqual(fh.read(), before)


class BasisArithmeticTest(unittest.TestCase):
    """The helpers of the figures of section 9 on small data (the figures themselves are recomputed by `basis` from published files)."""

    def test_share_above_counts_the_attackers_whose_maximum_exceeds_each_threshold(self):
        maxima = {"a": 100.0, "b": 900.0, "c": 1000.0, "d": 1200.0, "e": 860.0}
        self.assertEqual(RL.share_above(maxima, [857.8, 968.2, 1161.9]), {857.8: (4, 5), 968.2: (2, 5), 1161.9: (1, 5)})

    def test_share_above_of_nobody(self):
        self.assertEqual(RL.share_above({}, [1.0]), {1.0: (0, 0)})

    def test_a_flagged_key_costs_its_users_and_an_entity_at_most_its_units(self):
        keys = [(900.0, "e1", 2, 3), (950.0, "e1", 4, 3), (500.0, "e2", 1, 1), (1000.0, "e3", 1, 5)]
        self.assertEqual(RL.users_flagged(keys, 857.8), 3 + 1)
        self.assertEqual(RL.users_flagged(keys, 960.0), 1)
        self.assertEqual(RL.users_flagged(keys, 2000.0), 0)

    def test_splits_meeting_counts_the_splits_whose_point_meets_the_budget_on_the_others(self):
        names = ["a", "b", "c", "d"]
        seen = []

        def tune(tuning):
            seen.append(tuple(tuning))
            return None if tuning == ["a", "b"] else sum(ord(n) for n in tuning)

        def transfer(op, held):
            return (0 if "c" in held else 5), 100

        meeting, total = RL.splits_meeting(names, 2, tune, transfer, 0.01)
        self.assertEqual(total, 6)
        self.assertEqual(len(seen), 6)
        self.assertEqual(meeting, 2)            # held-out sets with "c" and a point: tuning (a,d) and (b,d); tuning (a,b) gave no point

    def test_seventy_splits_of_eight_captures(self):
        names = [f"c{i}" for i in range(8)]
        self.assertEqual(RL.splits_meeting(names, 4, lambda t: 1, lambda op, held: (0, 100), 0.01), (70, 70))


class CommandLineTest(unittest.TestCase):
    def test_standin_writes_the_selections_of_the_trial(self):
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as d:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = RL.main(["standin", "--rules", RULES, "--rules-sha256", FROZEN_SHA, "--out", d])
            self.assertEqual(code, 0)
            text = out.getvalue()
            for name in ("5pct", "1pct"):
                self.assertIn(V._sha_file(os.path.join(d, f"rules_{name}", "rules_selection.json")), text)

    def test_a_rule_selection_that_is_not_the_recorded_one_exits_2(self):
        import contextlib
        import io
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stderr(err):
            code = RL.main(["standin", "--rules", RULES, "--rules-sha256", "0" * 64, "--out", d])
        self.assertEqual(code, 2)
        self.assertIn("not the recorded", err.getvalue())

    def test_choose_without_the_controls_exits_2_and_names_the_seeds(self):
        import contextlib
        import io
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stderr(err):
            code = RL.main(["choose", "--root", d, "--calibration", os.path.join(REPO, "bench", "calibration", "ddos-mitigation-2026-11-16.json"),
                            "--selection", "s", "--selection-sha256", "0" * 64, "--rules", RULES, "--rules-sha256", FROZEN_SHA, "--out", os.path.join(d, "o")])
        self.assertEqual(code, 2)
        self.assertIn("9301", err.getvalue())


if __name__ == "__main__":
    unittest.main()
