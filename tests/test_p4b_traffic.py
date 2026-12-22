"""P4b's traffic and constants (ml/p4b_traffic.py; docs/P4B_DESIGN.md sections 3, 6 and 10), offline: P4's plan under a new stream
name with the two CGNAT addresses on fixed mobile links, built on a private copy of ml/p4_traffic.py so that P4's own plans do not
change, and the health rule of phase 2 as a pure function over its steps."""
import collections
import datetime
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (HERE, REPO, os.path.join(REPO, "eval"), os.path.join(REPO, "ml")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import p4_traffic as PT
import p4b_traffic as PB

LINKS = {12: "mobile_3g", 24: "mobile_bad"}


def step(seed, sound=True, unhealthy=False):
    return {"dir": f"health/b{seed}_a1_h0", "seed": seed, "sound": sound, "unhealthy": unhealthy}


class ConstantsTest(unittest.TestCase):
    def test_the_registered_constants(self):
        self.assertEqual((PB.STUDY, PB.VERSION, PB.MAX_BANS_PER_MIN, PB.MAX_REPEATS, PB.SMOKE_REPEATS),
                         ("p4b", "2026-12-p4b", 500, 2, 1))
        self.assertEqual(PB.HEALTH_SEEDS, (9101, 9102, 9103, 9104, 9105, 9106))
        self.assertEqual(PB.HEALTH_SEEDS, PT.SEEDS["pilot"])
        self.assertEqual((PB.LAST_HEALTH_START, PB.LAST_CAMPAIGN_START), ("2026-12-26T23:00:00Z", "2026-12-28T23:00:00Z"))

    def test_the_dates_are_the_ends_of_the_days_in_warsaw(self):
        warsaw = datetime.timezone(datetime.timedelta(hours=1))          # CET: winter time
        for text, day in ((PB.LAST_HEALTH_START, 26), (PB.LAST_CAMPAIGN_START, 28)):
            end = datetime.datetime.fromtimestamp(PB.epoch(text), warsaw)
            self.assertEqual((end.month, end.day, end.hour, end.minute), (12, day + 1, 0, 0))

    def test_late_is_strictly_after_the_deadline(self):
        t = PB.epoch(PB.LAST_HEALTH_START)
        self.assertFalse(PB.late(PB.LAST_HEALTH_START, t))
        self.assertTrue(PB.late(PB.LAST_HEALTH_START, t + 1))

    def test_what_the_runner_and_readers_use_is_exposed(self):
        for name in ("build_plan", "FAMILIES", "TIMELINE", "SEEDS", "check_seed", "roles", "NETEM_SLOW", "NETEM_SLOW_ARGV", "ALWAYS_RUN",
                     "PlanError"):
            self.assertTrue(hasattr(PB, name), name)
        self.assertIs(PB.PlanError, PT.PlanError, "the runner catches PT.PlanError")
        self.assertEqual((PB.TIMELINE, PB.SEEDS, PB.FAMILIES, PB.ALWAYS_RUN), (PT.TIMELINE, PT.SEEDS, PT.FAMILIES, PT.ALWAYS_RUN))
        self.assertEqual((PB.NETEM_SLOW, PB.NETEM_SLOW_ARGV), (PT.NETEM_SLOW, PT.NETEM_SLOW_ARGV))


class PlanTest(unittest.TestCase):
    def test_the_shared_module_is_never_touched(self):
        before = (PT.VERSION, PT.BENIGN)
        PB.build_plan(9101, "pilot", loris=250)
        self.assertEqual((PT.VERSION, PT.BENIGN), before)
        self.assertEqual(PT.VERSION, "2026-10-p4r")
        self.assertTrue(all("netem" not in s for s in PT.BENIGN if s.get("p4_role") == "cgnat"))
        self.assertIsNot(PB._copy, PT)

    def test_the_stream_name_and_the_two_fixed_links(self):
        for seed in PB.HEALTH_SEEDS:
            plan = PB.build_plan(seed, "pilot", loris=250)
            self.assertEqual(plan["version"], "2026-12-p4b")
            cg = {e["params"]["users"]: e["netem"] for e in plan["entities"] if e["p4_role"] == "cgnat"}
            self.assertEqual(cg, LINKS, seed)

    def test_p4s_plan_is_what_it_was(self):
        old = PT.build_plan(9101, "pilot", loris=250)
        self.assertEqual(old["version"], "2026-10-p4r")
        self.assertEqual(PT.build_plan(9101, "pilot", loris=250), old)

    def test_new_draws_and_nothing_else_moves(self):
        old, new = PT.build_plan(9101, "pilot", loris=250), PB.build_plan(9101, "pilot", loris=250)
        self.assertEqual([e["kind_or_family"] for e in old["entities"]], [e["kind_or_family"] for e in new["entities"]])
        self.assertEqual(old["timeline"], new["timeline"])
        self.assertEqual(len(old["entities"]), len(new["entities"]))
        self.assertNotEqual([e["address"] for e in old["entities"]], [e["address"] for e in new["entities"]])
        addresses = [e["address"] for e in new["entities"]]
        self.assertEqual(len(set(addresses)), len(addresses))

    def test_the_cgnat_users_no_longer_count_towards_q(self):
        counted = {"perfect", "broadband"}
        for seed in PB.HEALTH_SEEDS:
            plan = PB.build_plan(seed, "pilot", loris=0)
            links = collections.Counter(e["netem"] for e in plan["entities"] if e["role"] == "benign" and e["p4_role"] == "cgnat")
            self.assertFalse(set(links) & counted, seed)

    def test_the_seed_and_halving_checks_are_p4s(self):
        with self.assertRaises(PB.PlanError):
            PB.build_plan(3101, "pilot")
        with self.assertRaises(PT.PlanError):
            PB.check_seed(9101, "val")
        PB.check_seed(4001, "val")
        self.assertEqual(PB.build_plan(9101, "pilot", halvings=1)["browser_devices"], 20)

    def test_roles_are_p4s(self):
        plan = PB.build_plan(9101, "pilot", loris=5)
        self.assertEqual(PB.roles(plan["entities"]), PT.roles(plan["entities"]))


class HealthRuleTest(unittest.TestCase):
    def test_nothing_ran(self):
        res = PB.health_rule([])
        self.assertEqual((res["decision"], res["next_seed"]), ("run", 9101))

    def test_a_healthy_step_moves_to_the_next_seed_and_six_pass(self):
        steps = []
        for k, seed in enumerate(PB.HEALTH_SEEDS):
            res = PB.health_rule(steps)
            self.assertEqual((res["decision"], res["next_seed"]), ("run", seed))
            steps.append(step(seed))
        res = PB.health_rule(steps)
        self.assertEqual((res["decision"], res["next_seed"], res["ended"]), ("passed", None, None))

    def test_the_first_unhealthy_control_ends_the_study(self):
        res = PB.health_rule([step(9101), step(9102, unhealthy=True)])
        self.assertEqual((res["decision"], res["ended"]), ("ended", "not completed: control health"))

    def test_unhealthy_is_not_repeated_even_if_the_step_was_unsound(self):
        res = PB.health_rule([step(9101, sound=False, unhealthy=True)])
        self.assertEqual((res["decision"], res["ended"]), ("ended", "not completed: control health"))

    def test_an_invalid_block_is_repeated_at_most_twice(self):
        res = PB.health_rule([step(9101, sound=False)])
        self.assertEqual((res["decision"], res["next_seed"]), ("run", 9101))
        res = PB.health_rule([step(9101, sound=False)] * 2)
        self.assertEqual((res["decision"], res["next_seed"]), ("run", 9101))
        res = PB.health_rule([step(9101, sound=False)] * 3)
        self.assertEqual((res["decision"], res["ended"]), ("ended", "not completed: invalid runs"))

    def test_a_repeat_that_is_sound_goes_on_and_resets_the_count(self):
        steps = [step(9101, sound=False)] * 2 + [step(9101), step(9102, sound=False), step(9102, sound=False)]
        res = PB.health_rule(steps)
        self.assertEqual((res["decision"], res["next_seed"]), ("run", 9102))
        self.assertEqual(PB.health_rule([*steps, step(9102, sound=False)])["ended"], "not completed: invalid runs")

    def test_what_the_rule_refuses(self):
        for steps, why in (([step(9102)], "9101"),                                  # out of order
                           ([step(9101), step(9103)], "9102"),
                           ([step(9101), step(9101)], "9102"),                      # a valid, healthy block is never repeated
                           ([step(9101, unhealthy=True), step(9102)], "ended"),     # a block after an unhealthy control
                           ([step(9101, sound=False)] * 3 + [step(9101)], "ended"),
                           ([*[step(s) for s in PB.HEALTH_SEEDS], step(9106)], "passed")):
            res = PB.health_rule(steps)
            self.assertEqual(res["decision"], "refused", steps)
            self.assertIn(why, res["why"])


if __name__ == "__main__":
    unittest.main()
