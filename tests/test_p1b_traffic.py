"""ml/p1b_traffic.py: P1b's constants from its registration file, its own seed check, and a copy of P1's traffic that leaves P1's own module as it is."""
import glob
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (HERE, REPO, os.path.join(REPO, "ml"), os.path.join(REPO, "eval"), os.path.join(REPO, "bench")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import p1_traffic as P1T
import p1b_traffic as PB

RECORD = os.path.join(REPO, "bench", "calibration", "ddos-mitigation-2026-11-16.json")
KNEES = os.path.join(REPO, "results", "2026-12-07_p1-health-ladder-points-keepawake", "readings", "p1_knees_20261207.json")


def seed_lists(node, key=""):
    """Every list of integers under a key that names seeds, in a registration file."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield from seed_lists(v, f"{key}.{k}")
    elif isinstance(node, list) and "seed" in key.lower() and node and all(isinstance(x, int) for x in node):
        yield key, node
    elif isinstance(node, list):
        for v in node:
            yield from seed_lists(v, key)


class ConstantsTest(unittest.TestCase):
    def test_the_registered_values(self):
        self.assertEqual((PB.STUDY, PB.VERSION), ("p1b", "2026-12-p1b"))
        self.assertEqual(PB.EVAL_SEEDS, tuple(range(3301, 3311)))
        self.assertEqual(PB.CONTROL_SEEDS, tuple(range(9301, 9321)))
        self.assertEqual(PB.TRIAL_SEED, 9321)
        self.assertEqual(PB.LAST_CAMPAIGN_START, "2027-01-17T23:59:59Z")
        self.assertEqual((PB.MAX_REPEATS, PB.TRIAL_REPEATS), (2, 2))

    def test_the_seeds_are_in_no_list_of_another_registration(self):
        mine, found = {*PB.EVAL_SEEDS, *PB.CONTROL_SEEDS, PB.TRIAL_SEED}, 0
        for path in glob.glob(os.path.join(REPO, "ml", "*prereg*.json")) + glob.glob(os.path.join(REPO, "ml", "l7v2_records", "**", "*.json"), recursive=True):
            if os.path.basename(path) == "p1b_prereg.json":
                continue
            with open(path, encoding="utf-8") as fh:
                doc = json.load(fh)
            for key, values in seed_lists(doc):
                found += 1
                self.assertFalse(mine & set(values), f"{os.path.basename(path)}: {key}")
        self.assertGreater(found, 5, "the scan found the other registrations' seed lists")

    def test_the_late_date_is_strictly_after(self):
        end = PB.epoch(PB.LAST_CAMPAIGN_START)
        self.assertFalse(PB.late(PB.LAST_CAMPAIGN_START, end))
        self.assertTrue(PB.late(PB.LAST_CAMPAIGN_START, end + 1))
        self.assertEqual(PB.epoch("2027-01-01T00:00:00Z"), 1798761600.0)


class SeedCheckTest(unittest.TestCase):
    def test_own_seeds_are_accepted(self):
        PB.check_seed(3301, "eval")
        PB.check_seed(9301, "pilot")
        PB.check_seed(9321, "pilot")

    def test_the_seeds_of_the_repeat_are_accepted_as_evaluation_seeds(self):
        self.assertEqual(PB.REPEAT_SEEDS, tuple(range(3311, 3321)))
        for seed in (3311, 3320):
            PB.check_seed(seed, "eval")

    def test_other_seeds_and_roles_are_refused(self):
        for seed, role in ((3001, "eval"), (3101, "eval"), (9001, "pilot"), (9101, "pilot"), (3301, "pilot"), (9301, "eval"), (3300, "eval"), (3321, "eval"), (3311, "pilot"), (9322, "pilot"),
                           (3301, "other")):
            with self.subTest(seed=seed, role=role), self.assertRaises(PB.PlanError):
                PB.check_seed(seed, role)

    def test_p1s_own_check_still_refuses_them_and_is_unchanged(self):
        self.assertEqual(P1T.VERSION, "2026-11-p1")
        for seed, role in ((3301, "eval"), (3311, "eval"), (9301, "pilot"), (9321, "pilot")):
            with self.subTest(seed=seed), self.assertRaises(P1T.PlanError):
                P1T.check_seed(seed, role)
        P1T.check_seed(3001, "eval")
        P1T.check_seed(9001, "pilot")


class PlanTest(unittest.TestCase):
    @staticmethod
    def knees():
        with open(KNEES, encoding="utf-8") as fh:
            return json.load(fh)

    def test_a_plan_is_built_under_the_stream_name_and_p1s_stays(self):
        pop = PB.build_block(3301, "eval", {"C2": 4.0}, record_path=RECORD, knees=self.knees(), halvings=1)
        self.assertEqual(pop["version"], "2026-12-p1b")
        self.assertEqual(len(pop["benign"]), 74)
        self.assertEqual({c: len(v) for c, v in pop["attack"].items()}, {"C2": 100})
        old = P1T.build_block(3001, "eval", {"C2": 4.0}, record_path=RECORD, knees=self.knees(), halvings=1)
        self.assertEqual(old["version"], "2026-11-p1")

    def test_the_shared_module_is_not_the_copy(self):
        self.assertIsNot(PB._copy, P1T)
        self.assertEqual(P1T.VERSION, "2026-11-p1")
        self.assertEqual(PB._copy.VERSION, "2026-12-p1b")
        self.assertIs(PB.build_block, PB._copy.build_block)


if __name__ == "__main__":
    unittest.main()
