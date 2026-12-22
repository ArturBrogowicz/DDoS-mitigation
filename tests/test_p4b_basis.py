"""eval/p4b_basis.py (docs/P4B_DESIGN.md, sections 2, 4 and 9): the exact share of seeds, the model's reopening and ban
logic on hand-made cases, the cap of slow_pc put back after a simulation, and the readings of the published entries the
figures come from. Small cases only; the full table is the script's own run."""
import os
import sys
import unittest
from fractions import Fraction
from math import comb
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "eval"))
import p4b_basis as B  # noqa: E402
import slow_pc  # noqa: E402


class ShareTest(unittest.TestCase):
    def test_a_small_case_by_hand(self):
        # 6 ranks, 3 slow, 2 uploaders: both slow in 3 of the 15 pairs
        self.assertEqual(B.share_at_most(6, 3, 2, 1), Fraction(4, 5))
        self.assertEqual(B.share_at_most(6, 3, 2, 2), 1)
        self.assertEqual(B.share_at_most(6, 3, 2, 0), Fraction(1, 5))

    def test_the_plan_deals_58_ranks_28_of_them_slow_to_4_uploaders(self):
        self.assertEqual(B.dealt_group(), (58, 28, 4))

    def test_the_exact_share_and_its_tenth_power(self):
        group, slow, uploaders = B.dealt_group()
        p = B.share_at_most(group, slow, uploaders, 1)
        self.assertEqual(p, Fraction(comb(30, 4) + 28 * comb(30, 3), comb(58, 4)))
        self.assertEqual(f"{100 * float(p):.1f}", "33.3")
        self.assertEqual(f"{float(p) ** 10:.2e}", "1.65e-05")

    def test_a_sample_of_plans_is_a_share(self):
        self.assertIn(B.sampled_share(8), {k / 8 for k in range(9)})


class ModelTest(unittest.TestCase):
    def setUp(self):
        self.one = [{"ip": "10.1.1.1", "ev": [(10.0, 20), (20.0, 20), (30.0, 20)], "head": 30}]
        self.six = [{"ip": "10.1.1.1", "ev": [(4.0 * k, 20) for k in range(1, 26)], "head": 30} for _ in range(6)]

    def test_a_cut_header_is_noticed_at_one_send_and_reopened_at_the_next(self):
        # accepted at 0, cut at 15 s (FIN); the send at 20 notices, the send at 30 opens again
        r = B.model(self.one, None, False, duration_s=100, header_s=15)
        self.assertEqual((r["reopened"], r["held_late"]), (1, 0))

    def test_a_connection_that_is_not_cut_is_not_reopened(self):
        r = B.model(self.one, None, False, duration_s=100, header_s=1000)
        self.assertEqual((r["reopened"], r["held_late"]), (0, 1))

    def test_the_rule_in_shadow_decides_and_the_attack_keeps_its_slots(self):
        r = B.model(self.six, slow_pc.Detector(5, 1024, 2), False, duration_s=100)
        self.assertEqual((r["closes"], r["bans"], r["held_late"]), (6, 1, 6))

    def test_an_enforced_ban_closes_the_slots_and_nothing_is_opened_again(self):
        r = B.model(self.six, slow_pc.Detector(5, 1024, 2), True, duration_s=100)
        self.assertEqual((r["closes"], r["bans"], r["reopened"], r["held_late"]), (6, 1, 0, 0))


class CapTest(unittest.TestCase):
    JOB = (700001, 3, B.FASTEST, B.CAP_STUDY, True, B.DEFAULT_SLOTS)

    def test_the_cap_is_set_for_the_run_and_put_back(self):
        before = slow_pc.MAX_BANS_PER_MIN
        seen = []
        real = slow_pc.Detector

        def spy(*point):
            seen.append(slow_pc.MAX_BANS_PER_MIN)
            return real(*point)
        with mock.patch.object(slow_pc, "Detector", spy):
            r = B.simulate(self.JOB)
        self.assertEqual(seen, [B.CAP_STUDY])
        self.assertEqual(slow_pc.MAX_BANS_PER_MIN, before)
        self.assertEqual((r["cap"], r["sources"]), (B.CAP_STUDY, 3))

    def test_the_cap_is_put_back_when_the_simulation_fails(self):
        before = slow_pc.MAX_BANS_PER_MIN
        with mock.patch.object(B, "schedules", side_effect=RuntimeError("no schedule")):
            with self.assertRaises(RuntimeError):
                B.simulate(self.JOB)
        self.assertEqual(slow_pc.MAX_BANS_PER_MIN, before)

    def test_a_higher_cap_lets_more_addresses_be_banned_in_the_same_time(self):
        job = (700001, 40, B.FASTEST, B.CAP_DEFAULT, True, B.DEFAULT_SLOTS)
        low, high = B.simulate(job), B.simulate(job[:3] + (B.CAP_STUDY,) + job[4:])
        self.assertLessEqual(low["bans90"], B.CAP_DEFAULT * 2)
        self.assertGreater(high["bans90"], low["bans90"])


class PublishedEntriesTest(unittest.TestCase):
    def test_the_smoke_run_at_100_sources(self):
        got = B.smoke_measured(os.path.join(B.SMOKE_ENTRY, "b9101_a1_s4", "U_loris"))
        self.assertEqual(got, {"reopened": 1016, "closes": 817, "bans": 29, "held_median": 422})

    def test_the_smoke_run_at_500_sources_has_no_median(self):
        got = B.smoke_measured(os.path.join(B.SMOKE_ENTRY, "b9101_a1_s2", "U_loris"))
        self.assertEqual((got["reopened"], got["closes"], got["bans"]), (13535, 2428, 16))
        self.assertIsNone(got["held_median"])

    def test_the_late_requests_of_a_control_of_seed_9102(self):
        import p4_runner
        cal, _status = p4_runner.read_record(B.CALIBRATION)
        d = os.path.join(REPO, "results", "2026-12-07_p4-health-ladder-keepawake", "p4_runs_keepawake", "ladder",
                         "b9102_a1_l100r2", "C")
        self.assertEqual(B.late_counts(d, cal), (8443, 132, 3275, 119))


if __name__ == "__main__":
    unittest.main()
