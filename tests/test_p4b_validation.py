"""P4b's validation replay (eval/p4_validation.py; docs/P4B_DESIGN.md sections 4 and 6, phase 4): the scorer applies the study's cap on
address bans (500 in any 60 s, P4's is 20) for the duration of the scoring only, the record names the study and the cap, and the
campaign refuses a selection of another study or cap. Synthetic records, as tests/test_p4_validation.py writes them, and the fake host's runs."""
import contextlib
import io
import json
import os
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
import p4_runner as R
import p4_validation as V
import test_p4_validation as TV
import test_p4b_runner as BR

import slow_pc as P

POINT = (5, 64, 2)
ATTACKERS = [f"10.0.7.{k}" for k in range(1, 31)]
ROLES = {**TV.ROLES, **dict.fromkeys(ATTACKERS, "attack")}


def crowd(t):
    """Thirty Slowloris addresses of three connections each, dribbling 30 B every 2 s after 100 B."""
    out = []
    for ip in ATTACKERS:
        for i in range(3):
            received, segs = TV.dribble(100, 2.0, 30, t)
            out.append(TV.sock(ip, 41000 + i, received=received, segs=segs))
    return "".join(out)


class CapTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = os.path.join(cls.tmp.name, "run")
        os.makedirs(d)
        items = [["10.0.4.1", 43000 + i, P.l7_ingest.stable_hash32(f"ua{i}"), 0.5] for i in range(12)]
        with open(os.path.join(d, "slow_pc.jsonl.gz"), "wb") as fh:
            for k in range(1, 41):
                fh.write(P.record_member(float(k), TV.world("C", float(k)) + crowd(float(k)), items if k == 1 else [], [], False))
        cls.replay = {"seed": 4001, "arm": "U_loris", "roles": ROLES, "polls": P.read_record(os.path.join(d, "slow_pc.jsonl.gz"))}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def banned(self, **kw):
        outcomes, _secondary = V.score([self.replay], grid=[POINT], **kw)
        return outcomes[POINT]

    def test_p4_caps_at_20_and_p4b_at_500(self):
        p4, p4b = self.banned(), self.banned(cap=500)
        self.assertEqual((p4.attack_addresses, p4.attack_banned_in_time), (30, 20))
        self.assertEqual((p4b.attack_addresses, p4b.attack_banned_in_time), (30, 30))
        self.assertEqual((p4.benign_addresses_banned, p4b.benign_addresses_banned), (0, 0))

    def test_the_modules_cap_is_restored_after_the_scoring_and_after_an_error(self):
        self.assertEqual(P.MAX_BANS_PER_MIN, 20)
        seen = []
        real = V.score_run

        def spy(*a, **kw):
            seen.append(P.MAX_BANS_PER_MIN)
            return real(*a, **kw)
        with mock.patch.object(V, "score_run", spy):
            self.banned(cap=500)
            self.banned()
        self.assertEqual((seen, P.MAX_BANS_PER_MIN), ([500, 20], 20))
        with mock.patch.object(V, "score_run", side_effect=ValueError("boom")), self.assertRaises(ValueError):
            self.banned(cap=500)
        self.assertEqual(P.MAX_BANS_PER_MIN, 20)

    def test_capped_nests_and_none_leaves_it(self):
        with V.capped(None):
            self.assertEqual(P.MAX_BANS_PER_MIN, 20)
        with V.capped(500):
            self.assertEqual(P.MAX_BANS_PER_MIN, 500)
            with V.capped(7):
                self.assertEqual(P.MAX_BANS_PER_MIN, 7)
            self.assertEqual(P.MAX_BANS_PER_MIN, 500)
        self.assertEqual(P.MAX_BANS_PER_MIN, 20)

    def test_the_study_and_cap_of_the_settings(self):
        self.assertEqual(V.study_and_cap({}), ("p4", None))
        self.assertEqual(V.study_and_cap({"study": "p4b", "max_bans_per_min": 500}), ("p4b", 500))
        for bad in ({"max_bans_per_min": 500}, {"study": "p4b"}, {"study": "p4b", "max_bans_per_min": 20}, {"study": "p5", "max_bans_per_min": 500}):
            with self.assertRaises(ValueError, msg=bad):
                V.study_and_cap(bad)

    def test_a_run_of_another_study_or_cap_is_refused(self):
        mine = {"study": "p4b", "max_bans_per_min": 500}
        V.check_study([mine, dict(mine)], "p4b", 500)
        for other in ({"study": "p4", "max_bans_per_min": None}, {"study": "p4b", "max_bans_per_min": 20}):
            with self.assertRaisesRegex(ValueError, "one study"):
                V.check_study([mine, other], "p4b", 500)


class ValidationOfARootTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def run_validation(self, study="p4b"):
        for seed in P.VALIDATION_SEEDS:
            block = R.plan_block("validation", seed, self.root, sources={"loris": 100}, families=("loris",), study=study)
            res = R.run_block(F.FakeHost(poll_every_s=5.0, modelled_attackers=4), block)
            self.assertTrue(all(r["ok"] for _a, r in res), res)

    def test_the_record_names_the_study_and_the_cap(self):
        self.run_validation()
        out = os.path.join(self.root, "selection.json")
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            rc = V.main([self.root, "--json", out])
        self.assertIn(rc, (0, 2))
        with open(out, encoding="utf-8") as fh:
            sel = json.load(fh)
        self.assertEqual((sel["study"], sel["max_bans_per_min"]), ("p4b", 500))
        self.assertEqual((sel["settings"]["study"], sel["settings"]["max_bans_per_min"]), ("p4b", 500))
        self.assertTrue(all(r["arm"] in ("C", "U_loris") for r in sel["runs"]))
        if rc == 0:
            self.assertIn("P4b, at most 500 address bans", said.getvalue())
        self.assertEqual(P.MAX_BANS_PER_MIN, 20)

    def test_the_campaign_takes_it_for_p4b_only(self):
        self.run_validation()
        out = os.path.join(self.root, "selection.json")
        with contextlib.redirect_stdout(io.StringIO()):
            V.main([self.root, "--json", out])
        with open(out, encoding="utf-8") as fh:
            sel = json.load(fh)
        sel["selection"]["point"] = list(BR.POINT)             # what the fake's runs chose does not matter here
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(sel, fh)
        block = BR.plan("campaign", 3101, self.root, sources={"loris": 100}, thresholds=BR.POINT, selection=out)
        R.check_selection(block)
        old = R.plan_block("campaign", 3101, self.root, sources={"loris": 100}, thresholds=BR.POINT, selection=out, families=("loris",))
        with self.assertRaisesRegex(R.PlanError, "study"):
            R.check_selection(old)
        sel["max_bans_per_min"] = 20
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(sel, fh)
        with self.assertRaisesRegex(R.PlanError, "cap"):
            R.check_selection(block)

    def test_p4s_record_carries_neither(self):
        self.run_validation(study="p4")
        out = os.path.join(self.root, "selection.json")
        with contextlib.redirect_stdout(io.StringIO()):
            V.main([self.root, "--json", out])
        with open(out, encoding="utf-8") as fh:
            sel = json.load(fh)
        self.assertFalse({"study", "max_bans_per_min"} & (set(sel) | set(sel["settings"])))

    def test_a_manifest_of_another_study_is_refused(self):
        self.run_validation()
        for seed in P.VALIDATION_SEEDS:
            path = os.path.join(self.root, "validation", f"b{seed}_a1", "C", "slow_pc_manifest.json")
            with open(path, encoding="utf-8") as fh:
                m = json.load(fh)
            del m["study"], m["max_bans_per_min"]
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(m, fh)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(V.main([self.root]), 2)
        self.assertIn("one study", err.getvalue())


if __name__ == "__main__":
    unittest.main()
