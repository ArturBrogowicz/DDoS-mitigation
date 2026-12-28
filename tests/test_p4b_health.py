"""P4b's health phase (eval/p4_health.py; docs/P4B_DESIGN.md section 6, phase 2), offline: C and C' on each of the six pilot seeds in
ascending order, the file that says "run", "passed" or "ended", and the runner's refusals of a step the rule does not allow."""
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
import p4_health as H
import p4_runner as R
import p4b_traffic as PB
import test_p4b_runner as BR

LORIS = ("loris",)
REC = R.PLACEHOLDER
HEALTHY = {"sound": True, "Q": 99.9, "reasons": [], "small_classes": {}, "server_q": 99.9}


def at(**kw):
    return BR.host_at(PB.LAST_HEALTH_START, minutes_before=600, **kw)


class Root(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def block(self, seed, attempt=1, **kw):
        return BR.plan("health", seed, self.root, sources={}, attempt=attempt, **kw)

    def run_step(self, seed, attempt=1, **host):
        return R.run_block(at(**host), self.block(seed, attempt))

    def result(self, **kw):
        return H.health_result(self.root, REC, **kw)


class SyntheticRoot(Root):
    """Index lines and block.json written as the runner writes them, the controls' readings given: the rule over many seeds, fast."""

    def add(self, seed, attempt=1, valid=(True, True)):
        label = "h0"
        block_dir = f"health/b{seed}_a{attempt}_{label}"
        os.makedirs(os.path.join(self.root, block_dir), exist_ok=True)
        with open(os.path.join(self.root, block_dir, "block.json"), "w", encoding="utf-8") as fh:
            json.dump({"block": seed, "seed": seed, "attempt": attempt, "halvings": 0, "calibration_sha256": R.sha256_file(REC),
                       "study": "p4b", "max_bans_per_min": 500}, fh)
        with open(os.path.join(self.root, "index.jsonl"), "a", encoding="utf-8") as fh:
            for arm, ok in zip(("C", "Cp"), valid, strict=True):
                row = {"phase": "health", "block": seed, "attempt": attempt, "label": label, "arm": arm, "dir": f"{block_dir}/{arm}",
                       "block_dir": block_dir}
                fh.write(json.dumps({**row, "event": "started", "started_utc": "2026-12-23T10:00:00Z"}) + "\n")
                fh.write(json.dumps({**row, "event": "ended", "valid": ok, "reasons": [] if ok else ["x"],
                                     "ended_utc": "2026-12-23T10:05:00Z"}) + "\n")

    def reading(self, unhealthy=()):
        def read(run_dir, cal):
            arm = os.path.basename(run_dir)
            return {**HEALTHY, "Q": 90.0, "reasons": [f"Q({arm}) is 90 %"]} if arm in unhealthy else dict(HEALTHY)
        return mock.patch.object(H, "control_reading", side_effect=read)

    def test_a_fresh_root_names_the_first_seed(self):
        res = self.result(study="p4b")
        self.assertEqual((res["format"], res["decision"], res["next_seed"], res["study"], res["max_bans_per_min"]),
                         ("p4b-health/1", "run", 9101, "p4b", 500))
        self.assertEqual(res["root"], os.path.abspath(self.root))
        self.assertEqual(res["calibration_sha256"], R.sha256_file(REC))
        self.assertEqual(res["index_digest"], H.health_index_digest(self.root))

    def test_six_healthy_seeds_pass(self):
        for seed in PB.HEALTH_SEEDS:
            self.add(seed)
        with self.reading():
            res = self.result()
        self.assertEqual((res["decision"], res["next_seed"], res["ended"], res["format"]), ("passed", None, None, "p4b-health/1"))
        self.assertEqual([s["seed"] for s in res["steps"]], list(PB.HEALTH_SEEDS))
        self.assertTrue(all(not s["unhealthy"] and s["sound"] for s in res["steps"]))

    def test_the_first_unhealthy_control_ends_it(self):
        self.add(9101)
        with self.reading(unhealthy=("Cp",)):
            res = self.result()
        self.assertEqual((res["decision"], res["ended"]), ("ended", "not completed: control health"))
        self.assertEqual(res["steps"][0]["reasons"], [[], ["Q(Cp) is 90 %"]])

    def test_an_unhealthy_control_ends_it_even_when_the_other_control_was_not_valid(self):
        self.add(9101, valid=(False, True))
        with self.reading(unhealthy=("Cp",)):
            res = self.result()
        self.assertEqual((res["decision"], res["ended"]), ("ended", "not completed: control health"))
        self.assertFalse(res["steps"][0]["sound"])

    def test_an_invalid_block_is_repeated_twice_and_then_it_ends(self):
        with self.reading():
            for n, want in ((1, "run"), (2, "run"), (3, "ended")):
                self.add(9101, attempt=n, valid=(True, False))
                res = self.result()
                self.assertEqual(res["decision"], want, n)
            self.assertEqual(res["ended"], "not completed: invalid runs")

    def test_the_server_side_guard_does_not_apply(self):
        self.add(9101)
        with mock.patch.object(H, "control_reading", return_value={**HEALTHY, "Q": 98.0, "reasons": ["low"], "server_q": 99.9}):
            res = self.result()
        self.assertEqual(res["decision"], "ended")
        self.assertNotIn("stopped", res["decision"])

    def test_the_rule_refuses_what_the_order_does_not_allow(self):
        self.add(9101)
        self.add(9103)
        with self.reading():
            self.assertEqual(self.result()["decision"], "refused")

    def test_no_dated_decision_exists(self):
        self.add(9101)
        with self.reading(), self.assertRaisesRegex(ValueError, "no dated decision"):
            self.result(decisions={"health/b9101_a1_h0": {"action": "fire", "text": "2026-12-23"}})

    def test_a_study_is_read_from_the_blocks_and_must_agree(self):
        self.add(9101)
        with self.reading():
            self.assertEqual(self.result()["format"], "p4b-health/1")
            with self.assertRaisesRegex(ValueError, "not of p4"):
                self.result(study="p4")

    def test_the_command_line(self):
        self.add(9101)
        out = os.path.join(self.root, "h.json")
        say = io.StringIO()
        with self.reading(), contextlib.redirect_stdout(say):
            code = H.main([self.root, "--calibration", REC, "--out", out])
        self.assertEqual(code, 0)
        self.assertIn("run: the next step runs on seed 9102", say.getvalue())
        with open(out, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["next_seed"], 9102)
        for seed in PB.HEALTH_SEEDS[1:]:
            self.add(seed)
        with self.reading(), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(H.main([self.root, "--calibration", REC, "--out", out]), 0)
        with open(out, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["decision"], "passed")
        with self.reading(unhealthy=("C",)), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(H.main([self.root, "--calibration", REC, "--out", out]), 1)
        fresh = tempfile.mkdtemp()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(H.main([fresh, "--calibration", REC, "--out", out, "--study", "p4b"]), 0)
        with open(out, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["format"], "p4b-health/1")

    def test_a_passed_file_is_what_the_runner_takes(self):
        for seed in PB.HEALTH_SEEDS:
            self.add(seed)
        out = os.path.join(self.root, "h.json")
        with self.reading(), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(H.main([self.root, "--calibration", REC, "--out", out]), 0)
        block = BR.plan("ladder", 9101, self.root, sources=BR.KNEE, family="loris", label="l100r1", health=out)
        self.assertEqual(block["halvings"], 0)
        with self.reading(unhealthy=("C",)), contextlib.redirect_stdout(io.StringIO()):
            H.main([self.root, "--calibration", REC, "--out", out])
        with self.assertRaisesRegex(R.PlanError, "has not passed"):
            BR.plan("ladder", 9101, self.root, sources=BR.KNEE, family="loris", label="l100r1", health=out)

    def test_a_mixed_root_is_refused(self):
        self.add(9101)
        os.makedirs(os.path.join(self.root, "smoke", "b9101_a1"))
        with open(os.path.join(self.root, "smoke", "b9101_a1", "block.json"), "w", encoding="utf-8") as fh:
            json.dump({"block": 9101}, fh)
        with self.assertRaisesRegex(ValueError, "a root holds one study"):
            self.result()


class RunnerOrderTest(Root):
    """The runner refuses a step the rule does not allow, before anything is written."""

    def test_the_seeds_run_in_order_and_a_healthy_block_is_not_repeated(self):
        with self.assertRaisesRegex(R.PlanError, "seed 9101, not on 9102"):
            R.run_block(at(), self.block(9102))
        self.assertTrue(all(res["ok"] for _a, res in self.run_step(9101)))
        for seed, attempt, why in ((9101, 2, "seed 9102, not on 9101"), (9103, 1, "seed 9102, not on 9103")):
            with self.assertRaisesRegex(R.PlanError, why):
                R.run_block(at(), self.block(seed, attempt))
        self.run_step(9102)
        self.assertEqual(self.result()["next_seed"], 9103)

    def test_an_invalid_block_is_repeated_at_most_twice(self):
        for attempt in (1, 2, 3):
            [(_a, res), _b] = self.run_step(9101, attempt, root=False)
            self.assertFalse(res["ok"])
        self.assertEqual(self.result()["ended"], "not completed: invalid runs")
        with self.assertRaisesRegex(R.PlanError, "invalid runs"):
            R.run_block(at(), self.block(9101, 4))
        with self.assertRaisesRegex(R.PlanError, "health phase is ended"):
            R.run_block(at(), self.block(9102))

    def test_a_repeat_after_an_invalid_block_is_allowed_without_a_reason(self):
        self.run_step(9101, 1, root=False)
        self.assertEqual(self.result()["next_seed"], 9101)
        self.run_step(9101, 2)
        self.assertEqual(self.result()["next_seed"], 9102)

    def test_no_block_after_an_unhealthy_control(self):
        self.run_step(9101, harm=lambda t: True)
        res = self.result()
        self.assertEqual((res["decision"], res["ended"]), ("ended", "not completed: control health"))
        for seed, attempt in ((9101, 2), (9102, 1)):
            with self.assertRaisesRegex(R.PlanError, "health phase is ended"):
                R.run_block(at(), self.block(seed, attempt))

    def test_a_p4_root_keeps_its_rule(self):
        block = R.plan_block("health", 9101, self.root, sources={}, halvings=0, families=LORIS)
        R.run_block(at(), block)
        self.assertEqual(H.health_result(self.root, REC)["decision"], "frozen")
        with self.assertRaises(R.PlanError):
            R.run_block(at(), R.plan_block("health", 9101, self.root, sources={}, halvings=0, attempt=2, families=LORIS))


class P4Unchanged(unittest.TestCase):
    def test_p4s_steps_carry_none_of_p4bs_keys(self):
        with tempfile.TemporaryDirectory() as root:
            R.run_block(F.FakeHost(), R.plan_block("health", 9101, root, sources={}, halvings=0, families=LORIS))
            res = H.health_result(root, REC)
            self.assertEqual(res["format"], "p4-health/1")
            self.assertFalse({"study", "max_bans_per_min", "next_seed"} & set(res))
            self.assertFalse({"seed", "unhealthy"} & set(res["steps"][0]))
            self.assertEqual(res["decision"], "frozen")


if __name__ == "__main__":
    unittest.main()
