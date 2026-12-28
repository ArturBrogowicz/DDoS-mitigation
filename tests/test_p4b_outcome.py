"""P4b's outcome (eval/p4_outcome.py; docs/P4B_DESIGN.md sections 5 to 7): the criteria of P4's, applied to records that name the study and the cap,
with every verdict naming P4b, profile R with buffered uploads and the cap, and records of both studies refused together."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (HERE, REPO, os.path.join(REPO, "eval"), os.path.join(REPO, "ml")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import p4_outcome as O
import test_p4_outcome as TO

SCOPE = "P4b: profile R with buffered uploads, at most 500 address bans in any 60 s"
P4B = {"families": ["loris"], "study": "p4b", "max_bans_per_min": 500}


def records(study=True, over=None, settings=None):
    """The campaign of tests/test_p4_outcome.py for Slowloris, with the settings of a P4b (or a P4) campaign."""
    cfg = {**TO.SETTINGS, "families": ["loris"], **(P4B if study else {}), **(settings or {})}
    return [{**r, "settings": cfg} for r in TO.campaign(over) if not r["arm"].endswith("_post")]


class OutcomeTest(unittest.TestCase):
    def test_the_criteria_are_p4s_and_the_verdict_names_the_study(self):
        res, old = O.outcome(records(), dry_run=True), O.outcome(records(study=False), dry_run=True)
        self.assertEqual(res["families"]["loris"]["status"], "mitigated")
        for key in ("harm", "mitigation"):
            self.assertEqual(res["families"]["loris"][key], old["families"]["loris"][key])
        self.assertEqual(res["M7"], f"supported with scope: {SCOPE}, Slowloris at this scale, this testbed")
        self.assertEqual((res["study"], res["max_bans_per_min"], res["scope"]), ("p4b", 500, SCOPE))
        self.assertEqual(res["families"]["loris"]["verdict"], f"mitigated ({SCOPE})")

    def test_every_status_names_it(self):
        harmless = {"U_loris": {"q": 99.5, "p95": 0.10, "q_per_s": TO.bins(99.5)}}
        nothing = {("M_pc_loris", i): {"q_per_s": TO.bins(99.5, 50.0), "q_level": 70.0} for i in range(10)}
        thin = records()[:-1]
        for runs, status in ((records(over=harmless), "not harmful"), (records(over=nothing), "harmful but not mitigated"),
                             (thin, "invalid")):
            res = O.outcome(runs, dry_run=True)
            self.assertTrue(res["families"]["loris"]["status"].startswith(status), res["families"]["loris"]["status"])
            self.assertTrue(res["families"]["loris"]["verdict"].endswith(f"({SCOPE})"))
            self.assertTrue(res["M7"].endswith(f"({SCOPE})"), res["M7"])

    def test_collateral_is_judged_as_in_p4(self):
        banned = {("M_pc_loris", 3): {"banned": {"10.0.3.1": "attack", "10.0.4.1": "cgnat"}}}
        res = O.outcome(records(over=banned), dry_run=True)
        self.assertEqual(res["families"]["loris"]["status"], "mitigated with collateral")
        self.assertEqual(res["families"]["loris"]["verdict"], f"mitigated with collateral ({SCOPE})")

    def test_p4_names_none_of_it(self):
        res = O.outcome(records(study=False), dry_run=True)
        self.assertFalse({"study", "max_bans_per_min", "scope"} & set(res))
        self.assertNotIn("verdict", res["families"]["loris"])
        self.assertEqual(res["M7"], "supported with scope: profile R, Slowloris at this scale, this testbed")

    def test_records_of_both_studies_are_refused_together(self):
        mixed = records()[:30] + records(study=False)[30:]
        with self.assertRaisesRegex(ValueError, "both studies"):
            O.outcome(mixed, dry_run=True)

    def test_a_cap_other_than_500_is_refused(self):
        for cap in (20, 100, None):
            with self.assertRaises(ValueError, msg=cap):
                O.outcome(records(settings={"max_bans_per_min": cap}), dry_run=True)
        with self.assertRaisesRegex(ValueError, "name a cap"):
            O.outcome(records(study=False, settings={"max_bans_per_min": 500}), dry_run=True)
        with self.assertRaisesRegex(ValueError, "different caps"):
            O.outcome(records()[:30] + records(settings={"max_bans_per_min": 20})[30:], dry_run=True)

    def test_the_command_line_prints_and_writes_the_study(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, out = os.path.join(tmp, "runs.jsonl"), os.path.join(tmp, "out.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.writelines(json.dumps(r) + "\n" for r in records())
            said = io.StringIO()
            with contextlib.redirect_stdout(said):
                self.assertEqual(O.main([path, "--dry-run", "--json", out]), 0)
            self.assertIn(f"M7: supported with scope: {SCOPE}", said.getvalue())
            self.assertIn(f"  Slowloris: mitigated ({SCOPE})", said.getvalue())
            with open(out, encoding="utf-8") as fh:
                written = json.load(fh)
            self.assertEqual((written["study"], written["max_bans_per_min"]), ("p4b", 500))
            self.assertIn(SCOPE, written["M7"])
            self.assertIn(SCOPE, written["families"]["loris"]["verdict"])


class NoKneeTest(unittest.TestCase):
    def knees(self, **extra):
        row = {"status": "no knee", "level": None, "top": 400, "not_reachable": [500], "why_not_reachable": "2026-12-23: a launch 14 s late"}
        return {"results": {"loris": row}, "families": {"loris": {"rows": [[100, [0.0, 0.0]]]}}, "halvings": 0, "calibration_sha256": "x", **extra}

    def test_p4b_reads_no_knee_as_no_harm_to_profile_r_with_buffered_uploads(self):
        res = O.no_knee_verdict(self.knees(study="p4b", max_bans_per_min=500))
        self.assertEqual(res["families"]["loris"]["reading"],
                         "Slowloris below the default rules' thresholds did not harm profile R with buffered uploads up to 400 sources: "
                         "no validation and no campaign")
        self.assertEqual(res["M7"], f"not applicable: no harmful attack ({SCOPE})")
        self.assertEqual((res["study"], res["scope"]), ("p4b", SCOPE))
        self.assertEqual(res["families"]["loris"]["not_reachable"][0]["status"], "not reachable")

    def test_the_command_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "knees.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(self.knees(study="p4b", max_bans_per_min=500), fh)
            said = io.StringIO()
            with contextlib.redirect_stdout(said):
                self.assertEqual(O.main(["--knees", path]), 0)
        self.assertIn("buffered uploads up to 400 sources", said.getvalue())
        self.assertIn("500 sources: not reachable", said.getvalue())
        self.assertIn(SCOPE, said.getvalue())

    def test_p4_reads_it_as_it_did(self):
        res = O.no_knee_verdict(self.knees())
        self.assertIn("did not harm profile R up to 400 sources", res["families"]["loris"]["reading"])
        self.assertNotIn("buffered", res["families"]["loris"]["reading"])
        self.assertNotIn("scope", res)

    def test_a_ladder_of_another_cap_is_refused(self):
        with self.assertRaises(ValueError):
            O.no_knee_verdict(self.knees(study="p4b", max_bans_per_min=20))


if __name__ == "__main__":
    unittest.main()
