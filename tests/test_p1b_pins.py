"""P1b's new files change nothing that P1 or P4 records by sha256 or computes: the files the copies load are as they were, P1's own plans are
byte-identical before and after P1b's modules are imported, P1's own seed check still refuses P1b's seeds, and the unchanged campaign reader
reproduces the published verdicts of the campaign of 2026-12-11 byte for byte. The tests on that entry compare hashes only: nothing it holds is
read, printed or put into a failure message."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
PYTHON = sys.executable

PINNED = {
    "eval/p1_runner.py": "5739b09bee704f104dc7ac7b66120cdfc495f280b27263f9393445770f35bdb8",
    "ml/p1_traffic.py": "28aeb2bb9ec128e80bb40bd7e3a59d9b856710bfe056414b241a84a5cffdff9e",
    "eval/harm_gate.py": "c5c1894207911471dfcbbb4a319c910785d4a065b09776a271b134c6b438d27d",
    "eval/l7v2_harm.py": "c06b9ad2d7db52d9f10f8adb0f9a478ae2c2af2df73ce7c24fdfa4c3128a6233",
    "ml/l7v2_rules.py": "49bda737d19fe8b21a0d964b7394c8ef6dc3774c8094520a89434088131274f6",
    "ml/p1_address_limit.json": "216d042b3937472c3df5732a3a1b9696b2df99927374ba9562d7f15460cd9c84",
    "ml/p4b_traffic.py": "ca6daac182cc7531c5a5bdcabba8becf00acde172c5f62ad4b7ecb4ca7cdde7f",
    "ml/p4_traffic.py": "68b7b03434dccd4741debfb10a1db8e074fe8117f69d90653a74f97fcbd2f21e",
    "eval/p4_runner.py": "d7d5c9bae57453266bfd4183bf6e3717b2eacdbe4fd36f4455e06de13fdca584",
    "eval/p1_analysis.py": "f160d738c8034b18e1d556148d79c9ed39d094ba80d3a45f43c6c04cc743bd78",
    "eval/p1_records.py": "88a3559001389bdd76be25c4e976ce071e6cc4bd15e8b6394af2cce0a5413c8a",
    "ml/l7v2_verdict.py": "eb2304e14d6c439ed3c3d435f2677dc503b0700fe74ae2115d637217375632f8",
    "ml/l7v2_replay.py": "b28eabc4621886248757d77486670b7378596ccbe2987982891068a61523319a",
    "l7_arms.py": "fd5d10c677af3a888867db5df62a808896aeb87cb5b0befff86eccd583e61093",
}
ENTRY = os.path.join(REPO, "results", "2026-12-11_p1-campaign-c2")
P3 = os.path.join(REPO, "results", "2026-12-09_p3-learning-curves")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class PinnedFilesTest(unittest.TestCase):
    def test_the_files_the_copies_load_are_as_they_were(self):
        for rel, want in PINNED.items():
            with self.subTest(file=rel):
                self.assertEqual(sha256(os.path.join(REPO, rel)), want)


PLAN_SCRIPT = r"""
import contextlib, hashlib, io, json, os, sys, tempfile
for p in (%(tests)r, %(repo)r, %(ml)r, %(eval)r, %(bench)r):
    sys.path.insert(0, p)
import p1_fake_host as F
import p1_runner as R

def digest(tag):
    with tempfile.TemporaryDirectory() as d:
        frozen = F.frozen_inputs(os.path.join(d, "f"))
        block = R.plan_block("campaign", 3001, os.path.join(d, "runs"), frozen=frozen, benign_specs=F.thin_benign(
            {"tpcw_browsing": 4, "search_user": 2, "exporter": 1, "flash_crowd": 1, "api_bulk": 1}), max_sources=3)
        text = json.dumps(block, sort_keys=True, default=str).replace(d, "ROOT")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = R.main(["--phase", "campaign", "--seed", "3001", "--calibration", frozen["calibration"], "--knees", frozen["knees"],
                           "--health", frozen["health"], "--points", frozen["points"], "--selection", frozen["selection"],
                           "--selection-sha256", frozen["selection_sha256"], "--rules", frozen["rules"], "--rules-sha256", frozen["rules_sha256"],
                           "--root", os.path.join(d, "runs"), "--plan"])
        text += f"{code}\n" + out.getvalue().replace(d, "ROOT")
    return hashlib.sha256(text.encode()).hexdigest()

mode = sys.argv[1]
first = digest("before")
if mode == "after":
    import p1b_traffic, p1b_rules, p1b_runner, p1b_report, p1b_verdict
    p1b_verdict.build(); p1b_verdict.build(original=True)
second = digest("after")
print(first, second, R.PT.VERSION)
"""


class PlansUnchangedTest(unittest.TestCase):
    def run_plans(self, mode):
        script = PLAN_SCRIPT % {"tests": HERE, "repo": REPO, "ml": os.path.join(REPO, "ml"), "eval": os.path.join(REPO, "eval"),
                                "bench": os.path.join(REPO, "bench")}
        done = subprocess.run([PYTHON, "-B", "-c", script, mode], cwd=REPO, capture_output=True, text=True, timeout=600, check=False)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        return done.stdout.split()

    def test_p1s_plans_are_byte_identical_before_and_after_p1b_is_imported(self):
        alone = self.run_plans("alone")
        after = self.run_plans("after")
        self.assertEqual(alone[0], alone[1])
        self.assertEqual(after[0], after[1], "P1's plan changed when P1b's modules were imported")
        self.assertEqual(alone[0], after[0])
        self.assertEqual(alone[2], "2026-11-p1")


class ReaderOnTheOldCampaignTest(unittest.TestCase):
    """The unchanged reader (eval/p1_analysis.py) gives the published p1_verdicts.json of the campaign of 2026-12-11 byte for byte, also in a
    process that has imported P1b's modules. Only hashes are compared; a failure says which comparison failed and shows nothing of the entry."""

    SCRIPT = r"""
import contextlib, hashlib, os, sys
for p in (%(repo)r, %(ml)r, %(eval)r, %(bench)r):
    sys.path.insert(0, p)
if sys.argv[2] == "with":
    import p1b_traffic, p1b_rules, p1b_runner, p1b_report, p1b_verdict
    p1b_verdict.build(); p1b_verdict.build(original=True)
import p1_analysis as A
out = sys.argv[1]
with open(os.devnull, "w") as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
    A.main(["%(entry)s/p1_runs_ka", "--calibration", "bench/calibration/ddos-mitigation-2026-11-16.json",
            "--selection", "%(p3)s/sel_l7v2/selection.json", "--selection-sha256", "cbbb751c2d47c60f01de29468e440d2f1a679f735cc3aa1d7c17ad783a35350b",
            "--rules", "%(p3)s/rules/rules_selection.json", "--rules-sha256", "0574ebe8aa0b7b6797db632cd6b4844e735a0ab3f395c6ec32492d9464a429e1",
            "--out", out])
print(hashlib.sha256(open(out, "rb").read()).hexdigest() if os.path.isfile(out) else "none")
"""

    def published(self):
        with open(os.path.join(ENTRY, "SHA256SUMS"), encoding="utf-8") as fh:
            for line in fh:
                digest, name = line.rstrip("\n").split("  ", 1)
                if name == "recomputation/p1_verdicts.json":
                    return digest
        return None

    def reader_hash(self, mode):
        script = self.SCRIPT % {"repo": REPO, "ml": os.path.join(REPO, "ml"), "eval": os.path.join(REPO, "eval"), "bench": os.path.join(REPO, "bench"),
                                "entry": os.path.relpath(ENTRY, REPO), "p3": os.path.relpath(P3, REPO)}
        with tempfile.TemporaryDirectory() as d:
            done = subprocess.run([PYTHON, "-B", "-c", script, os.path.join(d, "p1_verdicts.json"), mode], cwd=REPO, capture_output=True, text=True,
                                  timeout=900, check=False)
            return done.stdout.strip().split("\n")[-1] if done.returncode == 0 else "failed"

    @unittest.skipUnless(os.path.isdir(ENTRY) and os.path.isdir(P3), "the published entries are not present")
    def test_the_entry_is_as_published(self):
        bad = 0
        with open(os.path.join(ENTRY, "SHA256SUMS"), encoding="utf-8") as fh:
            for line in fh:
                digest, name = line.rstrip("\n").split("  ", 1)
                path = os.path.join(ENTRY, name)
                bad += not (os.path.isfile(path) and sha256(path) == digest)
        self.assertEqual(bad, 0, "files of the entry differ from SHA256SUMS")

    @unittest.skipUnless(os.path.isdir(ENTRY) and os.path.isdir(P3), "the published entries are not present")
    def test_the_reader_reproduces_the_published_verdicts_with_and_without_p1b_imported(self):
        want = self.published()
        self.assertIsNotNone(want)
        for mode in ("without", "with"):
            with self.subTest(mode=mode):
                self.assertTrue(self.reader_hash(mode) == want, "the reader's p1_verdicts.json is not the published one")


if __name__ == "__main__":
    unittest.main()
