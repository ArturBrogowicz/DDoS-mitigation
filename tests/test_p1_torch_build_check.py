"""The torch-build check (eval/p1_torch_build_check.py): the same scores and the memory figures of two interpreters. The comparison, the
synthetic input and the memory table are tested on their own; a run of the tool with one interpreter as both A and B on a small
view GRU package built in a temporary directory must exit 0. Offline, no second torch build."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (HERE, REPO, os.path.join(REPO, "eval"), os.path.join(REPO, "ml")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import p1_torch_build_check as TB
import test_l7_arms as ARMS

TOOL = os.path.join(REPO, "eval", "p1_torch_build_check.py")


def result(scores, anon):
    return {"torch": "x", "python": "3", "scores": dict(scores), "anon_kB": {s: v for s, v in zip(TB.STAGES, anon)}}


class SmapsTest(unittest.TestCase):
    def test_the_anonymous_figure_is_read_from_a_rollup(self):
        text = "00400000-7ffc Rss: 10 kB\nRss:               5000 kB\nAnonymous:          1234 kB\nSwap: 0 kB\n"
        self.assertEqual(TB.parse_anon_kb(text), 1234)
        with self.assertRaises(ValueError):
            TB.parse_anon_kb("Rss: 5 kB\n")

    @unittest.skipUnless(os.path.exists("/proc/self/smaps_rollup"), "no smaps_rollup")
    def test_this_process_has_anonymous_memory(self):
        self.assertGreater(TB.anon_kb(), 0)


class DigestTest(unittest.TestCase):
    def test_a_digest_is_of_the_float64_bytes_whatever_the_dtype_or_layout(self):
        a = np.array([0.25, 0.5, 0.75], dtype=np.float32)
        self.assertEqual(TB.digest(a), TB.digest(a.astype(np.float64)))
        self.assertEqual(TB.digest(a[::-1][::-1]), TB.digest(a))
        self.assertNotEqual(TB.digest(a), TB.digest(a[::-1]))
        self.assertEqual(len(TB.digest(a)), 64)


class SyntheticTest(unittest.TestCase):
    def windows(self, seed=TB.SEED, n=64, views=32, cols=9):
        return TB.synthetic_windows(np.random.default_rng(seed), n, views, cols)

    def test_the_windows_depend_on_the_seed_only(self):
        a, b = self.windows(), self.windows()
        self.assertEqual((a.shape, a.dtype), ((64, 32, 9), np.float32))
        np.testing.assert_array_equal(a, b)
        self.assertFalse(np.array_equal(a, self.windows(seed=TB.SEED + 1)))

    def test_the_valid_column_marks_the_last_four_to_all_views(self):
        valid = self.windows(n=200)[..., 0]
        self.assertTrue(set(np.unique(valid)) <= {0.0, 1.0})
        counts = valid.sum(axis=1)
        self.assertTrue(((counts >= 4) & (counts <= 32)).all())
        self.assertTrue((valid[:, -1] == 1.0).all(), "the newest view is always valid")
        for row in valid:
            k = int(row.sum())
            self.assertTrue((row[32 - k:] == 1.0).all() and (row[:32 - k] == 0.0).all(), "valid views are contiguous at the end")

    def test_fewer_views_than_four_do_not_fail(self):
        self.assertEqual(self.windows(n=5, views=3).shape, (5, 3, 9))


class CompareTest(unittest.TestCase):
    def test_a_key_that_differs_or_is_missing_in_one_result_is_named(self):
        same = {"synthetic_one_batch": "h1", "testbed_gru": "h2"}
        rs = [result(same, range(8)) for _ in range(4)]
        self.assertEqual(TB.differing(rs, ("synthetic_one_batch", "testbed_gru")), [])
        rs[2]["scores"]["testbed_gru"] = "other"
        self.assertEqual(TB.differing(rs, ("synthetic_one_batch", "testbed_gru")), ["testbed_gru"])
        del rs[3]["scores"]["synthetic_one_batch"]
        self.assertEqual(TB.differing(rs, ("synthetic_one_batch", "testbed_gru")), ["synthetic_one_batch", "testbed_gru"])
        self.assertEqual(TB.differing(rs, ("replay_scores",)), ["replay_scores"], "a key no result has is not equal")


class TableTest(unittest.TestCase):
    def test_the_table_has_a_row_per_stage_and_the_difference_of_the_means(self):
        a1, a2 = result({}, [100, 200, 300, 400, 500, 600, 700, 800]), result({}, [110, 200, 300, 400, 500, 600, 700, 800])
        b1, b2 = result({}, [100, 100, 150, 400, 500, 600, 700, 700]), result({}, [100, 120, 150, 400, 500, 600, 700, 700])
        text = TB.memory_table([("a", a1), ("b", b1), ("a", a2), ("b", b2)])
        rows = [line.split() for line in text.splitlines()]
        self.assertEqual(len(rows), 1 + len(TB.STAGES))
        by_stage = {" ".join(r[:-5]): r[-5:] for r in rows[1:]}
        self.assertEqual(by_stage["import torch"], ["300", "150", "300", "150", "-150"])
        self.assertEqual(by_stage["interpreter start"][-1], "-5")
        self.assertEqual(by_stage["import bcc"][-1], "-90")
        self.assertEqual(by_stage["end"][-1], "-100")

    def test_large_figures_are_grouped(self):
        r = result({}, [1000, 2000, 295320, 4, 5, 6, 7, 383032])
        self.assertIn("383,032", TB.memory_table([("a", r), ("b", r), ("a", r), ("b", r)]))


class ArgumentTest(unittest.TestCase):
    def run_tool(self, *args):
        return subprocess.run([sys.executable, "-I", TOOL, *args], capture_output=True, text=True, cwd=tempfile.gettempdir())

    def test_a_missing_file_exits_2(self):
        r = self.run_tool("--python-a", sys.executable, "--python-b", sys.executable, "--selection", "/nonexistent/selection.json",
                          "--selection-sha256", "0" * 64)
        self.assertEqual(r.returncode, 2)
        self.assertIn("no such file", r.stderr)

    def test_both_interpreters_are_required(self):
        r = self.run_tool("--python-a", sys.executable, "--selection", "x", "--selection-sha256", "0" * 64)
        self.assertEqual(r.returncode, 2)
        self.assertIn("--python-b", r.stderr)


def have_bcc():
    r = subprocess.run([sys.executable, "-I", "-c", "import bcc, torch"], capture_output=True)
    return r.returncode == 0


@unittest.skipUnless(os.path.exists("/proc/self/smaps_rollup") and have_bcc(), "needs /proc/self/smaps_rollup, bcc and torch")
class RunTest(ARMS.SelectionCase):
    """The tool on one interpreter twice (four fresh children), with a small view GRU as the frozen selection's arm."""

    def run_tool(self, *extra):
        out = os.path.join(self.dir, "check.json")
        r = subprocess.run([sys.executable, "-I", TOOL, "--python-a", sys.executable, "--python-b", sys.executable,
                            "--selection", self.sel, "--selection-sha256", self.sha, "--out", out, *extra],
                           capture_output=True, text=True, env={**os.environ, "OMP_NUM_THREADS": "2"})
        return r, out

    def test_the_same_interpreter_twice_gives_equal_hashes_and_exit_0(self):
        replay = os.path.join(self.dir, "l7_record.jsonl")
        with open(replay, "w", encoding="utf-8") as fh:        # polls only: the replay's plumbing, no registered capture
            for t in (1.0, 2.0, 3.0):
                fh.write(json.dumps({"poll": True, "rx": t, "suppressing": False, "banned": []}) + "\n")
        r, out = self.run_tool("--replay", replay)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("all score hashes equal across the four children: yes", r.stdout)
        with open(out, encoding="utf-8") as fh:
            rep = json.load(fh)
        self.assertEqual((rep["format"], rep["equal"], rep["differing"], len(rep["runs"])), (TB.FORMAT, True, [], 4))
        self.assertEqual([x["interpreter"] for x in rep["runs"]], ["a", "b", "a", "b"])
        for key in TB.SCORE_KEYS + TB.REPLAY_KEYS:
            self.assertEqual(len({x["scores"][key] for x in rep["runs"]}), 1, key)
        self.assertEqual(rep["runs"][0]["scores"]["replay_windows"], 0)
        self.assertEqual(rep["replay"]["sha256"], TB.file_sha256(replay))
        for x in rep["runs"]:
            self.assertEqual(list(x["anon_kB"]), list(TB.STAGES))
            self.assertTrue(all(v > 0 for v in x["anon_kB"].values()))

    def test_without_a_replay_the_replay_keys_are_absent(self):
        r, out = self.run_tool()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with open(out, encoding="utf-8") as fh:
            rep = json.load(fh)
        self.assertIsNone(rep["replay"])
        self.assertNotIn("replay_scores", rep["runs"][0]["scores"])

    def test_a_wrong_selection_digest_fails_the_children_with_exit_2(self):
        r = subprocess.run([sys.executable, "-I", TOOL, "--python-a", sys.executable, "--python-b", sys.executable,
                            "--selection", self.sel, "--selection-sha256", "0" * 64], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("sha256", r.stderr)


if __name__ == "__main__":
    unittest.main()
