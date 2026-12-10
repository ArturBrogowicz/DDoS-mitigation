"""eval/publish_campaign.py --tree: plain directory trees (no run, no provenance) are copied as they are into
results/<name>/<directory name>/, with SHA256SUMS and the size limits, and with no analysis. Everything here runs in
temporary directories; nothing needs root, a namespace or the network."""
import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "eval"))
import publish_campaign as PUB


def publish(repo, *argv):
    """main() as the command line runs it, with results/ under `repo`; returns what it printed."""
    out = io.StringIO()
    with mock.patch.object(PUB, "REPO", repo), mock.patch.object(sys, "argv", ["publish_campaign.py", *argv]), \
            contextlib.redirect_stdout(out):
        PUB.main()
    return out.getvalue()


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)


def sha256(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


class PlainTreeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = os.path.join(self.tmp.name, "repo")
        os.makedirs(os.path.join(self.repo, "results"))
        self.sel = os.path.join(self.tmp.name, "src", "sel_curve")
        self.score = os.path.join(self.tmp.name, "src", "score_curve")
        write(os.path.join(self.sel, "selection.json"), b'{"a": 1}\n')
        write(os.path.join(self.sel, "fits", "m0.pt"), bytes(range(256)) * 4)
        write(os.path.join(self.sel, "empty.log"), b"")
        write(os.path.join(self.score, "curve.json"), b'{"b": 2}\n')

    def refused(self, *argv):
        with self.assertRaises(SystemExit) as stop:
            publish(self.repo, *argv)
        return str(stop.exception)

    def entry(self, name="p3"):
        return os.path.join(self.repo, "results", name)

    def test_a_tree_is_copied_byte_for_byte_under_its_own_name(self):
        said = publish(self.repo, self.sel, "--name", "p3", "--tree")
        for rel in ("selection.json", os.path.join("fits", "m0.pt"), "empty.log"):
            self.assertEqual(sha256(os.path.join(self.sel, rel)), sha256(os.path.join(self.entry(), "sel_curve", rel)))
        self.assertIn("published 3 files", said)

    def test_the_checksums_verify_and_cover_every_file_but_themselves(self):
        publish(self.repo, self.sel, self.score, "--name", "p3", "--tree")
        with open(os.path.join(self.entry(), "SHA256SUMS"), encoding="utf-8") as fh:
            listed = dict((line.rstrip("\n").split("  ", 1)[1], line.split("  ", 1)[0]) for line in fh)
        self.assertEqual(sorted(listed), ["score_curve/curve.json", "sel_curve/empty.log", "sel_curve/fits/m0.pt",
                                          "sel_curve/selection.json"])
        for rel, digest in listed.items():
            self.assertEqual(sha256(os.path.join(self.entry(), rel)), digest)

    def test_several_trees_go_into_one_entry_and_nothing_else_is_written(self):
        publish(self.repo, self.sel, self.score, "--name", "p3", "--tree")
        self.assertEqual(sorted(os.listdir(self.entry())), ["SHA256SUMS", "score_curve", "sel_curve"])
        self.assertFalse(os.path.exists(os.path.join(self.entry(), "analysis")))
        self.assertEqual(os.listdir(os.path.join(self.repo, "results")), ["p3"])

    def test_a_symbolic_link_inside_a_tree_is_refused(self):
        os.symlink(os.path.join(self.sel, "selection.json"), os.path.join(self.sel, "fits", "link.json"))
        self.assertIn("symbolic links", self.refused(self.sel, "--name", "p3", "--tree"))
        self.assertFalse(os.path.exists(self.entry()))

    def test_an_existing_entry_is_kept_unless_forced(self):
        publish(self.repo, self.sel, "--name", "p3", "--tree")
        self.assertIn("exists", self.refused(self.sel, "--name", "p3", "--tree"))
        publish(self.repo, self.score, "--name", "p3", "--tree", "--force")
        self.assertEqual(sorted(os.listdir(self.entry())), ["SHA256SUMS", "score_curve"])

    def test_more_than_the_warning_size_is_published_with_a_warning(self):
        with mock.patch.object(PUB, "WARN_BYTES", 1000):
            said = publish(self.repo, self.sel, "--name", "p3", "--tree")
        self.assertIn("consider Git LFS", said)
        self.assertTrue(os.path.isdir(self.entry()))

    def test_more_than_the_size_limit_is_refused_and_removed_unless_forced(self):
        with mock.patch.object(PUB, "MAX_BYTES", 1000):
            self.assertIn("too large", self.refused(self.sel, "--name", "big", "--tree"))
            self.assertFalse(os.path.exists(self.entry("big")))
            publish(self.repo, self.sel, "--name", "big", "--tree", "--force")
        self.assertTrue(os.path.isdir(self.entry("big")))

    def test_the_flag_is_refused_with_further_paths_and_a_calibration(self):
        self.assertIn("--tree", self.refused(self.sel, "--name", "p3", "--tree", "--with", self.score))
        self.assertIn("--tree", self.refused(self.sel, "--name", "p3", "--tree", "--calibration", self.score))
        self.assertFalse(os.path.exists(self.entry()))

    def test_a_tree_needs_a_name_and_must_be_a_directory(self):
        self.assertIn("--name", self.refused(self.sel, "--tree"))
        self.assertIn("not a directory", self.refused(os.path.join(self.sel, "selection.json"), "--name", "p3", "--tree"))
        self.assertIn("not a directory", self.refused(os.path.join(self.tmp.name, "absent"), "--name", "p3", "--tree"))

    def test_names_that_would_collide_are_refused(self):
        other = os.path.join(self.tmp.name, "elsewhere", "sel_curve")
        write(os.path.join(other, "x"), b"x")
        self.assertIn("collide", self.refused(self.sel, other, "--name", "p3", "--tree"))

    def test_a_tree_with_runs_in_it_is_refused_not_published_without_analysis(self):
        for marker in ("provenance.json", "run.json", "plan.json", "FAILED"):
            run = os.path.join(self.tmp.name, "runs_" + marker.split(".")[0], "r1")
            write(os.path.join(run, marker), json.dumps({}).encode())
            said = self.refused(os.path.dirname(run), "--name", "p3", "--tree")
            self.assertIn(marker, said)
            self.assertIn("without --tree", said)
        self.assertFalse(os.path.exists(self.entry()))

    def test_without_the_flag_a_plain_tree_is_still_refused_as_before(self):
        self.assertIn("no runs (provenance.json)", self.refused(self.sel, "--name", "p3"))
        self.assertIn("several directories, --with and --calibration are for run-contract directories",
                      self.refused(self.sel, self.score, "--name", "p3"))


if __name__ == "__main__":
    unittest.main()
