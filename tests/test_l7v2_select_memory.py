"""Memory bound and reproducibility of the L7 v2 select and score steps. Tested: with V.INFER_CHUNK = 2048, the GRU scores of
5,000 random windows (view and request models), the fit's validation loss and the scores of an evaluation fixture of more
than two chunks equal the whole-set computation bitwise, and no forward pass sees more than one chunk; the initial weights
of each GRU come from the fit's own seed, so two runs in fresh processes (different PYTHONHASHSEED) write the same artifacts,
and the request GRU's artifacts do not depend on the other arms. Not tested: other chunk sizes or models.
Offline; synthetic fixtures; fits of one epoch on one thread."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import numpy as np

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "ml"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import train_l7v2 as V
from test_l7v2_train import population

import l7_features as F

N_WINDOWS = 5000          # more than two chunks


def _windows(n, t, c, seed):
    """Random window matrices (valid flag in column 0, the last rows valid) with alternating labels."""
    rng = np.random.default_rng(seed)
    out = []
    for i in range(n):
        X = rng.random((t, c), dtype=np.float32)
        X[:, 0] = 0.0
        X[t - 1 - int(rng.integers(0, t)):, 0] = 1.0
        X *= X[:, :1]
        out.append({"X": X, "y": i % 2})
    return out


def _spy_batches(model):
    """Record the batch size of every forward pass of `model`."""
    sizes = []
    model.register_forward_pre_hook(lambda _m, args: sizes.append(int(args[0].shape[0])))
    return sizes


class ChunkedInferenceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import torch

        from GRU_ML_model import GRUDDoSClassifier
        from l7_view_model import ViewGRU
        torch.set_num_threads(1)
        cols, ncol_req = len(F.TOKEN_COLUMNS), 23
        torch.manual_seed(0)
        cls.view = ViewGRU(cols, 32, 64, 2, 0.2).eval()
        cls.req = GRUDDoSClassifier(ncol_req, 64, 2, dropout_rate=0.2).eval()
        cls.vw = _windows(N_WINDOWS, 32, cols, 1)
        cls.rw = _windows(N_WINDOWS, 64, ncol_req, 2)
        cls.vmean, cls.vstd = (np.full(cols, 0.3, np.float32), np.full(cols, 0.9, np.float32))
        cls.rmean, cls.rstd = (np.full(ncol_req, 0.2, np.float32), np.full(ncol_req, 0.8, np.float32))

    @staticmethod
    def _unchunked(model, X, mean, std):
        import torch
        with torch.no_grad():
            return torch.sigmoid(model(torch.from_numpy(F.apply_scaling(np.asarray(X, np.float32), mean, std)))
                                 ).numpy().ravel()

    def test_view_scores_equal_the_unchunked_ones_in_bounded_passes(self):
        X = V._stack(self.vw)
        want = self._unchunked(self.view, X, self.vmean, self.vstd)
        sizes = _spy_batches(self.view)
        got = V.torch_scores(self.view, X, self.vmean, self.vstd)
        np.testing.assert_array_equal(got, want)
        self.assertEqual(got.dtype, want.dtype)
        self.assertLessEqual(max(sizes), V.INFER_CHUNK)
        self.assertEqual(sum(sizes), N_WINDOWS)

    def test_request_scores_equal_the_unchunked_ones_in_bounded_passes(self):
        X = V._stack(self.rw)
        want = self._unchunked(self.req, X, self.rmean, self.rstd)
        sizes = _spy_batches(self.req)
        got = V.torch_scores(self.req, X, self.rmean, self.rstd)
        np.testing.assert_array_equal(got, want)
        self.assertLessEqual(max(sizes), V.INFER_CHUNK)

    def test_the_validation_pass_of_the_fit_is_bounded_and_equals_the_unchunked_loss(self):
        import torch
        from torch import nn

        from l7_view_model import ViewGRU
        train, val = self.vw[:300], self.vw[:N_WINDOWS]
        torch.manual_seed(0)
        model = ViewGRU(len(F.TOKEN_COLUMNS), 8, 8, 1, 0.0)
        sizes = _spy_batches(model)
        model, loss = V.fit_torch(model, train, val, self.vmean, self.vstd, seed=0, epochs=1, lr=0.01, batch=64,
                                  threads=1)
        self.assertLessEqual(max(sizes), V.INFER_CHUNK)
        ytr = np.array([w["y"] for w in train], dtype=np.float32)
        pos_w = torch.tensor([(len(train) - ytr.sum()) / ytr.sum()])
        with torch.no_grad():
            logits = model(torch.from_numpy(F.apply_scaling(V._stack(val), self.vmean, self.vstd)))
            want = float(nn.BCEWithLogitsLoss(pos_weight=pos_w)(
                logits, torch.tensor([[float(w["y"])] for w in val])))
        self.assertEqual(loss, want)


class ScoreChunkTest(unittest.TestCase):
    def test_score_runs_every_arm_in_bounded_passes_with_the_unchunked_scores(self):
        import l7_scorer as S
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        out = os.path.join(d, "sel")
        sel, _sha = V.select(V.Split([population("t1", seed=1)]), V.Split([population("v1", seed=3)]), out, epochs=1,
                             threads=1, valid_for_claims=False, source="synthetic fixture", split_sha256="0" * 64)
        ev = V.Split([population("e1", seed=5, n_benign=120, n_bots=30, views=24)])
        self.assertGreater(len(ev.view), V.INFER_CHUNK)
        self.assertGreater(len(ev.req), V.INFER_CHUNK)
        calls, orig = [], S.L7Scorer.score

        def spy(scorer, batch):
            p = orig(scorer, batch)
            calls.append((len(batch), p))
            return p

        S.L7Scorer.score = spy
        try:
            V.score(ev, sel, os.path.join(out, "selection.json"), os.path.join(d, "eval"), threads=1)
        finally:
            S.L7Scorer.score = orig
        self.assertLessEqual(max(n for n, _p in calls), V.INFER_CHUNK)
        # the first arm scored is the view GRU: its chunks, joined, are the unchunked scores of the evaluation windows
        got, n = [], 0
        for size, p in calls:
            if n >= len(ev.view):
                break
            got.append(p)
            n += size
        self.assertEqual(n, len(ev.view))
        sc = S.L7Scorer.load(os.path.join(out, "view_gru"), level="view")
        np.testing.assert_array_equal(np.concatenate(got), orig(sc, V._stack(ev.view)))


SCRIPT = r'''
import hashlib, json, os, sys
repo, mode, out, seed = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
sys.path[:0] = [repo, os.path.join(repo, "ml"), os.path.join(repo, "tests")]
import train_l7v2 as V
import learning_curve as LC
from test_l7v2_train import population
inits, orig = [], V.fit_torch


def spy(model, *a, **k):
    h = hashlib.sha256()
    for name, t in model.state_dict().items():
        h.update(name.encode())
        h.update(t.numpy().tobytes())
    inits.append(h.hexdigest())
    return orig(model, *a, **k)


V.fit_torch = spy
kw = dict(threads=1, seed=seed, valid_for_claims=False, source="synthetic fixture", split_sha256="0" * 64)
if mode in ("select", "select_view_gru", "select_request_gru"):
    arms = {"select": V.PRE.ARMS, "select_view_gru": ("view_gru",), "select_request_gru": ("request_gru",)}[mode]
    V.select(V.Split([population("t1", seed=1)]), V.Split([population("v1", seed=3)]), out, epochs=1, arms=arms, **kw)
else:
    sets = {"train": V.Split([population("t1", seed=1), population("t2", seed=2)], request=False),
            "val": V.Split([population("v1", seed=3)], request=False)}
    LC.select_view(sets, out, fractions=[0.5, 1.0], draws=1, inits=1, full_inits=1, epochs=1, hidden=8, layers=1,
                   B=50, **kw)
print(json.dumps(inits))
'''


def _run(mode, out, seed=0, hashseed="1"):
    env = {**os.environ, "OMP_NUM_THREADS": "1", "MKL_NUM_THREADS": "1", "OPENBLAS_NUM_THREADS": "1",
           "PYTHONHASHSEED": hashseed}
    res = subprocess.run([sys.executable, "-B", "-c", SCRIPT, REPO, mode, out, str(seed)], capture_output=True,
                         text=True, env=env, cwd=REPO, check=False)
    if res.returncode:
        raise AssertionError(res.stderr[-2000:])
    return json.loads(res.stdout.strip().splitlines()[-1])


def _tree(path):
    """{relative path: sha256} of every file; selection.json is hashed without its wall-clock field."""
    out = {}
    for root, _dirs, files in os.walk(path):
        for name in files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, path)
            if rel == "selection.sha256":
                continue
            with open(full, "rb") as fh:
                data = fh.read()
            if rel == "selection.json":
                obj = json.loads(data)
                obj.pop("select_wall_s")
                data = json.dumps(obj, sort_keys=True).encode()
            out[rel] = hashlib.sha256(data).hexdigest()
    return out


class FreshProcessTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def test_two_selects_in_fresh_processes_write_the_same_artifacts(self):
        a, b = os.path.join(self.dir, "a"), os.path.join(self.dir, "b")
        inits_a, inits_b = _run("select", a, hashseed="1"), _run("select", b, hashseed="2")
        self.assertEqual(inits_a, inits_b)
        self.assertEqual(_tree(a), _tree(b))
        self.assertIn("view_gru/model.pth", _tree(a))

    def test_two_view_curve_selects_in_fresh_processes_write_the_same_artifacts(self):
        a, b = os.path.join(self.dir, "a"), os.path.join(self.dir, "b")
        inits_a, inits_b = _run("curve", a, hashseed="1"), _run("curve", b, hashseed="2")
        self.assertEqual(inits_a, inits_b)
        self.assertEqual(len(inits_a), 2)
        self.assertEqual(_tree(a), _tree(b))

    def test_the_request_gru_does_not_depend_on_the_other_arms(self):
        full, alone = os.path.join(self.dir, "full"), os.path.join(self.dir, "alone")
        _run("select", full)
        _run("select_request_gru", alone, hashseed="2")
        a, b = _tree(full), _tree(alone)
        for name in ("request_gru/model.pth", "request_gru/config.json"):
            self.assertEqual(a[name], b[name], name)

    def test_the_initial_view_gru_weights_follow_the_seed_and_nothing_else(self):
        first = _run("select_view_gru", os.path.join(self.dir, "a"), 3)
        again = _run("select_view_gru", os.path.join(self.dir, "b"), 3)
        other = _run("select_view_gru", os.path.join(self.dir, "c"), 4)
        self.assertEqual(len(first), 1)
        self.assertEqual(first, again)
        self.assertNotEqual(first, other)


if __name__ == "__main__":
    unittest.main()
