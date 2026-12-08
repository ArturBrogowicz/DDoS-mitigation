"""P3's precision check (docs/P3_PRECISION_DEPARTURE_2026-12.md): the fixture table of the estimator and the formula, the
decision threshold, the decision file's pin, and the tool on fake captures and fake selections (pairing by initialisation
index, the refusals, no evaluation file opened, byte-identical output). Offline, CPU, temporary directories."""
import builtins
import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import p3_fixtures as FX

sys.path.insert(0, os.path.join(FX.REPO, "ml"))
import l7_disjoint
import learning_curve as LC
import p3_precision as PP
import p3_prereg

import l7_dataset as D

RULE_PATH = os.path.join(FX.REPO, "ml", "p3_precision_rule.json")
NOTE_PATH = os.path.join(FX.REPO, "docs", "P3_PRECISION_DEPARTURE_2026-12.md")
# sha256 of ml/p3_precision_rule.json as committed with the departure note; a changed rule is a changed record
RULE_SHA256 = "f3d5deae3fce7157dc4532c05559d874a41318e2b1e963e1ceda9e19ec617748"
PREREG = p3_prereg.load()


def read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


RULE = read_json(RULE_PATH) if os.path.exists(RULE_PATH) else None

# (name, clusters of y(e), D(i), expected); the values are the formulas of the note at m = 210 and 10 captures
CASES = [
    ("full clustering", [[1, 1, 1], [0, 0, 0]], [0.5, 0.5],
     dict(k=2, N=6, ybar=0.5, MSB=1.5, MSW=0.0, n0=3.0, rho=1.0, s2=0.3, deff=210.0, v_fit=0.0, hw_pred_pp=33.9482,
          n_eval=20)),
    ("no clustering", [[1, 0, 1, 0], [1, 0, 1, 0]], [0.5, 0.5],
     dict(k=2, N=8, ybar=0.5, MSB=0.0, MSW=1 / 3, n0=4.0, rho=0.0, s2=2 / 7, deff=1.0, v_fit=0.0, hw_pred_pp=2.2862,
          n_eval=10)),
    ("unequal sizes", [[1, 1], [0, 0, 1, 0]], [0.4, 0.6],
     dict(k=2, N=6, ybar=0.5, MSB=0.75, MSW=0.1875, n0=2.666667, rho=0.529412, s2=0.3, deff=111.6471, v_fit=0.005,
          hw_pred_pp=28.369, n_eval=20)),
    ("negative estimate", [[1, 0], [0, 1]], [0.5],
     dict(k=2, N=4, ybar=0.5, MSB=0.0, MSW=0.5, n0=2.0, rho=0.0, deff=1.0, v_fit=0.0, hw_pred_pp=2.4694, n_eval=10)),
    ("zero variance", [[0, 0], [0, 0]], [0, 0],
     dict(k=2, N=4, ybar=0.0, MSB=0.0, MSW=0.0, rho=0.0, s2=0.0, deff=1.0, v_fit=0.0, hw_pred_pp=0.0, n_eval=10)),
    ("fit component", [[1, 0, 1, 0], [1, 0, 1, 0]], [0.25, 0.75],
     dict(rho=0.0, deff=1.0, v_fit=0.03125, hw_pred_pp=34.7236, n_eval=20)),
]
DELTA = {"hw_pred_pp": 6e-4, "deff": 1e-3}


class FixtureTableTest(unittest.TestCase):
    def test_the_fixture_table(self):
        for name, clusters, fits, want in CASES:
            with self.subTest(name):
                got = PP.from_indicators(clusters, fits, RULE, PREREG)
                for key, value in want.items():
                    if key in ("k", "N", "n_eval"):
                        self.assertEqual(got[key], value, key)
                    else:
                        self.assertAlmostEqual(got[key], value, delta=DELTA.get(key, 1e-6), msg=key)

    def test_the_negative_estimate_is_reported_before_and_after_truncation(self):
        got = PP.from_indicators([[1, 0], [0, 1]], [0.5], RULE, PREREG)
        self.assertAlmostEqual(got["rho_untruncated"], -1.0, places=9)
        self.assertEqual(got["rho"], 0.0)
        self.assertIsNone(PP.from_indicators([[0, 0], [0, 0]], [0, 0], RULE, PREREG)["rho_untruncated"])

    def test_the_cluster_summary(self):
        got = PP.from_indicators([[1, 1], [0, 0, 1, 0]], [0.4, 0.6], RULE, PREREG)
        self.assertEqual(got["n_j"], [2, 4])
        self.assertEqual(got["cluster_means"], [1.0, 0.25])

    def test_the_fit_component_divides_by_the_number_of_fits_given(self):
        two = PP.predict(RULE, PP.icc_anova([[1, 0, 1, 0], [1, 0, 1, 0]]), [0.25, 0.75])
        four = PP.predict(RULE, PP.icc_anova([[1, 0, 1, 0], [1, 0, 1, 0]]), [0.25, 0.75, 0.25, 0.75])
        self.assertAlmostEqual(two["v_fit"], 0.125 / 4)
        self.assertAlmostEqual(four["v_fit"], 0.25 / 16)

    def test_a_design_that_cannot_be_estimated_is_refused(self):
        for clusters in ([[1, 0, 1]], [[1], [0]], [[1, 0], []]):
            with self.subTest(clusters), self.assertRaises(PP.PrecisionError):
                PP.icc_anova(clusters)


class ThresholdTest(unittest.TestCase):
    def test_strictly_above_ten_points_extends(self):
        for hw, n_eval, seeds in ((9.99, 10, []), (10.0, 10, []), (10.01, 16, list(range(3211, 3217))),
                                  (12, 20, list(range(3211, 3221)))):
            with self.subTest(hw=hw):
                got = PP.extension(hw, RULE, PREREG)
                self.assertEqual((got["n_eval"], got["added_seeds"]), (n_eval, seeds))

    def test_the_cap_and_the_next_seed_are_read_from_the_registration(self):
        pre = json.loads(json.dumps(PREREG))
        pre["eval_extension"].update(next_seed=4000, max_eval_captures=12)
        got = PP.extension(12, RULE, pre)
        self.assertEqual((got["n_eval"], got["added_seeds"]), (12, [4000, 4001]))
        pre["eval_extension"]["max_eval_captures"] = 30
        self.assertEqual(PP.extension(10.01, RULE, pre)["added_seeds"], [4000, 4001, 4002, 4003, 4004, 4005])

    def test_the_registration_is_what_the_note_quotes(self):
        ext = PREREG["eval_extension"]
        self.assertEqual((ext["next_seed"], ext["max_eval_captures"]), (3211, 20))
        self.assertEqual(PREREG["seeds"]["p3_val"], [2001, 2002, 2003, 2004])


class DecisionFileTest(unittest.TestCase):
    def test_the_file_is_pinned(self):
        self.assertEqual(hashlib.sha256(read_bytes(RULE_PATH)).hexdigest(), RULE_SHA256)
        self.assertEqual(PP.load_rule()[1], RULE_SHA256)

    def test_its_constants_are_the_notes(self):
        note = read_bytes(NOTE_PATH).decode("utf-8")
        p, d, c = RULE["prediction"], RULE["decision_rule"], RULE["contrast"]
        self.assertEqual(RULE["format"], "p3-precision-rule/1")
        self.assertEqual((p["eval_captures"], p["attack_entities_per_eval_capture"], p["z"]), (10, 210, 1.96))
        self.assertEqual((d["base"], d["reference_pp"], d["extend_when_hw_pred_pp_above"]), (10, 8.0, 10.0))
        self.assertEqual((c["model_a"], c["model_b"], c["fraction"], c["fits"], c["level"]), ("gru", "hgb", 1.0, 15, "view"))
        self.assertEqual(RULE["data"]["seeds"], [2001, 2002, 2003, 2004])
        for text in ("m = 210", "deff = 1 + (m − 1) ρ", "hw_pred = 100 × 1.96 × sqrt( s² × deff / (10 × m) + v_fit )",
                     "/ 15²", "k = 4", "if hw_pred ≤ 10, n_eval = 10", "min(20, ceil(10 × (hw_pred / 8)²))",
                     "seeds 2001-2004", "3211, 3212"):
            self.assertIn(text, note)
        self.assertIn("2026-12-08 at 21:36 UTC", note)
        self.assertIn("2026-12-08 at 21:49 UTC", note)
        self.assertIn("21:36 UTC", RULE["decision"])
        self.assertEqual(RULE["approved"], "text of the departure note approved 2026-12-08 21:49 UTC")
        self.assertEqual(RULE["note"], "docs/P3_PRECISION_DEPARTURE_2026-12.md")

    def test_the_cap_and_the_next_seed_are_not_copied_into_it(self):
        def keys(obj):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    yield k
                    yield from keys(v)
            elif isinstance(obj, list):
                for v in obj:
                    yield from keys(v)
        self.assertFalse({"max_eval_captures", "next_seed", "cap"} & set(keys(RULE)))
        self.assertIn("ml/p3_prereg.json eval_extension", RULE["decision_rule"]["cap_and_next_seed"])


VERSION = "2026-12-t1"
SEEDS = (2001, 2002, 2003, 2004)
PER_CAP = 3
BENIGN = "s2001|b0"
OP = {"threshold": 0.5, "consecutive": 1, "grid_index": 0}


class FakeModel:
    def __init__(self, scores):
        self.scores = np.asarray(scores, dtype=np.float64)

    def predict_proba(self, _summaries):
        return np.column_stack([1 - self.scores, self.scores])


class ToolTest(unittest.TestCase):
    """The tool on fixture manifests and selections; the windows, the models and their scores are fakes (the fits are
    not repeated here), the operating point and the entity assessment are the real ones."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="p3prec_")
        self.addCleanup(shutil.rmtree, self.root, True)
        vdir = os.path.join(self.root, VERSION)
        self.val = [FX.capture(vdir, VERSION, s, "val", FX.entities(VERSION, s))[0] for s in SEEDS]
        self.train = [FX.capture(vdir, VERSION, 1001, "train", FX.entities(VERSION, 1001))[0]]
        self.eval = [FX.capture(vdir, VERSION, 3201, "eval", FX.entities(VERSION, 3201), started="2026-11-03T10:00:00Z",
                                ended="2026-11-03T10:17:00Z")[0]]
        self.ents = sorted(f"s{s}|a{j}" for s in SEEDS for j in range(PER_CAP))
        self.n = len(self.ents)
        self.view_calls = []
        self.gru_scores, self.hgb_scores = {}, None

    # ── fixtures ──
    def scores(self, caught):
        return [0.9 if i in caught else 0.1 for i in range(self.n)] + [0.1]

    def split(self):
        wins = [{"X": np.zeros((1, 1), np.float32), "ip": e, "key": e, "capture": e.split("|")[0], "t": 10.0, "n": 1}
                for e in self.ents + [BENIGN]]
        return SimpleNamespace(view=wins, attack=set(self.ents), units={BENIGN: 1},
                               first={e: 1.0 for e in self.ents + [BENIGN]})

    def build(self, name="sel", *, gru=None, hgb=(), gru_ops=None, hgb_ops=None, mutate=None):
        """A selection of 15 GRU and 15 HGB entries at fraction 1.0 (the GRU entries listed from init 14 down), with
        noise entries the tool must ignore. gru: {init: caught entity indices}; hgb: caught indices of the one shared
        HGB artifact; *_ops: {init: operating point or None}, default OP."""
        d = os.path.join(self.root, name)
        os.makedirs(os.path.join(d, "fits"))
        splits = {"train": self.train, "val": self.val, "eval": self.eval}
        split_sha = l7_disjoint.write_split(os.path.join(d, "split.json"), splits)
        gru, gru_ops, hgb_ops = gru or {}, gru_ops or {}, hgb_ops or {}

        def art(rel, text):
            with open(os.path.join(d, rel), "w", encoding="utf-8") as fh:
                fh.write(text)
            return rel, hashlib.sha256(text.encode()).hexdigest()

        def fit(model, fraction, i, draw, rel, text, op):
            a, sha = art(rel, text)
            return {"model": model, "fraction": fraction, "draw": draw, "init": i, "artifact": a,
                    "artifact_sha256": sha, "operating_point": op}
        fits = []
        for i in range(14, -1, -1):
            self.gru_scores[i] = self.scores(gru.get(i, set()))
            fits.append(fit("gru", 1.0, i, 0, f"fits/gru_f1.0_d0_i{i}.pt", f"gru:{i}", gru_ops.get(i, OP)))
        self.hgb_scores = self.scores(hgb)
        for i in range(15):
            fits.append(fit("hgb", 1.0, i, 0, "fits/hgb_f1.0_d0.pkl", "hgb:0", hgb_ops.get(i, OP)))
        fits += [fit("lr", 1.0, 0, 0, "fits/lr_f1.0_d0.pkl", "lr:0", OP),
                 fit("gru", 0.5, 0, 0, "fits/gru_f0.5_d0_i0.pt", "gru:0", OP),
                 fit("hgb", 1.0, 0, 1, "fits/hgb_f1.0_d1.pkl", "hgb:1", OP)]
        sel = {"format": LC.SEL_FORMAT, "level": "view", "valid_for_claims": True, "source": "fixture",
               "split_sha256": split_sha, "fits": fits}
        if mutate:
            mutate(sel, d)
        data = D.canonical_json(sel) + b"\n"
        path = os.path.join(d, "selection.json")
        with open(path, "wb") as fh:
            fh.write(data)
        return SimpleNamespace(path=path, sha=hashlib.sha256(data).hexdigest(), dir=d)

    def view_sets(self, train, val, evl):
        self.view_calls.append((list(train), list(val), list(evl)))
        return {"val": self.split()}

    def load_models(self, sel, base):
        out = {}
        for art in sorted({f["artifact"] for f in sel["fits"]}):
            with open(os.path.join(base, art), encoding="utf-8") as fh:
                kind, idx = fh.read().split(":")
            self.assertIn((kind, idx) if kind == "hgb" else kind, (("hgb", "0"), "gru"), f"{art} was loaded")
            out[art] = ("gru", FakeModel(self.gru_scores[int(idx)]), np.zeros(1), np.ones(1)) if kind == "gru" \
                else ("tab", FakeModel(self.hgb_scores), None, None)
        return out

    @contextlib.contextmanager
    def patched(self):
        with mock.patch.object(LC, "view_sets", self.view_sets), \
                mock.patch.object(LC, "_load_models", self.load_models), \
                mock.patch.object(PP.V, "torch_scores", lambda model, X, mean, std: model.scores), \
                mock.patch.object(PP.V, "summaries", lambda X: np.asarray(X).reshape(len(X), -1)):
            yield

    def run_tool(self, sel, *, val=None, out=None, sha=None):
        out = out or os.path.join(self.root, "out", "precision.json")
        argv = ["--val", *(self.val if val is None else val), "--selection", sel.path,
                "--selection-sha256", sha or sel.sha, "--out", out, "--threads", "1"]
        so, se = io.StringIO(), io.StringIO()
        with self.patched(), contextlib.redirect_stdout(so), contextlib.redirect_stderr(se):
            code = PP.main(argv)
        return code, so.getvalue(), se.getvalue(), out

    def computed(self, sel):
        code, so, se, out = self.run_tool(sel, out=os.path.join(self.root, f"out_{os.path.basename(sel.dir)}", "p.json"))
        self.assertEqual(code, 0, se)
        return read_json(out), so

    # ── tests ──
    def test_the_fits_are_paired_by_initialisation_index(self):
        first = set(range(6))
        sel = self.build(gru={0: first}, hgb=first)               # init 0 agrees with HGB, the others catch nothing
        res, line = self.computed(sel)
        self.assertEqual(res["n_fits"], 15)
        self.assertEqual(res["fit_means"], [0.0] + [-0.5] * 14)
        self.assertAlmostEqual(res["ybar"], -7 / 15, places=9)
        self.assertAlmostEqual(sum(res["fit_means"]) / 15, res["ybar"], places=9)
        self.assertEqual((res["k"], res["N"], res["n_j"]), (4, 12, [3, 3, 3, 3]))
        self.assertEqual(res["captures"], [f"s{s}" for s in SEEDS])
        self.assertEqual(self.view_calls, [([], self.val, [])])
        self.assertTrue(line.startswith("precision: rho="))

    def test_the_hgb_entries_are_taken_one_per_index_with_their_own_operating_point(self):
        sel = self.build(hgb=set(range(6)), hgb_ops={i: {**OP, "threshold": 0.99} for i in range(15) if i != 3})
        res, _ = self.computed(sel)
        self.assertEqual(res["fit_means"], [0.0] * 3 + [-0.5] + [0.0] * 11)

    def test_a_fit_without_an_operating_point_detects_nothing(self):
        every = set(range(self.n))
        res, _ = self.computed(self.build("a", gru={2: every}, gru_ops={2: None}))
        self.assertEqual(res["fit_means"], [0.0] * 15)
        res, _ = self.computed(self.build("b", gru={2: every}))
        self.assertEqual(res["fit_means"], [0.0, 0.0, 1.0] + [0.0] * 12)

    def test_the_decision_follows_the_clustering(self):
        every = set(range(6))                                     # the first two captures are caught, the others not
        sel = self.build(gru={i: every for i in range(15)})
        res, line = self.computed(sel)
        self.assertEqual((res["rho"], res["deff"], res["n_eval"]), (1.0, 210.0, 20))
        self.assertEqual(res["added_seeds"], list(range(3211, 3221)))
        self.assertAlmostEqual(res["hw_pred_pp"], 196 * (12 * 0.25 / 11 * 210 / 2100) ** 0.5, places=8)
        self.assertIn("n_eval=20", line)
        self.assertEqual(res["m"], 210)
        self.assertEqual(res["selection_sha256"], sel.sha)
        self.assertEqual(res["rule_sha256"], PP.load_rule()[1])
        self.assertEqual(res["split_sha256"], hashlib.sha256(read_bytes(os.path.join(sel.dir, "split.json"))).hexdigest())

    def test_refusals_name_the_rule_and_write_nothing(self):
        def level(sel, _d):
            sel["level"] = "request"

        def claims(sel, _d):
            sel["valid_for_claims"] = False

        def fewer(sel, _d):
            sel["fits"] = [f for f in sel["fits"] if not (f["model"] == "gru" and f["init"] == 7 and f["fraction"] == 1.0
                                                          and f["draw"] == 0)]

        def fewer_hgb(sel, _d):
            sel["fits"] = [f for f in sel["fits"] if not (f["model"] == "hgb" and f["init"] == 14 and f["draw"] == 0)]

        def artifact(sel, d):
            with open(os.path.join(d, "fits", "hgb_f1.0_d0.pkl"), "ab") as fh:
                fh.write(b"x")

        def split_file(sel, d):
            with open(os.path.join(d, "split.json"), "ab") as fh:
                fh.write(b" ")
        cases = [("level", level, "view"), ("claims", claims, "valid_for_claims"), ("fewer", fewer, "15"),
                 ("fewer_hgb", fewer_hgb, "15"), ("artifact", artifact, "artifact"), ("split_file", split_file, "10 ")]
        for name, mutate, word in cases:
            with self.subTest(name):
                sel = self.build(name, mutate=mutate)
                code, so, se, out = self.run_tool(sel)
                self.assertEqual((code, so), (1, ""), se)
                self.assertIn("refusing", se)
                self.assertIn(word, se)
                self.assertFalse(os.path.exists(out) or os.path.exists(os.path.dirname(out)))

    def test_refusals_of_the_inputs(self):
        sel = self.build()
        for name, kw, word in (("sha256", {"sha": "f" * 64}, "sha256"),
                               ("evaluation capture as validation", {"val": [*self.val[:3], *self.eval]}, "val"),
                               ("three captures", {"val": self.val[:3]}, "split.json"),
                               ("a training capture", {"val": [*self.val[:3], *self.train]}, "val")):
            with self.subTest(name):
                code, so, se, out = self.run_tool(sel, **kw)
                self.assertEqual((code, so), (1, ""), se)
                self.assertIn("refusing", se)
                self.assertIn(word, se)
                self.assertFalse(os.path.exists(out))
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            PP.main(["--val", *self.val, "--selection", sel.path, "--out", os.path.join(self.root, "o.json")])

    def test_an_existing_output_is_never_overwritten(self):
        sel = self.build()
        code, _so, se, out = self.run_tool(sel)
        self.assertEqual(code, 0, se)
        before = read_bytes(out)
        code, _so, se, _out = self.run_tool(sel, out=out)
        self.assertEqual(code, 1)
        self.assertIn("refusing", se)
        self.assertEqual(read_bytes(out), before)

    def test_no_evaluation_or_training_file_is_opened(self):
        sel = self.build(gru={0: {0, 1}}, hgb={0})
        real, seen = builtins.open, []

        def spy(file, *a, **kw):
            seen.append(os.path.abspath(os.fspath(file)))
            return real(file, *a, **kw)
        with mock.patch("builtins.open", spy):
            code, _so, se, _out = self.run_tool(sel)
        self.assertEqual(code, 0, se)
        self.assertTrue(any(p.startswith(os.path.abspath(self.val[0])) for p in seen))
        for d in (*self.eval, *self.train):
            self.assertFalse([p for p in seen if p.startswith(os.path.abspath(d))], d)

    def test_two_runs_are_byte_identical_and_canonical(self):
        sel = self.build(gru={0: {0, 3, 7}, 5: {1, 2}}, hgb={0, 1, 2, 9})
        outs = [os.path.join(self.root, f"o{i}", "precision.json") for i in (1, 2)]
        for out in outs:
            code, _so, se, _ = self.run_tool(sel, out=out)
            self.assertEqual(code, 0, se)
        a, b = (read_bytes(o) for o in outs)
        self.assertEqual(a, b)
        res = json.loads(a)
        self.assertEqual(a, D.canonical_json(res) + b"\n")
        for value in res.values():
            for x in value if isinstance(value, list) else [value]:
                if isinstance(x, float):
                    self.assertEqual(x, round(x, 10))
        self.assertFalse([k for k in res if "time" in k or "date" in k])
        self.assertFalse(os.path.exists(outs[0] + ".partial"))


if __name__ == "__main__":
    unittest.main()
