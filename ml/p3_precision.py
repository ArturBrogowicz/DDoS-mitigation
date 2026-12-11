#!/usr/bin/env python3
"""P3's precision check before the freeze (docs/P3_DATASET_DESIGN.md section 6.4, as docs/P3_PRECISION_DEPARTURE_2026-12.md
makes it operational; the constants are in ml/p3_precision_rule.json, the cap and the next seed in ml/p3_prereg.json).

From the 15 view-level GRU fits and the 15 HGB entries at the 100 % fraction of the frozen learning-curve selection, it
reads each fit's detections of the validation attack entities at the fit's own operating point, pairs the GRU and HGB fits
by initialisation index, estimates the intra-cluster correlation of the per-entity contrast over the validation captures
(one-way ANOVA, unequal cluster sizes), predicts the half-width of the recall contrast at 10 evaluation captures and
applies the registered count rule. Offline and CPU; no fit is made; no evaluation capture is an input or is opened:

    ./venv/bin/python -B ml/p3_precision.py --val V1 V2 V3 V4 --selection SEL/selection.json \
        --selection-sha256 <hash> --out OUT/precision.json

Exit 0: computed and written (canonical JSON, no timestamps). Exit 1: refused, nothing written. The output is written once:
an existing file is never overwritten."""
import argparse
import hashlib
import json
import math
import os
import sys
from fractions import Fraction

for _var in ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS"):
    os.environ.setdefault(_var, "2")

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import l7_disjoint
import learning_curve as LC
import p3_prereg
import train_l7v2 as V

import l7_dataset as D

RULE_PATH = os.path.join(HERE, "p3_precision_rule.json")
RULE_FORMAT = "p3-precision-rule/1"
FORMAT = "p3-precision/1"
DRAW = 0                      # the 100 % fraction has one draw (learning_curve.fit_plan)
DECIMALS = 10
CHECKED_RULES = ("1", "8", "10", "11", "14")     # l7_disjoint.check rules that bear on validation captures alone


class PrecisionError(RuntimeError):
    """An input is not the one the rule allows, or the design cannot be estimated: the tool refuses."""


# ───────────────────────────── the rule ─────────────────────────────

def load_rule(path=RULE_PATH, prereg=None):
    """(the decision file, its sha256, the pre-registration): the cap and the next seed are read from the latter."""
    with open(path, "rb") as fh:
        data = fh.read()
    rule = json.loads(data)
    if rule.get("format") != RULE_FORMAT:
        raise PrecisionError(f"{path} is not a {RULE_FORMAT} file")
    return rule, hashlib.sha256(data).hexdigest(), prereg or p3_prereg.load()


# ───────────────────────────── the estimator and the formula (items 3-6 of the note) ─────────────────────────────

def icc_anova(clusters):
    """One-way ANOVA intra-cluster correlation of the per-entity values `clusters` (a list of lists, one per capture), for
    unequal cluster sizes; exact rational arithmetic, floats on return. rho is truncated to [0, 1] and is 0 when its
    denominator is 0; rho_untruncated is None then."""
    k = len(clusters)
    if k < 2 or any(len(c) == 0 for c in clusters):
        raise PrecisionError(f"the intra-cluster correlation needs at least two clusters, none empty (got {k}; item 4)")
    ys = [[Fraction(y) for y in c] for c in clusters]
    n = [len(c) for c in ys]
    total = sum(n)
    if total <= k:
        raise PrecisionError(f"the intra-cluster correlation needs more entities than clusters ({total} <= {k}; item 4)")
    means = [sum(c) / len(c) for c in ys]
    ybar = sum(sum(c) for c in ys) / total
    msb = sum(nj * (mj - ybar) ** 2 for nj, mj in zip(n, means, strict=True)) / (k - 1)
    msw = sum((y - mj) ** 2 for c, mj in zip(ys, means, strict=True) for y in c) / (total - k)
    n0 = (total - Fraction(sum(nj * nj for nj in n), total)) / (k - 1)
    denom = msb + (n0 - 1) * msw
    raw = None if denom == 0 else (msb - msw) / denom
    rho = Fraction(0) if raw is None else min(Fraction(1), max(Fraction(0), raw))
    s2 = sum((y - ybar) ** 2 for c in ys for y in c) / (total - 1)
    return {"k": k, "N": total, "n_j": n, "cluster_means": [float(m) for m in means], "ybar": float(ybar),
            "MSB": float(msb), "MSW": float(msw), "n0": float(n0), "rho": float(rho),
            "rho_untruncated": None if raw is None else float(raw), "s2": float(s2)}


def predict(rule, icc, fit_means):
    """The Kish design effect, the fit component and the predicted half-width (percentage points) at the rule's
    number of evaluation captures; n_fits is the number of fits given."""
    p = rule["prediction"]
    m, captures, z = p["attack_entities_per_eval_capture"], p["eval_captures"], p["z"]
    if not fit_means:
        raise PrecisionError("no fit: the fit component needs at least one fit (item 5)")
    deff = 1 + (m - 1) * icc["rho"]
    v_fit = math.fsum((d - icc["ybar"]) ** 2 for d in fit_means) / len(fit_means) ** 2
    hw = 100 * z * math.sqrt(icc["s2"] * deff / (captures * m) + v_fit)
    return {"m": m, "eval_captures": captures, "z": z, "n_fits": len(fit_means), "deff": deff, "v_fit": v_fit,
            "hw_pred_pp": hw}


def extension(hw_pred_pp, rule, prereg):
    """The count and the added seeds from hw_pred as written in the output: strictly above the threshold the count is
    min(cap, ceil(base * (hw / reference) ** 2)), else base; the seeds continue next_seed."""
    d, ext = rule["decision_rule"], prereg["eval_extension"]
    base = d["base"]
    if hw_pred_pp > d["extend_when_hw_pred_pp_above"]:
        n_eval = min(ext["max_eval_captures"], math.ceil(base * (hw_pred_pp / d["reference_pp"]) ** 2))
    else:
        n_eval = base
    return {"n_eval": n_eval, "added_seeds": list(range(ext["next_seed"], ext["next_seed"] + n_eval - base))}


def _round(obj):
    if isinstance(obj, float):
        return round(obj, DECIMALS)
    if isinstance(obj, dict):
        return {k: _round(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_round(v) for v in obj]
    return obj


def from_indicators(clusters, fit_means, rule, prereg):
    """Everything the output holds that follows from y(e) (per capture) and D(i): the estimator, the formula and the
    rule, floats rounded as written; the threshold and the rounding up act on the rounded hw_pred."""
    icc = icc_anova(clusters)
    pred = predict(rule, icc, fit_means)
    out = _round({**icc, **pred, "fit_means": list(fit_means)})
    out.update(extension(out["hw_pred_pp"], rule, prereg))
    return out


# ───────────────────────────── the inputs (item 2) ─────────────────────────────

def _manifests(val_dirs):
    out = []
    for d in val_dirs:
        m, err = l7_disjoint.load_manifest(d)
        if m is None:
            raise PrecisionError(f"refusing to read {d}: {err} (item 2)")
        out.append(m)
    return out


def check_val(val_dirs, split_path, selection_path, rule, prereg):
    """The captures must be exactly the validation captures of the split file beside the selection (capture ids and
    manifest hashes), seeds of the registered validation list, and pass the disjointness checker's rules 1, 8, 10, 11
    and 14. Returns the capture ids."""
    ms = _manifests(val_dirs)
    try:
        with open(split_path, encoding="utf-8") as fh:
            rec = json.load(fh)
    except (OSError, ValueError) as exc:
        raise PrecisionError(f"no readable split file beside the selection: {exc} (item 2)") from exc
    want = sorted((cid, c["manifest_sha256"]) for cid, c in rec.get("captures", {}).items() if c["split"] == "val")
    got = sorted((m["capture_id"], m["manifest_sha256"]) for m in ms)
    if got != want:
        raise PrecisionError(f"the validation captures {got} are not split.json's {want} (item 2)")
    seeds = sorted(m["seed"] for m in ms)
    if seeds != sorted(rule["data"]["seeds"]) or not set(seeds) <= set(p3_prereg.seeds_for("val", prereg)):
        raise PrecisionError(f"the validation seeds {seeds} are not the registered {rule['data']['seeds']} (item 2)")
    fails = [f for f in l7_disjoint.check({"val": list(val_dirs)}, prereg=prereg, split_file=split_path,
                                          selection_file=selection_path) if f.split(" ", 1)[0] in CHECKED_RULES]
    if fails:
        raise PrecisionError("the validation captures are not shown valid (item 2):\n  " + "\n  ".join(fails))
    return sorted(m["capture_id"] for m in ms)


def contrast_fits(sel, rule):
    """{model: {init: fit entry}} of the two models of the contrast at its fraction, draw 0, inits 0 to fits - 1."""
    c = rule["contrast"]
    out = {}
    for model in (c["model_a"], c["model_b"]):
        rows = [f for f in sel["fits"] if f["model"] == model and f["fraction"] == c["fraction"] and f["draw"] == DRAW]
        inits = sorted(f["init"] for f in rows)
        if inits != list(range(c["fits"])):
            raise PrecisionError(f"the selection needs {c['fits']} {model} fits at fraction {c['fraction']}, draw {DRAW}, "
                                 f"inits 0-{c['fits'] - 1}; it has inits {inits} (item 2)")
        out[model] = {f["init"]: f for f in rows}
    return out


def read_inputs(val_dirs, selection_path, selection_sha256, rule, prereg):
    """(selection, its directory, split path, capture ids, the contrast fits) after every refusal of item 2."""
    try:
        sel = LC.load_selection(selection_path, selection_sha256)
    except LC.SelectionError as exc:
        raise PrecisionError(f"{exc} (item 2)") from exc
    if sel.get("level") != rule["contrast"]["level"]:
        raise PrecisionError(f"the selection's level is {sel.get('level')!r}, not {rule['contrast']['level']!r} (item 2)")
    if sel.get("valid_for_claims") is not True:
        raise PrecisionError("the selection is not valid_for_claims (item 2)")
    base = os.path.dirname(os.path.abspath(selection_path))
    split_path = os.path.join(base, "split.json")
    ids = check_val(val_dirs, split_path, selection_path, rule, prereg)
    return sel, base, split_path, ids, contrast_fits(sel, rule)


# ───────────────────────────── the detections (items 1 and 3) ─────────────────────────────

def detections(fits, base, val, rule, threads=2):
    """{(model, init): [0/1 per sorted validation attack entity]}: the fit's frozen operating point applied to the
    validation windows by train_l7v2.at_point, as learning_curve.score_view applies it; no operating point, nothing
    caught."""
    import torch
    torch.set_num_threads(threads)
    c = rule["contrast"]
    chosen = [fits[m][i] for m in (c["model_a"], c["model_b"]) for i in sorted(fits[m])]
    models = LC._load_models({"fits": chosen}, base)
    entities = sorted(val.attack)
    X = V._stack(val.view)
    summaries, cache, out = None, {}, {}
    for model in (c["model_a"], c["model_b"]):
        for i in sorted(fits[model]):
            fit = fits[model][i]
            caught = {}
            if fit["operating_point"] is not None:
                art = fit["artifact"]
                if art not in cache:
                    kind, mdl, mean, std = models[art]
                    if kind == "gru":
                        cache[art] = V.torch_scores(mdl, X, mean, std)
                    else:
                        if summaries is None:
                            summaries = V.summaries(X)
                        cache[art] = mdl.predict_proba(summaries)[:, 1] if len(summaries) else np.zeros(0)
                caught = V.at_point(val.view, cache[art], val, fit["operating_point"]).get("_caught", {})
            out[(model, i)] = [1 if e in caught else 0 for e in entities]
    return entities, out


def indicators(entities, det, rule, ids):
    """(y(e) per capture in `ids` order, D(i) per initialisation) from the paired detections (item 3)."""
    c = rule["contrast"]
    n_fits = c["fits"]
    d = [[a - b for a, b in zip(det[(c["model_a"], i)], det[(c["model_b"], i)], strict=True)] for i in range(n_fits)]
    by_cap = {cap: [] for cap in ids}
    for j, e in enumerate(entities):
        cap = e.split("|", 1)[0]
        if cap not in by_cap:
            raise PrecisionError(f"the attack entity {e} belongs to no validation capture {ids} (item 4)")
        by_cap[cap].append(Fraction(sum(d[i][j] for i in range(n_fits)), n_fits))
    if not entities:
        raise PrecisionError("the validation captures hold no attack entity (item 1)")
    fit_means = [float(Fraction(sum(row), len(entities))) for row in d]
    return [by_cap[cap] for cap in ids], fit_means


def compute(val_dirs, selection_path, selection_sha256, *, threads=2):
    """The content of precision.json; raises PrecisionError on a refusal."""
    rule, rule_sha, prereg = load_rule()
    sel, base, split_path, ids, fits = read_inputs(val_dirs, selection_path, selection_sha256, rule, prereg)
    val = LC.view_sets([], list(val_dirs), [])["val"]
    entities, det = detections(fits, base, val, rule, threads)
    clusters, fit_means = indicators(entities, det, rule, ids)
    out = from_indicators(clusters, fit_means, rule, prereg)
    out.update(format=FORMAT, captures=ids, selection_sha256=selection_sha256,
               split_sha256=LC._sha_file(split_path), rule_sha256=rule_sha)
    return out


# ───────────────────────────── command line ─────────────────────────────

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--val", nargs="+", required=True, help="the validation captures (seeds 2001-2004), nothing else")
    ap.add_argument("--selection", required=True, help="the frozen learning-curve selection.json (view level)")
    ap.add_argument("--selection-sha256", required=True, help="the sha256 recorded for that file when it was frozen")
    ap.add_argument("--out", required=True, help="precision.json, written once")
    ap.add_argument("--threads", type=int, default=2)
    args = ap.parse_args(argv)
    try:
        if os.path.exists(args.out):
            raise PrecisionError(f"{args.out} exists: the check is computed once and never recomputed (item 6)")
        res = compute(args.val, args.selection, args.selection_sha256, threads=args.threads)
    except PrecisionError as exc:
        print(f"refusing: {exc}", file=sys.stderr)
        return 1
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    tmp = args.out + ".partial"
    with open(tmp, "wb") as fh:
        fh.write(D.canonical_json(res) + b"\n")
    os.replace(tmp, args.out)
    print(f"precision: rho={res['rho']} deff={res['deff']} hw_pred_pp={res['hw_pred_pp']} n_eval={res['n_eval']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
