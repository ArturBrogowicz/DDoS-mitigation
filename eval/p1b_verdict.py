#!/usr/bin/env python3
"""The reader of P1b (the registration's sections 7 and 10): the campaign reader of P1 (eval/p1_analysis.py) through private copies of the modules
involved, with exactly two things replaced.

  * the limit of the budget step: the verdict reads 5 % of the legitimate users, not 1 % (ml/l7v2_verdict.py `_meets` reads
    ml/l7v2_model_prereg.json selection.budget; in the copy of the verdict module that name is a view of the same file with the budget replaced);
  * the re-run rule: a block may be re-run twice, and a campaign holds four re-run attempts in all, each only after an attempt that was not valid
    (eval/harm_gate.py `protocol_problems`, read by eval/l7v2_harm.py `admission`; in the copy of the harm module that name is the copy of the gate).

The originals (ml/l7v2_verdict.py, eval/l7v2_harm.py, eval/harm_gate.py, eval/p1_analysis.py) are loaded beside the copies and are not changed:
a test imports both and compares. `build()` with the constants of P1 (`original=True`) gives the reader of P1 again, and a test shows that it reproduces
the published reading of the campaign of 2026-12-11 byte for byte, comparing hashes only.

The command refuses to compute a protected arm's figure before the campaign has ended (every registered seed has a final attempt whose runs all
ended, and that is valid or may not be re-run any more), and for a campaign that ended INVALID it gives the validity of its blocks and the harm of the
unprotected arm only.

    ./venv/bin/python eval/p1b_verdict.py ROOT --calibration REC --selection SEL/selection.json --selection-sha256 H \\
        --rules RULES/rules_selection.json --rules-sha256 H --out p1b_verdicts.json

where --rules is the rule selection of R*-5 %, which takes the place of R* in the verdict.
"""
import argparse
import importlib.util
import json
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (REPO, os.path.join(REPO, "ml"), HERE, os.path.join(REPO, "bench")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import harm_gate as HG0
import l7v2_harm as LH0
import l7v2_model_prereg as MPRE0
import l7v2_verdict as J0
import p1_analysis as A0
import p1b_traffic as PB

CLASS = "C2"


def prereg():
    return PB.prereg()


class NotEnded(ValueError):
    """The campaign has not ended: no figure of a protected arm is computed."""


# --- the re-run rule ------------------------------------------------------------------------------------------------

def protocol_problems(attempts, cal, per_block=2, total=4, count="attempts"):
    """eval/harm_gate.protocol_problems with its re-run constants as arguments: (problems, re-runs).

    `per_block`: the re-runs a block may have (P1: 1; P1b: 2). `total`: the re-runs a campaign may hold (P1: the record's gate.max_reruns, `None`
    reads it; P1b: 4); `count` says what is counted, "blocks" that were re-run (P1) or "attempts" beyond each block's first (P1b). A re-run follows an
    attempt that was not valid: with more than one re-run each attempt but the last must have been invalid. With the constants of P1 the result is
    the function of eval/harm_gate.py, text for text."""
    p = []
    for key in ("scenario", "seed_namespace"):
        if len({a[key] for a in attempts}) > 1:
            p.append(f"the blocks belong to more than one {key}: {sorted({a[key] for a in attempts})}")
    want = cal.get("sha256") or HG0.CAL.digest(cal)
    wrong = sorted({a["calibration_sha256"] for a in attempts} - {want})
    if wrong:
        p.append(f"calibration sha256 {', '.join(s[:8] for s in wrong)} is not the one given ({want[:8]})")
    by_block = {}
    for a in attempts:
        by_block.setdefault(a["block"], []).append(a)
    limit = cal["gate"]["max_reruns"] if total is None else total
    reruns = 0
    for number, group in sorted(by_block.items()):
        group.sort(key=lambda a: a["attempt"])
        if [a["attempt"] for a in group] != list(range(1, len(group) + 1)):
            p.append(f"block {number}: attempts {[a['attempt'] for a in group]} are not 1, 2, ...")
        elif len(group) > per_block + 1:
            once = "once" if per_block == 1 else f"at most {per_block} times"
            p.append(f"block {number}: {len(group)} attempts; a failed block is re-run {once}")
        if len({a["seed"] for a in group}) > 1:
            p.append(f"block {number}: the re-run used another seed")
        if len(group) > 1:
            reruns += 1 if count == "blocks" else len(group) - 1
            for j, earlier in enumerate(group[:-1] if per_block > 1 else group[:1]):
                if earlier.get("valid_all", earlier["valid"]):          # a block with an invalid protected run may be made again
                    p.append(f"block {number}: re-run although attempt {j + 1} was valid")
    if reruns > limit:
        what = "blocks were re-run" if count == "blocks" else "re-run attempts were made"
        where = "a gate" if count == "blocks" else "a campaign"
        p.append(f"{reruns} {what}; at most {limit} in {where}")
    return p, reruns


def rerun_permitted(attempts_of, seed, per_block=None, total=None):
    """Whether block `seed` may be run again: `attempts_of` {seed: attempts so far}. At most `per_block` re-runs of the block and `total` re-run
    attempts in the campaign (the registered constants by default). Whether the last attempt was invalid is the caller's to check."""
    rule = prereg()["campaign"]["reruns"]
    per_block = rule["max_per_block"] if per_block is None else per_block
    total = rule["max_per_campaign"] if total is None else total
    mine = attempts_of.get(seed, 0)
    if mine < 1 or mine - 1 >= per_block:
        return False
    held = sum(max(0, n - 1) for n in attempts_of.values())
    return held < total


# --- the copies ---------------------------------------------------------------------------------------------------------

def _copy_of(module, name):
    """The source of `module` executed as a module of its own under `name`; the original is not touched."""
    spec = importlib.util.spec_from_file_location(name, module.__file__)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Budget:
    """ml/l7v2_model_prereg as the copy of the verdict module sees it: selection() with the budget replaced, everything else the module's own."""

    def __init__(self, budget):
        self._budget = budget

    def selection(self):
        return {**MPRE0.selection(), "budget": self._budget}

    def __getattr__(self, name):
        return getattr(MPRE0, name)


def build(original=False, budget=None, per_block=None, total=None):
    """The reader as a namespace {HG, LH, J, A, budget, per_block, total, count}. By default P1b's constants (the registered 5 % and re-runs);
    `original=True` the constants of P1 (the record's 1 % and one re-run per block), which must give P1's own reading."""
    pre = prereg()
    if original:
        budget, per_block, total, count = None, 1, None, "blocks"
    else:
        budget = pre["limits"]["verdict"] if budget is None else budget
        per_block = pre["campaign"]["reruns"]["max_per_block"] if per_block is None else per_block
        total = pre["campaign"]["reruns"]["max_per_campaign"] if total is None else total
        count = "attempts"
    hg = _copy_of(HG0, "harm_gate_p1b_copy")
    hg.protocol_problems = lambda attempts, cal: protocol_problems(attempts, cal, per_block, total, count)
    lh = _copy_of(LH0, "l7v2_harm_p1b_copy")
    lh.HG = hg
    j = _copy_of(J0, "l7v2_verdict_p1b_copy")
    if budget is not None:
        j.MPRE = _Budget(budget)
    a = _copy_of(A0, "p1_analysis_p1b_copy")
    a.LH, a.J = lh, j
    return types.SimpleNamespace(HG=hg, LH=lh, J=j, A=a, budget=budget, per_block=per_block, total=total, count=count)


# --- the end of a campaign ------------------------------------------------------------------------------------------------

def read_index_file(root, name):
    """The runs of ROOT/<name> in the order they began, as eval/p1_runner.py read_index reads index.jsonl (the lines are the same)."""
    path = os.path.join(root, name)
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as fh:
        lines = fh.readlines()
    rows, by = [], {}
    for k, raw in enumerate(lines):
        try:
            x = json.loads(raw)
        except ValueError:
            if k == len(lines) - 1:
                break
            raise ValueError(f"{path}: line {k + 1} cannot be read") from None
        key = (x["phase"], x["block"], x["attempt"], x["label"], x["run"])
        if x["event"] == "started":
            by[key] = {**x, "ended": False, "valid": False, "reasons": ["the index holds no end of this run: the runner died"]}
            rows.append(by[key])
        else:
            by[key].update(ended=True, valid=x["valid"], reasons=x["reasons"], ended_utc=x["ended_utc"])
    return rows


def campaign_seeds(root_seeds):
    """The registered seeds of the campaign that blocks of `root_seeds` belong to: the repeat's when any of them is a repeat seed, else the first's."""
    pre = prereg()["seeds"]
    return list(pre["repeat"]) if set(root_seeds) & set(pre["repeat"]) else list(pre["eval"])


def campaign_state(root, cal, reader=None):
    """Whether the campaign in ROOT has ended: {"ended", "why"}. Every registered seed of the campaign has a final attempt whose runs (those of
    R*-1 % in their own index too) all ended, and that is sound (valid_all) or may not be re-run any more. A run that began and has no end in the index
    (a crash) is invalid and its block is not ended; a block that never began is not ended. Nothing declares a campaign ended. Only validity is read."""
    reader = reader or build()
    rows = [x for x in A0.REC.index_lines(root) if x["phase"] == "campaign"]
    one_pct = [x for x in read_index_file(root, prereg()["runs"]["one_pct_index"]) if x["phase"] == "campaign"]
    seeds = campaign_seeds({x["block"] for x in rows + one_pct})
    attempts = {s: sorted({x["block_dir"] for x in rows if x["block"] == s}) for s in seeds}
    counts = {s: len(d) for s, d in attempts.items()}
    why = []
    for seed, dirs in attempts.items():
        if not dirs:
            why.append(f"seed {seed}: no block has begun")
            continue
        last = dirs[-1]
        runs = [x for x in rows + one_pct if x["block_dir"] == last]
        if not runs or not all(x["ended"] for x in runs):
            why.append(f"seed {seed}: {last} has runs that did not end")
            continue
        try:
            sound = reader.LH.assess_block(os.path.join(root, last), cal)["valid_all"]
        except reader.LH.HarmError:
            sound = False
        if not sound and rerun_permitted(counts, seed, reader.per_block, reader.total):
            why.append(f"seed {seed}: {last} is not sound and may still be re-run")
    return {"ended": not why, "why": why}


def first_campaign(root, cal, reader=None):
    """What the repeat of an INVALID campaign needs to know of the campaign in ROOT, from validity alone (no figure of any run, no verdict):
    {"ended", "why", "invalid", "reasons", "blocks_valid", "blocks_total"}. `invalid` is None while the campaign has not ended."""
    reader = reader or build()
    state = campaign_state(root, cal, reader)
    out = {"ended": state["ended"], "why": state["why"], "invalid": None, "reasons": [], "blocks_valid": None, "blocks_total": None}
    if not state["ended"]:
        return out
    adm = reader.LH.admission(reader.A.assess_attempts(root, cal, [CLASS]), cal, CLASS, False)
    out.update(invalid=adm["verdict"] == "INVALID", reasons=adm["reasons"] if adm["verdict"] == "INVALID" else [],
               blocks_valid=adm["blocks_valid"], blocks_total=adm["blocks_total"])
    return out


# --- the reading --------------------------------------------------------------------------------------------------------

def validity(attempts):
    """What is read of an INVALID campaign: per attempt of each block whether it was valid, and why not, without a figure of any run."""
    return [{"block": b["block"], "attempt": b["attempt"], "dir": b["dir"], "valid_all": b["valid_all"],
             "class_valid": b["classes"].get(CLASS, {}).get("valid"), "class_reasons": b["classes"].get(CLASS, {}).get("reasons"),
             "shared_reasons": b["shared_reasons"], "runs_not_sound": sorted(n for n, r in b["runs"].items() if not r["checks"].get("ok"))}
            for b in sorted(attempts, key=lambda b: (b["block"], b["attempt"]))]


def read(root, cal, frozen, *, reader=None, arms_factory=None, dry_run=False):
    """The campaign in ROOT read as P1b registered: NotEnded before it ended; for an INVALID campaign validity and the harm of the unprotected
    arm only; otherwise the reader of P1 with the limit and the re-run rule of P1b."""
    reader = reader or build()
    state = campaign_state(root, cal, reader)
    if not state["ended"]:
        raise NotEnded("the campaign has not ended: " + "; ".join(state["why"]))
    attempts = reader.A.assess_attempts(root, cal, [CLASS])
    adm = reader.LH.admission(attempts, cal, CLASS, dry_run)
    if adm["verdict"] == "INVALID":
        return {"format": "p1b-verdicts/1", "campaign": "INVALID", "reasons": adm["reasons"], "blocks_valid": adm["blocks_valid"],
                "blocks_total": adm["blocks_total"], "reruns": adm["reruns"], "validity": validity(attempts),
                "harm_of_U": {"criteria": adm["criteria"], "placebo": adm["placebo"]},
                "note": "the campaign is INVALID: only the validity of its blocks and the harm of the unprotected arm are read; its protected arms stay "
                        "unread until P1b has ended"}
    classes = reader.A.analyse(root, cal, frozen, arms_factory=arms_factory, dry_run=dry_run)
    return {"format": "p1b-verdicts/1", "campaign": "ended", "limit": reader.budget, "classes": classes}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("root")
    ap.add_argument("--calibration", required=True)
    ap.add_argument("--selection", required=True)
    ap.add_argument("--selection-sha256", required=True)
    ap.add_argument("--rules", required=True, help="the rule selection of R*-5 %%, in the place of R*")
    ap.add_argument("--rules-sha256", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    import l7_backend
    cal = l7_backend.load_record(args.calibration)[0]
    reader = build()
    frozen = {"selection": args.selection, "selection_sha256": args.selection_sha256, "rules": args.rules, "rules_sha256": args.rules_sha256}
    try:
        reader.A.check_campaign(args.root, cal, frozen)
        res = read(args.root, cal, frozen, reader=reader)
    except (NotEnded, reader.A.SettingsError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=1, sort_keys=True, default=str)
        fh.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
