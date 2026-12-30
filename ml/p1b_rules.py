#!/usr/bin/env python3
"""The rule arm of P1b (the registration's section 5): the two ordered lists of the grid points of the cost rule that meet 5 % and 1 % on the
validation captures, the choice of R*-5 % and R*-1 % from twenty control runs, the rule selection that the unchanged loader accepts, and the recomputation
of the figures of section 9 that no published file holds.

Offline and CPU only. It reads validation and training captures (`order`, `basis`), published control runs of P1 (`basis`) or control runs of P1b
(`choose`), never an evaluation capture or a run with an attack, and it writes into a new directory or a named file only.

    ./venv/bin/python ml/p1b_rules.py order --val V1 V2 V3 V4 --calibration REC --split SEL/split.json --out LIST.json
    ./venv/bin/python ml/p1b_rules.py order --val V1 V2 V3 V4 --calibration REC --split SEL/split.json --check ml/p1b_prereg.json
    ./venv/bin/python ml/p1b_rules.py standin --rules RULES/rules_selection.json --rules-sha256 H --out DIR
    ./venv/bin/python ml/p1b_rules.py choose --root ROOT --calibration REC --selection SEL/selection.json --selection-sha256 H \\
        --rules RULES/rules_selection.json --rules-sha256 H --out DIR
    ./venv/bin/python ml/p1b_rules.py basis --train T1 T2 T3 T4 --val V1 V2 V3 V4 --controls P1_ROOT --calibration REC \\
        --rules RULES/rules_selection.json --rules-sha256 H [--out FILE]

`order` makes two lists of the points (point, k) of the cost rule's grid that keep their limit on the validation captures, one for 5 % (105 of 180)
and one for 1 % (65): ordered by more attackers of class C2 (all intensities) flagged within the verdict's level window of their first request
(ml/l7v2_verdict_prereg_v4.json level_window.from_attack_start_s, read and asserted to be 90 s), then by the registered order of preference
(ml/l7v2_rules._better): more attack entities caught, fewer benign users flagged, a lower median time to decision, grid order. Each point carries
the count (c2_caught_90s of c2_attackers). `standin` writes the selections of the trial, whose rules are the first points of the two lists.
`choose` reads the control runs of ROOT (phase controls; the first valid and healthy control of each seed counts) and applies one procedure to
each list: the first point that flags at most the limit of the benign users pooled over the twenty runs (rounded down), or, when none does,
the one that flags fewest (ties: the list's order), which then counts as over its limit. The two choices read the same runs. It also reads the
learned arms at their frozen points against both limits. If both lists give the same point there is one rule arm: one rule selection, no run of
R*-1 %. Output: DIR/p1b_points.json (a p1-points/1 file bound to R*-5 %), DIR/p1b_choice.json (every reading taken), DIR/rules_5pct and
DIR/rules_1pct (each a rule selection that the loaders of the daemon and the replay accept, with its sha256; the second only if the rules differ).
`basis` recomputes from published files the figures of section 9 of the registration: the share of C2 attackers flagged at
three thresholds, the legitimate users flagged at the same thresholds on the controls of the point check of P1, the legitimate users of the training
captures flagged at the threshold chosen on the validation captures, and the number of the 70 splits of the eight captures in which the threshold
chosen on one half meets the budget on the other.
"""
import argparse
import copy
import hashlib
import itertools
import json
import math
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (REPO, HERE, os.path.join(REPO, "eval")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import l7v2_model_prereg as MPRE
import l7v2_rules as R
import l7v2_verdict_prereg as VP
import train_l7v2 as V

import l7_dataset as D

ARM = "cost_budget"
PREREG = os.path.join(HERE, "p1b_prereg.json")
LIST_FORMAT = "p1b-ordered-points/3"
POINTS_FORMAT = "p1-points/1"
CHOICE_FORMAT = "p1b-choice/1"
BASIS_FORMAT = "p1b-basis/1"
STOPS = ("R*", "hgb", "view_gru")             # the arms the point check reads (ml/p1_prereg_2.json point_check.stops)
C2 = "C2"                                     # the attack class of P1b
COUNT_KEY = "c2_caught_90s"                  # the per-point count of the order; its window is the verdict's level window, asserted below
STAT = "key:cost_60"                          # the statistic of the cost rule


class ChoiceError(ValueError):
    """The rules of P1b cannot be applied to what was given."""


def sha256_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def allowed(budget, units):
    """The most benign users a rule may flag at `budget` of `units` (as ml/l7v2_verdict._meets reads it)."""
    return math.floor(budget * units + 1e-9)


# --- the ordered list -------------------------------------------------------------------------------

def level_window_s():
    """The window of the order: seconds after an attacker's first request, the verdict's level window (ml/l7v2_verdict_prereg_v4.json
    level_window.from_attack_start_s). The stored count's name says 90 s, so another value is refused."""
    w = float(VP.load()["level_window"]["from_attack_start_s"])
    if w != 90.0:
        raise ChoiceError(f"the verdict's level window starts {w:g} s after the attack's start; the count {COUNT_KEY} of the list says 90 s")
    return w


def rank(entry):
    """The order of the list: more attackers of class C2 flagged within the level window of their first request, then the registered order of
    preference of two grid points (ml/l7v2_rules._better): more attack entities caught, fewer benign units flagged, a lower median time to
    decision, grid order."""
    med = entry["median_ttd_s"] if entry["median_ttd_s"] is not None else math.inf
    return (-entry.get(COUNT_KEY, 0), -entry["caught"], entry["benign_units_flagged"], med, entry["grid_index"])


def c2_times(runs, p, k, theta):
    """The decision time minus the first request of each attacker of class C2 that the rule decides on (p > theta in k consecutive polls), inf for
    one it does not: (times, as numpy array over the C2 attackers of `runs`)."""
    import numpy as np
    g, when = runs.decided(p, k, theta)
    ent = runs.gent[g]
    att = runs.attack[ent]
    ttd = np.full(runs.n_ent, np.inf)
    np.minimum.at(ttd, ent[att], when[att] - runs.first[ent[att]])
    c2 = np.asarray([bool(runs.attack[i]) and runs.split.kind.get(n) == C2 for i, n in enumerate(runs.names)], dtype=bool)
    return ttd[c2]


def time_summary(times, window):
    """(attackers, caught, median decision time of the caught in s or None, share of the attackers decided within `window` s in percent) of the times
    c2_times gives (inf: not decided)."""
    import numpy as np
    times = np.asarray(times, dtype=np.float64)
    caught = np.sort(times[np.isfinite(times)])
    n = len(times)
    return {"attackers": n, "caught": int(len(caught)), "median_decision_s": round(float(caught[len(caught) // 2]), 1) if len(caught) else None,
            "share_within_window_percent": round(100.0 * float((times <= window).sum()) / n, 1) if n else None}


def key_of(entry):
    """What names a grid point of the list: its grid index and its count of consecutive polls."""
    return entry["grid_index"], int(entry["consecutive"])


LISTS = {"5pct": 0.05, "1pct": 0.01}           # the two limits of P1b: the verdict's and the one reported beside it


def all_points(loaded, calibration):
    """Every (point, k) of the cost rule's grid on the validation captures `loaded` [(manifest, records, capture)], each as the operating-point
    record ml/l7v2_rules would store, with the number of C2 attackers it flags within the level window (unordered, not yet cut by a limit)."""
    R.refuse_non_validation(loaded)
    sel, spec = MPRE.selection(), R.load_spec()
    rows, stats, runs = R.validation_rows(loaded, calibration["route_costs_ms"])
    points = R.grid(ARM, R.benign_levels(stats, rows), spec)
    window = level_window_s()
    out, c2_attackers = [], None
    for pi, (params, cols, thr) in enumerate(points):
        p = R.fires(stats, cols, thr)
        for ki, k in enumerate(sel["k_grid"]):
            a = runs.evaluate(p, k, spec["theta"])
            times = c2_times(runs, p, k, spec["theta"])
            c2_attackers = len(times)
            out.append({"params": params, "columns": cols, "thresholds": [float(x) for x in thr], "threshold": spec["theta"],
                        "consecutive": int(k), "grid_index": ki * len(points) + pi, **a,
                        "c2_attackers": c2_attackers, COUNT_KEY: int((times <= window).sum())})
    units = sum(runs.split.units.values())
    return out, {"grid_size": len(points) * len(sel["k_grid"]), "units": units, "captures": sorted(c for _m, _r, c in loaded),
                 "c2_window_s": window, "c2_attackers": c2_attackers}


def ordered_points(entries, info, budget):
    """The points of `entries` that keep `budget` on the validation captures, in the order of the list (see rank): (entries, info with `allowed`)."""
    limit = allowed(budget, info["units"])
    out = [{**e, "allowed": limit, "budget": budget} for e in entries if e["benign_units_flagged"] <= limit]
    out.sort(key=rank)
    return out, {**info, "allowed": limit}


def list_file(entries, info, calibration, split_sha256, budget):
    return {"format": LIST_FORMAT, "arm": ARM, "budget": budget, "grid_size": info["grid_size"], "within_budget": len(entries), "allowed": info["allowed"],
            "captures": info["captures"], "calibration_sha256": calibration.get("sha256"), "split_sha256": split_sha256,
            "c2_window_s": info["c2_window_s"], "c2_attackers": info["c2_attackers"],
            "order": (f"more attackers of class C2 (of {info['c2_attackers']} in the captures, all intensities) flagged within {info['c2_window_s']:g} s of their "
                      "first request (the verdict's level window, decision time minus the attacker's first request), then more attack entities caught "
                      "(all classes), then fewer benign units flagged, then a lower median time to decision, then grid order"),
            "points": entries}


# --- the rule selection -----------------------------------------------------------------------------

def build_selection(base_path, base_sha256, entry, out_dir, why):
    """A rules selection like the one at `base_path` (whose sha256 must be `base_sha256`) with the cost rule's operating point replaced by `entry`
    (an entry of the ordered list): its package written afresh, every other file kept, the selection's sha256 beside it. The loader of the
    daemon and of the replay accept it as they accept the base. `out_dir` must not hold a selection. Returns (path, sha256)."""
    if sha256_file(base_path) != base_sha256:
        raise ChoiceError(f"{base_path} is not the recorded rule selection")
    with open(base_path, encoding="utf-8") as fh:
        base = json.load(fh)
    if base.get("format") != R.SELECTION_FORMAT or base.get("r_star") != ARM or base.get("spec_sha256") != R.spec_sha256():
        raise ChoiceError(f"{base_path} is not a {R.SELECTION_FORMAT} selection of this tree's rule spec whose R* is {ARM}")
    target = os.path.join(out_dir, "rules_selection.json")
    if os.path.exists(target) or os.path.exists(os.path.join(out_dir, "rules_selection.sha256")):
        raise ChoiceError(f"refusing to overwrite a rule selection in {out_dir}: write into a new directory")
    base_dir = os.path.dirname(os.path.abspath(base_path))
    with open(os.path.join(base_dir, base["arms"][ARM]["artifact"]), encoding="utf-8") as fh:
        costs = json.load(fh)["costs_ms"]
    sel = copy.deepcopy(base)
    os.makedirs(os.path.join(out_dir, "rules"), exist_ok=True)
    for name, arm in sel["arms"].items():                      # the packages of the other arms stay what they were
        if name != ARM and "artifact" in arm:
            shutil.copyfile(os.path.join(base_dir, arm["artifact"]), os.path.join(out_dir, arm["artifact"]))
    op = dict(entry)
    package = R.make_package(ARM, op, costs, sel["calibration"])
    rel = sel["arms"][ARM]["artifact"]
    R.save_package(os.path.join(out_dir, rel), package)
    sel["arms"][ARM]["operating_point"] = op
    sel["arms"][ARM]["artifact_sha256"] = V._sha_file(os.path.join(out_dir, rel))
    sel["recall_beside_age_only"][ARM] = op.get("recall")
    sel["source"] = f"{base['source']}; P1b: {why}"
    sel["p1b"] = {"base_selection_sha256": base_sha256, "grid_index": op["grid_index"], "why": why}
    data = D.canonical_json(sel) + b"\n"
    with open(target, "wb") as fh:
        fh.write(data)
    sha = hashlib.sha256(data).hexdigest()
    with open(os.path.join(out_dir, "rules_selection.sha256"), "w", encoding="utf-8") as fh:
        fh.write(f"{sha}  rules_selection.json\n")
    return target, sha


def selection_dirs(out_dir):
    """Where the two rule selections go: DIR/rules_5pct (R*-5 %) and DIR/rules_1pct (R*-1 %)."""
    return {name: os.path.join(out_dir, f"rules_{name}") for name in LISTS}


def standin(lists, base_path, base_sha256, out_dir):
    """The trial's selections: the first point of each list. {list name: (path, sha256)}; DIR/rules_5pct and DIR/rules_1pct."""
    dirs = selection_dirs(out_dir)
    return {name: build_selection(base_path, base_sha256, lists[name][0], dirs[name],
                                  f"the trial's stand-in for R*-{name[:-3]} %, the first point of its ordered list") for name in LISTS}


# --- the choice ---------------------------------------------------------------------------------------

def pick(ordered, flagged_of, units, budget):
    """The registered choice over the ordered list. `flagged_of(i)` gives the benign users the rule at entry i flags, pooled over the control runs,
    of `units` benign users in all. The list is read from the top; the first entry that flags at most the budget is the choice (status "met");
    if none does, the entry that flags fewest, ties in the list's order (status "not_met", over the budget). Returns (index, status, readings);
    the readings are the entries read, in the order read (all of them when none qualified)."""
    limit = allowed(budget, units)
    readings = []
    for i, e in enumerate(ordered):
        flagged = flagged_of(i)
        readings.append({"index": i, "grid_index": e["grid_index"], "consecutive": e["consecutive"], "params": e["params"],
                         "threshold": e["thresholds"][0], "flagged": flagged})
        if flagged <= limit:
            return i, "met", readings
    best = min(range(len(readings)), key=lambda i: (readings[i]["flagged"], i))
    return best, "not_met", readings


def replay_control(run_dir, arms):
    """(benign users, {arm: benign users flagged}) of one control run replayed through `arms` {name: scorer}."""
    import l7v2_replay as RP
    import p1_records as REC
    man = REC.read_json(os.path.join(run_dir, D.MANIFEST_FILE))
    res = RP.replay(REC.recording(run_dir), arms, RP.RunLabels(man))
    return res["benign_units"], {name: a.get("benign_units_flagged", 0) for name, a in res["arms"].items()}


def rule_scorer(package, entry):
    """The rule package `package` (a RuleScorer) with the operating point of `entry` of the list."""
    cfg = {k: v for k, v in package.cfg.items() if k != "sha256"}
    cfg.update(params=entry["params"], columns=entry["columns"], thresholds=entry["thresholds"], threshold=entry["threshold"],
               consecutive=entry["consecutive"])
    cfg["sha256"] = hashlib.sha256(D.canonical_json(cfg)).hexdigest()
    return R.RuleScorer(cfg)


def control_identity(controls, root=None):
    """{seed: {"dir": the run's directory (in ROOT when given), "run_json_sha256": the sha256 of its run.json or None}} of the control runs."""
    out = {}
    for seed, run_dir in sorted(controls.items()):
        path = os.path.join(run_dir, "run.json")
        out[str(seed)] = {"dir": os.path.relpath(run_dir, root) if root else run_dir, "run_json_sha256": sha256_file(path) if os.path.isfile(path) else None}
    return out


def choose(lists, controls, *, base_rules, base_sha256, selection, selection_sha256, record_sha256, factor, out_dir, expect_seeds=None, reader=replay_control,
           learned_arms=None, root=None, budgets=None):
    """Apply the registered choice to the control runs {seed: run dir}, once for each ordered list in `lists` {"5pct": [...], "1pct": [...]}, on the
    same runs, and write DIR's files (see the module doc). `expect_seeds`: the seeds that must all be present. `reader(run_dir, arms)` is
    replay_control; `learned_arms()` gives {"hgb": scorer, "view_gru": scorer} (default: the frozen selection's); tests give their own. `root`: the run
    root the controls are in; the points file then names each control run by its directory in the root and the sha256 of its run.json, which the
    campaign's runner checks against the root. Never raises for an arm over its limit: the status is in the output. Returns the choice record."""
    import l7v2_replay as RP
    if expect_seeds is not None and sorted(controls) != sorted(expect_seeds):
        raise ChoiceError(f"the control runs are of seeds {sorted(controls)}, not the registered {sorted(expect_seeds)}")
    budgets = dict(LISTS) if budgets is None else budgets
    rules, _r_star = RP.load_rules(base_rules, base_sha256)
    package, cache, units = rules[ARM], {}, [0]
    runs = [d for _s, d in sorted(controls.items())]

    def flagged_of(entry):
        key = key_of(entry)                            # a point that stands in both lists is read once
        if key not in cache:
            total = flagged = 0
            for run_dir in runs:
                n, got = reader(run_dir, {"R*": RP.RulePath(rule_scorer(package, entry))})
                total, flagged = total + n, flagged + got["R*"]
            cache[key], units[0] = flagged, total
        return cache[key]

    flagged_of(next(iter(lists.values()))[0])          # fixes the benign users pooled over the controls
    picked = {}
    for name, ordered in lists.items():
        index, status, readings = pick(ordered, lambda i, o=ordered: flagged_of(o[i]), units[0], budgets[name])
        picked[name] = {"index": index, "status": status, "readings": readings, "entry": ordered[index], "flagged": readings[index]["flagged"],
                        "limit": allowed(budgets[name], units[0])}
    arms = learned_arms() if learned_arms else {a: s for a, s in RP.load_arms(selection, selection_sha256, base_rules, base_sha256).items()
                                                if a in ("hgb", "view_gru") and s is not None}
    got, total = {a: 0 for a in arms}, 0
    for run_dir in runs:
        n, flagged = reader(run_dir, arms)
        total += n
        for a in arms:
            got[a] += flagged[a]
    if arms and total != units[0]:
        raise ChoiceError(f"the learned arms' replay counts {total} benign users, the rule's {units[0]}")
    names = list(lists)
    same_rule = len({key_of(picked[n]["entry"]) for n in names}) == 1
    os.makedirs(out_dir, exist_ok=True)
    dirs, files = selection_dirs(out_dir), {}
    for name in ([names[0]] if same_rule else names):
        c = picked[name]
        why = (f"R*-{name[:-3]} %: " + (f"entry {c['index'] + 1} of its ordered list (grid index {c['entry']['grid_index']}, k {c['entry']['consecutive']}) flags "
                                        f"{c['flagged']} of {units[0]} benign users in the control runs, at most {c['limit']}" if c["status"] == "met" else
                                        f"no entry of its ordered list flags at most {c['limit']} of {units[0]} benign users in the control runs; entry {c['index'] + 1} "
                                        f"(grid index {c['entry']['grid_index']}, k {c['entry']['consecutive']}) flags fewest ({c['flagged']}) and counts as over the limit")
               + ("; the other list gives the same point, so there is one rule arm" if same_rule else ""))
        files[name] = build_selection(base_rules, base_sha256, c["entry"], dirs[name], why)
    if same_rule:
        files[names[1]] = files[names[0]]
    arm_status = {}
    for name in names:
        limit = picked[name]["limit"]
        flagged_all = {"R*": picked[name]["flagged"], **got}
        arm_status[name] = {a: {"flagged": f, "units": units[0], "allowed": limit, "meets": f <= limit} for a, f in sorted(flagged_all.items())}
    five = names[0]
    over = [a for a in STOPS if a in arm_status[five] and not arm_status[five][a]["meets"]]
    one_rule = files[five][1] == files[names[1]][1]
    points = {"format": POINTS_FORMAT, "study": "p1b", "record_sha256": record_sha256, "selection_sha256": selection_sha256, "rules_sha256": files[five][1],
              "rules_1pct_sha256": None if one_rule else files[names[1]][1], "base_rules_sha256": base_sha256, "benign_halvings": factor,
              "rule": "ml/p1b_prereg.json choice", "status": "over_budget" if over else "pass", "over_budget": over, "missing_seeds": [],
              "controls": control_identity(controls, root), "stops": list(STOPS), "limits": {n: budgets[n] for n in names}, "arms": arm_status,
              "same_rule": one_rule, "one_pct_run": not one_rule}
    choice = {"format": CHOICE_FORMAT, "study": "p1b", "same_rule": one_rule, "one_pct_run": not one_rule, "units": units[0], "limits": {n: budgets[n] for n in names},
              "lists": {n: {"status": picked[n]["status"], "allowed": picked[n]["limit"], "chosen_index": picked[n]["index"], "chosen": picked[n]["entry"],
                            "readings": picked[n]["readings"], "rules_selection": {"path": os.path.abspath(files[n][0]), "sha256": files[n][1]}}
                        for n in names},
              "base_rules_sha256": base_sha256, "controls": {str(s): d for s, d in sorted(controls.items())}, "arms": arm_status}
    for fname, doc in (("p1b_points.json", points), ("p1b_choice.json", choice)):
        with open(os.path.join(out_dir, fname), "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=1, sort_keys=True)
            fh.write("\n")
    return choice


# --- the figures of section 9 ---------------------------------------------------------------------------

def share_above(maxima, thresholds):
    """{threshold: (entities whose maximum exceeds it, entities)} of {entity: its largest value of the statistic}."""
    n = len(maxima)
    return {t: (sum(1 for v in maxima.values() if v > t), n) for t in thresholds}


def users_flagged(keys, threshold):
    """The benign users a rule at `threshold` (k = 1) flags in a run: `keys` is [(largest value of the statistic, entity, users behind the key,
    units of the entity)]; a flagged key costs its users, an entity at most its units."""
    flagged = {}
    for value, entity, users, units in keys:
        if value > threshold:
            flagged.setdefault(entity, [0, units])[0] += users
    return sum(min(u, cap) for u, cap in flagged.values())


def splits_meeting(names, size, tune, transfer, budget):
    """(splits where the point `tune(tuning names)` chosen on `size` of the captures `names` meets the budget on the others, splits): `tune`
    gives the operating point or None, `transfer(point, held-out names)` the (benign users flagged, benign users) on the others."""
    meeting = total = 0
    for tuning in itertools.combinations(names, size):
        held = [n for n in names if n not in tuning]
        op = tune(list(tuning))
        total += 1
        if op is None:
            continue
        flagged, units = transfer(op, held)
        meeting += flagged <= allowed(budget, units)
    return meeting, total


def key_maxima(items, costs, column=STAT):
    """{(address, ua_h): the key's largest value of `column` over the polls of a recording} for the rule's statistics (RulePath's polls)."""
    import numpy as np

    import l7_ingest as I
    stats, out, cols = R.RuleStats(costs), {}, R.columns()
    at = cols.index(column)
    for it in items:
        if it[0] == "poll":
            rows = stats.poll()
            for key, _t, row in rows:
                out[key] = max(out.get(key, 0.0), float(np.asarray(row)[at]))
            continue
        rec = I.normalise(it[1])
        if rec is not None:
            stats.observe(rec)
    return out


def capture_part(path, costs):
    """One capture's rule rows and statistics, key costs and split, kept for combining."""
    m, recs, cap = V.load_capture(path)
    loaded = [(m, recs, cap)]
    split = V.Split(loaded, view=False, request=False)
    rows, stats = R.rule_rows(loaded, costs)
    phases = {p["name"]: p for p in m["timeline"]["phases"]}
    return {"cap": cap, "rows": rows, "stats": stats, "key_cost": R.key_costs(loaded), "units": dict(split.units), "attack": set(split.attack),
            "first": dict(split.first), "kind": dict(split.kind),
            "c2_m": (phases.get("C2", {}).get("sizing", {}).get("C2") or {}).get("m")}


def combined(parts):
    import types

    import numpy as np
    rows, stats, kc, units, attack, first, kind = [], [], {}, {}, set(), {}, {}
    for c in parts:
        rows += c["rows"]
        stats.append(c["stats"])
        kc.update(c["key_cost"])
        units.update(c["units"])
        attack |= c["attack"]
        first.update(c["first"])
        kind.update(c["kind"])
    split = types.SimpleNamespace(units=units, attack=attack, first=first, kind=kind)
    stats = np.vstack(stats)
    return rows, stats, R.Runs(rows, split, kc), split


def compute_basis(train, val, controls, cost_rules, calibration, intensity=0.5, lists=None):
    """The figures of section 9 from published files: `train` and `val` the capture directories, `controls` {seed: run dir} of the point check
    of P1, `cost_rules` the frozen rule package (a RuleScorer), `calibration` the record, `lists` {"5pct": [...], "1pct": [...]} the entries of the two ordered lists. Besides the figures
    of the first version it gives: the controls' legitimate users flagged at every threshold of the 60 s points with k = 1 of the lists; for the
    first point of each list its figures on the validation and the training captures; and for the points with a 300 s window and k = 1 the median
    decision time and the share within the level window on the C2 attackers of the validation captures of intensity `intensity`."""
    lists = lists or {}
    points = [e for name in lists for e in lists[name]]
    import p1_records as REC
    sel, costs = MPRE.selection(), calibration["route_costs_ms"]
    tparts, vparts = [capture_part(d, costs) for d in train], [capture_part(d, costs) for d in val]
    by_name = {p["cap"]: p for p in tparts + vparts}

    def tune_at(selection):
        def tune(names):
            rows, stats, runs, _split = combined([by_name[n] for n in names])
            return R.tune(ARM, stats, runs, R.benign_levels(stats, rows), selection)["operating_point"]
        return tune

    tune = tune_at(sel)                               # the registered budget (1 %): the frozen rule's own

    def transfer(op, names):
        _rows, stats, runs, split = combined([by_name[n] for n in names])
        got = runs.evaluate(R.fires(stats, op["columns"], op["thresholds"]), op["consecutive"])
        return got["benign_units_flagged"], sum(split.units.values())

    chosen = tune([p["cap"] for p in vparts])
    rows_all, stats_all = combined(tparts + vparts)[:2]
    levels_all = R.benign_levels(stats_all, rows_all)[STAT]
    level = dict(levels_all)
    thresholds = {"frozen": chosen["thresholds"][0], "tau_1.0 (training and validation)": level["tau_1.0"],
                  "tau_1.2 (training and validation)": level["tau_1.2"]}
    col = R.columns().index(STAT)
    shares, attackers, used = {t: [0, 0] for t in thresholds.values()}, 0, []
    for p in tparts + vparts:
        if p["c2_m"] != intensity:
            continue
        maxima = {}
        for r, v in zip(p["rows"], p["stats"][:, col], strict=True):
            if r["y"] == 1 and p["kind"].get(r["ip"]) == "C2":
                maxima[r["ip"]] = max(maxima.get(r["ip"], 0.0), float(v))
        for e in p["attack"]:
            if p["kind"].get(e) == "C2":
                maxima.setdefault(e, 0.0)
        used.append(p["cap"])
        for t, (hit, n) in share_above(maxima, list(thresholds.values())).items():
            shares[t][0] += hit
            shares[t][1] += n
    rows_v, stats_v = combined(vparts)[:2]
    rows_t, stats_t = combined(tparts)[:2]
    named = {"q_0.995 (validation captures)": dict(R.benign_levels(stats_v, rows_v)[STAT])["q_0.995"],
             "tau_0.8 (training captures)": dict(R.benign_levels(stats_t, rows_t)[STAT])["tau_0.8"],
             "tau_1.2 (validation captures)": dict(R.benign_levels(stats_v, rows_v)[STAT])["tau_1.2"]}
    table = sorted({round(e["thresholds"][0], 1): e["thresholds"][0] for e in points if e["params"]["window_s"] == 60 and e["consecutive"] == 1}.items())
    pilot = {t: 0 for t in [*thresholds.values(), *(t for _r, t in table), *named.values()]}
    pilot_units = 0
    for _seed, run_dir in sorted(controls.items()):
        import l7v2_replay as RP
        man = REC.read_json(os.path.join(run_dir, D.MANIFEST_FILE))
        items = REC.recording(run_dir)
        key_maps, ent, _attack, units = RP.ground_truth(items, RP.RunLabels(man))
        keys = [(v, key_maps["rule"][k], key_maps["rule_cost"].get(k, 1), units.get(key_maps["rule"][k], 1))
                for k, v in key_maxima(items, cost_rules.costs).items() if k in key_maps["rule"] and key_maps["rule"][k] not in _attack]
        pilot_units += sum(units.values())
        for t in pilot:
            pilot[t] += users_flagged(keys, t)
    names = [p["cap"] for p in tparts + vparts]
    flagged_t, units_t = transfer(chosen, [p["cap"] for p in tparts])
    meeting, total = splits_meeting(names, len(names) // 2, tune, transfer, sel["budget"])
    sel5 = {**sel, "budget": LISTS["5pct"]}
    meeting5, _total5 = splits_meeting(names, len(names) // 2, tune_at(sel5), transfer, sel5["budget"])
    first = {}
    theta = R.load_spec()["theta"]
    for name, entries in lists.items():
        e = entries[0]
        _rows_t, stats_t, runs_t, split_t = combined(tparts)
        train_flagged = runs_t.evaluate(R.fires(stats_t, e["columns"], e["thresholds"]), e["consecutive"], theta)["benign_units_flagged"]
        first[name] = {"grid_index": e["grid_index"], "window_s": e["params"]["window_s"], "level": e["params"]["level"], "k": e["consecutive"],
                       "threshold_ms": round(e["thresholds"][0], 1),
                       "validation": {"c2_within_window": e["c2_caught_90s"], "c2_attackers": e["c2_attackers"], "benign_flagged": e["benign_units_flagged"],
                                      "benign_users": sum(sum(p["units"].values()) for p in vparts)},
                       "training": {"benign_flagged": train_flagged, "benign_users": sum(split_t.units.values())}}
    seen, late = set(), []
    for e in points:
        if key_of(e) in seen:
            continue
        seen.add(key_of(e))
        if e["params"]["window_s"] != 300 or e["consecutive"] != 1:
            continue
        times = []
        for part in vparts:
            if part["c2_m"] != intensity:
                continue
            _rows, stats_c, runs_c, _split_c = combined([part])
            times += list(c2_times(runs_c, R.fires(stats_c, e["columns"], e["thresholds"]), e["consecutive"], R.load_spec()["theta"]))
        late.append({"grid_index": e["grid_index"], "threshold_ms": round(e["thresholds"][0], 1), **time_summary(times, level_window_s())})
    return {"format": BASIS_FORMAT, "window_300_k1": late, "level_window_s": level_window_s(), "thresholds_ms": {n: round(t, 1) for n, t in thresholds.items()},
            "c2_flagged": {"intensity": intensity, "captures": used, "attackers": shares[chosen["thresholds"][0]][1],
                           "share_percent": {n: round(100.0 * shares[t][0] / shares[t][1], 1) if shares[t][1] else None for n, t in thresholds.items()}},
            "point_check_controls": {"benign_users": pilot_units, "flagged": {n: pilot[t] for n, t in thresholds.items()},
                                     "flagged_at_60s_k1_thresholds_ms": {str(r): pilot[t] for r, t in table},
                                     "flagged_at_levels": {n: {"threshold_ms": round(t, 1), "flagged": pilot[t]} for n, t in named.items()}},
            "first_points": first,
            "training_captures": {"threshold_ms": round(chosen["thresholds"][0], 1), "benign_users": units_t, "allowed": allowed(sel["budget"], units_t), "allowed_at_5pct": allowed(LISTS["5pct"], units_t),
                                  "flagged": flagged_t},
            "splits": {"total": total, "meeting_the_budget": meeting, "budget": sel["budget"]},
            "splits_at_5pct": {"total": total, "meeting_the_budget": meeting5, "budget": sel5["budget"]}}


# --- the command line ---------------------------------------------------------------------------------

def _prereg():
    with open(PREREG, encoding="utf-8") as fh:
        return json.load(fh)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="step", required=True)
    o = sub.add_parser("order")
    o.add_argument("--val", nargs="+", required=True, help="the validation captures (P3), nothing else")
    o.add_argument("--calibration", required=True)
    o.add_argument("--split", required=True, help="split.json of the frozen learned-arm selection: the captures must be its val")
    grp = o.add_mutually_exclusive_group(required=True)
    grp.add_argument("--out", help="write the list here")
    grp.add_argument("--check", metavar="PREREG", help="compare the list with the registered one in this file, and write nothing")
    s = sub.add_parser("standin")
    s.add_argument("--rules", required=True)
    s.add_argument("--rules-sha256", required=True)
    s.add_argument("--out", required=True)
    c = sub.add_parser("choose")
    c.add_argument("--root", required=True, help="the run root of P1b: its controls phase holds the twenty control runs")
    c.add_argument("--calibration", required=True)
    c.add_argument("--selection", required=True)
    c.add_argument("--selection-sha256", required=True)
    c.add_argument("--rules", required=True, help="the published rule selection the rules of P1b descend from")
    c.add_argument("--rules-sha256", required=True)
    c.add_argument("--out", required=True)
    b = sub.add_parser("basis")
    b.add_argument("--train", nargs=4, required=True, help="the four training captures of P3")
    b.add_argument("--val", nargs=4, required=True, help="the four validation captures of P3")
    b.add_argument("--controls", required=True, help="the run root of the point check of P1 (its counted controls are read)")
    b.add_argument("--calibration", required=True)
    b.add_argument("--rules", required=True)
    b.add_argument("--rules-sha256", required=True)
    b.add_argument("--out")
    args = ap.parse_args(argv)
    import l7_backend
    try:
        if args.step == "order":
            rec, status, _tag = l7_backend.load_record(args.calibration)
            if status != "frozen":
                raise ChoiceError("the list is made on the frozen calibration record")
            R.check_split(args.val, args.split)
            everything, info = all_points([V.load_capture(d) for d in args.val], rec)
            docs = {}
            for name, budget in LISTS.items():
                kept, kinfo = ordered_points(everything, info, budget)
                docs[name] = json.loads(json.dumps(list_file(kept, kinfo, rec, sha256_file(args.split), budget)))
            if args.check:
                same = docs == _prereg()["lists"]
                print("; ".join(f"{n}: {d['within_budget']} points, first grid index {d['points'][0]['grid_index']} k {d['points'][0]['consecutive']}"
                                for n, d in docs.items()) + f" -- the lists {'are' if same else 'are NOT'} the ones in {args.check}")
                return 0 if same else 1
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump({"format": LIST_FORMAT, "lists": docs}, fh, indent=1, sort_keys=True)
                fh.write("\n")
            print("; ".join(f"{n}: {d['within_budget']} of {d['grid_size']} points within {d['budget']:g}" for n, d in docs.items()) + f"  {args.out}")
            return 0
        if args.step == "basis":
            import l7v2_replay as RP
            import p1_analysis as A
            rec, status, _tag = l7_backend.load_record(args.calibration)
            rules, _r_star = RP.load_rules(args.rules, args.rules_sha256)
            controls = {s: c["run_dir"] for s, c in A.counted_controls(args.controls, _prereg()["factor"]["benign_halvings"], rec).items()}
            doc = compute_basis(args.train, args.val, controls, rules[ARM], rec, lists={n: _prereg()["lists"][n]["points"] for n in LISTS})
            text = json.dumps(doc, indent=1, sort_keys=True)
            print(text)
            if args.out:
                with open(args.out, "w", encoding="utf-8") as fh:
                    fh.write(text + "\n")
            return 0
        pre = _prereg()
        lists = {n: pre["lists"][n]["points"] for n in LISTS}
        if args.step == "standin":
            for name, (path, sha) in standin(lists, args.rules, args.rules_sha256, args.out).items():
                print(f"{sha}  {path}  (R*-{name[:-3]} %)")
            return 0
        import p1b_report as REPORT
        rec, status, _tag = l7_backend.load_record(args.calibration)
        if status != "frozen":
            raise ChoiceError("the choice is made on the frozen calibration record")
        controls = REPORT.controls_reading(args.root, rec)
        if controls["missing"]:
            raise ChoiceError(f"the controls phase has no valid, healthy control for the seeds {controls['missing']}")
        choice = choose(lists, controls["run_dirs"], base_rules=args.rules, base_sha256=args.rules_sha256, selection=args.selection,
                        selection_sha256=args.selection_sha256, record_sha256=rec.get("sha256"), factor=pre["factor"]["benign_halvings"],
                        out_dir=args.out, expect_seeds=pre["seeds"]["controls"], root=args.root)
        for name, c in choice["lists"].items():
            print(f"R*-{name[:-3]} %: {c['status']}, entry {c['chosen_index'] + 1} (grid index {c['chosen']['grid_index']}, k {c['chosen']['consecutive']}); "
                  f"rules selection sha256 {c['rules_selection']['sha256']}")
        print("R*-1 % run: " + ("left out (one rule)" if choice["same_rule"] else "yes"))
        for name, arms in choice["arms"].items():
            print(f"at {choice['limits'][name]:g}: " + ", ".join(f"{a} {'meets' if v['meets'] else 'misses'} ({v['flagged']} of {v['units']})" for a, v in arms.items()))
        return 0
    except (ChoiceError, R.RuleError, OSError, ValueError) as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
