#!/usr/bin/env python3
"""What the registration of P1b reports and never judges (section 8), the readings of its trial and of its control runs (section 6), and the
refused starts of the web server, read from a root of P1b.

    ./venv/bin/python eval/p1b_report.py ROOT --calibration REC [--json OUT.json]

The report refuses to run before the campaign's last block has ended: until every registered seed has a final attempt whose runs all ended and which is
sound or cannot be re-run any more (eval/p1b_verdict.py holds the rule, with P1b's two re-runs per block and four in all; a run without an end in the index
is invalid, and a block that never began is not ended). It reads only the validity of the blocks for that, and prints nothing of a protected arm before. For a campaign that read
INVALID it gives the validity of its blocks, its re-runs, the starts of the web server and its invalid runs, and no figure of a protected arm
(the verdict's reader gives the same). Otherwise it computes, with eval/run_level_stats.py through ml/l7v2_verdict.harm_contrast (the verdict's own tool):
  * the contrasts of the GRU with R*-5 % and with R*-1 %, of R*-1 % with U and of R*-5 % with R*-1 %: the mean difference of Q in points of
    the level window per block, its 95 % interval and the registered outcome; with fewer than 10 valid runs of R*-1 % its contrasts are given as mean
    and range only;
  * the legitimate users wrongly acted on by each arm over all attempts, against 5 % and against 1 % of the users in those runs, R*-1 %'s included,
    and by kind of client;
  * the statement of section 8, from the table of the registration, and none where the table makes none;
  * the re-runs of the campaign, every start of the web server and every refused one, every invalid run with its reasons; of a repeat, what the
    first campaign read.
The judged blocks and the verdict itself are the reader's (eval/p1b_verdict.py); this tool reads the same files and judges nothing.
Exit 0 when it read the root, 2 when the root is not one of P1b or the campaign has not ended.
"""
import argparse
import json
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (REPO, os.path.join(REPO, "ml"), HERE, os.path.join(REPO, "bench")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import l7v2_harm as LH
import l7v2_verdict as J
import l7v2_verdict_prereg as VP
import p1_analysis as A
import p1_records as REC
import p1_traffic as PT
import p1b_traffic as PB
import p1b_verdict as V
import p4_runner as P4

import l7_dataset as D

PRE = PB.prereg()
RSTAR, ONE_PCT, GRU, U = "R*", "R*1pct", "view_gru", "U"
STATEMENTS = {
    "both_better": "the learned model protects better at both limits",
    "five_only": "rules suffice if 5 % of legitimate users may be affected, not if only 1 % may",
    "both_suffice": "rules suffice at both limits",
}
NO_COMMON = "the two contrasts are given without a common statement"


class NotEnded(ValueError):
    """The campaign's last block has not ended: no figure of a protected arm is read."""


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def read_index_file(root, name):
    """The runs of ROOT/<name> in the order they began (eval/p1b_verdict.py reads the index the same way for the reader)."""
    return V.read_index_file(root, name)


def one_pct_rows(root):
    return read_index_file(root, PRE["runs"]["one_pct_index"])


def check_root(root):
    """P1b's root: its index lines name the study, and one campaign (the first's, or the repeat's)."""
    rows = REC.index_lines(root) + one_pct_rows(root)
    studies = {x.get("study", "p1") for x in rows}
    if studies != {PB.STUDY}:
        raise ValueError(f"{root} is not a root of P1b (the studies of its index lines: {sorted(studies) or 'none'})")
    campaigns = sorted({x.get("campaign", 1) for x in rows})
    if len(campaigns) > 1:
        raise ValueError(f"{root} holds records of campaigns {campaigns}: a root holds one campaign")
    return campaigns[0]


# --- the trial and the control runs --------------------------------------------------------------------------------------

def control_reading(run_dir, cal, timeline):
    """(valid and healthy, reasons) of one control run, on the server side (eval/p1_analysis.control_health_of)."""
    ok, reasons = A.control_health_of(run_dir, cal, timeline)
    return ok, reasons


def controls_reading(root, cal):
    """The control runs that count: for each registered seed the first attempt whose run is valid and healthy on the server side (the others of the
    seed are not read). {"run_dirs": {seed: dir}, "attempts": {seed: n}, "missing": [seeds with none]}."""
    rows = [x for x in REC.index_lines(root) if x["phase"] == "controls" and x["run"] == "C"]
    run_dirs, attempts = {}, {}
    for seed in PRE["seeds"]["controls"]:
        for x in sorted((y for y in rows if y["block"] == seed), key=lambda y: y["attempt"]):
            if not x["valid"]:
                continue
            timeline = read_json(os.path.join(root, x["block_dir"], "block.json"))["timeline"]
            if control_reading(os.path.join(root, x["dir"]), cal, timeline)[0]:
                run_dirs[seed], attempts[seed] = os.path.join(root, x["dir"]), x["attempt"]
                break
    return {"run_dirs": run_dirs, "attempts": attempts, "missing": [s for s in PRE["seeds"]["controls"] if s not in run_dirs]}


def trial_reading(root, block_dir, cal):
    """Whether an attempt of the trial passes (section 6): every run valid; each protected run loaded what it names and recorded its decisions (its
    start and arm events, checked in its validity, and a feed the arm parsed); at least the registered memory available throughout. Only validity,
    memory and the loading are read: no figure of harm, detection or protection."""
    reasons = []
    mine = [x for x in REC.index_lines(root) + one_pct_rows(root) if x["phase"] == "trial" and os.path.basename(x["block_dir"]) == os.path.basename(block_dir)]
    if not mine:
        return {"passes": False, "reasons": [f"{block_dir}: no run in the indexes"], "runs": 0}
    least = PRE["trial"]["min_memory_kb"]
    for x in mine:
        run_dir = os.path.join(root, x["dir"])
        if not x["valid"]:
            reasons += [f"{x['run']}: invalid: {why}" for why in x["reasons"]] or [f"{x['run']}: invalid"]
            continue
        meta = read_json(os.path.join(run_dir, "run.json"))
        mem = (meta.get("runner") or {}).get("mem_available_min_kb")
        if mem is None or mem < least:
            reasons.append(f"{x['run']}: least memory available {mem} kB, below {least} kB")
        if x["arm"] in (RSTAR, ONE_PCT, GRU):
            shadow = meta.get("shadow") or {}
            if not shadow.get("parsed"):
                reasons.append(f"{x['run']}: the arm recorded no decisions (its feed parsed nothing)")
    return {"passes": not reasons, "reasons": reasons, "runs": len(mine)}


def attempt_reading(root, phase, block_dir, cal):
    """Whether an attempt of the trial or of a control run passed: what a repeat needs to have failed."""
    if phase == "trial":
        return trial_reading(root, block_dir, cal)
    rows = [x for x in REC.index_lines(root) if x["phase"] == phase and x["block_dir"] == block_dir]
    if not rows or not all(x["valid"] for x in rows):
        return {"passes": False, "reasons": ["a run is invalid or missing"]}
    timeline = read_json(os.path.join(root, block_dir, "block.json"))["timeline"]
    ok, why = control_reading(os.path.join(root, rows[0]["dir"]), cal, timeline)
    return {"passes": ok, "reasons": why}


# --- the campaign's end --------------------------------------------------------------------------------------------------

def campaign_state(root, cal):
    """Whether the campaign's last block has ended: {"ended", "why"} (eval/p1b_verdict.campaign_state: only validity is read)."""
    return V.campaign_state(root, cal)


def rerun_reading(root):
    """The re-runs of the campaign in ROOT: {"attempts": {seed: attempts}, "re_run_attempts": attempts beyond each block's first, "blocks_re_run"}.
    The run of R*-1 % is in no index counted here (it has its own)."""
    attempts = {}
    for x in REC.index_lines(root):
        if x["phase"] == "campaign":
            attempts.setdefault(x["block"], set()).add(x["attempt"])
    counts = {seed: len(a) for seed, a in sorted(attempts.items())}
    return {"attempts": counts, "re_run_attempts": sum(n - 1 for n in counts.values()), "blocks_re_run": sorted(s for s, n in counts.items() if n > 1)}


# --- the figures ---------------------------------------------------------------------------------------------------------

_meets = {}


def limits():
    """{"5pct": 0.05, "1pct": 0.01}: the limits the registration names."""
    return dict(PRE["limits"]["lists"])


def allowed(users, budget):
    """The users an arm may act on at `budget`: its share of the users, rounded down, as the verdict counts it (ml/l7v2_verdict.py)."""
    return math.floor(budget * users + 1e-9)


def meets(flagged, users, budget):
    """Whether `flagged` of `users` keeps `budget`, by the verdict's own function (the copy of the verdict module with that budget)."""
    if budget not in _meets:
        _meets[budget] = V.build(budget=budget).J._meets
    return _meets[budget]((flagged, users))


def one_pct_run_dir(root, block_dir_name):
    return os.path.join(root, f"campaign_{PRE['runs']['one_pct_phase_suffix']}", block_dir_name, PRE["runs"]["one_pct_run"])


def run_q(run_dir, timeline, cal):
    """A run's Q in the level window, which the verdict's harm contrasts read."""
    return LH.window_figures(run_dir, cal, timeline, PT.level_window(timeline))["Q"]


def acted_on(run_dirs):
    """(benign users wrongly acted on, benign users, {kind of client: {"flagged", "users"}}) of an arm over its runs, pooled over all attempts, as
    eval/p1_analysis.live_budget reads an arm; a run that never started has acted on nobody."""
    flagged = users = 0
    kinds = {}
    for run_dir in run_dirs:
        if not os.path.isfile(os.path.join(run_dir, D.MANIFEST_FILE)):
            continue
        man = REC.read_json(os.path.join(run_dir, D.MANIFEST_FILE))
        if D.time_origin(man) is None:
            continue
        rec = REC.acted_on(man, P4._events(os.path.join(run_dir, "ban_events.jsonl")), REC.read_json(os.path.join(run_dir, "run.json")).get("budget"))
        flagged += rec["benign_users"]
        users += rec["benign_users_total"]
        kof = D.kind_or_family(man)
        for ent, n in REC.benign_units(man).items():
            kinds.setdefault(str(kof.get(ent)), {"flagged": 0, "users": 0})["users"] += n
        for kind, n in rec["benign_by_kind"].items():
            kinds.setdefault(kind, {"flagged": 0, "users": 0})["flagged"] += n
    return flagged, users, dict(sorted(kinds.items()))


def one_pct_run_dirs(root):
    return [os.path.join(root, x["dir"]) for x in one_pct_rows(root) if x["phase"] == "campaign"]


def arm_reading(run_dirs):
    """What is reported of an arm's legitimate users: flagged, users, and at each limit the users allowed and whether the arm keeps it."""
    flagged, users, kinds = acted_on(run_dirs)
    return {"flagged": flagged, "users": users,
            "limits": {name: {"limit": b, "allowed": allowed(users, b), "meets": meets(flagged, users, b)} for name, b in limits().items()},
            "by_kind": kinds}


def contrast(qa, qb, blocks, pre):
    """A minus B per block, in points of Q, through the verdict's own harm_contrast; `blocks` the blocks both runs are valid in."""
    if not blocks:
        return None
    return J.harm_contrast([qa[b] for b in blocks], [qb[b] for b in blocks], pre)


def range_only(qa, qb, blocks):
    """The contrast given as the mean and the range of the block differences, for fewer valid runs than the registered number of blocks."""
    d = [qa[b] - qb[b] for b in blocks]
    return None if not d else {"n": len(d), "mean_pp": round(sum(d) / len(d), 4), "min_pp": round(min(d), 4), "max_pp": round(max(d), 4)}


def statement(gru_vs_5, gru_vs_1, rstar_meets_5, rstar1_meets_1, gru_meets_1):
    """The statement of the table in section 8, or None (the two contrasts are then given without a common statement). `gru_vs_5` and `gru_vs_1`: the
    registered outcomes of the GRU against R*-5 % and against R*-1 % ('beats', 'equivalent', 'loses' or 'not shown'; `gru_vs_1` None when the
    contrast is only mean and range, fewer than 10 valid runs of R*-1 %); `rstar_meets_5`: R*-5 % keeps 5 %; `rstar1_meets_1`: R*-1 % keeps 1 %;
    `gru_meets_1`: the GRU keeps 1 % in the campaign (a statement about the 1 % limit is made only then)."""
    if gru_vs_1 is None or not gru_meets_1:
        return None
    worse = ("equivalent", "loses")
    if gru_vs_5 == "beats" and gru_vs_1 == "beats":
        return STATEMENTS["both_better"]
    if gru_vs_5 in worse and rstar_meets_5:
        if gru_vs_1 == "beats":
            return STATEMENTS["five_only"]
        if gru_vs_1 in worse and rstar1_meets_1:
            return STATEMENTS["both_suffice"]
    return None


def refused_starts(root):
    """Every web server start that was refused, and its repetition, in the runs of the root: [{"dir", "starts", "refusals": [...]}]."""
    out = []
    for base, _dirs, files in os.walk(root):
        if "server_starts.json" in files:
            rec = read_json(os.path.join(base, "server_starts.json"))
            if rec.get("refusals"):
                out.append({"dir": os.path.relpath(base, root), "starts": rec["starts"], "refusals": rec["refusals"]})
    return sorted(out, key=lambda r: r["dir"])


def server_starts(root):
    """The web server starts of every run of the root: [{"dir", "starts", "refused"}], by directory, the runs with one start among them."""
    out = []
    for base, _dirs, files in os.walk(root):
        if "server_starts.json" in files:
            rec = read_json(os.path.join(base, "server_starts.json"))
            out.append({"dir": os.path.relpath(base, root), "starts": rec["starts"], "refused": len(rec.get("refusals") or [])})
    return sorted(out, key=lambda r: r["dir"])


def repeat_of(root):
    """For a repeat: what its blocks record of the first campaign (its root, what it read); None for a first campaign."""
    for x in REC.index_lines(root):
        if x["phase"] == "campaign":
            return read_json(os.path.join(root, x["block_dir"], "block.json")).get("repeat")
    return None


def report(root, cal):
    """Section 8 over a finished root of P1b."""
    campaign = check_root(root)
    state = campaign_state(root, cal)
    if not state["ended"]:
        raise NotEnded("the campaign's last block has not ended: " + "; ".join(state["why"]))
    invalid = [{"dir": x["dir"], "run": x["run"], "reasons": x["reasons"]} for x in REC.index_lines(root) + one_pct_rows(root) if not x["valid"]]
    read = V.first_campaign(root, cal)
    out = {"study": PB.STUDY, "campaign": campaign, "root": os.path.abspath(root), "repeat": repeat_of(root),
           "re_runs": rerun_reading(root), "server_starts": server_starts(root), "refused_starts": refused_starts(root), "invalid_runs": invalid,
           "limits": limits()}
    if read["invalid"]:
        return {**out, "campaign_reading": "INVALID", "reasons": read["reasons"], "blocks_valid": read["blocks_valid"], "blocks_total": read["blocks_total"],
                "note": "the campaign is INVALID: only the validity of its blocks, its re-runs, the web server's starts and its invalid runs are reported; no figure "
                        "of a protected arm is read until P1b has ended", "blocks_judged": None, "contrasts": None, "acted_on": None, "statement": None}
    pre = VP.load()
    final = A.final_attempts(A.assess_attempts(root, cal, ["C2"]))
    judged, excluded = A.judged_blocks(final, "C2", pre["live_set"]["per_class"]["C2"])
    settings = read_json(os.path.join(root, "campaign", judged[0]["dir"], "block.json"))["settings"] if judged else {}
    one_pct_made = bool(settings.get("one_pct_run", False))
    ids = [b["block"] for b in judged]
    timeline = {b["block"]: read_json(os.path.join(root, "campaign", b["dir"], "block.json"))["timeline"] for b in judged}
    q = {arm: {b["block"]: A.level_q(root, b, REC.RUN.run_name(arm, "C2"), cal) for b in judged} for arm in (U, RSTAR, GRU)}
    ok = {x["block_dir"]: x["valid"] for x in one_pct_rows(root) if x["phase"] == "campaign" and x["run"] == PRE["runs"]["one_pct_run"]}
    valid_one_pct = []
    if one_pct_made:
        for b in judged:
            if ok.get(os.path.join("campaign", b["dir"])):
                q.setdefault(ONE_PCT, {})[b["block"]] = run_q(one_pct_run_dir(root, b["dir"]), timeline[b["block"]], cal)
                valid_one_pct.append(b["block"])
    least = pre["units"]["min_blocks"]
    contrasts = {"view_gru vs R*": contrast(q[GRU], q[RSTAR], ids, pre)}
    gru_vs_1 = (contrasts["view_gru vs R*"] or {}).get("outcome")            # one rule: R*-5 %'s runs are R*-1 %'s too
    if one_pct_made:
        if len(valid_one_pct) >= least:
            contrasts.update({"view_gru vs R*1pct": contrast(q[GRU], q[ONE_PCT], valid_one_pct, pre),
                              "R*1pct vs U": contrast(q[ONE_PCT], q[U], valid_one_pct, pre),
                              "R* vs R*1pct": contrast(q[RSTAR], q[ONE_PCT], valid_one_pct, pre)})
            gru_vs_1 = contrasts["view_gru vs R*1pct"]["outcome"]
        else:
            contrasts.update({"view_gru vs R*1pct": range_only(q[GRU], q[ONE_PCT], valid_one_pct), "R*1pct vs U": range_only(q[ONE_PCT], q[U], valid_one_pct),
                              "R* vs R*1pct": range_only(q[RSTAR], q[ONE_PCT], valid_one_pct)})
            gru_vs_1 = None
    acted = {RSTAR: arm_reading(A.arm_runs(root, RSTAR, "C2")), GRU: arm_reading(A.arm_runs(root, GRU, "C2"))}
    if one_pct_made:
        acted[ONE_PCT] = arm_reading(one_pct_run_dirs(root))
    rstar1 = acted.get(ONE_PCT, acted[RSTAR])
    gru_vs_5 = (contrasts["view_gru vs R*"] or {}).get("outcome")
    said = statement(gru_vs_5, gru_vs_1, acted[RSTAR]["limits"]["5pct"]["meets"], rstar1["limits"]["1pct"]["meets"], acted[GRU]["limits"]["1pct"]["meets"])
    return {**out, "campaign_reading": "ended", "blocks_judged": ids, "blocks_excluded": {str(k): v for k, v in excluded.items()},
            "one_pct_run": one_pct_made, "valid_one_pct_runs": len(valid_one_pct), "contrasts": contrasts, "acted_on": acted, "statement": said}


def lines(rep):
    """The report as text."""
    head = f"P1b, section 8, campaign {rep['campaign']}, read from {rep['root']}: reported and never judged"
    out = [head]
    if rep.get("repeat"):
        first = rep["repeat"].get("first") or {}
        out.append(f"this is the repeat of the first campaign in {rep['repeat']['first_root']}, which read INVALID: {first.get('blocks_valid')} of "
                   f"{first.get('blocks_total')} blocks valid" + (f"; {'; '.join(first.get('reasons') or [])}" if first.get("reasons") else ""))
    re_runs = rep["re_runs"]
    out.append(f"re-runs: {re_runs['re_run_attempts']} re-run attempts in all, in blocks {re_runs['blocks_re_run'] or 'none'}")
    if rep["campaign_reading"] == "INVALID":
        out.append(f"the campaign reads INVALID: {rep['blocks_valid']} of {rep['blocks_total']} blocks valid; " + "; ".join(rep["reasons"]))
        out.append(rep["note"])
    else:
        out.append(f"blocks the reader judges: {rep['blocks_judged']}")
        for name, c in rep["contrasts"].items():
            if c is None:
                out.append(f"  {name}: no block with both runs valid")
            elif "outcome" in c:
                out.append(f"  {name}: {c['mean_pp']:+.2f} points of Q, 95 % interval {c['lo']} to {c['hi']} over {c['n']} blocks: {c['outcome']}")
            else:
                out.append(f"  {name}: mean {c['mean_pp']:+.2f} points, range {c['min_pp']:+.2f} to {c['max_pp']:+.2f} over {c['n']} blocks (fewer than 10: no interval)")
        for arm, a in rep["acted_on"].items():
            out.append(f"  {arm}: {a['flagged']} of {a['users']} legitimate users acted on; " + "; ".join(
                f"{name}: {x['allowed']} allowed, {'meets' if x['meets'] else 'misses'}" for name, x in a["limits"].items()))
            out.append("    by kind of client: " + ", ".join(f"{k} {v['flagged']} of {v['users']}" for k, v in a["by_kind"].items()))
        out.append(f"statement: {rep['statement'] or NO_COMMON}")
        if not rep["one_pct_run"]:
            out.append("R*-1 %: left out (one rule with R*-5 %): the runs of R*-5 % stand for it")
    counts = {}
    for x in rep["server_starts"]:
        counts[x["starts"]] = counts.get(x["starts"], 0) + 1
    out.append(f"web server starts per run ({len(rep['server_starts'])} runs; "
               + ", ".join(f"{n} start{'s' if n != 1 else ''}: {c}" for n, c in sorted(counts.items())) + ")")
    for x in rep["server_starts"]:
        out.append(f"  {x['dir']}: {x['starts']} start{'s' if x['starts'] != 1 else ''}" + (f" ({x['refused']} refused)" if x["refused"] else ""))
    out.append(f"refused starts: {sum(len(r['refusals']) for r in rep['refused_starts'])}")
    for r in rep["refused_starts"]:
        out += [f"  {r['dir']}: start {x['start']} at {x['utc']}: {x['error']}" for x in r["refusals"]]
    out.append(f"invalid runs: {len(rep['invalid_runs'])}")
    for x in rep["invalid_runs"]:
        out += [f"  {x['dir']}: {why}" for why in x["reasons"]] or [f"  {x['dir']}: no reason recorded"]
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("root")
    ap.add_argument("--calibration", required=True)
    ap.add_argument("--json")
    args = ap.parse_args(argv)
    import l7_backend
    try:
        cal = l7_backend.load_record(args.calibration)[0]
        rep = report(args.root, cal)
    except (ValueError, OSError, LH.HarmError) as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 2
    print("\n".join(lines(rep)))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=1, sort_keys=True, default=str)
            fh.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
