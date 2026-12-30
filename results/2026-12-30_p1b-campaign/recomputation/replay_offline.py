#!/usr/bin/env python3
"""Descriptive, post hoc: the registered rule R*-5 % and the GRU applied offline, with the repository's replay functions that
ml/p1b_rules.py uses (l7v2_replay.RulePath / replay, p1_records.recording, p1b_rules.key_maxima), to run directories.
usage: replay_offline.py --code CHECKOUT --root RUNS_ROOT --thresholds DIR --out OUT.json RUN [RUN ...]
RUN is a run directory relative to RUNS_ROOT (for example campaign/b3301_a1/C); the output is keyed by it. GRU=0 in the
environment leaves the GRU out."""
import sys, os, json, collections, argparse
AP = argparse.ArgumentParser()
AP.add_argument("--code", required=True); AP.add_argument("--root", required=True); AP.add_argument("--thresholds", required=True)
AP.add_argument("--out", required=True); AP.add_argument("runs", nargs="+")
ARGS = AP.parse_args()
CK = ARGS.code
for p in (CK + "/bench", CK + "/eval", CK + "/ml", CK):
    sys.path.insert(0, p)
import l7v2_replay as RP
import p1_records as REC
import p1b_rules as PR
import l7_dataset as D
TH = ARGS.thresholds
CAL = json.load(open(CK + "/bench/calibration/ddos-mitigation-2026-11-16.json"))
SEL = CK + "/results/2026-12-09_p3-learning-curves/sel_l7v2/selection.json"
SELSHA = "cbbb751c2d47c60f01de29468e440d2f1a679f735cc3aa1d7c17ad783a35350b"
RULES = TH + "/rules_5pct/rules_selection.json"
RULESHA = "07854e20a01fcde4ab5231e79121ab169b935078328d77d25cf0ad1ba35bafc5"
want_gru = os.environ.get("GRU", "1") == "1"
arms_all = RP.load_arms(SEL, SELSHA, RULES, RULESHA)
out = {}
for rel in ARGS.runs:
    run_dir = os.path.join(ARGS.root, rel)
    man = REC.read_json(run_dir + "/manifest.json")
    items = REC.recording(run_dir)
    labels = RP.RunLabels(man)
    arms = {"R*": arms_all["R*"]}
    if want_gru: arms["view_gru"] = arms_all["view_gru"]
    res = RP.replay(items, arms, labels)
    truth = RP.ground_truth(items, labels)
    kof = D.kind_or_family(man); t0 = D.time_origin(man)
    ent_info = truth[1]
    # decision time of every flagged benign key of the rule, from the path itself
    decided, _c = arms["R*"].run(items)
    flagged = []
    for key, t in decided.items():
        e = truth[0]["rule"].get(key)
        if e is None or e in truth[2]: continue
        flagged.append({"entity": e, "kind": str(kof.get(e)), "t_rel": round(t - t0, 1), "users_behind_key": truth[0]["rule_cost"].get(key, 1), "units": truth[3].get(e, 1)})
    maxima = PR.key_maxima(items, CAL["route_costs_ms"])        # {(address, ua_h): largest cost_60 over polls}
    per_ent = {}
    for key, v in maxima.items():
        e = truth[0]["rule"].get(key)
        if e is None or e in truth[2]: continue
        per_ent.setdefault(e, []).append((v, truth[0]["rule_cost"].get(key, 1)))
    km = [{"kind": str(kof.get(e)), "max_cost60_ms": round(max(v for v, _ in lst), 1), "users": truth[3].get(e, 1), "keys": len(lst)} for e, lst in per_ent.items()]
    out[rel] = {"benign_units": res["benign_units"], "attack_entities": res["attack_entities"],
                    "R*": {k: res["arms"]["R*"][k] for k in ("benign_units_flagged", "benign_units_flagged_by_kind", "caught", "attack_entities", "threshold", "consecutive")},
                    "gru": ({k: res["arms"]["view_gru"][k] for k in ("benign_units_flagged", "benign_units_flagged_by_kind", "caught")} if want_gru else None),
                    "flagged_keys": flagged, "per_entity_max": km}
    print(rel, res["benign_units"], res["arms"]["R*"]["benign_units_flagged"], (res["arms"]["view_gru"]["benign_units_flagged"] if want_gru else "-"), flush=True)
json.dump(out, open(ARGS.out, "w"), indent=1)
