"""Descriptive: per (address, UA) key of the cgnat pools and api_bulk, the users behind it and its largest 60 s cost; repository functions as replay_offline.py.
usage: keys_offline.py --code CHECKOUT --root RUNS_ROOT --out OUT.json RUN [RUN ...]   (RUN relative to RUNS_ROOT)"""
import sys, os, json, argparse
AP = argparse.ArgumentParser()
AP.add_argument("--code", required=True); AP.add_argument("--root", required=True); AP.add_argument("--out", required=True)
AP.add_argument("runs", nargs="+")
ARGS = AP.parse_args()
CK = ARGS.code
for p in (CK + "/bench", CK + "/eval", CK + "/ml", CK): sys.path.insert(0, p)
import l7v2_replay as RP, p1_records as REC, p1b_rules as PR, l7_dataset as D
CAL = json.load(open(CK + "/bench/calibration/ddos-mitigation-2026-11-16.json"))
out = {}
for rel in ARGS.runs:
    run_dir = os.path.join(ARGS.root, rel)
    man = REC.read_json(run_dir + "/manifest.json"); items = REC.recording(run_dir)
    truth = RP.ground_truth(items, RP.RunLabels(man)); kof = D.kind_or_family(man)
    mx = PR.key_maxima(items, CAL["route_costs_ms"]); rows = []
    for key, v in mx.items():
        e = truth[0]["rule"].get(key)
        if e is None or e in truth[2]: continue
        rows.append({"entity": e, "kind": str(kof.get(e)), "users_behind": truth[0]["rule_cost"].get(key, 1), "max_cost60_ms": round(v, 1)})
    out[rel] = rows
json.dump(out, open(ARGS.out, "w"))
