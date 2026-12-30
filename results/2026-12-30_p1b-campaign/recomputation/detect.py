"""Replay of the recorded U runs through each arm at its frozen point (repository replay functions), caught attack entities per arm.
usage: detect.py --code CHECKOUT --root RUNS_ROOT --thresholds DIR --out OUT.json BLOCK [BLOCK ...]"""
import sys, json, argparse
AP = argparse.ArgumentParser()
AP.add_argument("--code", required=True); AP.add_argument("--root", required=True); AP.add_argument("--thresholds", required=True)
AP.add_argument("--out", required=True); AP.add_argument("blocks", nargs="+")
ARGS = AP.parse_args()
CK = ARGS.code
for p in (CK + "/bench", CK + "/eval", CK + "/ml", CK): sys.path.insert(0, p)
import l7v2_replay as RP, p1_records as REC
SEL = CK + "/results/2026-12-09_p3-learning-curves/sel_l7v2/selection.json"
out = {}
for b in ARGS.blocks:
    arms = RP.load_arms(SEL, "cbbb751c2d47c60f01de29468e440d2f1a679f735cc3aa1d7c17ad783a35350b", ARGS.thresholds + "/rules_5pct/rules_selection.json", "07854e20a01fcde4ab5231e79121ab169b935078328d77d25cf0ad1ba35bafc5")
    d = f"{ARGS.root}/campaign/b{b}_a1/U_C2"
    man = REC.read_json(d + "/manifest.json")
    keep = {k: arms[k] for k in ("R*", "view_gru", "hgb", "gru_shuffled")}
    res = RP.replay(REC.recording(d), keep, RP.RunLabels(man))
    out[b] = {"attack_entities": res["attack_entities"], "arms": {k: {"caught": v["caught"], "entities": v["caught_entities"], "benign_flagged": v["benign_units_flagged"], "median_ttd": v["median_ttd_s"]} for k, v in res["arms"].items()}}
    print(b, res["attack_entities"], {k: v["caught"] for k, v in res["arms"].items()}, flush=True)
json.dump(out, open(ARGS.out, "w"))
