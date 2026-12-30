"""Offline application of R*-5 % and of the GRU to the control runs and to the campaign's runs, by arm and by kind of client.
usage: off_analyse.py DIR OUT.json   (DIR holds the out_*.json of replay_offline.py)"""
import json, glob, collections, statistics, sys, os
D = {}
for f in sorted(glob.glob(os.path.join(sys.argv[1], "out_*.json"))): D.update(json.load(open(f)))
def grp(path):
    if path.startswith("controls/"): return "controls C (no attack, seeds 9301-9320)"
    n = path.rstrip("/").split("/")[-1]
    if path.startswith("campaign_rstar_1pct/"): n = "M_rstar1pct_C2"
    return {"C": "campaign C", "Cp": "campaign Cp", "U_C2": "campaign U", "M_rstar_C2": "campaign M R*-5%", "M_gru_C2": "campaign M GRU", "M_rstar1pct_C2": "campaign M R*-1%"}[n]
agg = collections.defaultdict(lambda: {"runs": 0, "units": 0, "R": 0, "G": 0, "Rk": collections.Counter(), "Gk": collections.Counter(), "Runits": collections.Counter()})
for p, v in D.items():
    a = agg[grp(p)]; a["runs"] += 1; a["units"] += v["benign_units"]; a["R"] += v["R*"]["benign_units_flagged"]
    a["G"] += (v["gru"] or {}).get("benign_units_flagged", 0)
    for k, n in v["R*"]["benign_units_flagged_by_kind"].items(): a["Rk"][k] += n
    for k, n in (v["gru"] or {}).get("benign_units_flagged_by_kind", {}).items(): a["Gk"][k] += n
for g, a in agg.items():
    print(f"{g:40s} runs {a['runs']:2d} users {a['units']:5d}  R*-5% offline flagged {a['R']:4d}  GRU offline flagged {a['G']:3d}")
    print("     R* by kind:", dict(a["Rk"].most_common())); print("     GRU by kind:", dict(a["Gk"].most_common()))
# per-kind max cost60 distribution, controls vs campaign C
thr = 673.3
def kindstats(sel):
    k = collections.defaultdict(list)
    for p, v in D.items():
        if sel(p):
            for e in v["per_entity_max"]: k[e["kind"]].append(e["max_cost60_ms"])
    return k
for name, sel in (("controls", lambda p: p.startswith("controls/")), ("campaign C+Cp", lambda p: p.endswith("/C") and p.startswith("campaign/") or p.endswith("/Cp")), ("campaign U", lambda p: p.endswith("U_C2")), ("campaign M R*-5%", lambda p: p.endswith("M_rstar_C2"))):
    ks = kindstats(sel)
    print("\nentity max of the 60 s cost, ms; entities / above 673.3 / median / max   --", name)
    for kind, v in sorted(ks.items()):
        print(f"   {kind:16s} n {len(v):4d} above {sum(1 for x in v if x > thr):3d} median {statistics.median(v):8.1f} max {max(v):8.1f}")
json.dump({g: {"runs": a["runs"], "users": a["units"], "R_flagged": a["R"], "GRU_flagged": a["G"], "R_by_kind": dict(a["Rk"]), "GRU_by_kind": dict(a["Gk"])} for g, a in agg.items()}, open(sys.argv[2], "w"), indent=1)
