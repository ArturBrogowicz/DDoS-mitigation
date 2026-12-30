#!/usr/bin/env python3
"""Validity of the P1b campaign, from the run directories (own code, not the registered reader).
usage: v1_validity.py --code CHECKOUT --root RUNS_ROOT --thresholds DIR"""
import json, glob, os, hashlib, random, collections, subprocess, sys, argparse
AP = argparse.ArgumentParser()
AP.add_argument("--code", required=True); AP.add_argument("--root", required=True); AP.add_argument("--thresholds", required=True)
ARGS = AP.parse_args()
R, CK, TH = ARGS.root, ARGS.code, ARGS.thresholds
def sha(p): return hashlib.sha256(open(p, "rb").read()).hexdigest()
out = {}; fails = []
def need(cond, msg):
    if not cond: fails.append(msg)
# the registered constants (docs/P1B_DESIGN.md sections 12 and 13)
EXP = {"prereg": "5bf2cb84f69c0bb0913406c7d10797f0dfcf77f17fedd2af4658cd6bb8d99ceb",
       "points": "dd3637e20a18dedaecd94f541037eb5aaa1fd0fec341a9d58b746bf1cf83fb36",
       "rules": "07854e20a01fcde4ab5231e79121ab169b935078328d77d25cf0ad1ba35bafc5",
       "rules_1pct": "6eb601ca482700340ac555d9470014b1cbc59400385d87a262590b26192670ec",
       "calibration": "e6b88a8564bbd67c507e1489aae9084ff550fabcb063865e5fd3dd230950bef4",
       "digest": "7005a2edfcbf0acae1737b0a384f52aaa28169f6193fdd56e53eb48d4f2fb01c"}
disk = {"prereg": sha(CK + "/ml/p1b_prereg.json"), "points": sha(TH + "/p1b_points.json"),
        "rules": sha(TH + "/rules_5pct/rules_selection.json"), "rules_1pct": sha(TH + "/rules_1pct/rules_selection.json"),
        "calibration": sha(CK + "/bench/calibration/ddos-mitigation-2026-11-16.json")}
for k, v in disk.items(): need(v == EXP[k], f"disk sha {k}")
out["disk_sha_equal_registered"] = {k: disk[k] == EXP[k] for k in disk}
# health/knees/selection published files
pub = {"health": CK + "/results/2026-12-07_p1-health-ladder-points-keepawake/readings/p1_health_20261207_r2.json",
       "knees": CK + "/results/2026-12-07_p1-health-ladder-points-keepawake/readings/p1_knees_20261207.json",
       "selection": CK + "/results/2026-12-09_p3-learning-curves/sel_l7v2/selection.json"}
prereg = json.load(open(CK + "/ml/p1b_prereg.json"))
for k, p in pub.items():
    reg = prereg["frozen_inputs"][k + "_sha256"]
    need(sha(p) == reg, "disk sha " + k)
    EXP[k] = reg
out["published_inputs_sha_equal_prereg"] = {k: sha(p) == prereg["frozen_inputs"][k + "_sha256"] for k, p in pub.items()}
# code
code_now = {}
rr = json.load(open(R + "/campaign/b3301_a1/M_rstar_C2/run.json"))
for f in rr["provenance"]["files_sha256"]: code_now[f] = sha(CK + "/" + f)
code_hash = hashlib.sha256(json.dumps(code_now, sort_keys=True).encode()).hexdigest()
out["code_sha256_recomputed_from_checkout"] = code_hash
out["checkout_head"] = subprocess.run(["git", "-C", CK, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
out["checkout_status"] = subprocess.run(["git", "-C", CK, "status", "--short"], capture_output=True, text=True).stdout.strip()
# blocks
dirs = sorted(glob.glob(R + "/campaign/*"))
need([os.path.basename(d) for d in dirs] == [f"b{s}_a1" for s in range(3301, 3311)], "block dirs")
out["campaign_dirs"] = [os.path.basename(d) for d in dirs]
out["one_pct_dirs"] = sorted(os.path.basename(d) for d in glob.glob(R + "/campaign_rstar_1pct/*"))
settings = collections.defaultdict(set); frozen = collections.defaultdict(set)
runs_n = 0; order_ok = {}
idx = [json.loads(l) for l in open(R + "/index.jsonl")]
idx1 = [json.loads(l) for l in open(R + "/index_rstar_1pct.jsonl")]
start_time = {}
for x in idx + idx1:
    if x["phase"] == "campaign" and x["event"] == "started": start_time[(x["block"], x["run"])] = x["started_utc"]
for s in range(3301, 3311):
    b = json.load(open(f"{R}/campaign/b{s}_a1/block.json"))
    need(b["seed"] == s and b["block"] == s and b["attempt"] == 1, f"seed/attempt {s}")
    st = b["settings"]
    for k, v in st.items(): settings[k].add(json.dumps(v, sort_keys=True))
    fz = b["frozen"]
    frozen["digest"].add(fz["calibration"]["digest"]); frozen["calibration"].add(fz["calibration"]["sha256"])
    for k in ("health", "knees", "points", "rules", "rules_1pct", "selection"): frozen[k].add(fz[k]["sha256"])
    # drawn order: reimplementation of the registered draw
    base = prereg["runs"]["base_order"]
    names = sorted(base, key=lambda n: base.index(n))
    random.Random(f"{prereg['runs']['order_salt']}|campaign|{s}|").shuffle(names)
    need(names == b["order_all"], f"order_all {s}")
    # order actually run (by start time)
    ran = sorted(((start_time[(s, n)], n) for n in names))
    ran = [n for _, n in ran]
    order_ok[s] = (ran == names, names)
    need(ran == names, f"run order {s}")
    # each run: one start, valid, no refusals, same code
    for n in names:
        d = f"{R}/campaign/b{s}_a1/{n}" if n != "M_rstar1pct_C2" else f"{R}/campaign_rstar_1pct/b{s}_a1/{n}"
        r = json.load(open(d + "/run.json")); runs_n += 1
        ss = json.load(open(d + "/server_starts.json"))
        need(r["checks"]["ok"] and not r["checks"]["reasons"], f"valid {d}")
        need(ss["starts"] == 1 and not ss["refusals"], f"starts {d}")
        code = hashlib.sha256(json.dumps(r["provenance"]["files_sha256"], sort_keys=True).encode()).hexdigest()
        frozen["run_code"].add(code)
        frozen["run_files_equal_disk"].add(str(r["provenance"]["files_sha256"] == code_now))
        for k in ("seed", "study", "campaign", "phase"):
            pass
        need(r["seed"] == s and r["study"] == "p1b" and r["phase"] == "campaign" and r["campaign"] == 1, f"run meta {d}")
out["runs_checked"] = runs_n
need(runs_n == 60, "60 runs")
out["settings_distinct_values_per_key"] = {k: len(v) for k, v in settings.items()}
need(all(len(v) == 1 for v in settings.values()), "settings differ between blocks")
out["frozen_distinct_values"] = {k: sorted(v) if len(v) <= 2 else len(v) for k, v in frozen.items()}
need(all(len(v) == 1 for v in frozen.values()), "frozen differs between blocks")
st0 = json.loads(next(iter(settings["code_sha256"])))
out["settings_code_sha256"] = st0
out["settings_equal_registered"] = {
    "prereg_sha256": json.loads(next(iter(settings["prereg_sha256"]))) == EXP["prereg"],
    "points_sha256": json.loads(next(iter(settings["points_sha256"]))) == EXP["points"],
    "rules_sha256": json.loads(next(iter(settings["rules_sha256"]))) == EXP["rules"],
    "rules_1pct_sha256": json.loads(next(iter(settings["rules_1pct_sha256"]))) == EXP["rules_1pct"],
    "knees_sha256": json.loads(next(iter(settings["knees_sha256"]))) == EXP["knees"],
    "health_sha256": json.loads(next(iter(settings["health_sha256"]))) == EXP["health"],
    "selection_sha256": json.loads(next(iter(settings["selection_sha256"]))) == EXP["selection"],
    "record_digest": json.loads(next(iter(settings["record_digest"]))) == EXP["digest"],
    "calibration_file_sha256": next(iter(frozen["calibration"])) == EXP["calibration"]}
need(all(out["settings_equal_registered"].values()), "settings vs registered")
# index checks
c = [x for x in idx if x["phase"] == "campaign"]; c1 = [x for x in idx1 if x["phase"] == "campaign"]
out["index_campaign"] = {"started": sum(x["event"] == "started" for x in c), "ended_valid": sum(x["event"] == "ended" and x["valid"] for x in c),
    "attempts": sorted({x["attempt"] for x in c}), "one_pct_started": sum(x["event"] == "started" for x in c1),
    "one_pct_ended_valid": sum(x["event"] == "ended" and x["valid"] for x in c1)}
need(out["index_campaign"]["started"] == 50 and out["index_campaign"]["ended_valid"] == 50 and out["index_campaign"]["one_pct_ended_valid"] == 10, "index counts")
need(out["index_campaign"]["attempts"] == [1], "one attempt")
# timing vs thresholds commit
first = min(x["started_utc"] for x in c if x["event"] == "started")
out["first_block_start_utc"] = first
out["thresholds_commit_utc"] = "2026-12-29T14:55:16Z (git log e9a3d3b8)"
need(first > "2026-12-29T14:55:16Z", "start after thresholds")
out["order_check"] = {str(k): v[0] for k, v in order_ok.items()}
out["orders"] = {str(k): v[1] for k, v in order_ok.items()}
out["FAILS"] = fails
print(json.dumps(out, indent=1))
sys.exit(1 if fails else 0)
