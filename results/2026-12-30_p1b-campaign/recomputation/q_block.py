#!/usr/bin/env python3
"""One block: Q per run in the level window, own code (not the registered reader).
Q = share of the judged requests (benign entity on a judged link, route class with an SLO) whose t_intended lies in
[t0+120, t0+240) and that returned 2xx within the route class's SLO, after the never-sent guard of the registration.
The only repository code used: plan_client (the generator's plan of an entity) and route_class (path -> class).
usage: q_block.py --code CHECKOUT --root RUNS_ROOT --out DIR SEED [whole]
CHECKOUT is the repository at the commit of the runs, RUNS_ROOT the directory p1b_runs of the entry (unpacked), DIR receives
q_<seed>.json (level window) or qw_<seed>.json (whole attack window, with `whole`)."""
import sys, os, json, csv, gzip, math, random, collections, argparse
AP = argparse.ArgumentParser()
AP.add_argument("--code", required=True); AP.add_argument("--root", required=True); AP.add_argument("--out", required=True)
AP.add_argument("seed", type=int); AP.add_argument("mode", nargs="?", default="")
ARGS = AP.parse_args()
CK, R = ARGS.code, ARGS.root
sys.path[:0] = [CK + "/ml", CK]
import l7_benign, l7_webapp
CAL = json.load(open(CK + "/bench/calibration/ddos-mitigation-2026-11-16.json"))
SLO = {k: v / 1000.0 for k, v in CAL["slo_ms"].items()}
JUDGED = set(CAL["judged_profiles"])
PLAN_KINDS = set(l7_benign.KINDS) | set(l7_benign.L7V2_KINDS)
AFTER = 10.0
NaN = float("nan")

def read_rows(path):
    op = gzip.open if path.endswith(".gz") else open
    out = []
    with op(path, "rt", newline="") as fh:
        for r in csv.DictReader(fh):
            out.append({"ti": float(r["t_intended"]), "ts": float(r["t_sent"]), "td": float(r["t_done"]), "st": float(r["status"]),
                        "err": r["err"], "cls": r["route_class"], "user": int(r["user"]), "view": int(r["view"]), "origin": float(r["t_origin"])})
    return out

def planned_views(e, dur):
    plan = l7_benign.plan_client(e["kind_or_family"], e["params"], dur, random.Random(e["client_seed"]))
    out = {}
    for u, user in enumerate(plan["users"]):
        if "views" in user:
            for v, view in enumerate(user["views"]):
                out[(u, v)] = (view["t"], [l7_webapp.route_class("GET", p) or "" for w in view["waves"] for p in w], view["pause_s"])
        else:
            t = 0.0
            for v, (path, gap, *_r) in enumerate(user["requests"]):
                out[(u, v)] = (t, [l7_webapp.route_class("GET", path) or ""], gap); t += gap
    return out

def guard(rows, planned, origin, lo, hi):
    by = {}
    for r in rows: by.setdefault((r["user"], r["view"]), []).append(r)
    out, judged = [], set()
    def failed(t, c): return {"ti": t, "ts": NaN, "td": NaN, "st": NaN, "err": "never_sent", "cls": c}
    for user in sorted({u for u, _ in planned}):
        intended = None
        for key in sorted(k for k in planned if k[0] == user):
            t_rel, classes, pause = planned[key]
            intended = origin + t_rel if intended is None else intended
            got = by.get(key, []); judged.add(key)
            sent = [r["ts"] for r in got if not math.isnan(r["ts"])]
            if lo <= intended < hi:
                if not sent or min(sent) - intended > AFTER:
                    out += [failed(intended, c) for c in classes]; got = []
                else:
                    missing = collections.Counter(classes) - collections.Counter(r["cls"] for r in got)
                    out += [failed(intended, c) for c in sorted(missing.elements())]
            out += got
            done = [r["td"] for r in by.get(key, []) if not math.isnan(r["td"])]
            intended = (max(done) if classes and len(done) >= len(classes) else intended) + pause
    out += [r for k, g in by.items() if k not in judged for r in g]
    return out

def q95(v):
    v = sorted(v)
    if not v: return None
    h = (len(v) - 1) * 0.95; lo = int(h); hi = min(lo + 1, len(v) - 1)
    return v[lo] + (v[hi] - v[lo]) * (h - lo)

def q_run(d, win):
    man = json.load(open(d + "/manifest.json"))
    t0 = man["timeline"]["t0_wall"]; lo, hi = t0 + win[0], t0 + win[1]
    n = ok = n_raw = ok_raw = 0; svc = []; unrec = collections.Counter(); nent = 0
    for e in man["entities"]:
        if e["role"] != "benign": continue
        if e["kind_or_family"] not in PLAN_KINDS:
            unrec[e["kind_or_family"]] += 1; continue
        stem = e["entity_id"].replace(":", "_")
        rows = []
        for p in (f"{d}/records/{stem}.csv.gz", f"{d}/records/{stem}.csv"):
            if os.path.isfile(p): rows = read_rows(p); break
        dur = e["schedule"]["stop_s"] - e["schedule"]["start_s"]
        origin = rows[0]["origin"] if rows else t0 + e["schedule"]["start_s"]
        allr = guard(rows, planned_views(e, dur), origin, lo, hi)
        nent += 1
        if e["netem"] not in JUDGED: continue
        for tag, rs in (("g", allr), ("raw", rows)):
            for r in rs:
                if not (lo <= r["ti"] < hi) or r["cls"] not in SLO: continue
                good = r["err"] == "" and not math.isnan(r["ts"]) and not math.isnan(r["td"]) and 200 <= r["st"] < 300 and (r["td"] - r["ts"]) <= SLO[r["cls"]]
                if tag == "g":
                    n += 1; ok += good
                    if good: svc.append(r["td"] - r["ts"])
                else: n_raw += 1; ok_raw += good
    return {"n": n, "ok": ok, "Q": 100.0 * ok / n if n else None, "n_raw": n_raw, "Q_raw_no_guard": 100.0 * ok_raw / n_raw if n_raw else None,
            "p95_s": q95(svc), "entities": nent, "unrecorded_kinds": dict(unrec)}

def main(seed):
    b = json.load(open(f"{R}/campaign/b{seed}_a1/block.json"))
    tl = b["timeline"]
    base = float(tl["baseline_s"])
    whole = ARGS.mode == "whole"
    win = (base, base + float(tl["attack_s"])) if whole else (base + 90.0, base + float(tl["attack_s"]))
    res = {"seed": seed, "window_s": win, "order": b["order_all"], "runs": {}}
    for name, d in [("C", f"{R}/campaign/b{seed}_a1/C"), ("Cp", f"{R}/campaign/b{seed}_a1/Cp"), ("U", f"{R}/campaign/b{seed}_a1/U_C2"),
                    ("R5", f"{R}/campaign/b{seed}_a1/M_rstar_C2"), ("GRU", f"{R}/campaign/b{seed}_a1/M_gru_C2"),
                    ("R1", f"{R}/campaign_rstar_1pct/b{seed}_a1/M_rstar1pct_C2")]:
        res["runs"][name] = q_run(d, win)
    json.dump(res, open(os.path.join(ARGS.out, f"q{'w' if whole else ''}_{seed}.json"), "w"), indent=1)
    print(seed, {k: round(v["Q"], 3) for k, v in res["runs"].items()})
main(ARGS.seed)
