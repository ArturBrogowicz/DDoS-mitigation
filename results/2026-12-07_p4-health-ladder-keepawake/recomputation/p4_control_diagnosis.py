#!/usr/bin/env python3
"""Why the attack-free controls of the P4 ladder are healthy on seed 9101 and not on most other seeds: a reading of the
control runs only (arm C of the health steps and ladder blocks, and arm Cp of the health steps), of both days.

    ./venv/bin/python -B p4_control_diagnosis.py --repo . \
        --no-loops RUN_ROOT_OF_2026-12-05 --keepawake RUN_ROOT_OF_2026-12-07 --json OUT.json  > OUT.out

RUN_ROOT is a run root as the runner wrote it (index.jsonl, health/, ladder/) in its published form: the three large logs may
stay gzipped, they are read through gzip. --repo is the repository checkout whose ml/, eval/ and bench/ hold the code of the
runs (the modules used here are identical at the commits that made the two days: see the entry's README).

This is a post hoc, descriptive analysis made after the controls' figures were known. It is not a registered analysis and no
rule judges it. It opens only the directories C and Cp of the runs: no attack run, no harm, no knee figure enters it. Every
number is printed by this script; the tables are the text that goes to stdout, the raw per-run figures go to --json.

What it does:
  1. re-derives Q(C) of every control with the registered eval/p4_runner.run_record and with an own recomputation from the
     client records (eval/l7v2_harm.run_rows) and prints that the two are equal;
  2. checks that ml/p4_traffic.build_plan(seed, ...) reproduces the benign entities of every control's manifest;
  3. plans the benign load per seed with the generator's own functions (ml/l7_benign.plan_client, upload_plan);
  4. reads each control run: realized requests, failure causes, nginx's request times, uploads that held gunicorn's
     workers (access.log, gunicorn.log, error.log), the 1-Hz status samples and their gaps (stub_status.jsonl);
  5. relates the misses of each second to the number of workers held in that second.
"""
import argparse
import collections
import datetime
import glob
import gzip
import json
import math
import os
import random
import re
import sys

import numpy as np

ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
ap.add_argument("--repo", required=True)
ap.add_argument("--no-loops", required=True, dest="r1", help="run root made without the keep-awake loops")
ap.add_argument("--keepawake", required=True, dest="r2", help="run root made with the keep-awake loops")
ap.add_argument("--json", required=True, help="raw per-run figures")
A = ap.parse_args()
REPO = os.path.abspath(A.repo)
for sub in ("", "bench", "eval", "ml"):
    sys.path.insert(0, os.path.join(REPO, sub))
import l7_backend                  # noqa: E402
import l7_benign as LB             # noqa: E402
import l7_webapp as W              # noqa: E402
import l7v2_harm as LH             # noqa: E402
import p4_runner as RUN            # noqa: E402
import p4_traffic as PT            # noqa: E402

CAL_PATH = os.path.join(REPO, "bench", "calibration", "ddos-mitigation-2026-11-16.json")
cal = l7_backend.load_record(CAL_PATH)[0]
SLO = {k: v / 1000.0 for k, v in cal["slo_ms"].items()}
JUDGED = set(cal["judged_profiles"])
COST = cal["route_costs_ms"]
LO, HI, TOT = 30, 240, 270
ROOTS = [("no loops (2026-12-05)", os.path.abspath(A.r1)), ("keep-awake loops (2026-12-07)", os.path.abspath(A.r2))]
SHORT = {"no loops (2026-12-05)": "12-05", "keep-awake loops (2026-12-07)": "12-07"}


def lines_of(path):
    """Text lines of a log, plain or gzipped (path without .gz)."""
    if os.path.isfile(path):
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read().splitlines()
    with gzip.open(path + ".gz", "rt", encoding="utf-8", errors="replace") as fh:
        return fh.read().splitlines()


def route_class(m, uri):
    p = uri.split("?", 1)[0]
    if m not in ("GET", "HEAD"):
        return None
    if p.startswith("/static/"):
        return "C0"
    if p == "/" or p.startswith("/page/"):
        return "C1"
    if p.startswith("/api/"):
        return "C2"
    if p.startswith("/search"):
        return "C3"
    if p == "/export":
        return "C5"
    return None


def pct(a, q):
    return float(np.percentile(a, q)) if len(a) else None


def controls(root):
    """(run id relative to the root, directory) of every C and Cp run, sorted. Nothing else is listed."""
    out = []
    for phase in ("health", "ladder"):
        for b in sorted(glob.glob(os.path.join(root, phase, "b*"))):
            for arm in ("C", "Cp"):
                d = os.path.join(b, arm)
                if os.path.isfile(os.path.join(d, "run.json")):
                    out.append((f"{phase}/{os.path.basename(b)}/{arm}", d))
    return out


def analyse(rid, d):
    with open(os.path.join(d, "manifest.json"), encoding="utf-8") as fh:
        man = json.load(fh)
    with open(os.path.join(d, "run.json"), encoding="utf-8") as fh:
        meta = json.load(fh)
    t0 = man["timeline"]["t0_wall"]
    ents = {e["entity_id"]: e for e in man["entities"] if e["role"] == "benign"}
    by_ip = {e["address"]: e for e in ents.values()}
    rows, _t0, _cover = LH.run_rows(d, man, (0, TOT))
    n = len(rows)
    X = {k: np.array([r[k] for r in rows], dtype=float) for k in ("t_intended", "t_sent", "t_done", "status")}
    err = np.array([r["err"] for r in rows], dtype=object)
    cls = np.array([r["route_class"] for r in rows], dtype=object)
    prof = np.array([r["netem"] for r in rows], dtype=object)
    ent = np.array([r["entity"] for r in rows], dtype=object)
    with np.errstate(invalid="ignore"):
        svc = X["t_done"] - X["t_sent"]
        lim = np.array([SLO.get(c, 0.0) for c in cls])
        answered = (err == "") & ~np.isnan(X["t_sent"]) & ~np.isnan(X["t_done"])
        ok = answered & (X["status"] >= 200) & (X["status"] < 300) & (svc <= lim)
        trel = X["t_intended"] - t0
    win = (trel >= LO) & (trel < HI)
    judged = np.isin(prof, list(JUDGED)) & np.isin(cls, list(SLO))
    wj = win & judged
    R = {"id": rid, "seed": man["seed"], "arm": man["arm"], "halvings": man["halvings"], "rows_total": n,
         "judged_window": int(wj.sum()), "ok_window_judged": int((wj & ok).sum())}
    R["Q"] = 100.0 * R["ok_window_judged"] / R["judged_window"]
    R["by_class"] = {}
    for c in sorted(set(cls)):
        m = cls == c
        sent = m & ~np.isnan(X["t_sent"])
        R["by_class"][c] = {"rows": int(m.sum()), "judged_win": int((m & wj).sum()), "ok_judged_win": int((m & wj & ok).sum()),
                            "rps_win_sent": float((sent & win).sum() / (HI - LO)),
                            "Q_judged_win": 100.0 * (m & wj & ok).sum() / max(1, (m & wj).sum())}
    fail = wj & ~ok
    sent_ = ~np.isnan(X["t_sent"])
    cause = collections.Counter()
    for i in np.where(fail)[0]:
        if err[i] == "dropped":
            cause["dropped"] += 1
        elif not sent_[i]:
            cause["never_sent"] += 1
        elif err[i] != "":
            cause[str(err[i])] += 1
        elif not (200 <= X["status"][i] < 300):
            cause["non_2xx_%d" % X["status"][i]] += 1
        else:
            cause["slow"] += 1
    R["fail_causes_judged_win"] = dict(sorted(cause.items()))
    R["miss_by_profile"] = {k: [int((wj & (prof == k)).sum()), int((fail & (prof == k)).sum())] for k in sorted(set(prof[judged]))}
    ports = np.array([ents[e]["port"] for e in ent])
    R["miss_by_port"] = {str(p): [int((wj & (ports == p)).sum()), int((fail & (ports == p)).sum())] for p in (80, 443)}
    sec = np.floor(trel).astype(int)
    reqs = np.zeros(TOT, int)
    miss = np.zeros(TOT, int)
    for s, f, j in zip(sec, ~ok, judged):
        if j and 0 <= s < TOT:
            reqs[s] += 1
            miss[s] += int(f)
    R["per_s_requests"], R["per_s_misses"] = reqs.tolist(), miss.tolist()
    mw, rw = miss[LO:HI], reqs[LO:HI]
    R["seconds_q_below_95"] = int(((rw > 0) & (100.0 * (rw - mw) / np.maximum(rw, 1) < 95)).sum())
    R["miss_by_third"] = [int(mw[i:i + 70].sum()) for i in (0, 70, 140)]
    R["view_slip_s"] = meta["stall"]["largest_view_slip_s"]
    R["checks_ok"] = meta["checks"]["ok"]
    R["keep_awake"] = bool((meta.get("keep_awake") or {}).get("all_alive_at_stop"))
    # nginx access log: server side
    acc = []
    for line in lines_of(os.path.join(d, "access.log")):
        try:
            acc.append(json.loads(line))
        except ValueError:
            pass
    srv = {"lines": len(acc)}
    ups, gets = [], collections.defaultdict(list)
    for a in acc:
        t_end = a["msec"] - t0
        rt = float(a["rt"])
        ip = a["ip"]
        if ip == "10.0.0.1":
            continue                      # readiness probes of the runner
        if a["method"] == "POST":
            e = by_ip.get(ip)
            ups.append({"end": t_end, "start": t_end - rt, "rt": rt, "status": a["status"], "rlen": a["rlen"],
                        "kind": e["kind_or_family"] if e else None, "profile": e["netem"] if e else None})
        else:
            gets[route_class(a["method"], a["uri"])].append((t_end, rt, a["status"]))
    srv["get_rt"] = {}
    for c, v in gets.items():
        if c in SLO:
            w = np.array([x[1] for x in v if LO <= x[0] < HI])
            srv["get_rt"][c] = {"n_win": int(len(w)), "p50_ms": pct(w * 1000, 50), "p99_ms": pct(w * 1000, 99),
                                "share_rt_over_slo": float((w > SLO[c]).mean()) if len(w) else None}
    srv["get_rps_win_logged"] = sum(1 for v in gets.values() for x in v if LO <= x[0] < HI) / (HI - LO)
    srv["implied_cpu_ms_per_s_win"] = (sum(COST[c] * sum(1 for x in v if LO <= x[0] < HI) for c, v in gets.items() if c in COST)
                                       + COST["C2"] * sum(1 for u in ups if LO <= u["end"] < HI and u["status"] == 200)) / (HI - LO)
    srv["uploads_by_status"] = dict(sorted(collections.Counter(str(u["status"]) for u in ups).items()))
    # a worker killed by gunicorn's timeout (an upload ended 500) is held for at most 31 s
    for u in ups:
        u["end_w"] = min(u["end"], u["start"] + 31.0) if u["status"] == 500 else u["end"]
    hold = np.zeros(TOT)
    for u in ups:
        for s in range(max(0, int(math.floor(u["start"]))), min(TOT, int(math.ceil(u["end_w"])))):
            hold[s] += max(0.0, min(u["end_w"], s + 1) - max(u["start"], s))
    hw = hold[LO:HI]
    srv["hold_mean_win"] = float(hw.mean())
    srv["hold_series"] = [round(float(x), 2) for x in hold]
    srv["seconds_hold_ge_4_win"] = int((hw >= 4).sum())
    srv["seconds_hold_all5_win"] = int((hw >= 4.99).sum())
    ge4 = hw >= 4
    srv["misses_in_hold_ge_4_seconds"] = int(mw[ge4].sum())
    srv["misses_total_win"] = int(mw.sum())
    srv["uploads_raw"] = [[round(u["start"], 1), round(u["end"], 1), u["kind"], u["profile"], u["status"], u["rlen"]]
                          for u in sorted(ups, key=lambda x: x["start"])]
    g = lines_of(os.path.join(d, "gunicorn.log"))

    def tt(line):
        m = re.match(r"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \+0000\]", line)
        return (datetime.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp() - t0
                if m else None)
    wt_ev = [tt(l) for l in g if "WORKER TIMEOUT" in l]
    n500 = sorted((u for u in ups if u["status"] == 500), key=lambda x: x["start"])
    free, matched = sorted(x for x in wt_ev if x is not None), 0
    for u in n500:
        cand = [x for x in free if u["start"] + 28 <= x <= u["start"] + 34]
        if cand:
            free.remove(cand[0])
            matched += 1
    srv["gunicorn"] = {"worker_class": next((l.split("Using worker: ")[1] for l in g if "Using worker" in l), None),
                       "worker_timeouts": len(wt_ev), "uploads_500": len(n500), "uploads_500_matched_28_34s": matched}
    # 1-Hz status samples and their gaps
    ts = np.array([json.loads(l)["t"] for l in lines_of(os.path.join(d, "stub_status.jsonl")) if l.strip()])
    gaps = np.diff(ts)
    srv["stub"] = {"samples": int(len(ts)), "max_gap_s": float(gaps.max()), "gaps_ge_1_5s": int((gaps >= 1.5).sum())}
    R["server"] = srv
    R["uploaders"] = [[e["entity_id"], e["kind_or_family"], e["netem"]] for e in ents.values()
                      if e["kind_or_family"] in ("uploader", "slow_uploader")]
    R["manifest_entities_benign"] = len(ents)
    # the registered tool's own Q(C) of the same directory, and the plan check
    rec = RUN.run_record(d, cal)
    R["Q_registered"] = rec["Q"]
    R["control_reasons_registered"] = rec["control_reasons"]
    R["Q_equal"] = abs(rec["Q"] - R["Q"]) < 1e-9
    plan = PT.build_plan(man["seed"], "pilot", halvings=man["halvings"])
    P = {e["entity_id"]: e for e in plan["entities"]}
    keys = ("address", "client_seed", "params", "netem", "port", "kind_or_family", "subseed")
    R["plan_differences"] = len([k for k in P if k not in ents or any(P[k][x] != ents[k][x] for x in keys)]) + (len(P) != len(ents))
    return R


# ---------------------------------------------------------------- the plan, per seed
def group_of(e):
    return {"tpcw_browsing": "browser", "cgnat_browsers": "cgnat", "search_user": "search", "api_bulk": "api_bulk",
            "crawler_polite": "crawler", "uploader": "uploader", "slow_uploader": "slow_uploader"}[e["kind_or_family"]]


def entity_window(e):
    """requests of one benign entity by class, counted at the nominal start of their view, in [30, 240) s; uploads as POST."""
    kind = e["kind_or_family"]
    rng = random.Random(e["client_seed"])
    dur = e["schedule"]["stop_s"] - e["schedule"]["start_s"]
    c = collections.Counter()
    if kind in ("uploader", "slow_uploader"):
        if kind == "slow_uploader":
            return c          # one body at 2,000 B/s outlasts the run: no work is done before it ends
        t = 0.0
        for _body, think in LB.upload_plan(e["params"], dur, rng):
            if LO <= t < HI:
                c["POST"] += 1
            t += think
        return c
    plan = LB.plan_client(kind, e["params"], dur, rng)
    for user in plan["users"]:
        if "views" in user:
            for v in user["views"]:
                for w in v["waves"]:
                    for p in w:
                        if LO <= v["t"] < HI:
                            c[W.route_class("GET", p) or "none"] += 1
        else:
            t = 0.0
            for path, gap, *_ in user["requests"]:
                if LO <= t < HI:
                    c[W.route_class("GET", path) or "none"] += 1
                t += gap
    return c


plans = {}
for seed in range(9101, 9107):
    for h in (0, 1):
        p = PT.build_plan(seed, "pilot", halvings=h)
        tot = collections.Counter()
        for e in p["entities"]:
            tot.update(entity_window(e))
        E = p["entities"]
        plans[f"{seed}_h{h}"] = {
            "browsers": p["browser_devices"], "entities": len(E),
            "rps": {k: v / (HI - LO) for k, v in tot.items()},
            "get_rps": sum(v for k, v in tot.items() if k != "POST") / (HI - LO),
            "cpu_ms_per_s": (sum(COST[k] * n for k, n in tot.items() if k in COST) + COST["C2"] * tot.get("POST", 0)) / (HI - LO),
            "uploaders": [e["netem"] for e in E if e["kind_or_family"] == "uploader"],
            "slow": [e["netem"] for e in E if e["kind_or_family"] == "slow_uploader"],
            "cgnat": [(e["params"]["users"], e["netem"]) for e in E if e["kind_or_family"] == "cgnat_browsers"]}

# ---------------------------------------------------------------- the control runs
RES = []
for label, root in ROOTS:
    for rid, d in controls(root):
        RES.append(dict(analyse(f"{SHORT[label]} {rid}", d), day=SHORT[label]))
with open(A.json, "w", encoding="utf-8") as fh:
    json.dump({"plans": plans, "runs": RES}, fh, indent=1, sort_keys=True, default=float)
    fh.write("\n")


def rank(v):
    o = np.argsort(np.argsort(v, kind="stable"), kind="stable").astype(float)
    for x in set(v):
        idx = [i for i, y in enumerate(v) if y == x]
        o[idx] = np.mean(o[idx])
    return o


def spearman(x, y):
    return float(np.corrcoef(rank(list(x)), rank(list(y)))[0, 1])


P = print
P("# Control runs of the P4 health steps and ladders: diagnosis (post hoc, descriptive; controls only)\n")
P(f"{len(RES)} control runs read: {sum(r['day'] == '12-05' for r in RES)} without loops (2026-12-05), "
  f"{sum(r['day'] == '12-07' for r in RES)} with keep-awake loops (2026-12-07). Only the directories C and Cp were opened.\n")
P("## Checks\n")
P("| run | seed | Q(C) registered (run_record) | Q recomputed | equal | plan = manifest (differences) | run valid (checks.ok) | keep-awake loops all alive at the stop (False: run made without loops) |")
P("|---|---|---|---|---|---|---|---|")
for r in RES:
    P(f"| {r['id']} | {r['seed']} | {r['Q_registered']:.6f} | {r['Q']:.6f} | {'yes' if r['Q_equal'] else 'NO'} | "
      f"{r['plan_differences']} | {r['checks_ok']} | {r['keep_awake']} |")
P(f"\nQ equal in {sum(r['Q_equal'] for r in RES)} of {len(RES)} runs; plan differences in total {sum(r['plan_differences'] for r in RES)}.\n")

P("## T1 planned benign load per seed (window 30-240 s; nominal view starts; requests per second)\n")
P("| seed | halvings | browsers | entities | GET/s | C0 | C1 | C2 | C3 | C5 | uploads/s | CPU ms/s of 2000 |")
P("|---|---|---|---|---|---|---|---|---|---|---|---|")
for seed in range(9101, 9107):
    for h in (0, 1):
        p = plans[f"{seed}_h{h}"]
        q = p["rps"]
        P(f"| {seed} | {h} | {p['browsers']} | {p['entities']} | {p['get_rps']:.1f} | {q.get('C0', 0):.1f} | {q.get('C1', 0):.1f} | "
          f"{q.get('C2', 0):.1f} | {q.get('C3', 0):.2f} | {q.get('C5', 0):.3f} | {q.get('POST', 0):.2f} | {p['cpu_ms_per_s']:.0f} |")
h0 = [plans[f"{s}_h0"] for s in range(9101, 9107)]
P(f"\nAt 0 halvings: GET/s {min(p['get_rps'] for p in h0):.1f}-{max(p['get_rps'] for p in h0):.1f}, "
  f"CPU {min(p['cpu_ms_per_s'] for p in h0):.0f}-{max(p['cpu_ms_per_s'] for p in h0):.0f} ms/s of 2000 "
  f"({100 * min(p['cpu_ms_per_s'] for p in h0) / 2000:.1f}-{100 * max(p['cpu_ms_per_s'] for p in h0) / 2000:.1f} %).\n")

P("## T2 outcome per control run (judged requests, window 30-240 s)\n")
P("| run | seed | Q(C) % | judged n | failures by cause | C0 Q % (n) | C1 Q % (n) | C2 Q % (n) | C3 Q % (n) | seconds with Q < 95 | misses by thirds | largest view slip s |")
P("|---|---|---|---|---|---|---|---|---|---|---|---|")
for r in RES:
    bc = r["by_class"]

    def cq(c):
        return f"{bc[c]['Q_judged_win']:.1f} ({bc[c]['judged_win']})" if c in bc and bc[c]["judged_win"] else "-"
    P(f"| {r['id']} | {r['seed']} | {r['Q']:.2f} | {r['judged_window']} | {r['fail_causes_judged_win']} | {cq('C0')} | {cq('C1')} | "
      f"{cq('C2')} | {cq('C3')} | {r['seconds_q_below_95']} | {r['miss_by_third']} | {r['view_slip_s']:.2f} |")

P("\n## T3 realized load and the server's view (window 30-240 s)\n")
P("| run | sent GET/s C0 | C1 | C2 | C3 | nginx-logged GET/s | route-cost CPU implied by the log ms/s | nginx request time over the SLO: C0 | C1 | C3 | status samples | largest gap s | gaps >= 1.5 s |")
P("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
for r in RES:
    bc, s = r["by_class"], r["server"]
    g = s["get_rt"]
    P(f"| {r['id']} | {bc['C0']['rps_win_sent']:.1f} | {bc['C1']['rps_win_sent']:.1f} | {bc['C2']['rps_win_sent']:.1f} | "
      f"{bc['C3']['rps_win_sent']:.2f} | {s['get_rps_win_logged']:.1f} | {s['implied_cpu_ms_per_s_win']:.0f} | "
      f"{100 * g['C0']['share_rt_over_slo']:.1f} % | {100 * g['C1']['share_rt_over_slo']:.1f} % | {100 * g['C3']['share_rt_over_slo']:.1f} % | "
      f"{s['stub']['samples']} | {s['stub']['max_gap_s']:.2f} | {s['stub']['gaps_ge_1_5s']} |")

P("\n## T4 workers of the application server held by uploads (window 30-240 s)\n")
P("Held = uploads open at the nginx, an upload that ended 500 counted for at most 31 s (gunicorn's worker timeout is 30 s); 5 workers.\n")
P("| run | profiles of the 4 uploaders | mean workers held | free of 5 | seconds with >= 4 held | seconds with all 5 held | misses | misses in seconds with >= 4 held | worker timeouts | uploads 500 matched to a timeout | uploads 200/400/500 | Q(C) % |")
P("|---|---|---|---|---|---|---|---|---|---|---|---|")
for r in RES:
    s = r["server"]
    u = s["uploads_by_status"]
    prof = ", ".join(x[2] for x in r["uploaders"] if x[1] == "uploader")
    P(f"| {r['id']} | {prof} | {s['hold_mean_win']:.2f} | {5 - s['hold_mean_win']:.2f} | {s['seconds_hold_ge_4_win']} | "
      f"{s['seconds_hold_all5_win']} | {s['misses_total_win']} | {s['misses_in_hold_ge_4_seconds']} | {s['gunicorn']['worker_timeouts']} | "
      f"{s['gunicorn']['uploads_500_matched_28_34s']}/{s['gunicorn']['uploads_500']} | "
      f"{u.get('200', 0)}/{u.get('400', 0)}/{u.get('500', 0)} | {r['Q']:.2f} |")
tot_all = sum(r["server"]["misses_total_win"] for r in RES)
P("")
for day in ("12-05", "12-07"):
    for seed in range(9101, 9107):
        rs = [r for r in RES if r["day"] == day and r["seed"] == seed and r["arm"] == "C"]
        if rs:
            m, m4 = sum(r["server"]["misses_total_win"] for r in rs), sum(r["server"]["misses_in_hold_ge_4_seconds"] for r in rs)
            P(f"- {day} seed {seed}: {m} misses over {len(rs)} C run(s), {m4} of them in seconds with >= 4 workers held "
              f"({100 * m4 / m if m else 0:.0f} %)")

P("\n## T5 profiles of the uploaders and CGNAT pools per seed, at 0 and 1 halvings (ml/p4_traffic.build_plan)\n")
P("| seed | uploaders at 0 halvings | uploaders at 1 halving | CGNAT-12 / CGNAT-24 at 0 | at 1 |")
P("|---|---|---|---|---|")
for seed in range(9101, 9107):
    a0, a1 = plans[f"{seed}_h0"], plans[f"{seed}_h1"]
    P(f"| {seed} | {', '.join(a0['uploaders'])} | {', '.join(a1['uploaders'])} | {a0['cgnat'][0][1]} / {a0['cgnat'][1][1]} | {a1['cgnat'][0][1]} / {a1['cgnat'][1][1]} |")
P("\nOne halving drops the last 20 browser devices; the benign entities that remain keep index, sub-seed and parameters, but the netem "
  "profiles are dealt again over the remaining entities, so the uploaders' profiles can change (compare the two columns).")

# held-worker occupancy per profile: worker-seconds per second per client in the window, from the control runs' own access logs
occ = collections.defaultdict(list)
for r in RES:
    n_by = collections.Counter(x[2] for x in r["uploaders"])
    tot = collections.defaultdict(float)
    for s0, e0, kind, prof, st, rl in r["server"]["uploads_raw"]:
        end_w = min(e0, s0 + 31.0) if st == 500 else e0
        tot["slow" if kind == "slow_uploader" else prof] += max(0.0, min(end_w, HI) - max(s0, LO))
    for prof, n in n_by.items():
        key = "slow" if prof == "rate_16kbit" else prof
        occ[key].append(tot[key] / (HI - LO) / n)
P("\nWorkers held per client (worker-seconds per second, window 30-240 s; one value per client group per control run):\n")
P("| client profile | mean | min | max | runs |")
P("|---|---|---|---|---|")
for k in sorted(occ):
    v = occ[k]
    P(f"| {'slow uploader (16 kbit/s)' if k == 'slow' else k} | {np.mean(v):.2f} | {np.min(v):.2f} | {np.max(v):.2f} | {len(v)} |")

P("\n## T6 misses against the workers held in that second (C runs of the health steps and ladders, both days pooled; window seconds)\n")
P("Held per second as in T4; \"all 5 held\" is a held value of 4.99 or more, \"4 to < 5\" is 4 up to 4.99.\n")
P("| workers held in the second | seconds | judged requests | misses | miss rate |")
P("|---|---|---|---|---|")
Cs = [r for r in RES if r["arm"] == "C"]
bins = [("< 3", lambda h: h < 3), ("3 to < 4", lambda h: (h >= 3) & (h < 4)), ("4 to < 5", lambda h: (h >= 4) & (h < 4.99)),
        ("all 5 held", lambda h: h >= 4.99)]
for name, f in bins:
    ns = nr = nm = 0
    for r in Cs:
        hw = np.array(r["server"]["hold_series"][LO:HI])
        m = f(hw)
        ns += int(m.sum())
        nr += int(np.array(r["per_s_requests"][LO:HI])[m].sum())
        nm += int(np.array(r["per_s_misses"][LO:HI])[m].sum())
    P(f"| {name} | {ns} | {nr} | {nm} | {100 * nm / nr:.1f} % |")
P(f"\n({len(Cs)} C runs.)\n")

P("## T7 rank correlations over the six seeds (descriptive, n = 6; Q(C) of the ladder's C run of each seed)\n")
P("| day | planned CPU (0 halvings) against Q(C) | mean workers held against Q(C) |")
P("|---|---|---|")
for day in ("12-05", "12-07"):
    rs = sorted((r for r in RES if r["day"] == day and r["arm"] == "C" and r["id"].split()[1].startswith("ladder")), key=lambda r: r["seed"])
    q = [r["Q"] for r in rs]
    cpu = [plans[f"{r['seed']}_h0"]["cpu_ms_per_s"] for r in rs]
    hd = [r["server"]["hold_mean_win"] for r in rs]
    P(f"| {day} ({len(rs)} seeds) | {spearman(cpu, q):+.2f} | {spearman(hd, q):+.2f} |")

P("\n## T8 1-Hz status samples of the control runs (270 expected per run)\n")
P("| run | Q(C) % | samples | largest gap s | gaps of 1.5 s or more |")
P("|---|---|---|---|---|")
for r in RES:
    s = r["server"]["stub"]
    P(f"| {r['id']} | {r['Q']:.2f} | {s['samples']} | {s['max_gap_s']:.2f} | {s['gaps_ge_1_5s']} |")
P("\nLadder controls of 2026-12-05: " + "; ".join(
    f"{r['id'].split('/')[1].split('_')[-1]} {r['server']['stub']['gaps_ge_1_5s']} gaps, {r['server']['stub']['samples']} samples"
    for r in RES if r["day"] == "12-05" and r["id"].split()[1].startswith("ladder")))
