#!/usr/bin/env python3
"""Re-derive the figures of docs/P1_SERVER_HEALTH_DEPARTURE_2026-12.md from the run files.

usage:  ./venv/bin/python -B -I health_departure_figures.py ROOT [--old-root DIR] [--repo DIR]

ROOT       the directory that holds `health/b9001_a1_h1` and `index.jsonl` (the P1 root of 2026-12-07). The speed-hold step of that day
           is read from `keepawake/h1_keepawake.json` and `step_logs/speed_hold_20261207T1302Z.log` beside ROOT (the entry's own).
--old-root the P1 root of 2026-12-05 (holds `smoke/b9001_a2` and `index.jsonl`); default: a sibling directory of ROOT
           named `p1_runs`, if it exists. Without it, the figures that rest on the 2026-12-05 runs are not derived.
--repo     a checkout of the code that ran the health step (default: the nearest parent of this script or of the working
           directory that holds eval/l7v2_harm.py and bench/calibration/). The registered functions are used from there:
           eval/l7v2_harm.py (run_rows, metrics, server_q, control_health), ml/p1_traffic.py (build_block).

Reads the run files only; writes nothing. Only controls (C and Cp) of the two named steps are read for figures. Of the
attack and mitigated runs of 2026-12-05 only the index lines (validity and reasons), the manifest's address count and
run.json's runner loop gap are read; no Q, p95, dQ, ban count or verdict figure of any of them is computed.

Every figure is printed next to the sentence of the note that it supports, with the value the note states and whether the
derived value equals it ("match yes/no"). A mismatch is printed, never adjusted. Exit status 0 when the script ran through,
2 when an input is missing.
"""
import argparse
import collections
import hashlib
import json
import math
import os
import random
import re
import statistics
import sys

sys.dont_write_bytecode = True

W_CONTROLS = ("C", "Cp")
STEP = "health/b9001_a1_h1"
CHECKS = []          # (id, sentence, note value, derived value, match)


def fail(msg):
    print("ERROR:", msg, file=sys.stderr)
    sys.exit(2)


def find_repo(arg):
    cands = [arg] if arg else []
    if not arg:
        here = os.path.dirname(os.path.abspath(__file__))
        for start in (here, os.getcwd()):
            d = start
            while True:
                cands.append(d)
                parent = os.path.dirname(d)
                if parent == d:
                    break
                d = parent
    for d in cands:
        if os.path.isfile(os.path.join(d, "eval", "l7v2_harm.py")) and os.path.isdir(os.path.join(d, "bench", "calibration")):
            return os.path.abspath(d)
    fail("no checkout with eval/l7v2_harm.py found; pass --repo")


ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
ap.add_argument("root")
ap.add_argument("--old-root")
ap.add_argument("--repo")
args = ap.parse_args()
ROOT = os.path.abspath(args.root)
OLD = args.old_root or os.path.join(os.path.dirname(ROOT), "p1_runs")
OLD = os.path.abspath(OLD) if os.path.isdir(OLD) else None
REPO = find_repo(args.repo)
for p in (os.path.join(REPO, "ml"), os.path.join(REPO, "eval"), os.path.join(REPO, "bench"), REPO):
    sys.path.insert(0, p)
if not os.path.isdir(os.path.join(ROOT, STEP)):
    fail(f"{ROOT}/{STEP} not found")

import numpy as np                                    # noqa: E402
import l7v2_harm as LH                                # noqa: E402
import l7_backend, l7_dataset, l7_ingest, l7_webapp, l7_benign   # noqa: E402,E401
import p1_traffic as PT                               # noqa: E402

if not hasattr(LH, "client_side_reported"):
    fail("the checkout predates the server-side health code (eval/l7v2_harm.py without per-class server_q)")
try:
    from scipy.optimize import linear_sum_assignment
except ImportError:                                   # the point reading needs it; the rest does not
    linear_sum_assignment = None

CAL_PATH = os.path.join(REPO, "bench", "calibration", "ddos-mitigation-2026-11-16.json")
cal, _s, _t = l7_backend.load_record(CAL_PATH)
SLO = {k: v / 1000.0 for k, v in cal["slo_ms"].items()}
JUDGED = set(cal["judged_profiles"])


def sha(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def jload(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def say(*a):
    print(*a)


def check(cid, sentence, note, derived, kind="num"):
    """Print one comparison of a figure of the note with the derived one."""
    if kind == "num":
        ok = round(float(derived), 2) == float(note)
        shown = f"{float(derived):.2f}"
    elif kind == "about":                 # the note says 'about X': the derived value rounds to X at the note's precision
        ok = abs(float(derived) - float(note)) <= 0.5
        shown = f"{float(derived):.2f}"
    elif kind == "one":                   # the note gives one decimal: the derived value rounds to it
        ok = round(float(derived), 1) == float(note)
        shown = f"{float(derived):.2f}"
    else:
        ok = derived == note
        shown = str(derived)
    CHECKS.append((cid, sentence, str(note), shown, ok))
    say(f"  [{cid}] note: {note}   derived: {shown}   match {'yes' if ok else 'NO'}")


def head(title):
    say()
    say("=" * 110)
    say(title)
    say("=" * 110)


def quote(s):
    say(f'  note: "{s}"')


# ---------------------------------------------------------------------------------------------------------------------
say("Re-derivation of the figures of docs/P1_SERVER_HEALTH_DEPARTURE_2026-12.md")
say(f"root           {os.path.basename(ROOT)}   step {STEP}")
say(f"older root     {os.path.basename(OLD) if OLD else 'not given: the figures of 2026-12-05 are not derived'}")
say(f"calibration    bench/calibration/ddos-mitigation-2026-11-16.json  sha256 {sha(CAL_PATH)}")
for rel in ("eval/l7v2_harm.py", "ml/p1_traffic.py", "ml/l7_gen.py", "ml/l7_benign.py"):
    say(f"code           {rel}  sha256 {sha(os.path.join(REPO, rel))}")

blk = jload(os.path.join(ROOT, STEP, "block.json"))
TL = blk["timeline"]
WIN = (float(TL["baseline_s"]), float(TL["baseline_s"]) + float(TL["attack_s"]))
TOTAL = sum(float(TL[k]) for k in ("baseline_s", "attack_s", "recovery_s"))
say(f"judged window  {WIN[0]:g}-{WIN[1]:g} s of the run (block.json timeline: baseline {TL['baseline_s']}, attack {TL['attack_s']}, recovery {TL['recovery_s']})")
say(f"block.json     calibration_sha256 {blk['calibration_sha256']}")

# ---------------------------------------------------------------------------------------------------------------------
head("1. Run health of the health step")
quote("The step `health/b9001_a1_h1` (seed 9001, 1 halving, 74 addresses, both controls sound)")
quote("(`b9001_a1_h1`, timer gate 100 ms, keep-awake loops running, both controls' run checks passed)")
idx = [json.loads(x) for x in open(os.path.join(ROOT, "index.jsonl")) if x.strip()]
ended = {x["run"]: x for x in idx if x["block_dir"] == STEP and x["event"] == "ended"}
RUN = {}
for name in W_CONTROLS:
    d = os.path.join(ROOT, STEP, name)
    r = jload(os.path.join(d, "run.json"))
    m = jload(os.path.join(d, "manifest.json"))
    RUN[name] = {"dir": d, "run": r, "man": m}
    say(f"  run {name}: index valid {ended[name]['valid']}, reasons {ended[name]['reasons']}; run.json checks.ok {r['checks']['ok']} "
        f"reasons {r['checks']['reasons']}; seed {r['seed']}, halvings {r['halvings']}, min_halvings {r['min_halvings']}")
    say(f"           addresses (manifest ip_map) {len(m['ip_map'])}, entities {len(m['entities'])}; timer limit {r['timer']['timer_limit_ms']} ms "
        f"(override {r['timer']['timer_limit_is_override']}), probe p99 {[round(p['p99_ms'], 2) for p in r['timer']['timer_probes']]} ms, "
        f"refused probes {r['timer']['timer_refused_probes']}")
    ka = r["keep_awake"]
    say(f"           keep-awake loops: {len(ka['pids'])} on cpus {ka['cpus']}, all alive at stop {ka['all_alive_at_stop']}, dead {ka['dead_at_stop']}; "
        f"runner loop gap {r['runner']['largest_loop_gap_s']} s")
check("A1", "seed 9001", 9001, RUN["C"]["run"]["seed"] if RUN["C"]["run"]["seed"] == RUN["Cp"]["run"]["seed"] else None, "eq")
check("A2", "1 halving", 1, RUN["C"]["run"]["halvings"] if RUN["C"]["run"]["halvings"] == RUN["Cp"]["run"]["halvings"] else None, "eq")
check("A3", "74 addresses", 74, len(RUN["C"]["man"]["ip_map"]) if len(RUN["C"]["man"]["ip_map"]) == len(RUN["Cp"]["man"]["ip_map"]) else None, "eq")
check("A4", "both controls' run checks passed (index valid and run.json checks.ok)", True,
      all(ended[n]["valid"] and RUN[n]["run"]["checks"]["ok"] for n in W_CONTROLS), "eq")
check("A5", "timer gate 100 ms", 100.0, RUN["C"]["run"]["timer"]["timer_limit_ms"] if RUN["C"]["run"]["timer"]["timer_limit_ms"] == RUN["Cp"]["run"]["timer"]["timer_limit_ms"] else None, "num")
check("A6", "keep-awake loops running (all alive at stop, none dead, both controls)", True,
      all(RUN[n]["run"]["keep_awake"]["all_alive_at_stop"] and not RUN[n]["run"]["keep_awake"]["dead_at_stop"] for n in W_CONTROLS), "eq")
# The speed probe of the same day (the note: "the speed probe (two pairs, +3.1 % and +8.2 %, held)"). Its two pairs are printed by the
# runner of the speed-hold step and are not in the run files of the health step: they are read here from the step's log as published
# (step_logs/), next to the loop record of that step (keepawake/); nothing is re-derived.
ENTRY = os.path.dirname(ROOT)
SPEED_REC = os.path.join(ENTRY, "keepawake", "h1_keepawake.json")
SPEED_LOG = os.path.join(ENTRY, "step_logs", "speed_hold_20261207T1302Z.log")
if os.path.isfile(SPEED_REC) and os.path.isfile(SPEED_LOG):
    rec = jload(SPEED_REC)
    say(f"  speed-hold step of 2026-12-07 (loop record keepawake/h1_keepawake.json sha256 {sha(SPEED_REC)}):")
    say(f"     loops {len(rec['pids'])} on cpus {rec['cpus']}, all alive at stop {rec['all_alive_at_stop']}, dead {rec['dead_at_stop']}, "
        f"exit code {rec['exit_code']}, started {rec['started_utc']}, stopped {rec['stopped_utc']}")
    say(f"     argv band: {rec['argv'][rec['argv'].index('--lo') + 1]} to {rec['argv'][rec['argv'].index('--hi') + 1]}")
    say(f"  its log (step_logs/speed_hold_20261207T1302Z.log sha256 {sha(SPEED_LOG)}), as the runner printed it:")
    lines = [x.rstrip("\n") for x in open(SPEED_LOG, encoding="utf-8")]
    for x in lines:
        say("     " + x)
    pairs = [float(m.group(1)) for x in lines for m in [re.match(r"speed hold: probe pair \d: ([+-]\d+\.\d)%$", x)] if m]
    lo, hi = float(rec["argv"][rec["argv"].index("--lo") + 1]) * 100, float(rec["argv"][rec["argv"].index("--hi") + 1]) * 100
    check("A7", "speed probe pair 1, % (read from the step log)", 3.1, pairs[0] if len(pairs) == 2 else None)
    check("A8", "speed probe pair 2, % (read from the step log)", 8.2, pairs[1] if len(pairs) == 2 else None)
    check("A9", "the speed hold 'held' (both pairs inside the band, last log line says held; loop record: all alive, exit 0)", True,
          len(pairs) == 2 and all(lo <= x <= hi for x in pairs) and lines[-1].startswith("speed hold: held after 2 probe pairs")
          and rec["all_alive_at_stop"] and rec["exit_code"] == 0, "eq")
else:
    say("  not derived: the speed probe's two pairs (+3.1 % and +8.2 %): keepawake/ and step_logs/ of the entry are not beside the root.")

# ---------------------------------------------------------------------------------------------------------------------
head("2. Client-side and server-side figures of the two controls (registered functions: eval/l7v2_harm.py)")
quote("In the controls of the halving step at 1 halving (74 addresses) 92.82 % and 92.44 % of the C0 requests were within 100 ms, and the "
      "client-side Q was 94.58 % and 94.26 %; the server-side Q was 100.00 % in both, and 100.00 % in every route class (C0, C1, C2, C3, C5; "
      "6,268 and 6,267 C0 requests).")
quote("Q was 94.58 % and 94.26 % against the 99.0 % floor and only C0 was below its class floor (92.82 % and 92.44 % against 95.0 %); "
      "the server-side Q was 100.00 % in both.")
ASSESS = {}
for name in W_CONTROLS:
    a = LH.assess_run(RUN[name]["dir"], cal, TL)
    ASSESS[name] = a
    m, s = a["metrics"], a["server"]
    say(f"  control {name}: client-side Q {m['Q']:.3f} % of {m['requests']} judged requests; failures {m['failures']}")
    say("     client-side by class: " + ", ".join(f"{k} {v['ok']}/{v['n']} = {v['Q']:.2f} %" for k, v in m["by_class"].items()))
    say(f"     server-side Q {s['Q']:.3f} % of {s['requests']} requests; by class: " + ", ".join(f"{k} {v['ok']}/{v['n']} = {v['Q']:.2f} %" for k, v in s["by_class"].items()))
    creasons, csmall = LH.client_control_health(m, cal)
    sreasons, ssmall = LH.control_health(s, cal)
    say(f"     client-side reading (reported, judges nothing): {creasons}; classes too small to judge {sorted(csmall)}")
    say(f"     server-side reading (judges): reasons {sreasons}; classes too small to judge {sorted(ssmall)}")
check("B1", "client-side Q of control C, %", 94.58, ASSESS["C"]["metrics"]["Q"])
check("B2", "client-side Q of control Cp, %", 94.26, ASSESS["Cp"]["metrics"]["Q"])
check("B3", "C0 within 100 ms in control C, %", 92.82, ASSESS["C"]["metrics"]["by_class"]["C0"]["Q"])
check("B4", "C0 within 100 ms in control Cp, %", 92.44, ASSESS["Cp"]["metrics"]["by_class"]["C0"]["Q"])
check("B5", "judged C0 requests of a control (6,270; client-side)", 6270, ASSESS["C"]["metrics"]["by_class"]["C0"]["n"]
      if ASSESS["C"]["metrics"]["by_class"]["C0"]["n"] == ASSESS["Cp"]["metrics"]["by_class"]["C0"]["n"] else None, "eq")
check("B6", "server-side Q of control C, %", 100.00, ASSESS["C"]["server"]["Q"])
check("B7", "server-side Q of control Cp, %", 100.00, ASSESS["Cp"]["server"]["Q"])
classes_100 = {n: sorted(k for k, v in ASSESS[n]["server"]["by_class"].items() if v["Q"] == 100.0) for n in W_CONTROLS}
check("B8", "server-side Q 100.00 % in every route class, both controls (C0, C1, C2, C3, C5)", {"C": ["C0", "C1", "C2", "C3", "C5"], "Cp": ["C0", "C1", "C2", "C3", "C5"]}, classes_100, "eq")
check("B9", "server-side C0 requests of control C (6,268)", 6268, ASSESS["C"]["server"]["by_class"]["C0"]["n"], "eq")
check("B10", "server-side C0 requests of control Cp (6,267)", 6267, ASSESS["Cp"]["server"]["by_class"]["C0"]["n"], "eq")
below = {n: sorted(k for k, v in ASSESS[n]["metrics"]["by_class"].items() if v["n"] >= LH.CONTROL_CLASS_MIN_N and v["Q"] < LH.CONTROL_CLASS_Q_MIN) for n in W_CONTROLS}
check("B11", "only C0 was below its class floor of 95.0 % (classes with at least 20 judged requests, client side)", {"C": ["C0"], "Cp": ["C0"]}, below, "eq")
check("B12", "both controls healthy on the server side under the new rule (item 2: 'expected'; the reader decides)", True,
      all(not LH.control_health(ASSESS[n]["server"], cal)[0] for n in W_CONTROLS), "eq")

# ---------------------------------------------------------------------------------------------------------------------
# Matching of client rows to nginx lines (per burst of one device), as the registered record allows it.
def nginx_lines(run_dir):
    log = os.path.join(run_dir, "access.log.gz")
    if not os.path.isfile(log):
        log = os.path.join(run_dir, "access.log")
    out = collections.defaultdict(list)
    with l7_dataset.open_log(log) as fh:
        for line in fh:
            o = l7_ingest.parse_l7_line(line)
            if o is None or not o.get("ip"):
                continue
            rt = l7_ingest._num(o.get("rt"))
            end = l7_ingest._num(o.get("msec"))
            out[o["ip"]].append(dict(start=end - rt, end=end, rt=rt, uri=o.get("uri"), creq=int(o.get("creq") or 0)))
    for v in out.values():
        v.sort(key=lambda d: d["start"])
    return out


def waves_of(run_dir, man, rows):
    """{wave key: dict(rows answered, candidate lines, assigned pairs)} for every burst of one device (entity, user, view, wave)."""
    ents = {e["entity_id"]: e for e in man["entities"]}
    addrs = collections.defaultdict(list)
    for ip, info in man["ip_map"].items():
        addrs[info["entity_id"]].append(ip)
    ng = nginx_lines(run_dir)
    wave_paths = {}
    for eid, e in ents.items():
        if e["role"] != "benign" or e["kind_or_family"] not in LH.PLAN_KINDS:
            continue
        dur = e["schedule"]["stop_s"] - e["schedule"]["start_s"]
        plan = l7_benign.plan_client(e["kind_or_family"], e["params"], dur, random.Random(e["client_seed"]))
        for u, user in enumerate(plan["users"]):
            if "views" in user:
                for v, view in enumerate(user["views"]):
                    for w, wave in enumerate(view["waves"]):
                        wave_paths[(eid, u, v, w)] = list(wave)
            else:
                for v, item in enumerate(user["requests"]):
                    wave_paths[(eid, u, v, 0)] = [item[0]]
    grp = collections.defaultdict(list)
    for r in rows:
        if r["err"] != "never_sent" and not math.isnan(r["t_sent"]):
            grp[(r["entity"], r["user"], r["view"], r["wave"])].append(r)
    out = []
    for k, g in grp.items():
        eid = k[0]
        pl = wave_paths.get(k)
        if pl is None or len(pl) != len(g):
            continue
        paths = set(pl)
        ans = [r for r in g if not math.isnan(r["t_done"])]
        if not ans:
            continue
        ans.sort(key=lambda r: r["t_sent"])
        lo = min(r["t_sent"] for r in ans) - 0.003
        hi = max(r["t_done"] for r in ans) + 0.003
        cands = []
        for ip in addrs[eid]:
            for L in ng.get(ip, []):
                if L["start"] > hi:
                    break
                if L["start"] >= lo and L["uri"] in paths and L["end"] <= hi:
                    cands.append(L)
        w = dict(key=k, netem=ans[0]["netem"], port=ents[eid]["port"], kind=ents[eid]["kind_or_family"], rows=ans, lines=cands,
                 assigned=None, by_end=None)
        if len(cands) == len(ans):
            n = len(ans)
            feas = np.zeros((n, n), dtype=bool)
            pre = np.zeros((n, n))
            for i, r in enumerate(ans):
                for j, L in enumerate(cands):
                    pre[i, j] = L["start"] - r["t_sent"]
                    feas[i, j] = L["start"] >= r["t_sent"] - 0.003 and L["end"] <= r["t_done"] + 0.003
            if linear_sum_assignment is not None:
                med = float(np.median(pre[feas])) if feas.any() else 0.0
                ri, ci = linear_sum_assignment(np.where(feas, 0.0, 1e6) + np.abs(pre - med))
                w["assigned"] = {int(i): cands[int(j)] for i, j in zip(ri, ci) if feas[i, j]}
            rs = sorted(range(n), key=lambda i: ans[i]["t_done"])
            ls = sorted(cands, key=lambda L: L["end"])
            w["by_end"] = {i: L for i, L in zip(rs, ls)}
        out.append(w)
    return out


def is_miss(r):
    svc = r["t_done"] - r["t_sent"]
    answered = r["err"] == "" and not math.isnan(svc)
    return not (answered and 200 <= r["status"] < 300 and svc <= SLO["C0"])


def pct(a, b):
    return 100.0 * a / b if b else float("nan")


head("3. Where the C0 misses of the controls arise")
quote("About 7-8 % of the judged C0 requests of a control are such misses (7.18 % in C, 7.56 % in Cp), 82-84 % of them from the 24-user CGNAT pool that no halving removes (83.6 % in C, 81.9 % in Cp).")
quote("in the 6,270 judged C0 requests of a control, 429 of the 431 misses that can be matched to a server line fall in page bursts that opened "
      "at least one new connection on that profile, in control C (441 of 456 in Cp), and broadband HTTPS bursts that reused connections had 0 "
      "misses in 1,860 and 1,855 requests (on the plain-HTTP port, 1 miss in 620). The server's own time in a miss is 2-3 ms (median), and no "
      "miss has a server time of 50 ms or more.")
quote("The 24-user CGNAT pool, which the rule never removes, gives 376 of 450 misses")
H = {}
for name in W_CONTROLS:
    d, man = RUN[name]["dir"], RUN[name]["man"]
    t0 = l7_dataset.time_origin(man)
    rows, t0b, _cover = LH.run_rows(d, man, WIN)
    ents = {e["entity_id"]: e for e in man["entities"]}
    judged = [r for r in rows if r["route_class"] == "C0" and r["netem"] in JUDGED and t0 + WIN[0] <= r["t_intended"] < t0 + WIN[1]]
    miss = [r for r in judged if is_miss(r)]
    pool = [r for r in judged if ents[r["entity"]]["kind_or_family"] == "cgnat_browsers"]
    pool_miss = [r for r in pool if is_miss(r)]
    pool_users = sorted({(ents[r["entity"]]["netem"], ents[r["entity"]]["params"].get("users"), ents[r["entity"]]["port"]) for r in pool})
    errs = sum(1 for r in miss if r["err"] != "")
    say(f"  control {name}: judged C0 {len(judged)}, misses {len(miss)} ({len(miss) - errs} slow, {errs} with an error), "
        f"{pct(len(miss), len(judged)):.2f} % of the judged C0 requests")
    say(f"     judged CGNAT pool (kind cgnat_browsers; netem, users, port {pool_users}): {len(pool)} judged C0 requests, {len(pool_miss)} misses = "
        f"{pct(len(pool_miss), len(miss)):.1f} % of the misses")
    sv = sorted((r["t_done"] - r["t_sent"]) * 1000 for r in miss if r["err"] == "")
    say(f"     service time of the answered misses (client), ms: p50 {statistics.median(sv):.1f}, p90 {sv[int(0.9 * len(sv))]:.1f}, max {sv[-1]:.1f}")
    H[name] = dict(judged=len(judged), miss=len(miss), pool=len(pool), pool_miss=len(pool_miss), rows=rows, t0=t0, man=man)
    ws = waves_of(d, man, rows)
    agg = collections.defaultdict(lambda: [0, 0, 0])      # waves, requests, misses
    mixed = unequal = 0
    matched_miss = 0
    rt_by = {"assignment": [], "completion order": []}
    for w in ws:
        rs = w["rows"]
        if any(r["route_class"] != "C0" for r in rs):
            mixed += 1
            continue
        if not (t0 + WIN[0] <= min(r["t_sent"] for r in rs) < t0 + WIN[1]) or w["netem"] not in JUDGED:
            continue
        if len(w["lines"]) != len(rs):
            unequal += 1
            continue
        nm = sum(1 for r in rs if is_miss(r))
        new = any(L["creq"] == 1 for L in w["lines"])
        a = agg[(w["netem"], w["port"], "new" if new else "reused")]
        a[0] += 1
        a[1] += len(rs)
        a[2] += nm
        matched_miss += nm
        for label, pairing in (("assignment", w["assigned"]), ("completion order", w["by_end"])):
            if pairing is None:
                continue
            for i, r in enumerate(rs):
                if is_miss(r) and i in pairing:
                    rt_by[label].append(pairing[i]["rt"] * 1000)
    say(f"     bursts of C0 requests only on judged links in the window (bursts left out: mixed classes {mixed}, other line count than rows {unequal}):")
    for k in sorted(agg):
        a = agg[k]
        say(f"        {k[0]:9s} port {k[1]:<3d} {'>= 1 new connection' if k[2] == 'new' else 'reused connections only':24s} bursts {a[0]:4d} requests {a[1]:5d} misses {a[2]:4d}")
    bnew = agg[("broadband", 443, "new")]
    breu = agg[("broadband", 443, "reused")]
    b80reu = agg[("broadband", 80, "reused")]
    say(f"     misses in these bursts: {matched_miss}; of them in bursts with >= 1 new connection on broadband :443: {bnew[2]}")
    for label, v in rt_by.items():
        if v:
            v = sorted(v)
            say(f"     nginx $request_time of the matched misses ({label} pairing), ms: n {len(v)}, p50 {statistics.median(v):.1f}, p90 {v[int(0.9 * len(v))]:.1f}, "
                f"max {v[-1]:.1f}, count of 50 ms or more {sum(1 for x in v if x >= 50)}")
        else:
            say(f"     nginx $request_time of the matched misses ({label} pairing): not derived (scipy missing)")
    H[name].update(matched=matched_miss, bnew=bnew, breu=breu, b80reu=b80reu, rt=rt_by)

check("C1", "7.18 % of the judged C0 requests of control C are misses, %", 7.18, pct(H["C"]["miss"], H["C"]["judged"]))
check("C2", "7.56 % of the judged C0 requests of control Cp are misses, %", 7.56, pct(H["Cp"]["miss"], H["Cp"]["judged"]))
check("C3", "83.6 % of the misses from the 24-user CGNAT pool, control C, %", 83.6, pct(H["C"]["pool_miss"], H["C"]["miss"]), "one")
check("C3b", "81.9 % of the misses from the 24-user CGNAT pool, control Cp, %", 81.9, pct(H["Cp"]["pool_miss"], H["Cp"]["miss"]), "one")
check("C4", "'376 of 450 misses', control C: pool misses", 376, H["C"]["pool_miss"], "eq")
check("C5", "'376 of 450 misses', control C: all misses", 450, H["C"]["miss"], "eq")
check("C6", "429 of the 431 matched misses in bursts with a new connection on broadband :443, control C: in new-connection bursts", 429, H["C"]["bnew"][2], "eq")
check("C7", "... control C: matched misses", 431, H["C"]["matched"], "eq")
check("C8", "441 of 456 in Cp: in new-connection bursts", 441, H["Cp"]["bnew"][2], "eq")
check("C9", "441 of 456 in Cp: matched misses", 456, H["Cp"]["matched"], "eq")
check("C10", "broadband HTTPS bursts that reused connections: requests in control C", 1860, H["C"]["breu"][1], "eq")
check("C11", "... misses in control C", 0, H["C"]["breu"][2], "eq")
check("C12", "... requests in control Cp", 1855, H["Cp"]["breu"][1], "eq")
check("C13", "... misses in control Cp", 0, H["Cp"]["breu"][2], "eq")
check("C14", "plain-HTTP port, reused connections: requests in control C ('1 miss in 620 in control C')", 620, H["C"]["b80reu"][1], "eq")
check("C15", "... misses in control C", 1, H["C"]["b80reu"][2], "eq")
check("C16", "... requests in control Cp ('0 of 620 in Cp')", 620, H["Cp"]["b80reu"][1], "eq")
check("C16b", "... misses in control Cp", 0, H["Cp"]["b80reu"][2], "eq")
for n in W_CONTROLS:
    for label, v in H[n]["rt"].items():
        if v:
            med = statistics.median(v)
            ok = 2.0 <= med <= 3.0
            CHECKS.append((f"C17{n}-{label[0]}", f"server's own time in a miss, median 2-3 ms, control {n}, {label} pairing", "2-3", f"{med:.1f}", ok))
            say(f"  [C17{n}-{label[0]}] note: 2-3 ms   derived median: {med:.1f} ms ({label} pairing, control {n})   match {'yes' if ok else 'NO'}")
            ok = not any(x >= 50 for x in v)
            CHECKS.append((f"C18{n}-{label[0]}", f"no miss has a server time of 50 ms or more, control {n}, {label} pairing", "none", f"max {max(v):.1f} ms", ok))
            say(f"  [C18{n}-{label[0]}] note: none at 50 ms or more   derived: maximum {max(v):.1f} ms ({label} pairing, control {n})   match {'yes' if ok else 'NO'}")
say()
say("  Not re-derived (inference or configuration, stated as such by the note): 'about 60 ms' of link flights, 'about 30 ms of handshake work (inferred)',")
say("  'about 130 ms in all'. The measured service time of the misses is printed below as information.")
for n in W_CONTROLS:
    sv = sorted((r["t_done"] - r["t_sent"]) * 1000 for r in H[n]["rows"] if r["route_class"] == "C0" and r["netem"] in JUDGED
                and H[n]["t0"] + WIN[0] <= r["t_intended"] < H[n]["t0"] + WIN[1] and r["err"] == "" and is_miss(r))
    say(f"  (information, not a comparison: the note's 'about 130 ms in all' is a sum with inferred parts) control {n}: median client-side service time "
        f"of the {len(sv)} answered misses {statistics.median(sv):.1f} ms")

# ---------------------------------------------------------------------------------------------------------------------
head("4. What the CGNAT pool alone allows at 1 and at 2 halvings")
quote("even if every other entity were flawless, C0 could not exceed 94.00 % and 93.81 % at 1 halving and about 91 % at 2, so a step at the "
      "floor of 2 halvings could not reach the registered thresholds either.")
ids1 = {e["entity_id"] for e in RUN["C"]["man"]["entities"]}
B2 = {e["entity_id"] for e in PT.build_block(9001, "pilot", {}, halvings=2)["benign"]}
B1 = {e["entity_id"] for e in PT.build_block(9001, "pilot", {}, halvings=1)["benign"]}
say(f"  entities of the step (manifest): {len(ids1)}; build_block at 1 halving: {len(B1)} (equal to the manifest: {B1 == ids1}); at 2 halvings: {len(B2)} (subset of the first: {B2 <= B1})")


def pool_bound(rows, man, ids, t0):
    ents = {e["entity_id"]: e for e in man["entities"]}
    n0 = f0 = pn = pf = 0
    for r in rows:
        if r["entity"] not in ids or r["netem"] not in JUDGED or r["route_class"] not in SLO:
            continue
        if not t0 + WIN[0] <= r["t_intended"] < t0 + WIN[1]:
            continue
        if r["route_class"] == "C0":
            n0 += 1
            f0 += is_miss(r)
            if ents[r["entity"]]["kind_or_family"] == "cgnat_browsers":
                pn += 1
                pf += is_miss(r)
    return n0, f0, pn, pf


BOUND = {}
for name in W_CONTROLS:
    for h, ids in ((1, ids1), (2, B2)):
        n0, f0, pn, pf = pool_bound(H[name]["rows"], H[name]["man"], ids, H[name]["t0"])
        BOUND[(name, h)] = 100.0 * (1 - pf / n0)
        say(f"  control {name}, {len(ids)} entities ({h} halving{'s' if h > 1 else ''}): judged C0 {n0}, failed {f0} ({100 * (1 - f0 / n0):.2f} %); "
            f"never-removed pool: {pn} judged, {pf} failed; bound if every other entity were flawless: C0 <= {BOUND[(name, h)]:.2f} %")
check("D1", "C0 could not exceed 94.00 % at 1 halving (control C)", 94.00, BOUND[("C", 1)])
check("D2", "C0 could not exceed 93.81 % at 1 halving (control Cp)", 93.81, BOUND[("Cp", 1)])
check("D3", "about 91 % at 2 halvings (control C)", 91, BOUND[("C", 2)], "about")
check("D4", "about 91 % at 2 halvings (control Cp)", 91, BOUND[("Cp", 2)], "about")

# ---------------------------------------------------------------------------------------------------------------------
head("5. The smoke block of 2026-12-05 (0 halvings, no keep-awake loops)")
quote("The same entities failed the same way in the 2026-12-05 smoke block at 0 halvings without keep-awake loops, whose controls are INVALID by "
      "their run checks: C0 94.80 % and 95.03 % over all 138 addresses, 93.13 % and 93.55 % over the 74 of the step at 1 halving.")
quote("the smoke block `b9001_a2` at 0 halvings (4 runs valid, controls C and Cp invalid: \"still running 10 s after its end\") ... the client-side C0 and "
      "Q figures of the two controls of `b9001_a2` (Q 95.85 % and 96.03 %)")
if OLD is None:
    say("  not derived: the older root (smoke/b9001_a2 of 2026-12-05) was not given (--old-root).")
else:
    oidx = [json.loads(x) for x in open(os.path.join(OLD, "index.jsonl")) if x.strip()]
    sblk = jload(os.path.join(OLD, "smoke", "b9001_a2", "block.json"))
    stl = sblk["timeline"]
    swin = (float(stl["baseline_s"]), float(stl["baseline_s"]) + float(stl["attack_s"]))
    say(f"  block b9001_a2: halvings {sblk['halvings']}, window {swin[0]:g}-{swin[1]:g} s")
    ended_old = [x for x in oidx if x["block_dir"] == "smoke/b9001_a2" and x["event"] == "ended"]
    for x in ended_old:
        say(f"     run {x['run']:22s} valid {x['valid']!s:5s} reasons {x['reasons']}")
    nvalid = sum(1 for x in ended_old if x["valid"])
    check("E1", "smoke block b9001_a2: runs valid", 4, nvalid, "eq")
    check("E2", "smoke block b9001_a2: controls C and Cp invalid, each with 'still running 10 s after its end'", True,
          all((not x["valid"]) and any("still running 10 s after its end" in r for r in x["reasons"]) for x in ended_old if x["run"] in W_CONTROLS)
          and sum(1 for x in ended_old if x["run"] in W_CONTROLS) == 2, "eq")
    check("E3", "smoke block b9001_a2 at 0 halvings", 0, sblk["halvings"], "eq")
    SM = {}
    for name in W_CONTROLS:
        d = os.path.join(OLD, "smoke", "b9001_a2", name)
        man = jload(os.path.join(d, "manifest.json"))
        t0 = l7_dataset.time_origin(man)
        rows, _t0, _cv = LH.run_rows(d, man, swin)
        for label, ids in (("all", None), ("74", ids1)):
            sub = rows if ids is None else [r for r in rows if r["entity"] in ids]
            m = LH.metrics(sub, cal, (t0 + swin[0], t0 + swin[1]), t0, sum(float(stl[k]) for k in ("baseline_s", "attack_s", "recovery_s")))
            SM[(name, label)] = m
            say(f"     control {name}, {label} addresses ({len({r['entity'] for r in sub})} entities with records): C0 {m['by_class']['C0']['ok']}/{m['by_class']['C0']['n']} = "
                f"{m['by_class']['C0']['Q']:.2f} %" + (f", Q {m['Q']:.3f} %" if label == "all" else ""))
    check("E4", "C0 over all 138 addresses, control C, %", 94.80, SM[("C", "all")]["by_class"]["C0"]["Q"])
    check("E5", "C0 over all 138 addresses, control Cp, %", 95.03, SM[("Cp", "all")]["by_class"]["C0"]["Q"])
    check("E6", "C0 over the 74 addresses of the step at 1 halving, control C, %", 93.13, SM[("C", "74")]["by_class"]["C0"]["Q"])
    check("E7", "C0 over the 74 addresses of the step at 1 halving, control Cp, %", 93.55, SM[("Cp", "74")]["by_class"]["C0"]["Q"])
    check("E8", "Q of control C of b9001_a2 (all addresses), %", 95.85, SM[("C", "all")]["Q"])
    check("E9", "Q of control Cp of b9001_a2 (all addresses), %", 96.03, SM[("Cp", "all")]["Q"])
    # bounds on the 74 of the step at 1 halving and at 2: the 12-05 controls are the 'A1R' comparison of the bound sentence (not stated in the note)
    # run health of the other 2026-12-05 blocks (index lines and manifest address counts only)
    head("6. Run health of the other 2026-12-05 smoke runs (index lines, address counts and loop gaps only)")
    quote("`b9002_a1` at 0 halvings, ended by an out-of-memory kill of the guest; `b9001_a3` and `b9002_a2` at 1 halving (memory reads at 154, 174 and "
          "204 addresses; one run ended by a whole-guest stall, one by a 10.1 s silence of the file sink)")
    blocks = ("b9002_a1", "b9001_a3", "b9002_a2")
    for b in blocks:
        bdir = os.path.join(OLD, "smoke", b)
        meta = jload(os.path.join(bdir, "block.json"))
        say(f"  block {b}: halvings {meta['halvings']}")
        for x in [y for y in oidx if y["block_dir"] == f"smoke/{b}"]:
            if x["event"] == "started":
                has_end = any(z["event"] == "ended" and z["run"] == x["run"] and z["block_dir"] == x["block_dir"] for z in oidx)
                if not has_end:
                    say(f"     run {x['run']:22s} started {x['started_utc']}, no 'ended' line in the index")
            else:
                man = jload(os.path.join(bdir, x["run"], "manifest.json"))
                rj = jload(os.path.join(bdir, x["run"], "run.json"))
                say(f"     run {x['run']:22s} valid {x['valid']!s:5s} reasons {x['reasons']}; addresses {len(man['ip_map'])}; runner loop gap {rj['runner']['largest_loop_gap_s']} s")
    nol = {b: [y for y in oidx if y["block_dir"] == f"smoke/{b}" and y["event"] == "started"
               and not any(z["event"] == "ended" and z["run"] == y["run"] and z["block_dir"] == y["block_dir"] for z in oidx)] for b in blocks}
    check("F1", "b9002_a1 at 0 halvings: a run without an 'ended' line (the guest was killed)", 1, len(nol["b9002_a1"]), "eq")
    check("F2", "b9002_a1 at 0 halvings", 0, jload(os.path.join(OLD, "smoke", "b9002_a1", "block.json"))["halvings"], "eq")
    check("F3", "b9001_a3 and b9002_a2 at 1 halving", [1, 1], [jload(os.path.join(OLD, "smoke", b, "block.json"))["halvings"] for b in ("b9001_a3", "b9002_a2")], "eq")
    counts = {}
    for b in ("b9001_a3", "b9002_a2"):
        for x in oidx:
            if x["block_dir"] == f"smoke/{b}" and x["event"] == "ended":
                man = jload(os.path.join(OLD, "smoke", b, x["run"], "manifest.json"))
                counts[f"{b}/{x['run']}"] = len(man["ip_map"])
    check("F4", "memory reads at 154, 174 and 204 addresses (distinct address counts of the runs of b9001_a3 and b9002_a2)", [154, 174, 204], sorted(set(counts.values())), "eq")
    sil = [x for x in oidx if x["block_dir"] == "smoke/b9002_a2" and x["event"] == "ended" and any("silence of 10.1 s" in r for r in x["reasons"])]
    check("F5", "one run ended by a 10.1 s silence of the file sink (index reason)", 1, len(sil), "eq")
    stall = [x for x in oidx if x["block_dir"] == "smoke/b9001_a3" and x["event"] == "ended" and not x["valid"]]
    gaps = [jload(os.path.join(OLD, "smoke", "b9001_a3", x["run"], "run.json"))["runner"]["largest_loop_gap_s"] for x in stall]
    say(f"  [F6] note: one run ended by a whole-guest stall. In the files: invalid runs of b9001_a3 {[x['run'] for x in stall]}, reasons {[x['reasons'] for x in stall]}, "
        f"runner loop gap {gaps} s. The stall itself is not named in the index; the figure is a loop gap, stated for the reader, not a match.")

# ---------------------------------------------------------------------------------------------------------------------
head("7. Reachability of the ladder levels at 1 halving and the rungs of item 3 (no run figure)")
quote("(at 1 halving only the levels C3a 2 and C3b 50 of those two families are reachable, while C2 is reachable at every level; "
      "`docs/P1_MEMORY_DEPARTURE_2026-12.md`)")
quote("takes the middle rung of its registered ladder (`ml/p1_prereg_5.json`, `ladder.levels`...; the lower middle where the list has an even length): "
      "**C2 4** (of 1, 2, 4, 8, 16), **C3a 4** (of 2, 4, 6, 8), **C3b 150** (of 50, 100, 150, 200, 300)")
levels = jload(os.path.join(REPO, "ml", "p1_prereg_5.json"))["ladder"]["levels"]
unreach = [json.loads(x) for x in open(os.path.join(ROOT, "ladder_unreachable.jsonl")) if x.strip()] if os.path.isfile(os.path.join(ROOT, "ladder_unreachable.jsonl")) else None
if unreach is None:
    say("  not derived: ladder_unreachable.jsonl is not in the root.")
else:
    lost = collections.defaultdict(set)
    for x in unreach:
        lost[x["class"]].add(x["level"])
    for c in ("C2", "C3a", "C3b"):
        say(f"  {c}: registered levels {levels[c]}; listed as unreachable in ladder_unreachable.jsonl: {sorted(lost[c])}; not listed: {[l for l in levels[c] if l not in lost[c]]}")
    check("G1", "C3a: only level 2 is reachable at 1 halving (levels not listed as unreachable)", [2], [l for l in levels["C3a"] if l not in lost["C3a"]], "eq")
    check("G2", "C3b: only level 50 is reachable at 1 halving", [50], [l for l in levels["C3b"] if l not in lost["C3b"]], "eq")
    check("G3", "C2: no level is listed as unreachable ('reachable at every level')", [], sorted(lost["C2"]), "eq")
for c, want in (("C2", 4), ("C3a", 4), ("C3b", 150)):
    lv = levels[c]
    rung = lv[(len(lv) - 1) // 2]
    check(f"G4{c}", f"middle rung of the ladder of {c} (lower middle of an even list), registered levels {lv}", want, rung, "eq")

# ---------------------------------------------------------------------------------------------------------------------
head("Summary")
yes = sum(1 for c in CHECKS if c[4])
say(f"  {len(CHECKS)} comparisons with a figure of the note: {yes} match, {len(CHECKS) - yes} do not.")
for cid, sentence, note, derived, ok in CHECKS:
    if not ok:
        say(f"  NO MATCH [{cid}] {sentence}: note {note}, derived {derived}")
say("  Not derived from the run files: the speed probe's two pairs (read from the step's log, not derived), the inferred components of a miss (60 ms of link flights, about 30 ms of")
say("  handshake work), the decisions and dates of the note, and the P3 plan rules of item 3 (no run exists).")
sys.exit(0)
