#!/usr/bin/env python3
"""The figures of P4b that docs/P4B_DESIGN.md section 8 says are reported and never judged, read from a root of the study, per run and per arm.

    python3 eval/p4b_report.py ROOT [--json OUT.json]

Per run: the worker timeouts (gunicorn's kills and nginx's error log by cause), the requests of the two CGNAT addresses and how many were
answered (a status below 400), the bans by engine and role, the connections the per-connection rule closed by role, the bans and closes the
cap held back (the daemon's slow_pc_capped events), the launch lag and the other stall readings, and the timer probes. Per arm: the same
figures summed over the runs of the root. Last, every invalid run with its reasons. The tool computes no Q, no harm and no verdict, and
reads nothing but the root: no judgement of the study is taken from it. Exit 0 when it read the root, 2 when the root is not one of P4b.
"""
import argparse
import json
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ml"))

import p4_health as H  # noqa: E402
import p4_runner as R  # noqa: E402
import p4_smoke as SMOKE  # noqa: E402

ANSWERED_BELOW = 400           # a request is answered when its status is below this: the figure is the count, not a rule


def _json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def cgnat_requests(run_dir, manifest):
    """{"CGNAT-12": {"address", "requests", "answered", "by_status"}, ...} from the run's access log; a line that cannot be read is skipped."""
    pools = {e["address"]: f"CGNAT-{e['params']['users']}" for e in manifest.get("entities", []) if e.get("kind_or_family") == "cgnat_browsers"}
    out = {name: {"address": ip, "requests": 0, "answered": 0, "by_status": {}} for ip, name in sorted(pools.items(), key=lambda x: x[1])}
    log = os.path.join(run_dir, "access.log")
    if not pools or not os.path.isfile(log):
        return out
    import l7_dataset
    import l7_ingest
    with l7_dataset.open_log(log) as fh:
        for line in fh:
            obj = l7_ingest.parse_l7_line(line)
            if obj is None or obj.get("ip") not in pools:
                continue
            status, row = int(l7_ingest._num(obj.get("status"))), out[pools[obj["ip"]]]
            row["requests"] += 1
            row["answered"] += status < ANSWERED_BELOW
            row["by_status"][str(status)] = row["by_status"].get(str(status), 0) + 1
    return out


def events_figures(run_dir, roles):
    """The bans by engine and role, the enforced closes by role, and what the cap held back, from the run's ban events."""
    bans, closes, capped = Counter(), Counter(), {"bans_held_back": 0, "closes_held_back": 0, "events": 0}
    for e in SMOKE._events(run_dir):
        kind = e.get("kind")
        if kind == "ban":
            bans[f"{e.get('engine', 'unknown')}/{roles.get(e.get('ip'), 'unlabelled')}"] += 1
        elif kind == "slow_pc_close" and e.get("enforced"):
            closes[roles.get(e.get("ip"), "unlabelled")] += 1
        elif kind == "slow_pc_capped":
            capped["events"] += 1
            capped["bans_held_back" if e.get("what") == "ban" else "closes_held_back"] += int(e.get("n") or 0)
    return dict(sorted(bans.items())), dict(sorted(closes.items())), capped


def run_figures(root, row):
    """One run's figures; a run that left no manifest (it never started, or its runner died) has the ones its files hold."""
    run_dir = os.path.join(root, row["dir"])
    manifest, meta = _json(os.path.join(run_dir, "manifest.json")) or {}, _json(os.path.join(run_dir, "run.json")) or {}
    roles = manifest.get("roles") or (_json(os.path.join(run_dir, "plan.json")) or {}).get("roles") or {}
    bans, closes, capped = events_figures(run_dir, roles)
    kills = SMOKE.worker_kills(run_dir)
    stall, timer = meta.get("stall") or {}, meta.get("timer") or {}
    probes = timer.get("timer_probes") or []
    return {"dir": row["dir"], "phase": row["phase"], "seed": row["block"], "attempt": row["attempt"], "label": row["label"], "arm": row["arm"],
            "valid": bool(row.get("valid")), "reasons": list(row.get("reasons") or []),
            "worker_timeouts": kills["worker_kills"], "error_log": kills["error_log"],
            "cgnat": cgnat_requests(run_dir, manifest), "bans_by_engine_and_role": bans, "connections_closed_by_role": closes,
            "held_back_by_the_cap": capped,
            "launch_lag_s": stall.get("largest_launch_lag_s"), "view_slip_s": stall.get("largest_view_slip_s"),
            "loop_gap_s": stall.get("largest_loop_gap_s"), "views_over_bound": stall.get("views_over_bound"), "views": stall.get("views"),
            "connections_opened": (meta.get("attack") or {}).get("opened"),
            "timer": {"limit_ms": timer.get("timer_limit_ms"), "probes": len(probes), "refused": timer.get("timer_refused_probes"),
                      "p99_ms": [p.get("p99_ms") for p in probes], "waited_s": timer.get("timer_waited_s")}}


def _add(into, other):
    for k, v in other.items():
        into[k] = into.get(k, 0) + v


def by_arm(runs):
    """Each arm's figures summed over its runs: counts add, the lag and the slips are the largest."""
    out = {}
    for r in runs:
        a = out.setdefault(r["arm"], {"runs": 0, "invalid_runs": 0, "worker_timeouts": 0, "cgnat": {}, "bans_by_engine_and_role": {},
                                      "connections_closed_by_role": {}, "held_back_by_the_cap": {}, "largest_launch_lag_s": None,
                                      "timer_probes": 0})
        a["runs"] += 1
        a["invalid_runs"] += not r["valid"]
        a["worker_timeouts"] += r["worker_timeouts"]
        for name, c in r["cgnat"].items():
            _add(a["cgnat"].setdefault(name, {}), {"requests": c["requests"], "answered": c["answered"]})
        _add(a["bans_by_engine_and_role"], r["bans_by_engine_and_role"])
        _add(a["connections_closed_by_role"], r["connections_closed_by_role"])
        _add(a["held_back_by_the_cap"], r["held_back_by_the_cap"])
        a["timer_probes"] += r["timer"]["probes"]
        if r["launch_lag_s"] is not None:
            a["largest_launch_lag_s"] = max(r["launch_lag_s"], a["largest_launch_lag_s"] or 0.0)
    return dict(sorted(out.items()))


def report(root):
    """{"root", "study", "runs": [...], "arms": {...}, "invalid_runs": [...]}; the root must hold P4b's blocks only."""
    study = H.root_study(root)
    if study != "p4b" or not R.root_studies(root):
        raise ValueError(f"{root} is not a root of P4b (its blocks: {sorted(R.root_studies(root)) or 'none'})")
    runs = [run_figures(root, row) for row in R.read_index(root)]
    return {"root": os.path.abspath(root), "study": study, "runs": runs, "arms": by_arm(runs),
            "invalid_runs": [{"dir": r["dir"], "arm": r["arm"], "phase": r["phase"], "reasons": r["reasons"]} for r in runs if not r["valid"]]}


def lines(rep):
    """The report as text."""
    def fmt(x):
        return "-" if x is None else f"{x:g}" if isinstance(x, float) else str(x)
    out = [f"P4b figures of {rep['root']}: {len(rep['runs'])} runs, reported and not judged"]
    for r in rep["runs"]:
        cg = ", ".join(f"{n} {c['answered']}/{c['requests']} answered" for n, c in r["cgnat"].items()) or "no CGNAT address"
        out.append(f"{r['dir']} ({r['phase']} seed {r['seed']} attempt {r['attempt']}) {'valid' if r['valid'] else 'INVALID'}")
        out.append(f"    worker timeouts {r['worker_timeouts']}; {cg}")
        out.append(f"    bans {r['bans_by_engine_and_role'] or 'none'}; closes {r['connections_closed_by_role'] or 'none'}; held back by the cap "
                   f"{r['held_back_by_the_cap']['bans_held_back']} bans, {r['held_back_by_the_cap']['closes_held_back']} closes")
        out.append(f"    launch lag {fmt(r['launch_lag_s'])} s, view slip {fmt(r['view_slip_s'])} s, loop gap {fmt(r['loop_gap_s'])} s, "
                   f"connections opened {fmt(r['connections_opened'])}; timer {r['timer']['probes']} probes (limit {fmt(r['timer']['limit_ms'])} ms, "
                   f"p99 {[fmt(x) for x in r['timer']['p99_ms']]}), {fmt(r['timer']['refused'])} refused")
    out.append("per arm, over the runs above")
    for arm, a in rep["arms"].items():
        cg = ", ".join(f"{n} {c['answered']}/{c['requests']}" for n, c in sorted(a["cgnat"].items())) or "-"
        out.append(f"  {arm}: {a['runs']} runs ({a['invalid_runs']} invalid), worker timeouts {a['worker_timeouts']}, CGNAT answered {cg}, "
                   f"bans {a['bans_by_engine_and_role'] or 'none'}, closes {a['connections_closed_by_role'] or 'none'}, held back "
                   f"{a['held_back_by_the_cap'].get('bans_held_back', 0)} bans/{a['held_back_by_the_cap'].get('closes_held_back', 0)} closes, "
                   f"largest launch lag {fmt(a['largest_launch_lag_s'])} s")
    out.append(f"invalid runs: {len(rep['invalid_runs'])}")
    for x in rep["invalid_runs"]:
        out.append(f"  {x['dir']} ({x['arm']}, {x['phase']}):")
        out += [f"    - {why}" for why in x["reasons"]] or ["    - no reason recorded"]
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("root")
    ap.add_argument("--json", help="also write the figures to this file")
    args = ap.parse_args(argv)
    try:
        rep = report(args.root)
    except (ValueError, OSError) as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 2
    print("\n".join(lines(rep)))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=1, sort_keys=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
