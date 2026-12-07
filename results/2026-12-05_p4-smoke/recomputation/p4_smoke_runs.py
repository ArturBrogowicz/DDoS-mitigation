#!/usr/bin/env python3
"""The facts of the four smoke runs, from index.jsonl, block.json and run.json of the run root.

    python3 -I p4_smoke_runs.py RUN_ROOT > p4_smoke_runs.out
"""
import glob
import json
import os
import sys

root = sys.argv[1]
idx = {}
for line in open(os.path.join(root, "index.jsonl"), encoding="utf-8"):
    x = json.loads(line)
    if x["phase"] == "smoke" and x["event"] == "ended":
        idx[x["dir"]] = x
print("| run | arm | sources | daemon | thresholds | valid (index) | checks.ok | reasons | connections opened / planned | largest launch lag (s) | timer-gate limit (ms) | commit | started (UTC) | ended (UTC) |")
print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
for p in sorted(glob.glob(os.path.join(root, "smoke", "*", "*", "run.json"))):
    run_dir = os.path.dirname(p)
    rel = os.path.relpath(run_dir, root)
    j = json.load(open(p, encoding="utf-8"))
    b = json.load(open(os.path.join(os.path.dirname(run_dir), "block.json"), encoding="utf-8"))
    a = j.get("attack") or {}
    d = j.get("daemon")
    print(f"| {rel} | {j['arm']} | {b['sources']['loris']} | {d.get('mode') if isinstance(d, dict) else d} | {j.get('thresholds')} | "
          f"{idx[rel]['valid']} | {j['checks']['ok']} | {j['checks']['reasons']} | {a.get('opened', '-')} / {a.get('planned', '-')} | "
          f"{j['stall']['largest_launch_lag_s']:.3f} | {j['timer']['timer_limit_ms']} | {j['git']['commit'][:8]} | {j['started_utc']} | {j['ended_utc']} |")
