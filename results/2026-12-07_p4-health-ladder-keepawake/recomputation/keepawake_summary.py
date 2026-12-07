#!/usr/bin/env python3
"""Figures of the keep-awake evidence in this entry, from the files in keepawake/ (no other input).

    python3 -I keepawake_summary.py KEEPAWAKE_DIR RECORD.json     > keepawake_summary.out

KEEPAWAKE_DIR is the entry's keepawake/ directory; RECORD.json is the calibration record
bench/calibration/ddos-mitigation-2026-11-16.json (route_costs_ms C3 and C5 for the speed probes).

1. Per stall log (10-ms sleeps, a sleep late by 500 ms or more is a stall): the window, the number of stalls of 500 ms or
   more and of 1 s or more, the time the stalls of 1 s or more add up to, the longest stall, and the range of the per-minute
   p50 and p99 of the lateness.
2. The speed probes of 2026-12-07: C3 and C5 route costs of the calibrator's origin session on CPUs 0 and 1 against the
   record's, in per cent (100 * (cost / record - 1)), and their mean (the H1 deviation).
3. The loop records: CPUs, loops alive at the stop, sha256 of the program.
"""
import datetime
import glob
import json
import os
import sys

kdir, rec = sys.argv[1], sys.argv[2]


def ts(s):
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=datetime.timezone.utc).timestamp()


print("# Keep-awake evidence\n")
print("## 1. Stall logs of 2026-12-06 (15 minutes of 10-ms sleeps each)\n")
print("| log | condition | start (UTC) | stalls >= 0.5 s | stalls >= 1 s | together (s) | longest (s) | per-minute p50 (ms) | per-minute p99 (ms) | sleeps over 100 ms |")
print("|---|---|---|---|---|---|---|---|---|---|")
COND = [("presession", "idle VM, before the first restart"), ("withsession", "idle VM after a restart, host application running"),
        ("nosession", "idle VM after a restart, the host's desktop application and its service stopped"), ("exclusive", "idle VM, exclusive hardware virtualisation on"),
        ("spin0", "one busy loop on CPU 0"), ("spinall", "a busy loop on each of the 8 CPUs (Python)"),
        ("pause8", "a PAUSE loop on each of the 8 CPUs")]
for name, cond in COND:
    rows = [json.loads(l) for l in open(os.path.join(kdir, f"stall_{name}_20261206.jsonl"), encoding="utf-8")]
    start = next(r for r in rows if r["event"] == "start")
    st = [r["late_ms"] / 1000 for r in rows if r["event"] == "stall"]
    mins = [r for r in rows if r["event"] == "minute"]
    f1 = [d for d in st if d >= 1.0]
    print(f"| {name} | {cond} | {start['utc'][:19]} | {len(st)} | {len(f1)} | {sum(f1):.1f} | {max(st) if st else 0.0:.1f} | "
          f"{min(r['p50_ms'] for r in mins)}-{max(r['p50_ms'] for r in mins)} | {min(r['p99_ms'] for r in mins)}-{max(r['p99_ms'] for r in mins)} | "
          f"{sum(r['over_100ms'] for r in mins)} |")
print("\nIn the four logs of the idle VM the stalls of 1 s or more number "
      + ", ".join(str(sum(1 for r in map(json.loads, open(os.path.join(kdir, f'stall_{n}_20261206.jsonl'))) if r['event'] == 'stall' and r['late_ms'] >= 1000))
                  for n in ("presession", "withsession", "nosession", "exclusive")) + " (presession, withsession, nosession, exclusive).")

print("\n## 2. Speed probes of 2026-12-07 (calibrator origin session, 21 repeats, CPUs 0 and 1)\n")
costs = json.load(open(rec))["route_costs_ms"]
print(f"Record route costs (ms): C3 {costs['C3']:.4f}, C5 {costs['C5']:.4f}.\n")
print("| probe | CPU | C3 (ms) | C3 vs record | C5 (ms) | C5 vs record |")
print("|---|---|---|---|---|---|")
means = {}
for tag, label in (("before", "without loops, 08:05"), ("after", "without loops, 08:06"), ("before2", "without loops, 08:24 (before)"),
                   ("with", "8 PAUSE loops, 08:24"), ("after2", "without loops, 08:24 (after)")):
    devs = []
    for cpu in (0, 1):
        c = json.load(open(os.path.join(kdir, "probes_20261207", f"{tag}_cpu{cpu}.json")))["costs_ms"]
        d3, d5 = 100 * (c["C3"] / costs["C3"] - 1), 100 * (c["C5"] / costs["C5"] - 1)
        devs += [d3, d5]
        print(f"| {label} | {cpu} | {c['C3']:.2f} | {d3:+.1f} % | {c['C5']:.2f} | {d5:+.1f} % |")
    means[label] = sum(devs) / len(devs)
print("\nMean deviation over C3, C5 and both CPUs: " + "; ".join(f"{k}: {v:+.2f} %" for k, v in means.items()) + ".")

print("\n## 3. Loop records\n")
print("| record | CPUs | all alive at the stop | dead at the stop | program sha256 |")
print("|---|---|---|---|---|")
recs = sorted(glob.glob(os.path.join(kdir, "probes_20261207", "loops_cpu*.json"))) + [os.path.join(kdir, "h1_speed_hold_20261207.json")]
for p in recs:
    j = json.load(open(p))
    print(f"| {os.path.relpath(p, kdir)} | {len(j['cpus'])} | {j['all_alive_at_stop']} | {len(j['dead_at_stop'])} | {j['program_sha256']} |")
ex = open(os.path.join(kdir, "probes_20261207", "loops_ps_excerpt.txt")).read().splitlines()
rss = [int(l.split()[4]) for l in ex[1:]]
print(f"\nResident size of the {len(rss)} loops (ps, KiB): {min(rss)}-{max(rss)} each, {sum(rss)} together ({sum(rss) / 1024:.1f} MiB).")
