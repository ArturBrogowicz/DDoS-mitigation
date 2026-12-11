"""Figures of the P1 smoke and confirmation runs, read from the run files of this entry (nothing else).

usage: python3 -I smoke_figures.py ENTRY_DIR

For each of the two run roots (`p1_runs`: 2026-11-29 and 2026-12-05; `p1_runs_ka`: 2026-12-09 and 2026-12-10) and each smoke block:
the run's validity from index.jsonl (its `ended` line) and run.json `checks`, the benign halvings and addresses, the timer probes
(`timer.timer_probes[].p99_ms`), `runner.mem_available_min_kb`, the samples of `cpu.jsonl` (`mem_available_kb`; where the run has
one) below 1,048,576 kB, `sink.attack_seen` against `sink.attack_planned`, and `runner.largest_loop_gap_s`. For the first block
of the older root, the 297 timer probes of its six refused runs are summarised (count, least and greatest p99, median).
The two roots hold blocks of the same names (b9001_a1, b9001_a2): the root name keeps them apart.
"""
import json
import os
import statistics
import sys

ENTRY = sys.argv[1]
LIMIT_KB = 1048576


def jl(p):
    return [json.loads(x) for x in open(p, encoding="utf-8") if x.strip()]


for root in ("p1_runs", "p1_runs_ka"):
    idx = jl(os.path.join(ENTRY, root, "index.jsonl"))
    smoke = os.path.join(ENTRY, root, "smoke")
    print("=" * 100)
    print(f"root {root}: index.jsonl {len(idx)} lines; blocks {sorted(os.listdir(smoke))}")
    for blk in sorted(os.listdir(smoke)):
        bd = os.path.join(smoke, blk)
        runs = sorted(r for r in os.listdir(bd) if os.path.isdir(os.path.join(bd, r)))
        print(f"\n--- {root}/smoke/{blk}: run directories {runs}")
        probes_all = []
        for r in runs:
            d = os.path.join(bd, r)
            ev = [x for x in idx if x["block_dir"] == f"smoke/{blk}" and x["run"] == r]
            started = [x for x in ev if x["event"] == "started"]
            ended = [x for x in ev if x["event"] == "ended"]
            line = f"  {r:22s} index: started {len(started)}, ended {len(ended)}"
            if ended:
                line += f", valid {ended[-1]['valid']}" + (f", reasons {ended[-1]['reasons']}" if ended[-1]["reasons"] else "")
            print(line)
            rj = os.path.join(d, "run.json")
            if not os.path.isfile(rj):
                print("      no run.json")
                continue
            run = json.load(open(rj))
            man = json.load(open(os.path.join(d, "manifest.json"))) if os.path.isfile(os.path.join(d, "manifest.json")) else None
            tp = [p["p99_ms"] for p in run["timer"]["timer_probes"]]
            probes_all += tp
            bits = [f"halvings {run['halvings']}", f"addresses {len(man['ip_map']) if man else 'n/a'}",
                    f"timer limit {run['timer']['timer_limit_ms']} ms", f"probes {len(tp)}"]
            if tp:
                bits.append(f"p99 {min(tp):.1f}-{max(tp):.1f} ms")
            if "mem_available_min_kb" in run["runner"]:
                v = run["runner"]["mem_available_min_kb"]
                bits.append(f"runner.mem_available_min_kb {v:,}" if v is not None else "runner.mem_available_min_kb null")
            cj = os.path.join(d, "cpu.jsonl")
            if os.path.isfile(cj):
                m = [x["mem_available_kb"] for x in jl(cj)]
                bits.append(f"cpu.jsonl {len(m)} samples, least {min(m):,} kB, below {LIMIT_KB:,} kB: {sum(1 for v in m if v < LIMIT_KB)}")
            s = run.get("sink") or {}
            if "attack_seen" in s:
                bits.append(f"attack_seen {s['attack_seen']} of {s['attack_planned']}")
            bits.append(f"largest loop gap {run['runner']['largest_loop_gap_s']} s")
            bits.append(f"keep-awake loops {'yes' if run.get('keep_awake') else 'no'}")
            print("      " + "; ".join(bits))
        if root == "p1_runs" and blk == "b9001_a1":
            print(f"  timer-gate attempt: {len(probes_all)} probes in {len(runs)} runs; p99 least {min(probes_all):.1f}, greatest "
                  f"{max(probes_all):.1f}, median {statistics.median(probes_all):.1f} ms")
