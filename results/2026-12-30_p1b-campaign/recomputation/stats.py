#!/usr/bin/env python3
"""Paired contrasts from q_*.json and qw_*.json (own code, not the registered reader). t-interval of the mean block difference (df 9), exact sign-flip p.
usage: stats.py DIR   (reads DIR/q_*.json and DIR/qw_*.json, writes DIR/contrasts.json and DIR/q_table.json)"""
import json, itertools, math, statistics, sys, os
D = sys.argv[1]
T9 = 2.2621571627409915  # t(0.975, 9)
def load(pre):
    return {s: json.load(open(os.path.join(D, f"{pre}_{s}.json"))) for s in range(3301, 3311)}
def contrast(d, a, b):
    x = [d[s]["runs"][a]["Q"] - d[s]["runs"][b]["Q"] for s in sorted(d)]
    n = len(x); m = sum(x) / n; sd = statistics.stdev(x); h = T9 * sd / math.sqrt(n)
    ss = sum(1 for v in x if (v > 0) == (m > 0)) / n
    flips = [abs(sum(s * v for s, v in zip(sg, x)) / n) for sg in itertools.product([1, -1], repeat=n)]
    p = sum(1 for f in flips if f >= abs(m) - 1e-12) / len(flips)
    return {"mean": m, "lo": m - h, "hi": m + h, "n": n, "same_sign_share": ss, "p_signflip": p, "per_block": [round(v, 3) for v in x]}
out = {}
lvl, whole = load("q"), load("qw")
for name, (a, b) in {"U harm (C - U)": ("C", "U"), "C' placebo (C - Cp)": ("C", "Cp"), "R*-5% vs U": ("R5", "U"), "GRU vs U": ("GRU", "U"),
                     "GRU vs R*-5%": ("GRU", "R5"), "GRU vs R*-1%": ("GRU", "R1"), "R*-1% vs U": ("R1", "U"), "R*-5% vs R*-1%": ("R5", "R1")}.items():
    out["level: " + name] = contrast(lvl, a, b)
for name, (a, b) in {"U harm (C - U)": ("C", "U"), "C' placebo (C - Cp)": ("C", "Cp")}.items():
    out["whole: " + name] = contrast(whole, a, b)
print("Q per block, level window (90 s to end of attack):")
print("seed   " + "  ".join(f"{k:>7}" for k in ("C", "Cp", "U", "R5", "GRU", "R1")))
for s in sorted(lvl):
    print(s, "  ".join(f"{lvl[s]['runs'][k]['Q']:7.3f}" for k in ("C", "Cp", "U", "R5", "GRU", "R1")))
for k, v in out.items():
    print(f"{k:34s} mean {v['mean']:9.4f}  95% [{v['lo']:9.4f}, {v['hi']:9.4f}]  same-sign {v['same_sign_share']:.1f}  p {v['p_signflip']:.4f}")
json.dump(out, open(os.path.join(D, "contrasts.json"), "w"), indent=1)
json.dump({"level": {s: {k: v["Q"] for k, v in d["runs"].items()} for s, d in lvl.items()}, "whole": {s: {k: v["Q"] for k, v in d["runs"].items()} for s, d in whole.items()},
           "guard_effect_level": {s: {k: (v["n"] - v["n_raw"]) for k, v in d["runs"].items()} for s, d in lvl.items()}}, open(os.path.join(D, "q_table.json"), "w"), indent=1)
