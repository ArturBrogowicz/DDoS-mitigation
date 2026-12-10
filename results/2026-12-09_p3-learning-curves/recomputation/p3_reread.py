"""Re-reads the learning-curve rules of docs/P3_DATASET_DESIGN.md section 6.3 from the stored estimates of curve.json alone.
No repository code is imported. Usage: python3 -I p3_reread.py CURVE_JSON P3_PREREG_JSON
The estimates are stored rounded to 4 decimals (0.01 pp)."""
import json, sys
d = json.load(open(sys.argv[1]))
E, R = d["estimates"], json.load(open(sys.argv[2]))["learning_curve"]
FR, MODELS = R["fractions"], R["models"]
FLAT, LEARN, RANK, SEQ = (R[k] / 100 for k in ("flatten_pp", "still_learning_pp", "ranking_pp", "sequence_pp"))
pp = lambda x: round(100 * x, 2)
flat, learning = {}, {}
for m in MODELS:
    flat[m] = []
    for f in FR[:-1]:
        e, lo, hi = E[f"{m}@1.0-{m}@{f}"]
        ok = lo <= 0.0 <= hi < FLAT
        print(f"flattened? {m:13s} f={f:<5} diff100-f={pp(e):6.2f} pp CI [{pp(lo):6.2f}, {pp(hi):6.2f}] -> {ok}")
        if ok:
            flat[m].append(f)
    e, lo, hi = E[f"{m}@1.0-{m}@0.5"]
    learning[m] = e >= LEARN and lo > 0.0
    print(f"still learning? {m:13s} diff100-50={pp(e):6.2f} pp, lo {pp(lo):6.2f} -> {learning[m]}")
print("flattened_at:", flat, "still_learning:", learning)
for a in MODELS:
    for b in MODELS:
        if a >= b or {a, b} == {"gru", "gru_shuffled"}:
            continue
        common = sorted(set(flat[a]) & set(flat[b]))
        e, lo, hi = E[f"{a}@1.0-{b}@1.0"] if f"{a}@1.0-{b}@1.0" in E else (None,) * 3
        print(f"pair {a}/{b}: common flattened fractions below 100 %: {common}; at 100 %: {a}-{b} = {pp(e)} pp CI [{pp(lo)}, {pp(hi)}]")
print("sequence gap GRU - shuffled GRU:")
for f in FR:
    e, lo, hi = E[f"gru@{f}-gru_shuffled@{f}"]
    print(f"  f={f}: {pp(e)} pp CI [{pp(lo)}, {pp(hi)}] >= {pp(SEQ)} pp: {e >= SEQ}, interval excludes 0: {lo > 0}")
print("tool's decision field:", d["decision"]["verdict"], "| rankings:", d["decision"]["rankings"])
