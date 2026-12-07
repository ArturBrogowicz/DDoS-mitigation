#!/usr/bin/env python3
"""Per-block reading of a P4 ladder root with the registered functions of eval/p4_runner.py and eval/p4_ladder.py.

    ./venv/bin/python -B p4_ladder_blocks.py --repo . [--controls-only] ROOT

ROOT is a run root as the runner wrote it (index.jsonl, health/, ladder/); the three large logs may stay gzipped (they are not
read here). --repo is the repository checkout whose eval/, bench/ and ml/ hold the registered code (the readers are the same
at the two commits that made the runs: see the entry's README).

--controls-only reads only the control arm C of every ladder block (eval/p4_runner.run_record) and the validity flags of the
run index; no attack run is opened and no harm is computed. Without it, the registered ladder reader's own functions are used
as well (p4_ladder._ladder: status, harms of the sound repeats, missing repeats, p4_ladder.next_allowed per level), which
read the attack arms of the sound repeats as the reader does.

Prints one block per line (JSON, sorted keys) after a header; no absolute path and no clock is printed.
"""
import argparse
import glob
import json
import os
import sys

ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
ap.add_argument("root")
ap.add_argument("--repo", required=True)
ap.add_argument("--controls-only", action="store_true")
a = ap.parse_args()
repo = os.path.abspath(a.repo)
for sub in ("", "ml", "bench", "eval"):
    sys.path.insert(0, os.path.join(repo, sub))
import p4_ladder as L        # noqa: E402
import p4_outcome as OUT     # noqa: E402
import p4_runner as R        # noqa: E402

rec_path = os.path.join(repo, "bench", "calibration", "ddos-mitigation-2026-11-16.json")
cal, status = R.read_record(rec_path)
root = os.path.abspath(a.root)
print(f"calibration record bench/calibration/ddos-mitigation-2026-11-16.json: status {status}")

rows = [x for x in R.read_index(root) if x["phase"] == "ladder"]
blocks = sorted({(x["block"], x["attempt"], x["label"]) for x in rows})
print(f"ladder blocks in the index: {len(blocks)}; runs in the index: {len(rows)}")
controls = []
for seed, attempt, label in blocks:
    arms = {x["arm"]: x for x in rows if (x["block"], x["attempt"]) == (seed, attempt)}
    c, u = arms[OUT.CONTROL], arms["U_loris"]
    c_dir = os.path.join(root, c["dir"])
    rec = R.run_record(c_dir, cal, seed, attempt)
    with open(os.path.join(c_dir, "run.json"), encoding="utf-8") as fh:
        run = json.load(fh)
    with open(os.path.join(os.path.dirname(c_dir), "block.json"), encoding="utf-8") as fh:
        blk = json.load(fh)
    qs = rec["q_per_s"]
    row = {"label": label, "seed": seed, "attempt": attempt, "level": blk["sources"]["loris"],
           "C_valid": c["valid"], "U_loris_valid": u["valid"], "Q_C": rec["Q"], "p95_s_C": rec["p95_s"],
           "control_reasons": rec["control_reasons"], "control_small_classes": rec["control_small_classes"],
           "sound": bool(c["valid"] and u["valid"] and not rec["control_reasons"]),
           "C_seconds_below_90": sum(1 for q in qs if q is not None and q < 90.0),
           "C_view_slip_s": rec["view_slip_s"], "keep_awake": (run.get("keep_awake") or {}).get("all_alive_at_stop")}
    controls.append(row)
    print(json.dumps(row, sort_keys=True))
print(f"sound repeats (valid pair and healthy C): {sum(r['sound'] for r in controls)} of {len(controls)}")

if not a.controls_only:
    st, named, halv, fam, harms, missing, ctl = L._ladder(root, rec_path)
    print(f"reader: record status {st}, sha256 {named[:12]}, halvings {halv}, families {list(fam)}")
    print("reader: harms of the sound repeats (1.0 = the gate's floor): " + json.dumps(harms, sort_keys=True))
    print("reader: repeats without a sound attempt: " +
          json.dumps({f: {str(k): v for k, v in d.items()} for f, d in missing.items()}, sort_keys=True))
    for lvl in (100, 175, 250, 300, 400, 500):
        try:
            print(f"reader: next_allowed loris {lvl}: {L.next_allowed(root, rec_path, 'loris', lvl)}")
        except ValueError as e:
            print(f"reader: next_allowed loris {lvl}: REFUSED: {e}")
