"""Print, per attempt of the P1 campaign, what the registered reader's own functions (eval/p1_analysis.assess_attempts,
final_attempts, judged_blocks) computed: run validity, class validity, reasons. Read-only; nothing is computed here beyond those
functions' own output.

usage: ./venv/bin/python -B -I blockreasons.py ROOT [--repo CHECKOUT] > block_reasons.json
ROOT      the run root of the entry (p1_runs_ka)
--repo    a checkout of the code (default: the nearest parent of this script that holds eval/p1_analysis.py)
The output equals `block_reasons.json` of this directory byte for byte.
"""
import argparse
import json
import os
import sys

ap = argparse.ArgumentParser()
ap.add_argument("root")
ap.add_argument("--repo")
args = ap.parse_args()
here = os.path.dirname(os.path.abspath(__file__))
REPO = args.repo
d = here
while not REPO and d != os.path.dirname(d):
    if os.path.isfile(os.path.join(d, "eval", "p1_analysis.py")):
        REPO = d
    d = os.path.dirname(d)
if not REPO:
    sys.exit("no checkout found; pass --repo")
REPO = os.path.abspath(REPO)
sys.dont_write_bytecode = True
for p in (REPO, REPO + "/ml", REPO + "/eval", REPO + "/bench"):
    sys.path.insert(0, p)
import p1_analysis as A          # noqa: E402
import l7_backend                # noqa: E402
import l7v2_verdict_prereg as VP  # noqa: E402

cal, _s, _t = l7_backend.load_record(REPO + "/bench/calibration/ddos-mitigation-2026-11-16.json")
root = os.path.abspath(args.root)
att = A.assess_attempts(root, cal, ["C2"])
final = A.final_attempts(att)
out = {"attempts": [], "final": [b["dir"] for b in final]}
for b in att:
    row = {"dir": b["dir"], "block": b["block"], "attempt": b["attempt"], "seed": b["seed"],
           "valid_all": b.get("valid_all"), "shared_reasons": b.get("shared_reasons"),
           "class_C2": b["classes"].get("C2"), "runs": {}}
    for n, r in b["runs"].items():
        row["runs"][n] = {"checks_ok": r["checks"].get("ok"), "reasons": r["checks"].get("reasons"), "Q_is_none": r["metrics"]["Q"] is None}
    if b["classes"].get("C2"):
        row["class_C2"] = {k: v for k, v in b["classes"]["C2"].items() if k in ("valid", "reasons")}
    out["attempts"].append(row)
pre = VP.load()
live = pre["live_set"]["per_class"]["C2"]
good, excl = A.judged_blocks(final, "C2", live)
out["judged_blocks_if_admission_had_passed"] = {"judged": [b["block"] for b in good], "excluded": {str(k): v for k, v in excl.items()}}
json.dump(out, sys.stdout, indent=1, sort_keys=True, default=str)
