"""Every refusal of the origin's calibration record found in the gunicorn.log files of this entry's smoke runs.

usage: python3 -I origin_refusals.py ENTRY_DIR CALIBRATION_RECORD
CALIBRATION_RECORD   bench/calibration/ddos-mitigation-2026-11-16.json

Rule (bench/origin.py, TOLERANCE = 0.25, self_check, make_app): at start-up each worker measures every route unloaded and refuses to
serve when abs(measured - frozen) / frozen > 0.25 for any route. The measured values are logged with three significant digits.
Lists, per root and run, the gunicorn.log files that hold an `origin.CalibrationError` line (and how many gunicorn.log files hold none).
No cause is stated or implied.
"""
import json
import os
import re
import sys

ENTRY, CALREC = sys.argv[1], sys.argv[2]
CAL = json.load(open(CALREC))["route_costs_ms"]
print("frozen route costs, ms:", {k: round(v, 5) for k, v in CAL.items()})
for root in ("p1_runs", "p1_runs_ka"):
    clean, hits = 0, []
    for d, _, files in sorted(os.walk(os.path.join(ENTRY, root, "smoke"))):
        if "gunicorn.log" in files:
            p = os.path.join(d, "gunicorn.log")
            lines = open(p, encoding="utf-8", errors="replace").read().split("\n")
            if any(x.startswith("origin.CalibrationError: ") for x in lines):
                hits.append((os.path.relpath(d, os.path.join(ENTRY, root)), lines))
            else:
                clean += 1
    print(f"\n{root}: gunicorn.log files without a refusal: {clean}; with one: {len(hits)}")
    for rel, lines in hits:
        print(f"  {rel}: log lines {len(lines) - 1}")
        for i, line in enumerate(lines):
            if line.startswith("origin.CalibrationError: "):
                print(f"    refusal at log line {i + 1}:")
                for part in line[len("origin.CalibrationError: "):].split("; "):
                    k, rest = part.split(": ", 1)
                    got = float(rest.split(" ms against")[0])
                    print(f"       {k}: measured {got:g} ms, frozen {CAL[k]:.5g} ms, ratio {got / CAL[k]:.3f}")
