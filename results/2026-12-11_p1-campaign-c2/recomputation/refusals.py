"""The origin's refusals of its calibration record in the P1 campaign: for each run whose gunicorn.log holds one, every refused route
with the measured and the frozen cost and their ratio.

usage: python3 -I refusals.py ROOT CALIBRATION_RECORD
ROOT                 the run root of the entry (p1_runs_ka)
CALIBRATION_RECORD   bench/calibration/ddos-mitigation-2026-11-16.json

Rule (bench/origin.py, TOLERANCE = 0.25, self_check, make_app): at start-up each worker measures every route unloaded and refuses to
serve when abs(measured - frozen) / frozen > 0.25 for any route. The measured values are logged with three significant digits.
Which runs are listed is taken from index.jsonl: the runs whose `ended` line is not valid and whose reason names the calibration record.
No cause is stated or implied.
"""
import hashlib
import json
import os
import re
import sys

ROOT, CALREC = sys.argv[1], sys.argv[2]
CAL = json.load(open(CALREC))["route_costs_ms"]
idx = [json.loads(x) for x in open(os.path.join(ROOT, "index.jsonl")) if x.strip()]
RUNS = [(x["block_dir"], x["run"]) for x in idx
        if x["event"] == "ended" and not x["valid"] and any("calibration record" in r for r in x["reasons"])]
print("frozen route costs, ms (route_costs_ms of the record):", {k: round(v, 5) for k, v in CAL.items()})
print("limit = frozen x 1.25:", {k: round(v * 1.25, 5) for k, v in CAL.items()})
print(f"runs refused by the origin (index.jsonl): {len(RUNS)}")
for bd, r in RUNS:
    p = os.path.join(ROOT, bd, r, "gunicorn.log")
    st = [x for x in idx if x["block_dir"] == bd and x["run"] == r]
    s = next(x for x in st if x["event"] == "started")["started_utc"]
    e = next(x for x in st if x["event"] == "ended")
    raw = open(p, "rb").read()
    txt = raw.decode("utf-8").split("\n")
    print(f"\n=== {bd} {r}: index started {s}, ended {e['ended_utc']}, valid {e['valid']}, reason: {e['reasons']}")
    print(f"    gunicorn.log {len(raw)} bytes sha256 {hashlib.sha256(raw).hexdigest()}")
    t = pid = None
    worker = 0
    for i, line in enumerate(txt):
        m = re.match(r"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \+0000\] \[(\d+)\] \[ERROR\] Exception in worker process", line)
        if m:
            t, pid = m.group(1), m.group(2)
        if line.startswith("origin.CalibrationError: "):
            worker += 1
            print(f"    worker (process {pid}) at {t} UTC (log line {i + 1}):")
            for part in line[len("origin.CalibrationError: "):].split("; "):
                k, rest = part.split(": ", 1)
                got = float(rest.split(" ms against")[0])
                fz = CAL[k]
                print(f"       {k}: measured {got:g} ms, frozen {fz:.5g} ms, ratio {got / fz:.3f}, off {100 * (got / fz - 1):+.1f} % "
                      f"(limit {1.25 * fz:.5g} ms)")
    print(f"    workers that logged a refusal: {worker}; log lines {len(txt) - 1}")
