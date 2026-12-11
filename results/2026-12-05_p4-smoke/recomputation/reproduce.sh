#!/bin/sh
# Recompute the readings of this entry from the published files and compare them with the recorded outputs.
# Run from the repository root:   sh results/2026-12-05_p4-smoke/recomputation/reproduce.sh
# The three large logs are gzipped in the entry; the smoke tool reads error.log and gunicorn.log, so a temporary
# copy is made and those logs are decompressed there (slow_pc.jsonl.gz stays gzipped: the tool reads it so).
set -eu
ENTRY=$(cd "$(dirname "$0")/.." && pwd)
PY=${PY:-./venv/bin/python}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cp -r "$ENTRY/p4_runs" "$T/root"
find "$T/root" \( -name access.log.gz -o -name ddos_ml_access.log.gz -o -name error.log.gz \) -exec gunzip {} +
bad=0
for pair in "s1 C" "s2 U_loris" "s3 C_M" "s4 U_loris"; do
  set -- $pair
  for m in workers connections; do
    "$PY" -B eval/p4_smoke.py "$m" "$T/root/smoke/b9101_a1_$1/$2" > "$T/out.json"
    if cmp -s "$T/out.json" "$ENTRY/recomputation/p4_smoke_$1_$m.json"; then echo "ok   $1 $m"; else echo "DIFF $1 $m"; bad=1; fi
  done
done
python3 -I "$ENTRY/recomputation/p4_smoke_runs.py" "$ENTRY/p4_runs" > "$T/runs.out"
if cmp -s "$T/runs.out" "$ENTRY/recomputation/p4_smoke_runs.out"; then echo "ok   run facts"; else echo "DIFF run facts"; bad=1; fi
exit $bad
