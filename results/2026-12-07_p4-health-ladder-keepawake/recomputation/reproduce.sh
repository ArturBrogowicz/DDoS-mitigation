#!/bin/sh
# Recompute the readings of this entry from the published files and compare them with the recorded outputs.
# Run from the repository root:   sh results/2026-12-07_p4-health-ladder-keepawake/recomputation/reproduce.sh
# The three large logs are gzipped in the entry; the health reader reads access.log (server-side Q), so a temporary
# copy is made and the logs are decompressed there. The diagnosis reads the published (gzipped) roots as they are and
# needs the entry results/2026-12-05_p4-health-ladder beside this one.
set -eu
ENTRY=$(cd "$(dirname "$0")/.." && pwd)
OTHER="$ENTRY/../2026-12-05_p4-health-ladder"
PY=${PY:-./venv/bin/python}
CAL=bench/calibration/ddos-mitigation-2026-11-16.json
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cp -r "$ENTRY/p4_runs_keepawake" "$T/root"
find "$T/root" \( -name access.log.gz -o -name ddos_ml_access.log.gz -o -name error.log.gz \) -exec gunzip {} +
bad=0
"$PY" -B eval/p4_health.py "$T/root" --calibration "$CAL" --out "$T/health.json" > "$T/health.txt"
grep -v '"root"' "$T/health.json" > "$T/a"; grep -v '"root"' "$ENTRY/p4_health_20261207.json" > "$T/b"
if cmp -s "$T/a" "$T/b"; then echo "ok   health reader: factor file equal apart from the root line"; else echo "DIFF health factor file"; bad=1; fi
rc=0
"$PY" -B eval/p4_ladder.py "$T/root" --calibration "$CAL" --out "$T/knees.json" 2> "$T/ladder.err" || rc=$?
{ cat "$T/ladder.err"; echo "exit code: $rc"; } > "$T/ladder.txt"
if cmp -s "$T/ladder.txt" "$ENTRY/recomputation/p4_ladder_reader.txt" && [ ! -e "$T/knees.json" ]; then
  echo "ok   ladder reader: refusal text and exit code 2 equal, no knees file"; else echo "DIFF ladder reader"; bad=1; fi
"$PY" -B "$ENTRY/recomputation/p4_ladder_blocks.py" --repo . "$T/root" > "$T/blocks.out"
if cmp -s "$T/blocks.out" "$ENTRY/recomputation/p4_ladder_blocks.out"; then echo "ok   blocks"; else echo "DIFF blocks"; bad=1; fi
python3 -I "$ENTRY/recomputation/keepawake_summary.py" "$ENTRY/keepawake" "$CAL" > "$T/ks.out"
if cmp -s "$T/ks.out" "$ENTRY/recomputation/keepawake_summary.out"; then echo "ok   keep-awake summary"; else echo "DIFF keep-awake summary"; bad=1; fi
"$PY" -B "$ENTRY/recomputation/p4_control_diagnosis.py" --repo . --no-loops "$OTHER/p4_runs" --keepawake "$ENTRY/p4_runs_keepawake" \
  --json "$T/diag.json" > "$T/diag.out"
if cmp -s "$T/diag.out" "$ENTRY/recomputation/p4_control_diagnosis.out" && cmp -s "$T/diag.json" "$ENTRY/recomputation/p4_control_diagnosis.json"; then
  echo "ok   diagnosis (tables and raw figures)"; else echo "DIFF diagnosis"; bad=1; fi
exit $bad
