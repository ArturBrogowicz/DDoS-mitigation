#!/bin/sh
# Recompute the readings of this entry from the published files and compare them with the recorded outputs.
# Run from the repository root:   sh results/2026-12-05_p4-health-ladder/recomputation/reproduce.sh
# The three large logs are gzipped in the entry; the health reader reads access.log (server-side Q), so a temporary
# copy is made and the logs are decompressed there. The ladder reader is not run on this root (see the README).
set -eu
ENTRY=$(cd "$(dirname "$0")/.." && pwd)
PY=${PY:-./venv/bin/python}
CAL=bench/calibration/ddos-mitigation-2026-11-16.json
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cp -r "$ENTRY/p4_runs" "$T/root"
find "$T/root" \( -name access.log.gz -o -name ddos_ml_access.log.gz -o -name error.log.gz \) -exec gunzip {} +
bad=0
"$PY" -B eval/p4_health.py "$T/root" --calibration "$CAL" --out "$T/health.json" > "$T/health.txt"
grep -v '"root"' "$T/health.json" > "$T/a"; grep -v '"root"' "$ENTRY/p4_health_20261205.json" > "$T/b"
if cmp -s "$T/a" "$T/b"; then echo "ok   health reader: factor file equal apart from the root line"; else echo "DIFF health factor file"; bad=1; fi
"$PY" -B "$ENTRY/recomputation/p4_ladder_blocks.py" --repo . --controls-only "$T/root" > "$T/blocks.out"
if cmp -s "$T/blocks.out" "$ENTRY/recomputation/p4_ladder_controls.out"; then echo "ok   controls of the ladder blocks"; else echo "DIFF controls"; bad=1; fi
exit $bad
