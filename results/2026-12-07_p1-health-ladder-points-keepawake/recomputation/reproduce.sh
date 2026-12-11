#!/bin/bash
# Re-runs the registered readers on this entry's run root and compares each result with the file kept in readings/.
# From the repository root (a checkout whose eval/ and ml/ are those of the commit named in the README or later), with this entry
# and the entry 2026-12-09_p3-learning-curves published beside it (the point check needs that entry's selections):
#     bash results/2026-12-07_p1-health-ladder-points-keepawake/recomputation/reproduce.sh
# The point check takes about 2.5 minutes. Needs ./venv/bin/python. Writes only to a temporary directory.
set -u
E=results/2026-12-07_p1-health-ladder-points-keepawake
P3=results/2026-12-09_p3-learning-curves
CAL=bench/calibration/ddos-mitigation-2026-11-16.json
T=$(mktemp -d)
echo "temporary directory $T"

./venv/bin/python -B eval/p1_analysis.py $E/p1_runs_ka --calibration $CAL --ladder --out $T/knees.json > $T/ladder.out
echo "ladder reader exit $?"
cmp $T/knees.json $E/readings/p1_knees_20261207.json && echo "knees file: identical"
cmp $T/ladder.out $E/recomputation/ladder_reader_stdout.txt && echo "ladder reader output: identical"

./venv/bin/python -B eval/p1_analysis.py $E/p1_runs_ka --calibration $CAL --health --min-halvings 1 --out $T/health.json > $T/health.out
echo "health reader exit $?"
grep -v '"root"' $T/health.json > $T/health.noroot
grep -v '"root"' $E/readings/p1_health_20261207_r2.json > $T/health_kept.noroot
cmp $T/health.noroot $T/health_kept.noroot && echo "health file: identical apart from the root line"
cmp $T/health.out $E/recomputation/health_reader_stdout.txt && echo "health reader output: identical"

./venv/bin/python -B eval/p1_analysis.py $E/p1_runs_ka --calibration $CAL --points --min-halvings 1 \
  --selection $P3/sel_l7v2/selection.json --selection-sha256 cbbb751c2d47c60f01de29468e440d2f1a679f735cc3aa1d7c17ad783a35350b \
  --rules $P3/rules/rules_selection.json --rules-sha256 0574ebe8aa0b7b6797db632cd6b4844e735a0ab3f395c6ec32492d9464a429e1 \
  --out $T/points.json > $T/points.out
echo "point check exit $? (1 is the registered exit for a status that is not pass)"
cmp $T/points.json $E/readings/p1_points_20261209.json && echo "points file: identical"
head -1 $T/points.out | cmp - <(head -1 $E/readings/p1_points_20261209_output.txt) && echo "point check output line: identical"

./venv/bin/python -B -I $E/recomputation/health_departure_figures.py $E/p1_runs_ka --old-root results/2026-11-29_p1-smoke-and-confirmation-reads/p1_runs > $T/figures.txt
echo "figures script exit $?"
cmp $T/figures.txt $E/recomputation/health_departure_figures.txt && echo "figures output: identical"
