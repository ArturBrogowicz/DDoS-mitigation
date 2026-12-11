#!/bin/bash
# Re-runs the registered campaign reader on this entry's run root and compares the result with p1_verdicts.json.
# From the repository root (a checkout of commit d5b712efbb875f1de7903cc9ff6318a1a05513f0 or later: eval/p1_analysis.py is
# identical in both), with this entry and the entry 2026-12-09_p3-learning-curves published beside it (the reader needs that
# entry's selection and rules files):
#     bash results/2026-12-11_p1-campaign-c2/recomputation/reproduce.sh
# Needs ./venv/bin/python; takes about 25 s. Writes only to a temporary directory.
set -u
E=results/2026-12-11_p1-campaign-c2
P3=results/2026-12-09_p3-learning-curves
T=$(mktemp -d)
echo "temporary directory $T"

./venv/bin/python -B eval/p1_analysis.py $E/p1_runs_ka --calibration bench/calibration/ddos-mitigation-2026-11-16.json \
  --selection $P3/sel_l7v2/selection.json --selection-sha256 cbbb751c2d47c60f01de29468e440d2f1a679f735cc3aa1d7c17ad783a35350b \
  --rules $P3/rules/rules_selection.json --rules-sha256 0574ebe8aa0b7b6797db632cd6b4844e735a0ab3f395c6ec32492d9464a429e1 \
  --out $T/p1_verdicts.json > $T/reader.out 2> $T/reader.err
echo "campaign reader exit $? (stdout $(wc -c < $T/reader.out) bytes, stderr $(wc -c < $T/reader.err) bytes)"
cmp $T/p1_verdicts.json $E/recomputation/p1_verdicts.json && echo "p1_verdicts.json: identical"

./venv/bin/python -B -I $E/recomputation/blockreasons.py $E/p1_runs_ka > $T/block_reasons.json
echo "block reasons exit $?"
# the reader's reason strings name the run root it was given: compare with that prefix removed
sed "s|$(pwd)/$E/p1_runs_ka|ROOT|g" $T/block_reasons.json > $T/block_reasons.norm
sed 's|/var/tmp/p1_runs_ka|ROOT|g' $E/recomputation/block_reasons.json > $T/block_reasons_kept.norm
cmp $T/block_reasons.norm $T/block_reasons_kept.norm && echo "block_reasons.json: identical apart from the run root in 5 reason strings"

python3 -I $E/recomputation/refusals.py $E/p1_runs_ka bench/calibration/ddos-mitigation-2026-11-16.json > $T/refusals.txt
echo "refusals exit $?"
cmp $T/refusals.txt $E/recomputation/refusals.txt && echo "refusals.txt: identical"
