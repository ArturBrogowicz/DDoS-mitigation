# The XDP-fed GRU on CIC-IDS2017 with sensor-layer inputs: gates G1-G4 passed, reading "sensor-layer inputs suffice"

This entry holds the summary outputs of the follow-up evaluation specified in `docs/CIC_FLOW_GRU_DESIGN.md` (written on
2026-12-12 before any flow, label value or feature of the dataset was read). It is a separate follow-up evaluation, not one
of the registered experiments P1-P4, and it changes no rule, datum or verdict of them (note section 12).

The question (note section 1): with inputs prepared as the sensor sees traffic, and with hosts and tools held out, does the
XDP-fed GRU detect DoS tools it was not trained on, at a strict benign budget, better than simple controls on the same inputs?

**Scope of every statement below:** the CIC-IDS2017 laboratory network, scripted benign users, few attacking machines (one
attacking address in all episodes), features extracted as the deployed XDP sensor sees traffic (note section 12). Five
held-out DoS tools (DDoS, DoS GoldenEye, DoS Hulk, DoS Slowhttptest, DoS Slowloris), 12 benign test hosts, 5 initialisation
seeds, feature variant A (7 features).

## Outcome in the note's words

`fit/readings.json` (the output of `ml/cic_readings.py`, which holds every judgement of section 9):

| Reading (field) | Value |
|---|---|
| `outcomes` | `["sensor-layer inputs suffice"]` |
| sensor-layer inputs suffice (`sensor_layer_inputs_suffice`) | true |
| method limited (`method_limited`) | false |
| sequence helps (`sequence_helps`) | false |

No further outcome of section 9 applies: not "no reading applies", "no operating point", "no variant passes the invariance
gate" and not "stopped at gate Gx". All four gates had passed by 2026-12-14, before the note's stop date of 2026-12-19: G4,
the label part of G1 and the record part of G2 on 2026-12-12, G3 on 2026-12-14 (with the capture of 2026-12-13), and the
extraction parts of G1 and G2 on 2026-12-14. The fits finished on 2026-12-14, before 2026-12-30 (section 11).

The reading "sensor-layer inputs suffice" needs one held-out tool on which the GRU exceeds both the rate threshold and HGB by
at least 10 points (difference of the medians over seeds) with no more benign test hosts flagged than they flag. It holds on
three of the five tools (`per_tool_conditions`): DDoS, DoS GoldenEye and DoS Slowhttptest. "Method limited" is false because
the GRU exceeds the better of the two by at least 10 points on those three. "Sequence helps" is false: on no tool does the
GRU exceed the shuffled GRU by 10 points (the largest difference is 1.89 points, on GoldenEye).

Share of the held-out tool's attack polls flagged (median over seeds, in points; `per_tool.<tool>.<method>.share_points`).
A fit without an operating point counts as share 0 (section 8.5); the number of such fits out of 5 seeds is in brackets:

| Held-out tool (fold) | GRU | shuffled GRU | HGB | LR | rate threshold |
|---|---|---|---|---|---|
| DDoS (0) | 100.00 | 100.00 | 0.00 (5) | 0.00 (5) | 0.00 (5) |
| DoS GoldenEye (1) | 96.23 | 94.34 | 31.13 | 0.00 (5) | 0.00 |
| DoS Hulk (2) | 0.00 (5) | 0.00 (5) | 0.00 (5) | 85.38 | 0.00 (5) |
| DoS Slowhttptest (3) | 86.02 | 86.02 | 74.69 | 25.16 | 0.00 |
| DoS Slowloris (4) | 100.00 | 100.00 | 100.00 (1) | 94.34 | 1.05 |

Benign test hosts flagged (median over seeds; 3, 3, 2, 2, 2 test hosts per fold): GRU 0, 0, 0, 1, 0; HGB 0, 1, 0, 1, 0; rate
threshold 0, 1, 0, 1, 0 (`per_tool.<tool>.<method>.hosts_flagged`). LR is a control in section 9 that no reading compares.
Bootstrap of the GRU on the benign side (`fit/bootstrap.json`, 2,000 resamples of hosts and seeds, percentile 95 %): share of
benign test hosts flagged 0.10 [0.00, 0.283]; benign false-alarm rate 0.00165 [0.0, 0.00375]. The attack side has no
interval, only the per-seed spread in `readings.json` `differences` (few attacking machines, section 9).

### Limits of the readings

- **DDoS.** HGB, LR and the rate threshold have no operating point in any of the 5 seeds and count as share 0 (section 8.5), so
  the GRU's 100-point difference on this tool is a difference to those zeros. On GoldenEye, HGB and the rate threshold have an
  operating point in every seed (GRU 96.23, HGB 31.13, rate threshold 0.00); LR has none in 5 of 5 seeds.
- **DoS Hulk.** The GRU, the shuffled GRU, HGB and the rate threshold have no operating point in 5 of 5 seeds (fold 2; its
  validation tool is Slowhttptest, and no threshold in the grid kept the benign validation hosts at 0 flagged), so all four count
  as 0 and no difference arises; across the study 5 of 25 GRU fits (variant A) have no operating point. Only LR has one on
  this tool (85.38), and no reading uses LR.
- **DoS Slowhttptest, near the margin.** The difference of medians of the GRU and HGB (and of the GRU and the better of HGB and
  the rate threshold) is 11.34 points, which the note marks "near the margin" (at least 8 and below 12). The note fixes the
  difference of the medians as the quantity the reading compares; the median of the per-seed differences is 6.06 and their
  range is -10.56 to 31.83 (`differences.DoS Slowhttptest.gru_vs_hgb`). The mark does not change a reading. The reading
  "sensor-layer inputs suffice" does not depend on this tool: it also holds on DDoS and GoldenEye.
- **Shuffled GRU.** Within 2 points of the GRU on every tool (differences of medians 0.00, 1.89, 0.00, 0.00, 0.00): in this
  evaluation the order of the 15 snapshots does not add to the GRU's result.
- **Extractor.** The extractor does not reproduce the sensor's table limits, the daemon's other engines, banned sources or the
  sensor's rare lost counter updates (note section 5.2; the check of section 5.3 passed only under departures 1-3, below).
- **Operating points** are chosen on one validation tool per fold at a budget of 0 benign validation hosts; the results are
  not an estimate for other networks (section 12).

## What ran, when and at which commit

All times are UTC. The extraction, label join, windows, probes and fits ran offline on the machine of the other experiments
(Ubuntu 26.04, kernel 7.0.0-42, 8 vCPUs, 7,422 MiB); only the equivalence captures needed the testbed. The commands of the
offline steps with their exit codes are in `commands.log` (paths relative to the dataset directory; see "Redactions"). There the
two fit attempts appear under their working folder names: `derived/fit` is `fit_attempt1/` and `derived/fit2` is `fit/` in this
entry. Three steps are not in `commands.log`: the G4 check (its result is `gates/g4_check.txt`), the equivalence comparisons
(each attempt's parameters and verdict are in its `verdict.json`) and the readings (the command of "How to recompute the
readings").

| Step | When | Commit | Where |
|---|---|---|---|
| G4 check of the inputs, label records, G1 label part, G2 record part | 2026-12-12 | `c28db89b` (`ml/cic_labels.py`) | `gates/g4_*`, `gates/g1_inventory.json`, `gates/g2_records.json` |
| Equivalence captures 1 and 2 | 2026-12-12 16:43 and 22:07 | `c28db89b`, `a005cc39` | `equivalence/attempt1`, `attempt2` |
| Equivalence captures 3, 4 and 5 | 2026-12-13 16:47, 21:01 and 22:14 | `1eacf317`, `1b89b346`, `a4a36561` | `equivalence/attempt3`-`attempt5` |
| Base extraction of the three captures, clock offset, label join | 2026-12-14 07:15-07:17 | `a4a36561` | `gates/snapshots/`, `gates/offsets.json`, `gates/join.json` |
| Windows, G2 sequence part, size extractions (0.9 and 1.1), probe arrays | 2026-12-14 07:48-07:58 | `ddd08465` | `gates/windows/`, `gates/g2_sequences.*`, `gates/snapshots_size*/` |
| Fit, attempt 1 (ended by the kernel's memory limit) | 2026-12-14 08:00:50-10:36:01 | `ddd08465` | `fit_attempt1/` |
| Fit, attempt 2 (complete) | 2026-12-14 10:38:14-18:47:09 | `ddd08465` | `fit/` |
| Readings | 2026-12-14 | `ddd08465` (`ml/cic_readings.py`) | `fit/readings.json` |

## Rules and where they are

All in `docs/CIC_FLOW_GRU_DESIGN.md`: section 5.3 (equivalence check), 5.4 (replay rules), 6 (features and probes), 7 (labels
and units), 8 (folds, model, training sequences, duplicates, operating point, variant choice), 9 (measures, day check, readings,
near-the-margin mark, bootstrap), 10 (gates G1-G4), 11 (cost, order, stop dates), 12 (what may be said), 14 (departures 1-3).
The code is `ml/cic_extract.py`, `ml/cic_labels.py`, `ml/cic_windows.py`, `ml/cic_fit.py`, `ml/cic_readings.py` and
`ml/cic_g3_compare.py`.

## Gates (section 10)

| Gate | Result | Figures and files |
|---|---|---|
| G4 | passed | 7 of 7 files (3 captures, 3 label files, the label archive) equal in size and sha256 to the values recorded at download; free space 37.4 GiB against the 8 GiB floor (`gates/g4_check.txt`, `gates/g4_sha256_*.txt`) |
| G1, label part | passed | victim 192.168.10.50; 5 tools (k = 5), none dropped; 1,415,822 label records, none unparsed (`gates/g1_inventory.json`) |
| G2, record part | passed | 13 benign hosts with a benign TCP record towards the victim on Wednesday or Friday, 10 needed (`gates/g2_records.json`) |
| G1, extraction part | passed | clock offset 0 s on all three captures, from 1,973 (Monday), 2,297 (Wednesday) and 2,101 (Friday) benign records, all differences 0 s, 100 needed (`gates/offsets.json`); matched share 0.99837 of 2,033,622 snapshots against 0.95, per day 0.99810-1.00000, per tool 0.98867-1.00000; reversed-tuple share 0.01847 (`gates/join.json`) |
| G2, sequence part | passed | 12 benign hosts with a benign sequence on Wednesday or Friday, 10 needed (`gates/g2_sequences.json`) |
| G3 | passed on the fifth capture, under departures 1-3 | the equivalence history below |

Windows (`gates/windows/<day>/counts.json`): Monday 98,066 (all benign), Wednesday 520,723 (302,823 attack, 129,251 benign,
88,649 dropped), Friday 1,366,756 (262,294 attack, 113,611 benign, 990,851 dropped, 969,394 of them as snapshots of other
attacks). Attack windows per tool: DDoS 262,294; GoldenEye 43,180; Hulk 247,319; Slowhttptest 6,652; Slowloris 5,672.

## The equivalence check (G3, section 5.3) and its history

Five captures were made on the testbed, each of 600 one-second reads of the sensor's flow map with a packet capture taken at
the same time (`equivalence/attempt<n>/`: `verdict.json` of the comparison, `capture_meta.json`, `tcpdump.stderr.txt` and the
testbed's `step.log`). The captures themselves (packets and per-poll records, about 290 MB each from attempt 2 on) are not
published. Every attempt is reported; the note's departures 1-3 are post hoc and each was decided after the figures of the
preceding attempts had been read (section 14 lists the data at the time). No dataset capture had been extracted, no label
joined and no model fitted when they were decided.

| Attempt | Date | Commit | Rule in force | Verdict | Figures (`verdict.json`) |
|---|---|---|---|---|---|
| 1 | 2026-12-12 | `c28db89b` | original, section 5.3 | **INVALID** | `tcpdump` reported 8,121,920 packets dropped by the kernel (captured 39,618,315, received by the filter 87,573,771); no comparison figure was computed |
| 2 | 2026-12-12 | `a005cc39` | original | **FAIL** | 0 kernel drops; 14 mismatches, 6 of them at the end state; 11,164 pairs of 7,361 flows compared; end state 7,725 flows, 7,723 equal; two flows each one packet short in the sensor's map |
| 3 | 2026-12-13 | `1eacf317` | departure 1 | **FAIL** | 1 mismatch (the header-byte counter of one flow, 32 bytes short from poll 504 to the end, its packet count equal); 2 flows accepted as lost updates; 11,062 pairs of 7,271 flows; end state 7,659 flows |
| 4 | 2026-12-13 | `1b89b346` | departures 1 and 2 | **FAIL** | 2 mismatches, both "presence" (a single packet with a corrupted destination address, in the sensor's map at one poll and not in the extractor's selection); end state 7,634 flows, 0 mismatches; 2 flows accepted; 10,995 pairs of 7,258 flows |
| 5 | 2026-12-13 | `a4a36561` | departures 1, 2 and 3 | **PASS** | every compared pair and the end state agree; 10,993 pairs of 7,202 flows; 11 pairs of 8 flows left out under departure 3 (`excluded_shared_id`); end state 7,579 flows, 0 mismatches; 2 flows accepted as lost updates (2 of 7,579 = 0.026 %, bound 0.1 %); largest time difference 0.23 ms; 0 kernel drops (captured 615,843, received by the filter 1,215,891) |

Departure 1 accepts a flow whose sensor counters fall short because of a lost update (a packet within 10 microseconds of
another packet of the same flow, at most 3 per flow, at most 0.1 % of the flows). Departure 2 lets a lost update take only some
of a packet's counters. Departure 3 leaves flows that share source address, source port and destination port out of the
per-poll comparison (they stay in the end-state check). Attempts 2-4 stay failed under the rules in force when they were
judged; attempt 5 is the last capture, as departure 3 states. The two flows accepted in attempt 5 are listed in
`equivalence/attempt5/verdict.json` (`lost_updates.accepted`, with the packet removed and its gap, 221 and 270 ns).

## The fits

`ml/cic_fit.py` fits 5 folds x 2 variants x 5 seeds = 50 GRUs (25 epochs, 2 threads each) and scores the held-out tool and
benign hosts of each fold only after all fits have finished (`Study.run`, `score_test`).

- **Attempt 1** (`fit_attempt1/`; 2026-12-14 08:00:50-10:36:01, `--jobs 3`: three fits at a time; the note allows up to 3,
  section 11). The kernel's out-of-memory killer ended a fit process at 10:35:58 (no swap; `kernel_oom_excerpt.log`); the run
  exited with status 1 and `summary.json` reads `"status": "error"`. 40 of the 50 fits (folds 0-3) had finished; none was written to the output
  directory, and the test was not scored: there is no `measures.json`. The attempt produced no outcome and is kept as a
  failed attempt. Its `fit.stderr` shows, per finished fit, the number of training sequences and the GRU's validation-side
  operating point.
- **Attempt 2** (`fit/`; 2026-12-14 10:38:14-18:47:09, exit 0): the same command with `--jobs 1`, one fit at a time. `summary.json`
  reads `"status": "complete"`, `"test_scored": true`, chosen variant A. The 40 fit lines of folds 0-3 in `fit.stderr`
  equal those of attempt 1 apart from the elapsed times and their order (training-sequence counts and operating points; also
  `groups.json` and `day_check.json` are byte-identical in both directories). The note has no clause for a repeat after an error;
  the repeat changed only the number of fits run at a time, a resource setting, and it was started before any test figure existed.

Chosen variant (section 8.6, `fit/variant_choice.json`): A, with median validation share 1.0 against 0.976 for B; both pass the
probe gate (flip share at most 0.05; `fit/probes.json`). The day check (section 9, `fit/day_check.json`) gave AUC 0.634, at
most 0.65, so Monday sequences of each fold's training hosts were added to training. Wall time of the 50 fits: 24,217 s
(`fit/timing.json`).

## Files

| Path | Content |
|---|---|
| `fit/` | the 14 output files of the complete fit (`summary.json`, `groups.json`, `day_check.json`, `fits.json`, `measures.json`, `probes.json`, `variant_choice.json`, `bootstrap.json`, `timing.json`, `window_auc.parquet`, `window_auc_sampling.json`, `benign_hosts.parquet`, `episodes.parquet`, `readings.json`) and its `fit.stderr`, `fit.stdout` (empty) and `fit.time` |
| `fit_attempt1/` | `day_check.json`, `groups.json`, `summary.json` (status error), `fit.stderr`, `fit.time` and `kernel_oom_excerpt.log` |
| `gates/` | the gate records named above, the extraction manifests per day (`snapshots/`, `snapshots_size0.9/`, `snapshots_size1.1/`), the per-day window counts, `g2_sequences.json` and the script `g2_sequences.py` that produced it |
| `equivalence/attempt1`-`attempt5/` | per attempt: `verdict.json`, `capture_meta.json`, `tcpdump.stderr.txt`, `step.log` |
| `commands.log` | the commands of the offline steps, exit code first |
| `REDACTIONS.tsv` | every change made to a published file (below) |
| `SHA256SUMS` | sha256 of every file of the entry |

## Redactions

Nothing was gzipped. The files were published as the tools wrote them, apart from the following, each recorded in
`REDACTIONS.tsv` with the sha256 before and after:

- the absolute path prefix of the dataset directory on the machine that ran the steps was removed from `commands.log`, from the
  extraction manifests, from the three `counts.json` files and from `g2_sequences.json`, so that a path reads `pcap/...`,
  `labels/...` or `derived/...`; JSON files remain valid JSON;
- `fit_attempt1/kernel_oom_excerpt.log` is an excerpt of the kernel log of the out-of-memory kill: the line that names the
  killer, the memory summary, the header of the task table, the rows of the processes named `python` and the two oom-kill lines.
  The call trace, the register dump, the hardware line and the rows of all other processes are removed.

`fit/fit.stderr`, `fit/fit.time`, `fit/fit.stdout` are the standard error, timing and standard output of the complete run,
and `fit_attempt1/fit.stderr` and `fit.time` those of attempt 1, under names without the attempt number.

## What is not published, and why

The 33 GB of CIC-IDS2017 captures and the corrected label archive are obtained from the dataset's distributors and are not
copied here. The data derived from them are not published either, for their size and because they are derived from that
dataset: the per-snapshot tables and per-snapshot labels (`snapshots.parquet`, `labels_<day>.parquet`), the window sets (about
970 MiB) and the probe arrays (about 3.6 GiB), and the per-poll records and packet captures of the equivalence runs (about
280 MiB for each of attempts 2-5, 5.4 GiB for attempt 1). The fit writes no model to its output directory. The published manifests give the size and sha256 of each input and output file, and
`gates/g4_sha256_*.txt` the hashes of the captures and label files, so that a reader who obtains the dataset can check that
they hold the same inputs. The windows and fits can then be rebuilt with the commands of `commands.log` at the commits above.

## How to recompute the readings

From the repository root, the published fit outputs are enough to re-derive the readings (the reader reads only `summary.json`
and `measures.json`); `--out` keeps the published `readings.json` from being overwritten:

    sha256sum -c SHA256SUMS      # in the entry directory
    ./venv/bin/python -B ml/cic_readings.py --fit results/2026-12-14_cic-flow-gru/fit --out /tmp/readings.json
    cmp /tmp/readings.json results/2026-12-14_cic-flow-gru/fit/readings.json

The fits themselves (`measures.json`) can be recomputed only from the unpublished window and probe arrays.
