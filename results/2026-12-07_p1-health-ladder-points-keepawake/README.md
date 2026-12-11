# P1 health step, ladder and point controls of 2026-12-07 to 2026-12-09, and the point check: C2 has a knee at level 4, C3a and C3b show no knee up to levels 2 and 50, R* is over the point-check budget

The part of P1 that fixes the conditions of the campaign: the halving step (one benign halving, 74 addresses), the ladder of attack levels per class (two repeats per level), the two control-only
runs of the point check, and the readings of them. **Result, in the registered words:** the health reader on the health step: decision "frozen", "both controls healthy at 1 halvings" (rule of `docs/P1_SERVER_HEALTH_DEPARTURE_2026-12.md`,
server-side control health); the ladder reader (`eval/p1_analysis.py --ladder`): **C2: knee at 4**; **C3a: no level harmed in 2 of 2 up to 2 on this testbed**; **C3b: no level harmed in 2 of 2 up to 50 on this testbed**
(status `knee`, `no_knee`, `no_knee`; the higher levels of C3a, 4, 6 and 8, and of C3b, 100, 150, 200 and 300, are not reachable at the address limit of 174: 14 refused steps); the point check (`eval/p1_analysis.py --points`):
status **over_budget**, the arm R* over the budget. The first reading of the health step (2026-12-07 13:32, `readings/p1_health_20261207_r1.json`) was **stopped** by the rule as registered; the server-side departure that followed is why the reading was repeated (`_r2`).
The campaign that used these files is in the entry `2026-12-11_p1-campaign-c2`; the smoke blocks and the confirmation reads are in `2026-11-29_p1-smoke-and-confirmation-reads`.

## What is in the entry

| Path | Content |
|---|---|
| `p1_runs_ka/` | the run root of the newer runner: `index.jsonl` (172 lines, the whole root's index as it stood on 2026-12-11; the lines for runs of the other two entries refer to directories published there), `ladder_unreachable.jsonl` (14 lines), `health/b9001_a1_h1` (2 runs), `ladder/` (10 blocks of 2 runs), `point_control/` (`b9007_a1_point_C`, `b9008_a1_point_C`, one run each) |
| `readings/` | the files the readers wrote: `p1_health_20261207_r1.json`, `p1_health_20261207_r2.json`, `p1_knees_20261207.json` and its three interim files `_after_C2_L1`, `_after_C2_L2`, `_after_C2_L4`, `p1_points_20261209.json`, and the point check's printed output |
| `keepawake/`, `step_logs/` | the loop records and the printed output of the four speed-hold steps of this entry (2026-12-07 13:02, 17:30 and 18:25, and 2026-12-08 12:30) |
| `steps.tsv` | the 36 steps (speed holds, health step, readers, 10 ladder blocks, 14 refused ladder steps, 2 point controls): commit, argument vector, times, exit code, status lines |
| `preregistration/` | `ml/p1_prereg_3.json`, `_4`, `_5`, `ml/p1_address_limit.json` and the departure notes of the timer gate, keep-awake loops, server-side health, memory and point controls, as they stand at the publishing commit |
| `recomputation/` | `health_departure_figures.py` and its output, the readers' printed output, `reproduce.sh` |
| `GZIPPED.tsv`, `analysis/`, `SHA256SUMS` | the compressed files with original size and sha256; the publisher's summary of the run directories; the checksum of every file |

## Conditions, validity

All runs ran on the one study VM (kernel 7.0.0-42-generic, 7,422 MiB) against the frozen record `bench/calibration/ddos-mitigation-2026-11-16.json`, with the keep-awake loops (`docs/KEEPAWAKE_DEPARTURE_2026-12.md`) and the timer gate at 100 ms
(`docs/TIMER_GATE_DEPARTURE_2026-12.md`), at 1 benign halving (`docs/P1_MEMORY_DEPARTURE_2026-12.md`).

| Part | Date (UTC; `index.jsonl` times, first run start to last run end) | Commit of the run | Runs | Valid |
|---|---|---|---|---|
| health step `b9001_a1_h1` (seed 9001, 74 addresses) | 2026-12-07 13:19 to 13:29 | `6c1c6d62` | C, Cp | 2 of 2 |
| ladder, 10 blocks (C2 levels 1, 2, 4; C3a level 2; C3b level 50; two repeats each, seeds 9001-9006 and 9001-9002) | 2026-12-07 18:40 to 21:34 | `bd1129eb` | 20 (C and the unprotected arm of the class in each) | 20 of 20 |
| point controls, seeds 9007 and 9008 | 2026-12-08 12:45 to 13:01 | `1644aae8` | C | 2 of 2 |

Invalid runs: none (`index.jsonl`, every `ended` line `valid` true; `run.json` `checks.ok` true). The ladder's attack levels above the address limit were refused by the runner before any run (14 steps, exit code 2, `ladder_unreachable.jsonl`: for example "C3a: 234 addresses exceed
the verified limit of 174"); nothing was measured for them and they are not "no harm".
Speed holds before the steps (`steps.tsv`, `step_logs/`): 2026-12-07 13:02 held (+3.1 % and +8.2 %); 17:30 **not held** (+6.5 % and +14.1 %; no step followed it); 18:25 held (+3.1 % and +6.6 %); 2026-12-08 12:30 held (+2.3 % and +9.5 %).

## Health step and its two readings

The health reader (`eval/p1_analysis.py --health --min-halvings 1`) was run twice on the same step. At `6c1c6d62` (`readings/p1_health_20261207_r1.json`): "the halving rule: stopped: a control unhealthy at 1 halvings with a server-side Q of 100.00 %: the limit is not the server's, and the rule waits for a dated decision"
(`ml/p1_prereg_4.json`, `halving`); client-side Q of the controls 94.58 % and 94.26 %, server-side Q 100.00 % in both. The author decided on 2026-12-07 (about 15:25 UTC) that control health is judged on the server side
(`docs/P1_SERVER_HEALTH_DEPARTURE_2026-12.md`, labelled post hoc and dated before any ladder run). At `bd1129eb` (`readings/p1_health_20261207_r2.json`, sha256 `e01354058e389e0725fefe3ab68b0333f3b60f4caaee2c3b404e7e7f759b10d7`): decision "frozen", "both controls healthy at 1 halvings",
`benign_halvings` 1. Every ladder and point-control block names this file's sha256 as its health file (`block.json`, `settings.health_sha256`).
The figures that the departure note states (client-side and server-side Q and per class, the misses and their share from the 24-user pool, the 2026-12-05 controls, the speed probe) are re-derived by `recomputation/health_departure_figures.py` from the run files; output in `recomputation/health_departure_figures.txt`.
**The output was produced with the run root `p1_runs/` of the entry `2026-11-29_p1-smoke-and-confirmation-reads` as `--old-root`** (the 2026-12-05 controls are in that entry); without it the sections on 2026-12-05 print "not derived". Result: 71 comparisons with a figure of the note, 71 match.
The speed probe's two pairs are not in any run file: the script reads them from `step_logs/speed_hold_20261207T1302Z.log` (the step's printed output) next to its loop record `keepawake/h1_keepawake.json` and compares them with the note's "+3.1 % and +8.2 %"; that is a reading of a printed log, not a derivation.

## Ladder

`readings/p1_knees_20261207.json` (sha256 `9f4b3f5ede9501751466585a7769f991f91be68ad323494d953372eaa3613138`), read at `bd1129eb` after the last step; the reader's printed output is `recomputation/ladder_reader_stdout.txt`.

| Class | Reader's line | Status |
|---|---|---|
| C2 | "C2: knee at 4" (levels 1, 2, 4 each in 2 repeats; the reader's harm figures at level 4: 2.22 and 3.49) | `knee` |
| C3a | "no level harmed in 2 of 2 up to 2 on this testbed; not reachable: 4, 6, 8 (234, 314 and 393 addresses exceed the verified limit of 174 ...)" | `no_knee` |
| C3b | "no level harmed in 2 of 2 up to 50 on this testbed; not reachable: 100, 150, 200, 300 (204, 254, 304 and 404 addresses ...)" | `no_knee` |

The knees file records "the ladder was cut short below its registered top" for C3a and C3b. The three interim files were written by the same reader after the C2 blocks of level 1, 2 and 4 (each interim file has the status of that moment).
Rule: `ml/p1_prereg_3.json` (`ladder`), `ml/p1_prereg_5.json` (`ladder.levels`, `no_knee`), `ml/p1_address_limit.json` (the limit of 174). No class was given a level that the ladder did not measure.

## Point controls and point check

The ladder's pairs of runs cycle through eight pilot seeds, so that each seed has a control; seeds 9007 and 9008 had none and were run as control-only blocks (`docs/P1_POINT_CONTROLS_DEPARTURE_2026-12.md`, post hoc, dated before the point check).
The point check (`eval/p1_analysis.py --points --min-halvings 1`, once, 2026-12-09, at `d719afad`; `readings/p1_points_20261209.json`, sha256 `e0f04797add8522a1efd55696d488de1ee0955fa5bdb98fc433b22a165553224`): status **over_budget**, `over_budget` ["R*"], no seed missing.
R* flagged 42 of 914 benign units (`api_bulk` 3, `cgnat_browsers` 39) and does not meet the budget; the other two arms that stop the campaign meet it (hgb flagged 1, view_gru 3). The budget is the rule's (`ml/p1_prereg_2.json`, `point_check`: floor of the budget fraction of the pooled benign units, from
`ml/l7v2_model_prereg.json`). The rule stops the campaign for a dated decision; the author's decision of 2026-12-09 16:56 UTC (the campaign runs with R* over the budget, nothing re-tuned, R* cannot carry a verdict) is quoted in every block of the campaign entry.
The printed output of the check (one line, the time it took, exit code 1: the status is not "pass") is `readings/p1_points_20261209_output.txt`.

## Files and how they were processed

* **Run files** are as the runner wrote them. Compressed (`gzip -9`, no name and time in the header; `GZIPPED.tsv`): `ddos_ml_access.log`, `error.log`, `l7_record.jsonl`, `plan.json`, `records/*.csv`; the registered readers read `records/*.csv.gz` as they read the plain files. The 24 `access.log.gz` (the web server's access log of each run) were already compressed when the runner wrote them and are not in `GZIPPED.tsv`.
  `cpu.jsonl` and `run.json` stay plain (the health reader reads `cpu.jsonl` in plain form). No file was redacted.
* **Root-only directories.** None in this entry (no run of it had a root-only `l7v2_deny` directory).
* **Machine paths.** The run records name the machine's directories as they were at the time and are published byte for byte. Files that contain the home directory of the study account (paths under the home directory, the pinned checkouts of the code and the output directories of readings),
  by `grep -rlI /home/` over this entry: `p1_runs_ka/ladder/b9001_a1_C2_L1_r1/block.json`; `p1_runs_ka/ladder/b9001_a1_C2_L1_r1/C/run.json`; `p1_runs_ka/ladder/b9001_a1_C2_L1_r1/U_C2/run.json`; `p1_runs_ka/ladder/b9001_a1_C3a_L2_r1/block.json`; `p1_runs_ka/ladder/b9001_a1_C3a_L2_r1/C/run.json`; `p1_runs_ka/ladder/b9001_a1_C3a_L2_r1/U_C3a/run.json`; `p1_runs_ka/ladder/b9001_a1_C3b_L50_r1/block.json`; `p1_runs_ka/ladder/b9001_a1_C3b_L50_r1/C/run.json`; `p1_runs_ka/ladder/b9001_a1_C3b_L50_r1/U_C3b/run.json`; `p1_runs_ka/ladder/b9002_a1_C2_L1_r2/block.json`; `p1_runs_ka/ladder/b9002_a1_C2_L1_r2/C/run.json`; `p1_runs_ka/ladder/b9002_a1_C2_L1_r2/U_C2/run.json`; `p1_runs_ka/ladder/b9002_a1_C3a_L2_r2/block.json`; `p1_runs_ka/ladder/b9002_a1_C3a_L2_r2/C/run.json`; `p1_runs_ka/ladder/b9002_a1_C3a_L2_r2/U_C3a/run.json`; `p1_runs_ka/ladder/b9002_a1_C3b_L50_r2/block.json`; `p1_runs_ka/ladder/b9002_a1_C3b_L50_r2/C/run.json`; `p1_runs_ka/ladder/b9002_a1_C3b_L50_r2/U_C3b/run.json`; `p1_runs_ka/ladder/b9003_a1_C2_L2_r1/block.json`; `p1_runs_ka/ladder/b9003_a1_C2_L2_r1/C/run.json`; `p1_runs_ka/ladder/b9003_a1_C2_L2_r1/U_C2/run.json`; `p1_runs_ka/ladder/b9004_a1_C2_L2_r2/block.json`; `p1_runs_ka/ladder/b9004_a1_C2_L2_r2/C/run.json`; `p1_runs_ka/ladder/b9004_a1_C2_L2_r2/U_C2/run.json`; `p1_runs_ka/ladder/b9005_a1_C2_L4_r1/block.json`; `p1_runs_ka/ladder/b9005_a1_C2_L4_r1/C/run.json`; `p1_runs_ka/ladder/b9005_a1_C2_L4_r1/U_C2/run.json`; `p1_runs_ka/ladder/b9006_a1_C2_L4_r2/block.json`; `p1_runs_ka/ladder/b9006_a1_C2_L4_r2/C/run.json`; `p1_runs_ka/ladder/b9006_a1_C2_L4_r2/U_C2/run.json`; `p1_runs_ka/point_control/b9007_a1_point_C/block.json`; `p1_runs_ka/point_control/b9007_a1_point_C/C/run.json`; `p1_runs_ka/point_control/b9008_a1_point_C/block.json`; `p1_runs_ka/point_control/b9008_a1_point_C/C/run.json`; `steps.tsv` (35 files, this README excluded); compressed files may contain such paths as well (`plan.json.gz`).
* **`analysis/`** is written by the publisher for run directories; the plan fields in it are empty because `plan.json` is compressed; validity is as stated above.
* **`steps.tsv`, `step_logs/`** are compiled from the launch records and the printed output of the steps (the launch records are not published).
* **Working-record labels.** Three published files carry short labels of decisions and notes from the study's working record: the copies of the registered `ml/p1_prereg_3.json` (field `decisions`), `ml/p1_prereg_4.json` (field `decision`) and `ml/p1_prereg_5.json` (fields `decision`, `dated_notes.decision`, `memory` and `no_knee.decision`) in `preregistration/`, byte-identical to the registered files. They are published as they are. No other text file of the entry carries such a label (the entry has no mitigated run and so no generated `nginx.conf` with one).

## Recompute

From the repository root, with the entry `2026-12-09_p3-learning-curves` and `2026-11-29_p1-smoke-and-confirmation-reads` published beside this one: `bash results/2026-12-07_p1-health-ladder-points-keepawake/recomputation/reproduce.sh`.
It runs the three readers on this entry's root and the figures script, and compares each with the kept file. At the publishing commit all of them are identical: the knees file and the points file byte for byte, the health file apart from its `root` line
(the reading of 2026-12-07 was made on the run root's original directory), the readers' printed output and the figures output. The readers were run for the readings at `6c1c6d62` (first health reading), `bd1129eb` (second health reading, ladder) and `d719afad` (point check); `eval/p1_analysis.py` and
`eval/l7v2_harm.py` of the publishing commit give the same files.
