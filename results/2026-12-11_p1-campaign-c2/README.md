# P1 campaign for class C2 (10 blocks, seeds 3001-3010, 2026-12-10 and 2026-12-11): harm admission INVALID, 7 valid blocks of the registered 10, no verdict

**Result, in the registered words.** Class C2 (level 4, 174 addresses, 1 benign halving, CPU-only torch daemon): harm admission INVALID, "7 valid blocks for C2, fewer than 10" (blocks 3007, 3009 and 3010 counted invalid; two re-runs used); no verdict, not V-D.
The admission is the first step of the verdict rule (`ml/l7v2_verdict_prereg_v4.json`, `units.min_blocks` 10; `bench/calibration/ddos-mitigation-2026-11-16.json`, `gate.min_blocks` 10; `eval/l7v2_harm.py`, `admission`; `eval/p1_analysis.py`, which calls it).
A campaign that the admission finds INVALID gets no verdict (`docs/L7V2_DESIGN.md`, section "As built: the P1 runner": too few valid blocks are not V-D "no harm"); the verdict ladder (V-A to V-D, inconclusive) was not reached, and so no arm, R* included, was named in a verdict.
`recomputation/p1_verdicts.json` (the reader's output, `classes.C2.admission.verdict` "INVALID", `blocks_valid` 7, `blocks_total` 10, `reruns` 2, `verdict` null) is the record of the outcome.
**Scope:** class C2 only, level 4 (100 attack sources), 174 addresses, 1 benign halving, arms U (unprotected), R* and GRU (`view_gru`), the one study VM, the frozen record `ddos-mitigation-2026-11-16` (record digest `7005a2edfcbf0acae1737b0a384f52aaa28169f6193fdd56e53eb48d4f2fb01c`).
Classes C3a and C3b are not in the campaign (the ladder found no knee for them on this testbed, `readings/p1_knees_20261207.json` in the entry `2026-12-07_p1-health-ladder-points-keepawake`; the higher levels are not reachable at the address limit of 174); no knee beyond them was measured and no verdict exists for them.

## What ran

Commit `d5b712efbb875f1de7903cc9ff6318a1a05513f0`, one chain on the night of 2026-12-10 (blocks 3001-3004) and one on 2026-12-11 (blocks 3005-3010; see "Stops and the guest crash"). Host: the study VM, kernel 7.0.0-42-generic, 7,422 MiB; keep-awake loops
on every CPU during every run (`docs/KEEPAWAKE_DEPARTURE_2026-12.md`); timer gate 100 ms (`docs/TIMER_GATE_DEPARTURE_2026-12.md`); daemon arms with the CPU-only build of torch (`docs/P1_TORCH_BUILD_DEPARTURE_2026-12.md`).
Each block runs five runs: U_C2 (no protection), M_gru_C2 and M_rstar_C2 (the two protected arms), and the controls C and Cp. Frozen inputs, recorded in every `block.json` under `settings` and equal in all 12 attempts:
selection `cbbb751c2d47c60f01de29468e440d2f1a679f735cc3aa1d7c17ad783a35350b` and rules `0574ebe8aa0b7b6797db632cd6b4844e735a0ab3f395c6ec32492d9464a429e1` (entry `2026-12-09_p3-learning-curves`),
knees `9f4b3f5ede9501751466585a7769f991f91be68ad323494d953372eaa3613138`, health `e01354058e389e0725fefe3ab68b0333f3b60f4caaee2c3b404e7e7f759b10d7`, points `e0f04797add8522a1efd55696d488de1ee0955fa5bdb98fc433b22a165553224` (the last three in the entry `2026-12-07_p1-health-ladder-points-keepawake`),
`code_sha256` `3105938c1a6cededecc5b21507d509b84c324bc9b1590f15263269dc6898d412`.

## Registered rules and departures (by repository path; copies in `preregistration/`)

Rules: `ml/p1_prereg.json`, `ml/p1_prereg_2.json` to `ml/p1_prereg_5.json` (run validity and re-runs: `ml/p1_prereg_3.json` `run_validity`, `ml/p1_prereg_4.json` `reruns` and `judged_blocks`; scope: `ml/p1_prereg_5.json` `no_knee`),
`ml/l7v2_prereg.json`, `ml/l7v2_verdict_prereg_v4.json`, `ml/l7v2_model_prereg.json`, `ml/p1_address_limit.json`; the design `docs/L7V2_DESIGN.md` (cited, not copied). Departures, all labelled post hoc and dated before the data they concern:
`docs/TIMER_GATE_DEPARTURE_2026-12.md` (2026-12-04), `docs/P1_MEMORY_DEPARTURE_2026-12.md` (2026-12-05: at least 1 benign halving, address limit 174), `docs/KEEPAWAKE_DEPARTURE_2026-12.md` (2026-12-06),
`docs/P1_SERVER_HEALTH_DEPARTURE_2026-12.md` (2026-12-07: control health judged on the server side), `docs/P1_POINT_CONTROLS_DEPARTURE_2026-12.md` (2026-12-08), `docs/P1_TORCH_BUILD_DEPARTURE_2026-12.md` (2026-12-10).
Re-runs: at most 1 per block and 2 in the campaign (`ml/p1_prereg_4.json` `reruns`; `gate.max_reruns` 2 of the calibration record); the last attempt of each block counts (`eval/p1_analysis.py`, `final_attempts`).
**The author's decision on R*** (2026-12-09 16:56 UTC; the text is `settings.points_decision` in every `block.json`): "the campaign runs with R* over the point-check budget (42 of 914 benign units against 9; points file sha256 e0f04797add8522a1efd55696d488de1ee0955fa5bdb98fc433b22a165553224);
nothing is re-tuned; R* cannot carry a verdict, so the verdict it carries is inconclusive with R* named (`docs/L7V2_DESIGN.md`)". No verdict was reached, so R* is not named in any outcome of this entry.

## Validity first

10 blocks, 12 attempts, 60 runs: 54 valid, 6 INVALID (`p1_runs_ka/index.jsonl`, `ended` lines). Every INVALID run was refused by the origin's start-up check of its calibration record (table below); no run of a counted attempt other than these six is invalid.

| Block | Attempt | UTC (2026-12-10/11, first start to last end) | Runs valid | INVALID runs and the runner's reason | Counts |
|---|---|---|---|---|---|
| 3001 | 1 | 12-10 23:14:55 to 23:38:37 | 5 of 5 | - | yes |
| 3002 | 1 | 12-10 23:45:31 to 00:09:10 | 5 of 5 | - | yes |
| 3003 | 1 | 12-11 00:21:25 to 00:45:07 | 5 of 5 | - | yes |
| 3004 | 1 | 12-11 00:52:41 to 01:16:23 | 5 of 5 | - | yes |
| 3005 | 1 | 12-11 09:38:49 to 09:53:23 | 3 of 5 | M_gru_C2: gunicorn exited before the traffic (code 1): the origin refused its calibration record (gunicorn.log); Cp: gunicorn exited before the traffic (code 1): the origin refused its calibration record (gunicorn.log) | no (superseded by a2) |
| 3005 | 2 | 12-11 10:00:32 to 10:24:19 | 5 of 5 | - | yes |
| 3006 | 1 | 12-11 10:30:49 to 10:54:35 | 5 of 5 | - | yes |
| 3007 | 1 | 12-11 11:00:55 to 11:24:40 | 4 of 5 | U_C2: gunicorn exited at 1 s (code 3): the origin refused its calibration record (gunicorn.log) | no (superseded by a2) |
| 3007 | 2 | 12-11 11:30:58 to 11:54:43 | 4 of 5 | Cp: gunicorn exited at 1 s (code 3): the origin refused its calibration record (gunicorn.log) | yes |
| 3008 | 1 | 12-11 12:01:19 to 12:25:07 | 5 of 5 | - | yes |
| 3009 | 1 | 12-11 12:31:27 to 12:50:33 | 4 of 5 | M_rstar_C2: gunicorn exited before the traffic (code 1): the origin refused its calibration record (gunicorn.log) | yes |
| 3010 | 1 | 12-11 12:56:28 to 13:15:42 | 4 of 5 | C: gunicorn exited before the traffic (code 1): the origin refused its calibration record (gunicorn.log) | yes |

* Counted blocks valid for C2 (all five runs valid and every run started): 3001, 3002, 3003, 3004, 3005 (attempt 2), 3006, 3008 = **7**. Counted invalid: 3007 (attempt 2: Cp refused), 3009 (M_rstar_C2 refused), 3010 (C refused).
* Re-runs: block 3005 (attempt 1 had two runs refused) and block 3007 (attempt 1 had U_C2 refused): 2 of 2, within 1 per block. The re-run of 3007 had Cp refused, and no re-run was left; blocks 3009 and 3010 had none left either. No attempt was added or replaced for any other reason.
* **Block 3009.** Its U_C2, C and Cp runs are valid; M_rstar_C2 never started traffic (the origin refused). The reader counts the block invalid for every class, by its handling of a run that never started (`eval/p1_analysis.py`, `assess_attempts`, whose docstring says so; the reader's reason is "manifest timeline.t0_wall missing"). Counted on U_C2 alone the block would be valid and the count would be **8**; the outcome is the same, INVALID, with fewer than 10 either way.
  Blocks 3007 and 3010 are invalid on a shared control (Cp, C): the origin refused that run.
* The reader's own listing of the blocks (`recomputation/block_reasons.json`) also has attempt 1 of block 3005 assessed invalid ("Cp: manifest timeline.t0_wall missing", a run that never started); it is superseded by attempt 2 and does not count.

## Outcome file, descriptive content

`recomputation/p1_verdicts.json` is the campaign reader's output byte for byte. **It also prints the admission's diagnostic criteria on the 7 valid blocks (`classes.C2.admission.criteria`, `.placebo`): descriptive: n=7, below the registered 10; not an admission, not a harm result, not V-D.** The `passed` flags in it belong to that diagnostic and are not an outcome.
The status texts for C3a and C3b in the same file are copied from a registration file and contain labels of the study's working record; they are published as they are.

## The origin's refusals of its calibration record (the six INVALID runs)

Rule: at start-up each worker of the origin measures every route unloaded and refuses to serve when `abs(measured - frozen) / frozen` is above 0.25 for any route (`bench/origin.py:54`, `TOLERANCE = 0.25`; `self_check`; the error is raised in `make_app`).
The frozen costs are `route_costs_ms` of the calibration record (C0 0.005547, C1 5.11281, C2 2.65102, C3 42.71168, C5 231.96044 ms). The measured values are in each run's `gunicorn.log`, to three significant digits. Every refused route was measured above its frozen cost (+25.0 % to +39.7 %).
Each worker logs its own refusal; a run can have one or two. Table: `recomputation/refusals.txt`, made by `recomputation/refusals.py` from `index.jsonl` and the logs. **No cause is claimed**: the logs do not state one, and the runs that started carry no record of how close their own check came to the limit (a passing check logs nothing).
The index reason of `b3007_a1/U_C2` and `b3007_a2/Cp` says "exited at 1 s", yet those two runs span 4 min 43 s and 4 min 42 s in the index; the logs do not say why.

| Run | UTC, index start to end | Worker | Route | Measured, ms | Frozen, ms | Ratio |
|---|---|---|---|---|---|---|
| campaign/b3005_a1 M_gru_C2 | 09:43:32 to 09:43:41 | 1 | C0 | 0.00757 | 0.005547 | 1.365 |
| campaign/b3005_a1 M_gru_C2 | 09:43:32 to 09:43:41 | 1 | C1 | 6.49 | 5.1128 | 1.269 |
| campaign/b3005_a1 M_gru_C2 | 09:43:32 to 09:43:41 | 1 | C2 | 3.49 | 2.651 | 1.316 |
| campaign/b3005_a1 M_gru_C2 | 09:43:32 to 09:43:41 | 1 | C3 | 54.8 | 42.712 | 1.283 |
| campaign/b3005_a1 M_gru_C2 | 09:43:32 to 09:43:41 | 2 | C0 | 0.00764 | 0.005547 | 1.377 |
| campaign/b3005_a1 M_gru_C2 | 09:43:32 to 09:43:41 | 2 | C1 | 6.48 | 5.1128 | 1.267 |
| campaign/b3005_a1 M_gru_C2 | 09:43:32 to 09:43:41 | 2 | C2 | 3.43 | 2.651 | 1.294 |
| campaign/b3005_a1 M_gru_C2 | 09:43:32 to 09:43:41 | 2 | C3 | 54.8 | 42.712 | 1.283 |
| campaign/b3005_a1 M_gru_C2 | 09:43:32 to 09:43:41 | 2 | C5 | 312 | 231.96 | 1.345 |
| campaign/b3005_a1 Cp | 09:43:41 to 09:43:50 | 1 | C0 | 0.00762 | 0.005547 | 1.374 |
| campaign/b3005_a1 Cp | 09:43:41 to 09:43:50 | 1 | C2 | 3.42 | 2.651 | 1.290 |
| campaign/b3005_a1 Cp | 09:43:41 to 09:43:50 | 1 | C5 | 292 | 231.96 | 1.259 |
| campaign/b3005_a1 Cp | 09:43:41 to 09:43:50 | 2 | C0 | 0.00745 | 0.005547 | 1.343 |
| campaign/b3005_a1 Cp | 09:43:41 to 09:43:50 | 2 | C1 | 6.55 | 5.1128 | 1.281 |
| campaign/b3005_a1 Cp | 09:43:41 to 09:43:50 | 2 | C2 | 3.45 | 2.651 | 1.301 |
| campaign/b3005_a1 Cp | 09:43:41 to 09:43:50 | 2 | C5 | 304 | 231.96 | 1.311 |
| campaign/b3007_a1 U_C2 | 11:00:55 to 11:05:38 | 1 | C0 | 0.00705 | 0.005547 | 1.271 |
| campaign/b3007_a2 Cp | 11:40:29 to 11:45:11 | 1 | C5 | 290 | 231.96 | 1.250 |
| campaign/b3009_a1 M_rstar_C2 | 12:40:59 to 12:41:07 | 1 | C5 | 291 | 231.96 | 1.255 |
| campaign/b3009_a1 M_rstar_C2 | 12:40:59 to 12:41:07 | 2 | C5 | 292 | 231.96 | 1.259 |
| campaign/b3010_a1 C | 13:05:58 to 13:06:06 | 1 | C0 | 0.00713 | 0.005547 | 1.285 |
| campaign/b3010_a1 C | 13:05:58 to 13:06:06 | 1 | C1 | 6.49 | 5.1128 | 1.269 |
| campaign/b3010_a1 C | 13:05:58 to 13:06:06 | 1 | C2 | 3.39 | 2.651 | 1.279 |
| campaign/b3010_a1 C | 13:05:58 to 13:06:06 | 1 | C3 | 56.3 | 42.712 | 1.318 |
| campaign/b3010_a1 C | 13:05:58 to 13:06:06 | 1 | C5 | 297 | 231.96 | 1.280 |
| campaign/b3010_a1 C | 13:05:58 to 13:06:06 | 2 | C0 | 0.00775 | 0.005547 | 1.397 |
| campaign/b3010_a1 C | 13:05:58 to 13:06:06 | 2 | C1 | 6.63 | 5.1128 | 1.297 |
| campaign/b3010_a1 C | 13:05:58 to 13:06:06 | 2 | C2 | 3.54 | 2.651 | 1.335 |
| campaign/b3010_a1 C | 13:05:58 to 13:06:06 | 2 | C3 | 54 | 42.712 | 1.264 |
| campaign/b3010_a1 C | 13:05:58 to 13:06:06 | 2 | C5 | 297 | 231.96 | 1.280 |

## Stops and the guest crash

As the step records state them. Speed holds before the campaign (`steps.tsv`, `step_logs/`, `keepawake/`): 2026-12-10 09:58, 10:28, 13:36, 17:42 and 21:30 **not held** (exit 5; probe pairs +9.7 %/+11.8 %, +10.0 %/+10.5 %, +9.8 %/+11.4 %, +12.5 %/+13.8 %, +10.0 %/+13.7 %): after each, the chain stopped,
no read was made and no attempt was used; 22:48 held (+1.0 % and +4.3 %); 2026-12-11 09:23 held (+3.8 % and +7.3 %). The first confirmation read (2026-12-09) failed its memory acceptance, which stopped the chain of that day; the second (2026-12-10) passed.
Both are reported together in the entry `2026-11-29_p1-smoke-and-confirmation-reads`, which holds their run files.
**The chain of 2026-12-10 stopped on a guest crash.** Blocks 3001 to 3004 ran (all five runs valid in each). The step for block 3005 attempt 1 has a launch time of 2026-12-11 01:28:09Z in its launch record (`steps.tsv`, row "campaign seed 3005" with no exit code); the guest stopped abruptly during the 180 s idle wait that precedes the measurement:
the step record gives the end of the previous boot's journal as 01:27:38Z, without a shutdown, and the new boot as 07:43:57Z. **The two times, 01:28:09Z (launch record) and 01:27:38Z (journal), are both as recorded and are not reconciled here.** The step left no run, no block directory and no index entry, so attempt 1 of block 3005 was not used (re-runs used 0 of 2 at that point);
the lock the step left was removed by the user at 07:51:31Z. The campaign continued in a new chain on 2026-12-11 (09:35 to 13:15), in which block 3005 started as attempt 1 (the attempt in this entry) and its refusals used the first re-run; 3007 used the second. The A2 steps of blocks 3006, 3008, 3009 and 3010 were not launched (no re-run was needed or none was left).

## Clock jumps (reported; nothing excluded)

`recomputation/chrony_events.txt`: the clock-synchronisation daemon's lines of the two boots from 2026-12-10 22:27Z to 2026-12-11 10:00Z: 27 "Forward time jump detected" lines and two lines for a clock step of 1.35 s (07:44Z, after the reboot). `recomputation/chrony_jumps_vs_runs.txt` compares the 19 events from 23:00Z with the start and end of every run in `index.jsonl`:
**none lies inside any run's interval.** The jump of 23:14:53Z is in the same second as the launch of block 3001's runner (first run in the index from 23:14:55Z); that of 10:00:30Z is in the same second as the launch of block 3005's attempt 2 (first run from 10:00:32Z); the jump of 09:59:12Z is 80 s before that run. No run, block or attempt was excluded or shortened for any clock event;
whether they changed any run's timeline was not measured, and the runs' own validity checks passed for the blocks concerned.

## Files and how they were processed

* **Not in the entry.** 24 root-only `l7v2_deny` directories, each holding `deny.map` and `deny_key.map` of 0 bytes (root listing of 2026-12-11), not copied. The launch records of the steps and the step logs of the campaign blocks (the runner's status lines are in `steps.tsv`; validity is in `index.jsonl`). The kernel journal.
* **Run files** are as the runner wrote them. Compressed (`gzip -9`, no name and time in the header; `GZIPPED.tsv` has original size and sha256 of the original and the compressed file; `gzip -dc <file> | sha256sum` returns it): `ddos_ml_access.log`, `error.log`, `l7_record.jsonl`, `plan.json`, `records/*.csv`; the 60 `access.log.gz` (the web server's access log of each run) were already compressed when the runner wrote them and are not in `GZIPPED.tsv`
  (the registered readers read `records/*.csv.gz` as the plain files). `cpu.jsonl`, `run.json`, `block.json`, `manifest.json`, `gunicorn.log` and the rest stay plain. No file was redacted.
* **Machine paths.** The run records name the machine's directories as they were at the time and are published byte for byte, as are the reader's outputs that name the run root (`recomputation/block_reasons.json`). Files that contain the home directory of the study account (paths under the home directory, the pinned checkouts of the code and the output directories of the readings),
  by `grep -rlI /home/` over this entry: `p1_runs_ka/campaign/b3001_a1/block.json`; `p1_runs_ka/campaign/b3001_a1/Cp/run.json`; `p1_runs_ka/campaign/b3001_a1/C/run.json`; `p1_runs_ka/campaign/b3001_a1/M_gru_C2/daemon.log`; `p1_runs_ka/campaign/b3001_a1/M_gru_C2/run.json`; `p1_runs_ka/campaign/b3001_a1/M_rstar_C2/daemon.log`; `p1_runs_ka/campaign/b3001_a1/M_rstar_C2/run.json`; `p1_runs_ka/campaign/b3001_a1/U_C2/run.json`; `p1_runs_ka/campaign/b3002_a1/block.json`; `p1_runs_ka/campaign/b3002_a1/Cp/run.json`; `p1_runs_ka/campaign/b3002_a1/C/run.json`; `p1_runs_ka/campaign/b3002_a1/M_gru_C2/daemon.log`; `p1_runs_ka/campaign/b3002_a1/M_gru_C2/run.json`; `p1_runs_ka/campaign/b3002_a1/M_rstar_C2/daemon.log`; `p1_runs_ka/campaign/b3002_a1/M_rstar_C2/run.json`; `p1_runs_ka/campaign/b3002_a1/U_C2/run.json`; `p1_runs_ka/campaign/b3003_a1/block.json`; `p1_runs_ka/campaign/b3003_a1/Cp/run.json`; `p1_runs_ka/campaign/b3003_a1/C/run.json`; `p1_runs_ka/campaign/b3003_a1/M_gru_C2/daemon.log`; `p1_runs_ka/campaign/b3003_a1/M_gru_C2/run.json`; `p1_runs_ka/campaign/b3003_a1/M_rstar_C2/daemon.log`; `p1_runs_ka/campaign/b3003_a1/M_rstar_C2/run.json`; `p1_runs_ka/campaign/b3003_a1/U_C2/run.json`; `p1_runs_ka/campaign/b3004_a1/block.json`; `p1_runs_ka/campaign/b3004_a1/Cp/run.json`; `p1_runs_ka/campaign/b3004_a1/C/run.json`; `p1_runs_ka/campaign/b3004_a1/M_gru_C2/daemon.log`; `p1_runs_ka/campaign/b3004_a1/M_gru_C2/run.json`; `p1_runs_ka/campaign/b3004_a1/M_rstar_C2/daemon.log`; `p1_runs_ka/campaign/b3004_a1/M_rstar_C2/run.json`; `p1_runs_ka/campaign/b3004_a1/U_C2/run.json`; `p1_runs_ka/campaign/b3005_a1/block.json`; `p1_runs_ka/campaign/b3005_a1/Cp/gunicorn.log`; `p1_runs_ka/campaign/b3005_a1/Cp/run.json`; `p1_runs_ka/campaign/b3005_a1/C/run.json`; `p1_runs_ka/campaign/b3005_a1/M_gru_C2/gunicorn.log`; `p1_runs_ka/campaign/b3005_a1/M_gru_C2/run.json`; `p1_runs_ka/campaign/b3005_a1/M_rstar_C2/daemon.log`; `p1_runs_ka/campaign/b3005_a1/M_rstar_C2/run.json`; `p1_runs_ka/campaign/b3005_a1/U_C2/run.json`; `p1_runs_ka/campaign/b3005_a2/block.json`; `p1_runs_ka/campaign/b3005_a2/Cp/run.json`; `p1_runs_ka/campaign/b3005_a2/C/run.json`; `p1_runs_ka/campaign/b3005_a2/M_gru_C2/daemon.log`; `p1_runs_ka/campaign/b3005_a2/M_gru_C2/run.json`; `p1_runs_ka/campaign/b3005_a2/M_rstar_C2/daemon.log`; `p1_runs_ka/campaign/b3005_a2/M_rstar_C2/run.json`; `p1_runs_ka/campaign/b3005_a2/U_C2/run.json`; `p1_runs_ka/campaign/b3006_a1/block.json`; `p1_runs_ka/campaign/b3006_a1/Cp/run.json`; `p1_runs_ka/campaign/b3006_a1/C/run.json`; `p1_runs_ka/campaign/b3006_a1/M_gru_C2/daemon.log`; `p1_runs_ka/campaign/b3006_a1/M_gru_C2/run.json`; `p1_runs_ka/campaign/b3006_a1/M_rstar_C2/daemon.log`; `p1_runs_ka/campaign/b3006_a1/M_rstar_C2/run.json`; `p1_runs_ka/campaign/b3006_a1/U_C2/run.json`; `p1_runs_ka/campaign/b3007_a1/block.json`; `p1_runs_ka/campaign/b3007_a1/Cp/run.json`; `p1_runs_ka/campaign/b3007_a1/C/run.json`; `p1_runs_ka/campaign/b3007_a1/M_gru_C2/daemon.log`; `p1_runs_ka/campaign/b3007_a1/M_gru_C2/run.json`; `p1_runs_ka/campaign/b3007_a1/M_rstar_C2/daemon.log`; `p1_runs_ka/campaign/b3007_a1/M_rstar_C2/run.json`; `p1_runs_ka/campaign/b3007_a1/U_C2/gunicorn.log`; `p1_runs_ka/campaign/b3007_a1/U_C2/run.json`; `p1_runs_ka/campaign/b3007_a2/block.json`; `p1_runs_ka/campaign/b3007_a2/Cp/gunicorn.log`; `p1_runs_ka/campaign/b3007_a2/Cp/run.json`; `p1_runs_ka/campaign/b3007_a2/C/run.json`; `p1_runs_ka/campaign/b3007_a2/M_gru_C2/daemon.log`; `p1_runs_ka/campaign/b3007_a2/M_gru_C2/run.json`; `p1_runs_ka/campaign/b3007_a2/M_rstar_C2/daemon.log`; `p1_runs_ka/campaign/b3007_a2/M_rstar_C2/run.json`; `p1_runs_ka/campaign/b3007_a2/U_C2/run.json`; `p1_runs_ka/campaign/b3008_a1/block.json`; `p1_runs_ka/campaign/b3008_a1/Cp/run.json`; `p1_runs_ka/campaign/b3008_a1/C/run.json`; `p1_runs_ka/campaign/b3008_a1/M_gru_C2/daemon.log`; `p1_runs_ka/campaign/b3008_a1/M_gru_C2/run.json`; `p1_runs_ka/campaign/b3008_a1/M_rstar_C2/daemon.log`; `p1_runs_ka/campaign/b3008_a1/M_rstar_C2/run.json`; `p1_runs_ka/campaign/b3008_a1/U_C2/run.json`; `p1_runs_ka/campaign/b3009_a1/block.json`; `p1_runs_ka/campaign/b3009_a1/Cp/run.json`; `p1_runs_ka/campaign/b3009_a1/C/run.json`; `p1_runs_ka/campaign/b3009_a1/M_gru_C2/daemon.log`; `p1_runs_ka/campaign/b3009_a1/M_gru_C2/run.json`; `p1_runs_ka/campaign/b3009_a1/M_rstar_C2/gunicorn.log`; `p1_runs_ka/campaign/b3009_a1/M_rstar_C2/run.json`; `p1_runs_ka/campaign/b3009_a1/U_C2/run.json`; `p1_runs_ka/campaign/b3010_a1/block.json`; `p1_runs_ka/campaign/b3010_a1/C/gunicorn.log`; `p1_runs_ka/campaign/b3010_a1/Cp/run.json`; `p1_runs_ka/campaign/b3010_a1/C/run.json`; `p1_runs_ka/campaign/b3010_a1/M_gru_C2/daemon.log`; `p1_runs_ka/campaign/b3010_a1/M_gru_C2/run.json`; `p1_runs_ka/campaign/b3010_a1/M_rstar_C2/daemon.log`; `p1_runs_ka/campaign/b3010_a1/M_rstar_C2/run.json`; `p1_runs_ka/campaign/b3010_a1/U_C2/run.json`; `steps.tsv` (101 files, this README excluded); compressed files may contain such paths as well (`plan.json.gz`).
* **`analysis/`** is written by the publisher for run directories; its plan fields are empty because `plan.json` is compressed; validity is as stated above. `index.jsonl` is the whole index of the root (172 lines); the 52 lines that are not campaign lines refer to runs published in the other two entries.
* **`keepawake/`, `step_logs/`, `steps.tsv`** are compiled from the launch records and printed output; `keepawake/` has the loop records of the seven speed-hold steps of the chain days.
* **Working-record labels.** Three groups of published text carry short labels of the study's working record, and are published as they are. (1) The `nginx.conf` of the 24 mitigated runs (`M_gru_C2` and `M_rstar_C2` of each of the 12 attempts), one comment line each (line 90), written by the configuration generator (`l7_conf.py`). (2) The copies of registered files in `preregistration/`, byte-identical to the registered files: `ml/p1_prereg.json` (fields `decision`, `halving.floor`, `readings.accepted`), `ml/p1_prereg_2.json` (`decisions` and the `decision` fields of `bans_by_engine`, `harm_windows`, `point_check`, `reported_per_class`, `run_validity`, `timeline`, `validation`), `ml/p1_prereg_3.json` (`decisions`), `ml/p1_prereg_4.json` (`decision`), `ml/p1_prereg_5.json` (`decision`, `dated_notes.decision`, `memory`, `no_knee.decision`), `ml/l7v2_prereg.json` (`source`, `arrivals`, `benign_kinds`, `classes.C3b`, `harm.never_sent_label`, `navigation`), `ml/l7v2_model_prereg.json` (`baselines.age_only`, `engine.event`, `load_split.label`, `models`, `request_level.groups_label`, `selection.policy_engine_label`) and `ml/l7v2_verdict_prereg_v4.json` (`label`, `rule`, `source`, the `decision` fields of `always_reported`, `budget_step`, `carriers`, `choices`, `hgb_led_v_c`, `judged_blocks`, `latency_alone`, `level_window`, and `choices.question`, `detection_entities.label`, `ladder.when`, `outcomes.primary`, `readings.text`, `statistics.harm`). (3) `recomputation/p1_verdicts.json`, fields `classes.C3a.status` and `classes.C3b.status`, copied by the reader from a registration file. No other text file of the entry carries such a label.

## Recompute

From the repository root, with the entry `2026-12-09_p3-learning-curves` published beside this one: `bash results/2026-12-11_p1-campaign-c2/recomputation/reproduce.sh` (about 25 s). The registered campaign reader
`./venv/bin/python -B eval/p1_analysis.py results/2026-12-11_p1-campaign-c2/p1_runs_ka --calibration bench/calibration/ddos-mitigation-2026-11-16.json --selection results/2026-12-09_p3-learning-curves/sel_l7v2/selection.json --selection-sha256 cbbb751c2d47c60f01de29468e440d2f1a679f735cc3aa1d7c17ad783a35350b --rules results/2026-12-09_p3-learning-curves/rules/rules_selection.json --rules-sha256 0574ebe8aa0b7b6797db632cd6b4844e735a0ab3f395c6ec32492d9464a429e1 --out <file>`
gives a file identical to `recomputation/p1_verdicts.json` (the reader prints nothing; it ran at `d5b712ef`, and `eval/p1_analysis.py` is the same at the publishing commit). `recomputation/blockreasons.py` reproduces `block_reasons.json` apart from the run root in five reason strings; `recomputation/refusals.py` reproduces `refusals.txt`.
Independent count without the reader: a block counts for C2 when its last attempt has C, Cp and U_C2 valid and every run started; from `index.jsonl` this gives 3001-3004, 3005 (attempt 2), 3006 and 3008 (7), or 8 with 3009 counted on U_C2 alone, both below 10.
