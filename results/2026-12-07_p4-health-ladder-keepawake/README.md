# P4 health step and ladder of 2026-12-07 with the keep-awake loops: the ladder is not settled, P4 closed as not completed

The health step and the ladder of P4 made again, under the keep-awake loops (`docs/KEEPAWAKE_DEPARTURE_2026-12.md`), by the registered
rules and with the same seeds as the ladder of 2026-12-05 (entry `2026-12-05_p4-health-ladder`). **Result: the health step is healthy at 0
halvings; the registered ladder reader refuses, because 5 of the 6 repeats have a control that is not healthy and so no sound attempt; no knee
is read and none of "no knee"; levels 300-500 did not run; validation and campaign were not made.** On 2026-12-07 the author decided to close P4
as not completed by its control-health rule (below). The entry also carries, as the departure's Change 6 requires, the logs and speed
probes behind the keep-awake loops, and a diagnosis of the controls of both days.

## What ran, under which notes

Commit `6c1c6d621414bf2cf11aafa551aa48ab9b0a4fbc`, tree clean; calibration record `bench/calibration/ddos-mitigation-2026-11-16.json` (frozen,
file sha256 `e6b88a8564bbd67c507e1489aae9084ff550fabcb063865e5fd3dd230950bef4`); host (`host_checks.tsv`): kernel 7.0.0-42-generic, 7,422 MiB,
VirtualBox 7.2.10 guest. Notes in force: the timer gate at 100 ms instead of 10 ms (`docs/TIMER_GATE_DEPARTURE_2026-12.md`) and one keep-awake loop on
each of the 8 CPUs during every run and the speed probe (`docs/KEEPAWAKE_DEPARTURE_2026-12.md`: a C program executing PAUSE at the SCHED_IDLE class; all
registered thresholds, validity and re-run rules unchanged), both labelled post hoc and dated before the data. Under this condition the CPU-bound
routes C3 and C5 run 4-8 % slower than when the record was made and a timer wakes later (see "Keep-awake evidence"); arms are compared
only within blocks of one condition, and no outcome figure pools the two days (the descriptive diagnosis below does, where it says so).

Steps (`steps.tsv`: argv, launch and end times, exit codes; `step_logs/`):

| Step | UTC, 2026-12-07 | Exit |
|---|---|---|
| speed hold (the H1 probe under the loops) | 09:49:49 - 09:58:41 | 0 |
| health step, seed 9101, 0 halvings | 10:04:01 - 10:16:51 | 0 |
| health reader | 10:20:25 - 10:21:29 | 0 |
| ladder l100r1, l100r2, l175r1, l175r2, l250r1, l250r2 (6 blocks) | 10:26:34 - 12:06:57 | 0 each |
| ladder l300r1 (level 300, repeat 1) | 12:13:30 - 12:16:36 | 2 |

* The speed hold printed (`step_logs/h1_speed_hold.log`): probe pair 1 +2.8 %, probe pair 2 +6.9 %, "held after 2 probe pairs, 341 s (band
  -10 % to +10 %)"; its loop record `keepawake/h1_speed_hold_20261207.json`: 8 CPUs, all alive at the stop.
* The level-300 step was refused by the runner's order check before any run: exit code 2, nothing measured, no directory
  (`step_logs/ladder_l300r1_refused.log`). The five later steps (300 repeat 2, 400, 500) were not launched, because the chain stops after a refusal (the stop rule of the step sequence).

## The registered rules (restated; see `docs/P4_SLOW_DESIGN.md`, `ml/p4_prereg.json`, `eval/p4_ladder.py`, `eval/p4_outcome.py`)

Healthy control: Q(C) at least 99 % and every route class with at least 20 judged requests at least 95 % within its SLO. A repeat is one
(seed, label); its newest attempt with both runs valid and a healthy C counts; an unhealthy C makes the attempt unsound, the repeat is
missing (not harm 0) and no knee is read across it; "no knee" needs 2 sound repeats at every level that ran; levels 300-500 run only
once levels 100, 175, 250 each have 2 sound repeats and none is a knee; an unhealthy C is re-run with that reason, at most twice per repeat.
The reader's exit codes: 0 knee, 1 no knee, 3 incomplete, 2 refusal.

## Validity

14 of 14 runs valid (2 health, 12 ladder): `index.jsonl` (`ended`, `valid` true), `checks.ok` true and no reasons in every `run.json`
(the C arms are also listed in `recomputation/p4_control_diagnosis.out`, "Checks", and `p4_ladder_blocks.out`). The keep-awake loops were alive in all of them (`run.json` `keep_awake`: 8 CPUs, none dead at
the stop; same program sha256 `4c1b02763c60...`). Invalid runs: none. Blocks: 6 of 6 ladder blocks have both arms valid.

## Health step

`p4_health_20261207.json` (its sha256 is the `health_sha256` of every ladder block; the health reader re-run on the published root reproduces it
apart from its `root` line): decision "frozen", "both controls healthy at 0 halvings", `benign_halvings` 0; C Q 99.58 %, C' Q 99.82 %, no
reasons; server-side Q 99.86 % and 100.0 % (`steps[0].controls`).

## Ladder

Source: `recomputation/p4_ladder_blocks.out` (the runner's `run_record` of each C run and the ladder reader's own functions) and
`recomputation/p4_ladder_reader.txt` (the reader's output, byte for byte, and its exit code).

| Repeat (level, seed) | Runs valid | Q(C) | Sound attempt |
|---|---|---|---|
| l100r1 (100, 9101) | both | 99.78 % | yes (harm 0.0759, the floor being 1.0; the reader's figure for this one repeat) |
| l100r2 (100, 9102) | both | 98.44 % (below 99 %) | no |
| l175r1 (175, 9103) | both | 81.22 % (classes C0, C1, C3 below 95 %) | no |
| l175r2 (175, 9104) | both | 79.69 % (classes C0, C1, C3 below 95 %) | no |
| l250r1 (250, 9105) | both | 92.04 % (classes C0, C1 below 95 %) | no |
| l250r2 (250, 9106) | both | 79.16 % (classes C0, C1, C3 below 95 %) | no |

* **The ladder reader refuses (exit code 2)**: "repeat l100r2 on seed 9102 has no sound attempt, so no knee is read across it", and it names
  the other four missing repeats; no knees file is written. **1 of 6 repeats
  sound; 5 missing (no sound attempt); no knee is read, and "no knee" is not read either** (it needs 2 sound repeats at every level that ran).
* Harm: the reader's one figure is that of the sound repeat l100r1, 0.0759 against the floor 1.0, i.e. no harm in that repeat. A knee needs a
  level at or above the floor in 2 of 2 sound repeats, so level 100 cannot be the knee whatever l100r2 reads; this is one repeat of one level
  and no ladder reading.
* The order rule refuses levels 300, 400 and 500 (`p4_ladder_blocks.out`, `next_allowed`), as the runner did for 300.
* The validation (`eval/p4_validation.py`) and the campaign (`eval/p4_outcome.py`) were not run: they need a knee file, which does not exist.

## Decision

The registered rules allow re-runs of the five repeats (attempt 2 and 3, same seed and plan). On 2026-12-07 the author decided to close P4
as not completed by its control-health rule, with the diagnosis below. The registered re-runs, levels 300-500, the validation and the
campaign were not made, and no re-run was made to obtain a different outcome. This is a decision of the author, not an outcome of a
registered rule; no P4 verdict exists.

## Diagnosis of the controls (post hoc, descriptive)

**Scope and status.** An analysis of the controls only: the arm C of the 2 health steps and 12 ladder blocks and the arm C' of the two health
steps, 16 runs, both days, 6 seeds. It was made after the controls' figures of both days were known, it is not a registered analysis, no rule judges
it, and it uses no attack run, harm or knee figure. The rank correlations are over six seeds. Code and output:
`recomputation/p4_control_diagnosis.py`, `.out` (tables T1-T8), `.json`. It re-derives Q(C) of every control with the registered
`run_record` and with its own recomputation: equal in 16 of 16 runs ("Checks"); the plan that the code builds equals the benign entities of every
manifest (0 differences).

* **Same seeds, same order, with and without the loops.** Q(C) of the ladder controls by seed, 2026-12-05 / 2026-12-07 (T2): 9101 99.65 / 99.78,
  9102 98.12 / 98.44, 9103 87.24 / 81.22, 9104 85.45 / 79.69, 9105 95.84 / 92.04, 9106 88.23 / 79.16. The health step on 9101 is healthy on both days.
* **Not the benign load.** The planned benign load is nearly the same for all six seeds: 74.3-80.4 GET requests/s and 178-197 ms of CPU per second of
  the server's 2,000 (8.9-9.8 %; T1). The nginx-logged GET rate of 2026-12-07 is 60.5 and 55.8 requests/s in seeds 9103 and 9104 against 69.1-69.8 in 9101 (T3): the clients are closed-loop and wait. The rank correlation of planned CPU with Q(C) is +0.54
  (2026-12-05) and +0.49 (2026-12-07), the wrong sign for load as the cause (T7, n = 6).
* **Where the requests wait.** In four of the five failing controls of 2026-12-07 the share of C0 requests whose nginx request time exceeded their SLO is 16.8, 16.6, 7.7
  and 14.6 % (seeds 9103, 9104, 9105, 9106), against 0.2-0.6 % in the healthy ones (T3); in the failing control of seed 9102 it is 0.2 %.
* **Held workers.** Profile R serves from 5 synchronous gunicorn workers with a 30 s timeout (`gunicorn_profile_r.py`; the log's worker class is
  `sync`), and uploads are streamed to the worker. A client holds workers on average (T5, both days pooled, worker-seconds per second): a client on `mobile_3g` 0.82,
  `mobile_bad` 1.03, each of the two 16 kbit/s slow uploaders 0.45, a client on `perfect` 0.05 and `broadband` 0.10. The seed's draw of link profiles
  gives the four ordinary uploaders: links `mobile_3g` or `mobile_bad` for one of them in 9101, one in 9102, two in 9105 and three in each of
  9103, 9104 and 9106 (T4). Mean workers held in the window (T4):
  9101 about 2.0, 9102 1.63-1.89, 9105 2.9, 9103 3.88-4.06, 9104 3.70-3.85, 9106 3.87-3.92. The rank correlation of Q(C) with mean held workers is -0.77
  (2026-12-05) and -0.89 (2026-12-07).
* **Misses by workers held** (T6, both days pooled, 14 C runs, 2,940 window seconds): with fewer than 3 workers held in the second 1.0 % of the judged requests
  miss their SLO (464 of 48,501), with 3 to 4 held 5.4 %, with 4 to 5 held 18.9 %, with all 5 held 94.0 % (3,064 of 3,260). For seeds 9103-9106 59-98 % of
  a run's misses fall in seconds with at least 4 workers held (T4). **For seed 9102 they do not (9 % and 2 %): its shortfall (98.12 and 98.44 %) is not
  explained by this analysis.**
* **The halving the rule offers** drops 20 of the 40 browser devices only; the netem profiles of all remaining benign entities are dealt again over
  them, and the two upload families are not removed (T5). Whether it would have helped was not tested.
* **Guest stalls.** With the loops, the 1-Hz status samples of every control show no gap of 1.5 s or more and 271 samples (270 expected; T8; the largest gap
  1.01 s). Without them the ladder controls show 13 gaps and 269 samples for the sound repeat l100r1, and 21-31 gaps and 253-261 samples for the five unhealthy
  ones. The unhealthy seeds are the same on both days, so the analysis does not support stalls of the guest as the cause of the unhealthy controls; it does not
  test that.

## Keep-awake evidence (the departure's Change 6)

`keepawake/`, figures from `recomputation/keepawake_summary.out`:

* Stall logs of 2026-12-06, 15 minutes of 10-ms sleeps each (`stall_*_20261206.jsonl`, written by `stall_logger.py`). Idle VM, four logs: stalls of 1 s or
  more 54, 62, 28 and 63, together 311.0-370.4 s of 900 s, longest 83.7 s. One busy loop on one CPU: 49 stalls, 160.3 s, longest 18.0 s. A busy loop in
  Python on each of the 8 CPUs: no stall of 0.5 s or more (per-minute p99 5.5-7.5 ms). The PAUSE loops on each of the 8 CPUs: none, and no sleep over 100 ms late
  (per-minute p99 5.5-7.0 ms).
* Speed probes of 2026-12-07 (`probes_20261207/`, route costs C3 and C5 of the calibrator's origin session on CPUs 0 and 1 against the record): with the 8 loops
  +4.0 and +5.1 % (C3), +5.5 and +5.7 % (C5), mean (the H1 deviation) +5.09 %; without loops, before and after, -3.6 to -1.9 % (C3) and -2.3 to -0.5 % (C5). Loops:
  8 CPUs, all alive, 12.2 MiB resident together (`loops_ps_excerpt.txt` holds the loops' rows of the process listing; the rest of the listing is not published).
* `speed_probes_20261206_transcribed.txt`: the probes of 2026-12-06 20:31-20:34Z (Python loops, 1-ms sleep loops, PAUSE loops, without loops). **No raw output
  was kept; the file transcribes the figures as read from the terminal at the time**, and is not a machine-written record.

## What is not in this entry

Re-runs of the five repeats, levels 300-500, the validation and the campaign, any P1 or P3 data, the registered ladder reader on the root of
2026-12-05.

## Files and how they were processed

* `p4_runs_keepawake/`: the run root as the runner wrote it: `index.jsonl`, `health/`, `ladder/`, with the contents described in the entry
  `2026-12-05_p4-health-ladder`. `access.log`, `ddos_ml_access.log`, `error.log` of every run are gzipped (`gzip -9n`, `GZIPPED.tsv`: original size and
  sha256). Nothing else was changed. No redactions: no process listings, tokens or names in the run files; the stall logs and probe records hold none. Paths
  inside the files point to the pinned checkout `/home/artur/checkouts/ddos-mitigation-6c1c6d62`.
* `p4_health_20261207.json`, `steps.tsv`, `host_checks.tsv`, `step_logs/`: compiled from the launch records and the runners' own output (the launch records are
  not published). The messages of the runner and the readers are reproduced as they print.
* `analysis/` is written by the publisher for run-contract directories; it labels every run "ended without DONE" and shows no commit, because the P4 runner writes
  `run.json` and no `DONE` or `environment.json`. Validity is as stated above.

## Recompute

From the repository root, with the entry `2026-12-05_p4-health-ladder` published beside this one:
`sh results/2026-12-07_p4-health-ladder-keepawake/recomputation/reproduce.sh`. It copies the root to a temporary directory, decompresses the three logs there,
re-runs `eval/p4_health.py` (equal to `p4_health_20261207.json` apart from the `root` line) and `eval/p4_ladder.py` (exit code 2, the text of `p4_ladder_reader.txt`, no
knees file), `recomputation/p4_ladder_blocks.py`, `recomputation/keepawake_summary.py` and `recomputation/p4_control_diagnosis.py`, and compares each with its recorded output.
The readers, `run_record` and the modules of the diagnosis are identical at commit `6c1c6d62` and at commit `30d58df9`, the head of the repository when the entry was prepared (the first day was made at `1ec41ccc`, where the same holds
for the modules the diagnosis uses).
