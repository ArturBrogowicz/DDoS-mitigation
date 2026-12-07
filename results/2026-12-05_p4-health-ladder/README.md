# P4 health step and ladder of 2026-12-05, made without the keep-awake loops: 1 of 6 repeats has a sound control

The first health step and the first ladder of P4 (does the per-connection rule mitigate a Slowloris that holds fewer connections
than the `l4_slowconn` threshold, profile R?). They were made on an otherwise idle VM, without the keep-awake loops that the
departure of 2026-12-06 later introduced (`docs/KEEPAWAKE_DEPARTURE_2026-12.md`, Change 5: these runs "stay recorded and are reported
as made without the loops"; the same departure has the health step and the ladder made again under the loops: entry
`2026-12-07_p4-health-ladder-keepawake`). **The ladder did not settle: 5 of its 6 repeats have no sound attempt, no knee is read, and
levels 300-500 did not run.**

## The registered rules

* Health step (`ml/p4_prereg.json` `halving`, `docs/P4_SLOW_DESIGN.md`): the controls C and C' on seed 9101 must be healthy; unhealthy
  ones halve the benign browser devices and repeat the step. Healthy (`eval/p4_outcome.py` `control_health`): Q(C) at least 99 % and every
  route class with at least 20 judged requests at least 95 % within its SLO.
* Ladder (`eval/p4_ladder.py`, design note rows 2026-11-06T08:29Z, 2026-11-07T08:33Z, 2026-11-08T09:50Z): levels 100, 175, 250 sources
  always run, two repeats each; a repeat whose control C is unhealthy has no sound attempt and counts as missing, not as harm 0; no knee
  is read across a missing repeat; levels 300, 400, 500 run only once every lower level has 2 sound repeats and none is a knee; an unhealthy C is
  re-run with its reason, at most twice per repeat. The map from level and repeat to a seed, 9101 + ((2i + r - 1) mod 6) for level index i and repeat r, is not registered: it was
  chosen by the user before the first ladder block and entered in the design note (row 2026-12-05) afterwards, in a commit made after this ladder had run.
* Both ran under the timer gate at 100 ms instead of the record's 10 ms (`docs/TIMER_GATE_DEPARTURE_2026-12.md`, dated before any P4 data,
  labelled post hoc), commit `1ec41cccfc6467ac281b826f25da416c45bc9bf0`, tree clean, the frozen record
  `bench/calibration/ddos-mitigation-2026-11-16.json`. Host (`host_checks.tsv`): kernel 7.0.0-42-generic, 7,422 MiB.

## Validity

* Health step (2026-12-05 11:52-12:02Z, `p4_runs/health/b9101_a1_h0`): C and C' valid.
* Ladder (14:44-16:18Z, 6 blocks, 12 runs): 12 of 12 valid in `index.jsonl` (`ended`, `valid` true) and `checks.ok` true in each
  `run.json`. Invalid runs: none.
* The seventh step (level 300, repeat 1) was refused by the runner's order check before any run: exit code 2, nothing measured, no
  directory (`step_logs/ladder_l300r1_refused.log`, `steps.tsv`). The five later steps were not launched, because the chain stops after a refusal.
  Every step that was launched ended with exit code 0 (`steps.tsv`).

## Health step: healthy at 0 halvings

`p4_health_20261205.json` (the factor file; its sha256 is the `health_sha256` of every ladder block): decision "frozen", "both controls
healthy at 0 halvings", `benign_halvings` 0; C Q 99.67 %, C' Q 99.46 %, no reasons (`steps[0].controls`).

## Ladder: the controls (the rule's own health figures)

Source: `recomputation/p4_ladder_controls.out` (`Q_C`, `control_reasons`, `sound`; `eval/p4_runner.run_record` of each C run, and the
validity flags of the run index).

| Repeat (level, seed) | Q(C) | Reasons the rule gives | Sound attempt |
|---|---|---|---|
| l100r1 (100, 9101) | 99.65 % | none | yes |
| l100r2 (100, 9102) | 98.12 % | Q(C) below 99 % | no |
| l175r1 (175, 9103) | 87.24 % | Q(C) below 99 %; classes C0, C1, C3 below 95 % | no |
| l175r2 (175, 9104) | 85.45 % | Q(C) below 99 %; classes C0, C1, C3 below 95 % | no |
| l250r1 (250, 9105) | 95.84 % | Q(C) below 99 %; class C1 95.0 %, below 95 % | no |
| l250r2 (250, 9106) | 88.23 % | Q(C) below 99 %; classes C0, C1, C3 below 95 % | no |

**1 of 6 repeats is sound** (valid pair and healthy C). Each of the other five has one attempt; the registered re-runs
(attempt 2, at most two per repeat) were not made, see below. A ladder with a missing repeat has no knee read across it (the keep-awake departure calls this state incomplete, Change 5).

**No run of this root is read for harm or used for a knee** (the departure of 2026-12-06, Change 5, fixes this before any outcome figure
was read): the registered ladder reader was not run on this root, and the attack runs are published as they were recorded, unread.
The state "1 of 6 repeats sound" is the control-health reading above, not an output of the ladder reader. The
second-by-second behaviour of the controls and its diagnosis are in the entry `2026-12-07_p4-health-ladder-keepawake`
(`recomputation/p4_control_diagnosis.out`), which reads the controls of both days.

## Decision

On 2026-12-07, after the ladder under the loops (same seeds, same unhealthy controls) had been read, the author decided to close P4 as
not completed by its control-health rule: the registered re-runs, levels 300-500, the validation and the campaign were not made. This is a decision
of the author, not an outcome of a registered rule. No P4 verdict (mitigated, harmful, no threshold level, ...) exists.

## Files and how they were processed

* `p4_runs/`: the run root as the runner wrote it: `index.jsonl` (whole; it also lists the smoke runs, published in the entry
  `2026-12-05_p4-smoke`), `health/`, `ladder/`. Each run directory has `run.json`, `manifest.json`, `plan.json`, `records/*.csv` (client
  requests), `gunicorn.log`, `stub_status.jsonl`, `attack_stats/`, `feed_before/`, `gen_stderr/`.
* `access.log`, `ddos_ml_access.log`, `error.log` of every run are gzipped (`gzip -9n`); `GZIPPED.tsv` has the size and sha256 of each
  original. Nothing else was changed. No redactions (no process listings, tokens or names in the files). Paths inside the files point to the
  pinned checkout `/home/artur/checkouts/ddos-mitigation-1ec41ccc`.
* `p4_health_20261205.json`; `steps.tsv`, `host_checks.tsv`, `step_logs/` (compiled from the launch records and the runners' own output;
  the launch records are not published). The messages of the runner and of the tools are reproduced as they print.
* `analysis/` is written by the publisher for run-contract directories; it labels every run "ended without DONE" and shows no commit because the P4 runner
  writes `run.json` and no `DONE` or `environment.json`. Validity is as stated above.

## Recompute

From the repository root: `sh results/2026-12-05_p4-health-ladder/recomputation/reproduce.sh` (temporary copy with the three logs
decompressed; runs `eval/p4_health.py` and compares the factor file with `p4_health_20261205.json` apart from its `root` line, and
`recomputation/p4_ladder_blocks.py --controls-only` against `p4_ladder_controls.out`). The readers and the runner's `run_record` are identical at
commit `1ec41ccc` and at commit `30d58df9`, the head of the repository when the entry was prepared (`eval/p4_runner.py` differs in its start and keep-awake parts, not in `run_record`).
