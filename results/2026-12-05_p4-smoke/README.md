# P4 smoke runs of 2026-12-05: four runs on the unprotected-control layout, a feasibility reading, not a result

Four short runs of the P4 test bed (the per-connection rule against Slowloris, profile R: Nginx with two workers in front of
five synchronous gunicorn workers), made before the health step and the ladder. A smoke run judges nothing: the registered
verdict words of P4 (`ml/p4_prereg.json`, `docs/P4_SLOW_DESIGN.md` section 10) do not apply to it, and no harm, knee or Q figure
of it is read. What it hands over are two counts and the feasibility reading of the design note's row of 2026-12-05
(`docs/P4_SLOW_DESIGN.md`).

## What ran

All four runs: seed 9101, commit `1ec41cccfc6467ac281b826f25da416c45bc9bf0`, tree clean, the calibration record
`bench/calibration/ddos-mitigation-2026-11-16.json` (frozen; file sha256 `e6b88a8564bbd67c507e1489aae9084ff550fabcb063865e5fd3dd230950bef4`), the timer gate at 100 ms instead of the
record's 10 ms (`docs/TIMER_GATE_DEPARTURE_2026-12.md`, dated before any P4 data and labelled post hoc), no keep-awake loops
(they were introduced on 2026-12-06, `docs/KEEPAWAKE_DEPARTURE_2026-12.md`; the departure keeps the smoke "as recorded, made
without the loops"). Host (`host_checks.tsv`): kernel 7.0.0-42-generic, 7,422 MiB, VirtualBox 7.2.10 guest. Timeline 30 s baseline, 210 s
attack window, 30 s recovery. Commands, start and end times and exit codes: `steps.tsv`; each step's own output: `step_logs/`.

| Run (`p4_runs/smoke/...`) | Arm | Slowloris sources | Daemon | Started - ended (UTC) |
|---|---|---|---|---|
| `b9101_a1_s1/C` | C: benign clients only | 0 | shadow | 10:38:41 - 10:43:52 |
| `b9101_a1_s3/C_M` | C_M: benign clients, per-connection rule enforcing (thresholds 20, 16, 6) | 0 | enforcing | 10:48:14 - 10:53:18 |
| `b9101_a1_s2/U_loris` | U_loris: attack | 500 | shadow | 11:05:03 - 11:10:07 |
| `b9101_a1_s4/U_loris` | U_loris: attack | 100 | shadow | 11:15:08 - 11:20:06 |

Source of this table: `recomputation/p4_smoke_runs.out` (fields `daemon`, `thresholds`, `started_utc`, `ended_utc` of `run.json`; sources
from `block.json`).

## Validity

4 of 4 runs valid: `index.jsonl` (event `ended`, `valid` true) and `run.json` `checks.ok` true with no reasons in each; the four steps
ended with exit code 0 (`steps.tsv`). Invalid runs: none. No run was repeated.

## The readings

* Feasibility at 500 sources (`recomputation/p4_smoke_runs.out`, `run.json` `attack`, `stall`): the run `s2` opened 3,000 of the 3,000
  planned connections (the design's floor is 900), its largest launch lag was 0.047 s (the bound is 10 s), and the run was valid.
  The run `s4` at 100 sources opened 600 of 600, largest lag 0.042 s.
* Worker kills (`recomputation/p4_smoke_<run>_workers.json`, field `worker_kills`, gunicorn's worker timeouts): `s1` 8, `s2` 6, `s3` 8,
  `s4` 10. They also occur in the benign runs without any attack (`s1`, `s3`)
  (the control diagnosis of the entry `2026-12-07_p4-health-ladder-keepawake` looks at them in the controls of the health steps and ladders).
* Connection lifetimes (`recomputation/p4_smoke_<run>_connections.json`, per family: connections, lifetimes, who ended them,
  how many were answered above 64 B): in the attack runs every Slowloris connection ends unanswered (`s2` 4,637 connections, `s4` 1,562;
  `answered_above_64_B` 0); in `s2` and `s4` the benign browser and search families are nearly all answered (in `s2` 13 connections of these two families end unanswered: 3 `search_user`, 10 `tpcw_browsing`). No limit is set for either
  reading by the design; they are counts for the author, and nothing is interpreted here.

## Not in this entry

The health step and the ladder (entry `2026-12-05_p4-health-ladder`), anything made with the keep-awake loops, any outcome of P4.

## Files and how they were processed

* `p4_runs/`: the run root as the runner wrote it: `index.jsonl` (the whole index of the root of 2026-12-05, which also lists the health
  and ladder runs published in the next entry) and `smoke/b9101_a1_s{1,2,3,4}/` with `block.json` and the run directories.
* `access.log`, `ddos_ml_access.log` and `error.log` of every run, and the `feed_before/access.log` of `s1/C` (empty), are gzipped (`gzip -9n`); `GZIPPED.tsv` lists each with the
  size and sha256 of the original (`gzip -dc <file> | sha256sum` returns it). `slow_pc.jsonl.gz` (the per-connection record the smoke tool
  reads) is gzipped as the runner wrote it. Nothing else was changed. No redactions: a scan of the files found no process listings,
  tokens or names to remove. Paths inside the files point to the pinned checkout `/home/artur/checkouts/ddos-mitigation-1ec41ccc`.
* `steps.tsv`, `host_checks.tsv`, `step_logs/`: compiled from the launch records and the runners' own output; the
  launch records themselves are not published.
* `analysis/` is written by the publisher for run-contract directories; it labels every run "ended without DONE" and shows no commit
  because the P4 runner writes `run.json` and no `DONE` or `environment.json`. Validity is `checks` in `run.json` and the index, as above.

## Recompute

From the repository root: `sh results/2026-12-05_p4-smoke/recomputation/reproduce.sh` (copies the root to a temporary directory,
decompresses the three logs there, runs `eval/p4_smoke.py workers|connections` on each run and compares with the recorded files;
`eval/p4_smoke.py` and `slow_pc.py` are identical at commit `1ec41ccc` and at commit `30d58df9`, the head of the repository when the entry was prepared).
