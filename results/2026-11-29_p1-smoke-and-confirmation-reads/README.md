# P1 smoke blocks (2026-11-29 and 2026-12-05) and the two confirmation reads (2026-12-09 and 2026-12-10): conditions and validity, no outcome

Run files of the smoke blocks that preceded the P1 ladder and campaign, and of the two single-run reads that checked the memory of the
GRU arm before the campaign. **No smoke block judges anything**: they were made to find out whether the testbed can carry the P1
blocks, not to measure harm, and no harm, detection or verdict figure of any arm is read from them here. Result of the entry: the
conditions under which each block ran, which runs were valid and why the others were not, the figures that the departure notes
`docs/TIMER_GATE_DEPARTURE_2026-12.md`, `docs/P1_MEMORY_DEPARTURE_2026-12.md`, `docs/P1_TORCH_BUILD_DEPARTURE_2026-12.md` and
`docs/P1_SERVER_HEALTH_DEPARTURE_2026-12.md` cite, and the two confirmation reads reported together: the first (2026-12-09) **failed**
its registered acceptance (a), the second (2026-12-10) **passed** it.

The ladder, the health step and the point controls are in the entry `2026-12-07_p1-health-ladder-points-keepawake`; the campaign (blocks 3001-3010) is in the entry
`2026-12-11_p1-campaign-c2`.

## What is in the entry

| Path | Content |
|---|---|
| `p1_runs/` | the older run root: `index.jsonl` (35 lines) and `smoke/` with the five smoke blocks `b9001_a1` (2026-11-29), `b9001_a2`, `b9001_a3`, `b9002_a1`, `b9002_a2` (2026-12-05) |
| `p1_runs_ka/` | the newer run root (keep-awake loops): `index.jsonl` (172 lines, the root's index as it stood on 2026-12-11) and `smoke/` with `b9001_a1` (2026-12-09) and `b9001_a2` (2026-12-10) |
| `keepawake/` | the records of the keep-awake loops of the three speed-hold steps of 2026-12-09 and 2026-12-10 (`h1_keepawake_p1c2.json` not held, `h1_keepawake_p1c2b.json` held, `h1_keepawake_p1c3f.json` held) |
| `step_logs/` | the printed output of the six speed-hold steps (three without loops on 2026-12-05, three with loops) |
| `steps.tsv` | the 13 steps of this entry: commit, argument vector, launch and end times, exit code, and the runner's status lines |
| `preregistration/` | the departure notes cited above, `docs/KEEPAWAKE_DEPARTURE_2026-12.md` and `ml/p1_address_limit.json`, as they stand at the commit that published the entry |
| `recomputation/` | `smoke_figures.py` and its output (validity, timer probes, memory, attack presence in the sink of every smoke run), `origin_refusals.py` and its output |
| `GZIPPED.tsv`, `analysis/`, `SHA256SUMS` | the compressed files with their original size and sha256; the summary the publisher writes for run directories (`analysis/runs.json`, `analysis/summary.md`); the checksum of every file |

The two roots hold blocks of the same names (`b9001_a1`, `b9001_a2`): they are different blocks, told apart by the root, `p1_runs/` or `p1_runs_ka/`. Both `index.jsonl`
files are the whole file of their root; the lines for runs that are not in this entry (ladder, health step, point controls, campaign) refer to run directories that are
published in the other two entries.

## Conditions of each block

All blocks ran against the frozen record `bench/calibration/ddos-mitigation-2026-11-16.json` on the one study VM (kernel 7.0.0-42-generic, 7,422 MiB).
"Loops" are the keep-awake loops of `docs/KEEPAWAKE_DEPARTURE_2026-12.md`; "timer limit" is the limit of the timer gate (the record's 10 ms until the departure of 2026-12-04, then 100 ms).

| Block (root) | Date (UTC) | Commit | Loops | Timer limit | Benign halvings | Runs |
|---|---|---|---|---|---|---|
| `b9001_a1` (`p1_runs/`) | 2026-11-29 22:39 to 2026-11-30 01:44 | `aa7d3eb1` | no | 10 ms | 0 | 6 of 6 refused by the timer gate: INVALID, nothing started |
| `b9001_a2` (`p1_runs/`) | 2026-12-05 09:34 to 10:08 | `1ec41ccc` | no | 100 ms | 0 | 4 valid, 2 INVALID (C, Cp: "still running 10 s after its end") |
| `b9002_a1` (`p1_runs/`) | 2026-12-05 12:14 to 12:21 | `1ec41ccc` | no | 100 ms | 0 | 1 run started (U_C3b), no end recorded, no `run.json`; two more not started |
| `b9001_a3` (`p1_runs/`) | 2026-12-05 16:47 to 17:06 | `1ec41ccc` | no | 100 ms | 1 | 2 valid (M_default_rules_C3b, U_C2), 1 INVALID (U_C3b: "still running 10 s after its end") |
| `b9002_a2` (`p1_runs/`) | 2026-12-05 17:08 to 17:21 | `1ec41ccc` | no | 100 ms | 1 | 1 valid (U_C3b), 1 INVALID (M_default_rules_C3b: "silence of 10.1 s" of the file sink on the benign addresses) |
| `b9001_a1` (`p1_runs_ka/`) | 2026-12-09 21:41 to 21:49 | `d719afad` | yes | 100 ms | 1 | 1 run, M_gru_C2, valid (checks), first confirmation read |
| `b9001_a2` (`p1_runs_ka/`) | 2026-12-10 23:00 to 23:08 | `d5b712ef` | yes | 100 ms | 1 | 1 run, M_gru_C2, valid (checks), second confirmation read |

Validity, reasons and figures per run are in `recomputation/smoke_figures.txt` (from `index.jsonl` and each run's `run.json`); every INVALID run's reason is the runner's own text in `index.jsonl`.
The blocks of 2026-12-05 are the ones whose figures the memory departure cites (`b9001_a3` and `b9002_a2` at 1 halving: the address limit `ml/p1_address_limit.json`).
The mitigated runs of 2026-12-05 used the default rules (`M_default_rules_C3b`), the confirmation reads the GRU arm (`M_gru_C2`).

## The timer-gate attempt of 2026-11-29 (INVALID, all six runs)

Block `p1_runs/smoke/b9001_a1`: the step started at 22:39:13Z (the measurement was to begin at 22:42:13Z) and ended at 2026-11-30T01:44:00Z with exit code 1. Each of the six runs waited for the timer gate and was refused:
the 10 ms limit of the record was not met on CPU 7 in any probe of any run. The probes are in `run.json`, `timer.timer_probes`: 297 probes in the six runs, p99 between 19.5 and 79.6 ms, median 40.0 ms
(`recomputation/smoke_figures.txt`, last line of the block). The runner's reason in each run ends "none passed: nothing was started"; the refusal is in `run.json` `checks` and in `index.jsonl`.
The block is INVALID and stays so; it is the evidence for `docs/TIMER_GATE_DEPARTURE_2026-12.md` (the limit of 100 ms from 2026-12-04).

## The blocks of 2026-12-05

* `b9001_a2` (0 halvings, 238/218/138 addresses by run, no loops): four runs valid (U_C2, U_C3a, U_C3b, M_default_rules_C3b), controls C and Cp INVALID by their run checks. The run records the least MemAvailable
  of each run (`runner.mem_available_min_kb`) between 93,636 kB (M_default_rules_C3b) and 2,555,916 kB (Cp), and, in the four runs with an attack, the attack's presence in the sink (`sink.attack_seen` equal to `attack_planned`: 80 of 80, 100 of 100, 80 of 80, 80 of 80).
* `b9001_a3` and `b9002_a2` (1 halving): the memory reads at 154, 174 and 204 addresses (figures per run in `recomputation/smoke_figures.txt`: least MemAvailable 1,674,804, 1,978,404 and 1,915,000 kB in `b9001_a3`; 387,100 and 648,964 kB in `b9002_a2`).
  `b9001_a3/U_C3b` is INVALID ("still running 10 s after its end", largest loop gap of the runner 20.039 s); `b9002_a2/M_default_rules_C3b` is INVALID (silence of the file sink of 10.1 s).
* What was and was not repeated (from `index.jsonl`): `b9001_a2` is attempt 2 of seed 9001 and ran all six runs again after the refused attempt 1, at the 100 ms limit; `b9001_a3` is attempt 3 of seed 9001, at 1 halving, with the three runs `U_C2`, `U_C3b` and `M_default_rules_C3b` only (no `C`, `Cp` or `U_C3a`); `b9002_a2` is attempt 2 of seed 9002, at 1 halving, with `U_C3b` and `M_default_rules_C3b` only, after `b9002_a1` (attempt 1) had started one run. The INVALID runs (`C` and `Cp` of `b9001_a2`, `U_C3b` of `b9001_a3`, `M_default_rules_C3b` of `b9002_a2`) were not run again in the same block conditions, and no run was replaced in the files; the blocks `b9001_a1` and `b9001_a2` of the other root `p1_runs_ka/` are different blocks (the confirmation reads).

## `b9002_a1` of 2026-12-05: two facts as the files show them

1. The run files: `index.jsonl` holds one `started` line for `U_C3b` (2026-12-05T12:17:25Z) and no `ended` line; the directory has no `run.json`; the other two runs of the block (C, M_default_rules_C3b) have no directory.
   The run's `gunicorn.log` holds two refusals of the origin's calibration record (one per worker; `recomputation/origin_refusals.txt`): the origin refuses to serve when a route's measured cost differs from the frozen cost by more than 25 %
   (`bench/origin.py`, `TOLERANCE` 0.25), and here every refused route is measured above its frozen cost, at 1.36 to 2.74 times. The log states no cause.
2. The documents: `docs/P1_MEMORY_DEPARTURE_2026-12.md` (lines 64 and following, in `preregistration/`) states that the first run of the block was ended by the kernel's out-of-memory killer at 2026-12-05 12:20:59 UTC
   (`nginx invoked oom-killer`), and `docs/P1_SERVER_HEALTH_DEPARTURE_2026-12.md` says the block "ended by an out-of-memory kill of the guest". The kernel log is not in this entry, so that statement cannot be checked from the files here.

The entry does not reconcile the two: the run files show a refusal of the calibration record in the log of the run that has no end, and the documents report an out-of-memory kill. Whether one preceded the other is not recorded in either.

## The two confirmation reads

Single-run reads of the GRU arm at the campaign's address count (seed 9001, level C2 = 4, 1 benign halving, 174 addresses, timer limit 100 ms, keep-awake loops), made to check the memory of the daemon
before the campaign. Registered acceptance (`docs/P1_MEMORY_DEPARTURE_2026-12.md`, as restated in `docs/P1_TORCH_BUILD_DEPARTURE_2026-12.md`): (a) MemAvailable at or above 1,048,576 kB at every sample, (b) no process killed for memory,
(c) the aliases, (d) the view-slip and attack-in-sink checks. Both runs are valid by their run checks (`run.json` `checks.ok`).

| | `p1_runs_ka/smoke/b9001_a1` | `p1_runs_ka/smoke/b9001_a2` |
|---|---|---|
| Time (UTC) | 2026-12-09 21:44:57 to 21:49:49 | 2026-12-10 23:03:42 to 23:08:33 |
| Commit | `d719afad` | `d5b712ef` |
| torch build in the daemon | CUDA build | CPU-only build (`docs/P1_TORCH_BUILD_DEPARTURE_2026-12.md`) |
| `runner.mem_available_min_kb` | 1,012,276 kB; 12 of 271 samples of `cpu.jsonl` below 1,048,576 kB | 1,615,112 kB; 0 of 271 below |
| attack in the sink (`sink.attack_seen` of `attack_planned`) | 100 of 100 | 100 of 100 |
| Registered reading | **failed acceptance (a)**: a failed read | **passed** acceptance (a) to (d) |

Acceptance (b) and (c) are not in the run files. For the second read they were read from the guest's kernel log and the run's records when it was made; that log is not published here, so
this entry shows (a) and, of (d), the attack's presence in the sink only. The consequence stated in the departure: the first read stays a failed read and is reported with the second; the address count 174 stands; the campaign ran in the CPU-only environment.
The speed-hold steps before the reads (`steps.tsv`, `step_logs/`): 2026-12-09 17:33 not held (+3.7 % and +11.3 %), 21:29 held (+3.2 % and +6.8 %); 2026-12-10 22:48 held (+1.0 % and +4.3 %).
The five speed holds of 2026-12-10 that were not held (and in which no read was made) are in the campaign entry.

## Files and how they were processed

* **Run files** are as the runner wrote them. Compressed (`gzip -9`, no name and time in the header; `GZIPPED.tsv` has the original size and the sha256 of the original and of the compressed file; `gzip -dc <file> | sha256sum` returns it):
  `ddos_ml_access.log`, `error.log`, `l7_record.jsonl`, `plan.json`, the per-entity `records/*.csv`, and `access.log` of the older root. The registered readers read `records/*.csv.gz` as they read the plain files.
  `cpu.jsonl` and `run.json` are plain. No file was redacted.
* **Root-only directories, not copied.** 5 root-only `l7v2_deny` directories, each holding `deny.map` and `deny_key.map` of 0 bytes (root listing of 2026-12-11), not copied.
* **Machine paths.** The run records name the machine's directories as they were at the time and are published byte for byte. Files that contain the home directory of the study account (paths under the home directory, the pinned checkouts of the code and the output directories of readings),
  by `grep -rlI /home/` over this entry: `p1_runs_ka/smoke/b9001_a1/block.json`; `p1_runs_ka/smoke/b9001_a1/M_gru_C2/daemon.log`; `p1_runs_ka/smoke/b9001_a1/M_gru_C2/run.json`; `p1_runs_ka/smoke/b9001_a2/block.json`; `p1_runs_ka/smoke/b9001_a2/M_gru_C2/daemon.log`; `p1_runs_ka/smoke/b9001_a2/M_gru_C2/run.json`; `p1_runs/smoke/b9001_a2/M_default_rules_C3b/daemon.log`; `p1_runs/smoke/b9001_a3/M_default_rules_C3b/daemon.log`; `p1_runs/smoke/b9002_a1/U_C3b/gunicorn.log`; `p1_runs/smoke/b9002_a2/M_default_rules_C3b/daemon.log`; `steps.tsv` (11 files, this README excluded); compressed files may contain such paths as well (`plan.json.gz`).
* **`analysis/`** is written by the publisher for run directories and labels runs by the files that exist: it reads `plan.json` and `environment.json`, which are absent or compressed here, so its fields for the plan are empty; validity is as stated above.
* **`steps.tsv`** and `step_logs/` are compiled from the launch records and the printed output of the steps (the launch records are not published). The 2026-11-29 and 2026-12-05 steps used the commits named above.
* **Working-record labels.** Five published files carry one short label of the study's working record in a comment line (line 90): the `nginx.conf` of the five mitigated runs, `p1_runs/smoke/b9001_a2/M_default_rules_C3b`, `p1_runs/smoke/b9001_a3/M_default_rules_C3b`, `p1_runs/smoke/b9002_a2/M_default_rules_C3b`, `p1_runs_ka/smoke/b9001_a1/M_gru_C2` and `p1_runs_ka/smoke/b9001_a2/M_gru_C2`; the line is written by the configuration generator (`l7_conf.py`). They are published as they are. No other text file of the entry carries such a label.

## Recompute

From the repository root: `python3 -I results/2026-11-29_p1-smoke-and-confirmation-reads/recomputation/smoke_figures.py results/2026-11-29_p1-smoke-and-confirmation-reads | diff - results/2026-11-29_p1-smoke-and-confirmation-reads/recomputation/smoke_figures.txt`
and `python3 -I .../recomputation/origin_refusals.py results/2026-11-29_p1-smoke-and-confirmation-reads bench/calibration/ddos-mitigation-2026-11-16.json | diff - .../origin_refusals.txt` (both standard library only; the output is the file).
`cd results/2026-11-29_p1-smoke-and-confirmation-reads && sha256sum -c SHA256SUMS` checks every file.
