# P4b, first campaign (25 December 2026): INVALID, kept as it ended

The first attempt at the campaign of `docs/P4B_DESIGN.md` (phase 5: 10 blocks of 6 runs, seeds 3101-3110, the per-connection rule enforcing at the thresholds chosen by the validation).
**It is invalid and it is not read for any outcome.** No block of the three it reached has every run valid that the verdict reads; the registered result for fewer than 10 valid blocks is
"invalid" (section 7), and `docs/P4B_DESIGN.md` section 13, row (6) records the campaign as invalid and repeats it once, in full, as a **POST HOC** departure approved on 2026-12-25 at 13:53 UTC. The repeat is
the entry `2026-12-26_p4b-campaign-repeat`. No harm, mitigation or ban figure of these runs was read when the repeat was decided (row (6), "Data that existed"); the reasons below come from the runs' own
validity checks, the web server's start-up logs and the system journal.

## What ran

* Commit `4d588611b4ed1dbae7b8ef89978c28655e7eb68e` (`steps.tsv`, column `commit`), clean tree at launch; calibration record `bench/calibration/ddos-mitigation-2026-11-16.json` (frozen, file sha256
  `e6b88a8564bbd67c507e1489aae9084ff550fabcb063865e5fd3dd230950bef4`); host: kernel 7.0.0-42-generic, 7,422 MiB, VirtualBox 7.2.10 guest (`host_checks.tsv`).
* Level 250 sources (the ladder's knee), thresholds T = 20 s, F = 16 B/s, K = 2 (the validation's choice), ban cap 500 per 60 s, run order and checks as registered, speed probe within 10 %, the timer gate at
  100 ms and the keep-awake loops (entry `2026-12-25_p4b-trial-health-ladder-validation`, which holds the records of the phases before).
* Steps (`steps.tsv`): speed probe 2026-12-25 09:54-10:02 UTC (not held); speed probe 11:20-11:29 UTC (held); block 3101 attempt 1 (11:32-12:05), attempt 2 (12:16-12:39), attempt 3 (12:42-13:06); block 3102
  attempt 1 (13:08-13:41); block 3103 attempt 1 (launched 13:44, cut off). Step exit code 1 means that a run of the block was invalid.

## Validity (every run)

Source: `p4b_runs/index.jsonl` (`event: ended`, `valid`, `reasons`) and `run.json` of each run. 25 runs started, 24 ended, 17 valid, 7 invalid, 1 cut off.

| Block, attempt | Invalid run | Reason recorded by the run's own check |
|---|---|---|
| 3101, 1 | M_pc | the attack could not open connections on this machine: 437 local errors; the other 5 runs valid |
| 3101, 2 | M_pc | the attack could not open connections on this machine: 436 local errors |
| 3101, 2 | C and C' | gunicorn exited before the traffic (code 1): the origin refused its calibration record (C0 0.00717 ms against 0.00555 ms frozen for C; C0 0.00829, C3 54.3 ms against 42.7, C5 301 ms against 232 for C'); U, M_def, C_M valid |
| 3101, 3 | M_pc and C | gunicorn exited before the traffic (code 1): the origin refused its calibration record (C0 0.00696 ms against 0.00555 ms frozen, both); U, C', M_def, C_M valid; the 2 re-run blocks of the campaign were used up |
| 3102, 1 | M_pc | the attack could not open connections on this machine: 434 local errors; the other 5 runs valid; no re-run left |
| 3103, 1 | (cut off) | the run C had started (2026-12-25 13:47:29 UTC) and no run of the block ended: the virtual machine went down without a shutdown at 13:47:34 UTC (source: the system journal of the virtual machine, whose last line of that boot is at 13:47:34 UTC and whose next boot begins at 13:48:45 UTC; the journal is not published; the cause is unknown) |

* **Local errors in the three enforcing runs that reached the attack (437, 436 and 434; 107 to 111 in each of the four attack processes).** The check "the attack could not open connections on this machine" refused them,
  rightly: in those runs the attack was weaker than registered. Row (6) gives the inferred cause: the generator keeps the socket of a failed connection open for a while, so a process whose addresses are banned runs
  into its limit of open files (1,024, inherited from the terminal), and from then on its other addresses cannot reconnect either. The kind of error is not in the run's record; the cause is inferred from the equal
  counts and from a test of the generator's function. The trial of 2026-12-23 did not show it, because it ran at K = 6. That the errors appear only with the rule enforcing implies that it banned addresses.
* **The web server refused its record in 4 runs** (two in attempt 2, two in attempt 3 of block 3101): the machine was 25 to 49 % slower than its record at that moment, and the web server checks its routes against the record
  when it starts, before any traffic, and refuses to start when a route's measured cost is more than 25 % off its frozen cost (`bench/origin.py`, `TOLERANCE`; row (6): "the limit of 25 % on the server's speed"). These runs have no traffic and no figure.
* The run is a **valid block** only when every arm the verdict reads is valid and the control is healthy (`eval/p4_outcome.py`; M_def is not read). None of blocks 3101 and 3102 reached that, and block 3103 was cut off.
  The campaign holds at most 2 re-run blocks (attempts 2 and 3 of block 3101); block 3102 had none left.

## Why it is kept, and what it is not

The runs are published as they ended, because an invalid campaign stays invalid and every attempt is reported (`docs/P4B_DESIGN.md` section 6, "Invalid runs"). They are not read for harm, mitigation or any
condition of section 7, and no figure of them is used by the entry of the repeat.

## Speed probe of 2026-12-25 about 10:02 UTC

The probe of the window planned for the campaign did not hold: first pair +2.1 %, second pair +10.4 % (band -10 % to +10 %; `step_logs/speed_hold_20261225T095414Z.log`, `speed_probes/h1_keepawake_p4bca.json`: eight loops alive at the
stop, exit code 5). No campaign run followed it. A second probe was refused at the start by the host checks at about 10:48 UTC (a system timer was due within the window); this is from the operator's log, which is not published. The window of the runs above began with the probe of 11:20 UTC (+1.3 % and +9.6 %, held; `speed_probes/h1_keepawake_p4bc2a.json`).

## Files and how they were processed

* `p4b_runs/`: the part of the run directory that belongs to this attempt: `campaign/` (block directories `b3101_a1`, `b3101_a2`, `b3101_a3`, `b3102_a1`, `b3103_a1`) and `index.jsonl` as the runner wrote it by the end of
  the campaign (117 lines; its first 68 lines are those of phases 1 to 4, which are published in the entry `2026-12-25_p4b-trial-health-ladder-validation`). The directories of phases 1 to 4 are not repeated here.
* **Packing (lossless).** Inside `p4b_runs/` every file whose unpacked content is over 4 KiB is stored as `<name>.xz` (xz; the `slow_pc` records with preset 9 extreme, all other files with preset 6). `run.json`, `index.jsonl`
  and `block.json` stay plain, and so do files of 4 KiB or less and the `plan.json` of the cut-off run
  (by it the publisher recognises a run without a `run.json`). `access.log`, `ddos_ml_access.log` and `error.log` are packed from their plain content. `slow_pc.jsonl.gz` is packed from its content: the daemon wrote it as one gzip
  member per poll, and `unpack.py` writes it back byte for byte (`gzip.compress(line + "\n")` for each line). `PACKED.tsv` lists, for each of the 1,236 packed files, the original path, the original size and sha256, the sha256 of the
  content, the packed path and its size. To rebuild the run directory exactly as the runner wrote it: `python3 unpack.py <this entry's directory> <empty output directory>` (Python 3.12 or newer, standard library only; it compares
  every rebuilt file with `PACKED.tsv` and stops on a difference). A single file: `xz -dc <file>.xz | sha256sum` returns `content_sha256`. The rebuilt `campaign/` and `index.jsonl` were compared with the original run directory
  (`diff -r`, `cmp`): no difference. Paths inside the files name `/var/tmp/p4b_runs` and the checkout `/home/artur/checkouts/ddos-mitigation-4d588611`.
* `steps.tsv`, `host_checks.tsv`, `step_logs/`, `speed_probes/`: compiled from the launch records and the runners' own output of the 7 steps; the step cut off by the machine's failure has an empty log and no exit code.
* Redactions: none. Every file (before packing, the gzip files after decompression) was searched for process details of a remote development session (session ids, socket paths, token-file names) and for names of tools or services; there was no hit, so no file was altered and the entry has no `REDACTIONS.tsv`.
* `analysis/` is written by the publisher; it labels every run "ended without DONE" (the runner writes `run.json`, not `DONE`), and the cut-off run "cut before run.json". It also reports `plan.json` as absent where that file is packed (`plan.json.xz`).

## What is not in this entry

The system journal that shows the machine's failure, the operator's log, the repeat's runs, the runs of phases 1 to 4.

## Recomputation

The validity table can be read again from `p4b_runs/index.jsonl` and the `run.json` files (`checks.reasons`), after `unpack.py` (only the plain files are needed for it). The registered reader of the campaign, `eval/p4_outcome.py`, is not
applied to this campaign. Rebuilt on 2026-12-27 from this entry alone: `unpack.py` reports 1,236 files equal to `PACKED.tsv`, and the rebuilt tree equals the original run directory.
