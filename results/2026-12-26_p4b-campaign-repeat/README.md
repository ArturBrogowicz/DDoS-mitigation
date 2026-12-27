# P4b, campaign repeated once (25-26 December 2026): runs, validity and reading

The campaign of `docs/P4B_DESIGN.md` phase 5 made again, in full, after the campaign of 2026-12-25 (entry `2026-12-25_p4b-campaign-invalid`) was invalid. **The repeat is a POST HOC departure: `docs/P4B_DESIGN.md`
section 13, row (6), approved on 2026-12-25 at 13:53 UTC, after the invalid campaign and before any run of the repeat.** Same ten seeds (3101-3110), same traffic, server, rule, cap, level, thresholds, order of
runs, validity checks and limits (10 valid blocks needed, at most 2 re-run blocks); a run directory of its own; two faults of the test equipment corrected first (below); there is no third campaign.

**Outcome (the registered rule of `docs/P4B_DESIGN.md` section 7, read by `eval/p4_outcome.py`): mitigated with collateral** (profile R with buffered uploads, 250 Slowloris sources, a cap of 500 bans per 60 s,
thresholds 20 s / 16 B/s / 2, 10 of 10 valid blocks, one host). The attack harmed the server in 10 of 10 blocks (Q(C) - Q(U) 20.66 percentage points on average, 95 % interval 17.05 to 24.27;
`reading/outcome.json`, `families.loris.harm.gate_Q`). Condition (a) is met: Q was back at 0.99 of the control's 37 to 54 s after the attack's start in 10 of 10 blocks (limit 90 s; `mitigation.recovery_s`). Condition (b) is met
(`mitigation.b`). **Condition (c) is not met: two legitimate addresses were banned, both by the rule `l4_lowsyn`** (not by the per-connection rule): 10.0.21.12 (`crawler_polite`) in the M_pc run of block 3108, and the CGNAT address
10.0.31.130 in the C_M run of block 3109, a run without an attack (`mitigation.benign_banned`, `benign_banned_c_m`). The per-connection rule `l4_slowconn_pc` banned all 250 attack addresses in each of the 10 M_pc runs and no
legitimate address, and closed no legitimate connection (`mitigation.benign_closed` 0; `reading/report.txt`). The comparison of M_pc with M_def has no reading: 9 valid blocks, 10 needed (`vs_m_def`). The tool prints "M7: not
supported" for this scope.

## What ran

* Commit `2e9fed007f7f4dffe6b7b644058d664f780611a8` (`steps.tsv`), clean tree at launch; calibration record `bench/calibration/ddos-mitigation-2026-11-16.json` (frozen, file sha256
  `e6b88a8564bbd67c507e1489aae9084ff550fabcb063865e5fd3dd230950bef4`); host: kernel 7.0.0-42-generic, 7,422 MiB, VirtualBox 7.2.10 guest (`host_checks.tsv`); the timer gate at 100 ms and the keep-awake loops.
* Corrections made before the repeat (row (6)): **(a)** the runner starts the attack generators with a limit of 65,536 open files instead of the 1,024 inherited from the terminal; the generator and its schedules do not change.
  **(b)** If the web server refuses its calibration record when it starts, which is before any traffic, the runner waits 5 minutes and starts it again, at most three starts in all; each refusal is recorded in the run
  (`run.json`, `server_starts`) and the refused start's log is kept (`gunicorn_start1.log`). The limit of 25 % on the server's speed does not change.
* **Trial before the repeat** (`p4b_runs_repeat_trial/`): one run with the rule enforcing at the chosen thresholds (20 s, 16 B/s, K = 2), M_pc with 250 sources on the trial seed 9101, 2026-12-25 20:09-20:17 UTC; only its
  validity was read: valid.
* Steps (`steps.tsv`): speed probe 2026-12-25 19:51-19:59 UTC (+2.2 % and +6.0 %, held); the trial; blocks 3101 (20:27-21:00 UTC) and 3102 (21:10-21:42 UTC); speed probe 2026-12-26 15:02-15:10 UTC (+3.3 % and +6.2 %,
  held); blocks 3103 to 3110 on 2026-12-26 (15:31-20:35 UTC). One attempt per block.

## Validity (every run and block)

Source: `p4b_runs_repeat/index.jsonl` (`event: ended`, `valid`, `reasons`) and `run.json` of each run (`checks`). **60 campaign runs (10 blocks of 6, attempt 1 each), 59 valid, 1 invalid; 10 of 10 blocks have every run
valid that the verdict reads; no block was re-run, and every control was healthy** (`reading/outcome.json`: `unhealthy_controls` is empty, `judged_attempts` is attempt 1 for all ten blocks).

* **Invalid run: M_def of block 3110** ("p4:3110:0 was still running 10 s after its end: stopped"). The process is a benign `tpcw_browsing` client (entity `p4:3110:0` in the run's `plan.json`, address 10.0.21.175), not an attack
  process. M_def is the default-daemon arm; no criterion of the verdict reads it (`eval/p4_outcome.py`, `NEEDED_ARMS`; `docs/P4B_DESIGN.md` section 8), so the block counts and the registered rule asks for no re-run. The run is kept
  and published with its reason; it is the reason for the missing comparison of M_pc with M_def above.
* **Three refused web-server starts**, each before any traffic and each followed by a start after the 5-minute wait (`server_starts`: `starts` 2); the three runs are valid: block 3103, arm C' (C0 0.00711 ms against 0.00555 ms
  frozen; refusal at 2026-12-26 15:49:32 UTC); block 3108, arm C_M (C0 0.00708 ms against 0.00555, C2 3.35 ms against 2.65; 18:59:25 UTC); block 3109, arm C_M (C0 0.00749, C2 3.38 against 2.65, C3 54.3 ms against 42.7;
  19:34:46 UTC). The logs of the refused starts are `gunicorn_start1.log` in those three run directories.
* **Mains power during block 3102 (2026-12-25 21:10-21:43 UTC).** The power supply as the virtual machine sees it was read every 20 s during the step and was off mains at least once; the time and the length were not recorded.
  It was on mains again, with the battery at 100 %, when read at 21:43:36 UTC. All 6 runs of the block are valid by their own checks. On 2026-12-26, by approving the continuation of the campaign at 14:30 UTC, the author decided that
  the block counts as the registered checks judge it; no harm, mitigation or ban figure had been read by then. The measurement is valid only on a plugged-in laptop host (`docs/GUIDE.md` section 2.2); this block is reported with
  that caveat and is neither excluded nor changed.
* Speed probes: each of the two windows (2026-12-25 and 2026-12-26) began with a probe that held (`step_logs/speed_hold_*.log`, `speed_probes/`).

## Phases 1 to 4: the root copy and the re-read health record

The run directory of the repeat (`/var/tmp/p4b_runs_repeat`) holds a **copy** of phases 1 to 4 (`smoke/`, `health/`, `ladder/`, `validation/`), made so that the runner finds the health, ladder and validation records of the study in the
directory it is given. The copy is file-identical to the original (compared file by file, no difference), and the first 68 lines of its `index.jsonl` are the index of phases 1 to 4. **They are published once, in the entry
`2026-12-25_p4b-trial-health-ladder-validation`, and not here.** This entry holds the campaign blocks, the trial and the index of the repeat's root (188 lines, of which the first 68 repeat phases 1 to 4). The health record had to
be read again on the repeat's root: `records/p4b_health_repeat_20261225.json` (2026-12-25, before the repeat) is the same record as `records/p4b_health_20261223.json` of the first entry apart from its `root` line
(`/var/tmp/p4b_runs_repeat` instead of `/var/tmp/p4b_runs`), so its sha256 differs (`bf479fa711277706cd7ecee609df58683561be4551460332781bad191007abb6`; the first one `c1a1feff82219c40c32b406e8523e7f1df6ef31266b7f31adb19ceb7a03985a8`).
The blocks name the re-read record (`settings.health_sha256`). The ladder's knees and the validation's selection that the blocks name are the records of the first entry (`p4b_knees_20261224.json`, `p4b_selection_20261225.json`).

## Reading of the repeat (`reading/`)

* `reading/runs.jsonl`: one record per run, from `./venv/bin/python -B eval/p4_runner.py --summarize /var/tmp/p4b_runs_repeat runs.jsonl --calibration bench/calibration/ddos-mitigation-2026-11-16.json` (exit code 0).
* `reading/outcome.json` and `reading/outcome.txt`: the full verdict and its text, from `eval/p4_outcome.py runs.jsonl --json outcome.json` (exit code 0).
* `reading/report.txt`: the figures that `docs/P4B_DESIGN.md` section 8 says are reported and never judged (worker timeouts, CGNAT answers, bans and closes by rule and role, cap, stalls), from
  `eval/p4b_report.py /var/tmp/p4b_runs_repeat` (exit code 0).
An independent reading from the raw records with a separate script gave the same outcome and the same Q for all 60 runs.

## Files and how they were processed

* `p4b_runs_repeat/`: `campaign/` (blocks `b3101_a1` to `b3110_a1`) and `index.jsonl` as the runner wrote it; the phases-1-to-4 directories of this root are not repeated here. `p4b_runs_repeat_trial/`: `smoke/b9101_a1_k2/M_pc_loris`
  and its `index.jsonl` (2 lines).
* **Packing (lossless).** Inside `p4b_runs_repeat/` and `p4b_runs_repeat_trial/` every file whose unpacked content is over 4 KiB is stored as `<name>.xz` (xz; the `slow_pc` records with preset 9 extreme, all other files with
  preset 6). `run.json`, `index.jsonl` and `block.json` stay plain, and so do files of 4 KiB or less. `access.log`, `ddos_ml_access.log` and `error.log` are packed from their plain content. `slow_pc.jsonl.gz` is packed from its
  content: the daemon wrote it as one gzip member per poll, and `unpack.py` writes it back byte for byte (`gzip.compress(line + "\n")` for each line). `PACKED.tsv` lists, for each of the 3,742 packed files, the original path, the
  original size and sha256, the sha256 of the content, the packed path and its size. To rebuild the run directories exactly as the runner wrote them: `python3 unpack.py <this entry's directory> <empty output directory>`
  (Python 3.12 or newer, standard library only; it compares every rebuilt file with `PACKED.tsv` and stops on a difference). A single file: `xz -dc <file>.xz | sha256sum` returns `content_sha256`. The rebuilt `campaign/`,
  `smoke/` and the two `index.jsonl` were compared with the original directories (`diff -r`, `cmp`): no difference. Paths inside the files name `/var/tmp/p4b_runs_repeat`, `/var/tmp/p4b_runs_repeat_trial` and the checkout
  `/home/artur/checkouts/ddos-mitigation-2e9fed00`.
* `records/p4b_health_repeat_20261225.json`: see above.
* `steps.tsv`, `host_checks.tsv`, `step_logs/`, `speed_probes/`: compiled from the launch records and the runners' own output of the 13 steps; the launch records are not published.
* Redactions: none. Every file (before packing, the gzip files after decompression) was searched for process details of a remote development session (session ids, socket paths, token-file names) and for names of tools or
  services; there was no hit, so no file was altered and the entry has no `REDACTIONS.tsv`.
* `analysis/` is written by the publisher; it labels every run "ended without DONE" (the runner writes `run.json`, not `DONE`). It also reports `plan.json` as absent where that file is packed (`plan.json.xz`).

## What is not in this entry

Phases 1 to 4 (first entry), the invalid campaign (second entry), the system journal, the operator's log, and the files of the independent check.

## Recomputation

Made on 2026-12-27 from the first entry and this one alone. `python3 unpack.py` of each entry into its own empty directory (3,742 and 2,068 files equal to their `PACKED.tsv`); one directory `p4b_runs_repeat` assembled from `smoke/`,
`health/`, `ladder/` and `validation/` of the first entry's `p4b_runs/` and `campaign/` and `index.jsonl` of this entry's `p4b_runs_repeat/`; then, from the checkout at commit `2e9fed007f7f4dffe6b7b644058d664f780611a8`:

| Command | Exit code | Compared with | Result |
|---|---|---|---|
| `eval/p4_runner.py --summarize <assembled> runs.jsonl --calibration bench/calibration/ddos-mitigation-2026-11-16.json` | 0 | `reading/runs.jsonl` | byte-identical (60 records) |
| `eval/p4_outcome.py runs.jsonl --json outcome.json` (standard output to `outcome.txt`) | 0 | `reading/outcome.json`, `reading/outcome.txt` | byte-identical |
| `eval/p4_outcome.py runs.jsonl --knees <knees.json> --json ...` | 2 | - | refused by the tool: `--knees` is for a ladder without a knee, not for a campaign's records |
| `eval/p4b_report.py <assembled>` | 0 | `reading/report.txt` | equal apart from the first line, which names the directory |

The readers of the first entry (`eval/p4_health.py`, `eval/p4_ladder.py`, `eval/p4_validation.py`, `eval/p4_smoke.py`) give equal records from the first entry alone (see there).
