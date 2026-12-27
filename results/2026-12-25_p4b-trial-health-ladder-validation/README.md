# P4b, phases 1 to 4 (trial, health step, ladder, validation), 22-25 December 2026

The first four phases of the study registered in `docs/P4B_DESIGN.md` (per-connection rule against Slowloris, profile R with buffered uploads, ban cap 500 per 60 s):
a trial of the enforcing rule (phase 1), the health step on six pilot seeds (phase 2), the ladder of attack levels (phase 3) and the validation of the rule's
thresholds (phase 4). **Result by the registered readers: the trial is valid and shows both signs of enforcement; the health step passed at 0 halvings (12 of 12
controls valid and healthy); the ladder's knee is 250 Slowloris sources (the only passing level); the validation chose the point T = 20 s, F = 16 B/s, K = 2, with
all 64 points of the grid within the false-alarm limits.** These phases say nothing about whether the rule mitigates the attack; that is the campaign
(entries `2026-12-25_p4b-campaign-invalid` and `2026-12-26_p4b-campaign-repeat`).

## What ran, and under which conditions

* Commits (`steps.tsv`, column `commit`, and the checkout path in `cwd`): speed probe of 2026-12-22 at `022f3635e074a6b9d8b04628d3d2f0abdb8c2272`; trial, health step, ladder,
  validation attempt 1 and the other speed probes at `525aff4683fc12c94b5a24f07dcda56ea92af230`; validation attempt 2 and its speed probe at
  `4d588611b4ed1dbae7b8ef89978c28655e7eb68e`. Every checkout was clean at launch (`host_checks.tsv`, check `tree`).
* Calibration record `bench/calibration/ddos-mitigation-2026-11-16.json` (frozen; file sha256 `e6b88a8564bbd67c507e1489aae9084ff550fabcb063865e5fd3dd230950bef4`). Host
  (`host_checks.tsv`, check `host identity`, in every one of the 33 steps): kernel 7.0.0-42-generic, 7,422 MiB, AMD Ryzen 7 7730U, VirtualBox 7.2.10 guest.
* Conditions of the study: the timer gate at 100 ms (`--timer-limit-ms 100`), one keep-awake loop on each CPU (`--keep-awake`), and a speed probe of the web server's
  routes within 10 % of the record at the start of every window (`docs/P4B_DESIGN.md` section 5, `docs/TIMER_GATE_DEPARTURE_2026-12.md`,
  `docs/KEEPAWAKE_DEPARTURE_2026-12.md`).
* The registered rules are in `docs/P4B_DESIGN.md`: sections 5 and 6 (phases and stop rules), 7 and 13 (dated changes). The readers are `eval/p4_smoke.py`,
  `eval/p4_health.py`, `eval/p4_ladder.py` and `eval/p4_validation.py` with `--study p4b`.

## Validity

Source: `p4b_runs/index.jsonl` (the first 68 lines of the run directory's index, see "Files"), `run.json` of each run (`checks`).

| Phase | Blocks | Runs | Valid for the runner | Invalid |
|---|---|---|---|---|
| 1. Trial, seed 9101 | 3 (`s1`: C and C_M; `s2`: U with 500 sources; `s3`: M_pc with 250 sources) | 4 | 4 | none |
| 2. Health, seeds 9101-9106 | 6, attempt 1 each | 12 | 12 | none |
| 3. Ladder, 100 / 175 / 250 sources, 2 repeats each | 6, attempt 1 each | 12 | 12 | none |
| 4. Validation, seeds 4001-4002 | 3 (4001 attempt 1, 4001 attempt 2, 4002 attempt 1) | 6 | 6 | one by a later rule, see below |

* **Validation, seed 4001, attempt 1 (2026-12-24 14:59-15:12 UTC).** Both runs were valid for the runner, but the reader of the validation refused the record: in the
  attack run (`U_loris`) the daemon's rule `l4_lowsyn` banned one legitimate address (role `api_bulk`), and a validation run in which an address that is not an
  attacker's was banned cannot be judged, because that address's connections would go unjudged. The reader stopped at the refusal and wrote no record, so no figure of any
  point of the grid was read. The run is invalid by `docs/P4B_DESIGN.md` section 13, row (5) (post hoc, approved 2026-12-24 23:53 UTC): the block was repeated on its own
  seed (attempt 2, valid), and attempt 1 is kept and published. The per-connection rule itself, which only recorded in these runs, decided against attack addresses
  only. Seed 4002 had no such ban and was not repeated.
* The index lists attempt 1 of seed 4001 as valid, because that is what the runner decided at the time; the reader's record
  (`records/p4b_selection_20261225.json`, `attempts`) marks it as superseded.
* The trial's run with 500 sources (`s2`) is reachable by the rule of section 6 (largest launch lag 0.34 s against 10 s; 3,000 of 3,000 connections opened against a
  minimum of 900). The kernel messages of the virtual machine for 2026-12-23 11:01-11:10 UTC (the run's window; 110 lines) hold no out-of-memory line (checked on 2026-12-26 in the system journal,
  which is not published).

## Results by phase (the registered readers' records, in `records/`)

* **Phase 1, trial** (`records/p4b_trial_enforcement_20261223.json`, `records/p4b_trial_reachable_20261223.json`; reader `eval/p4_smoke.py`): both signs of enforcement hold
  in the run `s3` (rule enforcing, thresholds 20 / 16 / 6): sign (i), 1,438 of 1,438 attack connections closed at an age of at most 50 s are gone at the next poll; sign (ii),
  106 attack addresses banned by `l4_slowconn_pc`; no legitimate address banned or closed. The trial reads no harm and no Q.
* **Phase 2, health step** (`records/p4b_health_20261223.json`; reader `eval/p4_health.py`): decision `passed`, "all six pilot seeds have two valid, healthy controls"; 12 of 12
  controls valid and healthy at 0 halvings; the lowest Q of a control is 99.54 % (seed 9102, C'); server-side Q 100 % in all 12.
* **Phase 3, ladder** (`records/p4b_knees_20261224.json`; reader `eval/p4_ladder.py`, exit code 0): status `knee`, level 250 (`passing: [250]`, `monotone: true`); levels 300, 400 and 500
  did not run, because the rule stops at the first knee. Harm figures of the two repeats at each level (floor 1.0): 100 sources 0.061 and 0.056; 175 sources 0.307 and 0.272;
  250 sources 1.269 and 2.597. Q of the controls 99.51-100.00 %. The knee says that the attack harms the unprotected server at that level; it says nothing about the rule.
* **Phase 4, validation** (`records/p4b_selection_20261225.json`; reader `eval/p4_validation.py`, exit code 0): replay of the recorded polls of seeds 4001 (attempt 2) and 4002, rule in
  shadow, over the frozen grid of 64 points with 250 attack addresses a seed and a cap of 500 bans per 60 s. All 64 points meet the false-alarm limits (no legitimate address banned and none
  of 5,508 legitimate connections closed); chosen by the frozen rule: **T = 20 s, F = 16 B/s, K = 2**, with 489 of 500 attack addresses banned within 90 s of their first connection and
  10 of 500 within 30 s (`selection`, `share`, `secondary_banned`). K decides the share; the tie rule then takes the largest T and the smallest F. Nothing was enforced: this is a replay.
  The limits held on two seeds and one traffic plan only.

## Dated changes that apply to these phases (`docs/P4B_DESIGN.md` section 13)

Rows (1) to (4) were approved on 2026-12-22 at 18:11 UTC, before any P4b run: a corrected figure, a stricter sign (i), the rule for a trial run with 500 sources that is invalid only for
reach, and a disclosure of a check of the code that printed counts of links for two seeds. Row (5) is **POST HOC** (approved 2026-12-24 at 23:53 UTC, after the four validation runs and
before any repeat; data that existed: the four validation runs, none read as a count at any point of the grid, and the event logs): a validation run that the reader has to refuse is invalid and its
block is repeated.

## Speed probes (windows)

A window starts with a speed probe of the web server's routes against the record; it must be within 10 % (two probe pairs; the second pair decides). `step_logs/speed_hold_<UTC>.log` holds the figures of every
probe and `speed_probes/` the record of the keep-awake loops during it (all eight CPUs alive at the stop in every probe). 15 probes were made for these phases. 4 held (2026-12-23 10:25, 2026-12-24 11:45,
2026-12-24 14:42 and 2026-12-25 01:00 UTC) and 11 did not: in 8 the second pair was +10.0 % to +14.3 %, and in the three of 2026-12-24 01:02-02:52 UTC both pairs were +158 % to +161 %. No run followed a probe that did not
hold. The runs followed these probes (`steps.tsv`, in time order): trial and health step, the probe of 2026-12-23 10:25 UTC; the six ladder blocks, the probe of 2026-12-24 11:45 UTC; validation attempt 1 of both seeds,
the probe of 2026-12-24 14:42 UTC; validation attempt 2, the probe of 2026-12-25 01:00 UTC.

## Files and how they were processed

* `p4b_runs/`: the run directory as the runner wrote it, phases 1 to 4: `smoke/`, `health/`, `ladder/`, `validation/` and `index.jsonl`. **The run directory of the whole study also held
  the campaign runs of 2026-12-25, which are published in their own entry; `index.jsonl` here is the first 68 lines of the directory's index, the state after phase 4 (a byte copy of the index as it was
  collected at that time). The same phases were copied unchanged into the run directory of the repeated campaign (entry `2026-12-26_p4b-campaign-repeat`); they are published once,
  here.** Paths inside the files name `/var/tmp/p4b_runs` and the pinned checkouts `/home/artur/checkouts/ddos-mitigation-<8 hex digits>`.
* **Packing (lossless).** Inside `p4b_runs/` every file whose unpacked content is over 4 KiB is stored as `<name>.xz` (xz; the `slow_pc` records with preset 9 extreme, all other files with preset 6). `run.json`, `index.jsonl`
  and `block.json` stay plain. `access.log`, `ddos_ml_access.log` and `error.log` are packed from their plain content. `slow_pc.jsonl.gz` is packed from its content: the daemon wrote it as one gzip member per poll, and
  `unpack.py` writes it back byte for byte (`gzip.compress(line + "\n")` for each line). `PACKED.tsv` lists, for each of the 2,068 packed files, the original path, the original size and sha256, the sha256 of the content, the packed path and its size.
  To rebuild the run directory exactly as the runner wrote it: `python3 unpack.py <this entry's directory> <empty output directory>` (Python 3.12 or newer, standard library only; it compares every rebuilt file with `PACKED.tsv` and stops on a difference).
  A single file: `xz -dc <file>.xz | sha256sum` returns `content_sha256`. The rebuilt directories `smoke/`, `health/`, `ladder/` and `validation/` were compared with the original run directory (`diff -r`): no difference.
* `records/`: the five records named above, byte copies of the readers' output (`p4b_health_20261223.json` is the `health_sha256` of every later block's settings; `p4b_knees_20261224.json` the `knees_sha256`).
  The health record names `root: /var/tmp/p4b_runs` as the directory it was read from.
* `steps.tsv`, `host_checks.tsv`, `step_logs/`, `speed_probes/`: compiled from the launch records and the runners' own output of each step (33 steps); the launch records themselves are not published.
  `host_checks.tsv` leaves out one disk check that names a directory outside the repository; the check "laptop host (user)" is a warning in every step by design (not visible from the guest).
* Redactions: none. Every file (before packing, the gzip files after decompression) was searched for process details of a remote development session (session ids, socket paths, token-file names) and for names of tools or services; there was no hit, so no file was altered and the entry has no `REDACTIONS.tsv`.
* `analysis/` is written by the publisher for run-contract directories; it labels every run "ended without DONE" and shows no commit, because the P4b runner writes `run.json` and no `DONE` or
  `environment.json`. It also reports `plan.json` as absent where that file is packed (`plan.json.xz`). Validity is as stated above.

## What is not in this entry

The campaign (two entries), the kernel and system journals, and the host's power records.

## Recomputation

Made on 2026-12-26 from this entry alone: `unpack.py` into an empty directory (rebuilt files equal to the original run directory, see above), then, from the checkout at commit `2e9fed007f7f4dffe6b7b644058d664f780611a8`
with `--calibration bench/calibration/ddos-mitigation-2026-11-16.json` and the unpacked `p4b_runs` as root:

| Reader | Exit code | Compared with | Result |
|---|---|---|---|
| `eval/p4_health.py <root> --study p4b --out health.json` | 0 | `records/p4b_health_20261223.json` | equal apart from the `root` line |
| `eval/p4_ladder.py <root> --out knees.json` | 0 | `records/p4b_knees_20261224.json` | byte-identical |
| `eval/p4_validation.py <root> --json selection.json` | 0 | `records/p4b_selection_20261225.json` | byte-identical |
| `eval/p4_smoke.py enforcement <root>/smoke/b9101_a1_s3/M_pc_loris` | 0 | `records/p4b_trial_enforcement_20261223.json` | equal apart from the `run` line |
| `eval/p4_smoke.py reachable <root>/smoke/b9101_a1_s2/U_loris` | 0 | `records/p4b_trial_reachable_20261223.json` | equal apart from the `run` line |

The records were produced at commits `525aff46` and `4d588611`; the later commit gives the same outputs.
