# Departure: P1's confirmation read and campaign run with the CPU-only build of torch, after the read of 2026-12-09 failed on memory (2026-12-10 08:33 UTC, POST HOC, before any P1 outcome figure)

Line numbers are those of the repository at commit `d719afad`.

**Rule affected.**
- `docs/P1_POINT_CONTROLS_DEPARTURE_2026-12.md`, item 2 (line 37): "Failed: by `ml/p1_address_limit.json` 19 the limit is lowered
  below 174 by a new dated decision, C2 at level 4 (174 addresses) is not reachable for a campaign, and no campaign block runs until
  that decision"; an invalid run for a reason other than memory is repeated at most twice.
- `docs/P1_MEMORY_DEPARTURE_2026-12.md` (lines 139-140): a failed read means the count fails and its levels are not reachable. It
  states the acceptance (1,024 MB, taken as 1,048,576 kB, at every sample; no process killed for memory; aliases; view-slip and
  attack-in-sink checks). Nothing in these notes allows a second read of a failed count.

**The read that failed.** On 2026-12-09, at commit `d719afad`, the confirmation run of item 2 ran: M_gru_C2, smoke phase, seed 9001,
attempt 1 (block `b9001_a1`), 1 halving, 174 addresses, keep-awake loops, timer limit 100 ms; step 21:41:54-21:49:50 UTC. The H1 speed
probe before it held (21:29:56-21:38:39 UTC; probe pair 1 +3.2 %, pair 2 +6.8 %, band +-10 %). An earlier window of the same day (probe
17:36:30-17:42:12 UTC) did not hold (+3.7 %, +11.3 %); its chain stopped there, before any other step.
- The run was valid (`run.json` `checks.ok` true, no reason). Its least MemAvailable (`run.json` `runner.mem_available_min_kb`, equal
  to the least `mem_available_kb` of `cpu.jsonl`) was 1,012,276 kB against the margin 1,048,576 kB; 12 of 271 samples were below the
  margin, 6 below 1,024,000 kB. The guest's kernel log from 21:41 UTC has no out-of-memory line. `sink.attack_seen` equals
  `sink.attack_planned` (100 of 100).
- By the two notes above the read failed: C2 at level 4 is not reachable for a campaign until a dated decision, and no campaign block
  ran.
- The run files are not yet in `results/`; they will be published with the results entry of the P1 smoke and confirmation runs, whose
  path is added here at publication. Until then the figures are those of the run's own `run.json` and `cpu.jsonl`.

**Why a plain re-run is not made.** The registered rule forbids repeating a failed read. The miss was 36,300 kB; a repeat of the same
run in the same environment would leave the outcome to the run-to-run variation of the least MemAvailable, not to a change in its
cause, and would be a re-roll rather than a new reading. A plain repeat was asked for first and not made; a code change to the daemon
was considered and not taken (decision of 2026-12-10 08:06 UTC).

**Cause, measured offline.** `control_plane.py` imports torch when it starts. The installed torch is 2.12.0+cu130, a build with CUDA
libraries; the guest has no GPU. `eval/p1_torch_build_check.py` (no root, no registered capture read or scored) compares it with the
CPU-only build of the same version, 2.12.0+cpu (package sha256
`a8f419ce3f25388d36e67153ec63b3a1b17059c49f5a7759a7e91ac4843660d3`, equal to the hash on the official package index):
- the anonymous memory of a process that loads what the daemon loads, in the daemon's order, is about 136 MB lower with the
  CPU-only build: 295,980 kB with the CUDA build and 160,336 to 160,352 kB with the CPU-only build after `import torch`; 406,992 to
  407,116 kB and 270,384 to 270,696 kB after the arm, the testbed GRU and the scoring (two fresh processes per build; `Anonymous` of
  `/proc/self/smaps_rollup`);
- the scores are bit-identical (sha256 of the float64 score bytes equal in all four processes) for the `view_gru` arm of the frozen
  selection (sha256 `cbbb751c...350b`) on 512 fixed synthetic windows (seed 20261209) in batches of 64 and in one batch of 512
  (`2539480b...3c01` both), for all 5,126 windows of the failed run's own engine input (`l7_record.jsonl`, sha256 `d8ef1424...2b16`)
  replayed through the engine (`1fdf6c01...3028`), and for the daemon's testbed GRU on 256 fixed sequences (`ade07607...b56e`).
- The tool is run with the repository's environment as A and the copy described below as B, the frozen selection and the run's
  `l7_record.jsonl`; it exits 0 only if every score hash is equal.

**Change.** Only the interpreter environment of the runs changes: a separate copy of the environment in which torch 2.12.0+cu130 and
the dependencies it pulls in (CUDA libraries, triton) are replaced by torch 2.12.0+cpu; the runs' checkout links its `venv` to that copy. Every file the runs
execute is byte-identical to commit `d719afad` (`control_plane.py`, the runner, the arms; the frozen selection, rules and points are
the same files); the commit of the runs differs from `d719afad` only in documentation (this note, its pointer lines and
`docs/P3_DATASET_DESIGN.md`) and in the check tool with its test. The repository's own environment is unchanged. Only the daemon
(`control_plane.py`, `GRU_ML_model.py`, `l7_scorer.py`, `l7_view_model.py`) loads torch; the runner, the generators and the speed probe
do not.

**The read under this note.** One confirmation run of M_gru_C2 with the same plan as the failed one (smoke phase, seed 9001, attempt
2 = block `b9001_a2`, 1 halving, 174 addresses, keep-awake loops, timer limit 100 ms), judged by the unchanged acceptance. This note
suspends the consequence of item 2 for this one read only. The first read stays a failed read and is reported with the result of the
second, whichever way it goes.
- A step that stops at the speed probe or at the preflight before the run starts makes no read and uses no attempt; it is launched
  again at the next approval. Only a run of M_gru_C2 counts as a read.
- Passed: the count 174 stands, and the campaign (blocks 3001-3010, C2 alone, 5 runs per block) runs in the same environment.
- A valid run that fails: the read has failed for good. The registered consequence applies: the limit is lowered below 174 by a dated
  decision; no C2 level is reachable, since every C2 level has 174 addresses at 1 halving; there is no P1 campaign, and P1 has no
  campaign verdict. No further read and no further change follows.
- An INVALID run for a reason other than memory is repeated at most twice (attempts 3 and 4), as item 2 allows. An INVALID run for
  memory is a failed read.
- Projection, not a result: about 1,148,700 kB least MemAvailable if everything else repeated (the failed run's 1,012,276 kB plus the
  smaller measured saving at the end, 136,420 kB). It is not measured; the read decides.

**What stays.** The margin and the whole acceptance; the factor (1 halving); the knees; the address limit 174; the frozen selection and
rules; the points file and the author's dated decision on R* of 2026-12-09 16:56 UTC (recorded with every block); the arms; the seeds
and their order; the re-run limits; the verdict code.

**What the change means.**
- Every daemon run of the campaign (M_gru_C2 and M_rstar_C2) runs with the CPU-only build. Its memory footprint is smaller than with
  the CUDA build; the scores of the GRU arm on equal inputs are unchanged (bit-identical, above); decisions, start-up time and scoring
  speed were not compared.
- Results of P1 are reported with this note. The ladder, the smoke reads of 2026-12-05 and the point controls ran with the CUDA
  build.

**Data at the time.** P1 data existing: the smoke blocks of 2026-12-05, the halving, the ladder and the knees (2026-12-07), the point
controls, the point check of 2026-12-09 (R* over the budget), and the failed confirmation run. From the failed run only these were
read: its validity, its memory fields, process and start-up timing, the kernel log, the `l7_shadow` key and the address counts of its
`ban_events.jsonl`, and its engine input, replayed for memory, for the window store's counts and for score hashes (no score value
printed); for comparison, the memory fields of the U_C2 run at 174 addresses of 2026-12-05 were read
again. No Q, p95, dQ or verdict figure of P1 has been read; no campaign block exists. P3's reading
exists and was not used for this decision. POST HOC: this note follows a failed registered read.

**Decided by:** the author, on 2026-12-09 at 21:59 UTC (a departure that reduces the GRU arm's memory instead of a re-run), on
2026-12-10 at 07:54 UTC (measure the CPU-only build) and at 08:06 UTC (the separate environment, no code change); text approved on
2026-12-10 at 08:33 UTC.

**Effect on claims.** Every P1 reading made after this note (the campaign, if the read passes) uses the CPU-only build of torch in the
daemon, with GRU scores bit-identical on equal inputs; the thesis states this scope and that the ladder, the smoke reads and the point controls used
the CUDA build. If the read passes, the thesis also states that the first read failed. If the read fails, the thesis states that P1
has no campaign verdict, with this note and the runs' figures.

**Commit:** this file and its pointer lines (the design notes, the guide and the claims list) are committed first;
`eval/p1_torch_build_check.py` and its test follow in a separate commit. No code the runs execute changes.
