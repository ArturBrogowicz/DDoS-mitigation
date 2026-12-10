# Departure: P1 runs at a minimum of 1 benign halving, for memory, with an address limit of 174 (2026-12-05 20:18 UTC, POST HOC, before any P1 outcome figure)

**Rule affected.**
- `ml/p1_prereg.json`, `halving`: "either control unhealthy" fires the rule (`fires`); "halvings + 1, both controls again on the same
  seed, so that only the mix moves" (`step`); "the first step counting up from 0 whose two controls are sound and healthy: its halvings
  is the factor" (`stop`). The floor is `floor.max_halvings` = 2 (138, 74 and 41 addresses at 0, 1 and 2 halvings,
  `floor.addresses_by_halvings`). Nothing in the rule lets memory move the factor: it moves only on an unhealthy control.
- `ml/p1_prereg_5.json`, `address_limit.read`: the read is made on "the heaviest planned run at the count: M_gru_C3b with its daemon
  when C3b's knee may need the count, else U", and it accepts on "MemAvailable at or above margin_mb at every sample of the run, no
  process OOM-killed, every alias added, and the run's view-slip and attack-in-sink checks passed" (`margin_mb` 1024). The limit is
  "the largest address count at which the smoke's read passed, at most the ceiling, set by a dated decision in decision_file"
  (`ceiling` 468; `ml/p1_address_limit.json`); "until that file exists, the verified 300".
- `docs/L7V2_DESIGN.md`, "Not measured": "the design's memory figures (20 MB private per generator at import, 7.6 GB available, no
  swap) are what the smoke's read checks".

**Change.** From this date:

1. Every P1 block that carries the benign mix (the halving step, the ladder, the point check, the campaign) runs at **at least 1
   benign halving**, fixed for memory and not by the health of the controls.
   - The halving rule's first step runs at 1 halving instead of 0. Its steps, its health test (Q(C) at least 99 %, each route class
     at least 95 %), the re-runs of an unsound step (at most 2), the stop at the first healthy step and the floor of 2 halvings are
     unchanged. Both controls healthy at 1 halving gives the factor 1. An unhealthy control fires the rule; the next step runs at 2
     halvings, which is then the factor if healthy and a refusal if not.
   - No P1 step runs at 0 halvings. A factor of 1 therefore does not say that the full mix (0 halvings) was unhealthy: it says that
     the full mix was not run.
   - The halving itself is unchanged: every benign spec of count above 1 keeps `max(1, count >> halvings)` entities, the first of its
     list; a spec of count 1 stays; an entity keeps its index, sub-seed, address and parameters; the attack's addresses do not move
     (`ml/p1_prereg.json` `halved`, `never_removed`, `entity_stability`).
   - A smoke may still plan any halvings from 0 to the floor (`halving.frozen_with`).
2. P1's address limit is **174** addresses, set by the read of 2026-12-05 below, in `ml/p1_address_limit.json` (added by the commit
   named at the end of this file). It replaces the 300 that applies until that file exists.

What stays unchanged: the registration files, the calibration record, the health judgment (`eval/harm_gate.py` `control_health`),
the verdict code, the ladder's levels and statuses, the margin of 1,024 MB, the harm benchmark, and P4 (which has its own halving
rule).

How the minimum is carried and recorded:
- `eval/p1_runner.py` and `eval/p1_analysis.py` take it as the option `--min-halvings 1` (as the timer limit is taken in
  `docs/TIMER_GATE_DEPARTURE_2026-12.md`);
- the health file records it (`min_halvings`), and the ladder and the campaign take it from that file;
- every block's settings and every `run.json` record it beside `halvings`, so that all blocks of a campaign share it.

**Why.**
- The guest has 7,422 MiB and no swap (`/proc/swaps` empty, `SwapTotal: 0 kB`). P1 keeps one generator process per client
  (`ml/p1_prereg_5.json` `memory`), so the memory used grows with the number of addresses.
- The design assumed 20 MB private per generator (`docs/L7V2_DESIGN.md`, "Not measured"). The fall of MemAvailable from the start of
  a run to its least value, divided by the number of generators, was 25,275 to 28,872 kB per address in the five runs of 2026-12-05
  at 1 halving, and 25,542 to 27,861 kB in the four attack runs at 0 halvings. It covers everything a run adds (generators, nginx,
  the daemon in an M run, page cache); it is not a per-process measurement.
- At 0 halvings (smoke block `b9001_a2`, seed 9001, step of 2026-12-05 09:37-10:08 UTC, levels C2 = 4, C3a = 2, C3b = 50) the least
  MemAvailable (`run.json`, `runner.mem_available_min_kb`; 1,024 MB taken as 1,048,576 kB) was:

  | run | addresses (generators) | least MemAvailable, kB | against 1,048,576 kB |
  |---|---|---|---|
  | C | 138 | 2,523,256 | above |
  | Cp | 138 | 2,555,916 | above |
  | U_C3a | 218 | 816,864 | below |
  | U_C3b | 218 | 323,468 | below |
  | U_C2 | 238 | 296,664 | below |
  | M_default_rules_C3b | 218 | 93,636 | below |

  The two controls C and Cp were INVALID (a generator still running 10 s after its end, after a whole-guest stall at the start of
  the run); the four attack runs were valid.
- In block `b9002_a1` (seed 9002, C3b = 100, 268 addresses, 0 halvings) the first run, U_C3b, was ended by the kernel's
  out-of-memory killer at 2026-12-05 12:20:59 UTC (`nginx invoked oom-killer`, `oom-kill:constraint=CONSTRAINT_NONE`, guest kernel
  log); the runner exited with 137 and no other run of the block started.
- Without a decision the limit in force is the 300 of `ml/p3_prereg.json` `pool.address_limit`. That 300 is a count of aliases
  claimed as verified, not a memory measurement (`docs/L7V2_DESIGN.md`, meaning of "claimed"; "not re-verified here"). Counts of 218
  to 268 are below 300 and failed the registered read.
- The rule gives a way to lower the limit (a read that passes at a lower count) but no way to lower the number of benign addresses,
  which is what brings a level under the limit: at 0 halvings the benign mix alone takes 138 of the addresses, and the smallest
  attack runs (C3a 2 and C3b 50 at 218, C2 at 238) were already below the margin.

Why a minimum of 1 and not 2: at 1 halving the benign mix has 74 addresses; at 2, 41 (`halving.floor.addresses_by_halvings`). The
first halving is the change of the mix that leaves C2 (all levels), C3a 2 and C3b 50 below the count that the read passed. The floor
of 2 is not changed and is reached only if the controls are unhealthy at 1.

**The read of 2026-12-05.** Two smoke blocks were run at 1 halving (step dates 2026-12-05; block `b9001_a3`, seed 9001, 16:51-17:06
UTC; block `b9002_a2`, seed 9002, 17:11-17:21 UTC), at the counts that the registered levels give at 1 halving (the runner's
`--plan` at seed 9002, `--halvings 1`, exit 0). Each row is one run: its address count, its validity (`run.json` `checks.ok`), its
least MemAvailable (`run.json` `runner.mem_available_min_kb`, equal to the least `mem_available_kb` of `cpu.jsonl`), and the margin to
1,048,576 kB.

| count | run | `checks.ok` | least MemAvailable, kB (MiB) | margin, kB (MiB) | samples below the margin |
|---|---|---|---|---|---|
| 154 | M_default_rules_C3b (`b9001_a3`) | true | 1,674,804 (1,636) | +626,228 (+612) | 0 of 238 |
| 154 | U_C3b (`b9001_a3`) | false | 1,915,000 (1,870) | +866,424 (+846) | 0 of 234 |
| 174 | U_C2 (`b9001_a3`) | true | 1,978,404 (1,932) | +929,828 (+908) | 0 of 236 |
| 204 | M_default_rules_C3b (`b9002_a2`) | false | 387,100 (378) | -661,476 (-646) | 77 of 240 |
| 204 | U_C3b (`b9002_a2`) | true | 648,964 (634) | -399,612 (-390) | 58 of 233 |

- The run files are not yet in `results/`; they will be published with the results entry of these smoke runs, whose path is added
  here at publication. Until then the figures are those of the runs' own `run.json` and `cpu.jsonl`.
- 154: the read passed on the valid run M_default_rules_C3b. The U_C3b run is INVALID: a whole-guest stall of about 20 s at the start
  of the run (the runner's loop gap, `run.json` `runner.largest_loop_gap_s` 20.039) delayed nine generators, and the first of them
  was "still running 10 s after its end". Its memory minimum is above the margin as well.
- 174: no C3b level needs the count, so the registered run is U: U_C2 passed.
- 204: the read failed on the valid run U_C3b (below the margin at 58 of 233 samples) and on M_default_rules_C3b, whose
  least value is lower still. M_default_rules_C3b is INVALID for a 10.1 s silence of the benign addresses in the file sink
  (`run.json` `sink.benign_gap_s` 10.14; a whole-guest stall at 35 to 45 s of the run, 5.6 GB free, before the low-memory span,
  which began at 162.6 s). Both failures hold with the margin read as 1,024,000 kB (the least values are 636,900 and 375,036 kB
  below it) and the passes at 154 and 174 hold too.
- In all five runs `sink.attack_seen` equals `sink.attack_planned` (80/80, 80/80, 100/100, 130/130, 130/130). The guest's kernel
  log from 16:45 to 17:25 UTC has no out-of-memory line. The view-slip and alias figures were not read apart from the run's own
  checks (`checks.ok`).
- The memory minimum falls 182 to 189 s into a run at 1 halving (180.6 to 189.0 s over all eleven runs), when all generators have
  started and few have ended.

By the registered rule the limit is the largest count at which the read passed: **174**. No count between two read counts is
inferred from them. A level whose count exceeds 174 is not reachable.

| class and level | addresses at 1 halving | at 2 halvings | at limit 174 |
|---|---|---|---|
| C2, every level (100 attacking) | 174 | 141 | reachable |
| C3a 2 | 154 | 121 | reachable |
| C3b 50 | 154 | 121 | reachable |
| C3b 100 | 204 | 171 | not reachable at 1 halving; reachable at 2 |
| C3a 4 | 234 | 201 | not reachable |
| C3a 6, 8; C3b 150, 200, 300 | 254 to 404 | 221 to 371 | not reachable |

The addresses are those of the runner's `--plan` (seed 9002, exit 0). A level above the limit is "not reachable", never "no harm"
(`ml/p1_prereg_5.json` `ladder.statuses.not_reachable`, `no_knee.not_reachable`); it is reported through the registered no-knee
path, and a class with no reachable level has no knee and enters no campaign. At 1 halving C3b 100 and C3a 4 are therefore not
reachable. At 2 halvings, which the rule reaches only by an unhealthy control, C3b 100 (171) is under the limit: a halved mix has
fewer generators and the attack's addresses do not move, but no run was read at that mix.

**The proxy and the confirmation.** The heaviest planned run at a C3b count is M_gru_C3b with its daemon. It cannot be run before
P3: its arm needs the frozen selection, which comes from P3's captures and fits, which need the ladder's knees, which need the limit
(`eval/p1_runner.py` refuses `--runs M_gru_C3b` without "the frozen selection's sha256"). At 154 and 204 the read therefore used
**M_default_rules_C3b**, the same plan with the same daemon on its default rules, as a stand-in. This proxy is a choice made after
the smoke data of 2026-12-05 had been read, and is part of this departure. The memory of the GRU arm is not measured: the model and
the window store are loaded in its daemon and not in M_default_rules.

The limit of 174 rests on that proxy at 154 until the arm itself has been read:
- Once a frozen selection exists, and before the first campaign block, one run of M_gru_C3b with its daemon is made at each address
  count that a campaign block uses, and read by the registered acceptance (1,024 MB at every sample, no OOM kill, aliases, view-slip,
  attack-in-sink). It is a smoke-phase run and does not enter the campaign's judged blocks.
- Passed: the count stands.
- Failed: that count fails. Its levels are not reachable for the campaign, no campaign block that needs it runs, and the limit is
  lowered below it by a new dated decision in `ml/p1_address_limit.json`.
- 2026-12-10 (POST HOC): the first read of M_gru_C2 failed; one further read with the CPU-only build of torch is made
  (`docs/P1_TORCH_BUILD_DEPARTURE_2026-12.md`).

No further memory read is made before that: no M run at 174, no count between 154 and 174 or between 174 and 204, and no step at 0
halvings.

**What a run under this departure means.**
- The benign mix has 74 addresses. The share of users behind the two CGNAT pools rises from 20 % to 32 % (`ml/p1_prereg.json`
  `floor.disclosed`; 44 % at 2 halvings). A pool that the budget flags costs a larger share of the budget's users, so FP per benign
  kind and the budget's 1 % bound are measured against a mix with fewer single-user clients per pool user. Every kind of the full mix
  is still present (`never_removed`, `counts_at_the_floor`).
- Results of P1, and of P3's use of the P1 knees, are reported with the factor and with this departure. They are not comparable with
  a ladder at 0 halvings, which has not been run, and no claim about the full mix rests on them.
- The factor applies to every block of the ladder and the campaign and to the knees (`halving.frozen_with`); the campaign refuses
  knees measured at another factor.
- P4 is not affected.

**What stays.**
- The halving rule still runs on its two controls on seed 9001 and may fire once more (floor 2).
- The acceptance of the read is unchanged: MemAvailable at or above 1,024 MB at every sample, no process OOM-killed, every alias
  added, view-slip and attack-in-sink checks passed. The margin is not touched. The runner records `mem_available_min_kb` and does not
  void a run on it; the read is judged from `run.json`, and the dated decision is the user's.
- An INVALID run stays INVALID. The re-run limits of the smoke, the halving, the ladder and the campaign are unchanged.

**Checks that still void a run.** Unchanged, among them the stall bounds (benign sink silence over 10 s; a generator still running
10 s after its end), the timer gate at the limit of `docs/TIMER_GATE_DEPARTURE_2026-12.md`, and the origin's self-check. The two
controls of block `b9001_a2` and two runs of the read above were voided by whole-guest stalls of 10 to 20 s; such a stall also voids
a halving step, which is then repeated within the rule's limit of 2.

**Data at the time.** No P1 outcome figure existed, and none had been read. P1 data existed only in the smoke blocks above
(`b9001_a2` and `b9002_a1` at 0 halvings, `b9001_a3` and `b9002_a2` at 1 halving). They had been read for: the validity of each run
and its reason; the least and first MemAvailable of each run; the loop gaps, timer probes, sink silences and attack presence in the
sink (validity figures); the kernel log for out-of-memory lines; and, for the 0-halving M_default_rules_C3b run of `b9001_a2`, the
count of events in its daemon's event log, 1 `start` and 49 `ban` (a count of events in a smoke, not a verdict figure). No Q, p95, dQ
or arm figure of P1 was printed or read, and no verdict rule was applied; a smoke judges nothing (`halving.frozen_with`). No halving
step, ladder run, point check or campaign block of P1 has run. P3's two smoke captures exist, with no fit on them; P4 is not affected.

**Decided by:** the user, on 2026-12-05: to halve for memory (about 14:27 UTC); after the read, the limit of 174 at 1 halving and the
seven points of this note (the option `--min-halvings`; no P1 step at 0 halvings; no further memory read; the confirmation read of
M_gru and its failure rule; the results path added at publication; the limit set by the read of 2026-12-05; the 49 ban events as a
count of events), at about 20:18 UTC; text approved on 2026-12-05 20:46 UTC.

**Effect on claims.** Every P1 reading (ladder statuses and knees, the point check, the campaign verdicts) and every P3 result that
uses P1's knees rests on a benign mix of at least 1 halving. The thesis labels them post hoc as to this departure and states the scope
"benign mix halved at least once, for memory: 74 of 138 benign addresses, 32 % of users behind pools; address limit 174, read on
M_default_rules_C3b in place of M_gru_C3b until the confirmation read is made".

**Commit:** this file and its pointer rows in the design notes were committed on 2026-12-05 at 20:45 UTC; `--min-halvings` in
`eval/p1_runner.py` and `eval/p1_analysis.py`, the field in `ml/p1_traffic.py` `next_step`, `ml/p1_address_limit.json` and their tests
follow in a separate commit of 2026-12-06, before any P1 step uses them.
