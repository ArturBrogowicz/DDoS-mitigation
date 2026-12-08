# Departure: the benign mix of P3's evaluation and pilot plans is thinned to 70 %, for memory, so that no plan peaks above 160 concurrent generators (2026-12-08 10:08 UTC, POST HOC, before any dataset capture of P3)

**Rule affected.**
- `ml/l7_pools.py` `POPULATIONS["l7v2"]["benign"]` and `ml/p3_prereg.json` `volume` / `pool`: the benign mix of every plan is the full list of specs (tpcw_browsing 52, search_user 20, exporter 5, the two CGNAT pools and the single-entity kinds, and, in evaluation and pilot plans only, the held-out tpcw_shopping 10, zipf_browser 10, flash_crowd 30 and api_bulk 1: 87 benign entities in a training or validation plan, 138 in an evaluation or pilot plan). The benign entities arrive uniformly over the span and stay to the capture's end (`ml/l7v2_prereg.json` `arrivals`). `pool.address_limit` is 300; `volume.benign_users_min` is 120.
- `docs/P3_DATASET_DESIGN.md` section 8, item 3: the generators, the benign mix and the class parameters are frozen before the first training capture. This departure is made before it.
- `ml/p3_prereg.json` and `ml/l7v2_prereg.json` are frozen and are not edited by this departure; the new quantity lives in a new decision file, `ml/p3_memory_cap.json`, as P1's address limit lives in `ml/p1_address_limit.json`.
- Nothing in these files limits the number of generators alive at one time. The only count limit is the 300 of `pool.address_limit`, a count of aliases (`docs/P1_MEMORY_DEPARTURE_2026-12.md`, "Why").

**Change.** From this date a P3 plan is built with one more step, after the addresses are drawn and before the namespaces are laid out:

1. A plan of role `eval` or `pilot` keeps, of every benign spec of count above 1, the first `max(1, floor(count x 70 / 100))` entities of the spec's list, and drops the others. A spec of count 1 is never removed. Plans of role `train` and `val` keep the full mix (the factor is 100).
2. The factor is one integer percent, `keep_percent` 70, for the roles listed in `roles` (`eval`, `pilot`), in the new decision file `ml/p3_memory_cap.json` (content below). The planner reads that file; the roles `train` and `val` are not in it and are refused if they were added. Until the file exists, and for every role it does not list, the plan is the full plan. The rule has no seed in it. It is the same step as P1's benign halving (`ml/p1_prereg.json` `halved`, `never_removed`, `entity_stability`), with a factor of 70 % in place of a power of two.
3. A kept entity keeps its index, sub-seed, address, namespace, network profile, parameters and schedule; a thinned plan is the full plan without the dropped benign entities. Every attack entity, the attack addresses, the donors of the M3 reusers, the phases, the sizing (`ml/p3_sizing_prereg.json`) and the intensity multipliers (`volume.phase_intensity_multipliers`) are unchanged. The arrival and lifetime laws of `ml/l7v2_prereg.json` are unchanged, and each kept entity's draw is the draw it had in the full plan, so the shape of the laws is kept.
4. The plan marks the step, as it marks a family sized at its top tested level (`no_knee`): a plan whose role is listed carries `timeline.benign_cap` = `{"applied": true, "keep_percent": 70, "cap": 160, "file_sha256": <of ml/p3_memory_cap.json>, "dropped": [<entity indices>]}`; the capture's manifest keeps the plan's `timeline`, so the mark is in every evaluation and pilot manifest, and the file is one of the capture's pinned inputs (`ml/capture_l7.py` `P3_INPUTS`). A training or validation plan carries no such key, which is why it stays byte-identical.

`ml/p3_memory_cap.json` (new; modelled on `ml/p1_address_limit.json`):

```
{
 "keep_percent": 70,
 "roles": ["eval", "pilot"],
 "cap": 160,
 "rule": "of every benign spec of count above 1 a plan of a listed role keeps the first max(1, count * keep_percent // 100) entities; a spec of count 1 stays; nothing else of the plan changes",
 "decision": "decision of 2026-12-08 09:30 UTC on the memory smoke of the same day: no P3 plan peaks above 160 concurrent generators; keep_percent is the largest value in steps of 5 at which every evaluation and pilot plan peaks at 160 or fewer",
 "approved": "text of the departure note approved 2026-12-08 10:08 UTC",
 "note": "docs/P3_MEMORY_CAP_DEPARTURE_2026-12.md",
 "margin_mb": 1024,
 "reads": [
  {"run": "memory smoke, pilot seed 9201, uncapped, server configuration A", "peak_generators": 190, "least_mem_available_kb": 274516, "oom_lines": 0, "read": "below the margin"}
 ],
 "peaks": {"keep_percent_75": 164, "keep_percent_70": 159, "keep_percent_65": 151},
 "confirmation": "before the first dataset capture, one memory smoke of the capped pilot plan of seed 9202 (server configuration B, 150 generators at the peak), read by: no out-of-memory line in the kernel log, 'capture OK', and the least MemAvailable at or above 1,450 MiB (1,024 MiB + (159 - 150) x 47 MiB, rounded up to 50 MiB); a read that fails stops the dataset captures, and keep_percent is lowered by a new dated decision in this file"
}
```

| spec (count) | kept at 70 % |
|---|---|
| tpcw_browsing (52) | 36 |
| search_user (20) | 14 |
| exporter (5) | 3 |
| tpcw_shopping (10, held out) | 7 |
| zipf_browser (10, held out) | 7 |
| flash_crowd (30, held out) | 21 |
| both CGNAT pools, crawler_polite, the seven single-entity kinds, api_bulk (count 1 each) | 1 each, unchanged |

| plans | entities | benign entities | attack entities | addresses | benign users | peak concurrent generators |
|---|---|---|---|---|---|---|
| training 1001-1004, validation 2001-2004 (unchanged) | 247 | 87 | 160 | 247 | 124-130 | 137-155 |
| evaluation 3201-3210 and pilot 9201, 9202, before | 348 | 138 | 210 | 298 | 175-181 | 184-198 |
| evaluation 3201-3210 and pilot 9201, 9202, after | 309 | 99 | 210 | 259 | 136-142 | 145-159 |

The factor is the largest in steps of 5 % at which every evaluation and pilot plan peaks at 160 or fewer: at 75 % the largest peak is 164 (seed 3204), at 70 % it is 159 (seed 3204, at 928 s). The evaluation extension seeds of `ml/p3_prereg.json` `eval_extension` (3211 and above) are planned with the same factor, as they have the role `eval`.

What stays unchanged: the seeds, the order and the durations of the captures, the 2-by-8 and 4-by-4 server configurations, the attack classes and their counts (C2 50, C3a 50, C3b@M2 50, C3b@M1 10, C3b@M3 50), the knees and the capture levels taken from P1, `volume.benign_users_min` (120; the thinned plans have 136-142 benign users), `pool.address_limit` (300; the thinned plans have 259 addresses), the verdict and fit rules, and every P3 analysis rule.

**Why.**
- P3 has no memory rule; its capture tool has no memory guard and does not notice a generator killed by the kernel (`ml/capture_l7.py` prints "capture OK" and exits 0). The guest has 7,422 MiB and no swap.
- P1 measured: at 154 addresses the least MemAvailable was 1,636 MiB on the valid run M_default_rules_C3b (the U_C3b run of the same block, 1,870 MiB, is INVALID), at 174 addresses 1,932 MiB on the valid run U_C2 (passed), at 204 addresses 634 MiB on the valid run U_C3b (below the 1,024 MiB margin; the INVALID run M_default_rules_C3b reached 378 MiB); at 0 halvings the kernel killed a process at 268 addresses (`docs/P1_MEMORY_DEPARTURE_2026-12.md`).
- The planner's own plans peak at 137 to 155 concurrent generators (training, validation), 184 to 198 (evaluation) and 191 and 189 (pilot), counted from the entities' start and stop times.
- A memory smoke of 2026-12-08 (a check of the guest's memory, not a P3 capture and not part of the dataset): pilot seed 9201, server configuration A, with the keep-awake loops, 348 entities, 298 addresses, 190 generators alive at the least. No out-of-memory line; the capture ended "capture OK". The least MemAvailable of the 1 Hz record was 274,516 kB (268 MiB), at 955.6 s, below 1,048,576 kB; MemAvailable was below 1,024 MiB at 305 of 1,128 samples (first at 717 s, with 175 generators alive). Its sampler record, step log and manifest are archived.
- The estimate (a fit on that one capture, not a result): MemAvailable against the generators alive gave 32,729 to 47,925 kB per generator (P1: 25,275 to 28,872 kB), with residuals of about plus or minus 0.5 GiB (-491 to +539 MiB in the fit on all samples). The largest count with a least MemAvailable of at least 1,024 MiB is 167 to 176 generators; allowing each fit's worst negative residual, 159 to 165. At the evaluation plans' 184 to 198 the same fits give a least of about -261 to 777 MiB (-0.25 to 0.76 GiB); a negative value means memory exhausted.
- Why 160: it is the author's choice, at the lower edge of the worst-residual range (159.2 in the fit on all samples) and below the central range. At the thinned plans' peak of 159 the fits give an estimated least of 1,315 to 1,576 MiB (1.28 to 1.54 GiB); with each fit's worst negative residual 1,031 to 1,295 MiB (1.01 to 1.26 GiB). The margin is small: the cap is not a guarantee, which the repeat smoke below tests.
- Why the benign mix and not the attack: the attack classes, their counts, the sizing and the multipliers are the registered object of P3's evaluation; benign entities make up 128 to 133 of the generators alive at an evaluation peak (the attack 55 to 65), and the benign mix has the precedent of P1's halving. Thinning by a uniform factor leaves every attack entity and every kept benign entity as planned.

**Data at the time.** No dataset capture of P3 exists, and no fit, learning curve, selection or analysis of P3 has been made. Two smoke captures of 2026-12-04 and 2026-12-05 (seeds 9201 and 9202, the smoke population `smoke-v1`, 39 entities, without the keep-awake loops) are in the dataset store and have no memory record; the memory smoke of 2026-12-08 above exists. What was read: the memory record and kernel log of that smoke, the entity schedules of its manifest, and the planner's own plans of all 20 registered seeds (including the evaluation seeds 3201-3210), only to count entities, addresses and concurrent generators. No P3 outcome figure was printed or read.

**Repeat memory smoke.** Before any dataset capture one capture of the thinned pilot plan of seed 9202 runs, with the keep-awake loops and the 1 Hz MemAvailable record, into a store outside the dataset store. Seed 9202 is an even seed, so it runs the server configuration B (4 workers by 4 threads) of the largest thinned evaluation plan (seed 3204, peak 159), and B has not been measured; the plan has 259 addresses and its peak is 150 generators.
- Acceptance (a check of the guest's memory and not a P3 rule; it is written into `confirmation` of `ml/p3_memory_cap.json`): no out-of-memory line in the kernel log, "capture OK", and the least MemAvailable at or above **1,450 MiB**.
- Derivation: the smoke's plan peaks 9 generators below the largest thinned plan (159 - 150), so its least is raised by what 9 more generators cost. At the estimate's upper slope, 46.8 MiB per generator (47,925 kB, the fit over 540 s to the least, which is the steepest of the four fits), that is 9 x 47 = 423 MiB; 1,024 + 423 = 1,447 MiB, rounded up to the next 50 MiB: 1,450 MiB (1,484,800 kB). A least of 1,450 MiB or more at 150 generators gives, on that slope, at least 1,024 MiB at 159.
- If it fails (no capture, an out-of-memory line, or a least below 1,450 MiB), no dataset capture runs. The next step is a new dated decision in `ml/p3_memory_cap.json` with a lower `keep_percent` (for example 65, whose evaluation and pilot plans peak at 137 to 151), another smoke, and the same acceptance with the cap's figures. A pass is not a guarantee for the 18 captures: it is the first measurement at this size.

**Commit pin.** The change is a change of code (`ml/l7_pools.py`, `ml/capture_l7.py` `P3_INPUTS`) and a new decision file (`ml/p3_memory_cap.json`); `ml/p3_prereg.json` is not edited. Every dataset capture runs at the one commit that holds them, so that rule 7 of `ml/l7_disjoint.py` (one generator commit per dataset version) holds; the pilot role is outside that rule's splits. No capture of any split runs at an earlier commit.

**Decided by:** the author, on 2026-12-08 at 09:30 UTC (the cap of 160 concurrent generators); text approved on 2026-12-08 at 10:08 UTC.

**Effect on claims.** Every P3 figure (the learning curves, the selection, the operating points and the evaluation recall) rests on evaluation captures whose benign mix is thinned to 70 %: 99 benign entities (of 138), 136 to 142 benign users, the same attack. The training and validation captures carry the full mix (87 benign entities). The thesis labels the evaluation as post hoc as to this departure and states the scope "evaluation at a benign load reduced to 70 % for memory, peak at most 160 concurrent generators". The training-to-evaluation difference in the benign mix is a stated limit of every claim that compares them.
- The held-out flash crowd falls from 30 to 21 devices in every evaluation and pilot plan (the held-out Shopping mix and Zipf browser from 10 to 7 entities each; api_bulk stays at 1). Every held-out benign kind stays present, which rule 9 of `ml/l7_disjoint.py` needs.
- No registered P3 rule counts or thresholds that group. `ml/p3_prereg.json` has no entry for the flash crowd (no match); `ml/l7_disjoint.py` rule 9 and the held-out lists name kinds, not counts. Two places carry the number 30 and are not changed: `ml/l7v2_prereg.json` line 55, `benign_kinds.flash_crowd.users` = 30 (a registered group size, which no code reads: the planner's own count is `ml/l7_pools.py` line 201, `"flash_crowd", "count": 30`, and `ml/l7_benign.py` lines 416-420 read only `arrive_within_s`), and `docs/L7V2_DESIGN.md` line 283 ("a flash crowd of 30 users (held out)"). The thesis states that the evaluation's crowd has 21 devices where the registration says 30, with this departure as the reason. P1's halved mixes already run the group at 15 devices (1 halving, `count >> halvings`, line 22) and 7 (the floor of 2 halvings, line 27) in `ml/p1_prereg.json`.

**Commit:** this file and its row in `docs/P3_DATASET_DESIGN.md` section 13; the code, `ml/p3_memory_cap.json` and the tests in a separate commit, before any capture uses them.

---

**Addendum (2026-12-08 11:42 UTC, before any dataset capture of P3; text approved by the author on 2026-12-08 at 11:42 UTC).**
Two consequences of rules 1 and 3 that the text above leaves implicit:
- The step thins the population `l7v2` (the registered mix, `ml/l7_pools.py` `POPULATIONS["l7v2"]`). The smoke population
  `smoke-v1` is not thinned, so the plans of the smoke captures of 2026-12-04 and 2026-12-05 are unchanged
  (`tests/test_p3_memory_cap.py`, `test_the_smoke_population_is_not_thinned`).
- A kept entity keeps the network profile it drew in the full plan (rule 3), where the 138 benign entities are spread over the
  four profiles, 34 or 35 to a profile. A capped plan therefore does not hold its 99 benign entities balanced within one: in the
  ten evaluation plans a profile holds 21 to 29 of them, in the pilot plans 20 to 32 (seed 9201) and 22 to 27 (seed 9202). The
  attack entities and their profiles are those of the full plan. Section 4.2 of `docs/P3_DATASET_DESIGN.md` ("the draw is
  balanced within each role") describes the draw; in evaluation and pilot plans the thinning after the draw leaves the benign
  role unbalanced as stated here. Training and validation plans are not changed by the cap. The figures are the planner's
  (`ml/capture_l7.py --plan --population l7v2` at the commit of the cap).
