# P4b: the per-connection rule against Slowloris, with a repaired control (registration)

**Status (2026-12-22): approved by the author, committed before any P4b code and before any P4b run.** Later changes are dated rows of section 13; the text
above them is not edited.

P4b is a new study that follows P4 (`docs/P4_SLOW_DESIGN.md`). It was designed after P4 was closed and after the figures named in section 9
had been read, so it is **post hoc with respect to P4**. Its own rules are fixed here before any of its data exist. P4 stays closed as not
completed, and no figure of P4 is pooled with, or replaced by, a figure of P4b.

Where this note is silent, the registered text of P4 applies with all its dated re-registrations and the two departures in force
(`docs/TIMER_GATE_DEPARTURE_2026-12.md`, `docs/KEEPAWAKE_DEPARTURE_2026-12.md`).

## 1. The question

Does the per-connection rule (`slow_pc.py`) mitigate a Slowloris attack that keeps 6 connections per address, below the threshold of 8 of
the per-address rule, on a server with default limits, without banning legitimate addresses?

## 2. Why P4 could not be completed

P4 needs a control run without an attack in which at least 99 % of the judged requests meet their time limit. In the ladder of 2026-12-07 one
of six repeats had such a control. The seeds that failed were the same as on 2026-12-05
(`results/2026-12-07_p4-health-ladder-keepawake/README.md`). Two properties of the benign traffic explain it:

1. **Uploads held the application workers.** Profile R has 5 synchronous workers, and `/upload` was streamed to them
   (`proxy_request_buffering off`), so an upload over a slow link held a worker while its body arrived. In the seconds in which all 5
   workers were held, 94.0 % of the judged requests were late (3,064 of 3,260; same entry, "Diagnosis of the controls"). The seed decides how
   many of the 4 uploaders get a slow link.
2. **The 24-user CGNAT address was sometimes judged.** Only clients on the links `perfect` and `broadband` count towards Q. On seed 9102 this address had the link `broadband`
   and accounted for 133 of 158 late requests (2026-12-05) and 119 of 132 (2026-12-07). Without it, Q of the same two controls is
   99.51 % and 99.75 % instead of 98.12 % and 98.44 %.

**A re-run would not have helped.** It keeps its seed and therefore its traffic. By the way links are dealt, at most one of the 4 uploaders gets a slow
link in 33.3 % of seeds (exact count; 34.6 % in 4,000 draws on seeds that no registration names). The seeds whose workers were not starved are of this kind. If each block needs
that, all 10 evaluation blocks have it with a probability of about 2 in 100,000. The condition is read from six seeds and is an estimate. The evaluation seeds' own draws were
not inspected.

## 3. What P4b changes

| # | P4 | P4b | Reason |
|---|---|---|---|
| 1 | `/upload` streamed to the workers (`proxy_request_buffering off`) | buffered by nginx (its default) | Streaming was chosen for the slow-POST attack, which was cut before any data (2026-11-06T16:30Z). Slowloris exhausts nginx's 1,536 connection slots, not the workers |
| 2 | the two CGNAT addresses get a link by the seed | fixed links: 12 users on `mobile_3g`, 24 users on `mobile_bad` | P4 justifies these addresses by cellular networks (its section 8). These are the links they had on seed 9101, whose 6 controls were all healthy (99.46-99.82 %) |
| 3 | health step on seed 9101; halving of the browsers if unhealthy | health step on all 6 pilot seeds, no halving, **one attempt at the design** (section 6) | One seed did not speak for the others; halving does not act on the causes in section 2 |
| 4 | at most 20 address bans in any 60 s | **at most 500 in any 60 s** | section 4 |
| 5 | trial runs without an attack under enforcement | one trial run with the attack and enforcement | Enforcement has never met an attack |
| 6 | traffic stream `2026-10-p4r` | `2026-12-p4b` | New draws of addresses, links and schedules for every seed |

**Consequences of changes 1 and 2, stated with every result.**
- The server is profile R with buffered uploads. Results do not transfer to profile R with streaming.
- The users behind the two CGNAT addresses no longer count towards Q. A ban of either address still fails condition (c). The share of their requests that were
  answered is reported per arm and judges nothing.
- A slow uploader's connection is no longer cut after 30 s by a worker's timeout. It can last to the end of the run, which makes it a harder case for the
  rule: the connection is old, unanswered and still sending. Only its speed protects it, about 1,800 B/s against the grid's largest F of 1,024 B/s.

## 4. The rule's ban cap

The rule closes suspect connections and bans an address after K closes within 60 s. A cap of 20 bans per 60 s was frozen with the rule on 2026-10-30.
The attack uses 100 to 500 addresses for 210 s, and mitigation is judged from 90 s after its start. The first bans can come about 25 s after the start,
so the cap allows at most 40 bans in the first 90 s: 16 % of 250 addresses, 8 % of 500. Closing alone does not help much because the attacker opens the connection again.

A simulation shows the size of the effect. It runs the rule's own code (`slow_pc.Detector`) and the attack's own schedules against a model of
nginx's slots and its 60-s header timeout. Ranges are over 5 seeds that no registration names:

| Sources | T, F, K | Cap per 60 s | Addresses banned within 90 s | Slots held by the attack, mean of 90-210 s |
|---|---|---|---|---|
| 250 | no rule | - | 0 | 913-922 |
| 250 | 20, 16, 6 (strictest) | 20 | 20 | 863-874 |
| 250 | 20, 16, 6 | 500 | 38-53 | 654-728 |
| 250 | 5, 1024, 2 (fastest) | 20 | 22-28 | 814-819 |
| 250 | 5, 1024, 2 | 500 | 247-248 | 2-6 |
| 300 | no rule | - | 0 | 1,104-1,115 |
| 300 | 5, 1024, 2 | 20 | 22-28 | 1,017-1,026 |
| 300 | 5, 1024, 2 | 500 | 297-298 | 2-6 |

The model was compared with the published smoke runs of 2026-12-05 (`results/2026-12-05_p4-smoke/`, rule in shadow, 20, 16, 6). At 100 sources it gives 1,023 reopened
connections (measured 1,016), 823 decisions to close (817), 25 to ban (29) and a median of 424 slots (422). At 500 sources, where the server is
saturated, it does not match (3,077 reopened against 13,535), so no figure at 500 is used. **The model is confirmed at 100 sources only; the rows for 250 and 300
are indicative.** They also depend on the number of slots assumed for the attack (1,480): with 800 or 1,000, the strictest point at a cap of 500 leaves 433-505 slots instead of
654-728. The direction stays the same. The simulation has no network and no server time. It predicts neither harm nor Q.

**A higher cap is necessary, not sufficient.** At the strictest point even a cap of 500 leaves the attack most of its slots. The validation picks the
point that bans the most attackers in time among those that meet the false-alarm limits. If only strict points meet them, "harmful, not mitigated" remains likely.

**Decision:** P4b tests the rule with a cap of 500 bans per 60 s, the top of the attack ladder and the value of the rule's cap on closes per poll.
The deployed default stays 20. Everything else in the rule is unchanged: the five conditions, the three polls, the grid of T, F and K, the closing, the protection of addresses
with 3 or more User-Agent keys, and the ban time of 300 s.

**What this costs.** The cap limits the damage if the rule is wrong. With 500, a wrong decision could ban many legitimate addresses at once.
P4b measures that risk only for its own traffic, through the constraints of the validation and condition (c). A result with 500 says nothing about
the deployed default of 20.

## 5. What stays

- The attack: 6 connections per source, a header line every 10-40 s, port 80, levels 100, 175, 250, 300, 400 and 500 sources.
- The run: 30 s before the attack, 210 s of attack, 30 s after it.
- Seeds: pilot 9101-9106, validation 4001-4002, evaluation 3101-3110. P4 never ran the last two groups.
- Control health: Q(C) of at least 99 %, and at least 95 % in every route class with 20 or more judged requests.
- The ladder's reading, its seed map and its order rule; at most 2 re-runs of a repeat for an unhealthy control.
- The validation: the same grid, objective, constraints and tie-breaks.
- The campaign: 10 blocks of 6 runs (C, C', C_M, U, M_def, M_pc), at most 2 re-run blocks, 10 valid blocks needed.
- The verdict: harm, conditions (a), (b) and (c) and the five outcome names, exactly as in P4.
- The conditions: calibration record of 2026-11-16, 100-ms timer gate, keep-awake loops, and the speed probe within 10 % of the record at the start of every window.

## 6. Phases and stop rules

A run that fails its own checks is invalid whatever it shows, and is kept and reported.

| Phase | Runs | Goes on if | Otherwise |
|---|---|---|---|
| 1. Trial, seed 9101 | C (rule in shadow); C_M (enforcing); U with 500 sources (shadow); M_pc with 250 sources (enforcing); thresholds 20, 16, 6 | all four runs valid, and M_pc shows both signs of enforcement (below) | one correction and one repeat (below); then "not completed: enforcement" |
| 2. Health, seeds 9101-9106 in ascending order | C and C' on each, once | all 12 controls valid and healthy | **P4b ends at the first unhealthy control**: "not completed: control health" |
| 3. Ladder | C and U, 2 repeats a level; 100, 175 and 250 always, a higher level only if every lower one has 2 sound repeats and none is a knee | a knee: the lowest level that harms in 2 of 2 repeats | no knee up to the reachable top is the result: "did not harm profile R with buffered uploads up to N sources". A repeat without a healthy control after 2 re-runs: "not completed: control health" |
| 4. Validation, seeds 4001-4002 | C and U at the knee, rule in shadow | a point (T, F, K) meets the constraints | no point is the result: "the rule does not fit its false-alarm limits" |
| 5. Campaign, seeds 3101-3110 | 6 runs a block | - | one of the five outcome names |

- **Signs of enforcement in phase 1.** (i) At least one attack connection for which the rule logged an enforced `slow_pc_close` is absent from the next recorded poll. (ii) At least one
  attack address has an enforced ban by the engine `l4_slowconn_pc`. Both are read by `eval/p4_smoke.py` from the run's own record. The trial reads no harm and no Q. Legitimate
  addresses banned in it are listed and judge nothing.
- **Correction in phase 1.** Only a defect in the code may be corrected, one that made a run invalid or a sign of enforcement missing. The traffic, the server's files, the rule's conditions, the
  thresholds and the cap may not change. The correction is described here with its date before the repeat. There is one repeat.
- **Is 500 reachable?** P4's rule of 2026-11-07T08:33Z (5): not reachable if a launch is more than 10 s late, if fewer than 900 connections open, or if the kernel log shows
  an out-of-memory event during the run. Then the ladder's top is 400, and 500 is reported as "not reachable", never as harmless.
- **Unhealthy means unhealthy.** P4 let a control with a server-side Q of at least 99 % wait for a decision. In P4b it ends the study like any other unhealthy control. A valid, healthy
  control is never repeated.
- **Invalid runs.** In phases 2 to 4 a block with an invalid run is repeated at most twice. If a run is still invalid: "not completed: invalid runs". The campaign keeps P4's rule (2 re-run blocks).
- **One design.** Once phase 2 has started, neither the traffic, the server, the rule nor its cap changes. If P4b ends early, no further version is made within this thesis.
- **Time** (Europe/Warsaw). No step of phase 2 starts after the end of 26 December 2026. The campaign's first block does not start after the end of 28 December 2026. If a phase then
  cannot go on, P4b ends as "not completed: time". A step that has started is finished, and so is a campaign.

## 7. What each result will mean

| Result | Statement it supports |
|---|---|
| mitigated | On profile R with buffered uploads, at the tested level, with a cap of 500 bans per 60 s: (a) Q returned to 0.99 of the control's within 90 s in at least 9 of 10 blocks, (b) from then to the attack's end Q was at least 0.99 of C_M's level over the same time, on average and in at least 9 of 10 blocks, and (c) no legitimate address was banned in any M_pc run, and no CGNAT or browser address in any C_M run |
| mitigated with collateral | (a) and (b) hold, (c) does not |
| harmful, not mitigated | The attack harmed the server, and (a) or (b) does not hold |
| not harmful | The campaign did not confirm the harm seen in the ladder |
| invalid | Fewer than 10 valid blocks; no statement about the rule |
| ended before the campaign | The reason named in section 6; no statement about mitigation |

No outcome is expected in advance. Two known effects can prevent "mitigated". nginx cuts an unfinished header after about 60 s, close to the time the
rule itself needs. And another rule of the daemon, `l4_lowsyn`, banned 4 legitimate addresses, two of them CGNAT, in the smoke run
with 500 sources on 2026-12-05. That rule is not changed, and such a ban fails condition (c).

## 8. Reported, never judged

Worker timeouts per run; answered requests of the two CGNAT addresses per arm; bans per rule and role; connections closed per role; bans held back by the
cap; the cost of nginx's limits (C_M against C); the comparison with M_def; speed probes, timer probes and stall readings; every invalid run with its reason.

## 9. Data already seen

- All controls of P4: Q, class shares and the diagnosis of section 2.
- The attack runs of the ladder of 2026-12-07: Q of the six runs (99.02, 97.31, 76.65, 78.55, 72.22 and 64.20 %, in the order 100, 100, 175, 175, 250, 250 sources) and one harm figure (0.0759 at
  100 sources, floor 1.0). The six values can be recomputed from the published entry with `run_record` of `eval/p4_runner.py`.
- The smoke runs of 2026-12-05: connection counts, slot use, and the rule's decisions in shadow, none of them carried out (817 closes and 29 bans at 100 sources; 2,428 and 16 at 500).
- The simulation of section 4.

Changes 1 to 3 come from the controls. Change 4 comes from the rule's constants and the simulation. The attack runs' figures were known when these changes were chosen
and were not used to choose them. No run with enforcement against an attack exists.

## 10. Implementation

**New files**, so that files whose sha256 published results record stay as they are:
- `nginx_profile_rb.conf` and `nginx_profile_rb_limits.conf`: profile R and its variant with limits, without the streaming line;
- `ml/p4b_traffic.py`: P4's plan with changes 2 and 6, built on a private copy of `ml/p4_traffic.py`, so that P4's own plans do not change. It also holds the constants of
  section 6 (health seeds, limits on repeats, dates) and the cap;
- `eval/p4b_basis.py`: recomputes the figures of sections 2, 4 and 9.

**Changed files.** Without the option that names the study, each behaves as before:
- `eval/p4_runner.py`: the study's files and traffic, health steps on all pilot seeds, a smoke run that enforces against an attack, the cap for every daemon it starts;
- `eval/p4_health.py`, `eval/p4_ladder.py`, `eval/p4_outcome.py`: the study's rules and names;
- `eval/p4_validation.py`: the replay uses the study's cap;
- `eval/p4_smoke.py`: the two signs of enforcement;
- `control_plane.py`: the variable `SLOW_PC_MAX_BANS_PER_MIN` (default 20), recorded in the daemon's start event. Its sha256 is recorded in published results, so this edit needs the
  author's separate permission. `slow_pc.py` is not edited.

The tests of these files, `docs/EVALUATION.md` and `docs/GUIDE.md` are updated with them. Every block records the study's name, the cap and the sha256 of the files it used. A root holds one
study, and the readers refuse a mixture.

## 11. VM time

| Phase | Hours |
|---|---|
| Speed probes | 0.5-0.6 |
| 1. Trial | 0.9 |
| 2. Health | 1.8 |
| 3. Ladder (6-12 blocks) | 1.8-3.6 |
| 4. Validation | 0.6 |
| 5. Campaign, with up to 2 re-run blocks | 6.3-7.6 |
| **Total** | **about 12-15** |

An estimate from the runs of 2026-12-05 and 2026-12-07: about 5 min a run, 3 min before a block, 5 min between steps, 3 to 4 windows with a speed probe of 9 min each. Not included:
a repeated trial (0.9 h) and repeats in phases 2 to 4 (0.3 h each).

**Known risk.** Six healthy pilot seeds do not prove that ten evaluation seeds are healthy. A re-run keeps its seed, so one seed that is always unhealthy leaves 9 valid blocks and the outcome
"invalid". Changes 1 and 2 remove the two known causes, but this can only be seen in the campaign itself.

## 12. Approval

Approved by the author on 2026-12-22 at 16:53 UTC, with a ban cap of 500 per 60 s.

## 13. Dated changes

| Date (UTC) | Change | Reason | Data that existed |
|---|---|---|---|
| 2026-12-22 (1) | **Correction of a figure.** Section 4, slots left to the attack at the strictest point with a cap of 500, if 800 or 1,000 slots are assumed: 382-493 at 250 sources, not 433-505 | The figure given was that of one seed, not of five (`eval/p4b_basis.py simulation`) | no P4b run; no rule uses the figure |
| 2026-12-22 (2) | **Sign (i) of enforcement (section 6) is made stricter.** It holds if, among the attack connections that the rule closed at an age of at most 50 s, at least half are absent from the next recorded poll. If there is no such close, the sign is missing | As written, the sign can hold when the rule closes nothing, because nginx itself cuts an unfinished header after 60 s. In the smoke runs of 2026-12-05, where the rule only recorded its decisions, 31 of 817 and 98 of 2,428 such connections were absent from the next poll. Up to an age of 50 s they were 1 of 513 and 4 of 1,482 | no P4b run; the two published smoke runs |
| 2026-12-22 (3) | **The trial run with 500 sources may be invalid for one reason.** If it is invalid only because a launch was more than 10 s late or fewer than 900 connections opened, it is not repeated: 500 is "not reachable", the ladder's top is 400, and phase 1 needs the other three runs to be valid | Section 6 asks for four valid runs, and the runner marks exactly these two cases as invalid. The rule for "not reachable" could then never be used | no P4b run |
| 2026-12-22 (4) | **Disclosure.** A check of the code printed, for the seeds 4001 and 3101, how many legitimate clients of each kind had each link. It printed no addresses and no schedules, and no run was made. No rule was changed because of it | Section 2 says that the draws of the evaluation seeds were not inspected. That was true when the text was approved | counts of links for two seeds |
| 2026-12-24 (5), POST HOC | **A validation run that the reader has to refuse is invalid.** If the daemon banned an address that is not an attacker's in a validation run, the run is invalid, for the runner as for the reader. Its block is repeated like any block with an invalid run (section 6): on its own seed, at most twice, then "not completed: invalid runs". This holds for the attack run of seed 4001 of 2026-12-24 (attempt 1), which is kept and reported with its reason. Seed 4002 has no such run and is not repeated. The traffic, the server, the rule, its cap, the grid, the limits and the campaign do not change. In the campaign a ban of a legitimate address, by whichever rule of the daemon, still counts against condition (c) | The reader refuses such a record since 2026-10-31, because the connections of the banned address would go unjudged. The runner counted the run as valid and therefore allows no repeat. The validation could be neither read nor repeated, and section 6 names no result for that. P4 registered the same step for the other record that the reader refuses, one without a connection of a legitimate role: it is invalid and can be repeated (2026-11-03T15:01Z (2)) | The four validation runs (seeds 4001 and 4002). The reader stopped at the refusal and wrote no record: no count at any point of the grid was made or read. The event logs were read: in the attack run of seed 4001 the rule `l4_lowsyn` banned one legitimate address (`api_bulk`); the per-connection rule, which only recorded, decided against attack addresses only, at the thresholds the daemon ran with. No campaign run |
| 2026-12-25 (6), POST HOC | **The campaign of 2026-12-25 is invalid, and it is repeated once, in full.** It is kept and reported as invalid. The repeat runs the same ten seeds (3101 to 3110) in a run directory of its own, with the same traffic, server, rule, cap, level, thresholds, order of runs, validity checks and limits: 10 valid blocks needed, at most 2 re-run blocks, the first block not after the end of 28 December 2026. For this repeat only, the sentence "no further version is made within this thesis" (section 6) does not apply. If the repeat is invalid too, P4b ends as invalid and there is no third campaign. Two faults of the test equipment are corrected first. **(a)** The runner starts the attack generators with a limit of 65,536 open files instead of the 1,024 inherited from the terminal. The generator and its schedules do not change. **(b)** If the web server refuses its calibration record when it starts, which is before any traffic, the runner waits 5 minutes and starts it again, at most three starts in all; each refusal is recorded. The limit of 25 % on the server's speed does not change. Before the repeat, one run with the rule enforcing at the chosen thresholds is made on the trial seed 9101, and only its validity is read | In all three runs with the rule enforcing that reached the attack, the check "the attack could not open connections on this machine" failed, with 434 to 437 errors, 107 to 111 in each of the four attack processes. The generator keeps the socket of a failed connection open for a while, so a process whose addresses are banned runs into its limit of open files; from then on its other addresses cannot reconnect either, and the attack is weaker than registered. The check was right to refuse these runs. The trial did not show it, because it ran at K = 6. The kind of error is not in the record; the cause is inferred from the equal counts and from a test of the generator's function. Four runs of blocks 3101 (attempts 2 and 3) had no web server, because the machine was 25 to 49 % slower than its record at that moment | Four attempts at two blocks (3101 three times, 3102 once), none complete, and one block (3103) cut off in its first run when the virtual machine went down without a shutdown at 13:47 UTC. Read: which runs are valid and why not, the counts of local errors, the web server's start-up logs, the system journal. No harm, mitigation or ban figure was read. That the errors appear only with the rule enforcing implies that it banned addresses |

Rows (1) to (4) were approved by the author on 2026-12-22 at 18:11 UTC, before any P4b run.

Row (5) was approved by the author on 2026-12-24 at 23:53 UTC, after the four validation runs and before any repeat.

Row (6) was approved by the author on 2026-12-25 at 13:53 UTC, after the invalid campaign and before any run of the repeat.

## 14. As run and outcome

Sections 1 to 13 are the registration and are not changed by this section. It records, as of 2026-12-27, what ran and what the registered readers gave. The sources are
the three entries [`2026-12-25_p4b-trial-health-ladder-validation`](../results/2026-12-25_p4b-trial-health-ladder-validation/),
[`2026-12-25_p4b-campaign-invalid`](../results/2026-12-25_p4b-campaign-invalid/) and
[`2026-12-26_p4b-campaign-repeat`](../results/2026-12-26_p4b-campaign-repeat/) (their `README.md` files, and `reading/outcome.json` and `reading/report.txt` of the repeat).

**P4 and P4b in the thesis.** The thesis describes P4 and its revised plan P4b as one experiment, P4, and reports the outcome below as its result. P4 in its first
version (`docs/P4_SLOW_DESIGN.md`) gave no reading: it was closed as not completed on 2026-12-07 and no outcome of its own exists. The statements of sections 1 to 13 and of
`docs/P4_SLOW_DESIGN.md` about the two versions are historical and stay as written, and no figure of the first version is pooled with a figure of this one.

### Phases 1 to 4 (22-25 December 2026)

The four phases ran under the timer gate at 100 ms and the keep-awake loops, from clean checkouts, on the frozen calibration record of 2026-11-16; the one departure among them is row (5) of section 13 (validation).

| Phase | Result |
|---|---|
| 1. Trial, seed 9101 | 4 runs, all valid; both signs of enforcement hold (sign (i): 1,438 of 1,438 attack connections closed at an age of at most 50 s are gone at the next poll; sign (ii): 106 attack addresses banned by `l4_slowconn_pc`, no legitimate address banned or closed); the run with 500 sources is reachable (3,000 of 3,000 connections opened) |
| 2. Health, seeds 9101-9106 | passed at 0 halvings: 12 of 12 controls valid and healthy (lowest Q of a control 99.54 %) |
| 3. Ladder, 100 / 175 / 250 sources | knee at 250 sources (the only passing level); levels 300, 400 and 500 did not run, as the rule stops at the first knee |
| 4. Validation, seeds 4001-4002 | a replay of recorded polls, nothing enforced: all 64 grid points within the false-alarm limits; chosen: T = 20 s, F = 16 B/s, K = 2 (489 of 500 attack addresses banned within 90 s of their first connection). The first attempt of seed 4001 is invalid by row (5) of section 13 (the daemon's rule `l4_lowsyn` banned a legitimate address) and was repeated on its own seed |

### The first campaign (2026-12-25): invalid

Commit `4d588611b4ed1dbae7b8ef89978c28655e7eb68e`. It ran 25 runs; 7 were invalid and one block was cut off, and no block reached the validity the verdict requires. It is kept as
it ended and read for no outcome. The reasons recorded by the runs' own checks: in three enforcing runs the attack could not open connections on the machine (434 to 437
local errors, inferred to come from the generator's limit of 1,024 open files); in four runs the web server refused its calibration record at start-up because the machine was 25 to 49 % slower than the record;
and the virtual machine went down without a shutdown during block 3103 (cause unknown). The two re-run blocks were used up by block 3101.

### The repeat (2026-12-25 to 2026-12-26)

Row (6) of section 13 (POST HOC, approved on 2026-12-25 at 13:53 UTC, before any run of the repeat) repeats the campaign once, in full, on the same ten seeds (3101-3110), with the
attack generators started with a limit of 65,536 open files and with a wait of 5 minutes and a new start (at most three starts) when the web server refuses its record before any traffic. Commit
`2e9fed007f7f4dffe6b7b644058d664f780611a8`. There is no third campaign.

Validity: 60 runs (10 blocks of 6, attempt 1 each), 59 valid, 1 invalid (M_def of block 3110: a legitimate `tpcw_browsing` client still running 10 s after the run's end). 10 of 10 blocks
are valid for the verdict, no block was re-run and every control was healthy.

### Outcome

Read by the registered rule of section 7 (`eval/p4_outcome.py`): **mitigated with collateral**, with this scope: profile R with buffered uploads, 250 Slowloris sources, a cap of 500 address bans in
any 60 s, thresholds 20 s / 16 B/s / 2, 10 of 10 valid blocks, one host, a POST HOC repeat of an invalid campaign.

| Condition | Result (`reading/outcome.json`) |
|---|---|
| The attack harms the unprotected server | yes, in 10 of 10 blocks: Q(C) - Q(U) 20.66 percentage points on average, 95 % interval 17.05 to 24.27 |
| (a) recovery | met: Q was back at 0.99 of the control's 37 to 54 s after the attack's start in 10 of 10 blocks (limit 90 s) |
| (b) level of Q | met |
| (c) no collateral | **not met**: two legitimate addresses were banned, both by the rule `l4_lowsyn`, not by the per-connection rule: 10.0.21.12 (`crawler_polite`) in the M_pc run of block 3108 and the CGNAT address 10.0.31.130 in the C_M run of block 3109, a run without an attack |

The per-connection rule `l4_slowconn_pc` banned all 250 attack addresses in each of the 10 M_pc runs, banned no legitimate address and closed no legitimate connection
(`mitigation.benign_closed` 0; `reading/report.txt`). The collateral is therefore not attributed to it. The tool prints "M7: not supported" for this scope
(`docs/THESIS_CLAIMS.md`, claim M7).

### What has no reading

* The comparison of M_pc with M_def: 9 valid blocks of the 10 needed (`vs_m_def`, "too few blocks (9 < 10)"), because the M_def run of block 3110 is invalid. M_pc is not read as better or worse than M_def.
* Other families, other levels (the ladder's levels 300 to 500), other caps, and any host other than the one of the calibration record.
* The figures that section 8 reports and never judges (`reading/report.txt`).

### Caveats stated in the entries

* **Block 3102 (2026-12-25, 21:10-21:43 UTC).** The power supply as the virtual machine sees it was read every 20 s and was off mains at least once during the step; the time and the length were not recorded, and it was on
  mains again at 21:43:36 UTC. All 6 runs of the block are valid by their own checks. By approving the continuation of the campaign on 2026-12-26 at 14:30 UTC, before any harm, mitigation or ban figure had been read, the author decided that
  the block counts as the registered checks judge it. The measurement is valid only on a plugged-in laptop host (`docs/GUIDE.md` section 2.2); the block is neither excluded nor changed.
* **Three refused web-server starts**, each before any traffic and followed by a start after the 5-minute wait: block 3103 arm C', block 3108 arm C_M and block 3109 arm C_M. The three runs are valid.
* **Speed probes that did not hold.** A window of runs starts only after a speed probe of the web server's routes within 10 % of the record. In phases 1 to 4, 11 of 15 probes did not hold, and one of the two probes
  recorded on the day of the first campaign (second pair +10.4 %); no run followed a probe that did not hold. Both probes of the repeat held.
* The thresholds were chosen on two validation seeds and one traffic plan; the knee, the validation and the campaign ran on one host.
* An independent reading of the raw records with a separate script gave the same outcome and the same Q for all 60 runs.
