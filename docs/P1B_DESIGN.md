# P1b: rules against a learned model for attack class C2, at a false-alarm limit of 5 % (registration)

**Status (2026-12-28): approved by the author, committed before any P1b code and before any P1b run.** Later changes are dated rows of section 12; the text
above them is not edited.

P1b repeats the campaign of experiment P1 (`docs/L7V2_DESIGN.md`) for attack class C2. It was designed after the campaign of 2026-12-11 had ended without a verdict
and after the figures named in section 9 had been read, so it is **post hoc with respect to P1**. Its rules are fixed here before any of its data exist. The
campaign of 2026-12-11 stays INVALID, and none of its blocks is pooled with, or replaced by, a block of P1b.

Where this note is silent, the registered rules of P1 apply unchanged: `ml/p1_prereg.json` to `ml/p1_prereg_5.json`, `ml/l7v2_verdict_prereg_v4.json`,
`ml/l7v2_rules_prereg_v3.json` and `ml/p1_address_limit.json`, with every departure in force for P1: `docs/TIMER_GATE_DEPARTURE_2026-12.md`,
`docs/KEEPAWAKE_DEPARTURE_2026-12.md`, `docs/P1_MEMORY_DEPARTURE_2026-12.md`, `docs/P1_SERVER_HEALTH_DEPARTURE_2026-12.md`,
`docs/P1_POINT_CONTROLS_DEPARTURE_2026-12.md` and `docs/P1_TORCH_BUILD_DEPARTURE_2026-12.md`.

## 1. The question

**Under attack C2, does a learned model (GRU) protect legitimate users better than the best rule, when both may wrongly affect at most 5 % of them?**

In class C2, 100 addresses send few but expensive requests, together 4 *S*, where *S* = 0.263 s of processor time per second is the unit of attack load of `docs/L7V2_DESIGN.md`.
C2 was registered as a control class, in which "rules or cost should win" (`docs/L7V2_DESIGN.md` section 7.1).

**P1b cannot show that the GRU is better than a simpler model.** Verdict V-A requires the GRU to detect at least 10 percentage points more attackers than HGB and than the GRU with shuffled order. In the published
evaluation of P3 all these models detect 100 % of the C2 attackers (`results/2026-12-09_p3-learning-curves/score_curve/curve.json`, `per_family_mean_recall`), so V-A is
practically out of reach.

## 2. Why the first campaign gave no verdict, and what else stood in its way

1. **Three of ten blocks were invalid** (3007, 3009, 3010). All six invalid runs of the campaign had one cause: at its start the web server measured its own routes 25.0 to 39.7 %
   slower than the calibration record and refused to run (`results/2026-12-11_p1-campaign-c2/recomputation/refusals.txt`). The runner did not try again. The cause of the slowness is not known.
2. **The rule arm R\* exceeded its false-alarm limit of 1 %** in the point check: 42 of 914 legitimate users flagged, with 9 allowed
   (`results/2026-12-07_p1-health-ladder-points-keepawake/readings/p1_points_20261209.json`). An arm over the limit cannot carry verdict V-C ("rules suffice"). The verdict judges the
   limit on the campaign's own runs, not on the point check, so V-C was not excluded, but it was expected to be unavailable even with ten valid blocks.

R\* sums the calibrated server cost of the requests of one address and browser over 60 s and acts above 857.8 ms, the largest value of any legitimate client in the four
validation captures. Of the 42 flagged users, 39 share one kind of address: four groups of 9 to 11 users behind a carrier's shared address with the same browser identification, which the rule sees as one client. The other
3 are clients of an application interface, a kind of client that is absent from the validation captures by design.

A campaign has about 1,140 legitimate users in the runs of one arm, so 1 % is 11 users: a single group behind a shared address uses up nearly the whole allowance.

## 3. What P1b changes

| # | P1, campaign of 2026-12-11 | P1b | Reason |
|---|---|---|---|
| 1 | an arm may wrongly affect at most 1 % of legitimate users | **at most 5 %** for the verdict; the outcome at 1 % is reported beside it (section 8) | at 1 % one shared address nearly decides the outcome; 5 % is the limit of the earlier evaluation of the L7 pipeline (`docs/L7_GRU_DESIGN.md`, P5b and P5c) |
| 2 | one rule arm, R\* at 857.8 ms | two rule arms, chosen by the same procedure: **R\*-5 %**, which takes the place of R\* in the verdict, and **R\*-1 %**, reported beside it (section 5) | the best rule depends on the limit; the second arm keeps the original question visible |
| 3 | the threshold of R\* is chosen on the validation captures only; the point check reads one control for each of the seeds 9001-9008 and changes nothing | the thresholds are chosen on the validation captures and twenty new control runs, which also replace the point check for all arms; the order of preference counts C2 attackers flagged within 90 s (section 5) | R\* met 1 % on the validation captures (0 of 508) and missed it on the controls; P1b concerns C2 alone |
| 4 | 5 runs per block | 6 runs per block; an invalid run of R\*-1 % neither invalidates its block nor justifies a re-run | the second rule arm carries no verdict |
| 5 | a refused server start makes the run invalid | the start is repeated (section 4) | the only cause of invalid runs |
| 6 | at most 1 re-run per block and 2 re-run blocks per campaign | **at most 2 re-runs per block and 4 re-run attempts in the whole campaign** | technical failures should not decide whether there is a verdict |
| 7 | no rule for a campaign that ends INVALID | **the campaign may be repeated once, if and only if it ends INVALID** (section 6) | the same |
| 8 | evaluation seeds 3001-3010, traffic stream `2026-11-p1` | seeds 3301-3310, for a repeat 3311-3320; stream `2026-12-p1b` | new draws of addresses, links and schedules; the old seeds have been used |

These changes depart from registered rules: change 1 from `ml/l7v2_model_prereg.json` (`selection.budget`), change 3 from `ml/l7v2_rules_prereg_v3.json` (`best_rule`: validation data only, attackers of all classes) and
`ml/p1_prereg_2.json` (`point_check`: seeds, `no_retune`), change 4 from the registered set of runs of a block (`ml/l7v2_verdict_prereg_v4.json`, `live_set`), change 6 from `ml/p1_prereg_4.json` (`reruns`) and the calibration record (`gate.max_reruns`), change 8 from the registered seeds (`ml/p3_prereg.json`, `p1_live_eval`).
No registered rule covers changes 5 and 7. All changes hold for P1b only.

**The limit of 5 % was chosen after the point check was known.** At 5 %, 45 of its 914 users would be allowed, and R\* with its 42 would have been within the limit, narrowly. The change makes verdict V-C ("rules suffice") easier to reach and lets the rules use lower
thresholds; both favour the rules, not the GRU.

## 4. Repeating a refused start

If the web server refuses its calibration record at start-up, the runner stops it, waits 5 minutes and starts it again, with at most three starts per run. A start has succeeded when the server answers
and is still running 15 s later; the traffic begins only then. On 2026-12-11 two servers answered and ended 1 s after the traffic had begun, with a refusal in their logs; most likely one worker process answered before the other had finished its check. The 15 s are meant for this case.
The limit of 25 % does not change. Every start is recorded in the run's directory and reported. After three refusals the run is invalid, as before. A server that ends for any other reason is not started again.

This is the procedure of the repeated P4 campaign (`docs/P4B_DESIGN.md`, section 13, row (6)), in which three of 60 first starts were refused and all three succeeded at the second start.

## 5. The rule arms and the learned models

Only one kind of rule is considered, `cost_budget`: every other tuned rule detected none of the 640 attackers of the validation captures at its best point. Its registered grid has 180 points (window 10, 60 or 300 s, threshold level, number of consecutive exceedances).

**R\*-5 % and R\*-1 %** are chosen from this grid by one procedure, once with the limit 5 % and once with 1 %:

1. The grid points that keep the limit on the validation captures (105 of 180 at 5 %, 65 at 1 %) are put in an order of preference, computed on the validation captures only: more of their 200 C2 attackers flagged within 90 s of
   the attacker's first request; then the registered order (more attackers of all classes flagged, fewer legitimate users flagged, lower median time to decision, grid order). Both ordered lists are written to `ml/p1b_prereg.json` before any control run.
2. Twenty new control runs are made: legitimate traffic only, no attack and no protection, on seeds 9301-9320, with the population of the campaign (74 addresses). They hold about 2,280 legitimate users. For each seed only its first valid and healthy control counts.
3. Each list is read from the top. The arm is the first point that flags at most 5 % (about 114 users) or 1 % (about 22) of the legitimate users, pooled over the twenty runs and rounded down. A flagged client counts with all users behind it, as registered.
4. If no point of a list qualifies, the arm is the point that flags the fewest legitimate users (ties: the order of the list), reported as over its limit on the control runs.
5. If both lists give the same point, there is one rule arm: the run of R\*-1 % is left out, a block has 5 runs, and the one rule is read against both limits.

No run with an attack enters the choice from the lists. The thresholds, the files and their sha256 are recorded as a dated row of section 12 before the first campaign block. They also hold for a repeated campaign.

**Why the order counts C2 attackers within 90 s.** The registered order counts the attackers of all classes, whenever they are flagged. It would put rules with a window of 300 s near the top of the 1 % list. At the load of the campaign these rules flag a C2 attacker after a median of
213 s or more and none within 90 s, and the attack lasts 210 s: they would protect hardly anybody, and the GRU would be compared with a rule that does almost nothing. The verdict reads Q from 90 s after the start of the attack, hence the limit of 90 s. The new order gives the rules their
best chance in the class that is measured; it makes an advantage of the GRU harder to show, not easier.

**The GRU and HGB keep their thresholds of 2026-12-09, which were chosen at 1 %.** They are stricter than P1b requires, and one GRU run then serves both limits. A looser threshold could not add detected C2 attackers in the evaluation of P3, where both already detect all of them; it could only make
decisions earlier. The GRU is thus not given the whole allowance of 5 %, which is a disadvantage for the GRU, not for the rules.

**The control runs replace the point check.** They are also read for the GRU and HGB, against both limits. If the GRU, HGB or, by step 4, a rule arm is over a limit there, the campaign still runs, the result is reported, and the campaign's own runs decide, as registered. This paragraph is the dated
decision that `ml/p1_prereg_2.json` (`point_check.over_budget`) asks for, for all arms.

**What the choice cannot guarantee.** The limit is judged again in the campaign, on each arm's own runs. As registered, it counts the runs of all attempts, also of repeated and invalid blocks: with ten blocks and no
re-run about 1,140 legitimate users, so 57 may be affected at 5 % and 11 at 1 %; the number allowed is rounded down. A rule chosen just below its limit on the control runs can miss it in the campaign; V-C is then not available and the class can end as inconclusive.

## 6. Phases and stop rules

| Phase | What runs | Passes if | Otherwise |
|---|---|---|---|
| 1. Trial | one block of 6 runs on seed 9321; the rule arms hold the first points of the two lists as stand-ins | all runs valid; each protected run loaded the rule or model named for it and recorded its decisions; at least 1,024 MB of memory available throughout | a fault of the test equipment is corrected, with a dated row of section 12, and the block repeated, at most twice; then P1b ends as not completed. The rules of this note are not changed by the trial |
| 2. Controls | 20 control runs, seeds 9301-9320 | every seed has one valid control that is healthy on the server side | a seed is repeated at most twice; then P1b ends as not completed |
| 3. Thresholds | reading of phase 2 (no measurement) | both thresholds and their status exist (section 5) | - |
| 4. Campaign | 10 blocks of 6 runs, seeds 3301-3310: control C, control C', unprotected U, R\*-5 %, R\*-1 %, GRU, in an order drawn from the seed | not INVALID, as defined below | phase 5 |
| 5. Repeat | only after INVALID: the whole campaign again, seeds 3311-3320 | not INVALID | P1b ends as INVALID |

- The runner enforces the order of the phases: it refuses control runs and the campaign without a trial that passed, the campaign without the threshold files made from all twenty control runs, and the repeat without a first campaign that ended INVALID.
- From the trial only validity, memory and the loading of the arms are read. No figure of harm, detection or protection is computed from it, and it enters no result.
- **Re-runs:** a block is repeated only if its last attempt was not valid: a run invalid or missing (other than that of R\*-1 %), the class invalid, or an unhealthy control. It is repeated on its own seed, at most 2 times per block and at most 4 times in one campaign, counted in attempts. The last attempt counts. Every attempt is kept and reported.
- **Repeat of the campaign.** The first campaign is INVALID when the registered reader says so: fewer than 10 blocks are valid, or the second control C' shows harm like an attack. It has ended when every block has a valid last attempt or no permitted re-run left. Only then, and only if INVALID, is it repeated: once, in full, with the same thresholds, rules and limits. No block of the first campaign is taken over. Before the
  repeat only faults of the test equipment may be corrected, with a dated row of section 12. The first campaign is published as INVALID and named wherever the result of the repeat is reported. A crash or restart of the machine does not end a campaign: the interrupted run is invalid, and the campaign goes on with the next block or a permitted re-run. A campaign that is not brought to its end is "not completed" and is not repeated. The run
  directories of the campaign and of the repeat are named in dated rows; runs anywhere else do not count. **A campaign that ended with a verdict, V-D and "inconclusive" included, is never repeated.** If the repeat is INVALID too, P1b ends as INVALID.
- **No figure of a protected arm is read** before the last block of a valid campaign has ended. For an INVALID campaign only validity and the harm of the unprotected arm are read; its protected arms stay unread until P1b has ended. Between blocks only validity is read. The report of section 8 and the verdict reader of P1b refuse to run earlier; the original reader of P1 is not used on P1b's runs.
- The first block of the campaign starts not later than 17 January 2027, 23:59:59 UTC, the first block of a repeat not later than 21 January 2027, 23:59:59 UTC. Otherwise the phase does not take place, and P1b ends as not completed or, for the repeat, as INVALID.
- At the start of each window the host identity and the speed probe of the calibration record are checked, as in P1 (`docs/TIMER_GATE_DEPARTURE_2026-12.md`). If the speed is more than 10 % off, the window does not start; the probe may be repeated later, and every probe is recorded. A change of kernel, memory, virtualisation software or computer ends P1b.
- The campaign is planned for the evening and night: in three campaigns all 13 refused starts fell between 09:43 and 19:34 UTC and none of the 38 runs begun between 20:00 and 04:00 UTC was refused. This is a plan, not a validity rule.

## 7. The verdict

The verdict rule is the registered one (`ml/l7v2_verdict_prereg_v4.json`) with two constants replaced, the limit of 5 % and the numbers of re-runs, and with R\*-5 % in the place of R\*. In short, in this order:

| Verdict | Condition for C2 | What it means here |
|---|---|---|
| INVALID | fewer than 10 valid blocks, or the second control C' shows harm like an attack | no verdict |
| V-D | the attack does no harm; or neither R\*-5 % nor the GRU keeps 5 %; or neither improves Q over U; or the harm shows only in the 95th percentile of response times and neither improves Q by 5 points | no advantage can be shown |
| V-A | the GRU, the only learned model that runs live, keeps 5 %, beats R\*-5 % and U by at least 5 percentage points of Q, and detects at least 10 points more than HGB and than the GRU with shuffled order | practically out of reach (section 1) |
| V-B | the GRU beats R\*-5 % by at least 5 points of Q and keeps 5 %, without V-A | yes: a learned model protects better than the best rule; the order of requests adds nothing |
| V-C | the GRU and R\*-5 % are equivalent within ±5 points, or R\*-5 % is better, and R\*-5 % keeps 5 % | no: rules suffice |
| inconclusive | none of these | no answer, reported with the power calculation |

Q is the share of requests of the judged legitimate clients that are answered in time, from 90 s after the start of the attack to its end. The table is a summary; the registered file decides.

The reader takes the rule file of R\*-5 % as its argument, both for the live arm and for the replay of the recorded traffic, and it takes the blocks and their seeds from the run records. The run of R\*-1 % belongs to its block and takes its place in the drawn order,
but it is stored outside the block's directory and has an index of its own, so the reader does not see it; section 8 is computed separately. Its legitimate users wrongly affected do not count in the limit of R\*-5 %.

## 8. Reported, never judged

- **The outcome at the original limit of 1 %.** The contrast of the GRU with R\*-1 %: mean difference of Q with its 95 % interval by the same tool, and whether each arm kept 1 % and 5 % in the campaign. The two contrasts are read together as follows, fixed now:

  | GRU against R\*-5 % | GRU against R\*-1 % | Statement |
  |---|---|---|
  | better | better | the learned model protects better at both limits |
  | equivalent or worse, R\*-5 % keeps 5 % | better | rules suffice if 5 % of legitimate users may be affected, not if only 1 % may |
  | equivalent or worse, R\*-5 % keeps 5 % | equivalent or worse, R\*-1 % keeps 1 % | rules suffice at both limits |
  | any other combination | | the two contrasts are given without a common statement |

  "Better", "equivalent" and "worse" have the meaning of the registered rule. A statement about the 1 % limit is made only if the GRU keeps 1 % in the campaign. With fewer than 10 valid runs of R\*-1 % its contrasts are given as mean and range only.
- The contrasts of R\*-1 % with U and with R\*-5 %, and the legitimate users wrongly affected by each arm, by kind of client.
- Everything P1 always reports (`ml/l7v2_verdict_prereg_v4.json` `always_reported`, `ml/p1_prereg_2.json` `reported_per_class`).
- The number of starts of the web server in every run, and every refusal; every invalid run with its reason; every re-run; an INVALID campaign.

## 9. Data already seen

Known when this text was written:

- **First campaign:** the harm of the unprotected arm over its 7 valid blocks (Q lower by 27.66 percentage points on average, 95 % interval 25.05 to 30.28; the criterion on the 95th percentile of response times not met, 0.66 against 1.0; the second control C' showed no harm), its validity records, refusals and times. These are in
  `results/2026-12-11_p1-campaign-c2/recomputation/p1_verdicts.json`. **No figure of the arms R\* and GRU of that campaign has been computed or read**, as far as its records show; they stay unread until P1b has ended.
- **Point check:** the 42, 1 and 3 of 914 legitimate users flagged by R\*, HGB and the GRU, and for R\* which clients they were. Thresholds of 673, 775, 858 and 1,029 ms over 60 s would flag 53, 46, 42 and 14 of them; 5 % is 45 and 1 % is 9.
- **P3:** all published figures, among them the detection of 100 % of the C2 attackers by every learned model.
- **R\* on the training and validation captures** (computed on 2026-12-28 for this plan; no evaluation capture was used). The first point of the 5 % list (60 s, 673 ms) flags 198 of the 200 C2 attackers of the validation captures within 90 s and 19 of 508 legitimate users; on the training captures it flags 22 of 510 users.
  The first point of the 1 % list (60 s, 858 ms, the R\* of 2026-12-09) flags 182 of 200 and 0 of 508; on the training captures 15 of 510. In the captures whose C2 attackers send as much per address as in the campaign (intensity 0.5, 100 attackers in two captures), thresholds of 857.8, 968.2 and
  1,161.9 ms flag 90 %, 75 % and 34 % of them at some time. **At 5 % the rules are therefore expected to catch most C2 attackers, at 1 % clearly fewer.**
- **How well the choice of a threshold carries over** (training and validation captures, computed on 2026-12-28): when the eight captures are split into two halves in all 70 ways, the threshold chosen on one half keeps the limit on the other in 45 cases at 1 % and in 48 at 5 %.
- **R\* on plans of the seeds 3001-3010** (`docs/L7V2_DESIGN.md`, correction of 2026-11-02; simulated traffic with provisional costs, an earlier threshold): 69 of 1,778 legitimate users flagged with 17 allowed, and 38 % of the cost of the C2 attack still served.
- **The ten evaluation captures of P3:** which kinds of clients they contain. No figure of R\* on them has been read.

The figures for thresholds other than 857.8 ms in the old point check are summed from its per-client values and are not a run of the registered reader. `ml/p1b_rules.py basis` recomputes the figures of this section that no published file holds.

These figures are the reason for changes 1 to 3 of section 3 and for the order of the lists. The choice from the lists uses the control runs alone.

## 10. Implementation

- New files only, so that files whose sha256 published results record stay as they are: `ml/p1b_prereg.json` (the constants of this note and both ordered lists), `ml/p1b_traffic.py` (seeds and stream), `ml/p1b_rules.py` (section 5),
  `eval/p1b_runner.py` (retry, sixth run, phases, study name in every record), `eval/p1b_verdict.py` (the reader of P1 with the two constants of section 7) and `eval/p1b_report.py` (section 8), with tests.
- `eval/p1b_verdict.py` uses copies of the reader and verdict code of P1 loaded beside the originals. A test shows that with the original constants it reproduces the published reading of the campaign of 2026-12-11 byte for byte, and that only the two constants differ.
- P1b has its own run directory, and a repeated campaign another one. The runner refuses a directory that holds runs of another study or campaign, and every record names both.
- The factor file (1 halving) and the attack level (4 *S*) of 2026-12-07 are reused, bound to the published entry by their sha256. There is no new health step and no new ladder; the health of the control is judged in every block, as registered.
- The address limit of 174 stands on the read of 2026-12-10. In the 11 valid GRU runs of the first campaign at least 1,534,592 kB of memory were available, against 1,048,576 kB required.

## 11. Time

| Part | Estimate |
|---|---|
| Trial and controls | about 3.5 h: one block of about 32 min, 20 control blocks of about 8 min, speed check |
| Campaign | 6 to 6.6 h without re-runs (10 blocks of about 32 min, 3 min between blocks, about 5 min per refused start); up to about 9 h with 4 re-runs |
| Repeat, only after INVALID | the same again |

## 12. Dated changes

| Date (UTC) | Change | Reason | Data known at the time |
|---|---|---|---|
| 2026-12-29 09:32 | Phase 1: the trial block (seed 9321) did not pass and is repeated once as attempt 2, after memory of the test machine was freed (about 140 MB of temporary files left by earlier unit-test runs in the memory-backed `/tmp`). No rule, limit, input or program of P1b changes. | All six runs of attempt 1 (08:39-09:13) were valid, but the least memory available was 1,039,756 kB in the run of R\*-5 % and 1,047,260 kB in the run of the GRU; the minimum is 1,048,576 kB. The cause is the state of the machine, not the arms: in the campaign of 2026-12-11 the runs of R\* and of the GRU left at least 1,530,324 kB, and the control runs, which have no protection, also left at least 450 MB more than in this trial. | Of attempt 1 only validity, memory and the loading of the arms were read. |
| 2026-12-29 14:55 | Phases 1 to 3 are complete. **Trial:** passed at attempt 2, least memory available 1,176,532 kB. **Controls:** the first attempt of each of the twenty seeds is valid and healthy; 2,275 legitimate users, so 113 may be flagged at 5 % and 22 at 1 %. **R\*-5 %** is entry 1 of its list (60 s, 673.3 ms, one exceedance): 102 flagged. **R\*-1 %** is entry 2 of its list (60 s, 857.8 ms, two consecutive exceedances): 20 flagged; entry 1 (the same threshold, one exceedance) flagged 34. The GRU flags 14 and HGB 12, within both limits. The rules differ, so a block has 6 runs. Files (sha256): `p1b_points.json` `dd3637e20a18dedaecd94f541037eb5aaa1fd0fec341a9d58b746bf1cf83fb36`, `rules_5pct/rules_selection.json` `07854e20a01fcde4ab5231e79121ab169b935078328d77d25cf0ad1ba35bafc5`, `rules_1pct/rules_selection.json` `6eb601ca482700340ac555d9470014b1cbc59400385d87a262590b26192670ec`. **Campaign:** root `/var/tmp/p1b_runs`, directory `campaign` (runs of R\*-1 %: `campaign_rstar_1pct`), seeds 3301-3310; first attempt 1 of all ten blocks, then the permitted re-runs in ascending order of seeds. | Sections 5 and 6 ask for the thresholds and the run directories before the first block of the campaign. | The twenty control runs, which contain legitimate traffic only. Of the trial only validity, memory and the loading of the arms. No figure of a run with an attack. |
| 2026-12-30 01:56 | **The campaign ended; P1b has ended.** Seeds 3301-3310, 10 of 10 valid blocks, 60 of 60 valid runs, no re-run, one server start per run (92 runs in all, with the trial and the controls), no refused start. The least memory available was 920,768 kB, in the run of R\*-5 % of block 3304; section 6 sets 1,024 MB as a condition of the trial, not of a campaign run, so the block counts (decided before the outcome was read). Registered outcome for class C2: **inconclusive** (`classes.C2.judge.verdict` of `reading/p1b_verdicts.json`). The campaign is not repeated. A decision on the difference between the GRU and R\*-5 % would need a new, separately registered experiment. Entries: `results/2026-12-29_p1b-trial-controls-thresholds/` and `results/2026-12-30_p1b-campaign/`. | Closing record. No rule, limit, input or program changes. | The whole campaign, read once with the registered rules (`reading/p1b_verdicts.json`, `reading/p1b_report.json`; the recomputation in the entry agrees). |

## 13. Approval

Approved by the author on 2026-12-28 at 21:42 UTC, before any P1b run. The constants file `ml/p1b_prereg.json` approved with it has the sha256
`5bf2cb84f69c0bb0913406c7d10797f0dfcf77f17fedd2af4658cd6bb8d99ceb`.
