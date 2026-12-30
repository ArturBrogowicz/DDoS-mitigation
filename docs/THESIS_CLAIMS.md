# What the thesis can claim

**Status (2026-11-16).** Checked against the chapters "Wyniki" and "Wnioski" of `thesis/main.tex` as
updated on 2026-11-16 (the laptop re-calibration and P2) and against the files under `results/`. Since
2026-10-23 the only mitigation campaigns run are those of P2 of the harm benchmark (HB3): two smoke runs
(P2-1, not a result), P2-2 (INVALID) and, after a post hoc fix of the attack's launch (K23), P2-2b,
published as `results/2026-11-16_harm-p2-hg4/`. No verdict of M1-M7, L2-L4 or Q2 changes direction. The
harm benchmark's drift check of 2026-11-08 to 11 (HB1) confirmed nothing; the VM then moved to the laptop,
where the re-calibration froze a new record and confirmed it (HB2), and P2 gives the first harm-benchmark
claim (HB3): gate PASS, P2 outcome of M_xdp **NOT MET**, obtained after the post hoc fix of the attack's
launch. P1 ran (2026-12-11, below) and ended without a verdict; its repeat P1b (2026-12-30, below) ended with the outcome "inconclusive" for class C2, which supports no claim of superiority or equivalence; P3 has a claim (L5, 2026-12-09, below).

**Follow-up evaluation on CIC-IDS2017 (2026-12-14).** A follow-up evaluation of the XDP-fed GRU on CIC-IDS2017 with inputs prepared as
the sensor sees traffic, specified in `docs/CIC_FLOW_GRU_DESIGN.md` and separate from the registered experiments P1-P4, finished on
2026-12-14 and is published as `results/2026-12-14_cic-flow-gru/`. Claim L6 gives the wording and the scope. It changes neither
L1 nor any registered verdict.

**P3 (2026-12-09).** P3, the learning curves of the L7 v2 models on entity-disjoint captures, ran at the view level and is
published as `results/2026-12-09_p3-learning-curves/`. By the registered rule (`docs/P3_DATASET_DESIGN.md` section 6.3) the GRU curve
is flattened at 50 % of the training entities, the HGB curve at 10 % only, the logistic-regression curve and the GRU with shuffled
order at no fraction, and no ranking of the models is claimed. Claim L5 gives the wording and the scope.

**P1 (2026-12-11).** P1, the registered experiment on the arms of the L7 v2 module, is published as
`results/2026-11-29_p1-smoke-and-confirmation-reads/`, `results/2026-12-07_p1-health-ladder-points-keepawake/` and
`results/2026-12-11_p1-campaign-c2/`. Strongest supported wording: class C2 (level 4, 174 addresses, 1 halving, CPU-only torch daemon): harm admission
INVALID, "7 valid blocks for C2, fewer than 10" (blocks 3007, 3009 and 3010 counted invalid; two re-runs used); no verdict, not V-D
(`recomputation/p1_verdicts.json` of the campaign entry: `classes.C2.admission.verdict` "INVALID", `blocks_valid` 7, `blocks_total` 10, `reruns` 2,
`verdict` null). Block 3009 is counted invalid by the reader's handling of a run that never started; counted the other way there are 8 valid
blocks, with the same outcome. Scope: class C2 only, the one study VM and the frozen record `bench/calibration/ddos-mitigation-2026-11-16.json`, run under the
departure notes `docs/TIMER_GATE_DEPARTURE_2026-12.md`, `docs/KEEPAWAKE_DEPARTURE_2026-12.md`, `docs/P1_MEMORY_DEPARTURE_2026-12.md`,
`docs/P1_TORCH_BUILD_DEPARTURE_2026-12.md`, `docs/P1_SERVER_HEALTH_DEPARTURE_2026-12.md` and `docs/P1_POINT_CONTROLS_DEPARTURE_2026-12.md`. Classes C3a and C3b were not run (the ladder found no knee
for them within 174 addresses). It is not evidence that any arm, R* included, causes or avoids harm, and it supports no ranking of the arms. The smoke blocks
and the confirmation reads are not results.

**P1b (2026-12-30).** P1b (`docs/P1B_DESIGN.md`, approved on 2026-12-28 before any run) is the repeat of the invalid campaign of P1 for class C2, post hoc with respect to P1, with a budget of false alarms of 5 %. It ended on 2026-12-30 and is published as
`results/2026-12-29_p1b-trial-controls-thresholds/` and `results/2026-12-30_p1b-campaign/`. The first campaign of P1 stays INVALID, and its arms R\* and GRU have not been read. Strongest supported wording: for class C2 (level 4 S, 74 + 100 addresses, 1 benign halving, one VM) the registered outcome
is **inconclusive** (`reading/p1b_verdicts.json` of the campaign entry: `classes.C2.judge.verdict`), with 10 of 10 valid blocks, 60 of 60 valid runs, no re-run and no refused start. The attack harms the unprotected server: Q is lower by 27.61 points (24.52 to 30.71) over the whole attack window, although the
p95 criterion is not met. From 90 s after the start of the attack to its end, both protections raised Q above that of the unprotected server: R\*-5 % by 34.28 points (29.56 to 39.01) and the GRU by 38.55 (34.77 to 42.32). The GRU against R\*-5 % is +4.26 points (0.66 to 7.87): supported (interval above zero, same sign in 10 of 10 blocks),
but below the registered margin of 5 points, and equivalence within 5 points is not shown. The 14 blocks of the power calculation are the number needed to tell a difference of this size from zero, not a number that would decide the question. Users wrongly acted on: R\*-5 % 5 and GRU 0 of 1,141 (57 allowed). Detection in the replay: R\*-5 % 939 of 1,000, GRU, HGB and GRU with shuffled order 1,000 of 1,000.
R\*-1 % (4 of 1,141 acted on; GRU against it +10.37, 6.97 to 13.77) is reported and never judged, with no common statement. On the control runs R\*-5 % flagged 102 of 2,275 legitimate users, 89 of them in groups behind one shared address with the same browser identification; the campaign drew fewer large groups and none crossed the threshold in its control runs
(669.5 ms against 673.3 ms), so the share depends on the draw (post hoc, descriptive). Memory: one run left 920,768 kB in 8 of 271 samples, a condition of the trial only. Scope: class C2, level 4 S, one halving, one VM, the frozen record `bench/calibration/ddos-mitigation-2026-11-16.json`; nothing is said about classes C3a and C3b, other levels or other hosts.
It shows neither an advantage of the GRU of the registered size nor equivalence with the rule. A campaign with a verdict is not repeated; a decision would need a new, separately registered experiment. A side effect found: the enforcing arm reloads the web server at most every 10 s to publish denies, which closes persistent connections and changes a model input (requests per connection), so offline counts on unprotected
logs (GRU 14 of 2,275, 6 of 1,141) do not predict the live arm (0 of 1,141). Evidence: `reading/p1b_verdicts.json` (`classes.C2.admission`, `classes.C2.judge`, `classes.C2.replay`) and `reading/p1b_report.json`; `recomputation/` of the same entry; the account is section 12 of `docs/P1B_DESIGN.md`.

**P4 (2026-12-07).** P4, the per-connection slow rule on profile R, has no claim: it was **closed as not completed** by
its control-health rule, a decision of the author, not an outcome of a registered rule. On the profile R test bed of one VM
(the frozen record of 2026-11-16, timer gate at 100 ms), the health step was healthy at 0 halvings, but in the ladder of
2026-12-07 (keep-awake loops) 5 of 6 repeats have an unhealthy control and so no sound attempt; the ladder reader refused,
no knee is read and "no knee" is not read either, levels 300-500 did not run, and no harm figure and no P4 outcome
(`eval/p4_outcome.py`) were produced. The same seeds gave the same unhealthy controls on 2026-12-05, without the loops. The
post hoc, descriptive diagnosis of the controls (the share of requests that miss their SLO rises with the number of
gunicorn workers held; the shortfall of seed 9102 is not explained) is no registered analysis and supports no claim about
the rule. Evidence: `results/2026-12-05_p4-smoke/` (not a result),
`results/2026-12-05_p4-health-ladder/`, `results/2026-12-07_p4-health-ladder-keepawake/`; closure row in
`docs/P4_SLOW_DESIGN.md`.

**P4 and its revised plan P4b (2026-12-27).** The thesis describes P4 and its revised plan P4b (`docs/P4B_DESIGN.md`) as one experiment, P4, and reports the outcome of
P4b as its result, while P4 in its first version gave no reading (the paragraph above, which stays as written). The outcome of the rule of `docs/P4B_DESIGN.md` section 7 is
**mitigated with collateral** (claim M7 below, scope: profile R with buffered uploads, 250 Slowloris sources, a cap of 500 address bans in any 60 s, thresholds 20 s / 16 B/s / 2,
10 of 10 valid blocks, one host; a POST HOC repeat of a campaign that was invalid). Evidence: `results/2026-12-25_p4b-trial-health-ladder-validation/`,
`results/2026-12-25_p4b-campaign-invalid/` (invalid, read for no outcome) and `results/2026-12-26_p4b-campaign-repeat/`; the account is section 14 of `docs/P4B_DESIGN.md`.

**Status (2026-11-12), superseded by the above.** The corrections reconciled on 2026-10-30 are applied
(M1-M5, M7, L1, L2, L4, Q1, the labels and one scope note); L1, L3 and Q1 are narrowed to what the thesis
now says. At that date the only new data was the drift check (HB1), and no harm-benchmark claim existed.

**Written 2026-10-20.** Written after the second independent review (2026-10-19). The review
re-ran every published analysis, verdict report and model and reproduced them bit for bit, so
no published number is retracted. This page fixes the *wording*. For each claim it gives the
strongest sentence the evidence supports, the evidence, what the evidence does not show, and
what would settle the rest. It is a recommendation for the thesis text; the framing is the
author's call.

**Updated after the three VM runs of 2026-10-20** (the full suite on the new defaults, EXP-B and
EXP-A; `results/2026-10-20_*`). M4 moved from inconclusive to supported with scope; M2, M3, M6, M7
and L4 gained evidence; M1 now rests on four complete runs.

**Updated 2026-10-21** with the prototype campaigns of 2026-10-12, now published
(`results/2026-10-12_*_prototype`, `results/2026-10-12_exp1d-calibration-sweep_raw`) and compared
number by number with the addendum (`results/2026-10-21_prototype-claims-check/`: 139 comparisons,
129 match, 4 differ, 6 cannot be checked). M1 and M2 lose their (claimed) items and gain evidence;
Q1 loses its first limit. No verdict changes; M2's enforcement-latency half is scoped to the HTTP flood.
The ban-event census of the audit-derived directory includes the prototype campaigns since the same
day: 52 distinct logs and 710 bans, still one GRU ban (L1, M5).

**Updated 2026-10-23** with EXP-C, the open-loop attacker (`results/2026-10-23_expc-open-vs-closed-loop/`,
120 runs). M4 is now scoped to the closed-loop attacker: against an open-loop one, at the rates tried, the
evidence points the other way. M3's advantage of the daemon holds against both attackers. No other verdict changes.

**Tags.** A statement without a tag is recomputed from files in this repository (paths given). **(inference)**
reasoned from code or design, not measured. **(claimed)** stated in an earlier document with no
data in `results/`. **not run** needs a VM workload and explicit approval.

**Verdicts.** *Supported*: holds as worded. *Supported with scope*: holds only in the stated
setting. *Partly supported*: one half holds. *Inconclusive*: the data cannot decide.
*Not supported*: no evidence for it. *Contradicted*: the evidence points the other way.
*Not confirmed*: the check that would confirm it failed or gave no reading.

| # | Claim | Verdict |
|---|---|---|
| M1 | The rules ban all 10 testbed attack types, and XDP enforces the bans | Supported with scope |
| M2 | XDP outperforms iptables | Partly supported |
| M3 | The daemon preserves availability under an HTTP flood | Supported with scope |
| M4 | Nginx rate limiting alone lowered legitimate success under a closed-loop HTTP flood (one operating point) | Supported with scope (closed-loop attacker only) |
| M5 | Zero false positives | Contradicted as a general claim |
| M6 | Time to mitigate is X seconds | Supported as bounds per rule |
| M7 | Slow attacks are mitigated | Not supported |
| L1 | The XDP-fed GRU adds detection value | Contradicted for the suite's attacks in the deployed configuration; never run alone |
| L2 | The Nginx-log GRU adds detection value | Not supported |
| L3 | A sequence model is needed | Not supported |
| L4 | Static thresholds face a collateral-damage-versus-evasion dilemma | Partly supported; scope it |
| L5 | P3: the learning curves of the L7 v2 models (view level) | Registered outcome, supported with scope: GRU flattened at 50 %, HGB at 10 % only, LR and shuffled-order GRU not flattened, no ranking; view level only |
| L6 | Follow-up evaluation: the XDP-fed GRU on CIC-IDS2017 with inputs prepared as the sensor sees traffic (not a registered experiment; does not change L1) | Outcome "sensor-layer inputs suffice" (on DDoS, DoS GoldenEye and DoS Slowhttptest; Slowhttptest near the margin); "sequence helps" not met; no operating point for the GRU on DoS Hulk; scope: CIC-IDS2017 laboratory network only |
| Q1 | The results are reproducible | Supported for what is published |
| Q2 | The L7 track was pre-registered | Supported with scope |
| HB1 | The harm benchmark's frozen calibration record (2026-11-04) holds on the host of that time (the desktop, 2026-11-08 to 11) | Not confirmed: the drift check failed twice, then gave no reading; no claim rests on that record |
| HB2 | The harm benchmark was re-calibrated on the laptop under its pre-registration, and the record holds in a later window | Supported with scope (the laptop only; one confirmation window; departure 1 post hoc) |
| HB3 | P2: where the attack harms the unprotected server, the daemon with XDP enforcement keeps legit service quality at the control's level without banning legit clients | Contradicted at the pre-registered 0.99 ratio (P2 NOT MET; gate PASS); one family, one level, one host, M_xdp only, after a post hoc launch fix |

Numbers below come from `results/`; "the audit-derived directory" is
`results/2026-10-20_audit-derived/`. The four complete suite runs at the default profile are
`2026-10-13_regression-default-full-suite` (R2),
`2026-10-13_regression-default-full-suite-replicate`,
`2026-10-19_baseline-before-audit-defaults` and `2026-10-20_regression-after-audit-defaults`
(the first run on the change set of 2026-10-19). `2026-10-20_expb-tolerant-profile-suite` holds
three more complete runs under the tolerant profile, and `2026-10-20_expa-knee-10-blocks` is EXP-A.

**Scope of every availability claim.** Every availability contrast (M3, M4) rests on one scenario (the
HTTP flood) at one server operating point (the knee). Only one complete suite run,
`2026-10-20_regression-after-audit-defaults` (one run, commit 618b2fc), evaluated the defaults of
2026-10-19 end to end. The daemon has changed since that run: `control_plane.py` has 22 commits after
618b2fc (among them a guarded telemetry poll and supervised worker threads, the R.U.D.Y. client-field
fix, and the per-connection and L7 v2 modules, both off by default), and no published suite run
exercises it as it is now. The only published runs of the daemon as it is now are those of P2
(`results/2026-11-16_harm-p2-hg4/`, at 688594a and 18386ed, whose `control_plane.py` is the same as at
4f31066): one attack family at one level with XDP enforcement (HB3), not the suite's scenarios.

**Labels.** The suite's "Yo-Yo" scenario (S9) is a pulsing flood: `wrk` for 2 s, then 6 s of pause
(`test_distributed_suite.py:1829-1832`). The Yo-Yo attack of the literature targets autoscaling, and this
testbed has no autoscaler. The "60-asset browser" (M5, L2, L4) is one device loading an ordinary page (in
the HTTP Archive's Web Almanac 2024 the median page makes 71 requests on desktop and 66 on mobile), not a
flash crowd; a flash crowd raises the number of clients, not the rate per client.

## Mitigation claims

### M1. The rules ban all 10 testbed attack types, and XDP enforces the bans

**Verdict: supported with scope.**

**Wording.** "At the suite's default operating point, with 5 bots per scenario, the daemon's
rules banned all 5 bots in each of 10 attack scenarios, in each of four complete runs (the last
on the change set of 2026-10-19), and no legitimate client was banned. The bans are enforced in
XDP; the detection is done by the L4 and L7 rules."

**Evidence.** In the four `scenario_results.csv`, `Banned_Events` equals `Bots` (5) in
all 40 scenario-runs, `Result` is PASS, `FP_IPs` is empty, and the HTTP check from 15 sampled
legitimate clients after each scenario (3 attempts each) passed (15/15). By engine, over all
four runs, the 200 bans are `l4_volumetric` 72, `l7_rate` 44, `l4_slowconn` 40, `l4_syn` 24,
`l4_lowsyn` 20. The post-change run (`2026-10-20_regression-after-audit-defaults`) has
`xdp_gru: false` and the new XDP program in its `start` events and the same engine in every
scenario as the three runs before it. Under the tolerant profile 8 of the 10 scenarios stay at
5/5 (M7).

The three XDP runs of `2026-10-12_exp1-default-4modes_prototype` (an older code state with the
XDP-fed GRU on, recorded with the prototype harness) agree: ban events show all 5 bots banned in each
of the 30 scenario-runs, with the same engines, no legitimate client banned and no GRU ban among 150
first bans. One ACK flood was banned only 10.32 s after its start (finding F-45, since fixed): the
harness reported 0/5 and FAIL. A second ACK flood (XDP run 3) is also FAIL in the harness although
its 5 bots were banned at 1.35 s: the prototype harness's ping check listed one legitimate client
(10.0.1.9) as banned, while no ban event names it, and the HTTP check passed 15/15 (the campaign's
`README.md` and `xdp/run3/console.log`).

**It does not show.**
* Detection by anything other than the rules: no GRU ban occurs in these runs.
* Harm without mitigation. At the default point every mode, unprotected included, served 100 % of
  the legitimate requests started during the attacks (17,363 requests, one failed: an unprotected
  UDP-flood request) (`results/2026-10-12_exp1-default-4modes_prototype`; addendum §H.1 and §I.1, reproduced). There is no harm to prevent at that point: "mitigates" here means "bans".
  Service is protected only at the knee (M3).
* Attacks away from the calibration points (other rates, socket counts, ports), or more than
  four runs.

**Would settle it.** More runs; variants away from the calibration points; harm measured at a
calibrated operating point per scenario.

### M2. XDP outperforms iptables

**Verdict: partly supported.** Enforcement latency for the HTTP flood (ten blocks, post hoc) and
packet drop before the IP stack: yes. Availability: no difference. Enforcement latency in the other
scenarios of the full suite: no consistent difference.

**Wording.** "At the HTTP-flood knee, XDP and iptables both kept legitimate success at 100 % in
every run (19 runs each). XDP banned the flood's bots sooner: 0.075 s on average per block in the
ten blocks of EXP-A [+0.030, +0.120], 0.09-0.17 s in the three earlier campaigns. The latency of
answered requests did not differ consistently. In volumetric floods XDP drops the packets before
the IP stack."

**Evidence.**
* Median time to mitigate, XDP against iptables, in the three knee campaigns
  (`analysis/detection.csv`): 0.217 against 0.311 s (`2026-10-12_exp2a-knee_prototype`),
  0.198 against 0.336 s (`2026-10-13_exp2a-knee_reproduction`), 0.188 against 0.357 s
  (`2026-10-13_exp2a-knee_equal-exposure-30s`). All 30 bots were banned in both modes every time.
* EXP-A (`2026-10-20_expa-knee-10-blocks`): median time to mitigate per block, XDP 0.215 s and
  iptables 0.290 s on average over 10 blocks, XDP faster in 8 of them, mean difference +0.075 s
  [+0.030, +0.120]; all 200 bots banned. Post hoc and descriptive: the pre-registered rule covers
  availability only.
* p95 latency of answered requests during the attack (`analysis/latency.csv`, all profiles): 358,
  344, 464 and 602 ms for XDP against 447, 489, 446 and 612 ms for iptables (the three earlier
  campaigns, then EXP-A): lower for XDP in three of four, higher in R4, 2 % apart in EXP-A.
* Pre-stack drop (`2026-10-13_regression-default-full-suite/metrics.csv`, post-ban and sustained
  phases): the UDP, ACK, IP-fragmentation and multi-vector scenarios put 0.84-1.66 M packets/s
  on the server interface while `IP_InReceives` stayed at or below 227 packets/s and
  `PreStack_Dropped` was within 0.02 % of `PPS_Rx`.
* The same full suite with iptables as the backend, recorded with the prototype harness
  (`2026-10-12_exp1-default-4modes_prototype`, three runs per mode, an older code state): in the UDP,
  ACK and fragmentation floods iptables and unprotected passed 1.07-1.44 M packets/s into the IP
  layer, against 108-199 k/s for XDP (mean of Phases 2, 2A (2/3) and 3) and 147-169 packets/s in its
  sustained phases, with 1.24-1.36 M/s dropped before the stack (`2026-10-21_prototype-claims-check`,
  rows H-14 to H-16 and C-20).
* Outside the HTTP flood, neither backend is consistently faster to ban in that suite. The median
  time to mitigate is lower with XDP in 5 of the 10 scenarios (SYN flood, Low & Slow SYN, UDP flood,
  HTTP flood, Yo-Yo) and lower with iptables in the other 5 (ACK flood, fragmentation, Slowloris,
  R.U.D.Y., multi-vector), by 0.03-0.74 s, from three unpaired runs per mode. Legitimate success is
  100 % in both modes in all ten scenarios.

**It does not show.**
* The cause of the 0.08-0.17 s difference. Plausibly the serial `iptables` calls against a map
  update (inference). Nor that the advantage holds beyond the HTTP flood (see the last evidence
  bullet).
* The pre-stack comparison on the current code and harness: it comes from the prototype harness
  (three runs per mode, 2026-10-12), not from `eval/run_campaign.py`.
* The effect on a physical NIC. The testbed uses veth pairs.

### M3. The daemon preserves availability under an HTTP flood

**Verdict: supported with scope** (one scenario, one operating point; a closed-loop and an open-loop attacker).

**Wording.** "At the HTTP-flood knee, legitimate success during the attack was 100 % with the
daemon (XDP or iptables) in all 19 runs of four campaigns, and between 50 % and 93 % unprotected.
In EXP-A, ten paired blocks, the daemon served 33.2 pp more than no protection [+26.1, +40.2], with
the same sign in 10 of 10 blocks; in the closed-loop cell of EXP-C, on the same seeds, it served
22.5 pp more [+16.0, +29.0], because the unprotected server did better there (77.5 % against 66.8 %)."

**Evidence** (`analysis/availability.csv`, success during the attack, per run):

| Campaign | xdp | iptables | Nginx limits only | unprotected |
|---|---|---|---|---|
| EXP-2a prototype (10-12) | 100/100/100 | 100/100/100 | 53/53/51 | 89/87/93 |
| R3 reproduction (10-13) | 100/100/100 | 100/100/100 | 73/78/67 | 67/88/82 |
| R4 equal exposure, 30 s (10-13) | 100/100/100 | 100/100/100 | 33/34/44 | 60/92/64 |
| EXP-A, 10 blocks (10-20) | 100 in all 10 | 100 in all 10 | 32/56/38/34/33/50/38/48/67/48 | 50/63/72/65/78/67/75/57/81/60 |

Run-level contrasts, daemon minus unprotected (audit-derived directory, `run_level_*.md`): R3
+21.0 pp [-5.5, +47.4], R4 +28.0 pp [-15.3, +71.3] (paired by `PROFILE_SEED`, 3 blocks each);
EXP-2a +10.2 pp [+2.7, +17.6] (unpaired, 3 against 3); **EXP-A +33.2 pp [+26.1, +40.2], 10
paired blocks, same sign in 10 of 10, exact sign-flip p = 0.002, decision "supported (+)"** under the
rule of `eval/run_level_stats.py`, which was committed (8d26335) six hours before the first run.

**Size and scope.** The protected arm holds legitimate success at about 100 % in both campaigns of
this cell (EXP-A, and the closed-loop cell of EXP-C: same scenario, operating point and ten
`PROFILE_SEED`s). Its gain over the unprotected arm is +33.2 pp [+26.1, +40.2] in EXP-A and +22.5 pp
[+16.0, +29.0] in EXP-C. The two differ (Welch p = 0.021 on the per-block differences) because the
unprotected baseline moved, 66.8 % against 77.5 %; five suite commits lie between the campaigns, and
EXP-C interleaves its closed-loop runs with 90 open-loop runs. Each interval covers only the variation
within its campaign, so quote the size as a range across campaigns (+22.5 to +33.2 pp) (recomputed from `availability_raw.csv` of both campaigns). The three-block campaigns are consistent
with both and do not decide.
Nine of the earlier runs are not nine independent blocks (R3 and R4 reuse the same three
`PROFILE_SEED`s, EXP-2a was unseeded), so the review draft's sign test over them ("p = 0.002")
stays withdrawn; the ten blocks of EXP-A are independent.

**EXP-C** (`2026-10-23_expc-open-vs-closed-loop`, same server, same ten `PROFILE_SEED`s, 10 paired
blocks): against an open-loop attacker at 250 and 500 requests/s per bot, where the unprotected server served
42.1 % and 11.4 %, the daemon served 100 % in every block, +57.9 pp [+52.6, +63.2] and +88.6 pp [+84.7, +92.5]
("supported (+)", 10 of 10 blocks each); at 125 per bot the unprotected server was not harmed (100 %), so
there was nothing to show. In the closed-loop cell of that campaign the daemon was +22.5 pp [+16.0, +29.0].
Nothing here covers other scenarios, other operating points, an adaptive attacker, or rates below the
per-source rules (EXP-C's lowest rate is 2.5 times the daemon's 50 rps rule).

**Would settle the rest.** Other attack scenarios at their own calibrated knees (the knee is
calibrated for the HTTP flood only), rates below the per-source thresholds from more sources, and an
adaptive attacker.

### M4. Nginx rate limiting alone lowered legitimate success under a closed-loop HTTP flood (one operating point)

**Verdict: supported with scope (a closed-loop attacker only); contradicted for an open-loop attacker at the
rates tried.** It was inconclusive until EXP-A, and EXP-C (2026-10-23) showed where the harm comes from.

**Wording.** "Against a closed-loop attacker (`wrk`, 400 connections per bot), Nginx `limit_req` and `limit_conn`
alone left legitimate success during the knee flood 22.5 pp below no protection at all in EXP-A (44.3 % against
66.8 % on average; 95 % interval [-32.0, -13.1], the same sign in 10 of 10 blocks) and 34.3 pp below in EXP-C
[-45.4, -23.2]. In EXP-A most of the penalty fell in the first seconds of the flood; in EXP-C it persisted after
them. Against an open-loop attacker at 125, 250 and 500 requests/s per bot the same limits served 100 % in
every block, 57.9 pp (250) and 88.6 pp (500) more than no protection where the unprotected server was harmed. The
penalty belongs to the closed-loop attacker, which sent 29.6 k requests/s into `limit_req`, almost all rejected with
503, against 1.6 k/s without it."

**Evidence.** The table in M3; `analysis/summary.md` and `run_level_*.md` of
`2026-10-20_expa-knee-10-blocks`: limits only against unprotected -22.5 pp [-32.0, -13.1],
"supported (-)"; daemon against limits only +55.7 pp [+47.5, +63.9]. The three-run campaigns before
it (-37.6 pp unpaired, -6.4 [-33.8, +21.0] in R3, -34.9 [-85.4, +15.7] in R4) disagreed on the
size and did not decide; ten blocks put it at about -22 pp. The report's estimate of 26 blocks
came from R3's small effect; at -22.5 pp the power calculation gives 5. The requests it answered in
EXP-A were far slower (all-client median 6.6 s against 1.0 s) and its Nginx CPU was 96 % against 33 %.

**Onset** (recomputed from `availability_raw.csv` and `scenario_results.csv`; onset is the run's
`Attack_Start`, and the left-out requests are those labelled `during` that started in the first seconds;
the cuts are post hoc). In EXP-A the penalty sits at flood onset and depends on the counting window.
Requests started in the first 2 s succeeded 11.4 % under limits only against 94.4 % unprotected (mean of
runs). Counted from 1 s after onset the contrast is -16.4 pp [-27.2, -5.6] (9 of 10 blocks negative), and
from 2 s it is -8.1 pp [-19.9, +3.8] (6 of 10), which the rule would not call supported. EXP-C does not
hinge on the onset: from 2 s after onset it is still -21.6 pp [-32.6, -10.5] (9 of 10). So EXP-C is the
estimate of a penalty that lasts, and EXP-A's -22.5 pp must not be presented as a steady-state effect.

EXP-C (`2026-10-23_expc-open-vs-closed-loop`, same server and legit profiles, 10 paired blocks), limits only
against unprotected: closed loop (`wrk`) -34.3 pp [-45.4, -23.2], "supported (-)", unprotected arm 77.5 % (EXP-A:
66.8 %); open loop 125 per bot 0.0 pp, "not shown" (nothing to harm: unprotected 100 %); 250 per bot +57.9 pp
[+52.6, +63.2] and 500 per bot +88.6 pp [+84.7, +92.5], "supported (+)", 10 of 10 blocks each. At the server, request
lines per second logged by Nginx (by arrival): limits only under `wrk` 29,638 (29,585 of them 503) with `PPS_Rx`
34,688, unprotected 1,605 and 4,540 (EXP-A: `PPS_Rx` 33,440 against 3,303); under the open-loop attacker 1,214, 2,446
and 4,859, 97 % of the nominal rates, with `PPS_Rx` 1,441, 2,951 and 6,263. `limit_req` admits about 330 requests/s
from ten sources (30 r/s each plus a burst of 100); Nginx answered 283-325 per second with 200 and rejected the rest.
The rejections are not free: Nginx CPU 82 % at 500 per bot and a median of 642 ms for the perfect clients, against
0 % and 1 ms under the daemon.

**It does not show** that limits alone are safe in general. The open-loop attacker does not adapt, and all three
rates are 4.2 to 16.7 times the `limit_req` rate, so rates below 30 r/s per source, many more sources, and a botnet
that speeds up when rejected are not covered. Whether `wrk` or a constant-rate generator is the better model of a real
botnet is a choice for the thesis, not something measured here. Nor does it show that limits and the daemon are
equal: both served 100 % in every open-loop block (a ceiling), and they differ in latency and Nginx load. Other
operating points are untested.

**Would settle the rest.** Sub-threshold rates from many more sources (`docs/BENCHMARK_HARM_DESIGN.md` section 9),
other operating points, and an adaptive attacker.

### M5. Zero false positives

**Verdict: contradicted as a general claim.** True for the suite's benign mix only.

**Wording.** "No legitimate client was banned in the suite's 70 scenario-runs (seven complete runs,
default and tolerant profile), whose benign traffic is one-shot `curl` requests. With realistic
clients the default deterministic rules banned three of them, and the only ban the XDP-fed GRU
made in the recorded ban-event logs hit a legitimate client."

**Evidence.** `events_census.md` in the audit-derived directory lists 4 bans of legitimate
clients in 52 distinct ban-event logs (710 bans): in `2026-10-16_l7-p5c-baseline` a browser with a 60-asset
page (10.0.1.16, `l7_rate`, 7.3 s after the daemon started) and two carrier-grade NAT gateways (10.0.1.17 and 10.0.1.18,
`l4_slowconn`); in `2026-10-20_omitted-runs/p1_smoke_20261014T152428Z` client 10.0.1.6 by the GRU
(p = 0.999013, 127 s after the daemon started, 56 s after the burst's bans).

**It does not show** a false-positive rate: the logs do not record how much benign exposure each
run had.

### M6. Time to mitigate

**Verdict: supported as bounds per rule, not as one number.**

**Wording.** "Per bot, in the suite's seven complete runs, the L7 rate rule banned in 0.06-1.13 s, the L4 volumetric rule in
0.41-1.25 s, the L4 SYN rule in 0.50-3.82 s (0.50-1.97 s but for one bot), and the SlowConn and
low-SYN rules in 3.5-4.7 s. The slow-rule times are set by the number of consecutive one-second
polls the rule requires (3 and 4), plus where in the poll the attack began."

**Evidence** (`TTM_Exact_By_Bot` and `Engine_By_Bot` in the `scenario_results.csv` of the
seven complete suite runs, four at the default profile and three tolerant; the table is the last one
of `2026-10-20_audit-derived/suite_compare.md`):

| Engine | Bots | Time to mitigate (s) |
|---|---|---|
| `l7_rate` | 77 | 0.06-1.13 |
| `l4_volumetric` | 126 | 0.41-1.25 |
| `l4_syn` | 42 | 0.50-3.82 |
| `l4_slowconn` | 40 | 3.52-4.66 |
| `l4_lowsyn` | 35 | 3.46-3.99 |

These bounds are the suite's. In the harm benchmark's P2 (HB3: another setting, about 119 req/s a source
on route C1) the same `l7_rate` rule banned the 50 attack identities in 0.603-1.723 s (median 0.868 s).
SlowConn banned nothing under the tolerant profile, so its row is the four default runs. The median
of the same flood scenario differs between runs by up to a factor 3.1 (SYN flood: 0.50 to 1.56 s;
IP fragmentation 2.6, UDP 2.4). The slow scenarios differ by at most 1.3 (R.U.D.Y.: 3.57 to 4.64 s).
The 3.82 s of the SYN rule is one bot of the multi-vector scenario in one tolerant run (the other
four bots of that run: 0.13-0.41 s) (inference: it competes with a 0.85 M pps flood for the server's CPUs; not examined).

**Would settle a single number.** A distribution over at least 10 default-profile runs (not run);
seven complete runs bound it.

### M7. Slow attacks are mitigated

**Verdict: not supported.**

**Wording.** "The SlowConn rule bans the suite's Slowloris (8 sockets per bot) and R.U.D.Y.
(10 sockets per bot) in 3.5-4.7 s at its default threshold of 8, and bans neither under the tolerant
threshold of 180: 0 of 15 bots each in three runs (EXP-B). Slowloris opens exactly the rule's
threshold of 8 concurrent connections, so the default-profile scenario shows detection at the
threshold."

**Evidence.** `test_distributed_suite.py:1742` (`N = 8`) and `:1785` (`N = 10`);
`control_plane.py:133-135` (at least 8 established connections, under 250 bytes per interval, 3
consecutive polls); the bans in M6; `2026-10-20_expb-tolerant-profile-suite` (the other eight
scenarios stay at 5/5, so the loss is exactly the two slow attacks, as predicted before the run).

**It does not show** protection against a slow attack. A client with 7 sockets passes the rule.
`docs/REPORT.md` F-10 reports that Nginx's own timeouts and body limit neutralise both scenarios
even unprotected (claimed); EXP-B is consistent with it: during the two unbanned attacks the
legitimate clients were not hurt (1019 and 1000 requests, all served). The tolerant profile raises
the SlowConn threshold to 180 (`control_plane.py:181`) and bans neither scenario (EXP-B). The
L7 track's 6-socket slow families were caught by no engine (`docs/L7_GRU_DESIGN.md`, audit note 8).

**The daemon's R.U.D.Y. error-log rule (`l7_rudy`) is inert with nginx 1.28.3** (`docs/EVALUATION.md`, H-26). It matches a "while reading client request body" line that nginx 1.28.3 never writes: the string
is in neither its sources nor the installed `/usr/sbin/nginx` (0 matches, against 1 for "reading client
request headers"), an HTTP/1.1 body timeout ends in a 408 with no error-log line, and none of the VM's 15
Nginx error logs has such a line. It made none of the 710 bans of the census (52 logs) and none of all
1,487 bans in the 115 distinct non-empty ban-event logs under `results/`. Every R.U.D.Y. bot that was
banned (50, in the daemon runs of five campaigns) was banned by SlowConn (8 or more connections); under
the tolerant profile none was banned (EXP-B). The suite's R.U.D.Y. also declares a 1 MB body
(`test_distributed_suite.py:1793`) against `client_max_body_size 64k` (`nginx.conf:75`), which Nginx
answers with 413 before it reads the body (inference from the configuration; not seen in a published log). The suite therefore never exercised this rule.

**Would settle it.** Slow attacks around and below the threshold, at default Nginx timeouts.

**Result of P4 (P4b), 2026-12-26.** The registered rule of `docs/P4B_DESIGN.md` section 7 reads **mitigated with collateral** for the per-connection rule `l4_slowconn_pc` against
Slowloris, and the tool (`eval/p4_outcome.py`) prints "M7: not supported" for this scope, so the verdict of M7 stays **not supported**. Scope: profile R with buffered uploads,
250 Slowloris sources, a cap of 500 address bans in any 60 s, thresholds 20 s / 16 B/s / 2, 10 of 10 valid blocks, one host. The attack harmed the unprotected server in 10 of 10 blocks (Q(C) - Q(U)
20.66 percentage points on average, 95 % interval 17.05 to 24.27). Condition (a) is met (Q back at 0.99 of the control 37 to 54 s after the attack's start, limit 90 s) and (b) is met; **(c) is not met**:
two legitimate addresses were banned, both by the rule `l4_lowsyn` and not by the per-connection rule, which banned all 250 attack addresses in each of the 10 M_pc runs and no legitimate address and closed
no legitimate connection. The comparison of M_pc with M_def has no reading (9 valid blocks, 10 needed). The result says nothing about other slow families, other levels or caps,
the suite's default thresholds, or another host. It is a POST HOC repeat of an invalid campaign. Caveats: block 3102 ran with the host off mains at least once for an unknown time, and three web-server starts
were refused and repeated (`docs/P4B_DESIGN.md` section 14). Evidence: `results/2026-12-26_p4b-campaign-repeat/` (`reading/outcome.json`, `reading/report.txt`), with the phases before it in
`results/2026-12-25_p4b-trial-health-ladder-validation/` and the invalid first campaign in `results/2026-12-25_p4b-campaign-invalid/`. The thesis reports this as the result of P4.

## Machine-learning claims

### L1. The XDP-fed GRU adds detection value

**Verdict: contradicted for the suite's attacks in the deployed configuration,** where a rule banned
every attacker first. The GRU was never run alone and the suite has no attack the rules miss, so its
value on such an attack is untested. The thesis answers G1 the same way: negative for the attacks of
the suite (`sec:wyniki_gru` and `tab:odpowiedzi_g` in `thesis/main.tex`).

**Wording.** "The GRU fed with XDP flow telemetry banned no attacker in any recorded run: in the 37
distinct ban-event logs recorded with it on (52 logs and 710 bans in all) it made no true ban and
one false ban. A heuristic bans the same IP
first in every scenario, and the model's inputs let it learn tool and TCP-stack fingerprints
(request size) rather than behaviour. It is off by default since 2026-10-19."

**Evidence.** `events_census.md` (audit-derived directory; the converted prototype
campaigns of 2026-10-12 folded in on 2026-10-21): `gru` 1 of 710 bans, a legitimate client. Of the 52
distinct logs, 37 come from daemons with the XDP-fed GRU on (36 recorded before the `xdp_gru` field
existed, when it was the default, and the pre-change baseline), 14 are L7-track logs with it off and 1
is empty; the 12 logs and 330 bans added by the prototype campaigns hold no GRU ban. `docs/ML_INVESTIGATION.md` §1: the GRU never decides before a heuristic bans
the same IP; with only the request size changed, held-out R.U.D.Y. detection goes from 19-29 % to
100 %; the CIC-IDS2017 AUC of about 0.1 depends on how benign hosts are sampled (0.115 per host,
0.52 per flow). `control_plane.py:122`: `XDP_GRU` defaults to off.

**Never run alone** (all published start events). Of the 233 `start` events under `results/`,
161 carry `gru_only` and all of them have it false; the 72 without the field are the converted
prototype campaigns of 2026-10-12, and every one of the 236 `provenance.json` files that name
`GRU_ONLY` says false. The GRU's standalone detection is therefore untested; in the deployed
configuration the rules banned every attacker first.

### L2. The Nginx-log GRU adds detection value

**Verdict: not supported.** The pre-registered verdict is *no advantage*.

**Wording.** "In the pre-registered evaluation P5c.4 (five seeds and a soak; 20 attacker IPs, 100
benign IPs) the log-fed GRU caught 20 of 20 attackers and flagged 9 benign IPs. Per-(IP, UA)
sustained-rate rules and the tabular HGB baseline, tuned on the same runs, caught 20 of 20 and
flagged 2. The GRU also missed the usability criteria (9 % of benign IPs flagged against a 5 %
budget; 1.8 against 1.0 false positives per client-hour in the soak)."

**Evidence.** `results/2026-10-16_l7-p5c4-eval/p5c4_report.md`; `l7_roles_p5c4.md`
(audit-derived): B4 at the deployed 0.95 x 3 flags 3 of 100.

**Scope of the negative result.**
* The baselines are tuned on the evaluation runs (oracle), which favours them; B4 at the deployed
  setting still flags fewer benign IPs than the GRU (3 against 9).
* Tuned the same way, the GRU does no better. A continuous threshold sweep, whose replay reproduces the
  live would-ban IPs in 5 of 5 runs, gives 0 of 20 attackers at 2 or fewer benign flags, 10 of 20 at 3
  (15 of 20 with a consecutive count of 1), and 20 of 20 only at 5 flags, which are the held-out
  `api_bulk` client in every run (computed from `results/2026-10-16_l7-p5c4-eval` by the independent verification of 2026-10-29; its replay script is not in this repository).
* The rules' win is a knife edge. Of the 54 B2 and 48 B3 settings, one each reaches 20 of 20 at 2 or
  fewer benign flags (`key:mean60s>10` and `key:r=10,b=100`) (recomputed from the runs' `baselines.json` and `manifest.json`). For the 60 s mean per key, any threshold in [9.75, 11.15) rps
  does it, a window 1.4 rps wide (same verification).
* The attackers do not harm anyone: benign success is 1.0 and the median server time 2.0 ms with
  and without a fast attacker active, in all five runs (`l7_harm_p5c4.md`). The result shows that
  a model can classify labelled clients, not that it mitigates anything.
* Units: 20 "attackers" are 4 roles in 5 seeds and the 100 "benign IPs" are 20 roles in 5 seeds.
  Attackers have no netem profile in any run, benign clients are spread over four. The GRU
  flagged a 60-asset browser exactly when its profile was `perfect` (4 of 4 such browser-runs,
  0 of the other 6).
* The hard negative `api_bulk`, specified at 15-20 rps, ran at 2.5-4.4 rps in four of five runs
  (`l7_rates_p5c4.md`).

**Suggested framing.** A negative result with a precise scope: in a controlled testbed, neither an
XDP-flow-fed nor an Nginx-log-fed GRU added detection value over deterministic rules. A learned
model was unnecessary for the threat classes this testbed contains. Not "a niche was found":
every pre-registered niche test is negative.

### L3. A sequence model is needed

**Verdict: not supported.**

**Wording.** "Shuffling the order of the requests in every scored window changed 60 of 29 171
window decisions (0.21 %) and no IP-level decision. Reversing the order caught the same 20
attackers and dropped 2 of the 11 benign flags. On this data the trained model's decisions hardly
depend on order."

**Evidence.** `order_ablation.md` and `.json` (audit-derived directory; tool
`ml/order_ablation.py`). Single windows can still move by up to 0.98 in probability (mean 0.003),
so the effect is negligible, not zero. This tests the trained model on this data; it does not
show that no model could use order. It tests the Nginx-log GRU only: no published result tests the
XDP-fed GRU's dependence on order (the thesis's G5 answer for it is "not studied"). The P4 sentence
"sequence modelling earns its place" is not supported (the GRU's lead over the HGB at P5c.3 is one
credstuff client, six (IP, UA) groups; `docs/L7_GRU_DESIGN.md`, audit note 3).

### L4. Static thresholds face a collateral-damage-versus-evasion dilemma

**Verdict: partly supported; scope it to per-IP peak and connection-count rules.**

**Evidence.** The benign side is measured for per-IP peak and connection-count rules (M5:
the 60-asset browser under the rate rule, NAT gateways under SlowConn). The evasion side is true by
construction: the attacks were calibrated at most 45 rps against a tolerant rule of 108 rps
(`docs/L7_GRU_DESIGN.md:125` and `:612`, a design figure (claimed); in the recorded P5c.4 traffic the
fast attackers' `l7_rate` rule rate peaked at 15.8-34.0 rps, so none is caught at 50 or 108). The
lowest per-IP threshold that catches a fast sub-threshold attacker also bans legitimate 60-asset browsers
and CGNAT pools: in the plan simulation a threshold low enough for the 45 rps attacker (below about
44 rps) bans 6 configurations of 2 benign kinds, not 6 kinds, and in the recorded traffic any threshold
below 34.0 rps bans 13 benign IP-runs of the same 2 kinds (independent verification of 2026-10-29, from `results/2026-10-16_l7-p5c4-eval` and `ml/l7_admissibility`). Rules
keyed on (IP, UA) with a sustained rate escape the dilemma: B2 caught 20 of 20 at 2 benign flags.
For the connection-count rule both sides are now measured: raising SlowConn from 8 to 180, which
stops the false bans of CGNAT gateways, loses the suite's Slowloris and R.U.D.Y. in 3 of 3 runs
(EXP-B).

**Would settle it.** A threat class where per-key sustained-rate rules also fail, with measurable
harm (`docs/L7_GRU_DESIGN.md` §7 admission rule).

### L5. P3: the learning curves of the L7 v2 models on entity-disjoint captures (view level)

**Verdict: a registered outcome, supported with scope: the GRU curve flattened at 50 % of the training entities, the HGB curve
at 10 % only, the LR curve and the GRU with shuffled order not flattened at any fraction, and no ranking of the models.**

**Wording.** "On 18 entity-disjoint captures (four for training, four for validation, ten for evaluation), scored once at the
view level with selections frozen before any evaluation capture was read, the pooled entity recall of the GRU is flattened at
50 % of the training entities (recall 88.73 [86.78, 90.67] at 50 % against 89.84 [87.65, 91.86] at 100 %); that of the HGB is
flattened at 10 % only: at 25 % and 50 % it lies above its recall at 100 % with the interval of the difference below 0, and the
registration has no word for a decline. The LR curve and the GRU with shuffled order are not flattened at any fraction. No
curve is 'still learning'. No ranking of the models is claimed: both the GRU and the HGB curves are flattened, so the rule
compares them at 100 %, where the HGB - GRU difference is 2.35 pp [0.23, 4.58], below the 10 pp threshold. The HGB - LR difference at
100 % (12.05 pp [10.09, 14.10]) is not ranked, because the LR curve never flattened. 'Sequence helps' is not claimed; the gap
GRU minus GRU with shuffled order, a secondary metric, is 19.82, 19.19, 21.06 and 17.50 pp at 10, 25, 50 and 100 %, every 95 %
interval above 0, and the registered rule does not turn it into that claim."

**Evidence.** `results/2026-12-09_p3-learning-curves/` (its `README.md`): `score_curve/curve.json` (`estimates`, `decision`),
`score_curve/summary.md`, `sel_curve/selection.json` (selection frozen at commit `dee49f7a` of 2026-12-09, recorded in
`docs/P3_DATASET_DESIGN.md` section 13), `precision/precision.json` (precision check,
`docs/P3_PRECISION_DEPARTURE_2026-12.md`) and `recomputation/p3_reread.py`, which reproduces the flattened fractions and "no
ranking" from the stored estimates (not the bootstrap). The rule is section 6.3 of the design note, with constants in
`ml/p3_prereg.json`, applied by `decide()` in `ml/learning_curve.py`. 18 of 18 captures valid; no invalid run.

**Scope.** View level only. 18 captures of 2026-12-08 on one VM (seeds 1001-1004 training, 2001-2004 validation, 3201-3210
evaluation), under keep-awake loops, on a host whose guest timer wakes late; the ten evaluation plans keep 70 % of every benign
specification of count above 1. Recall is pooled over 2,100 evaluation attack entities of five groups (C2, C3a, C3b at M1,
C3b at M2 and the held-out C3b at M3, which is present in the evaluation captures only); the pooled recall contains the
held-out group, and the per-family means are descriptive. The attack sizes are multiples of each family's knee as recorded in
the manifests; C3a and C3b@M2 have no knee (`no_knee` true), so they ran at the top tested level and not at a knee. For the HGB
and the LR the 15 fits of a cell are 5 distinct models below 100 % and 1 at 100 %. Each fit's operating point is frozen on the
validation captures at the 1 % benign budget.

**It does not show** a ranking of the GRU, the HGB and the LR, any request-level result (the request-level curves were not
run), that the order of the requests helps, or anything for other attack families, levels or hosts. Not verified: that scoring in
chunks equals scoring on the whole set bit for bit, and the view-level age-only baseline.

**Would settle the rest.** The request-level curves.

### L6. Follow-up evaluation: the XDP-fed GRU on CIC-IDS2017 with sensor-layer inputs

**Verdict: the outcome of the note's section 9 is "sensor-layer inputs suffice"; "sequence helps" is not met.** This is a
follow-up evaluation specified in `docs/CIC_FLOW_GRU_DESIGN.md` on 2026-12-12, before any flow, label value or feature of the
dataset was read. It is separate from the registered experiments P1-P4. **It does not change L1 or any registered verdict**
(note section 12); L1 is about the suite's attacks in the deployed configuration, and this evaluation is about the GRU's detection
of held-out DoS tools in one public dataset.

**Wording.** "With inputs prepared as the deployed XDP sensor sees traffic, and with hosts and tools held out, the GRU exceeded both
the rate threshold and the gradient-boosted trees (HGB) by at least 10 points of the held-out tool's attack polls flagged
(difference of medians over 5 seeds), with no more benign test hosts flagged than they flag, on three of the five held-out tools:
DDoS, DoS GoldenEye and DoS Slowhttptest. The reading fixed in the design note is 'sensor-layer inputs suffice'. DoS Slowhttptest is near the
margin: the difference of medians is 11.34 points (the note marks 8 to below 12 as near the margin), and the median of the per-seed
differences is 6.06. On DoS Hulk the GRU has no operating point in 5 of 5 seeds (share counted as 0), as have the shuffled GRU, HGB
and the rate threshold. On DDoS, HGB, the logistic regression and the rate threshold have no operating point in any seed, so the
GRU's difference is a difference to zeros. The GRU with shuffled snapshot order is within 1.89 points of the GRU on every tool, so
'sequence helps' is not met and 'method limited' is false."

**Scope** (note section 12): "CIC-IDS2017 laboratory network, scripted benign users, few attacking machines (one attacking address
in all episodes), features extracted as the deployed XDP sensor sees traffic". Five held-out tools, 12 benign test hosts, 5
initialisation seeds, feature variant A (7 features). The extractor does not reproduce the sensor's table limits, the daemon's
other engines, banned sources or the sensor's rare lost counter updates, and its equivalence check passed on the fifth capture
only, under the note's departures 1-3 (post hoc, approved by the author before the next capture). The operating points are chosen
on one validation tool per fold at a budget of 0 benign validation hosts; the results are not an estimate for other networks.

**Evidence.** `results/2026-12-14_cic-flow-gru/` (its `README.md`): `fit/readings.json` (`outcomes`, `per_tool_conditions`, `per_tool`,
`differences`, `readings`: the output of `ml/cic_readings.py`, which holds the judgements of section 9 of the note), `fit/measures.json`,
`fit/bootstrap.json` (GRU on the benign side, share of benign test hosts flagged 0.10 [0.00, 0.283]), the gates in `gates/` and the five
equivalence verdicts in `equivalence/attempt1` to `attempt5/`. The run history (equivalence attempt 1 INVALID, attempts 2-4 FAIL,
attempt 5 PASS under departures 1-3; fit attempt 1 ended by the kernel's out-of-memory kill and was re-run unchanged except for
sequential fits) is in [`PROJECT_HISTORY.md`](PROJECT_HISTORY.md), phase 11. How to recompute the readings:
[`GUIDE.md`](GUIDE.md), section 8.

**It does not show** that the GRU would detect these tools on another network, with benign traffic of real users or with several
attacking machines; that the GRU helps in the deployed daemon (L1 stands); or that the order of the snapshots matters (the
shuffled GRU matches it). The fits themselves (`fit/measures.json`) can be recomputed only from the window and probe arrays, which
are not published; the readings are recomputed from the published fit outputs.

**Would settle the rest.** A second network with real users, and attacks from several machines.

## Method claims

### Q1. The results are reproducible

**Verdict: supported for what is published.**

**Evidence.** Every campaign published by 2026-11-11 except `2026-10-11_superseded-dup-mac` has a
`SHA256SUMS` that verifies. Their analyses regenerate byte for byte. The second review also re-ran the
verdict reports and retrained the P5c.3 model (seed 0, 25 epochs, about 80 s on CPU) and got
identical files. The audit-derived directory regenerates from `results/` alone. All published figures
regenerate byte for byte with matplotlib 3.11.2, the version `requirements.txt` pins (checked
2026-10-29). Two exceptions: `2026-10-16_l7-p5c-baseline/p5c1_report.json` gains one key
(`heuristics`) when regenerated with the current report code (`ml/p5c_baseline_report.py:139`, changed
at 6d6f0e6 after the file was published; no number changes), and two loadtool-validation campaigns
(`2026-10-22_loadtool-validation-run2` and `-v3-repeat`) carry a `NOTES.md` that their `SHA256SUMS`
does not list.

**Limits.**
* The prototype campaigns of 2026-10-12 behind the addendum's cross-mode claims have been published
  since 2026-10-21, and 129 of the 139 comparisons with the addendum's numbers that rest on them match
  (`results/2026-10-21_prototype-claims-check/`). They were converted from prototype-harness files
  with documented approximations (attack start, event times, unseeded client profiles). Not in the
  repository: the kernel log of the EXP-1 runs, EXP-0, and the EXP-5 benchmark output.
* L7 runs published before 2026-10-20 record the commit but no dirty flag; since 9202f61 the L7
  runners record commit, branch and dirty state and refuse a dirty tree.
* The deployed XDP-GRU cannot be rebuilt from the repository alone: its training flows and the
  CIC data are not in `results/`.
* Also outside `results/` (the thesis lists the same in `sec:wyniki_wiarygodnosc`): the output
  behind the L7 pipeline's measured costs (`bench/l7_ingest_bench.py`), the data of the XDP-fed GRU's counterfactual
  experiments (`docs/ML_INVESTIGATION.md` section 3), and the raw data of the harm benchmark's
  calibration session of 2026-11-04, so the frozen record
  (`bench/calibration/ddos-mitigation-2026-11-04.json`) cannot be re-derived from the repository.
* The raw data of the re-calibration's steps R1-R4 (2026-11-15 and 16) are published as
  `results/2026-11-15_harm-recalibration/` (2026-11-17). Re-running the project's own functions on the
  published runs reproduces the capacity, the three ladders, the reference and R4's verdict with 0 mismatches,
  and the freeze writes a file byte-identical to `bench/calibration/ddos-mitigation-2026-11-16.json` (its
  `recomputation/`; HB2).
* P2 and R4 (`results/2026-11-16_harm-p2-hg4/`, published 2026-11-16) are scoped differently. For P2-2b
  the project's judge (`eval/harm_gate.py` at 18386ed), re-run on the raw run files, reproduces gate.md
  byte for byte and gate.json up to one final newline that the command line adds; an independent
  pure-Python recomputation from the raw request records, ban files and run metadata gives the gate's
  figures with 0 mismatches. Both are published with the data (`recomputation/`). No such re-run was
  made for R4: its means and differences were recomputed from the per-round values in its `drift.json`
  only (0 mismatches).
* Re-checked on 2026-11-12: all 33 campaigns with a `SHA256SUMS` verify, the drift check of HB1
  included (3,696 files). Sixteen of its step files are published redacted (hardware addresses of the
  VM's network cards, the app's command lines); `steps/REDACTIONS.tsv` gives each one's hash before and
  after.

### Q2. The L7 track was pre-registered

**Verdict: supported with scope.** The verdict rule and its code (`ml/p5b_report.py`, 241e927)
were committed before the runs they judge and never modified afterwards. The track was iterated
after a negative verdict (P5, then P5b, then P5c), each step changing the test; the iterations and
their direction of bias are listed in the review report §6.2.1. Say "pre-registered per
iteration, with the post-hoc iterations listed". Most of those iterations favoured the GRU, so
the negative verdict is not an artefact of bias against it.

## Harm-benchmark claims

### HB1. The frozen calibration record of 2026-11-04 holds on the host of that time (the desktop, 2026-11-08 to 11)

**Verdict: not confirmed.** The drift check failed twice, and its three repeats gave no reading.
**No claim rests on this record**: no campaign has been judged against it, and none may be. (HB2 and HB3
rest on the laptop's record of 2026-11-16.)

**What it judged.** Before any campaign, `bench/calibrate.py drift` checks that the host still reproduces
the `drift_reference` of `bench/calibration/ddos-mitigation-2026-11-04.json` (status `frozen`, record hash
`cff6e515...`, measured on kernel 7.0.0-38 with 9,426 MiB of guest memory): a 120 s legit-only probe (Q
100 %, p95 0.079 s) and one attack run per family at its knee (cheap static flood at level 2, Q 95.81 %;
costly export flood at level 4, 75.32 %; costly search flood at level 4, 63.37 %). Q is the share of
legit requests answered 2xx within their route's SLO. The single-run rule (chosen post hoc on
2026-11-04, before any campaign data) passes the probe within 2 pp of Q and 25 % of p95, and an attack run
within 10 pp of Q and a factor of 2 of p95. The check judges the record, not a mitigation.

**Result** (`results/2026-11-11_harm-drift-check/`: `README.md`, and `analysis/drift.json`,
which judges every run again from the published files and agrees with each recorded verdict). The packet of
2026-11-08 failed twice: export Q -20.07 pp, then cheap Q -17.27 pp. Its three repeats, governed by a
quiet-repeatability pre-registration written after the packet of 2026-11-08 failed (`preregistration/`, labelled post hoc),
gave no reading: host resets cut both packets of 2026-11-10, and in the packet of 2026-11-11 the second invocation stopped when the
origin refused its own start-up cost check (routes 26-68 % above the frozen costs on a slowed host) and
the third never started. All 5 complete attempts (5 `drift.json`, every one `ok=false`) are outside the
single-run rule, in both directions: export -20.07, cheap -17.27, export +10.07, cheap -85.09 (an attempt
that the session's own activity disturbed, which the rule keeps), export +10.74 pp. The record is not
confirmed on the desktop host of 2026-11-08 to 11.

**Configuration** (`environment.json` of every run): kernel 7.0.0-42 in every attempt, against
7.0.0-38 in the record; guest memory 9,426 MiB on 2026-11-08 and 7,422 MiB from 2026-11-10 on; every run at commit
1cdda9b with a clean tree.

**It does not show** which of the kernel, the memory, the host's slow stretches (a few minutes to about
50 minutes at a time, measured with an idle guest) or the spread of single runs at a knee made the
attempts fail. Each attack reference is one run, and the drift runs use other seeds.

**Would settle it.** A new calibration and its drift check, each pre-registered before its data.
Superseded on 2026-11-16 by HB2: the VM moved to another PC (the laptop), on which the 2026-11-04 record
cannot apply (its route costs are another CPU's), and a new record was calibrated and confirmed there.

### HB2. The harm benchmark was re-calibrated on the laptop under its pre-registration, and the record holds in a later window

**Verdict: supported with scope** (the laptop as it ran; one confirmation window after one reboot).

**Wording.** "The harm benchmark was calibrated again on 2026-11-15 and 16, on another PC (an AMD Ryzen 7
7730U laptop, VirtualBox 7.2.10), under a pre-registration approved before any of its data. The record was
frozen on 2026-11-16 and confirmed, after a reboot of the VM, in a later window within the stated
tolerances, for the legit probe and for all three attack families (the export flood with the wide-spread
label). It says nothing about the desktop or the record of 2026-11-04."

**Evidence** (`bench/calibration/ddos-mitigation-2026-11-16.json`, status `frozen`, record hash
`7005a2edfcbf0aca...`, file sha256 `e6b88a8564bbd67c...`): host AMD Ryzen 7 7730U, VirtualBox
7.2.10r174163, 8 vCPUs, 7,422 MiB, kernel 7.0.0-42; route costs C0 0.0055, C1 5.11, C2 2.65, C3 42.71,
C5 231.96 ms (1.43-1.50 times the 2026-11-04 record's on C1-C5); C_slo 84.5 and C_sat 241.3 req/s (the
same grid levels as on 2026-11-04); rho 42.25 req/s; knees cheap 4, export 4, search 2 (2, 4 and 4 on
2026-11-04). Reference, 5 rounds (mean Q; geometric mean p95): legit 99.99 %, 81 ms; cheap 4.66 %
(SD 1.58 pp), 872 ms; export 45.48 % (SD 5.77 pp: frozen with the wide-spread label), 585 ms; search
98.12 % (SD 0.60 pp), 197 ms. Tolerances (Q pp / log2 p95): cheap 5 / 0.5, export 10 / 0.61 (10 pp is
the formula's cap; k s = 12.6 pp), search 5 / 0.5; legit 2 pp and p95 within 25 %. R4, 3 rounds (`results/2026-11-16_harm-p2-hg4/`, R4's
`drift.json`): legit Q 100.00 %, p95 1.02 times the reference; cheap -0.30 pp / -0.08; export
+2.48 pp / -0.43; search -1.67 pp / +0.07: confirmed for every family. Rules:
`docs/RECALIBRATION_2026-11_PREREG.md` (sha256 `5c22334d...`; approved 2026-11-15, before R1), the host
check `docs/HS1_PREREG.md` (passed 2026-11-14, its pause rule at the boundary: three 6-s spacings between
samples that are normally 5 s apart, and the rule counts gaps above 6 s).

**Labels.** The re-calibration itself and its tolerance rule were written after the drift check's data
(HB1), and the pre-registration says so (post hoc in that sense). Departure 1
(`docs/RECALIBRATION_2026-11_DEPARTURE_1.md`, post hoc, approved before R2a resumed): H7 reads the
monitors 2 s after a run's window; R1 and the first 15 runs of the cheap ladder (11 valid, 4 set aside
by the race) were judged before it, every later run after it; the four set-aside runs were never used.

**It does not show** anything about the desktop, the 2026-11-04 record, or the laptop in a window after
a later reboot without a new drift check. The raw data of R1-R4 are published
(`results/2026-11-15_harm-recalibration/`), and the capacity, the knees, the reference, the record and R4's
verdict re-derive from them (its `recomputation/`, Q1).

**Would settle the rest.** A drift check before any later campaign
that does not start in R4's window (the pre-registration requires it).

### HB3. P2: the daemon with XDP enforcement keeps legit service quality where the attack harms the unprotected server

**Verdict: contradicted at the pre-registered 0.99 ratio** (P2 outcome of M_xdp: NOT MET; gate PASS).
Scope: one family (the cheap flood of route C1 from 5 sources), one level (8, twice the cheap knee),
one host (the laptop), M_xdp only (M_limits and the GRU not in P2); obtained after a post hoc fix of the
attack's launch (K23).

**Wording.** "In P2 (10 blocks of C, C', U and M_xdp, every run host-checked), the flood harmed the
unprotected server in 10 of 10 blocks (gate PASS: dQ +98.49 pp [98.17, 98.81], dL +3.33 [2.92, 3.75]).
With Nginx's limits and the daemon banning into XDP, no legit identity was banned and all 50 attack
identities were (median time to mitigate 0.87 s, max 1.72 s), but Q(M)/Q(C) was 0.937-0.974 against the
pre-registered 0.99 in every block: protected 0 of 10, so the outcome is NOT MET. Descriptively, the loss
fell in the first 2-3 s of the attack, as answers over the SLO."

**Evidence** (`results/2026-11-16_harm-p2-hg4/`; P2-2b's gate.json sha256 `cbf4d20e...`, gate.md
`efe36cbd...`): 41 runs, 0 host-invalid, 0 unsound, 0 re-runs; attack start error -0.004 to +0.052 s.
Unprotected fails 10 of 10 (needs 9); protected works 0 of 10 (needs 9); Q(M_xdp) 93.7-97.4 %, Q(C)
99.9-100 %, Q(U) 0.9-2.2 %; legit identities banned 0; attack identities banned 50 of 50; refused legit
requests in the window 0. The rule (`eval/harm_gate.py`, `P2_OUTCOME`: 90 % of at least 10 blocks; dQ >= 10 pp
or p95 ratio >= 2 for the unprotected server; Q(M) >= 0.99 Q(C) and no legit identity blocked for the
protected one) was fixed before any protected run and not changed. The spec
`bench/scenarios/cheap_static_flood_hg4.json` (sha256 `aa43c844...`) is at level 8, about 119 req/s a
source, above the L7 rule's 50 req/s and limit_req's 30 r/s; it was written on the new record after the
freeze and before P2-1, as the pre-registration allows. R-3's NO READING conditions do not hold: kernel,
MemTotal, commit and record hash constant over the 41 runs, chrony within 3 ms, one resume (two packets),
about 2 h, no legit ban. The strict validity profile (computed, not judged; the record's profile is
`relative`) would fail the 4 runs of block 1 (one `mobile_bad` stream, not counted in Q: slip p99 54-55 ms
against 50 ms).

**No drift check of its own.** P2-2 and P2-2b ran in the same boot of the VM as R4 (from
2026-11-16 11:19:37Z), 2-7 h after it, in a window that the author set by decisions recorded before each
campaign's data, instead of a later drift check; H1 checked the host's speed against the
record in every run.

**Descriptive, not judged.** HRR 0.96 [0.95, 0.97] on Q and 0.92 [0.88, 0.96] on log2 p95.
Per-second Q of M_xdp (judged links): 31-59 % in second 0, 17-79 % in second 1, 92-100 % in second 2,
100 % in 418 of the 420 run-seconds from 3 to 44; 31-77 requests lost per run, every one answered 2xx over
its class's SLO, none refused or failed. P2-2's four valid blocks, read only after P2-2b ended: Q(M)/Q(C)
0.956-0.979, no legit ban, median time to mitigate 0.857 s; but in those M_xdp runs the attack began
0.21-0.44 s before the window, so part of the pre-ban loss may fall outside it. The 0.99 ratio leaves
about 0.45 s of full loss in a 45-s window. (control_plane.py:1536-1539) The L7 rule bans a source
when the requests it has seen in its window divided by max(elapsed, 1 s) exceed 50, i.e. at the 51st
request inside the first second, which at about 119 req/s can come after about 0.43 s; the measured time
to mitigate was 0.603-1.723 s (median 0.868 s). (inference) The pre-ban loss and its backlog exceed the
margin. A simulation on the fake host on 2026-11-11, before any P2 data, gave NOT MET with a daemon
banning every source at 0.96 s (Q(M)/Q(C) 0.984-0.993, 4 of 10 blocks), so the outcome was foreseen as
possible; its attack was weaker (the unprotected server lost about 30 % there, against dQ about 98.5 pp
here), so its ratios are no prediction for this level.

**Labels.** P2-2 (the first campaign) was INVALID by its own rule: it stopped after 5 blocks, 4 of them
valid, with both block re-runs spent; 3 runs were unsound because the attack began 0.51-0.52 s before the
baseline's end (limit 0.5 s). The cause was a defect of the executor's attack launch: (inference from the run files and the code) the fixed 2.9 s start-up assumed for the legit engines was too short (P2-2b saw
3.06-3.46 s). The pre-data rule R-5 allowed one repeat campaign after an INVALID only for environmental
reasons, decided before any arm figure of the invalid one is read; this cause was not environmental.
Before any arm figure of P2-2 was read, the author decided to fix the launch and repeat once: a post hoc decision. K23 (`docs/HG1C_DESIGN.md` departure 42) launches the attack from the engines'
observed start; only the verdict, the reasons, run soundness and the attack's start errors of P2-2 were
read before it. P2-2b is that single repeat; after NOT MET no further P2 campaign runs.

**It does not show** anything about other families, levels, hosts, the limits-only arm or the GRU. It does
not concern the bans themselves (every attacker was banned, no legit client was): the quality criterion is
what fails, in every block, by the pre-registered rule.

**Would settle the rest.** Campaigns of the other families and levels and of the limits-only arm, each
preceded by a drift check when it does not start in R4's window; a criterion that judges the time before the
first ban separately would need its own pre-registration before data.

## Corrections to the review report (2026-10-19)

The report is checksummed and lives outside the repository; its corrections are recorded in an
addendum next to it. They matter here because three sentences were stronger than the data:
1. "71 ban-event logs, 529 bans" counted a published log and its raw copy twice. By content there
   were 39 distinct logs at review time and 52 now (66 files, 14 byte-identical copies, 710 bans,
   the prototype campaigns of 2026-10-12 included since 2026-10-21).
2. "Daemon above unprotected in 9 of 9 runs, sign test p = 0.002" is withdrawn as inference (M3).
3. "The GRU does not use order" is refined to "order has a negligible effect" (L3).

## Check it offline

```bash
sh results/2026-10-20_audit-derived/regenerate.sh      # PYTHON=... if ./venv is elsewhere
(cd results/2026-10-20_audit-derived && sha256sum -c SHA256SUMS)
sh results/2026-10-21_prototype-claims-check/regenerate.sh
(cd results/2026-10-21_prototype-claims-check && sha256sum -c SHA256SUMS)
for c in results/20*/; do                              # prints only failures
  if [ -f "$c/SHA256SUMS" ]; then
    (cd "$c" && sha256sum --quiet -c SHA256SUMS) || echo "FAILED: $c"
  fi
done
./venv/bin/python -m unittest discover -s tests
```

## What was run on 2026-10-20 and what remains

Run with the user's approval (root; Nginx, XDP, namespaces and traffic; `docs/EVALUATION.md`, "Side
effects of a suite run"), one after another, from the audit worktree at commit 618b2fc:

| Run | Command (from the repository root) | Time | Result |
|---|---|---|---|
| Full suite on the 2026-10-19 defaults | `sudo python3 eval/run_campaign.py --modes xdp --runs 1 --seed-base=-1` | 11 min | `2026-10-20_regression-after-audit-defaults`: 10/10 PASS (M1, M6) |
| EXP-B, tolerant profile | `sudo env HEURISTIC_PROFILE=tolerant python3 eval/run_campaign.py --modes xdp --runs 3 --seed-base 200 --out /var/tmp/ddos_campaigns/20261020_tolerant-suite` | 33 min | `2026-10-20_expb-tolerant-profile-suite`: prediction held (M7, L4) |
| EXP-A, knee with 10 paired blocks | `sudo python3 eval/run_campaign.py --operating-point knee --scenarios 4 --runs 10 --attack-duration 30 --seed-base 100` | 62 min | `2026-10-20_expa-knee-10-blocks`: three contrasts supported (M2, M3, M4) |

Still open (not run), each needing a VM workload and the user's approval, or offline work:
* A distribution of the time to mitigate over at least 10 default-profile runs (M6).
* Slow attacks around and below the SlowConn threshold (M7) outside the scope of P4b (`docs/P4B_DESIGN.md` section 14): other levels, slow POST,
  other server configurations, and the comparison of the per-connection rule with the default daemon.
* A live `hping3 --rand-source` flood with the daemon polling, and the remaining G-17 checks
  (`docs/EVALUATION.md`, verification record).

Done offline on 2026-10-21, no VM workload: the prototype campaigns of 2026-10-12 are published
(M1, M2, Q1) and compared with the addendum (`results/2026-10-21_prototype-claims-check/`).

Run on 2026-10-22 and 23 with the user's approval: the open-loop probe and its refinement
(`2026-10-22_expc-r50-probe`, `2026-10-23_expc-r50-refinement`) and EXP-C, 120 runs in 3.85 h:
`sudo timeout -s INT 28800 python3 eval/run_campaign.py --operating-point knee --scenarios 4 --attack-duration 30
--modes unprotected,nginxlimits,xdp --runs 10 --seed-base 100 --loads wrk,loadgen:125,loadgen:250,loadgen:500`,
published as `2026-10-23_expc-open-vs-closed-loop` (M3, M4; protocol `docs/EXPC_PROTOCOL.md`).

Run on 2026-11-08 to 11: the harm benchmark's drift check, published as
`2026-11-11_harm-drift-check` (HB1).

Run on 2026-11-14 to 16 on the laptop, each step with its own approval: the host check HS1, the
re-calibration R1-R3 and its freeze, the confirmation R4 (HB2), then P2's smoke runs P2-1 (not
host-checked, not a result), P2-2 (INVALID) and P2-2b (gate PASS, NOT MET; HB3). P2 and R4's verdict are
published as `2026-11-16_harm-p2-hg4`, the raw data of R1-R4 as `2026-11-15_harm-recalibration`. P3 ran
on 2026-12-08 and 2026-12-09 (captures and curves at the view level, claim L5, published as
`2026-12-09_p3-learning-curves`); P1 ran from 2026-11-29 to 2026-12-11 and ended with the harm admission INVALID for class C2, without a verdict (the status paragraph "P1 (2026-12-11)" at the top); its repeat P1b ended on 2026-12-30 with the outcome "inconclusive" for class C2 (the paragraph "P1b (2026-12-30)" at the top); P4 was started on 2026-12-05 and 2026-12-07 and closed as not completed
(see the status paragraph at the top); its revised plan P4b ran on 2026-12-22 to 2026-12-26 with the outcome "mitigated with collateral" (the paragraph "P4 and its revised plan P4b" at the top). The P1 smoke blocks of 2026-12-05 and the two confirmation reads (the first failed on 2026-12-09, the second passed on 2026-12-10) are not
results; P1 ran under the post hoc departure notes listed in the status paragraph "P1 (2026-12-11)".
