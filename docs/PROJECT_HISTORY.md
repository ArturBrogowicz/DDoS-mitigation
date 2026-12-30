# What was done: the project's history

A chronological record of the project from the first commit (2026-09-05) to the merge of pull request #5 (2026-11-17,
`4f31066`): for each phase, what was built or measured, the outcome in the evidence's own words, the dates and where the
evidence is. Every date and number below comes from a file of this repository or from its git history at `4f31066`
(`git log --first-parent 4f31066`; dates are author dates, most in UTC, some early ones in UTC+2, the five pull-request
merges in UTC+1). Nothing is softened: where a check failed or a hypothesis was not supported, it says so. How to run
anything named here is in [`GUIDE.md`](GUIDE.md); what each result may be cited for is in
[`THESIS_CLAIMS.md`](THESIS_CLAIMS.md); the published data are indexed in [`results/README.md`](../results/README.md).

A note on identifiers: the registration records under `ml/`, `docs/` and `results/` are kept byte for byte as they were registered, so
they still contain short identifiers (a letter and a number, for example for a decision, a task or an approval packet). These refer to entries of the project's working log, which
is not part of the repository. Where a design note in this repository cites a decision or a packet, it gives its date instead.
For the same reason the provenance files of several 2026-10 results keep the paths of the development machine's working copies
(for example in `results/2026-10-23_expc-open-vs-closed-loop`), and two registration records (`docs/HS1_PREREG.md`,
`docs/RECALIBRATION_2026-11_PREREG.md`) name the desktop application that was allowed to stay open but idle during a measurement.
The pinned helper `bench/vm/paired_check.py` (lines 38 and 40) keeps a path of the development workspace in its byte-frozen form; it is documented here and not edited.

| Phase | Dates | In one line |
|---|---|---|
| [0](#phase-0-the-prototype-2026-09-05-to-10-03) | 2026-09-05 to 10-03 | prototype daemon, CIC-IDS2017 GRU, the first suites |
| [1](#phase-1-hardening-and-the-testbed-native-gru-2026-10-05-to-10-11) | 10-05 to 10-11 | rule fixes, the confounded GRU retrained on testbed flows, the availability metric |
| [2](#phase-2-the-first-review-and-its-experiments-2026-10-11-to-10-12) | 10-11 to 10-12 | first independent review: a duplicate-MAC defect; EXP-0 to EXP-2b |
| [3](#phase-3-a-reproducible-harness-and-the-gru-diagnosis-2026-10-13) | 10-13 | ban events, campaign runner, published campaigns; why the GRU never banned |
| [4](#phase-4-the-l7-gru-track-p1-to-p5c4-2026-10-14-to-10-16) | 10-14 to 10-16 | a GRU on Nginx's request log, pre-registered: no advantage |
| [5](#phase-5-the-second-review-new-defaults-exp-a-2026-10-19-to-10-21) | 10-19 to 10-21 | second review, new defaults, run-level statistics, EXP-A, claims page |
| [6](#phase-6-load-generators-exp-c-and-the-harm-benchmarks-offline-tools-2026-10-22-to-10-23) | 10-22 to 10-23 | verified load generators, EXP-C (open-loop attacker), HG1b |
| [7](#phase-7-the-harm-benchmarks-runners-p1-p4-designs-and-the-first-calibration-2026-10-23-to-11-05) | 10-23 to 11-05 | HG1c runners, first VM contact, P1, P3, P4 and HG4 built offline, record of 2026-11-04 |
| [8](#phase-8-the-drift-check-fails-2026-11-05-to-11-12) | 11-05 to 11-12 | the drift check of that record fails, then gives no reading |
| [9](#phase-9-the-laptop-re-calibration-and-p2-2026-11-13-to-11-17) | 11-13 to 11-17 | HS1, re-calibration R1-R4, P2: gate PASS, outcome NOT MET |
| [10](#phase-10-p1-on-the-vm-2026-11-29-to-12-11) | 11-29 to 12-11 | P1: smoke, departures, ladder, point check, campaign for class C2: harm admission INVALID, no verdict |
| [11](#phase-11-follow-up-evaluation-the-xdp-fed-gru-on-cic-ids2017-2026-12-12-to-12-14) | 12-12 to 12-14 | follow-up evaluation (not a registered experiment): the XDP-fed GRU on CIC-IDS2017; five equivalence captures, then the fits: "sensor-layer inputs suffice" |
| [12](#phase-12-p4b-the-revised-plan-of-p4-2026-12-22-to-12-26) | 12-22 to 12-26 | P4b, the revised plan of P4: trial, health step, ladder, validation, an invalid campaign and its repeat: "mitigated with collateral" |
| [13](#phase-13-p1b-the-repeat-of-the-campaign-for-class-c2-2026-12-28-to-12-30) | 12-28 to 12-30 | P1b, the repeat of the P1 campaign for class C2 at a false-alarm budget of 5 %: trial, controls, thresholds, campaign: "inconclusive" |

### A note on the repository history (2026-11-29)

This repository's history begins with a cleaned import of the development repository in its state of 2026-11-18 (its `main` at
`0600c6d046d91bf83b526dd75b304ba42f7fb667`, 805 commits, merge of 2026-11-18). That history is kept in an archived
private repository, available from the author on request. The commit identifiers cited in the documents and in published provenance (for example `18386ed` in
`results/2026-11-16_harm-p2-hg4`) refer to the archived history.

The work from 2026-11-29 onwards was done on a separate branch and entered `main` on 2026-12-11 as three combined commits
(code and tests, documents, published results) whose final tree is identical to that branch's. The branch is kept unchanged
on the remote as `history/finish-2026-12`. The commit identifiers of that period cited in the documents and in published
provenance (for example `d5165878` below, `dee49f7a` in [`THESIS_CLAIMS.md`](THESIS_CLAIMS.md), and the run commits of the
2026-12 results) refer to that branch.

The import had edited the wording of four registration records. Commit `d5165878` ("docs: restore the registered versions of the
pre-registration records") restored their registered bytes:

| File | sha256 |
|---|---|
| `docs/HS1_PREREG.md` | `c977b47d53974c45307dcebbbdc7e449e63af4de7128066b4386c2fe8857a246` |
| `docs/RECALIBRATION_2026-11_PREREG.md` | `5c22334dfb68f88ecb3a33161b91f9848ccdd2819b99e6419b5c715047bd269c` |
| `docs/RECALIBRATION_2026-11_DEPARTURE_1.md` | `947ca1c733787d560d562b487ac86e05f34a50016d9baf4f98c3582e9a0b1b93` |
| `ml/p3_prereg.json` | `475c56fb6c0bc2d9b847b5f2e8b12a70b4ab1ea57fabab0646d02c3f761bcdc3` |

The first three values are the ones cited in `results/2026-11-15_harm-recalibration/README.md` (lines 29, 36 and 38).

The `environment.json` files of the P2 runs (`results/2026-11-16_harm-p2-hg4`) record `control_plane.py` as
`4a8ba68c66b149309f07754292959d70fd19bba5e6fdc90aa146b42f70348df4` (17 files) and `bench/executor.py` as
`72eb1aa73d6495e5641ed9adba00e1d991d8bfeada254382594ccb80585738e9` (41 files). The current files differ from those bytes only in
comments and docstrings; their syntax trees are identical. Their sha256 at the release: `control_plane.py` `617996cf66969b7063052886b3e56010ba65234ceeb81b14f696c79c6f8ad5cd`,
`bench/executor.py` `37989323a229f264167c781499512a1f0cf1cb30834d0ec742fd57af13e73849`.

After the import, the comments and docstrings across the code and the tests were edited to remove working-log identifiers, and
the tests were adjusted with them (assertion messages, the document phrases some tests check, and two test helpers). The behaviour of the code outside `tests/` is unchanged, verified by comparing the syntax trees
of the edited files with the development tree; the one intended change is that `bench/vm/hs1_series.sh` reads its base directory
and its sandbox wrapper from environment variables ([`bench/vm/README.md`](../bench/vm/README.md)).

## Phase 0: the prototype (2026-09-05 to 10-03)

**Built.** The first commit (`2229aa7`, 2026-09-05) and the CIC-IDS2017 line: `GRU_ML_init.py`, `merge_datasets.py` and
a model in `training_results/` (2026-09-07). A single-attacker suite, `test_mitigation_suite.py`, with scenarios A to M
added one by one from 2026-09-08 to 09-10 (among them Slowloris, a UDP flood, an ACK flood, R.U.D.Y., Yo-Yo and
fragmentation), and from 2026-09-13 the namespace testbed `test_distributed_suite.py` with legit clients and bots on a
bridge. Then the iptables backend (`eee8824`, 2026-09-23), the mode without a daemon (`MITIGATION_MODE=none`, 09-24),
the unprotected Nginx configuration (09-25), performance metrics and softirq/hot-core metrics (09-23 to 10-01), and
multi-queue veth pairs (10-03). An early two-VM layout (`server/`, `attacker/`) was last changed on 2026-10-03.

**Outcome.** Console logs and CSVs only; nothing of this phase is a published result. The README calls these files
legacy ([`README.md`](../README.md), "Repository layout").

## Phase 1: hardening and the testbed-native GRU (2026-10-05 to 10-11)

**Built.** Thread-safe per-IP state (`d72f28f`, 10-05); drift-free slow-connection detection from the socket table
(`f46a485`, 10-06); measurement-phase fixes in the suite (10-06); an end to false bans of lossy legit clients
(`461e646`, 10-07); low-and-slow SYN detection (`8abd515`, 10-09); flow-age gating after floods (10-10); the continuous
availability metric before, during and after each attack (`00c0685`, 10-10).

**The GRU.** [`ml_confounding_analysis.md`](ml_confounding_analysis.md) (2026-10-07): "The previously reported ~0.9999
F1 is an artifact of **dataset/source confounding**, not DDoS-detection skill." The pipeline was rewritten on a
de-confounded CIC-IDS2017 capture (`acdbf92`, 10-07, which added `build_cicids2017_dataset.py`) and then replaced by a
testbed-native ("Tier-1") GRU trained on flows captured with the same XDP map that feeds it at inference (`2e93e0e`,
10-08; `capture_testbed_dataset.py`, `train_testbed_gru.py`, `b1f1ff0`, 10-09). That model is the one in
`training_results/` today.

**Measured.** A campaign of 3 modes x 3 runs x 10 scenarios on 2026-10-11, published as
[`results/2026-10-11_superseded-dup-mac/`](../results/2026-10-11_superseded-dup-mac/), **superseded** by the defect
found next.

## Phase 2: the first review and its experiments (2026-10-11 to 10-12)

**The review** ([`REPORT.md`](REPORT.md), 2026-10-11, at `6fc27fa`). XDP drops banned traffic before the IP stack, and
the Tier-1 training reproduces bit for bit, "However, the comparative results do not measure what the thesis figures say
they measure". Its top risks: a **testbed L2 defect** (every client and bot interface had the same name and therefore
the same udev-derived MAC address on one bridge, so legit responses were delivered into bot namespaces); an availability
metric not comparable across modes; n = 3 runs per mode (a minimum detectable difference of 43-55 pp for most
scenarios); a GRU that "learned tool/OS fingerprints and has no demonstrated marginal value"; lost daemon logs and
harness defects (the R.U.D.Y. detector "never fired once").

**The experiments** ([`REPORT_ADDENDUM_EXP0_EXP1.md`](REPORT_ADDENDUM_EXP0_EXP1.md), 2026-10-12). EXP-0 reproduced the
duplicate MAC. The fix (`51cc21c`, 2026-10-12: unique veth MACs, an Nginx restart fix and a cap on the GRU feed, F-45)
"alone takes legit availability from ≈ 32-36 % to **100 %** under every flood". Then EXP-1/1b/1c (the full suite, 4
modes x 3 runs), EXP-1d (a calibration sweep), EXP-2a (the HTTP flood at a capacity-limited "knee"), EXP-2b (Nginx
limits with a tuned configuration) and the F-45 validation. Published on 2026-10-13 (EXP-2a) and 2026-10-21 (the rest):

| Entry | Outcome (the entry's own words) |
|---|---|
| [`2026-10-12_exp1-default-4modes_prototype`](../results/2026-10-12_exp1-default-4modes_prototype/) | legit success 100 % in every mode (17,363 requests during the attacks, 1 failed); the modes differ in L7 latency, Nginx CPU and pre-stack drop; 300 bans, all of bots, none by the GRU |
| [`2026-10-12_exp1d-calibration-sweep_raw`](../results/2026-10-12_exp1d-calibration-sweep_raw/) | only 1 worker x 1 thread on cpu0 with `wrk -c400` from 10 bots lost legit requests (76.7 % during): this became the "knee" |
| [`2026-10-12_exp2a-knee_prototype`](../results/2026-10-12_exp2a-knee_prototype/) | during the flood: XDP + daemon 100 %, iptables + daemon 100 %, Nginx limits only 52.2 %, unprotected 89.9 % |
| [`2026-10-12_exp2b-knee-nginxtuned_prototype`](../results/2026-10-12_exp2b-knee-nginxtuned_prototype/) | Nginx limits only, tuned: 62.1 %, Nginx at 96 % of cpu0 |
| [`2026-10-12_f45-ack-stall-validation_prototype`](../results/2026-10-12_f45-ack-stall-validation_prototype/) | 30 of 30 bots banned by the L4 volumetric rule 0.27-2.10 s after the Phase-1 timestamp, none by the GRU |

Checked later against these data ([`2026-10-21_prototype-claims-check`](../results/2026-10-21_prototype-claims-check/)):
139 comparisons with the addendum, 129 match, 4 differ, 6 cannot be checked (the four are in the errata of
[`results/README.md`](../results/README.md)).

## Phase 3: a reproducible harness and the GRU diagnosis (2026-10-13)

**Built** in one day: machine-readable ban events (`ban_events.py`, `033d4b6`, `0563c0d`); a reproducible, ground-truth
evaluation harness in the suite (`fddc4a1`: a results directory per run, time to mitigate and false positives from the
ban events, the `default` and `knee` operating points, the fourth mode `NGINX_PROTECTED=1`, `PROFILE_SEED`,
`ATTACK_DURATION`); the campaign runner, analysis, figures and publisher (`c55049d`); [`EVALUATION.md`](EVALUATION.md)
(`efc5994`).

**Measured and published.** EXP-2a imported; R3 (EXP-2a re-recorded, interleaved and paired) and R4 (the same with 30 s
of equal exposure); R2, one run of all ten scenarios in XDP mode for regression. At run level none of the knee contrasts
is significant with 3 blocks (R3: daemon +21.0 pp [-5.5, +47.4]; R4: daemon +28.0 pp [-15.3, +71.3]); what is consistent
is the direction ([`EVALUATION.md`, "Statistics"](EVALUATION.md#statistics)).

**The GRU** ([`ML_INVESTIGATION.md`](ML_INVESTIGATION.md), 2026-10-13, final 2026-10-14). "**Zero GRU bans.** The GRU
never reaches a decision before a heuristic bans the same IP"; it is "the slowest engine for every attack in the suite",
paused by floods, blind to hping3 flows and not fed UDP. The model separates R.U.D.Y. by request size, "a tool
fingerprint, not by behavior"; the CIC-IDS2017 AUC of about 0.1 "depends on how benign hosts are sampled". The proposed
experiment EXP-3 was put on hold on 2026-10-14 (`3842efc`) and never ran.

## Phase 4: the L7 GRU track, P1 to P5c.4 (2026-10-14 to 10-16)

**Designed and built** ([`L7_GRU_DESIGN.md`](L7_GRU_DESIGN.md)): Nginx writes an extended JSON request log to a datagram
socket; the daemon's shadow engine (`L7_SHADOW=1`) scores per-(IP, User-Agent) request windows with a GRU and logs what
it would ban, never banning. Each phase had a gate and the evaluation a pre-registered verdict.

| Phase | Entry | Outcome |
|---|---|---|
| P1 ingestion | [`2026-10-14_l7-p1-smoke`](../results/2026-10-14_l7-p1-smoke/) | gate PASS (socket transport in shadow mode) |
| P2 scoring | [`2026-10-15_l7-p2-smoke`](../results/2026-10-15_l7-p2-smoke/) | gate PASS (scoring, replay determinism, probes) |
| P3 capture | [`2026-10-15_l7-p3-capture`](../results/2026-10-15_l7-p3-capture/) | gate PASS (labelled dataset) |
| P4 training | [`2026-10-15_l7-p4-train`](../results/2026-10-15_l7-p4-train/) | held-out 7/8 at 0 FP, exact-probe gate PASS; candidate not promoted |
| P5 shadow evaluation | [`2026-10-16_l7-p5-eval`](../results/2026-10-16_l7-p5-eval/) | the GRU flagged the fast sub-threshold attackers at 0 benign FP, "but a static 10 rps limit matched it": **marginal value NOT shown** |
| P5c.1 baseline | [`2026-10-16_l7-p5c-baseline`](../results/2026-10-16_l7-p5c-baseline/) | the default rules banned a 60-asset page load (`l7_rate`) and both CGNAT gateways (`l4_slowconn`) |
| P5c.2 tolerant profile | [`2026-10-16_l7-p5c2-tolerant-verify`](../results/2026-10-16_l7-p5c2-tolerant-verify/) | gate PASS: 0 of 20 benign IPs banned |
| P5c.3 capture, training | [`..._l7-p5c3-capture`](../results/2026-10-16_l7-p5c3-capture/), [`..._l7-p5c3-train`](../results/2026-10-16_l7-p5c3-train/) | candidate `no_size_no_server_timing`, held-out attacks 7/8, 0 benign-test FP |
| P5c.4 evaluation | [`2026-10-16_l7-p5c4-eval`](../results/2026-10-16_l7-p5c4-eval/) | tolerant rules 0/20, GRU 20/20 at 9 % benign flagged, per-(IP, UA) rate rules and the tabular model 20/20 at 2 %: **pre-registered verdict: no advantage** (`3086e27`) |

P6 (promotion) was not proposed. The second review later found that the labelled attackers "cause no measurable harm"
(benign success 1.0 and median server time 2.0 ms with and without them) and that the "GRU beats the tabular baseline"
claim rests on one held-out attacker; both are in the errata of [`results/README.md`](../results/README.md).

## Phase 5: the second review, new defaults, EXP-A (2026-10-19 to 10-21)

**The review** (2026-10-19, at `3086e27`). Every
published analysis, verdict, diagnosis and model reproduced bit for bit, but "the deployed default runs a ban-capable
model with no true positives and one recorded false positive" (the XDP-fed GRU banned a legit client once), "the L7
evaluation measures label classification, not mitigation", comparisons rested on 3 runs per mode, and the deployed
detection code had no behavioural tests.

**Changed, 2026-10-19** ([`EVALUATION.md`, "Defaults changed on
2026-10-19"](EVALUATION.md#defaults-changed-on-2026-10-19)): `XDP_GRU` defaults to 0; the L7 syslog sink only where the
shadow engine runs; XDP rejects `ihl < 5`; `telemetry_map` becomes an LRU hash. Then a run-level statistics tool with a
decision rule fixed before any 10-block data (`8d26335`, 2026-10-20: a contrast is *supported* with at least 10 paired
blocks, a 95 % t-interval excluding 0 and 80 % of blocks with the sign), characterization tests of the daemon's live
rules (`618b2fc`), and [`THESIS_CLAIMS.md`](THESIS_CLAIMS.md) (`a9788fd`, 2026-10-20).

**Measured, 2026-10-20** (published 2026-10-21):

| Entry | Outcome |
|---|---|
| [`2026-10-19_baseline-before-audit-defaults`](../results/2026-10-19_baseline-before-audit-defaults/) | full suite, XDP-fed GRU still on: 10/10 PASS (one run) |
| [`2026-10-20_regression-after-audit-defaults`](../results/2026-10-20_regression-after-audit-defaults/) | full suite on the new defaults: 10/10 PASS, the same engines (one run) |
| [`2026-10-20_expb-tolerant-profile-suite`](../results/2026-10-20_expb-tolerant-profile-suite/) | EXP-B, tolerant profile, 3 runs: Slowloris and R.U.D.Y. 0/5 banned in every run, the other 8 scenarios 5/5 |
| [`2026-10-20_expa-knee-10-blocks`](../results/2026-10-20_expa-knee-10-blocks/) | EXP-A, HTTP flood at the knee, 4 modes x 10 paired blocks: daemon (XDP or iptables) 100 % in all 10 blocks against 66.8 % unprotected (+33.2 pp [+26.1, +40.2]); Nginx limits only 44.4 % (-22.5 pp [-32.0, -13.1]); all three contrasts meet the rule |
| [`2026-10-20_omitted-runs`](../results/2026-10-20_omitted-runs/), [`2026-10-20_audit-derived`](../results/2026-10-20_audit-derived/) | four small runs not published before (among them the GRU's only ban, a false one); the derived analyses behind the review |

On 2026-10-21 the prototype campaigns of 2026-10-12 were published and checked (phase 2), and the ban-event census was
folded together: **52 distinct logs, 710 bans, one GRU ban, a false one**
([`2026-10-20_audit-derived/events_census.md`](../results/2026-10-20_audit-derived/events_census.md)).

## Phase 6: load generators, EXP-C and the harm benchmark's offline tools (2026-10-22 to 10-23)

**The harm benchmark's design** ([`BENCHMARK_HARM_DESIGN.md`](BENCHMARK_HARM_DESIGN.md), approved by 2026-10-22): an
attack must be shown to harm an unprotected server before any mitigation is judged against it, with open-loop load and a
calibration of the host.

**HG1a, the load generators** (2026-10-22). A wrapper and verification harness (tests V0-V7) for vegeta, k6 and the
in-repo engine `bench/loadgen.py`. The pilot exposed six harness faults and is not used; run 2: "k6 and the engine pass
V1-V6, vegeta fails V3 ... and V5 (silent shortfall of 20,307 of 40,000)"; the V3 repeat: engine 3 of 3, k6 1 of 3,
vegeta 0 of 3. k6 and the engine were marked `verified`, vegeta stays `smoke-tested` (criteria version 2 and two
amendments labelled post hoc). Entries:
[`..._loadtool-validation-pilot`](../results/2026-10-22_loadtool-validation-pilot/),
[`..._loadtool-validation-run2`](../results/2026-10-22_loadtool-validation-run2/),
[`..._loadtool-validation-v3-repeat`](../results/2026-10-22_loadtool-validation-v3-repeat/).

**EXP-C** ([`EXPC_ATTACKER_SETTING_DESIGN.md`](EXPC_ATTACKER_SETTING_DESIGN.md), [`EXPC_PROTOCOL.md`](EXPC_PROTOCOL.md),
2026-10-22/23). The HTTP flood's load model became a setting; a probe and a refinement ramp placed the open-loop cells
(R50 = 250 requests/s per bot, under amendment A); then 120 runs, protocol committed first:

> Closed loop: daemon +22.5 pp, limits only -34.3 pp against unprotected (77.5 %). Open loop (unprotected 100, 42.1 and
> 11.4 %): daemon and limits only both serve 100 % in every block, +57.9 and +88.6 pp where the server is harmed; HYP-5
> not contradicted and HYP-6 held.

(the index row of [`results/README.md`](../results/README.md) for
[`2026-10-23_expc-open-vs-closed-loop`](../results/2026-10-23_expc-open-vs-closed-loop/))

So EXP-A's "rate limiting alone is worse than no protection" holds for the closed-loop attacker only (claim M4).

**HG1b** ([`HG1B_MINIMAL_DESIGN.md`](HG1B_MINIMAL_DESIGN.md), built 2026-10-23, offline): the cost-calibrated origin,
the calibration record, the population, the scenario record and its plan, and the harm gate (`eval/harm_gate.py`, Gate
A).

## Phase 7: the harm benchmark's runners, P1-P4 designs and the first calibration (2026-10-23 to 11-05)

**HG1c** ([`HG1C_DESIGN.md`](HG1C_DESIGN.md), written 2026-10-23, built from 2026-10-24): the executor (one run in the
namespaces, the run contract), the gate campaign (blocks of `C`, `Cp`, `U`, re-run rule, resume, `--simulate`), the
calibrator, and the simulated host. **First contact with the VM**, S1 to S4 (2026-10-24 to 10-28), and HG2a/HG2b (the
first capacity and origin steps, 2026-10-28/29) found clock, start-up, Nginx-start and straggler problems; each fix is a
dated departure in section 14 of the note, five of them (16, 21-24) marked POST HOC.

**A task-driven phase** began with a review on 2026-10-29 (cited in [`EVALUATION.md`](EVALUATION.md)); from then on
the docs and code comments cite tasks (T-0xx, T-1xx) and decisions (D-0xx, D-1xx). The review
led to the daemon robustness fixes of 2026-10-30 (H-01: one non-UTF-8 request stopped the defence and lifted every ban;
H-02: worker threads died silently; H-03: Gunicorn reachable around Nginx; H-26: the R.U.D.Y. rule's client field),
[`EVALUATION.md`, "Daemon robustness"](EVALUATION.md#daemon-robustness-2026-10-30), all checked offline only.

**P1, P3, P4 designed and built offline** (designs approved 2026-10-30): [`L7V2_DESIGN.md`](L7V2_DESIGN.md) (P1: a
costed, enforcing L7 harness and its arms), [`P3_DATASET_DESIGN.md`](P3_DATASET_DESIGN.md) (entity-disjoint datasets and
learning curves), [`P4_SLOW_DESIGN.md`](P4_SLOW_DESIGN.md) (a per-connection slow rule, `slow_pc.py`, on a realistic
profile R). Each has pre-registration records (`ml/*prereg*.json`, `eval/p4_outcome.py`, frozen grids pinned by tests)
with dated re-registrations, all "before any data". **HG4**, the harm benchmark's protected arms (`M_xdp`, `M_limits`),
was built the same week, and P2's outcome rule was fixed before any protected run (`029a202`, 2026-10-30).

**The first calibration record**, `bench/calibration/ddos-mitigation-2026-11-04.json`, was frozen on 2026-11-04 on the
desktop host (kernel 7.0.0-38, 9,426 MiB; record hash `cff6e515...`; committed in `a2143a1`): knees cheap 2, export 4,
search 4. **PR #1** (394 commits, 2026-10-22 to 11-05) merged on 2026-11-05 (`fb314e9`).

## Phase 8: the drift check fails (2026-11-05 to 11-12)

**PR #2** (review fixes of P1 and P4, 40 commits) merged on 2026-11-07 (`1cdda9b`). Before any campaign may use a
record, `bench/calibrate.py drift` must reproduce its reference.
[`2026-11-11_harm-drift-check`](../results/2026-11-11_harm-drift-check/): "**The check never passed.**" The packet of
2026-11-08 failed twice (export Q -20.07 pp, then cheap Q -17.27 pp); the quiet repeats of 2026-11-10
were cut by host resets and the packet of 2026-11-11 stopped when the origin refused its own start (routes 26-68 % above the
frozen costs on a slowed host). All 5 complete attempts fall outside the single-run rule, in both directions. "The
record is not confirmed ... and **no harm-benchmark result exists**." The guest's kernel (7.0.0-42 against the record's
-38) and memory (7,422 MiB from 2026-11-10 on) had also changed. Claim HB1: **not confirmed**; no claim rests on that record.

The thesis' practical chapters had been written just before this phase (2026-11-04 and 05), P1 and P4 gained ladder extensions and further review fixes, and **PR #3**
(87 commits) merged on 2026-11-12 (`efa8f54`).

## Phase 9: the laptop re-calibration and P2 (2026-11-13 to 11-17)

**The host.** The VM moved from the desktop to a laptop (AMD Ryzen 7 7730U, VirtualBox 7.2.10). HS1, a pre-registered
3-h stability check of the idle laptop ([`HS1_PREREG.md`](HS1_PREREG.md)), passed on 2026-11-14; its route-cost medians
became the re-calibration's speed reference. The laptop's route probes were 42-50 % slower than the 2026-11-04 record on
C1-C5, so that record could not be used there
([`2026-11-15_harm-recalibration/README.md`](../results/2026-11-15_harm-recalibration/README.md)).

**The re-calibration** ([`RECALIBRATION_2026-11_DESIGN.md`](RECALIBRATION_2026-11_DESIGN.md) of 2026-11-13;
pre-registration [`RECALIBRATION_2026-11_PREREG.md`](RECALIBRATION_2026-11_PREREG.md) approved 2026-11-15, committed at
`5f3769c` before R1), 2026-11-15 18:09Z to 2026-11-16 12:33Z, one session, every step its own approval:

| Step | Outcome |
|---|---|
| R1 | route costs C1 5.113, C2 2.651, C3 42.712, C5 231.960 ms; C_slo 84.5, C_sat 241.3 req/s |
| R2a-c | knees: cheap 4, export 4 (dose-response not monotone at the bottom), search 2; R2a's first packet paused "host unfit" after 4 runs were set aside by a race in the end-of-window check H7 |
| departure 1 | H7 reads the monitors 2 s after a run's window (K22, **post hoc**, `9c0c25a`); everything after R2a's resume rests on it |
| R3 | the reference, 5 rounds; the export flood's SD of Q 5.77 pp, above 5, so it is frozen "wide spread" (D6) |
| F | record `bench/calibration/ddos-mitigation-2026-11-16.json`, hash `7005a2ed...`, created 10:05:07Z, committed at `ec819fb` |
| R4 | after a reboot: **CONFIRMED** for legit and every family, the export flood with the D6 label |

Claim HB2: **supported with scope** (the laptop only, one confirmation window, departure 1 post hoc). Raw data, every
packet log and a recomputation with 0 mismatches (the freeze byte-identical):
[`results/2026-11-15_harm-recalibration/`](../results/2026-11-15_harm-recalibration/).

**P2** ([`results/2026-11-16_harm-p2-hg4/`](../results/2026-11-16_harm-p2-hg4/)): HG4's cheap static flood at level 8
(twice the new cheap knee, about 119 requests/s from each of 5 sources), blocks of `C`, `Cp`, `U` and `M_xdp` (Nginx's
limits plus the daemon banning into XDP), on 2026-11-16:

* **P2-1** (two smoke runs): passed its evidence list; "not host-checked; not a result".
* **P2-2**: **INVALID**, 4 valid blocks of the 10 the gate needs; in 3 runs the attack began 0.51-0.52 s before the
  baseline's end (limit 0.5 s), because it was launched on a fixed delay that the legit engines' start-up outran.
* **K23** (post hoc, `18386ed`, [`HG1C_DESIGN.md`](HG1C_DESIGN.md) departure 42): the attack is launched from the legit
  engines' observed start. The fix and one repeat were decided before any arm figure of P2-2 was read; that is a post
  hoc decision, since rule R-5 allowed a repeat after INVALID only for environmental reasons
  ([`THESIS_CLAIMS.md`](THESIS_CLAIMS.md), HB3).
* **P2-2b**, 41 runs: **gate PASS** (dQ +98.49 pp [+98.17, +98.81], dL +3.33 [+2.92, +3.75]; the placebo did not pass);
  **P2 outcome of `M_xdp`: NOT MET**. The unprotected server failed in 10 of 10 blocks; the protected one held Q(M) >=
  0.99 x Q(C) in **0 of 10** (Q(M)/Q(C) 0.937-0.974). No legit identity was banned, all 50 attack identities were
  (`l7_rate`; time to mitigate median 0.868 s, max 1.723 s). Descriptively, the loss fell in the attack's first two to
  three seconds, as answers over the SLO.

Claim HB3: **contradicted at the pre-registered 0.99 ratio** (gate PASS, outcome NOT MET), for one family, one level,
one host and `M_xdp` only, after a post hoc fix of the attack's launch. No further P2 campaign runs after NOT MET (rule
R-5).

**Published and merged.** P2 and the thesis update went into **PR #4** (54 commits), merged on 2026-11-17 (`c6579fd`);
the re-calibration's raw data, a `.gitattributes` that keeps published results byte-exact, and the thesis' citations of
them into **PR #5** (9 commits), merged on 2026-11-17 (`4f31066`).

## Phase 10: P1 on the VM (2026-11-29 to 12-11)

P1 is the registered experiment on the arms of the L7 v2 module ([`L7V2_DESIGN.md`](L7V2_DESIGN.md)). It reached the VM after the drift check, the re-calibration and P2, in this order
(each step is in the `steps.tsv` of its entry):

* **Smoke blocks** (2026-11-29: the timer-gate attempt, six runs refused; 2026-12-05: four blocks without keep-awake loops). They judge nothing. Their timer, memory and
  control-health figures, and the first confirmation read, led to post hoc departures, each stating what had been read when it was
  written: the timer gate at 100 ms
  ([`TIMER_GATE_DEPARTURE_2026-12.md`](TIMER_GATE_DEPARTURE_2026-12.md)), the keep-awake loops ([`KEEPAWAKE_DEPARTURE_2026-12.md`](KEEPAWAKE_DEPARTURE_2026-12.md)),
  the minimum of 1 benign halving and the address limit of 174 ([`P1_MEMORY_DEPARTURE_2026-12.md`](P1_MEMORY_DEPARTURE_2026-12.md)), the CPU-only build of torch in the
  daemon ([`P1_TORCH_BUILD_DEPARTURE_2026-12.md`](P1_TORCH_BUILD_DEPARTURE_2026-12.md)) and the server-side control health
  ([`P1_SERVER_HEALTH_DEPARTURE_2026-12.md`](P1_SERVER_HEALTH_DEPARTURE_2026-12.md)). A further post hoc departure, written after the ladder's harm lines were read and before any
  point-check or campaign figure, takes the point check's controls for two pilot seeds from a control-only phase
  ([`P1_POINT_CONTROLS_DEPARTURE_2026-12.md`](P1_POINT_CONTROLS_DEPARTURE_2026-12.md)).
  Published in [`2026-11-29_p1-smoke-and-confirmation-reads`](../results/2026-11-29_p1-smoke-and-confirmation-reads/). The first confirmation read of the GRU arm's memory
  (2026-12-09) failed its registered acceptance; the second (2026-12-10, with the CPU-only build) passed it.
* **Health step, ladder and point check** (2026-12-07 to 12-09; [`2026-12-07_p1-health-ladder-points-keepawake`](../results/2026-12-07_p1-health-ladder-points-keepawake/)).
  Both controls healthy at 1 halving (74 addresses); ladder: C2 has a knee at level 4, C3a and C3b show none up to levels 2 and 50 (the higher levels are not
  reachable at 174 addresses); the point check of R* is over budget.
* **Campaign for class C2** (blocks 3001-3010, 2026-12-10 and 12-11; [`2026-12-11_p1-campaign-c2`](../results/2026-12-11_p1-campaign-c2/)). The chain of 2026-12-10 stopped on a guest
  crash before block 3005 and continued on 2026-12-11. **Outcome:** class C2 (level 4, 174 addresses, 1 halving, CPU-only torch daemon): harm admission INVALID,
  "7 valid blocks for C2, fewer than 10" (blocks 3007, 3009 and 3010 counted invalid; two re-runs used); **no verdict, not V-D**. Block 3009 is counted invalid by the reader's handling
  of a run that never started; counted the other way there are 8 valid blocks, with the same outcome (`recomputation/p1_verdicts.json` of the entry). No arm was named in a verdict, and classes
  C3a and C3b were not run.

## Phase 11: follow-up evaluation, the XDP-fed GRU on CIC-IDS2017 (2026-12-12 to 12-14)

The earlier CIC-IDS2017 GRU failed for reasons that [`ML_INVESTIGATION.md`](ML_INVESTIGATION.md) section 3.4 settles (a window out of range,
a benign-sampling-dependent AUC, reversed feature directions). The follow-up evaluation asks whether, with inputs prepared as the
deployed XDP sensor sees traffic and with hosts and tools held out, the GRU detects DoS tools it was not trained on, at a strict
benign budget, better than simple controls. Its rules were written on 2026-12-12 in [`CIC_FLOW_GRU_DESIGN.md`](CIC_FLOW_GRU_DESIGN.md)
before any flow, label value or feature of the dataset was read. It is not one of the registered experiments P1-P4 and changes
no rule, datum or verdict of them. Everything below ran offline except the equivalence captures, which ran on the testbed. The
entry is [`2026-12-14_cic-flow-gru`](../results/2026-12-14_cic-flow-gru/) (its `README.md` lists every step with its commit).

* **Gates.** G4 (inputs), the label part of G1 and the record part of G2 passed on 2026-12-12; the extraction parts of G1 and G2 on
  2026-12-14 ([`gates/`](../results/2026-12-14_cic-flow-gru/gates/)); G3 is the equivalence check below.
* **The equivalence check (G3, note section 5.3): five captures, every one reported.** Each is 600 one-second reads of the sensor's
  flow map beside a packet capture, compared with the extractor's replay (`equivalence/attempt<n>/verdict.json`):

  | Attempt | Date | Rule in force | Verdict | Figures |
  |---|---|---|---|---|
  | 1 | 2026-12-12 | original | INVALID | the kernel dropped 8,121,920 packets in `tcpdump`; no comparison was computed |
  | 2 | 2026-12-12 | original | FAIL | 14 mismatches; end state 7,725 flows, 7,723 equal; two flows each one packet short in the sensor's map |
  | 3 | 2026-12-13 | departure 1 | FAIL | 1 mismatch (the header-byte counter of one flow, 32 bytes short, its packet count equal); end state 7,659 flows |
  | 4 | 2026-12-13 | departures 1, 2 | FAIL | 2 mismatches, both a single packet with a corrupted destination address present in the sensor's map at one poll and absent from the extractor's selection; end state 7,634 flows, 0 mismatches |
  | 5 | 2026-12-13 | departures 1, 2, 3 | PASS | 10,993 pairs of 7,202 flows, 11 pairs of 8 flows left out under departure 3; end state 7,579 flows, 0 mismatches; 2 flows accepted as lost updates (0.026 %, bound 0.1 %); 0 kernel drops |

  The three departures ([`CIC_FLOW_GRU_DESIGN.md`](CIC_FLOW_GRU_DESIGN.md) section 14) are each dated and **post hoc**, were decided by the
  author after the figures of the preceding captures had been read and before the next capture, and were written when no
  CIC-IDS2017 capture had been extracted, no label joined and no model fitted: departure 1 on 2026-12-13 09:40 UTC (a flow short
  of a lost update is accepted, with bounds), departure 2 on 2026-12-13 17:48 UTC (a lost update may take only some of a packet's
  counters), departure 3 on 2026-12-13 21:37 UTC (flows that share source address, source port and destination port are left out of the
  per-poll comparison and stay in the end-state check; the fifth capture is the last). Attempts 2-4 stay failed under the rules in
  force when they were judged.
* **The finding behind departures 1 and 2.** The XDP program updates a flow's counters by a read-modify-write on a shared table
  without atomic operations ([`xdp_ddos_filter.c`](../xdp_ddos_filter.c):140-156), so a packet processed at the same time as another
  packet of its flow on another CPU can go uncounted, wholly or in some counters. In attempt 2, 2 of 7,725 flows at the end state were
  one packet short (the lost packets were stamped 379 ns after, and most probably 249 ns before, another packet of the same flow);
  in attempt 3 one packet's header-byte counter alone was missing; in attempt 5 the two accepted flows each lack one packet (packet
  count and 32 header bytes, gaps of 221 and 270 ns, listed in `equivalence/attempt5/verdict.json`, `lost_updates.accepted`). The
  extractor counts every packet and cannot reproduce such a race; the limit is stated with every result (note section 5.2).
* **Extraction after the check passed.** The three captures (Monday, Wednesday, Friday) were extracted on 2026-12-14 at commit
  `a4a36561`, the commit of capture 5; labels were joined (matched share 0.99837 of 2,033,622 snapshots, clock offset 0 s on all three
  captures), and the window sets and probe arrays were built at `ddd08465` (`gates/join.json`, `gates/offsets.json`, `gates/windows/`).
* **A change to the extractor after the check.** `ml/cic_extract.py` changed once after the equivalence check passed, at `ddd08465`:
  `main()` gained an optional packet hook (and a probe name recorded in the manifest), off by default, which
  `ml/cic_windows.py extract-size` passes for the size probes; outputs without it are unchanged. The base extraction ran at `a4a36561`,
  the commit of capture 5, before that change (`git show ddd08465 -- ml/cic_extract.py`; the step table of the entry's `README.md`).
* **The fits (2026-12-14).** Fit attempt 1 (`--jobs 3`, three fits at a time, as the note allows) ended at 10:35:58 UTC when the kernel's
  out-of-memory killer ended a fit process: 40 of the 50 fits had finished, none was persisted, the test was not scored and no
  outcome figure existed (`fit_attempt1/summary.json` reads `"status": "error"`; `fit_attempt1/kernel_oom_excerpt.log`). This is a
  documented error, not an outcome. The fit was re-run unchanged except for sequential fits (`--jobs 1`; 10:38 to 18:47 UTC); this is a
  re-run after a documented error, and no clause of the note covers it. The fits are deterministic: the 40 fit lines of folds 0-3 in
  `fit.stderr` of both attempts are identical apart from elapsed times and order, and `groups.json` and `day_check.json` are
  byte-identical. The attempt-1 `fit.stderr` showed the validation-side operating points of those fits before the re-run was
  decided, and no test figure; the test was scored once, in attempt 2 (`fit/summary.json`: `"test_scored": true`).
* **Outcome** (`fit/readings.json`, the output of `ml/cic_readings.py`): "sensor-layer inputs suffice" (DDoS, DoS GoldenEye and
  DoS Slowhttptest); "sequence helps" not met (the shuffled GRU is within 1.89 points of the GRU on every tool); "method limited"
  false. DoS Slowhttptest is near the margin (difference of medians 11.34; median of the per-seed differences 6.06); the GRU has no
  operating point on DoS Hulk in 5 of 5 seeds. Scope: the CIC-IDS2017 laboratory network, scripted benign users, few attacking
  machines, features extracted as the sensor sees traffic. Claim L6 of [`THESIS_CLAIMS.md`](THESIS_CLAIMS.md) gives the wording; L1 and
  the registered verdicts are unchanged. The evaluation is described in [`EVALUATION.md`](EVALUATION.md#follow-up-evaluation-the-xdp-fed-gru-on-cic-ids2017-2026-12-14).

## Phase 12: P4b, the revised plan of P4 (2026-12-22 to 12-26)

P4 had been closed as not completed on 2026-12-07 ([`P4_SLOW_DESIGN.md`](P4_SLOW_DESIGN.md)). On 2026-12-22 a revised plan was registered in [`P4B_DESIGN.md`](P4B_DESIGN.md), post hoc with respect to P4: a control
with buffered uploads and fixed links of the two CGNAT addresses, and a cap of 500 bans in any 60 s for the per-connection rule. The thesis describes P4 and P4b as one experiment, P4, and reports the outcome
below as its result; P4 in its first version gave no reading.

* **Phases 1 to 4** (2026-12-22 to 12-25, entry [`2026-12-25_p4b-trial-health-ladder-validation`](../results/2026-12-25_p4b-trial-health-ladder-validation/)): the trial showed both signs of enforcement, the health step passed at 0 halvings (12 of 12 controls valid and healthy),
  the ladder's knee is 250 sources, the validation chose T = 20 s, F = 16 B/s, K = 2.
* **First campaign** (2026-12-25, entry [`2026-12-25_p4b-campaign-invalid`](../results/2026-12-25_p4b-campaign-invalid/)): invalid and read for no outcome (attack runs that could not open connections, four refused web-server starts, a virtual machine that went down in block 3103).
* **Repeat** (2026-12-25 to 12-26, entry [`2026-12-26_p4b-campaign-repeat`](../results/2026-12-26_p4b-campaign-repeat/)), a POST HOC departure approved on 2026-12-25 before any run of it (`P4B_DESIGN.md` section 13, row (6)): 60 runs, 59 valid, 10 of 10 valid blocks.
  Registered outcome: **mitigated with collateral** (conditions (a) and (b) met, (c) not met: two legitimate addresses banned by the rule `l4_lowsyn`); M_pc against M_def has no reading (9 valid blocks of 10);
  the tool prints "M7: not supported" for this scope. Scope and caveats: `P4B_DESIGN.md` section 14 and claim M7 of [`THESIS_CLAIMS.md`](THESIS_CLAIMS.md).

## Phase 13: P1b, the repeat of the campaign for class C2 (2026-12-28 to 12-30)

The campaign of P1 for class C2 had ended INVALID on 2026-12-11 (7 valid blocks of 10; phase 10). [`P1B_DESIGN.md`](P1B_DESIGN.md) registers its repeat, post hoc with respect to P1: a budget of false alarms of 5 % for every arm (and a rule tuned for 1 % as a sixth, never judged run), thresholds chosen on control runs without an attack, a retry of a refused server start, and a verdict reader that differs from that of P1 in two constants. It was approved on 2026-12-28 at 21:42 UTC, before any run of P1b.
The first campaign stays INVALID, and its arms R\* and GRU have not been read.

* **Trial and controls** (2026-12-29, entry [`2026-12-29_p1b-trial-controls-thresholds`](../results/2026-12-29_p1b-trial-controls-thresholds/)): the trial block passed at its second attempt after memory of the machine was freed (`P1B_DESIGN.md` section 12, 2026-12-29 09:32); 20 control runs, all valid and healthy, on which the thresholds of R\*-5 % and R\*-1 % were chosen (section 12, 2026-12-29 14:55).
* **Campaign** (ended 2026-12-30, entry [`2026-12-30_p1b-campaign`](../results/2026-12-30_p1b-campaign/)): 10 of 10 valid blocks, 60 of 60 valid runs, no re-run, one server start per run, no refusal (92 runs in all with the trial and the controls); it ended at 01:56 UTC.
  Registered outcome for class C2: **inconclusive**. The attack harmed the unprotected server (Q lower by 27.61 points, 24.52 to 30.71, over the whole attack window). Both protections raised Q above that of the unprotected server from 90 s after the start of the attack: R\*-5 % by 34.28 points, the GRU by 38.55. The GRU against R\*-5 % is +4.26 points (0.66 to 7.87):
  supported (same sign in 10 of 10 blocks) but below the registered margin of 5 points, and not equivalent within 5 points. Users wrongly acted on: 5 (R\*-5 %) and 0 (GRU) of 1,141. R\*-1 % is reported and never judged. Scope, caveats and the post hoc description of the controls: claim paragraph "P1b" of [`THESIS_CLAIMS.md`](THESIS_CLAIMS.md) and [`EVALUATION.md`](EVALUATION.md), "Result of P1b".
* **Side effect found:** the enforcing arm reloads the web server at most every 10 s, which closes persistent connections and changes a model input (requests per connection); offline counts on unprotected logs (GRU 14 of 2,275, 6 of 1,141) do not predict the live arm (0 of 1,141).
* **End:** P1b has ended. A campaign with a verdict is not repeated; a decision on the difference between the GRU and R\*-5 % would need a new, separately registered experiment.

## What exists

| Kind | What | Where |
|---|---|---|
| Code | the daemon and its XDP program, six deterministic engines, the tolerant profile; optional XDP-fed GRU, L7 shadow engine, L7 v2 enforcing arm, per-connection slow rule (all off by default) | `control_plane.py`, `xdp_ddos_filter.c`, `l7_*.py`, `slow_pc.py` |
| Code | the namespace suite (10 scenarios, 4 modes) and the campaign tools | `test_distributed_suite.py`, `eval/` |
| Code | the harm benchmark: origin, load generator, population, scenarios, executor, gate campaign, harm gate, calibrator, host check, packets, simulated host | `bench/`, `eval/harm_gate.py` |
| Code | the L7 and P1/P3/P4 pipelines and their pre-registrations | `ml/`, `eval/p1_*.py`, `eval/p4_*.py` |
| Tests | 4,340 offline unit tests on 2026-12-15 (3,579 at `18386ed`), one known environmental failure | `tests/`, [`GUIDE.md`](GUIDE.md) 11.5 |
| Published results | 47 entries on 2026-12-27, 46 with `SHA256SUMS` (all verified that day), one superseded (44 entries on 2026-12-15, 43 with `SHA256SUMS`; 36 entries, 35 with `SHA256SUMS` at `4f31066`) | [`results/README.md`](../results/README.md) |
| Claims | M1-M7, L1-L6, Q1-Q2, HB1-HB3, each with its strongest supported wording and verdict | [`THESIS_CLAIMS.md`](THESIS_CLAIMS.md) |
| Follow-up evaluation (2026-12-12 to 2026-12-14) | the XDP-fed GRU on CIC-IDS2017 with sensor-layer inputs: five equivalence captures (1 INVALID, 2-4 FAIL, 5 PASS under departures 1-3), the gates, two fit attempts (the first ended by the kernel's memory limit, the second complete) and the readings: "sensor-layer inputs suffice", "sequence helps" not met (claim L6; phase 11) | [`2026-12-14_cic-flow-gru`](../results/2026-12-14_cic-flow-gru/), [`CIC_FLOW_GRU_DESIGN.md`](CIC_FLOW_GRU_DESIGN.md), `ml/cic_*.py` |
| Thesis | `thesis/main.tex` (Polish), a slide deck | `thesis/`, `presentation/` |
| P4 entries (2026-12-05 and 2026-12-07) | smoke runs (not a result); the health step and the six-block ladder without the keep-awake loops; the same with them, where the ladder reader refused and P4 was closed as not completed (no knee, no harm figure, no outcome); a post hoc diagnosis of the controls | [`2026-12-05_p4-smoke`](../results/2026-12-05_p4-smoke/), [`2026-12-05_p4-health-ladder`](../results/2026-12-05_p4-health-ladder/), [`2026-12-07_p4-health-ladder-keepawake`](../results/2026-12-07_p4-health-ladder-keepawake/) |
| P4b entries (2026-12-25 and 2026-12-26) | trial, health step, ladder and validation; the invalid first campaign; the repeat with the outcome "mitigated with collateral" (claim M7: "not supported" for this scope) | [`2026-12-25_p4b-trial-health-ladder-validation`](../results/2026-12-25_p4b-trial-health-ladder-validation/), [`2026-12-25_p4b-campaign-invalid`](../results/2026-12-25_p4b-campaign-invalid/), [`2026-12-26_p4b-campaign-repeat`](../results/2026-12-26_p4b-campaign-repeat/) |
| P1 entries (2026-11-29 to 2026-12-11) | smoke blocks and confirmation reads (not results); health step, ladder and point check; the campaign for class C2, whose registered outcome is harm admission INVALID, 7 valid blocks of 10, no verdict (phase 10) | [`2026-11-29_p1-smoke-and-confirmation-reads`](../results/2026-11-29_p1-smoke-and-confirmation-reads/), [`2026-12-07_p1-health-ladder-points-keepawake`](../results/2026-12-07_p1-health-ladder-points-keepawake/), [`2026-12-11_p1-campaign-c2`](../results/2026-12-11_p1-campaign-c2/) |
| P1b entries (2026-12-29 and 2026-12-30) | trial, 20 control runs and the choice of thresholds; the campaign for class C2 with the outcome "inconclusive" (10 of 10 valid blocks; GRU against R\*-5 % +4.26 points, below the margin of 5; phase 13) | [`2026-12-29_p1b-trial-controls-thresholds`](../results/2026-12-29_p1b-trial-controls-thresholds/), [`2026-12-30_p1b-campaign`](../results/2026-12-30_p1b-campaign/) |
| P3 entry (2026-12-08 and 2026-12-09) | 18 entity-disjoint captures (4 training, 4 validation, 10 evaluation), the frozen selections, the precision check and the view-level learning curves; registered outcome: GRU flattened at 50 %, HGB at 10 % only, LR and the GRU with shuffled order not flattened, no ranking (claim L5) | [`2026-12-09_p3-learning-curves`](../results/2026-12-09_p3-learning-curves/) |

The verdicts, as [`THESIS_CLAIMS.md`](THESIS_CLAIMS.md) gives them at `4f31066`: M1 supported with scope; M2 partly
supported; M3 supported with scope; M4 supported with scope (closed-loop attacker only); M5 contradicted as a general
claim; M6 supported as bounds per rule; M7 not supported; L1 contradicted for the suite's attacks in the deployed
configuration; L2 not supported; L3 not supported; L4 partly supported; Q1 supported for what is published; Q2 supported
with scope; HB1 not confirmed; HB2 supported with scope; HB3 contradicted at the pre-registered 0.99 ratio.

## What has not run

| Item | Status | Why, as far as the repository says |
|---|---|---|
| P1 beyond the campaigns for class C2 ([`L7V2_DESIGN.md`](L7V2_DESIGN.md), [`P1B_DESIGN.md`](P1B_DESIGN.md)) | not run: classes C3a and C3b (no knee on this testbed), other levels of C2, other hosts, and a decision on the difference between the GRU and R\*-5 %. The first C2 campaign ended with harm admission INVALID (7 valid blocks of 10); its repeat P1b ended on 2026-12-30 with the outcome "inconclusive" (phase 13) | the registered admission rule gives no verdict for fewer than 10 valid blocks; the other classes have no knee within the address limit of 174 ([`2026-12-11_p1-campaign-c2`](../results/2026-12-11_p1-campaign-c2/README.md)); P1b is not repeated, and a decision would need a new, separately registered experiment |
| P3, the request-level learning curves ([`P3_DATASET_DESIGN.md`](P3_DATASET_DESIGN.md)) | not run; the captures and the view-level curves ran on 2026-12-08 and 2026-12-09 (see "What exists") | the entry's `README.md` states the result at the view level only |
| P4, levels 300-500, the validation and the campaign ([`P4_SLOW_DESIGN.md`](P4_SLOW_DESIGN.md)) | not run in P4's first version, which was closed as not completed on 2026-12-07 (smoke, health step and ladder ran: see "What exists"); its revised plan P4b ran its own validation and campaign (phase 12) | the ladder reader refused (5 of 6 repeats without a sound attempt), and the author decided not to make the registered re-runs ([`EVALUATION.md`](EVALUATION.md#p4-the-per-connection-slow-rule-and-profile-r-2026-10-30)) |
| P4b beyond its scope ([`P4B_DESIGN.md`](P4B_DESIGN.md) section 14) | not run: levels 300-500 of the ladder (the rule stops at the first knee), other slow families, other caps and thresholds, any host other than the calibration record's; the comparison of M_pc with M_def has no reading (9 valid blocks of 10) | the outcome "mitigated with collateral" holds for 250 Slowloris sources, a cap of 500 bans per 60 s, thresholds 20 s / 16 B/s / 2, one host |
| P2 beyond `M_xdp` on the cheap flood at level 8 | not run | other families and levels, `M_limits` and the GRU arms are outside P2-2b; after NOT MET no further P2 campaign runs (R-5); a later campaign needs a drift check first ([`THESIS_CLAIMS.md`](THESIS_CLAIMS.md), HB3) |
| HG3, the gate at the knee without protected arms | not run | the 2026-11-04 record was never confirmed; on the laptop only P2 (HG4) ran |
| EXP-3, the XDP-GRU experiment | on hold since 2026-10-14, never run | the focus moved to the L7 track ([`ML_INVESTIGATION.md`](ML_INVESTIGATION.md)) |
| P6, promotion of the L7 model | not proposed | P5c.4's verdict: no advantage |
| The CIC-IDS2017 follow-up evaluation on another network, with real users or with several attacking machines | not run | the evaluation's scope is the CIC-IDS2017 laboratory network, scripted benign users, few attacking machines (one attacking address in all episodes) ([`CIC_FLOW_GRU_DESIGN.md`](CIC_FLOW_GRU_DESIGN.md) section 12; claim L6) |
| A time-to-mitigate distribution over 10 or more default runs (M6); slow attacks around the SlowConn threshold (M7); a live `hping3 --rand-source` flood with the daemon polling; the remaining XDP parser checks (G-17) | not run | listed as open in [`THESIS_CLAIMS.md`](THESIS_CLAIMS.md), "What was run on 2026-10-20 and what remains" |
| The failure paths of the daemon's robustness fixes (raw bytes from Nginx, a full blacklist map, a real SIGTERM) and the L7 v2 arm on live traffic | checked offline only (listed as not run in [`EVALUATION.md`](EVALUATION.md)) | no suite run since 2026-10-23; P2's `M_xdp` ran the fixed daemon in normal operation, with the L7 arm and the slow rule off |
| An operating point at which the volumetric floods degrade the unprotected server | "that calibration has not been done yet" ([`EVALUATION.md`, "Settings"](EVALUATION.md#settings)) | |
| vegeta as a verified generator | stays `smoke-tested` | it passed V3 in 0 of 3 repeats ([`bench/loadtools.json`](../bench/loadtools.json)) |
