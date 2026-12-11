# Departure: the timer gate's limit for P1 and P4 (2026-12-04 14:25 UTC, POST HOC, before any P1, P3 or P4 data)

**Rule affected.**
- P1: `ml/p1_prereg_3.json`, run validity: "before a run, the harm benchmark's gate (bench/executor.py timer_gate) on the
  legit CPU, at the record's validity.timer_p99_ms, with its wait: a run it refuses starts nothing and is invalid"; the same
  rule in `docs/L7V2_DESIGN.md`, "As built: the P1 runner".
- P4: `docs/P4_SLOW_DESIGN.md`, row 2026-11-05T10:51Z (2): "CPU 7's timer at the record's `validity.timer_p99_ms`, with up to
  30 min of re-probes".
- The limit in both is `validity.timer_p99_ms` = 10 ms of `bench/calibration/ddos-mitigation-2026-11-16.json`.

**Change.** From this date, every P1 run (smoke, halving, ladder, point check, campaign) and every P4 run (smoke, health,
ladder, validation, campaign) uses a timer-gate limit of **100 ms** instead of 10 ms. The gate passes when the p99 of the
probe's lateness is below 100 ms.

What stays unchanged:
- the probe: 200 sleeps of 10 ms on CPU 7;
- the re-probe every 30 s and the 30-min wait;
- a refusal: the run starts nothing and is invalid.

How the limit is carried and recorded:
- `eval/p1_runner.py` and `eval/p4_runner.py` take it as `--timer-limit-ms 100`;
- every `run.json` records the limit (`timer_limit_ms`, `timer_limit_is_override`: true) and every probe;
- the block settings carry the limit, so all blocks of a campaign share it.

A refusal at this limit is worded by `bench/executor.py`, which adds "(set by --timer-limit-ms for a smoke test)" whenever the
limit is not the record's. For P1 and P4 runs under this departure that phrase is the executor's fixed wording: the runs are
not smoke tests.

Untouched:
- the calibration record, the registration files, `bench/executor.py` and the P1/P4 verdict code;
- the harm benchmark (`bench/gate_campaign.py`, `eval/harm_gate.py`) and the calibration tool (`bench/calibrate.py`,
  including `drift`), which keep the 10 ms limit and the host checks H1-H7.

No harm-benchmark campaign or drift check runs under this departure.

**Why.** Since 2026-11-22, the guest timer on the measuring host wakes late:
- the 62 P2 block runs of 2026-11-16 had a timer-probe p99 of 0.53 ms (median; maximum 0.57 ms; field `timer_probes`
  of each run's `environment.json` under `results/2026-11-16_harm-p2-hg4/hg4_mvp_xdp_recal*/b*/`);
- the P1 smoke block of 2026-11-29/30 lost all six runs to the gate, each after its full 30-min wait. Its 297 probes had a
  p99 between 19.5 and 79.6 ms (median 40.0 ms) (published in `results/2026-11-29_p1-smoke-and-confirmation-reads/`, root `p1_runs/smoke/`).

The host itself shows no other change:
- its identity (kernel, memory, CPU model, VirtualBox version) equals the record's;
- its CPU speed is normal: route costs C3 and C5 are within 3.4 % of the record.

The cause was not found. The following were examined without effect:
- power source and power plan;
- processor idle states;
- a host restart;
- other hypervisors;
- background programs on the host.

The hypervisor's log shows its timer catch-up giving up at a 60-s lag about 50 times an hour. One remaining hypothesis, a
user-space program in the guest installed on 2026-11-22, was not tested.

Why 100 ms:
- it is the record's own ceiling for pooled schedule slip in a valid harm-benchmark run (`validity.slip_pooled_s` = 0.1 s);
- it equals the record's smallest SLO (C0, 100 ms);
- it is above every probe seen in the degraded state, so the gate now refuses a host only when it is worse than the one
  described here.

**What a run on this host means.**
- Every timed sleep of the clients and generators can end late by up to the timer's lateness. This covers think times
  (0.5-15 s), view starts, and the Slowloris header and slow-POST byte pacing. Inter-request gaps shift, the slow attacks'
  drips are slower, and client-side latencies can include the sleeper's lateness.
- Within a P1 or P4 block, every arm and its controls run on the same host condition. The verdicts compare equally affected
  runs.
- Absolute latencies and Q are not comparable with those of P2 or of the calibration (p99 about 0.5 ms).
- Figures of P1, P3 and P4 are reported with the host condition: the range of the timer p99 in their published runs.
- Readings that rest on these runs are labelled post hoc as to this departure.

**Checks that still void a run.** All other registered validity rules and re-run limits are unchanged, among them:
- the stall bounds: in P1, benign sink silence over 10 s; in P4, a view or a generator more than 10 s late, or a gap over
  10 s between `slow_pc` polls;
- the origin's self-check at every start: a route more than 25 % off its recorded cost refuses the origin.

A VM stall like the 41-s ones of 2026-11-29 voids its run. Such runs stay invalid and are re-run only as the registrations
allow.

**The record before P1.** No drift check re-confirms the record before P1: that check's own timer gate and its clock rule
(H4) refuse this host. At the start of each P1 window, two checks are made and recorded instead:
- the host identity must equal the record's;
- H1's speed probe (C3, C5) must be within ±10 % of the record's route costs.

If either fails, the window does not start.

**P3.** The capture tool (`ml/capture_l7.py`) has no timer gate, and none is added; no P3 rule changes. The captures run on
the same host. A timer probe before and after each capture records the host's condition, and the results state it. The
inter-request gaps in the captured features carry the same late wake-ups.

**Data at the time.** No P1, P3 or P4 outcome figure existed. The only data of these experiments were the six P1 smoke runs
above, refused before anything started. Their timer probes are observations of the host, not outcomes, and had been read.

**Decided by:** the user, on 2026-12-04; text approved on 2026-12-04 14:25 UTC.

**Commit:** the commit that adds this file, with `--timer-limit-ms` in `eval/p1_runner.py` and `eval/p4_runner.py` and their tests.
