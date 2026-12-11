# Departure: keep-awake loops in the measuring VM for P1, P3 and P4 (2026-12-06 21:35 UTC, POST HOC, before any outcome figure)

**What is affected.**
- The measurement condition of every remaining P1 and P4 run and P3 capture: until now an otherwise idle VM (`docs/GUIDE.md` 2.2
  item 5: "Keep the VM idle apart from the step"; the 5 % limit for processes that are not the testbed's, `QUIET_PCT`, and check H6
  of the harm benchmark).
- P1's recorded legit CPU share of each control (`ml/p1_prereg_3.json` `reported.health_file`; `ml/p1_prereg_4.json`
  `halving.records`).
- The H1 speed probe at a window start (`docs/TIMER_GATE_DEPARTURE_2026-12.md`, "The record before P1").
- The P4 ladder and health step of 2026-12-05.

**Change.**
1. *Loops.* During every P1 and P4 run, every P3 capture and every H1 speed probe, one keep-awake loop runs on each of the VM's 8
   CPUs: a C program that executes the PAUSE instruction in an endless loop (`bench/keepawake.c`, started by
   `bench/keepawake.py`), pinned to its CPU, at the SCHED_IDLE scheduling class. It runs only when its CPU would otherwise halt
   and gives way at once to any other task, so the CPU never enters the idle state; it ends with the process that started it.
   The program is built with the VM's compiler on the first start into a directory named by the source's sha256 under
   `/var/tmp/keepawake-<uid>` (or `$KEEPAWAKE_CACHE`) and reused; a cache directory that another user owns or can write is
   refused.
   - The P1 and P4 runners (option `--keep-awake`) start the loops before the timer gate and stop them after the teardown of the
     testbed; `run.json` records the CPUs, the process ids, the sha256 of the source and of the program, and the start and stop
     times. A root holds one setting: a health, ladder, validation or campaign block is refused when another block of the root
     was made the other way (blocks made before the option count as without); a smoke block is exempt. A run whose loops did not
     all run from before its timer gate to the teardown is INVALID; this reason counts toward the registered re-run limits.
   - The P3 capture tool takes the same option and records the loops in its manifest under `host.keep_awake`. A capture whose
     loops were not all running at its end ends as REVIEW (exit code 1) and is entered as invalid in the capture index.
   - The H1 speed probe, a command and not a runner, runs under `bench/keepawake.py run`, which starts the same loops, runs the
     probe, stops them and writes the same record; a probe made with a dead loop is not read.
2. *Rules.* Every registered threshold, validity rule, re-run limit, stall bound and verdict ladder applies unchanged, as amended
   by `docs/TIMER_GATE_DEPARTURE_2026-12.md` and `docs/P1_MEMORY_DEPARTURE_2026-12.md`. GUIDE 2.2 item 5 and H6 do not apply to
   the loops: they are part of the condition, not other load.
3. *P1's CPU share.* The loops' time counts as busy in `/proc/stat`, so the recorded legit CPU share of a control is expected to
   read close to 1.0. It is reported as not comparable with runs without the loops; no rule judges it.
4. *Speed.* The H1 probe runs with the loops, so it checks the speed the runs see; its band (within 10 % of the record) is
   unchanged.
5. *Existing data.*
   - The P4 smoke, the P1 smoke, the P1 memory read (address limit 174, unchanged: the eight loops hold 12.2 MiB resident together,
     shared library pages included, and the read's run at 174 addresses stayed 908 MiB above its margin) and the two P3 smoke
     captures stay as recorded, made without the loops.
   - The P4 health step and ladder runs of 2026-12-05 stay recorded and are reported as made without the loops: the ladder as
     incomplete (6 blocks; 1 of 6 repeats with a sound attempt); none of its runs, the sound repeat of seed 9101 included, is read
     for harm or used for the knee. The P4 health step and the ladder are made anew with the loops in a separate run directory,
     attempts numbered from 1, by the registered rules: the health step from its first step, then the registered ladder blocks
     in the registered order (levels 100, 175 and 250 with two repeats each; levels 300, 400 and 500 only as the design note's
     order rule allows), with the same seed map. The old index and its re-run counts do not carry over.
6. *Reporting.* Every P1, P3 and P4 figure made under this note is reported with the condition; the logs and speed probes named
   under "Why" are published with the first P4 results entry made under it.

**Why.** Since 2026-11-22, and intermittently earlier (2026-11-13 and 14, and in October), the measuring VM stops as a whole for
seconds at a time, as far as the guest can tell: all its timers expire together afterwards, its clock stays correct (0.5 ms
against NTP), and load (0.0-1.4) and pressure (0) inside it are low. In four 15-min logs of 10-ms sleeps in the idle VM on 2026-12-06 there were
28-63 stalls of 1 s or more, together 311-370 s of 900 s (longest 83.7 s). Host changes tried between 2026-11-30 and 2026-12-06
did not remove them: the VM window kept visible and the display on, a host restart, the power source and power plan, the host's
desktop application and its service stopped, restarts of the VM, and exclusive hardware virtualisation; a test with a second
hypervisor's services stopped and one with a power-throttling exemption were not run. In the guest, a busy loop on one CPU about
halved the stalled time (49 stalls of 1 s or more, 160.3 s, longest 18.0 s); busy loops on all 8 CPUs removed the stalls: in two
15-min logs (Python loops, then PAUSE loops made by a program with the same loop as `bench/keepawake.c`, without its parent-death
signal) no sleep was 0.5 s late, and with the PAUSE loops none was 100 ms late (per minute p99 5.5-7.0 ms, largest 17.9 ms). The reading is that an idle virtual CPU halts and the host wakes it late; a CPU that
never halts is not affected. The cause on the host was not found.

The loops cost speed. The calibrator's origin session (route costs, 21 repeats, CPUs 0 and 1) against the record's
`route_costs_ms` (C3 42.71 ms, C5 231.96 ms): with the PAUSE loops C3 +5.4 and +7.3 %, C5 +7.9 and +8.2 %; without loops, minutes
before and after, C3 -2.8 to +1.8 %, C5 -0.5 to +0.9 %. H1's deviation (the mean over C3 and C5 and over CPUs 0 and 1) is +7.2 %
with the PAUSE loops; with Python busy loops C3 rose by +8.0 and +9.0 % and C5 by +10.1 and +10.3 % (deviation +9.4 %, 0.6 points
from the limit), and with loops of 1-ms sleeps by +15 and +19 % and +15 and +16 % (deviation +16.4 %). The Python loops were
rejected for their margin, the sleep loops for leaving the band. On 2026-12-07 the program as committed (`bench/keepawake.c`,
under `bench/keepawake.py run`) gave C3 +4.0 and +5.1 %, C5 +5.5 and +5.7 % (deviation +5.1 %); without loops, minutes before
and after, C3 -3.6 to -1.9 %, C5 -2.3 to -0.5 %.

Runs already affected: in the P4 ladder of 2026-12-05, 5 of 6 repeats failed the control-health rule (Q(C) 85.45-98.12 %); whether
stalls caused the failures is not established, as no stall log ran, but the 1-Hz samples of the five unhealthy controls show 21 to
31 gaps of 1.5 s or more and 253 to 261 samples of 270 (the healthy one 13 and 269). Of the eleven P1 smoke runs four were INVALID (the six runs of 2026-11-29 refused by the timer gate and one run killed by
the guest's memory limit are not counted):
three for a generator still running 10 s after its end, after a stall of 16 to 20 s at the start, and one for a benign sink silence
of 10.1 s.

**Data at this moment.** Runs of the P4 smoke, health and ladder, the P1 smoke and memory read and the P3 smoke exist. Read: their
validity, timing and memory fields; for the ladder's controls their Q, class shares and seconds below 90 %, their 1-Hz sample
counts and gaps and the timer probes of the ladder's runs; the count of benign
bans by the default rules in one P4 smoke run; the stall logs and speed probes above, the guest's chrony and kernel lines and the
hypervisor's log lines. Not read: any harm, knee, U, P4 outcome, P1 arm or verdict figure, any P3 curve or selection. No value of
this note was derived from a run's quality figures. POST HOC.

**What a result means.** Figures measure the methods on the same VM with its CPUs kept from halting by lowest-priority loops. The
CPU-bound routes run 4-8 % slower than when the record was made (H1's deviation +5.1 and +7.2 % in the two probes), inside the record's speed band, which is
checked under the same condition; the deviation measured is that of the routes C3 and C5 on CPUs 0 and 1, and the other routes were
not probed. A timer wakes later than in the record's runs (10-ms sleeps p99 about 6 ms against 0.53 ms in P2's timer probes),
inside the runs' timer-gate limit of 100 ms and, at p99 5.5-7.0 ms, below the record's 10 ms. Arms are compared within blocks made under the same condition. P1's CPU share of the controls is not comparable with runs
without the loops. The thesis states this condition with every P1, P3 and P4 figure.

**Decided by** the user on 2026-12-06; text approved on 2026-12-06 21:35 UTC; the speed and memory figures of the program as
committed were added on 2026-12-07.
