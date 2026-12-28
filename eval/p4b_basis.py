#!/usr/bin/env python3
"""The figures behind P4b's registration (docs/P4B_DESIGN.md, sections 2, 4 and 9), recomputed from the published
entries under results/ and from the repository's own code, and nothing else. One subcommand a part:

  share       the exact share of seeds on which at most one of the 4 uploaders gets a slow link (mobile_3g or
              mobile_bad), and its tenth power. ml/p4_traffic.assign shuffles the benign entities and deals the four
              profiles in turn, so the uploaders' ranks are a uniform draw without replacement: the share is a
              hypergeometric sum, counted exactly with fractions. `--draws N` also reads N plans (seeds from
              700000, which no registration names) and gives the sampled share.
  late        the late requests of the seed-9102 controls of the health ladders of 2026-12-05 and 2026-12-07, in all
              and from the 24-user CGNAT address, and Q without that address (the figures of eval/l7v2_harm.py over
              the attack window, the rows of the address taken apart).
  simulation  the table of section 4: the rule's own code (slow_pc.Detector) and the attack's own schedules
              (ml/p4_traffic.py, ml/l7_gen.py) against a model of nginx's connection slots and its 60-s header timeout,
              with the caps of 20 and 500 bans per 60 s; the comparison with the smoke runs of 2026-12-05; and the
              strictest point under 800 and 1,000 slots. The simulation has no network and no server time: it
              predicts neither harm nor Q. Several processes; the seeds of the table are 700001-700005, which no
              registration names. `--only table|smoke|slots` runs one block.
  q           Q of the six attack runs of the ladder of 2026-12-07 (eval/p4_runner.run_record).
  all         every part.

    ./venv/bin/python eval/p4b_basis.py all
"""
import argparse
import collections
import glob
import heapq
import json
import multiprocessing
import os
import random
import statistics
import sys
from fractions import Fraction
from math import comb

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _sub in ("", "ml", "bench", "eval"):
    sys.path.insert(0, os.path.join(REPO, _sub))

import l7_gen          # noqa: E402
import p4_traffic      # noqa: E402
import slow_pc         # noqa: E402

CALIBRATION = os.path.join(REPO, "bench", "calibration", "ddos-mitigation-2026-11-16.json")
LADDER_ENTRIES = ("2026-12-05_p4-health-ladder", "2026-12-07_p4-health-ladder-keepawake")
LADDER_Q_ENTRY = "2026-12-07_p4-health-ladder-keepawake"
SMOKE_ENTRY = os.path.join(REPO, "results", "2026-12-05_p4-smoke", "p4_runs", "smoke")
SLOW_PROFILES = ("mobile_3g", "mobile_bad")
DRAW_SEED_FIRST = 700000
TABLE_SEEDS = tuple(range(700001, 700006))
STRICTEST, FASTEST = (20, 16, 6), (5, 1024, 2)
DEFAULT_SLOTS, BACKLOG, HEADER_TIMEOUT_S, ATTACK_S = 1480, 511, 60.0, 210
CAP_DEFAULT, CAP_STUDY = 20, 500
ATTACK_WINDOW = (30, 240)


# (a) the share of seeds -------------------------------------------------------------------------------------

def share_at_most(population, slow, draws, most):
    """P(at most `most` of `draws` ranks drawn without replacement from `population` fall among the `slow` ones)."""
    return Fraction(sum(comb(slow, k) * comb(population - slow, draws - k) for k in range(most + 1)),
                    comb(population, draws))


def dealt_group():
    """(entities that are dealt a link, how many of the dealt ranks are slow, uploaders): read from the plan's own
    constants. An entity with a link of its own (the slow uploaders) is not dealt one."""
    import l7_pools
    group = sum(s["count"] for s in p4_traffic.BENIGN if not s.get("netem"))
    profiles = l7_pools.NETEM_PROFILES
    slow = sum(profiles[rank % len(profiles)] in SLOW_PROFILES for rank in range(group))
    uploaders = sum(s["count"] for s in p4_traffic.BENIGN if s["kind"] == "uploader")
    return group, slow, uploaders


def _slow_uploaders(seed):
    plan = p4_traffic.build_plan(seed, "pilot", loris=0, check_role=False)
    return sum(e["netem"] in SLOW_PROFILES for e in plan["entities"] if e["kind_or_family"] == "uploader")


def sampled_share(draws, first=DRAW_SEED_FIRST, workers=1):
    seeds = range(first, first + draws)
    if workers > 1:
        with multiprocessing.Pool(workers) as pool:
            counts = pool.map(_slow_uploaders, seeds, chunksize=50)
    else:
        counts = [_slow_uploaders(s) for s in seeds]
    return sum(c <= 1 for c in counts) / draws


def part_share(args):
    group, slow, uploaders = dealt_group()
    p = share_at_most(group, slow, uploaders, 1)
    print(f"entities dealt a link {group}, of the dealt ranks {slow} on a slow link, uploaders {uploaders}")
    print(f"share of seeds with at most 1 uploader on a slow link (exact): {p} = {100 * float(p):.1f} %")
    print(f"tenth power (10 of 10 evaluation blocks): {float(p) ** 10:.2e}")
    if args.draws:
        s = sampled_share(args.draws, workers=args.workers)
        print(f"sampled over {args.draws} seeds from {DRAW_SEED_FIRST}: {100 * s:.1f} %")


# (b) late requests of the seed-9102 controls ----------------------------------------------------------------

def late_counts(run_dir, cal):
    """(judged, late, judged of the 24-user address, late of it) of a control, over the attack window."""
    import l7v2_harm
    with open(os.path.join(run_dir, "manifest.json"), encoding="utf-8") as fh:
        man = json.load(fh)
    rows, t0, _cover = l7v2_harm.run_rows(run_dir, man, ATTACK_WINDOW)
    window = (t0 + ATTACK_WINDOW[0], t0 + ATTACK_WINDOW[1])
    total = sum(man["timeline"][k] for k in ("baseline_s", "attack_s", "recovery_s"))
    big = next(e["entity_id"] for e in man["entities"] if e["p4_role"] == "cgnat" and e["params"]["users"] == 24)
    both = l7v2_harm.metrics(rows, cal, window, t0, total)
    one = l7v2_harm.metrics([r for r in rows if r["entity"] == big], cal, window, t0, total)
    return both["requests"], both["requests"] - both["ok"], one["requests"], one["requests"] - one["ok"]


def part_late(_args):
    import p4_runner
    cal, _status = p4_runner.read_record(CALIBRATION)
    for entry in LADDER_ENTRIES:
        for d in sorted(glob.glob(os.path.join(REPO, "results", entry, "p4_runs*", "ladder", "b9102_a1_l100r2", "C"))):
            n, late, n24, late24 = late_counts(d, cal)
            print(f"{entry} control of seed 9102: judged {n}, late {late}, Q {100 * (n - late) / n:.2f} %; "
                  f"24-user address judged {n24}, late {late24}; "
                  f"Q without it {100 * (n - n24 - (late - late24)) / (n - n24):.2f} %")


# (c) the simulation -----------------------------------------------------------------------------------------

def model(slots, detector, enforce, nslots=DEFAULT_SLOTS, header_s=HEADER_TIMEOUT_S, duration_s=ATTACK_S):
    """nginx's slots against the attack's schedules and, with a detector, the rule polled once a second.

    `slots` is a list of {"ip", "ev": [(t, bytes)], "head": bytes of the first request line}: each is one attack
    connection that is opened at 0 and, once it is closed, opened again at its next send (the reopening of
    ml/l7_gen.run_slow_schedule). nginx owns at most `nslots` connections and queues 511; it cuts a header that is still
    unfinished `header_s` after the accept (FIN: the client notices at its next send, and opens a new connection at
    the one after); the rule's close (`ss -K`) is a reset, noticed at the next send. An address that was banned
    opens nothing. Returns the counts."""
    heap = []
    for i, s in enumerate(slots):
        s["c"], s["opened"] = None, 0
        heapq.heappush(heap, (0.0, i, -1))
    port = [20000]
    owned, queue = {}, collections.OrderedDict()
    banned = {}
    counts = {"reopened": 0, "closes": 0}
    bans, held, waiting = [], [], []

    def opens(i):
        s = slots[i]
        if s["ip"] in banned or len(owned) >= nslots and len(queue) >= BACKLOG:
            s["c"] = None
            return
        port[0] += 1
        c = {"port": port[0], "acc": None, "rx": s["head"], "segs": 1, "state": "up", "ip": s["ip"]}
        s["c"] = c
        counts["reopened"] += s["opened"] > 0
        s["opened"] += 1
        queue[c["port"]] = c

    def drop(c, state):
        c["state"] = state
        owned.pop(c["port"], None)
        queue.pop(c["port"], None)

    def accept(t):
        while queue and len(owned) < nslots:
            _, c = queue.popitem(last=False)
            c["acc"] = t
            owned[c["port"]] = c

    for sec in range(1, int(duration_s) + 1):
        while heap and heap[0][0] <= sec:
            t, i, k = heapq.heappop(heap)
            s = slots[i]
            c = s["c"]
            for o in [o for o in list(owned.values())[:200] if t - o["acc"] >= header_s]:
                drop(o, "fin")
            fresh = c is None
            if fresh:
                opens(i)
                c = s["c"]
            if k >= 0 and c is not None:
                if c["state"] == "up":
                    c["rx"] += s["ev"][k][1]
                    c["segs"] += 1
                elif c["state"] == "fin":
                    c["state"] = "dead"
                elif not fresh:
                    opens(i)
            accept(t)
            if k + 1 < len(s["ev"]):
                heapq.heappush(heap, (s["ev"][k + 1][0], i, k + 1))
        for o in [o for o in owned.values() if sec - o["acc"] >= header_s]:
            drop(o, "fin")
        accept(sec)
        if detector:
            socks = [slow_pc.Sock(c["ip"], c["port"], "10.0.0.1", 80, own,
                                  {**dict.fromkeys(slow_pc.INFO_FIELDS, 0), "bytes_received": c["rx"],
                                   "data_segs_in": c["segs"]})
                     for own, d in ((True, owned), (False, queue)) for c in d.values()]
            by = {c["port"]: c for d in (owned, queue) for c in d.values()}
            r = detector.poll_parsed(float(sec), (socks, {s.key for s in socks}, 0, None))
            counts["closes"] += len(r.closes)
            bans += [(sec, b.ip) for b in r.bans]
            if enforce:
                for cl in r.closes:
                    drop(by[cl.port], "dead")
                for b in r.bans:
                    banned[b.ip] = sec
                    for c in [c for c in by.values() if c["ip"] == b.ip and c["state"] == "up"]:
                        drop(c, "dead")
                accept(sec)
        held.append(len(owned))
        waiting.append(len(queue))
    late = slice(90, int(duration_s))
    return {**counts, "bans": len(bans), "bans90": sum(t <= 90 for t, _ip in bans),
            "held_late": round(statistics.mean(held[late])), "held_median": statistics.median(held),
            "full_late_s": sum(w > 0 for w in waiting[late])}


def schedules(seed, sources):
    """The attack's own slots for `sources` addresses of the seed's plan: ml/l7_gen's schedule of each entity."""
    slots = []
    plan = p4_traffic.build_plan(seed, "pilot", loris=sources, check_role=False)
    for e in (e for e in plan["entities"] if e["role"] == "attack"):
        s = l7_gen.slow_schedule("slowloris", "10.0.0.1", e["params"], float(ATTACK_S), random.Random(e["client_seed"]))
        for sl in s["slots"]:
            slots.append({"ip": e["address"], "ev": [(t, len(line)) for t, line in sl["lines"]], "head": len(s["head"])})
    return slots


def simulate(job):
    """job = (seed, sources, (T, F, K) or None, cap per 60 s, rule enforces, slots). The cap is slow_pc's module
    constant; it is set for the run and put back, whatever happens."""
    seed, sources, point, cap, enforce, nslots = job
    saved = slow_pc.MAX_BANS_PER_MIN
    slow_pc.MAX_BANS_PER_MIN = cap
    try:
        out = model(schedules(seed, sources), slow_pc.Detector(*point) if point else None, enforce, nslots)
    finally:
        slow_pc.MAX_BANS_PER_MIN = saved
    return {"seed": seed, "sources": sources, "point": point, "cap": cap, "enforce": enforce, "slots": nslots, **out}


def run_jobs(jobs, workers):
    if workers <= 1:
        return [simulate(j) for j in jobs]
    with multiprocessing.Pool(workers) as pool:
        return pool.map(simulate, jobs, chunksize=1)


def _range(values):
    lo, hi = min(values), max(values)
    return f"{lo:,}" if lo == hi else f"{lo:,}-{hi:,}"


def table_jobs():
    rule = ((None, CAP_DEFAULT, False), (STRICTEST, CAP_DEFAULT, True), (STRICTEST, CAP_STUDY, True),
            (FASTEST, CAP_DEFAULT, True), (FASTEST, CAP_STUDY, True))
    return [(s, n, p, c, e, DEFAULT_SLOTS) for n, rows in ((250, rule), (300, rule[:1] + rule[3:])) for p, c, e in rows
            for s in TABLE_SEEDS]


def print_table(rows):
    groups = collections.OrderedDict()
    for r in rows:
        groups.setdefault((r["sources"], r["point"] if r["enforce"] else None, r["cap"] if r["enforce"] else None), []).append(r)
    print("sources | T, F, K | cap per 60 s | addresses banned within 90 s | slots held by the attack, mean of 90-210 s")
    for (n, point, cap), v in groups.items():
        print(f"{n} | {', '.join(map(str, point)) if point else 'no rule'} | {cap or '-'} | "
              f"{_range([x['bans90'] for x in v])} | {_range([x['held_late'] for x in v])}")


MEASURED_SMOKE = (("reopened connections", "reopened"), ("decisions to close", "closes"), ("decisions to ban", "bans"),
                  ("median of the slots held", "held_median"))


def smoke_measured(run_dir):
    """The shadow run's own record: the generators' reopened connections, the rule's logged closes and bans, and the
    median of nginx's Reading connections in the 210 s of the attack (None if the server failed to answer a sample)."""
    reopened = 0
    for path in glob.glob(os.path.join(run_dir, "attack_stats", "*.json")):
        with open(path, encoding="utf-8") as fh:
            reopened += json.load(fh)["reopened"]
    kinds = collections.Counter()
    with open(os.path.join(run_dir, "ban_events.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            kinds[json.loads(line).get("kind")] += 1
    with open(os.path.join(run_dir, "stub_status.jsonl"), encoding="utf-8") as fh:
        samples = [r for r in map(json.loads, fh) if ATTACK_WINDOW[0] < r["t"] <= ATTACK_WINDOW[1]]
    reading = [r["reading"] for r in samples if "reading" in r]
    return {"reopened": reopened, "closes": kinds["slow_pc_close"], "bans": kinds["slow_pc_would_ban"],
            "held_median": statistics.median(reading) if len(reading) == len(samples) else None}


def print_smoke(rows):
    print("smoke runs of 2026-12-05 (seed 9101, rule in shadow, 20, 16, 6): model | measured")
    for r in rows:
        measured = smoke_measured(os.path.join(SMOKE_ENTRY, "b9101_a1_" + ("s4" if r["sources"] == 100 else "s2"), "U_loris"))
        print(f"{r['sources']} sources: " + "; ".join(
            f"{label} {r[key]:,.0f} | " + ("-" if measured[key] is None else f"{measured[key]:,.0f}")
            for label, key in MEASURED_SMOKE))


def part_simulation(args):
    only = args.only
    if only in (None, "table"):
        print_table(run_jobs(table_jobs(), args.workers))
    if only in (None, "smoke"):
        print_smoke(run_jobs([(9101, n, STRICTEST, CAP_DEFAULT, False, DEFAULT_SLOTS) for n in (100, 500)], args.workers))
    if only in (None, "slots"):
        rows = run_jobs([(s, n, STRICTEST, CAP_STUDY, True, k) for n in (250, 300) for k in (800, 1000)
                         for s in TABLE_SEEDS], args.workers)
        print(f"20, 16, 6, cap {CAP_STUDY}: slots held by the attack, mean of 90-210 s, by sources and slots assumed "
              f"for it (range over the 5 seeds; first seed {TABLE_SEEDS[0]} alone)")
        for n in (250, 300):
            for k in (800, 1000):
                v = [r for r in rows if r["sources"] == n and r["slots"] == k]
                print(f"{n} sources, {k:,} slots: {_range([r['held_late'] for r in v])}; "
                      f"seed {TABLE_SEEDS[0]}: {next(r['held_late'] for r in v if r['seed'] == TABLE_SEEDS[0])}")


# (d) Q of the six attack runs --------------------------------------------------------------------------------

def part_q(_args):
    import p4_runner
    cal, _status = p4_runner.read_record(CALIBRATION)
    root = os.path.join(REPO, "results", LADDER_Q_ENTRY, "p4_runs*", "ladder")
    for d in sorted(glob.glob(os.path.join(root, "*", "U_loris"))):
        block = os.path.basename(os.path.dirname(d))
        rec = p4_runner.run_record(d, cal, int(block[1:5]), 1)
        print(f"{block}: Q {rec['Q']:.2f} %")


PARTS = (("share", part_share), ("late", part_late), ("simulation", part_simulation), ("q", part_q))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--workers", type=int, default=min(8, os.cpu_count() or 1), help="processes of the simulation and the sample")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, _fn in PARTS:
        sub.add_parser(name)
    sub.add_parser("all")
    for p in (sub.choices["share"], sub.choices["all"]):
        p.add_argument("--draws", type=int, default=4000 if p is sub.choices["all"] else 0,
                       help="plans read for the sampled share (0: none)")
    for p in (sub.choices["simulation"], sub.choices["all"]):
        p.add_argument("--only", choices=("table", "smoke", "slots"))
    args = ap.parse_args(argv)
    for name, fn in PARTS:
        if args.cmd in (name, "all"):
            print(f"== {name}")
            fn(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
