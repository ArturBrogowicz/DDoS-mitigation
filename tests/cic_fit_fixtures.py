"""Synthetic inputs of the CIC-IDS2017 fit tests. Not a test module.

* mini_sets(): three WindowSets built directly from arrays (hosts, one attacking source, three
  tools), for the unit tests of the rules.
* build_study(): five tools, thirteen benign hosts and one attacking source over three days, as
  synthetic captures run through the extractor, the labelling of snapshots and windows done by
  the functions below, and the four probe settings (header probes from the counters, size probes
  from a second extractor run with the packet hook). Written under a directory the caller passes.
"""
import io
import os
import random
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (HERE, REPO, os.path.join(REPO, "ml")):
    sys.path.insert(0, _p)

import cic_extract as E
import cic_fit as F
import cic_pcap as P

S = P.SECOND
SRV = "10.0.0.1"
ATTACKER = "172.16.0.1"


def make_ws(day, recs, tools, episodes, seed=0):
    """recs: (src, poll, kind, episode, x) with x None (random values) or a constant."""
    rng = np.random.default_rng(seed)
    n = len(recs)
    X = np.empty((n, 15, 8), np.float32)
    slots = {}
    cols = {k: [] for k in ("src_ip", "poll_idx", "poll_ns", "slot", "epoch", "kind", "episode")}
    for i, (src, poll, kind, ep, x) in enumerate(recs):
        X[i] = rng.random((15, 8)) * 10 if x is None else x
        slot = slots.get(src, 0)
        slots[src] = slot + 1
        cols["src_ip"].append(src)
        cols["poll_idx"].append(poll)
        cols["poll_ns"].append(1000 * S + poll * S)
        cols["slot"].append(slot)
        cols["epoch"].append(0)
        cols["kind"].append(kind)
        cols["episode"].append(ep)
    arrays = {"X": X}
    arrays.update({k: np.array(v) for k, v in cols.items()})
    return F.WindowSet(day, arrays, tools, episodes)


def mini_sets(n_hosts=12, per_day=4, extra=None, monday_shift=0.0, tools=("slowloris", "Hulk", "LOIC"),
              host_kinds=None, seed=0, attacker=None, friday_tool="slowloris"):
    """Hosts 101.. each with `per_day` benign windows on Wednesday and Friday (and on Monday);
    host 99 has dropped windows only, host 900 is on Monday only; source 1000 attacks:
    tool Hulk (episode 0) and LOIC (episode 1) on Wednesday, slowloris (episode 0) on Friday,
    4 windows each. `extra` {host: windows on Wednesday}; `host_kinds` {(day, host): [kinds]};
    `attacker` {day: [(poll, kind, episode)]} replaces the attacking source's windows."""
    tools = list(tools)
    rng = np.random.default_rng(seed)
    out = {}
    for d in F.DAYS:
        recs = []
        for h in range(1, n_hosts + 1):
            src = 100 + h
            n = per_day if not (d == "wednesday" and extra and src in extra) else extra[src]
            kinds = (host_kinds or {}).get((d, src), [F.KIND_BENIGN] * n)
            for j in range(n):
                x = rng.random((15, 8)) * 10 + (monday_shift if d == "monday" else 0.0)
                recs.append((src, j, kinds[j], -1, x.astype(np.float32)))
        if d == "monday":
            for j in range(per_day):
                recs.append((900, j, F.KIND_BENIGN, -1, None))
        if d == "wednesday":
            for j in range(per_day):
                recs.append((99, j, F.KIND_DROPPED, -1, None))
        episodes = []
        if d == "wednesday":
            episodes = [{"id": 0, "tool": "Hulk", "start_ns": 1000 * S + 100 * S},
                        {"id": 1, "tool": "LOIC", "start_ns": 1000 * S + 200 * S}]
            spec = (attacker or {}).get(d)
            if spec is None:
                spec = [(base + j, F.KIND_ATTACK, ep) for ep, base in ((0, 100), (1, 200))
                        for j in range(4)]
            for poll, kind, ep in spec:
                recs.append((1000, poll, kind, ep, (rng.random((15, 8)) * 10 + 50)
                             .astype(np.float32)))
        if d == "friday":
            episodes = [{"id": 0, "tool": friday_tool, "start_ns": 1000 * S + 100 * S}]
            for j in range(4):
                recs.append((1000, 100 + j, F.KIND_ATTACK, 0, (rng.random((15, 8)) * 10 + 50)
                             .astype(np.float32)))
        recs.sort(key=lambda r: (r[1], r[0]))              # scoring order: poll, then source
        out[d] = make_ws(d, recs, tools, episodes, seed)
    return out


def mini_corpus(**kw):
    corpus = F.Corpus(list(mini_sets(**kw).values()))
    plan = F.Plan(corpus)
    return corpus, plan


# --------------------------------------------------------------------------------------------
# the synthetic study
# --------------------------------------------------------------------------------------------

TOOLS = ["GoldenEye", "Hulk", "LOIC", "Slowhttptest", "slowloris"]
T0 = {"monday": 1000000, "wednesday": 2000000, "friday": 3000000}
ATTACK_PLAN = {"wednesday": [("GoldenEye", 10, 50), ("Hulk", 60, 100), ("Slowhttptest", 110, 150),
                             ("slowloris", 160, 200)],
               "friday": [("LOIC", 10, 50)]}
HOSTS = {"monday": range(1, 15), "wednesday": range(1, 14), "friday": range(1, 13)}


def host_ip(h):
    return "10.1.0.%d" % h


def _tool_packets(tool, t0, start, end, rng, counter):
    idx = TOOLS.index(tool)
    base = 50000 + idx * 1000
    out = []

    def sport():
        counter[0] += 1
        return base + counter[0] % 900
    secs = range(start, end)
    if tool == "Hulk":
        for s in secs:
            for _ in range(3):
                sp = sport()
                for off in (0.1, 0.4, 0.7):
                    out.append(((t0 + s + off), sp, rng.randrange(300, 600)))
    else:
        nfl, pps, lo, hi = {"GoldenEye": (2, 4, 90, 110), "Slowhttptest": (3, 1, 20, 30),
                            "slowloris": (4, 1, 5, 6), "LOIC": (5, 10, 950, 1050)}[tool]
        ports = [sport() for _ in range(nfl)]
        for s in secs:
            for sp in ports:
                for j in range(pps):
                    out.append((t0 + s + (j + 0.5) / pps * 0.9, sp, rng.randrange(lo, hi)))
    return out


def day_packets(day, seed=1):
    rng = random.Random("%s%d" % (day, seed))
    t0 = T0[day]
    recs = []
    for h in HOSTS[day]:
        for f in range(2):
            sp = 40000 + h * 10 + f
            t = rng.uniform(0, 3)
            while t < 120:
                recs.append((t0 + t, host_ip(h), sp, rng.randrange(50, 400)))
                t += rng.uniform(0.8, 2.0)
    counter = [0]
    for tool, a, b in ATTACK_PLAN.get(day, []):
        for t, sp, payload in _tool_packets(tool, t0, a, b, rng, counter):
            recs.append((t, ATTACKER, sp, payload))
    recs.sort(key=lambda r: r[0])
    return [(int(t * S), P.frame(P.ipv4_tcp(src, SRV, sp, 80, payload=payload)))
            for t, src, sp, payload in recs]


def pcap_stream(records):
    return E.PcapStream(io.BytesIO(P.pcap_bytes(records, nano=True)))


def extract(records, transform=None):
    sink = E.MemorySink()
    ext = E.Extractor(E.PollPlan.seconds(1), sink, transform=transform)
    ext.run(pcap_stream(records))
    snaps = [E.Snapshot(idx, t, *k, raw) for idx, t, lst in sink.polls for k, raw in lst]
    return snaps, sink.evictions


def snap_label(s):
    if s.src_ip == P.ip4(ATTACKER):
        return ("attack", TOOLS[(s.src_port - 50000) // 1000])
    return ("benign", None)


def episodes_of(day):
    return [{"id": i, "tool": tool, "start_ns": (T0[day] + a) * S}
            for i, (tool, a, b) in enumerate(ATTACK_PLAN.get(day, []))]


def seq_label_fn(day):
    eps = {e["tool"]: e for e in episodes_of(day)}
    ends = {tool: (T0[day] + b) * S for tool, a, b in ATTACK_PLAN.get(day, [])}

    def fn(labels, w):
        kinds = {l[0] for l in labels}
        if kinds == {"benign"}:
            return F.SeqLabel("benign", None)
        tools = {l[1] for l in labels}
        if kinds == {"attack"} and len(tools) == 1:
            tool = next(iter(tools))
            e = eps.get(tool)
            if e is not None and e["start_ns"] <= w.poll_ns <= ends[tool] + S:
                return F.SeqLabel("attack", e["id"])
        return F.SeqLabel("dropped", None)
    return fn


def build_study(root, seed=1):
    """Write root/windows/<day>/ and root/probes/<day>/<setting>.npy; returns the two paths."""
    wroot, proot = os.path.join(root, "windows"), os.path.join(root, "probes")
    for day in F.DAYS:
        recs = day_packets(day, seed)
        snaps, evictions = extract(recs)
        ws = F.label_windows(day, snaps, snap_label, seq_label_fn(day), TOOLS, episodes_of(day),
                             evictions)
        ws.save(os.path.join(wroot, day))
        for setting, h in F.HEADER_BYTES.items():
            wins = E.iter_windows(list(F.header_probe_snapshots(snaps, h)), evictions=evictions)
            F.save_probe(proot, day, setting, F.probe_x(wins, ws))
        for setting in F.SIZE_PROBES:
            psnaps, pev = extract(recs, transform=F.size_transform(setting))
            wins = E.iter_windows(psnaps, evictions=pev)
            F.save_probe(proot, day, setting, F.probe_x(wins, ws))
    return wroot, proot
