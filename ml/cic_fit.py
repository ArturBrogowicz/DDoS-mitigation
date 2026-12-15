#!/usr/bin/env python3
"""Fits, controls, probes, day check and bootstrap of the XDP-fed GRU study on CIC-IDS2017.

The study design fixes every rule used here (folds, training sets, operating point, controls,
probes, day check, variant choice, measures, bootstrap); the section numbers in the comments
are those of that design. The code is import-safe: nothing runs at import, the command line is
parsed in main().

Input: per day (monday, wednesday, friday) a directory of scored-window arrays, written by
WindowSet.save() (the interface to the label side, below), and a directory of probe arrays
(save_probe()). Output: one directory of JSON and Parquet files; ml/cic_readings.py reads
summary.json and measures.json from it and writes the readings.

    ml/cic_fit.py --windows ROOT --probes PROBES --out DIR [--threads 2] [--min-free-gib 8]

Exit status: 0 complete, 1 error, 3 stopped by the free-space guard, 4 stopped at a go/no-go gate.

The interface to the label side (WindowSet). A window is what the extractor's iter_windows
yields: the 15 newest snapshots of one source at one append, scored once. Per day and in the
order the windows were scored (poll, then append order), one record per window of the FULL
per-source stream, the windows that the labels drop included (they feed the consecutive-score
count, section 7.4):

    X          float32 (n, 15, 8)  the raw features of the 8 positions, in training order
    src_ip     uint32              the source address (the host)
    poll_idx   int64               the poll index and the poll time (ns, capture clock)
    poll_ns    int64
    slot       int32               the extractor's slot number and eviction epoch of the window
    epoch      int32               (the consecutive count restarts when the epoch changes)
    kind       int8                0 dropped, 1 attack, 2 benign (the sequence label, 7.4)
    episode    int32               for an attack window the id of its episode, otherwise -1

and a meta.json with the listed tools (the label strings, section 8.1) and the episodes
[{"id", "tool", "start_ns"}] of the day. label_windows() builds such a set from the extractor's
snapshots, a per-snapshot label function and a sequence-label function.
"""
import argparse
import collections
import contextlib
import json
import os
import pickle
import shutil
import subprocess
import sys
import tempfile
import time
import types

for _var in ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS"):
    os.environ.setdefault(_var, "2")

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import cic_extract as E

FORMAT_VERSION = 1
DAYS = ("monday", "wednesday", "friday")
MONDAY, WEDNESDAY, FRIDAY = 0, 1, 2
KIND_DROPPED, KIND_ATTACK, KIND_BENIGN = 0, 1, 2
SEQ_LEN = E.SEQ_LENGTH
N_FEATURES = len(E.FEATURE_NAMES)

# section 6: variant A = positions 2-8 (the 0-based columns 1-7), B = A without the size
# features (positions 5 and 8)
VARIANTS = ("A", "B")
VARIANT_COLS = {"A": (1, 2, 3, 4, 5, 6, 7), "B": (1, 2, 3, 5, 6)}
RATE_COL = 6                           # Fwd Packets/s, position 7
SIZE_PROBES = ("size0.9", "size1.1")
HEADER_PROBES = ("header20", "header32")
PROBE_SETTINGS = {"A": HEADER_PROBES + SIZE_PROBES, "B": HEADER_PROBES}
HEADER_BYTES = {"header20": 20, "header32": 32}
SIZE_SCALE = {"size0.9": (9, 10), "size1.1": (11, 10)}     # payload x num/den, nearest integer
FLIP_TOLERANCE = 0.05                  # section 6: a setting fails above 5 %

SEEDS = (0, 1, 2, 3, 4)                # section 8.1
THETAS = (0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.98, 0.99, 0.995, 0.999)    # section 8.5
CONSECUTIVE = E.CONSECUTIVE
BUDGET_HOSTS = 0                       # section 8.5
CAP = 5000                             # section 8.3
RATE_QUANTILES = (0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.99)    # section 9
DAY_CHECK_AUC = 0.65                   # section 9
BOOTSTRAP_RESAMPLES = 2000
BOOTSTRAP_MIN_HOSTS = 10
HIDDEN, LAYERS, BATCH, LR, EPOCHS = 64, 2, 128, 1e-3, 25      # section 8.2
DEFAULT_MIN_FREE_GIB = 8.0
DEFAULT_MIN_FREE_MEM_GIB = 1.5         # section 11: a new fit starts only above this MemAvailable
MAX_JOBS = 3                           # section 11: up to 3 fits at the same time
SCORE_CHUNK = 16384
FORBIDDEN_OUTPUT_NAMES = ("run.json", "plan.json", "FAILED", "provenance.json")

SeqLabel = collections.namedtuple("SeqLabel", "kind episode")
FreeSpaceExhausted = E.FreeSpaceExhausted


class GateStop(Exception):
    """A go/no-go gate stops the study (section 10)."""

    def __init__(self, gate, reason):
        super().__init__("%s: %s" % (gate, reason))
        self.gate = gate
        self.reason = reason


def log(*a):
    print(*a, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------------------------
# the label-side interface
# --------------------------------------------------------------------------------------------

_ARRAYS = (("X", "float32"), ("src_ip", "uint32"), ("poll_idx", "int64"), ("poll_ns", "int64"),
           ("slot", "int32"), ("epoch", "int32"), ("kind", "int8"), ("episode", "int32"))
_KIND = {"dropped": KIND_DROPPED, "attack": KIND_ATTACK, "benign": KIND_BENIGN}


class WindowSet:
    """The scored windows of one day (see the module docstring)."""

    def __init__(self, day, arrays, tools, episodes):
        if day not in DAYS:
            raise ValueError("unknown day %r" % (day,))
        n = len(arrays["src_ip"])
        for name, dt in _ARRAYS:
            a = arrays[name]
            if len(a) != n:
                raise ValueError("array %s has %d rows, expected %d" % (name, len(a), n))
        if arrays["X"].shape[1:] != (SEQ_LEN, N_FEATURES):
            raise ValueError("X must be (n, %d, %d)" % (SEQ_LEN, N_FEATURES))
        self.day = day
        self.arrays = {name: np.asarray(arrays[name], dtype=dt) if name != "X" else arrays[name]
                       for name, dt in _ARRAYS}
        self.tools = list(tools)
        self.episodes = [dict(e) for e in episodes]
        ids = [e["id"] for e in self.episodes]
        if len(set(ids)) != len(ids):
            raise ValueError("episode ids must be unique within a day")
        for e in self.episodes:
            if e["tool"] not in self.tools:
                raise ValueError("episode %r of a tool that is not listed" % (e,))
        att = self.arrays["episode"][self.arrays["kind"] == KIND_ATTACK]
        if len(att) and (att < 0).any():
            raise ValueError("an attack window without an episode")
        if len(att) and not set(np.unique(att).tolist()) <= set(ids):
            raise ValueError("an attack window of an unknown episode")
        if len(arrays["poll_idx"]) and int(arrays["poll_idx"].max()) >= 1 << 20:
            raise ValueError("poll index beyond 2^20")

    def __len__(self):
        return len(self.arrays["src_ip"])

    def save(self, directory):
        os.makedirs(directory, exist_ok=True)
        for name, _dt in _ARRAYS:
            np.save(os.path.join(directory, name + ".npy"), self.arrays[name])
        dump_json(os.path.join(directory, "meta.json"),
                  {"format": FORMAT_VERSION, "day": self.day, "tools": self.tools,
                   "episodes": self.episodes, "windows": len(self)})

    @classmethod
    def load(cls, directory, mmap=True):
        with open(os.path.join(directory, "meta.json"), encoding="utf-8") as fh:
            meta = json.load(fh)
        arrays = {name: np.load(os.path.join(directory, name + ".npy"),
                                mmap_mode="r" if mmap else None) for name, _dt in _ARRAYS}
        return cls(meta["day"], arrays, meta["tools"], meta["episodes"])


def _label_mirror(snaps, snap_label_fn, seq_len, evictions):
    """The extractor's window builder (iter_windows) again, carrying the per-snapshot labels:
    yields (poll_idx, src_ip, slot, [the labels of the window's snapshots])."""
    deques = {}
    slots = {}
    pending = sorted((idx, ip) for idx, ips in (evictions or {}).items() for ip in ips)
    npend = 0
    i = 0
    n = len(snaps)
    while i < n:
        idx = snaps[i].poll_idx
        j = i
        while j < n and snaps[j].poll_idx == idx:
            j += 1
        while npend < len(pending) and pending[npend][0] <= idx:
            ip = pending[npend][1]
            npend += 1
            deques.pop(ip, None)
            slots.pop(ip, None)
        for s in sorted(snaps[i:j], key=E.snapshot_order):
            dq = deques.get(s.src_ip)
            if dq is None:
                dq = deques[s.src_ip] = collections.deque(maxlen=seq_len)
            dq.append(snap_label_fn(s))
            if len(dq) == seq_len:
                slot = slots.get(s.src_ip, 0)
                slots[s.src_ip] = slot + 1
                yield idx, s.src_ip, slot, list(dq)
        i = j


def label_windows(day, snapshots, snap_label_fn, seq_label_fn, tools, episodes, evictions=None,
                  seq_len=SEQ_LEN):
    """Build the WindowSet of one day. `snapshots` are the extractor's Snapshot records in poll
    order, `evictions` the extractor's {poll: [sources]}; `snap_label_fn(snapshot)` gives the
    label of one snapshot (any object); `seq_label_fn(labels, window)` gets the 15 labels of a
    window (oldest first) and the extractor's Window and returns a SeqLabel (kind "attack",
    "benign" or "dropped", and the episode id of an attack window)."""
    snaps = list(snapshots)
    cols = collections.defaultdict(list)
    wins = E.iter_windows(snaps, seq_len, evictions)
    mirror = _label_mirror(snaps, snap_label_fn, seq_len, evictions)
    for w, (idx, src, slot, labels) in zip(wins, mirror, strict=True):
        if (w.poll_idx, w.src_ip, w.slot) != (idx, src, slot):
            raise ValueError("the label tracker and the window builder disagree at poll %d" % idx)
        lab = seq_label_fn(labels, w)
        kind = _KIND[lab.kind]
        cols["X"].append(w.X.astype(np.float32))
        cols["src_ip"].append(w.src_ip)
        cols["poll_idx"].append(w.poll_idx)
        cols["poll_ns"].append(w.poll_ns)
        cols["slot"].append(w.slot)
        cols["epoch"].append(w.epoch)
        cols["kind"].append(kind)
        cols["episode"].append(lab.episode if kind == KIND_ATTACK else -1)
    arrays = {name: (np.stack(cols[name]) if name == "X" and cols[name]
                     else np.zeros((0, seq_len, N_FEATURES), np.float32) if name == "X"
                     else np.array(cols[name], dtype=dt)) for name, dt in _ARRAYS}
    return WindowSet(day, arrays, tools, episodes)


def probe_x(windows, base):
    """The X array of a probe setting from the extractor's windows of the same day, checked row
    by row against the base WindowSet (a probe changes values, never which windows exist)."""
    ws = list(windows)
    if len(ws) != len(base):
        raise ValueError("the probe has %d windows, the base %d" % (len(ws), len(base)))
    key = np.array([(w.poll_idx, w.src_ip, w.slot, w.epoch) for w in ws], dtype=np.int64)
    ref = np.stack([base.arrays["poll_idx"], base.arrays["src_ip"], base.arrays["slot"],
                    base.arrays["epoch"]], axis=1).astype(np.int64)
    if len(ws) and not (key == ref).all():
        raise ValueError("the probe windows are not row-aligned with the base windows")
    if not ws:
        return np.zeros((0, SEQ_LEN, N_FEATURES), np.float32)
    return np.stack([w.X.astype(np.float32) for w in ws])


def header_probe_snapshots(snapshots, header_bytes):
    """Counter-level header probe (section 6): every packet's TCP header length is set to
    `header_bytes` with the payload held, so the header counter of a snapshot is its packet
    count times that length. This is exact: the extractor adds the header length packet by
    packet (cic_extract.Extractor.run), and nothing else depends on it."""
    for s in snapshots:
        yield s._replace(raw=s.raw._replace(fwd_hdr_bytes=s.raw.fwd_packets * header_bytes))


def header_transform(header_bytes):
    """The same probe as a per-packet hook of cic_extract.Extractor (transform=)."""
    return lambda payload, hdr: (payload, header_bytes)


def size_transform(setting):
    """The size probe (section 6): every packet's payload length is scaled by 0.9 or 1.1 and
    rounded to the nearest integer, with the header held. The arithmetic is exact (integers):
    payload x num / den, a tie (x.5) rounded up."""
    num, den = SIZE_SCALE[setting]
    return lambda payload, hdr: ((2 * payload * num + den) // (2 * den), hdr)


def save_probe(root, day, setting, x):
    os.makedirs(os.path.join(root, day), exist_ok=True)
    np.save(os.path.join(root, day, setting + ".npy"), np.asarray(x, dtype=np.float32))


class Corpus:
    """The three days concatenated (day order, then scoring order), with the derived arrays."""

    def __init__(self, sets):
        by_day = {ws.day: ws for ws in sets}
        missing = [d for d in DAYS if d not in by_day]
        if missing:
            raise ValueError("windows missing for: %s" % ", ".join(missing))
        tools = sorted({t for ws in by_day.values() for t in ws.tools}, key=lambda s: s)
        self.tools = tools
        self.day_sizes = [len(by_day[d]) for d in DAYS]
        self.offsets = np.cumsum([0] + self.day_sizes)
        self.X = np.concatenate([by_day[d].arrays["X"] for d in DAYS]) \
            if sum(self.day_sizes) else np.zeros((0, SEQ_LEN, N_FEATURES), np.float32)
        for name in ("src_ip", "poll_idx", "poll_ns", "slot", "epoch", "kind"):
            setattr(self, name, np.concatenate([np.asarray(by_day[d].arrays[name])
                                                for d in DAYS]))
        self.day = np.concatenate([np.full(len(by_day[d]), i, dtype=np.int8)
                                   for i, d in enumerate(DAYS)])
        self.episodes = []                          # global id -> dict
        ep_global = []
        for i, d in enumerate(DAYS):
            local = {}
            for e in by_day[d].episodes:
                local[e["id"]] = len(self.episodes)
                self.episodes.append({"day": d, "local_id": e["id"], "tool": e["tool"],
                                      "tool_idx": tools.index(e["tool"]),
                                      "start_ns": int(e["start_ns"])})
            a = np.asarray(by_day[d].arrays["episode"])
            g = np.full(len(a), -1, dtype=np.int32)
            for lid, gid in local.items():
                g[a == lid] = gid
            ep_global.append(g)
        self.episode = np.concatenate(ep_global)
        ep_tool = np.array([e["tool_idx"] for e in self.episodes] + [-1], dtype=np.int16)
        self.tool = ep_tool[self.episode]                  # -1 indexes the appended -1
        self.stream = (self.day.astype(np.int64) << 32) | self.src_ip.astype(np.int64)
        self.group = np.full(len(self.src_ip), -1, dtype=np.int16)

    @classmethod
    def load(cls, root, mmap=True):
        return cls([WindowSet.load(os.path.join(root, d), mmap) for d in DAYS])

    def __len__(self):
        return len(self.src_ip)

    ARRAYS = ("X", "src_ip", "poll_idx", "poll_ns", "slot", "epoch", "kind", "day", "episode",
              "tool", "stream", "group")

    def share(self):
        """Move the arrays into shared memory (the fit processes attach to them instead of
        copying the corpus). Returns (handle, [SharedMemory]); the caller unlinks them."""
        from multiprocessing import shared_memory
        shms, meta = [], {}
        for name in self.ARRAYS:
            a = getattr(self, name)
            shm = shared_memory.SharedMemory(create=True, size=max(a.nbytes, 1))
            view = np.ndarray(a.shape, dtype=a.dtype, buffer=shm.buf)
            view[...] = a
            setattr(self, name, view)
            shms.append(shm)
            meta[name] = {"shm": shm.name, "shape": list(a.shape), "dtype": a.dtype.str}
        small = {"tools": self.tools, "episodes": self.episodes, "day_sizes": self.day_sizes,
                 "offsets": [int(v) for v in self.offsets]}
        return {"arrays": meta, "small": small}, shms

    @classmethod
    def attach(cls, handle):
        from multiprocessing import shared_memory
        obj = cls.__new__(cls)
        obj._shms = []
        for name, m in handle["arrays"].items():
            shm = shared_memory.SharedMemory(name=m["shm"], track=False)
            obj._shms.append(shm)
            setattr(obj, name, np.ndarray(tuple(m["shape"]), dtype=np.dtype(m["dtype"]),
                                          buffer=shm.buf))
        small = handle["small"]
        obj.tools, obj.episodes, obj.day_sizes = small["tools"], small["episodes"], small["day_sizes"]
        obj.offsets = np.array(small["offsets"])
        return obj


# --------------------------------------------------------------------------------------------
# folds and host groups (section 8.1)
# --------------------------------------------------------------------------------------------

def deal_groups(host_counts, k):
    """Hosts sorted by their number of benign Wednesday and Friday sequences (descending, ties
    by ascending numeric address), dealt round-robin into k groups numbered in the order of
    dealing. A host with no such sequence belongs to no group. Returns {host: group}."""
    order = sorted((-int(n), int(h)) for h, n in host_counts.items() if n > 0)
    return {h: j % k for j, (_n, h) in enumerate(order)}


class Plan:
    def __init__(self, corpus):
        self.tools = list(corpus.tools)                  # ascending by label, code point order
        self.k = len(self.tools)
        if self.k < 3:
            raise GateStop("G1", "%d listed tools; at least 3 are needed" % self.k)
        sel = (corpus.kind == KIND_BENIGN) & (corpus.day > MONDAY)
        hosts, counts = np.unique(corpus.src_ip[sel], return_counts=True)
        self.host_counts = {int(h): int(n) for h, n in zip(hosts, counts)}
        need = max(10, 2 * self.k)
        if len(self.host_counts) < need:
            raise GateStop("G2", "%d benign hosts with a Wednesday or Friday benign sequence; "
                                 "at least %d are needed" % (len(self.host_counts), need))
        self.host_group = deal_groups(self.host_counts, self.k)
        self.group_hosts = [sorted(h for h, g in self.host_group.items() if g == i)
                            for i in range(self.k)]
        hs = np.array(sorted(self.host_group), dtype=np.int64)
        hg = np.array([self.host_group[int(h)] for h in hs], dtype=np.int16)
        pos = np.searchsorted(hs, corpus.src_ip.astype(np.int64))
        pos = np.minimum(pos, len(hs) - 1)
        corpus.group = np.where(hs[pos] == corpus.src_ip, hg[pos], -1).astype(np.int16)
        self.folds = []
        for i in range(self.k):
            v = (i + 1) % self.k
            self.folds.append({"fold": i, "test_tool": i, "test_group": i, "val_tool": v,
                               "val_group": v,
                               "train_tools": [t for t in range(self.k) if t not in (i, v)],
                               "train_groups": [g for g in range(self.k) if g not in (i, v)]})
        day_counts = []
        for g in range(self.k):
            m = (corpus.group == g) & (corpus.kind == KIND_BENIGN)
            day_counts.append({d: int((m & (corpus.day == i)).sum()) for i, d in enumerate(DAYS)})
        self.day_counts = day_counts

    def describe(self):
        return {"tools": self.tools, "k": self.k, "folds": self.folds,
                "groups": [{"group": g, "hosts": self.group_hosts[g],
                            "benign_sequences_by_day": self.day_counts[g]}
                           for g in range(self.k)],
                "hosts_in_no_group_are_unused": True}


# --------------------------------------------------------------------------------------------
# scoring: the consecutive rule, flagged polls, measures (sections 5.4 and 9)
# --------------------------------------------------------------------------------------------

def run_counts(over, segpos):
    """The consecutive-score count after every score, vectorised: `over` is the boolean series
    (score above theta) in stream order, `segpos` the index of the first score of the score's
    segment (a segment is one source's stream between two idle evictions). A score above
    theta adds one to the count, any other resets it (control_plane.py:1094-1101). Equal to
    cic_extract.consecutive_counts on every segment (tested)."""
    n = len(over)
    pos = np.arange(n)
    last_reset = np.maximum.accumulate(np.where(~over, pos, -1)) if n else pos
    last = np.maximum(last_reset, segpos - 1)
    return np.where(over, pos - last, 0)


class EvalSet:
    """The scored streams of one fold role (validation or test): every score of the full
    streams of the role's benign hosts and of the sources that carry the role's tool, on
    Wednesday and Friday, and the structures that turn a boolean `over` series into measures.
    Row arrays are in scoring order (the order of the corpus)."""

    def __init__(self, corpus, plan, group, tool):
        days_ok = corpus.day > MONDAY
        benign = (corpus.kind == KIND_BENIGN) & (corpus.group == group) & days_ok
        attack = (corpus.kind == KIND_ATTACK) & (corpus.tool == tool) & days_ok
        att_streams = np.unique(corpus.stream[attack])
        sel = days_ok & ((corpus.group == group) | np.isin(corpus.stream, att_streams))
        rows = np.flatnonzero(sel)
        self.group, self.tool = group, tool
        self.rows = rows
        self.n = len(rows)
        self.benign = benign[rows]
        self.attack = attack[rows]
        self.labelled = self.benign | self.attack
        self.y = self.attack[self.labelled].astype(np.int8)
        st = corpus.stream[rows]
        ep = corpus.epoch[rows]
        self.sidx = np.argsort(st, kind="stable")
        st_s, ep_s = st[self.sidx], ep[self.sidx]
        start = np.ones(self.n, dtype=bool)
        if self.n:
            start[1:] = (st_s[1:] != st_s[:-1]) | (ep_s[1:] != ep_s[:-1])
        pos = np.arange(self.n)
        self.segpos = np.maximum.accumulate(np.where(start, pos, 0)) if self.n else pos
        pkey = st * (1 << 20) + corpus.poll_idx[rows].astype(np.int64)
        uniq, self.gid = np.unique(pkey, return_inverse=True)
        g = len(uniq)
        self.n_groups = g
        self.group_ns = np.zeros(g, dtype=np.int64)
        self.group_ns[self.gid] = corpus.poll_ns[rows]
        self.group_src = np.zeros(g, dtype=np.int64)
        self.group_src[self.gid] = corpus.src_ip[rows]
        self.group_attack = np.bincount(self.gid[self.attack], minlength=g) > 0
        self.group_benign = np.bincount(self.gid[self.benign], minlength=g) > 0
        self.group_ep = np.full(g, -1, dtype=np.int64)
        self.group_ep[self.gid[self.attack]] = corpus.episode[rows][self.attack]
        self.hosts = np.array(plan.group_hosts[group], dtype=np.int64)
        hidx = np.searchsorted(self.hosts, self.group_src)
        hidx = np.minimum(hidx, max(len(self.hosts) - 1, 0))
        ok = (self.hosts[hidx] == self.group_src) if len(self.hosts) else np.zeros(g, bool)
        self.group_host = np.where(ok & self.group_benign, hidx, -1)
        self.n_pairs = int(self.group_attack.sum())
        self.n_polls = int(self.group_benign.sum())
        self.host_polls = np.bincount(self.group_host[self.group_benign], minlength=len(self.hosts))
        self.episodes = sorted(int(e) for e in np.unique(self.group_ep[self.group_attack]))
        self.episode_start = {e: corpus.episodes[e]["start_ns"] for e in self.episodes}
        self.episode_pairs = {e: int((self.group_attack & (self.group_ep == e)).sum())
                              for e in self.episodes}
        if self.n_pairs == 0:
            raise ValueError("tool %r has no attack sequences in its role" % (plan.tools[tool],))
        if len(self.hosts) == 0 or self.n_polls == 0:
            raise ValueError("host group %d has no benign sequences" % group)

    def flags(self, over):
        """Boolean per row: the count of the row's source is at least 3 after this score."""
        cnt = run_counts(over[self.sidx], self.segpos)
        flag = np.empty(self.n, dtype=bool)
        flag[self.sidx] = cnt >= CONSECUTIVE
        return flag

    def measure(self, over):
        """All measures of one `over` series (section 9), counts and per-host / per-episode
        detail. A poll is flagged for a source if the count is at least 3 at any score in it;
        the benign measures use only the benign-labelled scores (section 5.4)."""
        flag = self.flags(over)
        g = self.n_groups
        any_flag = np.bincount(self.gid, weights=flag, minlength=g) > 0
        pairs_flagged = any_flag & self.group_attack
        b_flag = np.bincount(self.gid, weights=flag & self.benign, minlength=g) > 0
        h = len(self.hosts)
        host_flagged_polls = np.bincount(self.group_host[b_flag], minlength=h)
        episodes = {}
        for e in self.episodes:
            m = pairs_flagged & (self.group_ep == e)
            first = None
            if m.any():
                first = float((self.group_ns[m].min() - self.episode_start[e]) / 1e9)
            episodes[e] = {"pairs": self.episode_pairs[e], "pairs_flagged": int(m.sum()),
                           "caught": bool(m.any()), "first_flag_s": first}
        return {"pairs": self.n_pairs, "pairs_flagged": int(pairs_flagged.sum()),
                "share": float(pairs_flagged.sum()) / self.n_pairs,
                "episodes": episodes,
                "hosts": h, "hosts_flagged": int((host_flagged_polls > 0).sum()),
                "flagged_polls": int(b_flag.sum()), "polls": self.n_polls,
                "benign_over": int((over & self.benign).sum()),
                "host_flagged_polls": host_flagged_polls, "host_polls": self.host_polls}

    def empty_measure(self):
        """The measures of a fit that raises no flag (no operating point)."""
        h = len(self.hosts)
        episodes = {e: {"pairs": self.episode_pairs[e], "pairs_flagged": 0, "caught": False,
                        "first_flag_s": None} for e in self.episodes}
        return {"pairs": self.n_pairs, "pairs_flagged": 0, "share": 0.0, "episodes": episodes,
                "hosts": h, "hosts_flagged": 0, "flagged_polls": 0, "polls": self.n_polls,
                "benign_over": 0,
                "host_flagged_polls": np.zeros(h, dtype=np.int64), "host_polls": self.host_polls}


def select_operating_point(candidates, es):
    """Section 8.5 and the rate threshold of section 9. `candidates` is a list of
    (tiebreak key, description, over series) on the validation set. Admissible: at most
    BUDGET_HOSTS benign validation hosts flagged. Objective: the most validation attack polls
    flagged; ties go to fewer scores above theta on benign validation sequences, then to the
    larger tiebreak key (the higher theta). Returns (point or None, reason or None)."""
    best = None
    admissible = 0
    for key, desc, over in candidates:
        m = es.measure(over)
        if m["hosts_flagged"] > BUDGET_HOSTS:
            continue
        admissible += 1
        rank = (m["pairs_flagged"], -m["benign_over"], key)
        if best is None or rank > best[0]:
            best = (rank, desc, m)
    if best is None:
        return None, "budget"
    if best[0][0] == 0:
        return None, "zero_share"
    m = best[2]
    return dict(best[1], val_share=m["share"], val_pairs=m["pairs"],
                val_pairs_flagged=m["pairs_flagged"], val_hosts_flagged=m["hosts_flagged"],
                val_benign_over=m["benign_over"], admissible=admissible), None


def theta_candidates(scores):
    s = np.asarray(scores, dtype=np.float64)
    return [((th,), {"theta": th}, s > th) for th in THETAS]


def rate_rule_key(sign, c):
    """Tie order of the rate threshold (section 9), after the fewer benign validation scores
    flagged: "above" before "below", then, within a sign, the stricter c (the larger for "above",
    the smaller for "below")."""
    return (1 if sign == "above" else 0, c if sign == "above" else -c)


def rate_candidates(rate, benign_train_rate):
    grid = np.quantile(np.asarray(benign_train_rate, dtype=np.float64), RATE_QUANTILES)
    out = []
    for c in grid:
        c = float(c)
        out.append((rate_rule_key("above", c), {"sign": "above", "c": c}, rate > c))
        out.append((rate_rule_key("below", c), {"sign": "below", "c": c}, rate < c))
    return out


def rate_over(rate, rule):
    return rate > rule["c"] if rule["sign"] == "above" else rate < rule["c"]


# --------------------------------------------------------------------------------------------
# training sets (sections 8.3 and 8.4) and the day check
# --------------------------------------------------------------------------------------------

def row_ids(X, cols):
    """The identity of a sequence: the bytes of its 15 x width raw float32 values."""
    a = np.ascontiguousarray(X[:, :, list(cols)], dtype=np.float32)
    n = len(a)
    if n == 0:
        return np.zeros(0, dtype=np.dtype((np.void, a.shape[1] * a.shape[2] * 4)))
    return a.reshape(n, -1).view(np.dtype((np.void, a.shape[1] * a.shape[2] * 4))).reshape(n)


def apply_cap(rows, group_keys, cap=None):
    """Section 8.3: at most `cap` rows per group, sampled uniformly with numpy default_rng(0)
    (a fresh generator per group) over the group's rows in time order; the kept rows stay in
    time order. `rows` are corpus indices (ascending), `group_keys` a key per row."""
    cap = CAP if cap is None else cap
    keep = np.ones(len(rows), dtype=bool)
    uniq, inv = np.unique(group_keys, return_inverse=True, axis=0)
    inv = inv.reshape(-1)
    capped = 0
    for g in range(len(uniq)):
        idx = np.flatnonzero(inv == g)
        if len(idx) > cap:
            rng = np.random.default_rng(0)
            pick = np.sort(rng.choice(len(idx), size=cap, replace=False))
            keep[idx] = False
            keep[idx[pick]] = True
            capped += len(idx) - cap
    return keep, capped


def training_group_keys(corpus, rows):
    """(attacker source, episode) for attack rows, (benign host, day) for benign rows."""
    att = corpus.kind[rows] == KIND_ATTACK
    a = np.where(att, corpus.episode[rows].astype(np.int64), corpus.day[rows].astype(np.int64))
    return np.stack([att.astype(np.int64), corpus.src_ip[rows].astype(np.int64), a], axis=1)


def prepare_training(corpus, plan, fold, cols, include_monday, eval_sets):
    """The training rows of a fold and variant: the sequences of the training tools and host
    groups (Monday's benign ones when include_monday), then the removals of section 8.4 (a
    sequence identical to any validation or test sequence of the fold, a sequence that occurs
    with both labels), then the cap of section 8.3. Returns (rows, counts)."""
    tr_att = (corpus.kind == KIND_ATTACK) & np.isin(corpus.tool, fold["train_tools"])
    tr_ben = (corpus.kind == KIND_BENIGN) & np.isin(corpus.group, fold["train_groups"]) & \
        ((corpus.day > MONDAY) | bool(include_monday))
    rows = np.flatnonzero(tr_att | tr_ben)
    y = (corpus.kind[rows] == KIND_ATTACK).astype(np.int8)
    counts = {"candidates": int(len(rows)), "candidates_attack": int(y.sum())}
    ids = row_ids(corpus.X[rows], cols)
    keep = np.ones(len(rows), dtype=bool)
    for es in eval_sets:
        ev = corpus.X[es.rows[es.labelled]]
        for i in range(0, len(ev), 200000):
            keep &= ~np.isin(ids, row_ids(ev[i:i + 200000], cols))
    counts["removed_identical_to_validation_or_test"] = int((~keep).sum())
    uniq, inv = np.unique(ids[keep], return_inverse=True)
    yk = y[keep]
    both = (np.bincount(inv[yk == 1], minlength=len(uniq)) > 0) & \
           (np.bincount(inv[yk == 0], minlength=len(uniq)) > 0)
    drop = both[inv]
    kidx = np.flatnonzero(keep)
    keep[kidx[drop]] = False
    counts["removed_both_labels"] = int(drop.sum())
    rows, y = rows[keep], y[keep]
    cap_keep, capped = apply_cap(rows, training_group_keys(corpus, rows))
    counts["removed_by_cap"] = int(capped)
    rows, y = rows[cap_keep], y[cap_keep]
    counts.update({"kept": int(len(rows)), "kept_attack": int(y.sum()),
                   "kept_benign": int((y == 0).sum()), "monday_included": bool(include_monday)})
    return rows, y, counts


def summarize(X):
    """Mean, standard deviation (population) and maximum per feature over the 15 snapshots."""
    X = np.asarray(X, dtype=np.float64)
    return np.concatenate([X.mean(axis=1), X.std(axis=1), X.max(axis=1)], axis=1)


def new_hgb(seed):
    from sklearn.ensemble import HistGradientBoostingClassifier
    return HistGradientBoostingClassifier(max_iter=200, random_state=seed)    # learning_curve.py:382


def new_lr():
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    return make_pipeline(StandardScaler(), LogisticRegression(max_iter=3000,
                                                              class_weight="balanced"))  # :383


def roc_auc(y, s, w=None):
    from sklearn.metrics import roc_auc_score
    y = np.asarray(y)
    if y.min() == y.max():
        return None
    return float(roc_auc_score(y, s, sample_weight=w))


def day_check(corpus, plan):
    """Section 9: HGB (random_state 0) on the summaries of the variant A features, Monday
    versus Wednesday/Friday, over benign hosts with a benign sequence on Monday and on
    Wednesday or Friday, out of fold over the host groups, after the caps; one AUC over the
    pooled out-of-fold scores."""
    ben = (corpus.kind == KIND_BENIGN) & (corpus.group >= 0)
    mon_hosts = set(np.unique(corpus.src_ip[ben & (corpus.day == MONDAY)]).tolist())
    wf_hosts = set(np.unique(corpus.src_ip[ben & (corpus.day > MONDAY)]).tolist())
    both = np.array(sorted(mon_hosts & wf_hosts), dtype=np.uint32)
    if len(mon_hosts) == 0:
        raise ValueError("the day check needs Monday benign sequences; there are none")
    rows = np.flatnonzero(ben & np.isin(corpus.src_ip, both))
    keys = np.stack([corpus.src_ip[rows].astype(np.int64), corpus.day[rows].astype(np.int64)],
                    axis=1)
    keep, _capped = apply_cap(rows, keys)
    rows = rows[keep]
    y = (corpus.day[rows] == MONDAY).astype(np.int8)
    grp = corpus.group[rows]
    S = summarize(corpus.X[rows][:, :, list(VARIANT_COLS["A"])])
    oof = np.full(len(rows), np.nan)
    for g in range(plan.k):
        te = grp == g
        tr = ~te
        if not te.any():
            continue
        if len(np.unique(y[tr])) < 2:
            raise ValueError("the day check cannot be fitted: one class outside group %d" % g)
        m = new_hgb(0).fit(S[tr], y[tr])
        oof[te] = m.predict_proba(S[te])[:, 1]
    if np.isnan(oof).any():
        raise ValueError("the day check has an unscored row")
    auc = roc_auc(y, oof)
    if auc is None:
        raise ValueError("the day check has one class only: no AUC")
    return {"auc": auc, "threshold": DAY_CHECK_AUC, "hosts_on_both": int(len(both)),
            "sequences_monday": int(y.sum()), "sequences_wednesday_friday": int((y == 0).sum()),
            "monday_excluded": bool(auc > DAY_CHECK_AUC),
            "monday_added_to_training": bool(not auc > DAY_CHECK_AUC)}


# --------------------------------------------------------------------------------------------
# the GRU (section 8.2)
# --------------------------------------------------------------------------------------------

@contextlib.contextmanager
def torch_threads(n):
    import torch
    old = torch.get_num_threads()
    torch.set_num_threads(int(n))
    try:
        yield
    finally:
        torch.set_num_threads(old)


def fit_gru(X, y, seed, epochs, threads):
    """Adam (lr 1e-3) on BCE-with-logits with pos_weight = negatives / positives, shuffled
    batches of 128, `epochs` epochs, the last epoch's weights kept (the loop of
    ml/train_l7v2.py:247-275). X is the scaled float32 array (n, 15, width). The seed is set
    before the model is created."""
    import torch
    from torch import nn, optim
    from torch.utils.data import DataLoader, TensorDataset
    from GRU_ML_model import GRUDDoSClassifier
    torch.manual_seed(seed)
    with torch_threads(threads):
        model = GRUDDoSClassifier(input_size=X.shape[2], hidden_size=HIDDEN, num_layers=LAYERS)
        xt = torch.from_numpy(np.ascontiguousarray(X))
        yt = torch.from_numpy(y.astype(np.float32).reshape(-1, 1))
        pos = float(yt.sum())
        pos_w = torch.tensor([(len(yt) - pos) / pos]) if pos > 0 else torch.tensor([1.0])
        crit = nn.BCEWithLogitsLoss(pos_weight=pos_w)
        opt = optim.Adam(model.parameters(), lr=LR)
        loader = DataLoader(TensorDataset(xt, yt), batch_size=BATCH, shuffle=True)
        for _ep in range(epochs):
            model.train()
            for xb, yb in loader:
                opt.zero_grad()
                crit(model(xb), yb).backward()
                opt.step()
        model.eval()
    return model


class Scaler:
    """StandardScaler fitted on all 15 snapshot rows of the training sequences (section 8.1)."""

    def __init__(self, X=None, mean=None, scale=None):
        if X is None:
            self.mean, self.scale = np.asarray(mean), np.asarray(scale)
            return
        from sklearn.preprocessing import StandardScaler
        sc = StandardScaler().fit(np.asarray(X, dtype=np.float64).reshape(-1, X.shape[2]))
        self.mean, self.scale = sc.mean_, sc.scale_

    def apply(self, X):
        return ((np.asarray(X, dtype=np.float64) - self.mean) / self.scale).astype(np.float32)


def score_gru(model, scaler, X, perms=None, chunk=SCORE_CHUNK):
    """Scores (sigmoid of the logit, float64 array) of the sequences X (n, 15, width), on one
    thread (bit-identical scores, as the daemon). `perms` (n, 15) permutes the snapshots of each
    sequence first (the shuffled control)."""
    import torch
    out = np.empty(len(X), dtype=np.float64)
    with torch_threads(1), torch.no_grad():
        for i in range(0, len(X), chunk):
            xb = np.asarray(X[i:i + chunk])
            if perms is not None:
                xb = np.take_along_axis(xb, perms[i:i + chunk][:, :, None], axis=1)
            t = torch.from_numpy(scaler.apply(xb))
            out[i:i + chunk] = torch.sigmoid(model(t)).numpy().reshape(-1).astype(np.float64)
    return out


def shuffle_perms(n, seed):
    """One permutation of the 15 snapshots per scored sequence, drawn in scoring order."""
    rng = np.random.default_rng(seed)
    return np.stack([rng.permutation(SEQ_LEN) for _ in range(n)]) if n \
        else np.zeros((0, SEQ_LEN), dtype=np.int64)


def score_tab(model, X, chunk=SCORE_CHUNK):
    out = np.empty(len(X), dtype=np.float64)
    for i in range(0, len(X), chunk):
        out[i:i + chunk] = model.predict_proba(summarize(X[i:i + chunk]))[:, 1]
    return out


# --------------------------------------------------------------------------------------------
# the study
# --------------------------------------------------------------------------------------------

def dump_json(path, obj):
    def default(o):
        if isinstance(o, np.integer):
            return int(o)
        if isinstance(o, np.floating):
            return float(o)
        if isinstance(o, np.bool_):
            return bool(o)
        if isinstance(o, np.ndarray):
            return o.tolist()
        raise TypeError("not serialisable: %r" % (type(o),))
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=1, sort_keys=True, default=default)
        fh.write("\n")


def write_parquet(path, rows):
    import pyarrow as pa
    import pyarrow.parquet as pq
    pq.write_table(pa.Table.from_pylist(rows) if rows else pa.table({}), path,
                   compression="zstd")


class Guard:
    """The free-space floor: stop cleanly before the output filesystem would fall below it."""

    def __init__(self, path, min_free_bytes):
        self.path = path
        self.min_free = int(min_free_bytes)

    def check(self, extra=0):
        free = shutil.disk_usage(self.path).free
        if free - extra < self.min_free:
            raise FreeSpaceExhausted("free space %d bytes, floor %d bytes, next write up to %d"
                                     % (free, self.min_free, extra))


class ProbeSource:
    """Probe arrays aligned with the corpus: ROOT/<day>/<setting>.npy, float32 (n, 15, 8)."""

    def __init__(self, root, corpus):
        self.root = root
        self.corpus = corpus
        self._cache = {}

    def _day_array(self, day_i, setting):
        key = (day_i, setting)
        if key not in self._cache:
            path = os.path.join(self.root, DAYS[day_i], setting + ".npy")
            if not os.path.exists(path):
                raise FileNotFoundError("probe array missing: %s/%s.npy" % (DAYS[day_i], setting))
            a = np.load(path, mmap_mode="r")
            if len(a) != self.corpus.day_sizes[day_i] or a.shape[1:] != (SEQ_LEN, N_FEATURES):
                raise ValueError("probe array %s/%s does not match the day's windows"
                                 % (DAYS[day_i], setting))
            self._cache[key] = a
        return self._cache[key]

    def check(self, settings):
        for s in settings:
            for i in range(len(DAYS)):
                self._day_array(i, s)

    def rows(self, setting, rows):
        """X of the given corpus rows under a probe setting."""
        out = np.empty((len(rows), SEQ_LEN, N_FEATURES), dtype=np.float32)
        for i in range(len(DAYS)):
            lo, hi = self.corpus.offsets[i], self.corpus.offsets[i + 1]
            m = (rows >= lo) & (rows < hi)
            if m.any():
                out[m] = self._day_array(i, setting)[rows[m] - lo]
        return out


def median(values):
    v = sorted(values)
    n = len(v)
    if n == 0:
        return None
    return v[n // 2] if n % 2 else (v[n // 2 - 1] + v[n // 2]) / 2.0


def choose_variant(val_median, gate_pass):
    """Section 8.6: the variant with the higher median validation share among those that pass
    the probe gate; ties go to B; None when no variant passes."""
    ok = [v for v in VARIANTS if gate_pass[v]]
    if not ok:
        return None
    if len(ok) == 1:
        return ok[0]
    return "A" if val_median["A"] > val_median["B"] else "B"


def bootstrap(table_flag, table_polls, host_polls, resamples=BOOTSTRAP_RESAMPLES):
    """Section 9: `table_flag[h, s]` (flagged indicator), `table_polls[h, s]` (flagged polls) of
    benign test host h under seed s, `host_polls[h]` (the host's benign polls). Each
    resample draws hosts, then seeds, with replacement and independently (numpy default_rng(0);
    per resample first the hosts, then the seeds), and gives the share of flagged cells (mean of
    the indicator) and the benign false-alarm rate (the flagged benign polls over all benign
    polls of the cells). Percentile 95 % intervals; "not estimable" below 10 hosts."""
    h, s = table_flag.shape
    out = {"hosts": int(h), "seeds": int(s), "resamples": int(resamples)}
    if h < BOOTSTRAP_MIN_HOSTS:
        out.update({"estimable": False, "reason": "fewer than %d benign test hosts"
                    % BOOTSTRAP_MIN_HOSTS})
        return out
    polls_all = np.repeat(np.asarray(host_polls, dtype=np.float64)[:, None], s, axis=1)
    rng = np.random.default_rng(0)
    share = np.empty(resamples)
    rate = np.empty(resamples)
    for b in range(resamples):
        hi = rng.integers(0, h, size=h)
        si = rng.integers(0, s, size=s)
        cell = np.ix_(hi, si)
        share[b] = table_flag[cell].mean()
        rate[b] = table_polls[cell].sum() / polls_all[cell].sum()
    lo_hi = lambda x: [float(v) for v in np.percentile(x, [2.5, 97.5])]
    out.update({"estimable": True,
                "hosts_flagged_share": {"point": float(table_flag.mean()), "ci95": lo_hi(share)},
                "false_alarm_rate": {"point": float(table_polls.sum() / polls_all.sum()),
                                     "ci95": lo_hi(rate)},
                "interval": "percentile 95 %, attack side has none"})
    return out


def prepare_fit(corpus, plan, fold, variant, es_val, es_test, include_monday):
    """The training set, scaler and rate rule of one (fold, variant), shared by its five seeds."""
    c = corpus
    cols = list(VARIANT_COLS[variant])
    rows, y, counts = prepare_training(c, plan, fold, cols, include_monday, (es_val, es_test))
    if counts["kept_attack"] == 0 or counts["kept_benign"] == 0:
        raise ValueError("fold %d variant %s: a training set without one class"
                         % (fold["fold"], variant))
    Xtr = c.X[rows][:, :, cols]
    scaler = Scaler(Xtr)
    val_X = c.X[es_val.rows][:, :, cols]
    val_rate = c.X[es_val.rows][:, -1, RATE_COL].astype(np.float64)
    train_rate = Xtr[y == 0][:, -1, cols.index(RATE_COL)].astype(np.float64)
    rate_pt, rate_why = select_operating_point(rate_candidates(val_rate, train_rate), es_val)
    return {"fold": fold["fold"], "variant": variant, "cols": cols, "counts": counts,
            "rate": {"point": rate_pt, "reason": rate_why}, "y": y, "scaler": scaler,
            "Xs": scaler.apply(Xtr), "Str": summarize(Xtr), "val_X": val_X, "n_train": len(rows)}


def fit_seed(ctx, es_val, seed, epochs, threads):
    """One fit (GRU, HGB, LR) of a prepared (fold, variant) at one seed, with its validation."""
    t0 = time.time()
    scaler, val_X = ctx["scaler"], ctx["val_X"]
    model = fit_gru(ctx["Xs"], ctx["y"], seed, epochs, threads)
    hgb = new_hgb(seed).fit(ctx["Str"], ctx["y"])
    lr = new_lr().fit(ctx["Str"], ctx["y"])
    rec = {"model": model, "scaler": scaler, "hgb_model": hgb, "lr_model": lr}
    sv = {"gru": score_gru(model, scaler, val_X), "hgb": score_tab(hgb, val_X),
          "lr": score_tab(lr, val_X)}
    for m, s in sv.items():
        pt, why = select_operating_point(theta_candidates(s), es_val)
        rec[m] = {"point": pt, "reason": why}
    rec["val_lab_scores"] = score_gru(model, scaler, val_X[es_val.labelled])
    rec["fit_seconds"] = round(time.time() - t0, 3)
    log("fold %d variant %s seed %d: %d training sequences, %.1fs, gru %s"
        % (ctx["fold"], ctx["variant"], seed, ctx["n_train"], rec["fit_seconds"],
           "no operating point (%s)" % rec["gru"]["reason"] if rec["gru"]["point"] is None
           else "theta %s" % rec["gru"]["point"]["theta"]))
    return rec


SHM_DIR = "/dev/shm"
SHM_MARGIN_BYTES = 256 << 20


def corpus_nbytes(corpus):
    return sum(int(getattr(corpus, n).nbytes) for n in Corpus.ARRAYS)


def shared_memory_has_room(corpus):
    """Whether /dev/shm can hold the corpus (plus a margin) for the fit processes."""
    try:
        free = shutil.disk_usage(SHM_DIR).free
    except OSError:
        return False
    return free >= corpus_nbytes(corpus) + SHM_MARGIN_BYTES


def mem_available_ok(min_bytes):
    avail = E.mem_available_bytes()
    return avail is None or avail >= min_bytes


def run_parallel(corpus, plan, tasks, include_monday, study):
    """Run the fits as separate processes, at most study.jobs at the same time, a new one only
    while MemAvailable is at least study.min_free_mem_bytes (otherwise it waits). The corpus is
    placed in shared memory once; a worker rebuilds the validation and test sets, the training
    set and the scaler of its fit exactly as the sequential path does. Returns {task: result}."""
    handle, shms = corpus.share()
    work = tempfile.mkdtemp(prefix="cicfit_")
    running = {}
    results = {}
    try:
        common = {"handle": handle, "include_monday": bool(include_monday),
                  "epochs": study.epochs, "threads": study.threads, "tasks": tasks,
                  "plan": {"tools": plan.tools, "k": plan.k, "folds": plan.folds,
                           "group_hosts": plan.group_hosts}}
        with open(os.path.join(work, "common.pkl"), "wb") as fh:
            pickle.dump(common, fh)
        pending = list(range(len(tasks)))
        warned = False
        while pending or running:
            study.guard.check()
            if pending and not running and not mem_available_ok(study.min_free_mem_bytes):
                if not warned:
                    log("waiting for MemAvailable of at least %.2f GiB with no fit running"
                        % (study.min_free_mem_bytes / (1 << 30)))
                    warned = True
            while pending and len(running) < study.jobs and \
                    mem_available_ok(study.min_free_mem_bytes):
                n = pending.pop(0)
                running[n] = subprocess.Popen([sys.executable, os.path.abspath(__file__),
                                               "--worker", work, str(n)])
                if study.start_gap_s:
                    time.sleep(study.start_gap_s)         # let it take its memory before the next check
            time.sleep(0.5)
            for n, proc in list(running.items()):
                rc = proc.poll()
                if rc is None:
                    continue
                del running[n]
                if rc != 0:
                    raise RuntimeError("fit process %s exited with status %d" % (tasks[n], rc))
                with open(os.path.join(work, "result_%d.pkl" % n), "rb") as fh:
                    res = pickle.load(fh)
                sc = res["rec"]["scaler"]
                res["rec"]["scaler"] = Scaler(mean=sc[0], scale=sc[1])
                results[tasks[n]] = res
    finally:
        for proc in running.values():
            proc.kill()
            proc.wait()
        shutil.rmtree(work, ignore_errors=True)
        # the parent keeps working on the shared arrays (a single copy of the corpus): the names
        # are removed, the mappings stay as long as the corpus lives
        corpus._shared_memory = shms
        for shm in shms:
            try:
                shm.unlink()
            except FileNotFoundError:
                pass
    return results


def worker_main(argv):
    """One fit in its own process: `cic_fit.py --worker WORKDIR N` runs task N of common.pkl and
    writes result_N.pkl."""
    work, n = argv[0], int(argv[1])
    with open(os.path.join(work, "common.pkl"), "rb") as fh:
        common = pickle.load(fh)
    fold_i, variant, seed = common["tasks"][n]
    corpus = Corpus.attach(common["handle"])
    plan = types.SimpleNamespace(**common["plan"])
    from threadpoolctl import threadpool_limits
    with threadpool_limits(limits=common["threads"]):
        fold = plan.folds[fold_i]
        es_val = EvalSet(corpus, plan, fold["val_group"], fold["val_tool"])
        es_test = EvalSet(corpus, plan, fold["test_group"], fold["test_tool"])
        ctx = prepare_fit(corpus, plan, fold, variant, es_val, es_test, common["include_monday"])
        rec = fit_seed(ctx, es_val, seed, common["epochs"], common["threads"])
    rec["scaler"] = (rec["scaler"].mean, rec["scaler"].scale)
    res = {"cols": ctx["cols"], "counts": ctx["counts"], "rate": ctx["rate"], "rec": rec}
    path = os.path.join(work, "result_%d.pkl" % n)
    with open(path + ".partial", "wb") as fh:
        pickle.dump(res, fh)
    os.replace(path + ".partial", path)
    return 0


class Study:
    def __init__(self, corpus, probes, out, args, guard):
        self.corpus, self.probes, self.out, self.args, self.guard = corpus, probes, out, args, guard
        self.epochs = args.test_epochs
        self.threads = args.threads
        self.jobs = getattr(args, "jobs", 1)
        self.min_free_mem_bytes = int(getattr(args, "min_free_mem_gib", DEFAULT_MIN_FREE_MEM_GIB)
                                      * (1 << 30))
        self.start_gap_s = getattr(args, "start_gap_s", 0.0)
        self.plan = Plan(corpus)

    # ---- phase 1: fits, controls, validation ------------------------------------------------

    def fit_fold_variant(self, fold, variant, es_val, es_test, include_monday):
        ctx = prepare_fit(self.corpus, self.plan, fold, variant, es_val, es_test, include_monday)
        out = {"variant": variant, "fold": fold["fold"], "cols": ctx["cols"],
               "counts": ctx["counts"], "rate": ctx["rate"], "seeds": {}}
        for seed in SEEDS:
            out["seeds"][seed] = fit_seed(ctx, es_val, seed, self.epochs, self.threads)
        return out

    def fit_all(self, es_vals, es_tests, include_monday):
        """All fits, in the canonical order of the dictionary they fill: one process, or up to
        `jobs` processes at the same time (section 11); the results do not depend on which."""
        plan = self.plan
        fits = {v: [] for v in VARIANTS}
        jobs = self.jobs
        if jobs > 1 and not shared_memory_has_room(self.corpus):
            log("not enough free space in /dev/shm for the corpus: running the fits one after "
                "the other (the results are the same)")
            jobs = 1
        if jobs <= 1:
            for f in plan.folds:
                self.guard.check()
                for v in VARIANTS:
                    fits[v].append(self.fit_fold_variant(
                        f, v, es_vals[f["fold"]], es_tests[f["fold"]], include_monday))
            return fits
        tasks = [(f["fold"], v, seed) for f in plan.folds for v in VARIANTS for seed in SEEDS]
        results = run_parallel(self.corpus, plan, tasks, include_monday, self)
        for f in plan.folds:
            for v in VARIANTS:
                first = results[(f["fold"], v, SEEDS[0])]
                for seed in SEEDS:
                    r = results[(f["fold"], v, seed)]
                    if (r["cols"], r["counts"], r["rate"]) != (first["cols"], first["counts"],
                                                               first["rate"]):
                        raise RuntimeError("fold %d variant %s: the fit processes disagree on "
                                           "the training set" % (f["fold"], v))
                fits[v].append({"variant": v, "fold": f["fold"], "cols": first["cols"],
                                "counts": first["counts"], "rate": first["rate"],
                                "seeds": {seed: results[(f["fold"], v, seed)]["rec"]
                                          for seed in SEEDS}})
        return fits

    # ---- phase 2: probes --------------------------------------------------------------------

    def run_probes(self, fits, es_vals):
        c = self.corpus
        acc = {v: {s: {"n": 0, "flips": 0, "n_attack": 0, "flips_attack": 0, "max_change": 0.0}
                   for s in PROBE_SETTINGS[v]} for v in VARIANTS}
        probed = {v: 0 for v in VARIANTS}
        skipped = {v: 0 for v in VARIANTS}
        for v in VARIANTS:
            for f in fits[v]:
                for rec in f["seeds"].values():
                    if rec["gru"]["point"] is None:
                        skipped[v] += 1
                    else:
                        probed[v] += 1
        for setting in HEADER_PROBES + SIZE_PROBES:
            variants = [v for v in VARIANTS if setting in PROBE_SETTINGS[v]]
            for fold_i, es in enumerate(es_vals):
                lab_rows = es.rows[es.labelled]
                Xp = self.probes.rows(setting, lab_rows)
                is_att = es.y == 1
                for v in variants:
                    f = fits[v][fold_i]
                    Xv = Xp[:, :, f["cols"]]
                    for rec in f["seeds"].values():
                        pt = rec["gru"]["point"]
                        if pt is None:
                            continue
                        th = pt["theta"]
                        sp = score_gru(rec["model"], rec["scaler"], Xv)
                        sb = rec["val_lab_scores"]
                        flip = (sp > th) != (sb > th)
                        a = acc[v][setting]
                        a["n"] += len(flip)
                        a["flips"] += int(flip.sum())
                        a["n_attack"] += int(is_att.sum())
                        a["flips_attack"] += int(flip[is_att].sum())
                        a["max_change"] = max(a["max_change"], float(np.abs(sp - sb).max())
                                              if len(sp) else 0.0)
            log("probe %s done" % setting)
        res = {}
        passes = {}
        for v in VARIANTS:
            settings = {}
            ok = probed[v] > 0
            for s, a in acc[v].items():
                share = a["flips"] / a["n"] if a["n"] else None
                settings[s] = {"sequences": a["n"], "flips": a["flips"], "flip_share": share,
                               "attack_sequences": a["n_attack"],
                               "attack_flips": a["flips_attack"],
                               "attack_flip_share": (a["flips_attack"] / a["n_attack"]
                                                     if a["n_attack"] else None),
                               "max_abs_score_change": a["max_change"],
                               "fails": bool(share is not None and share > FLIP_TOLERANCE)}
                ok = ok and share is not None and not share > FLIP_TOLERANCE
            passes[v] = bool(ok)
            res[v] = {"probed_fits": probed[v], "skipped_fits_no_operating_point": skipped[v],
                      "tolerance": FLIP_TOLERANCE, "settings": settings, "passes": passes[v]}
        return res, passes

    # ---- phase 3: test measures -------------------------------------------------------------

    def score_test(self, fits, es_tests):
        c = self.corpus
        measures, hosts, episodes, aucs = [], [], [], []
        for v in VARIANTS:
            for f in fits[v]:
                fold = f["fold"]
                es = es_tests[fold]
                cols = f["cols"]
                tool = self.plan.tools[fold]
                Xt = c.X[es.rows][:, :, cols]
                rate = c.X[es.rows][:, -1, RATE_COL].astype(np.float64)
                rate_pt = f["rate"]["point"]
                ev_rate = es.measure(rate_over(rate, rate_pt)) if rate_pt else es.empty_measure()
                lab_y = es.y
                w = self.auc_weights(es)
                for seed, rec in f["seeds"].items():
                    sc = {"gru": score_gru(rec["model"], rec["scaler"], Xt),
                          "hgb": score_tab(rec["hgb_model"], Xt), "lr": score_tab(rec["lr_model"], Xt)}
                    evs = {}
                    pts = {"rate": rate_pt}
                    for m in ("gru", "hgb", "lr"):
                        pt = rec[m]["point"]
                        pts[m] = pt
                        evs[m] = es.measure(sc[m] > pt["theta"]) if pt else es.empty_measure()
                    evs["rate"] = ev_rate
                    gpt = rec["gru"]["point"]
                    pts["gru_shuffled"] = gpt
                    # one permutation per scored sequence, in scoring order (the rows are)
                    shuf = score_gru(rec["model"], rec["scaler"], Xt,
                                     perms=shuffle_perms(es.n, seed))
                    evs["gru_shuffled"] = es.measure(shuf > gpt["theta"]) if gpt \
                        else es.empty_measure()
                    sc["gru_shuffled"] = shuf
                    for m, ev in evs.items():
                        measures.append(self.measure_row(v, fold, seed, m, tool, pts[m], ev))
                        for hi, host in enumerate(es.hosts.tolist()):
                            hosts.append({"variant": v, "fold": fold, "seed": seed,
                                          "method": m, "host": host,
                                          "flagged": int(ev["host_flagged_polls"][hi] > 0),
                                          "flagged_polls": int(ev["host_flagged_polls"][hi]),
                                          "polls": int(ev["host_polls"][hi])})
                        for e, d in ev["episodes"].items():
                            episodes.append({"variant": v, "fold": fold, "seed": seed,
                                             "method": m, "tool": tool, "episode": int(e),
                                             "pairs": d["pairs"], "pairs_flagged": d["pairs_flagged"],
                                             "caught": d["caught"], "first_flag_s": d["first_flag_s"]})
                    for m in ("gru", "gru_shuffled", "hgb", "lr"):
                        s = sc[m][es.labelled]
                        aucs.append({"variant": v, "fold": fold, "seed": seed, "method": m,
                                     "tool": tool,
                                     "auc_pooled": roc_auc(lab_y, s),
                                     "auc_source_weighted": roc_auc(lab_y, s, w)})
        return measures, hosts, episodes, aucs

    def auc_weights(self, es):
        """Per-source equal weights for the descriptive AUC: every labelled sequence weighs
        1 / (the number of labelled sequences of its source), so each benign host and each
        attacker source counts once."""
        c = self.corpus
        src = c.src_ip[es.rows[es.labelled]]
        u, inv, cnt = np.unique(src, return_inverse=True, return_counts=True)
        return 1.0 / cnt[inv]

    def measure_row(self, variant, fold, seed, method, tool, pt, ev):
        eps = ev["episodes"]
        return {"variant": variant, "fold": fold, "seed": seed, "method": method, "tool": tool,
                "operating_point": pt, "no_operating_point": pt is None,
                "share": ev["share"], "pairs": ev["pairs"], "pairs_flagged": ev["pairs_flagged"],
                "episodes": len(eps), "episodes_caught": sum(1 for d in eps.values() if d["caught"]),
                "hosts": ev["hosts"], "hosts_flagged": ev["hosts_flagged"],
                "flagged_polls": ev["flagged_polls"], "polls": ev["polls"],
                "false_alarm_rate": ev["flagged_polls"] / ev["polls"]}

    # ---- the whole study --------------------------------------------------------------------

    def run(self):
        out, c, plan = self.out, self.corpus, self.plan
        t_start = time.time()
        dump_json(os.path.join(out, "groups.json"), plan.describe())
        dc = day_check(c, plan)
        dump_json(os.path.join(out, "day_check.json"), dc)
        log("day check: AUC %.4f, Monday %s" % (dc["auc"], "excluded" if dc["monday_excluded"]
                                                else "added to training"))
        self.probes.check(HEADER_PROBES + SIZE_PROBES)
        es_vals = [EvalSet(c, plan, f["val_group"], f["val_tool"]) for f in plan.folds]
        es_tests = [EvalSet(c, plan, f["test_group"], f["test_tool"]) for f in plan.folds]
        fits = self.fit_all(es_vals, es_tests, dc["monday_added_to_training"])
        t_fit = time.time()
        probes, passes = self.run_probes(fits, es_vals)
        dump_json(os.path.join(out, "probes.json"), probes)
        val_shares = {v: [(rec["gru"]["point"]["val_share"] if rec["gru"]["point"] else 0.0)
                          for f in fits[v] for rec in f["seeds"].values()] for v in VARIANTS}
        val_median = {v: median(val_shares[v]) for v in VARIANTS}
        chosen = choose_variant(val_median, passes)
        # no GRU fit of either variant has an operating point: nothing was probed and no
        # variant can be chosen (the outcome "no operating point", not a gate failure)
        no_operating_point = all(probes[v]["probed_fits"] == 0 for v in VARIANTS)
        vc = {"validation_share_median": val_median, "passes_gate": passes, "chosen": chosen,
              "rule": "higher median validation share (a fit with no operating point counts as "
                      "0) among the variants that pass the probe gate; ties go to B"}
        dump_json(os.path.join(out, "variant_choice.json"), vc)
        fit_rows = []
        for v in VARIANTS:
            for f in fits[v]:
                for seed, rec in f["seeds"].items():
                    fit_rows.append({
                        "variant": v, "fold": f["fold"], "seed": seed,
                        "training": f["counts"],
                        **{m + "_operating_point": rec[m]["point"] for m in ("gru", "hgb", "lr")},
                        **{m + "_no_operating_point_reason": rec[m]["reason"]
                           for m in ("gru", "hgb", "lr")},
                        "rate_operating_point": f["rate"]["point"],
                        "rate_no_operating_point_reason": f["rate"]["reason"]})
        dump_json(os.path.join(out, "fits.json"), fit_rows)
        summary = {"format": FORMAT_VERSION, "status": "complete", "tools": plan.tools,
                   "k": plan.k, "seeds": list(SEEDS), "epochs": self.epochs,
                   "thetas": list(THETAS), "budget_hosts": BUDGET_HOSTS,
                   "day_check": dc, "chosen_variant": chosen, "test_scored": chosen is not None,
                   "variants": list(VARIANTS), "gate_stop": None,
                   "no_operating_point": no_operating_point,
                   "benign_hosts_per_group": [len(h) for h in plan.group_hosts]}
        if chosen is None:
            dump_json(os.path.join(out, "measures.json"), [])
            summary["note"] = ("no GRU fit of either variant has an operating point: no variant "
                               "can be chosen, the test is not scored" if no_operating_point
                               else "no variant passes the invariance gate: the test is not scored")
        else:
            self.guard.check()
            measures, hosts, episodes, aucs = self.score_test(fits, es_tests)
            dump_json(os.path.join(out, "measures.json"), measures)
            write_parquet(os.path.join(out, "benign_hosts.parquet"), hosts)
            write_parquet(os.path.join(out, "episodes.parquet"), episodes)
            write_parquet(os.path.join(out, "window_auc.parquet"), aucs)
            dump_json(os.path.join(out, "window_auc_sampling.json"), {
                "pooled": "all labelled test sequences of the fold pooled (benign hosts of the "
                          "test group and the attack sequences of the test tool)",
                "source_weighted": "each labelled sequence weighted by 1 / the labelled "
                                   "sequences of its source, so each benign host and each "
                                   "attacker source counts once",
                "use": "descriptive; no reading uses it"})
            boot = self.run_bootstrap(hosts, es_tests, chosen)
            dump_json(os.path.join(out, "bootstrap.json"), boot)
        dump_json(os.path.join(out, "summary.json"), summary)
        dump_json(os.path.join(out, "timing.json"),
                  {"fit_seconds": round(t_fit - t_start, 1),
                   "total_seconds": round(time.time() - t_start, 1),
                   "per_fit_seconds": [{"variant": v, "fold": f["fold"], "seed": seed,
                                        "seconds": rec["fit_seconds"]}
                                       for v in VARIANTS for f in fits[v]
                                       for seed, rec in f["seeds"].items()]})
        return summary

    def run_bootstrap(self, hosts, es_tests, chosen):
        rows = [r for r in hosts if r["variant"] == chosen and r["method"] == "gru"]
        host_ids = sorted({(r["fold"], r["host"]) for r in rows})
        seeds = sorted({r["seed"] for r in rows})
        pos = {h: i for i, h in enumerate(host_ids)}
        flag = np.zeros((len(host_ids), len(seeds)))
        fp = np.zeros((len(host_ids), len(seeds)))
        polls = np.zeros(len(host_ids))
        for r in rows:
            i, j = pos[(r["fold"], r["host"])], seeds.index(r["seed"])
            flag[i, j] = r["flagged"]
            fp[i, j] = r["flagged_polls"]
            polls[i] = r["polls"]
        out = bootstrap(flag, fp, polls)
        out["variant"] = chosen
        out["method"] = "gru"
        out["note"] = ("a fit with no operating point raises no flag and enters as zeros; "
                       "the attack side has no interval, only the per-seed spread")
        return out


# --------------------------------------------------------------------------------------------
# command line
# --------------------------------------------------------------------------------------------

def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="Fit the XDP-fed GRU study on CIC-IDS2017 windows: fits, controls, probes, "
                    "day check, bootstrap.")
    p.add_argument("--windows", required=True, metavar="ROOT",
                   help="directory with monday/, wednesday/, friday/ (WindowSet.save)")
    p.add_argument("--probes", required=True, metavar="ROOT",
                   help="directory with <day>/<setting>.npy for header20, header32, size0.9, "
                        "size1.1 (save_probe)")
    p.add_argument("--out", required=True, metavar="DIR", help="output directory (created, empty)")
    p.add_argument("--threads", type=int, default=2, help="training threads (default %(default)s); "
                   "scoring always runs on one thread")
    p.add_argument("--min-free-gib", type=float, default=DEFAULT_MIN_FREE_GIB,
                   help="stop cleanly before the output filesystem's free space falls below this "
                        "(default %(default)s; 0 disables)")
    p.add_argument("--jobs", type=int, default=1, metavar="N",
                   help="run up to N fits at the same time, 1 to %d (default 1: one after the "
                        "other); the results are the same" % MAX_JOBS)
    p.add_argument("--min-free-mem-gib", type=float, default=DEFAULT_MIN_FREE_MEM_GIB,
                   help="with --jobs: a new fit starts only while MemAvailable is at least this "
                        "(default %(default)s), otherwise it waits")
    p.add_argument("--start-gap-s", type=float, default=5.0, help=argparse.SUPPRESS)
    p.add_argument("--test-epochs", type=int, default=EPOCHS, help=argparse.SUPPRESS)
    args = p.parse_args(argv)
    if not 1 <= args.jobs <= MAX_JOBS:
        p.error("--jobs must be between 1 and %d" % MAX_JOBS)
    if args.min_free_mem_gib < 0:
        p.error("--min-free-mem-gib cannot be negative")
    if args.threads < 1:
        p.error("--threads must be at least 1")
    if args.min_free_gib < 0:
        p.error("--min-free-gib cannot be negative")
    if args.test_epochs < 1:
        p.error("--test-epochs must be at least 1")
    return args


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv and argv[0] == "--worker":
        return worker_main(argv[1:])
    args = parse_args(argv)
    out = os.path.abspath(args.out)
    os.makedirs(out, exist_ok=True)
    if os.listdir(out):
        log("the output directory is not empty: %s" % out)
        return 1
    guard = Guard(out, int(args.min_free_gib * (1 << 30)))
    summary = {"format": FORMAT_VERSION, "status": "error"}
    rc = 1
    try:
        from threadpoolctl import threadpool_limits
        guard.check()
        corpus = Corpus.load(args.windows)
        with threadpool_limits(limits=args.threads):
            study = Study(corpus, ProbeSource(args.probes, corpus), out, args, guard)
            summary = study.run()
        rc = 0
    except GateStop as e:
        summary = {"format": FORMAT_VERSION, "status": "stopped_at_gate", "gate_stop":
                   {"gate": e.gate, "reason": e.reason}, "chosen_variant": None,
                   "test_scored": False}
        dump_json(os.path.join(out, "gate_stop.json"), summary["gate_stop"])
        dump_json(os.path.join(out, "measures.json"), [])
        rc = 4
    except FreeSpaceExhausted as e:
        summary = {"format": FORMAT_VERSION, "status": "stopped_free_space", "reason": str(e)}
        rc = 3
    except (ValueError, OSError, RuntimeError) as e:
        summary = {"format": FORMAT_VERSION, "status": "error",
                   "error": "%s: %s" % (type(e).__name__, e)}
        log(summary["error"])
        rc = 1
    finally:
        dump_json(os.path.join(out, "summary.json"), summary)
    return rc


if __name__ == "__main__":
    sys.exit(main())
