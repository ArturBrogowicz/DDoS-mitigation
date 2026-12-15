#!/usr/bin/env python3
"""From the per-day outputs of the flow extractor and of the label join to the inputs of the fit.

ml/cic_fit.py reads, per day (monday, wednesday, friday), a directory of scored-window arrays
(WindowSet) and four probe arrays (header20, header32, size0.9, size1.1). This module writes them,
using only the committed rules: the extractor's window builder (cic_extract.iter_windows), the
sequence labels of section 7.4 (cic_labels.iter_labelled_windows, which applies
cic_labels.sequence_label to every window of the builder's full per-source stream, dropped
windows included), the header probe on the counters (cic_fit.header_probe_snapshots) and the size
probe as an extractor hook (cic_fit.size_transform). It adds no rule, threshold or choice. The
code is import-safe: nothing runs at import, the command line is parsed in main().

Subcommands (exit status: 0 done, 1 error, 2 a gate says stop, 3 stopped by a guard):

    windows       WindowSets of the days, and per day a counts file
    extract-size  the extractor with the size probe (cic_fit.size_transform) switched on
    probes        the four probe arrays of the days, row-aligned with the windows

One day, say Wednesday. DIRs are the outputs of the earlier steps: the extractor's output
directory (snapshots.parquet, evictions.parquet, manifest.json), the join's output directory
(labels_<day>.parquet, join.json), the inventory and the offsets file of ml/cic_labels.py.

    ml/cic_extract.py --capture WED.pcap --victim V --out EXTRACT/wednesday
    ml/cic_labels.py offset --inventory inv.json --records wednesday=REC/wednesday \\
        --snapshots wednesday=EXTRACT/wednesday --out offsets.json
    ml/cic_labels.py join --inventory inv.json --offsets offsets.json \\
        --records wednesday=REC/wednesday --snapshots wednesday=EXTRACT/wednesday --out JOIN
    ml/cic_windows.py windows --inventory inv.json --offsets offsets.json \\
        --snapshots wednesday=EXTRACT/wednesday --labels wednesday=JOIN --out WINDOWS
    ml/cic_windows.py extract-size size0.9 --capture WED.pcap --victim V \\
        --out EXTRACT90/wednesday
    ml/cic_windows.py extract-size size1.1 --capture WED.pcap --victim V \\
        --out EXTRACT110/wednesday
    ml/cic_windows.py probes --windows WINDOWS --snapshots wednesday=EXTRACT/wednesday \\
        --size size0.9=EXTRACT90 --size size1.1=EXTRACT110 --out PROBES

extract-size takes the options of ml/cic_extract.py after the setting (so --poll-seconds,
--min-free-gib, --min-free-mem-gib, --sha256 and the rest are the extractor's); the manifest
of its output records the setting under "probe". The default extraction (ml/cic_extract.py
alone) is unchanged and stays the base of the windows and of the header probes.

The three days: repeat --snapshots and --labels (windows) or --snapshots (probes) with
monday=, wednesday= and friday=, or run the days one at a time into the same WINDOWS and PROBES
roots (a day's output is written only when complete and is never overwritten). Then

    ml/cic_fit.py --windows WINDOWS --probes PROBES --out FIT

Outputs. WINDOWS/<day>/: the arrays and meta.json of cic_fit.WindowSet.save (the listed tools
and the day's episodes, start_ns on the capture clock after the clock offset, ids 0, 1, ... in
the inventory's order of the day's episodes) and counts.json (windows by kind and drop reason,
the benign hosts with a benign sequence, the attack windows per tool and per episode, the
inputs). PROBES/<day>/<setting>.npy. Every output is built under a name ending in .partial and
renamed when complete, so a run that stops or fails leaves nothing that the fit would read.

Guards, as in the extractor: --min-free-gib (default 8; 0 disables) stops cleanly when the free
space of the output filesystem would fall below it, and --min-free-mem-gib (default 1.5; 0
disables) when MemAvailable falls below it; both are checked at the start and after every block
of windows. A stop leaves OUT/<day>.partial/manifest.json (status stopped_free_space or
stopped_low_memory) and exit status 3. The windows are held block by block in a scratch file
(X.raw, 480 bytes a window), so a day needs twice that in free space while it is written; the
other arrays (about 33 bytes a window) are held in memory.
"""
import argparse
import collections
import hashlib
import json
import os
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import numpy as np

import cic_extract as E
import cic_fit as F
import cic_labels as L

FORMAT_VERSION = 1
EXIT_OK, EXIT_ERROR, EXIT_STOP, EXIT_GUARD = 0, 1, 2, 3
DEFAULT_MIN_FREE_GIB = F.DEFAULT_MIN_FREE_GIB                 # the extractor's floor, 8 GiB
DEFAULT_MIN_FREE_MEM_GIB = F.DEFAULT_MIN_FREE_MEM_GIB         # section 11, 1.5 GiB
BLOCK = 1 << 16                                               # windows per block
ROW_BYTES = F.SEQ_LEN * F.N_FEATURES * 4                      # one window's X, float32
SMALL_ROW_BYTES = 64                                          # the other arrays, an upper bound
SEQ_KIND = {L.SEQ_DROPPED: F.KIND_DROPPED, L.SEQ_ATTACK: F.KIND_ATTACK,
            L.SEQ_BENIGN: F.KIND_BENIGN}
_SMALL = tuple(name for name, _dt in F._ARRAYS if name != "X")
_DTYPE = dict(F._ARRAYS)
_ALIGN = ("poll_idx", "src_ip", "slot", "epoch")


class InputError(Exception):
    """An input is missing, incomplete or does not belong with the others."""


class GateStop(Exception):
    """A gate of the study says stop (the join's matched share, G1)."""


class Stop(Exception):
    """A guard stopped the run: status stopped_free_space or stopped_low_memory."""

    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status
        self.reason = reason


def log(*a):
    print(*a, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------------------------

def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 22), b""):
            h.update(chunk)
    return h.hexdigest()


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError) as e:
        raise InputError("%s: %s" % (path, e))


def _write_json(path, obj):
    F.dump_json(path, obj)


def _day_map(items, what):
    out = {}
    for it in items or []:
        day, sep, path = it.partition("=")
        if not sep or not path:
            raise InputError("%s needs DAY=PATH, got %r" % (what, it))
        if day not in F.DAYS:
            raise InputError("%s: unknown day %r (monday, wednesday, friday)" % (what, day))
        if day in out:
            raise InputError("%s names %r twice" % (what, day))
        out[day] = path
    return out


class Guard:
    """The free-space and free-memory floors (0: off), with the extractor's clean-stop rule."""

    def __init__(self, path, min_free_gib, min_free_mem_gib):
        self.path = path
        self.min_free = int(min_free_gib * (1 << 30))
        self.min_mem = int(min_free_mem_gib * (1 << 30))

    def check(self, need=0):
        """Raise Stop when writing `need` more bytes would cross the free-space floor, or when
        MemAvailable is below the memory floor."""
        if self.min_free:
            free = shutil.disk_usage(self.path).free
            if free - need < self.min_free:
                raise Stop("stopped_free_space",
                           "free space %d bytes, %d more to write, floor %d bytes"
                           % (free, need, self.min_free))
        if self.min_mem:
            avail = E.mem_available_bytes()
            if avail is not None and avail < self.min_mem:
                raise Stop("stopped_low_memory", "MemAvailable %d bytes, floor %d bytes"
                           % (avail, self.min_mem))


def _fresh_partial(final):
    """The scratch directory of a day's output, empty. `final` must not exist."""
    if os.path.exists(final):
        raise InputError("%s exists; it is never overwritten" % final)
    partial = final + ".partial"
    shutil.rmtree(partial, ignore_errors=True)                  # a stopped run's own scratch
    os.makedirs(partial)
    return partial


def _abandon(partial, stop=None, day=None):
    """After a stop or a failure: drop the scratch files; a stop leaves its record."""
    shutil.rmtree(partial, ignore_errors=True)
    if stop is not None:
        os.makedirs(partial)
        _write_json(os.path.join(partial, "manifest.json"),
                    {"format_version": FORMAT_VERSION, "day": day, "status": stop.status,
                     "stop_reason": stop.reason})


def _extraction(dirpath, probe=None):
    """(snapshots path, evictions path) of a complete extractor output. The base extraction
    must be the unprobed one; a size extraction must carry the manifest of its own setting."""
    man_path = os.path.join(dirpath, "manifest.json")
    if probe is not None and not os.path.exists(man_path):
        raise InputError("%s: no manifest.json (a size extraction is needed)" % dirpath)
    if os.path.exists(man_path):
        man = _read_json(man_path)
        if man.get("status") != "complete":
            raise InputError("%s: the extractor did not complete (status %s)"
                             % (dirpath, man.get("status")))
        if man.get("probe") != probe:
            raise InputError("%s: the extraction is of probe %r, expected %r"
                             % (dirpath, man.get("probe"), probe))
    snaps = os.path.join(dirpath, "snapshots.parquet")
    ev = os.path.join(dirpath, "evictions.parquet")
    for p in (snaps, ev):
        if not os.path.exists(p):
            raise InputError("missing %s" % p)
    return snaps, ev


# --------------------------------------------------------------------------------------------
# windows
# --------------------------------------------------------------------------------------------

class _Tally:
    """What the counts file reports, accumulated window by window."""

    def __init__(self, episodes):
        self.kinds = collections.Counter()
        self.reasons = collections.Counter()
        self.benign_hosts = set()
        self.per_episode = [{"windows": 0, "sources": set()} for _e in episodes]

    def add(self, wl, episode_id):
        lab = wl.label
        self.kinds[lab.kind] += 1
        if lab.reason:
            self.reasons[lab.reason] += 1
        if lab.kind == L.SEQ_BENIGN:
            self.benign_hosts.add(int(wl.src_ip))
        elif lab.kind == L.SEQ_ATTACK:
            ep = self.per_episode[episode_id]
            ep["windows"] += 1
            ep["sources"].add(int(wl.src_ip))


class _BlockWriter:
    """X goes to a scratch file block by block; the other arrays are kept as numpy blocks."""

    def __init__(self, partial, guard):
        self.raw_path = os.path.join(partial, "X.raw")
        self.fh = open(self.raw_path, "wb")
        self.guard = guard
        self.n = 0
        self.x = []
        self.small = {name: [] for name in _SMALL}
        self.cols = {name: [] for name in _SMALL}

    def add(self, x, w, kind, episode):
        self.x.append(x)
        for name, v in (("src_ip", w.src_ip), ("poll_idx", w.poll_idx), ("poll_ns", w.poll_ns),
                        ("slot", w.slot), ("epoch", w.epoch), ("kind", kind),
                        ("episode", episode)):
            self.cols[name].append(v)
        if len(self.x) >= BLOCK:
            self.flush()

    def flush(self):
        if not self.x:
            return
        self.guard.check(len(self.x) * (ROW_BYTES + SMALL_ROW_BYTES))
        np.stack(self.x).astype(np.float32, copy=False).tofile(self.fh)
        self.n += len(self.x)
        for name in _SMALL:
            self.small[name].append(np.array(self.cols[name], dtype=_DTYPE[name]))
            self.cols[name] = []
        self.x = []

    def finish(self):
        """The arrays of the whole day; X is a read-only map of the scratch file."""
        self.flush()
        self.fh.close()
        arrays = {name: (np.concatenate(self.small[name]) if self.small[name]
                         else np.zeros(0, _DTYPE[name])) for name in _SMALL}
        if self.n:
            arrays["X"] = np.memmap(self.raw_path, dtype=np.float32, mode="r",
                                    shape=(self.n, F.SEQ_LEN, F.N_FEATURES))
        else:
            arrays["X"] = np.zeros((0, F.SEQ_LEN, F.N_FEATURES), np.float32)
        return arrays


def _join_gate(label_dir, day, offset_s):
    """The join's own record: the offset it used, and its pooled matched share (G1)."""
    path = os.path.join(label_dir, "join.json")
    if not os.path.exists(path):
        raise InputError("missing %s (the join's record, which carries its G1 status)" % path)
    res = _read_json(path)
    used = (res.get("offsets_s") or {}).get(day)
    if used is not None and used != offset_s:
        raise InputError("%s: the join of %s used the offset %s s, the offsets file says %s s"
                         % (path, day, used, offset_s))
    if res.get("status") != "PASS":
        raise GateStop("the join of %s has status %s (matched share %s, minimum %s): the join is "
                       "revised before any use (G1)" % (label_dir, res.get("status"),
                                                        res["pooled"].get("matched_share"),
                                                        res.get("threshold")))
    return {"status": res["status"], "matched_share": res["pooled"].get("matched_share")}


def build_day(day, snap_dir, label_dir, inventory, offset_s, out_root, guard, argv=None):
    """Write OUT/<day>/ (WindowSet.save and counts.json) for one day. Returns the counts."""
    import pyarrow.parquet as pq
    final = os.path.join(out_root, day)
    partial = _fresh_partial(final)
    started = time.time()
    try:
        guard.check()
        snaps_path, _ev = _extraction(snap_dir)
        labels_path = os.path.join(label_dir, "labels_%s.parquet" % day)
        if not os.path.exists(labels_path):
            raise InputError("missing %s" % labels_path)
        gate = _join_gate(label_dir, day, offset_s)
        n_snaps = pq.ParquetFile(snaps_path).metadata.num_rows
        codes, names = L.load_label_arrays(labels_path)
        if len(codes) != n_snaps:
            raise InputError("the labels of %s have %d rows, the snapshots %d"
                             % (day, len(codes), n_snaps))
        last_ns = pq.read_table(snaps_path, columns=["last_seen_ns"]).column(0).to_numpy()
        evictions = E.read_evictions(os.path.join(snap_dir, "evictions.parquet"))
        classes = L.source_classes(inventory)
        episodes = L.episodes_for(inventory, day, offset_s)
        ids = {(e.tool, e.index): i for i, e in enumerate(episodes)}
        tally = _Tally(episodes)
        writer = _BlockWriter(partial, guard)

        plain = E.iter_windows(E.iter_snapshots(snaps_path), E.SEQ_LENGTH, evictions)
        labelled = L.iter_labelled_windows(E.iter_snapshots(snaps_path), last_ns, codes, names,
                                           evictions, classes, episodes)
        for w, wl in zip(plain, labelled, strict=True):
            if (w.poll_idx, w.poll_ns, w.src_ip, w.slot, w.epoch) != \
                    (wl.poll_idx, wl.poll_ns, wl.src_ip, wl.slot, wl.epoch):
                raise InputError("the label stream and the window builder disagree at poll %d"
                                 % w.poll_idx)
            lab = wl.label
            ep = ids[(lab.tool, lab.episode)] if lab.kind == L.SEQ_ATTACK else -1
            tally.add(wl, ep)
            writer.add(w.X.astype(np.float32), w, SEQ_KIND[lab.kind], ep)
        writer.flush()
        guard.check(writer.n * ROW_BYTES)                    # X.npy is written beside X.raw
        arrays = writer.finish()
        meta_eps = [{"id": i, "tool": e.tool, "start_ns": int(e.start_ns)}
                    for i, e in enumerate(episodes)]
        ws = F.WindowSet(day, arrays, inventory["tools"]["kept"], meta_eps)
        ws.save(partial)
        n = len(ws)
        del ws, arrays
        os.remove(writer.raw_path)
        loaded = F.WindowSet.load(partial)                   # the constructor's checks again
        if len(loaded) != n:
            raise InputError("the saved set of %s has %d windows, expected %d"
                             % (day, len(loaded), n))
        counts = _counts(day, tally, episodes, inventory, offset_s, n, n_snaps, gate, argv)
        _write_json(os.path.join(partial, "counts.json"), counts)
        del loaded
        os.replace(partial, final)
    except Stop as s:
        _abandon(partial, s, day)
        raise
    except BaseException:
        _abandon(partial)
        raise
    log("windows %s: %d windows from %d snapshots in %.1f s" % (day, n, n_snaps,
                                                                time.time() - started))
    return counts


def _counts(day, tally, episodes, inventory, offset_s, n, n_snaps, gate, argv):
    per_tool = {t: 0 for t in inventory["tools"]["kept"]}
    eps = []
    for i, e in enumerate(episodes):
        t = tally.per_episode[i]
        per_tool[e.tool] += t["windows"]
        eps.append({"id": i, "tool": e.tool, "index": e.index, "start_ns": int(e.start_ns),
                    "end_ns": int(e.end_ns), "attack_windows": t["windows"],
                    "attack_sources": sorted(E.ip_to_str(a) for a in t["sources"])})
    hosts = sorted(E.ip_to_str(a) for a in tally.benign_hosts)
    return {"format": FORMAT_VERSION, "day": day, "status": "complete",
            "windows": {"total": n, L.SEQ_ATTACK: tally.kinds[L.SEQ_ATTACK],
                        L.SEQ_BENIGN: tally.kinds[L.SEQ_BENIGN],
                        L.SEQ_DROPPED: tally.kinds[L.SEQ_DROPPED]},
            "drop_reasons": dict(sorted(tally.reasons.items())),
            "benign_hosts_with_a_benign_sequence": {"count": len(hosts), "hosts": hosts},
            "attack_windows_per_tool": dict(sorted(per_tool.items())),
            "episodes": eps,
            "inputs": {"snapshot_rows": n_snaps, "offset_s": offset_s, "join": gate,
                       "inventory_tools": inventory["tools"]["kept"]},
            "tool": {"file": os.path.basename(__file__), "sha256": _sha256_file(__file__)},
            "argv": list(argv) if argv is not None else None}


def cmd_windows(a, argv=None):
    inv = L.load_inventory(a.inventory)
    offsets = _read_json(a.offsets).get("offsets_s", {})
    snaps = _day_map(a.snapshots, "--snapshots")
    labels = _day_map(a.labels, "--labels")
    if set(snaps) != set(labels):
        raise InputError("--snapshots and --labels must name the same days")
    os.makedirs(a.out, exist_ok=True)
    guard = Guard(a.out, a.min_free_gib, a.min_free_mem_gib)
    for day in F.DAYS:
        if day not in snaps:
            continue
        if offsets.get(day) is None:
            raise InputError("no offset for day %r" % day)
        try:
            build_day(day, snaps[day], labels[day], inv, int(offsets[day]), a.out, guard, argv)
        except Stop as s:
            log("windows %s: %s: %s" % (day, s.status, s.reason))
            return EXIT_GUARD
    return EXIT_OK


# --------------------------------------------------------------------------------------------
# probes
# --------------------------------------------------------------------------------------------

class _Slice:
    """Rows a:b of a WindowSet's alignment arrays, in the shape cic_fit.probe_x reads."""

    def __init__(self, base, a, b):
        self.arrays = {k: np.asarray(base.arrays[k][a:b]) for k in _ALIGN}
        self._n = b - a

    def __len__(self):
        return self._n


def stream_probe(base, windows, path, guard):
    """Write the probe array of one day at `path`: cic_fit.probe_x on every block of `windows`
    (an iterable of the extractor's Window) against the same rows of `base`, so that every row is
    checked against its base window; the day's window count must match exactly."""
    n = len(base)
    shape = (n, F.SEQ_LEN, F.N_FEATURES)
    if n:
        guard.check(n * ROW_BYTES)
        mm = np.lib.format.open_memmap(path, mode="w+", dtype=np.float32, shape=shape)
    else:
        mm = None
    pos = 0
    buf = []

    def flush():
        nonlocal pos
        if not buf:
            return
        if pos + len(buf) > n:
            raise ValueError("the probe has more windows than the base (%d)" % n)
        mm[pos:pos + len(buf)] = F.probe_x(buf, _Slice(base, pos, pos + len(buf)))
        pos += len(buf)
        del buf[:]
        guard.check()
    for w in windows:
        buf.append(w)
        if len(buf) >= BLOCK:
            flush()
    flush()
    if pos != n:
        raise ValueError("the probe has %d windows, the base %d" % (pos, n))
    if mm is not None:
        mm.flush()
        del mm
    else:
        with open(path, "wb") as fh:
            np.save(fh, np.zeros(shape, np.float32))


def probe_windows(setting, snaps_path, ev_path):
    """The extractor's windows under one probe setting: the header probes rewrite the header
    counter of the base snapshots, the size probes read the size extraction as it is."""
    snaps = E.iter_snapshots(snaps_path)
    if setting in F.HEADER_BYTES:
        snaps = F.header_probe_snapshots(snaps, F.HEADER_BYTES[setting])
    return E.iter_windows(snaps, E.SEQ_LENGTH, E.read_evictions(ev_path))


def build_probes(day, base_dir, windows_root, size_roots, out_root, guard):
    base = F.WindowSet.load(os.path.join(windows_root, day))
    sources = {}
    base_snaps = _extraction(base_dir)
    for setting in F.HEADER_PROBES:
        sources[setting] = base_snaps
    for setting in F.SIZE_PROBES:
        sources[setting] = _extraction(os.path.join(size_roots[setting], day), probe=setting)
    day_dir = os.path.join(out_root, day)
    for setting in F.PROBE_SETTINGS["A"]:
        if os.path.exists(os.path.join(day_dir, setting + ".npy")):
            raise InputError("%s/%s.npy exists; it is never overwritten" % (day, setting))
    os.makedirs(day_dir, exist_ok=True)
    for setting in F.PROBE_SETTINGS["A"]:
        started = time.time()
        final = os.path.join(day_dir, setting + ".npy")
        partial = final + ".partial"
        try:
            stream_probe(base, probe_windows(setting, *sources[setting]), partial, guard)
            os.replace(partial, final)
        except BaseException:
            if os.path.exists(partial):
                os.remove(partial)
            raise
        log("probe %s %s: %d windows in %.1f s" % (day, setting, len(base), time.time() - started))


def cmd_probes(a, argv=None):
    snaps = _day_map(a.snapshots, "--snapshots")
    size_roots = {}
    for it in a.size or []:
        setting, sep, path = it.partition("=")
        if not sep or setting not in F.SIZE_PROBES or setting in size_roots:
            raise InputError("--size needs SETTING=ROOT once for each of %s, got %r"
                             % (", ".join(F.SIZE_PROBES), it))
        size_roots[setting] = path
    if sorted(size_roots) != sorted(F.SIZE_PROBES):
        raise InputError("--size must be given for %s" % ", ".join(F.SIZE_PROBES))
    if not snaps:
        raise InputError("--snapshots names no day")
    os.makedirs(a.out, exist_ok=True)
    guard = Guard(a.out, a.min_free_gib, a.min_free_mem_gib)
    for day in F.DAYS:
        if day not in snaps:
            continue
        try:
            build_probes(day, snaps[day], a.windows, size_roots, a.out, guard)
        except Stop as s:
            log("probes %s: %s: %s" % (day, s.status, s.reason))
            return EXIT_GUARD
    return EXIT_OK


# --------------------------------------------------------------------------------------------
# the size extraction
# --------------------------------------------------------------------------------------------

def cmd_extract_size(a, argv=None):
    rest = list(a.extractor_args)
    if rest[:1] == ["--"]:
        rest = rest[1:]
    return E.main(rest, transform=F.size_transform(a.setting), probe=a.setting)


# --------------------------------------------------------------------------------------------
# command line
# --------------------------------------------------------------------------------------------

def _guards(p):
    p.add_argument("--min-free-gib", type=float, default=DEFAULT_MIN_FREE_GIB,
                   help="stop cleanly before the output filesystem's free space falls below "
                        "this (default %(default)s; 0 disables)")
    p.add_argument("--min-free-mem-gib", type=float, default=DEFAULT_MIN_FREE_MEM_GIB,
                   help="stop cleanly when MemAvailable falls below this (default %(default)s; "
                        "0 disables)")


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Windows and probe arrays of the CIC-IDS2017 study.")
    sub = p.add_subparsers(dest="cmd", required=True)

    w = sub.add_parser("windows", help="the WindowSet of each day and its counts")
    w.add_argument("--inventory", required=True, help="the G1 inventory (cic_labels g1-labels)")
    w.add_argument("--offsets", required=True, metavar="JSON", help="cic_labels offset output")
    w.add_argument("--snapshots", action="append", required=True, metavar="DAY=DIR",
                   help="the extractor's output directory of that day's capture")
    w.add_argument("--labels", action="append", required=True, metavar="DAY=DIR",
                   help="the join's output directory (labels_<day>.parquet, join.json)")
    w.add_argument("--out", required=True, metavar="ROOT", help="ROOT/<day>/ is written")
    _guards(w)

    x = sub.add_parser("extract-size", help="ml/cic_extract.py with a size probe switched on")
    x.add_argument("setting", choices=F.SIZE_PROBES)
    x.add_argument("extractor_args", nargs=argparse.REMAINDER, metavar="EXTRACTOR_OPTIONS",
                   help="the options of ml/cic_extract.py")

    r = sub.add_parser("probes", help="the four probe arrays of each day")
    r.add_argument("--windows", required=True, metavar="ROOT", help="the root of the windows")
    r.add_argument("--snapshots", action="append", required=True, metavar="DAY=DIR",
                   help="the base extraction of that day (the header probes are made from it)")
    r.add_argument("--size", action="append", required=True, metavar="SETTING=ROOT",
                   help="the root of the size extractions of SETTING (ROOT/<day>/), for each of "
                        + ", ".join(F.SIZE_PROBES))
    r.add_argument("--out", required=True, metavar="ROOT", help="ROOT/<day>/<setting>.npy")
    _guards(r)

    a = p.parse_args(argv)
    for name in ("min_free_gib", "min_free_mem_gib"):
        if getattr(a, name, 0) < 0:
            p.error("--%s cannot be negative" % name.replace("_", "-"))
    return a


def main(argv=None):
    a = parse_args(argv)
    given = list(sys.argv[1:] if argv is None else argv)
    try:
        return {"windows": cmd_windows, "extract-size": cmd_extract_size,
                "probes": cmd_probes}[a.cmd](a, given)
    except GateStop as e:
        print("stop: %s" % e, file=sys.stderr)
        return EXIT_STOP
    except (InputError, L.LabelError, OSError, ValueError, KeyError) as e:
        print("error: %s: %s" % (type(e).__name__, e), file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
