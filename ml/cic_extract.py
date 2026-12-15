#!/usr/bin/env python3
"""Offline rebuild of the deployed XDP flow telemetry from a packet capture.

The XDP program (xdp_ddos_filter.c) keeps one record per forward 5-tuple and the daemon
(control_plane.py) turns the records that grew since the previous poll into 8-feature
snapshots, appended per source address to a 15-deep buffer. This module rebuilds the records
and the snapshots from a classic pcap stream, with packet timestamps in place of the kernel
clock, so that a model fed by the sensor can be evaluated on captured traffic.

What is copied from the sensor (the line numbers are those of the pinned sources):

* the key is the forward 5-tuple (xdp_ddos_filter.c:26-32) and a record holds the first and
  last packet time, the largest gap, the forward packets, the L4 payload bytes taken from the
  IPv4 total length, the L4 header bytes, the largest payload and the window of the first
  packet seen, whatever it was (xdp_ddos_filter.c:33-42, :130-158);
* only IPv4 is parsed, an IHL below 5 is skipped, a TCP header beyond the captured bytes
  is ignored (xdp_ddos_filter.c:62-63, :66, :80-81, :94);
* records are never closed on FIN or RST and never evicted;
* only TCP records are polled, one snapshot per record whose packet count grew since the
  previous poll (control_plane.py:1346, :1360-1362);
* the 8 features are those of flow_features() (control_plane.py:339-358);
* per source address the last 15 snapshots form a sequence, a score slot opens at every append
  once the buffer is full, and a flag needs 3 consecutive scores above the threshold, a score
  at or below it resetting the count (control_plane.py:251, :1366-1373, :1094-1101);
* idle sources are evicted: at the start of every poll a source whose liveness time is more
  than 60 s before the poll loses its sequence buffer, its consecutive count and its per-flow
  growth record, so each of its flows is snapshotted again at that poll. The liveness time of a
  source is the time of the latest poll at which it had sent any IPv4 packet (past the IHL
  check) since the previous poll (control_plane.py:211, :430-467, :1175, :1289-1291). The
  extractor therefore needs every IPv4 packet towards the victim, not only TCP; only TCP flows
  produce snapshots. The eviction events are written next to the snapshots and the sequence
  builder applies them (a source's window epoch increases at an eviction).

What is not reproduced: the 262,144-entry LRU and the 2,000-flow cap per poll, the blacklist,
the flood suppression, the flow-age gate and the sequence purge. A UDP packet is counted but
no UDP record is kept: only TCP records are ever polled.

Replay rules: a poll at time T sees every packet stamped at or before T. In seconds mode the
polls are the whole Unix seconds from the first one after the capture's first packet to the
capture's last packet (packets after the last whole second are never reported), and a run
starts from an empty state (flow table, previous packet counts) and replays one capture.
Within one poll the snapshots are ordered by the flow's first packet time, then source port,
then destination port (the map's iteration order is undefined in the sensor).

Usage (the capture is read through tcpdump, so no filtered copy is written to disk):

    ml/cic_extract.py --capture CAP.pcap --victim 192.168.10.50 --out DIR
    tcpdump -r CAP.pcap -w - 'ip and dst host X' | ml/cic_extract.py --pcap - --out DIR

Output in DIR: snapshots.parquet (zstd), evictions.parquet, manifest.json and, with --poll-times
entries that carry guard windows, guard.parquet. Exit status: 0 complete, 1 error, 3 stopped by the free-space guard or, with --min-free-mem-gib,
by the free-memory guard (the manifest status tells which: stopped_free_space or stopped_low_memory).
"""
import argparse
import collections
import hashlib
import ipaddress
import json
import os
import platform
import shutil
import struct
import subprocess
import sys
import time

FORMAT_VERSION = 1

CLIENT_IDLE_TIMEOUT_S = 60.0      # control_plane.py:211
SEQ_LENGTH = 15                   # control_plane.py:251 (seq_length in feature_config_testbed.json)
CONSECUTIVE = 3                   # control_plane.py:105 GRU_CONSECUTIVE_THRESH
DEPLOYED_THETA = 0.95             # control_plane.py:104 PREDICTION_THRESHOLD

FEATURE_NAMES = ("Init_Win_bytes_forward", "Fwd IAT Total", "Fwd Header Length", "Fwd IAT Max",
                 "Fwd Packet Length Max", "Fwd IAT Mean", "Fwd Packets/s",
                 "Total Length of Fwd Packets")
RAW_FIELDS = ("first_seen_ns", "last_seen_ns", "iat_max_ns", "fwd_packets", "fwd_payload_bytes",
              "fwd_hdr_bytes", "fwd_pkt_len_max", "init_win")
KEY_FIELDS = ("src_ip", "dst_ip", "src_port", "dst_port", "proto")
IPPROTO_TCP = 6
IPPROTO_UDP = 17

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228
LINKTYPE_LINUX_SLL2 = 276
LINKTYPES = (LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_LINUX_SLL, LINKTYPE_IPV4,
             LINKTYPE_LINUX_SLL2)

SKIP_REASONS = ("truncated_l2", "non_ipv4", "truncated_ip", "ihl_below_5", "other_l4",
                "tcp_header_beyond_packet")
MAX_CAPLEN = 1 << 24
DEFAULT_MIN_FREE_GIB = 8.0
BYTES_PER_ROW_BOUND = 128         # upper bound of one uncompressed snapshot row, for the guard
_VLAN_TYPES = (0x8100, 0x88A8, 0x9100)
_INF = 1 << 200

# (byte order, nanoseconds per unit of the fraction field) by the 4 magic bytes
_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\xa1\xb2\xc3\xd4": (">", 1000),
    b"\x4d\x3c\xb2\xa1": ("<", 1), b"\xa1\xb2\x3c\x4d": (">", 1),
}

Raw = collections.namedtuple("Raw", RAW_FIELDS)
Snapshot = collections.namedtuple("Snapshot", ("poll_idx", "poll_ns") + KEY_FIELDS + ("raw",))
Window = collections.namedtuple("Window", "poll_idx poll_ns src_ip slot epoch X")


class PcapError(Exception):
    """The input is not a readable classic pcap stream."""


class FreeSpaceExhausted(Exception):
    """The output filesystem would fall below the free-space floor."""


class LowMemory(Exception):
    """MemAvailable fell below the free-memory floor (--min-free-mem-gib)."""


def mem_available_bytes(path="/proc/meminfo"):
    """MemAvailable in bytes, or None where the system does not report it."""
    try:
        with open(path, encoding="ascii") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


# --------------------------------------------------------------------------------------------
# features, sequences and the flag rule (the deployed arithmetic, copied)
# --------------------------------------------------------------------------------------------

def features(raw):
    """The 8 forward features in training order from a flow_feat-like record (attributes
    first_seen_ns ... init_win). The expressions are those of control_plane.flow_features
    (control_plane.py:339-358), so that the floats are bit-identical."""
    dur_ns = raw.last_seen_ns - raw.first_seen_ns
    pk = raw.fwd_packets
    dur_us = dur_ns / 1000.0
    return [
        float(raw.init_win),
        dur_us,
        float(raw.fwd_hdr_bytes),
        raw.iat_max_ns / 1000.0,
        float(raw.fwd_pkt_len_max),
        (dur_us / (pk - 1)) if pk > 1 else 0.0,
        (pk / (dur_ns / 1e9)) if dur_ns > 0 else 0.0,
        float(raw.fwd_payload_bytes),
    ]


def snapshot_order(s):
    """Order of the snapshots within one poll: flow first-packet time, source port,
    destination port (then the addresses, so that the order is total)."""
    return (s.raw.first_seen_ns, s.src_port, s.dst_port, s.src_ip, s.dst_ip)


def iter_windows(snapshots, seq_len=SEQ_LENGTH, evictions=None):
    """Per source address a deque of the last `seq_len` feature vectors. `snapshots` is an
    iterable of Snapshot in poll order; inside a poll they are appended in snapshot_order.
    Yields a Window at every append once the source's deque is full (the daemon scores every
    such append, control_plane.py:1366-1373); `slot` counts that source's score slots from 0
    and X is the (seq_len, 8) float64 array the scaler would receive.

    `evictions` maps a poll index to the sources evicted at the start of that poll (the
    extractor's idle eviction, MemorySink.evictions or read_evictions). An eviction empties the
    source's deque and restarts its slot count; `epoch` counts the source's evictions so far,
    and the consecutive-score count must restart when it changes (consecutive_counts)."""
    import numpy as np
    deques = {}
    slots = {}
    epochs = {}
    pending = sorted((idx, ip) for idx, ips in (evictions or {}).items() for ip in ips)
    npend = 0
    poll = None
    batch = []

    def drain(group, idx, t_ns):
        nonlocal npend
        while npend < len(pending) and pending[npend][0] <= idx:
            ip = pending[npend][1]
            npend += 1
            deques.pop(ip, None)
            slots.pop(ip, None)
            epochs[ip] = epochs.get(ip, 0) + 1
        for s in sorted(group, key=snapshot_order):
            dq = deques.get(s.src_ip)
            if dq is None:
                dq = deques[s.src_ip] = collections.deque(maxlen=seq_len)
            dq.append(features(s.raw))
            if len(dq) == seq_len:
                slot = slots.get(s.src_ip, 0)
                slots[s.src_ip] = slot + 1
                yield Window(idx, t_ns, s.src_ip, slot, epochs.get(s.src_ip, 0),
                             np.array(list(dq)))

    for s in snapshots:
        if poll is not None and s.poll_idx != poll:
            yield from drain(batch, poll, batch[0].poll_ns)
            batch = []
        poll = s.poll_idx
        batch.append(s)
    if batch:
        yield from drain(batch, poll, batch[0].poll_ns)


def consecutive_counts(scores, theta=DEPLOYED_THETA, epochs=None):
    """The consecutive-score count after each score of one source's stream: a score above
    theta adds one, a score at or below it resets the count to zero (control_plane.py:1094-1101,
    gru_violation_counts). With `epochs` (the Window.epoch of each score) the count also
    restarts when the epoch changes: an idle eviction drops the count (control_plane.py:442)."""
    counts = []
    count = 0
    last = None
    for i, p in enumerate(scores):
        if epochs is not None and epochs[i] != last:
            count = 0
            last = epochs[i]
        count = count + 1 if p > theta else 0
        counts.append(count)
    return counts


def consecutive_flags(scores, theta=DEPLOYED_THETA, k=CONSECUTIVE, epochs=None):
    """Strictly consecutive rule over one source's score stream: the source is flagged at
    every score where the count (consecutive_counts) has reached k. The deployed daemon bans
    at the first such score; the replay has no ban, so the flag stays on while the run of
    scores continues."""
    return [c >= k for c in consecutive_counts(scores, theta, epochs)]


# --------------------------------------------------------------------------------------------
# classic pcap
# --------------------------------------------------------------------------------------------

def _read_exact(fh, n):
    out = b""
    while len(out) < n:
        chunk = fh.read(n - len(out))
        if not chunk:
            break
        out += chunk
    return out


class PcapStream:
    """Iterates (timestamp in ns, frame bytes) over a classic pcap stream: microsecond or
    nanosecond magic, either byte order. A partial last record sets `truncated_tail`."""

    def __init__(self, fh, chunk=1 << 22):
        head = _read_exact(fh, 24)
        if len(head) < 24:
            raise PcapError("no pcap global header (%d bytes read)" % len(head))
        magic = bytes(head[:4])
        if magic in (b"\x0a\x0d\x0d\x0a",):
            raise PcapError("pcapng input is not supported; write classic pcap")
        if magic not in _MAGIC:
            raise PcapError("not a classic pcap stream (magic %s)" % magic.hex())
        self.byte_order, self.frac_ns = _MAGIC[magic]
        self.nano = self.frac_ns == 1
        _vmaj, _vmin, _zone, _sig, snaplen, network = struct.unpack(self.byte_order + "HHiIII",
                                                                    head[4:])
        self.snaplen = snaplen
        self.linktype = network & 0x0FFFFFFF
        if self.linktype not in LINKTYPES:
            raise PcapError("unsupported link type %d" % self.linktype)
        self.truncated_tail = False
        self.caplen_below_origlen = 0     # records cut by the capture's snap length
        self._fh = fh
        self._chunk = chunk

    def __iter__(self):
        unpack = struct.Struct(self.byte_order + "IIII").unpack_from
        frac_ns = self.frac_ns
        buf = bytearray()
        pos = 0
        eof = False
        read = self._fh.read
        while True:
            avail = len(buf) - pos
            if avail >= 16:
                sec, frac, caplen, orig = unpack(buf, pos)
                if caplen > MAX_CAPLEN:
                    raise PcapError("record of %d bytes: stream out of step" % caplen)
                end = pos + 16 + caplen
                if end <= len(buf):
                    if caplen < orig:
                        self.caplen_below_origlen += 1
                    yield sec * 1000000000 + frac * frac_ns, buf[pos + 16:end]
                    pos = end
                    continue
            if eof:
                if avail:
                    self.truncated_tail = True
                return
            if pos:
                del buf[:pos]
                pos = 0
            chunk = read(self._chunk)
            if chunk:
                buf += chunk
            else:
                eof = True


def _l3_offset(linktype, data, dlen):
    """Offset of the IPv4 header, or -1 (frame shorter than its link header) or -2 (not
    IPv4). The sensor reads an Ethernet header and an IPv4 ethertype only
    (xdp_ddos_filter.c:59-63); 802.1Q and 802.1ad tags are stepped over here."""
    if linktype == LINKTYPE_ETHERNET:
        if dlen < 14:
            return -1
        et = (data[12] << 8) | data[13]
        off = 14
        while et in _VLAN_TYPES:
            if dlen < off + 4:
                return -1
            et = (data[off + 2] << 8) | data[off + 3]
            off += 4
        return off if et == 0x0800 else -2
    if linktype == LINKTYPE_LINUX_SLL:
        if dlen < 16:
            return -1
        return 16 if ((data[14] << 8) | data[15]) == 0x0800 else -2
    if linktype == LINKTYPE_LINUX_SLL2:
        if dlen < 20:
            return -1
        return 20 if ((data[0] << 8) | data[1]) == 0x0800 else -2
    if dlen < 1:                                  # raw IP: no link header
        return -1
    return 0 if (data[0] >> 4) == 4 else -2


# --------------------------------------------------------------------------------------------
# polls
# --------------------------------------------------------------------------------------------

class PollPlan:
    """When the polls fall. `PollPlan.seconds(step_s)`: every `step_s` whole seconds of
    capture time (multiples of the step on the Unix clock), from the first multiple after the
    first packet to the last multiple at or before the last packet. `PollPlan.times(entries)`:
    explicit poll times in ns on the capture clock, all fired even when they lie before the
    first or after the last packet; an entry is an int or a triple
    (t_ns, guard_before_ns, guard_after_ns): the flows with a packet stamped in
    [t - before, t + after] are recorded as `near` that poll (guard windows)."""

    def __init__(self, step_ns=None, times=None, before=None, after=None):
        self.step_ns = step_ns
        self.times_ns = times
        self.before = before
        self.after = after
        self.guarded = bool(times) and any(b or a for b, a in zip(before, after))

    @classmethod
    def seconds(cls, step_s=1):
        step = int(step_s) * 1000000000
        if step <= 0:
            raise ValueError("the poll step must be at least 1 s")
        return cls(step_ns=step)

    @classmethod
    def times(cls, entries):
        times, before, after = [], [], []
        for e in entries:
            if isinstance(e, (tuple, list)):
                t, b, a = int(e[0]), int(e[1]), int(e[2])
            elif isinstance(e, dict):
                t = int(e["t_ns"])
                b, a = int(e.get("guard_before_ns", 0)), int(e.get("guard_after_ns", 0))
            else:
                t, b, a = int(e), 0, 0
            if b < 0 or a < 0:
                raise ValueError("a guard window cannot be negative")
            times.append(t)
            before.append(b)
            after.append(a)
        if any(y < x for x, y in zip(times, times[1:])):
            raise ValueError("poll times must not decrease")
        starts = [t - b for t, b in zip(times, before)]
        if any(y < x for x, y in zip(starts, starts[1:])):
            raise ValueError("guard window starts must not decrease")
        return cls(times=times, before=before, after=after)

    def describe(self):
        if self.step_ns is not None:
            return {"mode": "seconds", "step_s": self.step_ns // 1000000000}
        return {"mode": "times", "polls": len(self.times_ns), "guarded": self.guarded}


# --------------------------------------------------------------------------------------------
# sinks
# --------------------------------------------------------------------------------------------

class MemorySink:
    """Keeps everything in memory (tests and the equivalence comparison)."""

    def __init__(self):
        self.polls = []                  # [(idx, t_ns, [(key, raw), ...])]
        self.snapshots = {}              # (idx, key) -> raw
        self.guard_sets = {}             # idx -> set of keys
        self.evictions = {}              # idx -> [src_ip, ...] evicted at the start of that poll
        self.tables = {}                 # idx -> {key: Raw}, for the polls asked with table_polls

    def eviction(self, idx, t_ns, ips):
        self.evictions[idx] = list(ips)

    def table(self, idx, t_ns, table):
        self.tables[idx] = table

    def poll(self, idx, t_ns, snaps):
        self.polls.append((idx, t_ns, snaps))
        for key, raw in snaps:
            self.snapshots[(idx, key)] = raw

    def guard(self, idx, t_ns, keys):
        self.guard_sets[idx] = set(keys)

    def check_space(self):
        pass

    def close(self):
        pass


_SNAPSHOT_COLUMNS = (("poll_idx", "int64"), ("poll_ns", "int64"), ("src_ip", "uint32"),
                     ("dst_ip", "uint32"), ("src_port", "uint16"), ("dst_port", "uint16"),
                     ("proto", "uint8"), ("first_seen_ns", "int64"), ("last_seen_ns", "int64"),
                     ("iat_max_ns", "int64"), ("fwd_packets", "int64"),
                     ("fwd_payload_bytes", "int64"), ("fwd_hdr_bytes", "int64"),
                     ("fwd_pkt_len_max", "int64"), ("init_win", "int64"))
_GUARD_COLUMNS = _SNAPSHOT_COLUMNS[:7]


class _ParquetFile:
    """One zstd Parquet file written in row groups; the free-space floor is checked before
    every write and the file is only renamed to its final name when closed."""

    def __init__(self, path, columns, min_free_bytes, rows_per_group):
        import pyarrow as pa
        import pyarrow.parquet as pq
        self._pa = pa
        self.path = path
        self.columns = columns
        self.min_free = min_free_bytes
        self.rows_per_group = rows_per_group
        self.schema = pa.schema([(n, getattr(pa, t)()) for n, t in columns])
        self.writer = pq.ParquetWriter(path + ".partial", self.schema, compression="zstd")
        self.cols = [[] for _ in columns]
        self.rows = 0                    # rows written
        self.buffered_rows = 0
        self.last_poll_written = None
        self._last_buffered = None

    def add_row(self, row, poll_idx):
        for col, v in zip(self.cols, row):
            col.append(v)
        self.buffered_rows += 1
        self._last_buffered = poll_idx

    def end_of_poll(self):
        if self.buffered_rows >= self.rows_per_group:
            self.flush()

    def check_space(self, extra_rows=0):
        free = shutil.disk_usage(os.path.dirname(self.path) or ".").free
        need = (self.buffered_rows + extra_rows) * BYTES_PER_ROW_BOUND
        if free - need < self.min_free:
            raise FreeSpaceExhausted("free space %d bytes, floor %d bytes, next write up to %d"
                                     % (free, self.min_free, need))

    def flush(self, check=True):
        if not self.buffered_rows:
            return
        if check:
            self.check_space()
        pa = self._pa
        arrays = [pa.array(col, type=getattr(pa, t)()) for col, (_n, t) in
                  zip(self.cols, self.columns)]
        self.writer.write_table(pa.Table.from_arrays(arrays, schema=self.schema))
        self.rows += self.buffered_rows
        self.last_poll_written = self._last_buffered
        self.cols = [[] for _ in self.columns]
        self.buffered_rows = 0

    def close(self):
        self.writer.close()
        os.replace(self.path + ".partial", self.path)


_EVICTION_COLUMNS = _SNAPSHOT_COLUMNS[:3]


class ParquetSink:
    """Writes snapshots.parquet and evictions.parquet (and guard.parquet when guard windows
    are given) under `out`. The eviction rows are flushed with the snapshot rows that follow
    them, so a run stopped by the free-space floor never keeps a snapshot without the eviction
    that precedes it."""

    def __init__(self, out, min_free_bytes=0, rows_per_group=250000, guard=False):
        self.out = out
        self.snapshots = _ParquetFile(os.path.join(out, "snapshots.parquet"), _SNAPSHOT_COLUMNS,
                                      min_free_bytes, rows_per_group)
        self.evictions = _ParquetFile(os.path.join(out, "evictions.parquet"), _EVICTION_COLUMNS,
                                      min_free_bytes, rows_per_group)
        self.guards = (_ParquetFile(os.path.join(out, "guard.parquet"), _GUARD_COLUMNS,
                                    min_free_bytes, rows_per_group) if guard else None)
        self.polls_with_snapshots = 0
        self.snapshot_rows = 0
        self.dropped_rows = 0

    def poll(self, idx, t_ns, snaps):
        f = self.snapshots
        for key, raw in snaps:
            f.add_row((idx, t_ns) + key + tuple(raw), idx)
        if snaps:
            self.polls_with_snapshots += 1
            self.snapshot_rows += len(snaps)
        if f.buffered_rows >= f.rows_per_group:
            self._flush_snapshots()

    def eviction(self, idx, t_ns, ips):
        for ip in sorted(ips):
            self.evictions.add_row((idx, t_ns, ip), idx)

    def table(self, idx, t_ns, table):
        pass

    def guard(self, idx, t_ns, keys):
        g = self.guards
        for key in sorted(keys):
            g.add_row((idx, t_ns) + key, idx)
        g.end_of_poll()

    def _flush_snapshots(self):
        self.snapshots.check_space(extra_rows=self.evictions.buffered_rows)
        self.evictions.flush(check=False)
        self.snapshots.flush(check=False)

    def check_space(self):
        self.snapshots.check_space(extra_rows=self.evictions.buffered_rows)

    def close(self, complete=True):
        """Flush what fits and finish the files. When the floor stops the run, the buffered
        rows are dropped, so that the files end at a poll boundary."""
        files = [f for f in (self.snapshots, self.evictions, self.guards) if f is not None]
        if complete:
            self._flush_snapshots()
            if self.guards is not None:
                self.guards.flush()
        else:
            for f in files:
                self.dropped_rows += f.buffered_rows if f is self.snapshots else 0
        for f in files:
            f.close()


# --------------------------------------------------------------------------------------------
# the extractor
# --------------------------------------------------------------------------------------------

class Extractor:
    """Per-flow state and polls over one pcap stream. `sink` receives, for every poll that has
    snapshots, sink.poll(idx, t_ns, [(key, raw), ...]) in snapshot order, with key =
    (src_ip, dst_ip, src_port, dst_port, proto) and raw the 8 counters in RAW_FIELDS order;
    sink.eviction(idx, t_ns, [src_ip, ...]) for the sources evicted at the start of a poll;
    and, with guard windows, sink.guard(idx, t_ns, keys).

    `evict_idle=False` turns the idle eviction off (the equivalence comparison, whose map-side
    rule has none: eviction changes which snapshots are emitted, never the counters).
    `table_polls` is a set of poll indices at which sink.table(idx, t_ns, {key: Raw}) receives
    the whole flow table.

    `transform` is an optional probe hook, off by default (None: the counters are exactly
    those of the sensor). When given, it is called for every tracked TCP packet as
    transform(payload, hdr) -> (payload, hdr), with the packet's L4 payload bytes and TCP header
    bytes as the sensor computes them, and the returned pair is what the counters accumulate.
    It changes neither which packets are tracked nor the polls, the liveness or the growth rule.

    `min_free_mem_bytes` (0: off) stops the run with LowMemory when MemAvailable is below it at
    one of the periodic checks (the same ones as the free-space guard)."""

    def __init__(self, plan, sink, evict_idle=True, table_polls=None, transform=None,
                 min_free_mem_bytes=0):
        self.plan = plan
        self.sink = sink
        self.evict_idle = evict_idle
        self.transform = transform
        self.min_free_mem_bytes = min_free_mem_bytes
        self.table_polls = set(table_polls or ())
        self.flows = {}                  # (src_ip, dst_ip, sport, dport) -> state list
        self.by_src = {}                 # src_ip -> [flow keys]
        self.last_seen = {}              # src_ip -> time of its latest live poll (ns)
        self._live = set()               # sources with an IPv4 packet since the last poll
        self.dirty = set()
        self.prev_pk = {}                # (src_ip, sport, dport) -> packets at the last emit
        self.skipped = dict.fromkeys(SKIP_REASONS, 0)
        self.info = {"udp_packets": 0, "vlan_tagged": 0, "reordered_clamped": 0,
                     "caplen_below_origlen": 0}
        self.counts = {"packets_read": 0, "tcp_packets_tracked": 0, "polls_fired": 0,
                       "snapshots": 0, "first_ts_ns": None, "last_ts_ns": None,
                       "first_poll_ns": None, "last_poll_ns": None, "grid_polls": 0,
                       "evicted_sources": 0}
        self.finished = False
        self._used = False
        self._clock = 0
        self._poll0 = None
        if plan.step_ns is not None:
            self._next_poll = -1          # set by the first packet
        else:
            self._i = 0
            self._next_poll = plan.times_ns[0] if plan.times_ns else _INF
        if plan.guarded:
            self._glo = 0
            self._near = {}
            self._starts = [t - b for t, b in zip(plan.times_ns, plan.before)]
            self._ends = [t + a for t, a in zip(plan.times_ns, plan.after)]

    # ---- polls -------------------------------------------------------------------------

    def _evict(self, idx, t_ns):
        """The start of a poll, as evict_idle_clients (control_plane.py:430-467): a source whose
        liveness time is more than CLIENT_IDLE_TIMEOUT before this poll loses its growth
        record (its sequence buffer and count are reset by the sequence builder) and all of
        its flows are candidates again. Returns those flows."""
        limit = int(CLIENT_IDLE_TIMEOUT_S * 1e9)
        stale = [ip for ip, ts in self.last_seen.items() if t_ns - ts > limit]
        again = set()
        for ip in stale:
            del self.last_seen[ip]
            for key in self.by_src.get(ip, ()):
                self.prev_pk.pop((key[0], key[2], key[3]), None)
                again.add(key)
        # evict_idle_clients also deletes the source's telemetry key (control_plane.py:455-458):
        # the packets of the interval that ends at this poll, already counted in that key, are
        # lost before the telemetry is read, so they do not make the source live at this poll.
        self._live.difference_update(stale)
        if stale:
            self.counts["evicted_sources"] += len(stale)
            self.sink.eviction(idx, t_ns, sorted(stale))
        return again

    def _fire(self, idx, t_ns):
        flows = self.flows
        prev = self.prev_pk
        snaps = []
        if self.evict_idle:
            self.dirty |= self._evict(idx, t_ns)
            # liveness of this poll's interval (control_plane.py:1289-1291), after the eviction
            for ip in self._live:
                self.last_seen[ip] = t_ns
        self._live.clear()
        for key in self.dirty:
            st = flows[key]
            fid = (key[0], key[2], key[3])             # the daemon's flow_id, control_plane.py:1359
            pk = st[3]
            if prev.get(fid, 0) >= pk:
                continue
            prev[fid] = pk
            snaps.append((key, st))
        self.dirty.clear()
        self.counts["polls_fired"] += 1
        if idx in self.table_polls:
            self.sink.table(idx, t_ns, {(k[0], k[1], k[2], k[3], IPPROTO_TCP): Raw(*st)
                                        for k, st in flows.items()})
        if not snaps:
            return
        snaps.sort(key=lambda ks: (ks[1][0], ks[0][2], ks[0][3], ks[0][0], ks[0][1]))
        out = [((k[0], k[1], k[2], k[3], IPPROTO_TCP), Raw(*st)) for k, st in snaps]
        self.counts["snapshots"] += len(out)
        self.sink.poll(idx, t_ns, out)

    def _due_seconds(self, ts):
        """Fire every grid poll before this packet: a poll at T has seen the packets stamped
        at or before T, so it fires when a packet stamped after T arrives."""
        step = self.plan.step_ns
        if self._poll0 is None:                        # the first packet: the grid starts
            self._poll0 = self._next_poll = (ts // step + 1) * step
            return
        while ts > self._next_poll:
            t = self._next_poll
            self._fire((t - self._poll0) // step, t)
            self._next_poll = t + step
            if ts > self._next_poll:
                # idle gap: no packet since this poll, so nothing can grow; skip to the first
                # multiple of the step at or after ts, but stop at the first poll at which an
                # idle source falls due for eviction
                nxt = -(-ts // step) * step
                if self.evict_idle and self.last_seen:
                    limit = int(CLIENT_IDLE_TIMEOUT_S * 1e9)
                    due_at = ((min(self.last_seen.values()) + limit) // step + 1) * step
                    nxt = min(nxt, max(due_at, self._next_poll))
                self._next_poll = nxt

    def _due_times(self, ts):
        times = self.plan.times_ns
        n = len(times)
        while self._i < n and ts > times[self._i]:
            self._fire(self._i, times[self._i])
            self._i += 1
        self._next_poll = times[self._i] if self._i < n else _INF

    def _close_guard(self, j):
        keys = self._near.pop(j, None)
        if keys:
            self.sink.guard(j, self.plan.times_ns[j], keys)

    def _mark(self, ts, key):
        j = self._glo
        n = len(self._starts)
        while j < n:
            if self._starts[j] > ts:
                break
            if ts > self._ends[j]:
                if j == self._glo:
                    self._close_guard(j)
                    self._glo += 1
            else:
                near = self._near.get(j)
                if near is None:
                    near = self._near[j] = set()
                near.add((key[0], key[1], key[2], key[3], IPPROTO_TCP))
            j += 1

    def finish(self):
        """The packets are exhausted. Seconds mode: the polls up to the last packet's whole
        second are fired (a poll exactly at the last packet's stamp has seen it); the final
        partial second is not reported. Times mode: every remaining poll fires. Closes the
        guard windows."""
        if self.finished:
            return
        self.finished = True
        if self.plan.step_ns is not None:
            step = self.plan.step_ns
            if self._poll0 is not None:
                last = self._clock // step * step
                if last >= self._poll0:
                    self.counts["first_poll_ns"] = self._poll0
                    self.counts["last_poll_ns"] = last
                    self.counts["grid_polls"] = (last - self._poll0) // step + 1
                while self._next_poll <= self._clock:
                    t = self._next_poll
                    self._fire((t - self._poll0) // step, t)
                    self._next_poll = t + step
        else:
            times = self.plan.times_ns
            while self._i < len(times):
                self._fire(self._i, times[self._i])
                self._i += 1
        if self.plan.guarded:
            for j in range(self._glo, len(self._starts)):
                self._close_guard(j)
            self._glo = len(self._starts)

    # ---- packets -----------------------------------------------------------------------

    def run(self, stream, space_check_every=1 << 20):
        """Consume a PcapStream, then finish(). Returns normally, or raises
        FreeSpaceExhausted when the sink stops the run (or LowMemory, see min_free_mem_bytes). An Extractor replays one capture from
        an empty state: a second call is refused."""
        if self._used:
            raise RuntimeError("an Extractor replays one capture; make a new one")
        self._used = True
        linktype = stream.linktype
        unpack_ip = struct.Struct(">BBHHHBBHII").unpack_from
        unpack_tcp = struct.Struct(">HHIIBBH").unpack_from
        flows = self.flows
        dirty = self.dirty
        skipped = self.skipped
        info = self.info
        guarded = self.plan.guarded
        live_add = self._live.add
        transform = self.transform
        mem_floor = self.min_free_mem_bytes
        due = self._due_seconds if self.plan.step_ns is not None else self._due_times
        clock = self._clock
        n_read = tracked = udp = vlan = reordered = 0
        first_ts = self.counts["first_ts_ns"]
        try:
            for ts, data in stream:
                n_read += 1
                if ts < clock:                  # the kernel clock never goes back
                    ts = clock
                    reordered += 1
                else:
                    clock = ts
                if first_ts is None:
                    first_ts = ts
                if ts > self._next_poll:
                    due(ts)
                if not n_read & (space_check_every - 1):
                    self.sink.check_space()
                    if mem_floor:
                        avail = mem_available_bytes()
                        if avail is not None and avail < mem_floor:
                            raise LowMemory("MemAvailable %d bytes, floor %d bytes"
                                            % (avail, mem_floor))
                dlen = len(data)
                off = _l3_offset(linktype, data, dlen)
                if off < 0:
                    skipped["truncated_l2" if off == -1 else "non_ipv4"] += 1
                    continue
                if off > 14 and linktype == LINKTYPE_ETHERNET:
                    vlan += 1
                if dlen - off < 20:                          # ip + 1 > data_end
                    skipped["truncated_ip"] += 1
                    continue
                ver_ihl, _tos, tot_len, _id, _frag, _ttl, proto, _ck, src, dst = \
                    unpack_ip(data, off)
                ihl = ver_ihl & 15
                if ihl < 5:
                    skipped["ihl_below_5"] += 1
                    continue
                live_add(src)                       # telemetry_map counts every such packet
                if proto != IPPROTO_TCP:
                    if proto == IPPROTO_UDP:
                        udp += 1
                    else:
                        skipped["other_l4"] += 1
                    continue
                ihl_bytes = ihl * 4
                l4 = off + ihl_bytes
                if dlen < l4 + 20:                           # tcp + 1 > data_end
                    skipped["tcp_header_beyond_packet"] += 1
                    continue
                sport, dport, _seq, _ack, doff_b, _flags, win = unpack_tcp(data, l4)
                hdr = (doff_b >> 4) * 4
                payload = tot_len - ihl_bytes - hdr if tot_len > ihl_bytes + hdr else 0
                if transform is not None:
                    payload, hdr = transform(payload, hdr)
                key = (src, dst, sport, dport)
                st = flows.get(key)
                if st is None:
                    flows[key] = [ts, ts, 0, 1, payload, hdr, payload, win]
                    by_src = self.by_src.get(src)
                    if by_src is None:
                        self.by_src[src] = [key]
                    else:
                        by_src.append(key)
                else:
                    gap = ts - st[1]
                    if gap > st[2]:
                        st[2] = gap
                    st[1] = ts
                    st[3] += 1
                    st[4] += payload
                    st[5] += hdr
                    if payload > st[6]:
                        st[6] = payload
                dirty.add(key)
                tracked += 1
                if guarded:
                    self._mark(ts, key)
            self._clock = clock
            self.finish()
        finally:
            self._clock = clock
            c = self.counts
            c["packets_read"] += n_read
            c["tcp_packets_tracked"] += tracked
            c["first_ts_ns"] = first_ts
            c["last_ts_ns"] = clock if n_read else c["last_ts_ns"]
            info["caplen_below_origlen"] = (info.get("caplen_below_origlen", 0) +
                                            stream.caplen_below_origlen)
            info["udp_packets"] += udp
            info["vlan_tagged"] += vlan
            info["reordered_clamped"] += reordered

    def stats(self):
        out = dict(self.counts)
        out["flows"] = len(self.flows)
        return out


# --------------------------------------------------------------------------------------------
# reading the output back
# --------------------------------------------------------------------------------------------

def iter_snapshots(path, batch_rows=100000):
    """Snapshots of a snapshots.parquet file, in the order they were written."""
    import pyarrow.parquet as pq
    pf = pq.ParquetFile(path)
    names = [n for n, _t in _SNAPSHOT_COLUMNS]
    for batch in pf.iter_batches(batch_size=batch_rows):
        cols = [batch.column(n).to_pylist() for n in names]
        for row in zip(*cols):
            yield Snapshot(row[0], row[1], row[2], row[3], row[4], row[5], row[6],
                           Raw(*row[7:]))


def read_evictions(path):
    """{poll index: [source addresses]} from an evictions.parquet file, for iter_windows."""
    import pyarrow.parquet as pq
    out = {}
    t = pq.read_table(path).to_pydict()
    for idx, ip in zip(t["poll_idx"], t["src_ip"]):
        out.setdefault(idx, []).append(ip)
    return out


def ip_to_str(value):
    return str(ipaddress.IPv4Address(value))


# --------------------------------------------------------------------------------------------
# command line
# --------------------------------------------------------------------------------------------

def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="Rebuild the XDP flow telemetry snapshots from a classic pcap stream.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--capture", metavar="PCAP",
                     help="a capture file, read through 'tcpdump -r PCAP -w - FILTER' (needs --victim "
                          "or --filter)")
    src.add_argument("--pcap", metavar="PCAP|-",
                     help="an already filtered classic pcap file, or - for standard input")
    p.add_argument("--victim", help="the protected server's IPv4 address (default filter: "
                                    "'ip and dst host VICTIM')")
    p.add_argument("--filter", help="the tcpdump filter expression; with --pcap it is only "
                                    "recorded in the manifest, as applied upstream")
    p.add_argument("--tcpdump", default="tcpdump", help="the tcpdump executable")
    p.add_argument("--out", required=True, metavar="DIR", help="output directory (created)")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--poll-seconds", type=int, default=1, metavar="N",
                      help="polls at every N whole seconds of capture time (default 1)")
    mode.add_argument("--poll-times", metavar="JSON",
                      help="a JSON list of poll times in ns on the capture clock; an item is a "
                           "number or {t_ns, guard_before_ns, guard_after_ns}")
    p.add_argument("--min-free-gib", type=float, default=DEFAULT_MIN_FREE_GIB,
                   help="stop cleanly before the output filesystem's free space falls below this "
                        "(default %(default)s; 0 disables)")
    p.add_argument("--min-free-mem-gib", type=float, default=0.0,
                   help="stop cleanly, with the status stopped_low_memory, when MemAvailable "
                        "falls below this (default 0: off), so that several days can be "
                        "extracted at the same time")
    p.add_argument("--sha256", action="store_true", help="record the sha256 of the input file")
    p.add_argument("--rows-per-group", type=int, default=250000, help=argparse.SUPPRESS)
    args = p.parse_args(argv)
    if args.capture and not (args.victim or args.filter):
        p.error("--capture needs --victim or --filter")
    if args.victim:
        try:
            ipaddress.IPv4Address(args.victim)
        except ValueError:
            p.error("--victim is not an IPv4 address: %r" % args.victim)
    if args.poll_seconds < 1:
        p.error("--poll-seconds must be at least 1")
    if args.min_free_gib < 0:
        p.error("--min-free-gib cannot be negative")
    if args.min_free_mem_gib < 0:
        p.error("--min-free-mem-gib cannot be negative")
    return args


def default_filter(victim):
    """Every IPv4 packet towards the victim: the idle eviction needs the liveness of all
    sources, whatever the protocol; only TCP flows produce snapshots."""
    return "ip and dst host %s" % victim


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 22), b""):
            h.update(chunk)
    return h.hexdigest()


def _tcpdump_info(exe):
    """(version line, whether --nano is offered); (None, False) when tcpdump does not run."""
    try:
        ver = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=20)
        hlp = subprocess.run([exe, "--help"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None, False
    first = (ver.stdout + ver.stderr).strip().splitlines()
    return (first[0] if first else None), "--nano" in (hlp.stdout + hlp.stderr)


def _versions():
    out = {"python": platform.python_version()}
    for mod in ("pyarrow", "numpy"):
        try:
            out[mod] = __import__(mod).__version__
        except ImportError:
            out[mod] = None
    return out


def _load_plan(args):
    if args.poll_times:
        with open(args.poll_times, encoding="utf-8") as fh:
            return PollPlan.times(json.load(fh))
    return PollPlan.seconds(args.poll_seconds)


def _file_record(path):
    return {"name": os.path.basename(path), "bytes": os.path.getsize(path),
            "sha256": _sha256_file(path)}


def main(argv=None, transform=None, probe=None):
    """`transform` is the packet hook of Extractor and `probe` its name, recorded in the manifest
    (ml/cic_windows.py extract-size passes them); both are off by default and then the outputs
    are those of a run without them."""
    args = parse_args(argv)
    started = time.time()
    out = os.path.abspath(args.out)
    os.makedirs(out, exist_ok=True)
    min_free = int(args.min_free_gib * (1 << 30))
    min_mem = int(args.min_free_mem_gib * (1 << 30))
    manifest = {
        "format_version": FORMAT_VERSION,
        "tool": {"file": os.path.basename(__file__),
                 "sha256": _sha256_file(os.path.abspath(__file__)),
                 "versions": _versions()},
        "argv": list(sys.argv[1:] if argv is None else argv),
        "input": {}, "filter": None, "tcpdump": None, "polls": None,
        "min_free_gib": args.min_free_gib, "status": "error",
    }
    if probe is not None:
        manifest["probe"] = probe
    flt = args.filter or (default_filter(args.victim) if args.victim else None)
    manifest["filter"] = flt
    path = args.capture or args.pcap
    manifest["input"] = {"path": None if path == "-" else os.path.abspath(path),
                         "stdin": path == "-"}
    rc = 1
    proc = None
    sink = None
    ext = None
    stderr_path = os.path.join(out, "tcpdump.stderr.txt")
    try:
        plan = _load_plan(args)
        manifest["polls"] = plan.describe()
        if path != "-":
            manifest["input"]["bytes"] = os.path.getsize(path)
            if args.sha256:
                manifest["input"]["sha256"] = _sha256_file(path)
        free0 = shutil.disk_usage(out).free
        manifest["free_bytes_at_start"] = free0
        if free0 < min_free:
            manifest["status"] = "stopped_free_space"
            manifest["stop_reason"] = "free space %d bytes is below the floor at start" % free0
            rc = 3
            return rc
        if min_mem:
            manifest["min_free_mem_gib"] = args.min_free_mem_gib
            avail0 = mem_available_bytes()
            if avail0 is not None and avail0 < min_mem:
                manifest["status"] = "stopped_low_memory"
                manifest["stop_reason"] = "MemAvailable %d bytes is below the floor at start" % avail0
                rc = 3
                return rc
        sink = ParquetSink(out, min_free, args.rows_per_group, guard=plan.guarded)
        if args.capture:
            version, nano = _tcpdump_info(args.tcpdump)
            argv_td = [args.tcpdump, "-r", args.capture] + (["--nano"] if nano else []) + \
                      ["-w", "-", flt]
            manifest["tcpdump"] = {"version": version, "argv": argv_td, "nano": nano}
            err = open(stderr_path, "wb")
            try:
                proc = subprocess.Popen(argv_td, stdout=subprocess.PIPE, stderr=err,
                                        bufsize=1 << 20)
            finally:
                err.close()
            fh = proc.stdout
        elif path == "-":
            fh = sys.stdin.buffer
        else:
            fh = open(path, "rb")
        stream = PcapStream(fh)
        manifest["pcap"] = {"linktype": stream.linktype, "nano": stream.nano,
                            "byte_order": "little" if stream.byte_order == "<" else "big",
                            "snaplen": stream.snaplen}
        ext = Extractor(plan, sink, min_free_mem_bytes=min_mem, transform=transform)
        stopped = None
        stop_status = "stopped_free_space"
        try:
            ext.run(stream)
        except FreeSpaceExhausted as e:
            stopped = str(e)
        except LowMemory as e:
            stopped = str(e)
            stop_status = "stopped_low_memory"
        if stopped is None:
            sink.close(complete=True)
            manifest["status"] = "complete"
            rc = 0
        else:
            sink.close(complete=False)
            manifest["status"] = stop_status
            manifest["stop_reason"] = stopped
            manifest["last_poll_written"] = sink.snapshots.last_poll_written
            manifest["rows_dropped_unflushed"] = sink.dropped_rows
            rc = 3
        manifest["truncated_tail"] = stream.truncated_tail
        if proc is not None:
            proc.stdout.close()
            try:
                manifest["tcpdump"]["returncode"] = proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                proc.kill()
                manifest["tcpdump"]["returncode"] = proc.wait()
                manifest["tcpdump"]["killed"] = True
            manifest["tcpdump"]["stopped_by_extractor"] = stopped is not None
            try:
                with open(stderr_path, encoding="utf-8", errors="replace") as fh2:
                    manifest["tcpdump"]["stderr_tail"] = fh2.read()[-2000:]
            except OSError:
                pass
            proc = None
            if stopped is None and manifest["tcpdump"]["returncode"] != 0:
                manifest["status"] = "tcpdump_error"
                rc = 1
        elif path != "-":
            fh.close()
        manifest["counts"] = ext.stats()
        manifest["counts"]["polls_with_snapshots"] = sink.polls_with_snapshots
        manifest["counts"]["snapshot_rows"] = sink.snapshots.rows
        manifest["skipped"] = dict(ext.skipped)
        manifest["skipped_total"] = sum(ext.skipped.values())
        manifest["info"] = dict(ext.info)
        manifest["idle_eviction"] = {"enabled": ext.evict_idle,
                                     "timeout_s": CLIENT_IDLE_TIMEOUT_S,
                                     "evicted_sources": ext.counts["evicted_sources"]}
        manifest["outputs"] = [_file_record(f.path) for f in
                               (sink.snapshots, sink.evictions, sink.guards)
                               if f is not None and os.path.exists(f.path)]
        manifest["free_bytes_at_end"] = shutil.disk_usage(out).free
    except (PcapError, OSError, ValueError, FileNotFoundError) as e:
        manifest["status"] = "error"
        manifest["error"] = "%s: %s" % (type(e).__name__, e)
        rc = 1
        if sink is not None:
            try:
                sink.close(complete=False)
            except Exception:
                pass
        if proc is not None:
            proc.kill()
            manifest.setdefault("tcpdump", {})["returncode"] = proc.wait()
    finally:
        manifest["seconds"] = round(time.time() - started, 3)
        with open(os.path.join(out, "manifest.json"), "w", encoding="utf-8") as fh3:
            json.dump(manifest, fh3, indent=2, sort_keys=True)
            fh3.write("\n")
    return rc


if __name__ == "__main__":
    sys.exit(main())
