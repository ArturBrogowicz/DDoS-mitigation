"""Drives the deployed per-poll feed loop of control_plane.py (through tests/daemon_harness.py)
from per-poll flow tables, for the equivalence tests of the extractor. Not a test module."""
import socket
import struct
import types

import numpy as np

import daemon_harness as H


class FakeMap:
    """flow_map: the rows (flow key, flow record) the daemon reads at the next poll."""

    def __init__(self):
        self.rows = []

    def items(self):
        return list(self.rows)


class Identity:
    """The scaler: the windows are compared as the feature values themselves."""

    def transform(self, arr):
        return arr


def _raw_ip(value):
    """An address as the map holds it: network-order bytes read on a little-endian host."""
    return struct.unpack("=I", struct.pack(">I", value))[0]


def flow_row(key, raw):
    """(key, record) of one flow as BCC would hand it over."""
    src, dst, sport, dport = key[:4]
    fk = types.SimpleNamespace(src_ip=_raw_ip(src), dst_ip=_raw_ip(dst),
                               src_port=socket.htons(sport), dst_port=socket.htons(dport),
                               proto=6)
    return fk, types.SimpleNamespace(**raw._asdict())


def replay(tables, packets_per_poll=None, order=None):
    """Run the real l3_l4_telemetry_monitor for len(tables) polls, one per second of the fake
    clock. `tables[j]` is {flow key: Raw} for poll j (0-based); `packets_per_poll[j]` is
    {source ip text: IPv4 packets since the previous poll}, put into the fake telemetry map as
    the XDP program would have counted them; `order(key, raw)` sorts the rows of a poll (the map
    order is undefined; the extractor's rule is the default of the callers).
    Returns (windows, gc_polls, daemon): windows = [(poll number from 1, source text, array)]
    in the order the daemon queued them, gc_polls = the polls at which the daemon logged an
    idle eviction, and the daemon (to be closed by the caller)."""
    d = H.Daemon({"XDP_GRU": "1"})
    d.ns["np"] = np
    flow_map = FakeMap()
    d.ns["flow_map"] = flow_map
    d.ns["scaler"] = Identity()
    queue = d.ns["inference_queue"]
    windows = []
    marks = []

    def drain(tag):
        while not queue.empty():
            ip, arr = queue.get()
            windows.append((tag, ip, arr))

    def setup(k):
        drain(k - 1)
        marks.append(len(d.out.getvalue()))
        rows = list(tables[k - 1].items())
        if order:
            rows.sort(key=lambda kr: order(*kr))
        flow_map.rows = [flow_row(key, raw) for key, raw in rows]
        for ip, n in (packets_per_poll[k - 1] if packets_per_poll else {}).items():
            d.telemetry.add(ip, pkts=n)

    d.poll(len(tables), setup)
    drain(len(tables))
    marks.append(len(d.out.getvalue()))
    text = d.out.getvalue()
    gc_polls = [k + 1 for k in range(len(tables))
                if "[GC] Evicted" in text[marks[k]:marks[k + 1]]]
    return windows, gc_polls, d
