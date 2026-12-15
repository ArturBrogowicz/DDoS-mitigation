#!/usr/bin/env python3
"""Equivalence check of the offline extractor against the sensor (the output of
ml/cic_g3_capture.py).

The extractor (ml/cic_extract.py) is run in explicit-poll mode on server.pcap, at the realtime
stamps at which the capture script read flow_map, and its snapshots are compared with the map's
own records of the same polls.

* Only TCP flows are compared. For each poll the pairs are the flows whose packet count grew
  since the previous poll on either side (the daemon's rule, control_plane.py:1360-1362), so
  that the rule itself is tested as well as the counters.
* A (flow, poll) pair is excluded when a packet of that flow is stamped within the guard (50 ms)
  of the read, that is of [read start, read end]: the read and the packet may order differently
  by a few microseconds. A pair that appears on one side only is also excluded when the flow was
  within the guard at the previous poll (a boundary packet is then reported one poll later).
* Integer fields (packets, payload bytes, header bytes, largest payload, initial window) must be
  equal. Time-derived values (first and last packet time mapped to the map's clock through the
  realtime/monotonic pair of the poll, the largest gap, the duration, and the IAT mean in
  microseconds) must agree within 1 ms.
* Fwd Packets/s is recomputed from each side's duration and packet count (the deployed formula,
  features()[6]). The rule (rate_agrees): when the packet counts are equal and the durations
  differ by at most the 1 ms tolerance, the rate of each side must be a rate that the other
  side's duration allows within that tolerance, that is lie between packets / (duration + 1 ms)
  and packets / (duration - 1 ms) (unbounded above when the duration is within 1 ms of zero, and
  0 allowed exactly then, as the deployed formula gives 0 for a zero duration). Pairs whose
  durations or packet counts disagree are reported on those fields, not on the rate.
* The idle-source eviction of the extractor is switched off here: it decides which snapshots are
  emitted (a source idle for 60 s has all its flows snapshotted again), not what the counters
  are, and the map-side rule above has no eviction, so the comparison of the counters does not
  depend on it.
* Coverage: at least 1,000 compared (flow, poll) pairs from at least 100 distinct flows;
  fewer is a FAIL for the reason "coverage" (the exclusions come from the extractor under test, so
  over-exclusion must not pass on a handful of pairs).
* End state: at the last read every TCP flow of the map must equal the extractor's state at that
  read time (same integer fields, same time tolerance, same rate rule, no exclusions: the capture
  script ends with a quiet tail). A flow on one side only is a mismatch.
* A nonzero tcpdump drop count, a tcpdump that did not exit cleanly, a capture that failed, a
  malformed record, or nothing to compare makes the verdict INVALID. A capture whose status is
  complete, stopped_free_space or teardown_error is accepted (the data of those runs are whole;
  the status is reported in the verdict).

* Lost updates (--accept-lost-updates, off by default; design note section 14, departures 1 and
  2): the sensor updates each counter of a flow without atomic operations, so a packet handled at
  the same time as another packet of the same flow on another CPU can be left uncounted, wholly
  (departure 1) or in some of its four counter updates (departure 2: packet count, payload bytes,
  header bytes, largest payload; its time updates stay). With the option, a flow with an integer
  mismatch is accepted, and its pairs are not counted as mismatches, when at most 3 forward
  packets of that flow, each stamped within 10 us (inclusive) of another forward packet of the
  same flow, explain it: the extractor run on that flow's packets without them (departure 1) or
  with exactly the chosen counter contributions of them withheld (departure 2) agrees with the map
  at every compared poll (same guard and exclusions) and at the end state under the unchanged
  tests. A map that holds more than the extractor in a field at the end state is never accepted.
  Departure 1 is tried first (subsets of k packets, k = the deficit in packets, pruned by the
  deficit in payload and header bytes), then departure 2 (sets of 1 to 3 packets with a non-empty
  choice of withheld counters each, pruned by the end-state deficit in all four counters); the
  two searches share a budget of 100,000 combinations per flow (reaching the cap means not
  accepted). With --whole-packet-losses-only the search is restricted to departure 1. At most
  0.1 % of the flows compared at the end state may be accepted, all rules together, else the
  verdict is FAIL. The verdict then has a section lost_updates (the rule applied, bounds, accepted
  flows with the packets removed or the counters withheld and their gaps, rejected candidates
  with the reason, counts, mismatch totals before and after). Without the option the verdict is
  that of the original rule, unchanged.

* Shared flow ids (--exclude-shared-flow-ids, off by default; design note section 14, departure
  3): the daemon's growth rule keeps one packet count per (source address, source port,
  destination port), without the destination address, so which of several flows that share
  those three values yields a snapshot depends on the order in which a table is walked. With the
  option, at each poll j a TCP flow is left out of the per-poll comparison, whatever side it is
  on and before the presence and field comparisons, when another TCP flow with the same source
  address, source port and destination port and another destination address is in the map's
  table at poll j (every row of that poll, not only the flows that grew) or in the extractor's
  table at poll j (every flow it has seen up to the read instant, its tables being those of the
  flow set, not of its snapshots). The lost-update search leaves the same polls out of its
  "every compared poll" test (they are those of the comparison, not of the extractor run on the
  reduced capture). The end state is unchanged: every TCP flow of the map against the
  extractor's state, counter by counter. A pair already excluded by the guard stays counted as
  excluded_near; the pairs left out here are counted in excluded_shared_id (also in `excluded`)
  and listed in the verdict section shared_flow_ids; the coverage floors count the pairs that
  remain. Without the option the comparison, and the verdict, are those of departures 1 and 2.

    ml/cic_g3_compare.py --capture-dir DIR [--verdict FILE] [--accept-lost-updates
                         [--whole-packet-losses-only]] [--exclude-shared-flow-ids]

Prints the JSON verdict; exit 0 PASS, 1 FAIL, 2 INVALID.
"""
import argparse
import collections
import hashlib
import itertools
import json
import os
import socket
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import cic_extract as X                                         # noqa: E402
from cic_g3_capture import FLOW_COLUMNS                         # noqa: E402

GUARD_MS = 50.0
TIME_TOL_MS = 1.0
MAX_LISTED = 20
MIN_PAIRS = 1000
MIN_FLOWS = 100
ACCEPTED_STATUSES = ("complete", "stopped_free_space", "teardown_error")
RATE_FIELD = "fwd_packets_per_s"
INT_FIELDS = ("fwd_packets", "fwd_payload_bytes", "fwd_hdr_bytes", "fwd_pkt_len_max", "init_win")
TIME_FIELDS = ("first_seen_ns", "last_seen_ns", "duration_ns", "iat_max_ns", "iat_mean_us")
Polls = collections.namedtuple("Polls", "header stamps grown counts last_table present",
                               defaults=(None,))
MAX_LISTED_POLLS = 50                # polls listed per flow in the shared-ids section
MAX_LISTED_PARTNERS = 5              # sharing flows listed per flow
LOST_GAP_NS = 10000                  # a lost update needs a same-flow packet this close (inclusive)
LOST_MAX_PACKETS = 3                 # most packets a flow may have lost
LOST_MAX_PER_MILLE = 1               # accepted flows <= 0.1 % of the flows compared at the end state
LOST_MAX_SUBSETS = 100000            # combinations examined per flow before the search gives up
# the counter updates a lost update may take (departure 2), as bits of a mask
W_PACKETS, W_PAYLOAD, W_HEADER, W_MAX = 1, 2, 4, 8
W_NAMES = ((W_PACKETS, "packet_count"), (W_PAYLOAD, "payload_bytes"), (W_HEADER, "header_bytes"),
           (W_MAX, "largest_payload"))
RULE_WHOLE = "departure 1 only (whole-packet losses)"
RULE_PARTIAL = "departures 1 and 2 (whole-packet and partial losses)"
IPPROTO_TCP = 6

POLLS_FILE = "flow_polls.jsonl"
PCAP_FILE = "server.pcap"
META_FILE = "capture_meta.json"


class Invalid(Exception):
    """The inputs cannot support a verdict."""


def _ip_int(text):
    return struct.unpack(">I", socket.inet_aton(text))[0]


def load_polls(path, shared_ids=False):
    """Polls(header, stamps, grown, counts, last_table, present) from the JSONL written by the
    capture script: `grown` holds, per poll, {key: Raw} of the flows whose packet count grew
    since the previous poll (the grew rule is applied here, on the map's own packet counts,
    independently of the extractor); `last_table` holds every TCP flow of the last poll. With
    `shared_ids`, `present` maps each TCP flow to the runs [first poll, last poll] of consecutive
    polls whose table holds it (None otherwise). A malformed record raises Invalid."""
    try:
        return _load_polls(path, shared_ids)
    except (KeyError, IndexError, TypeError, AttributeError, ValueError, OverflowError) as e:
        raise Invalid("malformed record in %s: %s: %s" % (path, type(e).__name__, e))


def _load_polls(path, shared_ids=False):
    present = {} if shared_ids else None
    header = None
    stamps = []
    grown = []
    prev = {}
    last_table = {}
    counts = collections.Counter()
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except ValueError as e:
                raise Invalid("%s line %d is not JSON: %s" % (path, n, e))
            if rec.get("kind") == "header":
                header = rec
                cols = rec["columns"]
                if cols != list(FLOW_COLUMNS):
                    raise Invalid("unexpected flow columns in the header: %s" % cols)
                continue
            if rec.get("kind") != "poll":
                continue
            if header is None:
                raise Invalid("a poll line before the header")
            stamp = {k: rec[k] for k in ("poll", "mono_before_ns", "real_before_ns",
                                         "mono_after_ns", "real_after_ns")}
            for k in stamp:
                if type(stamp[k]) is not int:
                    raise Invalid("poll record %d: %s is not an integer" % (n, k))
            stamps.append(stamp)
            this = {}
            table = {}
            for row in rec["flows"]:
                if len(row) != len(FLOW_COLUMNS):
                    raise Invalid("poll record %d: a flow row has %d columns" % (n, len(row)))
                if row[4] != IPPROTO_TCP:
                    counts["non_tcp_rows_ignored"] += 1
                    continue
                counts["tcp_rows"] += 1
                key = (_ip_int(row[0]), _ip_int(row[1]), row[2], row[3], IPPROTO_TCP)
                raw = X.Raw(row[5], row[6], row[7], row[8], row[9], row[10], row[11], row[12])
                table[key] = raw
                if present is not None:
                    j = len(stamps) - 1
                    runs = present.setdefault(key, [])
                    if runs and runs[-1][1] == j - 1:
                        runs[-1][1] = j
                    else:
                        runs.append([j, j])
                if prev.get(key, 0) >= row[8]:
                    continue
                prev[key] = row[8]
                this[key] = raw
            grown.append(this)
            last_table = table
    if header is None or not stamps:
        raise Invalid("no poll records in %s" % path)
    return Polls(header, stamps, grown, counts, last_table, present)


def _flow_name(key):
    return "%s:%d->%s:%d" % (X.ip_to_str(key[0]), key[2], X.ip_to_str(key[1]), key[3])


def _time_values(raw):
    """first, last, duration, largest gap (ns) and the IAT mean (us) of a raw record."""
    return {"first_seen_ns": raw.first_seen_ns, "last_seen_ns": raw.last_seen_ns,
            "duration_ns": raw.last_seen_ns - raw.first_seen_ns, "iat_max_ns": raw.iat_max_ns,
            "iat_mean_us": X.features(raw)[5]}


def rate_agrees(packets, dur_a_ns, dur_b_ns, tol_ns, rate_a, rate_b):
    """The Fwd Packets/s rule. Both rates were recomputed from the packet count (equal on the
    two sides) and each side's own duration. They agree when each lies in the set of rates the
    other side's duration allows within the tolerance: packets / d for a duration d in
    [dur - tol, dur + tol] (0 for d = 0, which the deployed formula yields for a zero duration).
    Only meaningful when |dur_a - dur_b| <= tol; the caller checks that."""
    def allowed(dur, rate):
        d_lo = max(dur - tol_ns, 0)
        d_hi = dur + tol_ns
        if rate == 0.0:
            return d_lo == 0
        if rate < packets / (d_hi / 1e9) * (1 - 1e-9):
            return False
        return d_lo == 0 or rate <= packets / (d_lo / 1e9) * (1 + 1e-9)
    return allowed(dur_a_ns, rate_b) and allowed(dur_b_ns, rate_a)


def compare_pair(a, b, offset, tol_ns):
    """Mismatches between the map's record `a` and the extractor's record `b` (pcap clock,
    mapped to the map's clock by subtracting `offset`). Returns [(field, map, pcap)] and the
    largest absolute time differences in ns by field."""
    bad = []
    diffs = {}
    for f in INT_FIELDS:
        if getattr(a, f) != getattr(b, f):
            bad.append((f, getattr(a, f), getattr(b, f)))
    b_mono = b._replace(first_seen_ns=b.first_seen_ns - offset,
                        last_seen_ns=b.last_seen_ns - offset)
    ta, tb = _time_values(a), _time_values(b_mono)
    for f in TIME_FIELDS:
        d_ns = abs(ta[f] - tb[f]) * (1000.0 if f == "iat_mean_us" else 1.0)
        diffs[f] = d_ns
        if d_ns > tol_ns:
            bad.append((f, ta[f], tb[f]))
    if a.fwd_packets == b.fwd_packets and abs(ta["duration_ns"] - tb["duration_ns"]) <= tol_ns:
        ra, rb = X.features(a)[6], X.features(b)[6]
        if not rate_agrees(a.fwd_packets, ta["duration_ns"], tb["duration_ns"], tol_ns, ra, rb):
            bad.append((RATE_FIELD, ra, rb))
    return bad, diffs


def _poll_entries(stamps, guard_ms):
    """The extractor's poll plan entries: the read time and the guard window around the read."""
    guard = int(guard_ms * 1e6)
    return [(s["real_before_ns"], guard, (s["real_after_ns"] - s["real_before_ns"]) + guard)
            for s in stamps]


def _offset_of(s):
    """realtime minus monotonic of a poll, from the two stamps around the read."""
    return ((s["real_before_ns"] - s["mono_before_ns"]) +
            (s["real_after_ns"] - s["mono_after_ns"])) // 2


class _TableWatcher(X.Extractor):
    """The extractor, noting the poll at which each flow first is in its table (departure 3). A
    poll fires before the first packet stamped after the read is processed, so the table at a
    poll is the flows seen up to the read instant; flows are never removed, and a flow is in
    `dirty` at the first poll after its first packet. Nothing else is changed."""

    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        self.first_poll = {}

    def _fire(self, idx, t_ns):
        first = self.first_poll
        for key in self.dirty:
            first.setdefault((key[0], key[1], key[2], key[3], IPPROTO_TCP), idx)
        return super()._fire(idx, t_ns)


class _SharedIds:
    """The flows that share a flow id (source address, source port, destination port) with a flow
    of another destination address, and when each is in a table: `present` is the map's
    {flow: [[first poll, last poll], ...]}, `first_poll` the extractor's {flow: first poll} (its
    table only grows). Memory is a few entries per flow."""

    def __init__(self, present, first_poll):
        self.present, self.first_poll = present, first_poll
        groups = collections.defaultdict(list)
        for key in set(present) | set(first_poll):
            groups[(key[0], key[2], key[3])].append(key)
        self.groups = {fid: sorted(keys) for fid, keys in groups.items() if len(keys) > 1}

    def _in_table(self, key, j):
        first = self.first_poll.get(key)
        return (first is not None and first <= j or
                any(a <= j <= b for a, b in self.present.get(key, ())))

    def partners(self, key, j):
        """The other flows with the flow id of `key`, another destination address, and a place
        in the map's table or the extractor's table at poll j."""
        return [k for k in self.groups.get((key[0], key[2], key[3]), ())
                if k[1] != key[1] and self._in_table(k, j)]


def compare(pcap_path, polls, guard_ms=GUARD_MS, time_tol_ms=TIME_TOL_MS, track=None,
            shared_ids=False):
    """Run the extractor on the capture at the recorded read times and compare. Returns the
    comparison record (counts, mismatches, end state) and the extractor. With a dict `track`,
    also keeps what the lost-update search needs: the mismatches of every flow (res["log"],
    end["log"]), the guard sets, the poll plan and the extractor's end table. With `shared_ids`
    (design note section 14, departure 3; the polls must come from load_polls(.., shared_ids=True))
    the pairs of flows that share a flow id with another flow are left out."""
    stamps, grown = polls.stamps, polls.grown
    entries = _poll_entries(stamps, guard_ms)
    last = len(stamps) - 1
    sink = X.MemorySink()
    if shared_ids and polls.present is None:
        raise ValueError("shared_ids needs polls loaded with shared_ids=True")
    ext = (_TableWatcher if shared_ids else X.Extractor)(
        X.PollPlan.times(entries), sink, evict_idle=False, table_polls={last})
    with open(pcap_path, "rb") as fh:
        ext.run(X.PcapStream(fh))
    pcap_grown = collections.defaultdict(dict)
    for (idx, key), raw in sink.snapshots.items():
        pcap_grown[idx][key] = raw

    tol_ns = time_tol_ms * 1e6
    res = {"map_pairs": sum(len(g) for g in grown), "pcap_pairs": len(sink.snapshots),
           "pairs_union": 0, "compared": 0, "excluded_near": 0, "excluded_carryover": 0,
           "mismatches_by_field": collections.Counter(), "mismatch_total": 0, "first": [],
           "compared_flows": set(), "max_abs_time_diff_ns": {f: 0.0 for f in TIME_FIELDS}}
    end = {"poll": stamps[last]["poll"], "compared": 0, "mismatches_by_field":
           collections.Counter(), "mismatch_total": 0, "first": []}

    shared = None
    if shared_ids:
        shared = _SharedIds(polls.present, ext.first_poll)
        res["excluded_shared_id"] = 0
        res["shared_flows"] = {}

    if track is not None:
        res["log"] = {}
        end["log"] = {}

    def mismatch(into, label, key, field, a, b):
        into["mismatches_by_field"][field] += 1
        into["mismatch_total"] += 1
        log = into.get("log")
        entry = None
        if len(into["first"]) < MAX_LISTED:
            entry = {"poll": label, "flow": _flow_name(key), "field": field, "map": a, "pcap": b}
            into["first"].append(entry)
        if log is not None:
            by_field, listed = log.setdefault(key, (collections.Counter(), []))
            by_field[field] += 1
            if len(listed) < MAX_LISTED:
                listed.append((into["mismatch_total"], entry or
                               {"poll": label, "flow": _flow_name(key), "field": field,
                                "map": a, "pcap": b}))

    offset_of = _offset_of

    for j, s in enumerate(stamps):
        offset = offset_of(s)
        m, p = grown[j], pcap_grown.get(j, {})
        near = sink.guard_sets.get(j, set())
        near_prev = sink.guard_sets.get(j - 1, set()) if j else set()
        for key in set(m) | set(p):
            res["pairs_union"] += 1
            if key in near:
                res["excluded_near"] += 1
                continue
            if shared is not None:
                partners = shared.partners(key, j)
                if partners:
                    res["excluded_shared_id"] += 1
                    rec = res["shared_flows"].setdefault(key, {"pairs": 0, "polls": [],
                                                               "partners": set()})
                    rec["pairs"] += 1
                    rec["partners"].update(partners)
                    if len(rec["polls"]) < MAX_LISTED_POLLS:
                        rec["polls"].append(s["poll"])
                    continue
            if key not in m or key not in p:
                if key in near_prev:
                    res["excluded_carryover"] += 1
                    continue
                res["compared"] += 1
                res["compared_flows"].add(key)
                mismatch(res, s["poll"], key, "presence", "yes" if key in m else "no",
                         "yes" if key in p else "no")
                continue
            res["compared"] += 1
            res["compared_flows"].add(key)
            bad, diffs = compare_pair(m[key], p[key], offset, tol_ns)
            for f, d in diffs.items():
                res["max_abs_time_diff_ns"][f] = max(res["max_abs_time_diff_ns"][f], d)
            for f, a, b in bad:
                mismatch(res, s["poll"], key, f, a, b)

    # the end state: every TCP flow of the map against the extractor's table at the last read
    m_tab, p_tab = polls.last_table, sink.tables.get(last, {})
    offset = offset_of(stamps[last])
    end["flows_map"], end["flows_pcap"] = len(m_tab), len(p_tab)
    for key in set(m_tab) | set(p_tab):
        end["compared"] += 1
        if key not in m_tab or key not in p_tab:
            mismatch(end, end["poll"], key, "presence", "yes" if key in m_tab else "no",
                     "yes" if key in p_tab else "no")
            continue
        bad, _d = compare_pair(m_tab[key], p_tab[key], offset, tol_ns)
        for f, a, b in bad:
            mismatch(end, end["poll"], key, f, a, b)
    res["end_state"] = end
    if track is not None:
        track.update(entries=entries, last=last, guard_sets=sink.guard_sets, end_table=p_tab,
                     shared=shared)
    return res, ext


# --------------------------------------------------------------------------------------------
# lost updates of the sensor (design note section 14, departures 1 and 2)
# --------------------------------------------------------------------------------------------

_Pkt = collections.namedtuple("_Pkt", "no ts data payload hdr flags ip_len key")


class _ListStream:
    """A stream of (ts, data) pairs for Extractor.run, in the interface of PcapStream."""
    caplen_below_origlen = 0

    def __init__(self, linktype, items):
        self.linktype = linktype
        self._items = items

    def __iter__(self):
        return iter(self._items)


def _collect_packets(pcap_path, fids):
    """Second pass over the capture: (linktype, {fid: [_Pkt, ...]}) for the TCP packets whose
    flow id (source address, source port, destination port: the daemon's flow_id) is in `fids`,
    in capture order. The parsing and the clock clamp are those of Extractor.run, so each packet
    has the stamp and the payload and header sizes the extractor counted."""
    unpack_ip = struct.Struct(">BBHHHBBHII").unpack_from
    unpack_tcp = struct.Struct(">HHIIBBH").unpack_from
    out = {}
    clock = 0
    with open(pcap_path, "rb") as fh:
        stream = X.PcapStream(fh)
        linktype = stream.linktype
        for n, (ts, data) in enumerate(stream, 1):
            if ts < clock:
                ts = clock
            else:
                clock = ts
            dlen = len(data)
            off = X._l3_offset(linktype, data, dlen)
            if off < 0 or dlen - off < 20:
                continue
            ver_ihl, _tos, tot_len, _id, _frag, _ttl, proto, _ck, src, dst = unpack_ip(data, off)
            ihl = ver_ihl & 15
            if ihl < 5 or proto != IPPROTO_TCP:
                continue
            l4 = off + ihl * 4
            if dlen < l4 + 20:
                continue
            sport, dport, _seq, _ack, doff_b, flags, _win = unpack_tcp(data, l4)
            fid = (src, sport, dport)
            if fid not in fids:
                continue
            hdr = (doff_b >> 4) * 4
            payload = tot_len - ihl * 4 - hdr if tot_len > ihl * 4 + hdr else 0
            out.setdefault(fid, []).append(
                _Pkt(n, ts, data, payload, hdr, flags, tot_len, (src, dst, sport, dport, IPPROTO_TCP)))
    return linktype, out


_TCP_FLAGS = ((0x01, "F"), (0x02, "S"), (0x04, "R"), (0x08, "P"), (0x10, "A"), (0x20, "U"),
              (0x40, "E"), (0x80, "C"))


def _flag_names(flags):
    return "".join(name for bit, name in _TCP_FLAGS if flags & bit) or "-"


class _WithholdingExtractor(X.Extractor):
    """The extractor with chosen counter updates of one flow withheld (departure 2). The packets
    are read, stamped, tracked and polled exactly as by the extractor, so the time fields, the
    initial window and the guard windows are those of the full capture; only at a poll are the
    four counters of the flow replaced by the sums over the packets stamped at or before the
    poll, leaving out the withheld contributions, and the growth rule of the poll then sees the
    counted packets. `flow_pkts` are the flow's packets in capture order (_Pkt), `withheld`
    maps a capture packet number to a mask of W_* bits."""

    def __init__(self, plan, sink, key, flow_pkts, withheld, **kw):
        super().__init__(plan, sink, **kw)
        self._wkey = key[:4]
        self._wpkts = flow_pkts
        self._wmask = withheld
        self._wi = 0
        self._wcount = [0, 0, 0, 0]          # packets, payload bytes, header bytes, largest payload

    def _fire(self, idx, t_ns):
        pkts, c = self._wpkts, self._wcount
        while self._wi < len(pkts) and pkts[self._wi].ts <= t_ns:
            p = pkts[self._wi]
            held = self._wmask.get(p.no, 0)
            self._wi += 1
            if not held & W_PACKETS:
                c[0] += 1
            if not held & W_PAYLOAD:
                c[1] += p.payload
            if not held & W_HEADER:
                c[2] += p.hdr
            if not held & W_MAX and p.payload > c[3]:
                c[3] = p.payload
        st = self.flows.get(self._wkey)
        if st is None:
            return super()._fire(idx, t_ns)
        adjusted = list(st)
        adjusted[3:7] = c
        self.flows[self._wkey] = adjusted
        try:
            return super()._fire(idx, t_ns)
        finally:
            self.flows[self._wkey] = st


def _replay(linktype, packets, entries, last, withhold=None):
    """The extractor, in the comparison's settings (explicit polls with the same guard windows,
    idle eviction off, the table at the last poll), on `packets`. With `withhold` =
    (key, the flow's packets, {capture packet number: mask}) the counter updates in the mask are
    left out of that flow (departure 2). Returns its MemorySink."""
    sink = X.MemorySink()
    if withhold is None:
        ext = X.Extractor(X.PollPlan.times(entries), sink, evict_idle=False, table_polls={last})
    else:
        ext = _WithholdingExtractor(X.PollPlan.times(entries), sink, *withhold,
                                    evict_idle=False, table_polls={last})
    ext.run(_ListStream(linktype, [(p.ts, p.data) for p in packets]))
    return sink


def _flow_agrees(key, sink, m_polls, m_tab, polls, track, tol_ns):
    """True when the extractor's records of `key` in `sink` agree with the map at every poll
    that the comparison does not exclude, and at the end state: the tests of `compare`, with
    the guard sets of the comparison (the exclusions depend on when packets arrive, not on
    which of them the sensor counted) and, with departure 3, its shared flow ids (those of the
    map's table and of the extractor's table on the whole capture)."""
    stamps = polls.stamps
    guard_sets = track["guard_sets"]
    shared = track.get("shared")
    p_polls = {idx: raw for (idx, k), raw in sink.snapshots.items() if k == key}
    for j in sorted(set(m_polls) | set(p_polls)):
        if key in guard_sets.get(j, ()):
            continue
        if shared is not None and shared.partners(key, j):
            continue                       # departure 3: not a compared poll
        a, b = m_polls.get(j), p_polls.get(j)
        if a is None or b is None:
            if j and key in guard_sets.get(j - 1, ()):
                continue
            return False
        if compare_pair(a, b, _offset_of(stamps[j]), tol_ns)[0]:
            return False
    p_end = sink.tables.get(track["last"], {}).get(key)
    if key not in m_tab or p_end is None:
        return False
    return not compare_pair(m_tab[key], p_end, _offset_of(stamps[track["last"]]), tol_ns)[0]


def _neighbour_gaps(pkts):
    """Per packet of a flow (in capture order), the distance in ns to the nearest other packet
    of the flow, None for a flow of one packet."""
    ts = [p.ts for p in pkts]
    gaps = []
    for i, t in enumerate(ts):
        near = [abs(t - ts[j]) for j in (i - 1, i + 1) if 0 <= j < len(ts)]
        gaps.append(min(near) if near else None)
    return gaps


def _packet_record(i, p, gap):
    return {"flow_packet_no": i + 1, "capture_packet_no": p.no, "timestamp_ns": p.ts,
            "payload_bytes": p.payload, "header_bytes": p.hdr, "ip_length": p.ip_len,
            "tcp_flags": p.flags, "tcp_flag_names": _flag_names(p.flags),
            "gap_to_nearest_neighbour_ns": gap}


def _search_flow(key, pkts, k, d_pay, d_hdr, linktype, m_polls, polls, track, tol_ns):
    """The first subset of k candidate packets, in the fixed order, whose removal makes the
    extractor agree with the map. Returns (removed packets or None, info)."""
    gaps = _neighbour_gaps(pkts)
    cand = [i for i, g in enumerate(gaps) if g is not None and g <= LOST_GAP_NS]
    info = {"candidate_packets": len(cand), "subsets_examined": 0, "subsets_replayed": 0,
            "subset_cap_hit": False}
    if not cand:
        info["reason"] = "no forward packet within %d ns of another forward packet of the flow" \
            % LOST_GAP_NS
        return None, info
    all_pkts = track["fid_packets"][(key[0], key[2], key[3])]
    for combo in itertools.combinations(cand, k):
        if info["subsets_examined"] >= LOST_MAX_SUBSETS:
            info["subset_cap_hit"] = True
            info["reason"] = "the cap of %d subsets was reached" % LOST_MAX_SUBSETS
            return None, info
        info["subsets_examined"] += 1
        if sum(pkts[i].payload for i in combo) != d_pay or sum(pkts[i].hdr for i in combo) != d_hdr:
            continue
        gone = {pkts[i].no for i in combo}
        info["subsets_replayed"] += 1
        sink = _replay(linktype, [p for p in all_pkts if p.no not in gone], track["entries"],
                       track["last"])
        if _flow_agrees(key, sink, m_polls, polls.last_table, polls, track, tol_ns):
            return [_packet_record(i, pkts[i], gaps[i]) for i in combo], info
    if info["subsets_replayed"]:
        info["reason"] = ("%d subsets matched the deficit in packets, payload bytes and header "
                          "bytes but the extractor without them does not agree with the map"
                          % info["subsets_replayed"])
    else:
        info["reason"] = ("no subset of %d candidate packets matches the deficit in payload "
                          "bytes and header bytes" % len(cand))
    return None, info


def _masks_of(p):
    """The non-empty choices of counter updates a lost update may take from packet `p`: the
    packet count and the header bytes always count, the payload bytes and the largest payload
    only when the payload is not zero (an empty update is nothing to withhold)."""
    allowed = W_PACKETS | W_HEADER | ((W_PAYLOAD | W_MAX) if p.payload else 0)
    return [m for m in range(1, 16) if not m & ~allowed]


def _search_partial(key, pkts, deficit, used, end_ts, linktype, m_polls, polls, track, tol_ns):
    """Departure 2: the first (set of 1 to 3 packets, withheld counters of each) in the fixed order
    (fewer packets first, sets and choices in lexicographic order) for which the extractor with
    those counter updates withheld agrees with the map. `deficit` = the end-state differences
    extractor minus map in packets, payload bytes, header bytes and the map's largest payload;
    `used` combinations were examined by the whole-packet search already. Only packets stamped
    at or before the end-state read can matter. Returns (withheld packets or None, info)."""
    k, d_pay, d_hdr, map_max = deficit
    gaps = _neighbour_gaps(pkts)
    cand = [i for i, g in enumerate(gaps)
            if g is not None and g <= LOST_GAP_NS and pkts[i].ts <= end_ts]
    masks = {i: _masks_of(pkts[i]) for i in cand}
    # the largest payload without the packets that withhold it: among the 4 largest packets
    top = sorted((i for i, p in enumerate(pkts) if p.ts <= end_ts),
                 key=lambda i: (-pkts[i].payload, i))[:LOST_MAX_PACKETS + 1]
    info = {"partial_candidate_packets": len(cand), "partial_combinations_examined": 0,
            "partial_combinations_replayed": 0, "partial_cap_hit": False}
    if not cand:
        info["partial_reason"] = "no forward packet within %d ns of another forward packet of " \
                                 "the flow before the end-state read" % LOST_GAP_NS
        return None, info
    for n_pk in range(1, LOST_MAX_PACKETS + 1):
        for combo in itertools.combinations(cand, n_pk):
            for choice in itertools.product(*(masks[i] for i in combo)):
                if used + info["partial_combinations_examined"] >= LOST_MAX_SUBSETS:
                    info["partial_cap_hit"] = True
                    info["partial_reason"] = "the cap of %d combinations was reached" \
                        % LOST_MAX_SUBSETS
                    return None, info
                info["partial_combinations_examined"] += 1
                if (sum(1 for m in choice if m & W_PACKETS) != k or
                        sum(pkts[i].payload for i, m in zip(combo, choice) if m & W_PAYLOAD) != d_pay
                        or sum(pkts[i].hdr for i, m in zip(combo, choice) if m & W_HEADER) != d_hdr):
                    continue
                held_max = {i for i, m in zip(combo, choice) if m & W_MAX}
                if next((pkts[i].payload for i in top if i not in held_max), 0) != map_max:
                    continue
                withheld = {pkts[i].no: m for i, m in zip(combo, choice)}
                info["partial_combinations_replayed"] += 1
                sink = _replay(linktype, track["fid_packets"][(key[0], key[2], key[3])],
                               track["entries"], track["last"], (key, pkts, withheld))
                if _flow_agrees(key, sink, m_polls, polls.last_table, polls, track, tol_ns):
                    out = []
                    for i, m in zip(combo, choice):
                        rec = _packet_record(i, pkts[i], gaps[i])
                        rec["withheld_counters"] = [name for bit, name in W_NAMES if m & bit]
                        out.append(rec)
                    return out, info
    if info["partial_combinations_replayed"]:
        info["partial_reason"] = ("%d combinations matched the end-state deficit but the extractor "
                                  "with those counters withheld does not agree with the map"
                                  % info["partial_combinations_replayed"])
    else:
        info["partial_reason"] = ("no combination of %d candidate packets and withheld counters "
                                  "matches the end-state deficit" % len(cand))
    return None, info


def lost_updates(pcap_path, polls, res, track, time_tol_ms=TIME_TOL_MS, partial=True):
    """Apply the lost-update rule to the comparison `res` (made with `track`): departure 1, and
    with `partial` also departure 2. Updates `res` and its end state to the mismatches that
    remain and returns the verdict section."""
    end = res["end_state"]
    tol_ns = time_tol_ms * 1e6
    before = {"per_poll": res["mismatch_total"], "end_state": end["mismatch_total"]}
    section = {"enabled": True, "rule": RULE_PARTIAL if partial else RULE_WHOLE,
               "bounds": {"max_gap_ns": LOST_GAP_NS, "max_packets_per_flow": LOST_MAX_PACKETS,
                          "max_share_of_end_state_flows": LOST_MAX_PER_MILLE / 1000.0,
                          "max_subsets_per_flow": LOST_MAX_SUBSETS},
               "mismatch_total_before": before, "accepted": [], "rejected": []}
    m_tab, p_tab = polls.last_table, track["end_table"]
    log, elog = res["log"], end["log"]
    rejected = {}
    todo = []
    n_integer = 0
    for key in sorted(set(log) | set(elog)):
        by_field = collections.Counter()
        for src in (log, elog):
            if key in src:
                by_field.update(src[key][0])
        if not any(f in by_field for f in INT_FIELDS):
            continue
        n_integer += 1
        name = _flow_name(key)
        if key not in m_tab or key not in p_tab:
            rejected[key] = {"flow": name, "reason": "the flow is not in both end tables"}
            continue
        a, b = m_tab[key], p_tab[key]
        k, d_pay, d_hdr = (b.fwd_packets - a.fwd_packets, b.fwd_payload_bytes - a.fwd_payload_bytes,
                           b.fwd_hdr_bytes - a.fwd_hdr_bytes)
        d_max = b.fwd_pkt_len_max - a.fwd_pkt_len_max
        entry = {"flow": name, "deficit": {"packets": k, "payload_bytes": d_pay,
                                           "header_bytes": d_hdr}}
        if partial:
            entry["deficit"]["largest_payload"] = d_max
        if k < 0 or d_pay < 0 or d_hdr < 0 or (partial and d_max < 0):
            entry["reason"] = "the map holds more than the extractor"
        elif k == 0 and not partial:
            entry["reason"] = "the map's packet count at the end state is not lower"
        elif k > LOST_MAX_PACKETS:
            entry["reason"] = "the deficit of %d packets is above %d" % (k, LOST_MAX_PACKETS)
        if "reason" in entry:
            rejected[key] = entry
            continue
        todo.append((key, k, d_pay, d_hdr, a.fwd_pkt_len_max, entry))
    found = []
    if todo:
        fids = {(key[0], key[2], key[3]) for key, *_rest in todo}
        linktype, by_fid = _collect_packets(pcap_path, fids)
        track["fid_packets"] = by_fid
        end_ts = track["entries"][track["last"]][0]
        for key, k, d_pay, d_hdr, map_max, entry in todo:
            fid = (key[0], key[2], key[3])
            pkts = [p for p in by_fid.get(fid, ()) if p.key == key]
            m_polls = {j: g[key] for j, g in enumerate(polls.grown) if key in g}
            removed = withheld = None
            if k > 0:                                 # departure 1: whole packets
                removed, info = _search_flow(key, pkts, k, d_pay, d_hdr, linktype, m_polls,
                                             polls, track, tol_ns)
                entry.update(info)
            if removed is None and partial and not entry.get("subset_cap_hit"):
                withheld, info = _search_partial(                  # departure 2: some counters
                    key, pkts, (k, d_pay, d_hdr, map_max), entry.get("subsets_examined", 0),
                    end_ts, linktype, m_polls, polls, track, tol_ns)
                reason = info.pop("partial_reason", None)
                entry.update(info)
                if withheld is None:
                    entry["reason"] = (("departure 1: %s; " % entry["reason"]) if "reason" in entry
                                       else "") + "departure 2: " + reason
            if removed is None and withheld is None:
                rejected[key] = entry
                continue
            entry.pop("reason", None)
            if partial:
                entry["explained_by"] = "departure 1" if removed else "departure 2"
            if removed:
                entry["removed_packets"] = removed
            else:
                entry["withheld_packets"] = withheld
            entry["mismatches_explained"] = {
                "per_poll": sum(log[key][0].values()) if key in log else 0,
                "end_state": sum(elog[key][0].values()) if key in elog else 0}
            found.append((key, entry))
    limit_ok = len(found) * 1000 <= LOST_MAX_PER_MILLE * end["compared"]
    section["bound_exceeded"] = not limit_ok
    accepted = set()
    if limit_ok:
        for key, entry in found:
            section["accepted"].append(entry)
            accepted.add(key)
    else:
        for key, entry in found:
            entry["reason"] = ("explained by lost packets, but %d such flows exceed 0.1 %% of the "
                               "%d flows compared at the end state" % (len(found), end["compared"]))
            rejected[key] = entry
    section["rejected"] = [rejected[key] for key in sorted(rejected)]
    for into in (res, end):
        for key in accepted:
            if key not in into["log"]:
                continue
            by_field, _listed = into["log"][key]
            for f, n in by_field.items():
                into["mismatches_by_field"][f] -= n
                if not into["mismatches_by_field"][f]:
                    del into["mismatches_by_field"][f]
                into["mismatch_total"] -= n
        rest = sorted((rec for key, (_c, listed) in into["log"].items() if key not in accepted
                       for rec in listed), key=lambda rec: rec[0])
        into["first"] = [entry for _seq, entry in rest[:MAX_LISTED]]
    section["mismatch_total_after"] = {"per_poll": res["mismatch_total"],
                                       "end_state": end["mismatch_total"]}
    section["counts"] = {"flows_with_integer_mismatch": n_integer,
                         "accepted": len(section["accepted"]),
                         "rejected": len(section["rejected"]),
                         "end_state_flows_compared": end["compared"]}
    return section


SHARED_RULE = ("design note section 14, departure 3: at a poll a flow is left out of the per-poll "
               "comparison when another flow with the same source address, source port and "
               "destination port and another destination address is in the map's table or in "
               "the extractor's table at that poll; the end state is compared for every flow")


def _shared_section(res):
    """The verdict section of departure 3: the pairs left out and the flows they belong to."""
    flows = []
    for key in sorted(res["shared_flows"]):
        rec = res["shared_flows"][key]
        flows.append({"flow": _flow_name(key), "pairs_left_out": rec["pairs"],
                      "polls": rec["polls"],
                      "shares_ids_with": [_flow_name(k) for k in sorted(rec["partners"])
                                          ][:MAX_LISTED_PARTNERS]})
    return {"enabled": True, "rule": SHARED_RULE, "pairs_left_out": res["excluded_shared_id"],
            "flows_left_out": len(flows), "flows": flows}


def check_tcpdump(meta):
    """Reason string when the capture cannot support a verdict, else None."""
    if meta is None:
        return "no capture metadata"
    if not isinstance(meta, dict):
        return "the capture metadata is not a JSON object"
    if meta.get("status") not in ACCEPTED_STATUSES:
        return "the capture ended with status %s" % meta.get("status")
    td = meta.get("tcpdump") or {}
    summary = td.get("summary")
    if not summary:
        return "tcpdump's exit summary was not recorded"
    for k in ("dropped_by_kernel", "dropped_by_interface"):
        v = summary.get(k)
        if v is None and k == "dropped_by_kernel":
            return "tcpdump's 'dropped by kernel' count is absent"
        if v:
            return "tcpdump reported %d packets %s" % (v, k.replace("_", " "))
    if td.get("returncode") not in (0, None):
        return "tcpdump exited with code %s" % td.get("returncode")
    if td.get("returncode") is None:
        return "tcpdump's exit code was not recorded"
    return None


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 22), b""):
            h.update(chunk)
    return h.hexdigest()


def run(capture_dir, polls=None, pcap=None, meta_path=None, guard_ms=GUARD_MS,
        time_tol_ms=TIME_TOL_MS, min_pairs=None, min_flows=None, accept_lost_updates=False,
        whole_packet_losses_only=False, exclude_shared_flow_ids=False):
    """The verdict record for a capture directory. `whole_packet_losses_only` (with
    `accept_lost_updates`) restricts the lost-update search to departure 1.
    `exclude_shared_flow_ids` applies departure 3 (see the module docstring)."""
    if whole_packet_losses_only and not accept_lost_updates:
        raise ValueError("whole_packet_losses_only needs accept_lost_updates")
    polls = polls or os.path.join(capture_dir, POLLS_FILE)
    pcap = pcap or os.path.join(capture_dir, PCAP_FILE)
    meta_path = meta_path or os.path.join(capture_dir, META_FILE)
    min_pairs = MIN_PAIRS if min_pairs is None else min_pairs
    min_flows = MIN_FLOWS if min_flows is None else min_flows
    verdict = {"verdict": "INVALID", "reason": None,
               "parameters": {"guard_ms": guard_ms, "time_tolerance_ms": time_tol_ms,
                              "integer_fields": list(INT_FIELDS),
                              "time_fields": list(TIME_FIELDS), "rate_field": RATE_FIELD,
                              "min_pairs": min_pairs, "min_flows": min_flows,
                              "accepted_capture_statuses": list(ACCEPTED_STATUSES),
                              "extractor_idle_eviction": "off in this comparison"},
               "inputs": {"polls": os.path.abspath(polls), "pcap": os.path.abspath(pcap),
                          "meta": os.path.abspath(meta_path)}}
    if exclude_shared_flow_ids:
        verdict["parameters"]["exclude_shared_flow_ids"] = True
    try:
        meta = None
        if os.path.exists(meta_path):
            with open(meta_path, encoding="utf-8") as fh:
                meta = json.load(fh)
        if isinstance(meta, dict):
            verdict["capture_status"] = meta.get("status")
            td = meta.get("tcpdump")
            verdict["tcpdump"] = {k: v for k, v in (td if isinstance(td, dict) else {}).items()
                                  if k in ("version", "returncode", "summary", "nano", "forced")}
        verdict["inputs"]["pcap_sha256"] = _sha256(pcap)
        verdict["inputs"]["polls_sha256"] = _sha256(polls)
        verdict["extractor_sha256"] = _sha256(X.__file__)
        bad = check_tcpdump(meta)
        if bad:
            raise Invalid(bad)
        loaded = load_polls(polls, exclude_shared_flow_ids)
        track = {} if accept_lost_updates else None
        res, ext = compare(pcap, loaded, guard_ms, time_tol_ms, track, exclude_shared_flow_ids)
        if res["compared"] == 0:
            raise Invalid("no (flow, poll) pair could be compared (all excluded or none present)")
        if accept_lost_updates:
            verdict["lost_updates"] = lost_updates(pcap, loaded, res, track, time_tol_ms,
                                            partial=not whole_packet_losses_only)
    except Invalid as e:
        verdict["reason"] = str(e)
        return verdict
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError,
            X.PcapError) as e:
        verdict["reason"] = "%s: %s" % (type(e).__name__, e)
        return verdict
    stats = ext.stats()
    counts = loaded.counts
    end = res["end_state"]
    verdict["counts"] = {
        "polls": len(loaded.stamps), "tcp_flow_rows": counts["tcp_rows"],
        "non_tcp_rows_ignored": counts["non_tcp_rows_ignored"],
        "map_pairs": res["map_pairs"], "pcap_pairs": res["pcap_pairs"],
        "pairs_union": res["pairs_union"], "compared": res["compared"],
        "compared_flows": len(res["compared_flows"]), "excluded": res["excluded_near"] +
        res["excluded_carryover"], "excluded_near": res["excluded_near"],
        "excluded_carryover": res["excluded_carryover"],
    }
    if exclude_shared_flow_ids:
        verdict["counts"]["excluded"] += res["excluded_shared_id"]
        verdict["counts"]["excluded_shared_id"] = res["excluded_shared_id"]
        verdict["shared_flow_ids"] = _shared_section(res)
    verdict["extractor"] = {"packets_read": stats["packets_read"],
                            "tcp_packets_tracked": stats["tcp_packets_tracked"],
                            "flows": stats["flows"], "skipped": dict(ext.skipped),
                            "info": dict(ext.info)}
    verdict["max_abs_time_difference_ns"] = res["max_abs_time_diff_ns"]
    verdict["mismatches_by_field"] = dict(res["mismatches_by_field"])
    verdict["mismatch_total"] = res["mismatch_total"]
    verdict["first_mismatches"] = res["first"]
    verdict["end_state"] = {"poll": end["poll"], "flows_map": end["flows_map"],
                            "flows_pcap": end["flows_pcap"], "compared": end["compared"],
                            "mismatches_by_field": dict(end["mismatches_by_field"]),
                            "mismatch_total": end["mismatch_total"],
                            "first_mismatches": end["first"]}
    failed = []
    if res["mismatch_total"]:
        failed.append("mismatch")
    if end["mismatch_total"]:
        failed.append("end_state")
    if res["compared"] < min_pairs or len(res["compared_flows"]) < min_flows:
        failed.append("coverage")
    if accept_lost_updates and verdict["lost_updates"]["bound_exceeded"]:
        failed.append("lost_updates_bound")
    verdict["failed_checks"] = failed
    verdict["verdict"] = "FAIL" if failed else "PASS"
    if not failed:
        verdict["reason"] = "every compared pair and the end state agree"
        if accept_lost_updates and verdict["lost_updates"]["accepted"]:
            verdict["reason"] += (", %d flows accepted as lost updates of the sensor"
                                  % len(verdict["lost_updates"]["accepted"]))
    else:
        parts = []
        if "mismatch" in failed:
            parts.append("%d mismatches" % res["mismatch_total"])
        if "end_state" in failed:
            parts.append("%d end-state mismatches" % end["mismatch_total"])
        if "coverage" in failed:
            parts.append("coverage: %d compared pairs from %d flows, at least %d pairs from %d "
                         "flows are required" % (res["compared"], len(res["compared_flows"]),
                                                 min_pairs, min_flows))
        if "lost_updates_bound" in failed:
            parts.append("lost updates: %d flows explained, more than 0.1 %% of the %d flows "
                         "compared at the end state" % (
                             sum(1 for r in verdict["lost_updates"]["rejected"]
                                 if "removed_packets" in r or "withheld_packets" in r), end["compared"]))
        verdict["reason"] = "; ".join(parts)
    return verdict


EXIT = {"PASS": 0, "FAIL": 1, "INVALID": 2}


def main(argv=None):
    p = argparse.ArgumentParser(description="Compare the offline extractor with the sensor's "
                                            "flow map on a G3 capture.")
    p.add_argument("--capture-dir", required=True, metavar="DIR")
    p.add_argument("--polls", help="override DIR/%s" % POLLS_FILE)
    p.add_argument("--pcap", help="override DIR/%s" % PCAP_FILE)
    p.add_argument("--meta", help="override DIR/%s" % META_FILE)
    p.add_argument("--guard-ms", type=float, default=GUARD_MS)
    p.add_argument("--time-tolerance-ms", type=float, default=TIME_TOL_MS)
    p.add_argument("--min-pairs", type=int, default=MIN_PAIRS)
    p.add_argument("--min-flows", type=int, default=MIN_FLOWS)
    p.add_argument("--accept-lost-updates", action="store_true",
                   help="accept flows whose shortfall is explained by lost updates of the "
                        "sensor, whole packets or some of their counters (design note section "
                        "14, departures 1 and 2; off by default)")
    p.add_argument("--whole-packet-losses-only", action="store_true",
                   help="with --accept-lost-updates: only whole lost packets (departure 1)")
    p.add_argument("--exclude-shared-flow-ids", action="store_true",
                   help="leave out of the per-poll comparison the flows that share source "
                        "address, source port and destination port with another flow (design "
                        "note section 14, departure 3; off by default)")
    p.add_argument("--verdict", metavar="FILE", help="also write the verdict JSON here")
    args = p.parse_args(argv)
    if args.whole_packet_losses_only and not args.accept_lost_updates:
        p.error("--whole-packet-losses-only needs --accept-lost-updates")
    verdict = run(args.capture_dir, args.polls, args.pcap, args.meta, args.guard_ms,
                  args.time_tolerance_ms, args.min_pairs, args.min_flows, args.accept_lost_updates,
                  args.whole_packet_losses_only, args.exclude_shared_flow_ids)
    text = json.dumps(verdict, indent=2, sort_keys=True) + "\n"
    if args.verdict:
        with open(args.verdict, "w", encoding="utf-8") as fh:
            fh.write(text)
    sys.stdout.write(text)
    return EXIT[verdict["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
