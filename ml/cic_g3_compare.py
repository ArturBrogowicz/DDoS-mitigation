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

    ml/cic_g3_compare.py --capture-dir DIR [--verdict FILE]

Prints the JSON verdict; exit 0 PASS, 1 FAIL, 2 INVALID.
"""
import argparse
import collections
import hashlib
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
Polls = collections.namedtuple("Polls", "header stamps grown counts last_table")
IPPROTO_TCP = 6

POLLS_FILE = "flow_polls.jsonl"
PCAP_FILE = "server.pcap"
META_FILE = "capture_meta.json"


class Invalid(Exception):
    """The inputs cannot support a verdict."""


def _ip_int(text):
    return struct.unpack(">I", socket.inet_aton(text))[0]


def load_polls(path):
    """Polls(header, stamps, grown, counts, last_table) from the JSONL written by the capture
    script: `grown` holds, per poll, {key: Raw} of the flows whose packet count grew since the
    previous poll (the grew rule is applied here, on the map's own packet counts, independently
    of the extractor); `last_table` holds every TCP flow of the last poll. A malformed record
    raises Invalid."""
    try:
        return _load_polls(path)
    except (KeyError, IndexError, TypeError, AttributeError, ValueError, OverflowError) as e:
        raise Invalid("malformed record in %s: %s: %s" % (path, type(e).__name__, e))


def _load_polls(path):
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
                if prev.get(key, 0) >= row[8]:
                    continue
                prev[key] = row[8]
                this[key] = raw
            grown.append(this)
            last_table = table
    if header is None or not stamps:
        raise Invalid("no poll records in %s" % path)
    return Polls(header, stamps, grown, counts, last_table)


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


def compare(pcap_path, polls, guard_ms=GUARD_MS, time_tol_ms=TIME_TOL_MS):
    """Run the extractor on the capture at the recorded read times and compare. Returns the
    comparison record (counts, mismatches, end state) and the extractor."""
    stamps, grown = polls.stamps, polls.grown
    guard = int(guard_ms * 1e6)
    entries = [(s["real_before_ns"], guard, (s["real_after_ns"] - s["real_before_ns"]) + guard)
               for s in stamps]
    last = len(stamps) - 1
    sink = X.MemorySink()
    ext = X.Extractor(X.PollPlan.times(entries), sink, evict_idle=False, table_polls={last})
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

    def mismatch(into, label, key, field, a, b):
        into["mismatches_by_field"][field] += 1
        into["mismatch_total"] += 1
        if len(into["first"]) < MAX_LISTED:
            into["first"].append({"poll": label, "flow": _flow_name(key), "field": field,
                                  "map": a, "pcap": b})

    def offset_of(s):
        return ((s["real_before_ns"] - s["mono_before_ns"]) +
                (s["real_after_ns"] - s["mono_after_ns"])) // 2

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
    return res, ext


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
        time_tol_ms=TIME_TOL_MS, min_pairs=None, min_flows=None):
    """The verdict record for a capture directory."""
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
        loaded = load_polls(polls)
        res, ext = compare(pcap, loaded, guard_ms, time_tol_ms)
        if res["compared"] == 0:
            raise Invalid("no (flow, poll) pair could be compared (all excluded or none present)")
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
    verdict["failed_checks"] = failed
    verdict["verdict"] = "FAIL" if failed else "PASS"
    if not failed:
        verdict["reason"] = "every compared pair and the end state agree"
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
    p.add_argument("--verdict", metavar="FILE", help="also write the verdict JSON here")
    args = p.parse_args(argv)
    verdict = run(args.capture_dir, args.polls, args.pcap, args.meta, args.guard_ms,
                  args.time_tolerance_ms, args.min_pairs, args.min_flows)
    text = json.dumps(verdict, indent=2, sort_keys=True) + "\n"
    if args.verdict:
        with open(args.verdict, "w", encoding="utf-8") as fh:
            fh.write(text)
    sys.stdout.write(text)
    return EXIT[verdict["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
