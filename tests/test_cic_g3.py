"""The equivalence check of the offline extractor (ml/cic_g3_capture.py and ml/cic_g3_compare.py).

The capture script is tested offline: its arguments, plan, pure helpers and the layout of its
output with the root-only part replaced by a fake; nothing is started and no namespace is
touched. The comparison is tested on synthetic captures built by a small independent model of
the sensor: PASS, FAIL (counter, time, presence) and INVALID (drops, missing metadata, nothing
to compare), with the exclusions near a read."""
import ast
import io
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "ml"))
import cic_pcap as P

import cic_g3_capture as C
import cic_g3_compare as K

S = P.SECOND
T0 = 1700000000 * S
OFFSET = T0 - 5 * S                  # CLOCK_REALTIME minus CLOCK_MONOTONIC on the synthetic host
TCPDUMP_LATENCY = 30000              # the pcap stamp is this much later than the sensor's
SERVER = "10.0.0.1"


# ----------------------------------------------------------------------------------------
# a synthetic G3 capture: an independent model of the sensor, the packets, the reads
# ----------------------------------------------------------------------------------------

def sensor_state(packets, upto, lost=()):
    """Per flow, the counters the sensor would hold at real time `upto` (a plain restatement
    of xdp_ddos_filter.c:130-157; packets are (sensor real ns, src, sport, dport, payload, win)).
    A packet whose (time, src, sport) is in `lost` is a lost update: its time fields are written
    and some of its counter updates are not (the flow's first packet is never lost). `lost` is a
    set (the packet, payload and header counters are not updated) or a dict from (time, src,
    sport) to the set of counters not updated, from "pk", "pay", "hdr" and "max"."""
    st = {}
    for t, src, sp, dp, pay, win in sorted(packets):
        if t >= upto:
            break
        k = (src, sp, dp)
        if k not in st:
            st[k] = {"first": t, "last": t, "gap": 0, "pk": 1, "pay": pay, "hdr": 20,
                     "max": pay, "win": win}
            continue
        held = lost.get((t, src, sp), ()) if isinstance(lost, dict) else \
            ("pk", "pay", "hdr") if (t, src, sp) in lost else ()
        s = st[k]
        s["gap"] = max(s["gap"], t - s["last"])
        s["last"] = t
        if "pk" not in held:
            s["pk"] += 1
        if "pay" not in held:
            s["pay"] += pay
        if "hdr" not in held:
            s["hdr"] += 20
        if "max" not in held:
            s["max"] = max(s["max"], pay)
    return st


def base_packets():
    pk = []
    for k in range(1, 7):                       # flow A: bursts away from the reads at x.5 s
        for off in (0.10, 0.20, 0.30):
            pk.append((T0 + int((k + off) * S), "10.0.1.1", 40001, 80, 100 * k, 64240))
    for k in (1, 3, 5):                         # flow B: one packet at x.7 s, every other second
        pk.append((T0 + int((k + 0.7) * S), "10.0.1.2", 40002, 80, 10, 29200))
    for k in (3, 4):                            # flow C: appears at poll 3
        pk.append((T0 + int((k + 0.15) * S), "10.0.2.1", 50000, 443, 0, 1024))
    return pk


READS = [T0 + int((k + 0.5) * S) for k in range(1, 7)]


def write_capture(d, packets=None, reads=READS, meta=None, tamper=None, drop_from_pcap=None,
                  extra_rows=None, pcap_shift_ns=0, shift_fn=None, lost=(), drop_from_map=None,
                  other_dst=()):
    """`other_dst`: packets (sensor real ns, src, dst, sport, dport, payload, win) to a destination
    other than SERVER, counted by the sensor and the pcap like the others (the sensor's table is
    keyed by the full address tuple, so a flow of the same source and ports to another
    destination is a flow of its own)."""
    packets = base_packets() if packets is None else packets
    other = {}
    for t, src, dst, sp, dp, pay, win in other_dst:
        other.setdefault(dst, []).append((t, src, sp, dp, pay, win))
    os.makedirs(d, exist_ok=True)
    polls = os.path.join(d, K.POLLS_FILE)
    with open(polls, "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"kind": "header", "format_version": 1, "columns": list(C.FLOW_COLUMNS)})
                 + "\n")
        seen = [q for i, q in enumerate(sorted(packets)) if not (drop_from_map and drop_from_map(i, q))]
        for j, r in enumerate(reads):
            rows = []
            for (src, sp, dp), s in sensor_state(seen, r, lost).items():
                rows.append([src, SERVER, sp, dp, 6, s["first"] - OFFSET, s["last"] - OFFSET,
                             s["gap"], s["pk"], s["pay"], s["hdr"], s["max"], s["win"]])
            for dst, group in other.items():
                group = [q for i, q in enumerate(sorted(group))
                         if not (drop_from_map and drop_from_map(-1 - i, q))]
                for (src, sp, dp), s in sensor_state(group, r).items():
                    rows.append([src, dst, sp, dp, 6, s["first"] - OFFSET, s["last"] - OFFSET,
                                 s["gap"], s["pk"], s["pay"], s["hdr"], s["max"], s["win"]])
            rows += (extra_rows or [])
            if tamper:
                tamper(j, rows)
            fh.write(json.dumps({"kind": "poll", "poll": j, "mono_before_ns": r - OFFSET,
                                 "real_before_ns": r, "mono_after_ns": r + 3000000 - OFFSET,
                                 "real_after_ns": r + 3000000, "n_flows": len(rows),
                                 "flows": rows}) + "\n")
    recs = []
    for i, (t, src, sp, dp, pay, win) in enumerate(sorted(packets)):
        if drop_from_pcap and drop_from_pcap(i, t, src, sp):
            continue
        ip = P.ipv4_tcp(src, SERVER, sp, dp, payload=pay, win=win, carry=False)
        shift = pcap_shift_ns + (shift_fn(src, sp) if shift_fn else 0)
        recs.append((t + TCPDUMP_LATENCY + shift, P.frame(ip)))
    for dst, group in other.items():
        for i, (t, src, sp, dp, pay, win) in enumerate(sorted(group)):
            if drop_from_pcap and drop_from_pcap(-1 - i, t, src, sp):
                continue
            ip = P.ipv4_tcp(src, dst, sp, dp, payload=pay, win=win, carry=False)
            recs.append((t + TCPDUMP_LATENCY + pcap_shift_ns, P.frame(ip)))
    if other:
        recs.sort(key=lambda rec: rec[0])
    with open(os.path.join(d, K.PCAP_FILE), "wb") as fh:
        fh.write(P.pcap_bytes(recs, nano=True))
    m = {"status": "complete",
         "tcpdump": {"returncode": 0, "nano": True,
                     "summary": {"captured": len(recs), "received_by_filter": len(recs),
                                 "dropped_by_kernel": 0, "dropped_by_interface": None}}}
    if meta is not None:
        m = meta(m)
    if m is not None:
        with open(os.path.join(d, K.META_FILE), "w", encoding="utf-8") as fh:
            json.dump(m, fh)
    return d


class CompareTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        # the synthetic captures are small: the coverage floor has its own tests
        for name, value in (("MIN_PAIRS", 1), ("MIN_FLOWS", 1)):
            patcher = mock.patch.object(K, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def cap(self, **kw):
        return write_capture(os.path.join(self.tmp, "cap"), **kw)

    def test_pass_on_a_faithful_capture(self):
        v = K.run(self.cap())
        self.assertEqual(v["verdict"], "PASS", v)
        self.assertEqual(v["mismatch_total"], 0)
        c = v["counts"]
        self.assertEqual(c["polls"], 6)
        self.assertGreater(c["compared"], 8)
        self.assertEqual(c["compared"] + c["excluded"], c["pairs_union"])
        self.assertEqual(v["extractor"]["skipped"]["non_ipv4"], 0)
        self.assertLess(max(v["max_abs_time_difference_ns"].values()), 1e6)
        self.assertEqual(len(v["inputs"]["pcap_sha256"]), 64)

    def test_main_prints_the_verdict_and_exits_zero_on_pass(self):
        d = self.cap()
        vf = os.path.join(self.tmp, "v.json")
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = K.main(["--capture-dir", d, "--verdict", vf])
        self.assertEqual(rc, 0)
        with open(vf, encoding="utf-8") as fh:
            self.assertEqual(json.loads(out.getvalue()), json.load(fh))
        self.assertEqual(json.loads(out.getvalue())["verdict"], "PASS")

    def test_fail_on_a_wrong_integer_counter(self):
        def tamper(j, rows):
            if j == 3:
                for r in rows:
                    if r[2] == 40001:
                        r[9] += 1                       # one payload byte too many
        d = self.cap(tamper=tamper)
        v = K.run(d)
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["mismatches_by_field"], {"fwd_payload_bytes": 1})
        self.assertEqual(v["first_mismatches"][0]["flow"], "10.0.1.1:40001->10.0.0.1:80")
        self.assertEqual(v["first_mismatches"][0]["poll"], 3)
        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(K.main(["--capture-dir", d]), 1)

    def test_every_integer_field_is_checked(self):
        for col, field in ((8, "fwd_packets"), (10, "fwd_hdr_bytes"), (11, "fwd_pkt_len_max"),
                           (12, "init_win")):
            def tamper(j, rows, col=col):
                if j == 2:
                    for r in rows:
                        if r[2] == 40001:
                            r[col] += 1
            v = K.run(self.cap(tamper=tamper))
            self.assertEqual(v["verdict"], "FAIL", field)
            self.assertIn(field, v["mismatches_by_field"])

    def test_time_fields_within_one_millisecond_pass_and_beyond_fail(self):
        v = K.run(self.cap(pcap_shift_ns=900000))
        self.assertEqual(v["verdict"], "PASS", v["first_mismatches"])
        v = K.run(self.cap(pcap_shift_ns=1500000))
        self.assertEqual(v["verdict"], "FAIL")
        self.assertIn("first_seen_ns", v["mismatches_by_field"])
        self.assertIn("last_seen_ns", v["mismatches_by_field"])
        self.assertNotIn("iat_max_ns", v["mismatches_by_field"])      # a constant shift cancels

    def test_a_wrong_largest_gap_is_a_time_mismatch(self):
        def tamper(j, rows):
            if j == 4:
                for r in rows:
                    if r[2] == 40001:
                        r[7] += 5000000
        v = K.run(self.cap(tamper=tamper))
        self.assertEqual(v["verdict"], "FAIL")
        self.assertIn("iat_max_ns", v["mismatches_by_field"])

    def test_a_packet_missing_from_the_pcap_is_a_count_mismatch(self):
        v = K.run(self.cap(drop_from_pcap=lambda i, t, src, sp: sp == 40001 and t == T0 + int(3.2 * S)))
        self.assertEqual(v["verdict"], "FAIL")
        self.assertIn("fwd_packets", v["mismatches_by_field"])
        self.assertIn("fwd_payload_bytes", v["mismatches_by_field"])

    def test_a_flow_only_in_the_map_or_only_in_the_pcap_is_a_presence_mismatch(self):
        extra = [["10.0.9.9", SERVER, 1111, 80, 6, 1, 2, 0, 3, 0, 60, 0, 100]]
        v = K.run(self.cap(extra_rows=extra))
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["mismatches_by_field"]["presence"], 1)       # it grows once, at poll 0
        self.assertEqual(v["first_mismatches"][0]["map"], "yes")
        self.assertEqual(v["first_mismatches"][0]["pcap"], "no")
        d = os.path.join(self.tmp, "cap2")
        write_capture(d, tamper=lambda j, rows: rows.clear() if j == 5 else None)
        v = K.run(d)
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["first_mismatches"][0]["map"], "no")

    def test_a_packet_within_50_ms_of_the_read_is_excluded_not_compared(self):
        # a flow-A packet 20 ms before read 2 is in the pcap but, as a race, not in the map
        t = READS[1] - 20000000
        packets = base_packets() + [(t, "10.0.1.1", 40001, 80, 7, 64240)]
        d = os.path.join(self.tmp, "cap")
        write_capture(d, packets=packets)
        # make the map ignore the extra packet at that read (it had not been counted yet)
        base = {j: sensor_state(base_packets(), r) for j, r in enumerate(READS)}

        def tamper(j, rows):
            if j == 1:
                rows[:] = []
                for (src, sp, dp), s in base[1].items():
                    rows.append([src, SERVER, sp, dp, 6, s["first"] - OFFSET, s["last"] - OFFSET,
                                 s["gap"], s["pk"], s["pay"], s["hdr"], s["max"], s["win"]])
        write_capture(d, packets=packets, tamper=tamper)
        v = K.run(d)
        self.assertEqual(v["verdict"], "PASS", v["first_mismatches"])
        self.assertGreaterEqual(v["counts"]["excluded_near"], 1)

    def test_the_same_race_outside_the_guard_fails(self):
        t = READS[1] - 120000000                                    # 120 ms before the read
        packets = base_packets() + [(t, "10.0.1.1", 40001, 80, 7, 64240)]
        base = {j: sensor_state(base_packets(), r) for j, r in enumerate(READS)}

        def tamper(j, rows):
            if j == 1:
                rows[:] = [[src, SERVER, sp, dp, 6, s["first"] - OFFSET, s["last"] - OFFSET, s["gap"],
                            s["pk"], s["pay"], s["hdr"], s["max"], s["win"]]
                           for (src, sp, dp), s in base[1].items()]
        v = K.run(write_capture(os.path.join(self.tmp, "cap"), packets=packets, tamper=tamper))
        self.assertEqual(v["verdict"], "FAIL")

    def test_a_boundary_packet_reported_one_poll_later_is_a_carry_over_not_a_mismatch(self):
        # flow D has one packet 0.5 ms before read 3. The map counted it at read 3; the capture
        # stamps it 0.93 ms later (inside the 1 ms tolerance), after the read, so the extractor
        # first reports it at read 4.
        t = READS[2] - 500000
        packets = base_packets() + [(t, "10.0.3.3", 41000, 80, 5, 1)]
        d = os.path.join(self.tmp, "cap")

        def shift(src, sp):
            return 900000 if sp == 41000 else 0
        write_capture(d, packets=packets, shift_fn=shift)
        v = K.run(d)
        self.assertEqual(v["verdict"], "PASS", v["first_mismatches"])
        self.assertEqual(v["counts"]["excluded_near"], 1)         # read 3: map yes, pcap no
        self.assertEqual(v["counts"]["excluded_carryover"], 1)    # read 4: pcap yes, map no

    def test_udp_and_other_non_tcp_rows_are_ignored(self):
        extra = [["10.0.1.50", SERVER, 5353, 53, 17, 1, 2, 0, 9, 9, 8, 9, 0]]
        v = K.run(self.cap(extra_rows=extra))
        self.assertEqual(v["verdict"], "PASS")
        self.assertEqual(v["counts"]["non_tcp_rows_ignored"], 6)

    def test_ipv6_tcp_in_the_pcap_is_skipped_by_the_extractor(self):
        d = self.cap()
        with open(os.path.join(d, K.PCAP_FILE), "ab") as fh:        # append a record: IPv6 frame
            fr = P.frame(b"\x60" + b"\x00" * 60, ethertype=0x86DD)
            fh.write(struct.pack("<IIII", 1700000007, 0, len(fr), len(fr)) + fr)
        v = K.run(d)
        self.assertEqual(v["verdict"], "PASS")
        self.assertEqual(v["extractor"]["skipped"]["non_ipv4"], 1)

    # ---- INVALID --------------------------------------------------------------------------

    def invalid(self, **kw):
        d = self.cap(**kw)
        with mock.patch("sys.stdout", io.StringIO()):
            rc = K.main(["--capture-dir", d])
        v = K.run(d)
        self.assertEqual((v["verdict"], rc), ("INVALID", 2), v)
        return v

    def test_a_nonzero_kernel_drop_count_is_invalid(self):
        def meta(m):
            m["tcpdump"]["summary"]["dropped_by_kernel"] = 3
            return m
        v = self.invalid(meta=meta)
        self.assertIn("dropped by kernel", v["reason"])
        self.assertNotIn("counts", v)                       # nothing was compared

    def test_a_nonzero_interface_drop_count_is_invalid(self):
        def meta(m):
            m["tcpdump"]["summary"]["dropped_by_interface"] = 1
            return m
        self.invalid(meta=meta)

    def test_a_missing_drop_count_or_exit_code_or_metadata_is_invalid(self):
        def no_count(m):
            m["tcpdump"]["summary"]["dropped_by_kernel"] = None
            return m

        def no_summary(m):
            m["tcpdump"].pop("summary")
            return m

        def bad_exit(m):
            m["tcpdump"]["returncode"] = 1
            return m

        def failed(m):
            m["status"] = "error"
            return m
        for f in (no_count, no_summary, bad_exit, failed, lambda m: None):
            self.invalid(meta=f)

    def test_nothing_to_compare_is_invalid(self):
        d = self.cap(packets=[(T0 + int(1.5 * S) - 1000, "10.0.1.1", 1, 80, 0, 1)])
        v = K.run(d)                                        # the one packet sits on read 1
        self.assertEqual(v["verdict"], "INVALID")
        self.assertIn("no (flow, poll) pair", v["reason"])

    def test_unreadable_inputs_are_invalid(self):
        d = self.cap()
        with open(os.path.join(d, K.POLLS_FILE), "a", encoding="utf-8") as fh:
            fh.write("not json\n")
        self.assertEqual(K.run(d)["verdict"], "INVALID")
        d2 = os.path.join(self.tmp, "empty")
        os.makedirs(d2)
        self.assertEqual(K.run(d2)["verdict"], "INVALID")
        d3 = self.cap()
        with open(os.path.join(d3, K.PCAP_FILE), "wb") as fh:
            fh.write(b"\x00" * 30)
        self.assertEqual(K.run(d3)["verdict"], "INVALID")

    def test_the_header_columns_are_checked(self):
        d = self.cap()
        path = os.path.join(d, K.POLLS_FILE)
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        hdr = json.loads(lines[0])
        hdr["columns"] = hdr["columns"][::-1]
        lines[0] = json.dumps(hdr)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        self.assertEqual(K.run(d)["verdict"], "INVALID")

    def test_the_grew_rule_on_the_map_side_is_independent_of_the_extractor(self):
        d = self.cap()
        grown = K.load_polls(os.path.join(d, K.POLLS_FILE)).grown
        # flow B gets a packet at x.7 for x = 1, 3, 5: the map grows it at reads 2, 4 and 6 only
        b = (P.ip4("10.0.1.2"), P.ip4(SERVER), 40002, 80, 6)
        self.assertEqual([j for j, g in enumerate(grown) if b in g], [1, 3, 5])


def many_flows_packets(n_flows=120, n_reads=12):
    """n_flows flows, each with one packet every second at x.1 s: every flow grows at every read."""
    pk = []
    for f in range(n_flows):
        for k in range(1, n_reads + 1):
            pk.append((T0 + int((k + 0.1) * S) + f * 1000, "10.0.1.%d" % (1 + f % 200),
                       40000 + f, 80, 10 + f, 64240))
    return pk


class CompareChecksTest(unittest.TestCase):
    """Malformed records, the Packets/s rule, coverage and the end state."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.d = os.path.join(self.tmp, "cap")

    def small(self, **kw):
        """A capture of the small synthetic kind, run with the coverage floor lowered."""
        write_capture(self.d, **kw)
        return K.run(self.d, min_pairs=1, min_flows=1)

    def rewrite(self, fn):
        path = os.path.join(self.d, K.POLLS_FILE)
        with open(path, encoding="utf-8") as fh:
            lines = [json.loads(line) for line in fh]
        fn(lines)
        with open(path, "w", encoding="utf-8") as fh:
            for rec in lines:
                fh.write(json.dumps(rec) + "\n")

    # ---- malformed records are INVALID, never FAIL ------------------------------------------

    def test_malformed_records_are_invalid_and_exit_two(self):
        def drop_flows(lines):
            del lines[3]["flows"]                                  # KeyError

        def short_row(lines):
            lines[3]["flows"][0] = lines[3]["flows"][0][:5]        # wrong width

        def null_counter(lines):
            lines[3]["flows"][0][8] = None                         # TypeError in the grew test

        def bad_address(lines):
            lines[3]["flows"][0][0] = 5                            # TypeError in inet_aton

        def string_counter(lines):
            lines[3]["flows"][0][8] = "7"                          # TypeError

        def flows_not_a_list(lines):
            lines[3]["flows"] = 5                                  # TypeError

        def record_is_a_list(lines):
            lines[3] = [1, 2]                                      # AttributeError

        def stamp_missing(lines):
            del lines[2]["real_before_ns"]                         # KeyError

        def stamp_not_int(lines):
            lines[2]["real_before_ns"] = "x"

        def flows_row_not_a_list(lines):
            lines[3]["flows"][0] = 7                               # TypeError on len()

        for fn in (drop_flows, short_row, null_counter, bad_address, string_counter,
                   flows_not_a_list, record_is_a_list, stamp_missing, stamp_not_int,
                   flows_row_not_a_list):
            write_capture(self.d)
            self.rewrite(fn)
            v = K.run(self.d, min_pairs=1, min_flows=1)
            self.assertEqual(v["verdict"], "INVALID", fn.__name__)
            self.assertTrue(v["reason"], fn.__name__)
            with mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(K.main(["--capture-dir", self.d, "--min-pairs", "1",
                                         "--min-flows", "1"]), 2, fn.__name__)

    def test_load_polls_raises_invalid_for_a_malformed_record(self):
        write_capture(self.d)
        self.rewrite(lambda lines: lines[2].pop("flows"))
        with self.assertRaises(K.Invalid):
            K.load_polls(os.path.join(self.d, K.POLLS_FILE))

    def test_malformed_metadata_is_invalid(self):
        write_capture(self.d)
        with open(os.path.join(self.d, K.META_FILE), "w", encoding="utf-8") as fh:
            json.dump([1, 2], fh)
        self.assertEqual(K.run(self.d, min_pairs=1, min_flows=1)["verdict"], "INVALID")
        with open(os.path.join(self.d, K.META_FILE), "w", encoding="utf-8") as fh:
            json.dump({"status": "complete", "tcpdump": 5}, fh)
        self.assertEqual(K.run(self.d, min_pairs=1, min_flows=1)["verdict"], "INVALID")

    # ---- the accepted statuses are stated in the verdict ------------------------------------

    def test_the_verdict_states_which_capture_statuses_are_accepted(self):
        v = self.small()
        self.assertEqual(v["parameters"]["accepted_capture_statuses"],
                         ["complete", "stopped_free_space", "teardown_error"])
        for status in ("teardown_error", "stopped_free_space"):
            def meta(m, status=status):
                m["status"] = status
                return m
            write_capture(self.d, meta=meta)
            v = K.run(self.d, min_pairs=1, min_flows=1)
            self.assertEqual((v["verdict"], v["capture_status"]), ("PASS", status))
        def failed(m):
            m["status"] = "stopped"
            return m
        write_capture(self.d, meta=failed)
        self.assertEqual(K.run(self.d, min_pairs=1, min_flows=1)["verdict"], "INVALID")

    # ---- Fwd Packets/s ----------------------------------------------------------------------

    def test_the_rate_rule_on_its_cases(self):
        tol = 1e6
        rate = lambda pk, d: pk / (d / 1e9) if d > 0 else 0.0              # noqa: E731
        agrees = lambda pk, da, db, ra=None, rb=None: K.rate_agrees(     # noqa: E731
            pk, da, db, tol, rate(pk, da) if ra is None else ra, rate(pk, db) if rb is None else rb)
        self.assertTrue(agrees(10, 5e6, 5e6))
        self.assertTrue(agrees(10, 5e6, 5.9e6))                           # durations within 1 ms
        self.assertTrue(agrees(10, 5e6, 4.1e6))
        self.assertTrue(agrees(10, 0, 0))                                 # both 0, as deployed
        self.assertTrue(agrees(10, 0, 0.9e6))                             # zero against < 1 ms
        self.assertTrue(agrees(10, 0.9e6, 0))
        self.assertTrue(agrees(2, 3e9, 3e9 + 1e6))
        self.assertFalse(agrees(10, 5e6, 5e6, rb=1000.0))                 # 3x too slow
        self.assertFalse(agrees(10, 5e6, 5e6, rb=rate(10, 5e6) * 1.5))
        self.assertFalse(agrees(10, 5e6, 5e6, ra=0.0))                    # 0 needs a duration <= 1 ms
        self.assertFalse(agrees(10, 3e6, 3e6, rb=0.0))
        self.assertFalse(agrees(10, 5e6, 5e6, rb=rate(10, 7e6)))              # a 7 ms rate

    def test_compare_pair_recomputes_the_rate_from_duration_and_count(self):
        a = X_raw(first=1000, last=6001000, iat=5000000, pk=10)
        b = X_raw(first=1000 + 77, last=6001000 + 77 + 800000, iat=5000000, pk=10)   # +0.8 ms
        bad, _d = K.compare_pair(a, b, 77, 1e6)
        self.assertEqual(bad, [])
        # the rate is compared only when the packet counts and durations agree: otherwise the
        # integer or the duration field carries the mismatch
        c = b._replace(last_seen_ns=b.last_seen_ns + 5000000)
        bad, _d = K.compare_pair(a, c, 77, 1e6)
        self.assertNotIn(K.RATE_FIELD, [f for f, _a, _b in bad])
        self.assertIn("duration_ns", [f for f, _a, _b in bad])
        d = b._replace(fwd_packets=11)
        bad, _d = K.compare_pair(a, d, 77, 1e6)
        self.assertEqual([f for f, _a, _b in bad if f in ("fwd_packets", K.RATE_FIELD)],
                         ["fwd_packets"])

    def test_a_rate_mismatch_is_a_fail(self):
        write_capture(self.d)
        with mock.patch.object(K, "rate_agrees", return_value=False):
            v = K.run(self.d, min_pairs=1, min_flows=1)
        self.assertEqual(v["verdict"], "FAIL")
        self.assertIn(K.RATE_FIELD, v["mismatches_by_field"])
        self.assertEqual(v["parameters"]["rate_field"], "fwd_packets_per_s")

    def test_the_rate_is_checked_on_faithful_captures(self):
        write_capture(self.d)
        with mock.patch.object(K, "rate_agrees", wraps=K.rate_agrees) as spy:
            v = K.run(self.d, min_pairs=1, min_flows=1)
        self.assertEqual(v["verdict"], "PASS")
        self.assertGreater(spy.call_count, 8)

    # ---- coverage ---------------------------------------------------------------------------

    def test_too_little_coverage_is_a_fail_with_the_reason_coverage(self):
        write_capture(self.d)                                   # a faithful capture, but small
        v = K.run(self.d)
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["failed_checks"], ["coverage"])
        self.assertTrue(v["reason"].startswith("coverage"))
        self.assertEqual(v["mismatch_total"], 0)
        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(K.main(["--capture-dir", self.d]), 1)

    def test_the_floor_is_1000_pairs_from_100_flows(self):
        self.assertEqual((K.MIN_PAIRS, K.MIN_FLOWS), (1000, 100))
        write_capture(self.d, packets=many_flows_packets(120, 12), reads=[T0 + int((k + 0.5) * S)
                                                                          for k in range(1, 13)])
        v = K.run(self.d)
        self.assertEqual(v["verdict"], "PASS", (v["reason"], v["counts"]))
        self.assertGreaterEqual(v["counts"]["compared"], 1000)
        self.assertGreaterEqual(v["counts"]["compared_flows"], 100)

    def test_each_half_of_the_floor_is_enforced_on_its_own(self):
        write_capture(self.d)
        v0 = K.run(self.d, min_pairs=1, min_flows=1)
        n, f = v0["counts"]["compared"], v0["counts"]["compared_flows"]
        self.assertEqual(K.run(self.d, min_pairs=n, min_flows=f)["verdict"], "PASS")
        v = K.run(self.d, min_pairs=n + 1, min_flows=f)
        self.assertEqual((v["verdict"], v["failed_checks"]), ("FAIL", ["coverage"]))
        v = K.run(self.d, min_pairs=n, min_flows=f + 1)
        self.assertEqual((v["verdict"], v["failed_checks"]), ("FAIL", ["coverage"]))

    def test_nothing_compared_stays_invalid_not_a_coverage_fail(self):
        write_capture(self.d, packets=[(T0 + int(1.5 * S) - 1000, "10.0.1.1", 1, 80, 0, 1)])
        self.assertEqual(K.run(self.d)["verdict"], "INVALID")

    # ---- the end state ----------------------------------------------------------------------

    def tamper_flow_b_at_the_last_read(self, col, delta):
        # flow C has its last packet at read 4 and does not grow at the last read, so only the
        # end state looks at it
        def tamper(j, rows):
            if j == len(READS) - 1:
                for r in rows:
                    if r[2] == 50000:
                        r[col] += delta
        return tamper

    def test_the_end_state_compares_every_flow_of_the_map_not_only_those_that_grew(self):
        v = self.small(tamper=self.tamper_flow_b_at_the_last_read(9, 1))
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["failed_checks"], ["end_state"])
        self.assertEqual(v["mismatch_total"], 0)                  # the per-poll check never saw it
        e = v["end_state"]
        self.assertEqual(e["mismatches_by_field"], {"fwd_payload_bytes": 1})
        self.assertEqual(e["first_mismatches"][0]["flow"], "10.0.2.1:50000->10.0.0.1:443")
        self.assertEqual((e["flows_map"], e["flows_pcap"]), (3, 3))

    def test_the_end_state_checks_each_integer_field_and_the_times(self):
        for col, field in ((10, "fwd_hdr_bytes"), (11, "fwd_pkt_len_max"), (12, "init_win"),
                           (8, "fwd_packets")):
            v = self.small(tamper=self.tamper_flow_b_at_the_last_read(col, 1))
            self.assertIn("end_state", v["failed_checks"], field)
            self.assertIn(field, v["end_state"]["mismatches_by_field"], field)
        v = self.small(tamper=self.tamper_flow_b_at_the_last_read(6, 2000000))   # last seen +2 ms
        self.assertEqual(v["end_state"]["mismatches_by_field"].keys() & {"last_seen_ns", "duration_ns"},
                         {"last_seen_ns", "duration_ns"})
        v = self.small(tamper=self.tamper_flow_b_at_the_last_read(6, 900000))    # +0.9 ms passes
        self.assertEqual(v["verdict"], "PASS", v["end_state"])

    def test_a_flow_on_one_side_only_at_the_end_is_an_end_state_mismatch(self):
        v = self.small(tamper=lambda j, rows: rows.clear() if j == len(READS) - 1 else None)
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["end_state"]["mismatches_by_field"], {"presence": 3})
        extra = [["10.0.9.9", SERVER, 1111, 80, 6, 1, 2, 0, 3, 0, 60, 0, 100]]

        def only_in_the_map(j, rows):
            if j == len(READS) - 1:
                rows.extend(extra)
        v = self.small(tamper=only_in_the_map)
        self.assertEqual(v["end_state"]["mismatches_by_field"], {"presence": 1})

    def test_a_faithful_capture_has_a_clean_end_state(self):
        v = self.small()
        self.assertEqual(v["verdict"], "PASS")
        self.assertEqual(v["end_state"]["mismatch_total"], 0)
        self.assertEqual(v["end_state"]["compared"], 3)

    def test_the_extractor_in_the_comparison_has_the_idle_eviction_off(self):
        # a flow idle for more than 60 s at the end: with the eviction on the extractor would
        # re-snapshot it; the comparison must not depend on that
        reads = [T0 + int((k + 0.5) * S) for k in (1, 30, 70, 80)]
        pk = [(T0 + int(1.2 * S), "10.0.1.1", 40001, 80, 5, 1),
              (T0 + int(79.9 * S), "10.0.1.2", 40002, 80, 5, 1)]
        write_capture(self.d, packets=pk, reads=reads)
        v = K.run(self.d, min_pairs=1, min_flows=1)
        self.assertEqual(v["verdict"], "PASS", v["first_mismatches"])
        self.assertIn("off", v["parameters"]["extractor_idle_eviction"])


class LostUpdatesTest(unittest.TestCase):
    """--accept-lost-updates --whole-packet-losses-only (design note section 14, departure 1): the
    sensor's counters lack packets that arrived together with another packet of the same flow."""

    A = "10.0.1.1"
    T_BASE = T0 + int(3.2 * S)             # a packet of flow A in the base capture

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.d = os.path.join(self.tmp, "cap")

    def base(self):
        """The base capture and 1000 flows of one packet each (at poll 1), so that the 0.1 %
        bound allows one accepted flow."""
        return base_packets() + [(T0 + int(1.15 * S) + f * 1000, "10.1.%d.%d" % (f // 250, f % 250 + 1),
                                  30000 + f, 80, 5, 1024) for f in range(1000)]

    def extra(self, offsets, pay=7):
        """Packets of flow A at T_BASE + each offset (ns), payload `pay` + index."""
        return [(self.T_BASE + off, self.A, 40001, 80, pay + i, 64240)
                for i, off in enumerate(offsets)]

    def lost_capture(self, offsets, lost_idx=None, pay=7, **kw):
        """Base packets plus extra packets of flow A; those at `lost_idx` (default: all) are lost
        updates of the sensor."""
        extra = self.extra(offsets, pay)
        lost = {(t, src, sp) for i, (t, src, sp, _d, _p, _w) in enumerate(extra)
                if lost_idx is None or i in lost_idx}
        write_capture(self.d, packets=self.base() + extra, lost=lost, **kw)

    def run_on(self, **kw):
        return K.run(self.d, min_pairs=1, min_flows=1, accept_lost_updates=True,
                     whole_packet_losses_only=True, **kw)

    def run_off(self, **kw):
        return K.run(self.d, min_pairs=1, min_flows=1, **kw)

    def rejected_reasons(self, v):
        return [r["reason"] for r in v["lost_updates"]["rejected"]]

    # ---- the option is off by default and then changes nothing --------------------------------

    def test_the_option_is_off_by_default_and_the_verdict_has_no_section(self):
        self.lost_capture([5000])
        v = self.run_off()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertNotIn("lost_updates", v)
        self.assertEqual(v, K.run(self.d, min_pairs=1, min_flows=1, accept_lost_updates=False))
        self.assertEqual(v["mismatches_by_field"],
                         {"fwd_packets": 4, "fwd_payload_bytes": 4, "fwd_hdr_bytes": 4,
                          "iat_mean_us": 4})
        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(K.main(["--capture-dir", self.d, "--min-pairs", "1", "--min-flows", "1"]), 1)

    def test_with_nothing_to_accept_the_verdict_equals_the_one_without_the_option(self):
        def tamper(j, rows):
            if j == 3:
                for r in rows:
                    if r[2] == 40001:
                        r[9] += 1
        for kw in ({}, {"tamper": tamper}, {"extra_rows": [["10.0.9.9", SERVER, 1111, 80, 6, 1, 2,
                                                            0, 3, 0, 60, 0, 100]]}):
            write_capture(self.d, **kw)
            off, on = self.run_off(), self.run_on()
            section = on.pop("lost_updates")
            self.assertEqual(on, off)
            self.assertTrue(section["enabled"])
            self.assertEqual(section["accepted"], [])
            self.assertEqual(section["mismatch_total_before"], section["mismatch_total_after"])

    # ---- acceptance -----------------------------------------------------------------------------

    def test_one_lost_packet_within_10_us_is_accepted(self):
        self.lost_capture([5000])
        v = self.run_on()
        self.assertEqual(v["verdict"], "PASS", (v["reason"], v["first_mismatches"]))
        self.assertEqual((v["mismatch_total"], v["end_state"]["mismatch_total"]), (0, 0))
        self.assertEqual(v["mismatches_by_field"], {})
        self.assertEqual(v["first_mismatches"], [])
        lu = v["lost_updates"]
        self.assertEqual(lu["bounds"], {"max_gap_ns": 10000, "max_packets_per_flow": 3,
                                        "max_share_of_end_state_flows": 0.001,
                                        "max_subsets_per_flow": K.LOST_MAX_SUBSETS})
        self.assertEqual((lu["counts"]["accepted"], lu["counts"]["rejected"]), (1, 0))
        self.assertEqual(lu["mismatch_total_before"], {"per_poll": 16, "end_state": 4})
        self.assertEqual(lu["mismatch_total_after"], {"per_poll": 0, "end_state": 0})
        (flow,) = lu["accepted"]
        self.assertEqual(flow["flow"], "10.0.1.1:40001->10.0.0.1:80")
        self.assertEqual(flow["deficit"], {"packets": 1, "payload_bytes": 7, "header_bytes": 20})
        (pkt,) = flow["removed_packets"]
        self.assertEqual(pkt["timestamp_ns"], self.T_BASE + 5000 + TCPDUMP_LATENCY)
        self.assertEqual((pkt["payload_bytes"], pkt["header_bytes"], pkt["gap_to_nearest_neighbour_ns"]),
                         (7, 20, 5000))
        self.assertEqual((pkt["tcp_flags"], pkt["tcp_flag_names"]), (0x10, "A"))
        self.assertIn("1 flows accepted", v["reason"])
        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(K.main(["--capture-dir", self.d, "--min-pairs", "1", "--min-flows", "1",
                                     "--accept-lost-updates",
                                     "--whole-packet-losses-only"]), 0)

    def test_the_gap_bound_of_10_us_is_inclusive(self):
        self.lost_capture([10000])
        self.assertEqual(self.run_on()["verdict"], "PASS")
        self.lost_capture([10001])
        v = self.run_on()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["lost_updates"]["accepted"], [])

    def test_a_lost_packet_more_than_10_us_from_any_neighbour_is_not_accepted(self):
        self.lost_capture([20000])
        v = self.run_on()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["failed_checks"], ["mismatch", "end_state"])
        self.assertEqual(v["lost_updates"]["counts"]["accepted"], 0)
        self.assertIn("no forward packet within 10000 ns", self.rejected_reasons(v)[0])
        self.assertEqual(v["mismatch_total"], v["lost_updates"]["mismatch_total_before"]["per_poll"])
        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(K.main(["--capture-dir", self.d, "--min-pairs", "1", "--min-flows", "1",
                                     "--accept-lost-updates",
                                     "--whole-packet-losses-only"]), 1)

    def test_the_neighbour_may_be_earlier_or_later(self):
        # the lost packet 4 us before the base packet; the base packet has the later stamp
        self.lost_capture([-4000])
        v = self.run_on()
        self.assertEqual(v["verdict"], "PASS", v["lost_updates"]["rejected"])
        (pkt,) = v["lost_updates"]["accepted"][0]["removed_packets"]
        self.assertEqual(pkt["gap_to_nearest_neighbour_ns"], 4000)

    # ---- never accepted -------------------------------------------------------------------------

    def test_a_map_surplus_is_never_accepted(self):
        # the map counted a packet that the capture does not hold
        extra = self.extra([5000])
        write_capture(self.d, packets=self.base() + extra,
                      drop_from_pcap=lambda i, t, src, sp: t == extra[0][0] and sp == 40001)
        v = self.run_on()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["lost_updates"]["accepted"], [])
        self.assertIn("the map holds more than the extractor", self.rejected_reasons(v)[0])
        self.assertEqual(v["lost_updates"]["rejected"][0]["deficit"]["packets"], -1)

    def test_equal_packet_counts_are_not_a_deficit(self):
        def tamper(j, rows):
            if j == len(READS) - 1:
                for r in rows:
                    if r[2] == 40001:
                        r[12] += 1                                   # the initial window differs
        write_capture(self.d, tamper=tamper)
        v = self.run_on()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertIn("not lower", self.rejected_reasons(v)[0])

    def test_a_deficit_of_three_packets_is_accepted_and_of_four_is_not(self):
        self.lost_capture([2000, 4000, 6000])
        v = self.run_on()
        self.assertEqual(v["verdict"], "PASS", v["lost_updates"]["rejected"])
        self.assertEqual([p["timestamp_ns"] - TCPDUMP_LATENCY - self.T_BASE
                          for p in v["lost_updates"]["accepted"][0]["removed_packets"]],
                         [2000, 4000, 6000])
        self.lost_capture([2000, 4000, 6000, 8000])
        v = self.run_on()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertIn("deficit of 4 packets is above 3", self.rejected_reasons(v)[0])

    def test_a_subset_that_fixes_the_counts_but_not_the_time_fields_is_not_accepted(self):
        def late_gap(j, rows):
            if j == len(READS) - 1:
                for r in rows:
                    if r[2] == 40001:
                        r[7] += 5000000                              # the largest gap, 5 ms too long
        self.lost_capture([5000], tamper=late_gap)
        v = self.run_on()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["lost_updates"]["accepted"], [])
        self.assertIn("does not agree", self.rejected_reasons(v)[0])
        self.assertEqual(v["lost_updates"]["rejected"][0]["subsets_replayed"], 1)
        self.assertIn("iat_max_ns", v["end_state"]["mismatches_by_field"])

    def test_a_flow_with_a_time_mismatch_only_is_not_a_candidate(self):
        def tamper(j, rows):
            if j == len(READS) - 1:
                for r in rows:
                    if r[2] == 50000:
                        r[6] += 2000000
        write_capture(self.d, tamper=tamper)
        v = self.run_on()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["lost_updates"]["counts"]["flows_with_integer_mismatch"], 0)
        self.assertEqual(v["lost_updates"]["rejected"], [])

    def test_a_flow_missing_on_one_side_is_not_accepted(self):
        write_capture(self.d, tamper=lambda j, rows: rows.clear() if j == len(READS) - 1 else None)
        v = self.run_on()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["lost_updates"]["accepted"], [])

    def test_the_other_flows_mismatches_stay_and_the_accepted_ones_leave_the_lists(self):
        def tamper(j, rows):
            if j == 1:
                for r in rows:
                    if r[2] == 40002:
                        r[9] += 1
        self.lost_capture([5000], tamper=tamper)
        off, on = self.run_off(), self.run_on()
        self.assertEqual(on["mismatches_by_field"], {"fwd_payload_bytes": 1})
        self.assertEqual([m["flow"] for m in on["first_mismatches"]], ["10.0.1.2:40002->10.0.0.1:80"])
        self.assertEqual(on["lost_updates"]["mismatch_total_before"]["per_poll"], off["mismatch_total"])
        self.assertEqual(on["lost_updates"]["mismatch_total_after"], {"per_poll": 1, "end_state": 0})
        self.assertEqual(on["verdict"], "FAIL")
        self.assertEqual(on["failed_checks"], ["mismatch"])
        self.assertEqual(on["lost_updates"]["counts"]["accepted"], 1)

    # ---- the 0.1 % bound ------------------------------------------------------------------------

    def many(self, n_flows, lost_flows, n_reads=4):
        """n_flows flows with one packet per second; each flow in `lost_flows` has a second packet
        500 ns after its packet of the second second, which the sensor does not count."""
        pk = many_flows_packets(n_flows, n_reads)
        extra = []
        for f in lost_flows:
            t = T0 + int(2.1 * S) + f * 1000 + 500
            extra.append((t, "10.0.1.%d" % (1 + f % 200), 40000 + f, 80, 5, 64240))
        lost = {(t, src, sp) for t, src, sp, _d, _p, _w in extra}
        reads = [T0 + int((k + 0.5) * S) for k in range(1, n_reads + 1)]
        write_capture(self.d, packets=pk + extra, reads=reads, lost=lost)
        return self.run_on()

    def test_the_bound_of_one_in_a_thousand_flows_just_under_and_just_over(self):
        v = self.many(1000, [17])                                   # 1 of 1000: at the bound
        self.assertEqual((v["verdict"], v["lost_updates"]["counts"]["accepted"]), ("PASS", 1))
        v = self.many(1000, [17, 18])                               # 2 of 1000: over
        lu = v["lost_updates"]
        self.assertEqual(v["verdict"], "FAIL")
        self.assertIn("lost_updates_bound", v["failed_checks"])
        self.assertTrue(lu["bound_exceeded"])
        self.assertEqual((lu["accepted"], lu["counts"]["accepted"]), ([], 0))
        self.assertEqual(len(lu["rejected"]), 2)
        self.assertIn("exceed 0.1 %", lu["rejected"][0]["reason"])
        self.assertEqual(lu["mismatch_total_before"], lu["mismatch_total_after"])
        self.assertEqual(v["mismatch_total"], lu["mismatch_total_before"]["per_poll"])
        self.assertIn("lost updates: 2 flows explained", v["reason"])

    def test_the_bound_scales_with_the_flows_compared_at_the_end_state(self):
        v = self.many(2000, [17, 1500], n_reads=3)                  # 2 of 2000: at the bound
        self.assertEqual((v["verdict"], v["lost_updates"]["counts"]["accepted"]), ("PASS", 2))
        self.assertEqual(v["lost_updates"]["counts"]["end_state_flows_compared"], 2000)
        v = self.many(1999, [17, 1500], n_reads=3)                  # 2 of 1999: over
        self.assertEqual(v["verdict"], "FAIL")

    # ---- the search -----------------------------------------------------------------------------

    def test_the_first_subset_in_the_fixed_order_is_taken_and_the_run_is_deterministic(self):
        # two packets of the same size 1 us apart: either one explains the deficit
        extra = [(self.T_BASE + 3000, self.A, 40001, 80, 7, 64240),
                 (self.T_BASE + 4000, self.A, 40001, 80, 7, 64240)]
        write_capture(self.d, packets=self.base() + extra,
                      lost={(extra[1][0], self.A, 40001)})
        first = self.run_on()
        again = self.run_on()
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(again, sort_keys=True))
        self.assertEqual(first["verdict"], "PASS", first["lost_updates"]["rejected"])
        (pkt,) = first["lost_updates"]["accepted"][0]["removed_packets"]
        self.assertEqual(pkt["timestamp_ns"], extra[0][0] + TCPDUMP_LATENCY)

    def test_the_cap_on_the_subsets_examined_means_not_accepted(self):
        self.lost_capture([5000])                   # candidates: the base packet, then the lost one
        with mock.patch.object(K, "LOST_MAX_SUBSETS", 1):
            v = self.run_on()
        self.assertEqual(v["verdict"], "FAIL")
        (r,) = v["lost_updates"]["rejected"]
        self.assertTrue(r["subset_cap_hit"])
        self.assertEqual(r["subsets_examined"], 1)
        self.assertIn("cap of 1 subsets", r["reason"])
        with mock.patch.object(K, "LOST_MAX_SUBSETS", 2):
            v = self.run_on()
        self.assertEqual(v["verdict"], "PASS")
        self.assertFalse(v["lost_updates"]["accepted"][0]["subset_cap_hit"])

    def test_a_flow_that_loses_a_packet_late_still_agrees_at_the_polls_before(self):
        # the removed packet must not disturb the polls before the loss: packets of the flow
        # before the loss are all counted by both sides, so only the later polls differ
        self.lost_capture([5000])
        v = self.run_off()
        self.assertEqual(sorted({m["poll"] for m in v["first_mismatches"]}), [2, 3, 4, 5])
        self.assertEqual(self.run_on()["verdict"], "PASS")

    # ---- the checks that come first, the rate, the guard and the end-state-only fix -----------

    def test_the_invalid_run_checks_come_first_with_the_option_on(self):
        def kernel_drops(m):
            m["tcpdump"]["summary"]["dropped_by_kernel"] = 3
            return m

        def interface_drops(m):
            m["tcpdump"]["summary"]["dropped_by_interface"] = 1
            return m

        def no_count(m):
            m["tcpdump"]["summary"]["dropped_by_kernel"] = None
            return m

        def bad_exit(m):
            m["tcpdump"]["returncode"] = 1
            return m
        for f in (kernel_drops, interface_drops, no_count, bad_exit, lambda m: None):
            self.lost_capture([5000], meta=f)                    # a capture the option would accept
            v = self.run_on()
            self.assertEqual(v["verdict"], "INVALID", f.__name__)
            self.assertEqual(v["reason"], self.run_off()["reason"], f.__name__)
            self.assertNotIn("lost_updates", v)                  # the search never ran
            self.assertNotIn("counts", v)                        # nothing was compared
            with mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(K.main(["--capture-dir", self.d, "--min-pairs", "1", "--min-flows", "1",
                                         "--accept-lost-updates",
                                     "--whole-packet-losses-only"]), 2, f.__name__)
        self.lost_capture([5000])                                # a malformed record
        path = os.path.join(self.d, K.POLLS_FILE)
        with open(path, encoding="utf-8") as fh:
            lines = [json.loads(line) for line in fh]
        del lines[3]["flows"]
        with open(path, "w", encoding="utf-8") as fh:
            for rec in lines:
                fh.write(json.dumps(rec) + "\n")
        v = self.run_on()
        self.assertEqual(v["verdict"], "INVALID")
        self.assertIn("malformed record", v["reason"])
        self.assertNotIn("lost_updates", v)

    def test_a_subset_that_fixes_the_counts_but_leaves_a_rate_disagreement_is_not_accepted(self):
        self.lost_capture([5000])
        self.assertEqual(self.run_on()["verdict"], "PASS")
        real, state = K.rate_agrees, {"replayed": False, "after": 0}
        real_replay = K._replay

        def replay(*a, **kw):
            state["replayed"] = True
            return real_replay(*a, **kw)

        def rate(*a, **kw):
            if state["replayed"]:                       # the rule's verdict in the replay: disagree
                state["after"] += 1
                return False
            return real(*a, **kw)
        with mock.patch.object(K, "_replay", replay), mock.patch.object(K, "rate_agrees", rate):
            v = self.run_on()
        self.assertGreater(state["after"], 0)           # the replay compared the rate
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["lost_updates"]["accepted"], [])
        (r,) = v["lost_updates"]["rejected"]
        self.assertEqual(r["subsets_replayed"], 1)
        self.assertIn("does not agree", r["reason"])
        self.assertEqual(v["lost_updates"]["mismatch_total_before"], v["lost_updates"]["mismatch_total_after"])

    def test_the_guard_exclusion_applies_in_the_replay(self):
        # flow A has a counted packet and a lost one 5 us later, both 20 ms before read 2; the map
        # read the flow before either was counted (a race), so poll 1 is excluded by the guard
        t = READS[1] - 20000000
        extra = [(t, self.A, 40001, 80, 7, 64240), (t + 5000, self.A, 40001, 80, 8, 64240)]
        packets = self.base() + extra
        base = sensor_state(base_packets(), READS[1])[(self.A, 40001, 80)]

        def tamper(j, rows):
            if j == 1:
                for r in rows:
                    if r[2] == 40001:
                        r[5:13] = [base["first"] - OFFSET, base["last"] - OFFSET, base["gap"],
                                   base["pk"], base["pay"], base["hdr"], base["max"], base["win"]]
        write_capture(self.d, packets=packets, tamper=tamper, lost={(extra[1][0], self.A, 40001)})
        off = self.run_off()
        self.assertGreaterEqual(off["counts"]["excluded_near"], 1)
        self.assertNotIn(1, {m["poll"] for m in off["first_mismatches"]})
        v = self.run_on()
        self.assertEqual(v["verdict"], "PASS", (v["lost_updates"]["rejected"], v["first_mismatches"]))
        self.assertEqual(v["lost_updates"]["counts"]["accepted"], 1)

    def test_the_carry_over_exclusion_applies_in_the_replay(self):
        # flow D: a counted packet 0.5 ms before read 3 and a lost one 5 us later; the capture
        # stamps both 0.9 ms later, so the extractor first reports the flow at read 4 where the
        # map (whose count did not grow) has no pair: a carry-over, excluded (the lost packet is the
        # smaller one: the sensor updates the largest payload even for a lost update)
        t = READS[2] - 500000
        extra = [(t, "10.0.3.3", 41000, 80, 5, 1), (t + 5000, "10.0.3.3", 41000, 80, 4, 1)]
        write_capture(self.d, packets=self.base() + extra, lost={(extra[1][0], "10.0.3.3", 41000)},
                      shift_fn=lambda src, sp: 900000 if sp == 41000 else 0)
        off = self.run_off()
        self.assertGreaterEqual(off["counts"]["excluded_carryover"], 1)
        v = self.run_on()
        self.assertEqual(v["verdict"], "PASS", (v["lost_updates"]["rejected"], v["first_mismatches"]))
        self.assertEqual(v["lost_updates"]["counts"]["accepted"], 1)
        self.assertEqual(v["lost_updates"]["accepted"][0]["flow"], "10.0.3.3:41000->10.0.0.1:80")

    def test_a_flow_fixed_at_the_end_state_but_wrong_at_an_earlier_poll_is_not_accepted(self):
        def tamper(j, rows):
            if j == 1:                                   # before the loss: no subset can explain it
                for r in rows:
                    if r[2] == 40001:
                        r[9] += 1
        self.lost_capture([5000], tamper=tamper)
        v = self.run_on()
        lu = v["lost_updates"]
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(lu["accepted"], [])
        (r,) = lu["rejected"]
        self.assertEqual((r["deficit"]["packets"], r["subsets_replayed"]), (1, 1))
        self.assertIn("does not agree", r["reason"])
        self.assertEqual(lu["mismatch_total_before"], lu["mismatch_total_after"])
        self.assertIn("mismatch", v["failed_checks"])
        self.assertIn(1, {m["poll"] for m in v["first_mismatches"]})
        self.assertEqual(v["end_state"]["mismatch_total"], lu["mismatch_total_before"]["end_state"])
        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(K.main(["--capture-dir", self.d, "--min-pairs", "1", "--min-flows", "1",
                                     "--accept-lost-updates",
                                     "--whole-packet-losses-only"]), 1)


class PartialLostUpdatesTest(unittest.TestCase):
    """--accept-lost-updates (design note section 14, departures 1 and 2): the sensor's counters
    lack a whole packet, or some of a packet's counter updates, for packets that arrived together
    with another packet of the same flow; --whole-packet-losses-only keeps departure 1 alone."""

    A = "10.0.1.1"
    T_BASE = T0 + int(3.2 * S)             # a packet of flow A in the base capture (payload 300)

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.d = os.path.join(self.tmp, "cap")

    def base(self):
        """The base capture and 1000 flows of one packet each, so that the 0.1 % bound allows
        one accepted flow."""
        return base_packets() + [(T0 + int(1.15 * S) + f * 1000, "10.1.%d.%d" % (f // 250, f % 250 + 1),
                                  30000 + f, 80, 5, 1024) for f in range(1000)]

    def capture(self, offsets, held, pay=7, **kw):
        """Base packets plus packets of flow A at T_BASE + each offset (ns), payload `pay` + index;
        the sensor does not update, for the packet number i, the counters in held[i] (a set of
        "pk", "pay", "hdr", "max"); a packet without an entry is counted fully."""
        extra = [(self.T_BASE + off, self.A, 40001, 80, pay + i, 64240) for i, off in enumerate(offsets)]
        lost = {(t, src, sp): set(held[i]) for i, (t, src, sp, _d, _p, _w) in enumerate(extra) if i in held}
        write_capture(self.d, packets=self.base() + extra, lost=lost, **kw)
        return extra

    def run_on(self, **kw):
        return K.run(self.d, min_pairs=1, min_flows=1, accept_lost_updates=True, **kw)

    def run_whole(self, **kw):
        return K.run(self.d, min_pairs=1, min_flows=1, accept_lost_updates=True,
                     whole_packet_losses_only=True, **kw)

    def run_off(self, **kw):
        return K.run(self.d, min_pairs=1, min_flows=1, **kw)

    def accepted_one(self, v):
        self.assertEqual(v["verdict"], "PASS", (v["reason"], v.get("lost_updates", {}).get("rejected")))
        (flow,) = v["lost_updates"]["accepted"]
        self.assertEqual(flow["flow"], "10.0.1.1:40001->10.0.0.1:80")
        return flow

    def withheld_names(self, flow):
        return sorted(c for p in flow["withheld_packets"] for c in p["withheld_counters"])

    def reasons(self, v):
        return [r["reason"] for r in v["lost_updates"]["rejected"]]

    # ---- one packet loses one counter -----------------------------------------------------------

    def test_a_header_bytes_only_loss_is_accepted(self):
        self.capture([5000], {0: {"hdr"}})
        off = self.run_off()
        self.assertEqual(off["verdict"], "FAIL")
        self.assertEqual(set(off["mismatches_by_field"]), {"fwd_hdr_bytes"})
        v = self.run_on()
        flow = self.accepted_one(v)
        self.assertEqual(flow["deficit"], {"packets": 0, "payload_bytes": 0, "header_bytes": 20,
                                           "largest_payload": 0})
        self.assertEqual(flow["explained_by"], "departure 2")
        self.assertNotIn("removed_packets", flow)
        self.assertEqual(self.withheld_names(flow), ["header_bytes"])
        self.assertEqual(flow["partial_combinations_replayed"], 1)
        self.assertNotIn("reason", flow)
        self.assertEqual((v["mismatch_total"], v["end_state"]["mismatch_total"]), (0, 0))
        self.assertEqual(v["lost_updates"]["mismatch_total_after"], {"per_poll": 0, "end_state": 0})
        self.assertIn("1 flows accepted", v["reason"])

    def test_a_payload_bytes_only_loss_is_accepted(self):
        extra = self.capture([5000], {0: {"pay"}})
        flow = self.accepted_one(self.run_on())
        self.assertEqual(flow["deficit"]["payload_bytes"], 7)
        (pkt,) = flow["withheld_packets"]
        self.assertEqual(pkt["withheld_counters"], ["payload_bytes"])
        self.assertEqual((pkt["timestamp_ns"], pkt["payload_bytes"], pkt["gap_to_nearest_neighbour_ns"]),
                         (extra[0][0] + TCPDUMP_LATENCY, 7, 5000))

    def test_a_packet_count_only_loss_is_accepted(self):
        self.capture([5000], {0: {"pk"}})
        flow = self.accepted_one(self.run_on())
        self.assertEqual(flow["deficit"]["packets"], 1)
        self.assertEqual(self.withheld_names(flow), ["packet_count"])

    def test_a_largest_payload_only_loss_that_a_later_packet_repairs_is_accepted(self):
        # a payload of 350 is the largest of the flow at read 3; the sensor misses that update, and
        # the packets of the next second repair the field: no deficit at the end state
        self.capture([5000], {0: {"max"}}, pay=350)
        off = self.run_off()
        self.assertEqual(off["mismatches_by_field"], {"fwd_pkt_len_max": 1})
        self.assertEqual(off["end_state"]["mismatch_total"], 0)
        flow = self.accepted_one(self.run_on())
        self.assertEqual(flow["deficit"], {"packets": 0, "payload_bytes": 0, "header_bytes": 0,
                                           "largest_payload": 0})
        self.assertEqual(self.withheld_names(flow), ["largest_payload"])
        self.assertEqual(flow["explained_by"], "departure 2")

    def test_a_largest_payload_loss_that_persists_to_the_end_state_is_accepted(self):
        self.capture([5000], {0: {"max"}}, pay=900)
        off = self.run_off()
        self.assertEqual(off["end_state"]["mismatches_by_field"], {"fwd_pkt_len_max": 1})
        flow = self.accepted_one(self.run_on())
        self.assertEqual(flow["deficit"]["largest_payload"], 900 - 600)
        self.assertEqual(self.withheld_names(flow), ["largest_payload"])

    def test_two_counters_of_one_packet_are_accepted(self):
        self.capture([5000], {0: {"pk", "pay"}})
        flow = self.accepted_one(self.run_on())
        self.assertEqual(self.withheld_names(flow), ["packet_count", "payload_bytes"])

    def test_two_packets_with_different_withheld_parts(self):
        # (the payload and the count of one whole packet would be departure 1: no whole packet has no header)
        # one packet loses its payload update before read 3, the other its count update before read 5:
        # no single packet explains both
        extra = [(self.T_BASE + 3000, self.A, 40001, 80, 7, 64240),
                 (T0 + int(5.2 * S) + 3000, self.A, 40001, 80, 8, 64240)]
        write_capture(self.d, packets=self.base() + extra,
                      lost={(extra[0][0], self.A, 40001): {"pay"}, (extra[1][0], self.A, 40001): {"pk"}})
        flow = self.accepted_one(self.run_on())
        self.assertEqual(flow["deficit"], {"packets": 1, "payload_bytes": 7, "header_bytes": 0,
                                           "largest_payload": 0})
        self.assertEqual(len(flow["withheld_packets"]), 2)
        self.assertEqual(self.withheld_names(flow), ["packet_count", "payload_bytes"])
        self.assertEqual([p["withheld_counters"] for p in flow["withheld_packets"]],
                         [["payload_bytes"], ["packet_count"]])
        # (a packet within 10 us of the lost one explains the same counters equally well)
        self.assertEqual([round((p["timestamp_ns"] - TCPDUMP_LATENCY - T0) / S, 3)
                          for p in flow["withheld_packets"]], [3.2, 5.2])
        self.assertEqual(flow["explained_by"], "departure 2")
        for pkt in flow["withheld_packets"]:
            self.assertLessEqual(pkt["gap_to_nearest_neighbour_ns"], 10000)
            self.assertTrue(pkt["withheld_counters"])

    def test_three_packets_are_accepted_and_four_are_not(self):
        self.capture([2000, 4000, 6000], {0: {"hdr"}, 1: {"hdr"}, 2: {"hdr"}})
        flow = self.accepted_one(self.run_on())
        self.assertEqual(self.withheld_names(flow), ["header_bytes"] * 3)
        self.capture([2000, 4000, 6000, 8000], {0: {"hdr"}, 1: {"hdr"}, 2: {"hdr"}, 3: {"hdr"}})
        v = self.run_on()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["lost_updates"]["accepted"], [])
        self.assertIn("no combination", self.reasons(v)[0])

    # ---- departure 1 stays, and is reproducible alone ---------------------------------------------

    def test_a_whole_packet_loss_is_accepted_by_both_rules_as_departure_1(self):
        self.capture([5000], {0: {"pk", "pay", "hdr"}})
        both, whole = self.run_on(), self.run_whole()
        self.assertEqual(both["verdict"], "PASS")
        self.assertEqual(whole["verdict"], "PASS")
        (a,) = both["lost_updates"]["accepted"]
        (b,) = whole["lost_updates"]["accepted"]
        self.assertEqual(a["explained_by"], "departure 1")
        self.assertEqual(a["removed_packets"], b["removed_packets"])
        self.assertNotIn("withheld_packets", a)
        self.assertNotIn("explained_by", b)
        self.assertNotIn("partial_combinations_examined", a)

    def test_the_section_records_which_rule_was_applied(self):
        self.capture([5000], {0: {"hdr"}})
        self.assertEqual(self.run_on()["lost_updates"]["rule"], K.RULE_PARTIAL)
        self.assertEqual(self.run_whole()["lost_updates"]["rule"], K.RULE_WHOLE)
        self.assertIn("departures 1 and 2", K.RULE_PARTIAL)
        self.assertIn("departure 1 only", K.RULE_WHOLE)

    def test_a_partial_loss_is_not_accepted_with_whole_packet_losses_only(self):
        for held in ({"hdr"}, {"pay"}, {"pk"}, {"pk", "pay"}):
            self.capture([5000], {0: held})
            v = self.run_whole()
            self.assertEqual(v["verdict"], "FAIL", held)
            self.assertEqual(v["lost_updates"]["accepted"], [], held)
            self.assertNotIn("departure 2", self.reasons(v)[0])
            self.assertNotIn("largest_payload", v["lost_updates"]["rejected"][0]["deficit"])
        self.capture([5000], {0: {"max"}}, pay=350)
        v = self.run_whole()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertIn("not lower", self.reasons(v)[0])

    def test_the_options_are_checked(self):
        self.capture([5000], {0: {"hdr"}})
        with self.assertRaises(ValueError):
            K.run(self.d, min_pairs=1, min_flows=1, whole_packet_losses_only=True)
        with mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                K.main(["--capture-dir", self.d, "--whole-packet-losses-only"])
            self.assertEqual(cm.exception.code, 2)
            args = ["--capture-dir", self.d, "--min-pairs", "1", "--min-flows", "1"]
            self.assertEqual(K.main(args + ["--accept-lost-updates"]), 0)
            self.assertEqual(K.main(args + ["--accept-lost-updates", "--whole-packet-losses-only"]), 1)
            self.assertEqual(K.main(args), 1)

    def test_without_the_options_the_comparison_is_the_original_rule(self):
        self.capture([5000], {0: {"hdr"}})
        v = self.run_off()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertNotIn("lost_updates", v)
        self.assertEqual(v, K.run(self.d, min_pairs=1, min_flows=1, accept_lost_updates=False,
                                  whole_packet_losses_only=False))
        self.assertEqual(v["mismatches_by_field"]["fwd_hdr_bytes"], 4)

    # ---- never accepted ---------------------------------------------------------------------------

    def test_a_partial_loss_more_than_10_us_from_any_neighbour_is_not_accepted(self):
        for off, ok in ((10000, True), (10001, False), (20000, False)):
            self.capture([off], {0: {"hdr"}})
            v = self.run_on()
            self.assertEqual(v["verdict"], "PASS" if ok else "FAIL", off)
            if not ok:
                self.assertEqual(v["lost_updates"]["accepted"], [])
                self.assertIn("departure 2: no forward packet within 10000 ns", self.reasons(v)[0])

    def test_a_map_that_holds_more_than_the_extractor_is_never_accepted(self):
        # a field of the map above the extractor's at the end state, with a partial loss elsewhere
        for col, name in ((9, "payload"), (10, "header"), (11, "largest payload"), (8, "packet")):
            def tamper(j, rows, col=col):
                if j == len(READS) - 1:
                    for r in rows:
                        if r[2] == 40001:
                            r[col] += 1
            self.capture([5000], {0: {"hdr"}}, tamper=tamper)
            v = self.run_on()
            self.assertEqual(v["verdict"], "FAIL", name)
            self.assertEqual(v["lost_updates"]["accepted"], [], name)
            # packets and payload bytes fall short by the lost header only: the surplus of a field
            # that is not short is a surplus
            if name != "header":
                self.assertTrue(any("holds more" in r for r in self.reasons(v)), (name, self.reasons(v)))

    def test_a_surplus_with_no_loss_at_all_is_never_accepted(self):
        def tamper(j, rows):
            if j == len(READS) - 1:
                for r in rows:
                    if r[2] == 40001:
                        r[11] += 1
        write_capture(self.d, tamper=tamper)
        v = self.run_on()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["lost_updates"]["accepted"], [])
        self.assertIn("the map holds more than the extractor", self.reasons(v)[0])

    def test_a_surplus_at_a_poll_before_the_end_is_not_accepted(self):
        def tamper(j, rows):
            if j == 1:
                for r in rows:
                    if r[2] == 40001:
                        r[10] += 20
        self.capture([5000], {0: {"hdr"}}, tamper=tamper)
        v = self.run_on()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["lost_updates"]["accepted"], [])
        self.assertIn("does not agree", self.reasons(v)[0])
        self.assertIn(1, {m["poll"] for m in v["first_mismatches"]})

    def test_a_time_mismatch_is_not_explained_by_withheld_counters(self):
        def late_gap(j, rows):
            if j == len(READS) - 1:
                for r in rows:
                    if r[2] == 40001:
                        r[7] += 5000000
        self.capture([5000], {0: {"hdr"}}, tamper=late_gap)
        v = self.run_on()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["lost_updates"]["accepted"], [])
        self.assertIn("departure 2: ", self.reasons(v)[0])
        self.assertIn("does not agree", self.reasons(v)[0])
        self.assertIn("iat_max_ns", v["end_state"]["mismatches_by_field"])

    def test_the_withholding_extractor_keeps_time_and_withholds_only_the_chosen_counters(self):
        # three packets of one flow, the last one 400 ms after the second; the last has its packet count
        # and payload withheld, the second its header bytes: the time fields are those of all three
        t0 = T0
        recs = [(t0, P.frame(P.ipv4_tcp("10.0.1.1", SERVER, 40001, 80, payload=10, win=111, carry=False))),
                (t0 + 1000, P.frame(P.ipv4_tcp("10.0.1.1", SERVER, 40001, 80, payload=20, win=111, carry=False))),
                (t0 + 400000000, P.frame(P.ipv4_tcp("10.0.1.1", SERVER, 40001, 80, payload=30, win=111,
                                                    carry=False)))]
        path = os.path.join(self.tmp, "w.pcap")
        with open(path, "wb") as fh:
            fh.write(P.pcap_bytes(recs, nano=True))
        key = (K._ip_int("10.0.1.1"), K._ip_int(SERVER), 40001, 80, K.IPPROTO_TCP)
        linktype, by_fid = K._collect_packets(path, {(key[0], 40001, 80)})
        pkts = by_fid[(key[0], 40001, 80)]
        entries = [(t0 + 500000, 1000, 1000), (t0 + 500000000, 1000, 1000)]
        plain = K._replay(linktype, pkts, entries, 1).tables[1][key]
        self.assertEqual((plain.fwd_packets, plain.fwd_payload_bytes, plain.fwd_hdr_bytes, plain.fwd_pkt_len_max),
                         (3, 60, 60, 30))
        held = {pkts[1].no: K.W_HEADER, pkts[2].no: K.W_PACKETS | K.W_PAYLOAD}
        sink = K._replay(linktype, pkts, entries, 1, (key, pkts, held))
        early, late = sink.snapshots[(0, key)], sink.tables[1][key]
        self.assertEqual((early.fwd_packets, early.fwd_payload_bytes, early.fwd_hdr_bytes, early.fwd_pkt_len_max),
                         (2, 30, 20, 20))
        self.assertEqual((late.fwd_packets, late.fwd_payload_bytes, late.fwd_hdr_bytes, late.fwd_pkt_len_max),
                         (2, 30, 40, 30))
        self.assertEqual((late.first_seen_ns, late.last_seen_ns, late.iat_max_ns, late.init_win),
                         (t0, t0 + 400000000, 400000000 - 1000, 111))
        self.assertEqual((late.first_seen_ns, late.last_seen_ns, late.iat_max_ns),
                         (plain.first_seen_ns, plain.last_seen_ns, plain.iat_max_ns))
        # the growth rule of a poll sees the counted packets: a withheld count is no growth
        sink = K._replay(linktype, pkts, entries, 1, (key, pkts, {pkts[2].no: K.W_PACKETS}))
        self.assertEqual(sink.snapshots[(0, key)].fwd_packets, 2)
        self.assertNotIn((1, key), sink.snapshots)
        self.assertEqual(sink.tables[1][key].fwd_packets, 2)

    # ---- the bound, the cap, the order -------------------------------------------------------------

    def many(self, n_flows, lost_flows, n_reads=4):
        """n_flows flows with one packet per second; each flow in `lost_flows` has a second packet
        500 ns after its packet of the second second; the sensor does not update the counters
        lost_flows[f] for it."""
        pk = many_flows_packets(n_flows, n_reads)
        extra = [(T0 + int(2.1 * S) + f * 1000 + 500, "10.0.1.%d" % (1 + f % 200), 40000 + f, 80, 5,
                  64240) for f in lost_flows]
        lost = {(t, src, sp): lost_flows[sp - 40000] for t, src, sp, _d, _p, _w in extra}
        reads = [T0 + int((k + 0.5) * S) for k in range(1, n_reads + 1)]
        write_capture(self.d, packets=pk + extra, reads=reads, lost=lost)
        return self.run_on()

    def test_the_bound_counts_whole_and_partial_flows_together(self):
        whole, partial = {"pk", "pay", "hdr"}, {"hdr"}
        v = self.many(1000, {17: partial})                           # 1 of 1000: at the bound
        self.assertEqual((v["verdict"], v["lost_updates"]["counts"]["accepted"]), ("PASS", 1))
        v = self.many(1000, {17: whole, 18: partial})                # 2 of 1000: over
        lu = v["lost_updates"]
        self.assertEqual(v["verdict"], "FAIL")
        self.assertIn("lost_updates_bound", v["failed_checks"])
        self.assertTrue(lu["bound_exceeded"])
        self.assertEqual((lu["accepted"], lu["counts"]["accepted"], len(lu["rejected"])), ([], 0, 2))
        self.assertEqual(sorted(("removed_packets" in r, "withheld_packets" in r)
                                for r in lu["rejected"]), [(False, True), (True, False)])
        self.assertIn("exceed 0.1 %", lu["rejected"][0]["reason"])
        self.assertEqual(lu["mismatch_total_before"], lu["mismatch_total_after"])
        self.assertIn("lost updates: 2 flows explained", v["reason"])
        v = self.many(2000, {17: whole, 1500: partial}, n_reads=3)   # 2 of 2000: at the bound
        lu = v["lost_updates"]
        self.assertEqual((v["verdict"], lu["counts"]["accepted"]), ("PASS", 2))
        self.assertEqual(sorted(a["explained_by"] for a in lu["accepted"]),
                         ["departure 1", "departure 2"])
        v = self.many(1999, {17: whole, 1500: partial}, n_reads=3)   # 2 of 1999: over
        self.assertEqual(v["verdict"], "FAIL")

    def test_the_cap_on_the_combinations_examined_means_not_accepted(self):
        self.capture([5000], {0: {"hdr"}})       # candidates: the base packet, then the extra one
        with mock.patch.object(K, "LOST_MAX_SUBSETS", 3):
            v = self.run_on()
        self.assertEqual(v["verdict"], "FAIL")
        (r,) = v["lost_updates"]["rejected"]
        self.assertTrue(r["partial_cap_hit"])
        self.assertEqual(r["partial_combinations_examined"], 3)
        self.assertIn("cap of 3 combinations", r["reason"])
        with mock.patch.object(K, "LOST_MAX_SUBSETS", 4):       # (base packet, header bytes) is the 4th
            v = self.run_on()
        self.assertEqual(v["verdict"], "PASS")
        self.assertFalse(v["lost_updates"]["accepted"][0]["partial_cap_hit"])
        self.assertEqual(v["lost_updates"]["accepted"][0]["partial_combinations_examined"], 4)

    def test_the_whole_packet_search_shares_its_budget_with_the_partial_search(self):
        self.capture([5000], {0: {"pk", "pay"}})                # no whole packet explains it
        v = self.run_on()
        (a,) = v["lost_updates"]["accepted"]
        used = a["subsets_examined"] + a["partial_combinations_examined"]
        with mock.patch.object(K, "LOST_MAX_SUBSETS", used - 1):
            v = self.run_on()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertIn("cap of %d" % (used - 1), self.reasons(v)[0])

    def test_the_search_is_pruned_by_the_end_state_deficit_before_any_replay(self):
        self.capture([2000, 4000, 6000], {0: {"hdr"}, 1: {"pay", "hdr"}, 2: {"pk"}})
        v = self.run_on()
        flow = self.accepted_one(v)
        self.assertEqual(flow["deficit"], {"packets": 1, "payload_bytes": 8, "header_bytes": 40,
                                           "largest_payload": 0})
        self.assertGreater(flow["partial_combinations_examined"], 10 * flow["partial_combinations_replayed"])
        self.assertEqual(json.dumps(v, sort_keys=True), json.dumps(self.run_on(), sort_keys=True))

    def test_the_choices_of_a_packet_are_non_empty_and_offer_only_what_it_contributes(self):
        pay = K._Pkt(1, 0, b"", 5, 20, 0x10, 25, ())
        empty = K._Pkt(2, 0, b"", 0, 20, 0x10, 20, ())
        self.assertEqual(K._masks_of(pay), list(range(1, 16)))
        self.assertEqual(K._masks_of(empty), [K.W_PACKETS, K.W_HEADER, K.W_PACKETS | K.W_HEADER])

    def test_the_other_flows_mismatches_stay_and_the_accepted_ones_leave_the_lists(self):
        def tamper(j, rows):
            if j == 1:
                for r in rows:
                    if r[2] == 40002:
                        r[9] += 1
        self.capture([5000], {0: {"hdr"}}, tamper=tamper)
        off, on = self.run_off(), self.run_on()
        self.assertEqual(on["mismatches_by_field"], {"fwd_payload_bytes": 1})
        self.assertEqual([m["flow"] for m in on["first_mismatches"]], ["10.0.1.2:40002->10.0.0.1:80"])
        self.assertEqual(on["lost_updates"]["mismatch_total_before"]["per_poll"], off["mismatch_total"])
        self.assertEqual(on["failed_checks"], ["mismatch"])

    def test_the_invalid_run_checks_still_come_first(self):
        def kernel_drops(m):
            m["tcpdump"]["summary"]["dropped_by_kernel"] = 3
            return m
        self.capture([5000], {0: {"hdr"}}, meta=kernel_drops)
        v = self.run_on()
        self.assertEqual(v["verdict"], "INVALID")
        self.assertNotIn("lost_updates", v)

class SharedFlowIdsTest(unittest.TestCase):
    """--exclude-shared-flow-ids (design note section 14, departure 3): at a poll, a flow is left
    out of the per-poll comparison when another flow of the map's table or of the extractor's
    table has the same source address, source port and destination port and another destination
    address; the end state still compares every flow."""

    A = "10.0.1.1"
    CORR = "10.0.0.17"                       # SERVER (10.0.0.1) with one bit changed
    T_BASE = T0 + int(3.2 * S)

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.d = os.path.join(self.tmp, "cap")

    def corrupted(self, at=2.4, src=None, sport=40001, dport=80, dst=None):
        """One packet of flow A's connection with the destination address corrupted; it is
        stamped 0.1 s before the read at 2.5 s (poll 1), outside the 50 ms guard."""
        return [(T0 + int(at * S), src or self.A, dst or self.CORR, sport, dport, 0, 1024)]

    def capture(self, other=None, **kw):
        write_capture(self.d, other_dst=self.corrupted() if other is None else other, **kw)
        return self.d

    def run_off(self, **kw):
        return K.run(self.d, min_pairs=1, min_flows=1, **kw)

    def run_on(self, **kw):
        return K.run(self.d, min_pairs=1, min_flows=1, exclude_shared_flow_ids=True, **kw)

    # ---- the case of the fourth capture -----------------------------------------------------

    def test_without_the_option_the_corrupted_flow_is_a_presence_mismatch(self):
        self.capture()
        v = self.run_off()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["mismatches_by_field"], {"presence": 1})
        first = v["first_mismatches"][0]
        self.assertEqual((first["flow"], first["poll"], first["map"], first["pcap"]),
                         ("10.0.1.1:40001->10.0.0.17:80", 1, "yes", "no"))
        self.assertEqual(v["end_state"]["mismatch_total"], 0)
        self.assertNotIn("excluded_shared_id", v["counts"])
        self.assertNotIn("exclude_shared_flow_ids", v["parameters"])
        self.assertNotIn("shared_flow_ids", v)

    def test_with_the_option_the_pairs_of_both_flows_are_left_out(self):
        self.capture()
        off = self.run_off()
        v = self.run_on()
        self.assertEqual(v["verdict"], "PASS", (v["reason"], v["first_mismatches"]))
        c = v["counts"]
        # the corrupted flow's pair at poll 1 and the normal flow's pairs at polls 1 to 5
        self.assertEqual(c["excluded_shared_id"], 6)
        self.assertEqual(c["excluded"], c["excluded_near"] + c["excluded_carryover"] + 6)
        self.assertEqual(c["excluded_near"], off["counts"]["excluded_near"])
        self.assertEqual(c["compared"], off["counts"]["compared"] - 6)
        self.assertEqual(c["compared"] + c["excluded"], c["pairs_union"])
        self.assertEqual(c["pairs_union"], off["counts"]["pairs_union"])
        self.assertEqual(v["mismatch_total"], 0)
        self.assertEqual(v["end_state"]["compared"], 4)
        self.assertEqual(v["end_state"]["mismatch_total"], 0)
        self.assertIs(v["parameters"]["exclude_shared_flow_ids"], True)

    def test_the_verdict_lists_the_flows_left_out_with_their_polls(self):
        self.capture()
        sec = self.run_on()["shared_flow_ids"]
        self.assertEqual(sec["pairs_left_out"], 6)
        self.assertEqual(sec["flows_left_out"], 2)
        self.assertIn("departure 3", sec["rule"])
        by_flow = {f["flow"]: f for f in sec["flows"]}
        self.assertEqual(set(by_flow), {"10.0.1.1:40001->10.0.0.17:80", "10.0.1.1:40001->10.0.0.1:80"})
        corr = by_flow["10.0.1.1:40001->10.0.0.17:80"]
        norm = by_flow["10.0.1.1:40001->10.0.0.1:80"]
        self.assertEqual((corr["polls"], corr["pairs_left_out"]), ([1], 1))
        self.assertEqual((norm["polls"], norm["pairs_left_out"]), ([1, 2, 3, 4, 5], 5))
        self.assertEqual(corr["shares_ids_with"], ["10.0.1.1:40001->10.0.0.1:80"])
        self.assertEqual(norm["shares_ids_with"], ["10.0.1.1:40001->10.0.0.17:80"])

    def test_a_capture_without_shared_ids_is_unchanged_by_the_option(self):
        self.capture(other=[])
        off = self.run_off()
        on = self.run_on()
        self.assertEqual(on["counts"]["excluded_shared_id"], 0)
        self.assertEqual(on["shared_flow_ids"]["flows"], [])
        self.assertEqual(on["shared_flow_ids"]["pairs_left_out"], 0)
        del on["counts"]["excluded_shared_id"], on["shared_flow_ids"]
        del on["parameters"]["exclude_shared_flow_ids"]
        self.assertEqual(json.dumps(on, sort_keys=True), json.dumps(off, sort_keys=True))

    def test_option_off_by_name_is_the_default(self):
        self.capture()
        self.assertEqual(json.dumps(self.run_off(), sort_keys=True),
                         json.dumps(self.run_off(exclude_shared_flow_ids=False), sort_keys=True))

    # ---- the end state is unchanged ---------------------------------------------------------

    def test_a_counter_difference_of_a_shared_flow_at_the_end_state_still_fails(self):
        def tamper(j, rows):
            for r in rows:
                if r[1] == self.CORR and j in (3, 5):
                    r[8] += 1                       # the packet count, at poll 3 and at the last read
        self.capture(tamper=tamper)
        v = self.run_on()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["mismatch_total"], 0)           # both polls are left out
        self.assertEqual(v["end_state"]["mismatches_by_field"], {"fwd_packets": 1})
        self.assertEqual(v["failed_checks"], ["end_state"])
        self.assertEqual(v["end_state"]["first_mismatches"][0]["flow"], "10.0.1.1:40001->10.0.0.17:80")

    def test_a_shared_flow_missing_from_the_extractor_at_the_end_state_still_fails(self):
        self.capture(drop_from_pcap=lambda i, t, src, sp: i < 0)
        v = self.run_on()
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["end_state"]["mismatches_by_field"], {"presence": 1})

    # ---- what shares an identity ------------------------------------------------------------

    def test_a_flow_that_differs_in_source_port_destination_port_or_source_is_not_shared(self):
        base = self.capture(other=[])
        n_compared = self.run_off()["counts"]["compared"]
        for what, other in (("sport", self.corrupted(sport=40099)),
                            ("dport", self.corrupted(dport=8080)),
                            ("src", self.corrupted(src="10.0.9.9"))):
            write_capture(base, other_dst=other)
            off, on = self.run_off(), self.run_on()
            self.assertEqual(on["counts"]["excluded_shared_id"], 0, what)
            self.assertEqual(on["shared_flow_ids"]["flows"], [], what)
            self.assertEqual(on["counts"]["compared"], off["counts"]["compared"], what)
            self.assertGreater(on["counts"]["compared"], n_compared, what)
            self.assertEqual(on["verdict"], off["verdict"], what)

    def test_the_sibling_may_be_in_the_map_only(self):
        # the corrupted packet is not in the capture: the map's table holds a flow the extractor never saw
        self.capture(drop_from_pcap=lambda i, t, src, sp: i < 0)
        v = self.run_on()
        self.assertEqual(v["mismatch_total"], 0)
        self.assertEqual(v["counts"]["excluded_shared_id"], 6)
        self.assertEqual(v["failed_checks"], ["end_state"])

    def test_the_sibling_may_be_in_the_extractor_only(self):
        # the sensor did not see the corrupted packet: only the extractor's table holds the flow
        self.capture(drop_from_map=lambda i, q: i < 0)
        v = self.run_on()
        self.assertEqual(v["mismatch_total"], 0)
        c = v["counts"]
        self.assertEqual(c["excluded_shared_id"], 5)       # the normal flow at polls 1 to 5
        self.assertEqual([f["flow"] for f in v["shared_flow_ids"]["flows"]],
                         ["10.0.1.1:40001->10.0.0.1:80"])
        self.assertEqual(v["failed_checks"], ["end_state"])

    def test_a_sibling_that_appears_later_leaves_nothing_out_before_it(self):
        self.capture(other=self.corrupted(at=5.4))         # present from poll 4 (the read at 5.5 s)
        v = self.run_on()
        by_flow = {f["flow"]: f["polls"] for f in v["shared_flow_ids"]["flows"]}
        self.assertEqual(by_flow["10.0.1.1:40001->10.0.0.1:80"], [4, 5])

    # ---- coverage -----------------------------------------------------------------------------

    def test_the_coverage_floors_count_the_pairs_that_remain(self):
        self.capture()
        off = self.run_off()["counts"]
        n, flows = off["compared"], off["compared_flows"]
        v = K.run(self.d, min_pairs=n - 3, min_flows=flows)
        self.assertNotIn("coverage", v["failed_checks"])
        v = K.run(self.d, min_pairs=n - 3, min_flows=1, exclude_shared_flow_ids=True)
        self.assertIn("coverage", v["failed_checks"])
        self.assertEqual(v["counts"]["compared"], n - 6)
        v = K.run(self.d, min_pairs=1, min_flows=flows, exclude_shared_flow_ids=True)
        self.assertIn("coverage", v["failed_checks"])
        self.assertEqual(v["counts"]["compared_flows"], flows - 1)
        v = K.run(self.d, min_pairs=n - 6, min_flows=flows - 1, exclude_shared_flow_ids=True)
        self.assertEqual(v["verdict"], "PASS")

    # ---- with --accept-lost-updates ---------------------------------------------------------------

    def lost_capture(self, tamper=None):
        """A lost whole packet of the normal flow, 5 us after another packet of it, 1000
        one-packet flows (the 0.1 % bound), and the corrupted flow."""
        extra = [(self.T_BASE + 5000, self.A, 40001, 80, 7, 64240)]
        filler = [(T0 + int(1.15 * S) + f * 1000, "10.1.%d.%d" % (f // 250, f % 250 + 1),
                   30000 + f, 80, 5, 1024) for f in range(1000)]
        write_capture(self.d, packets=base_packets() + filler + extra, other_dst=self.corrupted(),
                      lost={(self.T_BASE + 5000, self.A, 40001)}, tamper=tamper)

    def test_the_polls_left_out_are_not_compared_polls_of_the_lost_update_search(self):
        def tamper(j, rows):
            if j == 2:                              # a difference no lost packet explains, at a shared poll
                for r in rows:
                    if r[2] == 40001 and r[1] == SERVER:
                        r[9] += 1
        self.lost_capture(tamper)
        both = dict(accept_lost_updates=True)
        v = self.run_on(**both)
        self.assertEqual(v["verdict"], "PASS", (v["reason"], v["lost_updates"]["rejected"]))
        (flow,) = v["lost_updates"]["accepted"]
        self.assertEqual(flow["flow"], "10.0.1.1:40001->10.0.0.1:80")
        self.assertEqual(v["mismatch_total"], 0)
        self.assertEqual(v["counts"]["excluded_shared_id"], 6)
        v = self.run_off(**both)                   # without the option the poll counts: not explained
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["lost_updates"]["accepted"], [])
        self.assertEqual(len(v["lost_updates"]["rejected"]), 1)

    def test_the_option_works_without_the_lost_update_rule_and_with_the_whole_packet_rule(self):
        self.lost_capture()
        v = self.run_on()                           # no acceptance: the lost packet still fails
        self.assertEqual(v["verdict"], "FAIL")
        self.assertNotIn("lost_updates", v)
        self.assertGreater(v["end_state"]["mismatch_total"], 0)
        v = self.run_on(accept_lost_updates=True, whole_packet_losses_only=True)
        self.assertEqual(v["verdict"], "PASS", v["reason"])
        self.assertEqual(v["counts"]["excluded_shared_id"], 6)

    # ---- the command line -------------------------------------------------------------------

    def test_the_command_line_option(self):
        d = self.capture()
        with mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(K.main(["--capture-dir", d, "--min-pairs", "1", "--min-flows", "1"]), 1)
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = K.main(["--capture-dir", d, "--min-pairs", "1", "--min-flows", "1",
                         "--exclude-shared-flow-ids"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.getvalue())["counts"]["excluded_shared_id"], 6)


def X_raw(first, last, iat, pk, pay=100, hdr=200, mx=50, win=64240):
    import cic_extract as X
    return X.Raw(first, last, iat, pk, pay, hdr, mx, win)


# ----------------------------------------------------------------------------------------
# the capture script (offline)
# ----------------------------------------------------------------------------------------

class FakeEnv:
    """Stands in for RealEnv: no root, no namespace, no tcpdump."""

    def __init__(self, args=None, out=None, fail_setup=False, interrupt_at=None, teardown_errors=()):
        self.calls = []
        self.fail_setup = fail_setup
        self.interrupt_at = interrupt_at
        self.reads = 0
        self.errors = list(teardown_errors)
        self.out = out

    def setup(self):
        self.calls.append("setup")
        if self.fail_setup:
            raise RuntimeError("no root")

    def start_capture(self):
        self.calls.append("start_capture")
        if self.out:
            with open(os.path.join(self.out, C.PCAP_FILE), "wb") as fh:
                fh.write(b"pcap")

    def start_traffic(self):
        self.calls.append("start_traffic")

    def stop_traffic(self):
        self.calls.append(("stop_traffic", self.reads))

    def launch_action(self, idx, action):
        self.calls.append(("launch", idx, action[1], action[2], self.reads))
        return {"kind": action[1], "bot": action[2], "real_ns": 1}

    def read_flows(self):
        if self.interrupt_at is not None and self.reads == self.interrupt_at:
            raise KeyboardInterrupt()
        self.reads += 1
        n = 1000 * self.reads
        return ({"mono_before_ns": n, "real_before_ns": n + 7, "mono_after_ns": n + 10,
                 "real_after_ns": n + 17},
                [["10.0.1.1", SERVER, 40000 + self.reads, 80, 6, 1, 2, 0, 1, 0, 20, 0, 5]])

    def teardown(self):
        self.calls.append("teardown")
        return {"returncode": 0, "summary": {"dropped_by_kernel": 0}}, list(self.errors)


class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.slept = []

    def __call__(self):
        return self.now

    def sleep(self, s):
        self.slept.append(s)
        self.now += s


class ArgsAndHelpersTest(unittest.TestCase):
    def test_defaults(self):
        a = C.parse_args(["--out", "x"])
        self.assertEqual((a.seconds, a.poll_interval, a.min_free_gib, a.tcpdump), (600.0, 1.0, 2.0, "tcpdump"))
        self.assertEqual((a.legit_per_profile, a.bots, a.snaplen), (6, 6, 160))
        self.assertEqual((a.flood_delay_ms, a.tcpdump_buffer_kib), (5, 262144))

    def test_bad_arguments_are_refused(self):
        for argv in ([], ["--out", "x", "--seconds", "0"], ["--out", "x", "--snaplen", "64"],
                     ["--out", "x", "--wave-seconds", "5"],
                     ["--out", "x", "--wave-seconds", "200", "--wave-period", "100"],
                     ["--out", "x", "--bots", "0"], ["--out", "x", "--min-free-gib", "-1"],
                     ["--out", "x", "--flood-delay-ms", "0"],
                     ["--out", "x", "--tcpdump-buffer-kib", "0"]):
            with self.assertRaises(SystemExit), mock.patch("sys.stderr", io.StringIO()):
                C.parse_args(argv)

    def test_wave_schedule_for_the_default_run(self):
        self.assertEqual(C.wave_schedule(600, 10, 100, 150),
                         [(10.0, 100.0), (160.0, 100.0), (310.0, 100.0), (460.0, 100.0)])

    def test_the_last_wave_is_cut_and_a_stub_is_dropped(self):
        self.assertEqual(C.wave_schedule(130, 10, 100, 150), [(10.0, 100.0)])
        self.assertEqual(C.wave_schedule(180, 10, 100, 150), [(10.0, 100.0), (160.0, 20.0)])
        self.assertEqual(C.wave_schedule(165, 10, 100, 150), [(10.0, 100.0)])
        self.assertEqual(C.wave_schedule(5, 10, 100, 150), [])

    def test_a_wave_starts_a_flood_then_slow_attackers_with_matching_lengths(self):
        acts = C.wave_actions(100)
        self.assertEqual([(a[1], a[2], a[3]) for a in acts],
                         [("wrk", 1, 6), ("wrk", 2, 4), ("slowloris", 3, 8), ("slowloris", 4, 30),
                          ("rudy", 5, 10), ("rudy", 6, 20)])
        for off, _k, _b, _p, length in acts:
            self.assertEqual(off + length, 100)

    def test_the_flood_is_one_thread_with_few_paced_connections(self):
        self.assertEqual((C.FLOOD_THREADS, C.FLOOD_CONNECTIONS), (1, (6, 4)))
        self.assertEqual(C.wrk_argv(6, 100, "http://10.0.0.1/", "/o/scripts/f.lua"),
                         ["wrk", "-t1", "-c6", "-d100s", "-s", "/o/scripts/f.lua", "http://10.0.0.1/"])
        src = C.flood_script(5)
        self.assertIn("function delay()", src)
        self.assertIn("return 5", src)
        lim = C.flood_limits(5)
        self.assertEqual((lim["max_requests_per_s_per_connection"], lim["max_requests_per_s"]),
                         (200.0, 2000.0))
        # about a tenth of the first attempt's 219,000 packets/s at most, at 3 packets a request
        self.assertLess(lim["max_requests_per_s"] * 3, 219000 / 10)

    def test_the_action_schedule_is_sorted_and_covers_every_wave(self):
        sched = C.action_schedule([(10.0, 100.0), (160.0, 100.0)])
        self.assertEqual(len(sched), 12)
        self.assertEqual([s[0] for s in sched], sorted(s[0] for s in sched))
        self.assertEqual(sched[0][:2], (10.0, 0))
        self.assertEqual(sched[-1][0], 168.0)

    def test_attacker_scripts_compile_and_carry_their_parameters(self):
        for body in (False, True):
            src = C.slow_script("10.0.0.1", 12, 77, body=body)
            ast.parse(src)
            self.assertIn('TARGET="10.0.0.1"', src)
            self.assertIn("N=12;", src)
            self.assertIn("DUR=77;", src)
            self.assertEqual("POST /?r=" in src, body)
            self.assertEqual("Content-Length: 1000000" in src, body)

    def test_tcpdump_command_is_ingress_only_in_the_server_namespace(self):
        argv = C.tcpdump_argv("tcpdump", "/o/server.pcap", 160, True)
        self.assertEqual(argv[:5], ["ip", "netns", "exec", "server_ns", "tcpdump"])
        self.assertEqual(argv[argv.index("-i") + 1], "veth_server")
        self.assertEqual(argv[argv.index("-Q") + 1], "in")
        self.assertEqual(argv[argv.index("-Z") + 1], "root")
        self.assertIn("--nano", argv)
        self.assertEqual(argv[-3:], ["-w", "/o/server.pcap", "tcp"])
        self.assertNotIn("--nano", C.tcpdump_argv("tcpdump", "/o/s.pcap", 160, False))

    def test_the_tcpdump_buffer_is_256_mib_by_default_and_can_be_set(self):
        self.assertEqual(C.tcpdump_argv("tcpdump", "/o/s.pcap", 160, True)[
            C.tcpdump_argv("tcpdump", "/o/s.pcap", 160, True).index("-B") + 1], "262144")
        argv = C.tcpdump_argv("tcpdump", "/o/s.pcap", 160, True, 1024)
        self.assertEqual(argv[argv.index("-B") + 1], "1024")

    def test_tcpdump_summary_parsing(self):
        text = ("tcpdump: listening on veth_server, link-type EN10MB (Ethernet), snapshot length 160 bytes\n"
                "^C1234 packets captured\n1300 packets received by filter\n"
                "66 packets dropped by kernel\n")
        self.assertEqual(C.parse_tcpdump_summary(text),
                         {"captured": 1234, "received_by_filter": 1300, "dropped_by_kernel": 66,
                          "dropped_by_interface": None})
        self.assertEqual(C.parse_tcpdump_summary("1 packet captured\n0 packets dropped by kernel")
                         ["captured"], 1)
        self.assertIsNone(C.parse_tcpdump_summary("nothing")["dropped_by_kernel"])

    def test_tcpdump_features_read_version_and_help_only(self):
        calls = []

        def fake_run(argv, **kw):
            calls.append(argv)
            out = "tcpdump version 4.99.6\nlibpcap" if argv[1] == "--version" else "[ --nano ]"
            return types.SimpleNamespace(stdout=out, stderr="")
        with mock.patch("subprocess.run", fake_run):
            self.assertEqual(C.tcpdump_features("tcpdump"), ("tcpdump version 4.99.6", True))
        self.assertEqual([c[1] for c in calls], ["--version", "--help"])
        with mock.patch("subprocess.run", side_effect=OSError):
            self.assertEqual(C.tcpdump_features("nope"), (None, False))

    def test_flow_row_converts_addresses_like_the_daemon_and_ports_to_host_order(self):
        k = types.SimpleNamespace(src_ip=struct.unpack("=I", socket.inet_aton("10.0.2.7"))[0],
                                  dst_ip=struct.unpack("=I", socket.inet_aton("10.0.0.1"))[0],
                                  src_port=socket.htons(40000), dst_port=socket.htons(80), proto=6)
        v = types.SimpleNamespace(first_seen_ns=5, last_seen_ns=9, iat_max_ns=2, fwd_packets=3,
                                  fwd_payload_bytes=100, fwd_hdr_bytes=60, fwd_pkt_len_max=70,
                                  init_win=1234)
        row = C.flow_row(k, v)
        self.assertEqual(row, ["10.0.2.7", "10.0.0.1", 40000, 80, 6, 5, 9, 2, 3, 100, 60, 70, 1234])
        self.assertEqual(len(row), len(C.FLOW_COLUMNS))
        self.assertEqual(C.FLOW_COLUMNS[:5], ("src_ip", "dst_ip", "src_port", "dst_port", "proto"))

    def test_prepare_out_refuses_a_directory_that_is_not_empty(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "o")
            C.prepare_out(out)
            self.assertTrue(os.path.isdir(os.path.join(out, "scripts")))
            with self.assertRaises(FileExistsError):
                C.prepare_out(out)                           # now it holds scripts/
            with open(os.path.join(d, "f"), "w") as fh:
                fh.write("x")
            with self.assertRaises(FileExistsError):
                C.prepare_out(os.path.join(d, "f"))
            C.prepare_out(os.path.join(d, "fresh", "deeper"))

    def test_the_plan_states_the_timestamp_precision_that_will_be_used(self):
        args = C.parse_args(["--out", "/o"])
        for nano, word, flag in ((True, "nano", True), (False, "micro", False)):
            plan = C.build_plan(args, nano=nano)
            self.assertEqual(plan["timestamp_precision"], word)
            self.assertEqual("--nano" in plan["tcpdump"], flag)
        plan = C.build_plan(args)
        self.assertIn("unknown", plan["timestamp_precision"])
        self.assertNotIn("--nano", plan["tcpdump"])
        self.assertEqual((plan["traffic_seconds"], plan["quiet_seconds"]), (580.0, 20.0))
        self.assertEqual(plan["tcpdump_buffer_kib"], 262144)
        self.assertEqual(plan["tcpdump"][plan["tcpdump"].index("-B") + 1], "262144")
        self.assertEqual(plan["flood"]["connections"], [6, 4])
        self.assertEqual(plan["flood"]["max_requests_per_s"], 2000.0)
        plan = C.build_plan(C.parse_args(["--out", "/o", "--flood-delay-ms", "10",
                                          "--tcpdump-buffer-kib", "65536"]))
        self.assertEqual((plan["flood"]["delay_ms"], plan["flood"]["max_requests_per_s"]), (10, 1000.0))
        self.assertEqual(plan["tcpdump"][plan["tcpdump"].index("-B") + 1], "65536")

    def test_plan_mode_asks_tcpdump_what_it_offers(self):
        for offers, word in ((True, "nano"), (False, "micro")):
            out = io.StringIO()
            with mock.patch("sys.stdout", out), \
                    mock.patch.object(C, "tcpdump_features", return_value=("v", offers)):
                self.assertEqual(C.main(["--out", "/nonexistent/never_created", "--plan"]), 0)
            self.assertEqual(json.loads(out.getvalue())["timestamp_precision"], word)

    def test_plan_mode_prints_and_starts_nothing(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch.object(C, "RealEnv") as real, \
                mock.patch.object(C, "tcpdump_features", return_value=("v", True)):
            rc = C.main(["--out", "/nonexistent/never_created", "--plan"])
        self.assertEqual(rc, 0)
        real.assert_not_called()
        plan = json.loads(out.getvalue())
        self.assertEqual(plan["polls"], 600)
        self.assertEqual(len(plan["waves"]), 4)
        self.assertEqual(plan["legit_clients"], 24)
        self.assertEqual(plan["traffic_seconds"], 580.0)
        self.assertEqual(plan["flood"]["delay_ms"], 5)
        self.assertFalse(os.path.exists("/nonexistent/never_created"))


class RunLayoutTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.out = os.path.join(self.tmp, "run")

    def go(self, argv, env=None, clock=None, **kw):
        clock = clock or FakeClock()
        args = C.parse_args(["--out", self.out, "--quiet-seconds", "10"] + argv)
        C.prepare_out(self.out)
        env = env or FakeEnv(out=self.out, **kw)
        rc = C.run_capture(args, env, clock=clock, sleep=clock.sleep)
        return rc, env, clock

    def meta(self):
        with open(os.path.join(self.out, C.META_FILE), encoding="utf-8") as fh:
            return json.load(fh)

    def polls(self):
        with open(os.path.join(self.out, C.POLLS_FILE), encoding="utf-8") as fh:
            return [json.loads(line) for line in fh]

    def test_a_complete_run_writes_the_layout_and_one_line_per_poll(self):
        rc, env, clock = self.go(["--seconds", "30", "--first-wave", "3", "--wave-seconds", "15",
                                  "--wave-period", "15", "--min-free-gib", "0"])
        self.assertEqual(rc, 0)
        self.assertEqual(sorted(os.listdir(self.out)),
                         sorted([C.POLLS_FILE, C.PCAP_FILE, C.META_FILE, "scripts"]))
        lines = self.polls()
        self.assertEqual(lines[0]["kind"], "header")
        self.assertEqual(lines[0]["columns"], list(C.FLOW_COLUMNS))
        self.assertEqual(lines[0]["ports"], "host order")
        self.assertEqual([p["poll"] for p in lines[1:]], list(range(30)))
        p0 = lines[1]
        for k in ("mono_before_ns", "real_before_ns", "mono_after_ns", "real_after_ns", "flows"):
            self.assertIn(k, p0)
        self.assertEqual(p0["n_flows"], len(p0["flows"]))
        m = self.meta()
        self.assertEqual((m["status"], m["polls_written"], m["planned_polls"]), ("complete", 30, 30))
        self.assertEqual(m["tcpdump"]["summary"]["dropped_by_kernel"], 0)
        self.assertEqual(m["teardown_errors"], [])
        self.assertEqual(m["flow_columns"], list(C.FLOW_COLUMNS))
        self.assertGreater(m["flow_polls_jsonl_bytes"], 0)
        self.assertEqual(m["server_pcap_bytes"], 4)
        self.assertEqual(env.calls[:3], ["setup", "start_capture", "start_traffic"])
        self.assertEqual(env.calls[-1], "teardown")

    def test_reads_are_on_a_one_second_grid(self):
        rc, env, clock = self.go(["--seconds", "15", "--first-wave", "100", "--min-free-gib", "0"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(clock.slept), 15)
        for s in clock.slept:
            self.assertAlmostEqual(s, 1.0)

    def test_traffic_stops_before_the_end_and_the_polls_go_on(self):
        rc, env, _ = self.go(["--seconds", "50", "--quiet-seconds", "15", "--first-wave", "5",
                              "--wave-seconds", "20", "--wave-period", "40",
                              "--min-free-gib", "0"])
        self.assertEqual(rc, 0)
        m = self.meta()
        self.assertEqual((m["polls_written"], m["traffic_stopped_at_poll"]), (50, 35))
        self.assertEqual(m["plan"]["traffic_seconds"], 35)
        stops = [c for c in env.calls if isinstance(c, tuple) and c[0] == "stop_traffic"]
        self.assertEqual(stops, [("stop_traffic", 35)])           # before the read of poll 35
        self.assertEqual(env.calls.count("teardown"), 1)
        # the second wave (start 45) lies in the quiet tail and is not scheduled
        self.assertEqual({c[1] for c in env.calls if isinstance(c, tuple) and c[0] == "launch"}, {0})
        self.assertEqual(len(self.polls()) - 1, 50)

    def test_a_run_shorter_than_the_quiet_tail_is_refused_and_the_tail_has_a_minimum(self):
        for argv in (["--quiet-seconds", "9"], ["--seconds", "20", "--quiet-seconds", "20"]):
            with self.assertRaises(SystemExit), mock.patch("sys.stderr", io.StringIO()):
                C.parse_args(["--out", "x"] + argv)
        self.assertEqual(C.parse_args(["--out", "x"]).quiet_seconds, 20.0)

    def test_attack_actions_are_launched_at_their_start_polls(self):
        rc, env, _ = self.go(["--seconds", "60", "--first-wave", "5", "--wave-seconds", "20",
                              "--wave-period", "30", "--min-free-gib", "0"])
        launches = [c for c in env.calls if isinstance(c, tuple) and c[0] == "launch"]
        self.assertEqual(len(launches), 12)
        first = [c for c in launches if c[1] == 0]
        self.assertEqual({c[4] for c in first if c[2] == "wrk"}, {5})       # before the read of poll 5
        self.assertEqual({c[4] for c in first if c[2] == "slowloris"}, {9})
        self.assertEqual({c[4] for c in first if c[2] == "rudy"}, {13})
        second = [c for c in launches if c[1] == 1]
        self.assertEqual({c[4] for c in second if c[2] == "wrk"}, {35})
        m = self.meta()
        self.assertEqual(len(m["launches"]), 12)
        self.assertEqual(m["launches"][0]["launched_at_poll"], 5)

    def test_the_free_space_guard_stops_the_run_cleanly(self):
        real = shutil.disk_usage
        n = {"calls": 0}

        def usage(path):
            n["calls"] += 1
            u = real(path)
            # call 1 is the start, calls 2-4 follow the first three polls
            return types.SimpleNamespace(total=u.total, used=u.used,
                                         free=u.free if n["calls"] <= 3 else 10)
        with mock.patch("shutil.disk_usage", usage):
            rc, env, _ = self.go(["--seconds", "30", "--first-wave", "100", "--min-free-gib", "1"])
        self.assertEqual(rc, 3)
        m = self.meta()
        self.assertEqual((m["status"], m["polls_written"]), ("stopped_free_space", 3))
        self.assertEqual(len(self.polls()), 1 + 3)
        self.assertEqual(env.calls[-1], "teardown")

    def test_a_failing_setup_still_tears_down_and_records_the_error(self):
        rc, env, _ = self.go(["--seconds", "15", "--min-free-gib", "0"], fail_setup=True)
        self.assertEqual(rc, 1)
        m = self.meta()
        self.assertEqual(m["status"], "error")
        self.assertIn("no root", m["error"])
        self.assertEqual(env.calls, ["setup", "teardown"])

    def test_an_interrupt_tears_down_records_and_propagates(self):
        args = C.parse_args(["--out", self.out, "--quiet-seconds", "10", "--seconds", "20",
                             "--min-free-gib", "0"])
        C.prepare_out(self.out)
        env = FakeEnv(out=self.out, interrupt_at=3)
        clock = FakeClock()
        with self.assertRaises(KeyboardInterrupt):
            C.run_capture(args, env, clock=clock, sleep=clock.sleep)
        m = self.meta()
        self.assertEqual((m["status"], m["polls_written"]), ("interrupted", 3))
        self.assertEqual(env.calls[-1], "teardown")

    def test_teardown_errors_make_a_complete_run_an_error(self):
        rc, env, _ = self.go(["--seconds", "13", "--min-free-gib", "0"],
                             teardown_errors=["xdp: OSError: gone"])
        self.assertEqual(rc, 1)
        m = self.meta()
        self.assertEqual(m["status"], "teardown_error")
        self.assertEqual(m["teardown_errors"], ["xdp: OSError: gone"])
        self.assertEqual(m["polls_written"], 13)

    def test_main_uses_the_factory_and_refuses_a_used_directory(self):
        os.makedirs(self.out)
        with open(os.path.join(self.out, "old"), "w") as fh:
            fh.write("x")
        with mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(C.main(["--out", self.out], env_factory=FakeEnv), 2)
        shutil.rmtree(self.out)
        made = []

        def factory(args, out):
            made.append(out)
            return FakeEnv(args, out)
        with mock.patch("time.sleep", lambda s: None):
            rc = C.main(["--out", self.out, "--quiet-seconds", "10", "--seconds", "12", "--min-free-gib", "0"],
                        env_factory=factory)
        self.assertEqual(rc, 0)
        self.assertEqual(made, [os.path.abspath(self.out)])

    def test_the_real_environment_refuses_to_run_without_root(self):
        args = C.parse_args(["--out", self.out, "--quiet-seconds", "10", "--seconds", "12",
                             "--min-free-gib", "0"])
        C.prepare_out(self.out)
        env = C.RealEnv(args, self.out)
        with mock.patch("os.geteuid", return_value=1000):
            with self.assertRaises(PermissionError):
                env.setup()
            clock = FakeClock()
            rc = C.run_capture(args, env, clock=clock, sleep=clock.sleep)
        self.assertEqual(rc, 1)
        self.assertEqual(self.meta()["status"], "error")
        self.assertEqual(self.meta()["tcpdump"], {})


class RealEnvPartsTest(unittest.TestCase):
    """The parts of RealEnv that can run without root: the tcpdump stop and its readiness wait."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.args = C.parse_args(["--out", self.tmp, "--min-free-gib", "0"])
        self.env = C.RealEnv(self.args, self.tmp)

    def stand_in(self, code, stderr_name=C.TCPDUMP_STDERR):
        err = open(os.path.join(self.tmp, stderr_name), "wb")
        self.addCleanup(err.close)
        proc = subprocess.Popen([sys.executable, "-c", code], stderr=err, stdout=subprocess.DEVNULL)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        return proc

    def wait_for_text(self, text):
        import time
        for _ in range(100):
            if text in self.env._stderr_text():
                return
            time.sleep(0.05)
        self.fail("stand-in did not start")

    def test_tcpdump_is_stopped_by_sigint_to_its_own_pid_and_its_counts_are_recorded(self):
        code = ("import signal, sys, time\n"
                "def stop(*a):\n"
                "    sys.stderr.write('17 packets captured\\n20 packets received by filter\\n"
                "3 packets dropped by kernel\\n'); sys.stderr.flush(); sys.exit(0)\n"
                "signal.signal(signal.SIGINT, stop)\n"
                "sys.stderr.write('listening on veth_server\\n'); sys.stderr.flush()\n"
                "time.sleep(60)\n")
        self.env.tcpdump = self.stand_in(code)
        self.wait_for_text("listening on")
        self.env._stop_tcpdump()
        info = self.env.tcpdump_info
        self.assertEqual(info["returncode"], 0)
        self.assertEqual(info["summary"], {"captured": 17, "received_by_filter": 20,
                                           "dropped_by_kernel": 3, "dropped_by_interface": None})
        self.assertNotIn("forced", info)

    def test_a_tcpdump_that_ignores_sigint_is_terminated_by_its_handle(self):
        code = ("import signal, sys, time\n"
                "signal.signal(signal.SIGINT, signal.SIG_IGN)\n"
                "sys.stderr.write('listening on x\\n'); sys.stderr.flush()\n"
                "time.sleep(60)\n")
        self.env.STOP_WAIT_S = 0.5
        self.env.tcpdump = self.stand_in(code)
        self.wait_for_text("listening on")
        self.env._stop_tcpdump()
        self.assertTrue(self.env.tcpdump_info["forced"])
        self.assertEqual(self.env.tcpdump_info["returncode"], -signal.SIGTERM)
        self.assertIsNone(self.env.tcpdump_info["summary"]["dropped_by_kernel"])

    def test_readiness_wait_returns_on_listening_and_fails_on_an_early_exit(self):
        err = os.path.join(self.tmp, C.TCPDUMP_STDERR)

        class Proc:
            pid = 4242
            returncode = None

            def __init__(self, text, exit_code=None):
                self.text = text
                self.code = exit_code

            def poll(self):
                with open(err, "w", encoding="utf-8") as fh:        # what tcpdump prints
                    fh.write(self.text)
                self.returncode = self.code
                return self.code

        with mock.patch("subprocess.Popen", return_value=Proc("tcpdump: listening on veth_server\n")) as pop:
            self.env.start_capture()
        argv = pop.call_args[0][0]
        self.assertEqual(argv[:5], ["ip", "netns", "exec", "server_ns", "tcpdump"])
        self.assertEqual(self.env.tcpdump_info["pid"], 4242)
        with mock.patch("subprocess.Popen", return_value=Proc("tcpdump: no such device\n", 1)):
            with self.assertRaises(RuntimeError):
                self.env.start_capture()

    def test_the_flood_is_launched_with_one_thread_and_the_delay_script(self):
        self.env.S = mock.Mock(HTTP_URL="http://10.0.0.1/")
        self.env.bots = [("bot_1", "10.0.2.1")]
        self.env.S.run.return_value = mock.Mock(pid=77)
        os.makedirs(os.path.join(self.tmp, C.SCRIPTS_DIR))
        launched = self.env.launch_action(0, (0, "wrk", 1, 6, 100))
        (argv,), kw = self.env.S.run.call_args
        script = os.path.join(self.tmp, C.SCRIPTS_DIR, C.FLOOD_SCRIPT)
        self.assertEqual(argv, ["wrk", "-t1", "-c6", "-d100s", "-s", script, "http://10.0.0.1/"])
        self.assertEqual((kw["ns"], kw["bg"]), ("bot_1", True))
        with open(script, encoding="utf-8") as fh:
            self.assertIn("return 5", fh.read())
        self.assertEqual((launched["kind"], launched["parameter"], launched["pid"]), ("wrk", 6, 77))

    def test_the_tcpdump_buffer_option_reaches_the_command_that_is_started(self):
        env = C.RealEnv(C.parse_args(["--out", self.tmp, "--tcpdump-buffer-kib", "4096"]), self.tmp)
        env.nano = True
        with mock.patch.object(C.subprocess, "Popen") as popen, \
                mock.patch.object(C.RealEnv, "_stderr_text", return_value="listening on x"):
            popen.return_value = mock.Mock(pid=5, poll=mock.Mock(return_value=None))
            env.start_capture()
        argv = popen.call_args[0][0]
        self.assertEqual(argv[argv.index("-B") + 1], "4096")
        self.assertEqual(env.tcpdump_info["argv"], argv)

    def test_stop_traffic_signals_the_clients_and_terminates_the_attackers_without_waiting(self):
        import threading
        stop = threading.Event()
        self.env.S = types.SimpleNamespace(_legit_traffic_stop=stop,
                                           stop_legit_traffic=mock.Mock())
        live = types.SimpleNamespace(poll=lambda: None, terminate=mock.Mock(), wait=mock.Mock())
        done = types.SimpleNamespace(poll=lambda: 0, terminate=mock.Mock(), wait=mock.Mock())
        self.env.procs = [live, done]
        self.env.stop_traffic()
        self.assertTrue(stop.is_set())
        live.terminate.assert_called_once()
        done.terminate.assert_not_called()
        live.wait.assert_not_called()                       # the polls must not be held up
        self.env.S.stop_legit_traffic.assert_not_called()

    def test_the_root_namespace_is_re_entered_even_if_removing_xdp_fails(self):
        self.env.bpf = types.SimpleNamespace(remove_xdp=mock.Mock(side_effect=OSError("gone")))
        self.env._xdp_flags = 2
        self.env.root_fd = 77
        with mock.patch.object(self.env, "_enter") as enter:
            with self.assertRaises(OSError):
                self.env._detach()
        enter.assert_called_once_with(77)
        self.env.bpf.remove_xdp.assert_called_once_with("veth_server", flags=2)

    def test_teardown_leaves_the_xdp_failure_in_the_errors_and_still_runs_the_cleanup(self):
        calls = []
        self.env.S = types.SimpleNamespace(stop_legit_traffic=lambda: calls.append("legit"),
                                           cleanup_all=lambda: calls.append("cleanup"))
        self.env.bpf = types.SimpleNamespace(remove_xdp=mock.Mock(side_effect=OSError("gone")))
        self.env.root_fd = 5
        with mock.patch.object(self.env, "_enter", side_effect=lambda fd: calls.append("root")):
            _info, errors = self.env.teardown()
        self.assertEqual(calls, ["legit", "root", "cleanup"])    # the root namespace before cleanup
        self.assertEqual(len(errors), 1)
        self.assertIn("xdp", errors[0])

    def test_teardown_runs_every_step_and_collects_errors(self):
        self.env.S = types.SimpleNamespace(stop_legit_traffic=mock.Mock(side_effect=RuntimeError("x")),
                                           cleanup_all=mock.Mock())
        self.env.procs = [types.SimpleNamespace(poll=lambda: None, terminate=mock.Mock(),
                                                wait=mock.Mock(return_value=0), kill=mock.Mock())]
        info, errors = self.env.teardown()
        self.env.S.cleanup_all.assert_called_once()
        self.env.procs[0].terminate.assert_called_once()
        self.assertEqual(len(errors), 1)
        self.assertIn("legitimate traffic", errors[0])


class ContractTest(unittest.TestCase):
    """Static properties of the capture script."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(REPO, "ml", "cic_g3_capture.py"), encoding="utf-8") as fh:
            cls.src = fh.read()
        cls.tree = ast.parse(cls.src)

    def test_nothing_heavy_is_imported_at_module_level(self):
        top = set()
        for n in self.tree.body:
            if isinstance(n, ast.Import):
                top |= {a.name.split(".")[0] for a in n.names}
            elif isinstance(n, ast.ImportFrom):
                top.add(n.module.split(".")[0])
        self.assertTrue(top <= {"argparse", "json", "os", "re", "shutil", "signal", "socket", "struct",
                                "subprocess", "sys", "textwrap", "time"}, top)

    def test_it_never_imports_the_capture_tool_or_the_trainer(self):
        imported = set()
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Import):
                imported |= {a.name for a in n.names}
            elif isinstance(n, ast.ImportFrom):
                imported.add(n.module)
        self.assertEqual(imported & {"capture_testbed_dataset", "train_testbed_gru", "control_plane"},
                         set())

    def test_no_process_is_killed_by_name_or_pattern_and_the_tracked_app_is_not_written(self):
        strings = [n.value for n in ast.walk(self.tree) if isinstance(n, ast.Constant)
                   and isinstance(n.value, str)]
        doc = ast.get_docstring(self.tree, clean=False)
        strings = [s for s in strings if s != doc]
        self.assertEqual([s for s in strings if "pkill" in s or "killall" in s], [])
        self.assertEqual([s for s in strings if "dummy_app" in s], [])

    def test_every_suite_symbol_it_uses_exists(self):
        used = set(__import__("re").findall(r"\bS\.([A-Za-z_]\w*)", self.src))
        self.assertTrue(used)
        with mock.patch("atexit.register"), mock.patch("signal.signal"):
            import test_distributed_suite as suite
        self.assertEqual(sorted(n for n in used if not hasattr(suite, n)), [])

    def test_it_attaches_the_unchanged_xdp_source(self):
        self.assertIn('"xdp_ddos_filter.c"', self.src)
        self.assertIn("XDP_FLAGS_SKB_MODE", self.src)
        self.assertTrue(os.path.isfile(os.path.join(REPO, "xdp_ddos_filter.c")))

    def test_the_flow_columns_name_the_sensors_fields(self):
        with open(os.path.join(REPO, "xdp_ddos_filter.c"), encoding="utf-8") as fh:
            c = fh.read()
        for col in C.FLOW_COLUMNS:
            self.assertIn(col, c)


if __name__ == "__main__":
    unittest.main()
