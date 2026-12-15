"""The offline extractor of the XDP flow telemetry (ml/cic_extract.py): exact counters on synthetic
captures, the poll modes and the grew rule, the order inside a poll, the sensor's skips, the link
types, the feature function against control_plane's own flow_features (run through
tests/daemon_harness.py), the sequence builder, the consecutive rule, the free-space guard and the
command line. Offline, no root, no capture; the captures are built in the tests."""
import io
import json
import os
import random
import shutil
import stat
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
import cic_daemon as DM
import cic_pcap as P
import daemon_harness as H

import cic_extract as X

S = P.SECOND
SRV = "10.0.0.1"


def pkt(ts, src="10.0.1.5", sport=40000, dport=80, payload=0, win=64240, **kw):
    link = kw.pop("link", P.ETH)
    vlans = kw.pop("vlans", ())
    return ts, P.frame(P.ipv4_tcp(src, SRV, sport, dport, payload=payload, win=win, **kw),
                       link=link, vlans=vlans)


FINAL = 1 << 62                  # a poll after every packet: the end state of the capture


def seconds(step=1):
    return X.PollPlan.seconds(step)


def extract(records, plan=None, **pcap_kw):
    """Run the extractor over synthetic records; returns (extractor, memory sink). Without a
    plan one poll after the last packet reports the end state (poll index 0)."""
    pcap_kw.setdefault("nano", True)
    sink = X.MemorySink()
    ext = X.Extractor(plan or X.PollPlan.times([FINAL]), sink)
    ext.run(X.PcapStream(io.BytesIO(P.pcap_bytes(records, **pcap_kw))))
    return ext, sink


def key(src="10.0.1.5", sport=40000, dport=80):
    return (P.ip4(src), P.ip4(SRV), sport, dport, 6)


class CounterTest(unittest.TestCase):
    def test_exact_counters_of_one_flow(self):
        base = 100 * S
        recs = [pkt(base + 10, payload=0, win=29200, flags=0x02),
                pkt(base + 2000010, payload=100),
                pkt(base + 2000010 + 5000, payload=50),
                pkt(base + 2000010 + 5000 + 300000, payload=0)]
        ext, sink = extract(recs)
        raw = sink.snapshots[(0, key())]
        self.assertEqual(tuple(raw), (base + 10, base + 2305010, 2000000, 4, 150, 80, 100, 29200))
        self.assertEqual(ext.stats()["flows"], 1)

    def test_microsecond_and_nanosecond_and_both_byte_orders_agree(self):
        base = 50 * S
        recs = [pkt(base + 1000, payload=5), pkt(base + 8000, payload=7)]
        seen = []
        for nano in (False, True):
            for big in (False, True):
                _e, sink = extract(recs, nano=nano, big=big)
                seen.append(tuple(sink.snapshots[(0, key())]))
        self.assertEqual(len(set(seen)), 1)
        self.assertEqual(seen[0][:4], (base + 1000, base + 8000, 7000, 2))

    def test_nanosecond_resolution_is_kept(self):
        recs = [pkt(7 * S + 123, payload=1), pkt(7 * S + 456, payload=1)]
        _e, sink = extract(recs, nano=True)
        raw = sink.snapshots[(0, key())]
        self.assertEqual((raw.first_seen_ns, raw.last_seen_ns, raw.iat_max_ns), (7 * S + 123,
                                                                                7 * S + 456, 333))
        _e, sink = extract(recs, nano=False)
        raw = sink.snapshots[(0, key())]
        self.assertEqual(raw.last_seen_ns - raw.first_seen_ns, 0)       # microsecond truncation

    def test_initial_window_is_that_of_the_first_packet_seen_even_without_syn(self):
        recs = [pkt(10 * S + 1, win=1234, flags=0x18, payload=10),
                pkt(10 * S + 2, win=65535, flags=0x02)]
        _e, sink = extract(recs)
        self.assertEqual(sink.snapshots[(0, key())].init_win, 1234)

    def test_payload_comes_from_ip_total_length_not_from_the_captured_bytes(self):
        # a frame cut at the snap length: 1000 payload bytes announced, none captured
        recs = [pkt(10 * S + 1, payload=1000, carry=False),
                pkt(10 * S + 2, payload=0, tot_len=0)]           # offload: tot_len 0 -> 0
        _e, sink = extract(recs)
        raw = sink.snapshots[(0, key())]
        self.assertEqual((raw.fwd_payload_bytes, raw.fwd_pkt_len_max), (1000, 1000))

    def test_header_bytes_follow_the_tcp_data_offset_and_ihl_moves_the_payload_base(self):
        recs = [pkt(10 * S + 1, payload=40, doff=8, ihl=6)]
        _e, sink = extract(recs)
        raw = sink.snapshots[(0, key())]
        self.assertEqual((raw.fwd_hdr_bytes, raw.fwd_payload_bytes), (32, 40))

    def test_flows_never_close_and_a_reused_tuple_accumulates(self):
        recs = [pkt(10 * S + 1, flags=0x02), pkt(10 * S + 2, flags=0x11),
                pkt(10 * S + 3, flags=0x04), pkt(12 * S + 1, flags=0x02, win=1)]
        ext, sink = extract(recs)
        self.assertEqual(ext.stats()["flows"], 1)
        raw = sink.snapshots[(max(i for i, _t, _s in sink.polls), key())]
        self.assertEqual(raw.fwd_packets, 4)
        self.assertEqual(raw.init_win, 64240)

    def test_distinct_tuples_are_distinct_flows(self):
        recs = [pkt(10 * S + 1, sport=1), pkt(10 * S + 2, sport=2),
                pkt(10 * S + 3, sport=1, dport=443), pkt(10 * S + 4, src="10.0.1.6", sport=1)]
        ext, sink = extract(recs)
        self.assertEqual(ext.stats()["flows"], 4)

    def test_out_of_order_stamps_are_clamped_and_counted(self):
        recs = [pkt(10 * S + 5000), pkt(10 * S + 1000), pkt(10 * S + 9000)]
        ext, sink = extract(recs)
        raw = sink.snapshots[(0, key())]
        self.assertEqual((raw.first_seen_ns, raw.last_seen_ns, raw.iat_max_ns),
                         (10 * S + 5000, 10 * S + 9000, 4000))
        self.assertEqual(ext.info["reordered_clamped"], 1)


class PollTest(unittest.TestCase):
    def polls(self, sink):
        return [(i, t // S, sorted(k[2] for k, _r in snaps)) for i, t, snaps in sink.polls]

    def test_seconds_mode_polls_at_whole_seconds_and_the_grew_rule_applies(self):
        recs = [pkt(100 * S + 500000000, sport=1), pkt(100 * S + 600000000, sport=2),
                pkt(101 * S + 100000000, sport=1),            # second 101: only flow 1 grows
                pkt(103 * S + 200000000, sport=2),            # idle second 102
                pkt(105 * S + 100000000, sport=3)]
        ext, sink = extract(recs, seconds())
        self.assertEqual(self.polls(sink), [(0, 101, [1, 2]), (1, 102, [1]), (3, 104, [2])])
        # the counters are those of the poll, not of the end of the capture
        self.assertEqual(sink.snapshots[(0, key(sport=1))].fwd_packets, 1)
        self.assertEqual(sink.snapshots[(1, key(sport=1))].fwd_packets, 2)
        self.assertEqual(ext.counts["grid_polls"], 5)                  # 101 ... 105

    def test_a_packet_stamped_exactly_at_a_poll_is_counted_at_that_poll(self):
        recs = [pkt(100 * S + 1), pkt(101 * S), pkt(101 * S + 5), pkt(102 * S + 3)]
        _e, sink = extract(recs, seconds())
        self.assertEqual([(i, [r.fwd_packets for _k, r in s]) for i, _t, s in sink.polls],
                         [(0, [2]), (1, [3])])

    def test_a_packet_stamped_exactly_at_a_poll_time_in_times_mode(self):
        recs = [pkt(10 * S + 100), pkt(11 * S), pkt(11 * S + 1)]
        _e, sink = extract(recs, X.PollPlan.times([11 * S, 12 * S]))
        self.assertEqual([(i, [r.fwd_packets for _k, r in s]) for i, _t, s in sink.polls],
                         [(0, [2]), (1, [3])])

    def test_the_first_poll_is_the_first_whole_second_after_the_first_packet(self):
        recs = [pkt(100 * S + 1), pkt(101 * S + 1)]
        _e, sink = extract(recs, seconds())
        self.assertEqual([(i, t // S) for i, t, _s in sink.polls], [(0, 101)])
        # a first packet exactly on a whole second: that second is not a poll, the next is
        recs = [pkt(100 * S), pkt(100 * S + 500000000), pkt(101 * S + 1), pkt(102 * S)]
        ext, sink = extract(recs, seconds())
        self.assertEqual([(i, t // S, [r.fwd_packets for _k, r in s]) for i, t, s in sink.polls],
                         [(0, 101, [2]), (1, 102, [4])])
        self.assertEqual(ext.counts["first_poll_ns"], 101 * S)

    def test_the_last_poll_is_the_last_whole_second_at_or_before_the_last_packet(self):
        # the last packet sits exactly on 102 s: poll 102 has seen it
        recs = [pkt(100 * S + 1), pkt(101 * S + 1), pkt(102 * S)]
        ext, sink = extract(recs, seconds())
        self.assertEqual([(i, t // S, [r.fwd_packets for _k, r in s]) for i, t, s in sink.polls],
                         [(0, 101, [1]), (1, 102, [3])])
        self.assertEqual((ext.counts["last_poll_ns"], ext.counts["grid_polls"]), (102 * S, 2))
        # the last packet is 0.5 s after 102: it is never reported
        recs = [pkt(100 * S + 1), pkt(101 * S + 1), pkt(102 * S + 500000000)]
        ext, sink = extract(recs, seconds())
        self.assertEqual([(i, t // S, [r.fwd_packets for _k, r in s]) for i, t, s in sink.polls],
                         [(0, 101, [1]), (1, 102, [2])])
        self.assertEqual(max(r.fwd_packets for _i, _t, s in sink.polls for _k, r in s), 2)

    def test_a_capture_inside_one_second_has_no_poll(self):
        ext, sink = extract([pkt(100 * S + 10), pkt(100 * S + 20)], seconds())
        self.assertEqual(sink.polls, [])
        self.assertEqual((ext.counts["grid_polls"], ext.counts["first_poll_ns"]), (0, None))
        ext, sink = extract([pkt(100 * S + 10), pkt(100 * S + 999999999)], seconds())
        self.assertEqual(sink.polls, [])

    def test_a_step_of_several_seconds(self):
        recs = [pkt(100 * S + 1), pkt(104 * S + 1), pkt(106 * S + 1), pkt(110 * S)]
        _e, sink = extract(recs, seconds(5))
        self.assertEqual([(i, t // S, [r.fwd_packets for _k, r in s]) for i, t, s in sink.polls],
                         [(0, 105, [2]), (1, 110, [4])])

    def test_a_run_starts_from_an_empty_state_and_replays_one_capture(self):
        recs = [pkt(100 * S + 1), pkt(101 * S + 1), pkt(102 * S + 1)]
        first = self.polls(extract(recs, seconds())[1])
        self.assertEqual(first, self.polls(extract(recs, seconds())[1]))
        sink = X.MemorySink()
        ext = X.Extractor(seconds(), sink)
        ext.run(X.PcapStream(io.BytesIO(P.pcap_bytes(recs, nano=True))))
        with self.assertRaises(RuntimeError):
            ext.run(X.PcapStream(io.BytesIO(P.pcap_bytes(recs, nano=True))))
        # a second Extractor does not see the first one's flows or previous counts
        sink2 = X.MemorySink()
        ext2 = X.Extractor(seconds(), sink2)
        ext2.run(X.PcapStream(io.BytesIO(P.pcap_bytes(recs[1:], nano=True))))
        self.assertEqual([r.fwd_packets for _i, _t, s in sink2.polls for _k, r in s], [1])
        self.assertEqual(ext2.stats()["flows"], 1)

    def test_explicit_times_fire_in_order_with_the_state_at_that_time(self):
        recs = [pkt(10 * S + 100), pkt(10 * S + 200), pkt(12 * S)]
        plan = X.PollPlan.times([5 * S, 10 * S + 150, 10 * S + 160, 11 * S, 20 * S])
        _e, sink = extract(recs, plan)
        got = {i: [r.fwd_packets for _k, r in s] for i, _t, s in sink.polls}
        # poll 1 sees the first packet; poll 2 nothing new; poll 3 (11 s) the second packet;
        # the last packet (12 s) is reported by poll 4, fired after the stream ends
        self.assertEqual(got, {1: [1], 3: [2], 4: [3]})

    def test_explicit_times_before_the_first_packet_and_after_the_last_are_fired(self):
        plan = X.PollPlan.times([1 * S, 100 * S, 200 * S])
        ext, sink = extract([pkt(50 * S)], plan)
        self.assertEqual(ext.counts["polls_fired"], 3)
        # poll 1 reports the flow; the source's liveness time is that poll, so at poll 2 (100 s
        # later) it is evicted and its flow is snapshotted again
        self.assertEqual([i for i, _t, _s in sink.polls], [1, 2])
        self.assertEqual(sink.evictions, {2: [P.ip4("10.0.1.5")]})

    def test_a_poll_with_no_packet_at_all_emits_nothing(self):
        ext, sink = extract([], X.PollPlan.times([1, 2]))
        self.assertEqual(sink.polls, [])
        ext, sink = extract([])
        self.assertEqual(sink.polls, [])

    def test_unsorted_poll_times_are_refused(self):
        with self.assertRaises(ValueError):
            X.PollPlan.times([5, 3])
        with self.assertRaises(ValueError):
            X.PollPlan.seconds(0)

    def test_guard_windows_record_the_flows_with_a_packet_near_the_poll(self):
        t = 20 * S
        recs = [pkt(t - 80000000, sport=1),                     # outside the 50 ms before-window
                pkt(t - 30000000, sport=2),                     # inside
                pkt(t + 10000000, sport=3),                     # inside, after the poll fires
                pkt(t + 70000000, sport=4),                     # outside the 50 ms after-window
                pkt(t + 5 * S, sport=5)]
        plan = X.PollPlan.times([(t, 50000000, 50000000)])
        _e, sink = extract(recs, plan)
        self.assertEqual(sorted(k[2] for k in sink.guard_sets[0]), [2, 3])
        self.assertEqual(sorted(k[2] for k, _r in sink.polls[0][2]), [1, 2])

    def test_overlapping_guard_windows(self):
        recs = [pkt(10 * S + 1, sport=1), pkt(11 * S + 1, sport=2), pkt(30 * S, sport=9)]
        plan = X.PollPlan.times([(10 * S, 0, 2 * S), (11 * S, 0, 2 * S)])
        _e, sink = extract(recs, plan)
        self.assertEqual(sorted(k[2] for k in sink.guard_sets[0]), [1, 2])
        self.assertEqual(sorted(k[2] for k in sink.guard_sets[1]), [2])


class OrderTest(unittest.TestCase):
    def test_snapshots_in_a_poll_follow_first_packet_time_then_ports(self):
        t = 100 * S
        recs = [pkt(t + 10, sport=9, dport=80),
                pkt(t + 20, sport=5, dport=443),
                pkt(t + 30, sport=5, dport=80),
                pkt(t + 40, sport=3, dport=80)]
        # same first-packet time for two flows: source port decides, then destination port
        recs2 = [pkt(t + 10, sport=7, dport=80), pkt(t + 10, sport=5, dport=443),
                 pkt(t + 10, sport=5, dport=80)]
        _e, sink = extract(recs)
        self.assertEqual([(k[2], k[3]) for k, _r in sink.polls[0][2]],
                         [(9, 80), (5, 443), (5, 80), (3, 80)])
        _e, sink = extract(recs2)
        self.assertEqual([(k[2], k[3]) for k, _r in sink.polls[0][2]],
                         [(5, 80), (5, 443), (7, 80)])


class SkipTest(unittest.TestCase):
    def counts(self, records, **kw):
        ext, sink = extract(records, **kw)
        return ext, sink

    def test_non_ipv4_frames_are_skipped(self):
        v6 = P.frame(b"\x60" + b"\x00" * 60, ethertype=0x86DD)
        arp = P.frame(b"\x00" * 28, ethertype=0x0806)
        ext, sink = self.counts([(10 * S, v6), (10 * S + 1, arp), pkt(10 * S + 2)])
        self.assertEqual(ext.skipped["non_ipv4"], 2)
        self.assertEqual(ext.stats()["flows"], 1)

    def test_ihl_below_5_is_skipped(self):
        ext, _s = self.counts([pkt(10 * S, ihl=4), pkt(10 * S + 1, ihl=0)])
        self.assertEqual(ext.skipped["ihl_below_5"], 2)
        self.assertEqual(ext.stats()["flows"], 0)

    def test_ip_header_beyond_the_frame_is_skipped(self):
        cut = P.frame(P.ipv4_tcp("10.0.1.5", SRV, 1, 2))[:14 + 19]
        short = P.frame(b"")[:10]
        ext, _s = self.counts([(10 * S, cut), (10 * S + 1, short)])
        self.assertEqual(ext.skipped["truncated_ip"], 1)
        self.assertEqual(ext.skipped["truncated_l2"], 1)

    def test_tcp_header_beyond_the_frame_is_ignored_but_a_cut_option_area_is_not(self):
        full = P.frame(P.ipv4_tcp("10.0.1.5", SRV, 1, 2, doff=10))
        no_tcp = full[:14 + 20 + 19]                            # 19 of the 20 fixed bytes
        cut_options = full[:14 + 20 + 20]                       # options missing, 20 bytes there
        ext, sink = self.counts([(10 * S, no_tcp), (10 * S + 1, cut_options)])
        self.assertEqual(ext.skipped["tcp_header_beyond_packet"], 1)
        self.assertEqual(sink.snapshots[(0, key(sport=1, dport=2))].fwd_hdr_bytes, 40)

    def test_udp_is_counted_and_other_protocols_skipped(self):
        udp = P.frame(P.ipv4_tcp("10.0.1.5", SRV, 5, 53, proto=17))
        icmp = P.frame(P.ipv4_tcp("10.0.1.5", SRV, 0, 0, proto=1))
        ext, sink = self.counts([(10 * S, udp), (10 * S + 1, icmp)])
        self.assertEqual((ext.info["udp_packets"], ext.skipped["other_l4"]), (1, 1))
        self.assertEqual(sink.polls, [])

    def test_skipped_packets_still_advance_the_clock(self):
        v6 = P.frame(b"\x60" + b"\x00" * 60, ethertype=0x86DD)
        _e, sink = self.counts([pkt(10 * S + 1), (12 * S, v6), pkt(12 * S + 5), pkt(13 * S + 1)],
                               plan=seconds())
        self.assertEqual([i for i, _t, _s in sink.polls], [0, 2])


class LinkTypeTest(unittest.TestCase):
    def raws(self, **kw):
        recs = [pkt(10 * S + 1, payload=10, **kw), pkt(10 * S + 9, payload=20, **kw)]
        return recs

    def test_ethernet_vlan_cooked_and_raw_give_the_same_counters(self):
        out = []
        cases = [dict(link=P.ETH), dict(link=P.ETH, vlans=(7,)), dict(link=P.ETH, vlans=(7, 8)),
                 dict(link=P.SLL), dict(link=P.SLL2), dict(link=P.RAW)]
        for kw in cases:
            link = kw["link"]
            recs = self.raws(**kw)
            _e, sink = extract(recs, link=link)
            out.append(tuple(sink.snapshots[(0, key())]))
        self.assertEqual(len(set(out)), 1, out)
        self.assertEqual(out[0][3:5], (2, 30))

    def test_vlan_frames_are_counted(self):
        ext, _s = extract(self.raws(link=P.ETH, vlans=(7,)))
        self.assertEqual(ext.info["vlan_tagged"], 2)

    def test_cooked_non_ip_protocol_and_raw_ipv6_are_skipped(self):
        sll6 = P.frame(b"\x60" + b"\x00" * 60, link=P.SLL, ethertype=0x86DD)
        ext, _s = extract([(10 * S, sll6)], link=P.SLL)
        self.assertEqual(ext.skipped["non_ipv4"], 1)
        ext, _s = extract([(10 * S, b"\x60" + b"\x00" * 60)], link=P.RAW)
        self.assertEqual(ext.skipped["non_ipv4"], 1)

    def test_unsupported_link_type_and_other_formats_are_refused(self):
        with self.assertRaises(X.PcapError):
            X.PcapStream(io.BytesIO(P.pcap_bytes([], link=147)))
        with self.assertRaises(X.PcapError):
            X.PcapStream(io.BytesIO(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40))
        with self.assertRaises(X.PcapError):
            X.PcapStream(io.BytesIO(b"\x00" * 24))
        with self.assertRaises(X.PcapError):
            X.PcapStream(io.BytesIO(b"abc"))

    def test_a_partial_last_record_is_flagged_and_the_rest_is_read(self):
        data = P.pcap_bytes([pkt(10 * S + 1), pkt(10 * S + 2)])
        stream = X.PcapStream(io.BytesIO(data[:-7]))
        self.assertEqual(len(list(stream)), 1)
        self.assertTrue(stream.truncated_tail)
        stream = X.PcapStream(io.BytesIO(data))
        self.assertEqual(len(list(stream)), 2)
        self.assertFalse(stream.truncated_tail)

    def test_reading_from_a_stream_that_returns_short_chunks(self):
        class Slow(io.RawIOBase):
            def __init__(self, data):
                self.b = io.BytesIO(data)

            def readable(self):
                return True

            def readinto(self, buf):
                chunk = self.b.read(min(len(buf), 5))
                buf[:len(chunk)] = chunk
                return len(chunk)

        data = P.pcap_bytes([pkt(10 * S + i, payload=i) for i in range(1, 30)])
        stream = X.PcapStream(io.BufferedReader(Slow(data), 8), chunk=7)
        self.assertEqual(len(list(stream)), 29)


class FeatureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.daemon = H.Daemon()

    @classmethod
    def tearDownClass(cls):
        cls.daemon.close()

    def test_features_equal_control_plane_flow_features_on_random_records(self):
        rng = random.Random(7)
        for _ in range(400):
            first = rng.randrange(0, 10 ** 15)
            dur = rng.choice([0, 1, rng.randrange(10 ** 3), rng.randrange(10 ** 12)])
            raw = X.Raw(first, first + dur, rng.randrange(0, 10 ** 12),
                        rng.choice([1, 2, rng.randrange(1, 10 ** 6)]),
                        rng.randrange(0, 10 ** 9), rng.randrange(0, 10 ** 8),
                        rng.randrange(0, 70000), rng.randrange(0, 65536))
            ref = self.daemon.call("flow_features", types.SimpleNamespace(**raw._asdict()))
            self.assertEqual(X.features(raw), ref)
            self.assertEqual([repr(v) for v in X.features(raw)], [repr(v) for v in ref])

    def test_edge_records(self):
        for raw in (X.Raw(5, 5, 0, 1, 0, 20, 0, 0), X.Raw(5, 5, 0, 3, 9, 60, 3, 1),
                    X.Raw(5, 6, 1, 2, 1, 40, 1, 65535)):
            ref = self.daemon.call("flow_features", types.SimpleNamespace(**raw._asdict()))
            self.assertEqual(X.features(raw), ref)

    def test_the_feature_names_are_the_deployed_ones_in_order(self):
        import json as _json
        with open(os.path.join(REPO, "training_results", "feature_config_testbed.json"),
                  encoding="utf-8") as fh:
            cfg = _json.load(fh)
        self.assertEqual(list(X.FEATURE_NAMES), cfg["features"])
        self.assertEqual(X.SEQ_LENGTH, cfg["seq_length"])
        self.assertEqual(self.daemon.GRU_CONSECUTIVE_THRESH, X.CONSECUTIVE)
        self.assertEqual(self.daemon.PREDICTION_THRESHOLD, X.DEPLOYED_THETA)


def snap(poll, src, sport, dport, first, packets=1, dst=P.ip4(SRV)):
    return X.Snapshot(poll, poll * S, P.ip4(src), dst, sport, dport, 6,
                      X.Raw(first, first + 10, 5, packets, 3, 20, 3, 100))


class SequenceTest(unittest.TestCase):
    def test_a_window_opens_at_every_append_once_the_deque_is_full(self):
        snaps = [snap(i, "10.0.1.5", 1, 80, i * 100, packets=i + 1) for i in range(18)]
        wins = list(X.iter_windows(snaps))
        self.assertEqual([w.poll_idx for w in wins], [14, 15, 16, 17])
        self.assertEqual([w.slot for w in wins], [0, 1, 2, 3])
        self.assertEqual(wins[0].X.shape, (15, 8))
        # a sliding window of stride 1: the oldest row of the second window is the second snapshot
        self.assertEqual(wins[1].X[0].tolist(), X.features(snaps[1].raw))
        self.assertEqual(wins[1].X[-1].tolist(), X.features(snaps[15].raw))

    def test_several_flows_of_one_source_in_one_poll_give_several_slots(self):
        snaps = [snap(0, "10.0.1.5", 1000 + i, 80, 100 + i) for i in range(16)]
        wins = list(X.iter_windows(snaps))
        self.assertEqual([w.slot for w in wins], [0, 1])
        self.assertEqual({w.poll_idx for w in wins}, {0})

    def test_order_inside_a_poll_is_first_time_then_ports_whatever_the_input_order(self):
        a = [snap(0, "10.0.1.5", 9, 80, 500), snap(0, "10.0.1.5", 5, 443, 100),
             snap(0, "10.0.1.5", 5, 80, 100)]
        wins = list(X.iter_windows(a, seq_len=3))
        self.assertEqual(len(wins), 1)
        want = [X.features(s.raw) for s in (a[2], a[1], a[0])]
        self.assertEqual(wins[0].X.tolist(), want)

    def test_sources_are_independent_and_the_window_is_a_copy(self):
        snaps = []
        for i in range(3):
            snaps += [snap(i, "10.0.1.5", 1, 80, i), snap(i, "10.0.1.6", 1, 80, i)]
        wins = list(X.iter_windows(snaps, seq_len=3))
        self.assertEqual([(w.src_ip, w.poll_idx) for w in wins],
                         [(P.ip4("10.0.1.5"), 2), (P.ip4("10.0.1.6"), 2)])
        wins[0].X[0, 0] = -1
        self.assertNotEqual(wins[1].X[0, 0], -1)

    def test_no_window_before_the_deque_is_full(self):
        snaps = [snap(i, "10.0.1.5", 1, 80, i) for i in range(14)]
        self.assertEqual(list(X.iter_windows(snaps)), [])


class ConsecutiveTest(unittest.TestCase):
    def test_three_in_a_row_flag_and_any_score_at_or_below_theta_resets(self):
        s = [0.99, 0.99, 0.99, 0.99, 0.95, 0.99, 0.99, 0.2, 0.99, 0.99, 0.99]
        self.assertEqual(X.consecutive_flags(s, 0.95),
                         [False, False, True, True, False, False, False, False, False, False,
                          True])

    def test_strictly_above_the_threshold(self):
        self.assertEqual(X.consecutive_flags([0.95] * 5, 0.95), [False] * 5)
        self.assertEqual(X.consecutive_flags([0.9501] * 3, 0.95), [False, False, True])

    def test_k_and_empty(self):
        self.assertEqual(X.consecutive_flags([]), [])
        self.assertEqual(X.consecutive_flags([1, 1], 0.5, k=2), [False, True])

    def test_it_agrees_with_the_real_drain_inference_results(self):
        # the daemon's own drain_inference_results, fed one score at a time through the harness:
        # its violation count after every score and the score at which it bans
        d = H.Daemon()
        try:
            rng = random.Random(3)
            for n in range(60):
                ip = "10.9.%d.%d" % (n // 250, n % 250 + 1)
                scores = [rng.choice([0.5, 0.95, 0.96, 0.99, 0.999]) for _ in range(rng.randrange(1, 14))]
                counts = X.consecutive_counts(scores, d.PREDICTION_THRESHOLD)
                flags = X.consecutive_flags(scores, d.PREDICTION_THRESHOLD, d.GRU_CONSECUTIVE_THRESH)
                for i, p in enumerate(scores):
                    d.ns["inference_result_queue"].put((ip, p))
                    d.call("drain_inference_results")
                    if flags[i]:
                        self.assertIn(ip, d.banned_ips, (scores, i))   # the first flag is the ban
                        break
                    self.assertNotIn(ip, d.banned_ips)
                    self.assertEqual(d.ns["gru_violation_counts"].get(ip, 0), counts[i], (scores, i))
                else:
                    self.assertNotIn(ip, d.banned_ips)
        finally:
            d.close()

    def test_an_eviction_restarts_the_count(self):
        scores = [0.99, 0.99, 0.99, 0.99, 0.99, 0.99]
        epochs = [0, 0, 0, 1, 1, 1]
        self.assertEqual(X.consecutive_counts(scores, 0.95), [1, 2, 3, 4, 5, 6])
        self.assertEqual(X.consecutive_counts(scores, 0.95, epochs), [1, 2, 3, 1, 2, 3])
        self.assertEqual(X.consecutive_flags(scores, 0.95, epochs=epochs),
                         [False, False, True, False, False, True])


class CommandLineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write_pcap(self, records, name="in.pcap", **kw):
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as fh:
            fh.write(P.pcap_bytes(records, **kw))
        return path

    def run_main(self, *argv):
        with mock.patch("sys.stderr", io.StringIO()):
            return X.main(list(argv))

    def manifest(self, out):
        with open(os.path.join(out, "manifest.json"), encoding="utf-8") as fh:
            return json.load(fh)

    def test_parquet_and_manifest_round_trip(self):
        recs = [pkt(100 * S + 1000, payload=10, win=1), pkt(100 * S + 9000, payload=20),
                pkt(101 * S + 5000, sport=2),
                (101 * S + 6000, P.frame(b"\x60" + b"\x00" * 50, ethertype=0x86DD)),
                pkt(102 * S + 1000, sport=3)]              # after the last poll: never reported
        src = self.write_pcap(recs)
        out = os.path.join(self.tmp, "out")
        rc = self.run_main("--pcap", src, "--out", out, "--min-free-gib", "0", "--sha256",
                           "--filter", "ip and tcp")
        self.assertEqual(rc, 0)
        m = self.manifest(out)
        self.assertEqual(m["status"], "complete")
        self.assertEqual(m["input"]["bytes"], os.path.getsize(src))
        import hashlib
        with open(src, "rb") as fh:
            self.assertEqual(m["input"]["sha256"], hashlib.sha256(fh.read()).hexdigest())
        self.assertEqual(m["filter"], "ip and tcp")
        self.assertEqual(m["counts"]["packets_read"], 5)
        self.assertEqual(m["counts"]["tcp_packets_tracked"], 4)
        self.assertEqual(m["counts"]["flows"], 3)
        self.assertEqual((m["counts"]["first_poll_ns"], m["counts"]["last_poll_ns"],
                          m["counts"]["grid_polls"]), (101 * S, 102 * S, 2))
        self.assertEqual(m["counts"]["snapshot_rows"], 2)
        self.assertEqual(m["skipped"]["non_ipv4"], 1)
        self.assertEqual(m["polls"], {"mode": "seconds", "step_s": 1})
        self.assertEqual(m["pcap"]["linktype"], 1)
        self.assertIn("pyarrow", m["tool"]["versions"])
        self.assertEqual([o["name"] for o in m["outputs"]],
                         ["snapshots.parquet", "evictions.parquet"])
        self.assertEqual(m["idle_eviction"], {"enabled": True, "timeout_s": 60.0,
                                              "evicted_sources": 0})
        snaps = list(X.iter_snapshots(os.path.join(out, "snapshots.parquet")))
        self.assertEqual([(s.poll_idx, s.poll_ns // S, s.src_port, s.raw.fwd_packets) for s in snaps],
                         [(0, 101, 40000, 2), (1, 102, 2, 1)])
        self.assertEqual(X.ip_to_str(snaps[0].src_ip), "10.0.1.5")
        self.assertEqual(snaps[0].raw.fwd_payload_bytes, 30)
        import pyarrow.parquet as pq
        meta = pq.ParquetFile(os.path.join(out, "snapshots.parquet")).metadata
        self.assertEqual(meta.row_group(0).column(0).compression, "ZSTD")
        self.assertFalse(os.path.exists(os.path.join(out, "snapshots.parquet.partial")))

    def test_poll_times_file_with_guard_windows_writes_the_guard_file(self):
        t = 200 * S
        src = self.write_pcap([pkt(t - 10, sport=1), pkt(t + 10, sport=2), pkt(t + 3 * S, sport=3)],
                              nano=True)
        pt = os.path.join(self.tmp, "polls.json")
        with open(pt, "w", encoding="utf-8") as fh:
            json.dump([{"t_ns": t, "guard_before_ns": 50, "guard_after_ns": 50}, t + 2 * S], fh)
        out = os.path.join(self.tmp, "out")
        self.assertEqual(self.run_main("--pcap", src, "--out", out, "--poll-times", pt,
                                       "--min-free-gib", "0"), 0)
        import pyarrow.parquet as pq
        g = pq.read_table(os.path.join(out, "guard.parquet")).to_pylist()
        self.assertEqual(sorted(r["src_port"] for r in g), [1, 2])
        self.assertEqual({r["poll_idx"] for r in g}, {0})
        self.assertEqual(self.manifest(out)["polls"], {"mode": "times", "polls": 2, "guarded": True})

    def test_the_free_space_guard_stops_cleanly_at_a_poll_boundary(self):
        recs = [pkt(100 * S + i * 400000000, sport=1000 + i) for i in range(40)]
        src = self.write_pcap(recs)
        out = os.path.join(self.tmp, "out")
        real = shutil.disk_usage
        calls = {"n": 0}

        def usage(path):
            calls["n"] += 1
            u = real(path)
            # plenty of space for the first three checks, then almost none
            free = u.free if calls["n"] <= 3 else 1000
            return types.SimpleNamespace(total=u.total, used=u.used, free=free)

        with mock.patch("shutil.disk_usage", usage):
            rc = self.run_main("--pcap", src, "--out", out, "--min-free-gib", "1",
                               "--rows-per-group", "3")
        self.assertEqual(rc, 3)
        m = self.manifest(out)
        self.assertEqual(m["status"], "stopped_free_space")
        self.assertIn("floor", m["stop_reason"])
        written = list(X.iter_snapshots(os.path.join(out, "snapshots.parquet")))
        self.assertEqual(len(written), m["counts"]["snapshot_rows"])
        self.assertLess(len(written), 40)
        self.assertEqual(m["last_poll_written"], max(s.poll_idx for s in written) if written else None)
        self.assertGreater(m["rows_dropped_unflushed"], 0)

    def test_the_guard_refuses_to_start_below_the_floor(self):
        src = self.write_pcap([pkt(100 * S + 1)])
        out = os.path.join(self.tmp, "out")
        rc = self.run_main("--pcap", src, "--out", out, "--min-free-gib", "100000000")
        self.assertEqual(rc, 3)
        m = self.manifest(out)
        self.assertEqual(m["status"], "stopped_free_space")
        self.assertFalse(os.path.exists(os.path.join(out, "snapshots.parquet")))

    def test_a_bad_input_is_an_error_with_a_manifest(self):
        bad = os.path.join(self.tmp, "bad.pcap")
        with open(bad, "wb") as fh:
            fh.write(b"\x00" * 100)
        out = os.path.join(self.tmp, "out")
        self.assertEqual(self.run_main("--pcap", bad, "--out", out, "--min-free-gib", "0"), 1)
        m = self.manifest(out)
        self.assertEqual(m["status"], "error")
        self.assertIn("PcapError", m["error"])
        self.assertEqual(self.run_main("--pcap", os.path.join(self.tmp, "none"), "--out",
                                       os.path.join(self.tmp, "o2"), "--min-free-gib", "0"), 1)

    def test_argument_errors(self):
        for argv in (["--out", "x"], ["--capture", "a.pcap", "--out", "x"],
                     ["--capture", "a", "--victim", "not-an-ip", "--out", "x"],
                     ["--pcap", "a", "--poll-seconds", "0", "--out", "x"],
                     ["--pcap", "a", "--capture", "b", "--victim", "10.0.0.1", "--out", "x"]):
            with self.assertRaises(SystemExit), mock.patch("sys.stderr", io.StringIO()):
                X.parse_args(argv)

    def test_stdin_input(self):
        data = P.pcap_bytes([pkt(100 * S + 1000), pkt(100 * S + 9000), pkt(101 * S + 1000)])
        out = os.path.join(self.tmp, "out")
        fake = types.SimpleNamespace(buffer=io.BytesIO(data))
        with mock.patch("sys.stdin", fake):
            self.assertEqual(self.run_main("--pcap", "-", "--out", out, "--min-free-gib", "0"), 0)
        m = self.manifest(out)
        self.assertTrue(m["input"]["stdin"])
        self.assertEqual(m["counts"]["snapshot_rows"], 1)


class TcpdumpPipeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def fake_tcpdump(self, returncode, pcap_path):
        """A stand-in that prints a pcap on stdout, records its argv and exits with a code."""
        path = os.path.join(self.tmp, "fake_tcpdump.py")
        argv_log = os.path.join(self.tmp, "argv.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("#!%s\nimport json, sys\n"
                     "if sys.argv[1:] == ['--version']:\n"
                     "    print('tcpdump version 0.0 (stand-in)'); sys.exit(0)\n"
                     "if sys.argv[1:] == ['--help']:\n"
                     "    print('Usage: tcpdump [ --nano ]'); sys.exit(0)\n"
                     "json.dump(sys.argv[1:], open(%r, 'w'))\n"
                     "sys.stdout.buffer.write(open(%r, 'rb').read()); sys.stdout.flush()\n"
                     "sys.stderr.write('stand-in note\\n')\n"
                     "sys.exit(%d)\n" % (sys.executable, argv_log, pcap_path, returncode))
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
        return path, argv_log

    def make(self):
        pcap = os.path.join(self.tmp, "cap.pcap")
        with open(pcap, "wb") as fh:
            fh.write(P.pcap_bytes([pkt(100 * S + 1000, payload=4), pkt(100 * S + 9000, payload=4),
                                   pkt(101 * S + 1000, payload=4)]))
        return pcap

    def run_main(self, *argv):
        with mock.patch("sys.stderr", io.StringIO()):
            return X.main(list(argv))

    def test_capture_option_pipes_through_tcpdump_and_records_its_exit_code(self):
        cap = self.make()
        exe, argv_log = self.fake_tcpdump(0, cap)
        out = os.path.join(self.tmp, "out")
        rc = self.run_main("--capture", cap, "--victim", SRV, "--tcpdump", exe, "--out", out,
                           "--min-free-gib", "0")
        self.assertEqual(rc, 0)
        with open(os.path.join(out, "manifest.json"), encoding="utf-8") as fh:
            m = json.load(fh)
        self.assertEqual(m["tcpdump"]["returncode"], 0)
        self.assertEqual(m["tcpdump"]["version"], "tcpdump version 0.0 (stand-in)")
        self.assertEqual(m["filter"], "ip and dst host 10.0.0.1")
        with open(argv_log, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), ["-r", cap, "--nano", "-w", "-",
                                             "ip and dst host 10.0.0.1"])
        self.assertIn("stand-in note", m["tcpdump"]["stderr_tail"])
        self.assertEqual(m["counts"]["snapshot_rows"], 1)

    def test_a_failing_tcpdump_is_recorded_and_makes_the_run_an_error(self):
        cap = self.make()
        exe, _log = self.fake_tcpdump(1, cap)
        out = os.path.join(self.tmp, "out")
        rc = self.run_main("--capture", cap, "--victim", SRV, "--tcpdump", exe, "--out", out,
                           "--min-free-gib", "0")
        self.assertEqual(rc, 1)
        with open(os.path.join(out, "manifest.json"), encoding="utf-8") as fh:
            m = json.load(fh)
        self.assertEqual((m["status"], m["tcpdump"]["returncode"]), ("tcpdump_error", 1))

    @unittest.skipUnless(shutil.which("tcpdump"), "tcpdump is not installed")
    def test_with_the_installed_tcpdump_reading_a_file(self):
        cap = os.path.join(self.tmp, "cap.pcap")
        recs = [pkt(100 * S + 1, payload=4), pkt(100 * S + 5, sport=2, payload=4),
                pkt(100 * S + 9, src="10.0.1.9", payload=4), pkt(101 * S + 1000, sport=2),
                (100 * S + 10, P.frame(P.ipv4_tcp("10.0.1.5", "10.0.0.2", 7, 80)))]   # other host
        with open(cap, "wb") as fh:
            fh.write(P.pcap_bytes(recs, nano=True))
        out = os.path.join(self.tmp, "out")
        rc = self.run_main("--capture", cap, "--victim", SRV, "--out", out, "--min-free-gib", "0")
        self.assertEqual(rc, 0)
        with open(os.path.join(out, "manifest.json"), encoding="utf-8") as fh:
            m = json.load(fh)
        self.assertEqual(m["counts"]["packets_read"], 4)
        self.assertEqual(m["tcpdump"]["returncode"], 0)
        self.assertTrue(m["pcap"]["nano"])
        rows = list(X.iter_snapshots(os.path.join(out, "snapshots.parquet")))
        self.assertEqual(rows[0].raw.first_seen_ns, 100 * S + 1)


class ThroughputTest(unittest.TestCase):
    def test_many_packets_in_one_stream(self):
        rng = random.Random(1)
        recs = [pkt(100 * S + i * 1000, sport=1024 + rng.randrange(200), payload=rng.randrange(0, 1400))
                for i in range(5000)]
        ext, sink = extract(recs)
        self.assertEqual(ext.stats()["packets_read"], 5000)
        total = sum(r.fwd_packets for (idx, _k), r in sink.snapshots.items()
                    if idx == max(i for i, _t, _s in sink.polls))
        self.assertEqual(total, 5000)


def snapshots_of(sink):
    return [X.Snapshot(idx, t, *key, raw) for idx, t, lst in sink.polls for key, raw in lst]


def canon_windows(wins):
    """(poll number from 1, source text, rows) of extractor windows, sorted."""
    return sorted((w.poll_idx + 1, X.ip_to_str(w.src_ip), tuple(map(tuple, w.X.tolist())))
                  for w in wins)


class Traffic:
    """Builds a capture from per-source packet lists and keeps its own record of who sent what
    when, so that the daemon's telemetry can be set without asking the extractor."""

    def __init__(self):
        self.records = []
        self.sent = []                   # (ts_ns, source text)

    def tcp(self, ts, src, sport, dport=80, payload=0):
        self.records.append(pkt(ts, src=src, sport=sport, dport=dport, payload=payload))
        self.sent.append((ts, src))

    def udp(self, ts, src, sport=5353):
        ip = P.ipv4_tcp(src, SRV, sport, 53, proto=17)
        self.records.append((ts, P.frame(ip)))
        self.sent.append((ts, src))

    def flows(self, ts, src, n, base=1000, payload=0):
        for i in range(n):
            self.tcp(ts + i * 1000, src, base + i, payload=payload)

    def packets_per_poll(self, first_poll_ns, n_polls):
        """{source: packets} for the interval (T - 1 s, T] of each grid poll T."""
        out = []
        for j in range(n_polls):
            hi = first_poll_ns + j * S
            row = {}
            for ts, src in self.sent:
                if hi - S < ts <= hi:
                    row[src] = row.get(src, 0) + 1
            out.append(row)
        return out

    def run(self, evict_idle=True):
        self.records.sort(key=lambda r: r[0])
        sink = X.MemorySink()
        ext = X.Extractor(seconds(), sink, evict_idle=evict_idle, table_polls=set(range(10 ** 4)))
        ext.run(X.PcapStream(io.BytesIO(P.pcap_bytes(self.records, nano=True))))
        return ext, sink


class IdleEvictionTest(unittest.TestCase):
    """The extractor's idle-source eviction against the real evict_idle_clients and the real
    feed loop of control_plane.py, run through tests/daemon_harness.py."""

    def against_the_daemon(self, traffic):
        ext, sink = traffic.run()
        n = ext.counts["grid_polls"]
        tables = [sink.tables.get(j, {}) for j in range(n)]
        # polls that fired no snapshot and no eviction still have a table only if the
        # extractor fired them; the idle ones are skipped by the extractor, so carry the last
        # table over (the daemon polls every second, the map is unchanged then)
        last = {}
        for j in range(n):
            if j in sink.tables:
                last = sink.tables[j]
            tables[j] = last
        per_poll = traffic.packets_per_poll(ext.counts["first_poll_ns"], n)
        order = lambda key, raw: (raw.first_seen_ns, key[2], key[3], key[0], key[1])  # noqa: E731
        wins, gc_polls, d = DM.replay(tables, per_poll, order=order)
        try:
            theirs = sorted((k, ip, tuple(map(tuple, arr.tolist()))) for k, ip, arr in wins)
            mine = canon_windows(X.iter_windows(snapshots_of(sink), evictions=sink.evictions))
            self.assertEqual(theirs, mine)
            self.assertGreater(len(mine), 0)
            self.assertEqual(gc_polls, sorted(j + 1 for j in sink.evictions))
            alive = set(d.ns["client_last_seen"])
        finally:
            d.close()
        return ext, sink, alive

    def test_a_70_second_idle_gap_with_20_flows_and_the_boundaries_of_the_rule(self):
        t = Traffic()
        a, b, c, dd, e = "10.0.1.1", "10.0.1.2", "10.0.1.3", "10.0.1.4", "10.0.1.5"
        for sec in (100, 101, 102):                       # A: 20 flows, then 70 s of silence
            t.flows(sec * S + 200000000, a, 20)
        t.tcp(172 * S + 400000000, a, 1000)               # ... and one flow comes back
        for sec in range(100, 181):                       # B: steady
            t.tcp(sec * S + 500000000, b, 5000)
        t.udp(140 * S + 500000000, c)                     # C: only UDP, stays live through it
        t.flows(100 * S + 300000000, dd, 16)              # D: back in the interval of its eviction
        t.flows(161 * S + 500000000, dd, 16)
        t.flows(170 * S + 500000000, dd, 16)
        t.flows(100 * S + 300000000, e, 16, base=2000)    # E: exactly 60 s apart: not evicted
        t.flows(160 * S + 500000000, e, 16, base=2000)
        ext, sink, alive = self.against_the_daemon(t)
        first = ext.counts["first_poll_ns"]
        self.assertEqual(first, 101 * S)
        ev = {j: [X.ip_to_str(i) for i in ips] for j, ips in sink.evictions.items()}
        # A: live at poll 103 s, evicted at the first poll more than 60 s later (164 s = index 63);
        # D: live at 101 s, evicted at 162 s (index 61) although it sent in that very interval
        self.assertEqual(ev, {61: [dd], 63: [a]})
        # all 20 flows of A are snapshotted again at the eviction poll, idle or not
        at63 = [k for k, _r in dict([(i, l) for i, _t, l in sink.polls])[63]]
        self.assertEqual(sorted(k[2] for k in at63 if k[0] == P.ip4(a)), list(range(1000, 1020)))
        # the next poll in which A sends again snapshots only the flow that grew
        at72 = [k for k, _r in dict([(i, l) for i, _t, l in sink.polls])[72]]
        self.assertEqual([k[2] for k in at72 if k[0] == P.ip4(a)], [1000])
        # the source evicted in the interval of its packets is not live at that poll (its
        # telemetry key is deleted); it is live again at 171 s, as the daemon's own state says
        self.assertEqual(ext.last_seen[P.ip4(dd)], 171 * S)
        self.assertEqual({X.ip_to_str(i) for i in ext.last_seen}, alive)

    def test_eviction_falls_due_inside_an_idle_gap_with_no_packets(self):
        t = Traffic()
        a = "10.0.1.1"
        t.flows(100 * S + 200000000, a, 16)
        t.tcp(300 * S + 500000000, "10.0.1.2", 7000)      # 200 s with no packet at all
        ext, sink, _alive = self.against_the_daemon(t)
        self.assertEqual({j: [X.ip_to_str(i) for i in ips] for j, ips in sink.evictions.items()},
                         {61: [a]})                        # 101 s + 61 s = 162 s: index 61
        self.assertEqual(sum(1 for i, _t, _l in sink.polls if i == 61), 1)

    def test_a_source_is_evicted_once_until_it_sends_again(self):
        t = Traffic()
        a = "10.0.1.1"
        t.flows(100 * S + 200000000, a, 16)
        t.tcp(400 * S + 500000000, a, 1000)
        ext, sink, _ = self.against_the_daemon(t)
        self.assertEqual(sorted(sink.evictions), [61])

    def test_udp_makes_a_source_live_and_a_malformed_ip_header_does_not(self):
        t = Traffic()
        t.tcp(100 * S + 200000000, "10.0.1.1", 1)
        t.tcp(100 * S + 200000000, "10.0.1.2", 1)
        t.udp(150 * S + 500000000, "10.0.1.1")                         # keeps 10.0.1.1 live
        bad = P.frame(P.ipv4_tcp("10.0.1.2", SRV, 1, 80, ihl=4))         # IHL < 5: not counted
        t.records.append((150 * S + 500000000, bad))
        t.tcp(300 * S + 500000000, "10.0.1.3", 1)
        ext, sink = t.run()
        self.assertEqual(ext.skipped["ihl_below_5"], 1)
        ev = {j: [X.ip_to_str(i) for i in ips] for j, ips in sink.evictions.items()}
        self.assertEqual(ev[61], ["10.0.1.2"])                           # 101 s + 61 s
        self.assertEqual(ev[111], ["10.0.1.1"])                          # live at 151 s: 212 s

    def test_the_timeout_is_the_deployed_constant(self):
        d = H.Daemon()
        try:
            self.assertEqual(d.CLIENT_IDLE_TIMEOUT, X.CLIENT_IDLE_TIMEOUT_S)
        finally:
            d.close()

    def test_eviction_changes_which_snapshots_are_emitted_never_the_counters(self):
        t = Traffic()
        a = "10.0.1.1"
        t.flows(100 * S + 200000000, a, 16)
        t.flows(101 * S + 200000000, a, 16)
        t.tcp(300 * S + 500000000, a, 1000)
        e_with, with_ev = t.run(evict_idle=True)
        e_without, without = t.run(evict_idle=False)
        self.assertEqual(without.evictions, {})
        self.assertEqual(set(without.snapshots) - set(with_ev.snapshots), set())     # a subset
        self.assertGreater(len(with_ev.snapshots), len(without.snapshots))
        for k, raw in without.snapshots.items():
            self.assertEqual(with_ev.snapshots[k], raw)
        # the flow table at the end is the same either way
        self.assertEqual(e_with.flows, e_without.flows)

    def test_the_window_builder_restarts_a_source_at_an_eviction(self):
        snaps = [snap(i, "10.0.1.5", 1000 + i, 80, i) for i in range(20)]
        wins = list(X.iter_windows(snaps, seq_len=5, evictions={9: [P.ip4("10.0.1.5")]}))
        self.assertEqual([(w.poll_idx, w.slot, w.epoch) for w in wins],
                         [(4, 0, 0), (5, 1, 0), (6, 2, 0), (7, 3, 0), (8, 4, 0),
                          (13, 0, 1), (14, 1, 1), (15, 2, 1), (16, 3, 1), (17, 4, 1), (18, 5, 1),
                          (19, 6, 1)])
        # the first window after the eviction holds only snapshots taken since
        self.assertEqual(wins[5].X[0].tolist(), X.features(snaps[9].raw))

    def test_an_eviction_at_a_poll_without_snapshots_applies_to_the_next_one(self):
        snaps = [snap(i, "10.0.1.5", 1000 + i, 80, i) for i in (0, 1, 2, 3, 10, 11, 12)]
        wins = list(X.iter_windows(snaps, seq_len=3, evictions={5: [P.ip4("10.0.1.5")]}))
        self.assertEqual([(w.poll_idx, w.epoch) for w in wins],
                         [(2, 0), (3, 0), (12, 1)])


class DeployedFeedLoopTest(unittest.TestCase):
    """The real feed loop of control_plane.py (per-source buffer, grew rule, feature vectors)
    run through the harness on the extractor's own per-poll tables gives the extractor's windows."""

    def test_windows_agree_with_the_extractors_on_random_traffic(self):
        total = 0
        for seed in range(6):
            rng = random.Random(seed)
            t = Traffic()
            srcs = ["10.0.1.%d" % i for i in range(1, 5)]
            flows = [(s, 1000 + rng.randrange(6), rng.choice([80, 443])) for s in srcs
                     for _ in range(5)]
            ts = 100 * S
            for _ in range(1500):
                ts += rng.choice([0, 1000, 10 ** 6, 5 * 10 ** 7, 3 * 10 ** 8, 10 ** 9])
                s, sp, dp = rng.choice(flows)
                t.records.append((ts, P.frame(P.ipv4_tcp(
                    s, SRV, sp, dp, payload=rng.choice([0, 0, 100, 1460]),
                    win=rng.choice([100, 64240]), doff=rng.choice([5, 5, 8])))))
                t.sent.append((ts, s))
            ext, sink = t.run(evict_idle=False)
            n = ext.counts["grid_polls"]
            tables, last = [], {}
            for j in range(n):
                last = sink.tables.get(j, last)
                tables.append(last)
            order = lambda key, raw: (raw.first_seen_ns, key[2], key[3], key[0], key[1])  # noqa: E731
            wins, gc, d = DM.replay(tables, None, order=order)
            d.close()
            theirs = sorted((k, ip, tuple(map(tuple, arr.tolist()))) for k, ip, arr in wins)
            mine = canon_windows(X.iter_windows(snapshots_of(sink)))
            self.assertEqual(theirs, mine, seed)
            self.assertEqual(gc, [])
            total += len(mine)
        self.assertGreater(total, 100)


class TruncationTest(unittest.TestCase):
    def test_records_cut_by_the_snap_length_are_counted(self):
        full = pkt(100 * S + 1000, payload=10)
        cut = pkt(100 * S + 2000, payload=10)
        raw = bytearray(P.pcap_bytes([full, cut], nano=True))
        # second record: caplen 60 of an original length of its full frame
        import struct as st
        off = 24 + 16 + len(full[1])
        caplen = 60
        orig = len(cut[1])
        raw[off + 8:off + 16] = st.pack("<II", caplen, orig)
        raw[off + 16 + caplen:] = b""
        ext, _s = extract([], plan=None)
        sink = X.MemorySink()
        e = X.Extractor(X.PollPlan.times([FINAL]), sink)
        e.run(X.PcapStream(io.BytesIO(bytes(raw))))
        self.assertEqual(e.info["caplen_below_origlen"], 1)
        self.assertEqual(e.stats()["packets_read"], 2)
        self.assertEqual(ext.info["caplen_below_origlen"], 0)


class TransformHookTest(unittest.TestCase):
    """The optional per-packet probe hook: off by default, exact when on."""

    def traffic(self):
        rng = random.Random(11)
        recs = []
        for i in range(400):
            recs.append(pkt(100 * S + i * 3 * 10 ** 7, src="10.0.1.%d" % (1 + i % 3),
                            sport=40000 + i % 4, payload=rng.choice([0, 1, 4, 5, 10, 15, 100, 1460]),
                            doff=rng.choice([5, 8])))
        return recs

    def run_with(self, transform, plan=None):
        sink = X.MemorySink()
        ext = X.Extractor(plan or seconds(), sink, transform=transform)
        ext.run(X.PcapStream(io.BytesIO(P.pcap_bytes(self.traffic(), nano=True))))
        return ext, sink

    def test_off_by_default_and_the_identity_hook_change_nothing(self):
        e0, s0 = self.run_with(None)
        self.assertIsNone(X.Extractor(seconds(), X.MemorySink()).transform)
        e1, s1 = self.run_with(lambda payload, hdr: (payload, hdr))
        self.assertEqual(s0.polls, s1.polls)
        self.assertEqual(s0.evictions, s1.evictions)
        self.assertEqual(e0.stats(), e1.stats())
        self.assertGreater(len(s0.polls), 1)

    def test_a_hook_sees_every_tracked_packet_once_with_the_sensors_values(self):
        seen = []

        def spy(payload, hdr):
            seen.append((payload, hdr))
            return payload, hdr
        ext, _s = self.run_with(spy)
        self.assertEqual(len(seen), ext.stats()["tcp_packets_tracked"])
        self.assertEqual({h for _p, h in seen}, {20, 32})
        self.assertEqual({p for p, _h in seen}, {0, 1, 4, 5, 10, 15, 100, 1460})

    def test_the_counters_follow_the_returned_values_exactly(self):
        def scaled(payload, hdr):
            return (payload * 11 + 5) // 10, 20
        ext, sink = self.run_with(scaled, plan=X.PollPlan.times([FINAL]))
        ref_ext, ref_sink = self.run_with(None, plan=X.PollPlan.times([FINAL]))
        got = dict(sink.polls[0][2])
        ref = dict(ref_sink.polls[0][2])
        self.assertEqual(set(got), set(ref))
        for k in ref:
            self.assertEqual(got[k].fwd_packets, ref[k].fwd_packets)
            self.assertEqual(got[k].fwd_hdr_bytes, 20 * ref[k].fwd_packets)
            self.assertEqual((got[k].first_seen_ns, got[k].last_seen_ns, got[k].iat_max_ns),
                             (ref[k].first_seen_ns, ref[k].last_seen_ns, ref[k].iat_max_ns))
            self.assertLessEqual(got[k].fwd_pkt_len_max, (ref[k].fwd_pkt_len_max * 11 + 5) // 10)
        self.assertEqual(ext.stats()["snapshots"], ref_ext.stats()["snapshots"])

    def test_rounding_of_single_packets(self):
        for payload, want in ((0, 0), (1, 1), (4, 4), (5, 6), (10, 11), (15, 17), (100, 110),
                              (1460, 1606)):
            sink = X.MemorySink()
            ext = X.Extractor(X.PollPlan.times([FINAL]), sink,
                              transform=lambda p, h: ((p * 11 + 5) // 10, h))
            ext.run(X.PcapStream(io.BytesIO(P.pcap_bytes([pkt(100 * S, payload=payload)],
                                                          nano=True))))
            raw = dict(sink.polls[0][2])[key()]
            self.assertEqual((raw.fwd_payload_bytes, raw.fwd_pkt_len_max), (want, want), payload)

    def test_skips_liveness_and_polls_do_not_depend_on_the_hook(self):
        recs = [pkt(100 * S, payload=10), pkt(101 * S, payload=3)]
        recs.append((102 * S, P.frame(P.ipv4_tcp("10.0.1.9", SRV, 1, 2, ihl=4))))   # skipped by the sensor
        a = X.MemorySink()
        b = X.MemorySink()
        ea = X.Extractor(seconds(), a)
        eb = X.Extractor(seconds(), b, transform=lambda p, h: (0, 20))
        ea.run(X.PcapStream(io.BytesIO(P.pcap_bytes(recs, nano=True))))
        eb.run(X.PcapStream(io.BytesIO(P.pcap_bytes(recs, nano=True))))
        self.assertEqual(ea.skipped, eb.skipped)
        self.assertEqual([(i, t, [k for k, _r in s]) for i, t, s in a.polls],
                         [(i, t, [k for k, _r in s]) for i, t, s in b.polls])


class MemoryGuardTest(unittest.TestCase):
    """--min-free-mem-gib: off by default (byte-identical outputs), a clean recorded stop when on."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        rng = random.Random(4)
        self.recs = [pkt(100 * S + i * 20 * 10 ** 6, sport=40000 + i % 5, payload=rng.randrange(0, 900))
                     for i in range(300)]
        self.src = os.path.join(self.tmp, "in.pcap")
        with open(self.src, "wb") as fh:
            fh.write(P.pcap_bytes(self.recs, nano=True))

    def run_main(self, out, *more):
        with mock.patch("sys.stderr", io.StringIO()):
            return X.main(["--pcap", self.src, "--out", out, "--min-free-gib", "0"] + list(more))

    def read(self, out, name):
        with open(os.path.join(out, name), "rb") as fh:
            return fh.read()

    def test_the_reader_of_meminfo(self):
        path = os.path.join(self.tmp, "meminfo")
        with open(path, "w") as fh:
            fh.write("MemTotal:        8000 kB\nMemAvailable:    1536 kB\n")
        self.assertEqual(X.mem_available_bytes(path), 1536 * 1024)
        self.assertIsNone(X.mem_available_bytes(os.path.join(self.tmp, "none")))
        self.assertGreater(X.mem_available_bytes() or 1, 0)

    def test_off_gives_byte_identical_outputs_and_never_reads_the_memory(self):
        a, b, c = (os.path.join(self.tmp, n) for n in "abc")
        with mock.patch.object(X, "mem_available_bytes", side_effect=AssertionError("read")):
            self.assertEqual(self.run_main(a), 0)
            self.assertEqual(self.run_main(b, "--min-free-mem-gib", "0"), 0)
        self.assertEqual(self.run_main(c, "--min-free-mem-gib", "0.000001"), 0)     # on, ample
        for name in ("snapshots.parquet", "evictions.parquet"):
            self.assertEqual(self.read(a, name), self.read(b, name))
            self.assertEqual(self.read(a, name), self.read(c, name))
        with open(os.path.join(a, "manifest.json")) as fh:
            self.assertNotIn("min_free_mem_gib", json.load(fh))

    def test_a_floor_above_the_free_memory_stops_at_start(self):
        out = os.path.join(self.tmp, "o")
        self.assertEqual(self.run_main(out, "--min-free-mem-gib", "100000000"), 3)
        with open(os.path.join(out, "manifest.json")) as fh:
            m = json.load(fh)
        self.assertEqual(m["status"], "stopped_low_memory")
        self.assertEqual(m["min_free_mem_gib"], 100000000.0)
        self.assertFalse(os.path.exists(os.path.join(out, "snapshots.parquet")))

    def test_a_stop_in_the_middle_is_clean_and_recorded(self):
        out = os.path.join(self.tmp, "o")
        orig = X.Extractor.run
        floor = 1 << 30
        calls = []

        def avail():
            calls.append(1)
            return floor * 2 if len(calls) < 3 else floor // 2          # start, one check, then low
        with mock.patch.object(X, "mem_available_bytes", avail), \
                mock.patch.object(X.Extractor, "run",
                                  lambda self, stream: orig(self, stream, space_check_every=16)):
            rc = self.run_main(out, "--min-free-mem-gib", "1")
        self.assertEqual(rc, 3)
        with open(os.path.join(out, "manifest.json")) as fh:
            m = json.load(fh)
        self.assertEqual(m["status"], "stopped_low_memory")
        self.assertIn("MemAvailable", m["stop_reason"])
        self.assertLess(m["counts"]["packets_read"], 300)
        self.assertTrue(os.path.exists(os.path.join(out, "snapshots.parquet")))   # closed, readable
        import pyarrow.parquet as pq
        pq.read_table(os.path.join(out, "snapshots.parquet"))

    def test_the_extractor_raises_low_memory(self):
        sink = X.MemorySink()
        ext = X.Extractor(seconds(), sink, min_free_mem_bytes=1000)
        with mock.patch.object(X, "mem_available_bytes", return_value=10):
            with self.assertRaises(X.LowMemory):
                ext.run(X.PcapStream(io.BytesIO(P.pcap_bytes(self.recs, nano=True))),
                        space_check_every=8)
        ext2 = X.Extractor(seconds(), X.MemorySink(), min_free_mem_bytes=1000)
        with mock.patch.object(X, "mem_available_bytes", return_value=None):      # not reported
            ext2.run(X.PcapStream(io.BytesIO(P.pcap_bytes(self.recs, nano=True))),
                     space_check_every=8)


if __name__ == "__main__":
    unittest.main()
