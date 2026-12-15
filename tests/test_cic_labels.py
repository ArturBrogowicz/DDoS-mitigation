"""The label side of the CIC-IDS2017 study (ml/cic_labels.py): the corrected-record reader, the
label-only checks of G1 and G2, the clock offset, the snapshot-by-snapshot label join and the
sequence labels. Everything is synthetic: the CSVs, the record tables and the snapshot tables
are built in the tests. Offline, no root, no data files."""
import io
import ipaddress
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "ml"))

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

import cic_extract as X
import cic_labels as L

VICT = "192.168.10.50"
OTHER = "192.168.10.3"
ATT = "172.16.0.1"
T0 = 1_500_000_000          # a capture time, in seconds
OFF = 7200                  # the record clock runs this many seconds ahead of the capture clock
BENIGN = "BENIGN"


def jload(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def jdump(obj, path):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)


def ip(s):
    return int(ipaddress.IPv4Address(s))


_COLS = ("src_ip", "dst_ip", "src_port", "dst_port", "proto", "start_us", "duration_us", "label",
         "attempted")


def rec(src, dst, sport, dport, start_s, dur_s=1, label=BENIGN, att="-1", proto=6):
    """One record row; times in seconds on the record clock."""
    return (ip(src), ip(dst), sport, dport, proto, int(round(start_s * 1e6)),
            int(round(dur_s * 1e6)), label, att)


def frame(rows):
    df = pd.DataFrame(list(rows), columns=_COLS)
    df.insert(0, "row", np.arange(len(df), dtype="int64"))
    return df.astype({"src_ip": "uint32", "dst_ip": "uint32", "src_port": "uint16",
                      "dst_port": "uint16", "proto": "uint8", "start_us": "int64",
                      "duration_us": "int64"})


def tool_rows(tool, start_s, n=1, src=ATT, dst=VICT, dur_s=10, step_s=5, port0=40000, att="-1"):
    return [rec(src, dst, port0 + i, 80, start_s + i * step_s, dur_s, tool, att) for i in range(n)]


def benign_rows(src, start_s=500, n=1, dst=VICT, port0=50000):
    return [rec(src, dst, port0 + i, 80, start_s + i, 5) for i in range(n)]


TOOLS5 = ["Hulk", "GoldenEye", "slowloris", "Slowhttptest", "LOIC"]


def base_frames(tools=("Hulk", "GoldenEye", "slowloris"), extra_wed=(), extra_fri=(),
                extra_mon=()):
    """Monday: benign only. Wednesday: the tools one after the other from one source (a NAT
    address), plus a benign host. Friday: nothing unless `extra_fri`."""
    wed = []
    for i, t in enumerate(tools):
        wed += tool_rows(t, 10000 + i * 10000, n=3)
    wed += benign_rows("10.0.0.7")
    return {"monday": frame(list(extra_mon) + benign_rows("10.0.0.7", 100)),
            "wednesday": frame(wed + list(extra_wed)),
            "friday": frame(list(extra_fri) or benign_rows("10.0.0.8", 200))}


def inventory_of(frames, tools=("Hulk", "GoldenEye", "slowloris"), **kw):
    return L.build_inventory(frames, list(tools), **kw)


class Tmp(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cic_labels_test_")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def path(self, *p):
        return os.path.join(self.dir, *p)


# --------------------------------------------------------------------------------------------
# the corrected-record reader
# --------------------------------------------------------------------------------------------

HEADER = ["id", "Flow ID", " Src IP", " Src Port", " Dst IP", " Dst Port", " Protocol",
          " Timestamp", " Flow Duration", " Fwd Header Length", " Fwd Header Length",
          " Label", " Attempted Category"]


def csv_text(rows, header=HEADER):
    lines = [",".join(header)]
    for r in rows:
        lines.append(",".join(str(x) for x in r))
    return "\n".join(lines) + "\n"


def csv_row(i, src="10.0.0.7", sport="50000", dst=VICT, dport="80", proto="6",
            ts="2017-07-05 08:00:00.250000", dur="1500000", label=BENIGN, att="-1"):
    return [i, "f%d" % i, src, sport, dst, dport, proto, ts, dur, 20, 20, label, att]


class TestRecordsReader(Tmp):
    def write_csv(self, rows, header=HEADER, name="day.csv"):
        p = self.path(name)
        with open(p, "w", encoding="utf-8", newline="") as fh:
            fh.write(csv_text(rows, header))
        return p

    def read(self, rows, header=HEADER, **kw):
        p = self.write_csv(rows, header)
        out = self.path("rec")
        kw.setdefault("columns", {})
        man = L.write_records(p, "wednesday", out, **kw)
        return man, pd.read_parquet(os.path.join(out, "records.parquet"))

    def test_keeps_only_the_label_fields_with_exact_values(self):
        man, df = self.read([csv_row(0), csv_row(1, src="172.16.0.1", sport="1234",
                                                  label="DoS Hulk", att="-1", dur="7")])
        self.assertEqual(list(df.columns), [n for n, _t in L._RECORD_SCHEMA])
        self.assertEqual(len(df), 2)
        r = df.iloc[0]
        self.assertEqual((r.src_ip, r.dst_ip, r.src_port, r.dst_port, r.proto),
                         (ip("10.0.0.7"), ip(VICT), 50000, 80, 6))
        # 2017-07-05 08:00:00.25 as microseconds since 1970 (read as a naive time)
        want = int(pd.Timestamp("2017-07-05 08:00:00.250000").value // 1000)
        self.assertEqual(r.start_us, want)
        self.assertEqual(r.duration_us, 1500000)
        self.assertEqual(df.iloc[1].label, "DoS Hulk")
        self.assertEqual(man["rows_read"], 2)
        self.assertEqual(man["rows_kept"], 2)
        self.assertEqual(man["day"], "wednesday")

    def test_manifest_has_input_sha256_and_output_hash(self):
        p = self.write_csv([csv_row(0)])
        out = self.path("rec")
        man = L.write_records(p, "monday", out)
        self.assertEqual(man["input"]["sha256"], L._sha256_file(p))
        self.assertEqual(man["input"]["bytes"], os.path.getsize(p))
        self.assertEqual(man["output"]["sha256"],
                         L._sha256_file(os.path.join(out, "records.parquet")))
        self.assertEqual(jload(os.path.join(out, "manifest.json"))["status"],
                         "complete")
        self.assertFalse(os.path.exists(os.path.join(out, "records.parquet.partial")))

    def test_header_names_are_compared_after_strip(self):
        man, df = self.read([csv_row(0)])
        self.assertEqual(man["columns"]["src_ip"], "Src IP")
        self.assertEqual(len(df), 1)

    def test_column_names_are_parameters(self):
        header = ["Source", "SP", "Dest", "DP", "Proto", "Start", "Dur", "Tag", "Att"]
        rows = [["10.0.0.7", "5", VICT, "80", "6", "2017-07-05 08:00:00", "3", "BENIGN", "-1"]]
        cols = {"src_ip": "Source", "src_port": "SP", "dst_ip": "Dest", "dst_port": "DP",
                "protocol": "Proto", "start": "Start", "duration": "Dur", "label": "Tag",
                "attempted": "Att"}
        man, df = self.read(rows, header=header, columns=cols)
        self.assertEqual(len(df), 1)
        self.assertEqual(df.iloc[0].duration_us, 3)

    def test_missing_and_duplicated_columns_are_errors(self):
        with self.assertRaises(L.LabelError):
            self.read([csv_row(0)], columns={"duration": "Nope"})
        dup = HEADER + [" Label"]
        with self.assertRaises(L.LabelError):
            self.read([csv_row(0) + ["x"]], header=dup)

    def test_time_format_and_duration_unit_are_parameters(self):
        man, df = self.read([csv_row(0, ts="7/5/2017 8:00", dur="2")],
                            time_format="%m/%d/%Y %H:%M", duration_unit_us=1000000.0)
        self.assertEqual(df.iloc[0].start_us,
                         int(pd.Timestamp("2017-07-05 08:00:00").value // 1000))
        self.assertEqual(df.iloc[0].duration_us, 2000000)

    def test_bad_rows_are_dropped_and_counted_by_the_first_reason(self):
        rows = [csv_row(0), csv_row(1, src="not-an-ip"), csv_row(2, sport="70000"),
                csv_row(3, proto="x"), csv_row(4, ts="garbage"), csv_row(5, dur="abc"),
                csv_row(6, src="::1", sport="-3"), csv_row(7, dur="-5")]
        man, df = self.read(rows)
        self.assertEqual(list(df["row"]), [0, 7])
        self.assertEqual(man["rows_dropped"], {"bad_address": 2, "bad_port": 1,
                                               "bad_protocol": 1, "bad_start": 1,
                                               "bad_duration": 1})
        self.assertEqual(man["rows_dropped_total"], 6)
        self.assertEqual(man["negative_duration_rows"], 1)
        self.assertEqual(man["rows_read"], 8)

    def test_chunks_keep_row_numbers_and_counts(self):
        rows = [csv_row(i, sport=str(1000 + i)) for i in range(7)]
        man, df = self.read(rows, chunk_rows=3)
        self.assertEqual(list(df["row"]), list(range(7)))
        self.assertEqual(list(df["src_port"]), [1000 + i for i in range(7)])
        self.assertEqual(man["rows_kept"], 7)

    def test_label_and_attempted_value_counts_are_written_for_g1(self):
        rows = [csv_row(0), csv_row(1), csv_row(2, label="DoS Hulk", att="3")]
        man, _df = self.read(rows)
        self.assertEqual(man["label_attempted_counts"],
                         [["BENIGN", "-1", 2], ["DoS Hulk", "3", 1]])

    def test_na_text_is_kept_as_text(self):
        man, df = self.read([csv_row(0, label="NA", att="NA")])
        self.assertEqual((df.iloc[0].label, df.iloc[0].attempted), ("NA", "NA"))

    def test_timezone_aware_times_are_converted_to_utc(self):
        man, df = self.read([csv_row(0, ts="2017-07-05 08:00:00+02:00")])
        self.assertEqual(df.iloc[0].start_us,
                         int(pd.Timestamp("2017-07-05 06:00:00").value // 1000))

    def test_import_does_no_work(self):
        # the module is already imported; the heavy libraries load inside functions only
        with open(os.path.join(REPO, "ml", "cic_labels.py"), encoding="utf-8") as fh:
            src = fh.read()
        top = src.split("def ")[0]
        for lib in ("import numpy", "import pandas", "import pyarrow"):
            self.assertNotIn(lib, top)


    def hundred(self, bad, **kw):
        rows = [csv_row(i, sport=str(1000 + i)) for i in range(100 - bad)] + \
            [csv_row(100 + j, ts="not a time") for j in range(bad)]
        return L.write_records(self.write_csv(rows), "wednesday", self.path("r%d" % bad), **kw)

    def test_a_parse_failure_share_above_one_percent_is_an_input_error(self):
        self.assertEqual(self.hundred(1)["status"], "complete")          # exactly 1 %
        man = self.hundred(2)                                            # 2 %
        self.assertEqual(man["status"], "parse_failures")
        self.assertEqual(man["rows_dropped"]["bad_start"], 2)
        self.assertAlmostEqual(man["parse_failure_share"], 0.02)
        with self.assertRaises(L.LabelError):
            L.load_records(self.path("r2"))

    def test_a_wrong_time_format_exits_1_and_prints_the_counts_by_reason(self):
        rows = [csv_row(i) for i in range(20)]
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = L.main(["records", "--csv", self.write_csv(rows), "--day", "wednesday",
                         "--out", self.path("rec"), "--time-format", "%d/%m/%Y"])
        self.assertEqual(rc, 1)
        self.assertIn('"bad_start": 20', err.getvalue())
        self.assertEqual(jload(self.path("rec", "manifest.json"))["status"], "parse_failures")

    def test_duplicate_ids_and_rows_are_counted_and_kept(self):
        r0, r1, r2 = csv_row(0, sport="1"), csv_row(1, sport="2"), csv_row(2, sport="3")
        r2b = csv_row(2, sport="4")                    # the id of r2, other content
        r3 = csv_row(3, sport="1")
        r3[1] = r0[1]                                  # r0 with another id
        man, df = self.read([r0, r1, r2, r2b, r3, list(r1)])
        d = man["duplicates"]
        self.assertEqual(d["duplicate_ids"], 2)                  # r2b, the copy of r1
        self.assertEqual(d["duplicate_rows_all_columns"], 1)     # the copy of r1
        self.assertEqual(d["duplicate_rows_except_id"], 2)       # r3 and the copy of r1
        self.assertEqual((man["rows_read"], man["rows_kept"], len(df)), (6, 6, 6))

    def test_no_duplicates_and_no_id_column(self):
        man, _df = self.read([csv_row(0), csv_row(1, sport="9")])
        self.assertEqual(man["duplicates"]["duplicate_ids"], 0)
        self.assertEqual(man["duplicates"]["duplicate_rows_except_id"], 0)
        header = [h for h in HEADER if h.strip() not in ("id",)]
        man, _df = self.read([csv_row(0)[1:]], header=header)
        self.assertIsNone(man["duplicates"]["duplicate_ids"])

    def test_the_default_encoding_reads_a_byte_order_mark(self):
        self.assertEqual(L.DEFAULT_ENCODING, "utf-8-sig")
        p = self.path("bom.csv")
        with open(p, "w", encoding="utf-8-sig", newline="") as fh:
            fh.write(csv_text([csv_row(0), csv_row(1, sport="5")]))
        with open(p, "rb") as fh:
            self.assertEqual(fh.read(3), b"\xef\xbb\xbf")
        man = L.write_records(p, "wednesday", self.path("bom"))
        self.assertEqual((man["status"], man["rows_kept"]), ("complete", 2))
        self.assertEqual(man["header_columns"][0], "id")
        self.assertEqual(man["duplicates"]["duplicate_ids"], 0)
        self.assertEqual(man["duplicates"]["id_column"], "id")


class TestAttemptedTest(unittest.TestCase):
    def test_default_marks_everything_but_minus_one_and_empty(self):
        t = L.AttemptedTest()
        lab = pd.Series(["BENIGN"] * 4)
        cat = pd.Series(["-1", "", "0", " 3 "])
        self.assertEqual(list(t(lab, cat)), [False, False, True, True])

    def test_parameters_and_description(self):
        t = L.AttemptedTest(["NO"], label_regex="^Attempted")
        lab = pd.Series(["Attempted - Hulk", "Hulk", "Hulk"])
        cat = pd.Series(["NO", "NO", "YES"])
        self.assertEqual(list(t(lab, cat)), [True, False, True])
        d = t.describe()
        self.assertEqual(L.AttemptedTest.from_dict(d).clear_values, ("NO",))
        self.assertIn("Attempted", d["text"])

    def test_effective_labels_relabel_attempted_as_benign(self):
        df = frame([rec(ATT, VICT, 1, 80, 0, 1, "Hulk", att="2"),
                    rec(ATT, VICT, 2, 80, 0, 1, "Hulk")])
        self.assertEqual(list(L.effective_labels(df, L.AttemptedTest(), BENIGN)),
                         [BENIGN, "Hulk"])


# --------------------------------------------------------------------------------------------
# G1, label part
# --------------------------------------------------------------------------------------------

class TestEpisodes(unittest.TestCase):
    S = 1000000

    def test_gap_of_exactly_120_s_stays_in_the_episode(self):
        # first record 0..10 s, the next starts 120 s after its end
        ep = L.build_episodes([0, 130 * self.S], [10 * self.S, 5 * self.S], 120 * self.S)
        self.assertEqual(ep, [(0, 135 * self.S, 2)])

    def test_gap_just_over_120_s_starts_a_new_episode(self):
        ep = L.build_episodes([0, 130 * self.S + 1], [10 * self.S, 5 * self.S], 120 * self.S)
        self.assertEqual(len(ep), 2)
        self.assertEqual(ep[0], (0, 10 * self.S, 1))
        self.assertEqual(ep[1][0], 130 * self.S + 1)

    def test_the_gap_runs_from_the_latest_end_not_the_last_record(self):
        # a long first record covers the short ones; the gap is measured from its end
        recs = [(0, 1000), (10, 1), (500, 1), (1100, 1)]
        ep = L.build_episodes([a for a, _ in recs], [b for _, b in recs], 120)
        self.assertEqual(ep, [(0, 1100 + 1, 4)])      # 1100 - 1000 = 100 <= 120: one episode
        ep = L.build_episodes([0, 1121], [1000, 1], 120)
        self.assertEqual([(a, b) for a, b, _ in ep], [(0, 1000), (1121, 1122)])

    def test_records_are_ordered_by_start_and_the_episode_ends_at_the_latest_end(self):
        ep = L.build_episodes([50, 0, 20], [1, 100, 5], 10)
        self.assertEqual(ep, [(0, 100, 3)])

    def test_empty_and_single(self):
        self.assertEqual(L.build_episodes([], [], 5), [])
        self.assertEqual(L.build_episodes([7], [3], 5), [(7, 10, 1)])

    def test_overlap_is_closed(self):
        self.assertTrue(L.episodes_overlap((0, 10, 1), (10, 20, 1)))
        self.assertFalse(L.episodes_overlap((0, 10, 1), (11, 20, 1)))
        self.assertTrue(L.episodes_overlap((5, 6, 1), (0, 10, 1)))


class TestVictim(unittest.TestCase):
    def test_most_tools_then_most_records_then_lower_address(self):
        self.assertEqual(L.choose_victim({5: (3, 10), 6: (2, 900)}), 5)
        self.assertEqual(L.choose_victim({5: (3, 10), 6: (3, 11)}), 6)
        self.assertEqual(L.choose_victim({9: (3, 10), 4: (3, 10)}), 4)
        self.assertIsNone(L.choose_victim({}))

    def test_two_candidate_addresses_in_the_inventory(self):
        # OTHER gets all three tools with one record each; VICT gets two tools with many
        rows = []
        for t in ("Hulk", "GoldenEye", "slowloris"):
            rows += tool_rows(t, 1000 + 1000 * len(rows), dst=OTHER)
        rows += tool_rows("Hulk", 20000, n=50) + tool_rows("GoldenEye", 30000, n=50)
        inv = inventory_of({"wednesday": frame(rows)})
        self.assertEqual(inv["victim"], OTHER)
        self.assertEqual([c["address"] for c in inv["victim_candidates"]], [OTHER, VICT])
        self.assertEqual(inv["victim_candidates"][0]["tools"], 3)

    def test_equal_tools_then_records_then_address(self):
        rows = []
        for t in ("Hulk", "GoldenEye", "slowloris"):
            rows += tool_rows(t, 1000 * (1 + len(rows)), dst=VICT)
            rows += tool_rows(t, 500000 + 1000 * len(rows), dst=OTHER, n=1)
        # same tools, same record counts: the lower numeric address (OTHER = .3) wins
        inv = inventory_of({"wednesday": frame(rows)})
        self.assertEqual(inv["victim"], OTHER)
        rows += tool_rows("Hulk", 900000, dst=VICT)      # VICT now has more records
        inv = inventory_of({"wednesday": frame(rows)})
        self.assertEqual(inv["victim"], VICT)

    def test_only_tcp_records_are_counted_for_the_vote(self):
        rows = tool_rows("Hulk", 1000, dst=VICT) + tool_rows("GoldenEye", 2000, dst=VICT) + \
            tool_rows("slowloris", 3000, dst=VICT)
        udp = [rec(ATT, OTHER, 9, 53, 1000 + i, 1, t, proto=17) for i, t in
               enumerate(("Hulk", "GoldenEye", "slowloris"))] * 5
        inv = inventory_of({"wednesday": frame(rows + udp)})
        self.assertEqual(inv["victim"], VICT)
        inv = inventory_of({"wednesday": frame(rows + udp)}, victim_protocol=None)
        self.assertEqual(inv["victim"], OTHER)

    def test_attempted_attack_records_do_not_vote(self):
        rows = tool_rows("Hulk", 1000, dst=OTHER, n=5, att="2") + \
            tool_rows("Hulk", 9000, dst=VICT, n=1)
        inv = inventory_of({"wednesday": frame(rows)}, tools=["Hulk"], min_tools=1)
        self.assertEqual(inv["victim"], VICT)

    def test_no_attack_record_means_no_victim_and_a_stop(self):
        inv = inventory_of({"wednesday": frame(benign_rows("10.0.0.7"))})
        self.assertEqual(inv["status"], "STOP")
        self.assertIsNone(inv["victim"])


class TestTools(unittest.TestCase):
    def test_k_order_and_listed_strings(self):
        fr = base_frames(TOOLS5[:4], extra_fri=tool_rows("LOIC", 5000, n=2))
        inv = inventory_of(fr, TOOLS5)
        self.assertEqual(inv["status"], "PASS")
        self.assertEqual(inv["tools"]["k"], 5)
        self.assertEqual(inv["tools"]["kept"],
                         ["GoldenEye", "Hulk", "LOIC", "Slowhttptest", "slowloris"])
        self.assertEqual(inv["tools"]["listed"], inv["tools"]["kept"])
        self.assertEqual(inv["tools"]["dropped"], {})

    def test_fewer_than_three_tools_stops(self):
        fr = base_frames(("Hulk", "GoldenEye"))
        inv = inventory_of(fr, ("Hulk", "GoldenEye"))
        self.assertEqual(inv["tools"]["k"], 2)
        self.assertEqual(inv["status"], "STOP")
        self.assertTrue(any("fewer than 3" in r for r in inv["stop_reasons"]))

    def test_exactly_three_tools_passes(self):
        inv = inventory_of(base_frames())
        self.assertEqual((inv["tools"]["k"], inv["status"]), (3, "PASS"))

    def test_absent_tool_is_dropped_and_recorded(self):
        inv = inventory_of(base_frames(("Hulk", "GoldenEye", "slowloris")),
                           ("Hulk", "GoldenEye", "slowloris", "LOIC"))
        self.assertEqual(inv["tools"]["dropped"], {"LOIC": {"reason": "no_attack_record"}})
        self.assertEqual(inv["tools"]["k"], 3)

    def test_tool_without_record_towards_the_victim_is_dropped(self):
        fr = base_frames(extra_wed=tool_rows("LOIC", 99000, dst=OTHER))
        inv = inventory_of(fr, ("Hulk", "GoldenEye", "slowloris", "LOIC"))
        self.assertEqual(inv["tools"]["dropped"],
                         {"LOIC": {"reason": "no_record_towards_victim"}})
        self.assertNotIn("LOIC", [e["tool"] for e in inv["episodes"]])

    def test_records_of_a_kept_tool_towards_other_addresses_are_ignored(self):
        fr = base_frames(extra_wed=tool_rows("Hulk", 500000, dst=OTHER, src="172.16.0.99"))
        inv = inventory_of(fr)
        self.assertEqual(len([e for e in inv["episodes"] if e["tool"] == "Hulk"]), 1)
        self.assertNotIn("172.16.0.99", sum(inv["sources"].values(), []))

    def test_overlapping_episodes_drop_both_tools(self):
        rows = tool_rows("Hulk", 1000, n=3) + tool_rows("GoldenEye", 1005, n=3) + \
            tool_rows("slowloris", 50000, n=3) + tool_rows("LOIC", 60000, n=3) + \
            tool_rows("Slowhttptest", 70000, n=3)
        inv = inventory_of({"wednesday": frame(rows)}, TOOLS5)
        self.assertEqual(inv["tools"]["dropped"]["Hulk"],
                         {"reason": "episode_overlaps_another_tool", "with": ["GoldenEye"]})
        self.assertEqual(inv["tools"]["dropped"]["GoldenEye"]["with"], ["Hulk"])
        self.assertEqual(inv["tools"]["kept"], ["LOIC", "Slowhttptest", "slowloris"])
        self.assertEqual(inv["status"], "PASS")

    def test_touching_episodes_overlap_and_separate_ones_do_not(self):
        # Hulk 1000..1020 (two records, last 1010+10); GoldenEye starts at exactly 1020
        base = tool_rows("slowloris", 50000, n=1) + tool_rows("LOIC", 60000, n=1)
        touching = tool_rows("Hulk", 1000, n=3) + tool_rows("GoldenEye", 1020, n=1) + base
        inv = inventory_of({"wednesday": frame(touching)}, ("Hulk", "GoldenEye", "slowloris",
                                                            "LOIC"))
        self.assertIn("Hulk", inv["tools"]["dropped"])
        apart = tool_rows("Hulk", 1000, n=3) + tool_rows("GoldenEye", 1021, n=1) + base
        inv = inventory_of({"wednesday": frame(apart)}, ("Hulk", "GoldenEye", "slowloris",
                                                         "LOIC"))
        self.assertEqual(inv["tools"]["dropped"], {})

    def test_overlap_is_only_tested_within_a_day(self):
        fr = base_frames()
        fr["friday"] = frame(tool_rows("LOIC", 10000, n=3))   # same record time, another day
        inv = inventory_of(fr, ("Hulk", "GoldenEye", "slowloris", "LOIC"))
        self.assertEqual(inv["tools"]["dropped"], {})

    def test_overlap_drop_can_stop_the_study(self):
        rows = tool_rows("Hulk", 1000, n=3) + tool_rows("GoldenEye", 1005, n=3) + \
            tool_rows("slowloris", 50000, n=3)
        inv = inventory_of({"wednesday": frame(rows)})
        self.assertEqual(inv["tools"]["k"], 1)
        self.assertEqual(inv["status"], "STOP")

    def test_tool_label_may_not_collide_with_a_reserved_label(self):
        with self.assertRaises(L.LabelError):
            inventory_of(base_frames(), ("Hulk", "benign"))
        with self.assertRaises(L.LabelError):
            inventory_of(base_frames(), ("Hulk", BENIGN))

    def test_attempted_records_are_not_attack_records(self):
        fr = base_frames(extra_wed=tool_rows("LOIC", 70000, n=2, att="1"))
        inv = inventory_of(fr, ("Hulk", "GoldenEye", "slowloris", "LOIC"))
        self.assertEqual(inv["tools"]["dropped"], {"LOIC": {"reason": "no_attack_record"}})


class TestInventoryEpisodes(unittest.TestCase):
    def test_episodes_are_per_tool_and_day_with_the_gap_rule(self):
        # records every 5 s with 10 s duration: one episode; a record 121 s after the end: two
        rows = tool_rows("Hulk", 1000, n=3)                    # ends at 1010 + 10 = 1020
        rows += tool_rows("Hulk", 1020 + 120, n=1, port0=41000)     # exactly 120 s: same episode
        rows += tool_rows("Hulk", 1150 + 121, n=1, port0=42000)     # 121 s after 1150+... new
        rows += tool_rows("GoldenEye", 90000, n=1) + tool_rows("slowloris", 95000, n=1)
        inv = inventory_of({"wednesday": frame(rows)})
        hulk = [e for e in inv["episodes"] if e["tool"] == "Hulk"]
        self.assertEqual(len(hulk), 2)
        self.assertEqual((hulk[0]["start_us"], hulk[0]["end_us"], hulk[0]["records"]),
                         (1000 * 10**6, 1150 * 10**6, 4))
        self.assertEqual((hulk[1]["start_us"], hulk[1]["end_us"]),
                         (1271 * 10**6, 1281 * 10**6))
        self.assertEqual([e["index"] for e in hulk], [0, 1])

    def test_episode_times_are_in_the_record_clock(self):
        inv = inventory_of(base_frames())
        e = [e for e in inv["episodes"] if e["tool"] == "GoldenEye"][0]
        self.assertEqual(e["start_us"], 20000 * 10**6)
        self.assertEqual(e["day"], "wednesday")
        self.assertEqual(inv["parameters"]["clock"], "record")


class TestSourceClasses(unittest.TestCase):
    def inv(self, **kw):
        extra = kw.pop("extra_wed", [])
        return inventory_of(base_frames(extra_wed=extra, **kw))

    def test_attacker_even_with_other_attack_and_benign_records(self):
        extra = [rec(ATT, VICT, 1, 80, 90000, 5, "PortScan"),
                 rec(ATT, VICT, 2, 80, 90001, 5, BENIGN)]
        inv = self.inv(extra_wed=extra)
        self.assertEqual(inv["sources"]["attacker"], [ATT])
        self.assertEqual(inv["source_counts"]["attackers_with_other_attack_records"], 1)

    def test_excluded_has_other_attack_and_no_listed_tool(self):
        extra = [rec("172.16.0.50", VICT, 1, 80, 90000, 5, "Heartbleed"),
                 rec("172.16.0.50", VICT, 2, 80, 90001, 5, BENIGN)]
        inv = self.inv(extra_wed=extra)
        self.assertEqual(inv["sources"]["excluded"], ["172.16.0.50"])
        self.assertNotIn("172.16.0.50", inv["sources"]["benign"])

    def test_benign_host_counts_attempted_records_as_benign(self):
        extra = [rec("10.0.0.9", VICT, 1, 80, 90000, 5, "Hulk", att="1"),
                 rec("10.0.0.9", VICT, 2, 80, 90001, 5, BENIGN)]
        inv = inventory_of(base_frames(extra_wed=extra,
                                       ), ("Hulk", "GoldenEye", "slowloris"))
        self.assertIn("10.0.0.9", inv["sources"]["benign"])
        self.assertEqual(inv["sources"]["attacker"], [ATT])

    def test_benign_host_needs_all_records_over_all_days_benign(self):
        extra_fri = benign_rows("10.0.0.8", 200) + [rec("10.0.0.8", VICT, 5, 80, 300, 1,
                                                        "PortScan")]
        inv = inventory_of(base_frames(extra_fri=extra_fri))
        self.assertIn("10.0.0.7", inv["sources"]["benign"])        # Monday and Wednesday
        self.assertNotIn("10.0.0.8", inv["sources"]["benign"])
        self.assertIn("10.0.0.8", inv["sources"]["excluded"])

    def test_records_to_other_addresses_do_not_make_a_source(self):
        extra = benign_rows("10.0.0.99", dst=OTHER)
        inv = self.inv(extra_wed=extra)
        self.assertNotIn("10.0.0.99", sum(inv["sources"].values(), []))

    def test_a_dropped_tool_becomes_an_other_attack_label(self):
        rows = tool_rows("Hulk", 1000, n=3) + tool_rows("GoldenEye", 1005, n=3, src="172.16.0.77") + \
            tool_rows("slowloris", 50000, n=3) + tool_rows("LOIC", 60000, n=3) + \
            tool_rows("Slowhttptest", 70000, n=3)
        inv = inventory_of({"wednesday": frame(rows)}, TOOLS5)
        self.assertIn("GoldenEye", inv["tools"]["dropped"])
        self.assertIn("172.16.0.77", inv["sources"]["excluded"])
        self.assertEqual(inv["sources"]["attacker"], [ATT])

    def test_counts_per_day_and_all_days(self):
        inv = self.inv()
        c = inv["source_counts"]
        self.assertEqual(c["all_days"], {"attacker": 1, "benign": 2, "excluded": 0})
        self.assertEqual(c["per_day"]["monday"]["benign"], 1)
        self.assertEqual(c["per_day"]["wednesday"], {"attacker": 1, "benign": 1, "excluded": 0})
        self.assertEqual(c["per_day"]["friday"]["benign"], 1)

    def test_forward_and_reversed_tuple_counts(self):
        rev = [rec(VICT, "10.0.0.7", 80, 50000, 501, 5), rec(VICT, "10.0.0.7", 80, 50001, 502, 5,
                                                              proto=17)]
        inv = self.inv(extra_wed=rev)
        t = inv["tuple_counts"]["wednesday"]
        self.assertEqual(t["reversed_records"], 2)
        self.assertEqual(t["reversed_tcp_records"], 1)
        self.assertEqual(t["forward_records"], 3 * 3 + 1)
        self.assertEqual(inv["tuple_counts"]["monday"]["reversed_records"], 0)

    def test_non_tcp_records_towards_the_victim_are_reported(self):
        extra = [rec("10.0.0.7", VICT, 1, 53, 600, 1, proto=17),
                 rec("10.0.0.7", VICT, 1, 0, 601, 1, proto=1)]
        inv = self.inv(extra_wed=extra)
        self.assertEqual(inv["non_tcp_records_towards_victim"], {BENIGN: 2})

    def test_label_inventory_lists_raw_and_effective_labels(self):
        extra = [rec("10.0.0.9", VICT, 1, 80, 90000, 5, "Hulk", att="1")]
        inv = self.inv(extra_wed=extra)
        w = inv["labels"]["wednesday"]
        self.assertEqual(w["raw_labels"]["Hulk"], 4)
        self.assertEqual(w["effective_labels"]["Hulk"], 3)
        self.assertEqual(w["attempted_test_matches"], 1)
        self.assertEqual(w["relabelled_records"], 1)

    def test_attempted_test_matches_and_relabelled_records_are_counted_separately(self):
        extra = [rec("10.0.0.9", VICT, 1, 80, 90000, 5, BENIGN, att="2"),      # matched, no change
                 rec("10.0.0.9", VICT, 2, 80, 90001, 5, "Hulk", att="2"),      # matched, relabelled
                 rec("10.0.0.9", VICT, 3, 80, 90002, 5, "Hulk")]
        w = self.inv(extra_wed=extra)["labels"]["wednesday"]
        self.assertEqual(w["attempted_test_matches"], 2)
        self.assertEqual(w["relabelled_records"], 1)

    def test_every_label_string_is_listed_with_its_count_and_role(self):
        extra = [rec("10.0.0.9", VICT, 1, 80, 90000, 5, "PortScan"),
                 rec("10.0.0.9", VICT, 2, 80, 90001, 5, "Mystery"),
                 rec("10.0.0.9", VICT, 3, 80, 90002, 5, "Hulk", att="1")]
        inv = inventory_of(base_frames(extra_wed=extra), other_attack_labels=["PortScan"])
        table = {r["label"]: (r["records"], r["role"]) for r in inv["label_strings"]}
        self.assertEqual(table, {BENIGN: (3, "benign"), "Hulk": (4, "tool"),
                                 "GoldenEye": (3, "tool"), "slowloris": (3, "tool"),
                                 "PortScan": (1, "other_attack"), "Mystery": (1, "unknown")})
        self.assertEqual(inv["unknown_labels"], ["Mystery"])
        self.assertEqual(inv["other_attack_labels"], ["PortScan"])
        self.assertTrue(any("Mystery" in w for w in inv["warnings"]))

    def test_without_declared_other_attacks_every_other_label_is_unknown(self):
        extra = [rec("10.0.0.9", VICT, 1, 80, 90000, 5, "PortScan")]
        inv = inventory_of(base_frames(extra_wed=extra))
        self.assertEqual(inv["unknown_labels"], ["PortScan"])

    def test_the_benign_label_string_is_the_parameter_not_a_constant(self):
        extra = [rec("10.0.0.9", VICT, 1, 80, 90000, 5, "Normal")]
        inv = inventory_of(base_frames(extra_wed=extra), benign_label="Normal")
        roles = {r["label"]: r["role"] for r in inv["label_strings"]}
        self.assertEqual((roles["Normal"], roles[BENIGN]), ("benign", "unknown"))
        self.assertIn("10.0.0.9", inv["sources"]["benign"])
        self.assertNotIn("10.0.0.7", inv["sources"]["benign"])     # its records read "BENIGN"

    def test_a_benign_label_that_does_not_occur_is_warned(self):
        inv = inventory_of(base_frames(), benign_label="Normal")
        self.assertTrue(any("'Normal' does not occur" in w for w in inv["warnings"]))
        self.assertEqual(inv["parameters"]["benign_label"], "Normal")

    def test_negative_duration_is_kept_literally_and_warned(self):
        rows = tool_rows("Hulk", 1000, n=1, dur_s=-5) + tool_rows("GoldenEye", 3000) + \
            tool_rows("slowloris", 5000)
        inv = inventory_of({"wednesday": frame(rows)})
        self.assertEqual(inv["labels"]["wednesday"]["negative_duration_records"], 1)
        self.assertTrue(inv["warnings"])


# --------------------------------------------------------------------------------------------
# G2, record part
# --------------------------------------------------------------------------------------------

def g2_inventory(k, hosts, status="PASS"):
    return {"victim": VICT, "status": status, "tools": {"k": k},
            "sources": {"benign": hosts, "attacker": [ATT], "excluded": []}}


class TestG2(unittest.TestCase):
    def hosts(self, n, base="10.1.0."):
        return [base + str(i + 1) for i in range(n)]

    def frames(self, wed=(), fri=(), mon=()):
        mk = lambda hs: frame([rec(h, VICT, 5, 80, 100, 1) for h in hs] or
                              [rec("9.9.9.9", OTHER, 5, 80, 100, 1)])
        return {"monday": mk(mon), "wednesday": mk(wed), "friday": mk(fri)}

    def test_threshold_is_max_of_10_and_2k(self):
        hosts = self.hosts(12)
        for k, n_ok in ((3, 10), (5, 10), (6, 12), (7, 14)):
            hs = self.hosts(n_ok)
            inv = g2_inventory(k, hs)
            res = L.check_g2(inv, self.frames(wed=hs))
            self.assertEqual(res["required"], max(10, 2 * k))
            self.assertEqual(res["status"], "PASS", (k, n_ok))
            res = L.check_g2(inv, self.frames(wed=hs[:-1]))
            self.assertEqual(res["status"], "STOP", (k, n_ok))
        self.assertEqual(L.check_g2(g2_inventory(7, hosts), self.frames(wed=hosts))["status"],
                         "STOP")

    def test_hosts_on_wednesday_and_friday_count_once(self):
        hs = self.hosts(10)
        res = L.check_g2(g2_inventory(3, hs), self.frames(wed=hs[:6], fri=hs[4:]))
        self.assertEqual(res["benign_hosts"], 10)
        self.assertEqual(res["per_day"], {"wednesday": 6, "friday": 6})

    def test_monday_hosts_do_not_count(self):
        hs = self.hosts(10)
        res = L.check_g2(g2_inventory(3, hs), self.frames(wed=hs[:9], mon=hs))
        self.assertEqual((res["benign_hosts"], res["status"]), (9, "STOP"))

    def test_only_benign_class_hosts_count(self):
        hs = self.hosts(9)
        inv = g2_inventory(3, hs)
        res = L.check_g2(inv, self.frames(wed=hs + [ATT, "172.16.0.50"]))
        self.assertEqual(res["benign_hosts"], 9)

    def test_only_tcp_records_count(self):
        hs = self.hosts(10)
        fr = self.frames(wed=hs[:9])
        fr["friday"] = frame([rec(hs[9], VICT, 5, 53, 100, 1, proto=17)])
        res = L.check_g2(g2_inventory(3, hs), fr)
        self.assertEqual((res["benign_hosts"], res["status"]), (9, "STOP"))
        fr["friday"] = frame([rec(hs[9], VICT, 5, 80, 100, 1, proto=6)])
        self.assertEqual(L.check_g2(g2_inventory(3, hs), fr)["status"], "PASS")

    def test_records_to_other_addresses_do_not_count(self):
        hs = self.hosts(10)
        fr = self.frames(wed=hs[:9])
        fr["friday"] = frame([rec(hs[9], OTHER, 5, 80, 100, 1)])
        self.assertEqual(L.check_g2(g2_inventory(3, hs), fr)["benign_hosts"], 9)

    def test_days_are_a_parameter_and_must_exist(self):
        hs = self.hosts(10)
        res = L.check_g2(g2_inventory(3, hs), self.frames(mon=hs), days=("monday",))
        self.assertEqual(res["status"], "PASS")
        with self.assertRaises(L.LabelError):
            L.check_g2(g2_inventory(3, hs), {"wednesday": self.frames()["wednesday"]})


# --------------------------------------------------------------------------------------------
# the clock offset
# --------------------------------------------------------------------------------------------

def flows_frame(rows):
    """rows: (src, dst, sport, dport, first_seen on the capture clock in seconds)."""
    return pd.DataFrame({"src_ip": [ip(r[0]) for r in rows], "dst_ip": [ip(r[1]) for r in rows],
                         "src_port": [r[2] for r in rows], "dst_port": [r[3] for r in rows],
                         "proto": [6] * len(rows),
                         "first_seen_ns": [int(round(r[4] * 1e9)) for r in rows]}, dtype="int64")


class TestOffset(unittest.TestCase):
    def one(self, recs, flows, **kw):
        kw.setdefault("min_records", 1)
        return L.estimate_offset(frame(recs), flows_frame(flows), ip(VICT), BENIGN, **kw)

    def test_median_of_start_minus_first_packet_rounded(self):
        recs = [rec("10.0.0.%d" % i, VICT, 1000 + i, 80, T0 + OFF + d) for i, d in
                enumerate((0.1, 0.2, 0.3))]
        flows = [("10.0.0.%d" % i, VICT, 1000 + i, 80, T0) for i in range(3)]
        res = self.one(recs, flows)
        self.assertAlmostEqual(res["median_s"], OFF + 0.2, places=6)
        self.assertEqual(res["offset_s"], OFF)
        self.assertEqual(res["matched_flows"], 3)

    def test_median_not_mean(self):
        diffs = (OFF, OFF, OFF, OFF + 1000)
        recs = [rec("10.0.0.%d" % i, VICT, 1000 + i, 80, T0 + d) for i, d in enumerate(diffs)]
        flows = [("10.0.0.%d" % i, VICT, 1000 + i, 80, T0) for i in range(4)]
        self.assertEqual(self.one(recs, flows)["offset_s"], OFF)

    def test_rounding_to_a_whole_second(self):
        for d, want in ((3.4, 3), (3.6, 4), (3.5, 4), (2.5, 3), (-2.5, -2), (-3.5, -3), (-2.6, -3), (0.0, 0)):
            recs = [rec("10.0.0.1", VICT, 1, 80, T0 + d)]
            res = self.one(recs, [("10.0.0.1", VICT, 1, 80, T0)])
            self.assertEqual(res["offset_s"], want, d)
        self.assertEqual(L.round_offset(7.49999), 7)

    def test_only_tuples_that_occur_once_are_used(self):
        # port 1 occurs twice among the records (a reused tuple): both are left out
        recs = [rec("10.0.0.1", VICT, 1, 80, T0 + OFF), rec("10.0.0.1", VICT, 1, 80, T0 + 9999),
                rec("10.0.0.2", VICT, 2, 80, T0 + OFF + 1)]
        flows = [("10.0.0.1", VICT, 1, 80, T0), ("10.0.0.2", VICT, 2, 80, T0)]
        res = self.one(recs, flows)
        self.assertEqual((res["candidate_records"], res["unique_tuple_records"],
                          res["matched_flows"]), (3, 1, 1))
        self.assertEqual(res["offset_s"], OFF + 1)

    def test_a_tuple_used_by_an_attack_record_is_not_unique(self):
        recs = [rec("10.0.0.1", VICT, 1, 80, T0 + OFF), rec("10.0.0.1", VICT, 1, 80, T0 + 9999,
                                                              1, "Hulk")]
        res = self.one(recs, [("10.0.0.1", VICT, 1, 80, T0)])
        self.assertIsNone(res["offset_s"])

    def test_only_benign_records_are_used_attempted_counted_benign(self):
        recs = [rec("10.0.0.1", VICT, 1, 80, T0 + 5, 1, "Hulk"),
                rec("10.0.0.2", VICT, 2, 80, T0 + OFF, 1, "Hulk", att="3")]
        flows = [("10.0.0.1", VICT, 1, 80, T0), ("10.0.0.2", VICT, 2, 80, T0)]
        res = self.one(recs, flows)
        self.assertEqual(res["offset_s"], OFF)
        self.assertEqual(res["matched_flows"], 1)

    def test_records_without_a_flow_and_other_destinations_are_ignored(self):
        recs = [rec("10.0.0.1", VICT, 1, 80, T0 + OFF), rec("10.0.0.2", VICT, 2, 80, T0 + 1),
                rec("10.0.0.3", OTHER, 3, 80, T0 + 2),
                rec("10.0.0.4", VICT, 4, 53, T0 + 3, proto=17)]
        flows = [("10.0.0.1", VICT, 1, 80, T0), ("10.0.0.3", OTHER, 3, 80, T0)]
        res = self.one(recs, flows)
        self.assertEqual((res["matched_flows"], res["offset_s"]), (1, OFF))

    def test_nothing_to_estimate(self):
        res = self.one([rec("10.0.0.1", VICT, 1, 80, T0)], [("10.9.9.9", VICT, 1, 80, T0)])
        self.assertIsNone(res["offset_s"])

    def test_at_least_100_records_are_needed_else_stop_with_count_and_range(self):
        def run(n):
            recs = [rec("10.0.%d.%d" % (i // 200, i % 200 + 1), VICT, 1000 + i, 80,
                        T0 + OFF + 0.001 * i) for i in range(n)]
            flows = [("10.0.%d.%d" % (i // 200, i % 200 + 1), VICT, 1000 + i, 80, T0)
                     for i in range(n)]
            return L.estimate_offset(frame(recs), flows_frame(flows), ip(VICT), BENIGN)
        self.assertEqual(L.OFFSET_MIN_RECORDS, 100)
        res = run(99)
        self.assertEqual((res["status"], res["offset_s"], res["records_used"]), ("STOP", None, 99))
        self.assertEqual(res["required_records"], 100)
        self.assertAlmostEqual(res["min_s"], OFF, places=6)
        self.assertAlmostEqual(res["max_s"], OFF + 0.098, places=6)
        res = run(100)
        self.assertEqual((res["status"], res["offset_s"], res["records_used"]), ("PASS", OFF, 100))
        self.assertAlmostEqual(res["max_s"], OFF + 0.099, places=6)

    def test_flow_first_seen_is_the_minimum_over_the_flows_snapshots(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "snapshots.parquet")
            write_snaps(p, [snap(10, "10.0.0.1", 1, T0 + 5, T0 + 7, first=T0 + 3),
                            snap(11, "10.0.0.1", 1, T0 + 5, T0 + 8, first=T0 + 3),
                            snap(11, "10.0.0.2", 2, T0 + 6, T0 + 8, first=T0 + 4)],
                         row_group=2)
            f = L.flow_first_seen(p, batch_rows=1).sort_values("src_port")
            self.assertEqual(list(f["first_seen_ns"]), [(T0 + 3) * 10**9, (T0 + 4) * 10**9])


# --------------------------------------------------------------------------------------------
# the join
# --------------------------------------------------------------------------------------------

def snap(poll, src, sport, last, poll_t=None, first=None, dst=VICT, dport=80, proto=6):
    """A snapshot row (times in seconds on the capture clock)."""
    first = last if first is None else first
    return {"poll_idx": poll, "poll_ns": int((poll_t or last) * 1e9), "src_ip": ip(src),
            "dst_ip": ip(dst), "src_port": sport, "dst_port": dport, "proto": proto,
            "first_seen_ns": int(first * 1e9), "last_seen_ns": int(last * 1e9),
            "iat_max_ns": 0, "fwd_packets": 1, "fwd_payload_bytes": 0, "fwd_hdr_bytes": 20,
            "fwd_pkt_len_max": 0, "init_win": 64240}


def write_snaps(path, rows, row_group=None):
    schema = pa.schema([(n, getattr(pa, t)()) for n, t in X._SNAPSHOT_COLUMNS])
    arrays = [pa.array([r[n] for r in rows], type=getattr(pa, t)()) for n, t in
              X._SNAPSHOT_COLUMNS]
    pq.write_table(pa.Table.from_arrays(arrays, schema=schema), path, row_group_size=row_group)


def join_inventory(frames=None, tools=("Hulk", "GoldenEye", "slowloris")):
    return inventory_of(frames or base_frames(), tools)


class TestJoin(Tmp):
    """A flow 10.0.0.7:50000 -> victim with one record 'span' and snapshots at given times.
    Record times are the capture times plus OFF."""

    def labels(self, recs, snaps, offset=OFF, widen=1.0, tools=("Hulk", "GoldenEye", "slowloris"),
               batch_rows=1000, frames=None):
        inv = join_inventory(frames, tools)
        sp = self.path("snapshots.parquet")
        write_snaps(sp, snaps)
        out = self.path("labels.parquet")
        res = L.join_day(sp, frame(recs), inv, "wednesday", offset, out, widen, batch_rows)
        df = pq.read_table(out).to_pandas()
        self.assertEqual(len(df), len(snaps))
        return list(df["label"]), list(df["reversed"]), res

    def rec_at(self, start, dur, label=BENIGN, att="-1", src="10.0.0.7", sport=50000,
               dst=VICT, dport=80):
        return rec(src, dst, sport, dport, T0 + OFF + start, dur, label, att)

    def test_single_label_inside_the_span(self):
        labs, rev, res = self.labels([self.rec_at(10, 20)], [snap(1, "10.0.0.7", 50000, T0 + 15)])
        self.assertEqual((labs, rev), ([L.LABEL_BENIGN], [False]))
        self.assertEqual(res["single_label"], 1)

    def test_unmatched_without_a_record_or_outside_every_span(self):
        labs, _r, res = self.labels(
            [self.rec_at(10, 20)],
            [snap(1, "10.0.0.7", 50001, T0 + 15),            # another port
             snap(2, "10.0.0.7", 50000, T0 + 40),            # after the span
             snap(3, "10.0.0.7", 50000, T0 + 5)])            # before the span
        self.assertEqual(labs, [L.LABEL_UNMATCHED] * 3)
        self.assertEqual(res["unmatched"], 3)

    def test_widening_by_one_second_at_both_edges(self):
        recs = [self.rec_at(10, 20)]
        edge = lambda t: snap(1, "10.0.0.7", 50000, t)
        e = 1e-6
        labs, _r, _res = self.labels(recs, [edge(T0 + 9), edge(T0 + 9 - e),
                                            edge(T0 + 31), edge(T0 + 31 + e),
                                            edge(T0 + 10), edge(T0 + 30)])
        self.assertEqual(labs, [L.LABEL_BENIGN, L.LABEL_UNMATCHED, L.LABEL_BENIGN,
                                L.LABEL_UNMATCHED, L.LABEL_BENIGN, L.LABEL_BENIGN])

    def test_the_widening_is_a_parameter(self):
        recs = [self.rec_at(10, 20)]
        labs, _r, _res = self.labels(recs, [snap(1, "10.0.0.7", 50000, T0 + 8)], widen=2.5)
        self.assertEqual(labs, [L.LABEL_BENIGN])
        labs, _r, _res = self.labels(recs, [snap(1, "10.0.0.7", 50000, T0 + 9.5)], widen=0)
        self.assertEqual(labs, [L.LABEL_UNMATCHED])

    def test_the_offset_is_subtracted_from_record_times(self):
        recs = [self.rec_at(10, 20)]
        s = [snap(1, "10.0.0.7", 50000, T0 + 15)]
        self.assertEqual(self.labels(recs, s, offset=OFF)[0], [L.LABEL_BENIGN])
        self.assertEqual(self.labels(recs, s, offset=OFF + 100)[0], [L.LABEL_UNMATCHED])
        self.assertEqual(self.labels(recs, s, offset=OFF - 100)[0], [L.LABEL_UNMATCHED])
        neg = [rec("10.0.0.7", VICT, 50000, 80, T0 - 3600 + 10, 20)]
        self.assertEqual(self.labels(neg, s, offset=-3600)[0], [L.LABEL_BENIGN])

    def test_a_record_with_the_same_label_twice_is_one_label(self):
        recs = [self.rec_at(10, 20), self.rec_at(12, 20)]
        labs, _r, _res = self.labels(recs, [snap(1, "10.0.0.7", 50000, T0 + 15)])
        self.assertEqual(labs, [L.LABEL_BENIGN])

    def test_different_labels_are_conflicting(self):
        recs = [self.rec_at(10, 20), self.rec_at(12, 20, "Hulk")]
        labs, _r, res = self.labels(recs, [snap(1, "10.0.0.7", 50000, T0 + 15),
                                           snap(2, "10.0.0.7", 50000, T0 + 10.5)])
        self.assertEqual(labs, [L.LABEL_CONFLICTING, L.LABEL_BENIGN])
        self.assertEqual(res["conflicting"], 1)

    def test_two_different_other_attack_labels_are_conflicting(self):
        recs = [self.rec_at(10, 20, "PortScan"), self.rec_at(10, 20, "Heartbleed")]
        self.assertEqual(self.labels(recs, [snap(1, "10.0.0.7", 50000, T0 + 15)])[0],
                         [L.LABEL_CONFLICTING])

    def test_attempted_records_are_relabelled_before_the_comparison(self):
        recs = [self.rec_at(10, 20), self.rec_at(12, 20, "Hulk", att="2")]
        labs, _r, _res = self.labels(recs, [snap(1, "10.0.0.7", 50000, T0 + 15)])
        self.assertEqual(labs, [L.LABEL_BENIGN])
        labs, _r, _res = self.labels([self.rec_at(10, 20, "Hulk", att="2")],
                                     [snap(1, "10.0.0.7", 50000, T0 + 15)])
        self.assertEqual(labs, [L.LABEL_BENIGN])

    def test_labels_are_tool_benign_or_other_attack(self):
        recs = [self.rec_at(10, 20, "Hulk"), self.rec_at(100, 20, "PortScan", sport=50001),
                self.rec_at(200, 20, "GoldenEye", sport=50002),
                self.rec_at(300, 20, "LOIC", sport=50003)]    # LOIC is not a listed tool here
        s = [snap(i, "10.0.0.7", 50000 + i, T0 + 15 + 100 * i) for i in range(4)]
        self.assertEqual(self.labels(recs, s)[0], ["Hulk", L.LABEL_OTHER, "GoldenEye",
                                                   L.LABEL_OTHER])

    def test_forward_first_the_reversed_tuple_only_without_a_forward_match(self):
        fwd = self.rec_at(10, 20, "Hulk")
        rev = rec(VICT, "10.0.0.7", 80, 50000, T0 + OFF + 10, 20, BENIGN)
        s = [snap(1, "10.0.0.7", 50000, T0 + 15)]
        labs, revd, res = self.labels([fwd, rev], s)
        self.assertEqual((labs, revd), (["Hulk"], [False]))       # not conflicting
        labs, revd, res = self.labels([rev], s)
        self.assertEqual((labs, revd), ([L.LABEL_BENIGN], [True]))
        self.assertEqual(res["via_reversed_single"], 1)

    def test_a_forward_record_whose_span_misses_does_not_block_the_reversed_one(self):
        fwd = self.rec_at(100, 20, "Hulk")                          # span does not contain 15
        rev = rec(VICT, "10.0.0.7", 80, 50000, T0 + OFF + 10, 20, BENIGN)
        labs, revd, _res = self.labels([fwd, rev], [snap(1, "10.0.0.7", 50000, T0 + 15)])
        self.assertEqual((labs, revd), ([L.LABEL_BENIGN], [True]))

    def test_conflicting_in_the_reversed_tuple(self):
        recs = [rec(VICT, "10.0.0.7", 80, 50000, T0 + OFF + 10, 20, BENIGN),
                rec(VICT, "10.0.0.7", 80, 50000, T0 + OFF + 10, 20, "Hulk")]
        labs, revd, res = self.labels(recs, [snap(1, "10.0.0.7", 50000, T0 + 15)])
        self.assertEqual((labs, revd), ([L.LABEL_CONFLICTING], [True]))
        self.assertEqual(res["via_reversed_conflicting"], 1)

    def test_snapshots_not_towards_the_victim_or_not_tcp_are_out_of_scope(self):
        recs = [self.rec_at(10, 20)]
        s = [snap(1, "10.0.0.7", 50000, T0 + 15, dst=OTHER), snap(2, "10.0.0.7", 50000, T0 + 15,
                                                                   proto=17)]
        labs, _r, res = self.labels(recs, s)
        self.assertEqual(labs, [L.LABEL_OUT_OF_SCOPE] * 2)
        self.assertEqual((res["rows"], res["in_scope"]), (2, 0))

    def test_output_is_aligned_row_for_row_across_batches(self):
        recs = [self.rec_at(10, 20, sport=50000 + i) for i in range(5)]
        recs[3] = self.rec_at(10, 20, "Hulk", sport=50003)
        s = [snap(1, "10.0.0.7", 50000 + i, T0 + 15) for i in range(5)] + \
            [snap(2, "10.0.0.7", 59999, T0 + 15)]
        labs, _r, res = self.labels(recs, s, batch_rows=2)
        self.assertEqual(labs, ["benign"] * 3 + ["Hulk", "benign", L.LABEL_UNMATCHED])
        self.assertEqual(res["rows"], 6)

    def test_per_tool_counts_use_attacker_sources_inside_the_episode(self):
        # GoldenEye's episode in base_frames: record time 20000..20020 (3 records, 5 s apart)
        inv = join_inventory()
        e = [e for e in inv["episodes"] if e["tool"] == "GoldenEye"][0]
        start = e["start_us"] / 1e6 - OFF                      # capture clock
        recs = [rec(ATT, VICT, 40000, 80, start + OFF, 10, "GoldenEye"),
                rec(ATT, VICT, 40001, 80, start + OFF, 10, BENIGN)]
        s = [snap(1, ATT, 40000, start + 0.5),                 # GoldenEye
             snap(2, ATT, 40001, start + 1),                    # benign label inside the episode
             snap(3, ATT, 40002, start + 2),                    # unmatched
             snap(4, "10.0.0.7", 50000, start + 3)]             # not an attacker source
        sp = self.path("snapshots.parquet")
        write_snaps(sp, s)
        res = L.join_day(sp, frame(recs), inv, "wednesday", OFF, self.path("l.parquet"))
        g = res["per_tool"]["GoldenEye"]
        self.assertEqual((g["snapshots"], g["single_label"], g["labelled_as_tool"],
                          g["unmatched"]), (3, 2, 1, 1))
        self.assertEqual(res["per_tool"]["Hulk"].get("snapshots", 0), 0)

    def test_per_tool_shares_of_tool_benign_and_other_label_snapshots(self):
        inv = join_inventory()
        e = [e for e in inv["episodes"] if e["tool"] == "GoldenEye"][0]
        start = e["start_us"] / 1e6 - OFF
        recs = [rec(ATT, VICT, 40000, 80, start + OFF, 10, "GoldenEye"),
                rec(ATT, VICT, 40003, 80, start + OFF, 10, "GoldenEye"),
                rec(ATT, VICT, 40001, 80, start + OFF, 10, BENIGN),
                rec(ATT, VICT, 40002, 80, start + OFF, 10, "PortScan")]
        s = [snap(1 + i, ATT, 40000 + i, start + 1) for i in range(5)]      # 40004: unmatched
        sp = self.path("snapshots.parquet")
        write_snaps(sp, s)
        res = L.join_day(sp, frame(recs), inv, "wednesday", OFF, self.path("l.parquet"))
        g = L.summarise_join({"wednesday": res})["per_tool"]["GoldenEye"]
        self.assertEqual((g["snapshots"], g["labelled_as_tool"], g["labelled_benign"],
                          g["labelled_other_attack"], g["unmatched"]), (5, 2, 1, 1, 1))
        self.assertAlmostEqual(g["tool_share"], 0.4)
        self.assertAlmostEqual(g["benign_share"], 0.2)
        self.assertAlmostEqual(g["other_attack_share"], 0.2)
        self.assertAlmostEqual(g["matched_share"], 0.8)

    def test_summary_pooled_per_day_per_tool_and_the_95_percent_rule(self):
        day = lambda n, single, rev=0: {"in_scope": n, "single_label": single,
                                        "unmatched": n - single, "via_reversed_single": rev,
                                        "per_tool": {"Hulk": {"snapshots": n,
                                                              "single_label": single}}}
        s = L.summarise_join({"wednesday": day(100, 96, 5), "friday": day(100, 94)})
        self.assertAlmostEqual(s["pooled"]["matched_share"], 190 / 200)
        self.assertEqual(s["status"], "PASS")                    # 0.95 exactly passes
        self.assertEqual(s["per_day"]["friday"]["matched_share"], 0.94)
        self.assertEqual(s["per_day"]["wednesday"]["reversed_share"], 0.05)
        self.assertEqual(s["per_tool"]["Hulk"]["snapshots"], 200)
        self.assertAlmostEqual(s["per_tool"]["Hulk"]["dropped_share"], 10 / 200)
        s = L.summarise_join({"wednesday": day(100, 94), "friday": day(100, 95)})
        self.assertEqual(s["status"], "STOP")
        self.assertEqual(L.summarise_join({"wednesday": day(0, 0)})["status"], "STOP")


# --------------------------------------------------------------------------------------------
# sequence labels
# --------------------------------------------------------------------------------------------

EP = [L.Episode("Hulk", 0, 1000 * 10**9, 2000 * 10**9),
      L.Episode("GoldenEye", 0, 3000 * 10**9, 4000 * 10**9)]
N = 15


def seq(src_class, times, labels, episodes=EP):
    return L.sequence_label(src_class, np.array(times, dtype="int64"), labels, episodes)


def inside(lo=1100, hi=1900, n=N):
    return [int((lo + (hi - lo) * i / (n - 1)) * 10**9) for i in range(n)]


class TestSequenceLabels(unittest.TestCase):
    def test_attack_inside_one_episode_all_labelled_with_its_tool(self):
        r = seq(L.CLASS_ATTACKER, inside(), ["Hulk"] * N)
        self.assertEqual(r, L.SeqLabel(L.SEQ_ATTACK, None, "Hulk", 0))
        r = seq(L.CLASS_ATTACKER, inside(3100, 3900), ["GoldenEye"] * N)
        self.assertEqual((r.kind, r.tool), (L.SEQ_ATTACK, "GoldenEye"))

    def test_episode_edges_are_closed(self):
        t = inside()
        t[0], t[-1] = 1000 * 10**9, 2000 * 10**9
        self.assertEqual(seq(L.CLASS_ATTACKER, t, ["Hulk"] * N).kind, L.SEQ_ATTACK)
        t[0] = 1000 * 10**9 - 1
        r = seq(L.CLASS_ATTACKER, t, ["Hulk"] * N)
        self.assertEqual((r.kind, r.reason), (L.SEQ_DROPPED, L.DROP_OUTSIDE_EPISODE))
        t[0], t[-1] = 1000 * 10**9, 2000 * 10**9 + 1
        self.assertEqual(seq(L.CLASS_ATTACKER, t, ["Hulk"] * N).reason, L.DROP_OUTSIDE_EPISODE)

    def test_the_join_widening_does_not_apply(self):
        t = inside()
        t[0] = 1000 * 10**9 - 5 * 10**8        # half a second before: inside the join's span only
        self.assertEqual(seq(L.CLASS_ATTACKER, t, ["Hulk"] * N).reason, L.DROP_OUTSIDE_EPISODE)

    def test_a_sequence_across_two_episodes_is_dropped(self):
        t = inside()
        t[-1] = 3500 * 10**9
        r = seq(L.CLASS_ATTACKER, t, ["Hulk"] * (N - 1) + ["GoldenEye"])
        self.assertEqual(r.reason, L.DROP_OUTSIDE_EPISODE)

    def test_two_episodes_of_one_tool_are_not_one_episode(self):
        eps = [L.Episode("Hulk", 0, 0, 100 * 10**9), L.Episode("Hulk", 1, 300 * 10**9, 400 * 10**9)]
        t = [int(x * 10**9) for x in np.linspace(90, 310, N)]
        self.assertEqual(seq(L.CLASS_ATTACKER, t, ["Hulk"] * N, eps).reason,
                         L.DROP_OUTSIDE_EPISODE)
        t = [int(x * 10**9) for x in np.linspace(310, 390, N)]
        r = seq(L.CLASS_ATTACKER, t, ["Hulk"] * N, eps)
        self.assertEqual((r.kind, r.episode), (L.SEQ_ATTACK, 1))

    def test_attacker_snapshot_with_another_tools_or_a_benign_label_is_dropped(self):
        for lab in ("GoldenEye", LB):
            labels = ["Hulk"] * (N - 1) + [lab]
            r = seq(L.CLASS_ATTACKER, inside(), labels)
            self.assertEqual((r.kind, r.reason), (L.SEQ_DROPPED, L.DROP_EPISODE_LABEL))

    def test_attacker_source_with_other_attack_flows_is_dropped(self):
        labels = ["Hulk"] * (N - 1) + [L.LABEL_OTHER]
        r = seq(L.CLASS_ATTACKER, inside(), labels)
        self.assertEqual((r.kind, r.reason), (L.SEQ_DROPPED, L.DROP_OTHER_ATTACK))
        # while its sequences of tool flows alone are still attack sequences
        self.assertEqual(seq(L.CLASS_ATTACKER, inside(), ["Hulk"] * N).kind, L.SEQ_ATTACK)

    def test_unmatched_and_conflicting_snapshots_drop_the_sequence(self):
        for lab, why in ((L.LABEL_UNMATCHED, L.DROP_UNMATCHED),
                         (L.LABEL_CONFLICTING, L.DROP_CONFLICTING),
                         (L.LABEL_OUT_OF_SCOPE, L.DROP_OUT_OF_SCOPE)):
            for cls, labels in ((L.CLASS_ATTACKER, ["Hulk"] * (N - 1) + [lab]),
                                (L.CLASS_BENIGN, [L.LABEL_BENIGN] * (N - 1) + [lab])):
                r = seq(cls, inside(), labels)
                self.assertEqual((r.kind, r.reason), (L.SEQ_DROPPED, why))

    def test_benign_host_all_benign(self):
        r = seq(L.CLASS_BENIGN, inside(5000, 6000), [L.LABEL_BENIGN] * N)
        self.assertEqual(r, L.SeqLabel(L.SEQ_BENIGN, None, None, None))
        # time does not matter for benign: it may lie inside an episode
        self.assertEqual(seq(L.CLASS_BENIGN, inside(), [L.LABEL_BENIGN] * N).kind, L.SEQ_BENIGN)

    def test_benign_host_with_an_attack_label_is_dropped(self):
        r = seq(L.CLASS_BENIGN, inside(), [L.LABEL_BENIGN] * (N - 1) + ["Hulk"])
        self.assertEqual((r.kind, r.reason), (L.SEQ_DROPPED, L.DROP_BENIGN_HOST_LABEL))
        r = seq(L.CLASS_BENIGN, inside(), [L.LABEL_BENIGN] * (N - 1) + [L.LABEL_OTHER])
        self.assertEqual(r.reason, L.DROP_OTHER_ATTACK)

    def test_excluded_and_unclassified_sources_are_dropped(self):
        self.assertEqual(seq(L.CLASS_EXCLUDED, inside(), ["Hulk"] * N).reason,
                         L.DROP_SOURCE_EXCLUDED)
        self.assertEqual(seq(None, inside(), [L.LABEL_BENIGN] * N).reason,
                         L.DROP_SOURCE_UNCLASSIFIED)

    def test_attacker_with_benign_flows_outside_episodes_is_dropped(self):
        r = seq(L.CLASS_ATTACKER, inside(5000, 6000), [L.LABEL_BENIGN] * N)
        self.assertEqual((r.kind, r.reason), (L.SEQ_DROPPED, L.DROP_OUTSIDE_EPISODE))


LB = L.LABEL_BENIGN


class TestWindowLabels(unittest.TestCase):
    """iter_labelled_windows against the extractor's own builder."""

    def snapshots(self, rows):
        out = []
        for poll, src, sport, first, last, win in rows:
            out.append(X.Snapshot(poll, poll * 10**9, ip(src), ip(VICT), sport, 80, 6,
                                  X.Raw(int(first * 1e9), int(last * 1e9), 1000, 3, 10, 60, 5,
                                        win)))
        return out

    def names_codes(self, labs):
        names = sorted(set(labs))
        return np.array([names.index(x) for x in labs]), names

    def test_seq_length_is_the_extractors(self):
        self.assertEqual(L.SEQ_LENGTH, X.SEQ_LENGTH)

    def test_one_label_per_window_with_the_builders_stream_position(self):
        # 20 snapshots of one attacker source, one per second, then 5 of a benign host
        rows = [(i + 1, ATT, 40000 + i, i, 1000 + 50 * i, 100 + i) for i in range(20)] + \
            [(i + 1, "10.0.0.7", 50000 + i, i, 1000 + 50 * i, 7) for i in range(20)]
        rows.sort(key=lambda r: r[0])
        snaps = self.snapshots(rows)
        last = np.array([int(r[4] * 1e9) for r in rows], dtype="int64")
        labs = [("Hulk" if r[1] == ATT else LB) for r in rows]
        codes, names = self.names_codes(labs)
        eps = [L.Episode("Hulk", 0, 0, 10**6 * 10**9)]
        classes = {ip(ATT): L.CLASS_ATTACKER, ip("10.0.0.7"): L.CLASS_BENIGN}
        got = list(L.iter_labelled_windows(iter(snaps), last, codes, names, None, classes, eps))
        want = list(X.iter_windows(iter(snaps), N))
        self.assertEqual([(g.poll_idx, g.src_ip, g.slot, g.epoch) for g in got],
                         [(w.poll_idx, w.src_ip, w.slot, w.epoch) for w in want])
        self.assertEqual(len(got), 2 * (20 - N + 1))
        self.assertEqual({g.label.kind for g in got if g.src_ip == ip(ATT)}, {L.SEQ_ATTACK})
        self.assertEqual({g.label.kind for g in got if g.src_ip == ip("10.0.0.7")}, {L.SEQ_BENIGN})
        kinds, reasons = L.count_window_labels(got)
        self.assertEqual(kinds, {L.SEQ_ATTACK: 6, L.SEQ_BENIGN: 6})
        self.assertEqual(reasons, {})

    def test_a_window_takes_its_own_15_snapshots(self):
        # snapshot 4 of the source is unmatched: exactly the windows that contain it are dropped
        n = 22
        rows = [(i + 1, "10.0.0.7", 50000 + i, 0, 1000 + i, 7) for i in range(n)]
        snaps = self.snapshots(rows)
        last = np.array([int(r[4] * 1e9) for r in rows], dtype="int64")
        labs = [LB] * n
        labs[4] = L.LABEL_UNMATCHED
        codes, names = self.names_codes(labs)
        got = list(L.iter_labelled_windows(iter(snaps), last, codes, names, None,
                                           {ip("10.0.0.7"): L.CLASS_BENIGN}, []))
        self.assertEqual(len(got), n - N + 1)
        dropped = [g.slot for g in got if g.label.kind == L.SEQ_DROPPED]
        self.assertEqual(dropped, [0, 1, 2, 3, 4])      # windows 0..4 hold snapshot 4
        self.assertEqual({g.label.reason for g in got if g.label.kind == L.SEQ_DROPPED},
                         {L.DROP_UNMATCHED})
        self.assertEqual(len(got), 8)                   # dropped windows are kept in the stream

    def test_evictions_restart_the_stream_as_in_the_builder(self):
        n = 40
        rows = [(i + 1, "10.0.0.7", 50000 + i, 0, 1000 + i, 7) for i in range(n)]
        snaps = self.snapshots(rows)
        last = np.array([int(r[4] * 1e9) for r in rows], dtype="int64")
        codes, names = self.names_codes([LB] * n)
        ev = {25: [ip("10.0.0.7")]}
        got = list(L.iter_labelled_windows(iter(snaps), last, codes, names, ev,
                                           {ip("10.0.0.7"): L.CLASS_BENIGN}, []))
        want = list(X.iter_windows(iter(snaps), N, ev))
        self.assertEqual([(g.poll_idx, g.slot, g.epoch) for g in got],
                         [(w.poll_idx, w.slot, w.epoch) for w in want])
        self.assertEqual({g.epoch for g in got}, {0, 1})
        # after the eviction a window holds only snapshots from poll 25 on
        self.assertTrue(all(g.poll_idx >= 25 + N - 1 for g in got if g.epoch == 1))

    def test_the_tag_does_not_change_the_builders_other_features(self):
        rows = [(i + 1, "10.0.0.7", 50000 + i, 0, 1000 + i, 7) for i in range(16)]
        snaps = self.snapshots(rows)
        tagged = [s._replace(raw=s.raw._replace(init_win=i)) for i, s in enumerate(snaps)]
        a = list(X.iter_windows(iter(snaps), N))
        b = list(X.iter_windows(iter(tagged), N))
        for wa, wb in zip(a, b):
            np.testing.assert_array_equal(wa.X[:, 1:], wb.X[:, 1:])
        self.assertEqual(list(b[1].X[:, 0]), list(range(1, 16)))


# --------------------------------------------------------------------------------------------
# the command line, end to end
# --------------------------------------------------------------------------------------------

class TestCommandLine(Tmp):
    def day_csv(self, name, rows):
        p = self.path(name + ".csv")
        with open(p, "w", encoding="utf-8", newline="") as fh:
            fh.write(csv_text(rows))
        return p

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = L.main([str(a) for a in argv])
        return rc, out.getvalue(), err.getvalue()

    def stamp(self, sec):
        return pd.Timestamp(sec, unit="s").strftime("%Y-%m-%d %H:%M:%S.%f")

    def build(self, n_benign=12, tools=("Hulk", "GoldenEye", "slowloris"), flows_per_host=1):
        """Three days of CSVs on the record clock (capture + OFF), the records directories."""
        i = 0
        wed, mon, fri = [], [], []
        for h in range(n_benign):
            for q in range(flows_per_host):
                wed.append(csv_row(i, src="10.0.0.%d" % (h + 1), sport=str(50000 + 10 * h + q),
                                   ts=self.stamp(T0 + OFF + 10 + h), dur=str(5 * 10**6)))
                i += 1
        for j, t in enumerate(tools):
            for m in range(3):
                wed.append(csv_row(i, src=ATT, sport=str(40000 + 10 * j + m),
                                   ts=self.stamp(T0 + OFF + 1000 * (j + 1) + 5 * m),
                                   dur=str(10 * 10**6), label=t))
                i += 1
        mon.append(csv_row(i, src="10.0.0.1", sport="60000", ts=self.stamp(T0 + OFF)))
        fri.append(csv_row(i + 1, src="10.0.0.1", sport="60001", ts=self.stamp(T0 + OFF)))
        out = {}
        for name, rows in (("monday", mon), ("wednesday", wed), ("friday", fri)):
            out[name] = self.path("rec_" + name)
            rc, _o, err = self.run_cli("records", "--csv", self.day_csv(name, rows), "--day", name,
                                       "--out", out[name])
            self.assertEqual(rc, 0, err)
        return out

    def g1(self, rec_dirs, tools=("Hulk", "GoldenEye", "slowloris"), extra=()):
        args = ["g1-labels", "--out", self.path("inv.json"), "--benign-label", BENIGN] + list(extra)
        for d, p in rec_dirs.items():
            args += ["--records", "%s=%s" % (d, p)]
        for t in tools:
            args += ["--tool", t]
        return self.run_cli(*args)

    def test_g1_g2_offset_join_end_to_end(self):
        recs = self.build(flows_per_host=9)
        rc, out, err = self.g1(recs)
        self.assertEqual(rc, 0, err)
        inv = jload(self.path("inv.json"))
        self.assertEqual((inv["status"], inv["victim"], inv["tools"]["k"]), ("PASS", VICT, 3))
        self.assertEqual(inv["sources"]["attacker"], [ATT])
        self.assertEqual(len(inv["sources"]["benign"]), 12)
        self.assertEqual(inv["inputs"]["wednesday"]["sha256"],
                         jload(os.path.join(recs["wednesday"],
                                                     "manifest.json"))["input"]["sha256"])
        # G2: 12 benign hosts on Wednesday, 10 needed
        rc, out, err = self.run_cli("g2-records", "--inventory", self.path("inv.json"),
                                    "--records", "wednesday=" + recs["wednesday"],
                                    "--records", "friday=" + recs["friday"],
                                    "--out", self.path("g2.json"))
        self.assertEqual(rc, 0, err)
        self.assertEqual(jload(self.path("g2.json"))["status"], "PASS")
        # snapshots of the capture: every benign host's flow plus the attacker's flows
        snaps = [snap(1 + h, "10.0.0.%d" % (h + 1), 50000 + 10 * h + q, T0 + 10 + h,
                      first=T0 + 10 + h) for h in range(12) for q in range(9)]
        for j in range(3):
            for m in range(3):
                t = T0 + 1000 * (j + 1) + 5 * m
                snaps.append(snap(100 + 3 * j + m, ATT, 40000 + 10 * j + m, t + 2, first=t))
        snaps.append(snap(200, "10.0.0.5", 59999, T0 + 12))          # no record: unmatched
        sdir = self.path("snap_wed")
        os.makedirs(sdir)
        write_snaps(os.path.join(sdir, "snapshots.parquet"), snaps)
        rc, out, err = self.run_cli("offset", "--inventory", self.path("inv.json"),
                                    "--records", "wednesday=" + recs["wednesday"],
                                    "--snapshots", "wednesday=" + sdir,
                                    "--out", self.path("off.json"))
        self.assertEqual(rc, 0, err)
        off = jload(self.path("off.json"))
        self.assertEqual(off["offsets_s"], {"wednesday": OFF})
        self.assertEqual(off["details"]["wednesday"]["matched_flows"], 108)
        self.assertEqual(off["details"]["wednesday"]["status"], "PASS")
        rc, out, err = self.run_cli("join", "--inventory", self.path("inv.json"),
                                    "--offsets", self.path("off.json"),
                                    "--records", "wednesday=" + recs["wednesday"],
                                    "--snapshots", "wednesday=" + sdir, "--out", self.path("join"),
                                    "--batch-rows", 4)
        # 117 of 118 snapshots matched, above the minimum
        self.assertEqual(rc, 0, err)
        res = jload(self.path("join", "join.json"))
        self.assertEqual(res["pooled"]["snapshots"], 118)
        self.assertEqual(res["pooled"]["single_label"], 117)
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["per_tool"]["Hulk"]["labelled_as_tool"], 3)
        labs = pq.read_table(self.path("join", "labels_wednesday.parquet")).to_pandas()
        self.assertEqual(len(labs), 118)
        self.assertEqual(list(labs["label"][-1:]), [L.LABEL_UNMATCHED])
        self.assertEqual(list(labs["label"][108:111]), ["Hulk"] * 3)
        self.assertEqual(list(labs["label"][111:114]), ["GoldenEye"] * 3)

    def test_g1_stop_has_exit_2_and_a_reason(self):
        recs = self.build(tools=("Hulk", "GoldenEye"))
        rc, out, err = self.g1(recs, tools=("Hulk", "GoldenEye"))
        self.assertEqual(rc, 2)
        self.assertEqual(jload(self.path("inv.json"))["status"], "STOP")
        self.assertIn("fewer than 3", out)

    def test_registered_values_are_refused_on_the_command_line(self):
        recs = self.build()
        for opt, val in (("--gap-s", "60"), ("--min-tools", "2"), ("--victim-protocol", "any"),
                         ("--victim-protocol", "17")):
            rc, _o, err = self.g1(recs, extra=[opt, val])
            self.assertEqual(rc, 1, (opt, val))
            self.assertIn("registered value", err)
        rc, _o, err = self.g1(recs, extra=["--gap-s", "120", "--min-tools", "3",
                                           "--victim-protocol", "6"])
        self.assertEqual(rc, 0, err)
        rc, _o, err = self.run_cli("join", "--inventory", self.path("inv.json"),
                                   "--offsets", "x", "--records", "wednesday=x",
                                   "--snapshots", "wednesday=x", "--out", self.path("j"),
                                   "--widen-s", "2")
        self.assertEqual(rc, 1)
        self.assertIn("--widen-s", err)

    def test_the_benign_label_is_a_required_parameter_of_g1(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            L.parse_args(["g1-labels", "--records", "wednesday=x", "--tool", "Hulk",
                          "--out", "x.json"])

    def test_g1_writes_every_label_string_and_reports_unknown_ones(self):
        recs = self.build()
        rc, _o, err = self.g1(recs, extra=["--other-attack", "PortScan"])
        self.assertEqual(rc, 0, err)
        inv = jload(self.path("inv.json"))
        self.assertEqual({r["label"]: r["role"] for r in inv["label_strings"]},
                         {BENIGN: "benign", "Hulk": "tool", "GoldenEye": "tool",
                          "slowloris": "tool"})
        self.assertEqual(inv["unknown_labels"], [])

    def test_offset_with_fewer_than_100_records_exits_2(self):
        recs = self.build()                                   # 12 benign flows
        snaps = [snap(1 + h, "10.0.0.%d" % (h + 1), 50000 + 10 * h, T0 + 10 + h,
                      first=T0 + 10 + h) for h in range(12)]
        sdir = self.path("snap_wed")
        os.makedirs(sdir)
        write_snaps(os.path.join(sdir, "snapshots.parquet"), snaps)
        self.assertEqual(self.g1(recs)[0], 0)
        rc, out, err = self.run_cli("offset", "--inventory", self.path("inv.json"),
                                    "--records", "wednesday=" + recs["wednesday"],
                                    "--snapshots", "wednesday=" + sdir,
                                    "--out", self.path("off.json"))
        self.assertEqual(rc, 2, err)
        off = jload(self.path("off.json"))
        self.assertEqual(off["offsets_s"], {"wednesday": None})
        self.assertEqual(off["details"]["wednesday"]["records_used"], 12)
        self.assertEqual(off["details"]["wednesday"]["required_records"], 100)
        self.assertIn("12 records used, 100 needed", out)

    def test_g2_stop_has_exit_2(self):
        recs = self.build(n_benign=9)
        self.assertEqual(self.g1(recs)[0], 0)
        rc, _o, _e = self.run_cli("g2-records", "--inventory", self.path("inv.json"),
                                  "--records", "wednesday=" + recs["wednesday"],
                                  "--records", "friday=" + recs["friday"],
                                  "--out", self.path("g2.json"))
        self.assertEqual(rc, 2)
        res = jload(self.path("g2.json"))
        self.assertEqual((res["status"], res["benign_hosts"], res["required"]), ("STOP", 9, 10))

    def test_later_steps_refuse_a_stopped_inventory(self):
        recs = self.build(tools=("Hulk", "GoldenEye"))
        self.assertEqual(self.g1(recs, tools=("Hulk", "GoldenEye"))[0], 2)
        rc, _o, err = self.run_cli("g2-records", "--inventory", self.path("inv.json"),
                                   "--records", "wednesday=" + recs["wednesday"],
                                   "--out", self.path("g2.json"))
        self.assertEqual(rc, 1)
        self.assertIn("STOP", err)

    def test_join_below_95_percent_exits_2(self):
        recs = self.build()
        self.assertEqual(self.g1(recs)[0], 0)
        snaps = [snap(1, "10.0.0.1", 50000, T0 + 12), snap(2, "10.0.0.2", 59999, T0 + 12)]
        sdir = self.path("snap_wed")
        os.makedirs(sdir)
        write_snaps(os.path.join(sdir, "snapshots.parquet"), snaps)
        jdump({"offsets_s": {"wednesday": OFF}}, self.path("off.json"))
        rc, _o, _e = self.run_cli("join", "--inventory", self.path("inv.json"),
                                  "--offsets", self.path("off.json"),
                                  "--records", "wednesday=" + recs["wednesday"],
                                  "--snapshots", "wednesday=" + sdir, "--out", self.path("join"))
        self.assertEqual(rc, 2)
        self.assertEqual(jload(self.path("join", "join.json"))["status"], "STOP")

    def test_an_incomplete_extractor_run_is_refused(self):
        recs = self.build()
        self.assertEqual(self.g1(recs)[0], 0)
        sdir = self.path("snap_wed")
        os.makedirs(sdir)
        write_snaps(os.path.join(sdir, "snapshots.parquet"), [snap(1, "10.0.0.1", 1, T0)])
        jdump({"status": "stopped_free_space"}, os.path.join(sdir, "manifest.json"))
        rc, _o, err = self.run_cli("offset", "--inventory", self.path("inv.json"),
                                   "--records", "wednesday=" + recs["wednesday"],
                                   "--snapshots", "wednesday=" + sdir, "--out", self.path("o.json"))
        self.assertEqual(rc, 1)
        self.assertIn("did not complete", err)

    def test_the_records_directory_must_hold_the_named_day(self):
        recs = self.build()
        rc, _o, err = self.run_cli("g1-labels", "--records", "friday=" + recs["monday"],
                                   "--tool", "Hulk", "--benign-label", BENIGN,
                                   "--out", self.path("i.json"))
        self.assertEqual(rc, 1)

    def test_attempted_test_parameters_reach_the_inventory(self):
        recs = self.build()
        rc, _o, err = self.run_cli("g1-labels", "--out", self.path("inv.json"),
                                   "--records", "wednesday=" + recs["wednesday"],
                                   "--tool", "Hulk", "--tool", "GoldenEye", "--tool", "slowloris",
                                   "--attempted-clear", "NO", "--attempted-clear", "-1",
                                   "--attempted-label-regex", "^Attempted",
                                   "--benign-label", BENIGN, "--other-attack", "PortScan")
        self.assertEqual(rc, 0, err)
        p = jload(self.path("inv.json"))["parameters"]
        self.assertEqual(p["attempted_test"]["clear_values"], ["NO", "-1"])
        self.assertEqual(p["attempted_test"]["label_regex"], "^Attempted")
        self.assertEqual(p["victim_protocol"], 6)
        self.assertEqual(p["benign_label"], BENIGN)


if __name__ == "__main__":
    unittest.main()
