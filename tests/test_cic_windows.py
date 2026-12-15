"""The step between the CIC-IDS2017 extractor and label join and the fit (ml/cic_windows.py): the
WindowSet of each day, the counts file, the size-probe extraction and the four probe arrays.
Everything is synthetic: three days of captures are written here, run through the extractor
command line, the label side (records, G1, offset, join), cic_windows, and the fit's own main,
and the arrays are compared with those that the fit's fixtures build in memory from the same
packets (extractor, cic_fit.label_windows, the probe functions). Offline, no root, no data."""
import collections
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "ml"))

import numpy as np

import cic_extract as E
import cic_fit as F
import cic_fit_fixtures as FX
import cic_labels as L
import cic_pcap as P
import cic_windows as W

S = P.SECOND
TOOLS = FX.TOOLS
ATTACKER = FX.ATTACKER
EXCLUDED = "10.8.0.1"           # records of another attack label only
NO_RECORD = "10.8.0.2"          # traffic without any record
OFF = 7200                      # the record clock runs this many seconds ahead of the capture
HOSTS = {"monday": range(1, 15), "wednesday": range(1, 14), "friday": range(1, 13)}
Day = collections.namedtuple("Day", "frames flows spans")


def make_day(day):
    """Packets of one day as [(ns, frame)] (times on whole microseconds, so that the records
    reproduce them exactly), the flows [(src, sport, first_ns, last_ns, label)] and the span of
    each tool's flows."""
    rng = random.Random("windows" + day)
    t0 = FX.T0[day]
    pk = []

    def host(src, sport, a, b):
        t = a + rng.uniform(0, 1)
        while t < b:
            pk.append((t0 + t, src, sport, rng.randrange(50, 400)))
            t += rng.uniform(0.8, 2.0)
    for h in HOSTS[day]:
        if day == "wednesday" and h == 13:                   # idle for more than 60 s: an eviction
            plan = [(0, 12), (4, 18), (98, 110), (102, 118)]
        else:
            plan = [(1 + 12 * f, 12 * f + 12) for f in range(9)]
        for f, (a, b) in enumerate(plan):
            host(FX.host_ip(h), 40000 + h * 20 + f, a, b)
    if day == "wednesday":
        for f in range(3):
            host(EXCLUDED, 41000 + f, 30, 45)
        for f in range(2):
            host(NO_RECORD, 42000 + f, 30, 50)
    counter = [0]
    for tool, a, b in FX.ATTACK_PLAN.get(day, []):
        for t, sp, payload in FX._tool_packets(tool, t0, a, b, rng, counter):
            pk.append((t, ATTACKER, sp, payload))
    pk = sorted((int(round(t * 1e6)) * 1000, src, sp, pl) for t, src, sp, pl in pk)
    frames = [(ns, P.frame(P.ipv4_tcp(src, FX.SRV, sp, 80, payload=pl))) for ns, src, sp, pl in pk]
    first, last = {}, {}
    for ns, src, sp, _pl in pk:
        first.setdefault((src, sp), ns)
        last[(src, sp)] = ns
    flows, spans = [], {}
    for (src, sp), a in sorted(first.items(), key=lambda kv: kv[1]):
        if src == ATTACKER:
            label = TOOLS[(sp - 50000) // 1000]
            lo, hi = spans.get(label, (a, last[(src, sp)]))
            spans[label] = (min(lo, a), max(hi, last[(src, sp)]))
        elif src == EXCLUDED:
            label = "PortScan"
        elif src == NO_RECORD:
            label = None
        else:
            label = "BENIGN"
        flows.append((src, sp, a, last[(src, sp)], label))
    return Day(frames, flows, spans)


def stamp(us):
    import datetime
    return (datetime.datetime(1970, 1, 1) + datetime.timedelta(microseconds=us)).isoformat(
        sep=" ", timespec="microseconds")


def write_csv(path, flows):
    header = ["id", "Flow ID", " Src IP", " Src Port", " Dst IP", " Dst Port", " Protocol",
              " Timestamp", " Flow Duration", " Label", " Attempted Category"]
    lines = [",".join(header)]
    i = 0
    for src, sp, a, b, label in flows:
        if label is None:
            continue
        start_us = a // 1000 + OFF * 1000000
        lines.append(",".join(str(x) for x in (i, "f%d" % i, src, sp, FX.SRV, 80, 6,
                                               stamp(start_us), (b - a) // 1000, label, "-1")))
        i += 1
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write("\n".join(lines) + "\n")


# --------------------------------------------------------------------------------------------
# the in-memory build of the fit's fixtures, for the same packets
# --------------------------------------------------------------------------------------------

def snap_label(s):
    t = s.raw.last_seen_ns
    if s.src_ip == P.ip4(ATTACKER):
        return ("attack", TOOLS[(s.src_port - 50000) // 1000], t)
    if s.src_ip == P.ip4(EXCLUDED):
        return ("other", None, t)
    if s.src_ip == P.ip4(NO_RECORD):
        return ("none", None, t)
    return ("benign", None, t)


def expected_episodes(data):
    return [{"id": i, "tool": tool, "start_ns": data.spans[tool][0]}
            for i, tool in enumerate(sorted(data.spans))]


def seq_label_fn(data):
    eps = {e["tool"]: (e["id"], data.spans[e["tool"]]) for e in expected_episodes(data)}

    def fn(labels, w):
        kinds = {l[0] for l in labels}
        if kinds == {"benign"}:
            return F.SeqLabel("benign", None)
        tools = {l[1] for l in labels}
        if kinds == {"attack"} and len(tools) == 1 and next(iter(tools)) in eps:
            eid, (lo, hi) = eps[next(iter(tools))]
            if all(lo <= l[2] <= hi for l in labels):
                return F.SeqLabel("attack", eid)
        return F.SeqLabel("dropped", None)
    return fn


def build_expected(day, data):
    snaps, ev = FX.extract(data.frames)
    ws = F.label_windows(day, snaps, snap_label, seq_label_fn(data), TOOLS,
                         expected_episodes(data), ev)
    probes = {}
    for setting, h in F.HEADER_BYTES.items():
        wins = E.iter_windows(list(F.header_probe_snapshots(snaps, h)), evictions=ev)
        probes[setting] = F.probe_x(wins, ws)
    for setting in F.SIZE_PROBES:
        psnaps, pev = FX.extract(data.frames, transform=F.size_transform(setting))
        probes[setting] = F.probe_x(E.iter_windows(psnaps, evictions=pev), ws)
    return ws, probes


def run(argv, module=W):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = module.main([str(a) for a in argv])
    return rc, out.getvalue(), err.getvalue()


def jload(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


def files_equal(test, a, b, names=None):
    names = names or sorted(os.listdir(a))
    for name in names:
        test.assertEqual(read_bytes(os.path.join(a, name)), read_bytes(os.path.join(b, name)),
                         name)


class Study:
    """Three days of captures through every step; built once for the module."""

    def __init__(self, root):
        self.root = root
        p = lambda *a: os.path.join(root, *a)
        self.data = {d: make_day(d) for d in F.DAYS}
        self.pcap, self.rec, self.snap, self.size = {}, {}, {}, {}
        for d in F.DAYS:
            self.pcap[d] = p("pcap", d + ".pcap")
            os.makedirs(os.path.dirname(self.pcap[d]), exist_ok=True)
            with open(self.pcap[d], "wb") as fh:
                fh.write(P.pcap_bytes(self.data[d].frames, nano=True))
            self.snap[d] = p("extract", d)
            rc, _o, err = run(["--pcap", self.pcap[d], "--out", self.snap[d], "--min-free-gib",
                               "0"], E)
            assert rc == 0, err
            for s in F.SIZE_PROBES:
                self.size.setdefault(s, p("extract_" + s))
                rc, _o, err = run(["extract-size", s, "--pcap", self.pcap[d], "--out",
                                   os.path.join(self.size[s], d), "--min-free-gib", "0"])
                assert rc == 0, err
            self.rec[d] = p("records", d)
            csv = p("csv", d + ".csv")
            os.makedirs(os.path.dirname(csv), exist_ok=True)
            write_csv(csv, self.data[d].flows)
            rc, _o, err = run(["records", "--csv", csv, "--day", d, "--out", self.rec[d]], L)
            assert rc == 0, err
        self.inventory, self.offsets, self.join = p("inv.json"), p("offsets.json"), p("join")
        args = ["g1-labels", "--out", self.inventory, "--benign-label", "BENIGN",
                "--other-attack", "PortScan"]
        for d in F.DAYS:
            args += ["--records", "%s=%s" % (d, self.rec[d])]
        for t in TOOLS:
            args += ["--tool", t]
        rc, _o, err = run(args, L)
        assert rc == 0, err
        rc, _o, err = run(["offset", "--inventory", self.inventory, "--out", self.offsets]
                          + self.day_args("--records", self.rec)
                          + self.day_args("--snapshots", self.snap), L)
        assert rc == 0, err
        rc, _o, err = run(["join", "--inventory", self.inventory, "--offsets", self.offsets,
                           "--out", self.join] + self.day_args("--records", self.rec)
                          + self.day_args("--snapshots", self.snap), L)
        assert rc == 0, err
        self.windows, self.probes = p("windows"), p("probes")
        rc, _o, err = run(self.windows_args(self.windows))
        assert rc == 0, err
        rc, _o, err = run(self.probes_args(self.probes))
        assert rc == 0, err
        self.expected = {d: build_expected(d, self.data[d]) for d in F.DAYS}

    @staticmethod
    def day_args(flag, mapping, days=F.DAYS):
        out = []
        for d in days:
            out += [flag, "%s=%s" % (d, mapping[d])]
        return out

    def windows_args(self, out, days=F.DAYS, **kw):
        args = ["windows", "--inventory", self.inventory, "--offsets", self.offsets, "--out", out]
        args += self.day_args("--snapshots", self.snap, days)
        args += self.day_args("--labels", dict.fromkeys(F.DAYS, self.join), days)
        for k, v in dict({"min_free_gib": 0, "min_free_mem_gib": 0}, **kw).items():
            args += ["--" + k.replace("_", "-"), str(v)]
        return args

    def probes_args(self, out, windows=None, days=F.DAYS, sizes=None, **kw):
        args = ["probes", "--windows", windows or self.windows, "--out", out]
        args += self.day_args("--snapshots", self.snap, days)
        for s, root in (sizes or self.size).items():
            args += ["--size", "%s=%s" % (s, root)]
        for k, v in dict({"min_free_gib": 0, "min_free_mem_gib": 0}, **kw).items():
            args += ["--" + k.replace("_", "-"), str(v)]
        return args


STUDY = None


def setUpModule():
    global STUDY
    STUDY = Study(tempfile.mkdtemp())


def tearDownModule():
    if STUDY is not None:
        shutil.rmtree(STUDY.root, True)


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def path(self, *p):
        return os.path.join(self.tmp, *p)


# --------------------------------------------------------------------------------------------
# the windows
# --------------------------------------------------------------------------------------------

class WindowsTest(unittest.TestCase):
    def test_every_array_equals_the_fixtures_in_memory_build(self):
        for day in F.DAYS:
            ws, _p = STUDY.expected[day]
            got = F.WindowSet.load(os.path.join(STUDY.windows, day))
            self.assertGreater(len(ws), 500, day)
            self.assertEqual(len(got), len(ws), day)
            for name, _dt in F._ARRAYS:
                self.assertEqual(got.arrays[name].dtype, ws.arrays[name].dtype)
                self.assertTrue(np.array_equal(got.arrays[name], ws.arrays[name]), (day, name))
            self.assertEqual(got.tools, ws.tools)
            self.assertEqual(got.episodes, ws.episodes)

    def test_the_saved_files_are_those_of_windowset_save(self):
        with tempfile.TemporaryDirectory() as d:
            for day in F.DAYS:
                STUDY.expected[day][0].save(os.path.join(d, day))
                mine = os.path.join(STUDY.windows, day)
                self.assertEqual(sorted(os.listdir(mine)),
                                 sorted(os.listdir(os.path.join(d, day)) + ["counts.json"]))
                files_equal(self, os.path.join(d, day), mine, sorted(os.listdir(os.path.join(d, day))))

    def test_the_synthetic_days_have_every_kind_and_an_eviction(self):
        wed = STUDY.expected["wednesday"][0]
        kinds = set(wed.arrays["kind"].tolist())
        self.assertEqual(kinds, {F.KIND_DROPPED, F.KIND_ATTACK, F.KIND_BENIGN})
        self.assertEqual(set(wed.arrays["episode"][wed.arrays["kind"] == F.KIND_ATTACK].tolist()),
                         {0, 1, 2, 3})
        self.assertGreater(int(wed.arrays["epoch"].max()), 0)
        ev = E.read_evictions(os.path.join(STUDY.snap["wednesday"], "evictions.parquet"))
        self.assertTrue(ev)

    def test_the_episodes_are_on_the_capture_clock_after_the_offset(self):
        day = "wednesday"
        meta = jload(os.path.join(STUDY.windows, day, "meta.json"))
        self.assertEqual(jload(STUDY.offsets)["offsets_s"][day], OFF)
        self.assertEqual([e["tool"] for e in meta["episodes"]],
                         ["GoldenEye", "Hulk", "Slowhttptest", "slowloris"])
        for e in meta["episodes"]:
            self.assertEqual(e["start_ns"], STUDY.data[day].spans[e["tool"]][0])
        self.assertEqual(meta["tools"], TOOLS)
        self.assertEqual(jload(os.path.join(STUDY.windows, "friday", "meta.json"))["episodes"],
                         [{"id": 0, "tool": "LOIC",
                           "start_ns": STUDY.data["friday"].spans["LOIC"][0]}])
        self.assertEqual(jload(os.path.join(STUDY.windows, "monday", "meta.json"))["episodes"], [])

    def test_the_fits_corpus_loads_the_result(self):
        corpus = F.Corpus.load(STUDY.windows)
        want = F.Corpus([STUDY.expected[d][0] for d in F.DAYS])
        self.assertEqual(corpus.tools, want.tools)
        self.assertTrue(np.array_equal(corpus.X, want.X))
        self.assertTrue(np.array_equal(corpus.kind, want.kind))
        self.assertTrue(np.array_equal(corpus.episode, want.episode))

    def test_the_counts_file(self):
        for day in F.DAYS:
            ws, _p = STUDY.expected[day]
            c = jload(os.path.join(STUDY.windows, day, "counts.json"))
            kind = ws.arrays["kind"]
            self.assertEqual(c["status"], "complete")
            self.assertEqual(c["windows"], {"total": len(ws),
                                            "attack": int((kind == F.KIND_ATTACK).sum()),
                                            "benign": int((kind == F.KIND_BENIGN).sum()),
                                            "dropped": int((kind == F.KIND_DROPPED).sum())})
            self.assertEqual(sum(c["drop_reasons"].values()), c["windows"]["dropped"])
            hosts = {E.ip_to_str(int(a)) for a in
                     ws.arrays["src_ip"][kind == F.KIND_BENIGN]}
            self.assertEqual(c["benign_hosts_with_a_benign_sequence"],
                             {"count": len(hosts), "hosts": sorted(hosts)})
            per_tool = {t: 0 for t in TOOLS}
            for e in ws.episodes:
                per_tool[e["tool"]] += int((ws.arrays["episode"] == e["id"]).sum())
            self.assertEqual(c["attack_windows_per_tool"], per_tool)
            self.assertEqual(sum(e["attack_windows"] for e in c["episodes"]),
                             c["windows"]["attack"])
            for e in c["episodes"]:
                self.assertEqual(e["attack_sources"], [ATTACKER])
                self.assertEqual(e["end_ns"], STUDY.data[day].spans[e["tool"]][1])
            self.assertEqual(c["inputs"]["offset_s"], OFF)
            self.assertEqual(c["inputs"]["snapshot_rows"], jload(os.path.join(
                STUDY.snap[day], "manifest.json"))["counts"]["snapshot_rows"])
        wed = jload(os.path.join(STUDY.windows, "wednesday", "counts.json"))
        self.assertIn(L.DROP_SOURCE_EXCLUDED, wed["drop_reasons"])
        self.assertIn(L.DROP_SOURCE_UNCLASSIFIED, wed["drop_reasons"])
        self.assertIn(L.DROP_OUTSIDE_EPISODE, wed["drop_reasons"])
        self.assertEqual(wed["benign_hosts_with_a_benign_sequence"]["count"], 13)

    def test_cic_labels_and_cic_fits_label_windows_agree(self):
        """The two committed routes to a labelled window, run on the same day: the join's labels
        and cic_labels.sequence_label wired into cic_fit.label_windows give the same windows,
        kinds and episodes as the command (which uses cic_labels.iter_labelled_windows)."""
        day = "wednesday"
        inv = L.load_inventory(STUDY.inventory)
        classes = L.source_classes(inv)
        eps = L.episodes_for(inv, day, OFF)
        ids = {(e.tool, e.index): i for i, e in enumerate(eps)}
        path = os.path.join(STUDY.snap[day], "snapshots.parquet")
        snaps = list(E.iter_snapshots(path))
        codes, names = L.load_label_arrays(os.path.join(STUDY.join, "labels_%s.parquet" % day))
        row = {id(s): i for i, s in enumerate(snaps)}

        def snap_fn(s):
            return names[codes[row[id(s)]]], s.raw.last_seen_ns

        def seq_fn(labels, w):
            lab = L.sequence_label(classes.get(int(w.src_ip)), [t for _l, t in labels],
                                   [l for l, _t in labels], eps)
            return F.SeqLabel(lab.kind, ids[(lab.tool, lab.episode)]
                              if lab.kind == L.SEQ_ATTACK else None)
        ev = E.read_evictions(os.path.join(STUDY.snap[day], "evictions.parquet"))
        ws = F.label_windows(day, snaps, snap_fn, seq_fn, inv["tools"]["kept"],
                             [{"id": i, "tool": e.tool, "start_ns": e.start_ns}
                              for i, e in enumerate(eps)], ev)
        got = F.WindowSet.load(os.path.join(STUDY.windows, day))
        for name, _dt in F._ARRAYS:
            self.assertTrue(np.array_equal(got.arrays[name], ws.arrays[name]), name)
        self.assertEqual((got.tools, got.episodes), (ws.tools, ws.episodes))
        self.assertGreater(int((got.arrays["kind"] == F.KIND_ATTACK).sum()), 0)


class BlocksTest(Tmp):
    def test_block_boundaries_do_not_show(self):
        out = self.path("w")
        with mock.patch.object(W, "BLOCK", 37):
            rc, _o, err = run(STUDY.windows_args(out, ["wednesday"]))
        self.assertEqual(rc, 0, err)
        names = sorted(os.listdir(os.path.join(STUDY.windows, "wednesday")))
        self.assertEqual(sorted(os.listdir(os.path.join(out, "wednesday"))), names)
        files_equal(self, os.path.join(STUDY.windows, "wednesday"), os.path.join(out, "wednesday"),
                    [n for n in names if n != "counts.json"])
        a = jload(os.path.join(STUDY.windows, "wednesday", "counts.json"))
        b = jload(os.path.join(out, "wednesday", "counts.json"))
        a.pop("argv"), b.pop("argv")
        self.assertEqual(a, b)

    def test_probe_block_boundaries_do_not_show(self):
        out = self.path("p")
        with mock.patch.object(W, "BLOCK", 37):
            rc, _o, err = run(STUDY.probes_args(out, days=["friday"]))
        self.assertEqual(rc, 0, err)
        files_equal(self, os.path.join(STUDY.probes, "friday"), os.path.join(out, "friday"))


# --------------------------------------------------------------------------------------------
# the probes
# --------------------------------------------------------------------------------------------

class ProbesTest(Tmp):
    def test_every_probe_array_equals_the_fixtures_in_memory_build(self):
        for day in F.DAYS:
            ws, probes = STUDY.expected[day]
            self.assertEqual(sorted(os.listdir(os.path.join(STUDY.probes, day))),
                             sorted(s + ".npy" for s in F.PROBE_SETTINGS["A"]))
            for setting in F.PROBE_SETTINGS["A"]:
                got = np.load(os.path.join(STUDY.probes, day, setting + ".npy"))
                self.assertEqual(got.dtype, np.float32)
                self.assertEqual(got.shape, (len(ws), 15, 8))
                self.assertTrue(np.array_equal(got, probes[setting]), (day, setting))

    def test_the_files_are_those_of_save_probe(self):
        root = self.path("ref")
        for day in F.DAYS:
            for setting, x in STUDY.expected[day][1].items():
                F.save_probe(root, day, setting, x)
            files_equal(self, os.path.join(root, day), os.path.join(STUDY.probes, day))

    def test_the_probes_differ_from_the_base_where_they_should(self):
        ws, probes = STUDY.expected["wednesday"]
        base = np.asarray(ws.arrays["X"])
        for setting in F.PROBE_SETTINGS["A"]:
            diff = np.flatnonzero((probes[setting] != base).any(axis=(0, 1)))      # the captures'
            # headers are 20 bytes, so the header20 probe equals the base
            want = {"header20": [], "header32": [2], "size0.9": [4, 7], "size1.1": [4, 7]}
            self.assertEqual(diff.tolist(), want[setting], setting)

    def test_the_fits_probe_source_reads_them(self):
        corpus = F.Corpus.load(STUDY.windows)
        src = F.ProbeSource(STUDY.probes, corpus)
        src.check(F.PROBE_SETTINGS["A"])

    def test_the_size_extraction_records_its_setting_and_changes_only_the_size_counters(self):
        d = "friday"
        base = jload(os.path.join(STUDY.snap[d], "manifest.json"))
        self.assertNotIn("probe", base)
        for s in F.SIZE_PROBES:
            man = jload(os.path.join(STUDY.size[s], d, "manifest.json"))
            self.assertEqual((man["status"], man["probe"]), ("complete", s))
            self.assertEqual(man["counts"]["snapshot_rows"], base["counts"]["snapshot_rows"])
            a = list(E.iter_snapshots(os.path.join(STUDY.snap[d], "snapshots.parquet")))
            b = list(E.iter_snapshots(os.path.join(STUDY.size[s], d, "snapshots.parquet")))
            self.assertEqual(len(a), len(b))
            for x, y in zip(a, b):
                self.assertEqual(x[:7], y[:7])
                self.assertEqual((x.raw.first_seen_ns, x.raw.last_seen_ns, x.raw.iat_max_ns,
                                  x.raw.fwd_packets, x.raw.fwd_hdr_bytes, x.raw.init_win),
                                 (y.raw.first_seen_ns, y.raw.last_seen_ns, y.raw.iat_max_ns,
                                  y.raw.fwd_packets, y.raw.fwd_hdr_bytes, y.raw.init_win))

    def test_only_the_registered_settings_are_accepted(self):
        out = self.path("o")
        for bad in ("size1.0", "size0.8", "header20", "0.9"):
            with self.assertRaises(SystemExit) as cm, redirect_stderr(io.StringIO()):
                W.main(["extract-size", bad, "--pcap", STUDY.pcap["friday"], "--out", out])
            self.assertEqual(cm.exception.code, 2)
        self.assertFalse(os.path.exists(out))
        sizes = {"size0.9": STUDY.size["size0.9"], "size1.2": STUDY.size["size1.1"]}
        rc, _o, err = run(STUDY.probes_args(self.path("p"), sizes=sizes, days=["friday"]))
        self.assertEqual(rc, 1)
        self.assertIn("--size needs", err)
        rc, _o, err = run(STUDY.probes_args(self.path("p"), sizes={"size0.9": STUDY.size["size0.9"]},
                                            days=["friday"]))
        self.assertEqual(rc, 1)
        self.assertFalse(os.path.exists(self.path("p", "friday")))

    def test_a_wrongly_pointed_size_root_is_refused(self):
        p = self.path("p")
        for sizes in ({"size0.9": STUDY.size["size1.1"], "size1.1": STUDY.size["size1.1"]},
                      {"size0.9": os.path.dirname(STUDY.snap["friday"]),
                       "size1.1": STUDY.size["size1.1"]}):
            rc, _o, err = run(STUDY.probes_args(p, sizes=sizes, days=["friday"]))
            self.assertEqual(rc, 1, err)
            self.assertFalse(os.path.exists(os.path.join(p, "friday", "size0.9.npy")))
        # the unprobed extraction as a size extraction (it names no probe)
        shutil.copytree(STUDY.snap["friday"], self.path("plain", "friday"))
        rc, _o, err = run(STUDY.probes_args(p, sizes={"size0.9": self.path("plain"),
                                                      "size1.1": STUDY.size["size1.1"]},
                                            days=["friday"]))
        self.assertEqual(rc, 1)
        self.assertIn("probe", err)

    def test_a_size_extraction_as_the_base_is_refused(self):
        w = STUDY.windows_args(self.path("w"), ["friday"])
        w[w.index("--snapshots") + 1] = "friday=" + os.path.join(STUDY.size["size0.9"], "friday")
        rc, _o, err = run(w)
        self.assertEqual(rc, 1)
        self.assertIn("probe", err)

    def test_a_probe_that_is_not_row_aligned_is_refused(self):
        wdir = self.path("w")
        shutil.copytree(STUDY.windows, wdir)
        a = np.load(os.path.join(wdir, "friday", "slot.npy"))
        a[5] += 1
        np.save(os.path.join(wdir, "friday", "slot.npy"), a)
        p = self.path("p")
        rc, _o, err = run(STUDY.probes_args(p, windows=wdir, days=["friday"]))
        self.assertEqual(rc, 1)
        self.assertIn("not row-aligned", err)
        self.assertFalse(os.path.exists(os.path.join(p, "friday", "header20.npy")))
        self.assertFalse(os.path.exists(os.path.join(p, "friday", "header20.npy.partial")))

    def test_a_probe_with_a_different_window_count_is_refused(self):
        wdir = self.path("w")
        shutil.copytree(STUDY.windows, wdir)
        for name, _dt in F._ARRAYS:
            a = np.load(os.path.join(wdir, "friday", name + ".npy"))
            np.save(os.path.join(wdir, "friday", name + ".npy"), a[:-3])
        rc, _o, err = run(STUDY.probes_args(self.path("p"), windows=wdir, days=["friday"]))
        self.assertEqual(rc, 1)
        self.assertIn("more windows than the base", err)

    def test_existing_outputs_are_never_overwritten(self):
        rc, _o, err = run(STUDY.probes_args(STUDY.probes, days=["friday"]))
        self.assertEqual(rc, 1)
        self.assertIn("never overwritten", err)
        rc, _o, err = run(STUDY.windows_args(STUDY.windows, ["friday"]))
        self.assertEqual(rc, 1)
        self.assertIn("never overwritten", err)


# --------------------------------------------------------------------------------------------
# inputs that must be refused
# --------------------------------------------------------------------------------------------

class InputTest(Tmp):
    def copy_study(self):
        for name in ("extract", "join"):
            shutil.copytree(os.path.join(STUDY.root, name), self.path(name))
        return {d: self.path("extract", d) for d in F.DAYS}

    def args(self, snaps, join, out="w", days=("friday",)):
        args = ["windows", "--inventory", STUDY.inventory, "--offsets", STUDY.offsets,
                "--out", self.path(out), "--min-free-gib", "0", "--min-free-mem-gib", "0"]
        for d in days:
            args += ["--snapshots", "%s=%s" % (d, snaps[d]), "--labels", "%s=%s" % (d, join)]
        return args

    def test_an_incomplete_extraction_is_refused(self):
        snaps = self.copy_study()
        man = jload(os.path.join(snaps["friday"], "manifest.json"))
        man["status"] = "stopped_free_space"
        with open(os.path.join(snaps["friday"], "manifest.json"), "w") as fh:
            json.dump(man, fh)
        rc, _o, err = run(self.args(snaps, self.path("join")))
        self.assertEqual(rc, 1)
        self.assertIn("did not complete", err)
        self.assertFalse(os.path.exists(self.path("w", "friday")))

    def test_a_join_that_stopped_at_g1_is_a_gate_stop(self):
        snaps = self.copy_study()
        j = jload(self.path("join", "join.json"))
        j["status"] = "STOP"
        with open(self.path("join", "join.json"), "w") as fh:
            json.dump(j, fh)
        rc, _o, err = run(self.args(snaps, self.path("join")))
        self.assertEqual(rc, 2)
        self.assertIn("G1", err)
        self.assertFalse(os.path.exists(self.path("w", "friday")))
        self.assertFalse(os.path.exists(self.path("w", "friday.partial")))

    def test_a_join_without_its_record_is_refused(self):
        snaps = self.copy_study()
        os.remove(self.path("join", "join.json"))
        rc, _o, err = run(self.args(snaps, self.path("join")))
        self.assertEqual(rc, 1)
        self.assertIn("join.json", err)
        self.assertFalse(os.path.exists(self.path("w", "friday")))
        self.assertFalse(os.path.exists(self.path("w", "friday.partial")))

    def test_an_offset_other_than_the_joins_is_refused(self):
        snaps = self.copy_study()
        off = jload(STUDY.offsets)
        off["offsets_s"]["friday"] += 1
        with open(self.path("off.json"), "w") as fh:
            json.dump(off, fh)
        args = self.args(snaps, self.path("join"))
        args[args.index("--offsets") + 1] = self.path("off.json")
        rc, _o, err = run(args)
        self.assertEqual(rc, 1)
        self.assertIn("offset", err)

    def test_labels_of_another_extraction_are_refused(self):
        snaps = self.copy_study()
        snaps["friday"] = STUDY.snap["wednesday"]
        rc, _o, err = run(self.args(snaps, self.path("join")))
        self.assertEqual(rc, 1)
        self.assertIn("rows", err)

    def test_days_must_match_and_be_named_once(self):
        snaps = {d: STUDY.snap[d] for d in F.DAYS}
        args = self.args(snaps, STUDY.join, days=("friday",)) + ["--snapshots", "monday=" + snaps["monday"]]
        rc, _o, err = run(args)
        self.assertEqual(rc, 1)
        self.assertIn("same days", err)
        rc, _o, err = run(self.args(snaps, STUDY.join, days=("friday", "friday")))
        self.assertEqual(rc, 1)
        self.assertIn("twice", err)
        rc, _o, err = run(["windows", "--inventory", STUDY.inventory, "--offsets", STUDY.offsets,
                           "--out", self.path("w"), "--snapshots", "tuesday=x", "--labels",
                           "tuesday=y"])
        self.assertEqual(rc, 1)
        self.assertIn("unknown day", err)


# --------------------------------------------------------------------------------------------
# guards
# --------------------------------------------------------------------------------------------

class GuardTest(Tmp):
    def test_defaults_are_the_notes(self):
        a = W.parse_args(["windows", "--inventory", "i", "--offsets", "o", "--snapshots",
                          "friday=s", "--labels", "friday=l", "--out", "x"])
        self.assertEqual((a.min_free_gib, a.min_free_mem_gib), (8.0, 1.5))
        a = W.parse_args(["probes", "--windows", "w", "--snapshots", "friday=s", "--size",
                          "size0.9=a", "--out", "x"])
        self.assertEqual((a.min_free_gib, a.min_free_mem_gib), (8.0, 1.5))
        self.assertEqual((W.DEFAULT_MIN_FREE_GIB, W.DEFAULT_MIN_FREE_MEM_GIB),
                         (E.DEFAULT_MIN_FREE_GIB, F.DEFAULT_MIN_FREE_MEM_GIB))

    def test_negative_floors_are_refused(self):
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            W.parse_args(["probes", "--windows", "w", "--snapshots", "friday=s", "--size",
                          "size0.9=a", "--out", "x", "--min-free-gib", "-1"])

    def stopped(self, out, day, status):
        m = jload(os.path.join(out, day + ".partial", "manifest.json"))
        self.assertEqual(m["status"], status)
        self.assertFalse(os.path.exists(os.path.join(out, day)))
        self.assertEqual(os.listdir(os.path.join(out, day + ".partial")), ["manifest.json"])

    def test_a_floor_above_the_free_space_stops_at_start(self):
        out = self.path("w")
        rc, _o, err = run(STUDY.windows_args(out, ["friday"], min_free_gib=10 ** 9,
                                             min_free_mem_gib=0))
        self.assertEqual(rc, 3)
        self.assertIn("stopped_free_space", err)
        self.stopped(out, "friday", "stopped_free_space")

    def test_a_floor_above_the_free_memory_stops_at_start(self):
        out = self.path("w")
        rc, _o, err = run(STUDY.windows_args(out, ["friday"], min_free_gib=0,
                                             min_free_mem_gib=10 ** 9))
        self.assertEqual(rc, 3)
        self.stopped(out, "friday", "stopped_low_memory")

    def test_a_stop_in_the_middle_is_clean_and_a_rerun_completes(self):
        out = self.path("w")
        calls = []

        def avail():
            calls.append(1)
            return (4 << 30) if len(calls) < 4 else (1 << 20)
        with mock.patch.object(W, "BLOCK", 64), mock.patch.object(E, "mem_available_bytes", avail):
            rc, _o, err = run(STUDY.windows_args(out, ["friday"], min_free_gib=0,
                                                 min_free_mem_gib=1))
        self.assertEqual(rc, 3, err)
        self.stopped(out, "friday", "stopped_low_memory")
        with mock.patch.object(E, "mem_available_bytes", side_effect=AssertionError("read")):
            rc, _o, err = run(STUDY.windows_args(out, ["friday"], min_free_gib=0,
                                                 min_free_mem_gib=0))
        self.assertEqual(rc, 0, err)                             # off: never reads the memory
        self.assertFalse(os.path.exists(os.path.join(out, "friday.partial")))
        files_equal(self, os.path.join(STUDY.windows, "friday"), os.path.join(out, "friday"),
                    ["X.npy", "kind.npy", "episode.npy", "meta.json"])

    def test_a_free_space_stop_in_the_middle(self):
        out = self.path("w")
        calls = []
        real = shutil.disk_usage

        def usage(path):
            calls.append(1)
            u = real(path)
            return type("U", (), {"free": u.free if len(calls) < 4 else 1 << 20})()
        with mock.patch.object(W, "BLOCK", 64), mock.patch.object(W.shutil, "disk_usage", usage):
            rc, _o, err = run(STUDY.windows_args(out, ["friday"], min_free_gib=1,
                                                 min_free_mem_gib=0))
        self.assertEqual(rc, 3, err)
        self.stopped(out, "friday", "stopped_free_space")

    def test_the_final_copy_of_x_is_part_of_the_free_space_check(self):
        out = self.path("w")
        real = shutil.disk_usage
        need = len(STUDY.expected["friday"][0]) * W.ROW_BYTES

        def usage(path):                          # room for the blocks, not for the copy of X
            u = real(path)
            return type("U", (), {"free": (1 << 30) + need // 2})()
        with mock.patch.object(W.shutil, "disk_usage", usage):
            rc, _o, err = run(STUDY.windows_args(out, ["friday"], min_free_gib=1,
                                                 min_free_mem_gib=0))
        self.assertEqual(rc, 3, err)
        self.stopped(out, "friday", "stopped_free_space")

    def test_a_probe_stop_leaves_no_array(self):
        out = self.path("p")
        calls = []

        def avail():
            calls.append(1)
            return (4 << 30) if len(calls) < 3 else (1 << 20)
        with mock.patch.object(W, "BLOCK", 64), mock.patch.object(E, "mem_available_bytes", avail):
            rc, _o, err = run(STUDY.probes_args(out, days=["friday"], min_free_gib=0,
                                                min_free_mem_gib=1))
        self.assertEqual(rc, 3, err)
        self.assertEqual(os.listdir(os.path.join(out, "friday")), [])
        rc, _o, err = run(STUDY.probes_args(out, days=["friday"], min_free_gib=0,
                                            min_free_mem_gib=0))
        self.assertEqual(rc, 0, err)
        files_equal(self, os.path.join(STUDY.probes, "friday"), os.path.join(out, "friday"))

    def test_the_extractor_guards_still_apply_to_the_size_extraction(self):
        out = self.path("e")
        rc, _o, err = run(["extract-size", "size0.9", "--pcap", STUDY.pcap["friday"], "--out",
                           out, "--min-free-gib", "0", "--min-free-mem-gib", "100000000"])
        self.assertEqual(rc, 3)
        m = jload(os.path.join(out, "manifest.json"))
        self.assertEqual((m["status"], m["probe"]), ("stopped_low_memory", "size0.9"))
        self.assertFalse(os.path.exists(os.path.join(out, "snapshots.parquet")))
        rc, _o, err = run(["extract-size", "size1.1", "--pcap", STUDY.pcap["friday"], "--out",
                           self.path("e2"), "--min-free-gib", "100000000"])
        self.assertEqual(rc, 3)
        self.assertEqual(jload(os.path.join(self.path("e2"), "manifest.json"))["status"],
                         "stopped_free_space")


# --------------------------------------------------------------------------------------------
# the extractor's default path
# --------------------------------------------------------------------------------------------

class ExtractorDefaultTest(Tmp):
    def test_the_default_extraction_is_unchanged_byte_for_byte(self):
        src = STUDY.pcap["friday"]
        a, b, c = self.path("a"), self.path("b"), self.path("c")
        rc, _o, err = run(["--pcap", src, "--out", a, "--min-free-gib", "0"], E)
        self.assertEqual(rc, 0, err)
        with mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(E.main(["--pcap", src, "--out", b, "--min-free-gib", "0"],
                                    transform=None, probe=None), 0)
        os.makedirs(c)                                  # the extractor's parts, without main()
        sink = E.ParquetSink(c, 0, 250000)
        with open(src, "rb") as fh:
            E.Extractor(E.PollPlan.seconds(1), sink).run(E.PcapStream(fh))
        sink.close(complete=True)
        for name in ("snapshots.parquet", "evictions.parquet"):
            self.assertEqual(read_bytes(os.path.join(a, name)), read_bytes(os.path.join(c, name)))
            self.assertEqual(read_bytes(os.path.join(a, name)), read_bytes(os.path.join(b, name)))
        ma, mb = jload(os.path.join(a, "manifest.json")), jload(os.path.join(b, "manifest.json"))
        self.assertNotIn("probe", ma)
        for m in (ma, mb):
            for k in ("seconds", "argv", "input"):
                m.pop(k)
            m["outputs"] = [{k: v for k, v in o.items()} for o in m["outputs"]]
        self.assertEqual(ma["outputs"], [dict(o) for o in mb["outputs"]])
        self.assertEqual(ma["counts"], mb["counts"])
        self.assertEqual(sorted(ma), sorted(mb))

    def test_the_base_extractions_of_the_study_are_the_default_ones(self):
        for d in F.DAYS:
            self.assertNotIn("probe", jload(os.path.join(STUDY.snap[d], "manifest.json")))

    def test_the_command_line_runs_as_a_script_and_the_import_is_inert(self):
        script = os.path.join(REPO, "ml", "cic_windows.py")
        r = subprocess.run([sys.executable, script, "extract-size", "--help"],
                           capture_output=True, text=True, cwd=self.tmp)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("size0.9", r.stdout)
        r = subprocess.run([sys.executable, "-c",
                            "import sys; sys.path.insert(0, %r); import cic_windows"
                            % os.path.join(REPO, "ml")], capture_output=True, text=True,
                           cwd=self.tmp)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))
        self.assertEqual(os.listdir(self.tmp), [])


# --------------------------------------------------------------------------------------------
# the fit on the result
# --------------------------------------------------------------------------------------------

class FitOnTheResultTest(Tmp):
    def test_the_fit_runs_on_the_commands_output_and_matches_the_fit_on_the_in_memory_inputs(self):
        from sklearn.ensemble import HistGradientBoostingClassifier
        import cic_readings as R
        quick = lambda seed: HistGradientBoostingClassifier(max_iter=5, random_state=seed)
        ref_w, ref_p = os.path.join(self.tmp, "ref", "w"), os.path.join(self.tmp, "ref", "p")
        for day in F.DAYS:
            ws, probes = STUDY.expected[day]
            ws.save(os.path.join(ref_w, day))
            for setting, x in probes.items():
                F.save_probe(ref_p, day, setting, x)
        outs = []
        for name, w, p in (("mine", STUDY.windows, STUDY.probes), ("ref", ref_w, ref_p)):
            out = self.path("fit_" + name)
            with mock.patch.object(F, "new_hgb", quick), \
                    mock.patch("tempfile.tempdir", self.tmp):
                rc = F.main(["--windows", w, "--probes", p, "--out", out, "--threads", "1",
                             "--min-free-gib", "0", "--test-epochs", "1"])
            self.assertEqual(rc, 0, name)
            self.assertEqual(R.main(["--fit", out]), 0)
            outs.append(out)
        summary = jload(os.path.join(outs[0], "summary.json"))
        self.assertEqual((summary["status"], summary["gate_stop"], summary["k"]),
                         ("complete", None, 5))
        self.assertTrue(summary["test_scored"])
        for name in ("summary.json", "fits.json", "probes.json", "groups.json", "measures.json",
                     "readings.json", "variant_choice.json", "day_check.json"):
            self.assertEqual(read_bytes(os.path.join(outs[0], name)),
                             read_bytes(os.path.join(outs[1], name)), name)


if __name__ == "__main__":
    unittest.main()
