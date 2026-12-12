"""The readings of the CIC-IDS2017 GRU study (ml/cic_readings.py): each reading and each further
outcome on small synthetic fit outputs, the 10-point margin and the benign condition, medians
over seeds, the chosen variant only, and a deterministic file. Offline."""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "ml"))

import cic_readings as R

TOOLS = ["Hulk", "LOIC", "slowloris"]
METHODS = ("gru", "gru_shuffled", "hgb", "lr", "rate")


def rows(shares, hosts=None, variant="A", seeds=(0, 1, 2, 3, 4), no_op=()):
    """Measure rows. shares: {tool: {method: share (fraction) or list per seed}};
    hosts: same for hosts flagged (default 0)."""
    out = []
    for fold, tool in enumerate(TOOLS):
        for method in METHODS:
            sh = shares[tool][method]
            ho = (hosts or {}).get(tool, {}).get(method, 0)
            for i, seed in enumerate(seeds):
                out.append({"variant": variant, "fold": fold, "seed": seed, "method": method,
                            "tool": tool, "share": sh[i] if isinstance(sh, list) else sh,
                            "hosts_flagged": ho[i] if isinstance(ho, list) else ho,
                            "no_operating_point": (method, tool) in no_op})
    return out


def flat(gru, shuffled, hgb, lr, rate):
    return {t: {"gru": gru, "gru_shuffled": shuffled, "hgb": hgb, "lr": lr, "rate": rate}
            for t in TOOLS}


def summary(variant="A", status="complete", **kw):
    s = {"status": status, "chosen_variant": variant, "tools": TOOLS}
    s.update(kw)
    return s


class ReadingTest(unittest.TestCase):
    def outcome(self, shares, hosts=None, **kw):
        return R.compute(summary(), rows(shares, hosts, **kw))

    def test_sensor_layer_inputs_suffice_on_one_tool(self):
        sh = flat(0.0, 0.0, 0.0, 0.0, 0.0)
        sh["Hulk"] = {"gru": 0.8, "gru_shuffled": 0.8, "hgb": 0.6, "lr": 0.0, "rate": 0.5}
        res = self.outcome(sh)
        self.assertTrue(res["readings"]["sensor_layer_inputs_suffice"])
        self.assertFalse(res["readings"]["method_limited"])
        self.assertEqual(res["outcomes"], ["sensor-layer inputs suffice"])

    def test_the_margin_is_ten_points_inclusive_and_exact(self):
        # 30 vs 20 points: 0.3 - 0.2 is 0.0999... in floating point and must still count
        sh = flat(0.0, 0.0, 0.0, 0.0, 0.0)
        sh["Hulk"] = {"gru": 0.3, "gru_shuffled": 0.3, "hgb": 0.2, "lr": 0.0, "rate": 0.2}
        self.assertTrue(self.outcome(sh)["readings"]["sensor_layer_inputs_suffice"])
        sh["Hulk"] = {"gru": 0.299, "gru_shuffled": 0.299, "hgb": 0.2, "lr": 0.0, "rate": 0.2}
        res = self.outcome(sh)
        self.assertFalse(res["readings"]["sensor_layer_inputs_suffice"])
        self.assertTrue(res["readings"]["method_limited"])

    def test_it_must_beat_both_not_one(self):
        sh = flat(0.0, 0.0, 0.0, 0.0, 0.0)
        sh["LOIC"] = {"gru": 0.9, "gru_shuffled": 0.9, "hgb": 0.1, "lr": 0.0, "rate": 0.85}
        res = self.outcome(sh)
        self.assertFalse(res["readings"]["sensor_layer_inputs_suffice"])
        self.assertTrue(res["readings"]["method_limited"])     # only 5 points above the better one
        self.assertEqual(res["outcomes"], ["method limited"])

    def test_benign_hosts_flagged_condition(self):
        sh = flat(0.0, 0.0, 0.0, 0.0, 0.0)
        sh["Hulk"] = {"gru": 0.8, "gru_shuffled": 0.8, "hgb": 0.2, "lr": 0.0, "rate": 0.2}
        more_than_hgb = {"Hulk": {"gru": 2, "hgb": 1, "rate": 5}}
        res = self.outcome(sh, more_than_hgb)
        self.assertFalse(res["readings"]["sensor_layer_inputs_suffice"])
        self.assertFalse(res["readings"]["method_limited"])      # it did exceed the better one
        self.assertEqual(res["outcomes"], ["no reading applies"])
        equal = {"Hulk": {"gru": 1, "hgb": 1, "rate": 1}}
        self.assertTrue(self.outcome(sh, equal)["readings"]["sensor_layer_inputs_suffice"])

    def test_medians_over_seeds(self):
        sh = flat(0.0, 0.0, 0.0, 0.0, 0.0)
        # the GRU beats HGB by 50 points on two of five seeds only: the median seed does not
        sh["Hulk"] = {"gru": [0.9, 0.9, 0.1, 0.1, 0.1], "gru_shuffled": 0.0,
                      "hgb": 0.4, "lr": 0.0, "rate": 0.0}
        res = self.outcome(sh)
        self.assertEqual(res["per_tool"]["Hulk"]["gru"]["share_points"], 10.0)
        self.assertFalse(res["readings"]["sensor_layer_inputs_suffice"])
        sh["Hulk"]["gru"] = [0.9, 0.9, 0.9, 0.1, 0.1]
        self.assertTrue(self.outcome(sh)["readings"]["sensor_layer_inputs_suffice"])

    def test_median_of_hosts_flagged(self):
        sh = flat(0.0, 0.0, 0.0, 0.0, 0.0)
        sh["Hulk"] = {"gru": 0.9, "gru_shuffled": 0.0, "hgb": 0.1, "lr": 0.0, "rate": 0.1}
        hosts = {"Hulk": {"gru": [0, 0, 0, 9, 9], "hgb": [0, 0, 0, 0, 0], "rate": 0}}
        self.assertTrue(self.outcome(sh, hosts)["readings"]["sensor_layer_inputs_suffice"])
        hosts = {"Hulk": {"gru": [0, 0, 1, 9, 9], "hgb": 0, "rate": 0}}
        self.assertFalse(self.outcome(sh, hosts)["readings"]["sensor_layer_inputs_suffice"])

    def test_method_limited_needs_every_tool(self):
        sh = flat(0.5, 0.5, 0.5, 0.0, 0.5)
        res = self.outcome(sh)
        self.assertTrue(res["readings"]["method_limited"])
        self.assertEqual(res["outcomes"], ["method limited"])
        sh["slowloris"] = {"gru": 0.7, "gru_shuffled": 0.7, "hgb": 0.5, "lr": 0.0, "rate": 0.5}
        res = self.outcome(sh, {"slowloris": {"gru": 3, "hgb": 0, "rate": 0}})
        self.assertFalse(res["readings"]["method_limited"])
        self.assertNotIn("method limited", res["outcomes"])

    def test_sequence_helps_and_readings_can_hold_together(self):
        sh = flat(0.5, 0.5, 0.5, 0.0, 0.5)
        sh["LOIC"] = {"gru": 0.9, "gru_shuffled": 0.5, "hgb": 0.5, "lr": 0.0, "rate": 0.5}
        res = self.outcome(sh)
        self.assertTrue(res["readings"]["sequence_helps"])
        self.assertTrue(res["readings"]["sensor_layer_inputs_suffice"])
        self.assertEqual(res["outcomes"], ["sensor-layer inputs suffice", "sequence helps"])
        sh = flat(0.5, 0.5, 0.5, 0.0, 0.5)
        sh["LOIC"] = {"gru": 0.5, "gru_shuffled": 0.39, "hgb": 0.5, "lr": 0.0, "rate": 0.5}
        res = self.outcome(sh)
        self.assertEqual(res["outcomes"], ["method limited", "sequence helps"])

    def test_no_reading_applies(self):
        sh = flat(0.5, 0.5, 0.5, 0.0, 0.5)
        sh["LOIC"] = {"gru": 0.7, "gru_shuffled": 0.7, "hgb": 0.5, "lr": 0.0, "rate": 0.5}
        # the GRU beats the better control by 20 points but flags more benign hosts: not
        # sufficient, not limited, no help from the sequence
        res = self.outcome(sh, {"LOIC": {"gru": 4, "hgb": 0, "rate": 0}})
        self.assertEqual(res["outcomes"], ["no reading applies"])

    def test_lr_and_shuffled_are_not_part_of_the_first_two_readings(self):
        sh = flat(0.5, 0.9, 0.5, 0.9, 0.5)
        res = self.outcome(sh)
        self.assertEqual(res["outcomes"], ["method limited"])

    def test_only_the_chosen_variant_is_read(self):
        sh_a = flat(0.9, 0.0, 0.0, 0.0, 0.0)
        sh_b = flat(0.0, 0.0, 0.5, 0.0, 0.5)
        mixed = rows(sh_a, variant="A") + rows(sh_b, variant="B")
        self.assertTrue(R.compute(summary("A"), mixed)["readings"]["sensor_layer_inputs_suffice"])
        self.assertTrue(R.compute(summary("B"), mixed)["readings"]["method_limited"])

    def test_no_operating_point_outcome_and_zero_shares(self):
        all_no_op = {(m, t) for m in METHODS for t in TOOLS}
        sh = flat(0.0, 0.0, 0.0, 0.0, 0.0)
        res = self.outcome(sh, no_op=all_no_op)
        self.assertNotIn("no operating point", res["outcomes"])    # a study-level outcome only
        self.assertEqual(res["gru_fits"], {"total": 15, "without_operating_point": 15})
        res = self.outcome(sh, no_op={("gru", "Hulk")})
        self.assertNotIn("no operating point", res["outcomes"])
        self.assertEqual(res["per_tool"]["Hulk"]["gru"]["fits_without_operating_point"], 5)
        self.assertEqual(res["per_tool"]["Hulk"]["gru"]["share_points"], 0.0)

    def test_no_operating_point_in_any_fit_of_either_variant(self):
        res = R.compute(summary(None, no_operating_point=True), [])
        self.assertEqual(res["outcomes"], ["no operating point"])
        self.assertFalse(res["test_scored"])
        self.assertIsNone(res["readings"])

    def test_the_gate_outcome_when_some_fits_had_a_point(self):
        res = R.compute(summary(None, no_operating_point=False), [])
        self.assertEqual(res["outcomes"], ["no variant passes the invariance gate"])

    def test_no_variant_passes_the_gate(self):
        res = R.compute(summary(None), [])
        self.assertEqual(res["outcomes"], ["no variant passes the invariance gate"])
        self.assertFalse(res["test_scored"])
        self.assertIsNone(res["readings"])

    def test_stopped_at_a_gate(self):
        res = R.compute({"status": "stopped_at_gate", "gate_stop": {"gate": "G2", "reason": "x"},
                         "chosen_variant": None}, [])
        self.assertEqual(res["outcomes"], ["stopped at gate G2"])
        self.assertIsNone(res["readings"])

    def test_an_incomplete_fit_is_refused(self):
        with self.assertRaises(ValueError):
            R.compute({"status": "stopped_free_space"}, [])
        with self.assertRaises(ValueError):
            R.compute({"status": "error"}, [])

    def test_a_missing_method_is_refused(self):
        r = [x for x in rows(flat(0.5, 0.5, 0.5, 0.5, 0.5)) if x["method"] != "rate"]
        with self.assertRaises(ValueError):
            R.compute(summary(), r)

    def test_the_two_exclusive_readings_never_hold_together(self):
        import itertools
        vals = (0.0, 0.05, 0.1, 0.3)
        for g, h, r in itertools.product(vals, repeat=3):
            res = self.outcome(flat(g, 0.0, h, 0.0, r))
            rd = res["readings"]
            self.assertFalse(rd["sensor_layer_inputs_suffice"] and rd["method_limited"])


class NearMarginTest(unittest.TestCase):
    def table(self, gru, hgb=0.0, rate=0.0, shuffled=0.0):
        sh = flat(0.0, 0.0, 0.0, 0.0, 0.0)
        sh["Hulk"] = {"gru": gru, "gru_shuffled": shuffled, "hgb": hgb, "lr": 0.0, "rate": rate}
        return R.compute(summary(), rows(sh))

    def test_the_per_seed_differences_their_median_and_range(self):
        res = self.table([0.5, 0.6, 0.7, 0.8, 0.9], hgb=[0.4, 0.4, 0.4, 0.5, 0.4], rate=0.3,
                         shuffled=[0.5, 0.5, 0.5, 0.5, 0.5])
        d = res["differences"]["Hulk"]
        h = d["gru_vs_hgb"]
        self.assertEqual(h["per_seed_points"], {"0": 10.0, "1": 20.0, "2": 30.0, "3": 30.0, "4": 50.0})
        self.assertEqual((h["median_of_seed_differences_points"], h["min_points"], h["max_points"]),
                         (30.0, 10.0, 50.0))
        self.assertEqual(h["difference_of_medians_points"], 30.0)
        r = d["gru_vs_rate"]                                 # the rate rule has no seed: GRU(seed) - rule
        self.assertEqual(r["per_seed_points"], {"0": 20.0, "1": 30.0, "2": 40.0, "3": 50.0, "4": 60.0})
        self.assertEqual(d["gru_vs_gru_shuffled"]["per_seed_points"]["0"], 0.0)
        self.assertEqual(d["gru_vs_better_of_rate_and_hgb"]["per_seed_points"]["3"], 30.0)
        self.assertEqual(sorted(d), ["gru_vs_better_of_rate_and_hgb", "gru_vs_gru_shuffled",
                                     "gru_vs_hgb", "gru_vs_rate"])
        self.assertEqual(sorted(res["differences"]), sorted(TOOLS))

    def test_the_mark_follows_the_difference_of_medians_not_the_per_seed_differences(self):
        # GRU 10..50 against HGB 50, 10, 20, 30, 40: per seed -40, 10, 10, 10, 10 (median 10,
        # inside the band), but the medians are 30 and 30, a difference of 0: no mark
        res = self.table([0.1, 0.2, 0.3, 0.4, 0.5], hgb=[0.5, 0.1, 0.2, 0.3, 0.4])
        h = res["differences"]["Hulk"]["gru_vs_hgb"]
        self.assertEqual(h["median_of_seed_differences_points"], 10.0)
        self.assertEqual((h["min_points"], h["max_points"]), (-40.0, 10.0))
        self.assertEqual(h["difference_of_medians_points"], 0.0)
        self.assertFalse(h["near_margin"])
        self.assertNotIn("difference_of_medians_near_margin", h)
        # the difference of medians is 10 (GRU 50, HGB 40): marked
        res = self.table([0.5, 0.5, 0.5, 0.0, 0.0], hgb=[0.4, 0.4, 0.0, 0.5, 0.5])
        h = res["differences"]["Hulk"]["gru_vs_hgb"]
        self.assertEqual(h["difference_of_medians_points"], 10.0)
        self.assertTrue(h["near_margin"])

    def test_the_better_of_the_two_is_the_larger_median_not_the_per_seed_maximum(self):
        res = self.table([0.5] * 5, rate=[0.9, 0.9, 0.0, 0.0, 0.0], hgb=[0.0, 0.0, 0.9, 0.9, 0.0])
        b = res["differences"]["Hulk"]["gru_vs_better_of_rate_and_hgb"]
        self.assertEqual(b["difference_of_medians_points"], 50.0)        # medians 0 and 0
        self.assertEqual(b["median_of_seed_differences_points"], -40.0)  # per-seed maxima 90 90 90 90 0
        self.assertFalse(b["near_margin"])

    def test_the_marks_on_both_sides_of_eight_and_twelve(self):
        for diff, near in ((7.9, False), (8.0, True), (9.99, True), (10.0, True), (11.9, True),
                           (12.0, False), (12.1, False), (30.0, False), (0.0, False), (-9.0, False)):
            res = self.table(0.3 + diff / 100.0, hgb=0.3, rate=0.3, shuffled=0.3)
            for name in ("gru_vs_hgb", "gru_vs_rate", "gru_vs_gru_shuffled",
                         "gru_vs_better_of_rate_and_hgb"):
                self.assertEqual(res["differences"]["Hulk"][name]["near_margin"], near, (diff, name))

    def test_marks_never_change_a_reading(self):
        # 10 points: near the margin and the reading holds; 9.9 points: near and it does not
        res = self.table(0.4, hgb=0.3, rate=0.3, shuffled=0.4)
        self.assertTrue(res["differences"]["Hulk"]["gru_vs_hgb"]["near_margin"])
        self.assertTrue(res["readings"]["sensor_layer_inputs_suffice"])
        self.assertEqual(res["outcomes"], ["sensor-layer inputs suffice"])
        res = self.table(0.399, hgb=0.3, rate=0.3, shuffled=0.399)
        self.assertTrue(res["differences"]["Hulk"]["gru_vs_hgb"]["near_margin"])
        self.assertFalse(res["readings"]["sensor_layer_inputs_suffice"])
        self.assertTrue(res["readings"]["method_limited"])
        # 12 points: holds, no mark
        res = self.table(0.42, hgb=0.3, rate=0.3, shuffled=0.42)
        self.assertFalse(res["differences"]["Hulk"]["gru_vs_hgb"]["near_margin"])
        self.assertTrue(res["readings"]["sensor_layer_inputs_suffice"])
        # the readings are a function of the table alone
        rows_ = rows(flat(0.0, 0.0, 0.0, 0.0, 0.0))
        for r in rows_:
            r["share"] = 0.1 if r["method"] == "gru" and r["tool"] == "Hulk" else 0.0
        a = R.compute(summary(), rows_)
        self.assertTrue(a["differences"]["Hulk"]["gru_vs_hgb"]["near_margin"])
        table = R.per_tool_table(rows_, TOOLS)
        self.assertEqual(a["readings"], R.readings_of(table)[0])

    def test_no_differences_when_the_test_is_not_scored(self):
        self.assertNotIn("differences", R.compute(summary(None), []))

    def test_seeds_must_match(self):
        r = rows(flat(0.5, 0.5, 0.5, 0.5, 0.5))
        r = [x for x in r if not (x["method"] == "hgb" and x["seed"] == 4 and x["tool"] == "Hulk")]
        with self.assertRaises(ValueError):
            R.compute(summary(), r)


class CommandLineTest(unittest.TestCase):
    def write(self, d, summ, meas):
        with open(os.path.join(d, "summary.json"), "w") as fh:
            json.dump(summ, fh)
        with open(os.path.join(d, "measures.json"), "w") as fh:
            json.dump(meas, fh)

    def test_writes_readings_json_deterministically(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(d, summary(), rows(flat(0.5, 0.5, 0.5, 0.0, 0.5)))
            self.assertEqual(R.main(["--fit", d]), 0)
            with open(os.path.join(d, "readings.json"), "rb") as fh:
                first = fh.read()
            os.remove(os.path.join(d, "readings.json"))
            self.assertEqual(R.main(["--fit", d]), 0)
            with open(os.path.join(d, "readings.json"), "rb") as fh:
                self.assertEqual(fh.read(), first)
            res = json.loads(first)
            self.assertEqual(set(res["inputs_sha256"]), {"summary.json", "measures.json"})
            self.assertNotIn(d.encode(), first)                   # no path in the record

    def test_missing_input_exit_one(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(R.main(["--fit", d]), 1)


if __name__ == "__main__":
    unittest.main()
