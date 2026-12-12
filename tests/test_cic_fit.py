"""The fits, controls, probes, day check and bootstrap of the CIC-IDS2017 GRU study
(ml/cic_fit.py): each rule on small synthetic inputs, and an end-to-end dry run (synthetic
captures, five tools, thirteen benign hosts, three days) through the fit to readings.json,
which must be reproducible byte for byte. Offline, no root; the dry run trains with a few
epochs through a test-only option."""
import json
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "ml"))

import cic_fit_fixtures as T
import cic_pcap as P
import cic_extract as E
import cic_fit as F
import cic_readings as R

S = P.SECOND


def read_text(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class StubES:
    """A validation set whose measures are looked up from the candidate's over series."""

    def __init__(self, table):
        self.table = table

    def measure(self, over):
        return self.table[tuple(int(x) for x in over)]


def meas(pairs_flagged, hosts_flagged=0, benign_over=0, pairs=10):
    return {"pairs": pairs, "pairs_flagged": pairs_flagged, "share": pairs_flagged / pairs,
            "hosts_flagged": hosts_flagged, "benign_over": benign_over}


def cand(key, over, **desc):
    return (key, desc, np.array(over, dtype=bool))


class DealingAndFoldsTest(unittest.TestCase):
    def test_dealing_order_and_exclusion(self):
        counts = {50: 5, 20: 9, 30: 5, 10: 1, 40: 0}
        # sorted: 20 (9), 30 (5), 50 (5), 10 (1); host 40 has none and is in no group
        self.assertEqual(F.deal_groups(counts, 2), {20: 0, 30: 1, 50: 0, 10: 1})
        self.assertEqual(F.deal_groups(counts, 3), {20: 0, 30: 1, 50: 2, 10: 0})

    def test_plan_on_a_corpus(self):
        corpus, plan = T.mini_corpus()
        self.assertEqual(plan.tools, ["Hulk", "LOIC", "slowloris"])      # code point order
        self.assertEqual(plan.k, 3)
        self.assertNotIn(900, plan.host_group)                           # Monday only
        self.assertNotIn(99, plan.host_group)                            # dropped windows only
        self.assertEqual(sorted(h for g in plan.group_hosts for h in g), list(range(101, 113)))
        self.assertEqual([len(g) for g in plan.group_hosts], [4, 4, 4])
        counts = {h: 8 for h in range(101, 113)}
        self.assertEqual(plan.host_group, F.deal_groups(counts, 3))
        # the groups of corpus rows follow the host groups; Monday-only hosts have none
        self.assertTrue((corpus.group[corpus.src_ip == 900] == -1).all())
        self.assertEqual(int(corpus.group[corpus.src_ip == 105][0]), plan.host_group[105])

    def test_rotation_and_every_host_tested_once(self):
        _corpus, plan = T.mini_corpus()
        for i, f in enumerate(plan.folds):
            self.assertEqual((f["fold"], f["test_tool"], f["test_group"]), (i, i, i))
            self.assertEqual((f["val_tool"], f["val_group"]), ((i + 1) % 3, (i + 1) % 3))
            self.assertEqual(f["train_tools"], [t for t in range(3) if t not in (i, (i + 1) % 3)])
            self.assertEqual(f["train_groups"], f["train_tools"])
        tested = sorted(h for f in plan.folds for h in plan.group_hosts[f["test_group"]])
        self.assertEqual(tested, sorted(plan.host_group))
        self.assertEqual(sorted(f["test_tool"] for f in plan.folds), [0, 1, 2])

    def test_five_tools_rotate_with_three_training_groups(self):
        with tempfile.TemporaryDirectory() as d:
            wroot, _p = T.build_study(d)
            corpus = F.Corpus.load(wroot)
            plan = F.Plan(corpus)
        self.assertEqual(plan.tools, T.TOOLS)
        f = plan.folds[4]
        self.assertEqual((f["test_tool"], f["val_tool"]), (4, 0))
        self.assertEqual(f["train_tools"], [1, 2, 3])
        self.assertEqual(f["train_groups"], [1, 2, 3])

    def test_fewer_than_three_tools_stops_at_g1(self):
        sets = T.mini_sets(tools=("Hulk", "LOIC"), friday_tool="LOIC")
        with self.assertRaises(F.GateStop) as cm:
            F.Plan(F.Corpus(list(sets.values())))
        self.assertEqual(cm.exception.gate, "G1")

    def test_too_few_benign_hosts_stops_at_g2(self):
        with self.assertRaises(F.GateStop) as cm:
            F.Plan(F.Corpus(list(T.mini_sets(n_hosts=9).values())))
        self.assertEqual(cm.exception.gate, "G2")
        F.Plan(F.Corpus(list(T.mini_sets(n_hosts=10).values())))        # exactly max(10, 2k)


class TrainingSetTest(unittest.TestCase):
    def setUp(self):
        self.corpus, self.plan = T.mini_corpus()
        self.fold = self.plan.folds[0]
        self.es = (F.EvalSet(self.corpus, self.plan, self.fold["val_group"], self.fold["val_tool"]),
                   F.EvalSet(self.corpus, self.plan, self.fold["test_group"], self.fold["test_tool"]))

    def train_rows(self, monday=False):
        c, f = self.corpus, self.fold
        att = (c.kind == F.KIND_ATTACK) & np.isin(c.tool, f["train_tools"])
        ben = (c.kind == F.KIND_BENIGN) & np.isin(c.group, f["train_groups"]) & \
            ((c.day > 0) | monday)
        return np.flatnonzero(att | ben)

    def eval_x(self, i, n=0):
        es = self.es[i]
        return self.corpus.X[es.rows[es.labelled][n]].copy()

    def test_the_training_candidates(self):
        rows, y, counts = F.prepare_training(self.corpus, self.plan, self.fold,
                                             F.VARIANT_COLS["A"], False, self.es)
        self.assertEqual(counts["candidates"], len(self.train_rows()))
        self.assertEqual(counts["candidates_attack"], 4)          # one training tool, 4 windows
        self.assertEqual(counts["removed_identical_to_validation_or_test"], 0)
        self.assertEqual(counts["removed_both_labels"], 0)
        self.assertEqual(counts["removed_by_cap"], 0)
        self.assertEqual(counts["kept"], counts["candidates"])
        self.assertFalse(self.corpus.day[rows].min() == 0)         # no Monday rows

    def test_monday_is_added_only_when_asked(self):
        _r, _y, off = F.prepare_training(self.corpus, self.plan, self.fold, F.VARIANT_COLS["A"],
                                         False, self.es)
        _r, _y, on = F.prepare_training(self.corpus, self.plan, self.fold, F.VARIANT_COLS["A"],
                                        True, self.es)
        monday_hosts = [h for h in self.plan.group_hosts[2]]
        self.assertEqual(on["candidates"] - off["candidates"], 4 * len(monday_hosts))
        self.assertTrue(on["monday_included"] and not off["monday_included"])

    def test_removals_come_before_the_cap(self):
        c = self.corpus
        tr = self.train_rows()
        host = self.plan.group_hosts[2][0]
        mine = [r for r in tr if c.src_ip[r] == host and c.day[r] == F.WEDNESDAY]
        self.assertEqual(len(mine), 4)
        c.X[mine[0]] = self.eval_x(0, 0)                  # identical to a validation sequence
        c.X[mine[1]] = self.eval_x(1, 0)                  # identical to a test sequence
        att = [r for r in tr if c.kind[r] == F.KIND_ATTACK][0]
        other = [r for r in tr if c.kind[r] == F.KIND_BENIGN and c.src_ip[r] != host
                 and c.day[r] == F.FRIDAY][0]
        c.X[att] = c.X[other]                             # one sequence with both labels
        with mock.patch.object(F, "CAP", 3):
            rows, y, counts = F.prepare_training(c, self.plan, self.fold, F.VARIANT_COLS["A"],
                                                 False, self.es)
        self.assertEqual(counts["removed_identical_to_validation_or_test"], 2)
        self.assertEqual(counts["removed_both_labels"], 2)
        # nine training groups (4 hosts x 2 days, one attack source and episode) of 4 windows;
        # three fell to 2 or 3 windows by the removals and are not capped; the other six lose one
        # each. Capping first would have cut the first of them to 3 before its duplicates went.
        self.assertEqual(counts["removed_by_cap"], 6)
        self.assertEqual(counts["kept"], counts["candidates"] - 2 - 2 - 6)
        self.assertEqual(len(rows), counts["kept"])
        self.assertEqual(int(y.sum()), counts["kept_attack"])
        self.assertEqual(counts["kept_attack"], 3)             # 4 minus the one with both labels

    def test_identity_is_the_variants_raw_float32_bytes(self):
        c = self.corpus
        x = self.eval_x(0, 0)
        a = x.copy()
        a[:, 7] += 1                       # position 8 differs: variant A tells them apart, B not
        b = x.copy()
        b[:, 0] += 1                       # position 1 is in neither variant
        ids = lambda arr, cols: F.row_ids(np.stack([arr]), cols)
        self.assertNotEqual(ids(a, F.VARIANT_COLS["A"])[0], ids(x, F.VARIANT_COLS["A"])[0])
        self.assertEqual(ids(a, F.VARIANT_COLS["B"])[0], ids(x, F.VARIANT_COLS["B"])[0])
        self.assertEqual(ids(b, F.VARIANT_COLS["A"])[0], ids(x, F.VARIANT_COLS["A"])[0])
        tr = self.train_rows()
        r = [r for r in tr if c.kind[r] == F.KIND_BENIGN][0]
        c.X[r] = a
        _r, _y, ca = F.prepare_training(c, self.plan, self.fold, F.VARIANT_COLS["A"], False, self.es)
        _r, _y, cb = F.prepare_training(c, self.plan, self.fold, F.VARIANT_COLS["B"], False, self.es)
        self.assertEqual(ca["removed_identical_to_validation_or_test"], 0)
        self.assertEqual(cb["removed_identical_to_validation_or_test"], 1)

    def test_duplicates_inside_validation_or_test_are_kept(self):
        c = self.corpus
        es = self.es[1]
        r1, r2 = es.rows[es.labelled][:2]
        c.X[r2] = c.X[r1]                                   # two identical test sequences
        before = len(es.rows[es.labelled])
        tr = [r for r in self.train_rows() if c.kind[r] == F.KIND_BENIGN][0]
        c.X[tr] = c.X[r1]
        _rows, _y, counts = F.prepare_training(c, self.plan, self.fold, F.VARIANT_COLS["A"],
                                               False, self.es)
        self.assertEqual(counts["removed_identical_to_validation_or_test"], 1)
        self.assertEqual(len(es.rows[es.labelled]), before)     # nothing is removed from the test set

    def test_the_cap_is_uniform_with_a_fresh_generator_per_group_in_time_order(self):
        rows = np.arange(12)
        keys = np.array([[0]] * 5 + [[1]] * 7)
        keep, capped = F.apply_cap(rows, keys, cap=3)
        self.assertEqual(capped, 2 + 4)
        want = np.concatenate([np.sort(np.random.default_rng(0).choice(5, 3, replace=False)),
                               5 + np.sort(np.random.default_rng(0).choice(7, 3, replace=False))])
        self.assertEqual(np.flatnonzero(keep).tolist(), want.tolist())
        keep, capped = F.apply_cap(rows, keys, cap=7)
        self.assertEqual((int(keep.sum()), capped), (12, 0))
        self.assertEqual(F.CAP, 5000)

    def test_the_scaler_reads_all_fifteen_rows_of_every_sequence(self):
        X = np.random.default_rng(3).random((20, 15, 5)).astype(np.float32) * 100
        sc = F.Scaler(X)
        flat = X.reshape(-1, 5).astype(np.float64)
        np.testing.assert_allclose(sc.mean, flat.mean(axis=0))
        np.testing.assert_allclose(sc.scale, flat.std(axis=0))
        self.assertEqual(sc.apply(X).dtype, np.float32)


class ConsecutiveRuleTest(unittest.TestCase):
    def test_run_counts_equal_the_extractors_rule_on_random_streams(self):
        rng = np.random.default_rng(5)
        for _ in range(30):
            n = int(rng.integers(1, 60))
            scores = rng.random(n)
            epochs = np.sort(rng.integers(0, 3, n))
            theta = float(rng.choice(F.THETAS))
            over = scores > theta
            start = np.ones(n, bool)
            start[1:] = epochs[1:] != epochs[:-1]
            segpos = np.maximum.accumulate(np.where(start, np.arange(n), 0))
            self.assertEqual(F.run_counts(over, segpos).tolist(),
                             E.consecutive_counts(scores, theta, epochs.tolist()))
        self.assertEqual(F.run_counts(np.zeros(0, bool), np.zeros(0, int)).tolist(), [])

    def test_a_score_equal_to_theta_resets(self):
        over = np.array([0.95, 0.96, 0.96, 0.96]) > 0.95
        self.assertEqual(F.run_counts(over, np.zeros(4, int)).tolist(), [0, 1, 2, 3])

    def stream(self, attacker=None, host_kinds=None, extra=None):
        corpus, plan = T.mini_corpus(attacker=attacker, host_kinds=host_kinds, extra=extra)
        return corpus, plan

    def test_dropped_windows_feed_the_count_attack_side(self):
        A, D = F.KIND_ATTACK, F.KIND_DROPPED
        spec = [(100, A, 0), (101, A, 0), (102, D, -1), (103, A, 0), (104, A, 0), (105, A, 0)]
        corpus, plan = self.stream(attacker={"wednesday": spec})
        es = F.EvalSet(corpus, plan, 0, 0)                        # tool 0 = Hulk
        att = corpus.src_ip[es.rows] == 1000
        self.assertEqual(int(att.sum()), 6)
        m = es.measure(att.copy())
        self.assertEqual((m["pairs"], m["pairs_flagged"]), (5, 3))      # polls 103, 104, 105
        self.assertEqual(m["episodes"][0]["first_flag_s"], 3.0)
        self.assertTrue(m["episodes"][0]["caught"])
        over = att.copy()
        over[np.flatnonzero(att)[2]] = False                      # the dropped window scores low
        m = es.measure(over)
        self.assertEqual(m["pairs_flagged"], 1)                   # 1, 2, reset, 1, 2, 3
        self.assertEqual(m["episodes"][0]["first_flag_s"], 5.0)

    def test_a_poll_is_flagged_when_any_score_in_it_reaches_three(self):
        A = F.KIND_ATTACK
        spec = [(100, A, 0), (101, A, 0), (101, A, 0), (102, A, 0)]
        corpus, plan = self.stream(attacker={"wednesday": spec})
        es = F.EvalSet(corpus, plan, 0, 0)
        att = corpus.src_ip[es.rows] == 1000
        m = es.measure(att)
        self.assertEqual((m["pairs"], m["pairs_flagged"]), (3, 2))      # polls 101 and 102

    def test_dropped_windows_feed_the_count_benign_side_and_only_benign_scores_are_measured(self):
        B, D = F.KIND_BENIGN, F.KIND_DROPPED
        corpus, plan = self.stream(host_kinds={("wednesday", 101): [B, B, D, B, B]},
                                   extra={101: 5})
        g = plan.host_group[101]
        es = F.EvalSet(corpus, plan, g, 0)
        host_rows = (corpus.src_ip[es.rows] == 101) & (corpus.day[es.rows] == F.WEDNESDAY)
        self.assertEqual(int(host_rows.sum()), 5)
        hi = list(es.hosts).index(101)
        m = es.measure(host_rows.copy())
        # counts 1, 2, 3 (the dropped window), 4, 5: flagged benign polls are the last two; the
        # dropped window's poll is neither a flagged nor a scored benign poll
        self.assertEqual(int(m["host_flagged_polls"][hi]), 2)
        self.assertEqual(int(m["host_polls"][hi]), 4 + 4)             # Wednesday 4, Friday 4
        self.assertEqual(m["hosts_flagged"], 1)
        self.assertEqual(m["benign_over"], 4)
        over = host_rows.copy()
        over[np.flatnonzero(host_rows)[2]] = False
        m = es.measure(over)
        self.assertEqual(int(m["host_flagged_polls"][hi]), 0)         # 1, 2, reset, 1, 2
        self.assertEqual(m["hosts_flagged"], 0)

    def test_streams_of_different_days_and_sources_do_not_mix(self):
        corpus, plan = self.stream()
        g = plan.host_group[101]
        es = F.EvalSet(corpus, plan, g, 0)
        over = np.zeros(es.n, bool)
        # three high scores per day for host 101: the Wednesday run and the Friday run are two
        # streams, so neither reaches 3 together with the other
        for day in (F.WEDNESDAY, F.FRIDAY):
            idx = np.flatnonzero((corpus.src_ip[es.rows] == 101) & (corpus.day[es.rows] == day))
            over[idx[:2]] = True
        self.assertEqual(es.measure(over)["hosts_flagged"], 0)
        idx = np.flatnonzero((corpus.src_ip[es.rows] == 101) & (corpus.day[es.rows] == F.WEDNESDAY))
        over[idx[:3]] = True
        self.assertEqual(es.measure(over)["hosts_flagged"], 1)


class OperatingPointTest(unittest.TestCase):
    def test_the_budget_is_zero_hosts(self):
        es = StubES({(1, 0): meas(9, hosts_flagged=1), (0, 1): meas(2, hosts_flagged=0)})
        pt, why = F.select_operating_point([cand((0.9,), [1, 0], theta=0.9),
                                            cand((0.5,), [0, 1], theta=0.5)], es)
        self.assertEqual(pt["theta"], 0.5)
        self.assertEqual(pt["val_pairs_flagged"], 2)
        self.assertEqual(F.BUDGET_HOSTS, 0)

    def test_the_objective_is_the_share_of_attack_polls(self):
        es = StubES({(1, 0, 0): meas(3), (0, 1, 0): meas(7), (0, 0, 1): meas(5)})
        pt, _ = F.select_operating_point([cand((1,), [1, 0, 0], theta=1),
                                          cand((2,), [0, 1, 0], theta=2),
                                          cand((3,), [0, 0, 1], theta=3)], es)
        self.assertEqual(pt["theta"], 2)

    def test_ties_go_to_fewer_benign_scores_then_to_the_higher_theta(self):
        es = StubES({(1, 0, 0): meas(5, benign_over=4), (0, 1, 0): meas(5, benign_over=2),
                     (0, 0, 1): meas(5, benign_over=2)})
        cs = [cand((0.6,), [1, 0, 0], theta=0.6), cand((0.7,), [0, 1, 0], theta=0.7),
              cand((0.8,), [0, 0, 1], theta=0.8)]
        pt, _ = F.select_operating_point(cs, es)
        self.assertEqual(pt["theta"], 0.8)
        pt, _ = F.select_operating_point(cs[:2], es)
        self.assertEqual(pt["theta"], 0.7)
        pt, _ = F.select_operating_point([cs[0], cs[1]][::-1], es)       # order does not matter
        self.assertEqual(pt["theta"], 0.7)

    def test_no_operating_point_when_the_budget_is_never_met(self):
        es = StubES({(1,): meas(9, hosts_flagged=1)})
        self.assertEqual(F.select_operating_point([cand((0.5,), [1], theta=0.5)], es),
                         (None, "budget"))

    def test_no_operating_point_when_the_share_is_zero_at_every_admissible_theta(self):
        es = StubES({(1, 0): meas(0), (0, 1): meas(4, hosts_flagged=1)})
        self.assertEqual(F.select_operating_point([cand((0.5,), [1, 0], theta=0.5),
                                                   cand((0.6,), [0, 1], theta=0.6)], es),
                         (None, "zero_share"))
        self.assertEqual(F.select_operating_point([], es), (None, "budget"))

    def test_the_theta_grid(self):
        self.assertEqual(F.THETAS, (0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.98, 0.99, 0.995, 0.999))
        cs = F.theta_candidates(np.array([0.5, 0.95, 0.951]))
        self.assertEqual([c[2].tolist() for c in cs][5], [False, False, True])    # strictly above


class RateRuleTest(unittest.TestCase):
    def test_the_grid_is_the_linear_quantiles_of_the_benign_training_rates(self):
        train = np.arange(101, dtype=float)
        cs = F.rate_candidates(np.array([5.0, 95.0]), train)
        self.assertEqual(len(cs), 20)
        cs_above = [c[1]["c"] for c in cs if c[1]["sign"] == "above"]
        self.assertEqual(cs_above, [10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0, 90.0, 99.0])
        c50 = [c for c in cs if c[1] == {"sign": "above", "c": 50.0}][0]
        self.assertEqual(c50[2].tolist(), [False, True])
        c50b = [c for c in cs if c[1] == {"sign": "below", "c": 50.0}][0]
        self.assertEqual(c50b[2].tolist(), [True, False])
        interp = F.rate_candidates(np.array([0.0]), np.array([0.0, 10.0]))
        self.assertAlmostEqual(interp[0][1]["c"], 1.0)           # linear interpolation

    def test_a_rate_equal_to_c_is_not_flagged_either_way(self):
        rule = {"sign": "above", "c": 5.0}
        self.assertEqual(F.rate_over(np.array([5.0, 6.0, 4.0]), rule).tolist(), [False, True, False])
        rule = {"sign": "below", "c": 5.0}
        self.assertEqual(F.rate_over(np.array([5.0, 6.0, 4.0]), rule).tolist(), [False, False, True])

    def test_both_signs_are_allowed_and_a_low_rate_attack_is_found_below(self):
        benign = np.array([100.0] * 50 + [120.0] * 50)
        rate = np.array([1.0, 1.0, 1.0, 110.0])
        over = [c for c in F.rate_candidates(rate, benign) if c[1] == {"sign": "below", "c": 100.0}]
        self.assertEqual(over[0][2].tolist(), [True, True, True, False])

    def test_ties_stricter_c_then_above(self):
        k = F.rate_rule_key
        self.assertGreater(k("above", 9.0), k("above", 3.0))     # larger c is stricter above
        self.assertGreater(k("below", 3.0), k("below", 9.0))     # smaller c is stricter below
        es = StubES({(1, 0, 0, 0): meas(5, benign_over=1), (0, 1, 0, 0): meas(5, benign_over=1),
                     (0, 0, 1, 0): meas(5, benign_over=1), (0, 0, 0, 1): meas(5, benign_over=1)})
        cs = [cand(k("above", 3.0), [1, 0, 0, 0], sign="above", c=3.0),
              cand(k("above", 9.0), [0, 1, 0, 0], sign="above", c=9.0),
              cand(k("below", 9.0), [0, 0, 1, 0], sign="below", c=9.0),
              cand(k("below", 3.0), [0, 0, 0, 1], sign="below", c=3.0)]
        self.assertEqual(F.select_operating_point(cs, es)[0]["c"], 9.0)
        self.assertEqual(F.select_operating_point(cs, es)[0]["sign"], "above")
        self.assertEqual(F.select_operating_point(cs[2:], es)[0]["c"], 3.0)
        self.assertEqual(F.select_operating_point(cs[2:], es)[0]["sign"], "below")

    def test_fewer_benign_scores_beat_the_strictness(self):
        k = F.rate_rule_key
        es = StubES({(1, 0): meas(5, benign_over=2), (0, 1): meas(5, benign_over=1)})
        cs = [cand(k("above", 9.0), [1, 0], sign="above", c=9.0),
              cand(k("below", 1.0), [0, 1], sign="below", c=1.0)]
        self.assertEqual(F.select_operating_point(cs, es)[0]["sign"], "below")


class ControlsTest(unittest.TestCase):
    def test_summaries_are_mean_std_max_per_feature(self):
        X = np.random.default_rng(1).random((4, 15, 5)).astype(np.float32)
        s = F.summarize(X)
        self.assertEqual(s.shape, (4, 15))
        np.testing.assert_allclose(s[:, :5], X.astype(float).mean(axis=1))
        np.testing.assert_allclose(s[:, 5:10], X.astype(float).std(axis=1))
        np.testing.assert_allclose(s[:, 10:], X.astype(float).max(axis=1))

    def test_the_parameters_are_those_of_the_learning_curve(self):
        h = F.new_hgb(3)
        self.assertEqual((h.max_iter, h.random_state), (200, 3))
        lr = F.new_lr()
        self.assertEqual(lr.steps[1][1].max_iter, 3000)
        self.assertEqual(lr.steps[1][1].class_weight, "balanced")
        src = read_text(os.path.join(REPO, "ml", "learning_curve.py"))
        self.assertIn("HistGradientBoostingClassifier(max_iter=200, random_state=seed)", src)
        self.assertIn('LogisticRegression(max_iter=3000, class_weight="balanced")', src)

    def test_the_shuffled_control_draws_one_permutation_per_sequence_in_order(self):
        perms = F.shuffle_perms(6, 4)
        rng = np.random.default_rng(4)
        for i in range(6):
            self.assertEqual(perms[i].tolist(), rng.permutation(15).tolist())
        self.assertFalse(np.array_equal(F.shuffle_perms(6, 5), perms))
        self.assertEqual(F.shuffle_perms(0, 4).shape, (0, 15))

    def test_the_shuffled_scores_are_those_of_the_permuted_sequences(self):
        import torch
        from GRU_ML_model import GRUDDoSClassifier
        torch.manual_seed(0)
        model = GRUDDoSClassifier(input_size=5, hidden_size=8, num_layers=1).eval()
        X = np.random.default_rng(2).random((7, 15, 5)).astype(np.float32)
        sc = F.Scaler(X)
        perms = F.shuffle_perms(7, 1)
        got = F.score_gru(model, sc, X, perms=perms)
        want = F.score_gru(model, sc, np.stack([X[i][perms[i]] for i in range(7)]))
        np.testing.assert_array_equal(got, want)
        self.assertFalse(np.array_equal(got, F.score_gru(model, sc, X)))


class GruTest(unittest.TestCase):
    def test_the_fit_is_deterministic_per_seed_and_the_seed_matters(self):
        rng = np.random.default_rng(0)
        X = rng.random((200, 15, 5)).astype(np.float32)
        y = (rng.random(200) > 0.7).astype(np.int8)
        m1 = F.fit_gru(X, y, 0, 2, 1)
        m2 = F.fit_gru(X, y, 0, 2, 1)
        m3 = F.fit_gru(X, y, 1, 2, 1)
        for a, b in zip(m1.state_dict().values(), m2.state_dict().values()):
            self.assertTrue((a == b).all())
        self.assertFalse(all((a == b).all() for a, b in zip(m1.state_dict().values(),
                                                            m3.state_dict().values())))
        self.assertFalse(m1.training)

    def test_the_architecture_and_the_input_width(self):
        X = np.zeros((130, 15, 7), np.float32)
        y = np.array([0, 1] * 65, dtype=np.int8)
        m = F.fit_gru(X, y, 0, 1, 1)
        self.assertEqual((m.gru.input_size, m.gru.hidden_size, m.gru.num_layers), (7, 64, 2))
        self.assertEqual((F.BATCH, F.LR, F.EPOCHS), (128, 1e-3, 25))
        m5 = F.fit_gru(X[:, :, :5], y, 0, 1, 1)
        self.assertEqual(m5.gru.input_size, 5)

    def test_the_last_epoch_is_kept(self):
        rng = np.random.default_rng(0)
        X = rng.random((200, 15, 5)).astype(np.float32)
        y = (rng.random(200) > 0.5).astype(np.int8)
        a = F.fit_gru(X, y, 0, 1, 1)
        b = F.fit_gru(X, y, 0, 3, 1)
        self.assertFalse(all((p == q).all() for p, q in zip(a.state_dict().values(),
                                                            b.state_dict().values())))

    def test_the_trainer_script_is_never_imported(self):
        self.assertNotIn("train_testbed_gru", sys.modules)
        src = read_text(os.path.join(REPO, "ml", "cic_fit.py"))
        self.assertNotIn("import train_testbed_gru", src)
        self.assertNotIn("from train_testbed_gru", src)

    def test_the_seeds_and_the_default_epochs(self):
        self.assertEqual(F.SEEDS, (0, 1, 2, 3, 4))
        self.assertEqual(F.parse_args(["--windows", "w", "--probes", "p", "--out", "o"]).test_epochs, 25)
        self.assertEqual(F.parse_args(["--windows", "w", "--probes", "p", "--out", "o"]).threads, 2)
        self.assertEqual(F.parse_args(["--windows", "w", "--probes", "p", "--out", "o"]).min_free_gib,
                         8.0)


class DayCheckTest(unittest.TestCase):
    def test_similar_days_add_monday_to_training(self):
        corpus, plan = T.mini_corpus()
        res = F.day_check(corpus, plan)
        self.assertLessEqual(res["auc"], 0.65)
        self.assertFalse(res["monday_excluded"])
        self.assertTrue(res["monday_added_to_training"])
        self.assertEqual(res["hosts_on_both"], 12)               # host 900 is on Monday only
        self.assertEqual(res["sequences_monday"], 12 * 4)

    def test_a_separable_monday_is_excluded(self):
        corpus, plan = T.mini_corpus(monday_shift=100.0)
        res = F.day_check(corpus, plan)
        self.assertGreater(res["auc"], 0.65)
        self.assertTrue(res["monday_excluded"])
        self.assertFalse(res["monday_added_to_training"])

    def test_the_threshold_is_exclusive(self):
        corpus, plan = T.mini_corpus()
        with mock.patch.object(F, "roc_auc", return_value=0.65):
            self.assertTrue(F.day_check(corpus, plan)["monday_added_to_training"])
        with mock.patch.object(F, "roc_auc", return_value=0.6500001):
            self.assertTrue(F.day_check(corpus, plan)["monday_excluded"])

    def test_it_is_out_of_fold_over_the_groups_and_uses_random_state_zero(self):
        corpus, plan = T.mini_corpus()
        seen = []
        real = F.new_hgb

        def spy(seed):
            seen.append(seed)
            return real(seed)
        with mock.patch.object(F, "new_hgb", spy):
            F.day_check(corpus, plan)
        self.assertEqual(seen, [0, 0, 0])                         # one fit per held-out group

    def test_without_monday_data_it_refuses(self):
        sets = T.mini_sets()
        m = sets["monday"]
        sets["monday"] = T.make_ws("monday", [(1, 0, F.KIND_DROPPED, -1, None)], m.tools, [])
        corpus = F.Corpus(list(sets.values()))
        plan = F.Plan(corpus)
        with self.assertRaises(ValueError):
            F.day_check(corpus, plan)


class VariantAndBootstrapTest(unittest.TestCase):
    def test_variant_choice(self):
        both = {"A": True, "B": True}
        self.assertEqual(F.choose_variant({"A": 0.6, "B": 0.5}, both), "A")
        self.assertEqual(F.choose_variant({"A": 0.5, "B": 0.6}, both), "B")
        self.assertEqual(F.choose_variant({"A": 0.5, "B": 0.5}, both), "B")      # ties go to B
        self.assertEqual(F.choose_variant({"A": 0.0, "B": 0.0}, both), "B")
        self.assertEqual(F.choose_variant({"A": 0.9, "B": 0.1}, {"A": False, "B": True}), "B")
        self.assertEqual(F.choose_variant({"A": 0.1, "B": 0.9}, {"A": True, "B": False}), "A")
        self.assertIsNone(F.choose_variant({"A": 0.9, "B": 0.9}, {"A": False, "B": False}))

    def test_the_median_over_folds_and_seeds(self):
        self.assertEqual(F.median([0.0, 0.0, 0.5, 0.7, 0.9]), 0.5)      # zeros are no-op fits
        self.assertEqual(F.median([1.0, 3.0]), 2.0)
        self.assertIsNone(F.median([]))

    def test_not_estimable_below_ten_hosts(self):
        out = F.bootstrap(np.ones((9, 5)), np.ones((9, 5)), np.full(9, 3600))
        self.assertFalse(out["estimable"])
        self.assertEqual(out["hosts"], 9)
        self.assertTrue(F.bootstrap(np.ones((10, 5)), np.ones((10, 5)), np.full(10, 3600))["estimable"])

    def test_the_statistics_and_the_percentile_interval(self):
        flag = np.zeros((12, 5))
        polls = np.zeros((12, 5))
        flag[:3] = 1
        polls[:3] = 2
        out = F.bootstrap(flag, polls, np.full(12, 100.0), resamples=400)
        self.assertEqual(out["resamples"], 400)
        self.assertAlmostEqual(out["hosts_flagged_share"]["point"], 0.25)
        self.assertAlmostEqual(out["false_alarm_rate"]["point"], 30 / (12 * 5 * 100.0))
        self.assertNotIn("flags_per_host_hour", out)
        lo, hi = out["hosts_flagged_share"]["ci95"]
        self.assertLess(lo, 0.25)
        self.assertGreater(hi, 0.25)
        self.assertGreaterEqual(lo, 0.0)
        self.assertLessEqual(hi, 1.0)
        # constant data: a degenerate interval
        out = F.bootstrap(np.ones((10, 5)), np.full((10, 5), 4.0), np.full(10, 8.0), resamples=50)
        self.assertEqual(out["hosts_flagged_share"]["ci95"], [1.0, 1.0])
        self.assertEqual(out["false_alarm_rate"]["ci95"], [0.5, 0.5])

    def test_hosts_and_seeds_are_resampled_independently_with_generator_zero(self):
        rng = np.random.default_rng(0)
        flag = rng.integers(0, 2, (10, 5)).astype(float)
        polls = flag * 3
        out = F.bootstrap(flag, polls, np.full(10, 3600.0), resamples=7)
        gen = np.random.default_rng(0)
        shares = []
        for _ in range(7):
            hi = gen.integers(0, 10, size=10)
            si = gen.integers(0, 5, size=5)
            shares.append(flag[np.ix_(hi, si)].mean())
        self.assertEqual(out["hosts_flagged_share"]["ci95"],
                         [float(v) for v in np.percentile(shares, [2.5, 97.5])])
        again = F.bootstrap(flag, polls, np.full(10, 3600.0), resamples=7)
        self.assertEqual(out, again)
        self.assertEqual(F.BOOTSTRAP_RESAMPLES, 2000)


class ProbeTest(unittest.TestCase):
    def packets(self, seed=0):
        rng = np.random.default_rng(seed)
        recs = []
        for i in range(600):
            src = "10.1.0.%d" % (1 + i % 3)
            recs.append((100 * S + i * 25 * 10 ** 6, P.frame(P.ipv4_tcp(
                src, T.SRV, 40000 + i % 4, 80, payload=int(rng.integers(0, 1500)),
                doff=int(rng.choice([5, 8]))))))
        return recs

    def test_the_counter_level_header_probe_is_what_the_extractor_computes(self):
        recs = self.packets()
        snaps, ev = T.extract(recs)
        self.assertGreater(len(snaps), 30)
        for h in (20, 32):
            hooked, ev_h = T.extract(recs, transform=F.header_transform(h))
            by_counter = list(F.header_probe_snapshots(snaps, h))
            self.assertEqual(len(hooked), len(by_counter))
            for a, b in zip(hooked, by_counter):
                self.assertEqual(a, b)
                self.assertEqual(a.raw.fwd_hdr_bytes, a.raw.fwd_packets * h)
            self.assertEqual(ev_h, ev)
            xa = np.stack([w.X for w in E.iter_windows(hooked, evictions=ev_h)])
            xb = np.stack([w.X for w in E.iter_windows(by_counter, evictions=ev)])
            np.testing.assert_array_equal(xa, xb)
        # only the header position changes
        base = np.stack([w.X for w in E.iter_windows(snaps, evictions=ev)])
        np.testing.assert_array_equal(np.delete(xa, 2, axis=2), np.delete(base, 2, axis=2))
        self.assertFalse(np.array_equal(xa[:, :, 2], base[:, :, 2]))

    def test_the_size_probe_rounds_each_packet_to_the_nearest_integer(self):
        f9, f11 = F.size_transform("size0.9"), F.size_transform("size1.1")
        self.assertEqual([f9(p, 20)[0] for p in (0, 1, 2, 4, 5, 6, 15, 100, 1460)],
                         [0, 1, 2, 4, 5, 5, 14, 90, 1314])
        self.assertEqual([f11(p, 20)[0] for p in (0, 1, 4, 5, 10, 15, 100, 1460)],
                         [0, 1, 4, 6, 11, 17, 110, 1606])
        self.assertEqual(f9(10, 32)[1], 32)                      # the header is held
        for p in range(0, 3000):
            self.assertEqual(f9(p, 20)[0], int(np.floor(p * 0.9 + 0.5 + 1e-9)))
            self.assertEqual(f11(p, 20)[0], int(np.floor(p * 1.1 + 0.5 + 1e-9)))

    def test_size_probe_counters_by_the_extractor(self):
        recs = self.packets()
        snaps, _ev = T.extract(recs)
        scaled, _ev2 = T.extract(recs, transform=F.size_transform("size1.1"))
        self.assertEqual([(s.poll_idx, s.src_ip, s.src_port) for s in snaps],
                         [(s.poll_idx, s.src_ip, s.src_port) for s in scaled])
        self.assertTrue(any(a.raw.fwd_payload_bytes != b.raw.fwd_payload_bytes
                            for a, b in zip(snaps, scaled)))
        for a, b in zip(snaps, scaled):
            self.assertEqual((a.raw.fwd_packets, a.raw.fwd_hdr_bytes), (b.raw.fwd_packets, b.raw.fwd_hdr_bytes))

    def test_renaming_ports_and_addresses_leaves_every_feature_unchanged(self):
        recs = self.packets(seed=3)
        rng = np.random.default_rng(9)
        ports = {p: int(q) for p, q in zip(range(40000, 40004), rng.permutation(np.arange(2000, 60000))[:4])}
        addrs = {"10.1.0.%d" % i: "192.0.2.%d" % (50 + 7 * i) for i in (1, 2, 3)}
        renamed = []
        for i in range(600):
            src = "10.1.0.%d" % (1 + i % 3)
            fr = recs[i][1]
            doff = fr[14 + 20 + 12] >> 4
            renamed.append((recs[i][0], P.frame(P.ipv4_tcp(addrs[src], T.SRV, ports[40000 + i % 4],
                                                           8080, payload=len(fr) - 14 - 20 - doff * 4,
                                                           doff=doff))))
        base, _e = T.extract(recs)
        other, _e = T.extract(renamed)
        inv_a = {P.ip4(v): P.ip4(k) for k, v in addrs.items()}
        inv_p = {v: k for k, v in ports.items()}
        feats = lambda snaps, fix: {(s.poll_idx, fix(s)): E.features(s.raw) for s in snaps}
        a = feats(base, lambda s: (s.src_ip, s.src_port))
        b = feats(other, lambda s: (inv_a[s.src_ip], inv_p[s.src_port]))
        self.assertEqual(a, b)
        self.assertGreater(len(a), 50)

    def test_probe_x_checks_the_alignment(self):
        sets = T.mini_sets()
        base = sets["wednesday"]
        fake = [types.SimpleNamespace(poll_idx=int(p), src_ip=int(s), slot=int(sl), epoch=int(e),
                                      X=x.astype(float))
                for p, s, sl, e, x in zip(base.arrays["poll_idx"], base.arrays["src_ip"],
                                          base.arrays["slot"], base.arrays["epoch"],
                                          base.arrays["X"])]
        np.testing.assert_array_equal(F.probe_x(fake, base), base.arrays["X"])
        with self.assertRaises(ValueError):
            F.probe_x(fake[:-1], base)
        fake[3].slot += 1
        with self.assertRaises(ValueError):
            F.probe_x(fake, base)


class ProbeGateTest(unittest.TestCase):
    """run_probes on untrained tiny models: the flip share per setting, the attack part, the
    maximum change, the skipped fits, the variants' settings and the 5 % tolerance."""

    def setUp(self):
        import torch
        from GRU_ML_model import GRUDDoSClassifier
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.corpus, self.plan = T.mini_corpus()
        c = self.corpus
        self.es = [F.EvalSet(c, self.plan, f["val_group"], f["val_tool"]) for f in self.plan.folds]
        self.fits = {}
        for v in F.VARIANTS:
            cols = list(F.VARIANT_COLS[v])
            self.fits[v] = []
            for f in self.plan.folds:
                es = self.es[f["fold"]]
                seeds = {}
                for seed in (0, 1):
                    torch.manual_seed(seed)
                    model = GRUDDoSClassifier(input_size=len(cols), hidden_size=8,
                                              num_layers=1).eval()
                    sc = F.Scaler(c.X[:300][:, :, cols])
                    lab = F.score_gru(model, sc, c.X[es.rows][:, :, cols][es.labelled])
                    seeds[seed] = {"model": model, "scaler": sc, "val_lab_scores": lab,
                                   "gru": {"point": {"theta": float(np.median(lab))}}}
                self.fits[v].append({"fold": f["fold"], "cols": cols, "seeds": seeds})
        self.root = os.path.join(self.tmp, "probes")
        self.write_probes()
        args = types.SimpleNamespace(test_epochs=1, threads=1)
        self.study = F.Study(c, F.ProbeSource(self.root, c), self.tmp, args, F.Guard(self.tmp, 0))

    def write_probes(self, change=None):
        c = self.corpus
        for i, d in enumerate(F.DAYS):
            x = c.X[c.offsets[i]:c.offsets[i + 1]].copy()
            for s in F.HEADER_PROBES + F.SIZE_PROBES:
                xs = x.copy()
                if change and s in change:
                    xs = change[s](xs)
                F.save_probe(self.root, d, s, xs)

    def test_identical_probes_flip_nothing(self):
        res, passes = self.study.run_probes(self.fits, self.es)
        self.assertEqual(passes, {"A": True, "B": True})
        self.assertEqual(sorted(res["A"]["settings"]), ["header20", "header32", "size0.9", "size1.1"])
        self.assertEqual(sorted(res["B"]["settings"]), ["header20", "header32"])   # no size probe
        for v in F.VARIANTS:
            self.assertEqual(res[v]["probed_fits"], 6)
            self.assertEqual(res[v]["skipped_fits_no_operating_point"], 0)
            for s in res[v]["settings"].values():
                self.assertEqual((s["flips"], s["flip_share"], s["max_abs_score_change"]), (0, 0.0, 0.0))
                self.assertGreater(s["sequences"], 0)
                self.assertGreater(s["attack_sequences"], 0)

    def test_a_setting_above_five_percent_fails_its_variant_and_the_attack_part_is_separate(self):
        loud = lambda x: np.full_like(x, 1e4)
        self.write_probes({"size1.1": loud})
        self.study.probes._cache.clear()
        res, passes = self.study.run_probes(self.fits, self.es)
        self.assertEqual(passes, {"A": False, "B": True})                  # B has no size probe
        s = res["A"]["settings"]["size1.1"]
        self.assertTrue(s["fails"])
        self.assertGreater(s["flip_share"], 0.05)
        self.assertIsNotNone(s["attack_flip_share"])
        self.assertGreater(s["max_abs_score_change"], 0.0)
        self.assertFalse(res["A"]["settings"]["header20"]["fails"])

    def test_fits_without_an_operating_point_are_skipped_and_counted(self):
        for rec in self.fits["A"][0]["seeds"].values():
            rec["gru"]["point"] = None
        self.fits["A"][1]["seeds"][0]["gru"]["point"] = None
        res, passes = self.study.run_probes(self.fits, self.es)
        self.assertEqual(res["A"]["skipped_fits_no_operating_point"], 3)
        self.assertEqual(res["A"]["probed_fits"], 3)
        self.assertEqual(res["B"]["skipped_fits_no_operating_point"], 0)
        self.assertTrue(passes["A"])

    def test_a_variant_with_no_probed_fit_cannot_pass(self):
        for f in self.fits["B"]:
            for rec in f["seeds"].values():
                rec["gru"]["point"] = None
        res, passes = self.study.run_probes(self.fits, self.es)
        self.assertEqual(passes, {"A": True, "B": False})
        self.assertEqual(res["B"]["probed_fits"], 0)
        self.assertEqual(F.choose_variant({"A": 0.0, "B": 0.5}, passes), "A")

    def test_a_missing_probe_file_is_refused(self):
        os.remove(os.path.join(self.root, "friday", "size0.9.npy"))
        self.study.probes._cache.clear()
        with self.assertRaises(FileNotFoundError):
            self.study.probes.check(F.SIZE_PROBES)

    def test_the_probe_rows_follow_the_corpus_rows_across_days(self):
        c = self.corpus
        rows = np.array([5, int(c.offsets[1]) + 3, int(c.offsets[2]) + 1])
        got = self.study.probes.rows("header20", rows)
        np.testing.assert_array_equal(got, c.X[rows])


class LabelInterfaceTest(unittest.TestCase):
    def test_labels_follow_the_window_builder_across_an_idle_eviction(self):
        recs = []
        for sec in list(range(0, 30)) + list(range(110, 140)):
            for sp in (40001, 40002):
                recs.append((int((100 + sec + 0.2) * S), P.frame(P.ipv4_tcp("10.1.0.1", T.SRV, sp, 80,
                                                                           payload=10))))
        recs.sort(key=lambda r: r[0])
        snaps, ev = T.extract(recs)
        self.assertTrue(ev)                                    # the source went idle for 60 s
        seen = []

        def seq(labels, w):
            seen.append((w.poll_idx, w.slot, w.epoch, len(labels)))
            return F.SeqLabel("benign", None)
        ws = F.label_windows("monday", snaps, T.snap_label, seq, T.TOOLS, [], ev)
        self.assertEqual(set(ws.arrays["epoch"].tolist()), {0, 1})
        self.assertEqual(len(ws), len(seen))
        self.assertTrue(all(n == 15 for *_x, n in seen))
        self.assertEqual(int(ws.arrays["slot"][ws.arrays["epoch"] == 1][0]), 0)   # restarts

    def test_a_window_set_round_trips_and_is_checked(self):
        sets = T.mini_sets()
        ws = sets["wednesday"]
        with tempfile.TemporaryDirectory() as d:
            ws.save(d)
            back = F.WindowSet.load(d)
            for name, _dt in F._ARRAYS:
                np.testing.assert_array_equal(back.arrays[name], ws.arrays[name])
            self.assertEqual(back.episodes, ws.episodes)
        bad = dict(ws.arrays)
        bad["episode"] = np.full(len(ws), -1)
        with self.assertRaises(ValueError):
            F.WindowSet("wednesday", bad, ws.tools, ws.episodes)          # attack without episode

    def test_the_monday_set_is_required(self):
        sets = T.mini_sets()
        with self.assertRaises(ValueError):
            F.Corpus([sets["wednesday"], sets["friday"]])


class OutputNamesTest(unittest.TestCase):
    def test_the_forbidden_names_appear_only_in_their_list(self):
        src = read_text(os.path.join(REPO, "ml", "cic_fit.py"))
        for name in F.FORBIDDEN_OUTPUT_NAMES:
            self.assertEqual(src.count('"%s"' % name), 1, name)


class DryRunTest(unittest.TestCase):
    """Synthetic captures of three days to readings.json, twice, byte for byte."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.windows, cls.probes = T.build_study(cls.tmp)
        cls.outs, cls.rcs, cls.rrcs = [], [], []
        for i in range(3):
            out = os.path.join(cls.tmp, "fit%d" % i)
            more = ["--jobs", "3", "--min-free-mem-gib", "0", "--start-gap-s", "0"] if i == 2 else []
            with mock.patch.object(tempfile, "tempdir", cls.tmp):      # the fit processes' scratch
                cls.rcs.append(F.main(cls.args(out, *more)))
            cls.rrcs.append(R.main(["--fit", out]))
            cls.outs.append(out)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    @classmethod
    def args(cls, out, *more):
        return ["--windows", cls.windows, "--probes", cls.probes, "--out", out, "--threads", "1",
                "--min-free-gib", "0", "--test-epochs", "3"] + list(more)

    def read(self, i, name):
        with open(os.path.join(self.outs[i], name), "rb") as fh:
            return fh.read()

    def test_it_completes(self):
        self.assertEqual(self.rcs, [0, 0, 0])
        self.assertEqual(self.rrcs, [0, 0, 0])
        summary = json.loads(self.read(0, "summary.json"))
        self.assertEqual(summary["status"], "complete")
        self.assertEqual(summary["epochs"], 3)
        self.assertFalse(summary["no_operating_point"])
        self.assertEqual(summary["k"], 5)
        self.assertEqual(summary["tools"], T.TOOLS)

    def test_the_readings_are_reproducible_byte_for_byte(self):
        self.assertEqual(self.read(0, "readings.json"), self.read(1, "readings.json"))
        for name in ("measures.json", "fits.json", "probes.json", "variant_choice.json",
                     "bootstrap.json", "day_check.json", "groups.json", "summary.json"):
            self.assertEqual(self.read(0, name), self.read(1, name), name)

    def test_a_parallel_run_is_byte_identical_to_the_sequential_one(self):
        names = sorted(n for n in os.listdir(self.outs[0]) if n != "timing.json")
        self.assertEqual(names, sorted(n for n in os.listdir(self.outs[2]) if n != "timing.json"))
        self.assertIn("measures.json", names)
        for name in names:
            self.assertEqual(self.read(0, name), self.read(2, name), name)
        self.assertNotEqual(self.read(0, "timing.json"), b"")
        import pyarrow.parquet as pq
        for name in ("benign_hosts.parquet", "episodes.parquet", "window_auc.parquet"):
            self.assertTrue(pq.read_table(os.path.join(self.outs[0], name)).equals(
                pq.read_table(os.path.join(self.outs[2], name))), name)
        self.assertEqual([n for n in os.listdir(self.tmp) if n.startswith("cicfit_")], [])

    def test_there_are_fifty_fits_and_the_publisher_names_are_absent(self):
        fits = json.loads(self.read(0, "fits.json"))
        self.assertEqual(len(fits), 50)
        self.assertEqual({(f["variant"], f["fold"], f["seed"]) for f in fits},
                         {(v, i, s) for v in "AB" for i in range(5) for s in range(5)})
        names = [n for _r, _d, fs in os.walk(self.outs[0]) for n in fs]
        for bad in F.FORBIDDEN_OUTPUT_NAMES:
            self.assertNotIn(bad, names)
        for want in ("summary.json", "measures.json", "probes.json", "bootstrap.json",
                     "readings.json", "day_check.json", "variant_choice.json", "groups.json",
                     "fits.json", "benign_hosts.parquet", "episodes.parquet", "window_auc.parquet"):
            self.assertIn(want, names)

    def test_each_fit_records_its_training_counts(self):
        for f in json.loads(self.read(0, "fits.json")):
            t = f["training"]
            self.assertEqual(t["kept"], t["kept_attack"] + t["kept_benign"])
            self.assertLessEqual(t["kept"], t["candidates"])
            self.assertEqual(t["candidates"] - t["removed_identical_to_validation_or_test"]
                             - t["removed_both_labels"] - t["removed_by_cap"], t["kept"])

    def test_groups_day_check_and_variant_choice(self):
        groups = json.loads(self.read(0, "groups.json"))
        self.assertEqual(groups["tools"], T.TOOLS)
        self.assertEqual(sorted(h for g in groups["groups"] for h in g["hosts"]),
                         sorted(P.ip4(T.host_ip(h)) for h in range(1, 14)))
        dc = json.loads(self.read(0, "day_check.json"))
        self.assertEqual(dc["hosts_on_both"], 13)
        vc = json.loads(self.read(0, "variant_choice.json"))
        self.assertIn(vc["chosen"], ("A", "B", None))
        probes = json.loads(self.read(0, "probes.json"))
        self.assertEqual(sorted(probes["A"]["settings"]), ["header20", "header32", "size0.9", "size1.1"])
        self.assertEqual(sorted(probes["B"]["settings"]), ["header20", "header32"])

    def test_measures_cover_every_method_and_the_rate_rule_is_seedless(self):
        summary = json.loads(self.read(0, "summary.json"))
        measures = json.loads(self.read(0, "measures.json"))
        if summary["chosen_variant"] is None:
            self.assertEqual(measures, [])
            return
        self.assertEqual(len(measures), 2 * 5 * 5 * 5)             # variants x folds x seeds x methods
        for m in ("gru", "gru_shuffled", "hgb", "lr", "rate"):
            self.assertEqual(sum(1 for r in measures if r["method"] == m), 50)
        for fold in range(5):
            for v in "AB":
                rates = {(r["share"], r["hosts_flagged"]) for r in measures
                         if r["method"] == "rate" and r["fold"] == fold and r["variant"] == v}
                self.assertEqual(len(rates), 1)             # one rule per fold and variant
        for r in measures:
            self.assertEqual(r["false_alarm_rate"], r["flagged_polls"] / r["polls"])
            self.assertNotIn("flags_per_host_hour", r)
            self.assertNotIn("host_hours", r)
            self.assertEqual(r["tool"], T.TOOLS[r["fold"]])
            self.assertEqual(r["no_operating_point"], r["operating_point"] is None)
            if r["no_operating_point"]:
                self.assertEqual((r["share"], r["hosts_flagged"], r["flagged_polls"]), (0.0, 0, 0))

    def test_the_readings_file(self):
        res = json.loads(self.read(0, "readings.json"))
        self.assertIn("outcomes", res)
        self.assertEqual(res["margin_points"], 10)
        if res["test_scored"]:
            self.assertEqual(sorted(res["per_tool"]), sorted(T.TOOLS))
        self.assertNotIn(self.tmp.encode(), self.read(0, "readings.json"))

    def test_bootstrap_uses_the_chosen_variants_gru_hosts(self):
        summary = json.loads(self.read(0, "summary.json"))
        if summary["chosen_variant"] is None:
            self.skipTest("no variant chosen in the dry run")
        boot = json.loads(self.read(0, "bootstrap.json"))
        self.assertEqual(boot["hosts"], 13)
        self.assertEqual(boot["seeds"], 5)
        self.assertEqual(boot["resamples"], 2000)
        self.assertTrue(boot["estimable"])
        self.assertEqual(boot["variant"], summary["chosen_variant"])

    def test_a_non_empty_output_directory_is_refused(self):
        self.assertEqual(F.main(self.args(self.outs[0])), 1)
        self.assertEqual(self.rcs, [0, 0, 0])
        self.assertEqual(json.loads(self.read(0, "summary.json"))["status"], "complete")

    def test_the_free_space_floor_stops_cleanly(self):
        out = os.path.join(self.tmp, "full")
        args = self.args(out)
        args[args.index("--min-free-gib") + 1] = "1000000000"
        self.assertEqual(F.main(args), 3)
        with open(os.path.join(out, "summary.json")) as fh:
            self.assertEqual(json.load(fh)["status"], "stopped_free_space")
        self.assertEqual(R.main(["--fit", out]), 1)                   # no readings from a stop

    def test_a_missing_input_is_an_error(self):
        out = os.path.join(self.tmp, "missing")
        args = self.args(out)
        args[1] = os.path.join(self.tmp, "nowhere")
        self.assertEqual(F.main(args), 1)

    def test_a_probe_gate_failure_for_both_variants_leaves_the_test_unscored(self):
        out = os.path.join(self.tmp, "gatefail")
        proots = os.path.join(self.tmp, "probes_loud")
        for day in F.DAYS:
            ws = F.WindowSet.load(os.path.join(self.windows, day))
            for s in F.HEADER_PROBES + F.SIZE_PROBES:
                F.save_probe(proots, day, s, np.full(ws.arrays["X"].shape, 1e7, np.float32))
        args = self.args(out)
        args[3] = proots
        args[args.index("--test-epochs") + 1] = "1"
        calls = []
        orig = F.Study.score_test

        def spy(study, *a):
            calls.append(1)
            return orig(study, *a)
        from sklearn.ensemble import HistGradientBoostingClassifier
        quick = lambda seed: HistGradientBoostingClassifier(max_iter=5, random_state=seed)
        with mock.patch.object(F.Study, "score_test", spy), mock.patch.object(F, "new_hgb", quick):
            rc = F.main(args)
        self.assertEqual(rc, 0)
        summary = load_json(os.path.join(out, "summary.json"))
        if summary["chosen_variant"] is not None:
            self.skipTest("the loud probes did not fail the gate in this dry run")
        self.assertEqual(calls, [])
        self.assertFalse(summary["test_scored"])
        self.assertEqual(load_json(os.path.join(out, "measures.json")), [])
        self.assertEqual(R.main(["--fit", out]), 0)
        res = load_json(os.path.join(out, "readings.json"))
        self.assertEqual(res["outcomes"], ["no variant passes the invariance gate"])


class ParallelSchedulerTest(unittest.TestCase):
    """run_parallel with stand-in processes: at most `jobs` at a time, a new one only while the
    memory test passes, results returned by task."""

    class FakeProc:
        started = []
        live = set()
        peak = 0

        def __init__(self, argv):
            work, n = argv[3], int(argv[4])
            with open(os.path.join(work, "common.pkl"), "rb") as fh:
                import pickle
                task = pickle.load(fh)["tasks"][n]
            self.n, self.polls = n, 0
            type(self).started.append((n, ParallelSchedulerTest.mem_state["ok_calls"]))
            type(self).live.add(n)
            type(self).peak = max(type(self).peak, len(type(self).live))
            import pickle
            res = {"cols": [1], "counts": {"kept": 1}, "rate": {"point": None, "reason": "budget"},
                   "rec": {"scaler": (np.zeros(1), np.ones(1)), "fit_seconds": 0.0, "task": task}}
            with open(os.path.join(work, "result_%d.pkl" % n), "wb") as fh:
                pickle.dump(res, fh)

        def poll(self):
            self.polls += 1
            if self.polls < 3:
                return None
            type(self).live.discard(self.n)
            return 0

        def kill(self):
            pass

        def wait(self):
            return 0

    def run_with(self, jobs, ok):
        corpus, plan = T.mini_corpus()
        study = types.SimpleNamespace(jobs=jobs, min_free_mem_bytes=1 << 30, epochs=1, threads=1,
                                      start_gap_s=0.0, guard=F.Guard(tempfile.gettempdir(), 0))
        self.FakeProc.started, self.FakeProc.live, self.FakeProc.peak = [], set(), 0
        tasks = [(f["fold"], "A", 0) for f in plan.folds] + [(0, "B", s) for s in range(4)]
        with mock.patch.object(F.subprocess, "Popen", self.FakeProc), \
                mock.patch.object(F, "mem_available_ok", ok), \
                mock.patch.object(F.time, "sleep"):
            res = F.run_parallel(corpus, plan, tasks, True, study)
        return tasks, res

    mem_state = {"ok_calls": 0}

    def test_at_most_jobs_at_a_time_and_every_task_comes_back(self):
        self.mem_state["ok_calls"] = 0
        tasks, res = self.run_with(3, lambda floor: True)
        self.assertEqual(sorted(res), sorted(tasks))
        self.assertEqual(self.FakeProc.peak, 3)
        self.assertEqual([n for n, _c in self.FakeProc.started], list(range(len(tasks))))
        self.assertIsInstance(res[tasks[0]]["rec"]["scaler"], F.Scaler)
        tasks, res = self.run_with(1, lambda floor: True)
        self.assertEqual(self.FakeProc.peak, 1)

    def test_a_new_fit_waits_while_memory_is_short(self):
        calls = []

        def ok(floor):
            calls.append(floor)
            self.mem_state["ok_calls"] = len(calls)
            return len(calls) > 5                      # short for the first five tests of the memory
        tasks, res = self.run_with(3, ok)
        self.assertEqual(sorted(res), sorted(tasks))
        self.assertTrue(all(c == 1 << 30 for c in calls))
        self.assertTrue(all(count > 5 for _n, count in self.FakeProc.started))

    def test_a_failing_fit_stops_the_run(self):
        class Bad(self.FakeProc):
            def poll(self):
                return 3
        corpus, plan = T.mini_corpus()
        study = types.SimpleNamespace(jobs=2, min_free_mem_bytes=0, epochs=1, threads=1,
                                      start_gap_s=0.0, guard=F.Guard(tempfile.gettempdir(), 0))
        with mock.patch.object(F.subprocess, "Popen", Bad), \
                mock.patch.object(F, "mem_available_ok", lambda f: True), \
                mock.patch.object(F.time, "sleep"):
            with self.assertRaises(RuntimeError):
                F.run_parallel(corpus, plan, [(0, "A", 0)], True, study)

    def test_it_waits_with_one_log_line_when_memory_is_short_and_nothing_runs(self):
        calls = []

        def ok(floor):
            calls.append(1)
            return len(calls) > 8
        lines = []
        with mock.patch.object(F, "log", lambda *a: lines.append(" ".join(map(str, a)))):
            self.run_with(2, ok)
        waits = [l for l in lines if "waiting for MemAvailable" in l]
        self.assertEqual(len(waits), 1)

    def test_without_room_in_dev_shm_the_fits_run_one_after_the_other(self):
        corpus, plan = T.mini_corpus()
        args = types.SimpleNamespace(test_epochs=1, threads=1, jobs=3, min_free_mem_gib=0,
                                     start_gap_s=0.0)
        study = F.Study(corpus, None, tempfile.gettempdir(), args, F.Guard(tempfile.gettempdir(), 0))
        es = [F.EvalSet(corpus, plan, f["val_group"], f["val_tool"]) for f in plan.folds]
        calls, lines = [], []
        fake = {"variant": "A"}
        study.fit_fold_variant = lambda *a: calls.append(a) or fake
        with mock.patch.object(F, "shared_memory_has_room", return_value=False), \
                mock.patch.object(F, "run_parallel", side_effect=AssertionError("parallel")), \
                mock.patch.object(F, "log", lambda *a: lines.append(" ".join(map(str, a)))):
            fits = study.fit_all(es, es, True)
        self.assertEqual(len(calls), 2 * plan.k)
        self.assertEqual(sum("/dev/shm" in l for l in lines), 1)
        self.assertEqual([len(fits[v]) for v in F.VARIANTS], [plan.k, plan.k])

    def test_the_room_check_compares_free_space_with_the_corpus_size(self):
        corpus, _plan = T.mini_corpus()
        need = F.corpus_nbytes(corpus) + F.SHM_MARGIN_BYTES
        Usage = __import__("collections").namedtuple("U", "total used free")
        with mock.patch.object(F.shutil, "disk_usage", return_value=Usage(1, 1, need)):
            self.assertTrue(F.shared_memory_has_room(corpus))
        with mock.patch.object(F.shutil, "disk_usage", return_value=Usage(1, 1, need - 1)):
            self.assertFalse(F.shared_memory_has_room(corpus))
        with mock.patch.object(F.shutil, "disk_usage", side_effect=OSError):
            self.assertFalse(F.shared_memory_has_room(corpus))

    def test_the_options(self):
        base = ["--windows", "w", "--probes", "p", "--out", "o"]
        a = F.parse_args(base)
        self.assertEqual((a.jobs, a.min_free_mem_gib, a.threads), (1, 1.5, 2))
        self.assertEqual(F.parse_args(base + ["--jobs", "3"]).jobs, 3)
        for bad in ("0", "4"):
            with mock.patch("sys.stderr", new=__import__("io").StringIO()), \
                    self.assertRaises(SystemExit):
                F.parse_args(base + ["--jobs", bad])

    def test_the_shared_corpus_is_the_same_corpus(self):
        corpus, plan = T.mini_corpus()
        before = {n: np.array(getattr(corpus, n)) for n in F.Corpus.ARRAYS}
        handle, shms = corpus.share()
        try:
            other = F.Corpus.attach(handle)
            for n in F.Corpus.ARRAYS:
                np.testing.assert_array_equal(getattr(other, n), before[n])
                np.testing.assert_array_equal(getattr(corpus, n), before[n])
            self.assertEqual(other.tools, corpus.tools)
            self.assertEqual(other.offsets.tolist(), corpus.offsets.tolist())
            es = F.EvalSet(other, types.SimpleNamespace(group_hosts=plan.group_hosts, tools=plan.tools),
                           0, 0)
            self.assertEqual(es.n_pairs, F.EvalSet(corpus, plan, 0, 0).n_pairs)
            del es
            other._shms = None
        finally:
            for shm in shms:
                try:
                    shm.close()
                except BufferError:
                    pass
                shm.unlink()


class NoOperatingPointRunTest(unittest.TestCase):
    def test_no_fit_with_an_operating_point_is_not_a_gate_failure(self):
        from sklearn.ensemble import HistGradientBoostingClassifier
        quick = lambda seed: HistGradientBoostingClassifier(max_iter=5, random_state=seed)
        with tempfile.TemporaryDirectory() as d:
            wroot, proot = T.build_study(d)
            out = os.path.join(d, "out")
            with mock.patch.object(F, "select_operating_point", return_value=(None, "budget")), \
                    mock.patch.object(F, "new_hgb", quick):
                rc = F.main(["--windows", wroot, "--probes", proot, "--out", out, "--threads", "1",
                             "--min-free-gib", "0", "--test-epochs", "1"])
            summary = load_json(os.path.join(out, "summary.json"))
            self.assertEqual(rc, 0)
            self.assertTrue(summary["no_operating_point"])
            self.assertIsNone(summary["chosen_variant"])
            self.assertFalse(summary["test_scored"])
            self.assertEqual(load_json(os.path.join(out, "measures.json")), [])
            self.assertEqual(R.main(["--fit", out]), 0)
            self.assertEqual(load_json(os.path.join(out, "readings.json"))["outcomes"],
                             ["no operating point"])


class GateStopTest(unittest.TestCase):
    def run_stop(self, sets):
        with tempfile.TemporaryDirectory() as d:
            for ws in sets.values():
                ws.save(os.path.join(d, "w", ws.day))
            out = os.path.join(d, "out")
            rc = F.main(["--windows", os.path.join(d, "w"), "--probes", os.path.join(d, "p"),
                         "--out", out, "--min-free-gib", "0"])
            names = sorted(os.listdir(out))
            summary = load_json(os.path.join(out, "summary.json"))
            rrc = R.main(["--fit", out])
            res = load_json(os.path.join(out, "readings.json"))
        return rc, names, summary, rrc, res

    def test_two_tools_stop_at_g1(self):
        rc, names, summary, rrc, res = self.run_stop(T.mini_sets(tools=("Hulk", "LOIC"),
                                                                  friday_tool="LOIC"))
        self.assertEqual((rc, rrc), (4, 0))
        self.assertEqual(summary["gate_stop"]["gate"], "G1")
        self.assertEqual(res["outcomes"], ["stopped at gate G1"])
        self.assertIn("gate_stop.json", names)

    def test_nine_hosts_stop_at_g2(self):
        rc, _names, summary, rrc, res = self.run_stop(T.mini_sets(n_hosts=9))
        self.assertEqual((rc, rrc), (4, 0))
        self.assertEqual(res["outcomes"], ["stopped at gate G2"])


if __name__ == "__main__":
    unittest.main()
