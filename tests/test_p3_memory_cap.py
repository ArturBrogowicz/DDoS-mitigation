"""The memory cap of P3's evaluation and pilot plans (ml/p3_memory_cap.json, ml/l7_pools.py memory_cap and kept_benign): a
plan of a listed role keeps the first max(1, count * keep_percent // 100) entities of every benign spec of count above 1, and
nothing else of the plan changes. Offline; the plans are built with the frozen-record fixture of test_l7v2_population."""
import hashlib
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (REPO, os.path.join(REPO, "ml"), os.path.join(REPO, "tests")):
    sys.path.insert(0, _p)
import capture_l7
import l7_disjoint
import l7_pools as LP
import p3_prereg
import p3_fixtures as FX
import test_l7_manifest_v3 as M3
import test_l7v2_population as P

import l7_dataset as D

CAP_FILE = os.path.join(REPO, "ml", "p3_memory_cap.json")
EVAL_SEEDS = tuple(range(3201, 3211))
PILOT_SEEDS = (9201, 9202)
LISTED = [("eval", s) for s in EVAL_SEEDS] + [("pilot", s) for s in PILOT_SEEDS]

# sha256 of json.dumps(plan, sort_keys=True) under the frozen-record fixture, taken with the planner before the cap existed
FULL_PLAN_SHA256 = {
    ("train", 1001): "4676b42794e333b416c6c3c8ff8edea2361021e182f438ef19a24882adcb7b8b",
    ("train", 1002): "da4165303c926bc3624042425cfa2ed99080a122d3dcae429bb637f8c189590f",
    ("train", 1003): "3edc57d9f2e81cfac6e631ab5cb627ae74ae5e90cb7560be209bbe92d6708d30",
    ("train", 1004): "c8ae886bef8220d34ad0e6b449a8b2849a7bacfc43002e4c79bc0c7db610a095",
    ("val", 2001): "d9f7ac2e650c70b138477a823c20d8f24550fdb58376caaa6b445b7942938cdd",
    ("val", 2002): "a3757eef4d647c8e6cc184c03730fdb8473498a5f2ba2e5ddb3657e548289740",
    ("val", 2003): "7e0fce7cb1507fc0a5f1088f8b89a8ff18d9bf8307bd8b26d4a679863e51968e",
    ("val", 2004): "fda9dc73f469d12a4e66f24c77dd0e9fcba68777b8f4b86a5a658e22be6d105e",
}
# the largest number of generators alive at once in the capped plan
CAPPED_PEAK = {3201: 146, 3202: 145, 3203: 152, 3204: 159, 3205: 155, 3206: 148, 3207: 150, 3208: 156, 3209: 149,
               3210: 152, 9201: 152, 9202: 150}
KEPT = {"tpcw_browsing": 36, "search_user": 14, "exporter": 3, "tpcw_shopping": 7, "zipf_browser": 7, "flash_crowd": 21}
MISSING = os.path.join(tempfile.gettempdir(), "no_such_dir_for_the_cap", "p3_memory_cap.json")

_FULL = {}


def peak(plan):
    spans = [(e["schedule"]["start_s"], e["schedule"]["stop_s"]) for e in plan["entities"]]
    return max(sum(1 for s, t in spans if s <= at < t) for at, _ in spans)


def full(seed, role):
    """The plan of the planner without the cap (the cap file is absent)."""
    if (seed, role) not in _FULL:
        with mock.patch.object(LP, "MEMORY_CAP_FILE", MISSING):
            _FULL[(seed, role)] = P.plan(seed, role)
    return _FULL[(seed, role)]


def benign(plan):
    return [e for e in plan["entities"] if e["role"] == "benign"]


def attack(plan):
    return [e for e in plan["entities"] if e["role"] == "attack"]


def by_kind(rows):
    out = {}
    for e in rows:
        out.setdefault(e["kind_or_family"], []).append(e["index"])
    return out


def sha256_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


class KeptBenignTest(unittest.TestCase):
    def test_the_registered_counts_at_70_and_65_percent(self):
        for count, at70, at65 in ((52, 36, 33), (20, 14, 13), (5, 3, 3), (10, 7, 6), (30, 21, 19)):
            with self.subTest(count=count):
                self.assertEqual(LP.kept_benign(count, 70), at70)
                self.assertEqual(LP.kept_benign(count, 65), at65)

    def test_a_single_entity_stays_and_100_percent_keeps_all(self):
        for percent in (1, 50, 70, 100):
            self.assertEqual(LP.kept_benign(1, percent), 1)
        self.assertEqual(LP.kept_benign(52, 100), 52)
        self.assertEqual(LP.kept_benign(2, 1), 1, "at least one entity of a spec stays")

    def test_a_percent_outside_one_to_hundred_or_not_an_int_is_refused(self):
        for bad in (0, -5, 101, 70.0, "70", True, None):
            with self.subTest(percent=bad), self.assertRaises(LP.PlanError):
                LP.kept_benign(10, bad)


class MemoryCapFileTest(unittest.TestCase):
    GOOD = {"keep_percent": 70, "roles": ["eval", "pilot"], "cap": 160,
            "decision": "decision of 2026-12-08 10:00 UTC on the memory smoke of the same day"}

    def load(self, **changes):
        got = {**self.GOOD, **changes}
        got = {k: v for k, v in got.items() if v is not ...}
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "p3_memory_cap.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(got, fh)
            with mock.patch.object(LP, "MEMORY_CAP_FILE", path):
                return LP.memory_cap()

    def test_the_committed_file_is_read(self):
        got = LP.memory_cap()
        self.assertEqual((got["keep_percent"], got["roles"], got["cap"]), (70, ["eval", "pilot"], 160))
        self.assertEqual(got["file_sha256"], sha256_file(CAP_FILE))
        self.assertRegex(got["decision"], r"\d{4}-\d{2}-\d{2}")

    def test_no_file_means_no_cap(self):
        with mock.patch.object(LP, "MEMORY_CAP_FILE", MISSING):
            self.assertIsNone(LP.memory_cap())

    def test_a_good_file_is_accepted(self):
        self.assertEqual(self.load()["keep_percent"], 70)
        self.assertEqual(self.load(roles=["pilot"])["roles"], ["pilot"])

    def test_a_percent_out_of_range_or_of_the_wrong_type_is_refused(self):
        for bad in (0, 101, -1, True, "70", 70.5, None):
            with self.subTest(keep_percent=bad), self.assertRaises(LP.PlanError):
                self.load(keep_percent=bad)
        with self.assertRaises(LP.PlanError):
            self.load(keep_percent=...)

    def test_training_and_validation_cannot_be_listed(self):
        for roles in (["train"], ["val"], ["eval", "train"], ["pilot", "val"]):
            with self.subTest(roles=roles), self.assertRaises(LP.PlanError):
                self.load(roles=roles)

    def test_the_roles_must_be_a_non_empty_list_of_known_roles(self):
        for roles in ([], "eval", None, [1], ["eval", "eval"], ["test"], ...):
            with self.subTest(roles=roles), self.assertRaises(LP.PlanError):
                self.load(roles=roles)

    def test_the_cap_must_be_an_int_and_the_decision_dated(self):
        for bad in (0, -1, True, "160", 160.5, None, ...):
            with self.subTest(cap=bad), self.assertRaises(LP.PlanError):
                self.load(cap=bad)
        for bad in ("", "a decision", None, ...):
            with self.subTest(decision=bad), self.assertRaises(LP.PlanError):
                self.load(decision=bad)

    def test_a_file_that_is_not_json_or_not_an_object_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            for text in ("{not json", "[1, 2]", "70", ""):
                path = os.path.join(tmp, "p3_memory_cap.json")
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
                with self.subTest(text=text), mock.patch.object(LP, "MEMORY_CAP_FILE", path), \
                        self.assertRaises(LP.PlanError):
                    LP.memory_cap()

    def test_a_planner_run_with_a_malformed_file_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "p3_memory_cap.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            with mock.patch.object(LP, "MEMORY_CAP_FILE", path), self.assertRaises(LP.PlanError):
                P.plan(9201, "pilot", knees=None, record_path=None)


class TrainAndValidationUnchangedTest(unittest.TestCase):
    def test_the_eight_plans_are_byte_identical_to_the_planner_without_the_cap(self):
        for (role, seed), want in FULL_PLAN_SHA256.items():
            with self.subTest(role=role, seed=seed):
                plan = P.Cache.get(seed, role)
                self.assertEqual(hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest(), want)
                self.assertNotIn("benign_cap", plan["timeline"])
                self.assertEqual((len(plan["entities"]), len(benign(plan))), (247, 87))


class CappedPlansTest(unittest.TestCase):
    def test_the_smoke_population_is_not_thinned(self):
        plan = LP.build_plan("2026-11-v1", 9201, "pilot", "smoke", gate_seeds=P.GATE)
        self.assertNotIn("benign_cap", plan["timeline"])
        self.assertEqual(len(plan["entities"]), 39)

    def test_every_plan_peaks_at_160_or_fewer_generators_at_the_expected_peak(self):
        for role, seed in LISTED:
            with self.subTest(role=role, seed=seed):
                got = peak(P.Cache.get(seed, role))
                self.assertEqual(got, CAPPED_PEAK[seed])
                self.assertLessEqual(got, LP.memory_cap()["cap"])
        self.assertEqual(max(CAPPED_PEAK.values()), 159)

    def test_the_counts_of_a_capped_plan(self):
        for role, seed in LISTED:
            with self.subTest(role=role, seed=seed):
                plan = P.Cache.get(seed, role)
                self.assertEqual(len(plan["entities"]), 309)
                self.assertEqual(len(benign(plan)), 99)
                self.assertEqual(len(attack(plan)), 210)
                self.assertEqual({k: len(v) for k, v in by_kind(benign(plan)).items() if k in KEPT}, KEPT)
                self.assertEqual(len({e["address"] for e in plan["entities"]}), 259)
                self.assertGreaterEqual(sum(e.get("users") and len(e["users"]) or 1 for e in benign(plan)),
                                        p3_prereg.load()["volume"]["benign_users_min"])

    def test_attack_entities_addresses_and_sizing_are_those_of_the_full_plan(self):
        for role, seed in (("eval", 3201), ("eval", 3204), ("pilot", 9202)):
            with self.subTest(role=role, seed=seed):
                kept, whole = P.Cache.get(seed, role), full(seed, role)
                self.assertEqual(attack(kept), attack(whole))
                whole_rows = {e["index"]: e for e in whole["entities"]}
                for e in benign(kept):
                    self.assertEqual(e, whole_rows[e["index"]], "a kept entity keeps its index, address and schedule")
                self.assertEqual(kept["intensity"], whole["intensity"])
                self.assertEqual(kept["timeline"]["phases"], whole["timeline"]["phases"])
                self.assertEqual({k: v for k, v in kept["timeline"].items() if k != "benign_cap"}, whole["timeline"])
                self.assertEqual((kept["server"], kept["duration_s"], kept["pool"]["permutation_seed"]),
                                 (whole["server"], whole["duration_s"], whole["pool"]["permutation_seed"]))
                self.assertEqual(kept["age_check"]["pass"], True)

    def test_the_first_entities_of_each_spec_stay_whatever_the_seed(self):
        for role, seed in (("eval", 3201), ("eval", 3204), ("pilot", 9201)):
            with self.subTest(role=role, seed=seed):
                kept, whole = by_kind(benign(P.Cache.get(seed, role))), by_kind(benign(full(seed, role)))
                specs = [x for x in LP.POPULATIONS["l7v2"]["benign"] if x["kind"] in whole]
                for kind, indices in whole.items():
                    singles = [x for x in specs if x["kind"] == kind and x["count"] == 1]
                    want = indices if singles else indices[:LP.kept_benign(len(indices), 70)]   # two count-1 pools share a kind
                    self.assertEqual(kept[kind], want, kind)

    def test_the_mark_is_in_capped_plans_and_lists_the_dropped_entities(self):
        want = {"applied": True, "keep_percent": 70, "cap": 160, "file_sha256": sha256_file(CAP_FILE)}
        for role, seed in (("eval", 3201), ("pilot", 9202)):
            with self.subTest(role=role, seed=seed):
                plan, whole = P.Cache.get(seed, role), full(seed, role)
                mark = plan["timeline"]["benign_cap"]
                self.assertEqual({k: v for k, v in mark.items() if k != "dropped"}, want)
                gone = sorted({e["index"] for e in whole["entities"]} - {e["index"] for e in plan["entities"]})
                self.assertEqual(mark["dropped"], gone)
                self.assertEqual(len(gone), 39)
                self.assertNotIn("benign_cap", whole["timeline"])

    def test_the_manifest_keeps_the_mark(self):
        plan = P.Cache.get(3201, "eval")
        m = D.make_manifest_v2(
            dataset_version=plan["dataset_version"], capture_id="c", seed=plan["seed"], seed_role=plan["seed_role"],
            started_utc="2026-11-05T10:00:00Z", ended_utc="2026-11-05T10:19:00Z", duration_s=plan["duration_s"],
            code={"commit": "0" * 40, "dirty": False, "inputs_sha256": {"x": "0" * 64}},
            server={"config_id": plan["server"]["config_id"]}, host={}, pool=plan["pool"],
            timeline=dict(plan["timeline"], t0_wall=1.0e9), entities=plan["entities"],
            files=[{"path": D.ACCESS_LOG_GZ, "size": 1, "sha256": "0" * 64}], schema=plan["schema"])
        self.assertEqual(D.manifest_problems(m), [])
        self.assertEqual(m["timeline"]["benign_cap"], plan["timeline"]["benign_cap"])

    def test_the_file_is_one_of_the_capture_s_pinned_inputs(self):
        self.assertIn("ml/p3_memory_cap.json", capture_l7.P3_INPUTS)
        self.assertEqual(capture_l7.sha256(os.path.join(REPO, "ml", "p3_memory_cap.json")), sha256_file(CAP_FILE))

    def test_the_figures_of_the_file_agree_with_the_planner(self):
        with open(CAP_FILE, encoding="utf-8") as fh:
            got = json.load(fh)
        self.assertEqual(got["peaks"]["keep_percent_70"], max(CAPPED_PEAK.values()))
        self.assertLessEqual(max(peak(P.Cache.get(s, r)) for r, s in LISTED), got["cap"])

    def test_the_prereg_file_is_not_the_place_of_the_cap(self):
        self.assertNotIn("keep_percent", json.dumps(p3_prereg.load()))


def write_capture(root, plan, started, ended):
    """A capture directory holding the plan's manifest and a short access log (the files the disjointness checks read)."""
    d = os.path.join(root, f"s{plan['seed']}")
    os.makedirs(d)
    FX.write_gz(os.path.join(d, D.ACCESS_LOG_GZ), M3.log_text(plan["entities"]))
    FX.write_gz(os.path.join(d, D.ERROR_LOG_GZ), "")
    files = [D.file_record(os.path.join(d, n), n) for n in (D.ACCESS_LOG_GZ, D.ERROR_LOG_GZ)]
    m = D.make_manifest_v2(
        dataset_version=plan["dataset_version"], capture_id=f"s{plan['seed']}", seed=plan["seed"], seed_role=plan["seed_role"],
        started_utc=started, ended_utc=ended, duration_s=plan["duration_s"],
        code={"commit": FX.COMMIT, "branch": "work", "dirty": False, "dirty_files": [], "inputs_sha256": {"x": "0" * 64}},
        server={"config_id": plan["server"]["config_id"]}, host={"uname": "test"}, pool=plan["pool"],
        timeline=dict(plan["timeline"], t0_wall=M3.T0, ready=True, completed=True), entities=plan["entities"],
        files=files, schema=plan["schema"])
    D.write_dataset_manifest(os.path.join(d, D.MANIFEST_FILE), m)
    return d


class DisjointnessTest(unittest.TestCase):
    def test_the_checks_pass_on_a_capped_evaluation_plan_with_training_and_validation(self):
        with tempfile.TemporaryDirectory() as root:
            train = write_capture(os.path.join(root, "a"), P.Cache.get(1001, "train"), "2026-11-01T10:00:00Z",
                                  "2026-11-01T10:17:00Z")
            val = write_capture(os.path.join(root, "b"), P.Cache.get(2001, "val"), "2026-11-01T11:00:00Z",
                                "2026-11-01T11:17:00Z")
            ev = write_capture(os.path.join(root, "c"), P.Cache.get(3201, "eval"), "2026-11-03T10:00:00Z",
                               "2026-11-03T10:19:00Z")
            self.assertEqual(l7_disjoint.check({"train": [train], "val": [val], "eval": [ev]}), [])


if __name__ == "__main__":
    unittest.main()
