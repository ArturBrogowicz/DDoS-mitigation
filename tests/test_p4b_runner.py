"""The P4 runner under --study p4b (eval/p4_runner.py; docs/P4B_DESIGN.md sections 3 to 6 and 10), offline: plans as data and blocks
executed on the fake host of tests/p4_fake_host.py. P4's own plans, settings and records carry none of P4b's keys."""
import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (HERE, REPO, os.path.join(REPO, "eval"), os.path.join(REPO, "ml")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import p4_fake_host as F
import p4_outcome as OUT
import p4_runner as R
import p4_traffic as PT
import p4_validation as V
import p4b_report as REP
import p4b_traffic as PB
import test_p4_runner as TR

import slow_pc

LORIS = ("loris",)
POINT = (5, 256, 2)
SMOKE_POINT = PB.SMOKE_POINT
KNEE = {"loris": 100}


def sha(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def host_at(text, minutes_before=10, **kw):
    """A fake host whose clock reads `minutes_before` before a date of ml/p4b_traffic.py."""
    host = F.FakeHost(**kw)
    host.t = PB.epoch(text) - F.BASE_EPOCH - 60 * minutes_before
    return host


def plan(phase, seed, root="/r", **kw):
    kw.setdefault("families", LORIS)
    kw.setdefault("study", "p4b")
    return R.plan_block(phase, seed, root, **kw)


def p4b_selection(where, point=POINT, sources=None, study="p4b", cap=500):
    path = os.path.join(where, "selection.json")
    keys = {"study": study, "max_bans_per_min": cap} if study else {}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"selection": {"point": list(point)}, "slow_pc_sha256": sha(os.path.join(REPO, "slow_pc.py")), **keys,
                   "settings": {"sources": {"loris": 0, "post": 0, **(sources or KNEE)}, "halvings": 0, "calibration_sha256": sha(R.PLACEHOLDER),
                                "knees_sha256": None, **keys}}, fh)
    return path


def p4b_health_file(where, decision="passed", fmt="p4b-health/1"):
    import p4_health
    path = os.path.join(where, "health.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"format": fmt, "decision": decision, "calibration_sha256": sha(R.PLACEHOLDER), "root": os.path.abspath(where),
                   "index_digest": p4_health.health_index_digest(where)}, fh)
    return path


class PlanTest(unittest.TestCase):
    def setUp(self):
        self.block = plan("campaign", 3101, sources=KNEE, thresholds=POINT)
        self.runs = {r["arm"]: r for r in self.block["runs"]}

    def test_the_arms_of_a_slowloris_campaign(self):
        self.assertEqual(sorted(self.block["order"]), sorted(OUT.arms_of(LORIS)))

    def test_profile_r_with_buffered_uploads(self):
        for arm, run in self.runs.items():
            limited = arm.startswith(("M_", "C_M"))
            self.assertEqual(run["nginx"]["conf"], "nginx_profile_rb_limits.conf" if limited else "nginx_profile_rb.conf", arm)
            self.assertEqual(run["nginx"]["stop"][:3], ["nginx", "-c", os.path.join(REPO, run["nginx"]["conf"])])
            self.assertEqual(sorted(run["provenance"]["files_sha256"]),
                             ["gunicorn_profile_r.py", "nginx_profile_rb.conf", "nginx_profile_rb_limits.conf"])
            self.assertEqual(run["provenance"]["files_sha256"]["nginx_profile_rb.conf"], sha(os.path.join(REPO, "nginx_profile_rb.conf")))

    def test_every_daemon_gets_the_cap(self):
        daemons = {arm: run["daemon"] for arm, run in self.runs.items() if run["daemon"]}
        self.assertEqual(sorted(daemons), ["C_M", "M_def_loris", "M_pc_loris"])
        for arm, d in daemons.items():
            self.assertEqual(d["env"]["SLOW_PC_MAX_BANS_PER_MIN"], "500", arm)
        for arm in ("C", "Cp", "U_loris"):
            self.assertIsNone(self.runs[arm]["daemon"])

    def test_the_shadow_daemons_of_the_validation_and_the_trial_get_it_too(self):
        for phase, seed, kw in (("validation", 4001, {"sources": KNEE}), ("smoke", 9101, {"arms": ["C"]})):
            for run in plan(phase, seed, **kw)["runs"]:
                self.assertEqual(run["daemon"]["env"]["SLOW_PC_MAX_BANS_PER_MIN"], "500", (phase, run["arm"]))

    def test_the_block_the_runs_and_the_settings_name_the_study_and_the_cap(self):
        self.assertEqual((self.block["study"], self.block["max_bans_per_min"]), ("p4b", 500))
        for run in self.runs.values():
            self.assertEqual((run["study"], run["max_bans_per_min"]), ("p4b", 500))
        settings = R.block_settings(self.block)
        self.assertEqual((settings["study"], settings["max_bans_per_min"]), ("p4b", 500))

    def test_the_stream_the_links_and_the_hash_of_the_traffic(self):
        run = self.runs["C"]
        self.assertEqual(run["provenance"]["population"], "2026-12-p4b")
        links = {e["params"]["users"]: e["netem"] for e in run["entities"] if e["p4_role"] == "cgnat"}
        self.assertEqual(links, {12: "mobile_3g", 24: "mobile_bad"})
        code = run["provenance"]["code_sha256"]
        self.assertEqual(code["ml/p4b_traffic.py"], sha(os.path.join(REPO, "ml", "p4b_traffic.py")))
        self.assertEqual(set(code) - set(R.CODE_FILES), {"ml/p4b_traffic.py"})

    def test_p4_carries_none_of_it(self):
        block = R.plan_block("campaign", 3101, "/r", sources=TR.KNEE, thresholds=TR.POINT)
        self.assertNotIn("study", block)
        self.assertNotIn("max_bans_per_min", block)
        settings = R.block_settings(block)
        self.assertFalse({"study", "max_bans_per_min"} & set(settings))
        for run in block["runs"]:
            self.assertFalse({"study", "max_bans_per_min"} & set(run))
            self.assertNotIn("ml/p4b_traffic.py", run["provenance"]["code_sha256"])
            self.assertEqual(sorted(run["provenance"]["files_sha256"]), sorted(R.PROFILE_FILES))
            if run["daemon"]:
                self.assertNotIn("SLOW_PC_MAX_BANS_PER_MIN", run["daemon"]["env"])
            self.assertEqual(run["provenance"]["population"], PT.VERSION)

    def test_describe_names_the_study(self):
        text = R.describe(self.block)
        self.assertTrue(text.startswith("P4b campaign block 3101"))
        self.assertIn("buffered uploads", text)
        self.assertTrue(R.describe(R.plan_block("campaign", 3101, "/r", sources=TR.KNEE, thresholds=TR.POINT)).startswith("P4 campaign"))


class RefusalTest(unittest.TestCase):
    def test_what_p4b_does_not_run(self):
        bad = [lambda: plan("campaign", 3101, sources=KNEE, thresholds=POINT, halvings=1),
               lambda: plan("ladder", 9101, sources=KNEE, family="loris", label="l100r1", halvings=2),
               lambda: plan("campaign", 3101, sources={"loris": 100, "post": 5}, thresholds=POINT, families=("loris", "post")),
               lambda: R.plan_block("campaign", 3101, "/r", sources=KNEE, thresholds=POINT, study="p5")]
        for make in bad:
            with self.assertRaises(R.PlanError):
                make()
        plan("campaign", 3101, sources=KNEE, thresholds=POINT, halvings=0)

    def test_the_trial(self):
        runs = lambda block: {r["arm"]: r for r in block["runs"]}          # noqa: E731
        c, c_m = runs(plan("smoke", 9101, arms=["C", "C_M"], thresholds=SMOKE_POINT)).values()
        self.assertEqual((c["daemon"]["mode"], c["nginx"]["conf"]), ("shadow", "nginx_profile_rb.conf"))
        self.assertEqual((c_m["daemon"]["mode"], c_m["nginx"]["conf"], c_m["enforcing"]), ("pc", "nginx_profile_rb_limits.conf", True))
        [u] = plan("smoke", 9101, arms=["U_loris"], sources={"loris": 500})["runs"]
        self.assertEqual((u["daemon"]["mode"], u["family"], u["enforcing"], u["nginx"]["conf"]), ("shadow", "loris", False, "nginx_profile_rb.conf"))
        self.assertEqual(sum(e["role"] == "attack" for e in u["entities"]), 500)
        [m] = plan("smoke", 9101, arms=["M_pc_loris"], sources={"loris": 250}, thresholds=SMOKE_POINT)["runs"]
        self.assertEqual((m["daemon"]["mode"], m["family"], m["enforcing"], m["nginx"]["conf"], m["thresholds"]),
                         ("pc", "loris", True, "nginx_profile_rb_limits.conf", [20, 16, 6]))
        self.assertEqual(m["daemon"]["env"]["SLOW_PC_ENFORCE"], "1")
        self.assertEqual(sum(e["role"] == "attack" for e in m["entities"]), 250)

    def test_the_trial_is_fixed(self):
        bad = [lambda: plan("smoke", 9102, arms=["C"]),
               lambda: plan("smoke", 9101),                                                                 # no arms named
               lambda: plan("smoke", 9101, arms=["Cp"]),
               lambda: plan("smoke", 9101, arms=["U_post"], sources={"post": 500}),
               lambda: plan("smoke", 9101, arms=["U_loris"], sources={"loris": 250}),
               lambda: plan("smoke", 9101, arms=["M_pc_loris"], sources={"loris": 500}, thresholds=SMOKE_POINT),
               lambda: plan("smoke", 9101, arms=["C", "U_loris"], sources={"loris": 500}),
               lambda: plan("smoke", 9101, arms=["M_pc_loris"], sources={"loris": 250}),                    # needs thresholds
               lambda: plan("smoke", 9101, arms=["M_pc_loris"], sources={"loris": 250}, thresholds=(5, 256, 2))]
        for make in bad:
            with self.assertRaises(R.PlanError):
                make()

    def test_an_m_pc_trial_stays_refused_for_p4(self):
        with self.assertRaises(R.PlanError):
            R.plan_block("smoke", 9101, "/r", arms=["M_pc_loris"], sources={"loris": 250}, thresholds=SMOKE_POINT)

    def test_a_health_step_is_on_a_pilot_seed_and_h0(self):
        for seed in PB.HEALTH_SEEDS:
            block = plan("health", seed, sources={})
            self.assertEqual((block["order"] and sorted(block["order"]), block["label"], block["halvings"]), (["C", "Cp"], "h0", 0))
            self.assertEqual(block["dir"], f"/r/health/b{seed}_a1_h0")
        for bad in (lambda: plan("health", 4001, sources={}), lambda: plan("health", 3101, sources={}),
                    lambda: plan("health", 9101, sources={}, label="h1"), lambda: plan("health", 9101, sources={"loris": 100})):
            with self.assertRaises((R.PlanError, PT.PlanError)):
                bad()
        with self.assertRaises(R.PlanError):
            R.plan_block("health", 9102, "/r", sources={}, families=LORIS)               # P4: the rule's seed only

    def test_the_ladders_seed_map_is_enforced(self):
        levels = PT.FAMILIES["loris"]["levels"]
        for i, level in enumerate(levels):
            for r in (1, 2):
                want = 9101 + ((2 * i + r - 1) % 6)
                self.assertEqual(PB.ladder_seed(i, r), want)
                self.assertEqual(plan("ladder", want, sources={"loris": level}, family="loris", label=f"l{level}r{r}")["seed"], want)
                for seed in PB.HEALTH_SEEDS:
                    if seed != want:
                        with self.assertRaisesRegex(R.PlanError, f"{level}r{r} runs on pilot seed {want}"):
                            plan("ladder", seed, sources={"loris": level}, family="loris", label=f"l{level}r{r}")
        self.assertEqual([[PB.ladder_seed(i, r) for r in (1, 2)] for i in range(6)],
                         [[9101, 9102], [9103, 9104], [9105, 9106], [9101, 9102], [9103, 9104], [9105, 9106]])

    def test_p4_has_no_seed_map(self):
        for seed in (9101, 9104):
            R.plan_block("ladder", seed, "/r", sources={"loris": 100}, family="loris", label="l100r2", families=LORIS)

    def test_the_command_line(self):
        base = ["--phase", "campaign", "--seed", "3101", "--loris", "100", "--thresholds", "5,256,2", "--plan"]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(R.main([*base, "--study", "p4b", "--root", "/nonexistent/p4b"]), 0)
        self.assertIn("P4b campaign block 3101", out.getvalue())
        self.assertIn("SLOW_PC_MAX_BANS_PER_MIN=500", out.getvalue())
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as stop:
            R.main([*base, "--study", "p4b"])
        self.assertEqual(stop.exception.code, 2)
        self.assertIn("--root", err.getvalue())
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(R.main([*base, "--families", "loris,post", "--post", "5", "--study", "p4b", "--root", "/r"]), 2)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(R.main([*base, "--root", "/nonexistent/p4"]), 0)
        self.assertTrue(out.getvalue().startswith("P4 campaign block 3101"))
        self.assertNotIn("SLOW_PC_MAX_BANS_PER_MIN", out.getvalue())

    def test_the_default_root_of_p4_is_what_it_was(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            R.main(["--phase", "smoke", "--seed", "9101", "--arms", "C", "--plan"])
        self.assertIn("/var/tmp/p4_runs/smoke/b9101_a1", out.getvalue())


class HealthFileTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def test_a_passed_file_means_zero_halvings(self):
        block = plan("ladder", 9101, self.root, sources=KNEE, family="loris", label="l100r1", health=p4b_health_file(self.root))
        self.assertEqual(block["halvings"], 0)
        self.assertEqual(block["health"], os.path.join(self.root, "health.json"))

    def test_the_other_files_are_refused(self):
        for kw in ({"decision": "ended"}, {"decision": "run"}, {"decision": "frozen"}, {"fmt": "p4-health/1"}):
            with self.assertRaises(R.PlanError, msg=kw):
                plan("ladder", 9101, self.root, sources=KNEE, family="loris", label="l100r1", health=p4b_health_file(self.root, **kw))
        p4 = TR.health_file(self.root)
        with self.assertRaisesRegex(R.PlanError, "not a p4b-health/1 file"):
            plan("ladder", 9101, self.root, sources=KNEE, family="loris", label="l100r1", health=p4)
        with self.assertRaisesRegex(R.PlanError, "not a p4-health/1 file"):
            R.plan_block("ladder", 9101, self.root, sources=KNEE, family="loris", label="l100r1", families=LORIS,
                         health=p4b_health_file(self.root))

    def test_a_typed_halving_must_be_zero(self):
        with self.assertRaises(R.PlanError):
            plan("ladder", 9101, self.root, sources=KNEE, family="loris", label="l100r1", health=p4b_health_file(self.root), halvings=1)

    def test_a_host_that_measures_needs_the_file(self):
        host = TR.HostThatMeasures(root=False)
        block = plan("ladder", 9101, self.root, sources=KNEE, family="loris", label="l100r1", keep_awake=True, timer_limit_ms=100)
        with self.assertRaisesRegex(R.PlanError, "--health must name"):
            R.check_health(block, host)


class ConditionsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def block(self, **kw):
        return plan("smoke", 9101, self.root, arms=["C"], **kw)

    def test_a_host_that_measures_needs_keep_awake_and_the_100_ms_gate(self):
        host = TR.HostThatMeasures()
        for kw, why in (({}, "--keep-awake"), ({"keep_awake": True}, "--timer-limit-ms 100"),
                        ({"keep_awake": True, "timer_limit_ms": 50}, "--timer-limit-ms 100"), ({"timer_limit_ms": 100}, "--keep-awake")):
            with self.assertRaisesRegex(R.PlanError, why):
                R.run_block(host, self.block(**kw))
            self.assertEqual(host.commands, [], "nothing was started")
        R.check_conditions(self.block(keep_awake=True, timer_limit_ms=100), host)

    def test_a_simulated_host_and_p4_are_exempt(self):
        R.check_conditions(self.block(), F.FakeHost())
        R.check_conditions(R.plan_block("smoke", 9101, self.root, arms=["C"]), TR.HostThatMeasures())


class TrialTest(unittest.TestCase):
    """The health phase of P4b starts, on a host that measures, only after a complete trial in the same root."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = cls.tmp.name
        for arms, sources, label, kw in ((["C", "C_M"], 0, "t1", {}), (["U_loris"], 500, "t2", {}), (["M_pc_loris"], 250, "t3", {})):
            block = plan("smoke", 9101, cls.root, arms=arms, sources={"loris": sources}, label=label,
                         **({"thresholds": SMOKE_POINT} if "C_M" in arms or "M_pc_loris" in arms else {}))
            for arm, res in R.run_block(F.FakeHost(modelled_attackers=6), block):
                assert res["ok"], (arm, res)
        cls.rows = R.read_index(cls.root)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def health(self, root=None):
        return plan("health", 9101, root or self.root, sources={}, keep_awake=True, timer_limit_ms=100)

    def check(self, rows, **kw):
        with mock.patch.object(R, "read_index", return_value=rows):
            R.check_trial(self.health(), kw.get("host") or TR.HostThatMeasures())

    def test_a_complete_trial_lets_it_start(self):
        self.assertEqual(sorted(x["arm"] for x in self.rows), ["C", "C_M", "M_pc_loris", "U_loris"])
        R.check_trial(self.health(), TR.HostThatMeasures())

    def test_an_empty_root_names_the_four_arms(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(R.PlanError) as why:
                host = TR.HostThatMeasures()
                host.t = PB.epoch(PB.LAST_HEALTH_START) - F.BASE_EPOCH - 600
                R.run_block(host, self.health(root))
        for arm in ("C", "C_M", "U_loris", "M_pc_loris"):
            self.assertIn(f"a valid trial run of {arm}", str(why.exception))

    def test_each_missing_or_invalid_run_is_named(self):
        for arm in ("C", "C_M", "U_loris", "M_pc_loris"):
            rows = [x for x in self.rows if x["arm"] != arm]
            with self.assertRaisesRegex(R.PlanError, f"missing a valid trial run of {arm}$"):
                self.check(rows)
            rows = [{**x, "valid": False} if x["arm"] == arm else x for x in self.rows]
            with self.assertRaisesRegex(R.PlanError, f"missing a valid trial run of {arm}$"):
                self.check(rows)

    def test_the_newest_valid_m_pc_run_must_show_both_signs(self):
        m = next(x for x in self.rows if x["arm"] == "M_pc_loris")
        newer = {**m, "attempt": 2, "dir": "smoke/b9101_a2_t4/M_pc_loris"}
        for signs, ok in ((True, True), (False, False)):
            with mock.patch("p4_smoke.enforcement", return_value={"both_signs": signs, "sign_i_a_closed_attack_connection_is_gone": signs,
                                                                  "sign_ii_an_attack_address_banned_by_l4_slowconn_pc": signs}) as read:
                if ok:
                    self.check([*self.rows, newer])
                else:
                    with self.assertRaisesRegex(R.PlanError, "both signs of enforcement in the newest valid M_pc_loris run "
                                                             r"\(smoke/b9101_a2_t4/M_pc_loris\)"):
                        self.check([*self.rows, newer])
                self.assertEqual(read.call_args.args[0], os.path.join(self.root, "smoke/b9101_a2_t4/M_pc_loris"))
        with mock.patch("p4_smoke.enforcement", return_value={"both_signs": True}):          # an invalid newer run is not the newest valid one
            self.check([*self.rows, {**newer, "valid": False}])

    def test_a_run_without_signs_is_refused_for_real(self):
        with tempfile.TemporaryDirectory() as root:
            for arms, sources, label in ((["C", "C_M"], 0, "t1"), (["U_loris"], 500, "t2"), (["M_pc_loris"], 250, "t3")):
                block = plan("smoke", 9101, root, arms=arms, sources={"loris": sources}, label=label,
                             **({"thresholds": SMOKE_POINT} if "C_M" in arms or "M_pc_loris" in arms else {}))
                R.run_block(F.FakeHost(modelled_attackers=0 if label == "t3" else 6), block)
            with self.assertRaisesRegex(R.PlanError, "both signs of enforcement"):
                R.check_trial(self.health(root), TR.HostThatMeasures())

    def test_the_first_step_only_and_not_on_a_simulated_host_or_for_p4(self):
        health = {"phase": "health", "block": 9101, "attempt": 1, "label": "h0", "arm": "C", "valid": True, "dir": "health/b9101_a1_h0/C"}
        self.check([health])
        with tempfile.TemporaryDirectory() as root:
            R.check_trial(self.health(root), F.FakeHost())
            R.check_trial(R.plan_block("health", 9101, root, sources={}, families=LORIS), TR.HostThatMeasures())
            R.check_trial(plan("smoke", 9101, root, arms=["C"]), TR.HostThatMeasures())

    LATE = "tpcw_browsing_3 was launched 14.2 s late (more than 10 s)"
    FEW = "the attack opened 712 of its 3000 connections, under the floor of 900 (as registered)"

    def test_a_500_source_run_invalid_only_for_not_being_reachable_counts(self):
        def counts(valid, *reasons):
            return R.u_loris_500_counts({"valid": valid, "reasons": list(reasons)})
        self.assertTrue(counts(True))
        self.assertTrue(counts(False, self.LATE))
        self.assertTrue(counts(False, self.LATE, self.FEW))
        self.assertFalse(counts(False, self.LATE, "nginx was not alive at the end of the run"))
        self.assertFalse(counts(False, "the attack opened 712 of its 1500 connections, under the floor of 750"))
        self.assertFalse(counts(False))

    def test_the_two_reasons_are_the_ones_the_runner_writes(self):
        stall = {"views_over_bound": 0, "no_records": [], "largest_launch_lag_s": 14.2, "late_launch": "tpcw_browsing_3"}
        self.assertTrue(R.not_reachable({"valid": False, "reasons": R.stall_reasons(stall)}))
        with tempfile.TemporaryDirectory() as root:
            [(_arm, res)] = R.run_block(F.FakeHost(attack_opened_share=0.2, modelled_attackers=1),
                                        plan("smoke", 9101, root, arms=["U_loris"], sources={"loris": 500}, label="t2"))
            self.assertFalse(res["ok"])
            row = R.read_index(root)[-1]
            self.assertTrue(R.not_reachable(row), row["reasons"])

    def test_not_reachable_lets_the_health_phase_start_is_not_repeated_and_ends_the_ladder_at_400(self):
        gone = {**next(x for x in self.rows if x["arm"] == "U_loris"), "valid": False, "reasons": [self.FEW]}
        rows = [*(x for x in self.rows if x["arm"] != "U_loris"), gone]
        self.check(rows)
        with mock.patch.object(R, "read_index", return_value=rows):
            with self.assertRaisesRegex(R.PlanError, "500 sources are not reachable.*not repeated"):
                R.check_attempt(plan("smoke", 9101, self.root, arms=["U_loris"], sources={"loris": 500}, label="t9"))
            top = plan("ladder", PB.ladder_seed(5, 1), self.root, sources={"loris": 500}, family="loris", label="l500r1")
            with self.assertRaisesRegex(R.PlanError, "the ladder's top is 400"):
                R.check_ladder_order(top)


class RootTest(unittest.TestCase):
    """A root holds one study, smoke included."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def test_each_study_refuses_the_other_in_the_same_root(self):
        R.run_block(F.FakeHost(), plan("smoke", 9101, self.root, arms=["C"], label="a"))
        with self.assertRaisesRegex(R.PlanError, "holds blocks of the study p4b"):
            R.run_block(F.FakeHost(), R.plan_block("smoke", 9101, self.root, arms=["C"], label="b"))
        R.run_block(F.FakeHost(), plan("smoke", 9101, self.root, arms=["C_M"], label="c", thresholds=SMOKE_POINT))
        other = os.path.join(self.root, "p4")
        R.run_block(F.FakeHost(), R.plan_block("smoke", 9101, other, arms=["C"], label="b"))
        with self.assertRaisesRegex(R.PlanError, "holds blocks of the study p4,"):
            R.run_block(F.FakeHost(), plan("smoke", 9101, other, arms=["C"], label="a"))

    def test_block_json_and_the_manifest_carry_the_study(self):
        R.run_block(F.FakeHost(), plan("smoke", 9101, self.root, arms=["C"], label="a"))
        base = os.path.join(self.root, "smoke", "b9101_a1_a")
        with open(os.path.join(base, "block.json"), encoding="utf-8") as fh:
            meta = json.load(fh)
        self.assertEqual((meta["study"], meta["max_bans_per_min"], meta["settings"]["study"], meta["settings"]["max_bans_per_min"]),
                         ("p4b", 500, "p4b", 500))
        with open(os.path.join(base, "C", "manifest.json"), encoding="utf-8") as fh:
            man = json.load(fh)
        self.assertEqual((man["study"], man["max_bans_per_min"]), ("p4b", 500))
        with open(os.path.join(base, "C", "slow_pc_manifest.json"), encoding="utf-8") as fh:
            sm = json.load(fh)
        self.assertEqual((sm["study"], sm["max_bans_per_min"]), ("p4b", 500))
        self.assertEqual(sm["daemon"], {"HEURISTIC_PROFILE": "tolerant", "SLOW_PC": "1", "SLOW_PC_ENFORCE": "0"})

    def test_p4_leaves_none_of_it(self):
        R.run_block(F.FakeHost(), R.plan_block("smoke", 9101, self.root, arms=["C"], label="a"))
        base = os.path.join(self.root, "smoke", "b9101_a1_a")
        for name in ("block.json", os.path.join("C", "manifest.json"), os.path.join("C", "slow_pc_manifest.json")):
            with open(os.path.join(base, name), encoding="utf-8") as fh:
                text = fh.read()
            self.assertNotIn("max_bans_per_min", text, name)
            self.assertNotIn('"study"', text, name)


class DaemonCapTest(unittest.TestCase):
    """A run with a daemon is invalid unless the daemon's start event says it ran under the cap."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def run_m_pc(self, **kw):
        block = plan("smoke", 9101, self.root, arms=["M_pc_loris"], sources={"loris": 250}, thresholds=SMOKE_POINT, label=kw.pop("label", "m"))
        [(arm, res)] = R.run_block(F.FakeHost(modelled_attackers=4, **kw), block)
        self.assertEqual(arm, "M_pc_loris")
        return res

    def test_the_fake_daemon_reports_the_cap_it_runs_under(self):
        res = self.run_m_pc()
        self.assertEqual(res["reasons"], [])
        [row] = [x for x in R.read_index(self.root)]
        self.assertTrue(row["valid"])
        with open(os.path.join(self.root, "smoke", "b9101_a1_m", "M_pc_loris", "ban_events.jsonl"), encoding="utf-8") as fh:
            [start] = [e for e in map(json.loads, fh) if e["kind"] == "start"]
        self.assertEqual(start["thresholds"]["slow_pc_max_bans_per_min"], 500)

    def test_a_daemon_that_does_not_say_or_says_another_cap_is_invalid(self):
        for k, (cap, said) in enumerate(((None, "no start event|\\[None\\]"), (20, "\\[20\\]"))):
            res = self.run_m_pc(daemon_cap=cap, label=f"x{k}")
            self.assertFalse(res["ok"], cap)
            self.assertRegex(" ".join(res["reasons"]), "slow_pc_max_bans_per_min = 500")
            self.assertRegex(" ".join(res["reasons"]), said)

    def test_a_shadow_daemon_is_held_to_it_too_and_p4_is_not(self):
        [(_a, res)] = R.run_block(F.FakeHost(daemon_cap=None), plan("smoke", 9101, self.root, arms=["C"], label="s"))
        self.assertFalse(res["ok"])
        other = os.path.join(self.root, "p4")
        [(_a, res)] = R.run_block(F.FakeHost(daemon_cap=None), R.plan_block("smoke", 9101, other, arms=["C"], label="s"))
        self.assertTrue(res["ok"], res)

    def test_the_cap_reaches_the_rule(self):
        host = F.FakeHost()
        daemon = mock.Mock(env={"SLOW_PC_MAX_BANS_PER_MIN": "500"})
        self.assertEqual(host.cap_of(daemon), 500)
        self.assertEqual(host.cap_of(mock.Mock(env={})), slow_pc.MAX_BANS_PER_MIN)
        self.run_m_pc()
        self.assertEqual(slow_pc.MAX_BANS_PER_MIN, 20, "restored after the polls")


def address_of(block, role, arm="U_loris"):
    """The first address of the run's labels that has `role`."""
    roles = next(r["roles"] for r in block["runs"] if r["arm"] == arm)
    return sorted(ip for ip, x in roles.items() if x == role)[0]


def slurp(path):
    with open(path, "rb") as fh:
        return fh.read()


def add_event(root, row_dir, **event):
    """Append an event to the ban events a run left, as the daemon would have written it."""
    with open(os.path.join(root, row_dir, "ban_events.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"t_wall": 1.0, **event}) + "\n")


class ForeignBansTest(unittest.TestCase):
    """docs/P4B_DESIGN.md section 13, 2026-12-24 (5): the daemon's ban of an address that is not an attacker's makes a validation run invalid."""
    ROLES = {"10.0.0.1": "attack", "10.0.0.2": "api_bulk", "10.0.0.3": "cgnat"}

    def test_only_what_the_daemon_enforced_counts(self):
        events = [{"kind": "ban", "ip": "10.0.0.1", "engine": "l4_slowconn_pc", "enforced": True},      # an attacker's
                  {"kind": "ban", "ip": "10.0.0.2", "engine": "l4_lowsyn", "enforced": True},
                  {"kind": "ban", "ip": "10.0.0.3", "engine": "l4_syn", "enforced": False},             # the backend failed: no ban
                  {"kind": "slow_pc_would_ban", "ip": "10.0.0.3", "value": 6},                          # the shadow rule only recorded it
                  {"kind": "slow_pc_close", "ip": "10.0.0.3", "enforced": True}, {"kind": "start"}]
        self.assertEqual(R.foreign_bans(events, self.ROLES), ["10.0.0.2"])
        self.assertEqual(R.foreign_bans(events[:1] + events[2:], self.ROLES), [])
        self.assertEqual(R.foreign_bans([], self.ROLES), [])
        self.assertEqual(R.foreign_bans(None, self.ROLES), [])

    def test_an_address_without_a_role_counts_and_so_does_a_poll(self):
        events = [{"kind": "ban", "ip": "10.9.9.9", "engine": "l4_syn", "enforced": True}]
        self.assertEqual(R.foreign_bans(events, self.ROLES), ["10.9.9.9"])
        polls = [{"t": 1.0, "banned": ["10.0.0.1"]}, {"t": 2.0, "banned": ["10.0.0.3", "10.0.0.1"]}, {"t": 3.0}]
        self.assertEqual(R.foreign_bans([], self.ROLES, polls), ["10.0.0.3"])
        self.assertEqual(R.foreign_bans(events, self.ROLES, polls), ["10.0.0.3", "10.9.9.9"])

    def test_the_reason_names_the_addresses_with_role_and_engine(self):
        events = [{"kind": "ban", "ip": "10.0.0.2", "engine": "l4_lowsyn", "enforced": True}]
        why = R.foreign_ban_reason(["10.0.0.2", "10.9.9.9"], self.ROLES, events)
        for part in ("10.0.0.2 (api_bulk, l4_lowsyn)", "10.9.9.9 (no role)", "reader refuses", "docs/P4B_DESIGN.md section 13, 2026-12-24 (5)"):
            self.assertIn(part, why)

    def test_the_runner_and_the_reader_agree(self):
        cases = {"an attacker": ["10.0.0.1"], "a benign address": ["10.0.0.2"], "an address without a role": ["10.9.9.9"], "nothing": [],
                 "attacker and benign": ["10.0.0.1", "10.0.0.3"]}
        for name, banned in cases.items():
            polls = [{"t": 1.0, "ss": None, "banned": []}, {"t": 2.0, "ss": None, "banned": banned}]
            foreign = R.foreign_bans([], self.ROLES, polls)
            with self.subTest(name):
                if foreign:
                    with self.assertRaisesRegex(ValueError, "not attackers"):
                        V.score_run(polls, self.ROLES)
                else:
                    V.score_run(polls, self.ROLES)


class ForeignBanRunTest(unittest.TestCase):
    """What a run, the index and the repeat rule do with such a ban."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def validation(self, seed=4001, attempt=1, root=None, **host):
        block = plan("validation", seed, root or self.root, sources=KNEE, attempt=attempt)
        return block, R.run_block(F.FakeHost(poll_every_s=5.0, modelled_attackers=4, **host), block)

    def invalidate(self, seed=4001, attempt=1, arm="U_loris", engine="l4_lowsyn"):
        """What the attempt of 2026-12-24 looked like: valid in the index, a legitimate address banned in its events."""
        block = plan("validation", seed, self.root, sources=KNEE)
        add_event(self.root, f"validation/b{seed}_a{attempt}/{arm}", kind="ban", ip=address_of(block, "api_bulk"), engine=engine, enforced=True)

    def test_a_validation_run_with_a_benign_address_banned_is_invalid(self):
        ip = address_of(plan("validation", 4001, self.root, sources=KNEE), "api_bulk")
        for engine in ("l4_lowsyn", "l4_slowconn_pc"):
            with self.subTest(engine=engine):
                _b, res = self.validation(root=tempfile.mkdtemp(dir=self.root), bans=[(ip, engine)])
                self.assertEqual([r["ok"] for _a, r in res], [False, False])
                for _a, r in res:
                    self.assertRegex(" ".join(r["reasons"]), "banned .*api_bulk, " + engine)
                    self.assertIn("section 13, 2026-12-24 (5)", " ".join(r["reasons"]))

    def test_an_address_without_a_role_banned_is_invalid(self):
        _b, res = self.validation(bans=[("10.99.99.99", "l4_syn")])
        self.assertEqual([r["ok"] for _a, r in res], [False, False])
        self.assertIn("10.99.99.99 (no role", " ".join(res[0][1]["reasons"]))

    def test_the_rules_own_decisions_and_the_attackers_bans_leave_it_valid(self):
        block = plan("validation", 4001, self.root, sources=KNEE)
        for name, host, want in (("would-ban of a benign address", {"would_bans": [address_of(block, "api_bulk")]}, [True, True]),
                                 ("ban of an attacker", {"bans": [(address_of(block, "attack"), "l4_slowconn_pc")]}, [True, False]),   # C has no attacker
                                 ("nothing", {}, [True, True])):
            with self.subTest(name):
                root = tempfile.mkdtemp(dir=self.root)
                res = R.run_block(F.FakeHost(poll_every_s=5.0, modelled_attackers=4, **host), plan("validation", 4001, root, sources=KNEE))
                self.assertEqual([r["ok"] for _a, r in res], want, res)

    def test_p4_the_trial_the_ladder_and_the_campaign_keep_their_behaviour(self):
        def ban_of(block):
            return {"bans": [(address_of(block, "api_bulk", arm=block["order"][0]), "l4_lowsyn")]}
        p4 = R.plan_block("validation", 4001, os.path.join(self.root, "p4"), sources={"loris": 100}, families=LORIS)
        smoke = plan("smoke", 9101, self.root, arms=["C"], label="t")
        ladder = plan("ladder", 9101, self.root, sources=KNEE, family="loris", label="l100r1")
        campaign = plan("campaign", 3101, self.root, sources=KNEE, thresholds=POINT, arms=["C"], selection=p4b_selection(self.root))
        for name, block in (("P4 validation", p4), ("trial", smoke), ("ladder", ladder), ("campaign", campaign)):
            with self.subTest(name):
                host = host_at(PB.LAST_CAMPAIGN_START, 60, poll_every_s=5.0, modelled_attackers=4, **ban_of(block))
                res = R.run_block(host, block)
                self.assertTrue(all(r["ok"] for _a, r in res), res)
        rows = R.read_index(self.root)
        self.assertTrue(rows and all(x["valid"] for x in rows))

    def test_the_index_reads_an_earlier_attempt_as_invalid_and_rewrites_nothing(self):
        self.validation(4001)
        self.validation(4002)
        files = [os.path.join(self.root, "index.jsonl"), os.path.join(self.root, "validation", "b4001_a1", "U_loris", "run.json")]
        before = [slurp(f) for f in files]
        self.assertTrue(all(x["valid"] for x in R.read_index(self.root)))
        self.invalidate(4001)
        rows = {(x["block"], x["arm"]): x for x in R.read_index(self.root)}
        bad = rows[(4001, "U_loris")]
        self.assertFalse(bad["valid"])
        self.assertTrue(bad["ended"])
        self.assertRegex(" ".join(bad["reasons"]), "api_bulk, l4_lowsyn.*reader refuses")
        self.assertEqual([k for k, x in rows.items() if x["valid"]], [(4001, "C"), (4002, "U_loris"), (4002, "C")])
        self.assertEqual(before, [slurp(f) for f in files])

    def test_the_index_leaves_the_row_as_its_line_says_when_it_cannot_tell(self):
        self.validation(4001)
        run = os.path.join(self.root, "validation", "b4001_a1", "U_loris")
        block = plan("validation", 4001, self.root, sources=KNEE)
        ip = address_of(block, "api_bulk")

        def valid():
            return next(x for x in R.read_index(self.root) if x["arm"] == "U_loris")["valid"]
        add_event(self.root, "validation/b4001_a1/U_loris", kind="slow_pc_would_ban", ip=ip, value=6)
        add_event(self.root, "validation/b4001_a1/U_loris", kind="ban", ip=ip, engine="l4_syn", enforced=False)
        add_event(self.root, "validation/b4001_a1/U_loris", kind="ban", ip=address_of(block, "attack"), engine="l4_slowconn_pc", enforced=True)
        self.assertTrue(valid(), "only the rule's records, a failed ban and an attacker's")
        add_event(self.root, "validation/b4001_a1/U_loris", kind="ban", ip=ip, engine="l4_lowsyn", enforced=True)
        self.assertFalse(valid())
        path = os.path.join(run, "slow_pc_manifest.json")
        with open(path, encoding="utf-8") as fh:
            man = json.load(fh)
        for name, key in (("another study", "study"), ("no roles", "roles")):
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({k: v for k, v in man.items() if k != key}, fh)
            self.assertTrue(valid(), name)
        os.remove(os.path.join(run, "slow_pc_manifest.json"))
        self.assertTrue(valid(), "no manifest")
        with open(os.path.join(run, "slow_pc_manifest.json"), "w", encoding="utf-8") as fh:
            json.dump(man, fh)
        os.rename(os.path.join(run, "ban_events.jsonl"), os.path.join(run, "ban_events.moved"))
        self.assertTrue(valid(), "no ban events")
        with open(os.path.join(run, "ban_events.jsonl"), "w", encoding="utf-8") as fh:
            fh.write("not json\n")
        self.assertTrue(valid(), "unreadable ban events")

    def test_only_a_validation_row_of_p4b_is_read_that_way(self):
        smoke = plan("smoke", 9101, self.root, arms=["C"], label="t")
        R.run_block(F.FakeHost(), smoke)
        add_event(self.root, "smoke/b9101_a1_t/C", kind="ban", ip=address_of(smoke, "api_bulk", arm="C"), engine="l4_lowsyn", enforced=True)
        self.assertTrue(all(x["valid"] for x in R.read_index(self.root)))
        other = os.path.join(self.root, "p4")
        p4 = R.plan_block("validation", 4001, other, sources={"loris": 100}, families=LORIS)
        R.run_block(F.FakeHost(poll_every_s=5.0, modelled_attackers=4), p4)
        add_event(other, "validation/b4001_a1/U_loris", kind="ban", ip=address_of(p4, "api_bulk"), engine="l4_lowsyn", enforced=True)
        self.assertTrue(all(x["valid"] for x in R.read_index(other)))

    def test_the_repeat_rule_counts_such_an_attempt(self):
        self.validation(4001)
        self.validation(4002)
        self.invalidate(4001)
        R.check_attempt(plan("validation", 4001, self.root, sources=KNEE, attempt=2))
        with self.assertRaisesRegex(R.PlanError, "had every needed arm valid"):             # a seed without such a ban is not repeated
            R.check_attempt(plan("validation", 4002, self.root, sources=KNEE, attempt=2))
        self.validation(4001, 2)
        with self.assertRaisesRegex(R.PlanError, "had every needed arm valid"):
            R.check_attempt(plan("validation", 4001, self.root, sources=KNEE, attempt=3))

    def test_at_most_twice(self):
        for a in (1, 2, 3):
            self.validation(4001, a)
            self.invalidate(4001, a)
        with self.assertRaisesRegex(R.PlanError, "not completed: invalid runs"):
            R.check_attempt(plan("validation", 4001, self.root, sources=KNEE, attempt=4))

    def test_the_reader_judges_the_later_valid_attempt(self):
        self.validation(4001)
        self.validation(4002)
        self.invalidate(4002)
        with self.assertRaisesRegex(ValueError, "seed 4002: no attempt"):       # nothing valid: it says so and scores nothing
            V.runs_from_index(self.root)
        self.validation(4002, 2)
        self.invalidate(4001)
        self.validation(4001, 2)
        manifests, attempts = V.runs_from_index(self.root)
        self.assertEqual(attempts, [{"seed": 4001, "judged": 2, "superseded": [1]}, {"seed": 4002, "judged": 2, "superseded": [1]}])
        self.assertTrue(all("_a2" in m for m in manifests))

    def test_the_report_lists_it_as_invalid_with_its_reason(self):
        self.validation(4001)
        self.invalidate(4001)
        rep = REP.report(self.root)
        [bad] = rep["invalid_runs"]
        self.assertEqual((bad["arm"], bad["phase"]), ("U_loris", "validation"))
        self.assertRegex(" ".join(bad["reasons"]), "reader refuses")
        self.assertIn("INVALID", "\n".join(REP.lines(rep)))


class AttemptTest(unittest.TestCase):
    def row(self, arm, attempt, valid, phase, block, label=""):
        return {"phase": phase, "block": block, "attempt": attempt, "label": label, "arm": arm, "valid": valid,
                "dir": f"{phase}/b{block}_a{attempt}{'_' + label if label else ''}/{arm}"}

    def check(self, rows, block):
        with mock.patch.object(R, "read_index", return_value=rows):
            R.check_attempt(block)

    def test_the_trial_has_one_repeat_of_a_run(self):
        rows = [self.row("C", a, False, "smoke", 9101, "s1") for a in (1, 2)]
        self.check(rows[:1], plan("smoke", 9101, arms=["C"], label="s1", attempt=2))
        with self.assertRaisesRegex(R.PlanError, "whatever the label"):
            self.check(rows, plan("smoke", 9101, arms=["C"], label="s1", attempt=3))
        self.check(rows, R.plan_block("smoke", 9101, "/r", arms=["C"], label="s1", attempt=3))          # P4 asks nothing of a smoke

    def test_a_new_label_does_not_get_around_it(self):
        rows = [self.row("C_M", 1, True, "smoke", 9101, "a"), self.row("C_M", 1, False, "smoke", 9101, "b"),
                self.row("U_loris", 1, True, "smoke", 9101, "a")]
        with self.assertRaisesRegex(R.PlanError, "C_M has run 2 times"):
            self.check(rows, plan("smoke", 9101, arms=["C_M"], label="c", thresholds=SMOKE_POINT))
        self.check(rows, plan("smoke", 9101, arms=["U_loris"], sources={"loris": 500}, label="c"))       # its first repeat, C_M being invalid
        with self.assertRaisesRegex(R.PlanError, "C_M has run 2 times"):                                # a block holding it among others
            self.check(rows, plan("smoke", 9101, arms=["C", "C_M"], label="d", thresholds=SMOKE_POINT))
        self.check(rows, R.plan_block("smoke", 9101, "/r", arms=["C_M"], label="c", thresholds=SMOKE_POINT))

    def test_nothing_is_repeated_while_the_trial_has_no_defect(self):
        def smoke(arm, valid=True, reasons=(), attempt=1):
            return {**self.row(arm, attempt, valid, "smoke", 9101, "a"), "reasons": list(reasons)}
        def again(arm):
            loris = PB.SMOKE_SOURCES[arm]
            return plan("smoke", 9101, arms=[arm], sources={"loris": loris}, label="b", **({"thresholds": SMOKE_POINT} if arm in ("C_M", "M_pc_loris") else {}))
        whole = [smoke(a) for a in PB.SMOKE_SOURCES]
        def signs(ok):
            return mock.patch("p4_smoke.enforcement", return_value={"both_signs": ok})
        for arm in PB.SMOKE_SOURCES:
            with self.subTest(arm=arm), signs(True), self.assertRaisesRegex(R.PlanError, "no defect to correct"):
                self.check(whole, again(arm))
            with self.subTest(arm=arm), signs(False):               # a sign is missing: the corrected trial may be repeated, every run of it
                self.check(whole, again(arm))
        with self.assertRaisesRegex(R.PlanError, "no defect to correct"):        # M_pc_loris has not run yet
            self.check(whole[:3], again("U_loris"))
        self.check(whole[:2], again("U_loris"))                                 # a first run is no repeat
        late = smoke("U_loris", False, ["x was launched 11.0 s late (more than 10 s)"])
        with self.assertRaisesRegex(R.PlanError, "no defect to correct"):        # not reachable is a reading, not a defect
            self.check([smoke("C"), late], again("C"))
        with mock.patch("p4_smoke.enforcement", side_effect=OSError("gone")):   # an unreadable record is a missing sign
            self.check(whole, again("M_pc_loris"))

    def test_a_block_with_an_invalid_run_is_repeated_at_most_twice(self):
        for phase, seed, kw in (("validation", 4001, {"sources": KNEE}),
                                ("ladder", 9101, {"sources": KNEE, "family": "loris", "label": "l100r1"})):
            label = kw.get("label", "")
            arms = ("C", "U_loris") if phase == "ladder" else slow_pc.VALIDATION_RUNS
            arms = [a for a in arms if a != "U_post"]
            rows = [self.row(arm, a, not (arm == "U_loris" and a <= 3), phase, seed, label) for a in (1, 2, 3) for arm in arms]
            self.check(rows[:len(arms) * 2], plan(phase, seed, attempt=3, **kw))
            with self.assertRaisesRegex(R.PlanError, "not completed: invalid runs"):
                self.check(rows, plan(phase, seed, attempt=4, **kw))
            old = R.plan_block(phase, seed, "/r", attempt=4, families=LORIS, **kw)                       # P4 has no such limit
            self.check(rows, old)

    def test_the_campaign_keeps_p4s_rule(self):
        rows = [self.row(arm, a, not (arm == "U_loris" and a <= 3), "campaign", 3101) for a in (1, 2, 3) for arm in OUT.arms_of(LORIS)]
        sel = p4b_selection(tempfile.mkdtemp())
        self.check(rows[:len(rows) * 2 // 3], plan("campaign", 3101, sources=KNEE, thresholds=POINT, attempt=3, selection=sel))
        with self.assertRaisesRegex(R.PlanError, "2 re-runs, at most 2"):
            self.check(rows, plan("campaign", 3101, sources=KNEE, thresholds=POINT, attempt=4, selection=sel))


class DeadlineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def health(self, **kw):
        return plan("health", 9101, self.root, sources={}, **kw)

    def campaign(self, seed=3101):
        return plan("campaign", seed, self.root, sources=KNEE, thresholds=POINT, arms=["C"], selection=p4b_selection(self.root))

    def test_no_health_step_starts_after_the_end_of_26_december(self):
        R.check_deadline(self.health(), host_at(PB.LAST_HEALTH_START, minutes_before=1))
        with self.assertRaisesRegex(R.PlanError, "not completed: time"):
            R.check_deadline(self.health(), host_at(PB.LAST_HEALTH_START, minutes_before=-1))
        with self.assertRaises(R.PlanError):
            R.run_block(host_at(PB.LAST_HEALTH_START, minutes_before=-1), self.health())
        self.assertEqual(os.listdir(self.root), [], "refused before anything was written")

    def test_the_first_campaign_block_not_after_the_end_of_28_december(self):
        late = host_at(PB.LAST_CAMPAIGN_START, minutes_before=-1)
        R.check_deadline(self.campaign(), host_at(PB.LAST_CAMPAIGN_START, minutes_before=1))
        with self.assertRaisesRegex(R.PlanError, "not completed: time"):
            R.check_deadline(self.campaign(), late)

    def test_a_later_campaign_block_is_not_held_to_it(self):
        row = {"phase": "campaign", "block": 3101, "attempt": 1, "label": "", "arm": "C", "valid": True, "dir": "campaign/b3101_a1/C"}
        with mock.patch.object(R, "read_index", return_value=[row]):
            R.check_deadline(self.campaign(3102), host_at(PB.LAST_CAMPAIGN_START, minutes_before=-600))

    def test_the_other_phases_and_p4_have_no_such_date(self):
        late = host_at(PB.LAST_CAMPAIGN_START, minutes_before=-1000)
        R.check_deadline(plan("smoke", 9101, self.root, arms=["C"]), late)
        R.check_deadline(plan("validation", 4001, self.root, sources=KNEE), late)
        R.check_deadline(R.plan_block("health", 9101, self.root, sources={}), late)

    def test_the_time_is_the_hosts(self):
        host = host_at(PB.LAST_HEALTH_START, minutes_before=5)
        self.assertEqual(host.time(), PB.epoch(PB.LAST_HEALTH_START) - 300)
        host.t += 600
        with self.assertRaises(R.PlanError):
            R.check_deadline(self.health(), host)


class SelectionAndKneesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def test_a_campaign_refuses_a_selection_of_another_study_or_cap(self):
        R.check_selection(plan("campaign", 3101, self.root, sources=KNEE, thresholds=POINT, selection=p4b_selection(self.root)))
        for kw in ({"study": None, "cap": None}, {"cap": 20}, {"cap": 100}):
            sel = p4b_selection(self.root, **kw)
            with self.assertRaisesRegex(R.PlanError, "study"):
                R.check_selection(plan("campaign", 3101, self.root, sources=KNEE, thresholds=POINT, selection=sel))
        sel = p4b_selection(self.root)
        with self.assertRaisesRegex(R.PlanError, "study"):
            R.check_selection(R.plan_block("campaign", 3101, self.root, sources=TR.KNEE, thresholds=POINT, selection=sel))

    def test_a_p4_selection_still_passes_for_p4(self):
        sel = TR.selection_file(self.root)
        R.check_selection(R.plan_block("campaign", 3101, self.root, sources=TR.KNEE, thresholds=TR.POINT, selection=sel))

    def test_a_ladder_of_another_study_is_refused(self):
        for study, other, want in (("p4b", None, "study p4,"), ("p4b", "p4b", None), (None, "p4b", "study p4b,")):
            path = TR.knees_file(self.root, levels={"post": None}, name="k.json")
            with open(path, encoding="utf-8") as fh:
                rec = json.load(fh)
            rec["family_set"] = ["loris"]
            if other:
                rec["study"] = other
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(rec, fh)
            block = plan("validation", 4001, self.root, sources=KNEE, knees=path) if study else \
                R.plan_block("validation", 4001, self.root, sources={"loris": 100}, knees=path, families=LORIS)
            if want:
                with self.assertRaisesRegex(R.PlanError, want):
                    R.check_knees(block, F.FakeHost())
            else:
                R.check_knees(block, F.FakeHost())


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class AttackFileLimitTest(unittest.TestCase):
    """docs/P4B_DESIGN.md section 13, 2026-12-25 (6) (a): each attack generator of P4b starts with a soft and hard limit of 65,536 open
    files, as the harm benchmark's engines do; nothing else of a launch, and nothing of P4's, changes."""
    HEAD = ["prlimit", "--nofile=65536:65536", "--"]

    def blocks(self):
        return [plan("campaign", 3101, sources=KNEE, thresholds=POINT), plan("validation", 4001, sources=KNEE),
                plan("ladder", 9101, sources=KNEE, family="loris", label="l100r1"),
                plan("smoke", 9101, arms=["U_loris"], sources={"loris": 500}),
                plan("smoke", 9101, arms=["M_pc_loris"], sources={"loris": 250}, thresholds=SMOKE_POINT)]

    def test_the_limit_is_65536_soft_and_hard(self):
        self.assertEqual(R.ATTACK_NOFILE, 65536)

    def test_every_attack_launch_of_p4b_runs_under_prlimit_and_no_other(self):
        attacks = 0
        for block in self.blocks():
            for run in block["runs"]:
                for x in run["launches"]:
                    if x["role"] == "attack":
                        attacks += 1
                        self.assertEqual(x["argv"][:3], self.HEAD, (run["arm"], x["entity_id"]))
                        self.assertEqual(x["argv"][3:6], ["taskset", "-c", "3-6"])
                    else:
                        self.assertEqual(x["argv"][:3], ["taskset", "-c", "7"], (run["arm"], x["entity_id"]))
                        self.assertNotIn("prlimit", x["argv"])
        self.assertGreater(attacks, 0)

    def test_a_launch_differs_from_what_it_was_by_the_prefix_only(self):
        for block in self.blocks():
            for run in block["runs"]:
                bare = R.launches_of(run["entities"], run["out"], R.PYTHON)
                self.assertEqual(len(bare), len(run["launches"]))
                for was, now in zip(bare, run["launches"]):
                    self.assertEqual({k: v for k, v in now.items() if k != "argv"}, {k: v for k, v in was.items() if k != "argv"})
                    self.assertEqual(now["argv"], (self.HEAD if now["role"] == "attack" else []) + was["argv"])

    def test_p4_and_the_callers_of_gen_argv_are_unchanged(self):
        block = R.plan_block("campaign", 3101, "/r", sources=TR.KNEE, thresholds=TR.POINT)
        for run in block["runs"]:
            self.assertEqual(run["launches"], R.launches_of(run["entities"], run["out"], R.PYTHON))
            for x in run["launches"]:
                self.assertNotIn("prlimit", x["argv"])
                self.assertEqual(x["argv"][0], "taskset")
        e = next(e for e in block["runs"][0]["entities"] if e["role"] == "attack")
        self.assertEqual(R.gen_argv(e, "/o", "/py", cpus="3-5")[:3], ["taskset", "-c", "3-5"])


class RepeatTrialTest(unittest.TestCase):
    """2026-12-25 (6) (c): on seed 9101 the trial's smoke block of M_pc_loris alone may also run at 20, 16, 2; every other combination of
    thresholds and arms is refused as before."""

    def smoke(self, arms=("M_pc_loris",), sources=250, seed=9101, study="p4b", **kw):
        make = plan if study == "p4b" else (lambda *a, **k: R.plan_block(*a, families=LORIS, **k))
        return make("smoke", seed, "/r", arms=list(arms), sources={"loris": sources}, **kw)

    def test_the_point_is_a_constant_of_the_runner(self):
        self.assertEqual(R.REPEAT_TRIAL_POINT, (20, 16, 2))
        self.assertIn(R.REPEAT_TRIAL_POINT, slow_pc.GRID)

    def test_m_pc_loris_alone_may_run_at_it(self):
        [m] = self.smoke(thresholds=R.REPEAT_TRIAL_POINT)["runs"]
        self.assertEqual((m["thresholds"], m["enforcing"], m["daemon"]["mode"]), ([20, 16, 2], True, "pc"))
        self.assertEqual([m["daemon"]["env"][k] for k in ("SLOW_PC_T", "SLOW_PC_F", "SLOW_PC_K")], ["20", "16", "2"])
        self.assertEqual(sum(e["role"] == "attack" for e in m["entities"]), 250)
        self.smoke(thresholds=SMOKE_POINT)                                              # today's point stays

    def test_every_other_combination_is_refused(self):
        bad = {"another seed": lambda: self.smoke(seed=9102, thresholds=R.REPEAT_TRIAL_POINT),
               "C_M alone": lambda: self.smoke(arms=("C_M",), sources=0, thresholds=R.REPEAT_TRIAL_POINT),
               "C with C_M": lambda: self.smoke(arms=("C", "C_M"), sources=0, thresholds=R.REPEAT_TRIAL_POINT),
               "M_pc_loris with C_M": lambda: self.smoke(arms=("M_pc_loris", "C_M"), thresholds=R.REPEAT_TRIAL_POINT),
               "M_pc_loris twice": lambda: self.smoke(arms=("M_pc_loris", "M_pc_loris"), thresholds=R.REPEAT_TRIAL_POINT),
               "U_loris": lambda: self.smoke(arms=("U_loris",), sources=500, thresholds=R.REPEAT_TRIAL_POINT),
               "no arms": lambda: plan("smoke", 9101, "/r", sources={"loris": 250}, thresholds=R.REPEAT_TRIAL_POINT),
               "P4": lambda: self.smoke(thresholds=R.REPEAT_TRIAL_POINT, study="p4")}
        for point in ((20, 16, 3), (20, 16, 4), (20, 16, 1), (20, 64, 2), (15, 16, 2), (5, 256, 2), (5, 1024, 2)):
            bad[f"point {point}"] = lambda point=point: self.smoke(thresholds=point)
        for what, make in bad.items():
            with self.subTest(what), self.assertRaises(R.PlanError):
                make()

    def test_the_command_line(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = R.main(["--phase", "smoke", "--seed", "9101", "--arms", "M_pc_loris", "--loris", "250", "--thresholds", "20,16,2",
                           "--study", "p4b", "--root", "/nonexistent/p4b_repeat", "--plan"])
        self.assertEqual(code, 0)
        self.assertIn("thresholds (20, 16, 2)", out.getvalue())


class ServerStartTest(unittest.TestCase):
    """2026-12-25 (6) (b): a P4b run whose web server refuses its calibration record before any traffic waits 300 s, takes the timer gate
    again and starts it again, at most three starts; each refusal is recorded. Nothing else is retried, and P4 retries nothing."""
    LOG = ("[2026-12-25 12:34:47 +0000] [112207] [INFO] Starting gunicorn 26.2.0\n"
           "CalibrationError: C0: 0.00717 ms against 0.00555 ms frozen\n")
    ERROR = "CalibrationError: C0: 0.00717 ms against 0.00555 ms frozen"
    NEWER = LOG.replace("0.00717", "0.00700")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def run_c(self, host, study="p4b", label="s"):
        """One C run of a trial block on `host`: (its result, the sleeps the runner asked for, its directory)."""
        root = tempfile.mkdtemp(dir=self.root)             # a root of its own: the trial's runs are counted over a root
        if study == "p4b":
            block = plan("smoke", 9101, root, arms=["C"], label=label)
        else:
            block = R.plan_block("smoke", 9101, root, arms=["C"], label=label, families=LORIS)
        sleeps, real = [], host.sleep

        def sleep(seconds):
            sleeps.append(seconds)
            real(seconds)
        host.sleep = sleep
        try:
            [(_arm, res)] = R.run_block(host, block)
        finally:
            host.sleep = real
        return res, sleeps, os.path.join(block["dir"], "C")

    @staticmethod
    def gunicorns(host):
        return [p for p in host.procs if "gunicorn" in p.argv]

    def test_a_refusal_then_a_start_that_serves(self):
        host = F.FakeHost(gunicorn_start_texts=[self.LOG, None], timer_p99=[2.0, 3.0])
        res, sleeps, run = self.run_c(host)
        self.assertEqual((res["ok"], res["reasons"]), (True, []))
        first, second = self.gunicorns(host)
        self.assertEqual(sleeps.count(R.GUNICORN_RESTART_WAIT_S), 1)
        self.assertEqual(R.GUNICORN_RESTART_WAIT_S, 300.0)
        self.assertGreaterEqual(second.started_at - first.started_at, 300.0)
        meta = read_json(os.path.join(run, "run.json"))
        self.assertTrue(meta["checks"]["ok"])
        [refusal] = meta["server_starts"]["refusals"]
        self.assertEqual(meta["server_starts"]["starts"], 2)
        self.assertEqual((refusal["start"], refusal["error"], refusal["log"]), (1, self.ERROR, "gunicorn_start1.log"))
        self.assertRegex(refusal["utc"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual([p["p99_ms"] for p in refusal["timer_before_start"]["timer_probes"]], [2.0])      # the first reading
        self.assertEqual([p["p99_ms"] for p in meta["timer"]["timer_probes"]], [3.0])                    # the second, before the start that served
        with open(os.path.join(run, "gunicorn_start1.log"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), self.LOG)
        with open(os.path.join(run, "gunicorn.log"), encoding="utf-8") as fh:
            self.assertNotIn("CalibrationError", fh.read())
        nginx = [c for c in host.commands if c[2] == "popen" and "nginx" in c[1] and "-s" not in c[1]]
        self.assertEqual(len(nginx), 1, "nginx stays up through the wait and is not started twice")
        self.assertEqual(len(host.ran("nginx", "-c", os.path.join(REPO, "nginx_profile_rb.conf"), "-s", "quit")), 1)
        self.assertEqual(host.kinds()["gen"], len(plan("smoke", 9101, "/x", arms=["C"])["runs"][0]["launches"]))
        self.assertEqual(R.read_index(os.path.dirname(os.path.dirname(os.path.dirname(run))))[0]["valid"], True)

    def test_a_run_with_no_refusal_gets_no_new_record(self):
        host = F.FakeHost()
        res, sleeps, run = self.run_c(host)
        self.assertTrue(res["ok"], res)
        self.assertNotIn(R.GUNICORN_RESTART_WAIT_S, sleeps)
        self.assertNotIn("server_starts", read_json(os.path.join(run, "run.json")))
        self.assertEqual(sorted(f for f in os.listdir(run) if f.startswith("gunicorn")), ["gunicorn.log"])
        self.assertEqual(len(self.gunicorns(host)), 1)

    def test_three_refusals_make_the_run_invalid_with_todays_reason(self):
        host = F.FakeHost(gunicorn_start_texts=[self.LOG, self.NEWER, self.LOG])
        res, sleeps, run = self.run_c(host)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reasons"], ["gunicorn exited before the traffic (code 1): the origin refused its calibration record (gunicorn.log)"])
        self.assertEqual(len(self.gunicorns(host)), R.GUNICORN_STARTS)
        self.assertEqual(R.GUNICORN_STARTS, 3)
        self.assertEqual(sleeps.count(300.0), 2)
        meta = read_json(os.path.join(run, "run.json"))
        refusals = meta["server_starts"]["refusals"]
        self.assertEqual([(r["start"], r["error"]) for r in refusals],
                         [(1, self.ERROR), (2, self.ERROR.replace("0.00717", "0.00700")), (3, self.ERROR)])
        self.assertEqual([r["log"] for r in refusals], ["gunicorn_start1.log", "gunicorn_start2.log", "gunicorn.log"])
        for name, text in (("gunicorn_start1.log", self.LOG), ("gunicorn_start2.log", self.NEWER), ("gunicorn.log", self.LOG)):
            with open(os.path.join(run, name), encoding="utf-8") as fh:
                self.assertEqual(fh.read(), text, name)
        self.assertEqual(host.kinds().get("daemon", 0) + host.kinds().get("gen", 0), 0, "nothing ran in the traffic's place")
        self.assertTrue(host.ran("ip", "netns", "del", R.SERVER_NS), "the testbed came down")
        self.assertEqual(R.read_index(os.path.dirname(os.path.dirname(os.path.dirname(run))))[0]["valid"], False)

    def test_any_other_early_exit_or_a_silent_stack_is_not_retried(self):
        cases = {"another exit": ({"gunicorn_start_texts": ["Address already in use\n"]}, "gunicorn exited before the traffic (code 1)"),
                 "a worker that cannot boot": ({"gunicorn_start_texts": ["Worker failed to boot.\n"]},
                                                "gunicorn exited before the traffic (code 1): a worker failed to boot (gunicorn.log)"),
                 "a stack that does not answer": ({"stack_ready": False}, "the stack did not answer")}
        for k, (what, (kw, reason)) in enumerate(cases.items()):
            with self.subTest(what):
                host = F.FakeHost(**kw)
                res, sleeps, run = self.run_c(host, label=f"o{k}")
                self.assertFalse(res["ok"])
                self.assertTrue(res["reasons"][0].startswith(reason), res["reasons"])
                self.assertEqual(len(self.gunicorns(host)), 1)
                self.assertNotIn(300.0, sleeps)
                self.assertNotIn("server_starts", read_json(os.path.join(run, "run.json")))

    def test_a_refusal_of_the_gate_after_the_wait_refuses_the_run(self):
        host = F.FakeHost(gunicorn_start_texts=[self.LOG, None], timer_p99=[2.0, 500.0])
        res, sleeps, run = self.run_c(host)
        self.assertFalse(res["ok"])
        self.assertEqual(len(res["reasons"]), 1)
        self.assertIn("the timer gate refused the run", res["reasons"][0])
        self.assertEqual(len(self.gunicorns(host)), 1, "no second start")
        self.assertEqual(sleeps.count(300.0), 1)
        meta = read_json(os.path.join(run, "run.json"))
        [refusal] = meta["server_starts"]["refusals"]
        self.assertEqual([p["p99_ms"] for p in refusal["timer_before_start"]["timer_probes"]], [2.0])
        self.assertTrue(meta["timer"]["timer_refused_probes"] >= 1)
        self.assertEqual([p["p99_ms"] for p in meta["timer"]["timer_probes"]][0], 500.0)
        self.assertEqual(host.kinds().get("daemon", 0) + host.kinds().get("gen", 0), 0)
        self.assertTrue(host.ran("ip", "netns", "del", R.SERVER_NS))

    def test_an_interrupt_during_the_wait_takes_the_testbed_down(self):
        host = F.FakeHost(gunicorn_start_texts=[self.LOG, None], interrupt_on_sleep=300.0)
        block = plan("smoke", 9101, self.root, arms=["C"], label="i")
        with self.assertRaises(KeyboardInterrupt):
            R.run_block(host, block)
        run = os.path.join(block["dir"], "C")
        meta = read_json(os.path.join(run, "run.json"))
        self.assertFalse(meta["checks"]["ok"])
        self.assertEqual(len(meta["checks"]["reasons"]), 1)
        self.assertIn("the run was interrupted", meta["checks"]["reasons"][0])
        self.assertEqual([r["start"] for r in meta["server_starts"]["refusals"]], [1])
        self.assertEqual(len(self.gunicorns(host)), 1, "no start after the interrupt")
        self.assertEqual(len(host.ran("nginx", "-c", os.path.join(REPO, "nginx_profile_rb.conf"), "-s", "quit")), 1)
        self.assertTrue(host.ran("ip", "netns", "del", R.SERVER_NS))
        self.assertEqual(host.shield_depth, 0)
        self.assertEqual(host.kinds().get("daemon", 0), 0)

    def test_p4_retries_nothing(self):
        host = F.FakeHost(gunicorn_start_texts=[self.LOG, None])
        res, sleeps, run = self.run_c(host, study="p4")
        self.assertFalse(res["ok"])
        self.assertEqual(res["reasons"], ["gunicorn exited before the traffic (code 1): the origin refused its calibration record (gunicorn.log)"])
        self.assertEqual(len(self.gunicorns(host)), 1)
        self.assertNotIn(300.0, sleeps)
        self.assertNotIn("server_starts", read_json(os.path.join(run, "run.json")))

    def test_a_dead_start_is_no_reason_of_a_run_that_served(self):
        host = F.FakeHost(gunicorn_start_texts=[self.LOG, self.LOG, None])
        res, sleeps, _run = self.run_c(host)
        self.assertEqual((res["ok"], res["reasons"]), (True, []))
        self.assertEqual(sleeps.count(300.0), 2)
        self.assertEqual(len(self.gunicorns(host)), 3)


class RepeatRootTest(unittest.TestCase):
    """The repeat runs in a root that holds no earlier phase: its trial block of M_pc_loris at 20, 16, 2, then a campaign block with the
    validation's, the ladder's and the health phase's files."""

    def files(self, root, calibration, point=POINT):
        knees = TR.knees_file(root, calibration=calibration, levels={"post": None}, name="knees.json")
        rec = read_json(knees)
        rec.update(family_set=["loris"], study="p4b")
        with open(knees, "w", encoding="utf-8") as fh:
            json.dump(rec, fh)
        import p4_health
        health = os.path.join(root, "health.json")
        with open(health, "w", encoding="utf-8") as fh:
            json.dump({"format": "p4b-health/1", "decision": "passed", "calibration_sha256": sha(calibration), "root": os.path.abspath(root),
                       "index_digest": p4_health.health_index_digest(root)}, fh)
        selection = p4b_selection(root, point=point)
        rec = read_json(selection)
        rec["settings"].update(calibration_sha256=sha(calibration), knees_sha256=sha(knees))
        with open(selection, "w", encoding="utf-8") as fh:
            json.dump(rec, fh)
        return selection, knees, health

    def test_on_the_simulated_host_both_blocks_run(self):
        with tempfile.TemporaryDirectory() as root:
            trial = plan("smoke", 9101, root, arms=["M_pc_loris"], sources={"loris": 250}, thresholds=R.REPEAT_TRIAL_POINT, label="repeat")
            [(arm, res)] = R.run_block(F.FakeHost(modelled_attackers=4), trial)
            self.assertEqual((arm, res["ok"], res["reasons"]), ("M_pc_loris", True, []))
            selection, knees, health = self.files(root, R.PLACEHOLDER)
            block = plan("campaign", 3101, root, sources=KNEE, thresholds=POINT, arms=["C"], selection=selection, knees=knees, health=health)
            [(arm, res)] = R.run_block(host_at(PB.LAST_CAMPAIGN_START, minutes_before=600), block)
            self.assertEqual((arm, res["ok"]), ("C", True), res)

    def test_on_a_host_that_measures_every_check_passes(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as where:
            frozen = TR.frozen_record(where)
            host = TR.HostThatMeasures()
            host.t = PB.epoch(PB.LAST_CAMPAIGN_START) - F.BASE_EPOCH - 3600
            stub = {"ok": True, "reasons": [], "started": host.time(), "ended": host.time()}
            with mock.patch.object(R, "execute_run", return_value=stub):
                trial = plan("smoke", 9101, root, arms=["M_pc_loris"], sources={"loris": 250}, thresholds=R.REPEAT_TRIAL_POINT,
                             calibration=frozen, keep_awake=True, timer_limit_ms=100, label="repeat")
                self.assertEqual([arm for arm, _r in R.run_block(host, trial)], ["M_pc_loris"])
                selection, knees, health = self.files(root, frozen)
                block = plan("campaign", 3101, root, sources=KNEE, thresholds=POINT, calibration=frozen, keep_awake=True, timer_limit_ms=100,
                             selection=selection, knees=knees, health=health)
                self.assertEqual(len(R.run_block(host, block)), len(block["order"]))


if __name__ == "__main__":
    unittest.main()
