"""The P1 runner (eval/p1_runner.py; docs/L7V2_DESIGN.md 4.3, 5.3, 5.4, 9, 10, 14), offline: plans as data, and blocks executed
on the fake host of tests/p1_fake_host.py. Nothing touches the machine."""
import contextlib
import copy
import inspect
import io
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (HERE, REPO, os.path.join(REPO, "eval"), os.path.join(REPO, "ml"), os.path.join(REPO, "bench")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import executor as X
import keepawake_fake as KF
import l7v2_harm as LH
import l7v2_verdict_prereg as VP
import p1_fake_host as F
import p1_runner as R
import population as POP

import ban_events
import l7_backend
import l7_conf
import l7_dataset

RUN_NAMES = ["C", "Cp", "M_default_rules_C3b", "M_gru_C2", "M_gru_C3a", "M_gru_C3b", "M_hgb_C3b", "M_rstar_C2", "M_rstar_C3a",
             "M_rstar_C3b", "U_C2", "U_C3a", "U_C3b"]


NO_LIMIT_FILE = os.path.join(tempfile.gettempdir(), "t079-no-p1-address-limit", "p1_address_limit.json")   # never created


def thin(frozen, root, seed=3001, **kw):
    return R.plan_block("campaign", seed, root, frozen=frozen, benign_specs=F.thin_benign(), max_sources=3, **kw)


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def index(root):
    return R.read_index(root)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.frozen = F.frozen_inputs(os.path.join(cls.tmp.name, "frozen"))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.root = tempfile.mkdtemp(dir=self.tmp.name)


class PlanTest(Base):
    def setUp(self):
        super().setUp()
        self.block = thin(self.frozen, self.root)
        self.runs = {r["name"]: r for r in self.block["runs"]}

    def test_the_live_set_in_a_seeded_order(self):
        self.assertEqual(sorted(self.block["order"]), RUN_NAMES)
        self.assertEqual(len(RUN_NAMES), VP.load()["live_set"]["runs_per_block"])
        again = thin(self.frozen, self.root)
        self.assertEqual(again["order"], self.block["order"])
        self.assertNotEqual(thin(self.frozen, self.root, seed=3002)["order"], self.block["order"])
        self.assertEqual(thin(self.frozen, self.root, attempt=2)["order"], self.block["order"], "a re-run keeps its order")

    def test_the_minimum_cut(self):
        cut = thin(self.frozen, self.root, cut=True)
        self.assertEqual(sorted(cut["order"]), ["C", "Cp", "M_gru_C2", "M_gru_C3b", "M_hgb_C3b", "M_rstar_C2", "M_rstar_C3b",
                                                "U_C2", "U_C3b"])
        self.assertEqual(len(cut["order"]), VP.load()["live_set"]["minimum_cut"]["runs_per_block"])

    def test_a_run_holds_the_benign_entities_and_its_class_only(self):
        n_benign = sum(1 for e in self.runs["C"]["entities"] if e["role"] == "benign")
        self.assertEqual({e["role"] for e in self.runs["C"]["entities"]}, {"benign"})
        for name, fams in (("U_C2", {"C2"}), ("M_gru_C3a", {"C3a"}), ("U_C3b", {"C3b@M2", "C3b@M1", "C3b@M3", "C3b@M2exp"})):
            ents = self.runs[name]["entities"]
            self.assertEqual({e["kind_or_family"] for e in ents if e["role"] == "attack"}, fams)
            self.assertEqual(sum(1 for e in ents if e["role"] == "benign"), n_benign)
        self.assertEqual([e["address"] for e in self.runs["U_C2"]["entities"]],
                         [e["address"] for e in self.runs["M_gru_C2"]["entities"]], "every run of a block uses them unchanged")

    def test_the_arm_table_is_the_only_source_of_each_arms_daemon(self):
        base = {**dict(X.DAEMON_ENV), "MITIGATION_BACKEND": "xdp"}
        run = self.runs["M_gru_C3b"]
        env = run["daemon"]["env"]
        out = run["out"]
        self.assertEqual(env, {**base, "HEURISTIC_PROFILE": "tolerant", "L7_SHADOW": "1", "L7_ENFORCE": "1", "L7_ARM": "view_gru",
                               "L7_KILL_FILE": R.KILL_FILE, "L7_SOCKET_PATH": R.SOCKET_PATH, "L7_ALLOWLIST": "",
                               "BAN_EVENTS": os.path.join(out, "ban_events.jsonl"),
                               "L7_ENFORCE_DIR": os.path.join(out, "l7v2_deny"), "L7_NGINX_CONF": os.path.join(out, "nginx.conf"),
                               "L7_SELECTION": self.frozen["selection"], "L7_SELECTION_SHA256": self.frozen["selection_sha256"],
                               "L7_RECORD": os.path.join(out, "l7_record.jsonl")})
        self.assertEqual(self.runs["M_hgb_C3b"]["daemon"]["env"]["L7_ARM"], "hgb")
        star = self.runs["M_rstar_C2"]["daemon"]["env"]
        self.assertEqual((star["L7_ARM"], star["L7_SELECTION"], star["L7_SELECTION_SHA256"]),
                         ("R*", self.frozen["rules"], self.frozen["rules_sha256"]))
        dflt = self.runs["M_default_rules_C3b"]["daemon"]["env"]
        self.assertEqual({k: dflt[k] for k in ("HEURISTIC_PROFILE", "L7_SHADOW", "L7_ENFORCE", "L7_MODEL")},
                         {"HEURISTIC_PROFILE": "default", "L7_SHADOW": "0", "L7_ENFORCE": "0", "L7_MODEL": ""})
        self.assertNotIn("L7_SELECTION", dflt)
        for name in ("C", "Cp", "U_C2", "U_C3a", "U_C3b"):
            self.assertIsNone(self.runs[name]["daemon"], name)

    def test_changing_the_table_changes_the_plan_in_one_place(self):
        table = copy.deepcopy(R.ARM_TABLE)
        table["R*"]["daemon"]["L7_NEW"] = "x"
        with mock.patch.object(R, "ARM_TABLE", table):
            block = thin(self.frozen, self.root)
        star = {r["name"]: r for r in block["runs"]}["M_rstar_C3b"]
        self.assertEqual(star["daemon"]["env"]["L7_NEW"], "x")

    def test_pins_are_the_harm_benchmarks(self):
        self.assertEqual(R.PINS, POP.PIN_PLAN_DAEMON)
        run = self.runs["M_gru_C3b"]
        self.assertEqual(run["nginx"]["start"][:3], ["taskset", "-c", R.PINS["server"]])
        self.assertEqual(run["gunicorn"]["argv"][:3], ["taskset", "-c", R.PINS["server"]])
        self.assertEqual(run["daemon"]["argv"][:3], ["taskset", "-c", R.PINS["daemon"]])
        for x in run["launches"]:
            self.assertEqual(x["argv"][:3], ["taskset", "-c", R.PINS["legit" if x["role"] == "benign" else "attack"]])

    def test_gunicorn_is_the_costed_backend_on_loopback_as_design_4_3(self):
        argv = self.runs["U_C2"]["gunicorn"]["argv"]
        text = " ".join(argv)
        self.assertIn(f"L7_BACKEND=costed L7_CALIBRATION={self.frozen['calibration']}", text)
        self.assertIn("--workers 2 --threads 8 -b 127.0.0.1:8080 l7_webapp:app", text)

    def test_generators_carry_their_entitys_plan(self):
        run = self.runs["U_C3b"]
        by = {e["entity_id"]: e for e in run["entities"]}
        for x in run["launches"]:
            e = by[x["entity_id"]]
            a = x["argv"]
            self.assertEqual(a[a.index("--source") + 1], e["address"])
            self.assertEqual(a[a.index("--seed") + 1], str(e["client_seed"]))
            self.assertEqual(json.loads(a[a.index("--params") + 1]), e["params"])
            self.assertEqual(float(a[a.index("--duration") + 1]), round(e["schedule"]["stop_s"] - e["schedule"]["start_s"], 1))
            self.assertEqual(a[a.index("--family") + 1] if e["role"] == "attack" else a[a.index("--kind") + 1], e["kind_or_family"])
        starts = [x["start_s"] for x in run["launches"]]
        self.assertEqual(starts, sorted(starts))

    def test_frozen_items_are_checked_by_sha256_before_a_campaign(self):
        for why, change in (("the selection's sha256", {"selection_sha256": "0" * 64}),
                            ("the rules' sha256", {"rules_sha256": "0" * 64}),
                            ("no selection", {"selection": None}),
                            ("no knees", {"knees": None})):
            with self.subTest(why), self.assertRaises(R.PlanError):
                thin({**self.frozen, **change}, self.root)
        self.assertEqual(self.block["frozen"]["selection"]["sha256"], self.frozen["selection_sha256"])
        self.assertEqual(self.block["frozen"]["rules"]["sha256"], self.frozen["rules_sha256"])
        self.assertEqual(self.block["frozen"]["calibration"]["status"], "frozen")

    def test_a_campaign_refuses_a_placeholder_record_and_unclaimed_selections(self):
        d = tempfile.mkdtemp(dir=self.tmp.name)
        placeholder = F.frozen_inputs(os.path.join(d, "a"), record_status="placeholder")
        with self.assertRaises(R.PlanError):
            thin(placeholder, self.root)
        unclaimed = F.frozen_inputs(os.path.join(d, "b"), valid=False)
        with self.assertRaisesRegex(R.PlanError, "valid for claims"):
            thin(unclaimed, self.root)

    def test_the_rule_selection_must_come_from_the_record_in_use(self):
        other = F.frozen_inputs(os.path.join(tempfile.mkdtemp(dir=self.tmp.name), "a"))
        with open(other["rules"], encoding="utf-8") as fh:
            sel = json.load(fh)
        sel["calibration"]["sha256"] = "f" * 64
        with open(other["rules"], "w", encoding="utf-8") as fh:
            json.dump(sel, fh)
        other["rules_sha256"] = R.sha256_file(other["rules"])
        with self.assertRaisesRegex(R.PlanError, "another calibration record"):
            thin(other, self.root)

    def test_smoke_and_ladder_take_named_runs_on_pilot_seeds(self):
        block = R.plan_block("ladder", 9001, self.root, frozen=self.frozen, levels={"C2": 1.0}, runs=["C", "U_C2"],
                             label="C2_L1_r1", benign_specs=F.thin_benign(), max_sources=3)
        self.assertEqual(sorted(block["order"]), ["C", "U_C2"])
        self.assertIn("b9001_a1_C2_L1_r1", block["dir"])
        with self.assertRaises(R.PlanError):
            R.plan_block("ladder", 3001, self.root, frozen=self.frozen, levels={"C2": 2.0}, runs=["C", "U_C2"])

    def test_the_plan_mode_starts_nothing(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(R.PT, "ADDRESS_LIMIT_FILE", NO_LIMIT_FILE):      # 0 halvings: 218 addresses
            code = R.main(["--phase", "ladder", "--seed", "9001", "--class", "C3b", "--level", "50", "--plan",
                           "--calibration", self.frozen["calibration"], "--health", self.frozen["health"], "--root", self.root])
        self.assertEqual(code, 0)
        self.assertIn("run U_C3b", out.getvalue())
        self.assertFalse(os.path.exists(os.path.join(self.root, "ladder")))

    def test_vm_time_as_built(self):
        self.assertAlmostEqual(R.vm_minutes(13), 13 * 5.25)
        self.assertAlmostEqual(10 * R.vm_minutes(13) / 60.0, 11.375)
        self.assertAlmostEqual(10 * R.vm_minutes(9) / 60.0, 7.875)


FEEDS_ITS_SOCKET = {"C": False, "U_C3b": False, "M_default_rules_C3b": False, "M_hgb_C3b": True, "M_gru_C3b": True, "M_rstar_C3b": True}


class AttackGeneratorTest(Base):
    """P1's attack generators, on the fake and on the real ml/l7_gen.py with P1's own argv, on a loopback sink."""

    def block(self):
        return R.plan_block("smoke", 9001, self.root, frozen=self.frozen, levels={"C2": 1.0}, runs=["U_C2"], label="stats",
                            benign_specs=F.thin_benign({"exporter": 1}), max_sources=2)

    def test_a_u_run_is_valid_and_its_generators_left_their_stats(self):
        block = self.block()
        res = dict(R.run_block(F.P1FakeHost(), block))["U_C2"]
        self.assertTrue(res["ok"], res["reasons"])
        self.assertEqual(len(os.listdir(os.path.join(block["dir"], "U_C2", "attack_stats"))), 2)

    def test_the_real_generator_with_p1_s_argv_exits_0_and_writes_its_stats(self):
        block = self.block()
        R.run_block(F.P1FakeHost(), block)
        run = block["runs"][0]
        x = next(x for x in run["launches"] if x["role"] == "attack")
        stats = x["argv"][x["argv"].index("--stats") + 1]
        os.remove(stats)
        argv = list(x["argv"][x["argv"].index(R.P4.GEN) + 1:])
        with socket.create_server(("127.0.0.1", 0)) as srv:
            argv[argv.index("--host") + 1] = "127.0.0.1"
            argv[argv.index("--port") + 1] = str(srv.getsockname()[1])
            argv[argv.index("--source") + 1] = "127.0.0.1"
            argv[argv.index("--duration") + 1] = "0.5"
            driver = ("import sys, ipaddress; sys.path.insert(0, 'ml'); import l7_gen; "
                      "l7_gen.TESTBED_NET = ipaddress.ip_network('127.0.0.0/8'); sys.exit(l7_gen.main(sys.argv[1:]))")
            got = subprocess.run([sys.executable, "-c", driver, *argv], cwd=REPO, capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(got.returncode, 0, got.stderr[-500:])
        self.assertTrue(os.path.isfile(stats))


class WrittenConfTest(Base):
    """What execute_run writes, and nginx reads, not what the table's row renders. An enforcing arm's conf feeds its socket."""

    def written(self):
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, levels={"C3b": 3}, runs=list(FEEDS_ITS_SOCKET), label="conf",
                             benign_specs=F.thin_benign(), max_sources=2)
        R.run_block(F.P1FakeHost(), block)
        out = {}
        for name in FEEDS_ITS_SOCKET:
            with open(os.path.join(block["dir"], name, "nginx.conf"), encoding="utf-8") as fh:
                out[name] = fh.read()
        return out

    def test_only_an_enforcing_arm_feeds_the_socket_and_every_daemon_feeds_the_heuristic(self):
        for name, text in self.written().items():
            with self.subTest(name):
                sink = f"syslog:server=unix:{R.SOCKET_PATH}"
                self.assertEqual(sink in text, FEEDS_ITS_SOCKET[name], "the socket sink")
                self.assertEqual("/var/log/nginx/ddos_ml_access.log" in text, name.startswith("M_"), "the daemon's feed")

    def test_the_written_conf_is_what_the_table_s_row_renders(self):
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, levels={"C3b": 3}, runs=["M_gru_C3b"], label="same",
                             benign_specs=F.thin_benign(), max_sources=2)
        R.run_block(F.P1FakeHost(), block)
        run = block["runs"][0]
        with open(run["nginx"]["conf_path"], encoding="utf-8") as fh:
            self.assertEqual(fh.read(), R.render_conf(R.ARM_TABLE["view_gru"], run["out"], run["nginx"]["deny_dir"]))


class ConfTest(Base):
    def render(self, arm):
        return R.render_conf({**R.ARM_TABLE[arm]}, "/var/tmp/p1/run", "/var/tmp/p1/run/l7v2_deny")

    def test_u_runs_log_every_field_to_their_own_sink_with_no_limits(self):
        text = self.render("U")
        self.assertIn("access_log /var/tmp/p1/run/access.log l7json;", text)
        self.assertIn('"sid_set":"$upstream_cookie_sid"', text)
        self.assertNotIn("limit_req zone", text)
        self.assertNotIn("$l7_deny", text)
        self.assertIn("access_log /var/tmp/p1/run/ddos_ml_access.log json_ml_format;", text)
        self.assertNotIn("/var/log/nginx/ddos_ml_access.log", text, "no daemon, no feed")

    def test_an_enforcing_arm_has_the_deny_map_the_socket_tolerant_limits_and_the_feed(self):
        text = self.render("view_gru")
        self.assertIn("include /var/tmp/p1/run/l7v2_deny/deny.map;", text)
        self.assertIn("if ($l7_deny) {", text)
        self.assertIn(f"access_log syslog:server=unix:{R.SOCKET_PATH},nohostname,tag=l7 l7json;", text)
        self.assertIn("access_log /var/tmp/p1/run/access.log l7json;", text)
        self.assertIn("rate=82r/s", text)
        self.assertIn("burst=133 nodelay", text)
        self.assertIn("access_log /var/log/nginx/ddos_ml_access.log json_ml_format;", text)

    def test_the_status_quo_has_the_deployed_limits_and_no_socket_sink(self):
        text = self.render("default_rules")
        self.assertIn("rate=30r/s", text)
        self.assertIn("burst=100 nodelay", text)
        self.assertNotIn("syslog:server", text)
        self.assertIn("access_log /var/tmp/p1/run/access.log l7json;", text)

    def test_every_m_arm_has_one_conf_shape(self):
        # one conf for every M arm, or R* alone pays the second map's lookup
        for arm in ("default_rules", "hgb", "view_gru", "R*"):
            with self.subTest(arm):
                self.assertEqual(R.ARM_TABLE[arm]["conf_kw"], {"key_map": True})
                self.assertEqual(R.ARM_TABLE[arm]["deny_kw"], {"key_level": True})
                self.assertIn("include /var/tmp/p1/run/l7v2_deny/deny.map;", self.render(arm))

    def test_an_m_arm_asks_for_the_key_map_once_t025e_is_merged(self):
        seen = {}

        def protected(text, run_dir, key_map=False):
            seen["key_map"] = key_map
            return text

        def prepare(run_dir, key_level=False):
            seen["key_level"] = key_level

        with mock.patch.object(l7_conf, "protected", protected), mock.patch.object(R.l7_denymap, "prepare_run_dir", prepare):
            self.assertIsNone(R.m_arms_pending())
            self.render("view_gru")
            spec = {"conf": "protected", **R.ARM_TABLE["view_gru"]}
            R.l7_denymap.prepare_run_dir("/d", **spec["deny_kw"])
        self.assertEqual(seen, {"key_map": True, "key_level": True})

    def test_the_tracked_confs_are_only_read(self):
        before = {n: R.sha256_file(os.path.join(REPO, n)) for n in ("nginx.conf", "nginx_unprotected.conf")}
        for arm in ("U", "default_rules", "view_gru", "R*"):
            self.render(arm)
        self.assertEqual(before, {n: R.sha256_file(os.path.join(REPO, n)) for n in before})


class ExecuteTest(Base):
    def block(self, runs=("C", "U_C2", "M_gru_C2", "M_default_rules_C3b"), levels=None, **kw):
        return R.plan_block("smoke", 9001, self.root, frozen=self.frozen, levels=levels or {"C2": 1.0, "C3b": 50}, runs=list(runs),
                            benign_specs=F.thin_benign(), max_sources=3, **kw)

    def test_a_block_writes_the_harm_contract_and_a_valid_index(self):
        host = F.P1FakeHost()
        block = self.block()
        results = R.run_block(host, block)
        self.assertTrue(all(res["ok"] for _n, res in results), results)
        meta = read_json(os.path.join(block["dir"], "block.json"))
        for key in ("block", "attempt", "seed", "calibration_sha256", "timeline", "order", "frozen"):
            self.assertIn(key, meta)
        self.assertEqual(meta["timeline"], {"baseline_s": 30, "attack_s": 210, "recovery_s": 30})
        lines = index(self.root)
        self.assertEqual([x["run"] for x in lines], block["order"])
        for run in block["runs"]:
            d = run["out"]
            self.assertTrue(os.path.isfile(os.path.join(d, "access.log.gz")), d)
            self.assertFalse(os.path.exists(os.path.join(d, "access.log")))
            rj = read_json(os.path.join(d, "run.json"))
            self.assertEqual((rj["role"], rj["class"], rj["checks"]["ok"]), (run["role"], run["class"], True))
            self.assertEqual(rj["provenance"]["pins"], R.PINS)
            self.assertEqual(rj["provenance"]["frozen"]["calibration"]["status"], "frozen")
            self.assertIn("eval/p1_runner.py", rj["provenance"]["files_sha256"])
            m = read_json(os.path.join(d, l7_dataset.MANIFEST_FILE))
            self.assertEqual(m["format"], l7_dataset.DATASET_FORMAT_V3)
            self.assertIsNotNone(l7_dataset.time_origin(m))
            self.assertEqual(set(m["ip_map"]), {e["address"] for e in m["entities"]})

    def test_the_deny_directory_and_the_conf_are_the_runs_own(self):
        host = F.P1FakeHost()
        block = self.block(runs=("M_gru_C2",))
        R.run_block(host, block)
        run = block["runs"][0]
        deny = run["nginx"]["deny_dir"]
        self.assertTrue(os.path.isfile(os.path.join(deny, "deny.map")))
        self.assertEqual(os.stat(deny).st_mode & 0o777, 0o700)
        with open(run["nginx"]["conf_path"], encoding="utf-8") as fh:
            self.assertIn(f"include {deny}/deny.map;", fh.read())
        self.assertEqual(host.kinds()["daemon"], 1)

    def test_u_and_controls_have_no_daemon(self):
        host = F.P1FakeHost()
        R.run_block(host, self.block(runs=("C", "Cp", "U_C2")))
        self.assertEqual(host.kinds().get("daemon", 0), 0)

    def test_an_attempt_is_never_overwritten(self):
        host = F.P1FakeHost()
        R.run_block(host, self.block(runs=("C",)))
        with self.assertRaises(R.PlanError):
            R.run_block(host, self.block(runs=("C",)))
        R.run_block(host, self.block(runs=("C",), attempt=2))
        self.assertEqual([x["attempt"] for x in index(self.root)], [1, 2])

    def invalid(self, host, runs=("M_gru_C2",), **kw):
        block = self.block(runs=runs, **kw)
        ((_n, res),) = R.run_block(host, block)
        self.assertFalse(res["ok"])
        self.assertEqual(index(self.root)[-1]["reasons"], res["reasons"])
        return " | ".join(res["reasons"])

    def test_nginx_starts_with_no_pipe_for_its_daemon_to_hold(self):
        """`host.run` of this start comes back only at the 120-s timeout on the real nginx, and now on the fake."""
        host = F.P1FakeHost()
        block = self.block(runs=("C",))
        ((_n, res),) = R.run_block(host, block)
        self.assertTrue(res["ok"], res["reasons"])
        start = tuple(block["runs"][0]["nginx"]["start"])
        self.assertEqual([c[2] for c in host.commands if c[1] == start], ["popen"])
        self.assertTrue(os.path.isfile(os.path.join(block["runs"][0]["out"], "nginx_start.log")))
        self.assertEqual(F.P1FakeHost().run(list(start), ns="server_ns").code, -1)

    def test_a_failed_start_keeps_its_message(self):
        self.assertRegex(self.invalid(F.P1FakeHost(nginx_fails=True)), r"nginx did not start: .* exited 1: nginx: \[emerg\]")

    def test_a_failed_alias_makes_the_run_invalid_and_names_the_step(self):
        """Through P4's topology."""
        host = F.P1FakeHost(ip_batch_fails=True)
        self.assertRegex(self.invalid(host), r"ip -batch in \S+ exited 2: RTNETLINK answers: File exists")
        self.assertEqual(host.kinds().get("gen", 0), 0)
        self.assertTrue(host.ran("ip", "netns", "del", "server_ns"))

    def test_the_fakes_share_one_shield(self):
        """P1's fake kept a shield of its own, which the base fake's interrupt_again never saw."""
        host = F.P1FakeHost(interrupt_again=True)
        with host.shielded():
            self.assertTrue(host.shield)
            host.run(["ip", "netns", "del", "x"])
        self.assertEqual((host.ignored_interrupts, host.shield_depth, host.shield), (1, 0, False))
        host = F.P1FakeHost(interrupt_again=True)
        with self.assertRaises(KeyboardInterrupt):
            host.run(["ip", "netns", "del", "x"])

    def test_refusals_before_the_traffic(self):
        self.assertIn("not root", self.invalid(F.P1FakeHost(root=False)))
        self.root = tempfile.mkdtemp(dir=self.tmp.name)
        self.assertIn("leftover", self.invalid(F.P1FakeHost(netns=["p1n0_perfect"])))
        self.root = tempfile.mkdtemp(dir=self.tmp.name)
        self.assertIn("kill file", self.invalid(F.P1FakeHost(kill_file=True)))

    def test_checks_of_a_run_that_ran(self):
        cases = (("stack", {"stack_ready": False}, "did not answer"),
                 ("nginx", {"nginx_fails": True}, "nginx did not start"),
                 ("dies", {"daemon_dies_at": 100.0}, "the daemon exited"),
                 ("late kill", {"kill_appears_at": 60.0}, "the kill file appeared"),
                 ("not armed", {"armed": False}, "not armed"),
                 ("lying start", {"start_overrides": {"heuristic_profile": "default"}}, "start event"),
                 ("another arm", {"arm_overrides": {"arm": "hgb"}}, "l7_enforce_arm event says arm"),
                 ("another selection", {"arm_overrides": {"selection_sha256": "0" * 64}}, "l7_enforce_arm event says selection_sha256"),
                 ("silence", {"quiet_from": 60.0}, "silence"))
        for why, kw, want in cases:
            with self.subTest(why):
                self.root = tempfile.mkdtemp(dir=self.tmp.name)
                self.assertIn(want, self.invalid(F.P1FakeHost(**kw)))

    def test_a_generator_that_fails_invalidates_the_run(self):
        probe = self.block(runs=("U_C2",))
        ip = next(e["address"] for e in probe["runs"][0]["entities"] if e["role"] == "attack")
        self.root = tempfile.mkdtemp(dir=self.tmp.name)
        self.assertIn("exited with code", self.invalid(F.P1FakeHost(gen_fails=[ip]), runs=("U_C2",)))

    def test_an_m_arm_is_refused_on_a_real_host_until_t025e_is_merged(self):
        pending = R.m_arms_pending()
        block = self.block(runs=("M_rstar_C2", "U_C2"))
        self.assertEqual({r["name"]: r["pending"] for r in block["runs"]}, {"M_rstar_C2": pending, "U_C2": None})
        if pending:
            host = F.P1FakeHost()
            host.simulated = False
            res = dict(R.run_block(host, block))
            self.assertFalse(res["M_rstar_C2"]["ok"])
            self.assertIn("T-025e", res["M_rstar_C2"]["reasons"][0])
            self.assertTrue(res["U_C2"]["ok"], res["U_C2"]["reasons"])
            self.assertEqual(host.kinds().get("daemon", 0), 0, "nothing of the M arm was started")

    def test_r_stars_rule_is_checked_against_the_rule_selection(self):
        block = self.block(runs=("M_rstar_C2",))
        ((_n, res),) = R.run_block(F.P1FakeHost(rule_arm="multiscale_rate"), block)
        self.assertFalse(res["ok"])
        self.assertIn("rule_arm='multiscale_rate'", res["reasons"][0])
        self.root = tempfile.mkdtemp(dir=self.tmp.name)
        ((_n, ok),) = R.run_block(F.P1FakeHost(), self.block(runs=("M_rstar_C2",)))
        self.assertTrue(ok["ok"], ok["reasons"])

    def test_the_ban_parser_counts_the_arms_engine(self):
        self.assertIn(ban_events.L7V2_ENGINE, R.BAN_ENGINES)
        self.assertLessEqual(set(ban_events.ENGINES), set(R.BAN_ENGINES))
        events = [{"kind": "ban", "engine": ban_events.L7V2_ENGINE, "ip": "10.0.16.1"}, {"kind": "ban", "engine": "l7_rate", "ip": "a"},
                  {"kind": "l7_deny", "ip": "b"}, {"kind": "ban", "engine": "new_engine", "ip": "c"}]
        got = R.run_bans(events)
        self.assertEqual({k: len(v) for k, v in got.items()}, {"l7v2": 1, "l7_rate": 1, "new_engine": 1})

    def test_the_command_line_runs_a_block_on_the_fake(self):
        orig = R.PT.build_block

        def thinned(*a, **kw):
            return orig(*a, **{**kw, "benign_specs": F.thin_benign(), "max_sources": 2})
        with mock.patch.object(R.PT, "build_block", side_effect=thinned):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = R.main(["--phase", "ladder", "--seed", "9001", "--class", "C2", "--level", "1", "--health", self.frozen["health"],
                               "--calibration", self.frozen["calibration"], "--root", self.root], host=F.P1FakeHost())
        self.assertEqual(code, 0, out.getvalue())
        self.assertEqual({x["run"] for x in index(self.root)}, {"C", "U_C2"})
        self.assertEqual(index(self.root)[0]["label"], "C2_L1_r1")


class LadderRegisteredTest(Base):
    """The ladder runs what ml/l7v2_prereg.json harm.ladder registered, and a repeat that fell short stays where it fell."""

    def plan(self, seed=9001, cls="C2", level=1.0, label="C2_L1_r1", attempt=1):
        return R.plan_block("ladder", seed, self.root, frozen=self.frozen, levels={cls: level}, runs=["C", f"U_{cls}"], label=label, attempt=attempt,
                            benign_specs=F.thin_benign(), max_sources=3)

    def test_a_level_outside_the_ladder_is_refused(self):
        for cls, level in (("C2", 3.0), ("C2", 0.5), ("C3a", 0.75), ("C3b", 75)):
            with self.subTest(cls=cls, level=level), self.assertRaisesRegex(R.PlanError, "not one of its pre-registered levels"):
                self.plan(cls=cls, level=level, label=f"{cls}_L{level:g}_r1")
        for level in R.PT.ladder_levels("C2"):
            with self.subTest(level=level):
                block = self.plan(seed=R.PT.ladder_seed("C2", level, 1), level=float(level), label=f"C2_L{level:g}_r1")
                self.assertEqual(block["levels"], {"C2": float(level)})

    def test_the_command_line_says_so_in_plan_mode(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = R.main(["--phase", "ladder", "--seed", "9001", "--class", "C2", "--level", "3", "--plan",
                           "--calibration", self.frozen["calibration"], "--health", self.frozen["health"], "--root", self.root])
        self.assertEqual(code, 2)
        self.assertIn("not one of its pre-registered levels [1, 2, 4, 8, 16]", err.getvalue())

    def test_a_third_repeat_or_a_label_of_its_own_is_refused(self):
        for label in ("C2_L1_r3", "C2_L1_r0", "x", "", "C2_L1.0_r1", "C2_L2_r1", "C3a_L1_r1"):
            with self.subTest(label=label), self.assertRaisesRegex(R.PlanError, "is not one of .*the ladder has 2 repeats"):
                self.plan(label=label)

    def test_a_sound_repeat_is_not_rolled_again_on_another_seed(self):
        self.assertTrue(all(res["ok"] for _n, res in R.run_block(F.P1FakeHost(), self.plan(9001))))
        before = index(self.root)
        with self.assertRaisesRegex(R.PlanError, "C2_L1_r1 runs on pilot seed 9001, not 9002"):
            self.plan(9002)
        with mock.patch.object(R.PT, "ladder_seed", return_value=9002):      # behind the map, the index still refuses it
            block = self.plan(9002)
            with self.assertRaisesRegex(R.PlanError, "C2_L1_r1 ran on seed 9001.*not rolled again on 9002"):
                R.run_block(F.P1FakeHost(), block)
        self.assertEqual(index(self.root), before)
        self.assertFalse(os.path.exists(block["dir"]))

    def test_an_invalid_repeat_is_re_run_on_its_own_seed_and_not_on_another(self):
        self.assertFalse(all(res["ok"] for _n, res in R.run_block(F.P1FakeHost(quiet_from=60.0), self.plan(9001))))
        with self.assertRaisesRegex(R.PlanError, "runs on pilot seed 9001"):
            self.plan(9002)
        self.assertTrue(all(res["ok"] for _n, res in R.run_block(F.P1FakeHost(), self.plan(9001, attempt=2))))

    def test_the_other_repeat_may_take_another_seed(self):
        R.run_block(F.P1FakeHost(), self.plan(9001))
        self.assertTrue(all(res["ok"] for _n, res in R.run_block(F.P1FakeHost(), self.plan(9002, label="C2_L1_r2"))))

    def test_the_seed_map_refuses_a_repeat_on_another_seed(self):
        """Repeat r of the level at index i runs on 9001 + ((2 i + r - 1) mod 8), so a level's repeats never share one."""
        for seed, level, label in ((9002, 1.0, "C2_L1_r1"), (9001, 1.0, "C2_L1_r2"), (9001, 2.0, "C2_L2_r1"), (9003, 16.0, "C2_L16_r1")):
            with self.subTest(label=label, seed=seed), self.assertRaisesRegex(R.PlanError, "ladder.seed_map"):
                self.plan(seed=seed, level=level, label=label)
        self.assertEqual(self.plan(seed=9003, level=2.0, label="C2_L2_r1")["seed"], 9003)


class MemoryReadTest(Base):
    """P1 keeps one process per client, so the smoke reads MemAvailable at the heaviest planned run; the runner samples it."""

    def test_meminfo_is_read_and_a_missing_line_is_none(self):
        text = "MemTotal:        9652224 kB\nMemFree:         1038336 kB\nMemAvailable:    7804928 kB\n"
        self.assertEqual(R._mem_available_kb(text), 7804928)
        self.assertIsNone(R._mem_available_kb("MemTotal: 1 kB\n"))

    def test_every_sample_holds_it_and_the_run_reports_its_least(self):
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, levels={"C2": 1.0}, runs=["C"], label="mem",
                             benign_specs=F.thin_benign(), max_sources=3)
        R.run_block(F.P1FakeHost(), block)
        with open(os.path.join(block["dir"], "C", "cpu.jsonl"), encoding="utf-8") as fh:
            rows = [json.loads(x) for x in fh]
        self.assertGreater(len(rows), 200)
        self.assertTrue(all(isinstance(r["mem_available_kb"], int) and r["mem_available_kb"] > 0 for r in rows))
        got = read_json(os.path.join(block["dir"], "C", "run.json"))["runner"]
        self.assertEqual(got["mem_available_min_kb"], min(r["mem_available_kb"] for r in rows))


class ConditionalLevelTest(Base):
    """A conditional level runs only when its condition holds, checked before the block runs."""

    def block(self, cls, level, repeat=1):
        return R.plan_block("ladder", R.PT.ladder_seed(cls, level, repeat), self.root, frozen=self.frozen, levels={cls: level},
                            runs=["C", f"U_{cls}"], label=f"{cls}_L{level:g}_r{repeat}", benign_specs=F.thin_benign(), max_sources=3)

    def test_c3b_150_waits_for_200_to_be_recorded_not_reachable(self):
        with self.assertRaisesRegex(R.PlanError, "ladder: C3b 150 is a conditional level, 'run only when 200 bots are not reachable'.*"
                                                 "level 200 is not run"):
            R.run_block(F.P1FakeHost(), self.block("C3b", 150))
        self.assertEqual(index(self.root), [], "nothing ran")
        R.record_unreachable(self.root, "C3b", 200, 1, 9007, "C3b: 368 addresses exceed the verified limit of 300: not reachable")
        self.assertTrue(all(res["ok"] for _n, res in R.run_block(F.P1FakeHost(), self.block("C3b", 150))))

    def test_c2_16_waits_for_8_to_run_sound_and_fail(self):
        with self.assertRaisesRegex(R.PlanError, "ladder: C2 16 is a conditional level.*level 8 is not run"):
            R.run_block(F.P1FakeHost(), self.block("C2", 16.0))
        for rep in (1, 2):
            R.run_block(F.P1FakeHost(fail_share=lambda run, _b, _t: 0.30 if run == "U_C2" else 0.0), self.block("C2", 8.0, rep))
        with self.assertRaisesRegex(R.PlanError, "level 8 is run, every repeat sound: True, passed: True"):
            R.run_block(F.P1FakeHost(), self.block("C2", 16.0))

    def test_c2_16_runs_once_8_failed(self):
        for rep in (1, 2):
            R.run_block(F.P1FakeHost(), self.block("C2", 8.0, rep))
        self.assertTrue(all(res["ok"] for _n, res in R.run_block(F.P1FakeHost(), self.block("C2", 16.0))))

    def test_a_level_that_is_not_conditional_is_not_checked(self):
        """A guard: the ascending stop stays a procedure, as the design said: no other level is refused here."""
        self.assertTrue(all(res["ok"] for _n, res in R.run_block(F.P1FakeHost(), self.block("C2", 4.0))))


class UnreachableRecordTest(Base):
    """A registered ladder level the plan refuses as not reachable is recorded for the knees file, never read as no harm."""

    def main(self, *argv):
        orig = R.PT.build_block

        def thinned(*a, **kw):
            return orig(*a, **{**kw, "benign_specs": F.thin_benign(), "max_sources": None})
        err = io.StringIO()
        with mock.patch.object(R.PT, "build_block", side_effect=thinned), contextlib.redirect_stderr(err), \
                contextlib.redirect_stdout(io.StringIO()), mock.patch.object(R.PT, "ADDRESS_LIMIT_FILE", NO_LIMIT_FILE):
            code = R.main(["--phase", "ladder", *argv, "--health", self.frozen["health"], "--calibration", self.frozen["calibration"],
                           "--root", self.root])
        return code, err.getvalue()

    def test_a_level_over_the_address_limit_is_recorded_as_not_reachable(self):
        code, said = self.main("--seed", "9001", "--class", "C3b", "--level", "300")
        self.assertEqual(code, 2)
        self.assertIn("exceed the verified limit of 300", said)
        got = R.read_unreachable(self.root)
        self.assertEqual([(x["class"], x["level"], x["repeat"], x["seed"]) for x in got], [("C3b", 300, 1, 9001)])
        self.assertIn("not reachable on this testbed", got[0]["reason"])
        self.assertFalse(os.path.exists(os.path.join(self.root, "ladder")))

    def test_bounds_too_but_not_a_plan_nor_a_block_off_the_registered_ones(self):
        code, _said = self.main("--seed", "9007", "--class", "C3a", "--level", "8")      # 8 x 84 sources on the fixture record
        self.assertEqual(code, 2)
        self.assertEqual([(x["class"], x["level"]) for x in R.read_unreachable(self.root)], [("C3a", 8.0)])
        self.assertIn("c3a.sources_bounds", R.read_unreachable(self.root)[0]["reason"])
        for argv in (("--seed", "9002", "--class", "C3b", "--level", "300", "--plan"),      # a preview
                     ("--seed", "9002", "--class", "C3b", "--level", "300"),                # off the seed map
                     ("--seed", "9001", "--class", "C3a", "--level", "16")):                # not on the ladder
            with self.subTest(argv=argv):
                self.assertEqual(self.main(*argv)[0], 2)
        self.assertEqual(len(R.read_unreachable(self.root)), 1)


class OperationsTest(Base):
    """P1's side: a refusal is a reason and not a traceback, an interrupt goes through the teardown, and a generator's stderr stays."""

    RUNS = ("C", "U_C2")

    def block(self, runs=RUNS):
        return R.plan_block("smoke", 9001, self.root, frozen=self.frozen, levels={"C2": 1.0}, runs=list(runs), label="ops",
                            benign_specs=F.thin_benign(), max_sources=3)

    def command_line(self, host):
        """The ladder's real command line on `host`, on thin traffic: its exit code and what it said."""
        orig = R.PT.build_block

        def thinned(*a, **kw):
            return orig(*a, **{**kw, "benign_specs": F.thin_benign(), "max_sources": 2})
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(R.PT, "build_block", side_effect=thinned), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = R.main(["--phase", "ladder", "--seed", "9001", "--class", "C2", "--level", "1", "--health", self.frozen["health"],
                           "--calibration", self.frozen["calibration"], "--root", self.root], host=host)
        return code, err.getvalue()

    def assert_torn_down(self, host, run):
        self.assertEqual([(p.kind, p.argv[:2]) for p in host.procs if p.returncode is None], [], "nothing keeps running")
        gone = {c[1][3] for c in host.commands if c[1][:3] == ("ip", "netns", "del")}
        self.assertGreaterEqual(gone, {ns["name"] for ns in run["namespaces"]} | {R.SERVER_NS})
        self.assertTrue(any(c[1][:3] == ("ip", "link", "del") and c[1][3] == R.P4.BRIDGE for c in host.commands), "the bridge goes too")

    def test_a_refused_re_run_prints_its_reason_and_no_traceback(self):
        self.assertEqual(self.command_line(F.P1FakeHost())[0], 0)
        code, said = self.command_line(F.P1FakeHost())
        self.assertEqual(code, 2, "not the exit code of an invalid run")
        self.assertIn("[-] ladder C2_L1_r1 on seed 9001: attempt 1, and the index says the next is 2", said)

    def test_ctrl_c_tears_the_testbed_down_at_once(self):
        host, block = F.P1FakeHost(interrupt_at=60.0), self.block()
        with self.assertRaises(KeyboardInterrupt):
            R.run_block(host, block)
        self.assert_torn_down(host, block["runs"][0])
        self.assertLess(host.t, 120.0, "the generators were stopped, not waited for until their end")
        meta = read_json(os.path.join(block["dir"], block["order"][0], "run.json"))
        self.assertFalse(meta["checks"]["ok"])
        self.assertIsNotNone(meta["sink"], "nginx was stopped: it writes the fake's sink as it quits")
        self.assertIn("interrupted (Ctrl-C): the testbed was taken down", meta["checks"]["reasons"])
        self.assertFalse(any("exited with code" in r for r in meta["checks"]["reasons"]), "the runner stopped them: their codes say nothing")
        rows = index(self.root)
        self.assertEqual([x["run"] for x in rows], block["order"][:1], "the block's other run did not start")
        self.assertFalse(rows[0]["ended"], "the index holds no end: read_index reads the run as invalid")
        self.assertFalse(rows[0]["valid"])

    def test_an_enforcing_arm_s_daemon_is_stopped_the_way_that_detaches_xdp(self):
        host, block = F.P1FakeHost(interrupt_at=60.0), self.block(runs=("M_gru_C2",))
        with self.assertRaises(KeyboardInterrupt):
            R.run_block(host, block)
        self.assert_torn_down(host, block["runs"][0])
        daemon = next(p for p in host.procs if p.kind == "daemon")
        self.assertEqual(daemon.returncode, 0, "SIGINT runs its finally")

    def test_a_second_interrupt_cannot_cut_the_stop_or_the_teardown_short(self):
        """Ctrl-C, then another as the runner quits nginx or deletes a namespace. The interrupted stop and teardown run inside
        host.shielded(), as HG's do, so the second one is lost and the testbed still goes down."""
        for words in (("-s", "quit"), ("netns", "del")):
            with self.subTest(words=words):
                self.root = tempfile.mkdtemp(dir=self.tmp.name)
                host, block = F.P1FakeHost(interrupt_at=60.0, second_interrupt_on=words), self.block(runs=("M_gru_C2",))
                with self.assertRaises(KeyboardInterrupt):
                    R.run_block(host, block)
                self.assertEqual(host.lost_interrupts, 1, "the second one came, inside the shield")
                self.assertFalse(host.shield, "and the shield ends with the teardown")
                self.assert_torn_down(host, block["runs"][0])
                self.assertEqual(next(p for p in host.procs if p.kind == "daemon").returncode, 0, "the daemon still got its SIGINT")
                self.assertIn("interrupted (Ctrl-C): the testbed was taken down",
                              read_json(os.path.join(block["dir"], "M_gru_C2", "run.json"))["checks"]["reasons"])

    def test_an_interrupt_while_the_run_is_finishing_still_tears_it_down(self):
        host, block = F.P1FakeHost(interrupt_at=R.PT.run_seconds() + 0.2), self.block(runs=("C",))
        with self.assertRaises(KeyboardInterrupt):
            R.run_block(host, block)
        self.assertGreater(host.t - host.stack_t0, R.PT.run_seconds(), "it came after the run loop")
        self.assert_torn_down(host, block["runs"][0])
        self.assertIn("interrupted (Ctrl-C): the testbed was taken down", read_json(os.path.join(block["dir"], "C", "run.json"))["checks"]["reasons"])

    def test_term_does_the_same_through_the_handlers_a_real_run_installs(self):
        for sig in (signal.SIGTERM, signal.SIGHUP):
            self.addCleanup(signal.signal, sig, signal.getsignal(sig))
        X._install_signal_handlers()
        host, block = F.P1FakeHost(), self.block(runs=("C",))
        host.at(60.0, lambda: os.kill(os.getpid(), signal.SIGTERM))
        with self.assertRaises(KeyboardInterrupt):
            R.run_block(host, block)
        self.assert_torn_down(host, block["runs"][0])
        self.assertIn(f"interrupted (signal {int(signal.SIGTERM)}): the testbed was taken down",
                      read_json(os.path.join(block["dir"], "C", "run.json"))["checks"]["reasons"])

    def test_the_command_line_ends_with_a_line_and_its_own_code(self):
        try:
            code, said = self.command_line(F.P1FakeHost(interrupt_at=60.0))
        except KeyboardInterrupt:
            self.fail("the interrupt went through main")
        self.assertEqual(code, 130)
        self.assertIn("[-] interrupted (Ctrl-C): the testbed is down", said)

    def test_only_a_real_run_installs_the_handlers(self):
        with mock.patch.object(R.X, "_install_signal_handlers") as installed:
            self.assertEqual(self.command_line(F.P1FakeHost())[0], 0)
            installed.assert_not_called()
            self.root = tempfile.mkdtemp(dir=self.tmp.name)
            with mock.patch.object(R.X, "RealHost", return_value=F.P1FakeHost()):
                self.assertEqual(self.command_line(None)[0], 0)
            installed.assert_called_once_with()

    def test_a_failing_generator_s_stderr_is_a_file_of_the_run(self):
        probe = self.block(runs=("U_C2",))
        ip = next(e["address"] for e in probe["runs"][0]["entities"] if e["role"] == "attack")
        entity = next(e["entity_id"] for e in probe["runs"][0]["entities"] if e["address"] == ip)
        host = F.P1FakeHost(gen_fails=[ip], gen_code=3)
        res = dict(R.run_block(host, probe))["U_C2"]
        run_dir = os.path.join(probe["dir"], "U_C2")
        name = entity.replace(":", "_") + ".log"
        self.assertIn(f"{entity} exited with code 3 (its stderr: {os.path.join('gen_stderr', name)})", res["reasons"])
        with open(os.path.join(run_dir, "gen_stderr", name), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "RuntimeError: a fixture's generator, exit 3\n")
        self.assertEqual(os.listdir(os.path.join(run_dir, "gen_stderr")), [name], "the clean generators' empty files are gone")
        self.assertGreater(len(host.stderr_handles), 1)
        self.assertTrue(all(h.closed for h in host.stderr_handles), "no handle per generator stays open in the runner")

    def test_a_real_process_writes_there_after_the_runner_closed_its_handle(self):
        """Through executor.RealHost's own popen, with no namespace: the fake cannot show that a child keeps the file. The long limit is for
        this machine's stalls, not a claim about how fast a child ends."""
        out = tempfile.mkdtemp(dir=self.tmp.name)
        os.makedirs(os.path.join(out, "gen_stderr"))
        code = "import sys, time; time.sleep(0.2); sys.stderr.write('boom\\n'); sys.exit(3)"
        proc = R.launch_generator(X.RealHost(), {"entity_id": "v:1:2", "ns": "", "argv": [sys.executable, "-c", code]}, out)
        deadline = time.monotonic() + 600.0
        while proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(proc.poll(), 3)
        with open(os.path.join(out, "gen_stderr", "v_1_2.log"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "boom\n")


class HostLogsTest(Base):
    """The daemon's heuristic feed and nginx's error log sit in /var/log/nginx, inside logrotate's glob. A rotation in a run would
    blind default_rules, whose feed it is, more than the learned arms, which read the socket sink: the run is invalid, in P4's words."""

    def run_with(self, host, run="M_default_rules_C3b"):
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, levels={"C2": 1.0, "C3b": 50}, runs=[run], label="logs",
                             benign_specs=F.thin_benign(), max_sources=3)
        return dict(R.run_block(host, block))[run]

    def test_a_rotation_in_the_run_makes_it_invalid(self):
        res = self.run_with(F.P1FakeHost(logs_rotate_at=60.0))
        self.assertFalse(res["ok"])
        for path in R.HOST_LOGS:
            self.assertIn(f"{path} was replaced or removed during the run (inode 1 at nginx's start, 2 after nginx stopped): logrotate?", res["reasons"])

    def test_a_removed_log_too_and_the_stats_bracket_nginx_s_life(self):
        class Watched(F.P1FakeHost):
            def __init__(self, **kw):
                super().__init__(**kw)
                self.stats, self.quit_at = [], None

            def run(self, argv, ns="", stdin="", env=None, timeout=None):
                if "quit" in argv:
                    self.quit_at = self.t
                return super().run(argv, ns, stdin, env, timeout)

            def stat(self, path):
                self.stats.append((path, self.t, self.run_t0, self.quit_at))
                gone = path == R.HOST_LOGS[0] and self.run_t0 is not None and self.t - self.run_t0 >= 60.0
                return None if gone else super().stat(path)
        host = Watched()
        res = self.run_with(host)
        self.assertIn(f"{R.HOST_LOGS[0]} was replaced or removed during the run (inode 1 at nginx's start, None after nginx stopped): logrotate?",
                      res["reasons"])
        mine = [s for s in host.stats if s[0] in R.HOST_LOGS]
        self.assertEqual(len(mine), 4)
        self.assertTrue(all(run_t0 is None for _p, _t, run_t0, _q in mine[:2]), "at nginx's start, before the traffic")
        self.assertTrue(all(quit_at is not None for _p, _t, _r, quit_at in mine[2:]), "after nginx's quit, its last writer")

    def test_a_clean_run_has_nothing_to_say(self):
        res = self.run_with(F.P1FakeHost(), run="C")
        self.assertTrue(res["ok"], res["reasons"])


class BackendExitTest(Base):
    """A gunicorn that exits by itself. On the fake's real path through execute_run; its requests get 502s from its death on."""

    BOOT = "[ERROR] Worker (pid:7) exited with code 3.\n[ERROR] Reason: Worker failed to boot.\n"

    def block(self, *runs, **kw):
        self.made = getattr(self, "made", 0) + 1
        return R.plan_block("smoke", 9001, self.root, frozen=self.frozen, levels={"C2": 1.0}, runs=list(runs), label=f"g{self.made}",
                            benign_specs=F.thin_benign(), max_sources=3, **kw)

    def run_one(self, name, **host):
        block = self.block(name)
        res = dict(R.run_block(F.P1FakeHost(**host), block))[name]
        return res, read_json(os.path.join(block["dir"], name, "run.json"))

    def test_gunicorn_dying_in_mid_run_makes_the_run_invalid(self):
        for name in ("U_C2", "C", "M_gru_C2"):
            res, meta = self.run_one(name, gunicorn_dies=(100.0, 1, ""))
            with self.subTest(name):
                self.assertFalse(res["ok"])
                self.assertEqual([r for r in res["reasons"] if "gunicorn" in r], ["gunicorn exited at 100 s (code 1)"])
                self.assertEqual(meta["checks"]["reasons"], res["reasons"])

    def test_the_reason_names_what_the_log_shows_in_p4_s_words(self):
        refusal = "origin.CalibrationError: C0: 0.005 ms against 0.05 ms frozen\n" + self.BOOT
        for text, want in ((self.BOOT, "gunicorn exited at 150 s (code 3): a worker failed to boot (gunicorn.log)"),
                           (refusal, "gunicorn exited at 150 s (code 3): the origin refused its calibration record (gunicorn.log)")):
            res, _meta = self.run_one("C", gunicorn_dies=(150.0, 3, text))
            self.assertIn(want, res["reasons"])

    def test_a_dead_backend_does_not_read_as_harm(self):
        """The failure itself: Q falls in U, by every reading, client and server, and the class would be harmed. The block must say why not."""
        block = self.block("C", "Cp", "U_C2")
        R.run_block(F.P1FakeHost(gunicorn_dies=(60.0, 1, ""), gunicorn_dies_in={"U_C2"}), block)
        got = LH.assess_block(block["dir"], l7_backend.load_record(self.frozen["calibration"])[0])
        self.assertLess(got["runs"]["U_C2"]["metrics"]["Q"], 50.0, "the 502s are in Q")
        self.assertGreater(got["classes"]["C2"]["dQ"], 10.0)
        self.assertFalse(got["classes"]["C2"]["valid"])
        self.assertIn("U_C2: gunicorn exited at 60 s (code 1)", got["classes"]["C2"]["reasons"])
        self.assertFalse(got["valid_all"])

    def test_the_block_s_validity_follows_the_server_side_control_health(self):
        """A control that is unhealthy on the client alone leaves the block valid (the figures are reported); one that is unhealthy on
        nginx's own figures does not (docs/P1_SERVER_HEALTH_DEPARTURE_2026-12.md)."""
        cal = l7_backend.load_record(self.frozen["calibration"])[0]
        for client_side, valid in ((True, True), (False, False)):
            block = self.block("C", "Cp", "U_C2")
            R.run_block(F.P1FakeHost(fail_share=lambda run, _b, _t: 0.05 if run == "C" else 0.0, client_side=client_side), block)
            got = LH.assess_block(block["dir"], cal)
            with self.subTest(client_side=client_side):
                self.assertEqual(got["valid_all"], valid, got["shared_reasons"])
                self.assertLess(got["client_side_reported"]["C"]["Q"], 99.0)

    def test_gunicorn_dying_after_the_loop_s_last_look_is_seen_once(self):
        res, _meta = self.run_one("C", gunicorn_dies=(270.2, 1, ""))
        self.assertEqual(len([r for r in res["reasons"] if r.startswith("gunicorn exited at 27")]), 1, res["reasons"])

    def test_the_runner_stopping_gunicorn_is_no_reason(self):
        res, _meta = self.run_one("C")
        self.assertEqual(res["reasons"], [])

    def test_a_refused_master_never_serves(self):
        """Named at once, with no traffic, no daemon and no 30-s wait; nginx is stopped and the testbed torn down."""
        block = self.block("M_gru_C2")
        host = F.P1FakeHost(gunicorn_refuses="[INFO] Starting gunicorn 26.2.0\nCalibrationError: C0: 0.005 ms against 0.05 ms frozen\n")
        res = dict(R.run_block(host, block))["M_gru_C2"]
        self.assertEqual(res["reasons"], ["gunicorn exited before the traffic (code 1): the origin refused its calibration record (gunicorn.log)"])
        self.assertEqual({p.kind for p in host.procs}, {"server"})
        self.assertLess(host.t, 5.0)
        self.assertTrue(host.ran("ip", "netns", "del", "server_ns"))
        self.assertFalse(os.path.exists(os.path.join(block["dir"], "M_gru_C2", "cpu.jsonl")))

    def test_nginx_gone_at_the_run_s_end_makes_the_run_invalid(self):
        res, meta = self.run_one("U_C2", nginx_gone=True)
        self.assertEqual(res["reasons"], ["nginx was not running at the run's end: its quit exited 1"])
        self.assertEqual(meta["checks"]["reasons"], res["reasons"])

    def test_the_nginx_reason_is_p4_s_one_function(self):
        self.assertEqual(R.P4.nginx_gone(1), "nginx was not running at the run's end: its quit exited 1")
        self.assertIn("P4.nginx_gone", inspect.getsource(R))
        self.assertIn("nginx_gone(quit_code)", inspect.getsource(R.P4.finish))

    def test_a_run_that_never_began_has_no_end_to_speak_of(self):
        res, _meta = self.run_one("C", nginx_gone=True, stack_ready=False)
        self.assertEqual(len(res["reasons"]), 1, res["reasons"])
        self.assertIn("did not answer", res["reasons"][0])

    def test_the_helper_is_p4_s_and_not_a_copy(self):
        source = inspect.getsource(R)
        self.assertIn("P4.gunicorn_gone", source)
        self.assertNotIn("GUNICORN_REFUSALS", source)
        self.assertFalse(hasattr(R, "gunicorn_gone"))


class TimerGateTest(Base):
    """The harm benchmark's gate before a run, at the record's limit, with its probes in run.json."""

    def run_with(self, p99, **kw):
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, runs=["C"], label=f"t{len(os.listdir(self.root))}", benign_specs=F.thin_benign(),
                             **kw)
        host = F.P1FakeHost(timer_p99=p99)
        res = dict(R.run_block(host, block))["C"]
        return res, read_json(os.path.join(block["dir"], "C", "run.json")), host

    def test_the_limit_is_the_record_s(self):
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, runs=["C"], label="l", benign_specs=F.thin_benign())
        self.assertEqual(block["runs"][0]["timer_limit_ms"], 10.0)

    def test_a_quiet_timer_passes_and_its_probe_is_recorded(self):
        res, meta, _h = self.run_with(2.0)
        self.assertTrue(res["ok"], res["reasons"])
        self.assertEqual((meta["timer"]["timer_limit_ms"], meta["timer"]["timer_refused_probes"], meta["timer"]["timer_probes"][0]["p99_ms"]), (10.0, 0, 2.0))

    def test_a_refused_probe_waits_and_passes_with_its_wait_recorded(self):
        res, meta, _h = self.run_with([50.0, 12.0, 3.0])
        self.assertTrue(res["ok"], res["reasons"])
        self.assertEqual((len(meta["timer"]["timer_probes"]), meta["timer"]["timer_refused_probes"]), (3, 2))
        self.assertGreaterEqual(meta["timer"]["timer_waited_s"], 60.0)

    def test_a_timer_that_never_passes_starts_nothing(self):
        res, meta, host = self.run_with(50.0)
        self.assertFalse(res["ok"])
        self.assertTrue(any("the timer gate refused the run" in r and "nothing was started" in r for r in res["reasons"]), res["reasons"])
        self.assertGreater(meta["timer"]["timer_refused_probes"], 10)
        self.assertEqual([c for c in host.commands if c[2] == "popen"], [], "no process was started")

    def test_an_unreadable_probe_is_a_refused_one(self):
        res, meta, _h = self.run_with([None, 2.0])
        self.assertTrue(res["ok"], res["reasons"])
        self.assertEqual(meta["timer"]["timer_refused_probes"], 1)


class TimerLimitFlagTest(Base):
    """--timer-limit-ms (docs/TIMER_GATE_DEPARTURE_2026-12.md): the gate's limit, the record's unless the flag names another, which is
    passed to the gate as an override and recorded."""

    def run_with(self, p99, **kw):
        self.n = getattr(self, "n", 0) + 1
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, runs=["C"], label=f"t{self.n}", benign_specs=F.thin_benign(), **kw)
        host = F.P1FakeHost(timer_p99=p99)
        res = dict(R.run_block(host, block))["C"]
        return res, read_json(os.path.join(block["dir"], "C", "run.json")), host, block

    def test_a_probe_under_the_flag_s_limit_passes_where_the_record_s_would_refuse(self):
        res, meta, _h, block = self.run_with(50.0, timer_limit_ms=100.0)
        self.assertTrue(res["ok"], res["reasons"])
        self.assertEqual(block["runs"][0]["timer_limit_ms"], 100.0)
        self.assertEqual(meta["timer"]["timer_refused_probes"], 0)

    def test_a_probe_over_the_flag_s_limit_is_refused_and_the_refusal_names_it(self):
        res, meta, host, _b = self.run_with(120.0, timer_limit_ms=100.0)
        self.assertFalse(res["ok"])
        self.assertTrue(any("the timer gate refused the run" in r and "needs below 100 ms" in r and "nothing was started" in r
                            for r in res["reasons"]), res["reasons"])
        self.assertEqual([c for c in host.commands if c[2] == "popen"], [], "no process was started")
        self.assertGreater(meta["timer"]["timer_refused_probes"], 10)

    def test_the_run_records_the_limit_and_that_it_was_set(self):
        _res, meta, _h, block = self.run_with(50.0, timer_limit_ms=100.0)
        self.assertEqual((meta["timer"]["timer_limit_ms"], meta["timer"]["timer_limit_is_override"]), (100.0, True))
        self.assertEqual(read_json(os.path.join(block["dir"], "C", "plan.json"))["timer_limit_ms"], 100.0)

    def test_a_refused_run_records_the_limit_too(self):
        _res, meta, _h, _b = self.run_with(120.0, timer_limit_ms=100.0)
        self.assertEqual((meta["timer"]["timer_limit_ms"], meta["timer"]["timer_limit_is_override"]), (100.0, True))

    def test_without_the_flag_the_record_s_limit_stands_and_nothing_is_set(self):
        for kw in ({}, {"timer_limit_ms": None}):
            res, meta, _h, block = self.run_with(2.0, **kw)
            self.assertTrue(res["ok"], res["reasons"])
            self.assertEqual(block["timer_limit_ms"], 10.0)
            self.assertEqual((meta["timer"]["timer_limit_ms"], meta["timer"]["timer_limit_is_override"]), (10.0, False))
        res, meta, _h, _b = self.run_with(50.0)
        self.assertFalse(res["ok"])
        self.assertTrue(any("needs below 10 ms" in r for r in res["reasons"]), res["reasons"])

    def test_the_flag_at_the_record_s_own_limit_is_no_override(self):
        _res, meta, _h, _b = self.run_with(2.0, timer_limit_ms=10.0)
        self.assertEqual((meta["timer"]["timer_limit_ms"], meta["timer"]["timer_limit_is_override"]), (10.0, False))

    def test_the_gate_gets_the_override_only_when_the_limit_differs(self):
        seen = []
        real = X.timer_gate

        def spy(host, gate, wait):
            seen.append((gate.timer_limit_ms, dict(gate.overrides)))
            return real(host, gate, wait)
        with mock.patch.object(X, "timer_gate", spy):
            self.run_with(2.0)
            self.run_with(2.0, timer_limit_ms=100.0)
        self.assertEqual(seen, [(10.0, {}), (100.0, {"timer_limit_ms": 100.0})])

    def test_the_flag_must_be_positive(self):
        for bad in (0, -1, -100.0, float("nan"), float("inf")):
            with self.assertRaisesRegex(R.PlanError, "timer.limit.ms"):
                R.plan_block("smoke", 9001, self.root, frozen=self.frozen, runs=["C"], label="bad", benign_specs=F.thin_benign(), timer_limit_ms=bad)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = R.main(["--phase", "smoke", "--seed", "9001", "--runs", "C", "--timer-limit-ms", "0", "--plan",
                           "--calibration", self.frozen["calibration"], "--root", self.root])
        self.assertEqual(code, 2)
        self.assertIn("timer-limit-ms", err.getvalue())

    def test_the_plan_shows_the_limit(self):
        for argv, want in (([], "timer limit 10 ms"), (["--timer-limit-ms", "100"], "timer limit 100 ms (set by --timer-limit-ms; the record's is 10 ms)")):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = R.main(["--phase", "smoke", "--seed", "9001", "--runs", "C", *argv, "--plan",
                               "--calibration", self.frozen["calibration"], "--root", self.root])
            self.assertEqual(code, 0)
            self.assertIn(want, out.getvalue())
        self.assertFalse(os.path.exists(os.path.join(self.root, "smoke")))

    def test_the_command_line_flag_reaches_the_gate(self):
        host = F.P1FakeHost(timer_p99=50.0)
        orig = R.PT.build_block

        def thinned(*a, **kw):
            return orig(*a, **{**kw, "benign_specs": F.thin_benign()})
        with mock.patch.object(R.PT, "build_block", side_effect=thinned), contextlib.redirect_stdout(io.StringIO()):
            code = R.main(["--phase", "smoke", "--seed", "9001", "--runs", "C", "--timer-limit-ms", "100",
                           "--calibration", self.frozen["calibration"], "--root", self.root], host=host)
        self.assertEqual(code, 0)
        meta = read_json(os.path.join(self.root, "smoke", "b9001_a1", "C", "run.json"))
        self.assertEqual((meta["timer"]["timer_limit_ms"], meta["timer"]["timer_limit_is_override"]), (100.0, True))

    def test_the_settings_carry_the_limit(self):
        block = thin(self.frozen, self.root, cut=True, timer_limit_ms=100.0)
        R.run_block(F.P1FakeHost(), block)
        self.assertEqual(read_json(os.path.join(block["dir"], "block.json"))["settings"]["timer_limit_ms"], 100.0)
        self.assertEqual(R.block_settings(thin(self.frozen, self.root, seed=3002, cut=True))["timer_limit_ms"], 10.0)

    def test_a_campaign_block_at_another_limit_is_refused(self):
        R.run_block(F.P1FakeHost(), thin(self.frozen, self.root, cut=True, timer_limit_ms=100.0))
        for kw in ({}, {"timer_limit_ms": 50.0}):
            with self.assertRaisesRegex(R.PlanError, "timer_limit_ms.*differ from b3001_a1"):
                R.run_block(F.P1FakeHost(), thin(self.frozen, self.root, seed=3002, cut=True, **kw))
        self.assertFalse(os.path.exists(os.path.join(self.root, "campaign", "b3002_a1")), "nothing was started")
        R.run_block(F.P1FakeHost(), thin(self.frozen, self.root, seed=3002, cut=True, timer_limit_ms=100.0))

    def test_a_smoke_attempt_two_runs_after_an_attempt_made_before_the_flag(self):
        """b9001_a1 of the first smoke has no limit in its settings and every run of it was refused at the record's 10 ms."""
        kw = dict(frozen=self.frozen, runs=["C"], benign_specs=F.thin_benign())
        first = R.plan_block("smoke", 9001, self.root, attempt=1, **kw)
        res = dict(R.run_block(F.P1FakeHost(timer_p99=50.0), first))["C"]
        self.assertFalse(res["ok"])
        path = os.path.join(first["dir"], "block.json")
        old = read_json(path)
        del old["settings"]["timer_limit_ms"]                       # the block as the runner before the flag wrote it
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(old, fh)
        second = R.plan_block("smoke", 9001, self.root, attempt=2, timer_limit_ms=100.0, **kw)
        self.assertTrue(second["dir"].endswith("b9001_a2"))
        res = dict(R.run_block(F.P1FakeHost(timer_p99=50.0), second))["C"]
        self.assertTrue(res["ok"], res["reasons"])
        self.assertEqual([(x["attempt"], x["valid"]) for x in index(self.root)], [(1, False), (2, True)])
        self.assertTrue(os.path.isfile(os.path.join(first["dir"], "C", "run.json")), "attempt 1 is kept")


class KeepAwakeFlagTest(Base):
    """--keep-awake (bench/keepawake.py): the loops of a run, up before its timer gate and down after its last process, recorded in
    plan, block, block settings and run.json, and one setting for the blocks of a root. Without the option nothing changes."""

    def host(self, ops=None, **kw):
        host = F.P1FakeHost(**kw)
        host.keepawake_ops = ops or KF.FakeOps(clock=host.time)
        return host

    def run_with(self, ops=None, keep_awake=True, **host_kw):
        self.n = getattr(self, "n", 0) + 1
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, runs=["C"], label=f"k{self.n}", benign_specs=F.thin_benign(),
                             keep_awake=keep_awake)
        host = self.host(ops, **host_kw)
        res = dict(R.run_block(host, block))["C"]
        return res, read_json(os.path.join(block["dir"], "C", "run.json")), host, block

    def test_the_loops_are_up_before_the_timer_gate_and_down_after_the_last_process(self):
        ops = KF.FakeOps()
        real_gate, real_teardown = R.timer_gate, R.P4.teardown

        def gate(host, plan, ctx):
            ops.events.append("gate")
            return real_gate(host, plan, ctx)

        def teardown(host, plan):
            real_teardown(host, plan)
            ops.events.append("teardown")
        with mock.patch.object(R, "timer_gate", gate), mock.patch.object(R.P4, "teardown", teardown):
            res, _meta, _h, _b = self.run_with(ops)
        self.assertTrue(res["ok"], res["reasons"])
        ev = ops.events
        self.assertEqual(ev[0], "build")
        self.assertLess(max(i for i, e in enumerate(ev) if e.startswith("spawn")), ev.index("gate"))
        self.assertLess(ev.index("teardown"), min(i for i, e in enumerate(ev) if e.startswith("stop")))
        self.assertEqual(len(ops.stopped), 8)

    def test_the_run_records_its_loops_and_the_plan_says_so(self):
        res, meta, _h, block = self.run_with()
        self.assertTrue(res["ok"], res["reasons"])
        rec = meta["keep_awake"]
        self.assertEqual((rec["cpus"], len(rec["pids"]), rec["all_alive_at_stop"], rec["dead_at_stop"]), (list(range(8)), 8, True, []))
        self.assertTrue(block["keep_awake"] and block["runs"][0]["keep_awake"])
        self.assertTrue(read_json(os.path.join(block["dir"], "C", "plan.json"))["keep_awake"])
        self.assertTrue(read_json(os.path.join(block["dir"], "block.json"))["settings"]["keep_awake"])

    def test_a_loop_that_was_not_running_at_the_end_makes_the_run_invalid_by_an_ordinary_reason(self):
        res, meta, _h, _b = self.run_with(KF.FakeOps(dies_after_spawn=(2,)))
        self.assertFalse(res["ok"])
        self.assertEqual(res["reasons"], meta["checks"]["reasons"])
        self.assertEqual(len(res["reasons"]), 1)
        self.assertRegex(res["reasons"][0], r"^keep-awake loops: 1 of 8 were not running at the run's end")
        self.assertEqual([(x["valid"], x["reasons"]) for x in index(self.root)][-1], (False, res["reasons"]))

    def test_loops_that_do_not_start_refuse_the_run_before_anything_starts(self):
        res, meta, host, _b = self.run_with(KF.FakeOps(build_fails=True))
        self.assertFalse(res["ok"])
        self.assertRegex(res["reasons"][0], r"^keep-awake loops did not start: .*: nothing was started$")
        self.assertEqual([c for c in host.commands if c[2] == "popen"], [])
        self.assertIsNone(meta["timer"], "the gate was not reached")

    def test_a_refused_timer_gate_still_stops_the_loops_and_records_them(self):
        res, meta, _h, _b = self.run_with(timer_p99=500.0)
        self.assertRegex(res["reasons"][0], "the timer gate refused the run")
        self.assertTrue(meta["keep_awake"]["all_alive_at_stop"])

    def test_an_exception_outside_the_run_s_handler_stops_the_loops(self):
        ops = KF.FakeOps()
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, runs=["C"], label="boom", benign_specs=F.thin_benign(), keep_awake=True)
        with mock.patch.object(R, "timer_gate", side_effect=RuntimeError("boom")), self.assertRaises(RuntimeError):
            R.run_block(self.host(ops), block)
        self.assertEqual((len(ops.stopped), ops.running), (8, set()))

    def test_ctrl_c_stops_the_loops_and_the_run_keeps_their_record(self):
        ops = KF.FakeOps()
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, runs=["C"], label="ctrlc", benign_specs=F.thin_benign(), keep_awake=True)
        with self.assertRaises(KeyboardInterrupt):
            R.run_block(self.host(ops, interrupt_at=60.0), block)
        self.assertEqual((len(ops.stopped), ops.running), (8, set()))
        self.assertEqual(len(read_json(os.path.join(block["dir"], "C", "run.json"))["keep_awake"]["pids"]), 8)

    def test_without_the_option_nothing_is_started_and_nothing_new_is_recorded(self):
        ops = KF.FakeOps()
        res, meta, _h, block = self.run_with(ops, keep_awake=False)
        self.assertTrue(res["ok"], res["reasons"])
        self.assertEqual(ops.events, [])
        self.assertNotIn("keep_awake", meta)
        self.assertNotIn("keep_awake", block["runs"][0])
        self.assertIs(block["keep_awake"], False)
        self.assertNotIn("keep_awake", R.block_settings(block))
        self.assertNotIn("keep_awake", read_json(os.path.join(block["dir"], "block.json"))["settings"])

    def test_a_simulated_host_with_no_operations_of_its_own_gets_no_real_loops(self):
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, runs=["C"], label="real", benign_specs=F.thin_benign(), keep_awake=True)
        res = dict(R.run_block(F.P1FakeHost(), block))["C"]
        self.assertRegex(res["reasons"][0], r"keep-awake loops did not start: a simulated host")

    def test_the_plan_text_and_the_command_line(self):
        def text(*extra):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = R.main(["--phase", "smoke", "--seed", "9001", "--runs", "C", *extra, "--plan",
                               "--calibration", self.frozen["calibration"], "--root", self.root])
            self.assertEqual(code, 0)
            return out.getvalue()
        self.assertNotIn("keep-awake", text())
        self.assertIn("keep-awake loops on every CPU", text("--keep-awake"))
        host = self.host()
        orig = R.PT.build_block

        def thinned(*a, **kw):
            return orig(*a, **{**kw, "benign_specs": F.thin_benign()})
        with mock.patch.object(R.PT, "build_block", side_effect=thinned), contextlib.redirect_stdout(io.StringIO()):
            code = R.main(["--phase", "smoke", "--seed", "9001", "--runs", "C", "--keep-awake", "--calibration", self.frozen["calibration"],
                           "--root", self.root], host=host)
        self.assertEqual(code, 0)
        self.assertEqual(len(read_json(os.path.join(self.root, "smoke", "b9001_a1", "C", "run.json"))["keep_awake"]["pids"]), 8)

    def test_a_campaign_is_refused_both_ways_and_nothing_is_started(self):
        R.run_block(self.host(), thin(self.frozen, self.root, cut=True, keep_awake=True))
        ops = KF.FakeOps()
        with self.assertRaisesRegex(R.PlanError, "keep_awake"):
            R.run_block(self.host(ops), thin(self.frozen, self.root, seed=3002, cut=True))
        self.assertEqual(ops.events, [])
        self.assertFalse(os.path.exists(os.path.join(self.root, "campaign", "b3002_a1")), "nothing was started")
        R.run_block(self.host(), thin(self.frozen, self.root, seed=3002, cut=True, keep_awake=True))
        other = tempfile.mkdtemp(dir=self.tmp.name)
        R.run_block(F.P1FakeHost(), thin(self.frozen, other, cut=True))
        with self.assertRaisesRegex(R.PlanError, "keep_awake"):
            R.run_block(self.host(), thin(self.frozen, other, seed=3002, cut=True, keep_awake=True))

    def test_a_health_step_and_a_ladder_block_of_one_root_share_the_setting(self):
        base = os.path.join(self.root, "health", "b9001_a1_h0")
        os.makedirs(base)
        with open(os.path.join(base, "block.json"), "w", encoding="utf-8") as fh:
            json.dump({"settings": {"keep_awake": True}}, fh)
        ladder = {"phase": "ladder", "seed": 9101, "root": self.root}
        with self.assertRaisesRegex(R.PlanError, r"keep_awake is off, but health/b9001_a1_h0 ran with the loops"):
            R.check_keep_awake({**ladder, "keep_awake": False})
        R.check_keep_awake({**ladder, "keep_awake": True})
        R.check_keep_awake({**ladder, "phase": "smoke", "keep_awake": False})


class RunnerReportTest(Base):
    def test_the_runner_s_lateness_is_reported(self):
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, runs=["C"], label="r", benign_specs=F.thin_benign())
        R.run_block(F.P1FakeHost(), block)
        got = read_json(os.path.join(block["dir"], "C", "run.json"))["runner"]
        self.assertGreaterEqual(got["largest_launch_lag_s"], 0.0)
        self.assertLess(got["largest_launch_lag_s"], 2.0)
        self.assertLessEqual(got["largest_loop_gap_s"], 1.5)

    def test_a_loop_that_stalled_shows(self):
        got = R.runner_report({"cpu": [{"t": 0.0}, {"t": 1.0}, {"t": 32.0}, {"t": 33.0}], "lags": [0.0, 31.0]})
        self.assertEqual(got, {"largest_launch_lag_s": 31.0, "largest_loop_gap_s": 31.0, "mem_available_min_kb": None})


class OneSettingTest(Base):
    """A campaign at one setting; the order; the index before and after a run; the executor's CPU."""

    def knees(self, **fields):
        path = os.path.join(tempfile.mkdtemp(dir=self.tmp.name), "knees.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({**read_json(self.frozen["knees"]), **fields}, fh)
        return {**self.frozen, "knees": path}

    def test_a_block_at_other_knees_is_refused(self):
        R.run_block(F.P1FakeHost(), thin(self.frozen, self.root, cut=True))
        with self.assertRaisesRegex(R.PlanError, "knees_sha256.*differ from b3001_a1"):
            R.run_block(F.P1FakeHost(), thin(self.knees(C3b=40), self.root, seed=3002, cut=True))
        self.assertFalse(os.path.exists(os.path.join(self.root, "campaign", "b3002_a1")), "nothing was started")
        R.run_block(F.P1FakeHost(), thin(self.frozen, self.root, seed=3002, cut=True))

    def test_a_block_on_other_code_is_refused(self):
        R.run_block(F.P1FakeHost(), thin(self.frozen, self.root, cut=True))
        block = thin(self.frozen, self.root, seed=3002, cut=True)
        real = R.sha256_file
        with mock.patch.object(R, "sha256_file", lambda p: "f" * 64 if p.endswith("l7_rule_engine.py") else real(p)), \
                self.assertRaisesRegex(R.PlanError, "code_sha256"):
            R.run_block(F.P1FakeHost(), block)

    def test_a_pilot_block_is_not_bound(self):
        for label, frozen in (("a", self.frozen), ("b", self.knees(C3b=40))):
            block = R.plan_block("smoke", 9001, self.root, frozen=frozen, runs=["C"], label=label, benign_specs=F.thin_benign())
            R.run_block(F.P1FakeHost(), block)

    def test_the_settings_are_in_block_json_and_provenance_holds_the_record_s_files(self):
        block = thin(self.frozen, self.root, cut=True)
        R.run_block(F.P1FakeHost(), block)
        got = read_json(os.path.join(block["dir"], "block.json"))["settings"]
        self.assertEqual(got["selection_sha256"], self.frozen["selection_sha256"])
        self.assertEqual(got["record_digest"], block["frozen"]["calibration"]["digest"])
        self.assertTrue(set(R.PT.prereg_3()["one_setting"]["provenance_adds"]) <= set(R.PROVENANCE_FILES))
        for name in R.PROVENANCE_FILES:
            self.assertTrue(os.path.isfile(os.path.join(REPO, name)), name)

    def test_a_campaign_s_order_does_not_read_a_label(self):
        self.assertEqual(R.block_order("campaign", 3001, RUN_NAMES, "x"), R.block_order("campaign", 3001, RUN_NAMES))
        self.assertNotEqual(R.block_order("smoke", 9001, RUN_NAMES, "x"), R.block_order("smoke", 9001, RUN_NAMES, "y"))

    def test_a_runner_s_death_leaves_an_invalid_line(self):
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, levels={"C2": 1.0}, runs=["C", "U_C2"], label="dead",
                             benign_specs=F.thin_benign(), max_sources=2)
        real = R.execute_run

        def dies(host, run, sums):
            if run["name"] == block["order"][1]:
                raise KeyboardInterrupt
            return real(host, run, sums)

        with mock.patch.object(R, "execute_run", dies), self.assertRaises(KeyboardInterrupt):
            R.run_block(F.P1FakeHost(), block)
        rows = index(self.root)
        self.assertEqual([x["run"] for x in rows], block["order"])
        self.assertTrue(rows[0]["valid"])
        self.assertFalse(rows[1]["valid"])
        self.assertIn("the runner died", rows[1]["reasons"][0])
        with open(os.path.join(self.root, "index.jsonl"), "a", encoding="utf-8") as fh:
            fh.write('{"cut in the mid')
        self.assertEqual(len(index(self.root)), 2)

    def test_the_runner_keeps_to_the_executor_s_cpu(self):
        host = F.P1FakeHost()
        orig = R.PT.build_block

        def thinned(*a, **kw):
            return orig(*a, **{**kw, "benign_specs": F.thin_benign()})
        with mock.patch.object(R.PT, "build_block", side_effect=thinned), contextlib.redirect_stdout(io.StringIO()):
            R.main(["--phase", "smoke", "--seed", "9001", "--runs", "C", "--calibration", self.frozen["calibration"], "--root", self.root], host=host)
        self.assertEqual(host.pinned, "6")


class ArmCouldActTest(Base):
    """No M run with an empty feed, failing reloads or a failing step passes as valid."""

    def run_with(self, acts=(), **host):
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, levels={"C2": 1.0}, runs=["M_gru_C2"], label=f"a{len(os.listdir(self.root))}",
                             benign_specs=F.thin_benign(), max_sources=3)
        res = dict(R.run_block(F.P1FakeHost(acts=lambda _r, _b: list(acts), **host), block))["M_gru_C2"]
        return res, read_json(os.path.join(block["dir"], "M_gru_C2", "run.json"))

    def test_a_healthy_feed_passes_and_its_loss_is_reported(self):
        res, meta = self.run_with()
        self.assertTrue(res["ok"], res["reasons"])
        self.assertLess(meta["shadow"]["parsed"], meta["sink"]["lines"], "nothing reports the lines after the daemon's last 5-s report")
        self.assertGreater(meta["shadow"]["socket_loss"], 0.0)
        self.assertLess(meta["shadow"]["socket_loss"], 0.05)
        last_s = meta["shadow"]["socket_loss"]
        res, meta = self.run_with(parsed_share=0.8)
        self.assertTrue(res["ok"], res["reasons"])
        self.assertAlmostEqual(meta["shadow"]["socket_loss"], 1.0 - 0.8 * (1.0 - last_s), delta=0.005)

    def test_the_fake_reports_as_the_real_daemon_does(self):
        """Control_plane.py reports l7_shadow every 5 s, and at its end only l7_gru_poll. No report comes at the daemon's stop."""
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, levels={"C2": 1.0}, runs=["M_gru_C2"], label="reports",
                             benign_specs=F.thin_benign(), max_sources=3)
        host = F.P1FakeHost()
        R.run_block(host, block)
        daemon = next(p for p in host.procs if p.kind == "daemon")
        times = [e["t_wall"] for e in ban_events.read_events(daemon.env["BAN_EVENTS"]) if e.get("kind") == "l7_shadow"]
        self.assertEqual(sorted(times), times)
        self.assertEqual({round(times[k + 1] - times[k], 6) for k in range(len(times) - 1)}, {5.0})
        self.assertLessEqual(daemon.exit_time - times[-1], 5.0)
        self.assertGreater(daemon.exit_time, times[-1], "the last one comes before the stop, not at it")

    def test_a_conf_without_the_socket_sink_invalidates_the_run(self):
        """The failure itself: armed, sha256s right, no error anywhere, and nothing received."""
        real = R.render_conf
        with mock.patch.object(R, "render_conf", lambda spec, out, deny: real({**spec, "daemon": {"L7_SHADOW": "0"}}, out, deny)):
            res, meta = self.run_with()
        self.assertFalse(res["ok"])
        self.assertTrue(any("the arm's feed is empty" in r for r in res["reasons"]), res["reasons"])
        self.assertEqual(meta["shadow"]["parsed"], 0)

    def test_a_feed_that_loses_most_of_the_sink_invalidates_the_run(self):
        res, _meta = self.run_with(parsed_share=0.4)
        self.assertFalse(res["ok"])
        self.assertTrue(any("of the file sink's" in r and "at least 0.5" in r for r in res["reasons"]), res["reasons"])

    def test_denies_whose_reload_fails_invalidate_the_run(self):
        deny = {"kind": "l7_deny", "level": 1, "ip": "10.0.0.9"}
        res, _m = self.run_with([(60.0, deny), (65.0, {"kind": "l7_reload", "ok": False}), (75.0, {"kind": "l7_reload", "ok": False})])
        self.assertFalse(res["ok"])
        self.assertTrue(any("no reload took effect within 30 s" in r for r in res["reasons"]), res["reasons"])
        self.assertTrue(any("the last reload of the run failed" in r for r in res["reasons"]), res["reasons"])

    def test_a_retried_reload_is_recorded_and_passes(self):
        deny = {"kind": "l7_deny", "level": 1, "ip": "10.0.0.9"}
        res, meta = self.run_with([(60.0, deny), (65.0, {"kind": "l7_reload", "ok": False}), (75.0, {"kind": "l7_reload", "ok": True})])
        self.assertTrue(res["ok"], res["reasons"])
        self.assertEqual((meta["shadow"]["denies"], meta["shadow"]["reloads"], meta["shadow"]["reloads_failed"]), (1, 2, 1))

    def test_a_late_reload_invalidates_it(self):
        deny = {"kind": "l7_deny", "level": 1, "ip": "10.0.0.9"}
        res, _m = self.run_with([(60.0, deny), (95.0, {"kind": "l7_reload", "ok": True})])
        self.assertTrue(any("no reload took effect within 30 s" in r for r in res["reasons"]), res["reasons"])

    def test_the_arm_s_step_error_in_the_attack_window_invalidates_it(self):
        err = {"kind": "daemon_error", "where": "l7_enforce", "error": "x", "action": "step skipped"}
        res, meta = self.run_with([(100.0, err)])
        self.assertFalse(res["ok"])
        self.assertTrue(any("the arm's step failed 1 times" in r for r in res["reasons"]), res["reasons"])
        self.assertEqual(meta["shadow"]["arm_step_errors_in_attack"], 1)

    def test_the_default_rules_arm_has_no_feed_to_read(self):
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, levels={"C3b": 3}, runs=["M_default_rules_C3b"], label="def",
                             benign_specs=F.thin_benign(), max_sources=2)
        res = dict(R.run_block(F.P1FakeHost(), block))["M_default_rules_C3b"]
        self.assertTrue(res["ok"], res["reasons"])


class AttackRanTest(Base):
    """A U whose bots send nothing is not 'no harm', an M whose bots send nothing is not 'mitigated'."""

    def run_with(self, silent_count, sources=10):
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, levels={"C2": 1.0}, runs=["U_C2"], label=f"b{silent_count}",
                             benign_specs=F.thin_benign(), max_sources=sources)
        addresses = [e["address"] for e in block["runs"][0]["entities"] if e["role"] == "attack"]
        res = dict(R.run_block(F.P1FakeHost(silent=addresses[:silent_count]), block))["U_C2"]
        return res, read_json(os.path.join(block["dir"], "U_C2", "run.json")), len(addresses)

    def test_an_attack_that_reached_the_server_passes(self):
        res, meta, n = self.run_with(0)
        self.assertTrue(res["ok"], res["reasons"])
        self.assertEqual((meta["sink"]["attack_planned"], meta["sink"]["attack_seen"]), (n, n))

    def test_one_source_of_ten_is_within_the_share(self):
        res, meta, n = self.run_with(1)
        self.assertEqual(meta["sink"]["attack_seen"], n - 1)
        self.assertTrue(res["ok"], res["reasons"])

    def test_an_attack_that_did_not_is_invalid(self):
        res, _m, n = self.run_with(10)
        self.assertFalse(res["ok"])
        self.assertTrue(any(f"from 0 of its {n} addresses" in r for r in res["reasons"]), res["reasons"])


class BenignSilenceTest(Base):
    """An attack's lines must not hide a silent benign side."""

    def test_a_silence_of_the_benign_addresses_under_an_attack_s_lines(self):
        sink = os.path.join(self.root, "access.log")
        plan = {"timeline": {"baseline_s": 30, "attack_s": 210, "recovery_s": 30},
                "entities": [{"address": "10.0.1.1", "role": "benign"}, {"address": "10.0.2.1", "role": "attack"}]}
        def line(ip, t):
            return json.dumps({"msec": 1000.0 + t, "rt": 0.01, "ip": ip, "uri": "/", "status": 200, "ua": "u", "method": "GET"}) + "\n"
        with open(sink, "w", encoding="utf-8") as fh:
            fh.writelines(line("10.0.2.1", t) for t in range(35, 240))
            fh.writelines(line("10.0.1.1", t) for t in range(5, 270, 4) if not 100 <= t < 130)
        got = R.sink_reading(sink, plan, 1000.0)
        self.assertGreater(got["benign_gap_s"], 25.0)
        self.assertEqual(got["attack_seen"], 1)
        self.assertTrue(any("on the benign addresses" in r for r in R.sink_problems(got)))

    def test_before_the_attack_a_natural_silence_judges_nothing(self):
        sink = os.path.join(self.root, "access2.log")
        plan = {"timeline": {"baseline_s": 30, "attack_s": 210, "recovery_s": 30}, "entities": [{"address": "10.0.1.1", "role": "benign"}]}
        with open(sink, "w", encoding="utf-8") as fh:
            fh.writelines(json.dumps({"msec": 1000.0 + t, "rt": 0.01, "ip": "10.0.1.1", "uri": "/", "status": 200, "ua": "u", "method": "GET"}) + "\n"
                          for t in range(28, 270, 4))
        got = R.sink_reading(sink, plan, 1000.0)
        self.assertLessEqual(got["benign_gap_s"], 4.0)
        self.assertEqual(R.sink_problems(got), [])


class ShadowValidityTest(Base):
    """The conditions the parity claim names, per M run; what makes a run invalid, and what is only recorded."""

    def run_with(self, acts):
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, levels={"C2": 1.0}, runs=["M_rstar_C2"], label=f"s{len(os.listdir(self.root))}",
                             benign_specs=F.thin_benign(), max_sources=3, attempt=1)
        res = dict(R.run_block(F.P1FakeHost(acts=lambda _r, _b: acts), block))["M_rstar_C2"]
        return res, read_json(os.path.join(block["dir"], "M_rstar_C2", "run.json"))

    def test_a_clean_run_records_zeros(self):
        res, meta = self.run_with([(60.0, {"kind": "l7_shadow", "evicted": 0, "late": 0, "active_keys": 3})])
        self.assertTrue(res["ok"], res["reasons"])
        self.assertEqual({k: meta["shadow"][k] for k in ("evicted", "late", "daemon_errors", "shadow_restarts_in_attack")},
                         {"evicted": 0, "late": 0, "daemon_errors": [], "shadow_restarts_in_attack": 0})
        self.assertGreater(meta["shadow"]["reports"], 50, "every 5 s of the run, and the one the test added")
        self.assertEqual(meta["bans_by_engine"], {})

    def test_an_eviction_makes_it_invalid_and_late_is_only_recorded(self):
        res, meta = self.run_with([(60.0, {"kind": "l7_shadow", "evicted": 0, "late": 7}), (70.0, {"kind": "l7_shadow", "evicted": 3, "late": 2})])
        self.assertFalse(res["ok"])
        self.assertTrue(any("evicted 3 addresses" in r for r in res["reasons"]), res["reasons"])
        self.assertEqual((meta["shadow"]["evicted"], meta["shadow"]["late"]), (3, 7))
        res, meta = self.run_with([(60.0, {"kind": "l7_shadow", "evicted": 0, "late": 7})])
        self.assertTrue(res["ok"], res["reasons"])
        self.assertEqual(meta["shadow"]["late"], 7)

    def test_a_view_store_s_late_count_is_read_too(self):
        _res, meta = self.run_with([(60.0, {"kind": "l7_shadow", "late_dropped": 4})])
        self.assertEqual((meta["shadow"]["late"], meta["shadow"]["evicted"]), (4, 0))

    def test_a_shadow_restart_in_the_attack_window_makes_it_invalid(self):
        err = {"kind": "daemon_error", "where": "thread:l7_shadow", "error": "ZeroDivisionError", "action": "restarted in 5 s"}
        res, meta = self.run_with([(100.0, err)])
        self.assertFalse(res["ok"])
        self.assertTrue(any("shadow thread stopped or restarted 1 times" in r for r in res["reasons"]), res["reasons"])
        self.assertEqual(meta["shadow"]["daemon_errors"][0]["where"], "thread:l7_shadow")

    def test_a_restart_before_the_attack_and_another_thread_s_error_are_only_recorded(self):
        res, meta = self.run_with([(0.5, {"kind": "daemon_error", "where": "thread:l7_shadow", "error": "x", "action": "y"}),
                                   (100.0, {"kind": "daemon_error", "where": "telemetry", "error": "x", "action": "y"})])
        self.assertTrue(res["ok"], res["reasons"])
        self.assertEqual(len(meta["shadow"]["daemon_errors"]), 2)
        self.assertEqual(meta["shadow"]["shadow_restarts_in_attack"], 0)

    def test_bans_are_reported_by_engine_per_run(self):
        _res, meta = self.run_with([(60.0, {"kind": "ban", "engine": "l7v2", "ip": "10.0.0.1"}), (61.0, {"kind": "ban", "engine": "l7_rate", "ip": "10.0.0.2"}),
                                    (62.0, {"kind": "ban", "engine": "l7_rate", "ip": "10.0.0.3"})])
        self.assertEqual(meta["bans_by_engine"], {"l7_rate": 2, "l7v2": 1})

    def test_a_run_without_a_daemon_has_no_shadow_report(self):
        block = R.plan_block("smoke", 9001, self.root, frozen=self.frozen, runs=["C"], label="c", benign_specs=F.thin_benign())
        R.run_block(F.P1FakeHost(), block)
        meta = read_json(os.path.join(block["dir"], "C", "run.json"))
        self.assertEqual((meta["shadow"], meta["bans_by_engine"]), (None, {}))


class PointsTest(Base):
    """A campaign takes the pilot's check of the frozen points, bound to what it runs, and an arm over the budget stops it."""

    def points(self, **fields):
        path = os.path.join(tempfile.mkdtemp(dir=self.tmp.name), "points.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({**read_json(self.frozen["points"]), **fields}, fh)
        return {**self.frozen, "points": path}

    def test_a_campaign_refuses_without_it(self):
        with self.assertRaisesRegex(R.PlanError, "pilot's check of the frozen operating points"):
            thin({**self.frozen, "points": None}, self.root)
        with self.assertRaisesRegex(R.PlanError, "the point check"):
            thin({**self.frozen, "points": os.path.join(self.root, "none.json")}, self.root)
        with self.assertRaisesRegex(R.PlanError, "not a p1-points/1 file"):
            thin(self.points(format="p1-points/0"), self.root)

    def test_a_check_on_other_frozen_items_is_refused(self):
        for field, value in (("record_sha256", "f" * 64), ("selection_sha256", "f" * 64), ("rules_sha256", "f" * 64), ("benign_halvings", 1)):
            with self.subTest(field=field), self.assertRaisesRegex(R.PlanError, field):
                thin(self.points(**{field: value}), self.root)

    def test_an_arm_over_the_budget_stops_it_until_a_dated_decision(self):
        over = self.points(status="over_budget", over_budget=["R*"])
        with self.assertRaisesRegex(R.PlanError, r"\['R\*'\] over the budget .* until a dated decision"):
            thin(over, self.root)
        with self.assertRaisesRegex(R.PlanError, "must name a dated decision"):
            thin({**over, "points_decision": "the user said so"}, self.root)
        frozen = {**over, "points_decision": "decision of 2026-11-05: R* stays at its frozen point"}
        block = thin(frozen, self.root)
        got = block["frozen"]["points"]
        self.assertEqual((got["status"], got["over_budget"], got["decision"]), ("over_budget", ["R*"], frozen["points_decision"]))
        self.assertEqual(got["sha256"], R.sha256_file(frozen["points"]))

    def test_an_incomplete_check_is_refused_whatever_is_named(self):
        frozen = {**self.points(status="incomplete", missing_seeds=[9008]), "points_decision": "decision of 2026-11-05"}
        with self.assertRaisesRegex(R.PlanError, r"incomplete.*\[9008\]"):
            thin(frozen, self.root)

    def test_a_pilot_block_needs_none(self):
        block = R.plan_block("ladder", 9001, self.root, frozen={**self.frozen, "points": None}, levels={"C2": 1.0}, runs=["C", "U_C2"], label="C2_L1_r1",
                             benign_specs=F.thin_benign(), max_sources=3)
        self.assertNotIn("points", block["frozen"])


class SmokeReadsTest(Base):
    """What a smoke reads: a level above the verified address limit, in a smoke only; the load against rho."""

    def setUp(self):
        super().setUp()
        patcher = mock.patch.object(R.PT, "ADDRESS_LIMIT_FILE", NO_LIMIT_FILE)      # the verified 300, whatever the read decided
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_smoke_reads_above_the_limit_and_nothing_else_does(self):
        kw = {"frozen": self.frozen, "levels": {"C3b": 300}, "runs": ["U_C3b"], "label": "aliases"}
        with self.assertRaisesRegex(R.PlanError, "verified limit of 300"):
            R.plan_block("smoke", 9001, self.root, **kw)
        block = R.plan_block("smoke", 9001, self.root, address_limit=468, **kw)
        run = block["runs"][0]
        self.assertEqual(len({e["address"] for e in run["entities"]}), 138 - len(block["dropped"]) + 30 + 300)
        self.assertEqual(sum(len(n["addresses"]) for n in run["namespaces"]), len(run["entities"]))
        self.assertEqual(block["address_limit"], 468)
        with self.assertRaisesRegex(R.PlanError, "only a smoke"):
            R.plan_block("ladder", 9001, self.root, frozen=self.frozen, levels={"C3b": 300}, runs=["U_C3b"], address_limit=468)
        with self.assertRaisesRegex(R.PlanError, "only a smoke"):
            R.plan_block("health", 9001, self.root, frozen=self.frozen, address_limit=468)
        with self.assertRaisesRegex(R.PlanError, "only a smoke"):
            thin(self.frozen, self.root, address_limit=468)

    def test_the_plan_shows_the_load_against_rho_and_the_block_keeps_it(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = R.main(["--phase", "health", "--seed", "9001", "--plan", "--calibration", self.frozen["calibration"],
                           "--root", self.root])
        self.assertEqual(code, 0)
        self.assertRegex(out.getvalue(), r"benign nominal [\d.]+ req/s, [\d.]+ CPU-s/s .* rho 90 req/s, 0.552 CPU-s/s; C_slo 180 req/s, "
                                         r"1.105 CPU-s/s; S 0.552")
        block = R.plan_block("health", 9001, self.root, frozen=self.frozen, benign_specs=F.thin_benign())
        R.run_block(F.P1FakeHost(), block)
        meta = read_json(os.path.join(block["dir"], "block.json"))
        self.assertEqual(meta["benign_load"]["rho_req_s"], 90.0)
        self.assertEqual(meta["address_limit"], 300)


class AgeCheckTest(Base):
    """arrivals.age_check on P1's runs: recorded per run, not applied."""

    def test_every_run_records_its_class_s_report_and_a_control_none(self):
        block = thin(self.frozen, self.root)
        by_name = {r["name"]: r for r in block["runs"]}
        self.assertEqual(by_name["C"]["age_check"], {"applied": False, "rule": "ml/p1_prereg.json age_check", "report": None})
        self.assertIsNone(by_name["Cp"]["age_check"]["report"])
        for cls in ("C2", "C3a", "C3b"):
            for name in (f"U_{cls}", f"M_gru_{cls}", f"M_rstar_{cls}"):
                self.assertEqual(by_name[name]["age_check"]["report"], block["age_check"][cls], name)
                self.assertFalse(by_name[name]["age_check"]["applied"])

    def test_a_failing_check_invalidates_nothing_and_every_phase_records_it(self):
        block = R.plan_block("ladder", 9001, self.root, frozen=self.frozen, levels={"C2": 1.0}, runs=["C", "U_C2"], label="C2_L1_r1",
                             benign_specs=F.thin_benign(), max_sources=3)
        report = {"pass": False, "ks": 0.9}
        with mock.patch.object(R.PT, "age_report", return_value={"C2": report}):
            block = R.plan_block("ladder", 9002, self.root, frozen=self.frozen, levels={"C2": 1.0}, runs=["C", "U_C2"], label="C2_L1_r2",
                                 benign_specs=F.thin_benign(), max_sources=3)
        results = dict(R.run_block(F.P1FakeHost(), block))
        self.assertTrue(results["U_C2"]["ok"], results["U_C2"]["reasons"])
        meta = read_json(os.path.join(block["dir"], "U_C2", "run.json"))
        self.assertEqual(meta["age_check"]["report"], report)
        self.assertTrue(meta["checks"]["ok"])
        self.assertEqual(read_json(os.path.join(block["dir"], "block.json"))["age_check"], {"C2": report})


class HalvingTest(Base):
    """The halving rule of ml/p1_prereg.json in the runner: a health step's two controls, a factor frozen before the ladder."""

    def health_file(self, **fields):
        """A health file on the fixture's record, in a directory of its own."""
        d = tempfile.mkdtemp(dir=self.tmp.name)
        path = os.path.join(d, "health.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({**read_json(self.frozen["health"]), **fields}, fh)
        return {**self.frozen, "health": path}

    def ladder(self, frozen, **kw):
        return R.plan_block("ladder", 9001, self.root, frozen=frozen, levels={"C2": 1.0}, runs=["C", "U_C2"], label="C2_L1_r1",
                            benign_specs=F.thin_benign(), max_sources=3, **kw)

    def test_a_health_step_is_the_rule_s_two_controls_on_its_seed(self):
        block = R.plan_block("health", 9001, self.root, frozen=self.frozen, halvings=1, benign_specs=F.thin_benign())
        self.assertEqual(sorted(block["order"]), ["C", "Cp"])
        self.assertEqual((block["halvings"], block["levels"], block["label"]), (1, {}, "h1"))
        self.assertTrue(all(not [x for x in r["launches"] if x["role"] == "attack"] for r in block["runs"]))
        for bad in ({"seed": 9002}, {"seed": 3001}):
            with self.subTest(bad=bad), self.assertRaisesRegex(R.PlanError, "pilot seed 9001"):
                R.plan_block("health", bad["seed"], self.root, frozen=self.frozen, benign_specs=F.thin_benign())
        with self.assertRaisesRegex(R.PlanError, "without attack"):
            R.plan_block("health", 9001, self.root, frozen=self.frozen, levels={"C2": 1.0}, benign_specs=F.thin_benign())
        with self.assertRaisesRegex(R.PlanError, "rule's floor"):
            R.plan_block("health", 9001, self.root, frozen=self.frozen, halvings=3, benign_specs=F.thin_benign())

    def test_a_ladder_and_a_campaign_refuse_without_a_frozen_factor(self):
        none = {**self.frozen, "health": None}
        with self.assertRaisesRegex(R.PlanError, "frozen factor"):
            self.ladder(none)
        with self.assertRaisesRegex(R.PlanError, "frozen factor"):
            thin(none, self.root)
        with self.assertRaisesRegex(R.PlanError, "health file"):
            self.ladder({**self.frozen, "health": os.path.join(self.root, "none.json")})

    def test_a_refusal_says_why(self):
        refused = self.health_file(decision="refused", benign_halvings=None, why="not at the floor of 2 halvings")
        with self.assertRaisesRegex(R.PlanError, "not at the floor of 2 halvings"):
            self.ladder(refused)
        with self.assertRaisesRegex(R.PlanError, "not at the floor of 2 halvings"):
            thin(refused, self.root)
        pending = self.health_file(decision="run", benign_halvings=None, why="the next step runs at 1 halvings")
        with self.assertRaisesRegex(R.PlanError, "the next step"):
            self.ladder(pending)

    def test_a_factor_read_on_another_record_or_past_the_floor_is_refused(self):
        with self.assertRaisesRegex(R.PlanError, "calibration record"):
            self.ladder(self.health_file(record_sha256="f" * 64))
        with self.assertRaisesRegex(R.PlanError, "rule's floor"):
            self.ladder(self.health_file(benign_halvings=3))
        with self.assertRaisesRegex(R.PlanError, "not a p1-health/1 file"):
            self.ladder(self.health_file(format="p1-health/0"))

    def test_the_factor_applies_to_a_ladder_and_cannot_be_overridden(self):
        full = self.ladder(self.frozen)
        block = self.ladder(self.health_file(benign_halvings=1))
        self.assertEqual((full["halvings"], block["halvings"]), (0, 1))
        self.assertLess(*(len([e for e in b["runs"][0]["entities"] if e["role"] != "attack"]) for b in (block, full)))
        with self.assertRaisesRegex(R.PlanError, "not at --halvings"):
            self.ladder(self.frozen, halvings=1)

    def test_a_campaign_s_knees_must_name_the_factor(self):
        d = tempfile.mkdtemp(dir=self.tmp.name)
        knees = read_json(self.frozen["knees"])
        for name, value in (("a", None), ("b", 1)):
            path = os.path.join(d, name + ".json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({**knees, "benign_halvings": value}, fh)
            with self.subTest(value=value), self.assertRaisesRegex(R.PlanError, "halvings, the frozen factor is 0"):
                thin({**self.frozen, "knees": path}, self.root)
        frozen = self.health_file(benign_halvings=1)
        with self.assertRaisesRegex(R.PlanError, "the frozen factor is 1"):
            thin(frozen, self.root)

    def test_the_factor_is_recorded_with_the_block_and_every_run(self):
        frozen = self.health_file(benign_halvings=1)
        block = self.ladder(frozen)
        R.run_block(F.P1FakeHost(), block)
        self.assertEqual(read_json(os.path.join(block["dir"], "block.json"))["halvings"], 1)
        self.assertEqual(block["frozen"]["health"]["sha256"], R.sha256_file(frozen["health"]))
        for run in block["runs"]:
            self.assertEqual(read_json(os.path.join(run["out"], "run.json"))["halvings"], 1)
            self.assertEqual(read_json(os.path.join(run["out"], l7_dataset.MANIFEST_FILE))["halvings"], 1)

    def test_a_smoke_plans_within_the_floor_and_the_command_line_names_it(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = R.main(["--phase", "health", "--seed", "9001", "--halvings", "2", "--plan",
                           "--calibration", self.frozen["calibration"], "--root", self.root])
        self.assertEqual(code, 0)
        self.assertIn("benign halvings 2", out.getvalue())
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(R.main(["--phase", "smoke", "--seed", "9001", "--halvings", "3", "--runs", "C", "--plan",
                                     "--calibration", self.frozen["calibration"], "--root", self.root]), 2)


class PointControlRunnerTest(Base):
    """The control-only phase of the point check (docs/P1_POINT_CONTROLS_DEPARTURE_2026-12.md): one control C at a pilot seed that has no
    counted control, at the frozen factor, in the root of the health step and the ladder, under their keep-awake and timer settings; at most
    two re-runs per seed, each with a reason. The root holds controls at 9001-9006 (written here as the health step and the ladder leave them)."""

    SEEDS = (9001, 9002, 9003, 9004, 9005, 9006)

    def setUp(self):
        super().setUp()
        self.cal = l7_backend.load_record(self.frozen["calibration"])[0]
        self.record_timer = self.cal["validity"]["timer_p99_ms"]
        self.fabricate(self.root)

    def fabricate(self, root, seeds=SEEDS, *, timer=None, keep_awake=False, halvings=0, valid=True):
        """The index lines and block.json of a health step at 9001 and of ladder blocks at the other seeds, as a finished root leaves them."""
        os.makedirs(root, exist_ok=True)
        settings = {"timer_limit_ms": self.record_timer if timer is None else timer, **({"keep_awake": True} if keep_awake else {})}
        with open(os.path.join(root, "index.jsonl"), "a", encoding="utf-8") as fh:
            for seed in seeds:
                phase, label = ("health", "h0") if seed == 9001 else ("ladder", f"C2_L1_r{seed - 9000}")
                block_dir = f"{phase}/b{seed}_a1_{label}"
                os.makedirs(os.path.join(root, block_dir))
                with open(os.path.join(root, block_dir, "block.json"), "w", encoding="utf-8") as bj:
                    json.dump({"halvings": halvings, "settings": settings}, bj)
                for run in (("C", "Cp") if phase == "health" else ("C", "U_C2")):
                    head = {"phase": phase, "block": seed, "attempt": 1, "label": label, "run": run, "arm": run, "class": None,
                            "dir": f"{block_dir}/{run}", "block_dir": block_dir}
                    fh.write(json.dumps({**head, "event": "started", "started_utc": "2026-12-07T13:00:00Z"}) + "\n")
                    fh.write(json.dumps({**head, "event": "ended", "valid": valid, "reasons": [], "ended_utc": "2026-12-07T13:05:00Z"}) + "\n")

    def inputs(self, root=None, **health):
        """The fixture's frozen items, without what the phase does not take, and a health file bound to the root's health steps."""
        frozen = F.bound_health(self.frozen, root or self.root)
        if health:
            with open(frozen["health"], encoding="utf-8") as fh:
                data = {**json.load(fh), **health}
            with open(frozen["health"], "w", encoding="utf-8") as fh:
                json.dump(data, fh)
        return {**frozen, **dict.fromkeys(R.POINT_NOT_TAKEN)}

    def plan(self, seed=9007, root=None, frozen=None, **kw):
        root = root or self.root
        return R.plan_block("point_control", seed, root, frozen=frozen or self.inputs(root), benign_specs=F.thin_benign(), **kw)

    def execute(self, seed=9007, root=None, host=None, **kw):
        return R.run_block(host or F.P1FakeHost(), self.plan(seed, root, **kw))

    def host(self, ops=None, **kw):
        host = F.P1FakeHost(**kw)
        host.keepawake_ops = ops or KF.FakeOps(clock=host.time)
        return host

    def test_a_block_is_one_control_run_at_the_frozen_factor(self):
        for seed in (9007, 9008):
            block = self.plan(seed)
            self.assertEqual((block["phase"], block["seed"], block["attempt"], block["label"], block["order"], block["levels"]),
                             ("point_control", seed, 1, "point_C", ["C"], {}))
            self.assertEqual(block["dir"], os.path.join(self.root, "point_control", f"b{seed}_a1_point_C"))
            self.assertEqual((block["halvings"], block["live_classes"], block["no_knee"], block["cut"]), (0, [], [], False))
            (run,) = block["runs"]
            self.assertEqual((run["name"], run["arm"], run["role"], run["seed_role"]), ("C", "C", "control", "pilot"))
            self.assertIsNone(run["daemon"])
            self.assertEqual(run["spec"]["conf"], "unprotected")
            self.assertEqual({x["role"] for x in run["launches"]}, {"benign"})
            self.assertEqual(set(block["frozen"]), {"calibration", "health"})
        factor = self.plan(9007, frozen=self.inputs(benign_halvings=1, min_halvings=1))
        self.assertEqual((factor["halvings"], factor["min_halvings"]), (1, 1))
        plain = R.PT.build_block(9007, "pilot", {}, record_path=self.frozen["calibration"], halvings=1, benign_specs=F.thin_benign())
        self.assertEqual([e["entity_id"] for e in R.PT.run_entities(plain, None)], [e["entity_id"] for e in factor["runs"][0]["entities"]],
                         "the benign mix of the block is the health step's, at the factor")

    def test_a_seed_outside_the_registered_eight_is_refused(self):
        for seed in (3001, 9009, 9000, 0):
            with self.subTest(seed=seed), self.assertRaisesRegex(R.PlanError, "point_check.seeds"):
                self.plan(seed)

    def test_anything_but_the_control_alone_is_refused(self):
        for kw in ({"runs": ["C"]}, {"runs": ["C", "Cp"]}, {"runs": ["U_C2"]}, {"runs": ["Cp"]}, {"levels": {"C2": 1.0}}, {"cut": True},
                   {"label": "x"}, {"label": "point_C"}, {"label": "h1"}):
            with self.subTest(**kw), self.assertRaisesRegex(R.PlanError, "one control run C"):
                self.plan(**kw)
        for key in ("knees", "points", "points_decision", "selection", "selection_sha256", "rules", "rules_sha256"):
            with self.subTest(key=key), self.assertRaisesRegex(R.PlanError, f"one control run C.*{key}"):
                self.plan(frozen={**self.inputs(), key: "x"})
        with self.assertRaisesRegex(R.PlanError, "only a smoke reads above"):
            self.plan(address_limit=200)

    def test_it_runs_at_the_frozen_factor_alone(self):
        with self.assertRaisesRegex(R.PlanError, "frozen factor"):
            self.plan(frozen={**self.inputs(), "health": None})
        with self.assertRaisesRegex(R.PlanError, "not at --halvings"):
            self.plan(halvings=1)
        with self.assertRaisesRegex(R.PlanError, "takes the minimum from the health file"):
            self.plan(min_halvings=1)
        other = os.path.join(self.tmp.name, "elsewhere")
        self.fabricate(other, seeds=(9001,))
        with self.assertRaisesRegex(R.PlanError, "health file"):                       # a factor bound to a root with no health step
            self.plan(root=other, frozen=self.inputs(self.root))
        with self.assertRaisesRegex(R.PlanError, "calibration record"):
            self.plan(frozen=self.inputs(record_sha256="f" * 64))

    def test_a_seed_with_a_counted_control_is_refused_before_anything_starts(self):
        before = index(self.root)
        for seed in self.SEEDS:
            block = self.plan(seed)
            with self.subTest(seed=seed), self.assertRaisesRegex(R.PlanError, "already has a counted control"):
                R.run_block(F.P1FakeHost(), block)
            self.assertFalse(os.path.exists(block["dir"]))
        self.assertEqual(index(self.root), before)

    def test_a_control_at_another_factor_or_an_invalid_one_does_not_count(self):
        root = os.path.join(self.tmp.name, "other_factor")
        self.fabricate(root, halvings=1)                      # the root's controls were made at another factor than the file's
        block = self.plan(9003, root)
        self.assertEqual([x[0] for x in R.run_block(F.P1FakeHost(), block)], ["C"])
        root = os.path.join(self.tmp.name, "invalid")
        self.fabricate(root, valid=False)
        self.assertEqual([x[0] for x in R.run_block(F.P1FakeHost(), self.plan(9002, root))], ["C"])

    def test_a_run_writes_its_block_and_its_index_lines_under_the_phase(self):
        block = self.plan(9007)
        res = R.run_block(F.P1FakeHost(), block)
        self.assertEqual([(n, x["ok"]) for n, x in res], [("C", True)])
        meta = read_json(os.path.join(block["dir"], "block.json"))
        self.assertEqual((meta["phase"], meta["seed"], meta["attempt"], meta["order"], meta["halvings"]), ("point_control", 9007, 1, ["C"], 0))
        self.assertEqual(meta["settings"]["timer_limit_ms"], self.record_timer)
        rows = [x for x in index(self.root) if x["phase"] == "point_control"]
        self.assertEqual([(x["block"], x["attempt"], x["label"], x["run"], x["valid"]) for x in rows], [(9007, 1, "point_C", "C", True)])
        self.assertEqual(rows[0]["dir"], "point_control/b9007_a1_point_C/C")
        self.assertEqual(read_json(os.path.join(block["dir"], "C", "run.json"))["phase"], "point_control")

    def test_a_second_valid_control_at_a_seed_is_refused(self):
        self.execute(9007)
        before = index(self.root)
        for attempt in (1, 2):
            block = self.plan(9007, attempt=attempt)
            with self.subTest(attempt=attempt), self.assertRaisesRegex(R.PlanError, "already has a counted control"):
                R.run_block(F.P1FakeHost(), block)
        self.assertEqual(index(self.root), before)
        self.assertEqual([x[0] for x in R.run_block(F.P1FakeHost(), self.plan(9008))], ["C"], "the other seed is its own")

    def test_a_re_run_needs_the_attempt_before_it_to_have_failed(self):
        res = self.execute(9007, host=F.P1FakeHost(quiet_from=30.0))
        self.assertFalse(res[0][1]["ok"])
        with self.assertRaisesRegex(R.PlanError, "attempt 1, and the index says the next is 2"):
            R.run_block(F.P1FakeHost(), self.plan(9007))
        with self.assertRaisesRegex(R.PlanError, "attempt 3, and the index says the next is 2"):
            R.run_block(F.P1FakeHost(), self.plan(9007, attempt=3))
        self.assertTrue(self.execute(9007, attempt=2)[0][1]["ok"])

    def test_an_unhealthy_control_is_a_reason_for_a_re_run_and_health_is_the_server_s(self):
        sick = F.P1FakeHost(fail_share=lambda _run, _b, _t: 0.05)
        self.assertTrue(self.execute(9007, host=sick)[0][1]["ok"], "its run checks passed")
        self.assertTrue(self.execute(9007, attempt=2)[0][1]["ok"], "a re-run after an unhealthy control")
        with self.assertRaisesRegex(R.PlanError, "already has a counted control"):
            R.run_block(F.P1FakeHost(), self.plan(9007, attempt=3))
        client = F.P1FakeHost(fail_share=lambda _run, _b, _t: 0.05, client_side=True)         # unhealthy on the client only
        self.assertTrue(self.execute(9008, host=client)[0][1]["ok"])
        with self.assertRaisesRegex(R.PlanError, "already has a counted control"):
            R.run_block(F.P1FakeHost(), self.plan(9008, attempt=2))

    def test_at_most_two_re_runs_per_seed(self):
        for attempt in (1, 2, 3):
            res = self.execute(9007, attempt=attempt, host=F.P1FakeHost(quiet_from=30.0))
            self.assertFalse(res[0][1]["ok"])
        block = self.plan(9007, attempt=4)
        before = index(self.root)
        with self.assertRaisesRegex(R.PlanError, "at most 2 re-runs"):
            R.run_block(F.P1FakeHost(), block)
        self.assertFalse(os.path.exists(block["dir"]))
        self.assertEqual(index(self.root), before)
        self.assertEqual(len([x for x in before if x["phase"] == "point_control"]), 3)
        self.assertTrue(self.execute(9008)[0][1]["ok"], "the limit is per seed")

    def test_an_unhealthy_last_attempt_after_two_re_runs_still_ends_the_seed(self):
        sick = lambda: F.P1FakeHost(fail_share=lambda _run, _b, _t: 0.05)           # noqa: E731
        for attempt in (1, 2, 3):
            self.execute(9007, attempt=attempt, host=sick())
        with self.assertRaisesRegex(R.PlanError, "at most 2 re-runs"):
            R.run_block(F.P1FakeHost(), self.plan(9007, attempt=4))

    def test_the_timer_limit_and_the_loops_are_those_of_the_roots_health_step_and_ladder(self):
        root = os.path.join(self.tmp.name, "ka")
        self.fabricate(root, timer=100.0, keep_awake=True)
        before = index(root)
        for kw, why in (({}, "timer_limit_ms"), ({"timer_limit_ms": 50.0, "keep_awake": True}, "timer_limit_ms"),
                        ({"timer_limit_ms": 100.0}, "keep_awake")):
            block = self.plan(9007, root, **kw)
            with self.subTest(kw=kw), self.assertRaisesRegex(R.PlanError, why):
                R.run_block(self.host(), block)
            self.assertFalse(os.path.exists(block["dir"]))
        self.assertEqual(index(root), before)
        block = self.plan(9007, root, timer_limit_ms=100.0, keep_awake=True)
        ops = KF.FakeOps()
        res = R.run_block(self.host(ops), block)
        self.assertTrue(res[0][1]["ok"], res[0][1]["reasons"])
        self.assertEqual(len(ops.stopped), 8)
        settings = read_json(os.path.join(block["dir"], "block.json"))["settings"]
        self.assertEqual((settings["timer_limit_ms"], settings["keep_awake"]), (100.0, True))
        self.assertEqual(read_json(os.path.join(block["dir"], "C", "run.json"))["timer"]["timer_limit_ms"], 100.0)

    def test_a_root_without_the_loops_refuses_them(self):
        with self.assertRaisesRegex(R.PlanError, "keep_awake is on"):
            R.run_block(self.host(), self.plan(9007, keep_awake=True))
        self.assertFalse(os.path.exists(os.path.join(self.root, "point_control")))

    def test_the_phase_is_one_of_the_runners_and_of_the_records(self):
        self.assertIn("point_control", R.PHASES)
        with self.assertRaisesRegex(R.PlanError, "unknown phase"):
            R.plan_block("point_controls", 9007, self.root, frozen=self.inputs())

    def test_the_command_line_takes_the_seed_the_attempt_and_the_common_options_only(self):
        base = ["--phase", "point_control", "--seed", "9007", "--plan", "--calibration", self.frozen["calibration"], "--root", self.root,
                "--health", self.inputs()["health"]]

        def go(*extra, argv=None):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = R.main([*(argv or base), *extra])
            return code, out.getvalue(), err.getvalue()
        code, out, err = go()
        self.assertEqual((code, err), (0, ""), err)
        self.assertIn("P1 point_control block 9007 attempt 1", out)
        self.assertIn("order ['C']", out)
        self.assertIn("no attack", out)
        self.assertIn("at most 2 re-runs", out)
        self.assertIn("9001", out)
        self.assertIn("counted control", out)
        self.assertEqual(go("--attempt", "1", "--keep-awake", "--timer-limit-ms", "100")[0], 2, "the root's blocks ran without them")
        for extra in (["--class", "C2"], ["--level", "1"], ["--repeat", "2"], ["--levels", "C2=1"], ["--runs", "C,Cp"], ["--label", "x"],
                      ["--cut"], ["--knees", self.frozen["knees"]], ["--halvings", "1"], ["--min-halvings", "1"],
                      ["--address-limit", "200"], ["--points", "p.json"], ["--points-decision", "2026-12-08"], ["--selection", "s"],
                      ["--selection-sha256", "0" * 64], ["--rules", "r"], ["--rules-sha256", "0" * 64]):
            with self.subTest(extra=extra):
                code, _out, err = go(*extra)
                self.assertEqual(code, 2)
                self.assertRegex(err, "one control run C|not at --halvings|takes the minimum|only a smoke")
        code, _out, err = go(argv=[*base[:3], "9003", *base[4:]])
        self.assertEqual(code, 2)
        self.assertIn("already has a counted control", err)
        self.assertEqual(go(argv=[*base[:3], "3001", *base[4:]])[0], 2)

    def test_the_command_line_runs_the_block(self):
        argv = ["--phase", "point_control", "--seed", "9007", "--calibration", self.frozen["calibration"], "--root", self.root,
                "--health", self.inputs()["health"]]
        orig = R.PT.build_block

        def thinned(*a, **kw):
            return orig(*a, **{**kw, "benign_specs": F.thin_benign()})
        with mock.patch.object(R.PT, "build_block", side_effect=thinned), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(R.main(argv, host=F.P1FakeHost()), 0)
            self.assertEqual(R.main([*argv, "--attempt", "2"], host=F.P1FakeHost()), 2)
        self.assertEqual([(x["phase"], x["block"], x["valid"]) for x in index(self.root) if x["phase"] == "point_control"],
                         [("point_control", 9007, True)])


if __name__ == "__main__":
    unittest.main()
