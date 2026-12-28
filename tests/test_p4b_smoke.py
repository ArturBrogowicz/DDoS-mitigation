"""P4b's trial readings (eval/p4_smoke.py enforcement and reachable; docs/P4B_DESIGN.md section 6, phase 1): the two signs of enforcement
from a run's own record, and the two readings of the rule for 500 sources, on the fake host's runs and on records written by hand.
Neither reads Q, latency or harm."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (HERE, REPO, os.path.join(REPO, "eval"), os.path.join(REPO, "ml")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import p4_fake_host as F
import p4_runner as R
import p4_smoke as S
import test_p4b_runner as BR

import slow_pc

NGINX = 'users:(("nginx",pid=4242,fd=17))'
ATTACK, CGNAT = "10.0.3.1", "10.0.4.1"
POINT = (20, 16, 6)


def sock(ip, port, sport=80):
    return f"0      0      10.0.0.1:{sport}   {ip}:{port} {NGINX}\n\t cubic bytes_acked:0 bytes_received:100 data_segs_in:1\n"


def write_run(root, polls, events, roles=None, meta=None, name="run"):
    """A run directory with the three files `enforcement` reads (and run.json when `meta` is given): `polls` is [(t, [(ip, port)] | None)]."""
    d = os.path.join(root, name)
    os.makedirs(d)
    with open(os.path.join(d, "slow_pc.jsonl.gz"), "wb") as fh:
        for t, socks in polls:
            fh.write(slow_pc.record_member(t, None if socks is None else "".join(sock(ip, port) for ip, port in socks), [], [], True))
    with open(os.path.join(d, "ban_events.jsonl"), "w", encoding="utf-8") as fh:
        fh.writelines(json.dumps(e) + "\n" for e in events)
    with open(os.path.join(d, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump({"roles": roles or {ATTACK: "attack", CGNAT: "cgnat"}}, fh)
    if meta is not None:
        with open(os.path.join(d, "run.json"), "w", encoding="utf-8") as fh:
            json.dump(meta, fh)
    return d


def close(ip, port, t, enforced=True, age=30.0):
    return {"t_wall": t, "kind": "slow_pc_close", "enforced": enforced, "ip": ip, "port": port, "local": "10.0.0.1", "sport": 80, "age_s": age}


def ban(ip, t, engine="l4_slowconn_pc"):
    return {"t_wall": t, "kind": "ban", "ip": ip, "engine": engine, "value": 2}


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def run_of(self, polls, events, **kw):
        return write_run(self.root, polls, events, **kw)

    def main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = S.main(list(argv))
        return code, out.getvalue()


class SignTest(Case):
    def test_both_signs(self):
        d = self.run_of([(1.0, [(ATTACK, 41000), (ATTACK, 41001)]), (2.0, [(ATTACK, 41000), (ATTACK, 41001)]), (3.0, [(ATTACK, 41001)])],
                        [close(ATTACK, 41000, 2.0), ban(ATTACK, 2.1)])
        res = S.enforcement(d)
        self.assertEqual((res["sign_i_a_closed_attack_connection_is_gone"], res["sign_ii_an_attack_address_banned_by_l4_slowconn_pc"],
                          res["both_signs"]), (True, True, True))
        self.assertEqual((res["enforced_closes"], res["attack_connections_closed"], res["attack_connections_gone_at_the_next_poll"],
                          res["enforced_bans"], res["attack_addresses_banned_by_l4_slowconn_pc"]), (1, 1, 1, 1, 1))
        self.assertEqual(res["legitimate_banned_or_closed"], {})
        code, text = self.main("enforcement", d)
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(text)["both_signs"])

    def test_a_connection_still_there_at_the_next_poll_is_no_sign(self):
        d = self.run_of([(1.0, [(ATTACK, 41000)]), (2.0, [(ATTACK, 41000)]), (3.0, [(ATTACK, 41000)])],
                        [close(ATTACK, 41000, 1.5), ban(ATTACK, 1.6)])
        res = S.enforcement(d)
        self.assertEqual((res["sign_i_a_closed_attack_connection_is_gone"], res["sign_ii_an_attack_address_banned_by_l4_slowconn_pc"]), (False, True))
        self.assertEqual(self.main("enforcement", d)[0], 1)

    def test_the_next_poll_is_the_first_after_the_event_and_not_the_one_it_was_decided_on(self):
        d = self.run_of([(1.0, [(ATTACK, 41000)]), (2.0, [(ATTACK, 41000)]), (3.0, [])], [close(ATTACK, 41000, 2.0), ban(ATTACK, 2.0)])
        res = S.enforcement(d)
        self.assertTrue(res["both_signs"], "the poll of the decision (t = 2.0) still holds the connection; the next one does not")

    def test_a_failed_read_is_not_a_recorded_poll_with_a_reading(self):
        d = self.run_of([(1.0, [(ATTACK, 41000)]), (2.0, None), (3.0, [(ATTACK, 41000)])], [close(ATTACK, 41000, 1.0), ban(ATTACK, 1.0)])
        self.assertFalse(S.enforcement(d)["sign_i_a_closed_attack_connection_is_gone"])
        d = self.run_of([(1.0, [(ATTACK, 41000)]), (2.0, None), (3.0, [])], [close(ATTACK, 41000, 1.0), ban(ATTACK, 1.0)], name="b")
        self.assertTrue(S.enforcement(d)["sign_i_a_closed_attack_connection_is_gone"])

    def test_a_close_at_the_last_poll_has_no_next_poll(self):
        d = self.run_of([(1.0, [(ATTACK, 41000)])], [close(ATTACK, 41000, 1.0), ban(ATTACK, 1.0)])
        res = S.enforcement(d)
        self.assertEqual((res["attack_closes_without_a_next_poll"], res["sign_i_a_closed_attack_connection_is_gone"]), (1, False))

    def test_a_shadow_close_and_another_engines_ban_are_no_sign(self):
        d = self.run_of([(1.0, [(ATTACK, 41000)]), (2.0, [])], [close(ATTACK, 41000, 1.0, enforced=False), ban(ATTACK, 1.0, engine="l4_lowsyn")])
        res = S.enforcement(d)
        self.assertEqual((res["enforced_closes"], res["sign_i_a_closed_attack_connection_is_gone"],
                          res["sign_ii_an_attack_address_banned_by_l4_slowconn_pc"]), (0, False, False))
        self.assertEqual(self.main("enforcement", d)[0], 1)

    def test_only_attack_addresses_count_for_the_signs(self):
        d = self.run_of([(1.0, [(CGNAT, 43000)]), (2.0, [])], [close(CGNAT, 43000, 1.0), ban(CGNAT, 1.0)])
        res = S.enforcement(d)
        self.assertEqual((res["sign_i_a_closed_attack_connection_is_gone"], res["sign_ii_an_attack_address_banned_by_l4_slowconn_pc"]), (False, False))

    def test_the_legitimate_addresses_banned_or_closed_by_role_and_engine(self):
        roles = {ATTACK: "attack", CGNAT: "cgnat", "10.0.5.1": "slow_uploader", "10.0.6.6": "tpcw_browsing"}
        events = [close(ATTACK, 41000, 1.0), ban(ATTACK, 1.0), ban(CGNAT, 1.0, engine="l4_lowsyn"), ban("10.0.6.6", 1.0),
                  close("10.0.5.1", 44000, 1.0), close("10.0.5.1", 44001, 1.0), close("10.0.7.7", 1, 1.0),
                  {"t_wall": 1.0, "kind": "ban", "ip": "10.0.7.7", "value": 1}, "not json"]
        d = write_run(self.root, [(1.0, [(ATTACK, 41000)]), (2.0, [])], [e for e in events if isinstance(e, dict)], roles=roles)
        with open(os.path.join(d, "ban_events.jsonl"), "a", encoding="utf-8") as fh:
            fh.write("not json\n")
        legit = S.enforcement(d)["legitimate_banned_or_closed"]
        self.assertEqual(legit["cgnat"], {"l4_lowsyn": {"banned": [CGNAT], "closed": [], "closed_connections": 0}})
        self.assertEqual(legit["slow_uploader"], {"l4_slowconn_pc": {"banned": [], "closed": ["10.0.5.1"], "closed_connections": 2}})
        self.assertEqual(legit["tpcw_browsing"]["l4_slowconn_pc"]["banned"], ["10.0.6.6"])
        self.assertEqual(legit["unlabelled"], {"l4_slowconn_pc": {"banned": [], "closed": ["10.0.7.7"], "closed_connections": 1},
                                               "unknown": {"banned": ["10.0.7.7"], "closed": [], "closed_connections": 0}})
        self.assertNotIn("attack", legit)

    def test_sign_i_needs_half_of_the_closes_up_to_50_s_to_be_gone(self):
        def closed(port, age, t=2.0):
            return close(ATTACK, port, t, age=age)
        polls = [(1.0, [(ATTACK, p) for p in (1, 2, 3, 4)]), (3.0, [(ATTACK, 3), (ATTACK, 4)])]
        d = self.run_of(polls, [closed(1, 20.0), closed(2, 50.0), closed(3, 50.1), closed(4, 80.0), ban(ATTACK, 2.0)])
        res = S.enforcement(d)
        self.assertEqual((S.EARLY_CLOSE_AGE_S, S.EARLY_GONE_SHARE_MIN), (50.0, 0.5))
        self.assertEqual(res["early_closes"], {"age_up_to_s": 50.0, "closed": 2, "gone_at_the_next_poll": 2, "share_gone": 1.0,
                                               "share_needed": 0.5})
        self.assertEqual((res["attack_connections_closed"], res["attack_connections_gone_at_the_next_poll"], res["both_signs"]), (4, 2, True))
        polls = [(1.0, [(ATTACK, p) for p in (1, 2)]), (3.0, [(ATTACK, 1)])]
        d = self.run_of(polls, [closed(1, 10.0), closed(2, 10.0), ban(ATTACK, 2.0)], name="b")
        res = S.enforcement(d)
        self.assertEqual((res["early_closes"]["closed"], res["early_closes"]["gone_at_the_next_poll"], res["early_closes"]["share_gone"]),
                         (2, 1, 0.5))
        self.assertTrue(res["both_signs"], "exactly half is enough")
        polls = [(1.0, [(ATTACK, p) for p in (1, 2, 3)]), (3.0, [(ATTACK, 1), (ATTACK, 2)])]
        d = self.run_of(polls, [closed(1, 10.0), closed(2, 10.0), closed(3, 10.0), ban(ATTACK, 2.0)], name="c")
        res = S.enforcement(d)
        self.assertEqual((res["attack_connections_gone_at_the_next_poll"], res["sign_i_a_closed_attack_connection_is_gone"]), (1, False))
        self.assertEqual(self.main("enforcement", d)[0], 1)

    def test_a_close_that_nginxs_own_cut_could_explain_is_no_sign(self):
        for name, age in (("late", 58.6), ("no_age", None)):
            with self.subTest(age=age):
                ev = close(ATTACK, 1, 2.0, age=age)
                d = self.run_of([(1.0, [(ATTACK, 1)]), (3.0, [])], [{k: v for k, v in ev.items() if v is not None}, ban(ATTACK, 2.0)], name=name)
                res = S.enforcement(d)
                self.assertEqual((res["attack_connections_gone_at_the_next_poll"], res["early_closes"]["share_gone"],
                                  res["sign_i_a_closed_attack_connection_is_gone"]), (1, None, False))

    def test_it_reads_nothing_but_the_three_files(self):
        d = self.run_of([(1.0, [(ATTACK, 41000)]), (2.0, [])], [close(ATTACK, 41000, 1.0), ban(ATTACK, 1.0)])
        self.assertEqual(sorted(os.listdir(d)), ["ban_events.jsonl", "manifest.json", "slow_pc.jsonl.gz"])
        self.assertTrue(S.enforcement(d)["both_signs"])
        for word in ("Q", "latency", "harm"):
            self.assertNotIn(f'"{word}"', json.dumps(S.enforcement(d)))

    def test_an_unreadable_run_is_refused(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(S.main(["enforcement", os.path.join(self.root, "absent")]), 2)
            self.assertEqual(S.main(["reachable", os.path.join(self.root, "absent")]), 2)
        self.assertIn("[-]", err.getvalue())


class FakeRunTest(Case):
    """Runs of the fake host through the runner, read as the trial reads them."""

    def smoke(self, arm, sources, label, **host):
        block = BR.plan("smoke", 9101, self.root, arms=[arm], sources={"loris": sources}, label=label,
                        **({"thresholds": POINT} if arm in ("M_pc_loris", "C_M") else {}))
        [(_a, res)] = R.run_block(F.FakeHost(**host), block)
        self.assertTrue(res["ok"], res)
        return os.path.join(self.root, "smoke", f"b9101_a1_{label}", arm)

    def test_an_enforcing_run_shows_both_signs(self):
        d = self.smoke("M_pc_loris", 250, "m", modelled_attackers=6)
        res = S.enforcement(d)
        self.assertTrue(res["both_signs"], res)
        self.assertGreater(res["attack_connections_gone_at_the_next_poll"], 0)
        self.assertGreater(res["attack_addresses_banned_by_l4_slowconn_pc"], 0)
        code, text = self.main("enforcement", d)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(text)["both_signs"], True)

    def test_a_shadow_run_shows_neither(self):
        d = self.smoke("U_loris", 500, "u", modelled_attackers=6)
        res = S.enforcement(d)
        self.assertEqual((res["enforced_closes"], res["enforced_bans"], res["both_signs"]), (0, 0, False))
        self.assertEqual(self.main("enforcement", d)[0], 1)

    def test_the_500_source_run_is_reachable(self):
        d = self.smoke("U_loris", 500, "u", modelled_attackers=6)
        res = S.reachable(d)
        self.assertEqual((res["connections_planned"], res["connections_opened"]), (3000, 3000))
        self.assertEqual((res["launch_lag_within_limit"], res["connections_opened_enough"], res["both_hold"]), (True, True, True))
        code, text = self.main("reachable", d)
        self.assertEqual(code, 0)
        self.assertIn("out-of-memory", json.loads(text)["kernel_log"])
        self.assertIn("checked separately", json.loads(text)["kernel_log"])

    def test_a_late_launch_or_too_few_connections_is_not_reachable(self):
        d = self.smoke("U_loris", 500, "u", modelled_attackers=6)
        path = os.path.join(d, "run.json")
        with open(path, encoding="utf-8") as fh:
            meta = json.load(fh)
        for lag, opened, want in ((10.0, 900, True), (10.5, 3000, False), (0.5, 899, False), (None, 3000, False)):
            meta["stall"]["largest_launch_lag_s"], meta["attack"]["opened"] = lag, opened
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(meta, fh)
            code, text = self.main("reachable", d)
            self.assertEqual((code, json.loads(text)["both_hold"]), (0 if want else 1, want), (lag, opened))

    def test_the_limits_are_the_runners(self):
        self.assertEqual(S.LAUNCH_LAG_MAX_S, R.STALL_BOUND_S)
        self.assertEqual(S.OPENED_MIN, R.opened_floor(3000))
        self.assertEqual(R.opened_floor(3000), 900)


if __name__ == "__main__":
    unittest.main()
