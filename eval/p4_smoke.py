#!/usr/bin/env python3
"""The P4 smoke run's fixtures (docs/P4_SLOW_DESIGN.md §9 "a parser fixture", §7.1), offline.

Two things only the VM can show, prepared here so that the smoke run's recordings become tests the moment they are
committed (tests/test_p4_smoke_fixtures.py; tests/fixtures/p4_smoke/):

  * the token layout of `ss -tinpH` (F-S3). ss_tinpH.txt is one real output of slow_pc.SS_ARGV in server_ns, and
    labels.json names four of its sockets by "ip:port": "keepalive" (a benign connection that has been answered),
    "backlog" (a connection still in the listen backlog, no nginx owner), "tls" (a :443 connection) and "slowloris"
    (an attack connection, unanswered, that has dribbled). fixture_problems() checks the parser reads each as the
    rule needs it, and reports which tcp_info tokens ss left out (whether ss omits a zero counter is claimed, not measured);
  * the per-connection close (§7.1): the daemon kills a connection with `ss -K` and a filter
    `( dst <ip> and dport = :<port> and sport = :<sport> )`. kill_filter_keys() reads such a filter, filter_matches()
    finds the sockets of a snapshot it names, and kill_problems() checks a recorded before / after pair
    (ss_before_kill.txt, ss_after_kill.txt, kill_filter.txt): exactly one socket gone, and it is the one named.

Two more readings the smoke hands to the user before the ladder, from what a run leaves:
worker_kills() counts gunicorn's WORKER TIMEOUT lines (do the benign uploads alone hold R's five workers in a control?), and
connection_summary() gives, per family and benign label, the connections a shadow run's record saw: their lifetimes, who ended
them and how many had been answered (bytes_acked above 64 B): do the server's own timeouts cut them before the rule's floor?

`fixture_from_record` cuts the parser fixture out of a shadow run's SLOW_PC_RECORD (eval/p4_runner.py), using the run's
roles: the first poll that holds every kind of socket.

    ./venv/bin/python eval/p4_smoke.py fixture RUN_DIR OUT_DIR      # writes ss_tinpH.txt and labels.json
    ./venv/bin/python eval/p4_smoke.py check FIXTURE_DIR             # the checks of the tests, printed
    ./venv/bin/python eval/p4_smoke.py workers RUN_DIR               # worker kills and nginx's upstream errors
    ./venv/bin/python eval/p4_smoke.py connections RUN_DIR           # per family: lifetimes, who ended them, bytes_acked

The two readings P4b's trial (docs/P4B_DESIGN.md section 6, phase 1) takes from a run's own record, neither of which reads Q, latency or harm:

    ./venv/bin/python eval/p4_smoke.py enforcement RUN_DIR           # the two signs of enforcement, M_pc_loris with 250 sources
    ./venv/bin/python eval/p4_smoke.py reachable RUN_DIR             # U_loris with 500 sources: launch lag and opened connections

`enforcement` reads ban_events.jsonl, slow_pc.jsonl.gz and manifest.json and prints JSON: the counts, the two signs and the legitimate
addresses banned or closed, by role and engine (listed, judging nothing in the trial). Sign (i), as section 13 of the note settled it on
2026-12-22: of the attack connections that the rule closed (an enforced slow_pc_close) at an age of at most EARLY_CLOSE_AGE_S = 50 s, at least
half (EARLY_GONE_SHARE_MIN) are absent from the next recorded poll that holds a reading of `ss` (the first poll after the event's time); no
such close, no sign. Older closes do not count, because nginx itself cuts an unfinished header after 60 s. Sign (ii): at least one attack
address has an enforced ban (event "ban") by the engine l4_slowconn_pc. Exit 0 only if both hold.
`reachable` prints the largest launch lag against 10 s and the connections opened against 900 (P4's rule, section 6 "Is 500 reachable?"),
read from run.json; the kernel log's out-of-memory check is a third condition that this reading does not make: it is checked separately.
Exit 0 when both hold, 1 when one does not.
"""
import argparse
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
import slow_pc

LABELS = ("keepalive", "backlog", "tls", "slowloris")
ENGINE_PC = "l4_slowconn_pc"       # the per-connection rule's ban engine (ban_events.ENGINES); its closes are logged as slow_pc_close
LAUNCH_LAG_MAX_S = 10.0            # a launch later than this makes 500 sources not reachable (eval/p4_runner.py STALL_BOUND_S)
EARLY_CLOSE_AGE_S = 50.0           # sign (i) reads the attack connections closed at an age of at most this (the close event's age_s) ...
EARLY_GONE_SHARE_MIN = 0.5         # ... and holds when at least this share of them is absent from the next recorded poll
OPENED_MIN = 900                   # fewer attack connections opened than this: not reachable (eval/p4_runner.py opened_floor at 500 sources)
_TERM = re.compile(r"\(\s*dst\s+(\S+)\s+and\s+dport\s+=\s+:(\d+)\s+and\s+sport\s+=\s+:(\d+)\s*\)")


def kill_filter_keys(expr):
    """[(ip, port, sport)] of a filter the daemon passes to `ss -K` (control_plane.slow_pc_close): terms
    `( dst A and dport = :P and sport = :S )` joined by " or ". Anything else is refused."""
    terms = [t.strip() for t in expr.split(" or ")]
    keys = []
    for t in terms:
        m = _TERM.fullmatch(t)
        if not m:
            raise ValueError(f"not a per-connection filter term: {t!r}")
        keys.append((m.group(1), int(m.group(2)), int(m.group(3))))
    return keys


def filter_matches(expr, text):
    """The keys (ip, port, local, sport) of the sockets of an `ss -tinpH` output that the filter names: dst is the
    peer's address, dport its port, sport the server's port, as ss reads them."""
    want = set(kill_filter_keys(expr))
    _socks, present, _skipped, _bad = slow_pc.parse_ss(text)
    return sorted(k for k in present if (k[0], k[1], k[3]) in want)


def _find(socks, label):
    ip, _, port = label.rpartition(":")
    return next((s for s in socks if s.ip == ip and s.port == int(port)), None)


def fixture_problems(text, labels):
    """What is wrong with a parser fixture, as (problems, notes): problems fail the test; notes say which tcp_info
    tokens ss did not print for the labelled sockets (a missing token counts as 0, F-S3)."""
    socks, _present, skipped, bad = slow_pc.parse_ss(text)
    problems, notes = [], []
    if skipped:
        problems.append(f"{skipped} socket lines the parser could not read, the first: {bad!r}")
    if set(labels) != set(LABELS):
        problems.append(f"labels must be exactly {LABELS}, got {sorted(labels)}")
        return problems, notes
    got = {k: _find(socks, v) for k, v in labels.items()}
    for k, s in got.items():
        if s is None:
            problems.append(f"{k} {labels[k]} is not a socket of the fixture")
    if problems:
        return problems, notes
    ka, bl, tls, lo = (got[k] for k in LABELS)
    if not (ka.owned and ka.info["bytes_acked"] > slow_pc.ANSWERED_MAX_BYTES_80):
        problems.append(f"keepalive: owned and answered (bytes_acked > 64) expected, got {ka.owned} {ka.info}")
    if bl.owned:
        problems.append("backlog: a socket in the listen backlog has no nginx owner (F-S5), the fixture's has one")
    if tls.sport != 443:
        problems.append(f"tls: server port 443 expected, got {tls.sport}")
    if not (lo.owned and lo.info["bytes_acked"] <= slow_pc.ANSWERED_MAX_BYTES_80 and lo.info["data_segs_in"] >= 1
            and lo.info["bytes_received"] > 0):
        problems.append(f"slowloris: owned, unanswered, data received in segments expected, got {lo.owned} {lo.info}")
    for k, s in got.items():
        line = next(ln for ln in text.splitlines() if f"{s.ip}:{s.port}" in ln)
        block = text[text.index(line):].split("\n", 2)[:2]
        missing = [f for f in slow_pc.INFO_FIELDS if f"{f}:" not in " ".join(block)]
        if missing:
            notes.append(f"{k}: ss printed no {', '.join(missing)}")
    return problems, notes


def kill_problems(before, after, expr):
    """The recorded `ss -K` check: the filter names exactly one socket of `before`, and exactly that one is gone in
    `after` (every other socket still there)."""
    named = filter_matches(expr, before)
    _s, b, _k, _x = slow_pc.parse_ss(before)
    _s, a, _k, _x = slow_pc.parse_ss(after)
    problems = []
    if len(named) != 1:
        problems.append(f"the filter names {len(named)} sockets of the snapshot before the kill, not one: {named}")
    gone = sorted(b - a)
    if gone != named:
        problems.append(f"gone after the kill: {gone}; named by the filter: {named}")
    return problems


def fixture_from_record(record_path, roles):
    """(text, labels) of the first poll of a shadow run's record that holds a keep-alive benign socket, a backlog
    socket, a :443 socket and an attack socket that has dribbled; None when no poll does."""
    for p in slow_pc.read_record(record_path):
        if not p.get("ss"):
            continue
        socks, _present, _skipped, _bad = slow_pc.parse_ss(p["ss"])
        pick = {
            "keepalive": [s for s in socks if roles.get(s.ip, "attack") != "attack" and s.owned
                          and s.info["bytes_acked"] > slow_pc.ANSWERED_MAX_BYTES_80],
            "backlog": [s for s in socks if not s.owned],
            "tls": [s for s in socks if s.sport == 443],
            "slowloris": [s for s in socks if roles.get(s.ip) == "attack" and s.owned and s.info["data_segs_in"] >= 1
                          and s.info["bytes_acked"] <= slow_pc.ANSWERED_MAX_BYTES_80],
        }
        if all(pick.values()):
            return p["ss"], {k: f"{v[0].ip}:{v[0].port}" for k, v in pick.items()}
    return None


WORKER_KILL = "WORKER TIMEOUT"       # gunicorn's arbiter, for a sync worker silent for its 30 s
ERROR_CAUSES = ("client timed out", "upstream prematurely closed", "upstream timed out", "Connection reset by peer")


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def worker_kills(run_dir):
    """{"worker_kills", "error_log"}: gunicorn's worker kills in a run, and nginx's error log lines by cause."""
    log = _read(os.path.join(run_dir, "error.log"))
    return {"worker_kills": _read(os.path.join(run_dir, "gunicorn.log")).count(WORKER_KILL),
            "error_log": {cause: log.count(cause) for cause in ERROR_CAUSES}}


def _quantile(values, q):
    values = sorted(values)
    return values[min(len(values) - 1, int(q * len(values)))] if values else None


def connection_summary(run_dir):
    """Per label (an attack family, or a benign p4_role), from a run's SLOW_PC_RECORD: how many connections the snapshots saw,
    their lifetimes (first to last sighting) and who ended them: "rule" (an enforced close), "held to the end" (still there at
    the last snapshot), "answered" (gone with bytes_acked above 64 B: a 502, a 408), "unanswered" (gone with no answer: a client
    or a silent close). A lifetime is at the polls' resolution, and nginx's error log says more (worker_kills)."""
    with open(os.path.join(run_dir, "manifest.json"), encoding="utf-8") as fh:
        man = json.load(fh)
    labels = {e["address"]: e["kind_or_family"] if e["role"] == "attack" else e["p4_role"] for e in man["entities"]}
    conns = {}
    polls = [p for p in slow_pc.read_record(os.path.join(run_dir, "slow_pc.jsonl.gz")) if p.get("ss") is not None]
    for p in polls:
        for s in slow_pc.parse_ss(p["ss"])[0]:
            c = conns.setdefault((s.ip, s.port, s.sport), {"first": p["t"], "acked": 0})
            c["last"], c["acked"] = p["t"], max(c["acked"], s.info["bytes_acked"])
    closed = set()
    for line in _read(os.path.join(run_dir, "ban_events.jsonl")).splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("kind") == "slow_pc_close" and ev.get("enforced"):
            closed.add((ev["ip"], ev["port"], ev["sport"]))
    end = polls[-1]["t"] if polls else 0.0
    out = {}
    for key, c in conns.items():
        row = out.setdefault(labels.get(key[0], "unlabelled"), {"connections": 0, "lifetimes_s": [], "answered_above_64_B": 0,
                                                                "ended_by": dict.fromkeys(("rule", "held to the end", "answered",
                                                                                           "unanswered"), 0)})
        answered = c["acked"] > slow_pc.ANSWERED_MAX_BYTES_80
        row["connections"] += 1
        row["lifetimes_s"].append(c["last"] - c["first"])
        row["answered_above_64_B"] += answered
        who = "rule" if key in closed else "held to the end" if c["last"] >= end - 1.5 else "answered" if answered else "unanswered"
        row["ended_by"][who] += 1
    for row in out.values():
        lives = row.pop("lifetimes_s")
        row["lifetime_s"] = {"median": _quantile(lives, 0.5), "p90": _quantile(lives, 0.9), "max": max(lives)}
    return out


def _events(run_dir):
    """The run's ban events, the lines that cannot be read skipped (the runner has judged them)."""
    out = []
    for line in _read(os.path.join(run_dir, "ban_events.jsonl")).splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if isinstance(ev, dict):
            out.append(ev)
    return out


def enforcement(run_dir):
    """The two signs of enforcement of P4b's trial, and what the run did to legitimate addresses (see the module docstring)."""
    with open(os.path.join(run_dir, "manifest.json"), encoding="utf-8") as fh:
        roles = json.load(fh)["roles"]
    polls = [p for p in slow_pc.read_record(os.path.join(run_dir, "slow_pc.jsonl.gz")) if p.get("ss") is not None]
    present = [(p["t"], slow_pc.parse_ss(p["ss"])[1]) for p in polls]
    events = _events(run_dir)
    closes = [e for e in events if e.get("kind") == "slow_pc_close" and e.get("enforced")]
    role = lambda ip: roles.get(ip, "unlabelled")          # noqa: E731
    attack_closes, gone, no_next, early, early_gone = [], [], 0, set(), set()
    for e in closes:
        if role(e["ip"]) != "attack":
            continue
        key = (e["ip"], e["port"], e["local"], e["sport"])
        attack_closes.append(key)
        nxt = next((keys for t, keys in present if t > e["t_wall"]), None)
        if nxt is None:
            no_next += 1
        elif key not in nxt:
            gone.append(key)
        if e.get("age_s") is not None and e["age_s"] <= EARLY_CLOSE_AGE_S:
            early.add(key)
            if nxt is not None and key not in nxt:
                early_gone.add(key)
    bans = [e for e in events if e.get("kind") == "ban"]
    pc_attack = sorted({e["ip"] for e in bans if e.get("engine") == ENGINE_PC and role(e["ip"]) == "attack"})
    legit = {}

    def row(ip, engine):
        return legit.setdefault(role(ip), {}).setdefault(engine, {"banned": set(), "closed": set(), "closed_connections": 0})
    for e in bans:
        if role(e["ip"]) != "attack":
            row(e["ip"], e.get("engine", "unknown"))["banned"].add(e["ip"])
    for e in closes:
        if role(e["ip"]) != "attack":
            row(e["ip"], ENGINE_PC)["closed"].add(e["ip"])
            row(e["ip"], ENGINE_PC)["closed_connections"] += 1
    legit = {r: {eng: {"banned": sorted(x["banned"]), "closed": sorted(x["closed"]), "closed_connections": x["closed_connections"]}
                 for eng, x in sorted(engines.items())} for r, engines in sorted(legit.items())}
    share = len(early_gone) / len(early) if early else None
    sign_i, sign_ii = share is not None and share >= EARLY_GONE_SHARE_MIN, bool(pc_attack)
    return {"run": os.path.abspath(run_dir), "polls_read": len(polls),
            "enforced_closes": len(closes), "attack_connections_closed": len(set(attack_closes)),
            "attack_connections_gone_at_the_next_poll": len(set(gone)), "attack_closes_without_a_next_poll": no_next,
            "enforced_bans": len(bans), "attack_addresses_banned_by_l4_slowconn_pc": len(pc_attack),
            "sign_i_a_closed_attack_connection_is_gone": sign_i, "sign_ii_an_attack_address_banned_by_l4_slowconn_pc": sign_ii,
            "both_signs": sign_i and sign_ii,
            "early_closes": {"age_up_to_s": EARLY_CLOSE_AGE_S, "closed": len(early), "gone_at_the_next_poll": len(early_gone),
                             "share_gone": share, "share_needed": EARLY_GONE_SHARE_MIN},
            "legitimate_banned_or_closed": legit}


def reachable(run_dir):
    """The two readings of P4's rule for 500 sources that a run's record holds; the kernel log's is the third, and is not read here."""
    with open(os.path.join(run_dir, "run.json"), encoding="utf-8") as fh:
        meta = json.load(fh)
    lag = (meta.get("stall") or {}).get("largest_launch_lag_s")
    attack = meta.get("attack") or {}
    opened = attack.get("opened")
    lag_ok = lag is not None and lag <= LAUNCH_LAG_MAX_S
    opened_ok = opened is not None and opened >= OPENED_MIN
    return {"run": os.path.abspath(run_dir), "arm": meta.get("arm"), "valid": (meta.get("checks") or {}).get("ok"),
            "largest_launch_lag_s": lag, "launch_lag_limit_s": LAUNCH_LAG_MAX_S, "launch_lag_within_limit": lag_ok,
            "connections_planned": attack.get("planned"), "connections_opened": opened, "connections_opened_minimum": OPENED_MIN,
            "connections_opened_enough": opened_ok, "both_hold": lag_ok and opened_ok,
            "kernel_log": "not read here: a run with an out-of-memory event in the kernel log is not reachable either, and is checked separately"}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fixture")
    f.add_argument("run_dir")
    f.add_argument("out_dir")
    c = sub.add_parser("check")
    c.add_argument("fixture_dir")
    for name, helper in (("workers", "worker kills and nginx's errors"), ("connections", "per family: lifetimes, who ended them"),
                         ("enforcement", "P4b's trial: the two signs of enforcement"),
                         ("reachable", "P4b's trial: launch lag and opened connections of the 500-source run")):
        sub.add_parser(name, help=helper).add_argument("run_dir")
    args = ap.parse_args(argv)
    if args.cmd in ("enforcement", "reachable"):
        try:
            res = enforcement(args.run_dir) if args.cmd == "enforcement" else reachable(args.run_dir)
        except (OSError, ValueError, KeyError) as exc:
            print(f"[-] {exc}", file=sys.stderr)
            return 2
        print(json.dumps(res, indent=1, sort_keys=True))
        return 0 if res["both_signs" if args.cmd == "enforcement" else "both_hold"] else 1
    if args.cmd in ("workers", "connections"):
        print(json.dumps(worker_kills(args.run_dir) if args.cmd == "workers" else connection_summary(args.run_dir),
                         indent=1, sort_keys=True))
        return 0
    if args.cmd == "fixture":
        with open(os.path.join(args.run_dir, "manifest.json"), encoding="utf-8") as fh:
            roles = json.load(fh)["roles"]
        got = fixture_from_record(os.path.join(args.run_dir, "slow_pc.jsonl.gz"), roles)
        if got is None:
            print("no poll holds every kind of socket", file=sys.stderr)
            return 1
        os.makedirs(args.out_dir, exist_ok=True)
        with open(os.path.join(args.out_dir, "ss_tinpH.txt"), "w", encoding="utf-8") as fh:
            fh.write(got[0])
        with open(os.path.join(args.out_dir, "labels.json"), "w", encoding="utf-8") as fh:
            json.dump(got[1], fh, indent=1, sort_keys=True)
        return 0
    d = args.fixture_dir
    with open(os.path.join(d, "ss_tinpH.txt"), encoding="utf-8") as fh:
        text = fh.read()
    with open(os.path.join(d, "labels.json"), encoding="utf-8") as fh:
        labels = json.load(fh)
    problems, notes = fixture_problems(text, labels)
    if os.path.isfile(os.path.join(d, "kill_filter.txt")):
        with open(os.path.join(d, "kill_filter.txt"), encoding="utf-8") as fh:
            expr = fh.read().strip()
        with open(os.path.join(d, "ss_before_kill.txt"), encoding="utf-8") as fh:
            before = fh.read()
        with open(os.path.join(d, "ss_after_kill.txt"), encoding="utf-8") as fh:
            after = fh.read()
        problems += kill_problems(before, after, expr)
    for line in problems + notes:
        print(line)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
