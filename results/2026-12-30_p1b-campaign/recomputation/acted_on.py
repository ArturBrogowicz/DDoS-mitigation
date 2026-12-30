#!/usr/bin/env python3
"""Legitimate users acted on, live, per arm and by kind (own code, from ban_events.jsonl and manifest.json).
An action is a 'ban' (enforced) or 'l7_deny' event. Attribution: the event's address and time -> the entity whose address and
schedule interval hold it (manifest address_map). A ban costs the whole entity (its users). A deny costs, for the rule arms (budget
rule_key), the users behind the (address, UA-hash) key, at most the entity's users; for the GRU (view key) one user per (address, UA, sid).
usage: acted_on.py --code CHECKOUT --root RUNS_ROOT --out FILE"""
import json, sys, collections, hashlib, random, os, argparse
AP = argparse.ArgumentParser()
AP.add_argument("--code", required=True); AP.add_argument("--root", required=True); AP.add_argument("--out", required=True)
ARGS = AP.parse_args()
CK, R = ARGS.code, ARGS.root
sys.path[:0] = [CK + "/ml", CK]
import l7_benign
def h32(v): return int.from_bytes(hashlib.blake2b((v or "").encode("utf-8", "replace"), digest_size=8).digest()[:4], "big")
EOF = None
def main():
    res = {}; detail = []
    for arm, sub, run in (("R5", "campaign", "M_rstar_C2"), ("GRU", "campaign", "M_gru_C2"), ("R1", "campaign_rstar_1pct", "M_rstar1pct_C2")):
        tot = 0; acted = 0; bykind_users = collections.Counter(); bykind_acted = collections.Counter(); raw = collections.Counter(); attack_banned = 0
        for s in range(3301, 3311):
            d = f"{R}/{sub}/b{s}_a1/{run}"
            man = json.load(open(d + "/manifest.json")); t0 = man["timeline"]["t0_wall"]
            budget = json.load(open(d + "/run.json")).get("budget")
            ents = {e["entity_id"]: e for e in man["entities"]}
            units = {e["entity_id"]: len(e.get("users") or [1]) for e in man["entities"] if e["role"] == "benign"}
            for k, e in ents.items():
                if e["role"] == "benign": bykind_users[e["kind_or_family"]] += units[k]; tot += units[k]
            # users per (address, ua hash) key, from the generator's plan (devices carrying the UA)
            behind = {}
            if budget == "rule_key":
                for e in man["entities"]:
                    if e["role"] != "benign": continue
                    dur = max(1.0, e["schedule"]["stop_s"] - e["schedule"]["start_s"])
                    try: plan = l7_benign.plan_client(e["kind_or_family"], e["params"], dur, random.Random(e["client_seed"]))
                    except ValueError: continue
                    dev = {}
                    for i, u in enumerate(plan["users"]): dev.setdefault(h32(u["ua"]), set()).add(u.get("device", i))
                    for ua, dv in dev.items(): behind[(e["address"], ua)] = behind.get((e["address"], ua), 0) + len(dv)
            whole = set(); keys = {}
            for line in open(d + "/ban_events.jsonl"):
                try: ev = json.loads(line)
                except ValueError: continue
                kd = ev.get("kind")
                if kd not in ("ban", "l7_deny") or (kd == "ban" and ev.get("enforced") is False): continue
                ip = ev.get("ip"); t = ev["t_wall"] - t0
                ent = None
                for r in man["address_map"].get(ip, []):
                    if r["start_s"] <= t < r["stop_s"]: ent = r; break
                if ent is None: raw[(kd, "unattributed")] += 1; continue
                if ent["role"] == "attack": raw[(kd, "attack")] += 1; continue
                raw[(kd, "benign")] += 1
                eid = ent["entity_id"]
                if kd == "ban": whole.add(eid)
                elif budget == "rule_key": keys.setdefault(eid, {})[(ip, ev.get("ua_h"))] = behind.get((ip, ev.get("ua_h"))) or 1
                else: keys.setdefault(eid, {})[(ip, ev.get("ua_h"), ev.get("sid_h"))] = 1
            cost = {e: units[e] for e in whole}
            for e, kk in keys.items():
                if e not in whole: cost[e] = min(sum(kk.values()), units[e])
            for e, n in cost.items():
                acted += n; bykind_acted[ents[e]["kind_or_family"]] += n
                detail.append({"arm": arm, "block": s, "entity": e, "kind": ents[e]["kind_or_family"], "users_cost": n, "entity_users": units[e], "ban": e in whole, "deny_keys": len(keys.get(e, {}))})
        res[arm] = {"users_total": tot, "acted_on": acted, "by_kind_acted_of_total": {k: f"{bykind_acted.get(k, 0)} of {v}" for k, v in sorted(bykind_users.items())},
                    "raw_event_counts": {f"{a}/{b}": n for (a, b), n in sorted(raw.items())}}
    out = {"arms": res, "detail": detail}
    json.dump(out, open(ARGS.out, "w"), indent=1)
    for a, v in res.items():
        print(a, v["acted_on"], "of", v["users_total"]); print("  ", {k: x for k, x in v["by_kind_acted_of_total"].items()}); print("  raw", v["raw_event_counts"])
    print([ (x["arm"], x["block"], x["kind"], x["users_cost"], x["ban"], x["deny_keys"]) for x in detail])
main()
