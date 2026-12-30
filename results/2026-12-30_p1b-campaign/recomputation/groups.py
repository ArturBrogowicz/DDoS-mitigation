"""Largest group of users with the same browser identification in the cgnat pools of the control runs and of the campaign's runs C.
usage: groups.py --code CHECKOUT --root RUNS_ROOT --off DIR --out FILE   (DIR holds the out_*.json of replay_offline.py)"""
import sys, json, glob, random, collections, statistics, os, argparse
AP = argparse.ArgumentParser()
AP.add_argument("--code", required=True); AP.add_argument("--root", required=True); AP.add_argument("--off", required=True); AP.add_argument("--out", required=True)
ARGS = AP.parse_args()
CK = ARGS.code
sys.path[:0] = [CK + "/ml", CK]
import l7_benign
D = {}
for f in sorted(glob.glob(os.path.join(ARGS.off, "out_*.json"))): D.update(json.load(open(f)))
rows = []
for p, v in sorted(D.items()):
    if not (p.startswith("controls/") or (p.startswith("campaign/") and p.endswith("/C"))): continue
    m = json.load(open(os.path.join(ARGS.root, p, "manifest.json"))); seed = m["seed"]
    flagged = collections.defaultdict(list)
    for k in v["flagged_keys"]: flagged[k["entity"]].append(k["users_behind_key"])
    for e in m["entities"]:
        if e["kind_or_family"] == "cgnat_browsers":
            dur = e["schedule"]["stop_s"] - e["schedule"]["start_s"]
            plan = l7_benign.plan_client(e["kind_or_family"], e["params"], dur, random.Random(e["client_seed"]))
            g = collections.defaultdict(set)      # a returning user is one plan entry per session: count users ("device"), not entries
            for i, u in enumerate(plan["users"]): g[u["ua"]].add(u.get("device", i))
            rows.append({"set": "controls" if p.startswith("controls/") else "campaign C", "seed": seed, "users": len(e["users"]), "plan_users": sum(map(len, g.values())), "plan_sessions": len(plan["users"]), "netem": e["netem"],
                         "largest_ua_group": max(map(len, g.values())), "n_groups": len(g), "flagged": flagged.get(e["entity_id"], [])})
for s in ("controls", "campaign C"):
    for n in (12, 24):
        r = [x for x in rows if x["set"] == s and x["users"] == n]
        print(f"{s:11s} pools of {n} users: {len(r):2d}  largest same-UA group {sorted(x['largest_ua_group'] for x in r)}  pools flagged {sum(1 for x in r if x['flagged'])}  users flagged {sum(sum(x['flagged']) for x in r)}")
        if any(x["flagged"] for x in r): print(f"{'':11s} largest group of each flagged pool: {sorted(x['largest_ua_group'] for x in r if x['flagged'])}")
print("plan_users == users:", all(x["plan_users"] == x["users"] for x in rows))
json.dump(rows, open(ARGS.out, "w"), indent=0)
