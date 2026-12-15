#!/usr/bin/env python3
"""Gate G2, sequence part (docs/CIC_FLOW_GRU_DESIGN.md section 10).

Counts the benign hosts that have at least one benign sequence on Wednesday or Friday, the way
ml/cic_fit.py class Plan does (benign windows of the days after Monday, by source address), from
the per-day window sets under WINDOWS. Two computations that must agree: the lists in
WINDOWS/<day>/counts.json (benign_hosts_with_a_benign_sequence) and a recount from the arrays
kind.npy and src_ip.npy. Needed: max(10, 2k) hosts, k = 5 listed tools. Writes OUT (json).

    ./venv/bin/python -I g2_sequences.py WINDOWS OUT
"""
import ipaddress
import json
import os
import sys

import numpy as np

KIND_BENIGN = 2          # ml/cic_fit.py: KIND_DROPPED, KIND_ATTACK, KIND_BENIGN = 0, 1, 2
DAYS = ("monday", "wednesday", "friday")


def main(root, out):
    per_day = {}
    for day in DAYS:
        d = os.path.join(root, day)
        with open(os.path.join(d, "counts.json"), encoding="utf-8") as fh:
            counts = json.load(fh)
        kind = np.load(os.path.join(d, "kind.npy"))
        src = np.load(os.path.join(d, "src_ip.npy"))
        assert kind.shape == src.shape == (counts["windows"]["total"],), day
        sel = kind == KIND_BENIGN
        assert int(sel.sum()) == counts["windows"]["benign"], day
        hosts, n = np.unique(src[sel], return_counts=True)
        recount = {str(ipaddress.IPv4Address(int(h))): int(c) for h, c in zip(hosts, n)}
        listed = counts["benign_hosts_with_a_benign_sequence"]["hosts"]
        assert sorted(recount) == sorted(listed), (day, sorted(recount), sorted(listed))
        assert counts["benign_hosts_with_a_benign_sequence"]["count"] == len(listed)
        per_day[day] = recount
    wed, fri, mon = set(per_day["wednesday"]), set(per_day["friday"]), set(per_day["monday"])
    union = wed | fri
    k = 5
    need = max(10, 2 * k)
    res = {
        "rule": "docs/CIC_FLOW_GRU_DESIGN.md section 10 (G2); ml/cic_fit.py class Plan",
        "windows_root": os.path.abspath(root),
        "k_listed_tools": k,
        "hosts_needed": need,
        "hosts_wednesday": len(wed),
        "hosts_friday": len(fri),
        "hosts_monday": len(mon),
        "hosts_wednesday_or_friday": len(union),
        "hosts_wednesday_and_friday": len(wed & fri),
        "hosts_wednesday_or_friday_also_on_monday": len(union & mon),
        "hosts_wednesday_or_friday_list": sorted(union, key=lambda a: int(ipaddress.IPv4Address(a))),
        "benign_sequences_per_host": {
            day: dict(sorted(per_day[day].items(), key=lambda kv: int(ipaddress.IPv4Address(kv[0]))))
            for day in DAYS},
        "benign_sequences_wednesday_or_friday_per_host": {
            a: per_day["wednesday"].get(a, 0) + per_day["friday"].get(a, 0)
            for a in sorted(union, key=lambda a: int(ipaddress.IPv4Address(a)))},
        "verdict": "PASS" if len(union) >= need else "STOP",
    }
    with open(out, "x", encoding="utf-8") as fh:
        json.dump(res, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print(json.dumps({k: v for k, v in res.items() if k.startswith("hosts") or k == "verdict"},
                     indent=1, sort_keys=True))
    return 0 if res["verdict"] == "PASS" else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
