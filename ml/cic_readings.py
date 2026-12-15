#!/usr/bin/env python3
"""The readings of the XDP-fed GRU study on CIC-IDS2017 (section 9 of its design).

Reads only the fit outputs of ml/cic_fit.py (summary.json and measures.json in one directory)
and writes readings.json. Every judgement of the study lives here and nowhere else: the three
readings and the further outcomes. All readings use the share of the held-out tool's attack
polls flagged, as the median over seeds at each method's own validated operating point, in
percentage points; the margin is 10 points.

* "sensor-layer inputs suffice": on at least one held-out tool the GRU exceeds both the rate
  threshold and HGB by at least 10 points, and its median number of benign test hosts flagged
  is no more than theirs.
* "method limited": on every held-out tool the GRU does not exceed the better of the two by at
  least 10 points.
* "sequence helps": on at least one held-out tool the GRU exceeds the shuffled GRU by at least
  10 points.
* Near the margin: every difference the readings compare is given per held-out tool as the
  difference of the medians over seeds (for the better of the two: the GRU median minus the larger
  of the rate and HGB medians), with the per-seed differences, their median and range as context
  (per seed: the GRU at that seed minus the control at that seed; the rate rule has no seed, so it
  is the GRU at that seed minus the rate rule). A difference of medians that is at least 8 and below
  12 points is marked "near the margin". The mark gives context and never changes a reading.
* Further outcomes: "no reading applies" (none of the three holds), "no operating point"
  (no fit of either variant has one, so no variant can be chosen; the test is not scored),
  "no variant passes the invariance gate" (the test is not scored), "stopped at gate Gx".

Usage:  ml/cic_readings.py --fit DIR [--out FILE]      (default FILE: DIR/readings.json)
Exit status: 0 readings written, 1 error.
"""
import argparse
import hashlib
import json
import os
import sys

FORMAT_VERSION = 1
MARGIN_POINTS = 10
NEAR_LOW_POINTS = 8
NEAR_HIGH_POINTS = 12
INPUT_FILES = ("summary.json", "measures.json")
METHODS = ("gru", "gru_shuffled", "hgb", "lr", "rate")


def _points(share):
    return round(100.0 * share, 9)


def _median(values):
    v = sorted(values)
    n = len(v)
    if n == 0:
        raise ValueError("no values to take the median of")
    return v[n // 2] if n % 2 else (v[n // 2 - 1] + v[n // 2]) / 2.0


def _exceeds(a, b):
    """a exceeds b by at least the margin (points)."""
    return round(a - b, 9) >= MARGIN_POINTS


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _near(points):
    return NEAR_LOW_POINTS <= round(points, 9) < NEAR_HIGH_POINTS


def differences_of(rows, tools):
    """Per held-out tool, the differences the readings compare (the GRU against the rate rule,
    HGB, the better of the two, and the shuffled GRU): the difference of the medians over seeds
    (the quantity of the readings) with the "near the margin" mark set from it, and, as context,
    the per-seed differences with their median and range. Nothing here feeds a reading."""
    out = {}
    for tool in tools:
        by = {}
        for method in METHODS:
            sel = {r["seed"]: _points(r["share"]) for r in rows
                   if r["tool"] == tool and r["method"] == method}
            if not sel:
                raise ValueError("no measures for tool %r, method %r" % (tool, method))
            by[method] = sel
        seeds = sorted(by["gru"])
        for method in METHODS:
            if sorted(by[method]) != seeds:
                raise ValueError("tool %r: the seeds of %r differ from the GRU's" % (tool, method))
        better = {sd: max(by["rate"][sd], by["hgb"][sd]) for sd in seeds}
        controls = {"gru_vs_rate": by["rate"], "gru_vs_hgb": by["hgb"],
                    "gru_vs_better_of_rate_and_hgb": better,
                    "gru_vs_gru_shuffled": by["gru_shuffled"]}
        out[tool] = {}
        gru_med = _median([by["gru"][sd] for sd in seeds])
        # the quantity the readings compare: the median over seeds of the GRU minus the median
        # of the control (for the better of the two, the larger of the rate and HGB medians)
        ctrl_med = {"gru_vs_rate": _median([by["rate"][sd] for sd in seeds]),
                    "gru_vs_hgb": _median([by["hgb"][sd] for sd in seeds]),
                    "gru_vs_gru_shuffled": _median([by["gru_shuffled"][sd] for sd in seeds])}
        ctrl_med["gru_vs_better_of_rate_and_hgb"] = max(ctrl_med["gru_vs_rate"],
                                                        ctrl_med["gru_vs_hgb"])
        for name, ctrl in controls.items():
            per_seed = {str(sd): round(by["gru"][sd] - ctrl[sd], 9) for sd in seeds}
            vals = list(per_seed.values())
            dom = round(gru_med - ctrl_med[name], 9)
            out[tool][name] = {"difference_of_medians_points": dom,
                               "near_margin": _near(dom),
                               "median_of_seed_differences_points": round(_median(vals), 9),
                               "min_points": min(vals), "max_points": max(vals),
                               "per_seed_points": per_seed}
    return out


def per_tool_table(rows, tools):
    """{tool: {method: {share_points, hosts_flagged, seeds, fits_without_operating_point}}}:
    the medians over seeds of the rows of one variant."""
    table = {}
    for tool in tools:
        table[tool] = {}
        for method in METHODS:
            sel = [r for r in rows if r["tool"] == tool and r["method"] == method]
            if not sel:
                raise ValueError("no measures for tool %r, method %r" % (tool, method))
            if len({r["fold"] for r in sel}) != 1:
                raise ValueError("tool %r is held out in more than one fold" % tool)
            table[tool][method] = {
                "share_points": _points(_median([r["share"] for r in sel])),
                "hosts_flagged": _median([r["hosts_flagged"] for r in sel]),
                "seeds": len(sel),
                "fits_without_operating_point": sum(1 for r in sel if r["no_operating_point"])}
    return table


def readings_of(table):
    """The three readings from a per-tool table."""
    suffice = helps = False
    limited = True
    detail = {}
    for tool, t in table.items():
        gru, rate, hgb = t["gru"], t["rate"], t["hgb"]
        beats_both = _exceeds(gru["share_points"], rate["share_points"]) and \
            _exceeds(gru["share_points"], hgb["share_points"])
        benign_ok = gru["hosts_flagged"] <= rate["hosts_flagged"] and \
            gru["hosts_flagged"] <= hgb["hosts_flagged"]
        better = max(rate["share_points"], hgb["share_points"])
        beats_better = _exceeds(gru["share_points"], better)
        beats_shuffled = _exceeds(gru["share_points"], t["gru_shuffled"]["share_points"])
        detail[tool] = {"gru_exceeds_rate_and_hgb": beats_both,
                        "gru_benign_hosts_flagged_no_more": benign_ok,
                        "gru_exceeds_the_better_of_rate_and_hgb": beats_better,
                        "gru_exceeds_shuffled": beats_shuffled}
        suffice = suffice or (beats_both and benign_ok)
        limited = limited and not beats_better
        helps = helps or beats_shuffled
    if suffice and limited:
        raise ValueError("the readings 'suffice' and 'method limited' exclude each other")
    return {"sensor_layer_inputs_suffice": suffice, "method_limited": limited,
            "sequence_helps": helps}, detail


def compute(summary, measures):
    """The readings.json content (without the input hashes)."""
    out = {"format": FORMAT_VERSION, "margin_points": MARGIN_POINTS,
           "variant": summary.get("chosen_variant"), "readings": None, "per_tool": None,
           "outcomes": [], "test_scored": False}
    status = summary.get("status")
    if status == "stopped_at_gate":
        out["outcomes"] = ["stopped at gate %s" % summary["gate_stop"]["gate"]]
        out["gate_stop"] = summary["gate_stop"]
        return out
    if status != "complete":
        raise ValueError("the fit did not complete (status %r)" % (status,))
    variant = summary["chosen_variant"]
    if variant is None:
        # no fit of either variant has an operating point (nothing could be probed), or some
        # had one and the probe gate failed for both variants
        out["outcomes"] = (["no operating point"] if summary.get("no_operating_point")
                           else ["no variant passes the invariance gate"])
        return out
    rows = [r for r in measures if r["variant"] == variant]
    tools = list(summary["tools"])
    table = per_tool_table(rows, tools)
    readings, detail = readings_of(table)
    out.update({"test_scored": True, "per_tool": table, "readings": readings,
                "per_tool_conditions": detail, "differences": differences_of(rows, tools),
                "near_margin_points": [NEAR_LOW_POINTS, NEAR_HIGH_POINTS]})
    outcomes = []
    if readings["sensor_layer_inputs_suffice"]:
        outcomes.append("sensor-layer inputs suffice")
    if readings["method_limited"]:
        outcomes.append("method limited")
    if readings["sequence_helps"]:
        outcomes.append("sequence helps")
    if not outcomes:
        outcomes.append("no reading applies")
    gru_rows = [r for r in rows if r["method"] == "gru"]
    no_op = sum(1 for r in gru_rows if r["no_operating_point"])
    out["gru_fits"] = {"total": len(gru_rows), "without_operating_point": no_op}
    out["outcomes"] = outcomes
    return out


def read_fit_dir(directory):
    paths = {n: os.path.join(directory, n) for n in INPUT_FILES}
    data = {}
    for n, p in paths.items():
        with open(p, encoding="utf-8") as fh:
            data[n] = json.load(fh)
    return data["summary.json"], data["measures.json"], {n: _sha256(p) for n, p in paths.items()}


def main(argv=None):
    p = argparse.ArgumentParser(description="Write the readings of the CIC-IDS2017 GRU study "
                                            "from the fit outputs.")
    p.add_argument("--fit", required=True, metavar="DIR", help="the output directory of cic_fit.py")
    p.add_argument("--out", metavar="FILE", help="default: DIR/readings.json")
    args = p.parse_args(argv)
    try:
        summary, measures, hashes = read_fit_dir(args.fit)
        res = compute(summary, measures)
    except (OSError, ValueError, KeyError) as e:
        print("%s: %s" % (type(e).__name__, e), file=sys.stderr)
        return 1
    res["inputs_sha256"] = hashes
    path = args.out or os.path.join(args.fit, "readings.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=1, sort_keys=True)
        fh.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
