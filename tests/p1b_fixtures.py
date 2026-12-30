"""Fixtures for the tests of P1b: the frozen items of a campaign on tests/p1_fake_host.py's fixtures (a placeholder-numbered frozen record, small
selections), with the registration's constants replaced by their sha256s, and a points file of the choice. They are fixtures, not results."""
import copy
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (HERE, REPO, os.path.join(REPO, "ml"), os.path.join(REPO, "eval"), os.path.join(REPO, "bench")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import calibration_fixtures
import p1_fake_host as F

LEAN = {"tpcw_browsing": 4, "search_user": 2, "exporter": 1, "flash_crowd": 1, "api_bulk": 1}


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)


def sha(path):
    import train_l7v2 as V
    return V._sha_file(path)


def frozen_items(d, same_rule=False, status="pass", over=(), halvings=0, entry=0):
    """(frozen, pre): the arguments of a P1b block under directory `d`, and the registration with the fixture's shas and a factor of 0 halvings.
    R*-5 % reads rules5/ (entry `entry` of the registered 5 % list, the first by default: the trial's stand-in) and R*-1 % reads rules1/ (the first point of
    the 1 % list); with `same_rule` there is one rule selection, R*-5 %'s, and no run of R*-1 %. Both descend from the registration's base selection."""
    import l7v2_rules as R
    import p1b_traffic as PB
    rec = calibration_fixtures.frozen()
    bound = {"status": "frozen", "record_sha256": rec["sha256"]}
    knees = {**bound, "C2": 4.0, "C3a": None, "C3b": None, "statuses": {"C2": "knee", "C3a": "no_knee", "C3b": "no_knee"},
             "no_knee": ["C3a", "C3b"], "results": {c: f"{c}: no knee" for c in ("C2", "C3a", "C3b")}}
    frozen = F.frozen_inputs(os.path.join(d, "frozen"), knees=knees)
    if halvings:                       # the registered factor of the study, in the factor file, the knees and the points file
        for key in ("health", "knees"):
            data = read_json(frozen[key])
            data["benign_halvings"] = halvings
            if key == "health":
                data["min_halvings"] = halvings
            write_json(frozen[key], data)
    cal_block = {"sha256": rec["sha256"], "status": rec["status"]}

    pre = copy.deepcopy(PB.prereg())
    base_sha = pre["frozen_inputs"]["base_rules_sha256"]

    def rules_file(name, op):
        """A rule selection of the fixture's record whose cost rule is the operating point `op`, as `ml/p1b_rules.py` writes one."""
        rules_dir = os.path.join(d, name)
        os.makedirs(os.path.join(rules_dir, "rules"), exist_ok=True)
        pkg = R.make_package("cost_budget", op, rec["route_costs_ms"], cal_block)
        R.save_package(os.path.join(rules_dir, "rules", "cost_budget.json"), pkg)
        sel = {"format": R.SELECTION_FORMAT, "valid_for_claims": True, "calibration": cal_block, "r_star": "cost_budget", "source": "fixture",
               "p1b": {"base_selection_sha256": base_sha, "grid_index": op["grid_index"], "why": "fixture"},
               "arms": {"cost_budget": {"operating_point": op, "artifact": "rules/cost_budget.json",
                                        "artifact_sha256": sha(os.path.join(rules_dir, "rules", "cost_budget.json"))}}}
        path = os.path.join(rules_dir, "rules_selection.json")
        write_json(path, sel)
        return path, sha(path)

    five, one = pre["lists"]["5pct"]["points"], pre["lists"]["1pct"]["points"]
    rules5, rules5_sha = rules_file("rules5", dict(five[entry]))
    rules1, rules1_sha = (None, None) if same_rule else rules_file("rules1", dict(one[0]))
    points = os.path.join(d, "p1b_points.json")
    with open(points, "w", encoding="utf-8") as fh:
        json.dump({"format": "p1-points/1", "study": "p1b", "record_sha256": rec["sha256"], "selection_sha256": frozen["selection_sha256"],
                   "rules_sha256": rules5_sha, "rules_1pct_sha256": rules1_sha, "benign_halvings": halvings, "status": status,
                   "over_budget": list(over), "missing_seeds": [], "limits": {"5pct": 0.05, "1pct": 0.01},
                   "same_rule": same_rule, "one_pct_run": not same_rule}, fh)
    pre["frozen_inputs"].update(calibration_record_digest=rec["sha256"], selection_sha256=frozen["selection_sha256"],
                                health_sha256=sha(frozen["health"]), knees_sha256=sha(frozen["knees"]))
    pre["factor"]["benign_halvings"] = halvings
    pre["factor"]["min_halvings"] = halvings
    out = {**frozen, "points": points, "rules": rules5, "rules_sha256": rules5_sha}
    if not same_rule:
        out.update(rules_1pct=rules1, rules_1pct_sha256=rules1_sha)
    return out, pre
