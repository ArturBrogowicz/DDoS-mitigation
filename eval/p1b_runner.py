#!/usr/bin/env python3
"""The P1b runner (the registration of P1b, sections 3 to 6 and 10): the trial, the control runs and the campaign of P1b on the costed backend.

THIS IS A VM WORKLOAD: it builds network namespaces and starts nginx, gunicorn, the mitigation daemon and the generators, as root. Run it only with
the user's approval of a VM step. `--plan` prints what it would do and touches nothing; the tests drive it with a fake host (tests/p1_fake_host.py).

The runner is a private copy of eval/p1_runner.py, loaded here under another module name, with the overrides below, so that the files that
published runs record by sha256 stay as they are. What it changes against P1's runner:
  * the phases are `trial` (one block of the six runs on seed 9321), `controls` (one control run C per block, seeds 9301-9320) and `campaign`
    (seeds 3301-3310), the traffic is ml/p1b_traffic.py's (stream 2026-12-p1b, its own seeds), and every record names the study (block.json,
    plan.json, run.json, manifest, settings, index lines);
  * `--root` is required, and a root that holds blocks or index lines of another study (P1's carry no study) is refused. The other direction, P1's
    runner refusing a root of P1b, is not in the pinned file; it holds through P1's seed check, which refuses P1b's seeds, and through the
    campaign settings, which differ in the code hash and the study;
  * a block of the campaign has six runs: C, C', U, R*-5 % (the arm R*, with --rules; it is the R* of the verdict), R*-1 % (the arm R*, with --rules-1pct,
    reported beside it) and the GRU, in an order drawn from the seed (salt p1b-order). When the points file made by `ml/p1b_rules.py choose` says that
    the two lists gave one rule, the run of R*-1 % is left out and --rules-1pct is refused. The run of R*-1 % is written under
    ROOT/<phase>_rstar_1pct/ and into ROOT/index_rstar_1pct.jsonl, outside what the unchanged reader of eval/p1_analysis.py takes for a block, so that
    it neither invalidates its block nor justifies a re-run nor counts against the budget of re-runs;
  * a block of the campaign may be re-run twice, and a campaign holds four re-run attempts in all, each only after an attempt that was not valid
    (eval/p1b_verdict.py gives the rule to this runner and to the reader);
  * the repeat of the campaign (--campaign 2: seeds 3311-3320, a run root of its own, the first block by the registered date) is refused unless the
    first campaign (--first-root) has ended and reads INVALID, never after a verdict. Nothing declares a campaign ended: a run that began and has no
    end in the index is invalid, a block that never began is not ended. It runs under the rule files, the points file, the constants file and the
    other frozen files of the first campaign, checked by their sha256;
  * a rule selection of P1b descends from the published rule selection of the registration (its sha256 is in the registration);
  * every record names the study and the campaign (1, or 2 for the repeat), and a root holds the records of one campaign;
  * a web server that refuses its calibration record at start-up is stopped and started again after 300 s, at most three starts, the timer gate taken
    again; a start has succeeded when the server answers and is still running 15 s later. Every start is recorded (server_starts.json and run.json);
  * the factor file and the knees file are the published ones of the registration, bound by their sha256; the point check is the points file of
    `choose`, with the dated decision of the registration; the trial and the control runs are repeated at most twice;
  * the first block of a campaign must start by the registered date of that campaign.

    sudo ./venv/bin/python eval/p1b_runner.py --phase campaign --seed 3301 --calibration REC --knees KNEES --health HEALTH --points POINTS \\
        --selection SEL/selection.json --selection-sha256 H --rules RULES5/rules_selection.json --rules-sha256 H \\
        --rules-1pct RULES1/rules_selection.json --rules-1pct-sha256 H --root ROOT
    sudo ./venv/bin/python eval/p1b_runner.py --phase campaign --campaign 2 --seed 3311 (the same files) --root ROOT2 --first-root ROOT
    ./venv/bin/python eval/p1b_runner.py --phase controls --seed 9301 --calibration REC --health HEALTH --root ROOT --plan
"""
import argparse
import importlib.util
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (REPO, os.path.join(REPO, "ml"), HERE, os.path.join(REPO, "bench")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import executor as X
import p1b_traffic as PB
import p4_runner as P4

PRE = PB.prereg()                       # tests may replace it: every function reads it when it runs
STUDY = PB.STUDY
PHASES = ("trial", "controls", "campaign")
CAMPAIGNS = (1, 2)
ONE_PCT_ARM = "R*1pct"
STAND_IN_ARM = "cost_budget"


def _load_copy():
    """eval/p1_runner.py as a module of its own; the shared module stays as it is."""
    spec = importlib.util.spec_from_file_location("p1_runner_p1b_copy", os.path.join(HERE, "p1_runner.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


R = _load_copy()
PlanError = R.PlanError
_orig = {name: getattr(R, name) for name in ("plan_block", "plan_run", "block_settings", "check_attempt", "check_frozen", "check_points",
                                             "finish", "manifest", "index_line", "describe", "live_runs", "block_order")}


def study_of(x):
    """The study of a record: P1's carry no key."""
    return (x or {}).get("study", "p1")


def _read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


# --- the study of a root --------------------------------------------------------------------------------------------

def root_records(root):
    """{(study, campaign)} of the blocks and index lines under ROOT: a block carries its study and campaign in block.json, an index line in its
    own record (P1's carry no study: (p1, None); a record of P1b without a campaign belongs to the first)."""
    found = set()

    def add(x):
        study = study_of(x)
        found.add((study, x.get("campaign", 1) if study == STUDY else None))

    if not os.path.isdir(root):
        return found
    for phase in sorted(os.listdir(root)):
        base = os.path.join(root, phase)
        for name in sorted(os.listdir(base)) if os.path.isdir(base) else ():
            path = os.path.join(base, name, "block.json")
            if os.path.isfile(path):
                add(_read_json(path))
    for index in (os.path.join(root, "index.jsonl"), os.path.join(root, PRE["runs"]["one_pct_index"])):
        if os.path.isfile(index):
            with open(index, encoding="utf-8") as fh:
                for line in fh:
                    try:
                        add(json.loads(line))
                    except ValueError:
                        continue                       # a last line cut in the middle, which read_index also tolerates
    return found


def root_studies(root):
    """The studies of the blocks and index lines under ROOT."""
    return {study for study, _campaign in root_records(root)}


def check_study(root, campaign=1):
    """A root holds the records of one campaign of P1b: P1b refuses a root that holds anything of another study, P1's blocks included, or of
    the other campaign (the repeat has a run root of its own)."""
    found = root_records(root)
    other = sorted({study for study, _c in found} - {STUDY})
    if other:
        raise PlanError(f"{root} holds blocks or runs of the study {', '.join(other)}: a root of P1b holds P1b's only (use a root of its own)")
    wrong = sorted({c for study, c in found if study == STUDY} - {campaign})
    if wrong:
        raise PlanError(f"{root} holds records of campaign {wrong[0]}, and this is campaign {campaign}: a root holds one campaign (use a root of its own)")


# --- the seeds and the phases -----------------------------------------------------------------------------------------

def check_phase_seed(phase, seed, campaign=1):
    """The seed a phase may run on: the trial's, one of the controls', one of the campaign's (the repeat's for campaign 2)."""
    seeds = PRE["seeds"]
    allowed = {"trial": (seeds["trial"],), "controls": tuple(seeds["controls"]),
               "campaign": tuple(seeds["eval"] if campaign == 1 else seeds["repeat"])}[phase]
    if seed not in allowed:
        raise PlanError(f"{phase}: seed {seed} is not registered for it (registered: {list(allowed)})")


def one_pct_out(out):
    """Where the run of R*-1 % goes: ROOT/<phase>_one_pct/<block>/<run>, beside the block's directory and not inside it."""
    run, block = os.path.basename(out), os.path.dirname(out)
    phase_dir = os.path.dirname(block)
    return os.path.join(os.path.dirname(phase_dir), f"{os.path.basename(phase_dir)}_{PRE['runs']['one_pct_phase_suffix']}", os.path.basename(block), run)


def block_order(phase, seed, names, label=""):
    """The block's runs in the registered base order, shuffled by the salt of the registration and the seed (a re-run keeps the order)."""
    import random
    base = PRE["runs"]["base_order"]
    ordered = sorted(names, key=lambda n: (base.index(n) if n in base else len(base), n))
    random.Random(f"{PRE['runs']['order_salt']}|{phase}|{seed}|{label if phase != 'campaign' else ''}").shuffle(ordered)
    return ordered


_state = {"one_pct_run": True, "campaign": 1}


def live_runs(cut=False, pre=None):
    """P1's live set, and the run of R*-1 % beside R*-5 % unless the choice made them one rule."""
    out = _orig["live_runs"](cut, pre)
    return out + [(ONE_PCT_ARM, "C2")] if _state["one_pct_run"] else out


# --- the frozen items -------------------------------------------------------------------------------------------------

def load_health(frozen, root):
    """The factor of the halving rule and its minimum, (factor, min_halvings), from the published health file of the registration, bound by its
    sha256 (not to a root: no health step runs in P1b). The file must freeze the registered factor on the record in use."""
    import l7_backend
    path = frozen.get("health")
    if not path:
        raise PlanError("P1b needs the factor file of the registration (--health)")
    try:
        sha = R.sha256_file(path)
        health = _read_json(path)
    except (OSError, ValueError) as exc:
        raise PlanError(f"the health file {path}: {exc}") from exc
    if sha != PRE["frozen_inputs"]["health_sha256"]:
        raise PlanError(f"{path} (sha256 {sha[:12]}...) is not the factor file of the registration")
    rec = l7_backend.load_record(frozen["calibration"])[0]
    if health.get("format") != R.HEALTH_FORMAT or health.get("decision") != "frozen" or health.get("record_sha256") != rec.get("sha256"):
        raise PlanError(f"{path} is not a frozen factor file read on the record in use")
    factor, minimum = R.PT.check_halvings(health["benign_halvings"]), R.PT.check_min_halvings(health.get("min_halvings", 0))
    if factor != PRE["factor"]["benign_halvings"] or factor < minimum:
        raise PlanError(f"the factor file gives {factor} halvings (minimum {minimum}); the registration says {PRE['factor']['benign_halvings']}")
    return factor, minimum


def plan_halvings(phase, frozen, knees, halvings, root, min_halvings=None):
    """Every phase runs at the registered factor: --halvings and --min-halvings are not taken."""
    if halvings is not None or min_halvings is not None:
        raise PlanError("a P1b phase runs at the registered factor, not at --halvings or --min-halvings")
    factor, minimum = load_health(frozen, root)
    if phase in ("trial", "campaign") and (knees or {}).get("benign_halvings") != factor:
        raise PlanError(f"the knees were measured at {(knees or {}).get('benign_halvings')} halvings, the factor is {factor}")
    return factor, minimum


def check_frozen(frozen, *, need_frozen_record, arms):
    """P1's checks of the frozen items, always with a frozen record, and the registration's: the record, the learned selection, the knees (their
    sha256 and the registered level) and, for the run of R*-1 %, its rule selection (it must descend from the registered base)."""
    import l7v2_replay as RP
    out = _orig["check_frozen"](frozen, need_frozen_record=True, arms=arms)
    reg = PRE["frozen_inputs"]
    if out["calibration"]["digest"] != reg["calibration_record_digest"]:
        raise PlanError("the calibration record is not the one of the registration")
    if "selection" in out and out["selection"]["sha256"] != reg["selection_sha256"]:
        raise PlanError("the learned selection is not the one of the registration")
    if "knees" in out:
        knees = _read_json(frozen["knees"])
        if out["knees"]["sha256"] != reg["knees_sha256"] or knees.get(PRE["class"]) != PRE["factor"]["level"][PRE["class"]]:
            raise PlanError("the knees file is not the one of the registration")
    if "rules" in out:
        check_descent(out["rules"]["path"])
    if ONE_PCT_ARM in arms:
        path, sha = frozen.get("rules_1pct") or "", frozen.get("rules_1pct_sha256")
        if not path or not sha:
            raise PlanError("the run of R*-1 % needs --rules-1pct and --rules-1pct-sha256")
        try:
            _arms, r_star = RP.load_rules(path, sha)
        except (OSError, RP.ReplayError) as exc:
            raise PlanError(f"the rule selection of R*-1 %: {exc}") from exc
        sel = _read_json(path)
        if r_star is None or not sel.get("valid_for_claims"):
            raise PlanError(f"{path} is not valid for claims or has no R*")
        if sel.get("calibration", {}).get("sha256") != out["calibration"]["digest"]:
            raise PlanError("the rule selection of R*-1 %: its class costs come from another calibration record")
        check_descent(path)
        out["rules_1pct"] = {"path": path, "sha256": sha, "r_star": r_star}
    return out


def check_descent(path):
    """A rule selection of P1b descends from the published rule selection that the registration names (ml/p1b_rules.py writes its sha256 into it)."""
    base = (_read_json(path).get("p1b") or {}).get("base_selection_sha256")
    if base != PRE["frozen_inputs"]["base_rules_sha256"]:
        raise PlanError(f"{path} does not descend from the published rule selection of the registration")


def check_points(frozen, factor, sums):
    """The point check of a campaign is the points file that `ml/p1b_rules.py choose` wrote, bound as P1's is, under the dated decision of the
    registration (an arm over the budget on the control runs does not stop P1b). It says whether the run of R*-1 % is made."""
    rec = _orig["check_points"]({**frozen, "points_decision": PRE["campaign"]["points_decision"]}, factor, sums)
    points = _read_json(frozen["points"])
    if points.get("study") != STUDY:
        raise PlanError(f"{frozen['points']} is not a points file of P1b")
    same = bool(points.get("same_rule"))
    if same == bool(frozen.get("rules_1pct")):
        raise PlanError("the points file says that the two lists gave " + ("one rule: the run of R*-1 % is left out and --rules-1pct is "
                        "not given" if same else "two rules: the run of R*-1 % needs --rules-1pct"))
    if same and points.get("rules_1pct_sha256") is not None:
        raise PlanError("the points file names a rule selection for R*-1 % and says that there is one rule")
    if not same and (not points.get("rules_1pct_sha256") or points["rules_1pct_sha256"] != frozen["rules_1pct_sha256"]
                     or points["rules_1pct_sha256"] == points.get("rules_sha256")):
        raise PlanError("the points file was read with another rule selection for R*-1 % than --rules-1pct")
    return {**rec, "same_rule": same, "limits": points.get("limits")}


# --- the order of the phases and the trial's stand-in -------------------------------------------------------------------

def check_standin(frozen):
    """The trial's --rules and --rules-1pct are the rule selections of the stand-ins: the first points of the registered lists (5 % and 1 %), compared
    by window, thresholds and count in the operating point and in the package of each."""
    import l7v2_replay as RP
    import p1b_rules as RL
    for name, key in (("5pct", "rules"), ("1pct", "rules_1pct")):
        if not frozen.get(key) or not frozen.get(f"{key}_sha256"):
            raise PlanError("the trial needs the stand-in rule selections (--rules and --rules-1pct with their sha256, written by "
                            "`ml/p1b_rules.py standin`)")
        try:
            want = PRE["lists"][name]["points"][0]
            arms, r_star = RP.load_rules(frozen[key], frozen[f"{key}_sha256"])
            sel = _read_json(frozen[key])
        except (OSError, ValueError, KeyError, RP.ReplayError, RL.ChoiceError) as exc:
            raise PlanError(f"the stand-in rule selection: {exc}") from exc
        if r_star != STAND_IN_ARM or arms.get(STAND_IN_ARM) is None:
            raise PlanError(f"{frozen[key]} has no {STAND_IN_ARM} as its R*")
        for what, got in (("operating point", sel["arms"][STAND_IN_ARM]["operating_point"]), ("package", arms[STAND_IN_ARM].cfg)):
            for field in ("params", "thresholds", "consecutive"):
                if got.get(field) != want[field]:
                    raise PlanError(f"the trial's {'--rules' if key == 'rules' else '--rules-1pct'} is not the stand-in (the first point of the list "
                                    f"of {name[:-3]} %): its {what} has {field} {got.get(field)}, the point {want[field]}")


def trial_passed(root, cal):
    """Whether an attempt of the trial in ROOT's index passes (eval/p1b_report.py attempt_reading)."""
    import p1b_report as REPORT
    dirs = []
    for x in R.read_index(root):
        if x["phase"] == "trial" and x["block_dir"] not in dirs:
            dirs.append(x["block_dir"])
    return any(REPORT.attempt_reading(root, "trial", d, cal)["passes"] for d in dirs)


def check_controls(root, points_path, cal):
    """The points file of a campaign comes from `ml/p1b_rules.py choose` over the twenty control runs of this root: it names every registered control
    seed with the directory and the run.json sha256 of the run it read, and ROOT's own first valid and healthy controls are those runs."""
    import p1b_report as REPORT
    named = _read_json(points_path).get("controls")
    seeds = PRE["seeds"]["controls"]
    if not isinstance(named, dict) or sorted(int(k) for k in named) != sorted(seeds):
        raise PlanError(f"{points_path} does not name the control runs of seeds {seeds[0]}-{seeds[-1]}: it is not the output of `ml/p1b_rules.py choose` "
                        "over the twenty control runs")
    reading = REPORT.controls_reading(root, cal)
    if reading["missing"]:
        raise PlanError(f"{root} holds no valid, healthy control run for the seeds {reading['missing']}: the choice of R*-5 % was not made on this root")
    for seed in seeds:
        run_dir = reading["run_dirs"][seed]
        path = os.path.join(run_dir, "run.json")
        got = named[str(seed)]
        if got.get("dir") != os.path.relpath(run_dir, root) or not os.path.isfile(path) or got.get("run_json_sha256") != R.sha256_file(path):
            raise PlanError(f"the points file read another control run for seed {seed} than the one in {root}: the choice of R*-5 % was not made on this root")


def same_as_first(first_root, block):
    """The repeat runs under the frozen items of the first campaign: the first block of ROOT's campaign names them, and each has the same sha256
    here (the record, the learned selection, the knees, the factor file, the points file and both rule selections), with the same constants file, levels and factor."""
    rows = [x for x in R.read_index(first_root) if x["phase"] == "campaign"]
    if not rows:
        raise PlanError(f"{first_root} holds no campaign block")
    then = _read_json(os.path.join(first_root, rows[0]["block_dir"], "block.json"))
    for key in ("calibration", "selection", "knees", "health", "points", "rules", "rules_1pct"):
        a, b = (then["frozen"].get(key) or {}).get("sha256"), (block["frozen"].get(key) or {}).get("sha256")
        if a != b:
            raise PlanError(f"{key} is not the first campaign's: sha256 {str(b)[:12]} here, {str(a)[:12]} there (the repeat runs under the same files)")
    if (then.get("settings") or {}).get("prereg_sha256") != R.sha256_file(PB.PREREG_PATH):
        raise PlanError("the constants file is not the first campaign's (ml/p1b_prereg.json has another sha256 than the one its blocks recorded)")
    for key in ("levels", "halvings", "min_halvings"):
        if then.get(key) != block.get(key):
            raise PlanError(f"{key} differ from the first campaign's")


def check_repeat(block):
    """The repeat of the campaign (the registration's section 11): the first campaign's root has its trial and its twenty controls, the campaign ended
    and reads INVALID (never after a verdict), and this block runs under
    the same files. Only validity is read."""
    import l7_backend
    import p1b_verdict as V
    rep = block["repeat"]
    first = rep["first_root"]
    if os.path.realpath(first) == os.path.realpath(block["root"]):
        raise PlanError("the repeat has a run root of its own, not the first campaign's")
    cal = l7_backend.load_record(block["calibration"])[0]
    check_study(first, 1)
    if not trial_passed(first, cal):
        raise PlanError(f"no attempt of the trial has passed in {first}")
    check_controls(first, block["frozen"]["points"]["path"], cal)
    state = V.first_campaign(first, cal)
    if not state["ended"]:
        raise PlanError("the first campaign has not ended: " + "; ".join(state["why"]))
    if not state["invalid"]:
        raise PlanError("the first campaign does not read INVALID: only an INVALID campaign is repeated, and one that is not is read, never repeated")
    same_as_first(first, block)
    rep["first"] = {"blocks_valid": state["blocks_valid"], "blocks_total": state["blocks_total"], "reasons": state["reasons"]}


def check_order(block):
    """The phases run in order, on one root: the controls and the campaign need a trial attempt that passed in the root's index; the campaign also
    needs its points file to come from `choose` over this root's twenty control runs. The repeat reads the first campaign's root for all of it."""
    import l7_backend
    phase = block["phase"]
    if phase == "trial":
        return
    if block["campaign"] == 2:
        return check_repeat(block)
    cal = l7_backend.load_record(block["calibration"])[0]
    if not trial_passed(block["root"], cal):
        raise PlanError(f"{phase}: no attempt of the trial has passed in {block['root']}: the phases run in the order trial, controls, campaign")
    if phase == "campaign":
        check_controls(block["root"], block["frozen"]["points"]["path"], cal)


# --- plans --------------------------------------------------------------------------------------------------------

def plan_run(pop, phase, arm, cls, out, frozen, **kw):
    """P1's run plan; the run of R*-1 % reads its own rule selection and sits beside the block's directory. Every plan names the study."""
    if arm == ONE_PCT_ARM:
        view = {**frozen, "rules": frozen["rules_1pct"], "rules_sha256": frozen["rules_1pct_sha256"]}
        plan = _orig["plan_run"](pop, phase, arm, cls, one_pct_out(out), view, **kw)
    else:
        plan = _orig["plan_run"](pop, phase, arm, cls, out, frozen, **kw)
    plan["study"], plan["campaign"] = STUDY, _state["campaign"]
    return plan


def plan_block(phase, seed, root, *, frozen, **kw):
    """P1's block plan under P1b's phases, traffic and registered items; `frozen` also names rules_1pct and rules_1pct_sha256, and, for the repeat
    (frozen["campaign"] == 2), first_root."""
    campaign = frozen.get("campaign") or 1
    if campaign not in CAMPAIGNS:
        raise PlanError(f"campaign {campaign}: P1b has the campaign (1) and its repeat (2)")
    if campaign == 2 and (phase != "campaign" or not frozen.get("first_root")):
        raise PlanError("the repeat (campaign 2) is a campaign phase and names the first campaign's root (--first-root)")
    if campaign == 1 and frozen.get("first_root"):
        raise PlanError("--first-root belongs to the repeat (--campaign 2)")
    check_study(root, campaign)
    check_phase_seed(phase, seed, campaign)
    if phase == "trial":
        check_standin(frozen)
    if phase == "campaign":
        if "points" not in frozen:
            raise PlanError("a campaign needs the points file of the choice (--points)")
        _state["one_pct_run"] = bool(frozen.get("rules_1pct"))
    else:
        _state["one_pct_run"] = phase == "trial"
    _state["campaign"] = campaign
    block = _orig["plan_block"](phase, seed, root, frozen=frozen, **kw)
    block["study"], block["campaign"] = STUDY, campaign
    block["repeat"] = {"first_root": frozen["first_root"]} if campaign == 2 else None
    block["one_pct"] = any(r["arm"] == ONE_PCT_ARM for r in block["runs"])
    return block


def visible(block):
    """The runs the unchanged reader sees: every run but R*-1 %'s."""
    return [r for r in block["runs"] if r["arm"] != ONE_PCT_ARM]


def block_settings(block):
    out = _orig["block_settings"](block)
    f = block["frozen"]
    out.update(study=STUDY, campaign=block["campaign"], rules_1pct_sha256=(f.get("rules_1pct") or {}).get("sha256"), one_pct_run=block["one_pct"],
               prereg_sha256=R.sha256_file(PB.PREREG_PATH))
    return out


def describe(block):
    head = [f"P1b {block['phase']} block, study {STUDY}, campaign {block['campaign']}: the runs of the block in their order, "
            + ("six runs, R*-1 % beside R*-5 %" if block["one_pct"] else "five runs, R*-1 % left out (one rule)")]
    if block["one_pct"]:
        head.append(f"the run of R*-1 % is written under {one_pct_out(os.path.join(block['dir'], PRE['runs']['one_pct_run']))}")
    if block["repeat"]:
        head.append(f"the repeat of the campaign in {block['repeat']['first_root']}, which must have ended and read INVALID")
    return "\n".join(head + [_orig["describe"](block).replace("P1 ", "P1b ", 1)])


# --- the study in every record --------------------------------------------------------------------------------------------

def manifest(plan, t0):
    return {**_orig["manifest"](plan, t0), "study": STUDY, "campaign": plan.get("campaign", 1)}


def index_line(block, run, event, **fields):
    return {**_orig["index_line"](block, run, event, **fields), "study": STUDY, "campaign": block["campaign"]}


def finish(host, plan, reasons, ctx, interrupted=False):
    """P1's finish, then the study and the run's web server starts in run.json and in server_starts.json."""
    res = _orig["finish"](host, plan, reasons, ctx, interrupted)
    server = ctx.get("server") or {"starts": 0, "refusals": []}
    record = {"study": STUDY, "campaign": plan.get("campaign", 1), "starts": server["starts"], "refusals": server["refusals"]}
    P4.write_json(os.path.join(plan["out"], "server_starts.json"), record)
    path = os.path.join(plan["out"], "run.json")
    if os.path.isfile(path):
        meta = _read_json(path)
        P4.write_json(path, {**meta, "study": STUDY, "campaign": plan.get("campaign", 1), "server_starts": record})
    return res


# --- the web server's starts ------------------------------------------------------------------------------------------

def start_gunicorn(host, plan, logs, procs, server):
    """Start gunicorn in the server's namespace with its log in the run (a log of an earlier start was moved aside before); it is in `procs` for
    the teardown, and the start is counted."""
    logs["gunicorn"] = open(plan["gunicorn"]["log"], "w", encoding="utf-8")       # noqa: SIM115 (closed in finish)
    gunicorn = host.popen(plan["gunicorn"]["argv"], ns=R.SERVER_NS, stdout=logs["gunicorn"], stderr=logs["gunicorn"], cwd=R.REPO)
    procs.append(("gunicorn", gunicorn))
    server["starts"] += 1
    return gunicorn


def wait_for_stack(host, gunicorn):
    """Whether the stack answered READY_URL with 200 and, if it did, was still running after the registered settling time. It also ends when gunicorn
    exits, which the caller reads."""
    answered = P4._wait(host, lambda: gunicorn.poll() is not None
                        or host.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "2", R.READY_URL],
                                    ns=R.SERVER_NS).out.strip() == "200", R.STACK_READY_TIMEOUT_S)
    if answered and gunicorn.poll() is None:
        host.sleep(PRE["server_start"]["settle_s"])
    return answered


def server_start_refused(host, plan, gunicorn, server):
    """The record of a start that gunicorn's calibration refusal ended (it exited and its log names the refusal), also put in server["refusals"];
    None for any other end of a start."""
    if gunicorn.poll() is not None:
        text = P4._text(host, plan["gunicorn"]["log"])
        word = PRE["server_start"]["refusal"]
        if word in text:
            refusal = {"start": server["starts"], "utc": P4._utc(host.time()), "log": os.path.basename(plan["gunicorn"]["log"]),
                       "error": next(line.strip() for line in text.splitlines() if word in line)[:500]}
            server["refusals"].append(refusal)
            return refusal
    return None


def _execute_run(host, plan, frozen_sums, loops):
    """eval/p1_runner.py's _execute_run, with the repeated start of the web server (the registration's section 4) in the place of the single one."""
    out, wait, starts = plan["out"], PRE["server_start"]["wait_s"], PRE["server_start"]["starts"]
    reasons, procs, launched, logs, cpu, lags = [], [], [], {}, [], [0.0]
    os.makedirs(os.path.join(out, "records"), exist_ok=True)
    os.makedirs(os.path.join(out, "gen_stderr"), exist_ok=True)
    os.makedirs(os.path.join(out, "attack_stats"), exist_ok=True)       # P4.gen_argv's --stats: a generator writes there at its exit
    started = host.time()
    P4.write_json(os.path.join(out, "plan.json"), plan)
    server = {"starts": 0, "refusals": []}
    ctx = {"started": started, "t0": None, "procs": procs, "logs": logs, "launched": launched, "cpu": cpu, "lags": lags, "sums": frozen_sums,
           "keep": loops, "server": server}
    if not host.is_root():
        return R.finish(host, plan, ["not root: nothing was started"], ctx)
    if plan.get("pending") and not host.simulated:
        return R.finish(host, plan, [f"{plan['pending']}: nothing was started"], ctx)
    left = P4.leftovers(host, plan, prefix=R.NS_PREFIX)
    if left:
        return R.finish(host, plan, [f"leftover namespaces {left}: nothing was started"], ctx)
    if plan["enforcing"] and host.exists(plan["kill_file"]):
        return R.finish(host, plan, [f"the kill file {plan['kill_file']} exists: nothing was started"], ctx)
    refused = loops.start()
    if refused:
        return R.finish(host, plan, [f"{refused}: nothing was started"], ctx)
    refused = R.timer_gate(host, plan, ctx)
    if refused:
        return R.finish(host, plan, [f"{refused}: nothing was started"], ctx)
    try:
        if plan["nginx"]["deny_dir"]:               # nginx refuses an include of a missing file
            R.l7_denymap.prepare_run_dir(plan["nginx"]["deny_dir"], **(plan["spec"]["deny_kw"] if R.m_arms_pending() is None else {}))
        with open(plan["nginx"]["conf_path"], "w", encoding="utf-8") as fh:
            fh.write(R.render_conf(R.ARM_TABLE[plan["arm"]], out, plan["nginx"]["deny_dir"]))
        procs.append(("topology", None))                # from here on the teardown runs, whatever happens
        reasons += P4.topology(host, plan)
        if reasons:
            return R.finish(host, plan, reasons, ctx)
        host.run(["mkdir", "-p", "/var/log/nginx", os.path.join(out, "feed_before")])
        for path in R.HOST_LOGS:                        # the daemon tails the host's log: nothing of an earlier run reaches it
            host.run(["mv", "-f", path, os.path.join(out, "feed_before", os.path.basename(path))])
        gunicorn = start_gunicorn(host, plan, logs, procs, server)
        refused = P4.start_nginx(host, plan)
        ctx["host_logs"] = {path: host.stat(path) for path in R.HOST_LOGS}     # in logrotate's glob (daily, create), as P4's are
        if refused:
            reasons.append(refused)
        ready = wait_for_stack(host, gunicorn)
        while not reasons and (refusal := server_start_refused(host, plan, gunicorn, server)):
            refusal["timer_before_start"] = ctx.get("timer")
            if server["starts"] >= starts:               # the last start: its refusal is the run's reason, below
                break
            P4.keep_refused_start(plan, logs, refusal)
            P4._stop(host, gunicorn)                     # a refused start leaves nothing of its own behind; nginx stays up, idle
            P4.write_json(os.path.join(out, "server_starts.json"), {"study": STUDY, "starts": server["starts"], "refusals": server["refusals"]})
            host.sleep(wait)
            refused = R.timer_gate(host, plan, ctx)
            if refused:
                reasons.append(f"{refused} (before start {server['starts'] + 1} of the web server, after start {server['starts']} was refused)")
                procs[:] = [x for x in procs if x[1] is not gunicorn]
                host.run(plan["nginx"]["stop"], ns=R.SERVER_NS)          # no gunicorn is left in procs, so finish would not quit nginx
                return R.finish(host, plan, reasons, ctx)
            procs[:] = [x for x in procs if x[1] is not gunicorn]        # a dead start is no gunicorn that exited during the run
            gunicorn = start_gunicorn(host, plan, logs, procs, server)
            ready = wait_for_stack(host, gunicorn)
        if gunicorn.poll() is not None:
            reasons.append(P4.gunicorn_gone(host, plan, gunicorn, "before the traffic"))
        elif not ready:
            reasons.append(f"the stack did not answer {R.READY_URL} with 200 within {R.STACK_READY_TIMEOUT_S:g} s")
        daemon = None
        if plan["daemon"] and not reasons:
            d = plan["daemon"]
            logs["daemon"] = open(d["log"], "w", encoding="utf-8")                   # noqa: SIM115
            daemon = host.popen(d["argv"], ns=R.SERVER_NS, env=d["env"], stdout=logs["daemon"], stderr=logs["daemon"], cwd=d["cwd"])
            procs.append(("daemon", daemon))
            events = d["env"]["BAN_EVENTS"]
            if not P4._wait(host, lambda: P4.DAEMON_READY_LINE in P4._text(host, d["log"])
                            and any(e.get("kind") == "start" for e in P4._events(events)), R.DAEMON_READY_TIMEOUT_S):
                reasons.append(f"the daemon was not ready within {R.DAEMON_READY_TIMEOUT_S:g} s")
        if reasons:
            return R.finish(host, plan, reasons, ctx)
        ctx["t0"] = t0 = host.time()
        total = R.PT.run_seconds()
        pending = list(plan["launches"])
        kill_seen = None
        while True:
            now = host.time() - t0
            while pending and pending[0]["start_s"] <= now:
                x = pending.pop(0)
                lags.append(now - x["start_s"])
                try:
                    launched.append((x, R.launch_generator(host, x, out)))
                except OSError as exc:
                    reasons.append(f"{x['entity_id']} did not start: {exc}")
            cpu.append({"t": round(now, 3), "cpu": R._cpu_times(P4._text(host, "/proc/stat")),
                        "mem_available_kb": R._mem_available_kb(P4._text(host, "/proc/meminfo"))})
            if plan["enforcing"] and kill_seen is None and host.exists(plan["kill_file"]):
                kill_seen = now
                reasons.append(f"the kill file appeared at {now:.0f} s: the arm stopped acting")
            if daemon is not None and daemon.poll() is not None:
                reasons.append(f"the daemon exited at {now:.0f} s (code {daemon.poll()})")
                daemon = None
            if gunicorn is not None and gunicorn.poll() is not None:     # a dead backend must not read as harm
                reasons.append(P4.gunicorn_gone(host, plan, gunicorn, f"at {now:.0f} s"))
                gunicorn = None
            if now >= total:
                break
            host.sleep(min(1.0, max(0.0, total - now)))
        return R.finish(host, plan, reasons, ctx)
    except Exception as exc:  # noqa: BLE001 - whatever failed, the run is recorded and the teardown runs
        reasons.append(f"the runner failed: {type(exc).__name__}: {exc}")
        return R.finish(host, plan, reasons, ctx)
    except KeyboardInterrupt as exc:      # Ctrl-C, and TERM and HUP as executor._install_signal_handlers turns them into it
        with host.shielded():             # a second one must not cut the stop and the teardown short, as in HG's run
            R.finish(host, plan, [*reasons, f"interrupted ({str(exc) or 'Ctrl-C'}): the testbed was taken down"], ctx, interrupted=True)
        raise


# --- attempts, indexes and the block --------------------------------------------------------------------------------------

def check_attempt(block):
    """The campaign: a block may be re-run twice and the campaign holds four re-run attempts in all (ml/p1b_prereg.json, eval/p1b_verdict.py), each
    only after an attempt that was not valid; the run of R*-1 % is in no index the rule reads. The trial and a control run: the next attempt the index
    shows, at most the registered number of repeats, and only after an attempt that failed."""
    phase = block["phase"]
    mine = [x for x in R.read_index(block["root"]) if (x["phase"], x["block"]) == (phase, block["seed"])]
    following = max((x["attempt"] for x in mine), default=0) + 1
    if block["attempt"] != following:
        raise PlanError(f"{phase} on seed {block['seed']}: attempt {block['attempt']}, and the index says the next is {following}")
    if following == 1:
        return None
    import l7_backend
    import p1b_report as REPORT
    import p1b_verdict as V
    cal = l7_backend.load_record(block["calibration"])[0]
    last = [x for x in mine if x["attempt"] == following - 1]
    if phase == "campaign":
        rule = PRE["campaign"]["reruns"]
        counts = {}
        for x in R.read_index(block["root"]):
            if x["phase"] == "campaign":
                counts.setdefault(x["block"], set()).add(x["attempt"])
        counts = {seed: len(attempts) for seed, attempts in counts.items()}
        if following - 1 > rule["max_per_block"]:
            raise PlanError(f"campaign block {block['seed']}: {following - 2} re-runs already, at most {rule['max_per_block']} per block")
        if not V.rerun_permitted(counts, block["seed"], rule["max_per_block"], rule["max_per_campaign"]):
            held = sum(n - 1 for n in counts.values())
            raise PlanError(f"the campaign already holds {held} re-run attempts, at most {rule['max_per_campaign']}")
        if all(x["valid"] for x in last):
            try:
                sound = V.build().LH.assess_block(os.path.join(block["root"], last[0]["block_dir"]), cal)["valid_all"]
            except V.build().LH.HarmError:
                sound = False
            if sound:
                raise PlanError(f"campaign block {block['seed']}: attempt {following - 1} had every run valid and a healthy C, and a re-run is made "
                                "only after an attempt that was not valid")
        return None
    limit = PRE["trial"]["max_repeats"] if phase == "trial" else PRE["controls"]["max_repeats"]
    if following - 1 > limit:
        raise PlanError(f"{phase} on seed {block['seed']}: {following - 2} repeats already, at most {limit}; P1b ends as not completed")
    reading = REPORT.attempt_reading(block["root"], phase, last[0]["block_dir"], cal)
    if reading["passes"]:
        raise PlanError(f"{phase} on seed {block['seed']}: attempt {following - 1} passed, so nothing gives a repeat its reason")
    return None


def check_start_date(block, now):
    """The first block of a campaign must start by its registered date (a later block, or a re-run, may start after it)."""
    if block["phase"] != "campaign":
        return
    deadline = PB.LAST_CAMPAIGN_START if block["campaign"] == 1 else PB.LAST_REPEAT_START
    if PB.late(deadline, now) and not [x for x in R.read_index(block["root"]) if x["phase"] == "campaign"]:
        raise PlanError(f"the first block of campaign {block['campaign']} starts after {deadline}: P1b ends as not completed")


def run_block(host, block):
    """Every run of a block in its order; each in an index before it begins and when it ends, valid or not: the runs the reader sees in
    ROOT/index.jsonl, the run of R*-1 % in ROOT/index_one_pct.jsonl. block.json lists the runs the reader sees in `order`, and all of them in
    `order_all`."""
    check_study(block["root"], block["campaign"])
    check_order(block)
    R.check_keep_awake(block)
    check_attempt(block)
    R.check_settings(block)
    check_start_date(block, host.time())
    if os.path.exists(block["dir"]):
        raise PlanError(f"{block['dir']} exists: an attempt is never overwritten (use the next --attempt)")
    os.makedirs(block["dir"])
    shown = [r["name"] for r in visible(block)]
    P4.write_json(os.path.join(block["dir"], "block.json"), _block_json(block, shown))
    results = []
    with open(os.path.join(block["root"], "index.jsonl"), "a", encoding="utf-8") as idx, \
            open(os.path.join(block["root"], PRE["runs"]["one_pct_index"]), "a", encoding="utf-8") as fidx:
        for run in block["runs"]:
            sink = fidx if run["arm"] == ONE_PCT_ARM else idx
            sums = {**block["frozen"], "rules": block["frozen"]["rules_1pct"]} if run["arm"] == ONE_PCT_ARM else block["frozen"]
            R._append(sink, index_line(block, run, "started", started_utc=P4._utc(host.time())))
            res = R.execute_run(host, run, sums)
            R._append(sink, index_line(block, run, "ended", valid=res["ok"], reasons=res["reasons"], ended_utc=P4._utc(res["ended"])))
            results.append((run["name"], res))
    return results


def _block_json(block, shown):
    """block.json: P1's, with the study, the runs the reader sees in `order` and all runs in `order_all`."""
    return {"study": STUDY, "campaign": block["campaign"], "repeat": block["repeat"], "block": block["seed"], "attempt": block["attempt"], "seed": block["seed"], "phase": block["phase"],
            "calibration_sha256": block["frozen"]["calibration"]["digest"], "timeline": dict(R.PT.TIMELINE),
            "order": [n for n in block["order"] if n in shown], "order_all": list(block["order"]),
            "one_pct": {"run": PRE["runs"]["one_pct_run"], "made": block["one_pct"],
                             "dir": os.path.relpath(one_pct_out(os.path.join(block["dir"], PRE["runs"]["one_pct_run"])), block["root"])},
            "levels": block["levels"], "halvings": block["halvings"], "min_halvings": block["min_halvings"], "sources": block["sources"],
            "cut": block["cut"], "live_classes": block["live_classes"], "no_knee": block["no_knee"], "left_out": block["left_out"],
            "frozen": block["frozen"], "intensity": block["intensity"], "flash": block["flash"], "dropped": block["dropped"],
            "age_check": block["age_check"], "address_limit": block["address_limit"], "benign_load": block["benign_load"],
            "settings": block_settings(block)}


# --- the installation of the overrides -------------------------------------------------------------------------------------

def _install():
    R.PT = PB._copy
    R.PHASES = PHASES
    R.PROVENANCE_FILES = (*R.PROVENANCE_FILES, "ml/p1b_traffic.py", "ml/p1b_prereg.json", "ml/p1b_rules.py", "eval/p1b_runner.py", "eval/p1b_report.py",
                         "eval/p1b_verdict.py")
    R.ARM_TABLE[ONE_PCT_ARM] = {**R.ARM_TABLE["R*"], "daemon": dict(R.ARM_TABLE["R*"]["daemon"])}     # the arm of R*, read from another file
    R.SLUG[ONE_PCT_ARM] = "rstar1pct"
    for fn in (live_runs, block_order, load_health, plan_halvings, check_frozen, check_points, plan_run, plan_block, block_settings, describe,
               manifest, index_line, finish, check_attempt, run_block, _execute_run):
        setattr(R, fn.__name__, fn)


_install()


# --- the command line ---------------------------------------------------------------------------------------------------

def _frozen_args(args):
    return {"calibration": args.calibration, "knees": args.knees, "health": args.health, "points": args.points, "selection": args.selection,
            "selection_sha256": args.selection_sha256, "rules": args.rules, "rules_sha256": args.rules_sha256,
            "rules_1pct": args.rules_1pct, "rules_1pct_sha256": args.rules_1pct_sha256, "campaign": args.campaign,
            "first_root": args.first_root}


def plan_from_args(args):
    """The block the command line asks for (PlanError when it cannot be planned)."""
    frozen = _frozen_args(args)
    levels, runs = {}, None
    if args.phase == "controls":
        runs = ["C"]
        given = [k for k in ("points", "selection", "rules", "rules_1pct") if frozen.get(k)]
        if given:
            raise PlanError(f"a control run takes no {', '.join(given)}")
    elif args.phase == "trial":
        runs = [n for n in PRE["runs"]["base_order"]]
        levels = dict(PRE["factor"]["level"])
        if not frozen.get("knees"):
            raise PlanError("the trial needs the knees file of the registration (--knees)")
    kw = dict(attempt=args.attempt, python=args.python, timer_limit_ms=PRE["settings"]["timer_limit_ms"], keep_awake=PRE["settings"]["keep_awake"])
    if args.phase != "campaign":
        kw.update(runs=runs, levels=levels)
    return R.plan_block(args.phase, args.seed, args.root, frozen=frozen, **kw)


def main(argv=None, host=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--phase", choices=PHASES, required=True)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--attempt", type=int, default=1)
    ap.add_argument("--calibration", default=P4.PLACEHOLDER)
    ap.add_argument("--knees", help="trial, campaign: the knees file of the registration")
    ap.add_argument("--health", help="every phase: the factor file of the registration")
    ap.add_argument("--points", help="campaign: the points file of `ml/p1b_rules.py choose`")
    ap.add_argument("--selection")
    ap.add_argument("--selection-sha256")
    ap.add_argument("--rules", help="the rule selection of R*-5 %% (the stand-in of the trial)")
    ap.add_argument("--rules-sha256")
    ap.add_argument("--rules-1pct", help="the rule selection of R*-1 %% (not given when the choice made them one rule)")
    ap.add_argument("--rules-1pct-sha256")
    ap.add_argument("--campaign", type=int, default=1, choices=CAMPAIGNS, help="1: the campaign (and its trial and controls); 2: its repeat")
    ap.add_argument("--first-root", help="campaign 2: the run root of the first campaign, which must have ended and read INVALID")
    ap.add_argument("--root", required=True, help="the run root of P1b; it holds P1b's blocks only")
    ap.add_argument("--python", default=R.PYTHON)
    ap.add_argument("--plan", action="store_true", help="print the plan and exit (offline)")
    args = ap.parse_args(argv)
    try:
        block = plan_from_args(args)
    except PlanError as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 2
    print(describe(block))
    if args.plan:
        if args.phase != "trial":
            print("plan only: not checked here: " + ("that an attempt of the trial has passed in the root" if args.phase == "controls" else
                  "that the first campaign ended and reads INVALID, and that its trial and controls and files are the ones used here"
                  if args.campaign == 2 else
                  "that an attempt of the trial has passed in the root, and that the points file comes from `choose` over the root's twenty control runs"))
        return 0
    if host is None:
        host = X.RealHost()
        X._install_signal_handlers()
    host.pin(R.PINS["executor"])              # the runner's popen, curl and /proc reads keep off the legit CPU and the server's
    try:
        results = run_block(host, block)
    except PlanError as exc:              # a re-run without a reason, an attempt that exists: the reason, and not the exit code of an invalid run
        print(f"[-] {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt as exc:
        print(f"[-] interrupted ({str(exc) or 'Ctrl-C'}): the testbed is down, this run is invalid and the block's other runs did not start",
              file=sys.stderr)
        return 130
    for name, res in results:
        print(f"  {name}: {'valid' if res['ok'] else 'INVALID: ' + '; '.join(res['reasons'])}")
    judged = [res for name, res in results if name != PRE["runs"]["one_pct_run"]]
    if any(name == PRE["runs"]["one_pct_run"] and not res["ok"] for name, res in results):
        print("  the run of R*-1 % is invalid: it neither invalidates the block nor justifies a re-run")
    return 0 if all(res["ok"] for res in judged) else 1


if __name__ == "__main__":
    sys.exit(main())
