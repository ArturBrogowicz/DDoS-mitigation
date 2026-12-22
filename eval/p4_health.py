#!/usr/bin/env python3
"""P4's halving rule (docs/P4_SLOW_DESIGN.md §4.2; ml/p4_prereg.json halving): the health phase's steps read into the next
step, the frozen factor or a refusal, in the file the ladder, the validation and the campaign take (eval/p4_runner.py --health).

Re-registration record (2026-11-07T08:33Z, the user's approval, before any P4 data; P1's rule with its guard),
committed before the code it judges. The two pilot controls the rule reads are C and C' of the health phase (eval/p4_runner.py --phase
health) on pilot seed 9101 at --halvings, before the ladder. Each step (one attempt of a health block, in the order of the run index) gives,
per control, whether it ran soundly (its run checks), its health (eval/p4_outcome.control_health: Q(C) at least 99 %, each route class of at
least 20 judged requests at least 95 %) and its server-side Q (eval/l7v2_harm.server_q over the attack window, the client side's recorded
entities). ml/p4_traffic.next_step applies the rule: the first sound and healthy step freezes the factor; an unhealthy one fires it (the next
step at halvings + 1); an unsound one is repeated, at most twice; past the floor of 2 halvings there is no factor; a control unhealthy with a
server-side Q of at least 99 % stops the rule for a dated decision (--health-decision DIR=fire:TEXT or DIR=repeat:TEXT, TEXT naming a date).
The file is bound to the calibration record by its sha256. Exit 0 when a factor is frozen or the next step is named, 1 when the rule refuses
or stops, 2 when the steps cannot be read.

P4b (docs/P4B_DESIGN.md section 6, phase 2; `--study p4b`, or a root whose blocks are P4b's) has no halving. Its health phase is C and C' on each
of the six pilot seeds in ascending order (ml/p4b_traffic.health_rule): the file, format "p4b-health/1", says "run" (and the next seed), "passed"
(the ladder, the validation and the campaign need it, and run at 0 halvings), or "ended" with the registered name, "not completed: control
health" at the first unhealthy control, "not completed: invalid runs" when a block is still invalid after its two repeats; "refused" for a
step the order does not allow. The server-side guard does not apply. Exit 0 for "run" and "passed", 1 otherwise, 2 when the steps cannot be read.

    ./venv/bin/python eval/p4_health.py ROOT --calibration REC --out health.json [--health-decision DIR=fire:TEXT] [--study p4b]
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
for _p in (HERE, REPO, os.path.join(REPO, "ml"), os.path.join(REPO, "bench")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import p4_outcome as OUT
import p4_runner as R
import p4_traffic as PT
import p4b_traffic as PB

FORMAT = "p4-health/1"
FORMAT_P4B = "p4b-health/1"


def control_reading(run_dir, cal):
    """One control's figures: (sound, Q, its control_health reasons, small classes, server-side Q, run checks' reasons)."""
    import l7v2_harm as LH
    try:
        with open(os.path.join(run_dir, "run.json"), encoding="utf-8") as fh:
            meta = json.load(fh)
        with open(os.path.join(run_dir, "manifest.json"), encoding="utf-8") as fh:
            man = json.load(fh)
    except (OSError, ValueError) as exc:
        return {"sound": False, "checks": [f"no run.json or manifest.json: {exc}"]}
    if not meta["checks"]["ok"]:
        return {"sound": False, "checks": meta["checks"]["reasons"]}
    t = man["timeline"]
    attack = (float(t["baseline_s"]), float(t["baseline_s"]) + float(t["attack_s"]))
    total = sum(float(t[k]) for k in ("baseline_s", "attack_s", "recovery_s"))
    rows, t0, cover = LH.run_rows(run_dir, man, attack)
    m = LH.metrics(rows, cal, (t0 + attack[0], t0 + attack[1]), t0, total)
    reasons, small = OUT.control_health(m, cal)
    log = os.path.join(run_dir, "access.log")
    server = LH.server_q(log, man, cal, attack, set(cover["recorded"])) if os.path.isfile(log) else None
    return {"sound": True, "Q": m["Q"], "reasons": reasons, "small_classes": small, "server_q": (server or {}).get("Q")}


def health_step(root, block_dir, rows, cal, study="p4"):
    """One step of the rule (an attempt of a health block): its two controls' readings, whether both gave one, their reasons and server Q.
    A step of P4b also names its seed and whether a valid control was read unhealthy (even when the other control was not valid)."""
    with open(os.path.join(root, block_dir, "block.json"), encoding="utf-8") as fh:
        meta = json.load(fh)
    step = {"dir": block_dir, "halvings": meta["halvings"], "sound": True, "controls": {}, "reasons": [], "server_q": []}
    arms = {x["arm"]: x for x in rows if x["block_dir"] == block_dir}
    for name in PT.prereg()["halving"]["controls"]:
        x = arms.get(name)
        if x is None or not x["valid"]:
            step["sound"] = False
            step["controls"][name] = {"sound": False, "checks": x and x["reasons"]}
            continue
        reading = control_reading(os.path.join(root, x["dir"]), cal)
        step["controls"][name] = reading
        if not reading["sound"]:
            step["sound"] = False
            continue
        step["reasons"].append(reading["reasons"])
        step["server_q"].append(reading["server_q"])
    if study == PB.STUDY:
        step["seed"] = meta["seed"]
        step["unhealthy"] = any(c.get("sound") and c["reasons"] for c in step["controls"].values())
    return step


def parse_health_decision(text):
    """{step's dir: {"action", "text"}} of one --health-decision DIR=ACTION:TEXT; the text must name a date."""
    head, _colon, words = text.partition(":")
    step, _eq, action = head.partition("=")
    if action not in ("fire", "repeat") or not re.search(r"\d{4}-\d{2}-\d{2}", words):
        raise ValueError(f"--health-decision takes DIR=fire:TEXT or DIR=repeat:TEXT, and TEXT names a dated decision; got {text!r}")
    return {step: {"action": action, "text": words.strip()}}


def health_index_digest(root):
    """A digest of ROOT/index.jsonl's health lines: the factor file is bound to the health runs it read, so a ladder in
    another root, or after the health phase was re-run, cannot borrow it. The raw lines are hashed in order; no health line hashes the empty
    string, as it does when the index does not exist."""
    import hashlib
    path = os.path.join(root, "index.jsonl")
    lines = []
    try:
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                try:
                    if json.loads(raw).get("phase") == "health":
                        lines.append(raw if raw.endswith("\n") else raw + "\n")
                except ValueError:
                    continue
    except OSError:
        pass
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def root_study(root, study=None):
    """The study of a root: its blocks' (a root holds one), or `study` when named, which must be theirs; P4 for a root with no block."""
    found = R.root_studies(root)
    if len(found) > 1:
        raise ValueError(f"{root} holds blocks of the studies {sorted(found)}: a root holds one study")
    if study is not None and found and found != {study}:
        raise ValueError(f"{root} holds blocks of the study {found.pop()}, not of {study}")
    return study or (found.pop() if found else "p4")


def health_result(root, calibration, decisions=None, study=None):
    """The rule over its steps in the order they ran (ROOT/index.jsonl): the health file, bound to the calibration record and to the root and
    health index it read. `study`: "p4b" for P4b's rule (ml/p4b_traffic.health_rule), which has no decisions to take; by default that of the
    root's blocks."""
    study = root_study(root, study)
    if study == PB.STUDY and decisions:
        raise ValueError("P4b's health phase has no dated decision: its first unhealthy control ends the study")
    cal, status = R.read_record(calibration)
    rows = [x for x in R.read_index(root) if x["phase"] == "health"]
    dirs = []
    for x in rows:
        if x["block_dir"] not in dirs:
            dirs.append(x["block_dir"])
    for block_dir in dirs:
        with open(os.path.join(root, block_dir, "block.json"), encoding="utf-8") as fh:
            if json.load(fh)["calibration_sha256"] != R.sha256_file(calibration):
                raise ValueError(f"{block_dir} ran under another calibration record than {calibration}")
    if study == PB.STUDY:
        steps = [health_step(root, d, rows, cal, study) for d in dirs]
        return {"format": FORMAT_P4B, **R.study_keys(study), "calibration_sha256": R.sha256_file(calibration), "calibration_status": status,
                "root": os.path.abspath(root), "index_digest": health_index_digest(root), "rule": "docs/P4B_DESIGN.md section 6, phase 2",
                **PB.health_rule(steps), "steps": steps}
    steps = [health_step(root, d, rows, cal) for d in dirs]
    return {"format": FORMAT, "calibration_sha256": R.sha256_file(calibration), "calibration_status": status,
            "root": os.path.abspath(root), "index_digest": health_index_digest(root),
            "rule": "ml/p4_prereg.json halving", **PT.next_step(steps, decisions), "decisions": decisions or {}, "steps": steps}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("root", help="the runner's root: index.jsonl and the health phase's runs")
    ap.add_argument("--calibration", required=True, help="the record the health phase ran under")
    ap.add_argument("--out", required=True)
    ap.add_argument("--study", choices=R.STUDIES, help="the study of the root (default: that of its blocks; p4b needs it on a root with no block)")
    ap.add_argument("--health-decision", action="append", default=[], metavar="DIR=ACTION:TEXT",
                    help="fire the rule at a stopped step, or take it as no reading (repeat); TEXT names the dated decision")
    args = ap.parse_args(argv)
    decisions = {}
    try:
        for text in args.health_decision:
            decisions.update(parse_health_decision(text))
        res = health_result(args.root, args.calibration, decisions, args.study)
    except (ValueError, OSError, KeyError) as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 2
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print(f"{res['decision']}: {res['why']}")
    return 0 if res["decision"] in ("frozen", "run", "passed") else 1


if __name__ == "__main__":
    sys.exit(main())
