"""P4b traffic (docs/P4B_DESIGN.md sections 3, 6 and 10): P4's plan with the stream name `2026-12-p4b` and the two CGNAT addresses on
fixed links, and the constants of the study.

The plan is built by a private copy of ml/p4_traffic.py, loaded here under another module name, so that the shared module's globals
(VERSION, BENIGN) never change and P4's own plans stay what they were. On the copy, VERSION is the new stream name, and the two
CGNAT addresses carry the links of section 3: 12 users on `mobile_3g`, 24 users on `mobile_bad`. An entity with a link of its own is
left out of the balancing of the other links (ml/p4_traffic.assign), so the other entities draw their links anew.

The module also holds the constants the runner and the readers share (the cap, the pilot seeds of the health phase, the limits on
repeats, the last dates) and the health rule of phase 2 as a pure function over its steps. It stays light: no numpy, no eval/ imports.
"""
import datetime
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import p4_traffic as _shared

STUDY = "p4b"
VERSION = "2026-12-p4b"
MAX_BANS_PER_MIN = 500           # the per-connection rule's cap on address bans in any 60 s (section 4)
HEALTH_SEEDS = tuple(range(9101, 9107))
TIMER_LIMIT_MS = 100.0           # the timer gate's limit on a host that measures (docs/TIMER_GATE_DEPARTURE_2026-12.md)
MAX_REPEATS = 2                  # an invalid block of phases 2 to 4 is repeated at most this often
SMOKE_REPEATS = 1                # one correction and one repeat of the trial's runs
# the end of 26 and of 28 December 2026 in Europe/Warsaw (UTC+1)
LAST_HEALTH_START = "2026-12-26T23:00:00Z"
LAST_CAMPAIGN_START = "2026-12-28T23:00:00Z"
CGNAT_LINKS = {12: "mobile_3g", 24: "mobile_bad"}
# phase 1, the trial: seed 9101, thresholds 20, 16, 6, and the sources of each run (C and C_M have no attack)
SMOKE_SEED = 9101
SMOKE_POINT = (20, 16, 6)
SMOKE_SOURCES = {"C": 0, "C_M": 0, "U_loris": 500, "M_pc_loris": 250}
# the registered names of a study that ends early (section 6)
NOT_COMPLETED_HEALTH = "not completed: control health"
NOT_COMPLETED_INVALID = "not completed: invalid runs"
NOT_COMPLETED_ENFORCEMENT = "not completed: enforcement"
NOT_COMPLETED_TIME = "not completed: time"


def _load_copy():
    """ml/p4_traffic.py as a module of its own, with P4b's stream name and CGNAT links; the shared module stays as it is."""
    path = os.path.join(HERE, "p4_traffic.py")
    spec = importlib.util.spec_from_file_location("p4_traffic_p4b_copy", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.PlanError = _shared.PlanError         # the copy raises the class that callers of the shared module catch
    mod.VERSION = VERSION
    mod.BENIGN = tuple({**spec_, "netem": CGNAT_LINKS[spec_["params"]["users"]]} if spec_.get("p4_role") == mod.CGNAT else spec_
                       for spec_ in mod.BENIGN)
    return mod


_copy = _load_copy()
build_plan, check_seed, roles = _copy.build_plan, _copy.check_seed, _copy.roles
FAMILIES, TIMELINE, SEEDS, ALWAYS_RUN = _copy.FAMILIES, _copy.TIMELINE, _copy.SEEDS, _copy.ALWAYS_RUN
NETEM_SLOW, NETEM_SLOW_ARGV = _copy.NETEM_SLOW, _copy.NETEM_SLOW_ARGV
PlanError = _shared.PlanError


def ladder_seed(level_index, repeat):
    """The pilot seed of the ladder's level (index 0..5 of 100, 175, 250, 300, 400, 500 sources) and repeat (1, 2): 9101 + ((2i + r - 1) mod 6)
    (docs/P4_SLOW_DESIGN.md, dated row of 2026-12-05), so that the two repeats of a level never share a seed."""
    return HEALTH_SEEDS[0] + ((2 * level_index + repeat - 1) % len(HEALTH_SEEDS))


def epoch(text):
    """Seconds since the epoch of a date of this module, "YYYY-MM-DDTHH:MM:SSZ"."""
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def late(deadline, now):
    """True iff `now` (seconds since the epoch, as a host gives it) is after `deadline` (LAST_HEALTH_START or LAST_CAMPAIGN_START)."""
    return now > epoch(deadline)


def health_rule(steps):
    """Phase 2 over its steps in the order they ran, each {"dir", "seed", "sound", "unhealthy"}: one attempt of a health block, `sound`
    when both its controls ran validly, `unhealthy` when a valid control was read below health (even if the other control was not
    valid: an unhealthy control is not repeated). Returns {"decision", "next_seed", "ended", "why"}:
      "run": the next step is on `next_seed` (the same seed again after an invalid block, at most MAX_REPEATS times);
      "passed": all HEALTH_SEEDS have a valid, healthy block;
      "ended": P4b ends, as `ended` says: at the first unhealthy control, or when an invalid block is still invalid after its repeats;
      "refused": a step that the registered order does not allow (out of order, a repeat of a valid healthy block, any block after an
      unhealthy control or after the end)."""
    def result(decision, next_seed=None, ended=None, why=""):
        return {"decision": decision, "next_seed": next_seed, "ended": ended, "why": why}

    position, invalid, finished = 0, 0, None
    for i, s in enumerate(steps):
        if finished is not None:
            return result("refused", why=f"step {i + 1} ({s['dir']}) ran after the study {finished[0]}: {finished[1]}")
        wanted = HEALTH_SEEDS[position]
        if s["seed"] != wanted:
            return result("refused", why=f"step {i + 1} ({s['dir']}) ran on seed {s['seed']}, and the next seed is {wanted}: the seeds "
                                         "run in ascending order, a healthy block is not repeated")
        if s["unhealthy"]:
            finished = ("ended", NOT_COMPLETED_HEALTH)
        elif not s["sound"]:
            invalid += 1
            if invalid > MAX_REPEATS:
                finished = ("ended", NOT_COMPLETED_INVALID)
        else:
            position, invalid = position + 1, 0
            if position == len(HEALTH_SEEDS):
                finished = ("passed", "all six pilot seeds have two valid, healthy controls")
    if finished is None:
        again = f" (repeat {invalid} of at most {MAX_REPEATS})" if invalid else ""
        return result("run", HEALTH_SEEDS[position], why=f"the next step runs on seed {HEALTH_SEEDS[position]}{again}")
    if finished[0] == "passed":
        return result("passed", why=finished[1])
    return result("ended", ended=finished[1], why=finished[1])
