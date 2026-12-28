"""P1b traffic (the registration's sections 3, 5 and 10): P1's plan under the stream name `2026-12-p1b` and P1b's own seeds, and the constants the
runner and the readers share, all read from ml/p1b_prereg.json.

The plan is built by a private copy of ml/p1_traffic.py, loaded here under another module name, so that the shared module's globals (VERSION and
the seed check) never change and P1's own plans stay what they were. On the copy, VERSION is the new stream name and the seed check is P1b's: the
evaluation seeds 3301-3310 for the campaign and 3311-3320 for its repeat, and the seeds of the trial (9321) and of the control runs (9301-9320) for the pilot role. Seeds of P1,
P3 and P4 are refused here, and P1b's seeds are refused by P1's own check.

It stays light: no numpy, no eval/ imports.
"""
import datetime
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import p1_traffic as _shared

PREREG_PATH = os.path.join(HERE, "p1b_prereg.json")


def prereg():
    """ml/p1b_prereg.json: the constants of the registration and the two ordered lists of the points of the cost rule."""
    with open(PREREG_PATH, encoding="utf-8") as fh:
        return json.load(fh)


_PRE = prereg()
STUDY = _PRE["study"]
VERSION = _PRE["stream"]
EVAL_SEEDS = tuple(_PRE["seeds"]["eval"])
REPEAT_SEEDS = tuple(_PRE["seeds"]["repeat"])
CONTROL_SEEDS = tuple(_PRE["seeds"]["controls"])
TRIAL_SEED = _PRE["seeds"]["trial"]
PILOT_SEEDS = (*CONTROL_SEEDS, TRIAL_SEED)
SEEDS = {"eval": (*EVAL_SEEDS, *REPEAT_SEEDS), "pilot": PILOT_SEEDS}
LAST_CAMPAIGN_START = _PRE["campaign"]["last_start_utc"]
LAST_REPEAT_START = _PRE["repeat"]["last_start_utc"]
MAX_REPEATS = _PRE["controls"]["max_repeats"]
TRIAL_REPEATS = _PRE["trial"]["max_repeats"]


def check_seed(seed, seed_role):
    """P1b's seeds only: the campaign's and the repeat's evaluation seeds (which of the two a block may take is the runner's check), and the trial's and the controls' pilot seeds."""
    if seed_role not in SEEDS:
        raise _copy.PlanError(f"a P1b seed role is one of {sorted(SEEDS)}, not {seed_role!r}")
    if seed not in SEEDS[seed_role]:
        raise _copy.PlanError(f"seed {seed} is not registered for P1b as {seed_role} (registered: {list(SEEDS[seed_role])})")


def _load_copy():
    """ml/p1_traffic.py as a module of its own, with P1b's stream name and seed check; the shared module stays as it is."""
    spec = importlib.util.spec_from_file_location("p1_traffic_p1b_copy", os.path.join(HERE, "p1_traffic.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.VERSION = VERSION
    mod.check_seed = check_seed
    return mod


_copy = _load_copy()
build_block, PlanError, Unreachable = _copy.build_block, _copy.PlanError, _copy.Unreachable
TIMELINE, PRIMARY = _copy.TIMELINE, _copy.PRIMARY


def epoch(text):
    """Seconds since the epoch of a date of this module, "YYYY-MM-DDTHH:MM:SSZ"."""
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def late(deadline, now):
    """True iff `now` (seconds since the epoch, as a host gives it) is after `deadline` (LAST_CAMPAIGN_START)."""
    return now > epoch(deadline)
