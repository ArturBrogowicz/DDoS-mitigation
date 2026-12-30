# Recomputation and descriptive analyses of the campaign

Scripts with their outputs. Directories are arguments: `CODE` is the repository at commit `7930dc8139b4804bab52fa9390b6a201582284c3`, `ROOT` the directory `p1b_runs` of the unpacked entries (this entry and `2026-12-29_p1b-trial-controls-thresholds` unpacked into the same output directory with `unpack.py`), `THR` the directory `thresholds/` of the other entry, `OUT` an empty directory. Python 3.14 with the repository's packages (numpy, torch for the replay of the GRU); the outputs here were made with the repository's virtual environment.

**Independent recomputation of registered quantities** (own code, not the registered reader; they agree with `reading/`):

* `q_block.py` : `python3 q_block.py --code CODE --root ROOT --out OUT SEED` (level window 120 to 240 s) and `... SEED whole` (whole attack window 30 to 240 s) -> `q_<seed>.json`, `qw_<seed>.json`, `q_<seed>.out`, `qw_<seed>.out`.
* `stats.py` : `python3 stats.py OUT` (reads the `q_*.json` and `qw_*.json` of `OUT`) -> `contrasts.json`, `q_table.json`; printed table in `stats.out`.
* `acted_on.py` : `python3 acted_on.py --code CODE --root ROOT --out acted_on.json` -> legitimate users acted on live (`acted_on.json`, `acted_on.out`).
* `v1_validity.py` : `python3 v1_validity.py --code CODE --root ROOT --thresholds THR > v1_validity.json` -> validity of the 60 runs, frozen inputs, drawn order (`v1_validity.json`).

**Post hoc and descriptive** (made after the verdict was read; the verdict does not read them):

* `replay_offline.py` : `python3 replay_offline.py --code CODE --root ROOT --thresholds THR --out off/out_<k>.json RUN...` (RUN relative to ROOT, e.g. `campaign/b3301_a1/C`) -> the rule R\*-5 % and the GRU applied offline to run directories (`off/out_0.json` to `out_3.json`, the 80 runs in four groups).
* `off_analyse.py` : `python3 off_analyse.py off off_summary.json` -> sums by arm and kind of client (`off_summary.json`, `off_analyse.out`).
* `keys_offline.py` : `python3 keys_offline.py --code CODE --root ROOT --out off/keys_<k>.json RUN...` -> per (address, browser) key the users behind it and its largest 60 s cost (`off/keys_0.json` to `keys_3.json`).
* `groups.py` : `python3 groups.py --code CODE --root ROOT --off off --out cgnat_groups.json` -> the largest group of users with one browser identification in the pools of 12 and 24 users, controls against campaign (`cgnat_groups.json`, `groups.out`). A returning user has one plan entry per session; the script counts users (`device`), and their number equals that of the manifest in all 60 pools. The users flagged are counted from the replay, not from the plan.
* `detect.py` : `python3 detect.py --code CODE --root ROOT --thresholds THR --out det_<k>.json BLOCK...` -> detection by arm on the recorded runs U of the blocks (`det_0.json` to `det_3.json`, with `.log`).
* `reload_check.py` : `python3 reload_check.py --code CODE --root ROOT SEED...` -> the share of requests that open a new connection around the reloads of the web server in the runs C, R\*-5 % and GRU (`reload_check.txt`, blocks 3301, 3304, 3307, 3310).
* `control_health.py` : `python3 control_health.py --code CODE --root ROOT SEED...` (run from any directory) -> client-side and server-side quality of the control runs C and C' with the registered functions of the reader (`control_health.txt`, all ten blocks); descriptive.
