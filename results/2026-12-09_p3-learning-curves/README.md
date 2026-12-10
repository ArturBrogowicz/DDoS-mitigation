# P3: learning curves of the L7 v2 models on entity-disjoint captures (view level): the GRU curve flattened at 50 % of the training entities, the HGB curve at 10 % only, no ranking

The learning curves of `docs/P3_DATASET_DESIGN.md` section 6, made on 18 entity-disjoint captures of dataset version
`2026-11-v1` (four for training, four for validation, ten for evaluation) and scored once, with selections frozen before any
evaluation capture was read.

**Result, in the registered words** (rule: `docs/P3_DATASET_DESIGN.md` section 6.3, constants in `ml/p3_prereg.json`, key
`learning_curve`, applied by `decide()` in `ml/learning_curve.py`): the GRU curve is "flattened" at 50 % of the training entities;
the HGB curve is "flattened" at 10 % only; the LR curve and the GRU with shuffled order are not flattened at any fraction; no curve
is "still learning"; **no ranking of the models is claimed** (`score_curve/curve.json`, `decision.curves`, `decision.rankings` empty,
`decision.verdict` "no ranking"). The recall is pooled over five attack groups, the held-out group C3b at M3 included. The entry is
a result at the view level only; the request-level curves were not run.

## What is in the entry

| Directory or file | Content |
|---|---|
| `captures/` | the 18 capture directories as the dataset store holds them (`s1001`-`s1004` training, `s2001`-`s2004` validation, `s3201`-`s3210` evaluation), and `store_SHA256SUMS`: the lines of the store's checksum list for these 18 captures (`cd captures && sha256sum -c store_SHA256SUMS`) |
| `capture_records/` | per capture (`TRAIN-1001` ... `EVAL-3210`): the capture's console output (`capture.out`), the sampled available memory (`memavail.tsv`, seconds since the epoch and kB), the kernel's out-of-memory lines (`oom_lines.txt`, empty in all 18), and the record of the keep-awake loops around the timer probe before and after the capture; `h1_keepawake_p1p3.json` is the record of the keep-awake loops during the speed check of 2026-12-08 12:33-12:39 UTC |
| `sel_curve/` | the selection of the learning-curve tool: `selection.json`, `split.json`, `selection.sha256`, and `fits/` (60 GRU, 16 HGB and 16 LR fitted models) |
| `sel_l7v2/` | the selection of the L7 v2 arms (`selection.json`, `split.json`, `age_only.json`, `hgb.pkl`, `lr.pkl`, `view_gru/`, `request_gru/`) |
| `rules/` | the rules selection (`rules_selection.json` and five rule files) |
| `precision/precision.json` | the precision check (`docs/P3_PRECISION_DEPARTURE_2026-12.md`), run once |
| `score_curve/` | `curve.json` (the result) and `summary.md` |
| `logs/` | the logs of the checks, selections, precision check and scoring, and two samplers of available memory |
| `attempt_1/` | the first selection attempt of 2026-12-08, which a kernel out-of-memory kill ended before any selection was written: its check log, its empty selection log and its `split.json` (byte-identical to the second attempt's) |
| `preregistration/` | the registration texts as they stood at the freeze line: `p3_prereg.json`, `p3_memory_cap.json`, `p3_precision_rule.json`, `P3_DATASET_DESIGN.md` and the three departure notes of P3 |
| `recomputation/` | `p3_reread.py` (standard library only) and its output `reread_out.txt` |
| `SHA256SUMS` | the checksum of every file of the entry |

The two smoke captures (seeds 9201, 9202) and the memory-smoke stores were never fitted on and are not part of the entry.

## What ran

- **Captures** (`captures/`, 2026-12-08; the manifests record the first start at 13:36:17 UTC and the last end at 21:06:33 UTC):
  seeds 1001-1004 (training), 2001-2004 (validation), 3201-3210 (evaluation), made at commit
  `1644aae8eb4403680e51010c9ec081488d75f83d` (`code.dirty` false in all 18 manifests) on one VirtualBox guest: kernel
  7.0.0-42-generic, 8 CPUs, 7,422 MiB, Nginx 1.28.3, gunicorn 26.2.0 (`host` in each `manifest.json`). Every capture ran with one
  keep-awake loop on each CPU (`docs/KEEPAWAKE_DEPARTURE_2026-12.md`) on a host whose guest timer wakes late
  (`docs/TIMER_GATE_DEPARTURE_2026-12.md`). The 10 evaluation plans keep 70 % of every benign specification of count above 1
  (`ml/p3_memory_cap.json`, `docs/P3_MEMORY_CAP_DEPARTURE_2026-12.md`; `timeline.benign_cap` of the manifests), so that no plan peaks
  above 160 concurrent generators; the training and validation plans are not thinned. The captures alternate between two server
  configurations (`server.config_id` A on seeds 1001, 1003, 2001, 2003, 3201, 3203, 3205, 3207, 3209, B on the others); the registered
  rule does not analyse this.
- **Attack sizing** (`captures/<capture>/manifest.json`, `timeline.phases[]`, field `sizing.<family>`): each capture has one phase of 240 s for C3a,
  one for C2 and one for C3b (`families` C3b@M2 and C3b@M1; `sizing` is recorded for C3b@M2) and, in the ten evaluation captures only, a phase for the
  held-out C3b@M3 (`slot` "tail", `intensity` 1.0, no `sizing` entry). The `intensity` of a phase is a multiple `m` of the family's `knee`
  recorded beside it (C2: `knee` 4.0, `no_knee` false; C3a: `knee` 2, `no_knee` true; C3b@M2: `knee` 50, `unit` "bots", `no_knee` true), with the
  `target`, the `realized` size, `shortfall` and `excess` of the manifest (for example C3a at `m` 2: target 4.0, realized 2.51, shortfall 1.49 in all
  8 such captures; C3b@M2 at `m` 0.5: target 25.0, realized 50, excess 25.0; at `m` 2: target 100.0, realized 50, shortfall 50.0). `m` of each
  capture:

  | Seed | Role | C2 | C3a | C3b@M2 |
  |---|---|---|---|---|
  | 1001 | train | 1.0 | 2.0 | 0.5 |
  | 1002 | train | 2.0 | 0.5 | 1.0 |
  | 1003 | train | 0.5 | 1.0 | 0.5 |
  | 1004 | train | 1.0 | 2.0 | 1.0 |
  | 2001 | val | 0.5 | 1.0 | 2.0 |
  | 2002 | val | 1.0 | 0.5 | 1.0 |
  | 2003 | val | 2.0 | 2.0 | 2.0 |
  | 2004 | val | 2.0 | 0.5 | 2.0 |
  | 3201 | eval | 2.0 | 1.0 | 0.5 |
  | 3202 | eval | 2.0 | 2.0 | 0.5 |
  | 3203 | eval | 2.0 | 0.5 | 1.0 |
  | 3204 | eval | 1.0 | 2.0 | 0.5 |
  | 3205 | eval | 1.0 | 2.0 | 0.5 |
  | 3206 | eval | 0.5 | 1.0 | 0.5 |
  | 3207 | eval | 1.0 | 0.5 | 0.5 |
  | 3208 | eval | 1.0 | 2.0 | 1.0 |
  | 3209 | eval | 2.0 | 2.0 | 0.5 |
  | 3210 | eval | 0.5 | 1.0 | 2.0 |

- **Selections** (`sel_curve/`, `sel_l7v2/`, `rules/`), 2026-12-09, commit `d719afada6d8effa5d4dfd22bff4a6abaffc7234`, 2 threads, 09:55-16:03 UTC
  (`logs/mem.log`). A first attempt (2026-12-08, `attempt_1/`) was ended by the kernel's out-of-memory kill and wrote no selection. The
  dated note `docs/P3_SELECTION_CODE_DEPARTURE_2026-12.md` (POST HOC, written before any selection existed) makes the scoring run in
  chunks of 2,048 windows and seeds each GRU before it is built. The captures stay at `1644aae8`.
- **Freeze line:** commit `dee49f7aa84bfeb06f7cac6281fde2b4937d6184` (2026-12-09), recorded in `docs/P3_DATASET_DESIGN.md` section 13
  (`preregistration/P3_DATASET_DESIGN.md`), before any evaluation capture was scored. The sha256 of the selection files:

  | File | sha256 |
  |---|---|
  | `sel_curve/selection.json` | `93af41490adc553fa89832571d8adcb5215ca818d4060aca4a6dc663d75ae499` |
  | `sel_curve/split.json` | `90d4c2a2e513034e2abe3d32b20b9faa71437a6118ec2b6b555b9562ca9874f6` |
  | `sel_l7v2/selection.json` | `cbbb751c2d47c60f01de29468e440d2f1a679f735cc3aa1d7c17ad783a35350b` |
  | `sel_l7v2/split.json` | `8b7ad599e3cbf562865e8fc15992341fd13a2fbfc187f1d8162b4521c6aeb6c1` |
  | `rules/rules_selection.json` | `0574ebe8aa0b7b6797db632cd6b4844e735a0ab3f395c6ec32492d9464a429e1` |

- **Precision check** (`precision/precision.json`, run once, 16:04-16:06 UTC according to section 13 of the design note;
  `ml/p3_precision.py`, rule `ml/p3_precision_rule.json` sha256 `f3d5deae3fce7157dc4532c05559d874a41318e2b1e963e1ceda9e19ec617748`,
  `docs/P3_PRECISION_DEPARTURE_2026-12.md`, POST HOC, written before any validation or evaluation figure was read): intra-cluster
  correlation `rho` 0.0 (`rho_untruncated` -0.0025448293, truncated at 0), design effect `deff` 1.0, predicted half-width `hw_pred_pp`
  0.3593261823 pp, `n_eval` 10, so no evaluation capture was added. The predicted half-width is a design figure, not an achieved
  precision: the realised half-width of the contrast HGB - GRU at 100 % is (4.58 - 0.23) / 2 = 2.2 pp (`score_curve/curve.json`,
  `estimates["hgb@1.0-gru@1.0"]`).
- **Scoring** (`score_curve/`, 2026-12-09, 16:13-16:47 UTC, `logs/mem_score.log`; `score_wall_s` 1926.5): `ml/learning_curve.py score`,
  view level, seed 0, 2 threads, bootstrap B = 2000, after the freeze line. `curve.json` `valid_for_claims` is true;
  `selection_sha256` and `split_sha256` in it equal the hashes above.

## Validity

- 18 of 18 captures valid: every `capture.out` contains the line "capture OK", `oom_lines.txt` is empty, and the least available memory in
  `memavail.tsv` lies between 1,159.5 MiB (seed 3204) and 2,581.3 MiB (seed 1004) against an acceptance of 1,024 MiB. No capture was repeated.
  `sha256sum -c store_SHA256SUMS` inside `captures/` passes.
- 240 fits (16 cells of 15: four models at four fractions), each scored on the same 2,100 evaluation attack entities
  (`curve.json` `fits[].detected`). Evaluation windows 223,137, validation 67,377, training 72,437 (`counts`).
- Invalid runs: none.
- Not verified for this entry: that scoring in chunks equals scoring on the whole set bit for bit (the departure note records the
  comparison only on subsets); the view-level age-only baseline (`curve.json` `label` is null; `sel_l7v2/age_only.json` belongs to the
  selection of the L7 v2 arms); the disjointness rules beyond the tool's own gate, which passed before scoring.

## Outcome

Pooled entity recall in percent, mean over the 15 fits, two-level bootstrap 95 % interval (`score_curve/summary.md`; `curve.json`
`estimates["<model>@<fraction>"]`, stored as fractions):

| Model | 10 % | 25 % | 50 % | 100 % |
|---|---|---|---|---|
| GRU | 78.19 [75.26, 80.97] | 86.16 [83.35, 88.82] | 88.73 [86.78, 90.67] | 89.84 [87.65, 91.86] |
| HGB | 92.26 [90.43, 93.99] | 96.24 [95.14, 97.27] | 96.24 [95.21, 97.19] | 92.19 [90.81, 93.62] |
| LR | 82.30 [80.03, 84.63] | 85.16 [83.22, 87.15] | 83.56 [81.56, 85.47] | 80.14 [78.28, 82.00] |
| GRU, order shuffled | 58.37 [53.84, 63.09] | 66.97 [61.30, 72.24] | 67.68 [62.19, 72.80] | 72.35 [68.83, 75.89] |

The rules of section 6.3 (`decide()`), recall(100 %) - recall(f) in percentage points with its 95 % interval
(`estimates["<model>@1.0-<model>@<fraction>"]`; `decision.curves`):

| Model | f = 10 % | f = 25 % | f = 50 % | Flattened at | Still learning |
|---|---|---|---|---|---|
| GRU | 11.65 [8.73, 14.63] | 3.69 [0.87, 6.72] | 1.11 [-1.02, 3.29] | 50 % | not met |
| HGB | -0.07 [-1.70, 1.45] | -4.05 [-5.19, -2.91] | -4.05 [-5.07, -3.06] | 10 % only | not met |
| LR | -2.16 [-3.70, -0.47] | -5.02 [-6.41, -3.67] | -3.42 [-4.70, -2.09] | none | not met |
| GRU, order shuffled | 13.97 [8.89, 19.37] | 5.38 [-0.26, 11.63] | 4.67 [-0.80, 10.78] | none | not met |

- GRU: flattened at 50 %. HGB: flattened at 10 % only. At 25 % and 50 % its recall is above its recall at 100 % and the interval of
  the difference lies below 0, so the registered word "flattened" does not apply there. The field `plateau_from` (0.1) in `curve.json` is
  the smallest flattened fraction and is not a statement that the curve is level. LR and the GRU with shuffled order: not flattened at any
  fraction. The registration has no word for a decline of recall, and none is introduced here.
- **No ranking** (`decision.rankings` empty, `decision.verdict` "no ranking"): a ranking is claimed only where both curves have
  flattened, by at least 10 pp, with the interval excluding 0; as `decide()` applies it, both curves must have flattened at a fraction
  below 100 %. The GRU and the HGB have no common flattened fraction below 100 %, and at 100 % HGB - GRU is 2.35 pp [0.23, 4.58],
  below 10 pp. The LR curve and the shuffled-order curve are not flattened, so no pair that contains one of them is ranked. At 100 % the
  difference HGB - LR is 12.05 pp [10.09, 14.10] (`curve.json` `estimates["hgb@1.0-lr@1.0"]`), which meets both thresholds (at least 10 pp, interval
  excluding 0); it is not ranked, because the LR curve is not flattened at any fraction, which the registered rule requires. The other
  contrasts at 100 % are in `curve.json` `estimates`.
- "Sequence helps" needs a claimed ranking and is not claimed. The gap GRU - GRU with shuffled order is reported as the secondary
  metric of section 6.2: 19.82, 19.19, 21.06 and 17.50 pp at 10, 25, 50 and 100 %, every 95 % interval above 0 (`decision.sequence_helps`;
  at 100 %: 17.50 [13.86, 21.20]).
- The reading "learning, not sequence" is not assigned: the registration gives "about equal at 100 %" no numeric meaning, and the
  interval of HGB - GRU at 100 % excludes 0.

## Scope

- **Level:** view level (windows keyed by address, user agent and session identifier); the request-level curves were not run.
- **Families:** 2,100 evaluation attack entities (10 captures of 210), pooled: C2, C3a, C3b at M1, C3b at M2 and the held-out C3b at M3
  (`eval_families`). The registered rule reads the pooled recall, held-out group included, and no subgroup reading is made. The per-family
  mean recall in `curve.json` (`per_family_mean_recall`) is descriptive and has no interval. For C2 and C3a it lies between 99.83 and
  100 % for every model and fraction; for C3b at M3 it is, at 50 % and 100 % of the data, 59.52 and 63.52 for the GRU, 90.64 and 75.00 for
  the HGB, 47.64 and 33.60 for the LR, 12.08 and 15.63 for the shuffled-order GRU.
- **Operating point:** each fit's threshold and run length are frozen on the validation captures at the 1 % benign budget; the GRU with
  shuffled order is read at its GRU's point.
- **Fits:** `sel_curve/selection.json` lists 15 fits for every cell, but for HGB and LR they are not 15 different models: the 15 entries of a
  cell carry 5 distinct `artifact_sha256` below 100 % (one per subsample draw) and 1 at 100 %, and `sel_curve/fits/` holds 5 files per fraction below
  100 % and 1 at 100 % for each of the two models (16 each); the GRU and the shuffled-order GRU have 15 distinct files per cell. The shuffled-order GRU is scored with the GRU's own fitted files: for
  every fraction, draw and initialisation its `artifact_sha256` equals the GRU's (60 of 60), so the 15 files per cell of the two models are the same files. The count is
  printed, from the entry's root, by `python3 -I -c "import json,collections as c;d=c.defaultdict(set);[d[(x['model'],x['fraction'])].add(x['artifact_sha256']) for x in json.load(open('sel_curve/selection.json'))['fits']];print(*[(k,len(v)) for k,v in sorted(d.items())],sep='\n')"`.
  The 15 is the registered number of entries, not the number of different HGB and LR models. The ten evaluation captures are the clusters of the
  bootstrap.
- **Conditions:** evaluation benign mix thinned to 70 %; keep-awake loops; the host's late timer (above).

## Recomputation

`python3 -I recomputation/p3_reread.py score_curve/curve.json preregistration/p3_prereg.json` reproduces `flattened_at`,
`still_learning`, the pairs and "no ranking" from the stored estimates; its output is `recomputation/reread_out.txt`. It does not
recompute the bootstrap. The curve itself is recomputed with

`./venv/bin/python ml/learning_curve.py score --train captures/s100* --val captures/s200* --eval captures/s32* --selection sel_curve/selection.json --selection-sha256 93af41490adc553fa89832571d8adcb5215ca818d4060aca4a6dc663d75ae499 --threads 2 --seed 0 --out <dir>`

at commit `d719afad` (about 32 minutes on 2 threads). `SHA256SUMS` covers every file of the entry; the selection files can be compared
with the table above.

## Files are published unchanged

The files are as the run wrote them. Some of them contain absolute paths of the machine they ran on, with the name of the account's home
directory: the capture manifests and `nginx_l7capture.conf` (the checkout and the dataset store), `sel_l7v2/selection.json` (field
`split_dirs`), `logs/rules.log`, `logs/sel_curve.log`, `logs/sel_l7v2.log`, `preregistration/P3_DATASET_DESIGN.md` (lines 37, 118 and 119) and all 18
`capture_records/*/capture.out`. They are published unchanged. The sha256 of the selection files is pinned by the freeze line, the selections name each fitted model by the
sha256 of its file, `captures/store_SHA256SUMS` lists every capture file and the registration texts are the registered bytes; editing any of them
would break that. The logs and capture records are copied as the run wrote them. Two groups of published text carry short labels of decisions and review findings from the working records of the time: the `rule` field of the sizing of
each phase (`timeline.phases[].sizing.<family>.rule`) in each of the 18 capture manifests, and the version notes and labels in
`preregistration/p3_prereg.json` (fields `version_2`, `volume.eval_tail_label` and `learning_curve.age_only_ip_ua.label`), a byte-identical copy of the
registered `ml/p3_prereg.json`. They are published unchanged, like the rest; no other text file of the entry carries such a label. No process listing or monitor log of the host is part of the entry, so no redaction record exists.
