# Departure: the selection code scores in chunks of 2,048 windows, and each GRU is seeded before it is built (2026-12-09 08:32 UTC, POST HOC, before any selection of P1 or P3 exists)

**Rule affected.** (Line numbers are those of commit 1644aae8, where the cause lies, unless marked "after", which are those of the changed files.)
- Code that the registered selections of P1 and P3 run: `ml/train_l7v2.py` (`select`, `score`, `fit_torch`, `torch_scores`) and, through it,
  `ml/learning_curve.py` (`select_view`, `score_view`). A change to code that a registered experiment uses needs a dated note and the
  author's approval before any run uses it.
- The registered seeds, which the code is meant to carry out:
  - `ml/l7v2_model_prereg.json` `models.fit_seed` = 0 (line 58) and `models.training` (line 56): "Adam, BCE with logits; fixed epochs
    (each model's epochs), the last epoch's weights kept: no epoch or iteration count is chosen on validation"; `train_l7v2.py select`
    takes its seed from `fit_seed` (line 606; 608 after the change).
  - `docs/P3_DATASET_DESIGN.md` section 6.1 (lines 219-222): "For f < 100 %: 5 subsample draws × 3 initialisation seeds = 15 fits per
    (f, model). For f = 100 %: 1 draw × 15 initialisation seeds = 15 fits. ... At 100 % it is pure initialisation and optimisation
    noise"; `ml/p3_prereg.json` `learning_curve` `draws` 5, `inits` 3, `full_inits` 15 (lines 49-51). The code gives the fit of draw d and
    initialisation i the seed 1000 × d + i (`ml/learning_curve.py` lines 657-658; 658-659 after the change).
- Nothing registered fixes the size of a forward pass. Nothing registered says how a model's initial weights are drawn other than
  through these seeds.

**Change.**
1. *Chunked inference.* Every GRU forward pass over a validation or evaluation set runs on at most `INFER_CHUNK` = 2,048 windows at
   a time, and the pieces are concatenated: the validation loss in `fit_torch` (no scaled copy of the whole validation set is kept),
   `torch_scores` (the validation scores, the two shuffled variants, the probes, the curve tool's validation and evaluation scores),
   and `score` (the request GRU, the view GRU, the shuffled variants and the pin-first variant); in the curve tool this holds at the
   view level. The curve tool's request-level path (schema-1 captures, not part of P3's registered selection, run with `--level request`) is not
   changed and still runs the whole set in one pass. `ml/p3_precision.py` scores its fits through `torch_scores`; its decision file,
   formula and tests are unchanged. Nothing else changes: the windows, the grids, the budget, the epochs, the operating-point rule and
   every output are those of the registered code.
2. *Seeding before construction.* The generator is seeded with the fit's own seed immediately before the model is built, so that
   its initial weights follow from the registered seed:
   - `ml/train_l7v2.py select`: before the view GRU (lines 634-635 after the change) and before the request GRU (lines 684-685 after the change),
     with the selection's seed (`fit_seed`, 0);
   - `ml/learning_curve.py select_view`: before each fit's view GRU (lines 657-659 after the change), with 1000 × d + i. A seed 1000 × d + i
     is used by the fits of every fraction (for example d = 0, i = 0 at 10, 25, 50 and 100 %); fits of equal d and i start from equal
     initial weights, as their training order (`fit_torch`'s seed) already was the same.
   `fit_torch` still seeds the generator with the same seed on entry (line 254; 255 after the change), so training (batch order, dropout) is exactly what it
   was. Tabular models (HGB with `random_state` = seed, LR) are unaffected. The request-level path of the curve tool already seeds
   before building (`ml/train_l7.py` line 208).
3. *Where it runs.* The selections run at the commit that holds this change. The captures stay as they are, made at commit
   1644aae8eb4403680e51010c9ec081488d75f83d. Rule 7 of `ml/l7_disjoint.py` (lines 137-143) requires one generator commit per dataset version among the `code.commit` values recorded in the
   manifests of the captures passed to it, and nothing else, so a later commit of the selection code does not touch it; the departure of
   `docs/P3_MEMORY_CAP_DEPARTURE_2026-12.md` ("Commit pin") concerns captures too. Attempt 1 of the selections (below) stays in its
   directory as a record; attempt 2 writes to a new output directory, since the `select` command of `ml/train_l7v2.py` refuses a directory that holds a
   `split.json` (`refuse_overwrite`, lines 581-587; 583-588 after the change).
4. *Tests* (`tests/test_l7v2_select_memory.py`, new). Scores of the view GRU and of the request GRU over 5,000 windows with chunk 2,048
   are bitwise equal to the unchunked computation, and no forward pass sees more than 2,048 windows; the validation loss of `fit_torch`
   equals the unchunked loss; `score` runs every arm in bounded passes and gives the unchunked scores; two `select` runs and two curve
   `select_view` runs, each pair in fresh processes, write the same files apart from `select_wall_s`; the initial weights of the view GRU
   follow the seed. Two further tests are added: the two fresh-process runs of each pair get different `PYTHONHASHSEED` values, and
   `select` with the request GRU alone gives the same request GRU as the full run (it no longer depends on the view fit having seeded
   the generator). Equality at other chunk sizes is not claimed by a test.

**Why.**
- *Memory.* Attempt 1 of the selections (2026-12-08, 22:02 to 22:15 UTC) passed the disjointness check (exit 0) and then
  `ml/train_l7v2.py select` (training 1001-1004, validation 2001-2004, 2 threads) was killed by the kernel's out-of-memory killer
  at 22:15:02 UTC (resident memory 6,425,436 kB; the guest has 7,422 MiB and no swap). It had written only `split.json`; the rules
  selection and the learning-curve selection did not run; no selection exists. The cause is that every GRU forward pass runs the whole
  validation set as one batch, so activations grow with the number of windows: `fit_torch` (lines 258 and 273: a scaled copy of the
  validation stack and one `model(Xva)`), `torch_scores` (lines 282-283), `score` (lines 793-819) and, through them,
  `ml/learning_curve.py` (lines 657, 663-664, 723). At four plus four captures the view GRU's final validation pass needs about
  4.3 GB on top of about 3.6 GB resident, and the request GRU about 13 GB (estimate, extrapolated from runs on subsets).
- *Alternatives.* A swap of at least 7 GB does not fit the 6.4 GB of free disk and is a change of the system; more guest memory would
  change the host shape of the calibration record and invalidate it (`docs/GUIDE.md` 2.2, item 8).
- *Estimated memory after the change (estimate, extrapolated from runs on one plus one and two plus two captures per split):* the arms
  selection 4.6-4.9 GB (before: 8 GB at the view GRU, 13 GB at the request GRU), the learning-curve selection 3.3 GB (before 6.7 GB).
  The learning-curve scoring on the evaluation captures was not measured; its transient is bounded by the chunk.
- *Seeds.* Two runs of the unchanged `select` on the same captures with the same command gave different view GRU weights in every
  tensor, because `ViewGRU(...)` is evaluated as an argument before `fit_torch` calls `torch.manual_seed(seed)`, and the installed
  torch draws a different default seed in each process. The request GRU is built after the view fit has seeded the generator and was
  reproducible, but only because of that order. The same order holds in the curve tool: its first fit drew its weights from the
  process's seed and each later fit from the state left by the previous fit, so no fit's initial weights followed from its own
  registered seed (`fit_seed` 0; initialisation seeds 1000 × d + i). No selection made by the unchanged code can be reproduced.

**Known limits, not changed here.**
- `ml/train_l7v2.py score` on the ten evaluation captures would still hold every capture's records and request windows at once; the
  estimate is about 8 GB (measured at 558 MB per capture on validation captures as a stand-in), which exceeds the guest's memory
  (7,422 MiB), so that step cannot run as it stands. Whether this reading is part of the
  registered chain is open (the design names the curve tool for P3's metrics, and the evaluation captures also serve P1's detection
  replays); any change there, for example scoring capture by capture, is a later decision, with its own note.
- Chunked scores are not guaranteed bit for bit equal to whole-set scores (a smaller matrix product may round differently). Observed:
  on the fitted models of the subset runs, N = 13,713 windows (view GRU) and N = 9,000 (request GRU), chunks of 1,024, 2,048 and 4,096
  gave bitwise equal scores at one and two threads; and in the new test, chunk 2,048 on 5,000 windows with random weights, at one
  thread. Equality at other chunk sizes is not claimed. A score within rounding of a grid threshold could in principle flip one
  decision; this was not observed and cannot be excluded at full size, where no unchunked reference exists. All selections and
  scorings use the same chunk, 2,048.
- After the seed change the fitted weights and operating points follow from the commit, the captures and the thread count (the HGB's
  pickle differs between one and two threads, and the reproducibility holds for the thread environment `OMP_NUM_THREADS=2` of the
  selections, not for `--threads` alone); `selection.json` still differs between runs in its wall-time
  field `select_wall_s`.

**Data at the time.** 18 captures exist and are valid. No selection exists: attempt 1 wrote `split.json` only, and no fitted model, operating
point or score of the registered data (training 1001-1004, validation 2001-2004, evaluation 3201-3210) was made or read. To find the cause, the selection tools
were run on subsets of one and two training and validation captures (seeds 1001, 1002 and 2001, 2002), the rules selection on one, two and four
validation captures (2001-2004), and `ml/train_l7v2.py score` on two and four validation captures as a stand-in for the evaluation captures, in
scratch directories, after the precision departure of 2026-12-08. These are registered captures. Operating points were computed on validation windows of
these captures; only memory, times, exit codes, window counts (four validation captures: 67,377 view and 94,649 request windows) and sha256
values were read and compared, and the outputs were deleted. One debugging print of a subset of one training and one validation capture
(1001 and 2001) showed a selected `consecutive` value; it belongs to no registered selection and was not used. The evaluation captures were
not opened by any of these runs.
The 2026-12-08 precision departure (`docs/P3_PRECISION_DEPARTURE_2026-12.md`) stands unchanged: its decision file, tool and tests
are committed, and its figures are not yet computed.

**Decided by:** the author, on 2026-12-09 at 08:32 UTC ("chunking + seed fix"); text approved on 2026-12-09 at 09:11 UTC.

**Effect on claims.** Chunking is intended to change no score and no figure; the evidence above is on subsets and the residual
rounding caveat is stated. The seed fix changes which random initial weights each GRU fit receives, before any selection exists, and
makes the fitted models and operating points reproducible from the commit. Every P1 and P3 figure that rests on the selections is
therefore post hoc as to this note, which the thesis states, together with the fits' commit. Attempt 1 is a failed run of the
selection tool that produced no selection and no figure; it is recorded and is not a result, and no rule is applied twice. No published entry under `results/` was produced by these tools.

**Commit.** This note and its rows in `docs/P3_DATASET_DESIGN.md` section 13 and `docs/L7V2_DESIGN.md`; then, in a separate commit and
before any selection runs, the code changes of `ml/train_l7v2.py` and `ml/learning_curve.py` with `tests/test_l7v2_select_memory.py`.
