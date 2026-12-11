# Departure: P3's precision check is given a statistic, an estimator and a formula (2026-12-08 21:49 UTC, POST HOC, before any validation or evaluation figure of P3 was read)

**Rule affected.**
- `docs/P3_DATASET_DESIGN.md` section 6.4 (lines 261-266), "Precision check before the freeze":
  "The expected half-width of a recall difference at 10 evaluation seeds is ±8-12 pp (inference). Recomputed before the freeze.
  The intra-cluster correlation is recomputed from the two validation captures. If the predicted half-width exceeds 10 pp,
  evaluation captures are added: n_eval = ceil(10 × (hw_pred / 8)²), capped at 20. The new seeds continue 3211, 3212, … Only the
  count may change, and it changes before any evaluation capture is scored."
- `ml/p3_prereg.json` `eval_extension`: `next_seed` 3211, `max_eval_captures` 20, `rule` "n_eval = ceil(10 * (hw_pred / 8) ** 2),
  capped at 20, decided from the two validation captures before any evaluation capture is scored; only the count may change".
- The registered text names no statistic, no per-entity quantity, no estimator of the intra-cluster correlation, no way in which the
  fits enter, and no formula for `hw_pred`. Nothing in the repository computes it. `ml/p3_prereg.json` is frozen and is not edited
  here; the new quantities live in a new decision file, `ml/p3_precision_rule.json`, as in `docs/P3_MEMORY_CAP_DEPARTURE_2026-12.md`.
- The text says "two validation captures". The validation seeds were changed from two to four (`ml/p3_prereg.json` `version_2`,
  `seeds.p3_val` 2001-2004) and the four captures exist; the rule below uses all four.

**Change.** The check is carried out by one tool, `ml/p3_precision.py`, from the decision file, as follows. Nothing is left to the
operator.

1. *Statistic.* The contrast that the ranking rule reads (section 6.3, "A ranking, model A over model B ..."): the difference in
   entity recall, GRU minus HGB, at the 100 % fraction. Recall is the share of attack entities caught at a fit's own operating point,
   as `ml/learning_curve.py` defines it for the view level: a fit's frozen (theta, k), chosen on the validation captures at the 1 %
   benign budget (`select_view`, lines 618-702, with `ml/train_l7v2.py` `operating_point`, lines 503-523), applied by
   `train_l7v2.at_point` (lines 526-532) as `score_view` applies it (lines 704-740); an entity is caught when `assess` finds it among
   the caught entities (`train_l7v2.py` lines 481-500); the denominator is every attack entity with a labelled request in the split
   (`Split.attack`); a fit without an operating point detects nothing (`learning_curve.py` line 729).
2. *Data.* The four validation captures (seeds 2001-2004), their attack entities, and the fits of the learning-curve selection (`ml/learning_curve.py select`)
   only: the 15 view GRU fits at fraction 1.0 (draw 0, initialisations 0-14) and the 15 HGB entries at fraction 1.0 (one fitted
   model per fraction and draw, `learning_curve.py` lines 665-674, so the 15 entries share one artifact and one operating point).
   The tool reads the selection through its recorded sha256 and refuses any other input. It takes no evaluation capture as input
   and opens none. No fit is made or changed.
3. *Per-entity indicator.* For each validation attack entity e and each initialisation i, d(e, i) = 1[GRU fit i catches e] −
   1[HGB entry i catches e] ∈ {−1, 0, 1}, the two fits paired by the initialisation index. Per entity, y(e) = the mean of d(e, i)
   over the 15 initialisations. Per fit, D(i) = the mean of d(e, i) over all N validation attack entities.
4. *Clusters and intra-cluster correlation.* The clusters are the k = 4 validation captures; cluster j has n_j entities, with mean
   ȳ_j; N = Σ n_j; ȳ is the grand mean of y. The one-way ANOVA estimator for unequal cluster sizes:
   MSB = Σ n_j (ȳ_j − ȳ)² / (k − 1); MSW = Σ_j Σ_e (y(e) − ȳ_j)² / (N − k); n0 = (N − Σ n_j² / N) / (k − 1);
   ρ = (MSB − MSW) / (MSB + (n0 − 1) MSW), set to 0 when MSB + (n0 − 1) MSW = 0, and truncated to [0, 1].
   s² = Σ_e (y(e) − ȳ)² / (N − 1).
5. *Predicted half-width for 10 evaluation captures.* m = 210, the number of attack entities of an evaluation plan (C2 50, C3a 50,
   C3b at M2 50, C3b at M1 10, C3b at M3 50; `docs/P3_MEMORY_CAP_DEPARTURE_2026-12.md` line 54, the planner's capped evaluation plans
   and the `entities` of the manifests of captures 3201-3210; a plan figure, not an outcome; the realised count of entities with a
   request can only be smaller). With the Kish design effect (stated here without a citation) deff = 1 + (m − 1) ρ, and the
   fit component v_fit = Σ_i (D(i) − ȳ)² / 15²:

       hw_pred = 100 × 1.96 × sqrt( s² × deff / (10 × m) + v_fit )        (percentage points)

   The first term is the sampling variance of a pooled mean over 10 × m entities in clusters of m. The second is the variance
   of a mean over 15 fits resampled with replacement, which is the fit level of the registered two-level bootstrap (section 6.2,
   lines 243-245).
6. *Decision.* Strictly as registered: if hw_pred ≤ 10, n_eval = 10 and nothing changes; if hw_pred > 10, n_eval =
   min(20, ceil(10 × (hw_pred / 8)²)), and the added captures have seeds 3211, 3212, … up to 3210 + (n_eval − 10) (seeds and cap
   from `ml/p3_prereg.json` `eval_extension`). The value is computed once and not recomputed.
7. *Where the rule lives.* `ml/p3_precision_rule.json` (content in Part 3) holds the constants and the choices above; the tool
   `ml/p3_precision.py` reads it; `tests/test_p3_precision.py` pins the file's sha256 and tests the tool on synthetic fixtures for
   each branch (no clustering, full clustering, unequal clusters, a negative estimate truncated to 0, a zero variance, the
   threshold at 10 pp, the cap at 20, the refusals). The decision file, the tool and the tests are committed before any
   validation figure is read.
8. *Order.* (a) This note and its row in section 13 are committed. (b) The decision file, the tool and its tests are committed
   before any selection runs, so that the precision rule is frozen before the validation captures are analysed (section 8, row 4).
   (c) The selections run: the learning-curve selection (`ml/learning_curve.py select`), the selection of the L7 v2 arms
   (`ml/train_l7v2.py select`) and the rules selection (`ml/l7v2_rules.py select`). (d) When the learning-curve selection has ended,
   the sha256 of the selections and split files are recorded. (e) The tool runs once on the frozen learning-curve selection; its
   output (`precision.json`) is kept with the raw outputs. The threshold and the rounding up act on `hw_pred` as written in
   `precision.json`. A second run is allowed only after a refusal or a crash that wrote nothing, with the rule unchanged. (f) A dated
   line in section 13 of `docs/P3_DATASET_DESIGN.md` records the sha256 of the selections and of the decision file, and the output
   (ρ, the design effect, hw_pred, n_eval). Only after that line is committed may any evaluation capture be scored.
9. *If n_eval > 10.* The added captures run at commit 1644aae8eb4403680e51010c9ec081488d75f83d, the one commit of every dataset
   capture (rule 7 of `ml/l7_disjoint.py`; `docs/P3_MEMORY_CAP_DEPARTURE_2026-12.md`, "Commit pin"), with the benign cap of
   `ml/p3_memory_cap.json` (`keep_percent` 70; the plan rule of that note, section "Change", item 1), each as a step of a new VM
   request that the author approves. Before that request, the plans of the added seeds are built offline; a plan that peaks above
   160 concurrent generators is reported to the author before any capture, as a decision under the memory-cap departure. Each added
   capture carries the checks of the dataset captures of 2026-12-08: a record of the available memory once per second, the kernel
   log searched for an out-of-memory line, the capture's own "capture OK", and the benign cap recorded in its manifest. The seed
   lists of `ml/p3_prereg.json` end at 3210, so the planner, the capture tool and rule 11 of `ml/l7_disjoint.py` refuse a seed
   from 3211: before any added capture, `ml/p3_prereg.py` `seed_role` is extended to read the seeds 3211 to 3210 +
   (max_eval_captures - 10) of `eval_extension` as role `eval`, with a test; this changes code that a registered experiment uses,
   and the author approves it with the capture request. The selections' split files list the ten evaluation captures only; rule 10
   compares the split file's sha256, not its content. A capture
   with an out-of-memory line, without "capture OK" or without the cap is INVALID; it is kept and reported, and the seed is captured
   again at most twice in all the added captures (the re-capture allowance of the budget in section 7). A seed still without a valid
   capture is reported, and the evaluation goes on with the valid captures. Scoring waits until the added captures exist and the
   disjointness checker passes on all evaluation captures. Selections, fits and the count are not recomputed.

**Why.**
- The rule of section 6.4 cannot be applied as written: it names neither the statistic whose correlation is meant nor an estimator
  nor the formula from the correlation to the half-width. Nothing in `ml/` or `tests/` implements it, other than the pin of the
  registered value. All 18 captures exist and are valid, so a choice now is made after the data exist; it is made before any figure
  of them is read.
- The contrast GRU minus HGB at 100 % is the one the registered ranking reads (section 6.3, lines 252-254); the registered
  interval is a two-level bootstrap over fits, seeds and entities (lines 243-245); the formula mirrors it with a model-based
  variance, since the bootstrap itself needs the evaluation detections that must not exist yet.

**What the formula leaves out (stated limits).**
- The interaction between fits and entities (the bootstrap resamples both; the formula adds the two components).
- The families: the pooled recall of all 210 evaluation entities is predicted from the 160 validation attack entities per capture,
  which have no C3b at M3 (held out) and have a different mix; one correlation is used for all.
- The estimate rests on four clusters, so ρ is very uncertain; it is used as a point estimate, with no interval and no safety
  factor. The truncation at 0 favours a smaller count.
- The operating points were chosen on the same validation entities; the models were not fitted on them, but the points were, so the
  validation detections are optimistic for the contrast.
- The evaluation benign mix is thinned to 70 % while the validation captures carry the full mix; the recall contrast reads attack entities only, but the operating points were fixed on the full mix.
- A normal approximation (z = 1.96) stands for the registered 95 % percentile interval.
- Only the contrast GRU minus HGB at 100 % is predicted; the other comparisons of section 6.3 (flattening, still learning, sequence
  gap) are not.
- The constant 8 in the registered count formula is kept as registered, although it is not the count at which this formula
  returns 10 pp.

**Data at the time.** 18 captures exist and are valid (the 8 training and validation captures of 2026-12-08 and the 10
evaluation captures; the disjointness checker passes). No fit, learning curve, selection or operating point exists on these captures. No
validation or evaluation figure has been read. What was read: the manifests (structure and counts, among them 210 attack entities per
evaluation capture), the registrations, the design text and the code. The check itself reads the validation detections of the
fits of the learning-curve selection, which is the registered use ("recomputed from the validation captures").

**Decided by:** the author, on 2026-12-08 at 21:36 UTC (to make the check operational, and to record the freeze in a dated line of
section 13); text approved on 2026-12-08 at 21:49 UTC.

**Effect on claims.** The number of evaluation captures of P3 is decided by this post hoc rule, whose formula was chosen after the
captures and before any figure. The predicted half-width is a design figure, not a result, and is reported as such, with ρ, the
design effect and n_eval. A change of the count adds captures; it changes no training or validation capture, no fit and no
selection.

**Commit.** This note and its row in `docs/P3_DATASET_DESIGN.md` section 13; then, in a separate commit and before any selection
runs, `ml/p3_precision_rule.json`, `ml/p3_precision.py` and `tests/test_p3_precision.py`.
