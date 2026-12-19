# Pre-registration: shortcut investigation S2, TCP window ablation baseline

**Status: REGISTERED** (owner, 2026-12-19T08:53:08Z). Revision 2 of 2026-12-19. Binding from the signature below.
Signing freezes the variants, the outcome and the analysis. It authorizes neither implementation nor compute, which
need separate approval (section 10).

Sources: the approved plan (`docs/shortcut-investigation-plan.md`, S2) and the approved S1 findings
(`docs/shortcut-s1-findings.md`). Where they differ from this document, this document governs.

**What this document does not touch:**
- Config A (`25685b84dd83f65c`) and Config B (`7b900fea59b6cf35`) stay frozen. S2 is a new configuration with its
  own identity (section 9).
- CSE-CIC-IDS2018 stays closed, and so does every re-extraction of it.
- No Phase 1 or Config B verdict is revised. S2's results are reported beside them.
- The superseded exploratory run stays unread.
- S3 is decided in the plan (decision 3, both options), not here. Fits on CIC-DDoS2019, if any, need an amendment to
  this document.

## 1. Questions
- **Q3 (plan):** how much held-out-family recall each family loses without the window columns, and how much of
  it is due to the zero's cause (an RST reply, no packet, not TCP) or to the nonzero values. S1 labelled the
  zero's cause as behaviour, and the nonzero values as testbed or tool.
- **Bot mechanism (S1, section 1):** bot rows have no window 0. So Config B's bot drop under
  `neutralize_missing_markers` (0.339, arm A) has to act through other rows. Does it act through training or
  through the threshold?

## 2. Scope
- **Data:** improved CICIDS2017 only, the development data used in full by Phase 1, Config B and S1.
  UNSW-NB15 is not fitted, because its window columns have different semantics (plan, S3).
- **Held-out families:** `bot`, `brute_force`, `dos`, `portscan` (Config A's eligible families).
- **Fold seeds:** 0 to 4.
- **Scorer:** Config A's Random Forest, as in Config B. The autoencoder is not fitted.

## 3. Inherited from Config A (unchanged)
Everything that Config B section 3 lists as covered by `25685b84dd83f65c`:
- loader and cleaning, with `Dst Port` dropped;
- `make_partition` (validation 0.2, test 0.2), `holdout_fold`, the per-family cap (100,000) and minimum (200);
- RF settings and fixed-order scoring;
- the threshold rule (the validation-benign quantile at 1 − target FPR; targets of 1% and 0.1%);
- the evaluation views (raw primary, overlap-excluded, deduplicated) and 10,000 bootstrap samples.

**The same rows in every variant:** training, validation and test rows are those of Config A's fold. A variant
changes only the window columns, or adds indicators computed from columns already present.

## 4. Definitions (from S1)
Per direction d ∈ {fwd, bwd}, with window column W_d and packet column P_d (`Total Fwd Packet`,
`Total Bwd packets`):
- `not_tcp_d`: `Protocol` ≠ 6 (every such row has W_d = 0; S1 found no exception);
- `unobserved_d`: TCP, P_d = 0;
- `real_zero_d`: TCP, P_d > 0, W_d = 0 (for bwd, an RST reply in 30,379 of 30,406 benign rows and in every attack
  row);
- the three indicators are 0/1 float columns, named `win_<d>_not_tcp`, `win_<d>_unobserved`, `win_<d>_real_zero`.
- "Neutralize" means what `neutralize_missing_markers` does on this dataset: W_d = 0 becomes missing, then the
  training median, with the existing code (`artifacts.treat_frame`, marker 0).

## 5. Variants
| # | Name | Window values | Zero-cause indicators | Plan item | Isolates |
|---|---|---|---|---|---|
| V0 | `reference` | kept | none | 1 | — |
| V1 | `no_window` | dropped | none | 2 | the total dependence (replicates `no_tcp_window`) |
| V2 | `values_recoded` | kept; zeros neutralized | added | 3 | values with the zero's cause made explicit |
| V3 | `cause_only` | dropped | added | 4 | the behaviour part alone; all testbed and tool values removed |
| V4 | `values_only` | kept; zeros neutralized | none | — | the testbed and tool part alone (replicates `neutralize_missing_markers`) |
| V5 | `neutralize_train` | neutralized in training rows only | none | addition | the bot mechanism: training |
| V6 | `neutralize_eval` | neutralized in validation and test rows only | none | addition | the bot mechanism: threshold |

- **V3 implements plan variant 4.** S1 labelled every nonzero value that identifies a family as testbed, tool or
  undecided, and found no value range that is behaviour. So the variant removes all values, instead of binning a
  chosen list. Binning would need a list chosen after seeing S1's values. Removing them all needs no choice.
- **V5 and V6 are additions to the plan,** proposed in S1 section 4. They need the owner's approval with this
  document.
  - In V5, the medians come from training rows, and validation and test keep their zeros.
  - In V6, the medians come from the training rows too (unneutralized), and the model is the reference model.
  - **V6 leaves every bot test row unchanged** (bot has no zeros). Any bot recall change in V6 therefore comes from
    the threshold, which validation-benign scores set.
- Fits: 6 fitted variants (V0 to V5) × 4 held-out families × 5 seeds = **120 RF fits**. V6 reuses V0's models, so
  it needs no fit and only re-scores (section 10).

## 6. Outcome and analysis
### 6.1 Primary
- **Outcome:** raw-view recall on held-out family F's test rows at 1% target FPR, per variant, family and seed
  (as Config B 9.1).
- **Contrast:** d_s = recall(variant) − recall(V0), paired by seed, per variant and family.
- **Statistics, as Config B 9.1:** mean d over 5 seeds, 95% bootstrap interval (10,000 resamples over seeds),
  two-sided Wilcoxon signed-rank (smallest attainable p is 0.0625), Cohen's d_z. The effect size and its interval
  are read first.
- **Classification:** *positive* if the interval lies above zero, *negative* if below, *inconclusive* if it includes
  zero. No minimum effect size. Classification is not importance.
- **Shortcut rule, for continuity with Phase 1 and Config B:** a family is window-dependent under a variant if the
  mean drop (V0 − variant) is at least 0.10 and its interval lies above zero. Reference recall under 0.10 is *not
  testable*. All 24 comparisons (6 variants × 4 families) are counted, without correction.

### 6.2 Readings fixed in advance
Each applies per family. A result outside these readings is reported as it is, with no reading added afterwards.
- **Dependence on the zero's cause (behaviour):** V1 *negative* and V3 not *negative*.
- **Dependence on the nonzero values (testbed or tool):** V1 *negative*, V3 *negative* and V4 not *negative*.
- **Both:** V1, V3 and V4 all *negative*.
- **Explicit cause helps:** V2 − V4 (a secondary contrast, 6.3) *positive*.
- **Bot mechanism:** a drop in V6 together with an *inconclusive* V5 supports "through the threshold"; the reverse
  supports "through training". Both or neither are reported as such. "Drop" means *negative* in 6.1.
- Limits: 5 seeds; a sensitivity analysis on one capture; a *negative* V1 shows a dependence, not that the
  feature is an artifact. Origin rests on S1's labels, which are partly general knowledge (S1 section 2).

### 6.3 Secondary
- V2 − V4 and V3 − V1, with the same statistics (two contrasts × 4 families).
- All contrasts at 0.1% target FPR, and in the overlap-excluded and deduplicated views.
- Realized FPR, PR-AUC and precision at 1% and 0.1% prevalence.
- Per family and variant, the threshold value at 1% target FPR (to read V6).
- Reported beside Config B's fresh arm-A audit (`no_tcp_window`, `neutralize_missing_markers`) for V1 and V4.
  Differences are described, not corrected (section 8).

## 7. Reporting
- Every result is reported, including null, negative and failed ones.
- With every result: the single-dataset scope; 5 seeds; the limits in 6.2; that V5 and V6 were added after S1.
- No detector is described as robust before all six of the plan's acceptance criteria hold.

## 8. Determinism and checks
- **Rerun:** V0 and V3 are rerun for all seeds in the same environment. Every non-timing column must match
  exactly, as in Config B section 10. No tolerance is set in advance or added later.
- **Replication check:** V1 and V4 against Config B's arm-A `no_tcp_window` and `neutralize_missing_markers`
  rows: same data, seeds and treatments, but Config B fitted through its own wrapper, so an exact match is expected
  only if that wrapper adds nothing at zero replay. The outcome is reported either way, with every differing value,
  and nothing is corrected.
- **Indicator check:** before any fit, the indicator counts on the cleaned data equal S1's
  `zero_counts_by_family.csv` (sha256 `0b27baaf…7e60afb44`).

## 9. Identity
- A new module, `src/aegis/shortcut_s2/` (not yet written), with `identity.py` following Config B's rule: the first
  16 hex digits of sha256 over the sorted-key JSON of
  - the Config A identity `25685b84dd83f65c`;
  - the sha256 of every S2 source file and every reused `experiments/` file;
  - the S2 constants (variants, indicator definitions, seeds, families, targets, rule).
- The identity is recorded in an addendum signed after this document, before any fit. Tests use synthetic data
  only, and show that the code implements the protocol, not real-data results.

## 10. Compute (estimate; replaced by a measured calibration before authorization)
- Config B's stage 4c measured 3.50 CPU-h for about 100 fits on the same data and scorer (plan, S2). So: 120
  fits ≈ 4.2 CPU-h, plus the rerun of V0 and V3 (40 fits ≈ 1.4 CPU-h) and V6's re-scoring (small). **Planning
  estimate: about 6 CPU-h**, with a proposed stop at 12 CPU-h (2×).
- Where: the local machine (WSL2, about 7 GB of RAM, 8 CPUs), no GPU, no cloud, as Config B ran (Config B
  pre-registration, "Machine"). Config B loaded the same release and fitted the same Random Forest there, and the
  planning estimate above was measured there. Stages run through `python -m aegis.shortcut_s2.experiment` or
  the self-contained notebook; the host must not sleep during a stage (Config B issue 35).
  - *Edited in place by the owner's decision, 2026-12-19, before any real-data fit.* It read: "per the project's
    working rule, on a machine with more than 12 GB of RAM, through a self-contained notebook that the owner
    runs. The WSL machine (about 7 GB) runs only tests on synthetic data." That rule was copied from the
    project's general rule and missed Config B's local exception. No code, identity or other protocol term changes.
- Calibration: 1 seed × 4 families × V0, timed, before authorization.

## 11. Decisions needed from the owner, and signature
1. Approve the variants, including the additions V5 and V6, or change them.
2. Approve V3 as the form of plan variant 4 (remove all values instead of binning a chosen list).
3. Approve the readings in 6.2.
4. Then: authorize implementation of `src/aegis/shortcut_s2/` with tests (synthetic data), and the calibration run.
   The full run is authorized separately after the identity addendum.

**Recorded (owner, 2026-12-19):** 1, approved, V5 and V6 included; 2, approved; 3, approved. Decision 4
(implementation and calibration) is not yet authorized.

Revision history: revision 1, first draft; revision 2, records decisions 1 to 3, with no change to the protocol.

Signature: `registered_by` project owner (MelchiorRM) `registered_utc` 2026-12-19T08:53:08Z (recorded by Claude on the owner's
instruction, "record the approval for S2").

After signing, any change is a dated amendment with a reason, made before the stage it affects.

## Implementation record (2026-12-19; not a protocol change)
Implementation authorized by the owner ("start S2 implementation", recorded 2026-12-19T12:08:46Z in
`shortcut_s2.json`). Calibration and runs are not authorized.

- **Code:** `src/aegis/shortcut_s2/` (`protocol.py`, `variants.py`, `experiment.py`, `analysis.py`,
  `identity.py`). Config A's code is imported, never modified. Tests: `tests/test_shortcut_s2.py`, synthetic data
  only.
- **Registration record:** `docs/preregistration/shortcut_s2.json`. The identity addendum and every stage
  authorization are empty, so `identity.authorization` refuses every stage (a test checks this).
- **Where the code had to interpret the protocol:**
  1. Each fold uses Config A's capped training rows for the held-out fold (`holdout_fold`), as the artifact audit's
     reference does. No signature removal.
  2. Roles: "train" covers the fitted rows; "eval" covers validation (the threshold), test and raw rows. V5
     neutralizes only "train", so validation and test keep their zeros. V6 neutralizes only "eval" and re-scores
     V0's model, whose imputer holds the median of V0's unneutralized training rows.
  3. Indicators are 0/1 float32 columns appended after the other features. They are computed from the original
     columns before any window value is dropped or neutralized.
  4. V4 and V1 give exactly the features of `artifacts.treat_frame` for `neutralize_missing_markers` (marker 0)
     and `no_tcp_window`, which a test checks.
  5. Calibration saves V0's seed-0 folds, which `main` then skips. V6 needs those models, so `main` refits them once
     more (4 fits, timed, not saved). Fits in total: 120 + 4 + 40 (rerun) = 164.
  6. CPU is measured with `time.process_time` per fold, which includes every thread of the process. The run stops
     before a fold once the ledger reaches the stop (12 CPU-h unless the owner approves another).
  7. The replication check reads `results/config_b/results.csv`, arm A, fold `holdout`, and compares raw recall,
     deduplicated recall, overlap-excluded recall, AUC, raw FPR and both row hashes.
  8. The determinism check compares every column except `fit_seconds` and `cpu_seconds`.
- **Identity:** printed by `python -m aegis.shortcut_s2.identity`. It goes into the identity addendum, which the
  owner signs before any stage is authorized.
  - At implementation (2026-12-19): **`f7b02bc4e5d4c21c`**, Config A `25685b84dd83f65c` (matches the frozen
    identity). Any change to an S2 file or a reused file changes it. Signed 2026-12-19T14:09:48Z; superseded
    by the fix below before any real-data fit.
  - After the calibration fix (2026-12-19): **`700c5d785267f742`**. Only `shortcut_s2/experiment.py` changed;
    the protocol constants and the reused files are identical. Signed by the owner 2026-12-19T15:48:07Z;
    stage authorization 2 covers calibration only.
- **Tests:** `tests/test_shortcut_s2.py` 18 passed. Full suite 236 passed after the three notebooks were rebuilt.
  They embed the whole package source, so a new package makes them stale (4 failures before the rebuild, as when
  Config B was added).
- **Notebook:** `notebooks/shortcut_s2.ipynb` (built by `notebooks/build_shortcut_s2_notebook.py`, 2026-12-19,
  after the calibration authorization). It embeds the package source and the committed registration record, runs
  one stage (`STAGE`, default `calibration`) and refuses any stage the embedded record does not authorize for the
  current identity. A later authorization needs a rebuild; a test checks the notebook is current.
- **Fix after signing (found 2026-12-19, before any real-data fit):** the calibration's `cpu_seconds_per_fit` was
  the mean of every ledger row of the stage, and the data-loading step is recorded under the stage name, so the
  projection for main and rerun counted the load as a fifth fit and came out too high. It now averages the
  reference fits only (`seed0:reference:*`). Not a protocol change: section 10 asks for the fits to be timed. A
  runner test adds a one-hour load row and checks the mean is over the four fits; it fails on the earlier code.
  The fix changes the identity, so the signed addendum and authorization 1 no longer authorize anything.
