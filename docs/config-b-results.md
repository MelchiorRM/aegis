# Config B results: simulator-conditioned replay on improved CICIDS2017

**Document B, research report.** It reports the evidence under the pre-registration
(`docs/preregistration/config_b.md`, amendment 1 and the identity addendum signed 2026-11-10T11:39:06Z), following its
reporting rules (sections 9.4 and 9.5). Engineering decisions are in Document A,
`docs/decisions/config-b-closure.md`.

- **Identity:** Config B `7b900fea59b6cf35`; Config A frozen as `25685b84dd83f65c`. Both were unchanged from the
  first stage to the report.
- **Runs:** stages 1 to 5 from 2026-11-25 to 2026-12-02; the report step on 2026-12-06. Every stage was authorized
  separately by the owner.
- **Data:** `results/config_b/` (untracked). The audit evidence for every stage is in `docs/audits/`.
- **Dataset:** improved CICIDS2017 only (section 2). Five fold seeds (0 to 4), four held-out families.

## 1. Summary
- **Question (section 1):** does replaying existing training records under family weights taken from a scripted
  CAGE 4 scenario change held-out-family recall at equal false-positive rate, against replaying the same number of
  records without simulator information (B − B0, primary), and against no replay (B − A, secondary)?
- **Answer:** in the one fold where a difference was distinguishable (`dos`), it is +0.07 percentage points of recall
  near the maximum, which is negligible. The other three primary contrasts are inconclusive, and no secondary
  contrast at 1% target FPR shows a detectable difference between replay and no replay.
- **What Config B tested:** one fixed replay composition. B's weights barely vary across seeds (`brute_force` 0.372
  in every realized seed-0 fold). In effect B is a fixed 37:63 split between `brute_force` and `portscan`. The result
  is about that composition against size-proportional replay. It is not a general verdict on simulator information,
  on adaptive weighting, or on adaptive co-training (section 8).
- **Execution integrity:** 34.29 CPU-h measured against the approved 71.5. The determinism rerun reproduced every
  reference outer fold exactly (240 rows, 0 differences). The neither-family control was identical across arms (120
  rows). No invariant failed.

## 2. Methods, briefly
- **Arms (section 6):** all three arms train on exactly the same distinct records, Config A's capped training rows.
  - **A:** no replay.
  - **B:** replay split between the mapped seen families in proportion to CAGE 4 event counts.
  - **B0:** the same total, spread over every seen attack row in proportion to family size, with no simulator
    information.
- **Ratio:** chosen per arm, seed and held-out family by nested selection among 0.25, 0.5 and 1, on training and
  validation rows only (section 8). The seen fold uses a fixed 0.25 (amendment 1, G1).
- **Primary outcome (9.1):** raw-view recall on the held-out family's test rows at the threshold set on validation
  benign rows for 1% target FPR. d_s = recall_B − recall_B0, paired by seed, reported separately per family, never
  pooled. Statistics: the mean over 5 seeds, a 95% bootstrap interval (10,000 resamples over seeds), a two-sided
  Wilcoxon signed-rank test and Cohen's d_z.
- **Classification (owner, 2026-11-10):** *positive* if the interval lies above zero, *negative* if below, otherwise
  *inconclusive*. No minimum effect size is set. A classification says only whether the interval excludes zero.
- **Fold groups (6.1), kept separate:**
  - **two-family** (`bot`, `dos`): the only outer folds where B's simulator-derived split is active;
  - **single-family** (`brute_force`, `portscan`): all of B's replay goes to the one remaining mapped family. These
    folds cannot establish a benefit from simulator-derived weighting, and none is claimed from them;
  - **neither-family** (inner selection only): controls where B = B0 = A by construction.

## 3. Primary result: B − B0, raw recall at 1% target FPR

| Held out | Group | Recall B | Recall B0 | Mean d | 95% interval | d_z | Wilcoxon p | Classification |
|---|---|---|---|---|---|---|---|---|
| `bot` | two-family | 0.9573 | 0.9356 | +0.0217 | −0.0147 to +0.0704 | 0.38 | 0.625 | inconclusive |
| `dos` | two-family | 0.9982 | 0.9975 | +0.0007 | +0.0001 to +0.0014 | 0.90 | 0.1875 | **positive** |
| `brute_force` | single-family | 0.5743 | 0.5740 | +0.0003 | −0.0003 to +0.0009 | 0.36 | 0.625 | inconclusive |
| `portscan` | single-family | 0.6614 | 0.6660 | −0.0046 | −0.0751 to +0.0659 | −0.05 | 1.0 | inconclusive |

Five seeds: the smallest attainable two-sided Wilcoxon p is 0.0625, so no test can reach 0.05. Effect sizes and
intervals are read first, and a bootstrap interval over five seeds is coarse.

- **`dos`, positive, and practically negligible.**
  - Per-seed d: +0.00106, +0.00186, −0.00016, +0.00002, +0.00093. B was ahead on four seeds.
  - In absolute terms, about 40 more attack flows detected out of 53,356 test attack flows.
  - The realized FPR is the same for both arms (0.0099), so the difference is not bought with false positives.
  - The overlap-excluded and deduplicated views give the same classification.
  - At 0.1% target FPR, the same contrast points the other way: −0.0153 (−0.0667 to +0.0198), inconclusive.
  - Section 6.1 describes `dos` as the closest test of the simulator split itself, because B's and B0's compositions
    differ only modestly there (table in section 5).
  - The classification means only that the interval excludes zero (9.1). In size, the effect is a 0.07-point
    difference with both arms near the maximum, which is not practically important.
- **`bot`, inconclusive:** no detectable difference between the two policies. Seed 4 contributes most of the mean
  (+0.117). The other seeds range from −0.027 to +0.029. `bot` has 147 test attack flows, so 0.022 is about three
  flows. The interval does not rule out an effect of a few points in either direction.
- **`brute_force` and `portscan`, inconclusive:** these single-family folds cannot show a weighting advantage,
  because B's replay has only one mapped family to go to. `portscan` recall varies widely across seeds in every arm
  (A from 0.36 to 0.95).
- **Inconclusive is not equivalence.** Config B was not designed as an equivalence test, and B and B0 are not
  described as equivalent on any family.

## 4. Secondary results (9.2)
### 4.1 Replay against no replay, raw recall at 1% target FPR

| Held out | B − A | Interval | Classification | B0 − A | Interval | Classification |
|---|---|---|---|---|---|---|
| `bot` | +0.0204 | −0.0087 to +0.0459 | inconclusive | −0.0014 | −0.0462 to +0.0402 | inconclusive |
| `dos` | +0.0001 | −0.0001 to +0.0003 | inconclusive | −0.0006 | −0.0014 to +0.0001 | inconclusive |
| `brute_force` | +0.0001 | −0.0004 to +0.0006 | inconclusive | −0.0002 | −0.0005 to +0.0001 | inconclusive |
| `portscan` | −0.0108 | −0.1075 to +0.0837 | inconclusive | −0.0062 | −0.0695 to +0.0571 | inconclusive |

Neither replay policy shows a detectable difference from no replay in the raw view at 1% target FPR.

- **One classification to read with care:** `bot`, B − A, deduplicated view is classified *positive* (+0.0354). Its
  interval's lower bound is 4.4 × 10⁻¹⁷, which is zero up to floating-point rounding. It is reported as computed,
  and it is not evidence of an improvement.

### 4.2 Other views and thresholds
- **0.1% target FPR:** every B − B0, B − A and B0 − A contrast is inconclusive, in every view.
- **Overlap-excluded view:** identical to the raw view at 1% target FPR for every primary contrast.
- **Deduplicated view:** the same classifications as the raw view, except the `bot` B − A case above.

### 4.3 Degradation (seen recall minus held-out recall)
- `dos`, B − B0: −0.0007 (−0.0014 to −0.0001), *negative*: B loses slightly less recall from the seen to the
  held-out fold. This mirrors the primary result. Both arms' seen fits use the fixed ratio 0.25 (amendment 1, G1), so
  the seen-fold recalls are nearly the same.
- Every other degradation contrast is inconclusive.

### 4.4 Realized FPR, PR-AUC and precision (held-out folds, 1% target FPR, mean over seeds)

| Held out | Arm | Realized FPR | PR-AUC, prevalence 1% | Precision, 1% | PR-AUC, 0.1% | Precision, 0.1% |
|---|---|---|---|---|---|---|
| `bot` | A / B / B0 | 0.0101 / 0.0100 / 0.0100 | 0.475 / 0.571 / 0.526 | 0.479 / 0.491 / 0.484 | 0.096 / 0.141 / 0.121 | 0.084 / 0.087 / 0.085 |
| `dos` | A / B / B0 | 0.0098 / 0.0099 / 0.0099 | 0.921 / 0.925 / 0.925 | 0.507 / 0.505 / 0.503 | 0.570 / 0.582 / 0.585 | 0.092 / 0.092 / 0.091 |
| `brute_force` | A / B / B0 | 0.0100 / 0.0101 / 0.0100 | 0.409 / 0.404 / 0.382 | 0.367 / 0.364 / 0.367 | 0.086 / 0.085 / 0.080 | 0.054 / 0.054 / 0.054 |
| `portscan` | A / B / B0 | 0.0098 / 0.0100 / 0.0099 | 0.315 / 0.298 / 0.288 | 0.309 / 0.312 / 0.281 | 0.056 / 0.053 / 0.050 | 0.045 / 0.046 / 0.038 |

These are descriptive. No contrast was registered on them.

### 4.5 Selected ratios (nested selection)

| Held out | B, seeds 0 to 4 | B0, seeds 0 to 4 |
|---|---|---|
| `bot` | 0.25, 0.25, 1, 1, 0.25 | 0.25, 0.25, 0.5, 1, 0.5 |
| `dos` | 0.25, 0.25, 0.25, 0.25, 1 | 0.25, 0.25, 0.25, 1, 0.25 |
| `brute_force` | 0.5, 0.25, 1, 0.25, 0.5 | 0.25 in every seed |
| `portscan` | 0.5, 0.25, 0.25, 1, 0.25 | 0.25 in every seed |

The inner results, split by fold group, are in `results/config_b/selection_inner.csv`. The neither-family inner folds
were identical across B, B0 and A in every row (`results/config_b/neither_family_control.json`), as required.

## 5. Replay accounting
Realized compositions, seed 0, at the selected ratio:

| Held out | B | B0 |
|---|---|---|
| `bot` | `brute_force` 37.2%, `portscan` 62.8% (2,194 replays) | `dos` 91.3%, `portscan` 4.9%, `brute_force` 3.6%, `web_attack` 0.1% (2,194) |
| `dos` | `brute_force` 37.2%, `portscan` 62.8% (2,194) | `portscan` 49.8%, `brute_force` 44.8%, `bot` 4.2%, other 1.2% (2,194) |
| `brute_force` | `portscan` 100% (2,308, ratio 0.5) | `dos` 95.3%, `portscan` 4.2%, `bot` 0.5% (1,154, ratio 0.25) |
| `portscan` | `brute_force` 100% (2,080, ratio 0.5) | `dos` 95.3%, `brute_force` 4.1%, `bot` 0.6% (1,040, ratio 0.25) |

- No replay was truncated by the cap of 4 per row in any fold.
- B and B0 have the same total whenever they select the same ratio. The totals above differ in the single-family
  folds only because B selected 0.5 and B0 selected 0.25 for seed 0.
- Kish ESS of the attack class, per fold, seed and arm, and the full per-family accounting are in
  `results/config_b/accounting/`. Replay lowers the attack-class ESS by 1% to 10% against A (mean over seeds).

## 6. Shortcut audit (9.3)
Rule, unchanged: a family is shortcut-dependent if the mean per-seed drop in raw recall at 1% target FPR is at least
0.10 and its 95% bootstrap interval lies above zero. Every comparison is counted, with no correction. Each arm has 16
comparisons (four treatments by four families), none untestable.

| Arm | Dependent comparisons | Which |
|---|---|---|
| A (fresh, under `25685b84dd83f65c`) | 3 of 16 | `portscan`: `no_tcp_window` 0.309 (0.097 to 0.521) and `all_controls` 0.309; `bot`: `neutralize_missing_markers` 0.339 (0.024 to 0.654) |
| B | 3 of 16 | `portscan`: `no_tcp_window` 0.245 (0.088 to 0.402), `all_controls` 0.245, `neutralize_missing_markers` 0.239 (0.063 to 0.437) |
| B0 | 3 of 16 | `portscan`: `no_tcp_window` 0.264 (0.115 to 0.412), `all_controls` 0.264, `neutralize_missing_markers` 0.111 (0.006 to 0.263) |

- **`portscan` depends on the TCP window features in every arm.** Removing them alone, or all controls together,
  costs 0.245 to 0.309 of recall. Under the marker treatment the drop is 0.239 for B and 0.111 for B0, and A does not
  meet the rule. The audit is a sensitivity audit, not an unbiased generalization estimate. It shows the dependence.
  Whether these features are collection artifacts is not established here.
- **`bot` meets the rule only in A,** under neutralized markers. The drop under that treatment is 0.001 for B and
  0.034 for B0. Differences between arms are reported descriptively (9.3), not as an effect of replay.
- **Against Phase 1, which is not revised:** the Phase 1 audit on improved CICIDS2017 had 5 of 16 dependent
  comparisons (`bot` under `no_tcp_window`, `neutralize_missing_markers` and `all_controls`; `portscan` under
  `no_tcp_window` and `all_controls`). The fresh A audit keeps both `portscan` verdicts and `bot`'s marker verdict.
  For `bot` under `no_tcp_window` and `all_controls`, the mean drop is now 0.172, larger than Phase 1's 0.104, but its
  interval starts at −0.012, so it no longer meets the rule. Both audits stand as separate observations.
- **Outside the rule:** `missingness_only` results are in `results/config_b/shortcut_effects.csv` (role
  `diagnostic`). They are not counted.
- **A note on the summary file:** `summary.json` lists an exploratory treatment, `no_extractor_features`, and an
  `exploratory_effects.csv`. Those fields are inherited from the Phase 1 audit code that Config B reuses. That
  treatment is not part of Config B's protocol (9.3), it was not run, and the file is not expected.

## 7. Execution integrity
- **Compute:** 34.29 CPU-h measured, including the 3.24 CPU-h bank, against the approved 71.5. By stage: 1, 0.34;
  2a, 3.45; 2b, 5.38; 3, 4.09; 4a, 5.15; 4b, 4.44; 4c, 3.50; 5, 4.64; report, 0.06. No stop rule was approached.
- **Determinism (section 10):** all 75 reference outer folds were rerun. Every recorded column except timing matched
  exactly on all 240 rows, and the 75 rerun accounting files are identical to the originals.
- **Invariants:** checked before every fit. None failed. The preprocessing fingerprints are shared across arms (155).
- **Audit evidence:** `docs/audits/README.md` lists every check, script, log and results snapshot. The evidence for
  stages 4c and 5 was rebuilt after a temporary directory was cleared. The rebuilt logs match the original output line
  for line, and the README describes the method.
- **Operational findings, no effect on results:** issue 33 (the stage summary is the pre-fit projection), issue 34 (a
  WSL2 wall-clock step) and issue 35 (a 6.8-hour suspension of the VM during stage 4c), in `docs/issue_history.md`.
  Three bugs in the audit check scripts (stages 3, 4a and 4b) were found and corrected, and none affected a run
  (`docs/audits/README.md`).

## 8. What Config B establishes, and what it does not
- **Establishes, on improved CICIDS2017:** a specified fixed replay composition, the CAGE-derived 37:63 split over the
  two mapped seen families, did not produce a practically meaningful difference in held-out-family recall at equal
  FPR, against size-proportional replay or against no replay. The one distinguishable difference (`dos`) is negligible.
- **Does not establish:**
  - that simulator information in general is useless: only one composition was tested, and it barely varied;
  - that a genuinely adaptive weighting would fail: B's weights were fixed by the scenario bank, not adapted;
  - anything about adaptive co-training: whether an attacker and a defender that learn through interaction produce
    information beyond a fixed replay composition is a different question, which Config C addresses;
  - that B and B0 are equivalent, on any family.
- **For RQ1:** Config B was planned as the "adversarial data alone" baseline, so that Config C against Config B
  isolates adaptive co-training. Since B performs about the same as A, Config C against A and Config C against B are
  both informative. Document A records the proposed comparisons.

## 9. Claims (9.5)
- **Supported, within section 6.1:** on improved CICIDS2017, in the `dos` fold, the CAGE-derived composition policy
  gave a distinguishable but negligible increase in held-out recall over size-proportional replay (+0.0007, interval
  +0.0001 to +0.0014). On `bot`, no detectable difference was found.
- **Not supported:**
  - an isolated causal effect of simulator information ("simulator intelligence"), as opposed to the effect of the
    specified composition policies;
  - practical importance inferred from the *positive* classification;
  - that CAGE produced traffic: CAGE 4 generates none, and every replayed record is a real development record;
  - that simulated attacks resemble real ones, or that the scenario mix reflects real attackers;
  - that individual records are more realistic;
  - robustness to adaptive attackers;
  - cross-dataset validation;
  - a general weighting benefit from the single-family folds.

## 10. Limitations (reported with every result, 9.4)
- **Single dataset:** improved CICIDS2017 only, not cross-dataset validation. On UNSW-NB15, B = B0 = A by
  construction (no mapping qualified), and no Config B fit was run there.
- **What B − B0 contrasts:** two specified replay-composition policies, not an isolated causal effect of simulator
  information. In the `bot` fold, B0 is about 91% `dos` replay.
- **Single-family folds** cannot establish a benefit from simulator-derived weighting.
- **Fixed composition:** the weights barely vary across fold seeds, so B is in effect one fixed 37:63 composition.
- **Thin intervention:** mapped actions are 32,215 of 297,626 red actions (10.8%; 11.4% with the rejected
  `SQLInjection`). `Impact` and `DegradeServices` make up 61%.
- **Scenario:** CAGE 4 scripted red behaviour against a sleeping blue, not a representative real-world attacker
  population.
- **Five seeds:** no Wilcoxon test can reach 0.05, and a bootstrap interval over five seeds is coarse.
- **Classifications:** *positive* or *negative* means only that the interval excludes zero.
- **Model:** with `min_samples_leaf=2`, a record and its copy can form a leaf on their own.
- **Amendment 1 (G1):** B's and B0's seen-fold fits use the fixed ratio 0.25. The degradation comparison sets a
  held-out fit at its selected ratio against a seen fit at 0.25. The primary contrast does not use the seen fold.
