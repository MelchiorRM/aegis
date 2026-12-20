# Seed instability under window treatments: findings

**Status: DRAFT, part 1 of 2, for the owner's review.** Open item 1 of `docs/shortcut-investigation-closing.md`
(owner, 2026-12-20): why does model performance change substantially across seeds under the window treatments?

## Part 1: descriptive, from S2's stored folds (no fits)
- Script: `analysis/seed_instability/p1_descriptive.py`
  (sha256 `6eff77b02ff7eebc1356b01aa246350c497654c0b20b2b04be921ab944a17263`). Reads `results/shortcut_s2/results.csv`; output `results/seed_instability_p1/`
  (git-ignored).
- Primary view: raw rows at 1% target FPR, as in S2.

### 1.1 What changes from seed to seed
- **The raw view's attack rows do not change:** every raw row of the held-out family is scored in each seed (the
  runner's `attack = raw_family == held_out`; the counts are identical).
- **What does change:** the training sample, the forest's seed, and the validation benign rows that set the
  threshold. Realized FPR on the test benign rows ranges from 0.009 to 0.013 across seeds.
- **The deduplicated view** scores only that seed's test partition of the family, about 20%: bot 147 of 736 rows.
  Its rows differ by seed. AUC is computed on these rows.

### 1.2 Two mechanisms, told apart
Two diagnostics are stored for every fold:
- **Recall at the oracle threshold**, set on the test benign rows at exactly 1%.
- **AUC**, which does not depend on any threshold.

How to read them:
- If AUC and oracle recall are stable while recall swings, **the threshold** decides recall.
- If they swing together, **the ranking** changes from seed to seed.

| family, variant | mean recall | sd recall | sd oracle recall | mean AUC | sd AUC | largest real–oracle gap |
|---|---|---|---|---|---|---|
| bot, reference | 0.937 | 0.027 | **0.391** | 0.993 | 0.003 | **0.833** |
| bot, no_window | 0.765 | 0.279 | 0.284 | 0.987 | 0.004 | 0.431 |
| bot, values_only | 0.598 | 0.417 | 0.453 | 0.988 | 0.003 | 0.649 |
| bot, cause_only | 0.455 | 0.463 | 0.368 | 0.954 | 0.048 | 0.736 |
| portscan, reference | 0.672 | 0.290 | 0.290 | 0.912 | **0.128** | 0.001 |
| portscan, no_window | 0.363 | **0.013** | 0.013 | 0.783 | 0.176 | 0.003 |
| portscan, values_recoded | 0.625 | 0.186 | 0.180 | 0.845 | 0.170 | 0.037 |
| brute_force, reference | 0.574 | 0.000 | 0.000 | 0.970 | 0.025 | 0.001 |
| dos, reference | 0.998 | 0.000 | 0.001 | 0.999 | 0.000 | 0.002 |

(All families and variants: `spread.csv`; every fold: `per_seed.csv`.)

### 1.3 Readings (descriptive; to be tested in part 2)
- **Bot: a threshold cliff.**
  - AUC is high and stable (0.99, sd 0.003 to 0.005) in `reference`, `no_window`, `values_only` and
    `values_recoded`, yet recall swings.
  - **Bot's scores sit at the edge of the benign 1% tail:** at 0.1% target FPR its recall is 0 in every variant.
    So most bot rows score between the benign 99th and 99.9th percentiles.
  - A shift in the threshold (realized FPR 0.9% to 1.3%) or in the scores moves a block of bot rows across it.
  - **The reference was stable by luck, not by margin:**
    - Its recall at the validation threshold spreads by only 0.027.
    - At the oracle threshold it spreads by 0.391.
    - In seed 3 the real recall is 0.901 at a realized FPR of 1.3%, and the oracle recall is 0.068 at exactly 1%.
  - So the window treatments did not make bot unstable. They moved bot's scores relative to a threshold that bot
    was already balanced on.
- **Portscan: the ranking changes.**
  - Oracle and real recall agree (gap ≤ 0.04), but AUC varies by seed: in the reference, from 0.684 to 0.985.
  - Recall falls into blocks:
    - about 0.36 (seeds 1 and 4 of the reference, and every seed of `no_window`);
    - 0.85 to 0.95 (seeds 0, 2 and 3).
  - **With the window dropped the spread disappears** (sd 0.013, recall about 0.36). So the window columns are
    what makes portscan seed-dependent: some training samples teach the model the window pattern that ranks a large
    block of repeated scan rows above benign, and others do not.
  - Raw portscan is about 231,000 rows of about 1,540 distinct flows, so one block can carry half the recall.
- **brute_force and dos are stable** in every variant apart from the neutralizations.

### 1.4 Hashes
outputs in `results/seed_instability_p1/`:
```
08db3c6ef1c64cb385d846386d7de7eeb4093cb36050195e31590ff23ba177e3  per_seed.csv
3261d597c345af322451a2c229396f364e7cd2612309051fd593e70e2309139b  recall_at_0.1pct.csv
a1e39174f6d31da36969891cb3899a02c370ff366f5ec818d1565b2f018b1976  spread.csv
044ce506924300c1d066955d95dee812c61892fdd48e9d31d54a5c8e07960735  summary.json
```

## Part 2 (proposed, not authorized): diagnostic refits that keep the scores
Part 1 cannot see individual scores; S2 stored only per-fold metrics. Part 2 would refit a few S2 folds exactly.
S2's determinism check showed refits reproduce bit for bit, so each refit is verified against its stored row. It
would keep, per fold:
- each raw attack row's score;
- the validation and test benign score quantiles around the threshold.

Questions:
1. **Bot:** what share of bot rows lies within a small margin of the threshold? Is it one block of near-identical
   vectors (one host's behaviour)?
2. **Portscan:** which raw rows flip between the 0.36 and 0.85 seeds, and do they share the (1024, 0) probe pair?
   What in the training sample decides it? For example, whether training holds other families' backward real
   zeros, such as brute_force's.

Scope: bot × {reference, no_window, values_only} and portscan × {reference, no_window}, seeds 0 to 4, so 25 fits.
At S2's measured rate, about 1.3 CPU-h on the local machine. Descriptive and exploratory: no new claims about
detectors, and no change to any frozen configuration.
