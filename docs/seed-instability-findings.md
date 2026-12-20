# Seed instability under window treatments: findings

**Status: APPROVED by the owner on 2026-12-21, parts 1 and 2,** with the explanation accepted as plausible and
limited to bot and portscan on improved CICIDS2017 (section 3). Open item 1 of `docs/shortcut-investigation-closing.md`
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
  threshold. Realized FPR on the test benign rows ranges from 0.009 to 0.014 across seeds and families (0.009 to
  0.013 for bot), and from 0.005 to 0.021 with the neutralization variants included.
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
  - **Bot's scores sit at the edge of the benign 1% tail:** at 0.1% target FPR its recall is 0 in every
    variant except `values_recoded` (at most 0.010 in one seed).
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

## Part 2: diagnostic refits that keep the scores (authorized by the owner, 2026-12-20)
- **Scripts:**
  - `analysis/seed_instability/p2_score_refits.py`
    (sha256 `8111ded6e030d78cf7ef932ec167123a6934f9e9af97ba45ad583ad400639734`);
  - `analysis/seed_instability/p2_analysis.py`
    (sha256 `e076cdd4333da08f3a9bcce42176de017b998f4290d57b19a95750c6af23c5cb`).
  - Output: `results/seed_instability_p2/` and `results/seed_instability_p2_analysis/` (git-ignored).
- **Run:** 25 refits:
  - bot: reference, `no_window` and `values_only`;
  - portscan: reference and `no_window`;
  - seeds 0 to 4.

  Run on the local machine: 29.5 min, 1.44 CPU-h, 2.75 GB peak, Windows kept awake.
- **Reproduction: all 25 folds equal their stored S2 rows exactly** (threshold, recall, oracle recall, AUC,
  deduplicated recall, realized FPR; `reproduction.csv`). The scores below are the scores behind S2's results.
- Scores are the forest's probability (the runner's log-odds, converted back). With 100 trees, 0.03 is about three
  trees' worth of attack votes.

### 2.1 Bot: one block of rows, a few tree votes from the threshold
- **No repeats:** bot's 736 raw rows are 736 distinct flows, each counted once.
- **Few distinct scores:** in each fold they take only 45 to 85 distinct values. Most share one value: the
  25th, 50th and 75th percentiles are often equal.
- **The threshold sits at a forest probability of 0.027 to 0.030** in every fold. The benign 99th percentile is
  at the same place (oracle threshold 0.026 to 0.045).
- **Bot's median moves with seed and variant:**

| fold | bot median p | threshold p | recall |
|---|---|---|---|
| seed 0, reference | 0.058 | 0.027 | 0.963 |
| seed 0, values_only | **0.020** | 0.029 | **0.140** |
| seed 3, reference | 0.033 | 0.030 (oracle 0.044) | 0.901 (oracle **0.068**) |
| seed 3, values_only | 0.020 | 0.030 | 0.149 |
| seed 1, reference | 0.080 | 0.029 | 0.965 |

(All 15 folds: `bot_mass.csv`.)

- **Reading:** bot is scored as attack by only about 2 to 8 of 100 trees. Its recall is decided by whether that
  block clears a threshold at about 3 trees, so one or two trees' votes separate 0.14 from 0.95.
- **Why it happens:**
  - The training sample barely differs between seeds. What differs is the forest's random feature and split
    choices, and the validation benign rows behind the threshold.
  - The window treatments did not create the instability. They shift bot's block by a tree or two, on a cliff
    that is already there: the reference's oracle recall spreads by 0.391.

### 2.2 Portscan: the nmap probes are scored by extrapolation
- **Rows flip in blocks:** in the reference, 40.3% of portscan's raw rows (93,053 rows, 405 distinct flows) are
  caught in exactly seeds 0, 2 and 3 and missed in seeds 1 and 4. Practically all of them (93,038) are on the pair
  (forward 1024, backward 0): nmap's probe answered by a closed port's RST (S1).
- **The probes alone:** (1024, 0) is 147,996 rows, 64% of raw portscan.

| seed | probes' median p | threshold p | probes caught | portscan recall |
|---|---|---|---|---|
| 0 | 0.057 | 0.022 | 77.3% | 0.849 |
| 1 | **0.005** | 0.021 | **0.8%** | 0.358 |
| 2 | 0.044 | 0.023 | 76.6% | 0.848 |
| 3 | 0.060 | 0.024 | 92.7% | 0.948 |
| 4 | **0.009** | 0.021 | **0.5%** | 0.358 |

- **The training samples are practically the same in every seed:**
  - the same rows per family;
  - backward real zeros: about 2,350 brute_force, about 870 dos and about 2,170 benign;
  - forward 1024 on only 1 to 3 benign rows and on no attack row.
- **So the probes' forward value is never seen as attack in training.** Their score comes from how each tree's
  splits on the window columns happen to route an unseen 1024 next to a backward zero. In some forests that
  region is attack-like (brute_force's RST zeros); in others it is not.
- **That is why dropping the window removes the spread:** without it the probes are never caught (recall
  about 0.36 in every seed). The 0.36 that stays is caught by other features in every seed (pattern 11111:
  81,004 rows).

### 2.3 Answer to the open item
Performance changes across seeds because, for these two held-out families, recall at 1% FPR rests on a few
tree votes, not on a margin:
- **bot:** one block of near-identical scores sits within a tree or two of a threshold at about 3 trees in 100.
- **portscan:** 64% of its rows carry a value no training attack had. Whether they are caught depends on how
  the forest's random splits extrapolate to it.

The window treatments move these blocks by a vote or two, or remove the extrapolation, and so they show up as
large changes in the mean and the spread. They are not the cause.

### 2.4 What follows (descriptive, for the owner)
- **Reporting:**
  - For held-out families, a five-seed mean hides a two-state outcome. Report the per-seed values and oracle
    recall beside the mean.
  - The guardrail's ablation inherits this: a "window-dependent" verdict on bot or portscan carries the cliff.
- **Unaddressed here:** more trees (finer votes), more seeds, or a threshold rule with a margin would change
  these numbers. Any of them is a new configuration, not a fix to a frozen one, and needs its own protocol.
- **Limits:**
  - Two families, one capture.
  - The routing of 1024 is inferred from the scores and the training composition. The trees' paths were not
    inspected.

### 2.5 Output hashes (sha256)
```
f653c5d01bcdf60b5981ab4e264791db9c6f0c3a3d94a7ef3fb2cabf6ffb31b5  seed_instability_p2/attack_scores.csv
ea344841cc64bfa69ea48e0cc4eb9eb6671c4d295dfc19d342cab1bc960568b8  seed_instability_p2/reproduction.csv
89650390409b9124e03e593c85876fe72cdb8532a0f65c4d590149ba8e0eab24  seed_instability_p2/thresholds.csv
4e45b966d50ff1fe7492de24bb513fcea5c3452070eeb83a5e424f130b2e84d8  seed_instability_p2/train_profile.csv
d47af3df8bee79f2d486dc061d954489ae40a35c6c270ef60ec3c3dd963e909f  seed_instability_p2/compute_ledger.csv
e6ab92914a72dbcbcf51be2f5906fb8f9cdb71753332cc7c78dd1ebf08b1659f  seed_instability_p2/summary.json
33ac200624c1b02d41d9e83fd0d05314314caad74f41514d8a76b430a40cbf92  seed_instability_p2_analysis/bot_mass.csv
d3d0ef258a63e24b6661ff4fe8409a8fb1bf7db1c20913c09b12edadb05f9d1a  seed_instability_p2_analysis/portscan_patterns.csv
d0596e61622dfc1c839a4693ac5177a486fd338f950cd05d10c5dc6d8c1cef21  seed_instability_p2_analysis/portscan_patterns_by_pair.csv
650367b9fe3005887083bc44f5dbdca3dd4d04effa2641f6555fe76ddb609725  seed_instability_p2_analysis/portscan_probes.csv
23e54e299e842e114af144ddcbb7164959bc25ab5da93ffaad6d5cbca1f66b54  seed_instability_p2_analysis/portscan_train_profile.csv
915b2e3f9d917cef974eb23ed6f3e9ec6d5ff882a28888263d523526f146b3b1  seed_instability_p2_analysis/summary.json
```

## 3. Review and owner decisions (2026-12-21)
### 3.1 Verification
- **Every number** in the tables of sections 1.2 and 2.1, and the probe and pattern figures of 2.2, was recomputed
  from `results/seed_instability_p1/` and `results/seed_instability_p2_analysis/`: no mismatch.
- **Deduplication wording (section 1.1) confirmed:**
  - Bot has 147 deduplicated test attack rows in every seed, against 736 raw attack rows, the same in every seed.
  - The stored row hash takes 5 different values over the 5 seeds, which only the deduplicated part can cause.
- **Two sentences corrected at review**, both overstating slightly:
  - The realized FPR range is 0.009 to 0.014 across seeds and families (0.009 to 0.013 for bot), and 0.005 to
    0.021 with the neutralization variants. It had read 0.009 to 0.013.
  - Bot's recall at 0.1% target FPR is 0 except in `values_recoded`, at most 0.010. It had read "0 in every
    variant".

### 3.2 Decisions
1. **The explanation is accepted as plausible,** for these two families on this capture only. It is not a general
   claim about held-out recall, Random Forests or other datasets.
2. **Per-seed reporting is adopted:**
   - For held-out families, results are reported per seed, with recall at the oracle threshold beside the mean,
     not as a mean alone.
   - This applies to future reports, including the guardrail's ablation. The approved S2 notes keep their
     tables, and their per-seed values are in `results/shortcut_s2/results.csv`.
3. **Deferred:** more trees, more seeds, or a different threshold design are changes to the detector's
   configuration. Each needs a separately registered experiment. None is made here, and Config A and Config B stay
   frozen.
