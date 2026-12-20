"""Seed instability, part 1: descriptive pass over S2's stored folds. Fits no model; reads results/shortcut_s2.

Separates two explanations of a large spread across seeds, per family and variant, at the primary 1% target FPR:
- threshold: AUC and recall at the oracle threshold (set on the test benign rows) are stable, while recall at the
  validation threshold swings. Then the attack scores sit near the threshold, and its position decides recall.
- ranking: oracle recall and AUC swing as much as recall. Then the model's ordering of attack against benign rows
  changes from seed to seed.

Which rows change across seeds: the raw view (primary) scores every raw row of the held-out family, the same rows in
each seed. The deduplicated view scores the family's rows in that seed's test partition (about 20%), which differ.
The training sample, the forest seed and the validation benign rows (the threshold) change in every seed.

Usage: .venv/bin/python -I analysis/seed_instability/p1_descriptive.py OUT_DIR
"""
import json
import sys
from pathlib import Path

import pandas as pd

PRIMARY = 0.01
out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
results = pd.read_csv("results/shortcut_s2/results.csv")
r = results[results["target_fpr"] == PRIMARY].copy()
r["oracle_gap"] = (r["raw_recall"] - r["raw_recall_at_oracle_fpr"]).abs()

# Raw attack rows: the same count in every seed (the raw view takes all of the family's raw rows). The stored hash
# also covers the deduplicated test rows, which differ by seed, so it is not used for this check.
same_raw = r.groupby(["family", "variant"])["raw_attack_rows"].nunique().eq(1).all()
dedup_rows_vary = bool(r.groupby(["family", "variant"])["attack_rows_hash"].nunique().gt(1).any())

spread = r.groupby(["family", "variant"]).agg(
    mean_recall=("raw_recall", "mean"), sd_recall=("raw_recall", "std"),
    sd_oracle_recall=("raw_recall_at_oracle_fpr", "std"), mean_auc=("auc", "mean"), sd_auc=("auc", "std"),
    max_oracle_gap=("oracle_gap", "max"), sd_dedup_recall=("recall", "std"),
    realized_fpr_min=("raw_fpr", "min"), realized_fpr_max=("raw_fpr", "max"),
).reset_index()
spread.to_csv(out / "spread.csv", index=False)
per_seed = r[["family", "variant", "seed", "raw_recall", "raw_recall_at_oracle_fpr", "auc", "raw_fpr", "recall",
              "threshold"]]
per_seed.to_csv(out / "per_seed.csv", index=False)

# At 0.1% target FPR: whether the attack scores sit inside the benign tail between the 99th and 99.9th percentile.
tail = results[results["target_fpr"] == 0.001].groupby(["family", "variant"])["raw_recall"].agg(["mean", "max"])
tail.reset_index().to_csv(out / "recall_at_0.1pct.csv", index=False)
summary = {"same_raw_attack_rows_every_seed": bool(same_raw), "dedup_test_rows_vary_by_seed": dedup_rows_vary, "primary_target_fpr": PRIMARY,
           "folds": int(len(r))}
(out / "summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
print(json.dumps(summary, indent=1))
