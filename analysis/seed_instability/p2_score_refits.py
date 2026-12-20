"""Seed instability, part 2: diagnostic refits of 25 S2 folds that keep the scores (authorized by the owner,
2026-12-20). Exploratory: no detector claim, no frozen code changed.

Each fold is rebuilt with S2's runner exactly as S2 built it (same partition, fold, variant features, forest seed),
and its stored S2 row is compared before anything is kept: threshold, recall, oracle recall and AUC must be equal.
S2's determinism check showed refits reproduce exactly; a mismatch is recorded and reported, not corrected.

Kept per fold:
- every raw attack entry of the held-out family: score, repeat count, window pair (``attack_scores.csv``);
- the validation and test benign score quantiles around the 1% threshold (``thresholds.csv``);
- the training sample's composition: rows per family, and rows with a backward real zero (TCP, backward packets,
  backward window 0) or a forward window of 1024 (``train_profile.csv``).

Usage: .venv/bin/python -I analysis/seed_instability/p2_score_refits.py OUT_DIR
"""
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

from aegis.config import load_config
from aegis.data.dataset import BENIGN
from aegis.data.splits import holdout_fold, make_partition
from aegis.evaluation.metrics import threshold_at_fpr
from aegis.frozen import verify_config_a
from aegis.shortcut_s2 import protocol, variants
from aegis.shortcut_s2.experiment import Ledger, Runner, prepare

PLAN = {"bot": ("reference", "no_window", "values_only"), "portscan": ("reference", "no_window")}
SEEDS = (0, 1, 2, 3, 4)
STOP_AT_CPU_HOURS = 3.0  # About 1.3 expected; a stop, not a budget.
COMPARED = ("threshold", "raw_recall", "raw_recall_at_oracle_fpr", "auc", "recall", "raw_fpr")
QUANTILES = (0.98, 0.985, 0.99, 0.9925, 0.995, 0.9975, 0.999)
FWD, BWD = protocol.WINDOW["fwd"], protocol.WINDOW["bwd"]
PF, PB = protocol.PACKETS["fwd"], protocol.PACKETS["bwd"]

out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
config = load_config("configs/baseline.yaml")
verify_config_a(config)
stored = pd.read_csv("results/shortcut_s2/results.csv").set_index(["seed", "variant", "family", "target_fpr"])

cpu, wall = time.process_time(), time.perf_counter()
prep = prepare(config)  # Config A's loading and cleaning, S2's checks against S1's zero counts.
ledger = Ledger(out / "compute_ledger.csv", STOP_AT_CPU_HOURS)
ledger.record("p2", "load, clean and check the dataset", time.process_time() - cpu, time.perf_counter() - wall)
runner = Runner(prep, config, out, ledger, log=print)
runner.stage = "p2"
ds, raw = prep.ds, prep.raw_rows
labels = ds.family.astype(str)
raw_family = raw.family.astype(str)

checks, scores, thresholds, profiles = [], [], [], []
for seed in SEEDS:
    partition = make_partition(ds.family, seed, config.val_fraction, config.test_fraction)
    for family, chosen in PLAN.items():
        fold = holdout_fold(partition, ds.family, family, config.max_train_per_family, seed)
        train = ds.X.iloc[fold.train]
        tcp = train[protocol.PROTOCOL_COLUMN].to_numpy() == protocol.TCP
        bwd_real_zero = tcp & (train[PB].to_numpy() > 0) & (train[BWD].to_numpy() == 0)
        fwd_1024 = train[FWD].to_numpy() == 1024
        for fam, n in pd.Series(labels[fold.train]).value_counts().items():
            in_fam = labels[fold.train] == fam
            profiles.append({"seed": seed, "held_out": family, "train_family": fam, "rows": int(n),
                             "bwd_real_zero": int((bwd_real_zero & in_fam).sum()),
                             "fwd_1024": int((fwd_1024 & in_fam).sum())})
        for variant in chosen:
            ledger.check()
            cpu, wall = time.process_time(), time.perf_counter()
            model = runner.fit(variant, fold, seed)
            rows = runner.evaluate(variant, fold, seed, model, time.perf_counter() - wall)
            for row in rows:
                ref = stored.loc[(seed, variant, family, row["target_fpr"])]
                diffs = {c: (row[c], float(ref[c])) for c in COMPARED
                         if not (row[c] == ref[c] or (np.isnan(row[c]) and np.isnan(ref[c])))}
                checks.append({"seed": seed, "variant": variant, "family": family, "target_fpr": row["target_fpr"],
                               "reproduced": not diffs, "differences": json.dumps(diffs)})
            # Scores of every raw attack entry, and benign quantiles, exactly as the runner scores them.
            attack = raw_family == family
            y = (labels[fold.test] != BENIGN)
            test_benign = prep.flows[fold.test[~y]]
            benign = (raw_family == BENIGN) & (raw.conflicting | np.isin(raw.flow, test_benign))
            a_scores = model.scores(variants.apply(raw.X[attack], variant, "eval"))
            b_scores = model.scores(variants.apply(raw.X[benign], variant, "eval"))
            b_weighted = np.repeat(b_scores, raw.count[benign])
            t_val, t_oracle = threshold_at_fpr(model.val_benign_scores, 0.01), threshold_at_fpr(b_weighted, 0.01)
            scores.append(pd.DataFrame({
                "seed": seed, "variant": variant, "family": family, "entry": np.flatnonzero(attack),
                "count": raw.count[attack], "score": a_scores,
                "win_fwd": raw.X.loc[attack, FWD].to_numpy(), "win_bwd": raw.X.loc[attack, BWD].to_numpy(),
                "threshold": t_val, "oracle_threshold": t_oracle,
            }))
            thresholds.append({"seed": seed, "variant": variant, "family": family, "threshold": t_val,
                               "oracle_threshold": t_oracle,
                               **{f"val_q{q}": float(np.quantile(model.val_benign_scores, q)) for q in QUANTILES},
                               **{f"test_q{q}": float(np.quantile(b_weighted, q)) for q in QUANTILES}})
            ledger.record("p2", f"seed{seed}:{variant}:{family}", time.process_time() - cpu,
                          time.perf_counter() - wall)
            print(f"seed {seed} {family} {variant}: reproduced {all(c['reproduced'] for c in checks[-2:])}, "
                  f"{ledger.total_hours():.2f} CPU-h", flush=True)
            del model

pd.DataFrame(checks).to_csv(out / "reproduction.csv", index=False)
pd.concat(scores, ignore_index=True).to_csv(out / "attack_scores.csv", index=False)
pd.DataFrame(thresholds).to_csv(out / "thresholds.csv", index=False)
pd.DataFrame(profiles).to_csv(out / "train_profile.csv", index=False)
summary = {"folds": len(thresholds), "all_reproduced": bool(all(c["reproduced"] for c in checks)),
           "cpu_hours": ledger.total_hours()}
(out / "summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
print(json.dumps(summary, indent=1))
