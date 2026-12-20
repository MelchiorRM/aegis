"""Seed instability, part 2 analysis: reads results/seed_instability_p2 (the refits' scores); fits nothing.

- bot: each fold's bot score distribution as forest probability, against the validation and oracle thresholds.
- portscan: which raw rows are caught in which seeds (reference), by window pair; the (1024, 0) probes' scores.
- training samples: rows per family, backward real zeros and forward 1024, for the portscan folds.

Usage: .venv/bin/python -I analysis/seed_instability/p2_analysis.py IN_DIR OUT_DIR
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

src, out = Path(sys.argv[1]), Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
scores = pd.read_csv(src / "attack_scores.csv")
prob = lambda s: 1 / (1 + np.exp(-s))  # The runner's score is the forest probability's log-odds.

# bot: where its mass lies relative to the threshold.
rows = []
for (seed, variant), g in scores[scores.family == "bot"].groupby(["seed", "variant"]):
    p, w = prob(g.score.to_numpy()), g["count"].to_numpy()
    rows.append({"seed": seed, "variant": variant, "p_threshold": prob(g.threshold.iloc[0]),
                 "p_oracle": prob(g.oracle_threshold.iloc[0]), "distinct_scores": int(g.score.round(9).nunique()),
                 "entries": len(g), **{f"p_q{q}": float(np.quantile(np.repeat(p, w), q)) for q in (0.05, 0.25, 0.5, 0.75, 0.95)},
                 "recall": float(w[g.score > g.threshold].sum() / w.sum()),
                 "recall_oracle": float(w[g.score > g.oracle_threshold].sum() / w.sum())})
pd.DataFrame(rows).to_csv(out / "bot_mass.csv", index=False)

# portscan: catch pattern over seeds 0..4 (reference), weighted by repeat count.
ps = scores[(scores.family == "portscan") & (scores.variant == "reference")].copy()
ps["caught"] = ps.score > ps.threshold
wide = ps.pivot_table(index=["entry", "win_fwd", "win_bwd", "count"], columns="seed", values="caught").reset_index()
seeds = sorted(ps.seed.unique())
wide["pattern"] = wide[seeds].astype(int).astype(str).agg("".join, axis=1)
total = int(wide["count"].sum())
patterns = wide.groupby("pattern").agg(rows=("count", "sum"), entries=("entry", "size")).reset_index()
patterns["share"] = patterns.rows / total
patterns.sort_values("rows", ascending=False).to_csv(out / "portscan_patterns.csv", index=False)
by_pair = wide.groupby(["pattern", "win_fwd", "win_bwd"])["count"].sum().rename("rows").reset_index()
by_pair.sort_values("rows", ascending=False).to_csv(out / "portscan_patterns_by_pair.csv", index=False)
probes = []
for seed, g in ps[(ps.win_fwd == 1024) & (ps.win_bwd == 0)].groupby("seed"):
    w = g["count"].to_numpy()
    probes.append({"seed": seed, "p_threshold": prob(g.threshold.iloc[0]), "rows": int(w.sum()),
                   "median_p": float(np.quantile(np.repeat(prob(g.score.to_numpy()), w), 0.5)),
                   "share_caught": float(w[g.score > g.threshold].sum() / w.sum())})
pd.DataFrame(probes).to_csv(out / "portscan_probes.csv", index=False)

train = pd.read_csv(src / "train_profile.csv")
train[train.held_out == "portscan"].to_csv(out / "portscan_train_profile.csv", index=False)
summary = json.loads((src / "summary.json").read_text())
summary.update({"portscan_raw_rows": total, "portscan_entries": int(len(wide))})
(out / "summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
print(json.dumps(summary, indent=1))
