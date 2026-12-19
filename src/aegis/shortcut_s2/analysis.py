"""S2 analysis (pre-registration sections 6 and 8). Fits nothing.

- ``contrasts``: every variant against the reference, and the secondary contrasts, per family, target FPR and view.
  ``mean_diff`` is always the first minus the second (variant minus reference), so a drop is negative.
- ``readings``: the readings of section 6.2, applied mechanically to the primary rows.
- ``compare_exact``: the determinism check (section 8), no tolerance.
- ``replication``: V1 and V4 against Config B's arm-A audit rows (section 8), reported, never corrected.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from aegis.evaluation.metrics import paired_comparison
from aegis.shortcut_s2 import protocol

KEYS = ["dataset", "seed", "variant", "family", "target_fpr"]
TIMING = ("fit_seconds", "cpu_seconds")
VIEWS = {"raw": "raw_recall", "overlap_excluded": "overlap_excluded_recall", "deduplicated": "recall"}
HASHES = ("attack_rows_hash", "benign_rows_hash")
LIMITATIONS = (
    "Single dataset (improved CICIDS2017); five seeds (smallest attainable Wilcoxon p 0.0625); a sensitivity "
    "analysis on one capture. A negative contrast shows a dependence, not that a feature is an artifact; origin "
    "rests on S1's labels, partly general knowledge. V5 and V6 were added after S1."
)


def classify(ci_low: float, ci_high: float) -> str:
    """Section 6.1: by the 95% interval of variant minus reference."""
    if np.isnan(ci_low) or np.isnan(ci_high):
        return "not_estimable"
    if ci_low > 0:
        return "positive"
    if ci_high < 0:
        return "negative"
    return "inconclusive"


def _pair(results: pd.DataFrame, first: str, second: str, samples: int) -> list[dict]:
    a = results[results["variant"] == first]
    b = results[results["variant"] == second]
    if a.empty or b.empty:
        raise ValueError(f"the contrast {first} - {second} needs both variants' rows")
    merged = a.merge(b, on=["dataset", "family", "target_fpr", "seed"], suffixes=("_first", "_second"))
    if len(merged) != len(a) or len(merged) != len(b):
        raise ValueError(f"{first} and {second} do not have the same seeds, families and targets")
    for column in HASHES:  # Every variant is evaluated on the same rows (section 3).
        if (merged[f"{column}_first"] != merged[f"{column}_second"]).any():
            raise ValueError(f"{first} and {second} were not evaluated on the same rows ({column})")
    rows = []
    for (dataset, family, target), group in merged.groupby(["dataset", "family", "target_fpr"], sort=True):
        group = group.sort_values("seed")
        for view, metric in VIEWS.items():
            x, y = group[f"{metric}_first"].to_numpy(), group[f"{metric}_second"].to_numpy()
            stats = paired_comparison(x, y, samples=samples)
            rows.append({
                "dataset": dataset, "family": family, "target_fpr": target, "view": view,
                "first": first, "second": second, "first_mean": float(np.nanmean(x)),
                "second_mean": float(np.nanmean(y)), **stats,
                "classification": classify(stats["ci_low"], stats["ci_high"]),
            })
    return rows


def contrasts(results: pd.DataFrame, samples: int, primary_fpr: float) -> pd.DataFrame:
    rows = []
    for variant in protocol.VARIANTS:
        if variant != protocol.REFERENCE:
            rows += [{**r, "role": "primary"} for r in _pair(results, variant, protocol.REFERENCE, samples)]
    for first, second in protocol.SECONDARY_CONTRASTS:
        rows += [{**r, "role": "secondary"} for r in _pair(results, first, second, samples)]
    table = pd.DataFrame(rows)
    primary = (table["role"] == "primary") & (table["view"] == "raw") & np.isclose(table["target_fpr"], primary_fpr)
    # Shortcut rule (6.1): drop = reference - variant = -mean_diff; its interval is (-ci_high, -ci_low).
    table["rule_applies"] = primary
    table["rule_testable"] = table["second_mean"] >= protocol.SHORTCUT_MIN_DROP
    table["window_dependent"] = (
        primary & table["rule_testable"] & (-table["mean_diff"] >= protocol.SHORTCUT_MIN_DROP)
        & (-table["ci_high"] > 0)
    )
    return table


def readings(table: pd.DataFrame, primary_fpr: float) -> pd.DataFrame:
    """Section 6.2, per family, from the raw view at the primary target FPR. Nothing is added afterwards."""
    rows = table[(table["view"] == "raw") & np.isclose(table["target_fpr"], primary_fpr)]
    out = []
    for family, group in rows.groupby("family", sort=True):
        cls = {(r["first"], r["second"]): r["classification"] for _, r in group.iterrows()}

        def c(first: str, second: str = protocol.REFERENCE) -> str:
            return cls[(first, second)]

        v1, v3, v4 = c("no_window"), c("cause_only"), c("values_only")
        v5, v6 = c("neutralize_train"), c("neutralize_eval")
        if v6 == "negative" and v5 == "inconclusive":
            mechanism = "through_threshold"
        elif v5 == "negative" and v6 == "inconclusive":
            mechanism = "through_training"
        elif v5 == "negative" and v6 == "negative":
            mechanism = "both"
        elif v5 == "inconclusive" and v6 == "inconclusive":
            mechanism = "neither"
        else:
            mechanism = "outside_readings"
        out.append({
            "family": family,
            "no_window": v1, "cause_only": v3, "values_only": v4,
            "values_recoded_minus_values_only": c("values_recoded", "values_only"),
            "neutralize_train": v5, "neutralize_eval": v6,
            "depends_on_zero_cause": v1 == "negative" and v3 != "negative",
            "depends_on_nonzero_values": v1 == "negative" and v3 == "negative" and v4 != "negative",
            "depends_on_both": v1 == "negative" and v3 == "negative" and v4 == "negative",
            "explicit_cause_helps": c("values_recoded", "values_only") == "positive",
            "neutralization_mechanism": mechanism,
        })
    return pd.DataFrame(out)


def compare_exact(original: pd.DataFrame, rerun: pd.DataFrame) -> dict:
    """Section 8: every column except timing must match exactly, NaN with NaN. No tolerance."""
    a = original.sort_values(KEYS).reset_index(drop=True)
    b = rerun.sort_values(KEYS).reset_index(drop=True)
    report = {"rows_original": int(len(a)), "rows_rerun": int(len(b)), "differences": []}
    if len(a) != len(b) or not a[KEYS].astype(str).equals(b[KEYS].astype(str)):
        return {**report, "passed": False, "n_differences": -1, "reason": "the rerun does not have the same rows"}
    columns = [c for c in a.columns if c not in TIMING]
    if set(columns) != {c for c in b.columns if c not in TIMING}:
        return {**report, "passed": False, "n_differences": -1, "reason": "the rerun does not have the same columns"}
    for column in columns:
        same = (a[column] == b[column]) | (a[column].isna() & b[column].isna())
        for i in np.flatnonzero(~same.to_numpy()):
            report["differences"].append({"column": column, **{k: a.loc[i, k] for k in KEYS},
                                          "original": a.loc[i, column], "rerun": b.loc[i, column]})
    report["n_differences"] = len(report["differences"])
    report["passed"] = report["n_differences"] == 0
    return report


REPLICATED_COLUMNS = ("raw_recall", "recall", "overlap_excluded_recall", "auc", "raw_fpr", *HASHES)


def replication(results: pd.DataFrame, config_b: pd.DataFrame) -> dict:
    """V1 and V4 against Config B's arm-A rows with the matching treatment, same seeds, families and targets."""
    report = {}
    for variant, treatment in protocol.REPLICATION.items():
        mine = results[results["variant"] == variant]
        theirs = config_b[(config_b["arm"] == "A") & (config_b["treatment"] == treatment)
                          & (config_b["fold"] == "holdout")]
        merged = mine.merge(theirs, on=["seed", "family", "target_fpr"], suffixes=("_s2", "_config_b"))
        differences = []
        for column in REPLICATED_COLUMNS:
            left, right = merged[f"{column}_s2"], merged[f"{column}_config_b"]
            same = (left == right) | (left.isna() & right.isna())
            for i in np.flatnonzero(~same.to_numpy()):
                row = merged.iloc[i]
                differences.append({"column": column, "seed": int(row["seed"]), "family": row["family"],
                                    "target_fpr": float(row["target_fpr"]), "s2": row[f"{column}_s2"],
                                    "config_b": row[f"{column}_config_b"]})
        report[variant] = {"config_b_treatment": treatment, "rows_s2": int(len(mine)),
                           "rows_matched": int(len(merged)), "n_differences": len(differences),
                           "exact": len(differences) == 0 and len(merged) == len(mine) > 0,
                           "differences": differences}
    return report


def report_tables(results: pd.DataFrame, samples: int, primary_fpr: float) -> dict:
    table = contrasts(results, samples, primary_fpr)
    primary = table[table["rule_applies"]]
    return {
        "contrasts": table,
        "readings": readings(table, primary_fpr),
        "thresholds": results[["seed", "variant", "family", "target_fpr", "threshold"]],
        "rule_comparisons": int(len(primary)),
        "window_dependent": primary.loc[primary["window_dependent"], ["first", "family", "mean_diff", "ci_low",
                                                                      "ci_high"]].to_dict("records"),
        "not_testable": primary.loc[~primary["rule_testable"], ["first", "family"]].to_dict("records"),
        "limitations": LIMITATIONS,
    }
