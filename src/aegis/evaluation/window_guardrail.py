"""The TCP window guardrail: acceptance criterion 5 of docs/shortcut-investigation-plan.md.

Implements the rules of docs/decisions/tcp-window-columns.md (approved 2026-12-20):
- **Rule 2, the ablation:** every standard evaluation on a dataset with window columns also reports the
  window-dropped ablation per held-out family, with S2's statistics. ``run`` measures it; ``require_window_ablation``
  refuses any results folder without a complete one.
- **Rule 3, no imputation:** a window 0 or -1 reaches the model as recorded. It is never turned into a missing
  value or replaced by an imputed one, in training or in scoring. ``check_no_window_imputation``,
  ``check_model_input`` and ``check_treatment`` refuse it; ``run`` checks before any fit.
- **Rule 5, encodings:** a model trained on one extractor's encoding is not scored on another's without an explicit
  mapping. ``check_same_encoding`` refuses it; ``map_encoding`` is that mapping (S1's zero causes).

The measurement reuses S2's runner, folds and statistics unchanged (``aegis.shortcut_s2``), with two variants:
``reference`` and ``no_window``. S2's ``no_window`` reproduced Config B's ``no_tcp_window`` audit exactly.
Nothing frozen is modified: Config A, Config B and S2 keep their identities.

    python -m aegis.evaluation.window_guardrail --out results/window_guardrail
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import numpy as np
import pandas as pd

from aegis.config import BaselineConfig, load_config
from aegis.data.dataset import Dataset, remove_duplicates
from aegis.data.loaders import load_dataset
from aegis.data.splits import eligible_families
from aegis.experiments.artifacts import CICIDS_IMPROVED_WINDOW, CICIDS_WINDOW, Treatment, build_raw_rows
from aegis.experiments.baseline import FoldStore
from aegis.shortcut_s2 import analysis, variants
from aegis.shortcut_s2.experiment import Ledger, Prepared, Runner

REFERENCE, ABLATION = "reference", "no_window"
VARIANTS = (REFERENCE, ABLATION)
# The initial-window columns of the decision record: improved CICIDS2017, and the original release's names, which
# CICFlowMeter-V3 (CIC-DDoS2019) shares. UNSW-NB15's swin/dwin hold only 0 or 255 (S3) and are not covered.
WINDOW_COLUMNS = (*CICIDS_IMPROVED_WINDOW, *CICIDS_WINDOW)
WINDOW_DATASETS = ("cicids2017_improved", "cicids2017")
# The values that mean "no window" or "window 0" in some extractor: 0 (all), -1 (original release, CICFlowMeter-V3).
PROTECTED = (0.0, -1.0)
SHORTCUT_MIN_DROP = 0.10  # S2's rule, kept for continuity.
RESULT_FILE, SUMMARY_FILE = "window_ablation.csv", "window_guardrail.json"


@dataclass(frozen=True)
class WindowSpec:
    """The columns ``map_encoding`` needs for one extractor's output."""
    fwd: str
    bwd: str
    pkt_fwd: str
    pkt_bwd: str
    protocol: str = "Protocol"


# CICFlowMeter-V3 (CIC-DDoS2019) uses the original release's names, and has Protocol; the original release does not.
SPECS = {
    "cicids2017_improved": WindowSpec("FWD Init Win Bytes", "Bwd Init Win Bytes", "Total Fwd Packet", "Total Bwd packets"),
    "cicflowmeter_v3": WindowSpec("Init_Win_bytes_forward", "Init_Win_bytes_backward", "Total Fwd Packets",
                                  "Total Backward Packets"),
}
TCP = 6
CAUSES = ("not_tcp", "unobserved", "real_zero")


class GuardrailError(ValueError):
    """A window rule of docs/decisions/tcp-window-columns.md would be broken."""


def window_columns(columns) -> list[str]:
    return [c for c in columns if c in WINDOW_COLUMNS]


# ----- rule 3: no imputation -----
def check_no_window_imputation(original: pd.DataFrame, transformed: pd.DataFrame) -> None:
    """``transformed`` (what a model sees) keeps every window value of ``original``. Dropping a column is allowed."""
    for column in window_columns(original.columns):
        if column not in transformed.columns:
            continue
        if not transformed.index.equals(original.index):
            raise GuardrailError("the transformed rows are not the original rows; the window check needs them aligned")
        before = original[column].to_numpy(dtype="float64")
        after = transformed[column].to_numpy(dtype="float64")
        protected = np.isin(before, PROTECTED)
        changed = protected & ~(after == before)  # NaN != anything, so a value turned missing counts as changed
        if changed.any():
            raise GuardrailError(f"{column}: {int(changed.sum())} window values of 0 or -1 were changed or made "
                                 "missing (rule 3: no imputation of window zeros)")
        made_missing = np.isnan(after) & ~np.isnan(before)
        if made_missing.any():
            raise GuardrailError(f"{column}: {int(made_missing.sum())} window values were made missing; the model's "
                                 "preprocessing would impute them (rule 3)")


def check_model_input(frame: pd.DataFrame) -> None:
    """The forest's preprocessing fills missing values with the training median, so no window value may be missing."""
    for column in window_columns(frame.columns):
        missing = int(frame[column].isna().sum())
        if missing:
            raise GuardrailError(f"{column} has {missing} missing values; they would be median-imputed (rule 3)")


def check_treatment(treatment: Treatment) -> None:
    """Refuse an artifact-audit treatment that neutralizes a window column (its marker becomes the median)."""
    hit = sorted(set(treatment.neutralize) & set(WINDOW_COLUMNS))
    if hit:
        raise GuardrailError(f"treatment {treatment.name!r} neutralizes window columns {hit} (rule 3)")


# ----- rule 5: encodings -----
def encoding(frame: pd.DataFrame) -> str:
    """How this frame writes a missing window: 'minus_one' (-1 occurs), 'zero' (no -1), or 'none' (no window column)."""
    columns = window_columns(frame.columns)
    if not columns:
        return "none"
    return "minus_one" if any((frame[c] == -1).any() for c in columns) else "zero"


def check_same_encoding(train: pd.DataFrame, scored: pd.DataFrame, mapped: bool = False) -> None:
    """Refuse scoring on another extractor's encoding unless both sides went through ``map_encoding``."""
    a, b = encoding(train), encoding(scored)
    if a != b and not mapped:
        raise GuardrailError(f"training data encodes missing windows as {a!r}, scored data as {b!r}; map both with "
                             "map_encoding first (rule 5)")
    if set(window_columns(train.columns)) != set(window_columns(scored.columns)):
        raise GuardrailError("training and scored data name different window columns; map them first (rule 5)")


def map_encoding(frame: pd.DataFrame, spec: WindowSpec) -> pd.DataFrame:
    """S1's zero causes as an explicit mapping, the same for both encodings.

    Returns ``win_fwd`` and ``win_bwd`` (positive values kept, every non-positive value 0) and one indicator per
    direction and cause (not_tcp, unobserved, real_zero). Without ``Protocol`` the mapping cannot be complete, and
    it is refused rather than guessed.
    """
    needed = [spec.fwd, spec.bwd, spec.pkt_fwd, spec.pkt_bwd, spec.protocol]
    missing = [c for c in needed if c not in frame.columns]
    if missing:
        raise GuardrailError(f"map_encoding needs {missing}; without them the zero causes cannot be told apart")
    tcp = frame[spec.protocol].to_numpy() == TCP
    out = {}
    for direction, window, packets in (("fwd", spec.fwd, spec.pkt_fwd), ("bwd", spec.bwd, spec.pkt_bwd)):
        w = frame[window].to_numpy(dtype="float64")
        seen = frame[packets].to_numpy(dtype="float64") > 0
        absent = w <= 0
        if np.isnan(w).any():
            raise GuardrailError(f"{window} has missing values; map_encoding does not impute (rule 3)")
        out[f"win_{direction}"] = np.where(absent, 0.0, w).astype("float32")
        out[f"win_{direction}_not_tcp"] = (absent & ~tcp).astype("float32")
        out[f"win_{direction}_unobserved"] = (absent & tcp & ~seen).astype("float32")
        out[f"win_{direction}_real_zero"] = (absent & tcp & seen).astype("float32")
    return pd.DataFrame(out, index=frame.index)


# ----- rule 2: the ablation in the standard evaluation -----
def prepare(config: BaselineConfig, raw: Dataset | None = None) -> Prepared:
    """Config A's loading and cleaning, with the eligible families found, not fixed in advance."""
    if raw is None:
        with_window = [d for d in config.datasets if d.kind in WINDOW_DATASETS]
        if len(with_window) != 1:
            raise ValueError("the guardrail runs on one dataset with window columns; list exactly one")
        raw = load_dataset(with_window[0])
    if not window_columns(raw.X.columns):
        raise GuardrailError(f"{raw.name} has no window columns; the ablation does not apply")
    raw_rows = build_raw_rows(raw)
    clean, stats = remove_duplicates(raw)
    families = eligible_families(clean.family, config.min_family_count)
    flows = pd.util.hash_pandas_object(clean.X, index=False).to_numpy()
    return Prepared(clean, raw_rows, flows, list(families), stats)


def precheck(prep: Prepared) -> dict:
    """Rule 3 and rule 5 on the exact frames the runner gives the model, before any fit."""
    checked = []
    for frame_name, frame in (("cleaned", prep.ds.X), ("raw_rows", prep.raw_rows.X)):
        check_model_input(frame)
        for variant in VARIANTS:
            for role in ("train", "eval"):
                try:
                    transformed = variants.apply(frame, variant, role)
                except KeyError as missing:
                    raise GuardrailError(f"the ablation cannot drop this dataset's window columns ({missing}); it "
                                         "left them in place. S2's runner drops the improved release's names only")
                if variant == ABLATION and window_columns(transformed.columns):
                    raise GuardrailError(f"the ablation left {window_columns(transformed.columns)} in place; S2's "
                                         "runner drops the improved release's names only")
                check_no_window_imputation(frame, transformed)
                check_model_input(transformed)
                if variant == REFERENCE:
                    check_same_encoding(variants.apply(frame, variant, "train"), transformed)
                del transformed
                checked.append(f"{frame_name}:{variant}:{role}")
    return {"checked": checked, "encoding": encoding(prep.ds.X), "window_columns": window_columns(prep.ds.X.columns)}


def ablation_table(results: pd.DataFrame, samples: int, primary_fpr: float) -> pd.DataFrame:
    """``no_window`` minus ``reference`` per family, target FPR and view, with S2's statistics and shortcut rule."""
    table = pd.DataFrame(analysis._pair(results, ABLATION, REFERENCE, samples))
    primary = (table["view"] == "raw") & np.isclose(table["target_fpr"], primary_fpr)
    table["rule_applies"] = primary
    table["rule_testable"] = table["second_mean"] >= SHORTCUT_MIN_DROP
    table["window_dependent"] = (primary & table["rule_testable"] & (-table["mean_diff"] >= SHORTCUT_MIN_DROP)
                                 & (-table["ci_high"] > 0))
    return table


def run(config: BaselineConfig, out: Path, raw: Dataset | None = None, log: Callable[[str], None] = print) -> dict:
    """The window ablation for every eligible held-out family and seed of ``config``."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    prep = prepare(config, raw)
    checks = precheck(prep)  # Before any fit: a broken rule stops here.
    ledger = Ledger(out / "compute_ledger.csv", float("inf"))
    runner = Runner(prep, config, out, ledger, log)
    runner.stage = "guardrail"
    store = FoldStore(out / "folds")
    for seed in config.seeds:
        runner.run_seed(seed, VARIANTS, store)
    results = store.load_all()
    results.to_csv(out / "results.csv", index=False)
    table = ablation_table(results, config.bootstrap_samples, config.target_fprs[0])
    table.to_csv(out / RESULT_FILE, index=False)
    summary = {
        "dataset": prep.ds.name, "families": prep.families, "seeds": list(config.seeds),
        "primary_target_fpr": config.target_fprs[0], **checks,
        "window_dependent": table[table["window_dependent"]][["family", "mean_diff", "ci_low", "ci_high"]]
        .to_dict("records"),
        "decision_record": "docs/decisions/tcp-window-columns.md",
    }
    (out / SUMMARY_FILE).write_text(json.dumps(summary, indent=1, default=str), encoding="utf-8")
    return summary


def require_window_ablation(folder: Path, families, seeds) -> pd.DataFrame:
    """Refuse to report results from ``folder`` unless its ablation covers every family and seed (rule 2)."""
    folder = Path(folder)
    path, summary_path = folder / RESULT_FILE, folder / SUMMARY_FILE
    if not path.exists() or not summary_path.exists():
        raise GuardrailError(f"{folder} has no window ablation; run aegis.evaluation.window_guardrail (rule 2)")
    table = pd.read_csv(path)
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    missing_families = sorted(set(families) - set(table["family"]))
    missing_seeds = sorted(set(seeds) - set(summary["seeds"]))
    if missing_families or missing_seeds:
        raise GuardrailError(f"the window ablation in {folder} lacks families {missing_families} and seeds "
                             f"{missing_seeds} (rule 2)")
    return table


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", default="configs/baseline.yaml")
    parser.add_argument("--out", default="results/window_guardrail")
    args = parser.parse_args()
    summary = run(load_config(args.config), Path(args.out))
    print(json.dumps(summary, indent=1, default=str))


if __name__ == "__main__":
    main()
