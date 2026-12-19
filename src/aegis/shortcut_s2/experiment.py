"""S2 stages (pre-registration sections 5, 8 and 10), run one at a time.

    python -m aegis.shortcut_s2.experiment --stage calibration --out results/shortcut_s2
    python -m aegis.shortcut_s2.experiment --stage main --out results/shortcut_s2
    python -m aegis.shortcut_s2.experiment --stage rerun --out results/shortcut_s2
    python -m aegis.shortcut_s2.experiment --report --out results/shortcut_s2

Every stage refuses to start unless the frozen Config A identity matches and ``identity.authorization`` passes:
registered, identity addendum signed for the current identity, stage authorized by the owner.

- **calibration:** seed 0, V0, the four held-out folds, timed. Its folds count towards ``main``, which skips them.
- **main:** every seed, held-out family and variant. V6 re-scores V0's model of the same fold and fits nothing.
- **rerun:** V0 and V3 again for every seed into a separate store, compared exactly (section 8).
- **report:** the tables of section 6 and the replication check against Config B. Fits nothing.

Each fold follows Config A's artifact-audit fold (``artifacts._fold_rows``): Config A's training rows, Config A's
``RandomForestBaseline``, the threshold from validation-benign scores, and the raw-row views. The variant changes
only the features (``variants.apply``). A finished fold is kept, so an interrupted run continues where it stopped.
"""

from __future__ import annotations

import argparse
import csv
import gc
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from aegis.config import BaselineConfig, load_config
from aegis.data.dataset import BENIGN, Dataset, remove_duplicates
from aegis.data.loaders import load_dataset
from aegis.data.splits import Fold, eligible_families, holdout_fold, make_partition
from aegis.evaluation.metrics import evaluate_scores, threshold_at_fpr
from aegis.experiments.artifacts import RawRows, _rows_hash, build_raw_rows, evaluate_raw
from aegis.experiments.baseline import FoldStore
from aegis.models.baseline import RandomForestBaseline
from aegis.shortcut_s2 import analysis, protocol, variants


class StopRun(RuntimeError):
    """A stop rule or a failed check. The run stops, with no correction or retry."""


@dataclass
class Prepared:
    ds: Dataset
    raw_rows: RawRows
    flows: np.ndarray
    families: list[str]
    cleaning: dict


def prepare(config: BaselineConfig, raw: Dataset | None = None, families=protocol.HELD_OUT_FAMILIES,
            expected_zero_counts: dict | None = protocol.S1_ZERO_COUNTS) -> Prepared:
    """Load and clean the dataset as Config A does, check it against S1, and build the raw-row views."""
    if raw is None:
        chosen = [d for d in config.datasets if d.kind == protocol.DATASET]
        if len(chosen) != 1:
            raise ValueError(f"the configuration must list {protocol.DATASET} exactly once")
        raw = load_dataset(chosen[0])
    needed = [*protocol.WINDOW.values(), *protocol.PACKETS.values(), protocol.PROTOCOL_COLUMN]
    missing = [c for c in needed if c not in raw.X.columns]
    if missing:
        raise ValueError(f"{raw.name} lacks the columns {missing} that S2 needs")
    raw_rows = build_raw_rows(raw)
    clean, stats = remove_duplicates(raw)
    found = eligible_families(clean.family, config.min_family_count)
    if tuple(found) != tuple(families):
        raise ValueError(f"eligible families {found} are not the registered {list(families)}")
    if expected_zero_counts is not None:  # Section 8: before any fit.
        variants.check_zero_counts(clean, expected_zero_counts)
    return Prepared(clean, raw_rows, pd.util.hash_pandas_object(clean.X, index=False).to_numpy(), found, stats)


class Ledger:
    """CPU time per fold and per stage, in a CSV that survives interruptions, with the stop rule of section 10."""

    FIELDS = ("stage", "label", "cpu_seconds", "wall_seconds")

    def __init__(self, path: Path, stop_at_cpu_hours: float) -> None:
        self.path, self.stop_at = path, stop_at_cpu_hours
        if not path.exists():
            with path.open("w", newline="") as f:
                csv.writer(f).writerow(self.FIELDS)

    def total_hours(self) -> float:
        rows = pd.read_csv(self.path)
        return float(rows["cpu_seconds"].sum()) / 3600 if len(rows) else 0.0

    def check(self) -> None:
        if self.total_hours() >= self.stop_at:
            raise StopRun(f"compute stop: {self.total_hours():.2f} CPU-h used, stop at {self.stop_at} (section 10)")

    def record(self, stage: str, label: str, cpu: float, wall: float) -> None:
        with self.path.open("a", newline="") as f:
            csv.writer(f).writerow((stage, label, f"{cpu:.3f}", f"{wall:.3f}"))


class Rescored:
    """V6: the reference model, with the threshold set from validation benign rows under the eval-role features."""

    def __init__(self, model: RandomForestBaseline, val_benign: pd.DataFrame) -> None:
        self.model = model
        self.val_benign_scores = model.scores(val_benign)

    def scores(self, X: pd.DataFrame) -> np.ndarray:
        return self.model.scores(X)


class Runner:
    def __init__(self, prep: Prepared, config: BaselineConfig, out: Path, ledger: Ledger,
                 log: Callable[[str], None] = print) -> None:
        self.prep, self.config, self.out, self.ledger, self.log = prep, config, out, ledger, log
        out.mkdir(parents=True, exist_ok=True)
        self.folds = FoldStore(out / "folds")
        self.rerun_store = FoldStore(out / "rerun")
        self.stage = ""

    # ----- one fold -----
    def fit(self, variant: str, fold: Fold, seed: int) -> RandomForestBaseline:
        ds = self.prep.ds
        frame = variants.apply(ds.X.iloc[fold.train], variant, "train")
        categorical = [c for c in ds.categorical if c in frame.columns]
        numeric = [c for c in frame.columns if c not in categorical]
        return RandomForestBaseline(self.config.rf, seed).fit(
            frame, ds.y[fold.train], variants.apply(ds.X.iloc[self.val_benign(fold)], variant, "eval"),
            numeric, categorical)

    def val_benign(self, fold: Fold) -> np.ndarray:
        return fold.val[self.prep.ds.family[fold.val].astype(str) == BENIGN]

    def evaluate(self, variant: str, fold: Fold, seed: int, model, fit_seconds: float) -> list[dict]:
        ds, prep = self.prep.ds, self.prep
        labels = ds.family.astype(str)

        def features(X: pd.DataFrame) -> pd.DataFrame:
            return variants.apply(X, variant, "eval")

        scores = model.scores(features(ds.X.iloc[fold.test]))
        y = (labels[fold.test] != BENIGN).astype(np.int8)
        raw_family = prep.raw_rows.family.astype(str)
        attack = raw_family == fold.held_out
        test_benign = prep.flows[fold.test[y == 0]]
        benign = (raw_family == BENIGN) & (prep.raw_rows.conflicting | np.isin(prep.raw_rows.flow, test_benign))
        attack_scores = model.scores(features(prep.raw_rows.X[attack]))
        benign_scores = model.scores(features(prep.raw_rows.X[benign]))
        rows = []
        for target_fpr in self.config.target_fprs:
            threshold = threshold_at_fpr(model.val_benign_scores, target_fpr)
            rows.append({
                "dataset": ds.name, "seed": seed, "variant": variant, "family": fold.held_out,
                "target_fpr": target_fpr, "threshold": float(threshold), "train_rows": int(len(fold.train)),
                "n_features": int(features(ds.X.iloc[:1]).shape[1]), "n_attack": int(y.sum()),
                "n_benign": int((y == 0).sum()), "fit_seconds": fit_seconds, "auc": float(roc_auc_score(y, scores)),
                **evaluate_scores(y, scores, threshold, target_fpr, self.config.attack_prevalences),
                **evaluate_raw(model, prep.raw_rows, target_fpr, attack_scores, benign_scores, attack, benign),
                "attack_rows_hash": _rows_hash(fold.test[y == 1], np.flatnonzero(attack)),
                "benign_rows_hash": _rows_hash(fold.test[y == 0], np.flatnonzero(benign)),
            })
        return rows

    def run_fold(self, variant: str, fold: Fold, seed: int, store: FoldStore, reference=None):
        """Fit (or, for V6, re-score), evaluate and save one fold. Returns the model it used."""
        label = f"{variant}:{fold.name}"
        self.ledger.check()
        cpu, wall = time.process_time(), time.perf_counter()
        if variant in protocol.REUSES_REFERENCE_MODEL:
            if reference is None:
                raise StopRun(f"{variant} needs the reference model of {fold.name}, seed {seed}")
            val = variants.apply(self.prep.ds.X.iloc[self.val_benign(fold)], variant, "eval")
            model, fit_seconds = Rescored(reference, val), 0.0
        else:
            model = self.fit(variant, fold, seed)
            fit_seconds = time.perf_counter() - wall
        rows = self.evaluate(variant, fold, seed, model, fit_seconds)
        cpu_seconds = time.process_time() - cpu
        for row in rows:
            row["cpu_seconds"] = cpu_seconds
        store.save(self.prep.ds.name, seed, label, rows)
        self.ledger.record(self.stage, f"seed{seed}:{label}", cpu_seconds, time.perf_counter() - wall)
        self.log(f"{self.stage} seed {seed} {label}: {cpu_seconds / 60:.1f} CPU-min, "
                 f"{self.ledger.total_hours():.2f} CPU-h so far")
        gc.collect()
        return model

    def run_seed(self, seed: int, chosen: tuple[str, ...], store: FoldStore, families=None) -> None:
        ds, config = self.prep.ds, self.config
        partition = make_partition(ds.family, seed, config.val_fraction, config.test_fraction)
        for family in families or self.prep.families:
            fold = holdout_fold(partition, ds.family, family, config.max_train_per_family, seed)
            todo = [v for v in chosen if not store.done(ds.name, seed, f"{v}:{fold.name}")]
            reference = None
            if protocol.REFERENCE in todo or any(v in protocol.REUSES_REFERENCE_MODEL for v in todo):
                if protocol.REFERENCE in todo:
                    reference = self.run_fold(protocol.REFERENCE, fold, seed, store)
                else:  # V0's fold is saved, but V6 needs its model: refit it (deterministic), timed, not saved.
                    self.ledger.check()
                    cpu, wall = time.process_time(), time.perf_counter()
                    reference = self.fit(protocol.REFERENCE, fold, seed)
                    self.ledger.record(self.stage, f"seed{seed}:reference-refit-for-v6:{fold.name}",
                                       time.process_time() - cpu, time.perf_counter() - wall)
            for variant in todo:
                if variant == protocol.REFERENCE:
                    continue
                self.run_fold(variant, fold, seed, store, reference)
            del reference
            gc.collect()

    # ----- stages -----
    def run_stage(self, stage: str) -> dict:
        if stage not in protocol.STAGES:
            raise ValueError(f"unknown stage {stage!r}")
        earlier = protocol.STAGES[:protocol.STAGES.index(stage)]
        unfinished = [s for s in earlier if not (self.out / f"stage_{s}.done").exists()]
        if unfinished:
            raise StopRun(f"stage {stage} needs {unfinished} finished first")
        self.stage = stage
        seeds = list(self.config.seeds)
        if tuple(seeds) != protocol.FOLD_SEEDS and self.prep.ds.name == protocol.DATASET:
            raise StopRun(f"seeds {seeds} are not the registered {protocol.FOLD_SEEDS}")
        result: dict = {"stage": stage}
        if stage == "calibration":
            self.run_seed(seeds[0], (protocol.REFERENCE,), self.folds)
            rows = pd.read_csv(self.ledger.path)
            # The fits only: the stage's ledger rows also hold steps such as loading the data.
            fit_rows = (rows["stage"] == "calibration") & rows["label"].astype(str).str.startswith(
                f"seed{seeds[0]}:{protocol.REFERENCE}:")
            per_fit = rows[fit_rows]["cpu_seconds"].astype(float)
            # V0's seed-0 folds are saved here, so main refits them once more for V6 (not saved).
            n_fits = len(protocol.FITTED_VARIANTS) * len(self.prep.families) * len(seeds) + len(self.prep.families)
            n_rerun = len(protocol.RERUN_VARIANTS) * len(self.prep.families) * len(seeds)
            result.update(cpu_seconds_per_fit=float(per_fit.mean()) if len(per_fit) else float("nan"),
                          projected_cpu_hours=float(per_fit.mean()) * (n_fits + n_rerun) / 3600 if len(per_fit)
                          else float("nan"), fits_projected=n_fits + n_rerun)
        elif stage == "main":
            for seed in seeds:
                self.run_seed(seed, protocol.VARIANTS, self.folds)
        elif stage == "rerun":
            for seed in seeds:
                self.run_seed(seed, protocol.RERUN_VARIANTS, self.rerun_store)
            original = self.folds.load_all()
            original = original[original["variant"].isin(protocol.RERUN_VARIANTS)]
            report = analysis.compare_exact(original, self.rerun_store.load_all())
            (self.out / "determinism.json").write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
            result["determinism_passed"] = report["passed"]
            if not report["passed"]:
                raise StopRun(f"determinism check failed: {report['n_differences']} differing values "
                              "(determinism.json). Results are labelled not reproduced; the owner decides.")
        result["cpu_hours_total"] = self.ledger.total_hours()
        (self.out / f"stage_{stage}.done").write_text(json.dumps(result, indent=1), encoding="utf-8")
        return result

    def report(self, config_b_results: Path | None = None) -> dict:
        missing = [s for s in protocol.STAGES if not (self.out / f"stage_{s}.done").exists()]
        if missing:
            raise StopRun(f"stages {missing} have not finished; results are not final before the rerun")
        results = self.folds.load_all()
        results.to_csv(self.out / "results.csv", index=False)
        tables = analysis.report_tables(results, self.config.bootstrap_samples, self.config.target_fprs[0])
        for name, table in tables.items():
            if isinstance(table, pd.DataFrame):
                table.to_csv(self.out / f"{name}.csv", index=False)
        summary = {k: v for k, v in tables.items() if not isinstance(v, pd.DataFrame)}
        if config_b_results is not None and config_b_results.exists():
            summary["replication"] = analysis.replication(results, pd.read_csv(config_b_results))
        else:
            summary["replication"] = f"not run: {config_b_results} not found"
        summary["cpu_hours_total"] = self.ledger.total_hours()
        (self.out / "summary.json").write_text(json.dumps(summary, indent=1, default=str), encoding="utf-8")
        return summary


def guard(stage: str, config: BaselineConfig) -> dict:
    from aegis.frozen import verify_config_a
    from aegis.shortcut_s2.identity import authorization

    verify_config_a(config)
    return authorization(stage)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", default="configs/baseline.yaml")
    parser.add_argument("--out", default="results/shortcut_s2")
    parser.add_argument("--config-b-results", default="results/config_b/results.csv")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--stage", choices=protocol.STAGES)
    group.add_argument("--report", action="store_true")
    args = parser.parse_args()
    config = load_config(args.config)
    approvals = guard(args.stage or "report", config)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    ledger = Ledger(out / "compute_ledger.csv", approvals["stop_at_cpu_hours"])
    cpu, wall = time.process_time(), time.perf_counter()
    prepared = prepare(config)
    ledger.record(args.stage or "report", "load, clean and check the dataset", time.process_time() - cpu,
                  time.perf_counter() - wall)
    runner = Runner(prepared, config, out, ledger)
    try:
        result = runner.report(Path(args.config_b_results)) if args.report else runner.run_stage(args.stage)
        print(json.dumps(result, indent=1, default=str))
    except StopRun as stop:
        print(f"STOPPED: {stop}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
