"""Shortcut investigation S2: variants, indicators, runner, analysis and the default-deny guard.

Synthetic data only. Config A's code is imported and never patched, except where a test counts calls
(monkeypatch is undone after each test). These tests show that the code implements the registered protocol
(docs/preregistration/shortcut_s2.md); they are not real-data results.
"""

import dataclasses
import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from aegis.config import BaselineConfig, DatasetConfig, RandomForestConfig
from aegis.data.dataset import Dataset
from aegis.experiments import artifacts
from aegis.models.baseline import RandomForestBaseline
from aegis.shortcut_s2 import analysis, identity, protocol, variants
from aegis.shortcut_s2.experiment import Ledger, Runner, StopRun, prepare

FWD, BWD = protocol.WINDOW["fwd"], protocol.WINDOW["bwd"]
PF, PB = protocol.PACKETS["fwd"], protocol.PACKETS["bwd"]
FAMILIES = ("bot", "brute_force", "dos", "portscan")


def synthetic(n_per_family: int = 150, n_benign: int = 1200, zeros: bool = True, seed: int = 0) -> Dataset:
    """Rows with the improved-release window columns. Families differ in window values and in other features."""
    rng = np.random.default_rng(seed)
    parts = []

    def block(family, n, fwd, bwd, proto=6, bwd_packets=None, shift=0.0):
        bwd_packets = rng.integers(1, 20, n) if bwd_packets is None else bwd_packets
        return pd.DataFrame({
            "Protocol": np.full(n, proto), FWD: fwd, BWD: bwd, PF: rng.integers(1, 30, n), PB: bwd_packets,
            "Flow Duration": rng.lognormal(3 + shift, 1, n), "Packet Length Mean": rng.normal(100 + 40 * shift, 20, n),
            "family": family,
        })

    n_udp = n_benign // 3
    win = rng.choice([8192, 29200, 65535], n_benign - n_udp)
    benign_bwd = rng.choice([0, 235, 237, 28960], n_benign - n_udp, p=[0.1, 0.3, 0.3, 0.3]) if zeros else \
        rng.choice([235, 237, 28960], n_benign - n_udp)
    parts.append(block("benign", n_benign - n_udp, win, benign_bwd))
    parts.append(block("benign", n_udp, 0 if zeros else 1, 0 if zeros else 1, proto=17))
    parts.append(block("bot", n_per_family, 8192, rng.choice([237, 1255], n_per_family), shift=0.5))
    parts.append(block("brute_force", n_per_family, 29200, rng.choice([0, 247], n_per_family) if zeros else 247,
                       shift=1.0))
    parts.append(block("dos", n_per_family, rng.choice([29200, 8192], n_per_family), 229, shift=1.5))
    parts.append(block("portscan", n_per_family, 1024, 0 if zeros else 3, bwd_packets=np.ones(n_per_family, int),
                       shift=2.0))
    frame = pd.concat(parts, ignore_index=True)
    frame[FWD] = frame[FWD].astype(float)
    frame[BWD] = frame[BWD].astype(float)
    family = frame.pop("family").to_numpy(dtype=object)
    return Dataset("synthetic_s2", frame, family)


def small_config(**changes) -> BaselineConfig:
    base = BaselineConfig(datasets=(DatasetConfig(kind="synthetic", name="synthetic_s2"),), seeds=(0, 1),
                          max_train_per_family=300, min_family_count=100, bootstrap_samples=500,
                          rf=RandomForestConfig(n_estimators=10, max_depth=6, min_samples_leaf=2, n_jobs=1))
    return dataclasses.replace(base, **changes)


def runner(tmp_path: Path, ds: Dataset | None = None, stop: float = 100.0, config=None) -> Runner:
    config = config or small_config()
    tmp_path.mkdir(parents=True, exist_ok=True)
    prep = prepare(config, raw=ds or synthetic(), expected_zero_counts=None)
    return Runner(prep, config, tmp_path, Ledger(tmp_path / "ledger.csv", stop), log=lambda _: None)


# ----- section 4: indicators -----
def test_indicators_classify_every_cause():
    frame = pd.DataFrame({
        "Protocol": [17, 6, 6, 6], FWD: [0, 0, 0, 512], BWD: [0, 0, 0, 0], PF: [1, 0, 3, 3], PB: [1, 0, 2, 0],
    })
    marks = variants.indicators(frame)
    assert list(marks["win_fwd_not_tcp"]) == [1, 0, 0, 0]
    assert list(marks["win_fwd_unobserved"]) == [0, 1, 0, 0]
    assert list(marks["win_fwd_real_zero"]) == [0, 0, 1, 0]
    assert list(marks["win_bwd_unobserved"]) == [0, 1, 0, 1]
    assert list(marks["win_bwd_real_zero"]) == [0, 0, 1, 0]
    assert marks.dtypes.unique().tolist() == [np.float32]


# ----- section 5: variants -----
def test_variants_change_only_the_window_columns():
    ds = synthetic()
    X = ds.X
    others = [c for c in X.columns if c not in (FWD, BWD)]
    for variant in protocol.VARIANTS:
        for role in variants.ROLES:
            out = variants.apply(X, variant, role)
            pd.testing.assert_frame_equal(out[others], X[others])
    assert list(variants.apply(X, "reference", "train").columns) == list(X.columns)
    assert FWD not in variants.apply(X, "no_window", "train")
    cause = variants.apply(X, "cause_only", "eval")
    assert FWD not in cause and BWD not in cause and "win_bwd_real_zero" in cause
    recoded = variants.apply(X, "values_recoded", "eval")
    assert recoded[BWD].isna().sum() == (X[BWD] == 0).sum() and "win_fwd_not_tcp" in recoded
    # Indicators come from the original values, before neutralizing.
    assert recoded["win_bwd_real_zero"].sum() == ((X.Protocol == 6) & (X[PB] > 0) & (X[BWD] == 0)).sum()


def test_train_and_eval_roles():
    X = synthetic().X
    zeros = int((X[BWD] == 0).sum())
    assert variants.apply(X, "neutralize_train", "train")[BWD].isna().sum() == zeros
    assert variants.apply(X, "neutralize_train", "eval")[BWD].isna().sum() == 0
    assert variants.apply(X, "neutralize_eval", "train")[BWD].isna().sum() == 0
    assert variants.apply(X, "neutralize_eval", "eval")[BWD].isna().sum() == zeros
    with pytest.raises(ValueError):
        variants.apply(X, "reference", "test")
    with pytest.raises(ValueError):
        variants.apply(X, "binned", "train")


def test_values_only_is_the_config_b_neutralize_treatment():
    """V4 must give the features artifacts.treat_frame gives for neutralize_missing_markers on this dataset."""
    X = synthetic().X
    treatment = artifacts.Treatment("neutralize_missing_markers", neutralize=(FWD, BWD), marker=0)
    expected = artifacts.treat_frame(X, treatment, pd.DataFrame(index=X.index))
    pd.testing.assert_frame_equal(variants.apply(X, "values_only", "train"), expected)
    expected_drop = artifacts.treat_frame(X, artifacts.Treatment("no_tcp_window", drop=(FWD, BWD)),
                                          pd.DataFrame(index=X.index))
    pd.testing.assert_frame_equal(variants.apply(X, "no_window", "train"), expected_drop)


# ----- section 8: the S1 count check -----
def test_zero_count_check():
    ds = synthetic()
    counts = variants.zero_counts(ds)
    variants.check_zero_counts(ds, counts)
    assert counts["portscan"]["bwd"] == (0, 0, 150)
    assert counts["benign"]["fwd"][0] == 400
    wrong = json.loads(json.dumps(counts))
    wrong["portscan"]["bwd"][2] = 149
    with pytest.raises(ValueError, match="do not reproduce"):
        variants.check_zero_counts(ds, wrong)
    X = ds.X.copy()
    X.loc[X.Protocol == 17, FWD] = 5.0
    with pytest.raises(ValueError, match="non-TCP"):
        variants.check_zero_counts(Dataset(ds.name, X, ds.family), variants.zero_counts(Dataset(ds.name, X, ds.family)))


def test_registered_s1_counts_match_the_s1_output_file():
    path = Path("results/shortcut_s1/zero_counts_by_family.csv")
    if not path.exists():
        pytest.skip("S1 output not present (git-ignored)")
    table = pd.read_csv(path)
    for _, r in table.iterrows():
        assert protocol.S1_ZERO_COUNTS[r.family][r.direction] == (r.not_tcp, r.unobserved, r.real_zero)


def test_prepare_refuses_missing_columns_and_other_families():
    ds = synthetic()
    with pytest.raises(ValueError, match="lacks the columns"):
        prepare(small_config(), raw=Dataset(ds.name, ds.X.drop(columns=[PB]), ds.family), expected_zero_counts=None)
    with pytest.raises(ValueError, match="eligible families"):
        prepare(small_config(min_family_count=200), raw=ds, expected_zero_counts=None)


# ----- the runner -----
def test_full_run_on_synthetic_data(tmp_path, monkeypatch):
    fits = []
    original = RandomForestBaseline.fit

    def counting(self, *args, **kwargs):
        fits.append(1)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(RandomForestBaseline, "fit", counting)
    r = runner(tmp_path)
    with pytest.raises(StopRun, match="needs"):
        r.run_stage("main")
    r.ledger.record("calibration", "load, clean and check the dataset", 3600.0, 3600.0)  # as main() records it
    calibration = r.run_stage("calibration")
    assert len(fits) == 4  # seed 0, V0, four families
    ledger = pd.read_csv(r.ledger.path)
    fit_cpu = ledger[ledger["label"].str.startswith("seed0:reference:")]["cpu_seconds"]
    assert len(fit_cpu) == 4 and calibration["cpu_seconds_per_fit"] == pytest.approx(fit_cpu.mean())
    r.run_stage("main")
    # 6 fitted variants x 4 families x 2 seeds, minus the 4 calibration fits, plus 4 V0 refits for V6 at seed 0.
    assert len(fits) == 4 + (6 * 4 * 2 - 4) + 4
    with pytest.raises(StopRun, match="have not finished"):
        r.report()
    r.run_stage("rerun")
    assert json.loads((tmp_path / "determinism.json").read_text())["passed"]
    summary = r.report()
    results = pd.read_csv(tmp_path / "results.csv")
    assert len(results) == 7 * 4 * 2 * 2
    assert set(results.variant) == set(protocol.VARIANTS)
    assert (results.groupby(["seed", "family", "target_fpr"])["attack_rows_hash"].nunique() == 1).all()
    assert summary["rule_comparisons"] == 6 * 4
    readings = pd.read_csv(tmp_path / "readings.csv")
    assert list(readings.family) == sorted(FAMILIES)
    assert (results[results.variant == "neutralize_eval"]["fit_seconds"] == 0).all()
    assert "not run" in summary["replication"]


def test_neutralizing_variants_equal_the_reference_without_zeros(tmp_path):
    """With no window 0 anywhere, V4, V5 and V6 must reproduce V0 exactly: they differ only on zeros."""
    r = runner(tmp_path, synthetic(zeros=False), config=small_config(seeds=(0,)))
    r.run_seed(0, protocol.VARIANTS, r.folds)
    results = r.folds.load_all()
    columns = [c for c in results.columns if c not in ("variant", "fit_seconds", "cpu_seconds")]
    keys = ["seed", "family", "target_fpr"]
    reference = results[results.variant == "reference"].sort_values(keys).reset_index(drop=True)
    for variant in ("values_only", "neutralize_train", "neutralize_eval"):
        part = results[results.variant == variant].sort_values(keys).reset_index(drop=True)
        pd.testing.assert_frame_equal(part[columns], reference[columns])


def test_neutralize_eval_reuses_the_reference_model(tmp_path):
    r = runner(tmp_path, config=small_config(seeds=(0,)))
    from aegis.data.splits import holdout_fold, make_partition

    ds = r.prep.ds
    fold = holdout_fold(make_partition(ds.family, 0), ds.family, "portscan", 300, 0)
    model = r.fit("reference", fold, 0)
    with pytest.raises(StopRun, match="needs the reference model"):
        r.run_fold("neutralize_eval", fold, 0, r.folds)
    rescored = r.run_fold("neutralize_eval", fold, 0, r.folds, reference=model)
    assert rescored.model is model
    val = variants.apply(ds.X.iloc[r.val_benign(fold)], "neutralize_eval", "eval")
    np.testing.assert_array_equal(rescored.val_benign_scores, model.scores(val))


def test_interrupted_run_continues_and_ledger_stops(tmp_path):
    r = runner(tmp_path, config=small_config(seeds=(0,)))
    r.stage = "main"
    r.run_seed(0, ("reference", "no_window"), r.folds, families=("bot",))
    done = sorted(p.name for p in r.folds.directory.glob("*.csv"))
    r.run_seed(0, ("reference", "no_window"), r.folds, families=("bot",))
    assert sorted(p.name for p in r.folds.directory.glob("*.csv")) == done
    stopped = runner(tmp_path / "s", stop=0.0, config=small_config(seeds=(0,)))
    with pytest.raises(StopRun, match="compute stop"):
        stopped.run_stage("calibration")


# ----- section 6: analysis -----
def fabricated(values: dict[str, list[float]], family="portscan") -> pd.DataFrame:
    rows = []
    for variant, recalls in values.items():
        for seed, recall in enumerate(recalls):
            rows.append({"dataset": "d", "seed": seed, "variant": variant, "family": family, "target_fpr": 0.01,
                         "raw_recall": recall, "overlap_excluded_recall": recall, "recall": recall,
                         "attack_rows_hash": f"a{seed}", "benign_rows_hash": f"b{seed}", "threshold": 1.0})
    return pd.DataFrame(rows)


def test_classification_rule_and_readings():
    ref = [0.6, 0.62, 0.58, 0.61, 0.59]
    drop = [r - 0.3 for r in ref]
    same = [r + d for r, d in zip(ref, [0.01, -0.01, 0.0, 0.01, -0.01])]
    results = fabricated({
        "reference": ref, "no_window": drop, "values_recoded": same, "cause_only": same, "values_only": drop,
        "neutralize_train": same, "neutralize_eval": drop,
    })
    table = analysis.contrasts(results, samples=2000, primary_fpr=0.01)
    primary = table[table.rule_applies].set_index("first")
    assert primary.loc["no_window", "classification"] == "negative"
    assert bool(primary.loc["no_window", "window_dependent"])
    assert primary.loc["cause_only", "classification"] == "inconclusive"
    assert not bool(primary.loc["cause_only", "window_dependent"])
    assert np.isclose(primary.loc["no_window", "mean_diff"], -0.3)
    reading = analysis.readings(table, 0.01).iloc[0]
    assert reading.depends_on_zero_cause and not reading.depends_on_nonzero_values
    assert reading.neutralization_mechanism == "through_threshold"
    assert reading.explicit_cause_helps  # values_recoded (same) minus values_only (drop) is positive.
    assert analysis.classify(0.1, 0.2) == "positive" and analysis.classify(-0.2, 0.1) == "inconclusive"


def test_rule_not_testable_under_minimum_reference():
    low = [0.05, 0.06, 0.04, 0.05, 0.05]
    results = fabricated({v: low for v in protocol.VARIANTS})
    table = analysis.contrasts(results, samples=500, primary_fpr=0.01)
    assert not table[table.rule_applies]["rule_testable"].any()


def test_contrasts_refuse_different_rows():
    results = fabricated({v: [0.5] * 5 for v in protocol.VARIANTS})
    results.loc[(results.variant == "no_window") & (results.seed == 2), "attack_rows_hash"] = "other"
    with pytest.raises(ValueError, match="same rows"):
        analysis.contrasts(results, samples=500, primary_fpr=0.01)


def test_compare_exact_and_replication():
    a = fabricated({"reference": [0.5, 0.6]})
    assert analysis.compare_exact(a, a.copy())["passed"]
    b = a.copy()
    b.loc[1, "raw_recall"] = 0.61
    report = analysis.compare_exact(a, b)
    assert not report["passed"] and report["n_differences"] == 1
    mine = fabricated({"no_window": [0.5, 0.6], "values_only": [0.4, 0.4]})
    for column in ("auc", "raw_fpr"):
        mine[column] = 0.9
    theirs = mine.copy()
    theirs["arm"], theirs["fold"] = "A", "holdout"
    theirs["treatment"] = theirs.pop("variant").map(protocol.REPLICATION)
    rep = analysis.replication(mine, theirs)
    assert rep["no_window"]["exact"] and rep["values_only"]["exact"]
    theirs.loc[0, "raw_recall"] = 0.0
    assert analysis.replication(mine, theirs)["no_window"]["n_differences"] == 1


# ----- section 9: identity and the guard -----
def registration(tmp_path: Path, **changes) -> Path:
    record = {"status": "registered", "registered_by": "owner", "registered_utc": "2026-12-19T08:53:08Z",
              "amendments": [], "identity_addendum": {"s2_identity": identity.digest(), "signed_by": "owner",
                                                      "signed_utc": "2026-12-20T00:00:00Z"},
              "stage_authorizations": [{"stages": ["calibration"], "authorized_by": "owner",
                                        "authorized_utc": "2026-12-20T01:00:00Z"}],
              "compute_approvals": []}
    record.update(changes)
    path = tmp_path / "s2.json"
    path.write_text(json.dumps(record))
    return path


def test_guard_is_default_deny(tmp_path):
    assert identity.authorization("calibration", registration(tmp_path)) == {"stop_at_cpu_hours": protocol.STOP_AT}
    with pytest.raises(PermissionError, match="not authorized"):
        identity.authorization("main", registration(tmp_path))
    with pytest.raises(PermissionError, match="not registered"):
        identity.authorization("calibration", registration(tmp_path, status="draft"))
    with pytest.raises(PermissionError, match="no identity addendum"):
        identity.authorization("calibration", registration(tmp_path, identity_addendum={}))
    with pytest.raises(PermissionError, match="S2 identity is"):
        identity.authorization("calibration", registration(tmp_path, identity_addendum={
            "s2_identity": "0" * 16, "signed_by": "owner", "signed_utc": "2026-12-20T00:00:00Z"}))
    early = [{"stages": ["calibration"], "authorized_by": "owner", "authorized_utc": "2026-12-19T09:00:00Z"}]
    with pytest.raises(PermissionError, match="not authorized"):
        identity.authorization("calibration", registration(tmp_path, stage_authorizations=early))
    other = [{"stages": ["calibration"], "authorized_by": "someone", "authorized_utc": "2026-12-20T01:00:00Z"}]
    with pytest.raises(PermissionError, match="not authorized"):
        identity.authorization("calibration", registration(tmp_path, stage_authorizations=other))
    with pytest.raises(PermissionError, match="not signed"):
        identity.authorization("calibration", registration(tmp_path, amendments=[{"number": 1}]))
    approved = [{"stop_at_cpu_hours": 20, "approved_by": "owner", "approved_utc": "2026-12-20T02:00:00Z"}]
    assert identity.authorization("calibration", registration(tmp_path, compute_approvals=approved)) == \
        {"stop_at_cpu_hours": 20.0}


def test_the_committed_registration_allows_only_calibration():
    # Authorization 2, after the addendum for the current identity. Authorization 1 named the superseded identity.
    assert identity.authorization("calibration") == {"stop_at_cpu_hours": protocol.STOP_AT}
    for stage in ("main", "rerun", "report"):
        with pytest.raises(PermissionError):
            identity.authorization(stage)


def test_identity_covers_every_file_and_constant(monkeypatch):
    package = Path(identity.__file__).parent
    assert set(identity.S2_FILES) == {f"shortcut_s2/{p.name}" for p in package.glob("*.py")}
    before = identity.digest()
    monkeypatch.setattr(protocol, "SHORTCUT_MIN_DROP", 0.2)
    assert identity.digest() != before
    public = {n for n in dir(protocol) if n.isupper() and n not in ("ROOT", "REGISTRATION", "FITTED_VARIANTS")}
    assert public <= set(identity.CONSTANTS)


# ----- the self-contained notebook -----

def _notebook_builder():
    import importlib.util

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("build_shortcut_s2_notebook",
                                                  root / "notebooks" / "build_shortcut_s2_notebook.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_notebook_is_current():
    # If this fails, run: .venv/bin/python notebooks/build_shortcut_s2_notebook.py
    import nbformat

    builder = _notebook_builder()
    committed = nbformat.read(builder.OUTPUT, as_version=4)
    assert [c.source for c in committed.cells] == [c.source for c in builder.build().cells]
    assert all(not cell.get("outputs") for cell in committed.cells if cell.cell_type == "code")


@pytest.mark.parametrize("stage,allowed", [("calibration", True), ("main", False)])
def test_notebook_guard_follows_the_committed_record(tmp_path, monkeypatch, stage, allowed):
    """Runs the notebook up to the guard on small CSV files: the embedded source and record must authorize
    the stages the committed record grants for this identity (currently calibration) and refuse the rest. No stage runs."""
    import importlib.util

    import nbformat
    from nbclient import NotebookClient
    from nbclient.exceptions import CellExecutionError

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("test_notebook_fixtures", root / "tests" / "test_notebook.py")
    fixtures = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixtures)
    fixtures.cicids_fixture(tmp_path / "data" / "CNS2022" / "CICIDS2017", np.random.default_rng(0))
    monkeypatch.setenv("AEGIS_DATA_ROOT", str(tmp_path / "data"))
    monkeypatch.setenv("AEGIS_OUTPUT_DIR", str(tmp_path / "output"))
    monkeypatch.setenv("AEGIS_S2_STAGE", stage)

    notebook = _notebook_builder().build()
    guard = next(i for i, c in enumerate(notebook.cells) if "identity.authorization(STAGE" in c.source)
    notebook.cells = notebook.cells[:guard + 1]
    client = NotebookClient(notebook, timeout=600, kernel_name="python3",
                            resources={"metadata": {"path": str(tmp_path)}})
    if allowed:
        client.execute()
        text = "".join(o.get("text", "") for o in notebook.cells[guard].outputs)
        assert f"S2 identity       {identity.digest()}" in text
        assert "Stage calibration is authorized. Compute stop: 12.0 CPU-h" in text
    else:
        with pytest.raises(CellExecutionError, match="PermissionError"):
            client.execute()
    assert not (tmp_path / "output").exists()
