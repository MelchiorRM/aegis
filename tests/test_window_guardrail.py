"""The TCP window guardrail (docs/decisions/tcp-window-columns.md, rules 2, 3 and 5). Synthetic data only.

Rule 3 is the one these tests guard hardest: a window 0 or -1 must never be imputed, in training or in scoring.
"""

import importlib.util
import json
import re
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from aegis.evaluation import window_guardrail as g
from aegis.experiments.artifacts import CICIDS_IMPROVED_WINDOW, CICIDS_WINDOW, Treatment, treat_frame
from aegis.models.baseline import RandomForestBaseline
from aegis.shortcut_s2 import variants

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("s2_helpers", ROOT / "tests" / "test_shortcut_s2.py")
s2 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(s2)
FWD, BWD = CICIDS_IMPROVED_WINDOW


def frame(**columns):
    base = {FWD: [0.0, 1024.0, 0.0, 29200.0], BWD: [0.0, 0.0, 235.0, 28960.0], "Flow Duration": [1.0, 2.0, 3.0, 4.0]}
    return pd.DataFrame({**base, **columns})


# ----- rule 3: no imputation of window zeros -----
def test_unchanged_and_dropped_windows_pass():
    f = frame()
    g.check_no_window_imputation(f, f.copy())
    g.check_no_window_imputation(f, f.drop(columns=[FWD, BWD]))  # the ablation


@pytest.mark.parametrize("change", ["to_missing", "to_median", "to_constant"])
def test_any_change_to_a_window_zero_is_refused(change):
    f = frame()
    t = f.copy()
    zeros = t[BWD] == 0
    t.loc[zeros, BWD] = {"to_missing": np.nan, "to_median": t[BWD].median(), "to_constant": 1.0}[change]
    with pytest.raises(g.GuardrailError, match="rule 3"):
        g.check_no_window_imputation(f, t)


def test_minus_one_is_protected_too():
    f = pd.DataFrame({CICIDS_WINDOW[0]: [-1.0, 512.0], CICIDS_WINDOW[1]: [-1.0, 0.0]})
    t = f.assign(**{CICIDS_WINDOW[0]: [np.nan, 512.0]})
    with pytest.raises(g.GuardrailError, match="rule 3"):
        g.check_no_window_imputation(f, t)


def test_a_positive_window_made_missing_is_refused():
    f = frame()
    t = f.assign(**{FWD: [0.0, np.nan, 0.0, 29200.0]})
    with pytest.raises(g.GuardrailError, match="made missing"):
        g.check_no_window_imputation(f, t)


def test_missing_window_values_never_reach_the_model():
    with pytest.raises(g.GuardrailError, match="median-imputed"):
        g.check_model_input(frame().assign(**{BWD: [np.nan, 0.0, 1.0, 2.0]}))
    g.check_model_input(frame())


def test_the_audit_neutralization_is_refused_and_its_effect_caught():
    """Config B's neutralize_missing_markers is exactly what rule 3 forbids: refused, and caught if applied."""
    neutralizing = Treatment("neutralize_missing_markers", neutralize=CICIDS_IMPROVED_WINDOW, marker=0.0)
    with pytest.raises(g.GuardrailError, match="neutralizes window columns"):
        g.check_treatment(neutralizing)
    g.check_treatment(Treatment("no_tcp_window", drop=CICIDS_IMPROVED_WINDOW))
    f = frame()
    with pytest.raises(g.GuardrailError, match="rule 3"):
        g.check_no_window_imputation(f, treat_frame(f, neutralizing, pd.DataFrame(index=f.index)))


def test_the_forest_would_impute_missing_windows():
    """Why rule 3 checks the input: the frozen preprocessing fills a missing value with the training median."""
    X = pd.DataFrame({FWD: [0.0, 10.0, 20.0, 30.0] * 25, "Flow Duration": np.arange(100.0)})
    y = np.array([0, 1] * 50)
    model = RandomForestBaseline(s2.small_config().rf, 0).fit(X, y, X[y == 0], [FWD, "Flow Duration"], [])
    imputer = model.preprocessor.named_transformers_["numeric"].named_steps["impute"]
    assert imputer.strategy == "median"
    # A missing window would silently become the training median of that column.
    assert imputer.transform(pd.DataFrame({FWD: [np.nan], "Flow Duration": [1.0]}))[0, 0] == X[FWD].median()


# ----- rule 5: encodings -----
def flows():
    """The same four flows as two extractors write them: not TCP, unobserved, real zero, positive."""
    protocol, pkt_bwd = [17, 6, 6, 6], [3, 0, 2, 4]
    improved = pd.DataFrame({FWD: [0.0, 8192.0, 8192.0, 29200.0], BWD: [0.0, 0.0, 0.0, 235.0], "Protocol": protocol,
                             "Total Fwd Packet": [3, 1, 2, 4], "Total Bwd packets": pkt_bwd})
    v3 = pd.DataFrame({CICIDS_WINDOW[0]: [-1.0, 8192.0, 8192.0, 29200.0], CICIDS_WINDOW[1]: [-1.0, -1.0, 0.0, 235.0],
                       "Protocol": protocol, "Total Fwd Packets": [3, 1, 2, 4], "Total Backward Packets": pkt_bwd})
    return improved, v3


def test_encodings_are_detected_and_a_mismatch_is_refused():
    improved, v3 = flows()
    assert g.encoding(improved) == "zero" and g.encoding(v3) == "minus_one"
    assert g.encoding(pd.DataFrame({"x": [1]})) == "none"
    g.check_same_encoding(improved, improved)
    with pytest.raises(g.GuardrailError, match="rule 5"):
        g.check_same_encoding(improved, v3)


def test_the_zero_cause_mapping_makes_both_encodings_identical():
    improved, v3 = flows()
    a = g.map_encoding(improved, g.SPECS["cicids2017_improved"])
    b = g.map_encoding(v3, g.SPECS["cicflowmeter_v3"])
    pd.testing.assert_frame_equal(a, b)
    assert list(a["win_bwd_not_tcp"]) == [1, 0, 0, 0]
    assert list(a["win_bwd_unobserved"]) == [0, 1, 0, 0]
    assert list(a["win_bwd_real_zero"]) == [0, 0, 1, 0]
    assert list(a["win_bwd"]) == [0, 0, 0, 235]


def test_the_mapping_refuses_data_without_protocol():
    """The original release has no Protocol: its -1 cannot be split into not TCP and unobserved."""
    _, v3 = flows()
    with pytest.raises(g.GuardrailError, match="cannot be told apart"):
        g.map_encoding(v3.drop(columns=["Protocol"]), g.SPECS["cicflowmeter_v3"])


# ----- rule 2: the ablation -----
def test_the_ablation_runs_and_reports_every_family_and_seed(tmp_path):
    config = s2.small_config()
    summary = g.run(config, tmp_path, raw=s2.synthetic(), log=lambda _: None)
    results = pd.read_csv(tmp_path / "results.csv")
    assert set(results["variant"]) == set(g.VARIANTS)
    assert len(results) == 2 * len(summary["families"]) * len(config.seeds) * len(config.target_fprs)
    table = g.require_window_ablation(tmp_path, summary["families"], config.seeds)
    primary = table[table["rule_applies"]]
    assert set(primary["family"]) == set(summary["families"])
    assert (primary["first"] == "no_window").all() and (primary["second"] == "reference").all()
    assert summary["encoding"] == "zero" and len(summary["checked"]) == 8
    # The synthetic portscan is identified by its window (1024, 0): dropping it must cost recall.
    portscan = primary[primary["family"] == "portscan"].iloc[0]
    assert portscan["mean_diff"] < 0


def test_reporting_is_refused_without_a_complete_ablation(tmp_path):
    with pytest.raises(g.GuardrailError, match="no window ablation"):
        g.require_window_ablation(tmp_path, ["bot"], [0])
    (tmp_path / g.RESULT_FILE).write_text("family\nbot\n")
    (tmp_path / g.SUMMARY_FILE).write_text(json.dumps({"seeds": [0]}))
    with pytest.raises(g.GuardrailError, match=r"lacks families \['dos'\] and seeds \[1\]"):
        g.require_window_ablation(tmp_path, ["bot", "dos"], [0, 1])


def test_an_imputing_pipeline_is_stopped_before_any_fit(tmp_path, monkeypatch):
    fits = []
    monkeypatch.setattr(RandomForestBaseline, "fit", lambda self, *a, **k: fits.append(1))
    real_apply = variants.apply

    def imputing(frame, variant, role):
        out = real_apply(frame, variant, role)
        return variants.neutralize(out) if variant == "reference" and role == "eval" else out

    monkeypatch.setattr(variants, "apply", imputing)
    with pytest.raises(g.GuardrailError, match="rule 3"):
        g.run(s2.small_config(), tmp_path, raw=s2.synthetic(), log=lambda _: None)
    assert fits == []


def test_a_dataset_whose_window_the_ablation_cannot_drop_is_refused(tmp_path):
    ds = s2.synthetic()
    renamed = ds.X.rename(columns={FWD: CICIDS_WINDOW[0], BWD: CICIDS_WINDOW[1]})
    with pytest.raises(g.GuardrailError, match="left"):
        g.run(s2.small_config(), tmp_path, raw=type(ds)(ds.name, renamed, ds.family), log=lambda _: None)


def test_unsw_columns_are_not_window_columns():
    assert "swin" not in g.WINDOW_COLUMNS and "dwin" not in g.WINDOW_COLUMNS


# ----- mandatory: every new model-fitting module goes through the guardrail -----
# Frozen or signed code measured before the guardrail existed; it is not changed (its identities would break).
EXEMPT = {
    "experiments/baseline.py", "experiments/artifacts.py", "experiments/selection.py", "models/baseline.py",
    "models/autoencoder.py", "evaluation/window_guardrail.py",
}
EXEMPT_PACKAGES = ("config_b/", "shortcut_s2/")
FITS = re.compile(r"RandomForestBaseline\(|AutoencoderScorer\(|\.fit\(")


def test_every_new_model_fitting_module_uses_the_guardrail():
    package = ROOT / "src" / "aegis"
    offenders = []
    for path in sorted(package.rglob("*.py")):
        name = path.relative_to(package).as_posix()
        if name in EXEMPT or name.startswith(EXEMPT_PACKAGES):
            continue
        text = path.read_text(encoding="utf-8")
        if FITS.search(text) and "window_guardrail" not in text:
            offenders.append(name)
    assert not offenders, (f"{offenders} fit models without aegis.evaluation.window_guardrail "
                           "(docs/decisions/tcp-window-columns.md, rule 2)")
