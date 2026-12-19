"""The S2 variants (pre-registration section 5) and the zero-cause indicators (section 4).

A variant is a pure function of a feature frame and its role:
- ``train``: the rows the model is fitted on;
- ``eval``: validation rows (which set the threshold), test rows and raw rows.

Only V5 and V6 treat the two roles differently. Indicators are computed from the original columns, before any
window value is dropped or neutralized. Neutralizing turns a window value of 0 into missing. Config A's
preprocessor then imputes the median of the rows it was fitted on, exactly as ``neutralize_missing_markers`` does
through ``artifacts.treat_frame``.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from aegis.data.dataset import Dataset
from aegis.shortcut_s2 import protocol

ROLES = ("train", "eval")


def indicator_name(direction: str, cause: str) -> str:
    return f"win_{direction}_{cause}"


def indicators(frame: pd.DataFrame) -> pd.DataFrame:
    """Three 0/1 columns per direction: not_tcp, unobserved, real_zero (section 4)."""
    tcp = frame[protocol.PROTOCOL_COLUMN].to_numpy() == protocol.TCP
    columns = {}
    for d, window in protocol.WINDOW.items():
        zero = frame[window].to_numpy() == 0
        packets = frame[protocol.PACKETS[d]].to_numpy()
        columns[indicator_name(d, "not_tcp")] = ~tcp
        columns[indicator_name(d, "unobserved")] = tcp & (packets == 0)
        columns[indicator_name(d, "real_zero")] = tcp & (packets > 0) & zero
    return pd.DataFrame(columns, index=frame.index).astype(np.float32)


def neutralize(frame: pd.DataFrame) -> pd.DataFrame:
    return frame.assign(**{c: frame[c].where(frame[c] != protocol.NEUTRALIZED_VALUE) for c in protocol.WINDOW.values()})


def drop_window(frame: pd.DataFrame) -> pd.DataFrame:
    return frame.drop(columns=list(protocol.WINDOW.values()))


def with_indicators(frame: pd.DataFrame, base: pd.DataFrame) -> pd.DataFrame:
    return pd.concat([frame, indicators(base)], axis=1)


def apply(frame: pd.DataFrame, variant: str, role: str) -> pd.DataFrame:
    """The features ``variant`` gives these rows in ``role``."""
    if role not in ROLES:
        raise ValueError(f"unknown role {role!r}")
    if variant == "reference":
        return frame
    if variant == "no_window":
        return drop_window(frame)
    if variant == "values_recoded":
        return with_indicators(neutralize(frame), frame)
    if variant == "cause_only":
        return with_indicators(drop_window(frame), frame)
    if variant == "values_only":
        return neutralize(frame)
    if variant == "neutralize_train":
        return neutralize(frame) if role == "train" else frame
    if variant == "neutralize_eval":
        return neutralize(frame) if role == "eval" else frame
    raise ValueError(f"unknown variant {variant!r}; the registered variants are {protocol.VARIANTS}")


def zero_counts(ds: Dataset) -> dict[str, dict[str, tuple[int, int, int]]]:
    """Per family and direction, the rows of each zero cause, as S1 counted them (section 8)."""
    marks = indicators(ds.X)
    window_zero = {d: ds.X[c].to_numpy() == 0 for d, c in protocol.WINDOW.items()}
    labels = ds.family.astype(str)
    counts = {}
    for family in sorted(set(labels)):
        rows = labels == family
        counts[family] = {}
        for d in protocol.WINDOW:
            # not_tcp and unobserved are counted among zeros, as S1 did (every non-TCP window is 0 there).
            counts[family][d] = tuple(
                int((marks[indicator_name(d, cause)].to_numpy().astype(bool) & window_zero[d] & rows).sum())
                for cause in protocol.CAUSES
            )
    return counts


def check_zero_counts(ds: Dataset, expected: dict = protocol.S1_ZERO_COUNTS) -> None:
    """Refuse to fit if the indicators do not reproduce S1's counts on the cleaned rows."""
    found = zero_counts(ds)
    if found != {f: {d: tuple(v) for d, v in dirs.items()} for f, dirs in expected.items()}:
        raise ValueError(f"zero-cause counts {found} do not reproduce S1's {expected}")
    nonzero_not_tcp = {
        d: int(((ds.X[protocol.PROTOCOL_COLUMN] != protocol.TCP) & (ds.X[c] != 0)).sum())
        for d, c in protocol.WINDOW.items()
    }
    if any(nonzero_not_tcp.values()):
        raise ValueError(f"non-TCP rows with a nonzero window: {nonzero_not_tcp}; section 4 assumes none")

