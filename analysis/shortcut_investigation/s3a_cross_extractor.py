"""Shortcut investigation S3a: cross-extractor check of the TCP window columns (original vs improved CICIDS2017).

Plan: docs/shortcut-investigation-plan.md, stage S3, part S3a (decided by the owner 2026-12-19). Fits no model.
Reads only development data (both releases of the same capture, already used by Phase 1, Config B, S1 and S2) and
writes only to the output directory.

The two releases come from the same capture through different CICFlowMeter versions. Rows cannot be linked, so
this compares distributions per family, with the same measures on both releases, computed from columns both have:
- the share of -1, 0 and positive values in each window column, and how 0 splits by packets in that direction;
- the share of S1's key values;
- the share of backward zeros (and -1) whose flow carries an RST (flow-level `RST Flag Count`, the only RST
  column the original release has);
- destination port 53 (DNS) as a proxy for non-TCP traffic, since the original release has no Protocol column;
- near-pure window pairs (S1 measure 6), and which families share portscan's main pairs.

Rows: original release, all rows as `load_cicids2017` loads them; improved release, the primary (non-Attempted)
rows as Config A loads them. "Cleaned" applies Config A's duplicate rule (`remove_duplicates`) to the features
without the destination port, as configs/baseline.yaml drops it.

Usage: .venv/bin/python -I analysis/shortcut_investigation/s3a_cross_extractor.py OUT_DIR
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from aegis.data.improved import load_cicids2017_improved
from aegis.data.loaders import load_cicids2017

COLUMNS = {
    "original": {"win_fwd": "Init_Win_bytes_forward", "win_bwd": "Init_Win_bytes_backward",
                 "pkt_fwd": "Total Fwd Packets", "pkt_bwd": "Total Backward Packets",
                 "rst": "RST Flag Count", "port": "Destination Port"},
    "improved": {"win_fwd": "FWD Init Win Bytes", "win_bwd": "Bwd Init Win Bytes",
                 "pkt_fwd": "Total Fwd Packet", "pkt_bwd": "Total Bwd packets",
                 "rst": "RST Flag Count", "port": "Dst Port"},
}
DIRECTORIES = {"original": Path("data/cicids2017"), "improved": Path("data/cicids2017_improved")}
KEY_VALUES = {"fwd": (29200, 8192, 1024, 31337, 32768, 4, 64240, 65535), "bwd": (229, 235, 237, 247, 256, 28960)}
PURE_SHARE = 0.95
DNS_PORT = 53
# Portscan's main window pairs in either release (S1 and this script's top values): who else is on them.
SHARED_PAIRS = ((1024, 0), (29200, 28960), (29200, 29200), (29200, 0), (1024, -1))

out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)


def frame_for(release: str) -> tuple[pd.DataFrame, dict]:
    cols = COLUMNS[release]
    if release == "original":
        ds = load_cicids2017(DIRECTORIES[release])
    else:
        ds = load_cicids2017_improved(DIRECTORIES[release], ())
    missing = [c for c in cols.values() if c not in ds.X.columns]
    assert not missing, (release, missing)
    features = ds.X.drop(columns=[cols["port"]])
    keys = pd.DataFrame({"hash": pd.util.hash_pandas_object(features, index=False).to_numpy(),
                         "family": ds.family.astype(str)})
    conflicting = keys.groupby("hash")["family"].transform("nunique").to_numpy() > 1
    cleaned = ~conflicting & ~keys.duplicated("hash").to_numpy()
    frame = pd.DataFrame({"family": ds.family.astype(str), "cleaned": cleaned,
                          **{k: ds.X[c].to_numpy(dtype="float64") for k, c in cols.items()}})
    info = {"rows": int(len(frame)), "cleaned_rows": int(cleaned.sum()), "conflicting_rows": int(conflicting.sum()),
            "feature_columns": int(ds.X.shape[1]), "columns": cols,
            "window_min": {d: float(frame[f"win_{d}"].min()) for d in ("fwd", "bwd")},
            "window_nan": {d: int(frame[f"win_{d}"].isna().sum()) for d in ("fwd", "bwd")}}
    del ds, features, keys
    return frame, info


def views(frame: pd.DataFrame):
    yield "raw", frame
    yield "cleaned", frame[frame["cleaned"]]


summary = {"pure_share": PURE_SHARE, "releases": {}}
shares, keyvals, rst, dns, pure, top, shared = [], [], [], [], [], [], []
for release in ("original", "improved"):
    frame, info = frame_for(release)
    summary["releases"][release] = info

    # 1. Value classes per family and direction, raw and cleaned rows.
    for view, f in views(frame):
        for family, g in f.groupby("family"):
            row = {"release": release, "view": view, "family": family, "rows": len(g)}
            for d in ("fwd", "bwd"):
                w, p = g[f"win_{d}"], g[f"pkt_{d}"]
                row.update({f"{d}_neg1": float((w == -1).mean()), f"{d}_zero": float((w == 0).mean()),
                            f"{d}_positive": float((w > 0).mean()), f"{d}_other_negative": float((w < -1).mean()),
                            f"{d}_zero_no_packets": float(((w == 0) & (p == 0)).mean()),
                            f"{d}_zero_with_packets": float(((w == 0) & (p > 0)).mean()),
                            f"{d}_neg1_with_packets": float(((w == -1) & (p > 0)).mean())})
            shares.append(row)

    cleaned = frame[frame["cleaned"]]
    # 2. Key values (S1), cleaned rows.
    for family, g in cleaned.groupby("family"):
        for d, values in KEY_VALUES.items():
            for v in values:
                keyvals.append({"release": release, "family": family, "direction": d, "value": v,
                                "share": float((g[f"win_{d}"] == v).mean()), "rows": int((g[f"win_{d}"] == v).sum())})

    # 3. RST on backward zeros and -1 with backward packets (flow-level RST count), cleaned rows.
    for family, g in cleaned.groupby("family"):
        for label, mask in (("bwd_zero_with_packets", (g.win_bwd == 0) & (g.pkt_bwd > 0)),
                            ("bwd_neg1_with_packets", (g.win_bwd == -1) & (g.pkt_bwd > 0)),
                            ("bwd_positive", g.win_bwd > 0)):
            n = int(mask.sum())
            rst.append({"release": release, "family": family, "rows": label, "n": n,
                        "share_with_rst": float((g.loc[mask, "rst"] > 0).mean()) if n else float("nan")})

    # 4. DNS (port 53) as a non-TCP proxy: what each extractor writes when there is no TCP window.
    for view, f in views(frame):
        g = f[f["port"] == DNS_PORT]
        row = {"release": release, "view": view, "rows": len(g)}
        for d in ("fwd", "bwd"):
            w = g[f"win_{d}"]
            row.update({f"{d}_neg1": float((w == -1).mean()), f"{d}_zero": float((w == 0).mean()),
                        f"{d}_positive": float((w > 0).mean())})
        dns.append(row)

    # 5. Near-pure window pairs, cleaned rows: the share of each family's rows on a pair that is >= 95% that family.
    counts = cleaned.groupby(["win_fwd", "win_bwd", "family"], dropna=False).size().rename("n").reset_index()
    counts["pair_total"] = counts.groupby(["win_fwd", "win_bwd"], dropna=False)["n"].transform("sum")
    counts["pure"] = counts["n"] / counts["pair_total"] >= PURE_SHARE
    covered = counts[counts["pure"]].groupby("family")["n"].sum() / cleaned.groupby("family").size()
    covered = covered.reindex(cleaned["family"].unique()).fillna(0.0)
    for family, share in covered.items():
        pure.append({"release": release, "family": family, "near_pure_coverage": float(share)})

    # 6. Most common values per family and direction, cleaned rows.
    for family, g in cleaned.groupby("family"):
        for d in ("fwd", "bwd"):
            counts = g[f"win_{d}"].value_counts().head(8)
            for rank, (value, n) in enumerate(counts.items(), 1):
                top.append({"release": release, "family": family, "direction": d, "rank": rank,
                            "value": value, "share": float(n / len(g))})
    # 7. Who shares portscan's main pairs, cleaned rows.
    for fw, bw in SHARED_PAIRS:
        g = cleaned[(cleaned.win_fwd == fw) & (cleaned.win_bwd == bw)]
        for family, n in g["family"].value_counts().items():
            shared.append({"release": release, "win_fwd": fw, "win_bwd": bw, "family": family, "rows": int(n),
                           "share_of_pair": float(n / len(g))})
    del frame, cleaned

for name, rows in (("window_classes", shares), ("key_values", keyvals), ("rst_on_bwd", rst), ("dns_proxy", dns),
                   ("near_pure_coverage", pure), ("top_values", top), ("portscan_pairs_shared", shared)):
    pd.DataFrame(rows).to_csv(out / f"{name}.csv", index=False)
(out / "summary.json").write_text(json.dumps(summary, indent=1, default=str), encoding="utf-8")
print(json.dumps(summary, indent=1, default=str))
