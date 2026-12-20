"""Shortcut investigation S3b: descriptive pass on the TCP window columns of CIC-DDoS2019.

Plan: docs/shortcut-investigation-plan.md, stage S3, part S3b (decided by the owner 2026-12-19). Fits no model.
CIC-DDoS2019 is named in no Aegis pre-registration; the owner downloaded it (2026-12-20). Writes only to OUT_DIR.

Before any measure (plan, S3b): per-file sha256, the column check (same header in every file, the needed columns
present), the known re-save fault (an index column `Unnamed: 0`, rewritten timestamps) and the label inventory.

Then, per label, the measures of S1 where the columns allow (CICFlowMeter-V3 has `Protocol` and the packet counts,
but only the flow-level `RST Flag Count`):
- each window value 0 or -1 by cause: not_tcp, unobserved (TCP, no packet that way), real_zero (TCP, packets);
- the share of backward real zeros whose flow carries an RST;
- key values (S1's) and the most common values;
- near-pure window pairs (S1 measure 6);
- whether any label or file holds port-scan traffic.
Rows are counted raw and deduplicated: a row's feature vector, without the identifier columns Config A drops and
without the destination port, is hashed; "distinct" keeps the first row of each vector whose vectors carry one label.

Usage: .venv/bin/python -I analysis/shortcut_investigation/s3b_ddos2019_descriptive.py DATA_DIR OUT_DIR
"""
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

WIN = {"fwd": "Init_Win_bytes_forward", "bwd": "Init_Win_bytes_backward"}
PKT = {"fwd": "Total Fwd Packets", "bwd": "Total Backward Packets"}
NEEDED = ["Protocol", "RST Flag Count", "Label", "Timestamp", "Destination Port", *WIN.values(), *PKT.values()]
# Identifiers, as Config A's CICIDS2017 loader drops them, plus this release's index column and the destination port.
NOT_FEATURES = {"Unnamed: 0", "Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port",
                "Timestamp", "Fwd Header Length.1", "SimillarHTTP", "Label"}
TCP = 6
KEY_VALUES = {"fwd": (29200, 8192, 1024, 31337, 32768, 4, 64240, 65535), "bwd": (0, 229, 235, 237, 247, 256, 28960)}
PURE_SHARE = 0.95
CHUNK = 1_000_000

data, out = Path(sys.argv[1]), Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
files = sorted(p for p in data.rglob("*.csv") if not p.name.startswith(".~lock"))
summary = {"files": {}, "lock_files": sorted(str(p.relative_to(data)) for p in data.rglob(".~lock*"))}

# 0. Pre-checks: hashes, headers, re-save fault.
headers = {}
for path in files:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 24), b""):
            digest.update(block)
    header = [c.strip() for c in pd.read_csv(path, nrows=0, encoding="latin-1").columns]
    headers[path] = header
    summary["files"][str(path.relative_to(data))] = {"sha256": digest.hexdigest(), "bytes": path.stat().st_size,
                                                     "columns": len(header), "index_column": header[0] == "Unnamed: 0"}
reference = headers[files[0]]
summary["same_header_everywhere"] = all(h == reference for h in headers.values())
summary["missing_needed"] = sorted(set(NEEDED) - set(reference))
assert summary["same_header_everywhere"] and not summary["missing_needed"], summary
features = [c for c in reference if c not in NOT_FEATURES]
summary["feature_columns"] = len(features)

# 1. One streaming pass: a compact record per row.
labels, file_names = {}, [str(p.relative_to(data)) for p in files]
parts, inventory, times = [], [], {}
for file_id, path in enumerate(files):
    stamps = []
    for chunk in pd.read_csv(path, chunksize=CHUNK, encoding="latin-1", low_memory=False):
        chunk.columns = chunk.columns.str.strip()
        label = chunk["Label"].astype(str).str.strip()
        codes = np.array([labels.setdefault(v, len(labels)) for v in label], dtype=np.int16)
        num = {c: pd.to_numeric(chunk[c], errors="coerce") for c in [*WIN.values(), *PKT.values(), "Protocol",
                                                                    "RST Flag Count", "Destination Port"]}
        vectors = chunk[features].apply(pd.to_numeric, errors="coerce").astype("float64")
        parts.append(pd.DataFrame({
            "label": codes, "file": np.int8(file_id),
            "hash": pd.util.hash_pandas_object(vectors, index=False).to_numpy(),
            "protocol": num["Protocol"].fillna(-9).astype(np.int16).to_numpy(),
            "win_fwd": num[WIN["fwd"]].fillna(-9).astype(np.int32).to_numpy(),
            "win_bwd": num[WIN["bwd"]].fillna(-9).astype(np.int32).to_numpy(),
            "pkt_fwd": (num[PKT["fwd"]] > 0).to_numpy(), "pkt_bwd": (num[PKT["bwd"]] > 0).to_numpy(),
            "rst": (num["RST Flag Count"] > 0).to_numpy(),
            "port": num["Destination Port"].fillna(-9).astype(np.int32).to_numpy(),
        }))
        inventory.append(pd.DataFrame({"file": file_names[file_id], "label": label}).value_counts().rename("rows"))
        stamps.append((chunk["Timestamp"].astype(str).min(), chunk["Timestamp"].astype(str).max()))
        del chunk, vectors, num
    times[file_names[file_id]] = {"first": min(s[0] for s in stamps), "last": max(s[1] for s in stamps)}
    print(f"read {file_names[file_id]}: {sum(len(p) for p in parts):,} rows so far", flush=True)
summary["timestamps"] = times
rows = pd.concat(parts, ignore_index=True)
del parts
names = {v: k for k, v in labels.items()}
rows["label"] = pd.Categorical.from_codes(rows["label"].to_numpy(), [names[i] for i in range(len(names))])
inv = pd.concat(inventory).groupby(level=[0, 1]).sum().reset_index()
inv.to_csv(out / "label_inventory.csv", index=False)
summary["rows"] = int(len(rows))
summary["labels"] = sorted(labels)
summary["scan_like_labels"] = sorted(l for l in labels if any(s in l.lower() for s in ("scan", "port")))

# 2. Deduplication, as Config A's rule: drop repeats and vectors seen under more than one label. Sort-based, so
#    it needs no group-wise pandas pass over tens of millions of rows; the result equals remove_duplicates'.
h = rows["hash"].to_numpy()
lab = rows["label"].cat.codes.to_numpy()
order = np.argsort(h, kind="stable")
hs, ls = h[order], lab[order]
start = np.r_[True, hs[1:] != hs[:-1]]
group = np.cumsum(start) - 1
mismatch = ls != ls[start][group]
conflicted_group = np.bincount(group, weights=mismatch) > 0
keep_sorted = start & ~conflicted_group[group]
distinct_mask = np.zeros(len(h), dtype=bool)
distinct_mask[order[keep_sorted]] = True
conflicting = np.zeros(len(h), dtype=bool)
conflicting[order] = conflicted_group[group]
rows["distinct"] = distinct_mask
summary["distinct_rows"] = int(distinct_mask.sum())
summary["conflicting_rows"] = int(conflicting.sum())
del h, lab, order, hs, ls, start, group, mismatch, keep_sorted, distinct_mask, conflicting
rows = rows.drop(columns=["hash"])

CAUSES = np.array(["positive", "not_tcp", "unobserved", "real_zero"])
VALUES = np.array(["positive", "zero", "neg1", "other"])
tcp = (rows["protocol"] == TCP).to_numpy()
for d in ("fwd", "bwd"):
    w, p = rows[f"win_{d}"].to_numpy(), rows[f"pkt_{d}"].to_numpy()
    rows[f"cause_{d}"] = np.select([w > 0, ~tcp, ~p], [0, 1, 2], 3).astype(np.int8)
    rows[f"value_{d}"] = np.select([w > 0, w == 0, w == -1], [0, 1, 2], 3).astype(np.int8)


def views():
    yield "raw", rows
    yield "distinct", rows[rows["distinct"]]


# 3. Zero causes and value classes per label.
causes = []
for view, f in views():
    for d in ("fwd", "bwd"):
        t = f.groupby(["label", f"value_{d}", f"cause_{d}"], observed=True).size().rename("rows").reset_index()
        t.columns = ["label", "value", "cause", "rows"]
        t["value"], t["cause"] = VALUES[t["value"]], CAUSES[t["cause"]]
        t.insert(0, "direction", d)
        t.insert(0, "view", view)
        causes.append(t)
pd.concat(causes).to_csv(out / "zero_causes.csv", index=False)

# 4. RST on backward real zeros, per label and view.
rst = []
for view, f in views():
    for code, cause in ((3, "real_zero"), (0, "positive"), (1, "not_tcp")):
        mask = f["cause_bwd"] == code
        if cause == "real_zero":  # a window of exactly 0; a TCP -1 with packets stays out (zero_causes.csv shows it)
            mask &= f["value_bwd"] == 1
        g = f[mask].groupby("label", observed=True)["rst"].agg(["size", "mean"]).reset_index()
        g.columns = ["label", "rows", "share_with_rst"]
        g.insert(0, "bwd_cause", cause)
        g.insert(0, "view", view)
        rst.append(g)
pd.concat(rst).to_csv(out / "rst_on_bwd.csv", index=False)

distinct = rows[rows["distinct"]]
# 5. Key values and most common values per label, TCP rows, distinct rows.
key, top = [], []
dtcp = distinct[distinct["protocol"] == TCP]
for label, g in dtcp.groupby("label", observed=True):
    for d, values in KEY_VALUES.items():
        for v in values:
            key.append({"label": label, "direction": d, "value": v, "rows": int((g[f"win_{d}"] == v).sum()),
                        "share_of_tcp": float((g[f"win_{d}"] == v).mean())})
        counts = g[f"win_{d}"].value_counts().head(8)
        for rank, (value, n) in enumerate(counts.items(), 1):
            top.append({"label": label, "direction": d, "rank": rank, "value": int(value),
                        "share_of_tcp": float(n / len(g)), "tcp_rows": int(len(g))})
pd.DataFrame(key).to_csv(out / "key_values.csv", index=False)
pd.DataFrame(top).to_csv(out / "top_values.csv", index=False)

# 6. Near-pure window pairs, distinct rows (all protocols, as S1).
counts = distinct.groupby(["win_fwd", "win_bwd", "label"], observed=True).size().rename("n").reset_index()
counts["pair_total"] = counts.groupby(["win_fwd", "win_bwd"])["n"].transform("sum")
pure = counts[counts["n"] / counts["pair_total"] >= PURE_SHARE].groupby("label", observed=True)["n"].sum()
coverage = (pure / distinct.groupby("label", observed=True).size()).fillna(0.0).rename("near_pure_coverage")
coverage.reset_index().to_csv(out / "near_pure_coverage.csv", index=False)

# 7. Rows per label, protocol mix, and labels per file (raw and distinct).
per_label = rows.groupby("label", observed=True).agg(rows=("distinct", "size"), distinct=("distinct", "sum"),
                                                     tcp_share=("protocol", lambda s: float((s == TCP).mean())))
per_label.reset_index().to_csv(out / "rows_by_label.csv", index=False)

(out / "summary.json").write_text(json.dumps(summary, indent=1, default=str), encoding="utf-8")
print(json.dumps({k: v for k, v in summary.items() if k != "files"}, indent=1, default=str))
