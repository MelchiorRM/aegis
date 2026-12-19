"""Shortcut investigation S1: descriptive analysis of the TCP window columns on improved CICIDS2017.

Plan: docs/shortcut-investigation-plan.md (approved 2026-12-06), stage S1. Fits no model. Reads only the
development data, already used in full by Phase 1 and Config B, and writes only to the output directory.

Rows are the primary (non-Attempted) rows exactly as Config A loads them (loader and drop columns from
configs/baseline.yaml). "Cleaned" rows are those Config A trains and tests on after `remove_duplicates`.
Host and day columns, which the loader drops as identifiers, are read from the same files in the same order,
and the alignment is checked before anything is computed.

Each 0 in a window column is classified as:
- not_tcp: the flow is not TCP, so it has no window;
- unobserved: TCP, but no packet in that direction;
- real_zero: TCP, with packets in that direction, and an initial window of 0.

Usage: .venv/bin/python -I analysis/shortcut_investigation/s1_window_descriptive.py OUT_DIR
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from aegis.config import load_config
from aegis.data.improved import ATTEMPTED_COLUMN, _read, day_files, load_cicids2017_improved, parse_labels

WINDOW = {"fwd": "FWD Init Win Bytes", "bwd": "Bwd Init Win Bytes"}
PACKETS = {"fwd": "Total Fwd Packet", "bwd": "Total Bwd packets"}
SIDE = ["Src IP", "Dst IP", "Dst Port", "Protocol", "Bwd RST Flags", *WINDOW.values(), *PACKETS.values()]
TCP = 6
PURE_SHARE = 0.95  # A window pair is "near-pure" if at least this share of its cleaned rows is one family.

out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
config = load_config(Path("configs/baseline.yaml"))
source = next(d for d in config.datasets if d.kind == "cicids2017_improved")
directory = Path(source.path)

# 1. The rows Config A sees, and its duplicate removal, recomputed exactly as remove_duplicates does.
ds = load_cicids2017_improved(directory, source.drop_columns)
keys = pd.DataFrame({"hash": pd.util.hash_pandas_object(ds.X, index=False).to_numpy(), "family": ds.family.astype(str)})
conflicting = keys.groupby("hash")["family"].transform("nunique").to_numpy() > 1
repeated = keys.duplicated("hash").to_numpy()
cleaned = ~conflicting & ~repeated

# 2. Host, day and window columns from the same files, in the same order, Attempted rows excluded.
parts = []
for path in day_files(directory):
    frame = _read(path)
    _, attempted = parse_labels(frame["Label"], frame[ATTEMPTED_COLUMN], path.name)
    side = frame.loc[~attempted, SIDE].copy()
    side["day"] = path.stem
    parts.append(side)
    del frame
side = pd.concat(parts, ignore_index=True)
del parts

# 3. Alignment: the side table must carry the same rows as the dataset.
assert len(side) == len(ds.X), (len(side), len(ds.X))
for col in (*WINDOW.values(), *PACKETS.values(), "Protocol"):
    a = pd.to_numeric(side[col], errors="coerce").to_numpy(dtype="float64")
    b = ds.X[col].to_numpy(dtype="float64")
    assert np.array_equal(a, b, equal_nan=True), f"alignment failed on {col}"
alignment = {"rows": int(len(side)), "cleaned_rows": int(cleaned.sum()), "checked_columns": 7, "aligned": True}

frame = pd.DataFrame({
    "family": ds.family.astype(str),
    "day": side["day"].to_numpy(),
    "src": side["Src IP"].astype(str).to_numpy(),
    "dst": side["Dst IP"].astype(str).to_numpy(),
    "dst_port": pd.to_numeric(side["Dst Port"], errors="coerce").to_numpy(),
    "protocol": ds.X["Protocol"].to_numpy(),
    "cleaned": cleaned,
    "bwd_rst": pd.to_numeric(side["Bwd RST Flags"], errors="coerce").to_numpy(),
    **{f"win_{d}": ds.X[c].to_numpy() for d, c in WINDOW.items()},
    **{f"pkt_{d}": ds.X[c].to_numpy() for d, c in PACKETS.items()},
})
del side, ds, keys


def zero_kind(df: pd.DataFrame, d: str) -> pd.Series:
    kind = pd.Series("nonzero", index=df.index)
    zero = df[f"win_{d}"] == 0
    kind[zero & (df.protocol != TCP)] = "not_tcp"
    kind[zero & (df.protocol == TCP) & (df[f"pkt_{d}"] == 0)] = "unobserved"
    kind[zero & (df.protocol == TCP) & (df[f"pkt_{d}"] > 0)] = "real_zero"
    return kind


for d in WINDOW:
    frame[f"kind_{d}"] = zero_kind(frame, d)
negative = {d: int((frame[f"win_{d}"] < 0).sum()) for d in WINDOW}

# 4. Per family: TCP share and how each column's zeros split, in raw and cleaned rows.
rows = []
for view, sub in (("raw", frame), ("cleaned", frame[frame.cleaned])):
    for fam, g in sub.groupby("family"):
        row = {"view": view, "family": fam, "rows": len(g), "tcp_share": float((g.protocol == TCP).mean())}
        for d in WINDOW:
            shares = g[f"kind_{d}"].value_counts(normalize=True)
            for k in ("nonzero", "not_tcp", "unobserved", "real_zero"):
                row[f"{d}_{k}"] = float(shares.get(k, 0.0))
            row[f"{d}_distinct"] = int(g[f"win_{d}"].nunique())
        rows.append(row)
zeros = pd.DataFrame(rows)
zeros.to_csv(out / "zeros_by_family.csv", index=False)

# 4b. The same split as row counts (acceptance criterion 1), cleaned rows, plus non-TCP rows with a nonzero window.
counts = []
for fam, g in frame[frame.cleaned].groupby("family"):
    for d in WINDOW:
        vc = g[f"kind_{d}"].value_counts()
        counts.append({"family": fam, "direction": d, "rows": len(g),
                       **{k: int(vc.get(k, 0)) for k in ("nonzero", "not_tcp", "unobserved", "real_zero")}})
pd.DataFrame(counts).to_csv(out / "zero_counts_by_family.csv", index=False)
not_tcp_nonzero = {d: int(((frame.protocol != TCP) & (frame[f"win_{d}"] != 0)).sum()) for d in WINDOW}

# 5. Most common values per family and column, cleaned rows.
top = []
c = frame[frame.cleaned]
for fam, g in c.groupby("family"):
    for d in WINDOW:
        vc = g[f"win_{d}"].value_counts()
        for value, n in vc.head(5).items():
            top.append({"family": fam, "direction": d, "value": float(value), "rows": int(n), "share": n / len(g)})
pd.DataFrame(top).to_csv(out / "top_values.csv", index=False)

# 6. Near-pure window pairs: (fwd, bwd) values whose cleaned rows are at least 95% one family.
pairs = c.groupby(["win_fwd", "win_bwd"]).family.agg(rows="size", top=lambda s: s.value_counts().index[0],
                                                    top_share=lambda s: s.value_counts(normalize=True).iloc[0])
pure = pairs[(pairs.top_share >= PURE_SHARE) & (pairs.top != "benign")].reset_index()
coverage = []
for fam, g in c.groupby("family"):
    if fam == "benign":
        continue
    mine = pure[pure.top == fam]
    covered = g.merge(mine[["win_fwd", "win_bwd"]], on=["win_fwd", "win_bwd"]).shape[0]
    coverage.append({"family": fam, "rows": len(g), "near_pure_pairs": len(mine), "rows_on_near_pure_pairs": covered,
                     "share_on_near_pure_pairs": covered / len(g)})
pd.DataFrame(coverage).to_csv(out / "near_pure_coverage.csv", index=False)
pure.sort_values("rows", ascending=False).to_csv(out / "near_pure_pairs.csv", index=False)

# 7. Hosts and days per family (raw rows), with the window values on the busiest source hosts.
hosts = []
for fam, g in frame.groupby("family"):
    if fam == "benign":
        continue
    for role in ("src", "dst"):
        for ip, n in g[role].value_counts().head(5).items():
            h = g[g[role] == ip]
            hosts.append({"family": fam, "role": role, "ip": ip, "rows": int(n), "share": n / len(g),
                          "days": ",".join(sorted(h.day.unique())),
                          "top_fwd": ",".join(f"{v:g}" for v in h.win_fwd.value_counts().head(3).index),
                          "top_bwd": ",".join(f"{v:g}" for v in h.win_bwd.value_counts().head(3).index)})
pd.DataFrame(hosts).to_csv(out / "hosts_by_family.csv", index=False)
frame.groupby(["family", "day"]).size().rename("rows").reset_index().to_csv(out / "rows_by_family_day.csv", index=False)

# 8. The same window values on benign traffic from the attack hosts, against all other benign hosts.
attack_src = set(pd.read_csv(out / "hosts_by_family.csv").query("role == 'src'").ip)
benign = c[c.family == "benign"]
on_attack_hosts = benign[benign.src.isin(attack_src)]
host_overlap = {"attack_source_hosts": sorted(attack_src), "benign_rows_from_them": int(len(on_attack_hosts)),
                "benign_rows_total": int(len(benign))}

# 9. Key values: how their cleaned TCP rows split by family, and benign traffic on the same hosts.
tcp = c[c.protocol == TCP]
value_rows = []
for d, values in (("fwd", (29200, 8192, 1024, 31337, 32768, 4, 64240, 65535)), ("bwd", (0, 235, 229, 237, 247, 256, 28960))):
    for v in values:
        vc = tcp[tcp[f"win_{d}"] == v].family.value_counts()
        value_rows.append({"direction": d, "value": v, "tcp_rows": int(vc.sum()),
                           "benign_share": float(vc.get("benign", 0) / max(vc.sum(), 1)),
                           **{f"rows_{f}": int(n) for f, n in vc.items()}})
pd.DataFrame(value_rows).fillna(0).to_csv(out / "key_values_by_family.csv", index=False)
btcp = tcp[tcp.family == "benign"]
benign_hosts = {
    "benign_tcp_rows": int(len(btcp)),
    "benign_tcp_share_fwd": {str(v): float((btcp.win_fwd == v).mean()) for v in (29200, 8192, 1024)},
    "benign_tcp_share_bwd_0": float((btcp.win_bwd == 0).mean()),
    "benign_to_192.168.10.50_bwd_top": {f"{k:g}": int(n) for k, n in btcp[btcp.dst == "192.168.10.50"].win_bwd.value_counts().head(4).items()},
    "benign_to_205.174.165.73_rows": int((btcp.dst == "205.174.165.73").sum()),
}

# 10. bot and portscan: the shared window pair and the shared host.
bot, ps = c[c.family == "bot"], c[c.family == "portscan"]
pair = (8192, 237)
overlap = {
    "bot_rows": int(len(bot)), "bot_zero_fwd": int((bot.win_fwd == 0).sum()), "bot_zero_bwd": int((bot.win_bwd == 0).sum()),
    "bot_dst_ports": {f"{k:g}": int(n) for k, n in bot.dst_port.value_counts().head(3).items()},
    "bot_rows_on_pair_8192_237": int(((bot.win_fwd == pair[0]) & (bot.win_bwd == pair[1])).sum()),
    "portscan_rows_by_src": {k: int(n) for k, n in ps.src.value_counts().items()},
    "portscan_rows_on_pair_8192_237": int(((ps.win_fwd == pair[0]) & (ps.win_bwd == pair[1])).sum()),
    "portscan_pair_rows_by_src": {k: int(n) for k, n in ps[(ps.win_fwd == pair[0]) & (ps.win_bwd == pair[1])].src.value_counts().items()},
    "benign_rows_on_pair_8192_237": int(((c.family == "benign") & (c.win_fwd == pair[0]) & (c.win_bwd == pair[1])).sum()),
    "bot_source_hosts": sorted(bot.src.unique()),
}

# 11. Backward real zeros: share whose flow carries a backward RST (a closed-port reply has window 0).
rst = {}
for view, sub in (("raw", frame), ("cleaned", c)):
    z = sub[sub.kind_bwd == "real_zero"]
    rst[view] = {fam: {"real_zero": int(len(g)), "with_bwd_rst": int((g.bwd_rst > 0).sum())} for fam, g in z.groupby("family")}

summary = {"bwd_real_zero_rst": rst, "alignment": alignment, "negative_window_values": negative, "not_tcp_nonzero_window": not_tcp_nonzero, "near_pure_share": PURE_SHARE,
           "host_overlap": host_overlap, "benign_hosts": benign_hosts, "bot_portscan_overlap": overlap}
(out / "summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
print(json.dumps(summary, indent=1))
print(zeros.round(3).to_string())
