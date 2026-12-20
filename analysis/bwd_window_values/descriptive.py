"""The backward window values 229 to 247: where they come from (owner, 2026-12-20; closing note, open item 2).

Descriptive. Fits no model; writes only to OUT_DIR.

Hypothesis to test (general TCP knowledge, not established here): a TCP window field is scaled only after the
handshake. A Linux host with window scale 7 advertises about 229 to 247 on its ACKs (x128 = about 29,300 to 31,600
bytes), while its SYN-ACK carries an unscaled value such as 28960 or 29200. A backward "initial" window of 229 to
247 would then mean the flow's first backward packet was not a SYN-ACK: the extractor began the flow
mid-connection. If so, the value reflects extraction (where a flow starts) and the host's stack, not behaviour.

Tests, per backward-window class of TCP flows with backward packets:
1. SYN count: a flow that holds the handshake has 2 SYNs (SYN, SYN-ACK); one that starts mid-connection has 0.
1b. Handshake flows by number of backward packets: does a lone SYN-ACK record its own (unscaled) window?
1c. Whether the value grows with flow length (last packet) or not (an early packet).
2. Whether an earlier flow with the same Flow ID (5-tuple) exists (improved release): a continued connection.
3. Which hosts send the backward packets (the flow's Dst IP), and on which ports; the same hosts' SYN-ACK values.
4. The same classes in the original release (SYN count only; no IPs) and in CIC-DDoS2019 (SYN count, hosts).

Usage: .venv/bin/python -I analysis/bwd_window_values/descriptive.py OUT_DIR [DDOS_DIR]
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from aegis.data.improved import ATTEMPTED_COLUMN, _read, day_files, parse_labels
from aegis.data.loaders import _cicids_family

LOW, HIGH = 229, 247
TCP = 6
out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
ddos_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else None
summary = {"range": [LOW, HIGH]}


def window_class(w: pd.Series) -> np.ndarray:
    w = w.to_numpy()
    return np.select([(w >= LOW) & (w <= HIGH), w == 0, w < 0, (w > 0) & (w < 1024)],
                     ["229_247", "zero", "minus_one", "other_small"], "large")


def syn_class(s: pd.Series) -> np.ndarray:
    s = s.to_numpy()
    return np.select([s == 0, s == 1], ["syn0", "syn1"], "syn2plus")


def class_table(frame: pd.DataFrame, by: list[str]) -> pd.DataFrame:
    t = frame.groupby(by + ["bwd_class", "syn"], observed=True).size().rename("rows").reset_index()
    t["share_of_class"] = t["rows"] / t.groupby(by + ["bwd_class"])["rows"].transform("sum")
    return t


# 1. Improved release: primary (non-Attempted) TCP rows with backward packets.
COLS = ["Flow ID", "Src IP", "Dst IP", "Dst Port", "Protocol", "Timestamp", "Flow Duration", "Total Fwd Packet",
        "Total Bwd packets", "FWD Init Win Bytes", "Bwd Init Win Bytes", "SYN Flag Count", "FIN Flag Count",
        "Bwd RST Flags", "Label", ATTEMPTED_COLUMN]
parts = []
for path in day_files("data/cicids2017_improved"):
    f = _read(path)[COLS]
    family, attempted = parse_labels(f["Label"], f[ATTEMPTED_COLUMN], path.name)
    f = f.assign(family=family, day=path.stem)[~attempted]
    parts.append(f[(f["Protocol"] == TCP) & (f["Total Bwd packets"] > 0)].drop(columns=["Label", ATTEMPTED_COLUMN]))
imp = pd.concat(parts, ignore_index=True)
del parts
imp["bwd_class"] = window_class(imp["Bwd Init Win Bytes"])
imp["fwd_class"] = window_class(imp["FWD Init Win Bytes"])
imp["syn"] = syn_class(imp["SYN Flag Count"])
imp["time"] = pd.to_datetime(imp["Timestamp"], errors="coerce", format="mixed")
imp = imp.sort_values(["Flow ID", "time"], kind="stable")
imp["earlier_same_flow_id"] = imp.duplicated("Flow ID", keep="first").to_numpy()
summary["improved_rows"] = int(len(imp))

class_table(imp, []).to_csv(out / "improved_syn_by_class.csv", index=False)
class_table(imp, ["family"]).to_csv(out / "improved_syn_by_class_family.csv", index=False)
cont = imp.groupby(["bwd_class", "syn"])["earlier_same_flow_id"].agg(["size", "mean"]).reset_index()
cont.columns = ["bwd_class", "syn", "rows", "share_with_earlier_flow_id"]
cont.to_csv(out / "improved_continuation.csv", index=False)
fwd_vs_bwd = imp.groupby(["bwd_class", "fwd_class"]).size().rename("rows").reset_index()
fwd_vs_bwd.to_csv(out / "improved_fwd_class_by_bwd_class.csv", index=False)

# Hosts that send the backward packets (Dst IP), for the 229-247 class; and their SYN-ACK values (syn2plus flows).
mid = imp[imp["bwd_class"] == "229_247"]
hosts = mid.groupby("Dst IP").size().rename("rows").sort_values(ascending=False).head(25)
hosts.reset_index().to_csv(out / "improved_229_247_senders.csv", index=False)
rows = []
for host in hosts.index:
    h = imp[imp["Dst IP"] == host]
    handshake = h[h["syn"] == "syn2plus"]["Bwd Init Win Bytes"].value_counts().head(3)
    midflow = h[h["bwd_class"] == "229_247"]["Bwd Init Win Bytes"].value_counts().head(5)
    rows.append({"host": host, "rows_229_247": int(hosts[host]),
                 "ports": ";".join(map(str, h[h["bwd_class"] == "229_247"]["Dst Port"].value_counts().head(4).index)),
                 "handshake_bwd_top": ";".join(f"{int(v)}:{n}" for v, n in handshake.items()),
                 "midflow_bwd_top": ";".join(f"{int(v)}:{n}" for v, n in midflow.items())})
pd.DataFrame(rows).to_csv(out / "improved_hosts_handshake_vs_midflow.csv", index=False)
# 1b. Handshake flows by number of backward packets: with one backward packet (the SYN-ACK alone), which value is
#     recorded? If it is the unscaled SYN-ACK window, while flows with more backward packets record 229-247, the
#     backward value comes from a later packet than the SYN-ACK.
hs = imp[imp["syn"] == "syn2plus"].copy()
hs["bwd_packets"] = np.where(hs["Total Bwd packets"] >= 3, "3+", hs["Total Bwd packets"].astype(int).astype(str))
by_pk = hs.groupby(["bwd_packets", "bwd_class"]).size().rename("rows").reset_index()
by_pk["share"] = by_pk["rows"] / by_pk.groupby("bwd_packets")["rows"].transform("sum")
by_pk.to_csv(out / "improved_handshake_by_bwd_packets.csv", index=False)
top1 = hs[hs["bwd_packets"] == "1"]["Bwd Init Win Bytes"].value_counts().head(10)
top1.rename("rows").reset_index().to_csv(out / "improved_handshake_one_bwd_packet_values.csv", index=False)
h50 = hs[hs["Dst IP"] == "192.168.10.50"]
h50.groupby("bwd_packets")["Bwd Init Win Bytes"].agg(lambda v: ";".join(f"{int(k)}:{n}" for k, n in v.value_counts()
    .head(4).items())).rename("top_values").reset_index().to_csv(out / "improved_host50_by_bwd_packets.csv", index=False)
# 1c. Which later packet? On host .50's handshake flows, by backward packet count: if the value came from the last
#     backward packet, long flows would show windows grown by receive-window autotuning; if from an early packet
#     (the first after the SYN-ACK), it would stay near 229-235 however long the flow.
h50 = h50.assign(length=pd.cut(h50["Total Bwd packets"], [2, 3, 5, 10, 50, 1_000, 10**9],
                                labels=["3", "4-5", "6-10", "11-50", "51-1000", ">1000"]))
grow = h50.groupby("length", observed=True)["Bwd Init Win Bytes"].agg(
    rows="size", share_229_247=lambda v: float(((v >= LOW) & (v <= HIGH)).mean()),
    median="median", p90=lambda v: float(v.quantile(0.9)))
grow.reset_index().to_csv(out / "improved_host50_value_by_flow_length.csv", index=False)
del hs, h50
values = mid["Bwd Init Win Bytes"].value_counts().sort_index()
values.rename("rows").reset_index().to_csv(out / "improved_229_247_values.csv", index=False)
summary["improved_229_247_rows"] = int(len(mid))
summary["improved_229_247_distinct_hosts"] = int(mid["Dst IP"].nunique())
dur = imp.groupby("bwd_class")["Flow Duration"].median()
summary["improved_median_duration_us"] = {k: float(v) for k, v in dur.items()}
del imp, mid

# 2. Original release: SYN count per class (no IPs, no Protocol: rows with a positive or zero window only).
orig = []
for path in sorted(Path("data/cicids2017").glob("*.csv")):
    f = pd.read_csv(path, encoding="latin-1", low_memory=False)
    f.columns = f.columns.str.strip()
    f = f[(f["Total Backward Packets"] > 0) & (f["Init_Win_bytes_backward"] >= 0)]
    orig.append(pd.DataFrame({"family": f["Label"].map(_cicids_family).to_numpy(),
                              "bwd_class": window_class(f["Init_Win_bytes_backward"]),
                              "syn": syn_class(f["SYN Flag Count"])}))
orig = pd.concat(orig, ignore_index=True)
class_table(orig, []).to_csv(out / "original_syn_by_class.csv", index=False)
summary["original_rows"] = int(len(orig))
del orig

# 3. CIC-DDoS2019: TCP rows with backward packets, read in chunks.
if ddos_dir is not None:
    want = ["Destination IP", "Protocol", "Total Backward Packets", "Init_Win_bytes_backward", "SYN Flag Count",
            "Label"]
    acc, host_acc = [], []
    for path in sorted(p for p in ddos_dir.rglob("*.csv") if not p.name.startswith(".~lock")):
        for chunk in pd.read_csv(path, chunksize=2_000_000, encoding="latin-1", low_memory=False,
                                 usecols=lambda c: c.strip() in want):
            chunk.columns = chunk.columns.str.strip()
            c = chunk[(chunk["Protocol"] == TCP) & (chunk["Total Backward Packets"] > 0)]
            if c.empty:
                continue
            frame = pd.DataFrame({"label": c["Label"].astype(str).str.strip().to_numpy(),
                                  "bwd_class": window_class(c["Init_Win_bytes_backward"]),
                                  "syn": syn_class(c["SYN Flag Count"]), "host": c["Destination IP"].to_numpy()})
            acc.append(frame.groupby(["label", "bwd_class", "syn"]).size())
            host_acc.append(frame[frame.bwd_class == "229_247"].groupby("host").size())
    t = pd.concat(acc).groupby(level=[0, 1, 2]).sum().rename("rows").reset_index()
    t["share_of_class"] = t["rows"] / t.groupby(["label", "bwd_class"])["rows"].transform("sum")
    t.to_csv(out / "ddos2019_syn_by_class.csv", index=False)
    pd.concat(host_acc).groupby(level=0).sum().sort_values(ascending=False).head(25).rename("rows") \
        .reset_index().to_csv(out / "ddos2019_229_247_senders.csv", index=False)

(out / "summary.json").write_text(json.dumps(summary, indent=1, default=str), encoding="utf-8")
print(json.dumps(summary, indent=1, default=str))
