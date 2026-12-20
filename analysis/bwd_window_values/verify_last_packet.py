"""Verification of the "last backward packet" reading (docs/bwd-window-values-findings.md), improved release only.

Two rules predict differently for TCP handshake flows (SYN count >= 2) with at least 3 backward packets:
- last backward packet: a flow whose backward packets include an RST (window 0, usually the last packet) records 0
  far more often than a flow without one, and a recorded 0 almost always comes with a backward RST;
- first non-zero backward window (the fork after commit 2ad81fd): the SYN-ACK's window is recorded whatever comes
  later, so a backward RST does not make 0 likely, and 229-247 would be rare (the SYN-ACK is unscaled).

Usage: .venv/bin/python -I analysis/bwd_window_values/verify_last_packet.py OUT_DIR
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from aegis.data.improved import ATTEMPTED_COLUMN, _read, day_files, parse_labels

out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
COLS = ["Protocol", "Total Bwd packets", "Bwd Init Win Bytes", "SYN Flag Count", "Bwd RST Flags", "Label",
        ATTEMPTED_COLUMN]
parts = []
for path in day_files("data/cicids2017_improved"):
    f = _read(path)[COLS]
    _, attempted = parse_labels(f["Label"], f[ATTEMPTED_COLUMN], path.name)
    f = f[~attempted]
    parts.append(f[(f["Protocol"] == 6) & (f["SYN Flag Count"] >= 2) & (f["Total Bwd packets"] >= 3)]
                 [["Bwd Init Win Bytes", "Bwd RST Flags"]])
f = pd.concat(parts, ignore_index=True)
w, rst = f["Bwd Init Win Bytes"].to_numpy(), f["Bwd RST Flags"].to_numpy() > 0
syn_ack_like = np.isin(w, (29200, 28960, 65535, 8192, 14600, 14480, 5792, 64240, 65160, 42408, 42780))
result = {
    "flows": int(len(f)),
    "with_bwd_rst": int(rst.sum()),
    "share_zero_given_bwd_rst": float((w[rst] == 0).mean()),
    "share_zero_given_no_bwd_rst": float((w[~rst] == 0).mean()),
    "share_bwd_rst_given_zero": float(rst[w == 0].mean()),
    "share_229_247_given_no_bwd_rst": float(((w[~rst] >= 229) & (w[~rst] <= 247)).mean()),
    "share_syn_ack_like_values": float(syn_ack_like.mean()),
}
(out / "verify_last_packet.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
print(json.dumps(result, indent=1))
