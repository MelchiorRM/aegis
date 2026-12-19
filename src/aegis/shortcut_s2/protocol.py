"""Every fixed value of the registered S2 protocol, in one place.

Each constant cites the section of ``docs/preregistration/shortcut_s2.md`` (registered 2026-12-19T08:53:08Z) that
sets it. Changing one is a protocol change: it needs a dated, signed amendment, and it changes the S2 identity.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
REGISTRATION = ROOT / "docs" / "preregistration" / "shortcut_s2.json"

# Section 2: scope.
DATASET = "cicids2017_improved"
HELD_OUT_FAMILIES = ("bot", "brute_force", "dos", "portscan")
FOLD_SEEDS = (0, 1, 2, 3, 4)

# Section 4: definitions.
WINDOW = {"fwd": "FWD Init Win Bytes", "bwd": "Bwd Init Win Bytes"}
PACKETS = {"fwd": "Total Fwd Packet", "bwd": "Total Bwd packets"}
PROTOCOL_COLUMN = "Protocol"
TCP = 6
CAUSES = ("not_tcp", "unobserved", "real_zero")
NEUTRALIZED_VALUE = 0  # The value neutralizing treats as not observed (artifacts profile, marker 0).

# Section 5: variants. Order matters only for reporting.
REFERENCE = "reference"
VARIANTS = ("reference", "no_window", "values_recoded", "cause_only", "values_only", "neutralize_train",
            "neutralize_eval")
REUSES_REFERENCE_MODEL = ("neutralize_eval",)  # V6: re-scores V0's models, fits nothing.
FITTED_VARIANTS = tuple(v for v in VARIANTS if v not in REUSES_REFERENCE_MODEL)

# Section 6: analysis.
PRIMARY_METRIC = "raw_recall"
SHORTCUT_MIN_DROP = 0.10
SECONDARY_CONTRASTS = (("values_recoded", "values_only"), ("cause_only", "no_window"))  # first minus second

# Section 8: checks.
RERUN_VARIANTS = ("reference", "cause_only")
# S1's zero_counts_by_family.csv (sha256 0b27baaf...7e60afb44), cleaned rows: family -> direction -> cause -> rows.
S1_ZERO_COUNTS = {
    "benign": {"fwd": (843965, 28, 4478), "bwd": (843965, 5692, 30406)},
    "bot": {"fwd": (0, 0, 0), "bwd": (0, 0, 0)},
    "brute_force": {"fwd": (0, 0, 0), "bwd": (0, 0, 3952)},
    "dos": {"fwd": (0, 0, 2598), "bwd": (0, 0, 2316)},
    "heartbleed": {"fwd": (0, 0, 10), "bwd": (0, 0, 0)},
    "infiltration": {"fwd": (0, 0, 9), "bwd": (0, 1, 2)},
    "portscan": {"fwd": (181, 0, 0), "bwd": (181, 204, 5296)},
    "web_attack": {"fwd": (0, 0, 0), "bwd": (0, 0, 0)},
}
# Config B's fresh arm-A audit rows that V1 and V4 are compared with (section 8, replication check).
REPLICATION = {"no_window": "no_tcp_window", "values_only": "neutralize_missing_markers"}

# Section 10: compute (CPU-h). The calibration replaces the estimate before the full run is authorized.
STAGES = ("calibration", "main", "rerun")
PLANNING_ESTIMATE = 6.0
STOP_AT = 12.0
