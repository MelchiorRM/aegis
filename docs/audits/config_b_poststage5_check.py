"""Read-only post-stage-5 integrity checks: ledger, determinism artifacts, preservation.

The determinism comparison is checked for exact equality only: no metric is interpreted or compared between arms.
"""
import csv, hashlib, json, sys
from pathlib import Path

from aegis.config_b import analysis, identity, protocol
from aegis.config_b.compute import Ledger
from aegis.experiments.baseline import FoldStore
from aegis.frozen import frozen_digest

OUT = Path("results/config_b")
PRE_HASHES, PRE_LEDGER, PRE_FP = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
FAMS = protocol.HELD_OUT_FAMILIES
FOLDS = ("seen", *[f"holdout_{f}" for f in FAMS])
ok = True


def check(cond, msg):
    global ok
    ok &= bool(cond)
    print(("PASS " if cond else "FAIL ") + msg)


# --- 1. Ledger ---
ledger = Ledger(OUT / "compute_ledger.csv", 71.5)
pre = list(csv.DictReader(PRE_LEDGER.open()))
now = list(csv.DictReader((OUT / "compute_ledger.csv").open()))
check(now[:len(pre)] == pre, f"[1] ledger: the {len(pre)} rows before stage 5 are unchanged; {len(now) - len(pre)} rows appended")
rows = [r for r in ledger.rows if r["stage"] == "5"]
check(all(r["stage"] == "5" for r in ledger.rows[len(pre):]), "[1] every appended row is stage 5")
fits = [r for r in rows if ":reference:" in r["label"]]
other = [r for r in rows if r not in fits]
by_arm = {a: sum(1 for r in fits if r["label"].startswith(a + ":")) for a in protocol.ARMS}
check(len(fits) == 75 and by_arm == {"A": 25, "B": 25, "B0": 25}, f"[1] {len(fits)} fit rows, by arm {by_arm}")
check(len({r["label"] for r in fits}) == len(fits), "[1] no fit was recorded twice")
for r in other:
    print(f"     non-fit row: {r['label']}: {r['cpu_seconds']:.1f} s CPU")
total = ledger.measured_hours("5")
cpu_fit = sum(r["cpu_seconds"] for r in fits) / 3600
print(f"[1] stage 5: fits {cpu_fit:.4f} CPU-h by arm "
      f"{ {a: round(sum(r['cpu_seconds'] for r in fits if r['label'].startswith(a + ':')) / 3600, 4) for a in protocol.ARMS} }; "
      f"outside fits {total - cpu_fit:.4f}; total {total:.4f} of ceiling {protocol.STAGE_CEILINGS['5']}")
done = [s for s in protocol.STAGES if (OUT / f"stage_{s}.done").exists()]
check(done == list(protocol.STAGES), f"[1] finished stages {done}: every registered stage")
spent = ledger.total_hours()
print(f"[1] spent {spent:.4f} CPU-h (bank included); remaining approved budget {71.5 - spent:.3f}; "
      f"measured by stage { {s: round(ledger.measured_hours(s), 4) for s in protocol.STAGES} }")
check(spent <= 71.5 and spent < protocol.IN_STAGE_STOP, "[1] within the approved budget and below the in-stage stop")
s = json.loads((OUT / "stage_5.done").read_text())
print(f"[1] stage_5.done (pre-stage projection, issue 33): stage 5 {s['measured_by_stage']['5']:.4f}; total {s['measured_total']:.4f}; "
      f"projected {s['projected_total']:.2f}")
check(abs(s["measured_by_stage"]["0"] - protocol.STAGE0_SPENT_CPU_HOURS) < 1e-9  # The bank is a protocol constant, not ledger rows.
      and all(abs(s["measured_by_stage"][k] - ledger.measured_hours(k)) < 1e-9 for k in protocol.STAGES[:-1]),
      "[1] stage_5.done's bank equals the protocol constant and its stages 1 to 4c equal the ledger")
load = [r for r in rows if r["label"].startswith("load")]
check(load and abs(s["measured_by_stage"]["5"] - sum(r["cpu_seconds"] for r in load) / 3600) < 1e-9,
      "[1] stage_5.done's own-stage figure is the dataset load only (issue 33)")
times = [r["finished_utc"] for r in ledger.rows[len(pre):]]
print(f"[1] stage 5 finished_utc from {times[0]} to {times[-1]}; out-of-order rows: {sum(b < a for a, b in zip(times, times[1:]))}")

# --- 2. Determinism artifacts ---
want = {f"cicids2017_improved__seed{s}__{a}_reference_{f}.csv" for a in protocol.ARMS for s in protocol.FOLD_SEEDS for f in FOLDS}
present = {p.name for p in (OUT / "determinism").iterdir()}
check(present == want, f"[2] determinism/ holds exactly the 75 reference outer folds ({len(present)}); "
                       f"missing {sorted(want - present)}; unexpected {sorted(present - want)}")
acc_missing, acc_diff = [], []
for a in protocol.ARMS:
    for seed in protocol.FOLD_SEEDS:
        for f in FOLDS:
            tail = "seen" if f == "seen" else "holdout__" + f[len("holdout_"):]
            orig = OUT / "accounting" / f"folds__seed{seed}__{a}__reference__{tail}.json"
            again = OUT / "accounting" / f"determinism__seed{seed}__{a}__reference__{tail}.json"
            if not again.exists():
                acc_missing.append(again.name)
            elif json.loads(orig.read_text()) != json.loads(again.read_text()):
                acc_diff.append(again.name)
check(not acc_missing, f"[2] all 75 rerun accounting files present; missing {acc_missing}")
print(f"[2] info: {75 - len(acc_missing) - len(acc_diff)} of 75 rerun accounting files are identical to the original fold's "
      f"(ratio, replay counts, weights); differing {acc_diff}")
saved = json.loads((OUT / "determinism.json").read_text())
original = FoldStore(OUT / "folds").load_all()
original = original[original["treatment"] == protocol.REFERENCE]
again = json.loads(json.dumps(analysis.compare_exact(original, FoldStore(OUT / "determinism").load_all()), default=str))
check(saved == again, "[2] determinism.json equals a fresh recomputation from folds/ and determinism/")
print(f"[2] determinism.json: passed {saved['passed']}; rows original {saved['rows_original']}, rerun {saved['rows_rerun']}; "
      f"differences {saved['n_differences']}")
check(saved["passed"] is True and saved["n_differences"] == 0 and saved["rows_original"] == saved["rows_rerun"] == len(original),
      "[2] the determinism check passed: every recorded column except timing matches exactly, on every row")

# --- 3. Preservation of what existed after stage 4c ---
changed, gone, lines = [], [], PRE_HASHES.read_text().splitlines()
for line in lines:
    digest, name = line.split(maxsplit=1)
    path = OUT / name
    if not path.exists():
        gone.append(name)
    elif hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        changed.append(name)
print(f"[3] of {len(lines)} files hashed after stage 4c: changed {changed}, removed {gone}")
check(not gone and set(changed) <= {"./compute_ledger.csv", "./preprocessing_fingerprints.json"},
      "[3] no stage 4c or earlier output changed or removed, except the ledger (append-only, checked in [1]) and the fingerprint registry")
fp, old_fp = json.loads((OUT / "preprocessing_fingerprints.json").read_text()), json.loads(PRE_FP.read_text())
check(all(fp.get(k) == v for k, v in old_fp.items()), f"[3] all {len(old_fp)} fingerprints registered before stage 5 are unchanged ({len(fp)} now)")
check(not (OUT / "results.csv").exists(), "[3] no result tables written: the report step has not run")

# --- 4. Identities ---
check(frozen_digest() == "25685b84dd83f65c", f"[4] Config A identity {frozen_digest()}")
check(identity.digest() == "7b900fea59b6cf35", f"[4] Config B identity {identity.digest()} equals the signed addendum")
print("POST-STAGE-5 CHECKS: " + ("ALL PASSED" if ok else "FAILURES ABOVE"))
