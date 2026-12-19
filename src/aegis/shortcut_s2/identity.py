"""The S2 identity, and the authorization check every stage runs first (pre-registration section 9).

    python -m aegis.shortcut_s2.identity   # show the identity and whether the signed addendum matches it

Rule (as Config B's): the first 16 hex digits of sha256 over the sorted-key JSON of
- the Config A identity it inherits;
- the S2 source files;
- the Config A experiment code S2 reuses, which is outside Config A's frozen identity;
- the protocol constants.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path

from aegis.frozen import frozen_digest
from aegis.provenance import PACKAGE_DIR
from aegis.shortcut_s2 import protocol

S2_FILES = tuple(sorted(f"shortcut_s2/{p.name}" for p in (PACKAGE_DIR / "shortcut_s2").glob("*.py")))
REUSED_FILES = ("experiments/artifacts.py", "experiments/baseline.py")
CONSTANTS = (
    "DATASET", "HELD_OUT_FAMILIES", "FOLD_SEEDS", "WINDOW", "PACKETS", "PROTOCOL_COLUMN", "TCP", "CAUSES",
    "NEUTRALIZED_VALUE", "REFERENCE", "VARIANTS", "REUSES_REFERENCE_MODEL", "PRIMARY_METRIC", "SHORTCUT_MIN_DROP",
    "SECONDARY_CONTRASTS", "RERUN_VARIANTS", "S1_ZERO_COUNTS", "REPLICATION", "STAGES", "PLANNING_ESTIMATE",
    "STOP_AT",
)


def _sha(name: str) -> str:
    return hashlib.sha256((PACKAGE_DIR / name).read_text(encoding="utf-8").replace("\r\n", "\n").encode()).hexdigest()


def current_identity() -> dict:
    return json.loads(json.dumps({
        "config_a": frozen_digest(),
        "s2_sha256": {name: _sha(name) for name in S2_FILES},
        "reused_sha256": {name: _sha(name) for name in REUSED_FILES},
        "protocol": {name: getattr(protocol, name) for name in CONSTANTS},
    }, default=list))


def digest() -> str:
    return hashlib.sha256(json.dumps(current_identity(), sort_keys=True).encode()).hexdigest()[:16]


def _utc(value: str, what: str) -> datetime:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        raise PermissionError(f"{what} is not a UTC timestamp: {value!r}") from None


def authorization(stage: str, path: Path = protocol.REGISTRATION) -> dict:
    """Default-deny. Every condition must hold, or ``PermissionError``.

    - The pre-registration is registered, and every amendment is signed by the owner.
    - The identity addendum is signed by the owner and names the current identity.
    - ``stage`` is authorized by the owner after the addendum was signed. ``report`` needs ``rerun``.

    Returns the compute limit in force: the latest owner-approved stop, or the registered one.
    """
    record = json.loads(path.read_text(encoding="utf-8"))
    owner = record.get("registered_by")
    if not owner or not record.get("registered_utc") or record.get("status") != "registered":
        raise PermissionError("the S2 pre-registration is not registered")
    registered = _utc(record["registered_utc"], "registered_utc")
    for amendment in record.get("amendments", []):
        if amendment.get("amended_by") != owner or not amendment.get("amended_utc"):
            raise PermissionError(f"S2 amendment {amendment.get('number')} is not signed by {owner}")
    addendum = record.get("identity_addendum") or {}
    if addendum.get("signed_by") != owner or not addendum.get("signed_utc"):
        raise PermissionError("no identity addendum signed by the owner; no stage may run")
    if addendum.get("s2_identity") != digest():
        raise PermissionError(f"the S2 identity is {digest()}, not the signed {addendum.get('s2_identity')}")
    signed = _utc(addendum["signed_utc"], "identity_addendum.signed_utc")
    if signed < registered:
        raise PermissionError("the identity addendum predates the registration")
    needed = "rerun" if stage == "report" else stage
    if needed not in protocol.STAGES:
        raise PermissionError(f"unknown stage {stage!r}")
    granted = [a for a in record.get("stage_authorizations", [])
               if needed in a.get("stages", []) and a.get("authorized_by") == owner and a.get("authorized_utc")
               and _utc(a["authorized_utc"], "authorized_utc") >= signed]
    if not granted:
        raise PermissionError(f"stage {needed} is not authorized by {owner} after the identity addendum")
    approvals = [a for a in record.get("compute_approvals", []) if a.get("approved_by") == owner and a.get("approved_utc")]
    latest = max(approvals, key=lambda a: _utc(a["approved_utc"], "approved_utc"), default={})
    return {"stop_at_cpu_hours": float(latest.get("stop_at_cpu_hours", protocol.STOP_AT))}


def main() -> None:
    record = json.loads(protocol.REGISTRATION.read_text(encoding="utf-8"))
    addendum = record.get("identity_addendum") or {}
    recorded, signed = addendum.get("s2_identity"), bool(addendum.get("signed_by") and addendum.get("signed_utc"))
    print(f"S2 identity: {digest()}")
    if recorded != digest():
        print(f"Does not match the identity addendum (recorded: {recorded})")
    else:
        print("Matches the identity addendum, " + ("signed" if signed else "which is NOT signed: no stage may run"))


if __name__ == "__main__":
    main()
