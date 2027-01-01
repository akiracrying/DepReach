"""Local reviewer access to the exact inverse diff after an authenticated clean rescan."""
import json

from scripts import protection_checks as checks
from scripts import protection_rescan as rescan
from scripts import temporary_protection as protection
from scripts.temporary_protection import _local, _read, _require


def _verified(inputs):
    _require(rescan.eligible(**inputs) is True)
    receipt = checks._authenticated((inputs["receipt"], inputs["receipt_sha256"]))
    packet = checks._authenticated((inputs["packet"], receipt["packet_sha256"]))
    review = inputs["review_inputs"]
    root, folder = _local(review["root"]), _local(review["candidate_dir"])
    source = review["source"]
    result = protection.preview(root, source, review["rule_path"], "limit_bytes", inverse=True)
    for key in ("original_sha256", "candidate_sha256"):
        _require(result[key] == packet[key])
    saved = _read(folder / "review.json", 65536)
    _require(saved == (json.dumps(result, sort_keys=True) + "\n").encode()
             and checks._digest(saved) == packet["review_sha256"]
             and checks._digest(_read(_local(review["scope"]), 65536)) == packet["scope_sha256"]
             and checks._digest(_read(_local(review["rule_path"]), 8192)) == packet["rule_sha256"])
    restored = _read(folder / "candidate.py", 16384)
    candidate = _local(inputs["candidate_root"])
    _require(checks._digest(restored) == packet["candidate_sha256"] and _read(candidate / source, 16384) == restored)
    rescan._candidate(candidate, review, packet, receipt)
    return packet, result["diff"]


def preview(**inputs):
    """Return a sensitive local review only. Never accept or apply a caller's patch."""
    try:
        packet, diff = _verified(inputs)
        return dict(recommendation=packet["recommendation"], approval=packet["approval"], diff=diff)
    except Exception:
        pass
    raise ValueError("Cleanup preview withheld")
