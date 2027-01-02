"""Read one pending keyword recommendation without approval or staging."""
from scripts import migration, repair_adaptation_suggestion as recorded
from scripts.protection_checks import _authenticated, _digest
from scripts.temporary_protection import _require


def _payload(grant, pin):
    return dict(schema="depreach.keyword-request.v1", problem="after_failed", binding_sha256=pin,
                **{k: grant[k] for k in ("purl", "target_purl", "function", "wrapper", "old")})


def request(*, opt_in=False, **inputs):
    if opt_in is True:
        try:
            grant, _ = recorded._scope(True, opt_in=True, **inputs)
            return _payload(grant, inputs["permission_sha256"])
        except Exception:
            pass
    return None


def _record(*, inputs, request_sha256, suggestion, suggestion_sha256):
    grant, raw = recorded._scope(True, **inputs)
    payload = _payload(grant, inputs["permission_sha256"])
    _require(_digest(recorded.encode_request(payload)) == request_sha256)
    value = _authenticated((suggestion, suggestion_sha256))
    _require(value.keys() == {"schema", "request_sha256", "new"}
             and value["schema"] == "depreach.keyword-suggestion.v1" and value["request_sha256"] == request_sha256)
    _require(migration._identifier(value["new"]) and value["new"] != grant["old"])
    return grant, raw, value["new"]


def review(**evidence):
    try:
        grant, _, new = _record(**evidence)
        return dict(status="pending_independent_review", old=grant["old"], new=new)
    except Exception:
        pass
    raise ValueError("Keyword suggestion withheld")


def approved_preview(*, approval, allow_local_diff=False, **evidence):
    """Render the independent catalog plan only. No path from model text to staging."""
    from scripts import repair_keyword_preview as preview
    from scripts.temporary_protection import _local

    try:
        _require(allow_local_diff is True)
        grant, raw, new = _record(**evidence)
        identity, rule, original, *_ = preview.selection._select(**approval)
        for key in ("root", "run", "upgraded"):
            _require(_local(approval[key]).resolve(strict=True) == _local(evidence["inputs"][key]).resolve(strict=True))
        _require(raw == original and rule["new"] == new)
        _require(all(rule[k] == grant[k] for k in ("old", "wrapper", "function", "file", "module", "sites")))
        _require(all(identity[k] == grant[k] for k in (
            "project_id", "attempt_id", "revision", "summary_sha256", "proposal_sha256", "verification_sha256",
            "source_sha256", "baseline_sha256", "failed_sha256", "purl", "target_purl")))
        diff = preview._preview(approval, True)
        _require(_record(**evidence) == (grant, raw, new))
        return diff
    except Exception:
        pass
    raise ValueError("Approved keyword preview withheld")
