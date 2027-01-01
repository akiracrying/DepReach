"""Opt-in advice on one verified byte-limit rule. No provider or checkout writes."""
from hashlib import sha256

from scripts import protection_evidence as evidence
from scripts import temporary_protection as protection
from scripts.temporary_protection import _local, _read, _require


def _choice(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= 64)
    reply = evidence._json(raw)
    _require(type(reply) is dict and reply.keys() == {"choice"}
             and reply["choice"] in ("limit_bytes", "abstain"))
    return reply["choice"]


def propose(root, *, source, rule_path, risk_report, risk_scope, advise):
    """Return candidate bytes for isolated tests, None on abstention, or raise on uncertainty.

    The host authenticates the selection, keeps the inputs immutable and
    supplies an explicit trusted callback returning a bounded JSON byte string.
    """
    try:
        _require(callable(advise) and type(source) is str)
        root, rule_path, report, scope = map(_local, (root, rule_path, risk_report, risk_scope))
        selection = _read(scope, 8192)
        trusted = _read(rule_path, 8192)

        def checked():
            result = protection.preview(root, source, rule_path, "limit_bytes",
                                        risk_report=report, risk_scope=scope)
            _require(_read(scope, 8192) == selection and _read(rule_path, 8192) == trusted)
            return result

        before = checked()
        # This fixed projection is independent of every caller-controlled string.
        choice = _choice(advise({"fix_status": "no_fix_available", "input": "bytes",
                                 "choices": ["limit_bytes", "abstain"]}))
        if choice == "abstain":
            return None

        # Use the original local rule only. A second valid but different
        # report or selection cannot inherit advice from the first review.
        rule = protection._rule(trusted, source)
        original = _read(root / source, 16384)
        _require(sha256(original).hexdigest() == before["original_sha256"])
        candidate = protection._candidate(original.decode("utf-8"), rule).encode("utf-8")
        _require(sha256(candidate).hexdigest() == before["candidate_sha256"] and checked() == before)
        return candidate
    except Exception:
        # Keep callback diagnostics and private input paths out of the result.
        pass
    raise ValueError("Protection advice withheld")
