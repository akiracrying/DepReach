"""Offline preview of one host-selected temporary byte restriction."""
from scripts import protection_evidence as evidence
from scripts import temporary_protection as protection
from scripts.protection_checks import _digest
from scripts.temporary_protection import _local, _read, _require


def _validated(*, root, source, rule_path, risk_report, risk_scope, scope_sha256,
               original_sha256, advisory, component_ref):
    scope_path = _local(risk_scope)
    raw = _read(scope_path, 8192)
    _require(type(scope_sha256) is str and _digest(raw) == scope_sha256)
    scope = evidence._json(raw)
    _require(type(advisory) is type(component_ref) is type(original_sha256) is str
             and scope["advisory"] == advisory and scope["component_ref"] == component_ref)
    review = protection.preview(root, source, rule_path, "limit_bytes",
                                risk_report=risk_report, risk_scope=scope_path)
    trusted = _read(_local(rule_path), 8192)
    _require(_digest(trusted) == scope["rule_sha256"] and _read(scope_path, 8192) == raw
             and review["original_sha256"] == original_sha256)
    return review, protection._rule(trusted, source), scope


def preview(*, include_source=False, **inputs):
    """The host independently authenticates the selection and wrapper digest."""
    try:
        review, rule, scope = _validated(**inputs)
        _require(type(include_source) is bool)
        extras = {}
        if include_source:
            raw = _read(_local(inputs["root"]) / inputs["source"], 2048)
            _require(_digest(raw) == review["original_sha256"])
            extras["wrapper"] = raw.decode("utf-8")
        return dict(**extras, fix_status="no_fix_available", risk="open", advisory=rule["advisory"],
                    component_ref=scope["component_ref"], original_sha256=review["original_sha256"],
                    scope_sha256=inputs["scope_sha256"], write_authorized=False)
    except Exception:
        pass
    raise ValueError("Proposal withheld")


def prompt(*, include_source=False, **inputs):
    """Project fixed instructions and optional untrusted data into separate fields."""
    view = preview(include_source=include_source, **inputs)
    return dict(instructions="Choose one temporary byte limit or abstain. Return only a JSON choice.",
                choices=["limit_bytes", "abstain"], threshold="host_policy",
                regression=["preserve_normal_call", "reject_oversize_before_call"],
                data={key: view[key] for key in ("fix_status", "wrapper") if key in view})


def suggest(*, recorded, **inputs):
    """Read a single recorded choice under the independently selected rule."""
    from scripts.protection_advice import _choice

    try:
        choice = _choice(recorded)
        view = preview(**inputs)
        return dict(view, choice=choice, proposed=choice == "limit_bytes")
    except Exception:
        pass
    raise ValueError("Proposal withheld")


def candidate(*, recorded, include_diff=False, **inputs):
    """Render the trusted edit locally without materializing either file."""
    from scripts.protection_advice import _choice

    _require(_choice(recorded) == "limit_bytes" and type(include_diff) is bool)
    review, _, _ = _validated(**inputs)
    return {key: value for key, value in review.items() if include_diff or key != "diff"}


def regression(*, recorded, **inputs):
    """Describe boundary behavior as data, never as model-authored code."""
    from scripts.protection_advice import _choice

    _require(_choice(recorded) == "limit_bytes")
    _, rule, _ = _validated(**inputs)
    limit = rule["max_bytes"]
    return dict(schema="depreach.byte-regression.v1",
                normal=dict(length=limit, calls=1, result="forwarded"),
                affected=dict(length=limit + 1, calls=0, result=None),
                expected_before="oversize_forwarded", expected_after="passed")


def _pin(data):
    import json

    return _digest(json.dumps(data, sort_keys=True, separators=(",", ":")).encode())


def approval_request(*, recorded, **inputs):
    """The host authenticates the two decisions separately from this request."""
    hashes = candidate(recorded=recorded, **inputs)
    check = regression(recorded=recorded, **inputs)
    binding = dict(**hashes, scope_sha256=inputs["scope_sha256"], regression_sha256=_pin(check),
                   recorded_sha256=_digest(recorded))
    return dict(schema="depreach.protection-stage.v1", **binding,
                required=["wrapper_owner", "regression_reviewer"], approved=False)


def stage(*, recorded, destination, owner, reviewer, **inputs):
    """Use a private host-owned parent and independently authenticated decision pairs."""
    import re
    from scripts.protection_checks import _authenticated
    from scripts.reach_entrypoints import _root

    request = approval_request(recorded=recorded, **inputs)
    actors = set()
    for role, pair in zip(request["required"], (owner, reviewer), strict=True):
        decision = _authenticated(pair)
        actor = decision.get("actor")
        _require(type(actor) is str and re.fullmatch("[a-z0-9_-]{1,64}", actor)
                 and decision == dict(role=role, actor=actor, request_sha256=_pin(request),
                                      decision="approve_stage"))
        actors.add(actor)
    _require(len(actors) == 2)
    root = _root(_local(inputs["root"]))
    output = _local(destination)
    parent = _root(output.parent)
    report = _root(_local(inputs["risk_report"]))
    _require(not parent.resolve().is_relative_to(report.resolve()))
    review, rule, _ = _validated(**inputs)
    raw = _read(root / inputs["source"], 16384)
    _require(_digest(raw) == request["original_sha256"])
    data = protection._candidate(raw.decode(), rule).encode()
    _require(_digest(data) == request["candidate_sha256"])

    def recheck():
        _require(approval_request(recorded=recorded, **inputs) == request)

    protection._export(root, output, data, review, recheck)
    return dict(staged=True, applied=False, risk="open")


def checked(*, recorded, results, **inputs):
    """Match four trusted isolated results to the exact approved check and pair."""
    from scripts.protection_review import owner_packet

    request = approval_request(recorded=recorded, **inputs)
    _require(results["regression_sha256"] == request["regression_sha256"])
    source = {k: inputs[k] for k in ("root", "source", "rule_path", "risk_report", "risk_scope")}
    packet = owner_packet(**source, **results)
    _require(all(packet[k] == request[k] for k in ("original_sha256", "candidate_sha256", "scope_sha256")))
    return dict(packet=packet, normal="passed_both", affected_before="oversize_forwarded",
                affected_after="blocked", risk="open")


def follow_up(*, evidence, latest=None, scan=None, inverse=None, **inputs):
    """Match the current proposal to an independently retained owner packet."""
    from scripts import protection_followup

    packet = checked(**inputs)["packet"]
    _require(protection_followup._packet(evidence["packet"]) == packet)
    scope = _read(_local(inputs["risk_scope"]), 8192)
    result = protection_followup.follow_up(evidence=evidence, scope=scope, prior_report=inputs["risk_report"],
                                            latest=latest, scan=scan, inverse=inverse)
    return dict(result, owner=packet["owner"], risk="open", retain_regression=True,
                regression_sha256=inputs["results"]["regression_sha256"], removal_authorized=False)


def main(argv=None):
    """Read the fixed two-service fixture layout using independent operator pins."""
    import json
    import sys

    args = sys.argv[1:] if argv is None else argv
    try:
        folder, scope_pin, source_pin, advisory, component = args
        base = _local(folder)
        view = preview(root=base / "app", source="web/audio.py", rule_path=base / "rule.json",
                       risk_report=base / "report", risk_scope=base / "scope.json", scope_sha256=scope_pin,
                       original_sha256=source_pin, advisory=advisory, component_ref=component)
        print(json.dumps({key: view[key] for key in ("fix_status", "risk", "write_authorized")}))
        return 0
    except Exception:
        print(json.dumps(dict(state="withheld", write_authorized=False)))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
