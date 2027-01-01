"""Read-only owner review for one verified forward byte limit."""
import re

from scripts import protection_checks as checks
from scripts import protection_evidence as evidence
from scripts.temporary_protection import _local, _read, _require, _rule


_RESULTS = ("before_suite", "before_regression", "after_suite", "after_regression")


def owner_packet(root, **inputs):
    """Use the same trusted host arguments as protection_checks.compare_results.

    Keep all evidence immutable. The result is a summary for a human, never
    an approval or a substitute for the independently authenticated inputs.
    """
    try:
        root = _local(root)
        for key in ("rule_path", "risk_scope", "risk_report", "candidate_dir"):
            inputs[key] = _local(inputs[key])
        decision = checks.compare_results(root, **inputs)
        _require(decision == "recommend_owner_review")

        # The four authenticated results agree on these exact artifact pins.
        before = checks._authenticated(inputs["before_suite"])
        after = checks._authenticated(inputs["after_suite"])
        selection = _read(inputs["risk_scope"], 8192)
        _require(checks._digest(selection) == before["scope_sha256"])
        scope = evidence._json(selection)
        trusted = _read(inputs["rule_path"], 8192)
        _require(checks._digest(trusted) == scope["rule_sha256"])
        rule = _rule(trusted, inputs["source"])
        _require(rule["advisory"] == scope["advisory"] and rule["original_sha256"] == before["original_sha256"])
        project = re.fullmatch(r"project-([0-9]{4,8})", scope["project"])
        _require(project and int(project[1]) > 0)

        packet = dict(
            schema="depreach.protection-review.v1", recommendation=decision,
            approval="outstanding", risk="open", advisory=rule["advisory"],
            installation=dict(project_number=int(project[1]), purl=scope["purl"], component_ref=scope["component_ref"]),
            owner=rule["owner"], review_by=rule["review_by"], max_bytes=rule["max_bytes"],
            revision=inputs["revision"], rule_sha256=scope["rule_sha256"],
            results_sha256={name: inputs[name][1] for name in _RESULTS},
            **{name: before[name] for name in checks._ARTIFACTS},
        )
        # Close the interval between comparison and projection without trusting
        # a later file just because it has the same name.
        artifacts, snapshots = checks._artifacts(
            root, inputs["source"], inputs["rule_path"], inputs["risk_report"],
            inputs["risk_scope"], inputs["candidate_dir"])
        _require(artifacts == {name: before[name] for name in checks._ARTIFACTS}
                 and snapshots == [before["snapshot_sha256"], after["snapshot_sha256"]])
        return packet
    except Exception:
        pass
    raise ValueError("Protection packet withheld")
