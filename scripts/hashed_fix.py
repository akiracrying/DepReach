"""Atomic updates of Python pins carrying exactly one universal wheel hash."""
import hashlib
from packageurl import PackageURL

from scripts import checked_wheels as wheels
from scripts.hashed_pins import parse_hashed, render_hashed
from scripts.inventory import target_environment
from scripts.python_fix import _check_constraints, _python_ok, _validated_actions
from scripts.remediation import _pins


def requested(raw):
    return isinstance(raw, bytes) and b"--hash" in raw and _pins(raw) is None


def propose_updates(raw, plan, *, lookup_release, lookup_findings, python_version):
    """Validate the complete hashed pin set. Do not fetch or authorize a wheel here."""
    actions = _validated_actions(plan, raw)
    original = hashlib.sha256(raw).hexdigest()
    items = [{"purl": a["purl"], "candidate_version": a["candidate_version"], "status": "blocked",
              "reasons": []} for a in actions]
    evidence = {"schema_version": 1, "strategy": "hashed_python_pins", "verification": "metadata_only",
                "project_tests": "not_run", "transitive_resolution": "not_run", "status": "no_changes",
                "requirements_sha256": original, "updated_sha256": original, "python_version": python_version,
                "actions": items, "diff": "", "declared_hashes_verified": False}
    if not actions:
        return raw, evidence

    def blocked(reason):
        evidence.update(status="blocked", reason=reason)
        for item in items:
            item["reasons"] = [reason]
        return raw, evidence

    pins = parse_hashed(raw)
    if not pins:
        return blocked("unsupported_requirements")
    if len(pins) + len(items) > 64:
        return blocked("release_limit")
    environment = target_environment({"python_full_version": python_version})
    targets = {}
    for action, item in zip(actions, items, strict=True):
        if action["status"] != "review_candidate":
            return blocked(action["status"])
        purl = PackageURL.from_string(action["purl"])
        if (purl.type != "pypi" or purl.qualifiers or purl.subpath or purl.namespace
                or purl.name not in pins or purl.name in targets
                or pins[purl.name].version != purl.version):
            return blocked("pin_identity_mismatch")
        targets[purl.name] = item
        item.update(line=pins[purl.name].line, target_purl=purl._replace(version=item["candidate_version"]).to_string())

    releases, versions, updates = {}, {}, {}

    def select(name, version):
        release = lookup_release(name, version)
        wheel = wheels._select(name, version, lambda *_: release, False)
        # The worker selects for Python 3.11. Also respect the scan environment.
        selected = [row for row in release["urls"] if row.get("filename") == wheel.filename]
        if (len(selected) != 1
                or not all(_python_ok(part.get("requires_python"), environment["python_full_version"])
                           for part in (release["info"], selected[0]))):
            raise wheels._Blocked("incompatible_requires_python")
        releases[name], versions[name] = release, version
        return wheel

    try:
        # Validate all original pins before considering any replacement.
        for name, pin in pins.items():
            if select(name, pin.version).sha256 != pin.sha256:
                return blocked("declared_hash_mismatch")
        for name, item in targets.items():
            version = item["candidate_version"]
            candidate = select(name, version)
            if candidate.sha256 == pins[name].sha256:
                return blocked("unchanged_archive_integrity")
            findings = lookup_findings(item["target_purl"])
            if not isinstance(findings, list):
                raise ValueError("Invalid hashed candidate lookup")
            if findings:
                return blocked("candidate_has_findings")
            updates[name] = version, candidate.sha256
            item.update(wheel_filename=candidate.filename, target_findings=0)
    except wheels._Blocked as exc:
        return blocked(str(exc))
    constraints = _check_constraints(versions, releases, environment)
    evidence["constraints"] = constraints
    if constraints["issues"]:
        return blocked(constraints["issues"][0]["reason"])
    if constraints["unresolved_dependencies"]:
        return blocked("incomplete_constraints")
    try:
        updated = render_hashed(raw, updates)
    except ValueError:
        return blocked("unsupported_requirements")
    for item in items:
        item.update(status="proposed", changes_sha256=True)
    evidence.update(status="proposed", updated_sha256=hashlib.sha256(updated).hexdigest())
    return updated, evidence
