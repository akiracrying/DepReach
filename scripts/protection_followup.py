"""Read-only follow-up on independently authenticated byte-limit evidence."""
import re

from packageurl import PackageURL

from scripts import protection_checks as checks
from scripts.protection_review import _RESULTS
from scripts.temporary_protection import _date, _require


def _pin(value):
    _require(re.fullmatch("[0-9a-f]{64}", value) and value != "0" * 64)
    return value


def _packet(pair):
    row = checks._authenticated(pair)
    _require(row.keys() == {"schema", "recommendation", "approval", "risk", "advisory",
                            "installation", "owner", "review_by", "max_bytes", "revision",
                            "rule_sha256", "results_sha256", *checks._ARTIFACTS})
    _require(row["schema"] == "depreach.protection-review.v1" and row["risk"] == "open"
             and row["approval"] == "outstanding" and row["recommendation"] == "recommend_owner_review"
             and type(row["max_bytes"]) is int and 1 <= row["max_bytes"] <= 16 << 20
             and re.fullmatch("[0-9a-f]{40}", row["revision"]) and row["revision"] != "0" * 40)
    _date(row["review_by"])
    for key in ("owner", "advisory"):
        _require(re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,127}", row[key]))
    item = row["installation"]
    _require(item.keys() == {"project_number", "purl", "component_ref"}
             and type(item["project_number"]) is int and 1 <= item["project_number"] <= 99999999
             and type(item["component_ref"]) is str and 0 < len(item["component_ref"]) <= 512
             and item["component_ref"].isprintable())
    package = PackageURL.from_string(item["purl"])
    _require(package.type == "pypi" and package.version and not package.namespace
             and not package.qualifiers and not package.subpath and package.to_string() == item["purl"])
    _require(row["results_sha256"].keys() == set(_RESULTS)
             and len(set(row["results_sha256"].values())) == len(_RESULTS)
             and row["candidate_sha256"] != row["original_sha256"])
    for value in (row["rule_sha256"], *row["results_sha256"].values(), *(row[k] for k in checks._ARTIFACTS)):
        _pin(value)
    return row


def decision(packet, approval=None):
    """Use only the current decision from the authorized owner of this exact packet."""
    try:
        forward = _packet(packet)
        state = "pending"
        if approval is not None:
            row = checks._authenticated(approval)
            _require(row.keys() == {"schema", "packet_sha256", "decision"}
                     and row["schema"] == "depreach.protection-decision.v1"
                     and row["packet_sha256"] == packet[1] and row["decision"] in ("approved", "rejected"))
            state = row["decision"]
        return dict(project_number=forward["installation"]["project_number"], review=packet[1][:16],
                    approval=state, risk="open")
    except Exception:
        pass
    raise ValueError("Protection decision withheld")


def application(packet, approval=None, *, receipt=None, after_suite=None, observed_sha256=None):
    """Compare the reviewed after-image to a separately observed installed source tree."""
    result = decision(packet, approval)
    if receipt is None:
        _require(after_suite is None and observed_sha256 is None)
        return dict(result, application="missing")
    try:
        forward = _packet(packet)
        record = checks._authenticated(receipt)
        _require(result["approval"] == "approved" and record.keys() == {
            "schema", "approval_sha256", "scope_sha256", "candidate_sha256", "snapshot_sha256"}
            and record["schema"] == "depreach.protection-application.v1")
        for key in ("approval_sha256", "scope_sha256", "candidate_sha256", "snapshot_sha256"):
            _pin(record[key])
        suite = checks._authenticated((after_suite, forward["results_sha256"]["after_suite"]))
        _require(suite.keys() == {*checks._ARTIFACTS, *checks._SHARED, *checks._SUITE, "side"}
                 and checks.runner._valid_suite(suite) and suite["status"] == "passed"
                 and type(suite["exit_code"]) is int and suite["exit_code"] == 0
                 and type(suite["skipped"]) is int and suite["skipped"] == 0
                 and all(_pin(suite[k]) for k in ("suite_sha256", "snapshot_sha256", "environment_sha256"))
                 and suite["side"] == "after" and suite["revision"] == forward["revision"]
                 and all(suite[k] == forward[k] for k in checks._ARTIFACTS))
        observed = _pin(observed_sha256)
        if (record["approval_sha256"] != approval[1] or record["snapshot_sha256"] != _pin(suite["snapshot_sha256"])
                or any(record[k] != forward[k] for k in ("scope_sha256", "candidate_sha256"))):
            state = "stale"
        else:
            state = "verified" if record["snapshot_sha256"] == observed else "drift"
        return dict(result, application=state)
    except Exception:
        pass
    raise ValueError("Protection application withheld")


def assess(*, evaluated_at, scope, **inputs):
    """Use the host clock only. The policy's review date is inclusive in UTC."""
    from datetime import datetime, timezone

    result = application(**inputs)
    forward = _packet(inputs["packet"])
    selected = checks._authenticated((scope, forward["scope_sha256"]))
    _require(selected.keys() == checks.evidence._FIELDS)
    scanned = _date(selected["scanned_on"])
    deadline = _date(forward["review_by"])
    _require(scanned <= deadline)
    if type(evaluated_at) is datetime and evaluated_at.tzinfo is timezone.utc:
        _require(evaluated_at.date() >= scanned)
    if type(evaluated_at) is not datetime or evaluated_at.tzinfo is not timezone.utc:
        status = "invalid"
    elif evaluated_at.date() > deadline:
        status = "expired"
    elif evaluated_at.date() == deadline:
        status = "due"
    elif result["application"] == "verified":
        status = "active"
    else:
        status = "unverified"
    return dict(result, review_by=deadline.isoformat(), protection=status)


def _prior(packet, scope, prior_report):
    from scripts import protection_evidence as evidence
    from scripts.protection_cleanup_review import _number
    from scripts.reach_entrypoints import _root
    from scripts.temporary_protection import _local

    forward = _packet(packet)
    selected = checks._authenticated((scope, forward["scope_sha256"]))
    item = forward["installation"]
    _require(selected.keys() == evidence._FIELDS and _number(selected) == item["project_number"]
             and all(selected[k] == item[k] for k in ("purl", "component_ref"))
             and all(selected[k] == forward[k] for k in ("advisory", "rule_sha256")))
    folder = _root(_local(prior_report))
    summary, read, _ = evidence._load(folder, selected)
    evidence._match(folder, summary, read, selected, forward)
    return folder, selected, summary, read


def _latest(latest):
    from scripts.osv import OsvIndex

    _require(type(latest) is tuple and len(latest) == 2)
    raw, pin = latest
    _require(type(raw) is bytes and 0 < len(raw) <= 8 << 20 and checks._digest(raw) == _pin(pin))
    records = checks.evidence._json(raw)
    _require(type(records) is list and 0 < len(records) <= 4096)
    return OsvIndex(records)


def upstream(packet, *, scope, prior_report, latest=None):
    """Apply the latest authenticated offline OSV data to the original target."""
    from packaging.version import Version

    try:
        _, selected, summary, _ = _prior(packet, scope, prior_report)
        result = dict(risk="open", upstream="unavailable", candidate=None,
                      baseline=summary["advisories"]["sha256"][:16], snapshot=None)
        if latest is None:
            return result
        index = _latest(latest)
        result["snapshot"] = latest[1][:16]
        rows, gaps = index.lookup(selected["purl"])
        hits = [r for r in rows if selected["advisory"] in (r["cve"], *r["aliases"])]
        if gaps or len(hits) != 1:
            return result
        versions = hits[0]["osv_fix_versions"]
        if not versions:
            return dict(result, upstream="no_documented_fix")
        _require(len(versions) <= 64)
        package = PackageURL.from_string(selected["purl"])
        for v in sorted(map(Version, versions)):
            if v > Version(package.version) and not v.is_prerelease and not v.is_devrelease:
                findings, gaps = index.lookup(PackageURL(type="pypi", name=package.name, version=str(v)).to_string())
                if not findings and not gaps:
                    return dict(result, upstream="candidate", candidate=str(v))
        return result
    except Exception:
        pass
    raise ValueError("Protection advisory comparison withheld")


def copies(packet, *, scope, prior_report, latest, root, source, current_report, current_sha256,
           scanned_on, evaluated_at):
    """Account for each service in the original bounded uv.lock inventory."""
    from datetime import datetime, timezone
    from scripts import protection_cleanup as cleanup, protection_evidence as evidence
    from scripts.protection_cleanup_review import _number
    from scripts.reach_entrypoints import _root
    from scripts.temporary_protection import _local, _read

    try:
        prior, selected, old, read_old = _prior(packet, scope, prior_report)
        _require(1 <= len(old["projects"]) <= 16)
        rows = [dict(project_number=_number(dict(project=p["artifacts"])), upgrade="unknown")
                for p in old["projects"]]
        result = dict(risk="open", copies=rows, inventory="unknown")
        _require(type(evaluated_at) is datetime and evaluated_at.tzinfo is timezone.utc)
        if _date(scanned_on) != evaluated_at.date() or _date(selected["scanned_on"]) > _date(scanned_on):
            return dict(result, inventory="stale")
        index = _latest(latest)
        current, root = (_root(_local(p)) for p in (current_report, root))
        _require(type(source) is str and _local(root / source).is_relative_to(root))
        summary = evidence._json(_read(current / "summary.json", 8 << 20))
        if summary["status"] == "scanned":
            new, read, files, _ = cleanup._current(current, current_sha256, latest[0])
        else:
            new, read, files = evidence._load(current, {"summary_sha256": current_sha256})
        _require(new["advisories"]["sha256"] == latest[1] and len(new["projects"]) <= 16
                 and all(new[k] == old[k] for k in ("python_version", "target_os", "target_cpu", "libc")))
        hashes = evidence._inventory(root, current, new, read, selected, source)
        keys = {(p["artifacts"], p["manifest"]) for p in new["projects"]}
        same = keys == {(p["artifacts"], p["manifest"]) for p in old["projects"]}
        name = PackageURL.from_string(selected["purl"]).name
        for row, p in zip(rows, old["projects"], strict=True):
            project, manifest = p["artifacts"], p["manifest"]
            if (project, manifest) not in keys:
                row["upgrade"] = "unaccounted"
                continue
            before = read_old(prior / project / "sbom.json")[0]
            after = read(current / project / "sbom.json")[0]
            try:
                a, = [c for c in before["components"] if c["name"] == name]
                b, = [c for c in after["components"] if c["name"] == name]
                item = cleanup.Installation(project, manifest, a["purl"], a["bom-ref"], b["purl"], b["bom-ref"])
                evidence._match(prior, old, read_old, dict(selected, project=project, manifest=manifest,
                                purl=a["purl"], component_ref=a["bom-ref"]), _packet(packet))
                _require(cleanup._service(before) == cleanup._service(after))
                cleanup._component(after, b["purl"], b["bom-ref"])
                hits, gaps = index.lookup(b["purl"])
                if not gaps and any(selected["advisory"] in (r["cve"], *r["aliases"]) for r in hits):
                    row["upgrade"] = "needed"
                else:
                    cleanup._transition(item, before, after, index, selected["advisory"])
                    from packaging.version import Version

                    original, gaps = index.lookup(a["purl"])
                    hit, = [r for r in original if selected["advisory"] in (r["cve"], *r["aliases"])]
                    _require(not gaps and any(Version(a["version"]) < Version(v) <= Version(b["version"])
                                              for v in hit["osv_fix_versions"]))
                    row["upgrade"] = "verified"
            except (ValueError, KeyError, TypeError):
                continue
        for path, digest in hashes.items():
            _require(checks._digest(_read(path, 16 << 20)) == digest)
        for path, (_, digest) in files.items():
            _require(checks._digest(_read(path, 8 << 20)) == digest)
        return dict(result, inventory="current" if same else "incomplete")
    except Exception:
        pass
    raise ValueError("Protection inventory withheld")


def follow_up(*, evidence, scope, prior_report, latest=None, scan=None, inverse=None):
    """Report one next check. Never transfer forward approval to the inverse change."""
    from scripts import protection_cleanup_review

    state = assess(scope=scope, **evidence)
    base = dict(packet=evidence["packet"], scope=scope, prior_report=prior_report, latest=latest)
    release = upstream(**base)
    view = dict(state, **{k: v for k, v in release.items() if k != "risk"},
                inventory="unknown", copies=[], removal="unapproved")
    if scan is not None:
        view.update(copies(**base, evaluated_at=evidence["evaluated_at"], **scan))
    ready = (state["application"] == "verified" and state["protection"] == "active"
             and release["upstream"] == "candidate" and view["inventory"] == "current"
             and all(row["upgrade"] == "verified" for row in view["copies"]))
    if inverse is not None:
        _require(ready and all(inverse[k] == scan[k] for k in ("root", "current_report", "source"))
                 and inverse["prior_report"] == prior_report and inverse["forward_sha256"] == base["packet"][1])
        review = protection_cleanup_review.owner_packet(**inverse)
        _require(review["current_sha256"] == scan["current_sha256"])
        action = "request_removal_approval"
    elif ready:
        action = "verify_inverse_and_regression"
    elif state["protection"] in ("expired", "due", "invalid"):
        action = "review_protection"
    elif state["approval"] != "approved":
        action = "revise_change" if state["approval"] == "rejected" else "request_approval"
    elif state["application"] != "verified":
        action = "verify_application"
    elif release["upstream"] != "candidate":
        action = "check_upstream"
    else:
        action = "upgrade_and_rescan"
    return dict(view, next_check=action)


def portfolio(attempts):
    """Group attempts by host-assigned work item, never by package or local project number."""
    _require(type(attempts) is list and 1 <= len(attempts) <= 32)
    groups = {}
    for key, inputs in attempts:
        _require(type(key) is int and 1 <= key <= 99999999 and type(inputs) is dict)
        seen = groups.setdefault(key, [])
        try:
            view = follow_up(**inputs)
        except (ValueError, KeyError, TypeError, OSError):
            view = dict(risk="open", protection="unknown", next_check="verify_evidence")
        if not any(inputs == previous and view == prior for previous, prior in seen):
            seen.append((inputs, view))
    return [dict(work_item=key, conflict=len(group) > 1, risk="open",
                 attempts=[view for _, view in group]) for key, group in sorted(groups.items())]
