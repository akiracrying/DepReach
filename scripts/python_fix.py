"""Propose changes to plain Python pins using release and advisory snapshots.

All data access is supplied by the caller. This module never installs wheels,
builds source distributions, executes the project or writes a file.
"""
import codecs
import difflib
import hashlib
import re
from collections import deque

from packageurl import PackageURL
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version

from scripts.inventory import target_environment
from scripts.package_metadata import _compatible_tags
from scripts.remediation import _PIN, _pins, build_plan


def _validated_actions(plan, requirements):
    """Rebuild the decisions from hints. Never apply preview text or offsets."""
    digest = hashlib.sha256(requirements).hexdigest()
    if not isinstance(plan, dict) or plan.get("requirements_sha256") != digest:
        raise ValueError("Plan requirements_sha256 does not match the input")
    if (type(plan.get("schema_version")) is not int or plan["schema_version"] != 1
            or plan.get("mode") != "dry_run" or plan.get("scope") != "reported_findings_only"
            or not isinstance(plan.get("actions"), list)):
        raise ValueError("Unsupported remediation plan")
    rows = []
    for action in plan["actions"]:
        if (not isinstance(action, dict) or not isinstance(action.get("purl"), str)
                or not isinstance(action.get("instances"), list)
                or not isinstance(action.get("advisories"), list) or not action["advisories"]):
            raise ValueError("Invalid remediation action")
        for advisory in action["advisories"]:
            if (not isinstance(advisory, dict)
                    or (advisory.get("id") is not None and not isinstance(advisory["id"], str))):
                raise ValueError("Invalid remediation advisory")
            source = "osv" if "osv_fix_versions" in advisory else "vdb"
            field = f"{source}_fix_versions"
            if not isinstance(advisory.get(field), list):
                raise ValueError("Invalid remediation hints")
            rows.append({"purl": action["purl"], "cve": advisory.get("id"),
                         "source": source, field: advisory[field]})
    checked_plan = build_plan(rows, requirements)
    if plan.get("candidate_source") != checked_plan["candidate_source"]:
        raise ValueError("Remediation plan source disagrees with advisories")
    rebuilt = checked_plan["actions"]
    fields = ("purl", "advisories", "candidate_version", "status", "verification",
              "pin_preview", "pin_preview_unavailable")
    if len(rebuilt) != len(plan["actions"]) or any(
            original.get(key) != checked.get(key) or (key in original) != (key in checked)
            for original, checked in zip(plan["actions"], rebuilt) for key in fields):
        raise ValueError("Remediation actions disagree with advisories or requirements")
    return rebuilt


def _matches_release(release, name, version):
    info = release.get("info") if isinstance(release, dict) else None
    return (isinstance(info, dict) and isinstance(info.get("name"), str)
            and canonicalize_name(info["name"]) == name and info.get("version") == version)


def _python_ok(spec, python_version):
    if spec is None or spec == "":
        return True
    try:
        return isinstance(spec, str) and SpecifierSet(spec).contains(python_version)
    except ValueError:
        return False


def _wheel(release, name, version, environment, tags):
    """Identify a published compatible binary without executing a build."""
    if release is None:
        return None, "release_not_found"
    if not _matches_release(release, name, version):
        return None, "release_identity_mismatch"
    info = release["info"]
    if info.get("yanked") is not False:
        return None, "release_yanked_or_unknown"
    if not _python_ok(info.get("requires_python"), environment["python_full_version"]):
        return None, "incompatible_requires_python"
    if not isinstance(release.get("urls"), list) or not release["urls"]:
        return None, "no_published_files"
    compatible = []
    for file in release["urls"]:
        if (not isinstance(file, dict) or file.get("packagetype") != "bdist_wheel"
                or file.get("yanked") is not False
                or not _python_ok(file.get("requires_python"), environment["python_full_version"])):
            continue
        filename = file.get("filename")
        if not isinstance(filename, str) or not re.fullmatch(r"[a-zA-Z0-9._+-]{1,255}", filename):
            continue
        try:
            project, parsed_version, _, file_tags = parse_wheel_filename(filename)
        except ValueError:
            continue
        if project == name and parsed_version == Version(version) and tags.intersection(file_tags):
            compatible.append(filename)
    if not compatible:
        return None, "no_compatible_non_yanked_wheel"
    return min(compatible), None


def _check_constraints(versions, releases, environment):
    """Check all declared pins together, including reverse edges and extras."""
    dependencies, issues, missing = {}, [], set()
    for name, version in versions.items():
        release = releases[name]
        if not _matches_release(release, name, version):
            issues.append({"reason": "pin_metadata_unavailable", "source": name})
            continue
        requirements = release["info"].get("requires_dist")
        if requirements is None:
            missing.add(name)
            continue
        if not isinstance(requirements, list) or any(not isinstance(s, str) for s in requirements):
            issues.append({"reason": "invalid_requires_dist", "source": name})
            continue
        try:
            dependencies[name] = [Requirement(s) for s in requirements]
        except (ValueError, RecursionError):
            issues.append({"reason": "invalid_requires_dist", "source": name})

    pending = deque((name, "") for name in dependencies)
    seen = set()
    unresolved = set()
    while pending:
        name, extra = pending.popleft()
        if (name, extra) in seen:
            continue
        seen.add((name, extra))
        for requirement in dependencies.get(name, []):
            try:
                if requirement.marker and not requirement.marker.evaluate({**environment, "extra": extra}):
                    continue
            except (ValueError, KeyError, TypeError, RecursionError):
                issues.append({"reason": "invalid_requires_dist", "source": name})
                continue
            target = canonicalize_name(requirement.name)
            if requirement.url:
                issues.append({"reason": "direct_url_dependency", "source": name, "target": target})
            elif target not in versions:
                unresolved.add(target)
            elif not requirement.specifier.contains(versions[target], prereleases=True):
                issues.append({"reason": "pinned_dependency_conflict", "source": name, "target": target,
                               "requires": str(requirement.specifier), "selected": versions[target]})
            else:
                pending.extend((target, value) for value in sorted(requirement.extras))
    return {"issues": issues, "missing_requires_dist": sorted(missing),
            "unresolved_dependencies": sorted(unresolved)}


def _render(requirements, pins, updates):
    """Preserve exact bytes, exposing only normalized declarations in the diff."""
    lines = requirements.decode("utf-8-sig").splitlines(keepends=True)
    before, after = ["\n"] * len(lines), ["\n"] * len(lines)
    for name, (line, spelling, current) in pins.items():
        index = line - 1
        before[index] = after[index] = f"{spelling}=={current}\n"
        if name in updates:
            start, end = _PIN.fullmatch(lines[index]).span(2)
            version = updates[name]
            lines[index] = lines[index][:start] + version + lines[index][end:]
            after[index] = f"{spelling}=={version}\n"
    diff = "".join(difflib.unified_diff(before, after, "a/requirements.txt", "b/requirements.txt", n=0))
    bom = codecs.BOM_UTF8 if requirements.startswith(codecs.BOM_UTF8) else b""
    return bom + "".join(lines).encode("utf-8"), diff


def propose_updates(requirements: bytes, plan: dict, *, lookup_release, lookup_findings,
                    python_version: str) -> tuple[bytes, dict]:
    """Propose a compatible batch. Lookup errors must never become empty results."""
    if not isinstance(python_version, str) or not re.fullmatch(
            r"[1-9]\.(?:0|[1-9][0-9]?)(?:\.(?:0|[1-9][0-9]{0,2}))?", python_version):
        raise ValueError("Expected a numeric Python version (major.minor or major.minor.patch)")
    environment = target_environment({"python_full_version": python_version})
    actions = _validated_actions(plan, requirements)
    pins = _pins(requirements)
    text = requirements.decode("utf-8-sig")
    if (re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x85\u2028\u2029]", text)
            or any(line.rstrip().endswith("\\") for line in text.splitlines())
            or any(not spelling[-1].isalnum() for _, spelling, _ in (pins or {}).values())):
        pins = None
    evidence = {"schema_version": 1, "requirements_sha256": plan["requirements_sha256"],
                "python_version": python_version, "actions": [], "diff": "",
                "status": "blocked" if actions else "no_changes",
                "updated_sha256": plan["requirements_sha256"],
                "verification": "metadata_only", "transitive_resolution": "not_run",
                "project_tests": "not_run"}
    tags = None
    updates, releases, proposed = {}, {}, {}
    for action in actions:
        purl, version = action["purl"], action["candidate_version"]
        item = {"purl": purl, "candidate_version": version, "status": "blocked", "reasons": []}
        evidence["actions"].append(item)
        if action["status"] != "review_candidate":
            item["reasons"].append(action["status"])
            continue
        package = PackageURL.from_string(purl)
        if package.type != "pypi":
            item["reasons"].append("unsupported_ecosystem")
            continue
        if pins is None or "pin_preview" not in action:
            item["reasons"].append("unsupported_requirements" if pins is None else "no_matching_plain_pin")
            continue
        name = canonicalize_name(package.name)
        item.update(line=pins[name][0], target_purl=f"pkg:pypi/{name}@{version}")
        release = lookup_release(name, version)
        if tags is None:
            tags = set(_compatible_tags(environment))
        wheel, reason = _wheel(release, name, version, environment, tags)
        if reason:
            item["reasons"].append(reason)
            continue
        item["wheel_filename"] = wheel
        findings = lookup_findings(item["target_purl"])
        if not isinstance(findings, list) or any(not isinstance(row, dict) for row in findings):
            raise ValueError("Advisory lookup did not return a findings array")
        item["target_findings"] = len(findings)
        if findings:
            item["reasons"].append("candidate_has_findings")
            continue
        updates[name], releases[name], proposed[name] = version, release, item
    if not updates:
        return requirements, evidence

    # A rejected candidate leaves its original pin active. Verify constraints
    # against the actual resulting set. Never emit a subset after a conflict.
    versions = {name: updates.get(name, pin[2]) for name, pin in pins.items()}
    for name, version in versions.items():
        if name not in releases:
            releases[name] = lookup_release(name, version)
    constraints = _check_constraints(versions, releases, environment)
    evidence["constraints"] = constraints
    if constraints["issues"]:
        for item in proposed.values():
            item["reasons"] = sorted({issue["reason"] for issue in constraints["issues"]})
        return requirements, evidence

    updated, diff = _render(requirements, pins, updates)
    for item in proposed.values():
        item["status"] = "proposed"
    evidence.update(status="proposed", updated_sha256=hashlib.sha256(updated).hexdigest(), diff=diff)
    return updated, evidence
