"""Bounded search for a least compatible set of Python pins in a trusted snapshot.

Every affected package needs an explicit fixed boundary for each advisory.
Alternative versions are choices in the provided release set, never new
advisory hints, and are checked against the same advisory source again.
"""
import hashlib
import re
from collections import defaultdict, deque

from packageurl import PackageURL
from packaging.markers import UndefinedComparison, UndefinedEnvironmentName
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version

from scripts import python_fix
from scripts.inventory import target_environment
from scripts.package_metadata import _compatible_tags
from scripts.remediation import _pins, _release, version_hint


class _Blocked(Exception):
    """Only fixed reason codes may be copied into evidence."""


def _branch(version):
    return (version.major,) if version.major else (0, version.minor)


def _index(records, pins):
    by_name = defaultdict(dict)
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("info"), dict):
            raise _Blocked("invalid_release_metadata")
        name, version = record["info"].get("name"), record["info"].get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            raise _Blocked("invalid_release_metadata")
        name = canonicalize_name(name, validate=True)
        if name not in pins:
            continue
        parsed = _release(version, "pypi")
        if parsed is None:
            continue  # Ignore development, local, pre- and post-releases.
        if parsed in by_name[name]:
            raise _Blocked("ambiguous_release_identity")
        by_name[name][parsed] = record
    return by_name


def _boundary(action, item, pins):
    """Agree on one exact spelling per advisory and release before any search."""
    pkg = PackageURL.from_string(action["purl"])
    name = canonicalize_name(pkg.name)
    if (pkg.type != "pypi" or pkg.namespace or pkg.qualifiers or pkg.subpath
            or name not in pins or pins[name][2] != pkg.version):
        raise _Blocked("no_matching_plain_pin")
    if action["status"] not in ("review_candidate", "conflicting_versions"):
        raise _Blocked(action["status"])
    current = Version(pkg.version)
    floors = []
    by_id, spellings = {}, {}
    for advisory in action["advisories"]:
        if not advisory.get("id"):
            raise _Blocked("missing_advisory_identity")
        source = "osv" if "osv_fix_versions" in advisory else "vdb"
        # _validated_actions rebuilt these hints through version_hint.
        fixed = [v for v in advisory[f"{source}_fix_versions"] if _branch(Version(v)) == _branch(current)]
        if len(fixed) != 1:
            raise _Blocked("ambiguous_fixed_branch" if fixed else "no_same_branch_fix_hint")
        value = fixed[0]
        if by_id.setdefault(advisory["id"], value) != value:
            raise _Blocked("ambiguous_fixed_branch")
        if spellings.setdefault(Version(value), value) != value:
            raise _Blocked("ambiguous_release_identity")
        floors.append({"id": advisory["id"], "source": source, "fixed_version": value})
    minimum = spellings[max(spellings)]
    item.update(advisory_floors=floors, minimum_version=minimum, line=pins[name][0])
    return pkg, name, current, minimum


def _options(action, item, pins, records):
    pkg, name, current, minimum = _boundary(action, item, pins)
    prefix = pkg._replace(version=None).to_string()
    options = []
    for parsed, record in sorted(records[name].items()):
        if parsed < Version(minimum) or _branch(parsed) != _branch(current):
            continue
        version = record["info"]["version"]
        if version_hint(action["purl"], prefix, version):
            options.append(version)
    if not options or options[0] != minimum:
        raise _Blocked("missing_fixed_release_metadata")
    return name, options


def _affected(lookup, name, version):
    try:
        rows = lookup(f"pkg:pypi/{name}@{version}")
    except Exception:
        raise _Blocked("advisory_lookup_unavailable") from None
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise _Blocked("advisory_lookup_unavailable")
    return bool(rows)


def _candidate(name, version, record, env, tags, lookup):
    info = record["info"]
    if info.get("yanked") is True:
        return None, "release_yanked"
    if info.get("yanked") is not False or not isinstance(record.get("urls"), list):
        raise _Blocked("incomplete_release_metadata")
    # Distinguish an explicitly incompatible release from malformed metadata.
    def validate_python(row):
        condition = row.get("requires_python")
        if condition is not None:
            if not isinstance(condition, str):
                raise _Blocked("invalid_release_metadata")
            SpecifierSet(condition)

    validate_python(info)
    for file in record["urls"]:
        if not isinstance(file, dict) or not file.get("packagetype"):
            raise _Blocked("incomplete_release_metadata")
        if file["packagetype"] == "bdist_wheel":
            if type(file.get("yanked")) is not bool or not isinstance(file.get("filename"), str):
                raise _Blocked("incomplete_release_metadata")
            owner, parsed, _, _ = parse_wheel_filename(file["filename"])
            if owner != name or parsed != Version(version):
                raise _Blocked("release_identity_mismatch")
            validate_python(file)
    wheel, reason = python_fix._wheel(record, name, version, env, tags)
    if not reason and _affected(lookup, name, version):
        reason = "candidate_has_findings"
    return wheel, reason


def _search(choices, pins, records, env, lookup, evidence):
    """Explore increasing version ranks, pruning supersets of a feasible result.

    A second incomparable feasible vector means there is no single least
    update. Ordering by package name must not decide which proposal wins.
    """
    names = sorted(choices)
    tags = set(_compatible_tags(env))
    fixed = {name: pin[2] for name, pin in pins.items() if name not in choices}
    for name, version in fixed.items():
        record = records[name].get(Version(version))
        if not python_fix._matches_release(record, name, version):
            raise _Blocked("pin_metadata_unavailable")
        if not python_fix._python_ok(record["info"].get("requires_python"), env["python_full_version"]):
            raise _Blocked("incompatible_requires_python")
        if _affected(lookup, name, version):
            raise _Blocked("unplanned_pin_findings")

    initial = (0,) * len(names)
    pending, visited = deque([initial]), {initial}
    cache = {}
    best = None
    while pending:
        state = pending.popleft()
        if best and all(i >= j for i, j in zip(state, best[0])):
            continue
        if evidence["attempts"] >= evidence["max_attempts"]:
            raise _Blocked("attempt_limit")
        evidence["attempts"] += 1
        updates = {name: choices[name][state[i]] for i, name in enumerate(names)}
        versions = {**fixed, **updates}
        releases = {name: records[name][Version(version)] for name, version in versions.items()}
        wheels = {}
        for i, name in enumerate(names):
            version = updates[name]
            key = name, version
            if key not in cache:
                cache[key] = _candidate(name, version, releases[name], env, tags, lookup)
            wheels[name], reason = cache[key]
            if reason:
                # A rejected wheel cannot become usable by changing another pin.
                axes = [i]
                break
        else:
            constraints = python_fix._check_constraints(versions, releases, env)
            evidence["constraints"] = constraints
            if constraints["missing_requires_dist"] or constraints["unresolved_dependencies"]:
                raise _Blocked("incomplete_constraints")
            issues = {issue["reason"] for issue in constraints["issues"]}
            if not issues:
                if best:
                    raise _Blocked("ambiguous_minimum")
                best = state, updates, wheels, constraints
                continue
            if issues != {"pinned_dependency_conflict"}:
                raise _Blocked("unsupported_constraints")
            # A different pin can activate an extra and change a reverse edge.
            axes = range(len(names))
            reason = "pinned_dependency_conflict"
        evidence["rejections"].append({"versions": updates, "reason": reason})
        for i in axes:
            if state[i] + 1 == len(choices[names[i]]):
                continue
            child = state[:i] + (state[i] + 1,) + state[i + 1:]
            if child not in visited:
                pending.append(child)
                visited.add(child)
                if len(pending) > evidence["max_attempts"]:
                    raise _Blocked("attempt_limit")
    if not best:
        raise _Blocked("no_compatible_release")
    return best[1:]


def propose_alternatives(requirements: bytes, plan: dict, *, release_records: list[dict],
                         lookup_findings, python_version: str, max_attempts=64) -> tuple[bytes, dict]:
    """Plan a whole-file update. The caller reparses and rescans the rendered bytes."""
    if type(max_attempts) is not int or not 1 <= max_attempts <= 256:
        raise ValueError("Expected 1..256 candidate combinations")
    if not isinstance(python_version, str) or not re.fullmatch(
            r"[1-9]\.(?:0|[1-9][0-9]?)(?:\.(?:0|[1-9][0-9]{0,2}))?", python_version):
        raise ValueError("Expected a numeric Python version")
    env = target_environment({"python_full_version": python_version})
    actions = python_fix._validated_actions(plan, requirements)
    evidence = {
        "schema_version": 1, "selection": "minimum_compatible_snapshot",
        "requirements_sha256": plan["requirements_sha256"], "updated_sha256": plan["requirements_sha256"],
        "python_version": python_version, "max_attempts": max_attempts, "attempts": 0, "rejections": [],
        "actions": [], "status": "blocked" if actions else "no_changes", "diff": "",
        "verification": "metadata_only", "transitive_resolution": "not_run", "project_tests": "not_run",
    }
    if not actions:
        return requirements, evidence
    for action in actions:
        evidence["actions"].append({"purl": action["purl"], "status": "blocked", "reasons": [],
                                    "candidate_version": action["candidate_version"],
                                    "original_candidate_version": action["candidate_version"]})
    try:
        pins = _pins(requirements)
        text = requirements.decode("utf-8-sig")
        if (not pins or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x85\u2028\u2029]", text)
                or any(line.rstrip().endswith("\\") for line in text.splitlines())
                or any(not spelling[-1].isalnum() for _, spelling, _ in pins.values())):
            raise _Blocked("unsupported_requirements")
        records = _index(release_records, pins)
        choices = {}
        for action, item in zip(actions, evidence["actions"]):
            name, options = _options(action, item, pins, records)
            if name in choices:
                raise _Blocked("ambiguous_package")
            choices[name] = options
        updates, wheels, constraints = _search(choices, pins, records, env, lookup_findings, evidence)
        updated, diff = python_fix._render(requirements, pins, updates)
    except _Blocked as exc:
        reason = str(exc)
    except (ValueError, KeyError, TypeError, RecursionError, AttributeError,
            UndefinedComparison, UndefinedEnvironmentName):
        reason = "invalid_release_metadata"
    else:
        for name, item in zip(choices, evidence["actions"]):
            item.update(status="proposed", candidate_version=updates[name],
                        target_purl=f"pkg:pypi/{name}@{updates[name]}", target_findings=0,
                        wheel_filename=wheels[name])
        evidence.update(status="proposed", diff=diff, constraints=constraints,
                        updated_sha256=hashlib.sha256(updated).hexdigest())
        return updated, evidence
    for item in evidence["actions"]:
        item["reasons"] = [reason]
    return requirements, evidence
