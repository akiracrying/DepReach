"""Build a bounded PyPI metadata window for the whole-file Python planner.

The caller supplies both transports and separately authorizes network access.
Index data selects version strings only. File URLs and download metadata
never supply an endpoint or a replacement for an advisory's fixed boundary.
"""
import re

from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version

from scripts import python_fix
from scripts.python_alternatives import _Blocked, _boundary, _branch
from scripts.remediation import _SENTINELS, _pins, _release


_MAX_REQUESTS = 32
_MAX_VERSIONS = 8
_MAX_INDEX = 50000


def _targets(requirements, plan):
    actions = python_fix._validated_actions(plan, requirements)
    if not actions:
        raise _Blocked("no_actions")
    pins = _pins(requirements)
    text = requirements.decode("utf-8-sig")
    if (not pins or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x85\u2028\u2029]", text)
            or any(line.rstrip().endswith("\\") for line in text.splitlines())
            or any(len(name) > 200 or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name) for name in pins)):
        raise _Blocked("unsupported_requirements")
    targets = {}
    for action in actions:
        _, name, _, minimum = _boundary(action, {}, pins)
        if name in targets:
            raise _Blocked("ambiguous_package")
        targets[name] = minimum
    return pins, targets


def _versions(response, name, minimum):
    """PEP 700 adds the unordered versions set to Simple JSON starting at 1.1."""
    if not isinstance(response, dict) or "error" in response:
        raise _Blocked("invalid_project_index")
    meta = response.get("meta")
    api = meta.get("api-version") if isinstance(meta, dict) else None
    if not isinstance(api, str) or not re.fullmatch(r"1\.[1-9][0-9]*", api):
        raise _Blocked("unsupported_index_version")
    owner, files, versions = (response.get(k) for k in ("name", "files", "versions"))
    if not isinstance(owner, str) or canonicalize_name(owner, validate=True) != name:
        raise _Blocked("index_identity_mismatch")
    status = response.get("project-status", {})
    if not isinstance(status, dict) or status.get("status", "active") != "active":
        raise _Blocked("inactive_project")
    if (not isinstance(files, list) or not all(isinstance(row, dict) for row in files)
            or not isinstance(versions, list) or len(versions) > _MAX_INDEX):
        raise _Blocked("invalid_project_index")
    seen, options = set(), {}
    floor = Version(minimum)
    for value in versions:
        if not isinstance(value, str) or not 1 <= len(value) <= 256:
            raise _Blocked("invalid_project_index")
        if value in seen:
            raise _Blocked("duplicate_index_version")
        seen.add(value)
        # Legacy strings are allowed on a Simple index. Never probe them.
        parsed = _release(value, "pypi")
        if not parsed or parsed in _SENTINELS or parsed < floor or _branch(parsed) != _branch(floor):
            continue
        if parsed in options:
            raise _Blocked("ambiguous_release_identity")
        options[parsed] = value
    if options.get(floor) != minimum:
        raise _Blocked("missing_fixed_release_metadata")
    return [options[version] for version in sorted(options)]


def _check_python(row):
    spec = row.get("requires_python")
    if spec is not None:
        if not isinstance(spec, str) or len(spec) > 4096:
            raise _Blocked("invalid_release_metadata")
        SpecifierSet(spec)


def _record(data, name, version, candidate):
    """Keep only the fields needed by the planner. Never retain download URLs."""
    if data is None:
        raise _Blocked("missing_release_metadata")
    if not python_fix._matches_release(data, name, version):
        raise _Blocked("release_identity_mismatch")
    info = data["info"]
    if candidate:
        if type(info.get("yanked")) is not bool:
            raise _Blocked("incomplete_release_metadata")
        if info["yanked"]:
            # This already explains the rejection. No wheel can be selected.
            return {"info": {"name": name, "version": version, "yanked": True}}
    _check_python(info)
    deps = info.get("requires_dist")
    if not isinstance(deps, list) or len(deps) > 10000:
        raise _Blocked("incomplete_constraints")
    for value in deps:
        if not isinstance(value, str) or len(value) > 4096 or Requirement(value).url:
            raise _Blocked("unsupported_constraints")
    record = {"info": {k: info[k] for k in ("name", "version", "requires_python", "requires_dist")
                       if k in info}}
    if not candidate:
        return record  # An unchanged pin is needed for constraints only.
    files = data.get("urls")
    if not isinstance(files, list) or not files:
        raise _Blocked("incomplete_release_metadata")
    record["info"]["yanked"] = False
    record["urls"] = []
    for row in files:
        if not isinstance(row, dict) or not isinstance(row.get("packagetype"), str) or not row["packagetype"]:
            raise _Blocked("incomplete_release_metadata")
        if row["packagetype"] != "bdist_wheel":
            # A source archive is evidence of publication, never an install
            # candidate. Preserve this distinction without copying any URL.
            if not re.fullmatch(r"[a-z0-9_]{1,32}", row["packagetype"]):
                raise _Blocked("invalid_release_metadata")
            record["urls"].append({"packagetype": row["packagetype"]})
            continue
        filename = row.get("filename")
        if (type(row.get("yanked")) is not bool or not isinstance(filename, str)
                or not re.fullmatch(r"[a-zA-Z0-9._+-]{1,255}", filename)):
            raise _Blocked("incomplete_release_metadata")
        owner, parsed, _, _ = parse_wheel_filename(filename)
        if owner != name or parsed != Version(version):
            raise _Blocked("release_identity_mismatch")
        _check_python(row)
        record["urls"].append({k: row[k] for k in ("packagetype", "filename", "yanked", "requires_python")
                               if k in row})
    return record


def _call(stats, category, request, *args):
    stats["requests"] += 1
    stats[category] += 1
    try:
        return request(*args)
    except Exception:
        reason = "index_lookup_unavailable" if category == "index_requests" else "release_lookup_unavailable"
        raise _Blocked(reason) from None


def alternative_records(requirements: bytes, plan: dict, *, fetch, lookup_release) -> tuple[list[dict], dict]:
    """Collect complete records for the selected window, or discard the entire batch."""
    stats = {"scope": "bounded_pypi", "max_requests": _MAX_REQUESTS, "max_versions_per_package": _MAX_VERSIONS,
             "requests": 0, "index_requests": 0, "release_requests": 0, "truncated": False, "reason": None}
    invalid = "invalid_plan"
    try:
        pins, targets = _targets(requirements, plan)
        # One index per changed name and one mandatory release per pin.
        if len(pins) + len(targets) > _MAX_REQUESTS:
            stats["truncated"] = True
            raise _Blocked("request_limit")
        invalid = "invalid_project_index"
        versions = {}
        for name in sorted(targets):
            index = _call(stats, "index_requests", fetch, f"https://pypi.org/simple/{name}/")
            choices = _versions(index, name, targets[name])
            versions[name] = choices[:_MAX_VERSIONS]
            stats["truncated"] |= len(choices) > _MAX_VERSIONS
        # Reserve unchanged constraints and every fixed boundary first.
        # Subsequent rounds never skip a lower version for the same package.
        queries = [(name, pins[name][2]) for name in sorted(pins.keys() - targets.keys())]
        queries.extend((name, choices[n]) for n in range(_MAX_VERSIONS)
                       for name, choices in versions.items() if n < len(choices))
        remaining = _MAX_REQUESTS - stats["requests"]
        stats["truncated"] |= len(queries) > remaining
        invalid = "invalid_release_metadata"
        records = []
        for name, version in queries[:remaining]:
            response = _call(stats, "release_requests", lookup_release, name, version)
            records.append(_record(response, name, version, name in targets))
        return records, stats
    except _Blocked as exc:
        stats["reason"] = str(exc)
    except (ValueError, KeyError, TypeError, RecursionError, AttributeError, OverflowError):
        stats["reason"] = invalid
    return [], stats
