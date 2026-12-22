"""Validate a selected npm lock graph offline without loading project code.

The evaluator covers npm's numeric ranges. Tags, tarballs, VCS, local
specifiers and unsupported syntax remain gaps, never successful matches.
"""
import operator
import re
from pathlib import PurePosixPath

from scripts.npm_inventory import NAME, VERSION


_COMPARISONS = {"=": operator.eq, ">": operator.gt, ">=": operator.ge,
                "<": operator.lt, "<=": operator.le}
_OP = re.compile(r"~>|[<>]=?|[=~^]")
_MAX_INTEGER = 2 ** 53 - 1
# The ordered version key is (core, prerelease identifiers). Stable releases
# sort above any prerelease, and numeric identifiers below lexical identifiers.
_STABLE = ((2, ""),)
_FIRST = ((0, 0),)


def _number(text):
    if not re.fullmatch(r"0|[1-9][0-9]{0,15}", text) or int(text) > _MAX_INTEGER:
        raise ValueError("Invalid npm version number")
    return int(text)


def _parse(text):
    """Return a zero-filled version key and number of specified core fields."""
    if not text or len(text) > 256:
        raise ValueError("Missing or oversized npm version")
    text = text.removeprefix("v")
    core, _, pre = text.partition("+")[0].partition("-")
    parts = core.split(".")
    if len(parts) > 3:
        raise ValueError("Invalid npm version")
    numbers = []
    for i, part in enumerate(parts):
        if part in ("*", "x", "X"):
            continue
        if i != len(numbers):
            raise ValueError("Unexpected number following npm wildcard")
        numbers.append(_number(part))
    count = len(numbers)
    if "-" in text or "+" in text:
        if count != 3 or not VERSION.fullmatch(text):
            raise ValueError("Invalid npm prerelease or build metadata")
    suffix = tuple((0, _number(part)) if part.isdigit() else (1, part)
                   for part in pre.split(".")) if pre else _STABLE
    return (tuple(numbers + [0] * (3 - count)), suffix), count


def _next(core, index, pre=_FIRST):
    """Exclusive upper endpoint at the first possible prerelease of the next interval."""
    if core[index] == _MAX_INTEGER:
        raise ValueError("npm range endpoint out of bounds")
    return core[:index] + (core[index] + 1,) + (0,) * (2 - index), pre


def _expand(op, text, include_prerelease, *, hyphen_start=False):
    version, n = _parse(text)
    core, pre = version
    if not n:
        return [("<", ((0, 0, 0), _FIRST))] if op in ("<", ">") else []
    low = _FIRST if include_prerelease else _STABLE
    if n < 3 or (hyphen_start and pre == _STABLE):
        version = (core, low)
    if op in ("~", "~>", "^"):
        if op == "^":
            # ^0.0.4 ends at 0.0.5. ^0.0.x instead admits every 0.0 release.
            index = next((i for i in range(n) if core[i]), n - 1)
        else:
            index = min(n - 1, 1)
        return [(">=", version), ("<", _next(core, index))]
    if n == 3:
        return [(op or "=", version)]
    if op == ">":
        return [(">=", _next(core, n - 1, low))]
    if op == ">=":
        return [(op, version)]
    if op == "<":
        return [(op, (core, _FIRST))]
    if op == "<=":
        return [("<", _next(core, n - 1))]
    return [(">=", version), ("<", _next(core, n - 1))]


def _comparators(branch, include_prerelease):
    words = branch.split()
    if len(words) == 3 and words[1] == "-":
        return (_expand(">=", words[0], include_prerelease, hyphen_start=True)
                + _expand("<=", words[2], include_prerelease))
    result = []
    tokens = iter(words)
    for token in tokens:
        match = _OP.match(token)
        op = match[0] if match else ""
        operand = token[len(op):] or next(tokens, "")
        result.extend(_expand(op, operand, include_prerelease))
    return result


def satisfies(version, spec, *, include_prerelease=False):
    """Return True, False or None for a version/range outside the supported grammar."""
    if not isinstance(version, str) or not isinstance(spec, str) or len(spec) > 4096:
        return None
    try:
        value, count = _parse(version)
        if count != 3:
            return None
        matched = unrestricted = False
        branches = spec.split("||")
        for branch in branches:
            if not branch.strip() and len(branches) > 1:
                return None
            checks = _comparators(branch, include_prerelease)
            # node-semver collapses a union containing * or >=0.0.0 to *.
            # With default options that union still excludes prereleases.
            if not checks or all(check == (">=", ((0, 0, 0), _STABLE)) for check in checks):
                unrestricted = True
            if not all(_COMPARISONS[op](value, bound) for op, bound in checks):
                continue
            if include_prerelease or value[1] == _STABLE or any(
                    bound[0] == value[0] and bound[1] != _STABLE for _, bound in checks):
                matched = True
        if unrestricted and not include_prerelease:
            return value[1] == _STABLE
        return matched
    except ValueError:
        return None


def _alias(name, spec):
    if not spec.startswith("npm:"):
        return name, spec
    target = spec[4:]
    split = target.find("@", 1)
    actual, constraint = (target, "*") if split < 0 else (target[:split], target[split + 1:])
    if not NAME.fullmatch(actual):
        return None, None
    return actual, constraint


def _edge_issues(edge, instances):
    """Validate the actual nearest instance, without falling back to another version."""
    parent, target = edge["from"], edge["to"]
    if edge["status"] != "resolved":
        # read_npm_inventory already records missing required instances.
        return
    info = {"location": target, "parent": parent, "kind": edge["kind"], "name": edge["name"]}
    if target not in instances:
        yield {"reason": "dependency_instance_unresolved", **info}
        return
    if edge["kind"] == "peerDependencies" and parent:
        source = instances[parent].get("source_location", parent)
        # npm allows a top-level project/workspace to provide its peer locally.
        if ("node_modules" in PurePosixPath(source).parts
                and target == f"{source}/node_modules/{edge['name']}"):
            yield {"reason": "peer_dependency_installed_locally", **info}
    item = instances[target]
    name, spec = _alias(edge["name"], edge["requested"])
    if name and name != item["name"]:
        yield {"reason": "dependency_identity_mismatch", **info}
    if item.get("version") is None:
        return  # Already recorded as exact_package_version_missing.
    result = satisfies(item["version"], spec)
    if result is None:
        yield {"reason": "dependency_range_unsupported", **info}
    elif not result:
        yield {"reason": "dependency_range_mismatch", **info}


def _platform(values):
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, list) or not all(
            isinstance(value, str) and re.fullmatch(r"!?[a-zA-Z0-9_.-]+", value) for value in values):
        return None
    return frozenset(values)


def _conditions(location, conditions, targets, node_version):
    for dimension, target in targets.items():
        if dimension not in conditions:
            continue
        allowed = _platform(conditions[dimension])
        info = {"location": location, "dimension": dimension}
        if allowed is None:
            yield {"reason": "platform_constraint_unsupported", **info}
        elif not allowed or allowed == {"any"}:
            continue
        elif target is None:
            yield {"reason": "target_platform_unspecified", **info}
        else:
            positive = {value for value in allowed if not value.startswith("!")}
            if f"!{target}" in allowed or (positive and target not in positive):
                yield {"reason": "target_platform_mismatch", **info}
    engines = conditions.get("engines", {})
    if not isinstance(engines, dict) or engines.keys() - {"node"}:
        yield {"reason": "engine_constraint_unsupported", "location": location}
    if isinstance(engines, dict) and "node" in engines:
        spec = engines["node"]
        if spec in ("", "*"):
            return
        # npm-install-checks includes Node prereleases when checking engines.
        result = satisfies(node_version or "0.0.0", spec, include_prerelease=True)
        if result is None:
            yield {"reason": "node_engine_unsupported", "location": location}
        elif not node_version:
            yield {"reason": "target_node_unspecified", "location": location}
        elif not result:
            yield {"reason": "node_engine_mismatch", "location": location}


def validate_lock(inventory, *, node_version=None, libc=None):
    """Return additional issues for the selected profile, leaving inventory untouched."""
    selection = inventory["selection"]
    targets = {"os": selection.get("target_os"), "cpu": selection.get("target_cpu"), "libc": libc}
    manifest = inventory.get("root_conditions", {})
    locked = inventory.get("root_lock_conditions", {})
    # Older lockfiles can omit conditions. Only compare fields present in both.
    issues = []
    for key in sorted(manifest.keys() & locked.keys()):
        left, right = manifest[key], locked[key]
        if key != "engines":
            left, right = _platform(left), _platform(right)
        if left != right:
            issues.append({"reason": "root_condition_mismatch", "location": "", "dimension": key})
    issues.extend(_conditions("", {**locked, **manifest}, targets, node_version))
    instances = {item["location"]: item for item in inventory["instances"]}
    for location, item in instances.items():
        issues.extend(_conditions(location, item.get("conditions", {}), targets, node_version))
    for edge in inventory["edges"]:
        issues.extend(_edge_issues(edge, instances))
    existing = {(i["location"], i.get("dimension")) for i in inventory.get("issues", [])
                if i["reason"] == "target_platform_unspecified"}
    return [i for i in issues if i["reason"] != "target_platform_unspecified"
            or (i["location"], i["dimension"]) not in existing]
