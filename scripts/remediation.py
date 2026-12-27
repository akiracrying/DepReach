"""Offline AutoFix preview. Never resolve, execute or modify the target project."""
import argparse
import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path

from packageurl import PackageURL
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from scripts import composer_graph, go_list, maven_tree, maven_version, nuget_assets, nuget_version, osv
from scripts.npm_paths import instance_ref

_BUILD = {"maven": maven_version.key, "nuget": nuget_version.key}
_NATIVE = _BUILD.keys() | {"composer", "gem", "pub"}
_BUILD_RELEASE = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){0,3}")
_COMPOSER_ALIAS = re.compile(r"[vV]?([0-9]+(?:\.[0-9]+){0,3})(?:[-._]?stable)?(?:\+[^\s]+)?", re.I | re.ASCII)
_COMPOSER_REF = re.compile(r"depreach:composer:([1-9][0-9]{0,3})")
_GEM_REF = re.compile(r"depreach:bundler:([1-9][0-9]{0,3})")
_PUB_REF = re.compile(r"depreach:pub:([1-9][0-9]{0,4})")
_YARN_REF = re.compile(r"depreach:yarn:[0-9a-f]{64}")
_GEM_RELEASE = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")
PLAN_PREFIXES = ("pkg:pypi/", "pkg:npm/", "pkg:cargo/", "pkg:golang/", "pkg:maven/", "pkg:nuget/",
                 "pkg:composer/", "pkg:gem/", "pkg:pub/")

# Exclude VDB's unfixed and not-affected sentinels. An affected range alone
# (especially an inclusive bound) is never an instruction to upgrade.
_SENTINELS = {Version("99.99.9"), Version("88.88.8")}
_RELEASE = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*")
_PIN = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([0-9.]+)(?:\s+#.*)?\s*")


def _identity(purl):
    if not isinstance(purl, str):
        raise ValueError("A versioned package URL is required")
    package = PackageURL.from_string(purl)
    if (package.type not in {"pypi", "npm", "cargo", "golang", *_NATIVE} or not package.version
            or (package.type in {"pypi", "cargo"} and package.namespace)):
        raise ValueError("A versioned PyPI, npm, Cargo, Go, Maven, NuGet, Composer, RubyGems or Pub package URL is required")
    return package


def _release(value, ecosystem):
    if not isinstance(value, str) or len(value) > 80 or not _RELEASE.fullmatch(value):
        return None
    if ecosystem in {"npm", "cargo", "golang"} and value.count(".") != 2:
        return None
    return Version(value)


def _package_key(package):
    name = canonicalize_name(package.name) if package.type == "pypi" else package.name
    return package._replace(name=name, version=None)


def _version_key(package):
    if package.type == "pypi":
        try:
            return Version(package.version)
        except InvalidVersion:
            pass
    return package.version


def _go_module(package):
    """Keep broad SBOM identities visible, but require a valid external module for advice."""
    if package.type != "golang" or not package.namespace or package.qualifiers or package.subpath:
        return None
    module = package.namespace + "/" + package.name
    if (not go_list._path(module) or "+" in module or not go_list._HOST.fullmatch(module.partition("/")[0])
            or not go_list._version(module, package.version)):
        return None
    return module


def _go_hint(package, hint):
    module = _go_module(package)
    if not module or not isinstance(hint, str):
        return None
    current = _release(package.version[1:], "golang")
    plain = hint.removeprefix("v")
    target = _release(plain, "golang")
    if (current and target and current.major == target.major and target > current
            and target not in _SENTINELS and go_list._version(module, "v" + plain)):
        return "v" + plain
    return None


def _composer_package(package):
    """Only plain identities emitted by the supported Composer lock reader can grant advice."""
    name = f"{package.namespace}/{package.name}"
    return bool(package.type == "composer" and package.namespace and len(name) <= 255
                and composer_graph._NAME.fullmatch(name) and not package.qualifiers and not package.subpath
                and package.version and not package.version.startswith("v")
                and composer_graph._VERSION.fullmatch(package.version))


def _composer_hint(package, hint):
    if not _composer_package(package) or not isinstance(hint, str) or not composer_graph._VERSION.fullmatch(hint):
        return None
    current = composer_graph._version(package.version)
    target = composer_graph._version(hint)
    plain = hint.removeprefix("v")
    if current[:2] == target[:2] and current < target and Version(plain) not in _SENTINELS:
        return plain
    return None


def _gem_package(package):
    return bool(package.type == "gem" and package.version and _GEM_RELEASE.fullmatch(package.version)
                and osv.supported_coordinate(package, package.to_string()))


def _gem_hint(package, hint):
    if not _gem_package(package) or not isinstance(hint, str) or not _GEM_RELEASE.fullmatch(hint):
        return None
    current, target = osv._gem_version(package.version), osv._gem_version(hint)
    if current[:2] == target[:2] and current < target and Version(hint) not in _SENTINELS:
        return hint
    return None


def _pub_package(package):
    from scripts.pub_packages import valid_name, valid_version

    return (package.type == "pub" and not package.namespace and valid_name(package.name)
            and valid_version(package.version) and osv.supported_coordinate(package, package.to_string()))


def _pub_hint(package, hint):
    from scripts.pub_packages import valid_version

    if _pub_package(package) and valid_version(hint):
        current, target = Version(package.version), Version(hint)
        if target > current and target.release[:2] == current.release[:2] and target not in _SENTINELS:
            return hint
    return None


def _locked_evidence(row, package):
    """Reconstruct OSV fixes for the installed release. Ignore unrelated branch endpoints."""
    records = row.get("source_records")
    aliases = row.get("aliases", [])
    versions = row.get("osv_fix_versions")
    if (row.get("source") != "osv" or "vdb_fix_versions" in row or not versions
            or row.get("package") != package.name or row.get("installed_version") != package.version
            or not isinstance(aliases, list) or not isinstance(records, list) or not records):
        return False
    ids = [row.get("cve"), *aliases]
    if (not all(isinstance(item, str) and item for item in ids) or len(set(ids)) != len(ids)
            or not all(isinstance(v, str) for v in versions) or versions != sorted(set(versions))):
        return False
    identities, seen, fixes = set(ids), set(), set()
    for record in records:
        if (not isinstance(record, dict) or record.keys() != {"id", "modified", "matched", "versions", "ranges"}
                or record["matched"] is not True or not isinstance(record["id"], str)
                or record["id"] not in identities or record["id"] in seen
                or (record["modified"] is not None and not isinstance(record["modified"], str))):
            return False
        seen.add(record["id"])
        try:
            match, gaps, hints = osv._match([record], package)
        except (ValueError, TypeError):
            return False
        if not match or gaps:
            return False
        fixes.update(hints)
    return versions == sorted(fixes)


def _lock_conflicts(groups):
    """A selected lock has one ordinal per name and one release per ordinal."""
    slots, conflicted = {}, set()
    for (package, _), rows in groups.items():
        if package.type not in ("gem", "pub"):
            continue
        for row in rows:
            manifest = row.get("manifest")
            if not isinstance(manifest, str):
                continue
            for ref in row.get("component_refs", []):
                if isinstance(ref, str):
                    installed = ref, row["purl"]
                    if (slots.setdefault((manifest, "ref", ref), installed) != installed
                            or slots.setdefault((manifest, "name", package.name), installed) != installed):
                        conflicted.add(manifest)
    return conflicted


def _build_key(package):
    """Block known affected target aliases without merging different installed PURLs."""
    try:
        if package.type == "gem" and not package.namespace:
            return package.type, None, package.name, osv._gem_version(package.version)
        if package.type == "pub" and _pub_package(package):
            return package.type, None, package.name, package.version
        if package.type == "composer":
            # Compare stable aliases to veto an already affected target. Only
            # the strict three-part format above can supply a candidate.
            version = package.version.strip().partition(" as ")[0].rstrip().partition("@")[0]
            alias = len(version) <= 256 and _COMPOSER_ALIAS.fullmatch(version)
            if not alias:
                return None
            parts = tuple(map(int, alias[1].split(".")))
            return package.type, package.namespace, package.name, parts + (0,) * (4 - len(parts))
        if package.type == "nuget" and not package.namespace:
            name = nuget_assets._name(package.name)
        elif (package.type == "maven" and package.namespace
              and max(len(package.namespace), len(package.name)) <= 255
              and maven_tree._valid_ids(package.namespace, package.name, "jar", "")):
            name = package.name
        else:
            return None
        return package.type, package.namespace, name, _BUILD[package.type](package.version)
    except ValueError:
        return None


def _build_hint(package, hint):
    if (package.qualifiers or package.subpath or not isinstance(hint, str)
            or not _BUILD_RELEASE.fullmatch(hint)):
        return None
    current = _build_key(package)
    compare = _BUILD[package.type]
    target = compare(hint)
    if current and target > current[-1] and target not in {compare("99.99.9"), compare("88.88.8")}:
        return hint
    return None


def version_hint(purl, prefix, hint):
    """Filter advisory hints to newer, plain releases of the exact queried package."""
    try:
        package = _identity(purl)
        source = PackageURL.from_string(prefix)
        if source.version or _package_key(source) != _package_key(package):
            return None
        if package.type in _NATIVE or package.type == "golang":
            if package.to_string() != purl or source.to_string() != prefix:
                return None
            if package.type == "composer":
                return _composer_hint(package, hint)
            if package.type == "gem":
                return _gem_hint(package, hint)
            if package.type == "pub":
                return _pub_hint(package, hint)
            if package.type in _BUILD:
                return _build_hint(package, hint)
            return _go_hint(package, hint)
    except (ValueError, TypeError):
        return None
    current = _release(package.version, package.type)
    target = _release(hint, package.type)
    if current and target and target > current and target not in _SENTINELS:
        return hint
    return None


def _pins(raw):
    """Only preview simple files. Never follow includes or discard hashes/markers."""
    pins = {}
    for number, line in enumerate(raw.decode("utf-8-sig").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = _PIN.fullmatch(line)
        if not match or not _release(match[2], "pypi") or line.rstrip().endswith("\\"):
            return None
        name = canonicalize_name(match[1])
        if name in pins:
            return None
        pins[name] = (number, match[1], match[2])
    return pins


def _go_context(manifest, path, ref, purl):
    """Classify one recorded package path without inventing module graph edges."""
    steps = path.get("steps")
    if (path.get("status") != "resolved" or path.get("truncated")
            or not isinstance(steps, list) or not 1 <= len(steps) <= 64):
        return {}
    imports = manifest == "go-deps.json"
    previous, seen, modules = "depreach:root", set(), {}
    for step in steps:
        if not isinstance(step, dict) or step.get("from") != previous:
            return {}
        target, value = step.get("to"), step.get("purl")
        if not isinstance(target, str) or target in seen or not isinstance(value, str):
            return {}
        try:
            package = PackageURL.from_string(value)
            module = _go_module(package)
            if not module or package.to_string() != value or modules.setdefault(module, value) != value:
                return {}
        except (TypeError, ValueError):
            return {}
        if imports:
            name = target.removeprefix("go-import:")
            if (name == target or not go_list._path(name)
                    or not (name == module or name.startswith(module + "/"))):
                return {}
        elif not re.fullmatch(r"depreach:gomod:[1-9][0-9]*", target):
            return {}
        previous = target
        seen.add(target)
    if previous != ref or steps[-1]["purl"] != purl:
        return {}
    return {"relationship": "direct" if len(modules) == 1 else "transitive",
            "root_dependency": steps[0]["purl"], "declaration_group": "imports" if imports else "require",
            "review_other_parents": any(s.get("alternate_parents") or s.get("omitted_parent_count") for s in steps),
            "partial": True}


def _go_instances(rows, purl):
    paths, refs = {}, set()
    for row in rows:
        current = {ref for ref in row.get("component_refs", []) if isinstance(ref, str) and ref}
        refs.update(current)
        name = str(row.get("manifest", "")).split("/")[-1]
        if name not in ("go-deps.json", "go.mod"):
            continue
        for path in row.get("dependency_paths", []):
            if not isinstance(path, dict) or not isinstance(path.get("component_ref"), str):
                continue
            ref = path["component_ref"]
            if ref in current and paths.setdefault(ref, (name, path)) != (name, path):
                paths[ref] = None
    for ref in sorted(refs):
        item = {"component_ref": ref, "relationship": "unknown"}
        if route := paths.get(ref):
            item.update(_go_context(*route, ref, purl))
        yield item


def _pnpm_context(manifest, path, ref, purl):
    """Bind each hop to an exact plain snapshot, never guess a peer suffix or importer alias."""
    from scripts.ci_diff import _relative
    from scripts.pnpm_lock import _identity as snapshot_identity

    steps = path.get("steps")
    if (path.get("status") != "resolved" or path.get("truncated") or path.get("reasons")
            or not isinstance(steps, list) or not 1 <= len(steps) <= 64):
        return {}
    previous, seen = "depreach:root", set()
    try:
        if _relative(manifest) != manifest:
            return {}
        for step in steps:
            if not isinstance(step, dict) or step.get("from") != previous:
                return {}
            # A second root edge contradicts the recorded shortest path.
            if "depreach:root" in step.get("alternate_parents", []):
                return {}
            value = step.get("purl")
            if not isinstance(value, str) or len(value) > 8192:
                return {}
            package = _identity(value)
            if package.type != "npm" or package.qualifiers or package.subpath or package.to_string() != value:
                return {}
            name = f"{package.namespace}/{package.name}" if package.namespace else package.name
            key = f"{name}@{package.version}"
            if snapshot_identity(key) != (key, name, package.version):
                return {}
            target = "depreach:pnpm:" + hashlib.sha256(key.encode()).hexdigest()
            if target != step.get("to") or target in seen:
                return {}
            if not seen:
                root = name
            seen.add(target)
            previous = target
    except (ValueError, TypeError):
        return {}
    if previous != ref or steps[-1]["purl"] != purl:
        return {}
    # CI projects all importers onto a shared root. The declaration kind is unknown.
    return {"relationship": "direct" if len(steps) == 1 else "transitive",
            "root_dependency": root, "declaration_group": "importers",
            "review_other_parents": any(s.get("alternate_parents") or s.get("omitted_parent_count") for s in steps),
            "partial": True}


def _lock_context(path, ref, purl, *, valid_ref, valid_package, limit):
    """Validate a single shortest path. Numeric lock ordinals are local to its manifest."""
    if (not isinstance(path, dict) or path.keys() != {"component_ref", "status", "reasons", "steps"}
            or path["component_ref"] != ref or path["status"] != "resolved" or path["reasons"] != []
            or not isinstance(path["steps"], list) or not 1 <= len(path["steps"]) <= 64):
        return {}
    steps = path["steps"]
    previous, seen, packages, alternatives = "depreach:root", set(), set(), set()
    for step in steps:
        if (not isinstance(step, dict)
                or step.keys() != {"from", "to", "purl", "alternate_parents", "omitted_parent_count"}
                or step["from"] != previous or not valid_ref(step["to"]) or step["to"] in seen):
            return {}
        other, omitted = step["alternate_parents"], step["omitted_parent_count"]
        if (not isinstance(other, list) or len(other) > 16 or not all(map(valid_ref, other))
                or sorted(set(other)) != other or type(omitted) is not int
                or not 0 <= omitted <= limit - len(steps) - len(other)
                or (omitted and len(other) != 16)):
            return {}
        raw = step["purl"]
        if not isinstance(raw, str) or len(raw) > 512:
            return {}
        package = _identity(raw)
        name = package.namespace, package.name
        if not valid_package(package) or package.to_string() != raw or name in packages:
            return {}
        packages.add(name)
        previous = step["to"]
        seen.add(previous)
        alternatives.update(other)
    if previous != ref or steps[-1]["purl"] != purl or seen.intersection(alternatives):
        return {}
    # A recorded lock path alone cannot determine the production scope.
    return {"relationship": "direct" if len(steps) == 1 else "transitive",
            "root_dependency": steps[0]["purl"], "review_other_parents": bool(alternatives), "partial": True}


def _yarn_package(package):
    from scripts.yarn_packages import valid_name, valid_version

    return (package.type == "npm" and not package.namespace and valid_name(package.name)
            and valid_version(package.version))


def _lock_instances(rows, purl):
    from scripts.ci_diff import _relative

    if purl.startswith("pkg:npm/"):
        filename, pattern, valid_package, limit = "yarn.lock", _YARN_REF, _yarn_package, 128
    elif purl.startswith("pkg:gem/"):
        from scripts.ruby_inputs import _MAX_GEMS
        filename, pattern, valid_package, limit = "Gemfile.lock", _GEM_REF, _gem_package, _MAX_GEMS
    elif purl.startswith("pkg:pub/"):
        from scripts.pub_lock import _MAX_PACKAGES
        filename, pattern, valid_package, limit = "pubspec.lock", _PUB_REF, _pub_package, _MAX_PACKAGES
    else:
        filename, pattern = "composer.lock", _COMPOSER_REF
        valid_package, limit = _composer_package, composer_graph._MAX_PACKAGES

    def valid_ref(value):
        match = isinstance(value, str) and pattern.fullmatch(value)
        return bool(match and (pattern is _YARN_REF or int(match[1]) <= limit))

    observations, routes = {}, {}
    for row in rows:
        manifest = row.get("manifest")
        refs = row.get("component_refs", [])
        paths = row.get("dependency_paths", [])
        route = None
        try:
            if (isinstance(manifest, str) and len(manifest) <= 4096 and ":" not in manifest
                    and manifest.rsplit("/", 1)[-1] == filename and _relative(manifest) == manifest
                    and len(refs) == len(paths) == 1 and valid_ref(refs[0]) and "installation_paths" not in row):
                context = _lock_context(paths[0], refs[0], purl, valid_ref=valid_ref,
                                        valid_package=valid_package, limit=limit)
                if pattern is _PUB_REF:
                    # A raw Pub lock only names direct declarations. The
                    # offline resolver verifies transitive parents separately.
                    if paths[0] == {"component_ref": refs[0], "status": "unknown", "steps": [],
                                    "reasons": ["no_dependency_path_from_root"]}:
                        context = {"relationship": "unknown", "partial": True}
                    elif context and (context["relationship"] != "direct" or context["review_other_parents"]):
                        context = {}
                if context:
                    route = refs[0], paths[0], context
        except (ValueError, TypeError):
            pass
        if not isinstance(manifest, str):
            manifest = None
        if routes.setdefault(manifest, route) != route:
            routes[manifest] = None
        for ref in refs:
            if isinstance(ref, str) and ref and observations.setdefault(ref, manifest) != manifest:
                observations[ref] = None
    for ref, manifest in sorted(observations.items()):
        item = {"component_ref": ref, "relationship": "unknown"}
        if manifest and (route := routes[manifest]) and route[0] == ref:
            item.update(route[2])
        yield item


def _instances(rows, purl):
    """Identify each direct declaration to inspect, even for duplicate PURLs."""
    if purl.startswith(("pkg:maven/", "pkg:nuget/")):
        from scripts.build_paths import instances
        yield from instances(rows, purl)
        return
    if purl.startswith("pkg:golang/"):
        yield from _go_instances(rows, purl)
        return
    if (purl.startswith(("pkg:composer/", "pkg:gem/", "pkg:pub/"))
            or purl.startswith("pkg:npm/") and all(str(r.get("manifest")).split("/")[-1] == "yarn.lock" for r in rows)):
        yield from _lock_instances(rows, purl)
        return
    refs = set()
    paths = {}
    pnpm = {}
    native_refs = {}
    cargo = purl.startswith("pkg:cargo/")
    pypi = purl.startswith("pkg:pypi/")
    for row in rows:
        name = str(row.get("manifest", "")).split("/")[-1]
        pnpm_row = purl.startswith("pkg:npm/") and name == "pnpm-lock.yaml"
        for ref in row.get("component_refs", []):
            if not isinstance(ref, str):
                raise ValueError("Invalid component reference")
            refs.add(ref)
            if not pnpm_row and purl.startswith("pkg:npm/") and ref.startswith("depreach:pnpm:"):
                pnpm[ref] = None
        if pnpm_row:
            # Only the finding that names this ref can supply its path.
            routes = {}
            for path in row.get("dependency_paths", []):
                if isinstance(path, dict) and isinstance(path.get("component_ref"), str):
                    ref = path["component_ref"]
                    routes[ref] = None if ref in routes else path
            for ref in row.get("component_refs", []):
                route = (row["manifest"], routes[ref]) if routes.get(ref) else None
                if row["purl"] != purl or row.get("installation_paths") or pnpm.setdefault(ref, route) != route:
                    pnpm[ref] = None
            continue
        for path in row.get("installation_paths", []):
            if not isinstance(path, dict) or not isinstance(path.get("component_ref"), str):
                raise ValueError("Invalid installation path")
            ref = path["component_ref"]
            if paths.setdefault(ref, path) != path:
                raise ValueError("Conflicting paths for the same installation")
        if (cargo and name == "Cargo.lock") or (pypi and name in {"requirements.txt", "uv.lock"}):
            for path in row.get("dependency_paths", []):
                if not isinstance(path, dict) or not isinstance(path.get("component_ref"), str):
                    raise ValueError("Invalid dependency path")
                ref = path["component_ref"]
                if native_refs.setdefault(ref, name) != name:
                    raise ValueError("Conflicting dependency roots")
                if paths.setdefault(ref, path) != path:
                    raise ValueError("Conflicting paths for the same component")
    for ref in sorted(refs):
        path = paths.get(ref, {})
        item = {"component_ref": ref, "relationship": "unknown"}
        if ref in pnpm:
            if pnpm[ref] and ref not in paths:
                item.update(_pnpm_context(*pnpm[ref], ref, purl))
            yield item
            continue
        steps = path.get("steps")
        if path.get("status") == "resolved":
            if ref in native_refs:
                prefix = "pkg:cargo/" if cargo else "pkg:pypi/"
                uv = native_refs[ref] == "uv.lock"
                root = "python:root" if uv else "depreach:root"
                if (not isinstance(steps, list) or not steps or len(steps) > (64 if cargo else 128)
                        or not all(isinstance(s, dict) and isinstance(s.get("to"), str) and s["to"]
                                 and str(s.get("purl")).startswith(prefix) for s in steps)
                        or steps[0].get("from") != root or steps[-1]["to"] != ref
                        or steps[-1]["purl"] != purl
                        or any(a["to"] != b.get("from") for a, b in zip(steps, steps[1:]))):
                    raise ValueError("Dependency path does not match finding")
                item.update(relationship="direct" if len(steps) == 1 else "transitive",
                            root_dependency=steps[0]["purl"],
                            declaration_group="project.dependencies" if uv else "dependencies" if cargo else "requirements.in",
                            review_other_parents=any(s.get("alternate_parents") for s in steps),
                            partial=True)
                yield item
                continue
            if (not purl.startswith("pkg:npm/") or not isinstance(steps, list) or not steps
                    or not all(isinstance(s, dict) and isinstance(s.get("to"), str) and s["to"] for s in steps)
                    or instance_ref(steps[-1]["to"]) != ref
                    or steps[0].get("from") != "" or steps[-1].get("purl") != purl
                    or any(a.get("to") != b.get("from") for a, b in zip(steps, steps[1:]))):
                raise ValueError("Installation path does not match finding")
            item.update(relationship="direct" if len(steps) == 1 else "transitive",
                        root_dependency=steps[0].get("declared_name"),
                        declaration_group=steps[0].get("kind"),
                        review_other_parents=any(s.get("alternate_parents") for s in steps),
                        partial=bool(path.get("truncated") or not path.get("tree_complete")))
        yield item


def build_plan(findings, requirements=None):
    """Group only identical installed package versions, retaining every advisory."""
    if not isinstance(findings, list):
        raise ValueError("Expected a JSON array of DepReach findings")
    groups = defaultdict(list)
    evidence = defaultdict(list)
    candidates = defaultdict(set)
    incomplete = set()
    affected_builds = set()
    sources = set()
    for row in findings:
        if not isinstance(row, dict):
            raise ValueError("Invalid finding")
        package = _identity(row.get("purl"))
        if row.get("installed_version", package.version) != package.version:
            raise ValueError("Installed version disagrees with PURL")
        for key in ("component_refs", "installation_paths", "dependency_paths", "vdb_fix_versions", "osv_fix_versions"):
            if not isinstance(row.get(key, []), list):
                raise ValueError(f"{key} must be an array")
        group = _package_key(package), row["purl"] if package.type in ("composer", "gem", "pub") else _version_key(package)
        groups[group].append(row)
        source = row.get("source", "vdb")
        known_source = source in ("osv", "vdb")
        sources.add(source if known_source else None)
        field = "osv_fix_versions" if source == "osv" else "vdb_fix_versions"
        prefix = group[0].to_string()
        hints = {version_hint(row["purl"], prefix, v) for v in row.get(field, [])}
        if package.type == "composer" and (not known_source or {"osv_fix_versions", "vdb_fix_versions"} <= row.keys()):
            hints.clear()
        if package.type in ("gem", "pub") and not _locked_evidence(row, package):
            hints.clear()
        evidence[group].append({"id": row.get("cve"), field: sorted(hints - {None})})
        # Compare advice across native aliases while retaining each spelling's
        # own findings, targets and paths. Variants cannot grant update advice.
        key = _build_key(package) if package.type in _NATIVE else None
        if key:
            affected_builds.add(key)
        if not key or package.qualifiers or package.subpath:
            key = group
            hints.discard(None)
        if not hints or hints == {None}:
            incomplete.add(key)
        candidates[key].update(hints)

    pins = _pins(requirements) if requirements is not None else None
    hashed = None
    if requirements is not None and pins is None and b"--hash" in requirements:
        from scripts.hashed_pins import parse_hashed
        hashed = parse_hashed(requirements)
    actions = []
    conflicts = _lock_conflicts(groups)
    for group, rows in sorted(groups.items(), key=lambda pair: pair[1][0]["purl"]):
        identity = group[0]
        purl = rows[0]["purl"]
        package = _identity(purl)
        key = group
        if package.type in _NATIVE and not package.qualifiers and not package.subpath:
            key = _build_key(package) or group
        action = {"purl": purl, "advisories": evidence[group], "instances": list(_instances(rows, purl)),
                  "candidate_version": None, "verification": "not_run"}
        actions.append(action)
        if package.type in ("gem", "pub") and key not in incomplete:
            # Ordinals are local to one lock. A path from one project
            # cannot establish the version or root selected by another.
            labels = [label for row in rows for label in (row["cve"], *row.get("aliases", []))]
            if (len(action["instances"]) != 1 or not action["instances"][0].get("partial")
                    or any(row.get("manifest") != rows[0].get("manifest") for row in rows)
                    or rows[0]["manifest"] in conflicts or len(set(labels)) != len(labels)):
                lock = "Gemfile.lock" if package.type == "gem" else "pubspec.lock"
                action.update(status="no_version_evidence",
                              next_action=f"Reconcile the {lock} installation paths and advisory evidence.")
                continue
        if key in incomplete:
            action.update(status="no_version_evidence",
                          next_action="Review the advisory and documented mitigations. Track upstream and rescan.")
            continue
        if len(candidates[key]) != 1:
            action.update(status="conflicting_versions",
                          next_action="Reconcile release branches and advisories before changing a pin.")
            continue
        candidate, = candidates[key]
        target = Version(candidate) if package.type == "pypi" else candidate
        if ((identity, target) in groups or (package.type == "golang" and (identity, candidate[1:]) in groups)
                or (package.type in _NATIVE and _build_key(package._replace(version=candidate)) in affected_builds)):
            action.update(status="candidate_has_findings",
                          next_action="Review the findings for this target version before considering it.")
            continue
        action.update(status="review_candidate", candidate_version=candidate,
                      next_action="Verify the release and constraints, re-resolve, run tests and rescan every instance.")
        if package.type == "composer":
            action["next_action"] = ("Check composer.json and every parent requirement. Verify the release, "
                                     "resolve the lock in isolation, test both versions and rescan all packages.")
        elif package.type == "pub":
            action["next_action"] = ("Check pubspec.yaml and every parent requirement. Verify public archives, "
                                     "resolve both locks offline, run project tests and rescan all packages.")
        elif package.type == "gem":
            action["next_action"] = ("Check Gemfile and every parent requirement. Verify all gem archives, "
                                     "resolve both locks in isolation, run tests and rescan all gems.")
        elif package.type in _BUILD:
            transitive = any(i["relationship"] == "transitive" for i in action["instances"])
            check = ("Review updates to each direct parent that selects this version." if transitive
                     else "Check the declared versions and dependency constraints.")
            action["next_action"] = (check + " Verify the release, resolve in a trusted build, run tests, "
                                     "refresh the dependency export and rescan every context.")
        elif package.type == "golang":
            action["next_action"] = ("Recheck the selected Go build list and verify the release. "
                                     "Update go.mod and go.sum in a trusted build, run tests, "
                                     "re-export the dependency graph and rescan.")
        elif any(i["relationship"] == "transitive" for i in action["instances"]):
            action["next_action"] = ("Check each root dependency for an update that selects this leaf. "
                                     "Rebuild the lockfile, test and rescan all copies.")
        if requirements is not None and package.type == "pypi":
            pin = pins.get(identity.name) if pins is not None else None
            if pin and pin[2] == package.version and not package.qualifiers and not package.subpath:
                action["pin_preview"] = {"line": pin[0], "before": f"{pin[1]}=={pin[2]}",
                                         "after": f"{pin[1]}=={candidate}"}
            elif (hashed and identity.name in hashed and hashed[identity.name].version == package.version
                  and not package.qualifiers and not package.subpath):
                action["pin_preview_unavailable"] = "requires_wheel_hash"
                action["next_action"] = ("Verify both wheel sets and run the Python tests before updating "
                                         "the pin and its SHA-256 hash together.")
            else:
                action["pin_preview_unavailable"] = ("unsupported_requirements" if pins is None
                                                     else "no_matching_plain_pin")
    plan = {"schema_version": 1, "mode": "dry_run", "scope": "reported_findings_only",
            "candidate_source": "unverified_vdb_fix_version", "actions": actions}
    if "osv" in sources:
        plan["candidate_source"] = "unverified_osv_fix_version" if len(sources) == 1 else "mixed_hints"
    if requirements is not None:
        plan["requirements_sha256"] = hashlib.sha256(requirements).hexdigest()
    return plan


def main(argv=None):
    parser = argparse.ArgumentParser(prog="depreach fix", description=__doc__, allow_abbrev=False)
    parser.add_argument("--dry-run", action="store_true", required=True, help="Preview only. No changes are applied.")
    parser.add_argument("-i", "--input", required=True, type=Path, help="Saved DepReach JSON findings")
    parser.add_argument("--requirements", type=Path, help="Optional plain pinned requirements for a line preview")
    parser.add_argument("-o", "--output", type=Path, help="New plan JSON file. Defaults to stdout.")
    args = parser.parse_args(argv)
    try:
        raw = args.input.read_bytes()
        plan = build_plan(json.loads(raw), args.requirements.read_bytes() if args.requirements else None)
        plan["report_sha256"] = hashlib.sha256(raw).hexdigest()
        payload = json.dumps(plan, indent=2, allow_nan=False)
        if args.output:
            with args.output.open("x", encoding="utf-8") as output:
                output.write(payload + "\n")
        else:
            print(payload)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
