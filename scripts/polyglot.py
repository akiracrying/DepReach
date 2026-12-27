"""Static inventories for CI. Never invoke a package manager or resolve external references.

Edges describe the supplied document. Even an exact lock does not establish
which features, platforms or packages were installed in a particular build.
"""
import hashlib
import json
import re
import stat
from collections import defaultdict
from pathlib import Path

from packageurl import PackageURL
from packaging.version import Version

try:
    import tomllib
except ImportError:  # Python 3.10
    import tomli as tomllib


SNAPSHOTS = {"renv": "renv.lock", "julia": "Manifest.toml", "cabal": "cabal-plan.json",
             "opam": "opam-switch.export", "deno": "deno.lock", "purl": "purl-inventory.json",
             "cocoapods": "Podfile.lock", "carton": "cpanfile.snapshot", "luarocks": "luarocks.lock",
             "gleam": "manifest.toml", "dpkg": "dpkg-status", "apk": "apk-installed", "zig": "build.zig.zon",
             "shards": "shard.lock", "wordpress": "wordpress-inventory.json"}
OS_EXPORTS = {"dpkg": "Debian", "apk": "Alpine"}
INSTALLED_EXPORTS = frozenset({*OS_EXPORTS, "wordpress"})
SNAPSHOT_FIELDS = tuple(name + suffix for name in SNAPSHOTS for suffix in ("_counts", "_graph_sha256"))
LOCAL_CATALOGS = frozenset({"purl", "cocoapods", "carton", "luarocks", "zig", "shards"})


def snapshot_module(provider):
    """Resolve only built-in adapters, including when a report supplied the provider name."""
    if provider == "renv":
        from scripts import renv_build
        return renv_build
    if provider == "julia":
        from scripts import julia_build
        return julia_build
    if provider == "cabal":
        from scripts import cabal_build
        return cabal_build
    if provider == "opam":
        from scripts import opam_build
        return opam_build
    if provider == "dpkg":
        from scripts import dpkg_build
        return dpkg_build
    if provider == "apk":
        from scripts import apk_build
        return apk_build
    if provider == "wordpress":
        from scripts import wordpress_build
        return wordpress_build
    if provider == "deno":
        from scripts import deno_build
        return deno_build
    if provider == "gleam":
        from scripts import gleam_build
        return gleam_build
    if provider == "purl":
        from scripts import purl_build
        return purl_build
    if provider == "cocoapods":
        from scripts import cocoapods_build
        return cocoapods_build
    if provider == "carton":
        from scripts import carton_build
        return carton_build
    if provider == "luarocks":
        from scripts import luarocks_build
        return luarocks_build
    if provider == "zig":
        from scripts import zig_build
        return zig_build
    if provider == "shards":
        from scripts import shards_build
        return shards_build
    raise ValueError("Unsupported snapshot adapter")


PROVIDERS = {
    "Cargo.lock": "cargo", "composer.lock": "composer", "packages.lock.json": "nuget",
    "go.mod": "gomod", "Gemfile.lock": "bundler", "gradle.lockfile": "gradle",
    "go-deps.json": "go-list",
    "maven-deps.json": "maven-tree", "project.assets.json": "nuget-assets",
    "bom.json": "cyclonedx", "sbom.json": "cyclonedx", "cyclonedx.json": "cyclonedx",
    "spdx.json": "spdx", "pubspec.lock": "pub", "Package.resolved": "swift",
    "mix.lock": "hex",
    "rebar.lock": "rebar",
    **{filename: name for name, filename in SNAPSHOTS.items()},
}
_LIMIT = 16 * 1024 * 1024
_ID = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
_VERSION = re.compile(r"(?!.*\.[xX](?:\.|-|$))[0-9][A-Za-z0-9]*(?:[._+-][A-Za-z0-9]+)*")
_SEMVER = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
                     r"(?:-[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?")
_ROOT = "depreach:root"


def _provider(path):
    name = Path(path).name
    if name.endswith(".spdx.json"):
        return "spdx"
    return "cyclonedx" if name.endswith((".cdx.json", ".cyclonedx.json", ".sbom.json")) else PROVIDERS.get(name)


def supports_lock(path):
    return _provider(path) is not None


def _object(value):
    if not isinstance(value, dict):
        raise ValueError("Expected an object in dependency inventory")
    return value


def _array(value):
    if not isinstance(value, list):
        raise ValueError("Expected an array in dependency inventory")
    return value


def _string(value):
    if not isinstance(value, str) or not value or not value.isprintable():
        raise ValueError("Invalid string in dependency inventory")
    return value


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key in dependency inventory")
        result[key] = value
    return result


def _invalid_constant(_):
    raise ValueError("Invalid JSON number in dependency inventory")


class _Inventory:
    def __init__(self, provider, include_dev):
        self.provider = provider
        self.include_dev = include_dev
        self.components = []
        self.edges = defaultdict(set)
        self.reasons = set()
        if not include_dev and provider not in {"composer", "pub", "maven-tree"}:
            self.reasons.add("dev_scope_not_distinguishable")

    def add(self, package, *, ref=None, **properties):
        ref = ref or f"depreach:{self.provider}:{len(self.components) + 1}"
        row = {"type": "library", "bom-ref": ref, "purl": package.to_string(),
               "name": package.name, "version": package.version}
        if package.namespace:
            row["group"] = package.namespace
        if properties:
            row["properties"] = [{"name": "depreach:" + name, "value": value}
                                 for name, value in properties.items()]
        self.components.append(row)
        return ref

    def link(self, parent, targets):
        if len(targets) != 1:
            self.reasons.add("ambiguous_dependency" if targets else "missing_dependency")
        elif parent == targets[0]:
            self.reasons.add("self_dependency")
        elif targets[0] is None:
            self.reasons.add("unmodeled_dependency")
        else:
            self.edges[parent].add(targets[0])

    def export(self, raw):
        if not self.components:
            self.reasons.add("no_versioned_components")
        evidence = {"gomod": "declaration", "cyclonedx": "sbom", "spdx": "sbom"}.get(self.provider, "lockfile")
        inventory = {
            "provider": self.provider, "evidence": evidence, "include_dev": self.include_dev,
            "completeness": "unknown" if not self.components else "partial" if self.reasons else "complete",
            "reasons": sorted(self.reasons), "input_sha256": hashlib.sha256(raw).hexdigest(),
            "installed_tree_verified": False, "source_artifacts_verified": False,
        }
        return {
            "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "application", "bom-ref": _ROOT, "name": "project"}},
            "components": self.components,
            "dependencies": [{"ref": ref, "dependsOn": sorted(targets)}
                             for ref, targets in sorted(self.edges.items())],
            "depreach": inventory,
        }


def read_lock(path: Path, *, include_dev=True, composer_manifest=None):
    """Return a CycloneDX projection and separate DepReach coverage metadata."""
    path = Path(path)
    provider = _provider(path)
    if not provider:
        raise ValueError("Unsupported dependency inventory filename")
    for entry in (*reversed(path.absolute().parents), path.absolute()):
        info = entry.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Refusing linked dependency inventory")
    if not stat.S_ISREG(info.st_mode) or info.st_size > _LIMIT:
        raise ValueError("Expected a dependency inventory file of at most 16 MiB")
    with path.open("rb") as stream:
        raw = stream.read(_LIMIT + 1)
    if len(raw) > _LIMIT:
        raise ValueError("Dependency inventory exceeds 16 MiB")
    data = raw.decode("utf-8-sig")
    try:
        if provider in ("composer", "nuget", "cyclonedx", "spdx", "swift", "maven-tree", "nuget-assets",
                        "renv", "cabal"):
            data = _object(json.loads(data, object_pairs_hook=_unique, parse_constant=_invalid_constant))
            if provider == "cyclonedx" and (path.name in {"sbom.json", "bom.json"} or path.name.endswith(".sbom.json")):
                if "spdxVersion" in data or "sbom" in data:
                    if "bomFormat" in data:
                        raise ValueError("Ambiguous SBOM format")
                    provider = "spdx"
        elif provider in ("cargo", "julia", "gleam"):
            data = tomllib.loads(data)
        inventory = _Inventory(provider, include_dev)
        if provider in SNAPSHOTS:
            result, metadata, _ = snapshot_module(provider).project(inventory, data, raw)
            result["depreach"] = metadata
            return result
        if provider == "rebar":
            # The serialized package tuple omits the repository. No public
            # coordinate is authorized by the lock or its hashes alone.
            from scripts.rebar_lock import read_rebar
            counts = read_rebar(inventory, data)
            result = inventory.export(raw)
            result["depreach"]["rebar_counts"] = counts
            return result
        if provider in ("maven-tree", "nuget-assets"):
            if provider == "maven-tree":
                from scripts.maven_tree import project
            else:
                from scripts.nuget_assets import project
            metrics = project(inventory, data, _ROOT)
            result = inventory.export(raw)
            result["depreach"].update(evidence="resolution_export", resolution_graph=metrics)
            return result
        if provider == "go-list":
            from scripts import go_graph, go_list
            metrics = go_graph.project(inventory, go_list.parse(data), _ROOT)
            result = inventory.export(raw)
            result["depreach"].update(evidence="go_package_imports", go_imports=metrics)
            return result
        _READERS[provider](inventory, data)
        if provider == "composer" and composer_manifest is not None:
            from scripts import composer_projection
            composer_projection.attach(inventory, data, composer_manifest, _ROOT)
            result = inventory.export(raw)
            coverage = result["depreach"]
            coverage["manifest_sha256"] = hashlib.sha256(composer_manifest).hexdigest()
            if _ROOT in inventory.edges:
                coverage["composer_graph"] = composer_projection.describe(result, coverage, include_dev=include_dev)
            return result
    except RecursionError as exc:
        raise ValueError("Dependency inventory nesting limit exceeded") from exc
    return inventory.export(raw)


def _cargo(inv, data):
    if type(data.get("version")) is not int or data["version"] not in (3, 4):
        raise ValueError("Expected Cargo.lock v3 or v4")
    inv.reasons.add("cargo_features_and_target_unknown")
    packages = [_object(row) for row in _array(data.get("package"))]
    local = [row for row in packages if "source" not in row]
    refs, pending, seen = defaultdict(list), [], set()
    for row in packages:
        name, version = _string(row.get("name")), _string(row.get("version"))
        if not re.fullmatch(r"[A-Za-z0-9_-]+", name) or not _SEMVER.fullmatch(version):
            raise ValueError("Invalid Cargo package coordinates")
        source = _string(row["source"]) if "source" in row else None
        if source in ("registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"):
            ref = inv.add(PackageURL(type="cargo", name=name, version=version), source="crates.io")
        elif source is None and len(local) == 1:
            ref = _ROOT
        else:
            inv.reasons.add("cargo_workspace_or_non_registry_source")
            ref = None
        keys = [name, f"{name} {version}"]
        if source:
            keys.append(f"{name} {version} ({source})")
        identity = (name, version, source)
        if identity in seen:
            raise ValueError("Duplicate Cargo package identity")
        seen.add(identity)
        for key in keys:
            refs[key].append(ref)
        if ref:
            pending.append((ref, _array(row.get("dependencies", []))))
    if len(local) != 1:
        inv.reasons.add("cargo_root_unknown")
    if data.get("patch"):
        inv.reasons.add("cargo_patch_metadata_unmodeled")
    for ref, children in pending:
        for child in children:
            inv.link(ref, refs.get(_string(child), []))


def _composer(inv, data):
    inv.reasons.update(("composer_root_requirements_unknown", "version_ranges_not_validated"))
    refs, pending = defaultdict(list), []
    sections = [("runtime", _array(data.get("packages")))]
    if inv.include_dev:
        sections.append(("dev", _array(data.get("packages-dev", []))))
    for scope, rows in sections:
        for row in rows:
            name = _string(_object(row).get("name")).lower()
            vendor, _, package = name.partition("/")
            if not _ID.fullmatch(vendor) or not _ID.fullmatch(package):
                raise ValueError("Invalid Composer package name")
            if name in refs:
                raise ValueError("Duplicate Composer package")
            version = _string(row.get("version")).removeprefix("v")
            if not _VERSION.fullmatch(version) or version.lower().endswith("-dev"):
                inv.reasons.add("composer_unpinned_version")
                refs[name].append(None)
                continue
            ref = inv.add(PackageURL(type="composer", namespace=vendor, name=package, version=version),
                          scope=scope)
            refs[name].append(ref)
            pending.append((ref, _object(row.get("require", {}))))
    for ref, children in pending:
        for name, spec in children.items():
            _string(spec)
            if "/" in name:
                inv.link(ref, refs.get(name.lower(), []))
            else:
                inv.reasons.add("composer_platform_requirement_unmodeled")


def _go_directives(text):
    """Read the line-oriented, unquoted subset. Fail closed on ambiguous replacements."""
    block = None
    for raw in text.splitlines():
        line, _, comment = raw.partition("//")
        fields = line.split()
        if not fields:
            continue
        if block:
            if fields == [")"]:
                block = None
                continue
            directive = block
        else:
            directive = fields.pop(0)
            if fields == ["("]:
                block = directive
                continue
        if directive in ("require", "replace", "exclude") and any(
                '"' in word or "`" in word or "(" in word or ")" in word for word in fields):
            raise ValueError("Unsupported Go module syntax")
        yield directive, fields, comment.strip()
    if block:
        raise ValueError("Unterminated Go directive")


def _gomod(inv, text):
    inv.reasons.add("go_requirements_are_minimum_versions")
    required, replaced, excluded = {}, set(), set()
    module = None
    for directive, fields, comment in _go_directives(text):
        if directive == "module":
            if module is not None or len(fields) != 1:
                raise ValueError("Invalid Go module declaration")
            module = fields[0]
        elif directive == "replace":
            if fields.count("=>") != 1 or fields.index("=>") not in (1, 2) or fields[-1] == "=>":
                raise ValueError("Invalid Go replacement")
            replaced.add(fields[0])
            inv.reasons.add("go_replacements_unresolved")
        elif directive in ("require", "exclude"):
            if len(fields) != 2:
                raise ValueError("Invalid Go dependency declaration")
            name, version = fields
            if directive == "exclude":
                excluded.add((name, version))
                inv.reasons.add("go_exclusions_unresolved")
            elif name in required:
                raise ValueError("Conflicting Go requirements")
            else:
                required[name] = (version, comment.partition(";")[0].strip() == "indirect")
        elif directive not in ("go", "toolchain", "godebug", "retract"):
            inv.reasons.add("go_directive_unmodeled")
    if not module:
        raise ValueError("Missing Go module declaration")
    for name, (version, indirect) in required.items():
        if name in replaced or (name, version) in excluded:
            continue
        parts = name.split("/")
        if (len(parts) < 2 or "." not in parts[0] or name == module
                or not all(_ID.fullmatch(part) for part in parts)
                or not version.startswith("v") or not _SEMVER.fullmatch(version[1:])):
            inv.reasons.add("go_requirement_unmodeled")
            continue
        ref = inv.add(PackageURL(type="golang", namespace="/".join(parts[:-1]),
                                 name=parts[-1], version=version),
                      scope="indirect" if indirect else "direct")
        if not indirect:
            inv.link(_ROOT, [ref])
        else:
            inv.reasons.add("go_indirect_paths_unknown")


def _gradle(inv, text):
    inv.reasons.add("gradle_dependency_graph_unknown")
    seen = set()
    empty, populated = None, set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        coordinate, sep, values = line.partition("=")
        if coordinate == "empty" and sep:
            names = values.split(",") if values else []
            if empty is not None or len(names) != len(set(names)) or not all(_ID.fullmatch(n) for n in names):
                raise ValueError("Invalid Gradle empty configurations")
            empty = set(names)
            continue
        fields = coordinate.split(":")
        configs = values.split(",")
        if (not sep or len(fields) != 3 or not all(_ID.fullmatch(f) for f in fields[:2])
                or not all(_ID.fullmatch(config) for config in configs)):
            raise ValueError("Invalid Gradle dependency lock entry")
        populated.update(configs)
        group, name, version = fields
        if not _VERSION.fullmatch(version):
            inv.reasons.add("gradle_version_unmodeled")
            continue
        for config in configs:
            identity = (group, name, config)
            if identity in seen:
                raise ValueError("Conflicting Gradle lock in the same configuration")
            seen.add(identity)
        inv.add(PackageURL(type="maven", namespace=group, name=name, version=version),
                configurations=values)
    if empty and empty.intersection(populated):
        raise ValueError("Conflicting Gradle empty configuration")


def _bundler(inv, text):
    inv.reasons.update(("bundler_platform_selection_unknown", "version_ranges_not_validated"))
    refs, pending, platforms = defaultdict(list), [], set()
    section = current = None
    sources = []
    specs = False
    sections = set()
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line.startswith(" "):
            section = line.rstrip()
            sections.add(section)
            current = None
            sources = []
            specs = False
            if section in ("GIT", "PATH", "PLUGIN SOURCE"):
                inv.reasons.add("bundler_non_registry_source")
            elif section not in ("GEM", "DEPENDENCIES", "PLATFORMS", "RUBY VERSION", "BUNDLED WITH", "CHECKSUMS"):
                inv.reasons.add("bundler_section_unmodeled")
        elif section == "GEM":
            if line.startswith("  remote: "):
                if specs:
                    raise ValueError("Unexpected Bundler remote after specs")
                sources.append(line.split(": ", 1)[1].rstrip("/"))
                if sources != ["https://rubygems.org"]:
                    inv.reasons.add("bundler_non_registry_source")
            elif line == "  specs:":
                specs = True
            elif specs and sources == ["https://rubygems.org"]:
                spec = re.fullmatch(r"    ([\w.-]+) \(([^() ]+)\)", line, re.ASCII)
                dep = re.fullmatch(r"      ([\w.-]+)(?: \(.+\))?", line, re.ASCII)
                if spec:
                    name, version = spec.groups()
                    current = None
                    if not _VERSION.fullmatch(version) or "-" in version:
                        inv.reasons.add("bundler_platform_or_version_unmodeled")
                    else:
                        current = inv.add(PackageURL(type="gem", name=name, version=version), source="rubygems.org")
                    if refs[name]:
                        inv.reasons.add("bundler_multiple_candidates")
                    refs[name].append(current)
                elif dep and current:
                    pending.append((current, dep[1]))
                else:
                    inv.reasons.add("bundler_spec_unmodeled")
                    current = None
            else:
                inv.reasons.add("bundler_spec_unmodeled")
        elif section == "DEPENDENCIES":
            root = re.fullmatch(r"  ([\w.-]+)(?: \(.+\))?", line, re.ASCII)
            if root:
                pending.append((_ROOT, root[1]))
            else:
                inv.reasons.add("bundler_root_dependency_unmodeled")
        elif section == "PLATFORMS":
            platforms.add(line.strip())
    if "DEPENDENCIES" not in sections or not sections.intersection(("GEM", "PATH", "GIT")):
        raise ValueError("Expected a Bundler lockfile")
    if len(platforms) > 1:
        inv.reasons.add("bundler_multiple_platforms")
    for ref, child in pending:
        inv.link(ref, refs.get(child, []))


def _nuget(inv, data):
    if type(data.get("version")) is not int or data["version"] not in (1, 2):
        raise ValueError("Expected packages.lock.json v1 or v2")
    inv.reasons.add("version_ranges_not_validated")
    for framework, rows in _object(data.get("dependencies")).items():
        _string(framework)
        refs, pending = {}, []
        for name, row in _object(rows).items():
            key = name.lower()
            if not _ID.fullmatch(name) or key in refs:
                raise ValueError("Invalid or duplicate NuGet package")
            kind = _string(_object(row).get("type"))
            if kind not in ("Direct", "Transitive", "CentralTransitive"):
                inv.reasons.add("nuget_unmodeled_project_or_package_type")
                refs[key] = [None]
                continue
            version = _string(row.get("resolved"))
            if not _VERSION.fullmatch(version):
                raise ValueError("Invalid resolved NuGet version")
            ref = inv.add(PackageURL(type="nuget", name=name, version=version),
                          framework=framework, dependency_type=kind)
            refs[key] = [ref]
            if kind == "Direct":
                inv.link(_ROOT, [ref])
            pending.append((ref, _object(row.get("dependencies", {}))))
        for ref, children in pending:
            for name, spec in children.items():
                _string(spec)
                inv.link(ref, refs.get(name.lower(), []))


def _cdx_package(row):
    """Keep package identity only. Do not copy URLs, credentials or arbitrary properties."""
    try:
        package = PackageURL.from_string(_string(row.get("purl")))
    except (ValueError, TypeError, UnicodeError):
        return None
    version = row.get("version", package.version)
    if package.version and version != package.version:
        raise ValueError("CycloneDX package version disagrees with PURL")
    if package.type in ("conan", "vcpkg", "julia", "hackage", "opam", "github", "deb", "apk"):
        # A third-party SBOM cannot establish the public registry or rule out overlays.
        return None
    if package.type == "cran":
        from scripts.osv import public_cran_purl
        if not public_cran_purl(package._replace(version=version), row["purl"], component_version=True):
            return None
    if package.type == "hex":
        from scripts.osv import public_hex_purl
        if not public_hex_purl(package._replace(version=version), row["purl"], component_version=True):
            return None
    if package.type in ("pub", "swift"):
        from scripts.osv import mobile_coordinate
        if not mobile_coordinate(package._replace(version=version)):
            return None
    if package.type == "pypi" and version:
        try:
            Version(_string(version))
        except ValueError:
            return None
    pattern = r"v?[0-9][a-zA-Z0-9._+!~-]*" if package.type == "pypi" else r"v?[0-9][a-zA-Z0-9._+~:-]*"
    if (not version or not re.fullmatch(pattern, _string(version))
            or re.search(r"\.[xX](?:\.|-|$)", version)
            or (package.type in ("npm", "cargo") and not _SEMVER.fullmatch(version))
            or (package.type in ("maven", "composer") and not package.namespace)
            or not re.fullmatch(r"[a-z0-9][a-z0-9.+-]*", package.type)
            or not _ID.fullmatch(package.name)
            or (package.namespace and not all(re.fullmatch(r"@?[A-Za-z0-9_][A-Za-z0-9_.-]*", part)
                                              for part in package.namespace.split("/")))
            or package.subpath
            or any(key not in ("arch", "distro", "classifier", "type", "os")
                   or not _ID.fullmatch(value) for key, value in package.qualifiers.items())):
        return None
    name = _string(row.get("name", package.name))
    qualified = f"{package.namespace}/{package.name}" if package.namespace else package.name
    if package.type == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    if package.type == "nuget":
        name, qualified = name.lower(), qualified.lower()
    if name not in (package.name, qualified) or ("group" in row and row["group"] != (package.namespace or "")):
        raise ValueError("CycloneDX package identity disagrees with PURL")
    return package._replace(version=version)


def _cyclonedx(inv, data):
    if data.get("bomFormat") != "CycloneDX" or data.get("specVersion") not in ("1.3", "1.4", "1.5", "1.6", "1.7"):
        raise ValueError("Expected CycloneDX JSON 1.3–1.7")
    inv.reasons.add("sbom_coverage_not_verified")
    refs = {}
    root = _object(_object(data.get("metadata", {})).get("component", {}))
    if "bom-ref" in root:
        refs[_string(root["bom-ref"])] = _ROOT
    else:
        inv.reasons.add("sbom_root_unknown")
    rows = list(_array(data.get("components", []))) + _array(root.get("components", []))
    # Nested components express containment, not dependency edges.
    for row in rows:
        rows.extend(_array(_object(row).get("components", [])))
        package = _cdx_package(row)
        if not package:
            inv.reasons.add("sbom_component_identity_unmodeled")
        if "bom-ref" in row:
            key = _string(row["bom-ref"])
            if key in refs:
                raise ValueError("Duplicate CycloneDX bom-ref")
            refs[key] = inv.add(package) if package else None
        elif package:
            inv.add(package)
            inv.reasons.add("sbom_component_ref_missing")
    seen = set()
    for row in _array(data.get("dependencies", [])):
        key = _string(_object(row).get("ref"))
        if key in seen:
            raise ValueError("Duplicate CycloneDX dependency record")
        seen.add(key)
        if not refs.get(key):
            inv.reasons.add("sbom_dependency_source_unknown")
            continue
        for child in _array(row.get("dependsOn", [])):
            child = _string(child)
            inv.link(refs[key], [refs[child]] if child in refs else [])
    if not seen or refs.keys() - seen:
        inv.reasons.add("sbom_dependency_graph_incomplete")


def _spdx(inv, data):
    from scripts.spdx import read_spdx
    if "bomFormat" in data:
        raise ValueError("Ambiguous SBOM format")
    read_spdx(inv, data)


def _pub(inv, data):
    from scripts.pub_lock import read_pub
    read_pub(inv, data)


def _hex(inv, data):
    from scripts.hex_lock import read_hex
    read_hex(inv, data)


def _swift(inv, data):
    from scripts.swift_lock import read_swift
    read_swift(inv, data)


_READERS = {"pub": _pub, "swift": _swift, "hex": _hex,
            "cargo": _cargo, "composer": _composer, "nuget": _nuget, "spdx": _spdx,
            "gomod": _gomod, "gradle": _gradle, "bundler": _bundler, "cyclonedx": _cyclonedx}
