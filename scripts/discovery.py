"""Bounded repository walk and declarative inventory adapters."""
import hashlib
import os
import re
import stat
from collections import defaultdict, deque
from contextlib import contextmanager
from pathlib import Path

from scripts import polyglot
from scripts.npm_constraints import validate_lock
from scripts.npm_inventory import npm_sbom, read_npm_inventory
from scripts.npm_paths import InstallationPaths
from scripts.python_locks import read_python_capture, tool_configuration_only

EXCLUDED = frozenset({".git", ".hg", ".svn", ".venv", "venv", ".tox", ".nox", "__pycache__",
                      ".mypy_cache", ".ruff_cache", ".pytest_cache", ".cache", ".gradle",
                      "node_modules", "vendor", "target", "dist", "build", ".depreach-ci"})
PYTHON = {"uv.lock", "poetry.lock", "Pipfile.lock"}
NPM = {"npm-shrinkwrap.json", "package-lock.json"}
MANIFESTS = {"package.json": NPM | {"pnpm-lock.yaml", "yarn.lock", "bun.lock"}, "pyproject.toml": {"uv.lock", "poetry.lock"},
             "conanfile.py": {"conan.lock"}, "conanfile.txt": {"conan.lock"},
             "requirements.in": {"requirements.txt"},
             "Project.toml": {"Manifest.toml"}, "gleam.toml": {"manifest.toml"},
             "shard.yml": {"shard.lock"},
             "Cargo.toml": {"Cargo.lock"}, "Pipfile": {"Pipfile.lock"},
             "composer.json": {"composer.lock"}, "Gemfile": {"Gemfile.lock"},
             "build.gradle": {"gradle.lockfile"}, "build.gradle.kts": {"gradle.lockfile"},
             "go.sum": {"go.mod"},
             "bun.lockb": set(),
             "rebar.config": {"rebar.lock"}, "rebar.config.script": {"rebar.lock"},
             "mix.exs": {"mix.lock"}, "pubspec.yaml": {"pubspec.lock"}, "Package.swift": {"Package.resolved"}}
MAX_FILES = 250000
MAX_INPUTS = 500
MAX_DEPTH = 48


class RepositoryEntryLimit(ValueError):
    """The repository walk exceeded its file and directory budget."""


class RepositoryInputLimit(ValueError):
    """The repository walk found more matching inputs than allowed."""


def redirected(info):
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT


def check_path(path, *, allow_missing=False):
    for parent in (*reversed(path.parents), path):
        try:
            if redirected(parent.lstat()):
                raise ValueError("Linked paths are not supported")
        except FileNotFoundError:
            if not allow_missing:
                raise
            break


def _entry_present(path):
    """A dangling declaration still makes ownership of the manifest ambiguous."""
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _reader(name):
    if name == "vcpkg.json":
        return "vcpkg"
    if name == "conan.lock":
        return "conan"
    if name == "pip-inspect.json":
        return "environment"
    if name in {"pom.xml", "packages.config"} or name.endswith((".csproj", ".fsproj", ".vbproj")):
        return "xml"
    if name == "pnpm-lock.yaml":
        return "pnpm"
    if name == "yarn.lock":
        return "yarn"
    if name == "bun.lock":
        return "bun"
    if name in NPM:
        return "npm"
    if name in PYTHON or re.fullmatch(r"requirements(?:-.+)?\.txt", name):
        return "python"
    if polyglot.supports_lock(name):
        return "other"
    return None


def julia_alternate(name):
    # A checkout created on a case-sensitive filesystem can later run on Windows.
    folded = name.casefold()
    return folded in ("juliaproject.toml", "juliamanifest.toml") or bool(
        re.fullmatch(r"(?:julia)?manifest-v.*\.toml", folded))


def discover(root: Path, *, skip=(), conan=False, vcpkg=False, select=None):
    inputs, gaps = [], []
    check_path(root)
    if not root.is_dir():
        raise ValueError("Expected repository directory")
    pending = [(root, 0)]
    visited = 0

    def gap(path, reason):
        gaps.append({"path": path.relative_to(root).as_posix(), "reason": reason})

    while pending:
        parent, depth = pending.pop()
        files = set()
        zig_outputs = []
        try:
            with os.scandir(parent) as entries:
                for entry in entries:
                    visited += 1
                    if visited > MAX_FILES:
                        raise RepositoryEntryLimit("Repository entry limit exceeded")
                    path = parent / entry.name
                    if entry.name in EXCLUDED or path in skip:
                        continue
                    info = entry.stat(follow_symlinks=False)
                    if redirected(info):
                        gap(path, "linked_entry_skipped")
                    elif stat.S_ISDIR(info.st_mode):
                        if not select and entry.name in {".zig-cache", "zig-out"}:
                            zig_outputs.append(path)
                            continue
                        if depth >= MAX_DEPTH:
                            gap(path, "depth_limit")
                        else:
                            pending.append((path, depth + 1))
                    elif stat.S_ISREG(info.st_mode):
                        files.add(entry.name)
                    elif (select(path.relative_to(root)) if select else _reader(entry.name) or entry.name in MANIFESTS):
                        gap(path, "not_regular_file")
        except OSError:
            gap(parent, "directory_read_error")
        # Check the exact regular filename after scanning all siblings, even on Windows.
        if "build.zig.zon" not in files:
            for path in zig_outputs:
                if depth >= MAX_DEPTH:
                    gap(path, "depth_limit")
                else:
                    pending.append((path, depth + 1))
        for name in sorted(files):
            path = parent / name
            if select:
                if select(path.relative_to(root)):
                    inputs.append(path)
                    if len(inputs) > MAX_INPUTS:
                        raise RepositoryInputLimit("Repository input limit exceeded")
                continue
            if name == "package-lock.json" and "npm-shrinkwrap.json" in files:
                continue
            if name == "conan.lock" and not conan:
                gap(path, "conan_approved_graph_required")
            elif name == "vcpkg.json" and not vcpkg:
                gap(path, "vcpkg_approved_status_required")
            elif julia_alternate(name):
                gap(path, "julia_alternate_environment")
            elif name in MANIFESTS and not MANIFESTS[name].intersection(files):
                if name == "pyproject.toml" and tool_configuration_only(path):
                    continue
                gap(path, "unsupported_or_missing_lock")
            elif name.endswith((".csproj", ".fsproj", ".vbproj")) and "packages.lock.json" in files:
                continue
            elif _reader(name):
                inputs.append(path)
                if len(inputs) > MAX_INPUTS:
                    raise RepositoryInputLimit("Repository input limit exceeded")
    return sorted(inputs, key=lambda p: p.as_posix()), sorted(gaps, key=lambda i: i["path"])


_RETAIN_PARENTS = {"hex", "renv", "julia", "opam", "deno", "gleam",
                   *polyglot.INSTALLED_EXPORTS, *polyglot.LOCAL_CATALOGS}


class DependencyPaths:
    """One shortest recorded path per component, with reachable alternate parents."""
    def __init__(self, bom, *, provider=None):
        self.provider = provider
        self.root = bom["metadata"].get("component", {}).get("bom-ref")
        # A local project without a registry identity cannot substantiate a registry path.
        self.components = {c["bom-ref"]: c for c in bom["components"] if c.get("purl")}
        if provider == "cabal":
            from scripts.cabal_build import Usage
            self.usage = Usage(self.components)
        if provider in polyglot.INSTALLED_EXPORTS:
            details = polyglot.snapshot_module(provider).details
            self.instances = {ref: details(item) for ref, item in self.components.items()}
        if provider == "carton":
            from scripts.carton_build import details, links
            self.carton = {ref: details(item) for ref, item in self.components.items()}
            self.carton_links = {ref: links(item) for ref, item in self.components.items()}
            self.carton_links[self.root] = {ref: item["root_modules"] for ref, item in self.carton.items()
                                            if item["root"]}
        if provider == "deno":
            from scripts.deno_build import details
            self.deno = {ref: details(item) for ref, item in self.components.items()}
            self.deno_aliases = defaultdict(list)
            for parent, metadata in self.deno.items():
                for alias, child in metadata.pop("aliases"):
                    self.deno_aliases[parent, child].append(alias)
        edges = {row["ref"]: row["dependsOn"] for row in bom["dependencies"]}
        self.parents = defaultdict(set)
        self.previous = {self.root: None}
        if provider in _RETAIN_PARENTS:
            # Retain known package parents even outside the approved application roots.
            for parent, children in edges.items():
                if parent in self.components:
                    for child in children:
                        if child != parent and child in self.components:
                            self.parents[child].add(parent)
            if not edges.get(self.root):
                return
        pending = deque([self.root])
        while pending:
            parent = pending.popleft()
            for child in sorted(edges.get(parent, [])):
                if child not in self.components or child == parent:
                    continue
                self.parents[child].add(parent)
                if child not in self.previous:
                    self.previous[child] = parent
                    pending.append(child)

    def path(self, ref):
        result = {"component_ref": ref, "status": "unknown", "steps": [], "reasons": []}
        if self.provider == "renv" and ref in self.components:
            component = self.components[ref]
            if component["purl"].startswith("pkg:generic/bioconductor/"):
                from scripts.renv_build import package
                pkg = package(component)
                index, = component["properties"]
                result["bioconductor"] = {"release": pkg.qualifiers["bioconductor_release"],
                                           "channel": pkg.qualifiers["channel"], "index_sha256": index["value"]}
        if self.provider == "github-actions" and ref in self.components:
            action = {p["name"].removeprefix("depreach:"): p["value"] for p in self.components[ref]["properties"]}
            result["github_action"] = {**action, "line": int(action["line"])}
        if self.provider == "carton" and ref in self.components:
            modules = self.carton[ref]["root_modules"]
            result["carton"] = dict(self.carton[ref], root_modules=modules[:8],
                                    omitted_root_modules=max(0, len(modules) - 8))
        elif self.provider in polyglot.LOCAL_CATALOGS and ref in self.components:
            key = "purl_selection" if self.provider == "purl" else self.provider
            result[key] = polyglot.snapshot_module(self.provider).details(self.components[ref])
        if self.provider in polyglot.INSTALLED_EXPORTS and ref in self.components:
            result[self.provider] = self.instances[ref]
        if self.provider == "deno" and ref in self.components:
            result["deno"] = self.deno[ref].copy()
        if self.provider == "gleam" and ref in self.components:
            from scripts.gleam_build import details
            result["gleam"] = details(self.components[ref])
        if self.provider == "opam" and ref in self.components:
            from scripts.opam_build import details
            result["opam"] = details(self.components[ref])
        if self.provider == "cabal" and ref in self.components:
            result["cabal"] = self.usage.details_for(ref)
        if self.provider == "vcpkg" and ref in self.components:
            from scripts.vcpkg_build import details
            result["vcpkg"] = details(self.components[ref])
        if self.provider == "hex" and ref in self.components and "properties" in self.components[ref]:
            outer, = self.components[ref]["properties"]
            result["outer_sha256"] = outer["value"]
        if self.provider == "rebar" and ref in self.components:
            props = {p["name"]: p["value"] for p in self.components[ref]["properties"]}
            result.update(rebar_level=int(props["depreach:rebar_level"]),
                          outer_sha256=props["depreach:outer_sha256"])
        if self.provider == "conan" and ref in self.components:
            result["conan"] = {p["name"].removeprefix("depreach:"): p["value"]
                               for p in self.components[ref]["properties"]}
        if self.provider in ("maven-tree", "maven-repository", "nuget-assets") and ref in self.components:
            props = {p["name"]: p["value"] for p in self.components[ref].get("properties", [])}
            if self.provider == "nuget-assets":
                result["target"] = props["depreach:framework"]
                if rid := props.get("depreach:rid"):
                    result["target"] += "/" + rid
            elif scope := props.get("depreach:scope"):
                result["scope"] = scope
                if self.provider == "maven-repository":
                    result["projection"] = "local_repository"
        if ref not in self.previous:
            result["reasons"].append("no_dependency_path_from_root")
            if self.provider in _RETAIN_PARENTS and ref in self.parents:
                parents = sorted(self.parents[ref])
                result["locked_parents"] = [
                    {"component_ref": parent, "purl": self.components[parent]["purl"],
                     **({self.provider: self.instances[parent]} if self.provider in polyglot.INSTALLED_EXPORTS else {})}
                    for parent in parents[:8]
                ]
                result["omitted_locked_parents"] = max(0, len(parents) - 8)
            return result
        steps = []
        while ref != self.root:
            if len(steps) >= 64:
                result["reasons"].append("path_depth_limit")
                return result
            parent = self.previous[ref]
            alternatives = sorted(p for p in self.parents[ref] if p != parent and p in self.previous)
            step = {"from": parent, "to": ref, "purl": self.components[ref]["purl"],
                    "alternate_parents": alternatives[:16], "omitted_parent_count": max(0, len(alternatives)-16)}
            if self.provider in polyglot.INSTALLED_EXPORTS:
                step[self.provider] = self.instances[ref]
            if self.provider == "conan":
                step["context"] = self.components[ref]["properties"][0]["value"]
            if self.provider == "cabal":
                self.usage.annotate(step)
            if self.provider == "carton":
                modules = self.carton_links[parent][ref]
                step.update(carton_modules=modules[:8], omitted_modules=max(0, len(modules) - 8))
            if self.provider == "deno":
                aliases = self.deno_aliases.get((parent, ref), [])
                if aliases:
                    step.update(deno_aliases=aliases[:8], omitted_aliases=max(0, len(aliases) - 8))
            if self.provider in ("maven-tree", "maven-repository"):
                fields = {p["name"]: p["value"] for p in self.components[ref]["properties"]}
                step.update(scope=fields["depreach:scope"], optional=fields["depreach:optional"])
            steps.append(step)
            ref = parent
        result.update(status="resolved", steps=steps[::-1])
        return result

    def for_finding(self, finding):
        return [self.path(ref) for ref in finding["component_refs"]]


@contextmanager
def _declaration_stream(path, limit, *, expected_file=None):
    """Open one bounded regular file and check that its identity survived the open."""
    check_path(path)
    info = path.lstat()
    if expected_file is not None and (info.st_nlink != 1 or (info.st_dev, info.st_ino) != expected_file):
        raise ValueError("Dependency input changed")
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError("Invalid dependency input")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(info, opened) or (expected_file is not None and opened.st_nlink != 1):
            raise ValueError("Dependency input changed")
        yield stream, info.st_size


def declaration_bytes(path, limit=16 * 1024 * 1024):
    """Capture a bounded file without following any references inside it."""
    with _declaration_stream(path, limit) as (stream, size):
        raw = stream.read(size + 1)
    if len(raw) != size:
        raise ValueError("Dependency input changed")
    return raw


def declaration_digest(path, expected_size, *, expected_file):
    """Recheck exactly the captured byte count without allocating a second copy."""
    digest = hashlib.sha256()
    with _declaration_stream(path, expected_size, expected_file=expected_file) as (stream, remaining):
        if remaining != expected_size:
            raise ValueError("Dependency input changed")
        while remaining:
            chunk = stream.read(min(remaining, 256 * 1024))
            if not chunk:
                raise ValueError("Dependency input changed")
            digest.update(chunk)
            remaining -= len(chunk)
        if stream.read(1):
            raise ValueError("Dependency input changed")
    return digest.hexdigest()


def _composer_manifest(path):
    """Keep the lock inventory available when the companion cannot be bound."""
    try:
        before = path.lstat()
        if redirected(before) or not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError
        data = declaration_bytes(path, 1024 * 1024)
        after = path.lstat()
        if (not os.path.samestat(before, after) or before.st_mtime_ns != after.st_mtime_ns
                or before.st_size != after.st_size or after.st_nlink != 1):
            raise ValueError
        return data, None
    except FileNotFoundError:
        return None, None
    except (OSError, ValueError):
        return None, "composer_manifest_invalid"


def _pin_graph(bom, meta, raw, roots, pin_lookup):
    from scripts.hashed_pins import parse_hashed
    from scripts.remediation import _pins
    status, reasons = "not_requested", []
    if pin_lookup is not None:
        if len(raw) > 1024 * 1024 or not (_pins(raw) or parse_hashed(raw)):
            status, reasons = "incomplete", ["pin_graph_requires_plain_pins"]
        else:
            from scripts.python_pin_graph import enrich
            class LookupFailed(Exception):
                pass

            def lookup(name, version):
                try:
                    return pin_lookup(name, version)
                except Exception as exc:
                    raise LookupFailed from exc

            try:
                return enrich(bom, meta, roots, lookup_release=lookup)
            except LookupFailed:
                # Discard partial edges, but keep the original pins for advisory matching.
                status, reasons = "incomplete", ["pin_graph_lookup_failed"]
    graph = {"status": status, "reasons": reasons, "pins": len(bom["components"]),
             "metadata_checked": 0, "reachable": 0, "edges": 0, "roots": 0}
    meta.update(pin_graph=graph, reasons=sorted(set(meta["reasons"]) | set(reasons)))
    return {**bom, "depreach": meta}


def load_inventory(path, *, include_dev, python_version, target_os=None, target_cpu=None,
                   node_version=None, libc=None, pin_lookup=None, capture_supply=False, workspace_paths=None,
                   bind_gemfile=False, bind_pubspec=False):
    """Return sanitized CycloneDX, coverage, paths, and optional private update inputs."""
    reader = _reader(path.name)
    check_path(path)
    raw = None
    if reader == "npm":
        for sibling in NPM | {"package.json"}:
            file = path.parent / sibling
            check_path(file, allow_missing=True)
            if file.exists() and (not file.is_file() or file.stat().st_size > 32 * 1024 * 1024):
                raise ValueError("Invalid npm input")
        inv = read_npm_inventory(path.parent, omit_dev=not include_dev, target_os=target_os, target_cpu=target_cpu)
        if any(_entry_present(path.parent / lock) for lock in ("bun.lock", "bun.lockb")):
            inv["issues"].append({"reason": "bun_lock_conflict"})
        inv["issues"].extend(validate_lock(inv, node_version=node_version, libc=libc))
        inv["tree_complete"] = not inv["issues"]
        inv["version_range_validation"] = "checked_supported_ranges"
        inv["selection"].update(node_version=node_version, libc=libc)
        bom = npm_sbom(inv)
        # Raw npm metadata may include registry credentials and absolute paths.
        bom["metadata"].pop("properties")
        for component in bom["components"]:
            component.pop("properties")
        coverage = {key: inv[key] for key in ("input_sha256", "selection", "installed_tree_verified",
                                               "source_artifacts_verified", "version_range_validation")}
        coverage.update(provider="npm", evidence="lockfile", include_dev=include_dev,
                        reasons=sorted({issue["reason"] for issue in inv["issues"]}),
                        completeness="complete" if inv["tree_complete"] else "partial")
        return bom, coverage, InstallationPaths(inv), inv
    if reader == "python":
        bom, original, project = read_python_capture(path, environment={"python_full_version": python_version},
                                                     include_dev=include_dev)
        if path.name.startswith("requirements"):
            raw = original
        meta = bom["depreach"]
        meta["evidence"] = "declaration" if raw is not None else "lockfile"
        meta["input_sha256"] = hashlib.sha256(original).hexdigest()
        if project is not None:
            meta["manifest_sha256"] = hashlib.sha256(project).hexdigest()
        if path.name == "requirements.txt":
            try:
                roots = declaration_bytes(path.with_name("requirements.in"), 1024 * 1024)
            except FileNotFoundError:
                pass
            else:
                meta["manifest_sha256"] = hashlib.sha256(roots).hexdigest()
                bom.pop("depreach")
                bom = _pin_graph(bom, meta, raw, roots, pin_lookup)
    elif reader == "environment":
        from scripts.python_environment import read_environment
        bom = read_environment(path, python_version=python_version)
    elif reader == "pnpm":
        if capture_supply or workspace_paths:
            from scripts.pnpm_lock import read_pnpm_capture
            bom, capture = read_pnpm_capture(path, include_dev=include_dev, workspace_paths=workspace_paths)
            if capture_supply:
                raw = capture
        else:
            from scripts.pnpm_lock import read_pnpm_lock
            bom = read_pnpm_lock(path, include_dev=include_dev)
        if "workspace_files" in bom["depreach"]:
            # Use the same bytes whose declarations matched the importer.
            if recorded := bom["depreach"]["workspace_files"].get("package.json"):
                bom["depreach"]["manifest_sha256"] = recorded
        else:
            try:
                project = declaration_bytes(path.with_name("package.json"), 1024 * 1024)
            except (ValueError, OSError):
                # The lock alone still supports inventory. Writing also needs a bound manifest.
                pass
            else:
                bom["depreach"]["manifest_sha256"] = hashlib.sha256(project).hexdigest()
    elif reader == "yarn":
        from scripts.yarn_lock import read_yarn_lock
        bom = read_yarn_lock(path, include_dev=include_dev)
    elif reader == "bun":
        from scripts.bun_lock import read_bun_lock
        bom = read_bun_lock(path, include_dev=include_dev)
    elif reader == "xml":
        from scripts.xml_inventory import read_xml_inventory
        bom = read_xml_inventory(path, include_dev=include_dev)
    elif path.name == "composer.lock":
        project, issue = _composer_manifest(path.with_name("composer.json"))
        bom = polyglot.read_lock(path, include_dev=include_dev, composer_manifest=project)
        if issue:
            reasons = bom["depreach"]["reasons"]
            bom["depreach"]["reasons"] = sorted(set(reasons) | {issue})
    else:
        bom = polyglot.read_lock(path, include_dev=include_dev)
        companions = {"Cargo.lock": "Cargo.toml"}
        if bind_gemfile:
            companions["Gemfile.lock"] = "Gemfile"
        if bind_pubspec:
            companions["pubspec.lock"] = "pubspec.yaml"
        if companion := companions.get(path.name):
            try:
                project = declaration_bytes(path.with_name(companion), 1024 * 1024)
            except FileNotFoundError:
                pass
            else:
                bom["depreach"]["manifest_sha256"] = hashlib.sha256(project).hexdigest()
    coverage = bom.pop("depreach")
    return bom, coverage, DependencyPaths(bom, provider=coverage["provider"]), raw
