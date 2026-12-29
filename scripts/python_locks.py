"""Read locked Python package identities without importing or installing the target.

The uv graph describes one marker environment. Development mode takes the
union of dependency groups. Extras are activated by incoming requirements.
Poetry supports a subset of direct edges. A row does not imply a direct import,
a root dependency, or even a complete set of transitive packages.
"""
import json
import os
import re
import stat
from collections import defaultdict, deque
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python 3.10
    import tomli as tomllib

from packaging.markers import Marker, UndefinedComparison, UndefinedEnvironmentName
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version
from packageurl import PackageURL

from scripts.inventory import target_environment


def tool_configuration_only(path):
    """Distinguish a few common test and lint configurations from dependency manifests."""
    try:
        if path.lstat().st_size > 256 * 1024:
            return False
        data = tomllib.loads(_decode(_read(path)))
        tools = data.get("tool")
        allowed = {"pytest", "coverage", "mypy", "ruff", "black", "isort", "flake8", "pylint"}
        return (set(data) == {"tool"} and isinstance(tools, dict) and bool(tools)
                and tools.keys() <= allowed and all(isinstance(value, dict) for value in tools.values()))
    except (OSError, ValueError, RecursionError, OverflowError):
        return False


def _read(path, *, limit=32 * 1024 * 1024):
    # Reject redirected parents too, including Windows junctions. Inputs
    # referenced inside manifests (URLs, source paths, includes) aren't opened.
    for entry in (*reversed(path.parents), path):
        info = entry.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Python inventory paths must not use symlinks or junctions")
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError("Expected a regular Python inventory file up to 32 MiB")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError("Python inventory changed")
        raw = stream.read(info.st_size + 1)
    if len(raw) != info.st_size:
        raise ValueError("Python inventory size changed")
    return raw


def _decode(raw):
    return raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")


def _name(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?", value):
        raise ValueError("Invalid Python package, group or extra name")
    return canonicalize_name(value)


def _array(values):
    if not isinstance(values, list):
        raise ValueError("Expected a list in Python inventory")
    return values


def _mapping(data):
    if not isinstance(data, dict):
        raise ValueError("Expected an object in Python inventory")
    return data


def _extras(values):
    return {_name(extra) for extra in _array(values)}


class _Inventory:
    def __init__(self, provider, environment, include_dev):
        self.provider = provider
        self.environment = environment
        self.include_dev = include_dev
        self.issues = {}
        self.components = {}
        self.scopes = defaultdict(set)
        self.extras = defaultdict(set)
        self.edges = defaultdict(set)
        self.root = None

    def issue(self, reason, **details):
        self.issues[(reason, *details.items())] = {"reason": reason, **details}

    def active(self, marker, extra=""):
        if marker is None:
            return True
        if not isinstance(marker, str):
            raise ValueError("Expected a Python environment marker string")
        return Marker(marker).evaluate({**self.environment, "extra": extra})

    def add(self, name, version, scope, *, slot="", extras=(), source="declared"):
        name = _name(name)
        if not isinstance(version, str):
            self.issue("missing_package_version", package=name)
            return None
        version = str(Version(version))
        ref = f"python:{name}@{version}{slot}"
        if ref not in self.components:
            purl = PackageURL(type="pypi", name=name, version=version).to_string()
            self.components[ref] = {
                "type": "library", "name": name, "version": version, "bom-ref": ref, "purl": purl,
                "properties": [{"name": "depreach:source-kind", "value": source}],
            }
        self.scopes[ref].add(scope)
        self.extras[ref].update(extras)
        return ref

    def export(self):
        names = set()
        for ref, component in self.components.items():
            name = component["name"]
            if name in names:
                self.issue("conflicting_package_instances", package=name)
            names.add(name)
            component["properties"].extend([
                {"name": "depreach:dependency-scope", "value": ",".join(sorted(self.scopes[ref]))},
                {"name": "depreach:requested-extras", "value": json.dumps(sorted(self.extras[ref]))},
            ])
        issues = list(self.issues.values())
        return {
            "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": self.root} if self.root else {},
            "components": list(self.components.values()),
            "dependencies": [{"ref": ref, "dependsOn": sorted(targets)}
                             for ref, targets in sorted(self.edges.items())],
            "depreach": {
                "provider": self.provider, "environment": self.environment, "include_dev": self.include_dev,
                "completeness": "partial" if issues else "complete",
                "reasons": sorted({issue["reason"] for issue in issues}), "issues": issues,
                "installed_tree_verified": False, "source_artifacts_verified": False,
            },
        }


def _requirements(inventory, text):
    inventory.issue("transitive_closure_not_established")
    # Read a standalone file only. Do not follow -r, -c, index or VCS options.
    line = 1
    for raw in re.split(r"(?<!\\)\n", text):
        first = line
        line += raw.count("\n") + 1
        raw = raw.replace("\\\n", " ")
        raw = re.sub(r"(^|\s+)#.*$", "", raw).strip()
        if not raw:
            continue
        if raw.startswith("-"):
            inventory.issue("unsupported_requirements_directive", line=first)
            continue
        try:
            req = Requirement(re.sub(r"\s+--hash(?:=|\s+)\S+", "", raw))
        except InvalidRequirement:
            inventory.issue("invalid_requirement", line=first)
            continue
        if req.marker and not inventory.active(str(req.marker)):
            continue
        pins = {s.version for s in req.specifier if s.operator == "==" and "*" not in s.version}
        if req.url or len(pins) != 1:
            inventory.issue("unresolved_requirement", package=req.name, line=first)
            continue
        version = pins.pop()
        if not req.specifier.contains(version, prereleases=True):
            inventory.issue("conflicting_requirement", package=req.name, line=first)
            continue
        inventory.add(req.name, version, "declared", extras=_extras(list(req.extras)))


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate key in Pipfile.lock")
    return result


def _pipenv_edges(inventory, lock, project):
    """Match only exact default pins in one explicit PyPI declaration."""
    import hashlib
    from scripts.python_pin_graph import _marker_extras

    data = tomllib.loads(_decode(project))
    meta = _mapping(lock["_meta"])
    declared = _mapping(data["packages"])
    packages = _mapping(lock["default"])
    sources = [{"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": True}]
    requires = {"python_version": inventory.environment["python_version"]}
    if (set(data) - {"source", "requires", "packages", "dev-packages"} or data.get("dev-packages", {}) != {}
            or set(lock) != {"_meta", "default", "develop"} or lock["develop"] != {}
            or set(meta) != {"hash", "pipfile-spec", "requires", "sources"}
            or type(meta["pipfile-spec"]) is not int or meta["pipfile-spec"] != 6
            or data["requires"] != requires or meta["requires"] != requires
            or data["source"] != sources or meta["sources"] != sources
            or data["source"][0]["verify_ssl"] is not True or meta["sources"][0]["verify_ssl"] is not True
            or not 0 < len(declared) <= 512 or len(packages) > 4096):
        return None
    # Only the supported spec-6 declaration fields enter this normalized digest.
    normalized = {"_meta": {"sources": sources, "requires": requires}, "default": declared, "develop": {}}
    raw = json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode()
    if meta["hash"] != {"sha256": hashlib.sha256(raw).hexdigest()}:
        return None
    env = {key: inventory.environment[key] for key in ("python_version", "python_full_version")}
    for name, row in packages.items():
        if (_name(name) != name or set(row) - {"version", "index", "markers", "hashes"}
                or row.get("index", "pypi") != "pypi"):
            return None
        if "markers" in row:
            _marker_extras(Marker(row["markers"]), env, root=True)
    edges = set()
    for name, spec in declared.items():
        row = packages[name]
        if (row.get("index") != "pypi" or not isinstance(spec, str) or spec != row["version"]
                or not re.fullmatch(r"==[0-9]{1,8}(?:\.[0-9]{1,8}){0,2}", spec)
                or not inventory.active(row.get("markers"))):
            return None
        ref = f"python:{name}@{spec[2:]}"
        if ref not in inventory.components or inventory.scopes[ref] != {"runtime"}:
            return None
        edges.add(ref)
    return edges


def _pipfile(inventory, lock, project):
    for group, packages in _mapping(lock).items():
        if group == "_meta" or (group != "default" and not inventory.include_dev):
            continue
        for name, row in _mapping(packages).items():
            if not inventory.active(_mapping(row).get("markers")):
                continue
            version = row.get("version")
            if not isinstance(version, str) or not version.startswith("==") or set(row) & {
                "git", "svn", "hg", "bzr", "path", "file", "editable"
            }:
                inventory.issue("unresolved_requirement", package=_name(name))
                continue
            scope = "runtime" if group == "default" else f"group:{_name(group)}"
            inventory.add(name, version[2:], scope, extras=_extras(row.get("extras", [])), source="index")

    edges = None
    if project is not None and not inventory.issues and isinstance(lock.get("_meta"), dict) and "hash" in lock["_meta"]:
        try:
            edges = _pipenv_edges(inventory, lock, project)
        except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
            pass
        if not edges:
            inventory.issue("pipenv_binding_unverified")
    if edges:
        inventory.root = {"type": "application", "name": "Pipfile", "bom-ref": "python:root"}
        inventory.edges["python:root"] = edges
    inventory.issue("transitive_closure_not_established" if edges else "dependency_edges_unavailable")


def _poetry_declaration(inventory, project):
    """Recognize only a single legacy Poetry declaration, never an inferred root."""
    try:
        data = tomllib.loads(_decode(project))
        poetry = _mapping(_mapping(data["tool"])["poetry"])
        _name(poetry["name"])
        dependencies = _mapping(poetry["dependencies"])
        if ("project" in data or "dependency-groups" in data or len(dependencies) > 512
                or len({_name(key) for key in dependencies}) != len(dependencies)):
            raise ValueError
        return poetry
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
        inventory.issue("poetry_declaration_ambiguous")
        return None


def _poetry_matches(constraint, version):
    """A small stable-release subset. Never approximate unions, extras or source tables."""
    number = r"(?:0|[1-9][0-9]{0,7})"
    release = rf"{number}(?:\.{number}){{0,2}}"
    if (not isinstance(constraint, str) or len(constraint) > 128 or not isinstance(version, str)
            or not re.fullmatch(release, version)):
        return False
    if constraint == "*":
        return True
    if re.fullmatch(rf"\^[1-9][0-9]{{0,7}}(?:\.{number}){{0,2}}", constraint):
        floor = Version(constraint[1:])
        return Version(version).major == floor.major and Version(version) >= floor
    if re.fullmatch(release, constraint):
        return Version(version) == Version(constraint)
    if not all(re.fullmatch(rf"(?:>=|<=|==|>|<){release}", part.strip()) for part in constraint.split(",")):
        return False
    return Version(version) in SpecifierSet(constraint)


def _poetry_roots(inventory, lock, poetry):
    """Resolve main declarations only. Group labels alone do not describe parentage."""
    from scripts.python_pin_graph import _marker_extras

    if not poetry or inventory.issues:
        return
    dependencies = poetry["dependencies"]
    python = inventory.environment["python_full_version"]
    if (any(not isinstance(spec, str) for spec in dependencies.values())
            or "source" in poetry or "extras" in poetry or "group" in poetry or "dev-dependencies" in poetry
            or len(lock["package"]) > 4096 or set(lock) - {"package", "metadata"}):
        inventory.issue("poetry_layout_unsupported")
        return
    if not _poetry_matches(dependencies.get("python"), python):
        inventory.issue("poetry_python_unverified")
        return
    if "metadata" in lock:
        # Legacy tool.poetry only. Do not extend this digest to mixed [project] declarations.
        import hashlib
        metadata = lock["metadata"]
        relevant = {key: poetry.get(key) for key in ("dependencies", "dev-dependencies", "source", "extras")}
        digest = hashlib.sha256(json.dumps(relevant, sort_keys=True).encode()).hexdigest()
        if (not isinstance(metadata, dict) or metadata.get("lock-version") != "2.1"
                or metadata.get("content-hash") != digest
                or not _poetry_matches(metadata.get("python-versions"), python)):
            inventory.issue("poetry_lock_unverified")
            return
    targets = defaultdict(list)
    env = {key: inventory.environment[key] for key in ("python_version", "python_full_version")}
    allowed = {"name", "version", "description", "optional", "python-versions", "groups", "markers",
               "files", "dependencies", "extras"}
    for row in lock["package"]:
        if (set(row) - allowed or row.get("optional", False) is not False or row.get("groups") != ["main"]
                or not _poetry_matches(row.get("python-versions", "*"), python)):
            inventory.issue("poetry_selection_unverified")
            return
        if "markers" in row:
            if not isinstance(row["markers"], str):
                inventory.issue("poetry_selection_unverified")
                return
            try:
                _marker_extras(Marker(row["markers"]), env, root=True)
            except (TypeError, ValueError):
                inventory.issue("poetry_selection_unverified")
                return
    for ref, component in inventory.components.items():
        targets[component["name"]].append(ref)
    root = _name(poetry["name"])
    edges = set()
    for key, spec in dependencies.items():
        if key == "python":
            continue
        name = _name(key)
        if name == root or len(targets[name]) != 1:
            inventory.issue("poetry_release_ambiguous", package=name)
            return
        ref, = targets[name]
        if not _poetry_matches(spec, inventory.components[ref]["version"]):
            inventory.issue("poetry_constraint_unverified", package=name)
            return
        edges.add(ref)
    if edges:
        inventory.root = {"type": "application", "name": root, "bom-ref": "python:root"}
        inventory.edges["python:root"] = edges


def _poetry(inventory, lock, project):
    for i, row in enumerate(_array(lock.get("package"))):
        name = _name(_mapping(row).get("name"))
        if row.get("source"):
            inventory.issue("unsupported_package_source", package=name)
            continue
        groups = row.get("groups", [row.get("category", "unknown")])
        markers = row.get("markers")
        for group in _array(groups):
            group = _name(group)
            if group == "unknown":
                inventory.issue("unknown_dependency_scope", package=name)
            elif group != "main" and not inventory.include_dev:
                continue
            if not inventory.active(markers.get(group) if isinstance(markers, dict) else markers):
                continue
            scope = "runtime" if group == "main" else f"group:{group}"
            if row.get("optional"):
                scope = f"optional:{scope}"
                inventory.issue("optional_dependencies_unverified", package=name)
            inventory.add(name, row.get("version"), scope, slot=f"#{i}", source="index")

    if project is not None:
        _poetry_roots(inventory, lock, _poetry_declaration(inventory, project))
    inventory.issue("transitive_closure_not_established" if inventory.root else "dependency_edges_unavailable")


def _groups(manifest):
    """Expand PEP 735 include-group references without expanding repeated subtrees."""
    groups = {_name(group): list(_array(items))
              for group, items in _mapping(manifest.get("dependency-groups", {})).items()}
    options = _mapping(_mapping(manifest.get("tool", {})).get("uv", {}))
    if "dev-dependencies" in options:
        groups.setdefault("dev", []).extend(_array(options["dev-dependencies"]))
    for group in groups:
        todo, seen, requirements = [group], set(), []
        while todo:
            current = todo.pop()
            if current in seen:
                continue
            seen.add(current)
            for entry in groups[current]:
                if isinstance(entry, str):
                    requirements.append(entry)
                else:
                    child = _name(_mapping(entry).get("include-group"))
                    if child not in groups or child == group:
                        raise ValueError("Missing or cyclic Python dependency group")
                    todo.append(child)
        yield group, requirements


def _declaration(raw):
    """Normalize pyproject requirements and uv's structured Requires-Dist records."""
    if isinstance(raw, str):
        req = Requirement(raw)
        return {"name": req.name, "specifier": str(req.specifier), "extras": list(req.extras),
                "marker": str(req.marker) if req.marker else None, "url": req.url}
    return _mapping(raw)


def _uv_source(row):
    source = _mapping(row.get("source", {}))
    if source in ({"editable": "."}, {"virtual": "."}, {"directory": "."}):
        return "root"
    if set(source) == {"registry"} and isinstance(source["registry"], str) and source["registry"]:
        return "registry"
    return "unknown" if not source else "unsupported"


class _UvGraph:
    def __init__(self, inventory, lock, manifest):
        self.inventory = inventory
        self.manifest = manifest
        self.rows = _array(lock.get("package"))
        self.by_name = defaultdict(list)
        self.pending = deque()
        self.seen = set()
        self.root = None
        if type(lock.get("version")) is not int or lock["version"] != 1:
            raise ValueError("Expected uv.lock version 1")
        self.check_python(lock)
        for field in ("supported-markers", "resolution-markers"):
            markers = _array(lock.get(field, []))
            if markers and not any(inventory.active(marker) for marker in markers):
                inventory.issue("unsupported_target_environment")
        for i, row in enumerate(self.rows):
            name = _name(_mapping(row).get("name"))
            markers = _array(row.get("resolution-markers", []))
            if markers and not any(inventory.active(marker) for marker in markers):
                continue
            if _uv_source(row) == "root":
                if self.root is not None:
                    raise ValueError("Ambiguous uv.lock project root")
                self.root = i
            else:
                self.by_name[name].append(i)
        if lock.get("conflicts") or _mapping(lock.get("manifest", {})).get("members"):
            inventory.issue("unsupported_workspace_or_conflicts")

    def check_python(self, record):
        if "requires-python" in record:
            version = self.inventory.environment["python_full_version"]
            if not SpecifierSet(record["requires-python"]).contains(version, prereleases=True):
                self.inventory.issue("incompatible_target_python")

    def add(self, i, scope, extras=()):
        row = self.rows[i]
        source = _uv_source(row)
        name = _name(row["name"])
        if source == "registry" and row["source"]["registry"].rstrip("/") != "https://pypi.org/simple":
            self.inventory.issue("unverified_registry", package=name)
        if source != "registry":
            self.inventory.issue("unsupported_package_source", package=name)
            if source != "unknown":
                return None
        return self.inventory.add(name, row.get("version"), scope, slot=f"#{i}", extras=extras, source=source)

    def visit(self, parent, scope, name, edge, declarations):
        inventory = self.inventory
        choices = self.by_name.get(name, [])
        candidates = [i for i in choices if all(
            field not in edge or edge[field] == self.rows[i].get(field) for field in ("version", "source")
        )]
        # Never choose arbitrarily between two active lock rows, or relabel
        # an incompatible version as if it satisfied Requires-Dist.
        if len(candidates) != 1:
            inventory.issue("ambiguous_dependency" if candidates else "missing_dependency",
                            parent=parent, package=name)
            for i in candidates:
                self.add(i, "unresolved")
            return
        i = candidates[0]
        row = self.rows[i]
        extras = _extras(edge.get("extra", []))
        for declaration in declarations:
            specifier = SpecifierSet(declaration.get("specifier", ""))
            if declaration.get("url") or (row.get("version") and not specifier.contains(
                    row["version"], prereleases=True)):
                inventory.issue("dependency_version_conflict", parent=parent, package=name)
                self.add(i, "unresolved")
                return
            extras.update(_extras(declaration.get("extras", [])))
        ref = self.add(i, scope, extras)
        if ref:
            inventory.edges[parent].add(ref)
            self.pending.append((i, ref, scope, ""))
            for extra in sorted(extras):
                self.pending.append((i, ref, scope, extra))

    def connect(self, parent, scope, edges, declarations=None, extra="", *, metadata=None):
        """Cross-check selected edges where the original declarations are known."""
        required = defaultdict(list)
        for records in (declarations, metadata):
            if records is None:
                continue
            for raw in _array(records):
                declaration = _declaration(raw)
                marker = declaration.get("marker")
                if extra and self.inventory.active(marker):
                    continue  # Base dependencies were already checked.
                if self.inventory.active(marker, extra):
                    name = _name(declaration.get("name"))
                    if records is metadata and declarations is not None and name not in required:
                        self.inventory.issue("undeclared_dependency", parent=parent, package=name)
                        continue
                    required[name].append(declaration)
        matched = set()
        self.inventory.edges.setdefault(parent, set())
        for edge in _array(edges):
            if not self.inventory.active(_mapping(edge).get("marker"), extra):
                continue
            name = _name(edge.get("name"))
            if declarations is not None and name not in required:
                self.inventory.issue("undeclared_dependency", parent=parent, package=name)
                continue
            matched.add(name)
            self.visit(parent, scope, name, edge, required.get(name, ()))
        for name in sorted(required.keys() - matched):
            self.inventory.issue("missing_dependency", parent=parent, package=name)

    def walk(self):
        inventory = self.inventory
        if self.root is None:
            inventory.issue("missing_project_root")
            for indices in self.by_name.values():
                for i in indices:
                    self.add(i, "unknown")
            return
        root = self.rows[self.root]
        name = _name(root["name"])
        inventory.root = {"type": "application", "name": name, "bom-ref": "python:root"}
        if root.get("version") is not None:
            inventory.root["version"] = str(Version(root["version"]))
        project = _mapping(self.manifest.get("project", {}))
        self.check_python(project)
        if not project.get("name"):
            inventory.issue("missing_project_manifest")
        elif _name(project["name"]) != name or ("version" in project and project["version"] != root.get("version")):
            inventory.issue("project_identity_mismatch")
        dynamic = "dependencies" in _array(project.get("dynamic", []))
        if dynamic:
            inventory.issue("dynamic_project_dependencies")
        declared = project.get("dependencies", [] if project and not dynamic else None)
        metadata = _mapping(root.get("metadata", {}))
        self.connect("python:root", "runtime", root.get("dependencies", []), declared,
                     metadata=metadata.get("requires-dist"))
        if inventory.include_dev:
            groups = dict(_groups(self.manifest))
            locked = _mapping(root.get("dev-dependencies", {}))
            for group in sorted(groups.keys() | locked.keys()):
                self.connect("python:root", f"group:{_name(group)}", locked.get(group, []),
                             groups.get(group, [] if project else None))
        while self.pending:
            i, ref, scope, extra = self.pending.popleft()
            if (i, scope, extra) in self.seen:
                continue
            self.seen.add((i, scope, extra))
            row = self.rows[i]
            metadata = _mapping(row.get("metadata", {}))
            if extra:
                optional = _mapping(row.get("optional-dependencies", {}))
                if extra not in optional:
                    inventory.issue("unverified_extra", parent=ref, extra=extra)
                    continue
                self.connect(ref, scope, optional[extra], extra=extra, metadata=metadata.get("requires-dist"))
            else:
                self.connect(ref, scope, row.get("dependencies", []), metadata.get("requires-dist"))


def read_python_lock(path: Path, *, environment=None, include_dev=True):
    """Return a CycloneDX 1.5 dictionary plus a separate depreach inventory record."""
    return read_python_capture(path, environment=environment, include_dev=include_dev)[0]


def _companion(inventory, path, provider):
    """Preserve the flat lock when its adjacent declaration cannot be captured safely."""
    try:
        return _read(path, limit=1024 * 1024)
    except FileNotFoundError:
        inventory.issue(provider + "_manifest_missing")
    except (OSError, ValueError):
        inventory.issue(provider + "_manifest_unavailable")
    return None


def read_python_capture(path: Path, *, environment=None, include_dev=True):
    """Keep the original inventory bytes for provenance checks. Never export them in the SBOM."""
    path = Path(path).absolute()
    if environment is not None and not isinstance(environment, dict):
        raise ValueError("Expected a mapping of Python target environment overrides")
    if not isinstance(include_dev, bool):
        raise ValueError("include_dev must be boolean")
    env = target_environment(environment)
    is_requirements = bool(re.fullmatch(r"requirements(?:-.+)?\.txt", path.name))
    if not is_requirements and path.name not in {"uv.lock", "poetry.lock", "Pipfile.lock"}:
        raise ValueError("Unsupported Python lockfile")
    inventory = _Inventory("pinned_requirements" if is_requirements else path.name, env, include_dev)
    try:
        raw, project = _read(path), None
        text = _decode(raw)
        if is_requirements:
            _requirements(inventory, text)
        elif path.name == "Pipfile.lock":
            project = _companion(inventory, path.with_name("Pipfile"), "pipenv")
            _pipfile(inventory, json.loads(text, object_pairs_hook=_unique_object), project)
        elif path.name == "poetry.lock":
            project = _companion(inventory, path.with_name("pyproject.toml"), "poetry")
            _poetry(inventory, tomllib.loads(text), project)
        else:
            try:
                project = _read(path.with_name("pyproject.toml"))
                manifest = tomllib.loads(_decode(project))
            except FileNotFoundError:
                manifest = {}
            _UvGraph(inventory, tomllib.loads(text), manifest).walk()
    except (ValueError, TypeError, KeyError, RecursionError, UndefinedComparison, UndefinedEnvironmentName):
        # Parser errors can contain arbitrary input including authenticated URLs.
        raise ValueError("Invalid or unsupported Python inventory data") from None
    return inventory.export(), raw, project
