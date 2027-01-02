"""Local application call candidates for the SCA brief. No execution or network."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

from scripts import auto_links, discovery
from scripts.ci_data import _unique
from scripts.npm_inventory import input_digest


_JS = {".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx"}
_PY = {".py"}
_MAX_PROJECTS = 12
# Capture and both brief readers share the trusted process profile.
_PROFILE = os.environ.get("DEPREACH_CALLS_PROFILE")
if _PROFILE not in (None, "expanded"):
    raise ValueError("Invalid DEPREACH_CALLS_PROFILE")
_MAX_FILES = 512 if _PROFILE == "expanded" else 128
_MAX_TOTAL = 2 * 1024 * 1024
_MAX_SOURCE = 256 * 1024
_MAX_ENTRIES = 6000
_MAX_MATCHES = 2000
_MAX_ALIASES = 256


class _Gap(Exception):
    """Only predefined diagnostic codes may be returned to the brief."""


def _read(path, limit):
    discovery.check_path(path)
    before = path.lstat()
    if before.st_nlink != 1 or not stat.S_ISREG(before.st_mode):
        raise _Gap("unsafe_file")
    if before.st_size > limit:
        raise _Gap("file_limit")
    raw = discovery.declaration_bytes(path, limit)
    after = path.lstat()
    if (not os.path.samestat(before, after) or after.st_nlink != 1 or len(raw) != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns):
        raise _Gap("inputs_changed")
    return raw


def _check_python_boundary(workspace, folder):
    """Allow independent sibling projects without inheriting a parent Python project."""
    parts = folder.relative_to(workspace).parts
    if len(parts) > 24:
        raise _Gap("path_limit")
    remaining = _MAX_ENTRIES
    parent = workspace
    for part in parts:
        discovery.check_path(parent)
        with os.scandir(parent) as entries:
            for entry in entries:
                remaining -= 1
                if remaining < 0:
                    raise _Gap("directory_limit")
                name = entry.name.casefold().rstrip(". ")
                if (name in {"pyproject.toml", "uv.toml", "requirements.in", "setup.py", "setup.cfg",
                             "pipfile", "pipfile.lock", "pip-inspect.json"} or discovery._reader(name) == "python"):
                    raise _Gap("workspace_resolution")
        parent = parent / part


def _verify(path, project, summary, workspace):
    if path.name in auto_links._PYTHON_LOCKS:
        _check_python_boundary(workspace, path.parent)
        if not project.get("manifest_sha256"):
            raise _Gap("selection_ambiguous")
        lock = _read(path, 2 * 1024 * 1024)
        companion = "Pipfile" if path.name == "Pipfile.lock" else "pyproject.toml"
        manifest = _read(path.with_name(companion), 1024 * 1024)
        if (sha256(lock).hexdigest() != project["input_sha256"]
                or sha256(manifest).hexdigest() != project["manifest_sha256"]):
            raise _Gap("inputs_changed")
        return lock, manifest, summary["python_version"], summary["include_dev"]
    if path.name in ("pnpm-lock.yaml", "yarn.lock"):
        from scripts.pnpm_ci import supported_layout
        from scripts.yarn_lock import input_digest as yarn_digest

        if project.get("workspace_files"):
            raise _Gap("workspace_resolution")
        if not project.get("manifest_sha256"):
            raise _Gap("selection_ambiguous")
        yarn = path.name == "yarn.lock"
        if not yarn and not supported_layout(path):
            raise _Gap("workspace_resolution")
        lock = _read(path, 2 * 1024 * 1024)
        package = _read(path.with_name("package.json"), 1024 * 1024)
        manifest_digest, lock_digest = sha256(package).hexdigest(), sha256(lock).hexdigest()
        expected = yarn_digest(lock_digest, manifest_digest) if yarn else lock_digest
        if manifest_digest != project["manifest_sha256"] or expected != project["input_sha256"]:
            raise _Gap("inputs_changed")
        if "workspaces" in json.loads(package, object_pairs_hook=_unique):
            raise _Gap("workspace_resolution")
        # Only include_dev affects selection in the supported, unconditional profile.
        selection = tuple(summary[k] for k in ("include_dev", "target_os", "target_cpu", "node_version", "libc"))
        return package, lock, selection
    data = _read(path, 32 * 1024 * 1024)
    if path.name in discovery.NPM:
        package = _read(path.with_name("package.json"), 1024 * 1024)
        if "workspaces" in json.loads(package, object_pairs_hook=_unique):
            raise _Gap("workspace_resolution")
        digest = input_digest(package, data, {
            "omit_dev": not summary["include_dev"], "omit_optional": False,
            "target_os": summary["target_os"], "target_cpu": summary["target_cpu"],
        })
    else:
        digest = sha256(data).hexdigest()
        if path.name == "requirements.txt":
            try:
                companion = sha256(_read(path.with_name("requirements.in"), 1024 * 1024)).hexdigest()
            except FileNotFoundError:
                companion = None
            if companion != project["manifest_sha256"]:
                raise _Gap("inputs_changed")
    if digest != project["input_sha256"]:
        raise _Gap("inputs_changed")


def _capture(root, extensions, *, yarn=False, python_lock=None):
    pending = [root]
    visited = size = 0
    files = {}
    configs = {}
    gaps = set()
    shadows = set()
    while pending:
        folder = pending.pop()
        discovery.check_path(folder)
        entries = []
        with os.scandir(folder) as listing:
            for entry in listing:
                visited += 1
                if visited > _MAX_ENTRIES:
                    raise _Gap("directory_limit")
                entries.append(entry)
        if yarn:
            for entry in entries:
                name = entry.name.casefold().rstrip(". ")
                if (name.startswith((".yarn", ".pnp.")) or name in {
                        ".npmrc", "yarn.config.cjs", "pnpm-lock.yaml", "pnpm-workspace.yaml",
                        "package-lock.json", "npm-shrinkwrap.json", "bun.lock", "bun.lockb"}
                        or (name in {"yarn.lock", "package.json"} and (folder != root or name != entry.name))):
                    raise _Gap("workspace_resolution")
        if folder == root and extensions == _PY and sum(discovery._reader(e.name) == "python" for e in entries) > 1:
            raise _Gap("ambiguous_python_inputs")
        if folder == root and python_lock:
            companion = "Pipfile" if python_lock == "Pipfile.lock" else "pyproject.toml"
            for entry in entries:
                if entry.name in (python_lock, companion):
                    continue
                name = entry.name.casefold().rstrip(". ")
                if (name in {"pyproject.toml", "uv.toml", "poetry.toml", "pipfile", "pipfile.lock",
                             "setup.py", "setup.cfg", "requirements.in", "pip-inspect.json"}
                        or discovery._reader(name) == "python"):
                    raise _Gap("workspace_resolution")
        if folder != root and any(
                (e.name == "package.json" or e.name in discovery.NPM if extensions == _JS else
                 e.name == "pyproject.toml" or discovery._reader(e.name) == "python") for e in entries):
            gaps.add("nested_project_skipped")
            continue
        for entry in entries:
            path = folder / entry.name
            info = entry.stat(follow_symlinks=False)
            # A local directory can shadow a package even when the directory
            # is excluded or its sources belong to a nested project.
            if extensions == _PY:
                if stat.S_ISDIR(info.st_mode):
                    shadows.add(entry.name.casefold())
                elif path.suffix.casefold() in {".so", ".pyd", ".pyc", ".py", ".pyi"}:
                    shadows.add(entry.name.partition(".")[0].casefold())
            if entry.name in discovery.EXCLUDED:
                continue
            config = extensions == _JS and entry.name in ("tsconfig.json", "jsconfig.json")
            if config:
                gaps.add("custom_resolution_unchecked")
            if discovery.redirected(info):
                raise _Gap("linked_entry")
            relative = path.relative_to(root)
            if len(relative.parts) > 24 or len(str(relative)) > 512 or not str(relative).isprintable():
                raise _Gap("path_limit")
            if stat.S_ISDIR(info.st_mode) and not config:
                pending.append(path)
            elif config or path.suffix in extensions:
                if len(files) + len(configs) >= _MAX_FILES or size + info.st_size > _MAX_TOTAL:
                    raise _Gap("source_limit")
                raw = _read(path, min(_MAX_SOURCE, _MAX_TOTAL - size))
                size += len(raw)
                captured = configs if config else files
                captured[relative.as_posix()] = raw
    return files, sorted(gaps), sorted(shadows), configs


def _path_aliases(raw):
    """Read only literal paths keys. Never open a target or inherited configuration."""
    try:
        config = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique)
        if not isinstance(config, dict) or "extends" in config:
            return None
        options = config.get("compilerOptions", {})
        if not isinstance(options, dict):
            return None
        paths = options.get("paths", {})
        if not isinstance(paths, dict) or len(paths) > _MAX_ALIASES:
            return None
        for key, targets in paths.items():
            if (not key or len(key) > 256 or key.count("*") > 1 or not isinstance(targets, list)
                    or not targets or not all(isinstance(t, str) and t for t in targets)):
                return None
        return tuple(key.partition("*") for key in paths)
    except (ValueError, RecursionError):
        return None


def _matches_alias(call, aliases):
    # auto_node joins the import and up to 16 properties with dots. For a
    # dotted subpath, abstain if any possible import boundary matches.
    package, symbol = call["package"], call["symbol"]
    names = [package]
    if symbol.startswith(package + "/"):
        names = [symbol]
        for _ in range(16):
            base, dot, member = names[-1].rpartition(".")
            if not dot or not member.replace("$", "_").isidentifier():
                break
            names.append(base)
    for prefix, star, suffix in aliases:
        for name in names:
            if not star and name == prefix:
                return True
            if (star and len(name) >= len(prefix) + len(suffix)
                    and name.startswith(prefix) and name.endswith(suffix)):
                return True
    return False


def _filter_aliases(calls, configs, issues):
    scopes = []
    for path, raw in sorted(configs.items()):
        aliases = _path_aliases(raw)
        if aliases is None:
            issues.append("node_config_unresolved")
        scopes.append((path[:path.rfind("/") + 1], aliases))
    kept = []
    for call in calls:
        rules = []
        for prefix, aliases in scopes:
            if call["file"].startswith(prefix):
                if aliases is None or len(rules) + len(aliases) > _MAX_ALIASES:
                    issues.append("node_config_unresolved")
                    break
                rules.extend(aliases)
        else:
            if _matches_alias(call, rules):
                issues.append("node_path_alias")
            else:
                kept.append(call)
    return kept


def _go_files(root):
    """Only a standalone listing and one unambiguous entry source are supported."""
    discovery.check_path(root)
    with os.scandir(root) as listing:
        for i, entry in enumerate(listing):
            if i >= _MAX_ENTRIES:
                raise _Gap("directory_limit")
            name = entry.name.casefold().rstrip(". ")
            if entry.name in ("main.go", "go-deps.json"):
                continue
            if (name.endswith((".go", ".mod", ".sum", ".work", ".s", ".syso", ".c", ".h"))
                    or name in {"go-deps.json", "vendor"}):
                raise _Gap("selection_ambiguous")
    if not discovery._entry_present(root / "main.go"):
        raise _Gap("unsupported_manifest")
    return _read(root / "go-deps.json", _MAX_TOTAL), _read(root / "main.go", _MAX_SOURCE)


class _GoEntry:
    """Project an existing reviewed direct witness onto the exact selected application file."""

    def __init__(self, path, project):
        from scripts import go_capture

        stats = project["go_calls"]
        self.entry = stats["entry"]
        # A separate unreviewed advisory can make the aggregate incomplete.
        # Dispatch gaps, however, apply to the entire captured walk.
        if (stats["reasons"] or project["completeness"] != "complete" or project["inventory_reasons"]
                or project["go_imports"]["local_packages"] != 1):
            raise _Gap("unsupported_manifest")
        raw, source = _go_files(path.parent)
        if sha256(raw).hexdigest() != project["input_sha256"]:
            raise _Gap("inputs_changed")
        graph, files = go_capture._packages(raw.decode("utf-8"), self.entry)
        if (graph["local"] != {self.entry} or len(graph["packages"]) != project["go_imports"]["external_packages"]
                or sorted(set(graph["packages"].values())) != project["packages"]
                or {f for p, f in files if p == self.entry} != {"main.go"}):
            raise _Gap("selection_ambiguous")
        self.direct = {package: graph["packages"][package] for package in graph["imports"][self.entry]
                       if package in graph["packages"]}
        if not self.direct or b"//line " in source or b"/*line " in source:
            raise _Gap("selection_ambiguous")
        self.digest = sha256(source).hexdigest()
        self.lines = source.decode("utf-8").split("\n")
        if _go_files(path.parent) != (raw, source):
            raise _Gap("inputs_changed")
        snapshot = [project["input_sha256"], stats["calls_sha256"], stats["review_sha256"], self.digest]
        self.details = dict(files=1, snapshot_sha256=sha256(json.dumps(snapshot).encode()).hexdigest(), gaps=[])

    def match(self, row, ref):
        proof = row["go_call_evidence"]
        if proof["status"] != "reachable" or proof["reasons"] or len(proof["witnesses"]) != 1:
            return "unknown", []
        witness, = proof["witnesses"]
        if witness["component_ref"] != ref or len(witness["steps"]) != 2:
            return "unknown", []
        caller, target = witness["steps"]
        line = caller["call_line"]
        package = target["package"]
        if ref != "go-import:" + package or self.direct.get(package) != row["purl"]:
            return "unknown", []
        if (caller["package"] != self.entry or caller["symbol"] != "main"
                or caller["sha256"] != self.digest or not 1 <= line <= len(self.lines) or not self.lines[line - 1].strip()):
            if "inputs_changed" not in self.details["gaps"]:
                self.details["gaps"].append("inputs_changed")
            return "unknown", []
        return "package_call", [dict(package=package, symbol=package + "." + target["symbol"],
                                     file="main.go", line=line, source_sha256=self.digest)]


def _analyze(workspace, project, summary, bom):
    manifest = project["manifest"]
    parts = manifest.split("/")
    if (any(p in ("", ".", "..") or ":" in p or "\\" in p for p in parts)
            or not workspace.is_absolute() or ".." in workspace.parts or str(workspace).startswith(("//", "\\\\"))):
        raise _Gap("unsafe_path")
    path = workspace.joinpath(*parts)
    if manifest == "go-deps.json" and project["provider"] == "go-list" and "go_calls" in project:
        entry = _GoEntry(path, project)
        return entry, [], entry.details
    pnpm = path.name == "pnpm-lock.yaml" and project["provider"] == "pnpm"
    yarn = path.name == "yarn.lock" and project["provider"] == "yarn"
    python_lock = path.name in auto_links._PYTHON_LOCKS and project["provider"] == path.name
    if (path.name == "Pipfile.lock" and "dependency_edges_unavailable" in project["inventory_reasons"]
            and "pipenv_binding_unverified" not in project["inventory_reasons"]):
        raise _Gap("unsupported_manifest")
    if (path.name == "poetry.lock" and not project.get("manifest_sha256")
            and "poetry_manifest_missing" not in project["inventory_reasons"]):
        raise _Gap("unsupported_manifest")
    if (pnpm or yarn) and path.parent != workspace:
        raise _Gap("workspace_resolution")
    if pnpm or yarn or (path.name in discovery.NPM and project["provider"] == "npm"):
        from scripts.auto_node import analyze
        extensions = _JS
    elif python_lock or (auto_links._PINS.fullmatch(path.name) and project["provider"] == "pinned_requirements"):
        from scripts.auto_python import analyze
        extensions = _PY
    else:
        raise _Gap("unsupported_manifest")
    original = _verify(path, project, summary, workspace)
    if python_lock:
        lock, manifest_bytes, python, include_dev = original
        index = auto_links.prepare_python_lock(bom, project, lock=lock, manifest=manifest_bytes,
                                               python=python, include_dev=include_dev)
        if index == "unknown":
            raise _Gap("selection_ambiguous")
    elif pnpm or yarn:
        package, lock, selection = original
        if yarn:
            index = auto_links.prepare_yarn(bom, project, path=path, package=package, lock=lock, include_dev=selection[0])
            if index == "unsupported":
                raise _Gap("unsupported_manifest")
        else:
            index = auto_links.prepare_pnpm(bom, project, package=package, lock=lock, include_dev=selection[0])
        if index == "unknown":
            raise _Gap("selection_ambiguous")
    else:
        index = auto_links.prepare(bom, project)
    options = {"yarn": yarn, "python_lock": path.name if python_lock else None}
    files, gaps, shadows, configs = _capture(path.parent, extensions, **options)
    if not files:
        raise _Gap("no_application_sources")
    calls, issues = analyze(files)
    if _capture(path.parent, extensions, **options) != (files, gaps, shadows, configs):
        raise _Gap("inputs_changed")
    if _verify(path, project, summary, workspace) != original:
        raise _Gap("inputs_changed")
    if configs:
        calls = _filter_aliases(calls, configs, issues)
    blocked = set(shadows)
    if any(c["package"].casefold() in blocked for c in calls):
        issues.append("python_local_module")
        calls = [c for c in calls if c["package"].casefold() not in blocked]
    hashes = {name: sha256(raw).hexdigest() for name, raw in (files | configs).items()}
    inputs = [hashes, shadows]
    if path.name in ("poetry.lock", "Pipfile.lock"):
        inputs.extend([project["input_sha256"], project["manifest_sha256"], python, include_dev])
    fingerprint = sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()
    sites = [dict(call, source_sha256=hashes[call["file"]]) for call in calls]
    return index, sites, {"files": len(files), "snapshot_sha256": fingerprint, "gaps": sorted(set(gaps + issues))}


class Analysis:
    """Per-run budgets. An inconclusive checkout cannot invalidate the inventory."""

    def __init__(self, workspace, revision):
        self.workspace = Path(workspace)
        self.revision = revision if re.fullmatch("[0-9a-f]{40}", revision) and revision != "0" * 40 else None
        self.projects = []
        self.remaining = _MAX_MATCHES

    def start(self, number, project, bom, summary):
        self.calls = []
        self.index = None
        record = {"project_index": number, "manifest": project["manifest"],
                  "input_sha256": project["input_sha256"], "files": 0}
        self.projects.append(record)
        try:
            if self.revision is None:
                raise _Gap("revision_unavailable")
            if len(self.projects) > _MAX_PROJECTS:
                raise _Gap("project_limit")
            self.index, calls, details = _analyze(self.workspace, project, summary, bom)
            if self.index == "unknown":
                details["gaps"].append("selection_ambiguous")
            self.calls = calls
            record.update(details)
        except _Gap as gap:
            record["gaps"] = [str(gap)]
        except (ValueError, KeyError, TypeError, RecursionError, OverflowError, ImportError, OSError):
            record["gaps"] = ["source_unavailable"]

    def match(self, row, ref):
        if self.index is None:
            kind = "unsupported" if self.projects[-1]["gaps"] == ["unsupported_manifest"] else "unknown"
            return {"kind": kind, "sites": []}
        if self.remaining:
            self.remaining -= 1
            if isinstance(self.index, _GoEntry):
                kind, sites = self.index.match(row, ref)
            else:
                kind, sites = auto_links.link(row, ref, self.index, self.calls)
            return {"kind": kind, "sites": sites}
        gaps = self.projects[-1]["gaps"]
        if "match_limit" not in gaps:
            gaps.append("match_limit")
        return {"kind": "unknown", "sites": []}
