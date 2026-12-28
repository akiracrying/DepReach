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
_MAX_FILES = 128
_MAX_TOTAL = 2 * 1024 * 1024
_MAX_SOURCE = 256 * 1024
_MAX_ENTRIES = 6000
_MAX_MATCHES = 2000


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


def _verify(path, project, summary):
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


def _capture(root, extensions):
    pending = [root]
    visited = size = 0
    files = {}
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
        if folder == root and extensions == _PY and sum(discovery._reader(e.name) == "python" for e in entries) > 1:
            raise _Gap("ambiguous_python_inputs")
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
            if extensions == _JS and entry.name in ("tsconfig.json", "jsconfig.json"):
                gaps.add("custom_resolution_unchecked")
            if discovery.redirected(info):
                raise _Gap("linked_entry")
            relative = path.relative_to(root)
            if len(relative.parts) > 24 or len(str(relative)) > 512 or not str(relative).isprintable():
                raise _Gap("path_limit")
            if stat.S_ISDIR(info.st_mode):
                pending.append(path)
            elif path.suffix in extensions:
                if len(files) >= _MAX_FILES or size + info.st_size > _MAX_TOTAL:
                    raise _Gap("source_limit")
                raw = _read(path, min(_MAX_SOURCE, _MAX_TOTAL - size))
                size += len(raw)
                files[relative.as_posix()] = raw
    return files, sorted(gaps), sorted(shadows)


def _analyze(workspace, project, summary):
    manifest = project["manifest"]
    parts = manifest.split("/")
    if (any(p in ("", ".", "..") or ":" in p or "\\" in p for p in parts)
            or not workspace.is_absolute() or ".." in workspace.parts or str(workspace).startswith(("//", "\\\\"))):
        raise _Gap("unsafe_path")
    path = workspace.joinpath(*parts)
    if path.name in discovery.NPM and project["provider"] == "npm":
        from scripts.auto_node import analyze
        extensions = _JS
    elif re.fullmatch(r"requirements(?:-.+)?\.txt", path.name) and project["provider"] == "pinned_requirements":
        from scripts.auto_python import analyze
        extensions = _PY
    else:
        raise _Gap("unsupported_manifest")
    _verify(path, project, summary)
    files, gaps, shadows = _capture(path.parent, extensions)
    if not files:
        raise _Gap("no_application_sources")
    calls, issues = analyze(files)
    if _capture(path.parent, extensions) != (files, gaps, shadows):
        raise _Gap("inputs_changed")
    _verify(path, project, summary)
    blocked = set(shadows)
    if any(c["package"].casefold() in blocked for c in calls):
        issues.append("python_local_module")
        calls = [c for c in calls if c["package"].casefold() not in blocked]
    hashes = {name: sha256(raw).hexdigest() for name, raw in files.items()}
    fingerprint = sha256(json.dumps([hashes, shadows], sort_keys=True).encode()).hexdigest()
    sites = [dict(call, source_sha256=hashes[call["file"]]) for call in calls]
    return sites, {"files": len(files), "snapshot_sha256": fingerprint, "gaps": sorted(set(gaps + issues))}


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
            calls, details = _analyze(self.workspace, project, summary)
            self.index = auto_links.prepare(bom, project)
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
            kind, sites = auto_links.link(row, ref, self.index, self.calls)
            return {"kind": kind, "sites": sites}
        gaps = self.projects[-1]["gaps"]
        if "match_limit" not in gaps:
            gaps.append("match_limit")
        return {"kind": "unknown", "sites": []}
