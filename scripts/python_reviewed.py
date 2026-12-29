"""Reviewed Python targets for exact pins and trusted, offline wheel snapshots."""
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import keyword
import os
from pathlib import Path
import re
import stat

from packaging.utils import canonicalize_name, parse_wheel_filename
from packageurl import PackageURL

from scripts.discovery import check_path, redirected
from scripts.review_catalog import _ID, _SHA, _exact, _reference, _text, read_catalog
from scripts.python_graph import EXCLUDED, TEST_DIRS, SourceSnapshot

MAX_CATALOG = 1024 * 1024
MAX_SOURCES = 16 * 1024 * 1024
MAX_FILES = 1024
MAX_FILE = 2 * 1024 * 1024
MAX_ENTRIES = 32
MAX_WHEELS = 64
MAX_TARGETS = 512
MAX_PROJECTS = 16


@dataclass(frozen=True)
class Catalog:
    sha256: str
    wheels: dict[str, tuple[str, str]]
    targets: tuple[dict, ...]


def _identifier(name):
    return name.isascii() and name.isidentifier() and not keyword.iskeyword(name)


def _symbol(name):
    return (_text(name, 256) and 2 <= len(name.split(".")) <= 32
            and all(_identifier(part) for part in name.split(".")))


def validate_entries(names):
    if not 1 <= len(names) <= MAX_ENTRIES or not all(_symbol(name) for name in names):
        raise ValueError("Expected 1 to 32 qualified Python entrypoints such as app.main")
    return sorted(set(names))


def _artifact(row):
    if (not _exact(row, {"purl", "filename", "sha256"}) or not _text(row["sha256"], 64, _SHA)
            or not _text(row["filename"], 240, re.compile(r"[A-Za-z0-9._+-]+\.whl"))):
        raise ValueError("Invalid reviewed wheel record")
    name, version, _, tags = parse_wheel_filename(row["filename"])
    purl = PackageURL(type="pypi", name=canonicalize_name(name, validate=True), version=str(version)).to_string()
    if (row["purl"] != purl or not row["filename"].endswith(("-py3-none-any.whl", "-py2.py3-none-any.whl"))
            or any(t.abi != "none" or t.platform != "any" for t in tags)):
        raise ValueError("Inconsistent reviewed wheel identity")
    return purl, (row["filename"], row["sha256"])


def _coordinates(row):
    return row["purl"], row["relative_file"], row["qualified_name"], row["line"]


def load_catalog(path: Path):
    doc, raw = read_catalog(path, max_bytes=MAX_CATALOG)
    if (not _exact(doc, {"schema", "wheels", "targets"}) or type(doc["schema"]) is not int or doc["schema"] != 1
            or not isinstance(doc["wheels"], list) or not 1 <= len(doc["wheels"]) <= MAX_WHEELS
            or not isinstance(doc["targets"], list) or not 1 <= len(doc["targets"]) <= MAX_TARGETS):
        raise ValueError("Invalid Python review catalog")
    wheels = dict(_artifact(record) for record in doc["wheels"])
    if len(wheels) != len(doc["wheels"]):
        raise ValueError("Duplicate reviewed wheel")
    seen, modules, symbols = set(), {}, {}
    for row in doc["targets"]:
        if (not _exact(row, {"advisory", "purl", "relative_file", "qualified_name", "line",
                             "module_source_sha256", "reference"})
                or not _text(row["advisory"], 192, _ID) or not _reference(row["reference"])
                or not _text(row["purl"], 512) or row["purl"] not in wheels
                or not _text(row["relative_file"], 512) or not row["relative_file"].endswith(".py")
                or not all(_identifier(part) for part in row["relative_file"][:-3].split("/"))
                or not _symbol(row["qualified_name"]) or type(row["line"]) is not int
                or not 1 <= row["line"] <= MAX_FILE or not _text(row["module_source_sha256"], 64, _SHA)):
            raise ValueError("Invalid reviewed Python target")
        key = row["advisory"], _coordinates(row)
        module = row["purl"], row["relative_file"]
        if (key in seen or modules.setdefault(module, row["module_source_sha256"]) != row["module_source_sha256"]
                or symbols.setdefault((module, row["qualified_name"]), row["line"]) != row["line"]):
            raise ValueError("Duplicate or conflicting target")
        seen.add(key)
    return Catalog(hashlib.sha256(raw).hexdigest(), wheels, tuple(doc["targets"]))


def _capture(root, exclude):
    """Capture first-party Python bytes once. No user-specified file or import is followed."""
    root = root.absolute()
    check_path(root)
    pending = [root]
    files, total, visited = [], 0, 0
    while pending:
        directory = pending.pop()
        if len(directory.relative_to(root).parts) > 40:
            raise ValueError("Python tree too deep")
        with os.scandir(directory) as stream:
            for entry in stream:
                visited += 1
                if visited > 50000:
                    raise ValueError("Python tree too large")
                path = Path(entry.path)
                if path == exclude or path.name.startswith("."):
                    continue
                info = entry.stat(follow_symlinks=False)
                if redirected(info):
                    raise ValueError("Linked source tree")
                if stat.S_ISDIR(info.st_mode):
                    if path.name not in EXCLUDED | TEST_DIRS:
                        pending.append(path)
                elif path.name.endswith(".py"):
                    # Windows DirEntry does not report a reliable link count or file identity.
                    info = path.lstat()
                    if (info.st_nlink != 1 or redirected(info) or not stat.S_ISREG(info.st_mode)
                            or info.st_size > MAX_FILE or len(files) >= MAX_FILES
                            or total + info.st_size > MAX_SOURCES):
                        raise ValueError("Unsupported Python source")
                    check_path(path)
                    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as source:
                        if not os.path.samestat(info, os.fstat(source.fileno())):
                            raise ValueError("Python source changed")
                        raw = source.read(MAX_FILE + 1)
                    if len(raw) != info.st_size:
                        raise ValueError("Changing Python source")
                    total += len(raw)
                    files.append((path, raw))
    files.sort(key=lambda item: item[0].as_posix())
    index = [(p.relative_to(root).as_posix(), hashlib.sha256(raw).hexdigest()) for p, raw in files]
    package = any(p == root / "__init__.py" for p, _ in files)
    digest = hashlib.sha256(json.dumps([root.name if package else None, index]).encode()).hexdigest()
    return SourceSnapshot(root, False, tuple(files), digest, package)


def _advisory_ids(row):
    aliases = row.get("aliases", [])
    if not isinstance(aliases, list) or len(aliases) > 128:
        return set()
    ids = [row.get("cve"), *aliases]
    return set(ids) if all(_text(label, 192, _ID) for label in ids) else set()


def _matching(row, catalog):
    ids = _advisory_ids(row)
    if not ids:
        return []
    return [t for t in catalog.targets if t["purl"] == row["purl"] and t["advisory"] in ids]


def select_fix_target(row, catalog, bindings, component_ref):
    """Select a unique approved Python target for a validated finding. Never create a witness."""
    from scripts.osv import matched_fix

    binding = matched_fix(row, bindings)
    if binding is None:
        return None
    ids, url = binding
    candidates = _matching(row, catalog)
    if len({t["advisory"] for t in candidates}) != 1:
        return None
    matches = [t for t in candidates if t["advisory"] in ids and t["reference"] == url]
    if len(matches) != 1:
        return None
    target, = matches
    pkg = PackageURL.from_string(target["purl"])
    if row["installed_version"] != pkg.version or row["component_refs"] != [f"python:{pkg.name}@{pkg.version}"]:
        return None
    from scripts.shadow_candidates import _witness_target

    review = row.get("reviewed_static_evidence")
    if (not review or review["status"] != "reviewed_static_path" or review["catalog_sha256"] != catalog.sha256
            or component_ref not in row["component_refs"]):
        return None
    expected = dict(target, wheel_sha256=catalog.wheels[target["purl"]][1])
    del expected["reference"]
    if any(w["component_ref"] == component_ref and _witness_target(w, False) == expected
           for w in review["witnesses"]):
        return catalog.targets.index(target) + 1
    return None


def selection_reason(row, catalog):
    """Explain one binding gap locally. Never replace the saved review or authorize a target."""
    review = row["reviewed_static_evidence"]
    if review["catalog_sha256"] != catalog.sha256:
        return "reviewed_catalog_mismatch"
    ids = _advisory_ids(row)
    if not ids:
        return "advisory_identity_invalid"
    targets = _matching(row, catalog)
    if not targets:
        package = row["purl"].rpartition("@")[0]
        if any(t["advisory"] in ids and t["purl"].rpartition("@")[0] == package for t in catalog.targets):
            return "reviewed_version_unmatched"
        return "reviewed_advisory_absent"
    if len({t["advisory"] for t in targets}) != 1:
        return "ambiguous_reviewed_advisory"
    references = {t["reference"] for t in targets}
    if len(references) != 1:
        return "ambiguous_reviewed_reference"
    supplied = row.get("references", [])
    if not isinstance(supplied, list) or len(supplied) > 128 or not all(_text(url, 1024) for url in supplied):
        return "ambiguous_reviewed_reference"
    if supplied and references.isdisjoint(supplied):
        return "reviewed_reference_unmatched"
    for reason in ("finding_version_mismatch", "reviewed_python_incomplete_wheel_set",
                   "reviewed_python_wheel_unverified", "reviewed_python_module_mismatch"):
        if reason in review["reasons"]:
            return reason
    return None


def _record(row, targets, stats, paths, catalog):
    evidence = {"scope": stats["scope"], "status": "unsupported", "witnesses": [], "is_reachable": None,
                "catalog_sha256": catalog.sha256, "conditions_evaluated": False, "runtime_proven": False}
    if not targets:
        return {**evidence, "reasons": ["no_reviewed_target_for_advisory_version"]}
    reasons = set(stats["reasons"])
    refs = row["component_refs"]
    if len({t["advisory"] for t in targets}) != 1:
        reasons.add("ambiguous_reviewed_advisory")
    elif (len(refs) != 1 or row.get("installed_version", PackageURL.from_string(row["purl"]).version)
          != PackageURL.from_string(row["purl"]).version):
        reasons.add("finding_version_mismatch")
    else:
        for t in targets:
            for candidate in paths.get(_coordinates(t), ()):
                final = candidate["steps"][-1]["target"]
                if (final["module_source_sha256"] != t["module_source_sha256"]
                        or final["relative_file"] != t["relative_file"] or final["symbol"] != t["qualified_name"]
                        or final["purl"] != t["purl"]):
                    reasons.add("reviewed_python_module_mismatch")
                    continue
                witness = {**candidate, "component_ref": refs[0], "purl": t["purl"], "advisory": t["advisory"],
                           "wheel_sha256": catalog.wheels[t["purl"]][1], "definition_line": t["line"]}
                return {**evidence, "status": "reviewed_static_path", "witnesses": [witness],
                        "reasons": sorted(reasons), "input_sha256": stats["input_sha256"],
                        "inventory_sha256": stats["inventory_sha256"]}
    reasons.add("reviewed_python_path_unconfirmed")
    return {**evidence, "status": "unknown", "reasons": sorted(reasons)}


class Review:
    """One trusted catalog per CI invocation, shared budgets for base and head."""

    def __init__(self, path, cache, entries, roots, output, *, coverage=None):
        self.coverage = coverage
        self.test_evidence = None
        self.cache = cache.absolute()
        self.output = output
        for location in (path, self.cache):
            if any(location.resolve().is_relative_to(root.resolve()) for root in roots if root):
                raise ValueError("Keep the trusted review catalog and wheel cache outside the checkout")
        self.catalog = load_catalog(path.absolute())
        self.entries = entries
        self.budget = 4 * 1024 * 1024
        self.projects = 0

    def _analyze(self, path, inventory, bom, raw, targets, stats, captured):
        from scripts.python_wheel_sources import capture_wheels
        from scripts.python_witness import analyze

        self.projects += 1
        purls = [c.get("purl") for c in bom["components"]]
        if self.projects > MAX_PROJECTS:
            stats["reasons"] = ["reviewed_project_limit"]
        elif (len(set(purls)) != len(purls) or set(inventory["reasons"]) - {"transitive_closure_not_established"}
              or not isinstance(raw, bytes) or b"--hash" in raw
              or hashlib.sha256(raw).hexdigest() != inventory["input_sha256"]):
            stats["reasons"] = ["reviewed_python_unsupported_declarations"]
        elif not set(purls) <= self.catalog.wheels.keys():
            stats["reasons"] = ["reviewed_python_incomplete_wheel_set"]
        else:
            try:
                wheels = capture_wheels(self.cache, {p: self.catalog.wheels[p] for p in purls})
            except (OSError, ValueError):
                stats["reasons"] = ["reviewed_python_wheel_unverified"]
                return {}
            if self.coverage is not None:
                captured.update(wheels)
            app = _capture(path.parent, self.output)
            index = [inventory["input_sha256"], self.catalog.sha256, self.entries, app.digest,
                     sorted((p, w.digest) for p, w in wheels.items())]
            stats.update(input_sha256=hashlib.sha256(json.dumps(index).encode()).hexdigest(),
                         app_sha256=app.digest, wheels=len(wheels))
            candidates, reasons = analyze(app, wheels, self.entries, sorted(targets))
            stats["reasons"] = reasons
            return candidates
        return {}

    def attach(self, path, inventory, bom, raw, rows):
        stats = {"scope": "reviewed_python_static_paths", "entries": self.entries,
                 "inventory_sha256": inventory["input_sha256"], "catalog_sha256": self.catalog.sha256,
                 "runtime_proven": False, "status": "not_applicable", "reasons": []}
        matches = [_matching(row, self.catalog) for row in rows]
        targets = {_coordinates(t) for items in matches for t in items}
        paths, captured = {}, {}
        if targets:
            try:
                paths = self._analyze(path, inventory, bom, raw, targets, stats, captured)
            except (ValueError, KeyError, TypeError, ImportError, OSError, RuntimeError, RecursionError, SyntaxError):
                stats["reasons"] = ["reviewed_python_analysis_unavailable"]
            stats["status"] = "incomplete" if stats["reasons"] else "analyzed"
        counts, conflicts = Counter(), set()
        for row, selected in zip(rows, matches):
            evidence = _record(row, selected, stats, paths, self.catalog)
            mismatch = {"reviewed_python_module_mismatch", "ambiguous_reviewed_advisory", "finding_version_mismatch"}
            conflicts.update(mismatch.intersection(evidence["reasons"]))
            size = len(json.dumps(evidence))
            if size > self.budget:
                evidence.update(witnesses=[], status="unknown", reasons=["reviewed_scan_evidence_limit"])
                conflicts.add("reviewed_scan_evidence_limit")
            else:
                self.budget -= size
            row["reviewed_static_evidence"] = evidence
            counts[evidence["status"]] += 1
        if conflicts:
            stats.update(status="incomplete", reasons=sorted(set(stats["reasons"]) | conflicts))
        if self.coverage is not None:
            from scripts.python_test_evidence import correlate
            self.test_evidence = correlate(rows, matches, captured, self.catalog, self.coverage, stats)
        stats["counts"] = dict(counts)
        return stats
