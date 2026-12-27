"""Read selected workflow and action declarations in a single bounded CI scan."""
import hashlib
import json
import re
from pathlib import PurePosixPath

from scripts import actions_inventory
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths, EXCLUDED, discover


_ACTIONS = {"action.yml", "action.yaml"}
_WORKFLOWS = (".github", "workflows")
_MAX_USES = 10_000


def workflow(path):
    return path.parent.parts == _WORKFLOWS and path.suffix in {".yml", ".yaml"}


def manifest(path):
    return path.name in _ACTIONS or workflow(path)


def _valid(path):
    relative = PurePosixPath(path)
    require(manifest(relative) and relative.as_posix() == path and len(path) <= 1024
            and path.isprintable() and "\\" not in path and ":" not in path
            and not relative.is_absolute() and ".." not in relative.parts
            and EXCLUDED.isdisjoint(relative.parts[:-1]))


def _receipt(files):
    data = json.dumps(files, separators=(",", ":"), ensure_ascii=True).encode()
    return {"scope": "github_actions_v1", "files_sha256": hashlib.sha256(data).hexdigest()}


class ReferenceOnly:
    """No public coordinates were approved. Avoid loading or refreshing any database."""
    info = {"source": "osv", "mode": "disabled"}

    @staticmethod
    def lookup(purl):
        raise ValueError("An approved release requires an advisory source")


class Selection:
    def __init__(self, root, output, catalog):
        self.root, self.output = root, output
        self.inputs = Inputs(root, output)
        self.paths, self.skipped = self._find()
        require(self.paths)
        releases, digest = {}, None
        if catalog:
            raw, digest = self.inputs.capture(catalog, 4 << 20)
            releases = actions_inventory.approval(raw)
        self.documents = {}
        selected, names = [], set()
        remaining, uses = 16 << 20, _MAX_USES
        for path in self.paths:
            name = path.relative_to(root).as_posix()
            _valid(name)
            require(name.casefold() not in names)
            names.add(name.casefold())
            raw, _ = self.inputs.capture(path, min(remaining, 1 << 20), inventory=True)
            remaining -= len(raw)
            bom = actions_inventory.project(raw, action=not workflow(path.relative_to(root)),
                                            releases=releases, approval_sha256=digest)
            inventory = bom.pop("depreach")
            evidence = inventory["actions_inventory"]
            uses -= len(evidence["references"])
            require(uses >= 0)
            selected.append([name, inventory["input_sha256"], evidence["selection_sha256"]])
            self.documents[path] = bom, inventory
        self.receipt = _receipt(selected)
        self.confirm()

    def _find(self):
        return discover(self.root, skip={self.output}, select=manifest)

    def scan(self, path):
        bom, inventory = self.documents[path]
        return bom, inventory, DependencyPaths(bom, provider="github-actions"), None

    def confirm(self):
        self.inputs.confirm()
        require(self._find() == (self.paths, self.skipped))


def validate_run(summary):
    """Reject mixed selections, missing files and contradictory commit mappings."""
    projects = summary["projects"]
    require(summary["include_dev"] is True and "project_directory" not in summary
            and not summary["applied"] and not summary.get("inventory_precedes_update")
            and all(summary[k] is None for k in ("target_os", "target_cpu", "node_version", "libc")))
    approvals, names, selected = set(), set(), []
    versions, commits = {}, {}
    uses = 0
    for project in projects:
        path = project["manifest"]
        _valid(path)
        require(project["provider"] == "github-actions" and path.casefold() not in names
                and "open_risks_sha256" in project and not any(k.endswith(("_build", "_calls")) for k in project)
                and "static_evidence" not in project and "test_evidence" not in project)
        names.add(path.casefold())
        evidence = project["actions_inventory"]
        approvals.add(evidence["approval_sha256"])
        selected.append([path, project["input_sha256"], evidence["selection_sha256"]])
        uses += len(evidence["references"])
        require(uses <= _MAX_USES)
        for ref in evidence["references"]:
            if ref["state"] == "pinned":
                repo, sha, version = ref["repository"], ref["commit"], ref["version"]
                require(versions.setdefault((repo, sha), version) == version)
                if version:
                    require(commits.setdefault((repo, version), sha) == sha)
    require(len(approvals) == 1 and selected == sorted(selected) and summary["github_actions"] == _receipt(selected))
    source = summary["advisories"]
    if source.get("mode") == "disabled":
        require(approvals == {None} and source == ReferenceOnly.info)
    elif source.get("mode") == "snapshot":
        require(source.keys() == {"source", "mode", "sha256", "records", "withdrawn"} and source["source"] == "osv"
                and re.fullmatch(r"[a-f0-9]{64}", source["sha256"])
                and type(source["records"]) is type(source["withdrawn"]) is int
                and 0 <= source["withdrawn"] <= source["records"]
                and (source["records"] > source["withdrawn"] or not any(p["findings"] for p in projects)))
    elif source.get("mode") == "local":
        require(source["source"] == "vdb" and summary.get("inventory_reused") is True)
    else:
        require(source == {"source": "osv", "mode": "network"})
