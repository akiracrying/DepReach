"""Bind individual GitHub Actions declarations to independently approved public releases."""
import hashlib
import json
import re

from packageurl import PackageURL

from scripts import actions_yaml, polyglot
from scripts.build_calls import require
from scripts.ci_diff import _relative
from scripts.osv import valid_github_version
from scripts.review_catalog import _SHA, _exact, _text


_COMMIT = re.compile(r"[0-9a-f]{40}")
_REFERENCE = {"kind", "line", "state", "repository", "commit", "subpath", "version"}
_COUNTS = ("approved", "unapproved", "mutable", "local", "docker", "unsupported")
_PROVIDER = "github-actions"


def _commit(value):
    return _text(value, 40, _COMMIT) and value != "0" * 40


def approval(raw: bytes) -> dict:
    """Require a one-to-one mapping between commits and releases in each repository."""
    require(type(raw) is bytes and 0 < len(raw) <= 4 << 20)
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=polyglot._unique,
                         parse_constant=polyglot._invalid_constant)
    except (ValueError, RecursionError, OverflowError):
        raise ValueError("Invalid GitHub Actions release approval") from None
    require(_exact(doc, {"schema", "releases"}) and type(doc["schema"]) is int and doc["schema"] == 1
            and type(doc["releases"]) is list and 1 <= len(doc["releases"]) <= 10_000)
    releases, versions = {}, set()
    for item in doc["releases"]:
        require(_exact(item, {"repository", "commit", "version"}))
        repo, commit, version = item["repository"], item["commit"], item["version"]
        require(actions_yaml.valid_repository(repo) and _commit(commit) and valid_github_version(version)
                and (repo, commit) not in releases and (repo, version) not in versions)
        releases[repo, commit] = version
        versions.add((repo, version))
    return releases


def _projection(references, *, action, digest, approval_sha256):
    """Build the same canonical BOM from parsed inputs and recorded declarations."""
    require(type(action) is bool and type(references) is list and len(references) <= 1000
            and _text(digest, 64, _SHA) and (approval_sha256 is None or _text(approval_sha256, 64, _SHA)))
    inventory = polyglot._Inventory(_PROVIDER, include_dev=True)
    inventory.reasons.add("github_actions_execution_unverified")
    counts = dict.fromkeys(_COUNTS, 0)
    pins, versions = {}, {}
    previous = 1
    for row in references:
        require(_exact(row, _REFERENCE))
        line, kind, state = row["line"], row["kind"], row["state"]
        repo, commit, version, path = row["repository"], row["commit"], row["version"], row["subpath"]
        require(type(line) is int and previous <= line <= 1 << 20
                and (kind == "composite" if action else kind in ("step", "workflow")))
        previous = line
        if state in ("pinned", "mutable"):
            require(actions_yaml.valid_repository(repo) and actions_yaml.valid_subpath(path, kind))
        else:
            require(state in ("local", "docker", "unsupported") and (kind != "workflow" or state != "docker")
                    and repo is None and path is None)
        if state == "pinned":
            require(_commit(commit) and pins.setdefault((repo, commit), version) == version)
            if version is not None:
                require(approval_sha256 is not None and valid_github_version(version)
                        and versions.setdefault((repo, version), commit) == commit)
                owner, name = repo.split("/")
                package = PackageURL(type="github", namespace=owner, name=name, version=version)
                ref = inventory.add(package, commit=commit, line=str(line), kind=kind, subpath=path)
                inventory.link(polyglot._ROOT, [ref])
                counts["approved"] += 1
                continue
            state = "unapproved"
        else:
            require(commit is None and version is None)
        counts[state] += 1
        inventory.reasons.add("github_actions_" + state)

    # A recheck has the source digest but no checkout. Include both the
    # withheld declarations and the exact approved projection in the digest.
    bom = inventory.export(b"")
    selection = {"format": "depreach.github-actions." + ("action" if action else "workflow") + ".v1",
                 "approval_sha256": approval_sha256, "references": references, "counts": counts}
    bom["depreach"].update(evidence="declaration", input_sha256=digest, actions_inventory=selection)
    encoded = json.dumps(bom, sort_keys=True, separators=(",", ":")).encode()
    selection["selection_sha256"] = hashlib.sha256(encoded).hexdigest()
    return bom


def project(raw: bytes, *, action: bool, releases: dict, approval_sha256: str | None) -> dict:
    """Only a full commit and an approved repository can produce a versioned component."""
    require(type(releases) is dict and bool(releases) == (approval_sha256 is not None))
    references = []
    for row in actions_yaml.parse(raw, action=action):
        key = row["repository"], row["commit"]
        version = releases.get(key) if row["state"] == "pinned" else None
        references.append(dict(row, version=version))
    return _projection(references, action=action, digest=hashlib.sha256(raw).hexdigest(),
                       approval_sha256=approval_sha256)


def validate_saved(project, bom):
    """Reject inconsistent saved declarations, component identities and direct edges before lookup."""
    require(type(project) is dict and project.get("provider") == _PROVIDER and project.get("update") == "not_requested"
            and "manifest_sha256" in project and project["manifest_sha256"] is None
            and type(project.get("instances")) is int and type(bom) is dict and type(bom.get("version")) is int)
    path = _relative(project.get("manifest"))
    parts = path.split("/")
    workflow = len(parts) == 3 and parts[:2] == [".github", "workflows"]
    require(path == project["manifest"] and (path.endswith((".yml", ".yaml")) if workflow
                                           else parts[-1] in ("action.yml", "action.yaml")))
    saved = project.get("actions_inventory")
    require(_exact(saved, {"format", "approval_sha256", "references", "counts", "selection_sha256"})
            and _exact(saved["counts"], set(_COUNTS)) and all(type(n) is int for n in saved["counts"].values()))
    expected = _projection(saved["references"], action=not workflow, digest=project.get("input_sha256"),
                           approval_sha256=saved["approval_sha256"])
    metadata = expected.pop("depreach")
    require(expected == bom and saved == metadata["actions_inventory"]
            and project["instances"] == len(expected["components"])
            and project.get("packages") == sorted({c["purl"] for c in expected["components"]})
            and project.get("completeness") == metadata["completeness"]
            and project.get("inventory_reasons") == metadata["reasons"])
