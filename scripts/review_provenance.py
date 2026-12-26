"""Bind reviewed inputs to a selected build without executing the application.

The approved digest must travel separately from the artifact. A matching
receipt authenticates inputs relative to that approval, never runtime impact.
"""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import sys

from scripts.discovery import NPM, discover, load_inventory
from scripts.evidence_bundle import load_directory
from scripts.export_inventory import _save_new
from scripts.review_catalog import read_catalog
from scripts.review_files import check_stable, evidence_files, project_files


_NAME = "provenance.json"
_MAX = 16384
_FORMAT = "depreach.review-artifact"
_NODE = ("target_os", "target_cpu", "node_version", "libc")
_PYTHON = ("python_version",)
_FLAGS = ("evidence_repository", "evidence_revision", "evidence_run_id", "evidence_sha256")


class InvalidReceipt(ValueError):
    """Only fixed diagnostic codes from this type can be shown to the caller."""


def _check(ok, reason="invalid_evidence_provenance"):
    if not ok:
        raise InvalidReceipt(reason)


def _encode(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _identity(repository, revision, run_id):
    _check(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}", repository)
           and repository.split("/")[1] not in {".", ".."}
           and re.fullmatch(r"[a-f0-9]{40}", revision) and revision != "0" * 40
           and re.fullmatch(r"[1-9][0-9]{0,15}", run_id), "invalid_evidence_identity")
    return {"repository": repository, "revision": revision, "run_id": run_id}


def _target(ecosystem, values):
    keys = _PYTHON if ecosystem == "pypi" else _NODE
    _check(isinstance(values, dict) and set(values) == set(keys), "invalid_evidence_target")
    for key, value in values.items():
        pattern = {
            "python_version": r"[1-9]\.[0-9]{1,2}(?:\.[0-9]{1,3})?",
            "target_os": r"[a-z][a-z0-9_]{0,24}",
            "target_cpu": r"[a-z][a-z0-9_]{0,24}",
            "node_version": r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}",
            "libc": r"glibc|musl",
        }[key]
        # libc need only be selected on Linux.
        if key == "libc" and values["target_os"] != "linux":
            _check(value is None, "invalid_evidence_target")
        else:
            _check(isinstance(value, str) and re.fullmatch(pattern, value), "invalid_evidence_target")
    return values


def _inventory(root, ecosystem, target, exclude):
    inputs, gaps = discover(root, skip={exclude} if exclude else set())
    if ecosystem == "pypi" and gaps == [{"path": "pyproject.toml", "reason": "unsupported_or_missing_lock"}]:
        from scripts.reach_entrypoints import script_only_project
        if script_only_project(root):
            gaps = []
    expected = {"requirements.txt"} if ecosystem == "pypi" else NPM
    _check(not gaps and len(inputs) == 1 and inputs[0].parent == root and inputs[0].name in expected,
           "evidence_project_mismatch")
    options = {"python_version": platform.python_version(), **target}
    bom, inventory, _, data = load_inventory(inputs[0], include_dev=True, **options)
    instances = sorted((item["bom-ref"], item["purl"]) for item in bom["components"])
    _check(instances and len({ref for ref, _ in instances}) == len(instances)
           and all(ref and purl for ref, purl in instances), "invalid_evidence_instances")
    return instances, inventory, data


def _check_archives(directory, ecosystem, files, instances, data):
    catalog_path = directory / "reviewed.json"
    archives = {key[9:]: digest for key, digest in files.items() if key.startswith("archives/")}
    packages = {purl for _, purl in instances}
    if ecosystem == "pypi":
        from scripts.python_reviewed import load_catalog
        catalog = load_catalog(catalog_path)
        _check(catalog.wheels.keys() == packages and len(archives) == len(catalog.wheels)
               and all(archives.get(name) == digest for name, digest in catalog.wheels.values()),
               "evidence_archive_mismatch")
    else:
        from scripts.node_reviewed import load_reviewed
        from scripts.npm_sources import _archive
        catalog = load_reviewed(catalog_path)
        _check(all(row.purl in packages for row in catalog.targets), "evidence_target_not_installed")
        checked = set()
        for row in data["instances"]:
            _check(row["source_kind"] == "registry_tarball", "unsupported_evidence_source")
            identity = (row["purl"], row["resolved"], row["integrity"])
            if identity in checked:
                continue
            _, path, record = _archive(row, directory / "archives", offline=True)
            _check(archives.get(path.name) == record["archive_sha256"], "evidence_archive_mismatch")
            checked.add(identity)
        _check(len(checked) == len(archives), "evidence_archive_mismatch")
    _check(catalog.sha256 == files["reviewed.json"], "evidence_catalog_changed")
    return len(catalog.targets)


def _profile(directory, fields, files, sources, target):
    """Bind the selected language profile to the same marker bytes as the file manifest."""
    from scripts.evidence_bundle import read_typescript_marker
    from scripts.node_reviewed import typescript_entry, typescript_version

    entries = fields.get("npm_entry_file", [])
    if "typescript.json" not in files:
        _check("npm_typescript" not in fields and not any(typescript_entry(name) for name in entries),
               "evidence_profile_mismatch")
        return {"schema_version": 1}

    marker = read_typescript_marker(directory)
    _check(marker and _digest(marker[1]) == files["typescript.json"], "evidence_inputs_changed")
    _check(fields.keys() == {"npm_entry_file", "npm_typescript", "npm_archive_cache", "npm_reviewed_targets"}
           and fields["npm_typescript"] == marker[0] == "node24-strip", "evidence_profile_mismatch")
    _check(typescript_version(target.get("node_version")), "invalid_evidence_target")
    _check(isinstance(entries, list) and len(entries) == 1 and typescript_entry(entries[0])
           and entries[0] in sources, "evidence_profile_mismatch")
    return {"schema_version": 2, "typescript_profile": marker[0]}


def _create(root, directory, fields, identity, target, exclude=None, local=None):
    ecosystem = "npm" if "npm_reviewed_targets" in fields else "pypi"
    target = _target(ecosystem, target)
    files = evidence_files(directory, ecosystem, local=local)
    sources = project_files(root, ecosystem, exclude=exclude, local=local)
    profile = _profile(directory, fields, files, sources, target)
    instances, inventory, data = _inventory(root, ecosystem, target, exclude)
    targets = _check_archives(directory, ecosystem, files, instances, data)
    entries = fields.get("npm_entry_file") or fields.get("python_entrypoint")
    package_root = root.name if ecosystem == "pypi" and "__init__.py" in sources else None
    return {"format": _FORMAT, **profile, **identity, "ecosystem": ecosystem,
            "target": target, "environment_sha256": _digest(_encode(inventory.get("environment", target))),
            "entry_sha256": _digest(_encode(entries)), "inventory_sha256": inventory["input_sha256"],
            "instances": len(instances), "instances_sha256": _digest(_encode(instances)),
            "sources": len(sources), "sources_sha256": _digest(_encode([package_root, sources])),
            "files": len(files), "files_sha256": _digest(_encode(files)),
            "catalog_sha256": files["reviewed.json"], "targets": targets,
            "coverage": "coverage.json" in files}


def _read(directory, identity, digest):
    _check(re.fullmatch(r"[a-f0-9]{64}", digest), "invalid_evidence_digest")
    doc, raw = read_catalog(directory / _NAME, max_bytes=_MAX)
    _check(_digest(raw) == digest, "evidence_digest_mismatch")
    _check(isinstance(doc, dict) and all(doc.get(k) == v for k, v in identity.items()),
           "evidence_identity_mismatch")
    return doc, raw


def _verify(root, directory, fields, identity, digest, exclude, local=None):
    doc, raw = _read(directory, identity, digest)
    expected = _create(root, directory, fields, identity, doc.get("target"), exclude, local)
    _check(raw == _encode(expected), "evidence_inputs_changed")
    return expected


def _summary(receipt, digest):
    keys = ("revision", "run_id", "ecosystem", "target", "instances", "targets", "sources", "files", "coverage")
    if "typescript_profile" in receipt:
        keys += ("typescript_profile",)
    return {"status": "verified", "manifest_sha256": digest, **{k: receipt[k] for k in keys}, "runtime_proven": False}


def configure(args, fields):
    """Require independent approval for every sealed directory, even with no CLI flags."""
    directory = args.reachability_dir
    try:
        if not any(getattr(args, key) for key in _FLAGS):
            try:
                (directory / _NAME).lstat()
            except FileNotFoundError:
                return
            raise InvalidReceipt("evidence_approval_required")
        repo, revision, run_id, digest = (getattr(args, key)[0] for key in _FLAGS)
        identity = _identity(repo, revision, run_id)
        local = {}
        receipt = _verify(args.root.absolute(), directory, fields, identity, digest, args.output.absolute(), local)
        for key in _NODE + _PYTHON:
            supplied = getattr(args, key)
            _check(supplied is None or supplied == receipt["target"].get(key), "evidence_target_mismatch")
        for key, value in receipt["target"].items():
            setattr(args, key, value)
        args.approved_evidence = (receipt, identity, digest)
        args.review_input_identities = local
    except InvalidReceipt:
        raise
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, OverflowError, ImportError):
        raise InvalidReceipt("invalid_evidence_provenance") from None


def confirm(args, root, output):
    """Recheck bound inputs after analysis before claiming verification in the report."""
    receipt, identity, digest = args.approved_evidence
    directory = args.reachability_dir
    fields = load_directory(directory, root, output)
    current = _verify(root, directory, fields, identity, digest, output)
    _check(args.npm_typescript == current.get("typescript_profile"), "evidence_profile_mismatch")
    if args.npm_typescript:
        _check(args.npm_entry_file == fields["npm_entry_file"]
               and all(getattr(args, key) == value for key, value in current["target"].items()),
               "evidence_inputs_changed")
    check_stable(args.review_input_identities)
    _check(current == receipt, "evidence_inputs_changed")
    return _summary(current, digest)


def add_arguments(parser):
    for key in _FLAGS:
        parser.add_argument("--" + key.replace("_", "-"), action="append",
                            help="Approved build identity for a sealed --reachability-dir")


def validate_arguments(parser, args):
    values = [getattr(args, key) for key in _FLAGS]
    if any(values) and (not args.reachability_dir or not all(v and len(v) == 1 for v in values)):
        parser.error("Use --reachability-dir with exactly one repository, revision, run ID and evidence digest")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="depreach evidence", description=__doc__, allow_abbrev=False)
    parser.add_argument("operation", choices=("seal", "verify"))
    parser.add_argument("root", type=Path)
    parser.add_argument("--reachability-dir", type=Path, required=True, action="append")
    parser.add_argument("--repository", required=True, action="append", help="Trusted owner/repository")
    parser.add_argument("--revision", required=True, action="append", help="Full 40-character build commit SHA")
    parser.add_argument("--run-id", required=True, action="append", help="Trusted build run ID")
    parser.add_argument("--sha256", action="append", help="Previously approved digest, required when verifying")
    parser.add_argument("--python-version", action="append", help="Python target, defaults to this interpreter")
    parser.add_argument("--target-os", action="append", help="npm operating system")
    parser.add_argument("--target-cpu", action="append", help="npm architecture")
    parser.add_argument("--node-version", action="append", help="npm Node version, including patch")
    parser.add_argument("--libc", action="append", help="Linux npm C library")
    args = parser.parse_args(argv)
    for key, values in vars(args).items():
        if isinstance(values, list):
            if len(values) != 1:
                parser.error("Supply each evidence option exactly once")
            setattr(args, key, values[0])
    if (args.operation == "verify") != (args.sha256 is not None):
        parser.error("Use --sha256 only when verifying an approved artifact")
    root, directory = args.root.absolute(), args.reachability_dir
    try:
        identity = _identity(args.repository, args.revision, args.run_id)
        fields = load_directory(directory, root, root / ".depreach-ci")
        if args.operation == "verify":
            _check(not any(getattr(args, k) is not None for k in _NODE + _PYTHON), "unexpected_target_override")
            receipt = _verify(root, directory, fields, identity, args.sha256, None)
            print(json.dumps(_summary(receipt, args.sha256), sort_keys=True))
        else:
            node = "npm_reviewed_targets" in fields
            _check(all(getattr(args, k) is None for k in (_PYTHON if node else _NODE)), "invalid_evidence_target")
            target = ({k: getattr(args, k) for k in _NODE} if node else
                      {"python_version": platform.python_version() if args.python_version is None else args.python_version})
            receipt = _create(root, directory, fields, identity, target)
            raw = _encode(receipt)
            _save_new(directory / _NAME, raw)
            print(json.dumps({"status": "sealed", "manifest_sha256": _digest(raw)}, sort_keys=True))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, OverflowError, ImportError) as exc:
        reason = str(exc) if isinstance(exc, InvalidReceipt) else "invalid_review_artifact"
        print(f"DepReach evidence failed ({reason})", file=sys.stderr)
        return 2
