"""Select one external build by an independently approved local index digest."""
import hashlib
import json
from pathlib import Path
import re

from scripts import discovery, evidence_bundle, review_files, review_provenance
from scripts.polyglot import _invalid_constant, _unique


_MAX_BYTES = 1024 * 1024
_MAX_BUILDS = 4096
_SHA256 = re.compile(r"[a-f0-9]{64}")
_FIELDS = {"repository", "revision", "run_id", "manifest_sha256"}
_ERROR = "invalid_review_store"


def _require(condition):
    if not condition:
        raise ValueError(_ERROR)


def _select(raw, repository, revision):
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_constant)
    _require(type(data) is dict and data.keys() == {"schema_version", "builds"}
             and type(data["schema_version"]) is int and data["schema_version"] == 1
             and type(data["builds"]) is list and 0 < len(data["builds"]) <= _MAX_BUILDS)
    selected = None
    for row in data["builds"]:
        _require(type(row) is dict and row.keys() == _FIELDS and all(type(v) is str for v in row.values()))
        review_provenance._identity(row["repository"], row["revision"], row["run_id"])
        _require(_SHA256.fullmatch(row["manifest_sha256"]))
        if (row["repository"], row["revision"]) == (repository, revision):
            _require(selected is None)
            selected = row["run_id"], row["manifest_sha256"]
    _require(selected is not None)
    return selected


def select_build(store: Path, *, root: Path, output: Path, repository: str, revision: str,
                 index_sha256: str) -> tuple[Path, str, str]:
    """Return directory, run ID and digest. The caller must still verify the sealed build."""
    try:
        _require(type(index_sha256) is str and _SHA256.fullmatch(index_sha256)
                 and type(repository) is str and type(revision) is str)
        store = evidence_bundle._absolute(store)
        excluded = evidence_bundle._excluded(root, output)
        base = evidence_bundle._checked(store, excluded, directory=True)
        index = evidence_bundle._checked(base / "index.json", excluded)
        _require(index.parent == base and index.name == "index.json")
        initial = index.lstat()
        snapshot = {base: review_files._identity(base.lstat()), index: review_files._identity(initial)}
        identity = initial.st_dev, initial.st_ino
        with discovery._declaration_stream(index, _MAX_BYTES, expected_file=identity) as (stream, size):
            raw = stream.read(size + 1)
        _require(len(raw) == size == initial.st_size and hashlib.sha256(raw).hexdigest() == index_sha256)
        run_id, digest = _select(raw, repository, revision)
        directory = evidence_bundle._checked(base / digest, excluded, directory=True)
        _require(directory.parent == base and directory.name == digest)
        snapshot[directory] = review_files._identity(directory.lstat())
        # A same-size edit can preserve the modification time. Recheck both
        # the approved bytes and filesystem identities after resolving the build.
        _require(discovery.declaration_digest(index, size, expected_file=identity) == index_sha256)
        _require(evidence_bundle._excluded(root, output) == excluded)
        discovery.check_path(store)
        review_files.check_stable(snapshot)
        return directory, run_id, digest
    except (OSError, ValueError, TypeError, RuntimeError, OverflowError):
        raise ValueError(_ERROR) from None
