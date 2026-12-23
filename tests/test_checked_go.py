"""Verify file-proxy snapshots using only authored, local module bytes."""
import hashlib
import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace
import zipfile

import pytest

from scripts import checked_go, go_artifacts
from tests.test_ci_go_fix import _lines, case as case


_BRIDGE = "example.org/bridge"
_LEAF = "example.org/leaf"
_OLD, _NEW = "v1.2.3", "v1.2.4"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _files(root):
    return {path.relative_to(root).as_posix(): path.read_bytes() for path in root.rglob("*") if path.is_file()}


@pytest.fixture
def inputs(case, tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, executable or archive extraction in offline proxy preparation")

    for api in ("socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen", "os.system",
                "zipfile.ZipFile.extractall", "zipfile.ZipFile.extract"):
        monkeypatch.setattr(api, forbidden)
    output = tmp_path / "report"
    output.mkdir()
    updates = [(case.root / file, old, new)
               for file, old, new in zip(("go.mod", "go.sum"), case.before, case.after)]
    return SimpleNamespace(root=case.root, updates=updates, destination=tmp_path / "verification",
                           proxy=case.proxy, receipts=case.downloads, output=output)


def _prepare(inputs):
    return checked_go.prepare(**vars(inputs))


def _confirm(inputs, proof):
    return checked_go.confirm(inputs.root, inputs.updates, proof, proxy=inputs.proxy, receipts=inputs.receipts,
                              output=inputs.output)


def _blocked(inputs):
    response = _prepare(inputs)
    assert response.keys() == {"status", "reasons"} and response["status"] == "blocked"
    reason, = response["reasons"]
    assert reason.startswith("go_") and "private" not in reason
    assert all(c in "abcdefghijklmnopqrstuvwxyz_" for c in reason)
    assert not _confirm(inputs, response)
    return reason


def _direct(inputs, case):
    old = b"module example.org/app\n\ngo 1.22.0\n\nrequire example.org/leaf v1.2.3\n"
    sums = _lines(case.rows[1])
    inputs.updates = [(inputs.root / "go.mod", old, old.replace(_OLD.encode(), _NEW.encode())),
                      (inputs.root / "go.sum", sums, sums + _lines(case.rows[2]))]
    for path, before, _ in inputs.updates:
        path.write_bytes(before)


@pytest.mark.parametrize("direct", [True, False])
@pytest.mark.parametrize("preexisting", [False, True])
def test_proxy_matches_selected_versions_and_confirms_full_inputs(inputs, case, direct, preexisting, monkeypatch):
    if direct:
        _direct(inputs, case)
    mod, sums = inputs.updates
    if preexisting:
        sums[0].write_bytes(sums[2])
        inputs.updates.pop()
    # Metadata from the disk proxy is outside the trusted receipt scope.
    for pattern in ("*.info", "list"):
        for path in inputs.proxy.rglob(pattern):
            path.write_bytes(b"private-unverified-metadata")
    (inputs.proxy / "private-token").write_bytes(b"secret")
    original = _files(inputs.proxy)
    proof = _prepare(inputs)
    assert proof["status"] == "prepared" and proof.keys() == {"status", "before", "after"}
    assert "example.org" not in json.dumps(proof) and "private" not in json.dumps(proof)
    for index, (side, version) in enumerate((("before", _OLD), ("after", _NEW)), start=1):
        requires = {_LEAF: version}
        if not direct:
            requires[_BRIDGE] = "v1.0.0"
        files = _files(inputs.destination / side)
        expected = {"module": "example.org/app", "requires": requires,
                    "mod_sha256": _sha(mod[index]), "sum_sha256": _sha(sums[2 if preexisting else index])}
        assert json.loads(files["expected.json"]) == expected
        allowed = {"expected.json"}
        for name, selected in requires.items():
            prefix = f"{name}/@v/{selected}"
            for suffix in (".mod", ".zip"):
                allowed.add(prefix + suffix)
                assert files[prefix + suffix] == original[prefix + suffix]
            allowed.add(prefix + ".info")
            assert json.loads(files[prefix + ".info"]) == {"Version": selected, "Time": "1970-01-01T00:00:00Z"}
        if side == "after" and not direct:
            prior = f"{_LEAF}/@v/{_OLD}.mod"
            allowed.add(prior)
            assert files[prior] == original[prior]
        assert set(files) == allowed
        manifest = {"go.mod": expected["mod_sha256"], "go.sum": expected["sum_sha256"],
                    "receipts": _sha(inputs.receipts.read_bytes()), "proxy": {k: _sha(v) for k, v in files.items()}}
        sha = _sha(json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode("ascii"))
        assert proof[side] == {"modules": len(requires), "manifest_sha256": sha}
    for path in (inputs.destination, *inputs.destination.rglob("*")):
        if os.name != "nt":
            assert stat.S_IMODE(path.stat().st_mode) == (0o755 if path.is_dir() else 0o644)
        if path.is_file():
            assert path.stat().st_nlink == 1
    assert original == _files(inputs.proxy) and not list(inputs.output.iterdir())
    with monkeypatch.context() as checks:
        checks.setattr(checked_go, "_stage", lambda *args: pytest.fail("Confirmation must not write"))
        assert _confirm(inputs, json.loads(json.dumps(proof)))
        assert not _confirm(inputs, {**proof, "after": proof["before"]})
        assert not _confirm(inputs, {**proof, "before": {**proof["before"], "modules": True}})
        assert not _confirm(inputs, {**proof, "status": "blocked"})
        assert not _confirm(inputs, {**proof, "other": 1})
        assert not _confirm(inputs, None)
    if preexisting:
        sums[0].write_bytes(sums[2].rstrip())
        assert not _confirm(inputs, proof)


def test_receipts_and_archive_encoding_are_bound_even_with_unchanged_module_sums(inputs):
    proof = _prepare(inputs)
    assert proof["status"] == "prepared"
    upload = inputs.receipts.read_bytes()
    inputs.receipts.write_bytes(upload + b"\n")
    assert not _confirm(inputs, proof)
    inputs.receipts.write_bytes(upload)
    archive = inputs.proxy / _LEAF / "@v" / f"{_NEW}.zip"
    with zipfile.ZipFile(archive) as source:
        members = {key: source.read(key) for key in source.namelist()}
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as target:
        for name, payload in reversed(list(members.items())):
            target.writestr(name, payload)
    assert not _confirm(inputs, proof)
    inputs.destination = inputs.destination.with_name("repacked")
    updated = _prepare(inputs)
    assert updated["status"] == "prepared" and updated["before"] == proof["before"]
    assert updated["after"] != proof["after"]


def test_read_only_verified_mod_and_zip_bytes_once_each(inputs, monkeypatch):
    allowed = {file for file in inputs.proxy.rglob("*") if file.suffix in (".mod", ".zip")}
    reads = set()
    original = os.open

    def captured(path, flags, *args, **kwargs):
        if isinstance(path, Path) and path.is_relative_to(inputs.proxy):
            assert path in allowed and path not in reads
            assert not flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT)
            reads.add(path)
        return original(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", captured)
    assert _prepare(inputs)["status"] == "prepared"
    assert reads == allowed and len(reads) == 6


@pytest.mark.parametrize("target", ["root_sum", "download", "archive", "release_dir", "output", "stage_parent"])
def test_linked_inputs_are_not_opened(inputs, target, monkeypatch):
    parent = inputs.destination.with_name("temporary")
    parent.mkdir()
    inputs.destination = parent / "new"
    path = {"root_sum": inputs.root / "go.sum", "download": inputs.receipts,
            "archive": inputs.proxy / _LEAF / "@v" / f"{_OLD}.zip", "release_dir": inputs.proxy / _LEAF,
            "output": inputs.output, "stage_parent": parent}[target]
    original, open_file = Path.lstat, os.open

    def linked(candidate):
        info = original(candidate)
        if path == candidate:
            if stat.S_ISDIR(info.st_mode):
                return SimpleNamespace(st_mode=stat.S_IFLNK)
            return SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=2)
        return info

    def guard(candidate, *args, **kwargs):
        assert not Path(candidate).is_relative_to(path)
        return open_file(candidate, *args, **kwargs)

    monkeypatch.setattr(Path, "lstat", linked)
    monkeypatch.setattr(os, "open", guard)
    _blocked(inputs)
    assert not inputs.destination.exists()


@pytest.mark.parametrize("target", ["root", "proxy", "receipts"])
def test_changes_between_verification_and_projection_fail_closed(inputs, target, monkeypatch):
    path = {"root": inputs.root / "go.sum", "receipts": inputs.receipts,
            "proxy": inputs.proxy / _LEAF / "@v" / f"{_NEW}.zip"}[target]
    original = checked_go.go_contract.prepare

    def replace(*args, **kwargs):
        proof = original(*args, **kwargs)
        path.write_bytes(b"private-changed")
        return proof

    monkeypatch.setattr(checked_go.go_contract, "prepare", replace)
    assert _blocked(inputs) in ("go_artifact_changed", "go_stale_update")
    assert not inputs.destination.exists()


@pytest.mark.parametrize("invalid", [
    "none", "reverse", "extra", "wrong_path", "case", "relative", "stale", "stale_sum", "missing_sum",
    "unexpected_mod", "unexpected_sum", "unchanged", "multiple", "vendor", "work",
])
def test_only_the_exact_authenticated_pair_is_permitted(inputs, invalid):
    updates = inputs.updates
    path, before, after = updates[0]
    if invalid == "none":
        inputs.updates = []
    elif invalid == "reverse":
        updates.reverse()
    elif invalid == "extra":
        updates.append(updates[0])
    elif invalid in ("wrong_path", "case", "relative"):
        path = {"wrong_path": path.with_name("private-file"), "case": path.with_name("GO.MOD"),
                "relative": Path("go.mod")}[invalid]
        updates[0] = path, before, after
    elif invalid in ("stale", "stale_sum"):
        updates[int(invalid == "stale_sum")][0].write_bytes(b"private-local-edit")
    elif invalid == "missing_sum":
        updates.pop()
    elif invalid == "unexpected_mod":
        updates[0] = path, before, after + b"// private-comment\n"
    elif invalid == "unexpected_sum":
        path, before, after = updates[1]
        updates[1] = path, before, after.rstrip()
    elif invalid == "unchanged":
        updates[0] = path, before, before
    elif invalid == "multiple":
        updates[0] = path, before, after.replace(b"v1.0.0", b"v1.0.1")
    elif invalid == "vendor":
        (inputs.root / "vendor").mkdir()
    else:
        (inputs.root / "go.work").write_bytes(b"go 1.22.0\n")
    _blocked(inputs)
    assert not inputs.destination.exists()


@pytest.mark.parametrize("file", [
    f"{_LEAF}/@v/{_OLD}.mod", f"{_LEAF}/@v/{_NEW}.zip", f"{_BRIDGE}/@v/v1.0.0.zip", "receipts",
])
def test_missing_or_changed_artifacts_block_rechecking_and_restaging(inputs, file):
    proof = _prepare(inputs)
    assert proof["status"] == "prepared"
    path = inputs.receipts if file == "receipts" else inputs.proxy / file
    path.write_bytes(b"private-unverified")
    assert not _confirm(inputs, proof)
    inputs.destination = inputs.destination.with_name("second")
    _blocked(inputs)
    assert not inputs.destination.exists()


@pytest.mark.parametrize("bad_path", ["proxy", "receipts", "output", "root", "destination"])
def test_requires_absolute_paths(inputs, bad_path):
    setattr(inputs, bad_path, Path("private-relative"))
    assert _blocked(inputs) == "go_unsafe_path"


@pytest.mark.parametrize("parent", ["root", "proxy", "output"])
def test_staging_must_be_disjoint(inputs, parent):
    inputs.destination = getattr(inputs, parent) / "new"
    _blocked(inputs)
    assert not inputs.destination.exists()


def test_preserves_existing_directory_and_rolls_back_partial_writes(inputs, monkeypatch):
    inputs.destination.mkdir()
    marker = inputs.destination / "private-existing"
    marker.write_bytes(b"keep")
    assert _blocked(inputs) == "go_destination_exists" and marker.read_bytes() == b"keep"
    inputs.destination = inputs.destination.with_name("fresh")
    original = Path.open

    def fail(path, mode="r", *args, **kwargs):
        if mode == "xb" and path.is_relative_to(inputs.destination / "after"):
            assert (inputs.destination / "before" / "expected.json").is_file()
            raise OSError("private-error")
        return original(path, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", fail)
    assert _blocked(inputs) == "go_preparation_failed"
    assert not inputs.destination.exists() and marker.read_bytes() == b"keep"


@pytest.mark.parametrize("field", ["_MAX_TOTAL", "_MAX_MEMBERS", "_MAX_ZIP", "_MAX_EXPANDED", "_MAX_MODULES"])
def test_retaining_verified_bytes_respects_the_original_budgets(inputs, monkeypatch, field):
    monkeypatch.setattr(go_artifacts, field, 1)
    assert _blocked(inputs) == "go_artifact_limit"
    assert not inputs.destination.exists()
