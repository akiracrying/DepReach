"""Use real Cargo metadata from an isolated, authored, fully vendored workspace."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

import pytest

from scripts import ci, polyglot
from tests.test_ci import read, write
from tests.test_fleet import offline


_CARGO = Path(os.environ.get("DEPREACH_CARGO_SMOKE_BINARY", ""))
_RUSTC = Path(os.environ.get("DEPREACH_RUSTC_SMOKE_BINARY", ""))
pytestmark = pytest.mark.skipif(not (_CARGO.is_absolute() and _RUSTC.is_absolute()),
                                reason="requires explicitly provisioned Cargo and rustc")
_LINUX = "x86_64-unknown-linux-gnu"
_WINDOWS = "x86_64-pc-windows-msvc"
_OLD = "pkg:cargo/demo-codec@1.2.3"
_NEW = "pkg:cargo/demo-codec@2.0.0"
_WIN = "pkg:cargo/demo-win@1.0.0"
_EXTRA = "pkg:cargo/demo-extra@1.0.0"


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _crate(directory, name, version="1.0.0", declarations="", *, vendor=True):
    crate = directory / "vendor" / f"{name}-{version}" if vendor else directory
    (crate / "src").mkdir(parents=True)
    manifest = f'[package]\nname = "{name}"\nversion = "{version}"\nedition = "2021"\n{declarations}'
    files = {"Cargo.toml": manifest.encode(), "src/lib.rs": b'compile_error!("metadata only");\n'}
    for path, data in files.items():
        (crate / path).write_bytes(data)
    if vendor:
        write(crate / ".cargo-checksum.json", {
            "files": {name: _digest(data) for name, data in files.items()}, "package": None,
        })


@pytest.fixture(scope="module")
def exports(tmp_path_factory):
    root = tmp_path_factory.mktemp("private-cargo-export")
    home = root / "home"
    home.mkdir()
    env = {
        "CARGO_HOME": str(home), "CARGO_NET_OFFLINE": "true", "RUSTC": str(_RUSTC),
        "PATH": os.pathsep.join([str(_CARGO.parent), str(_RUSTC.parent)]),
        "HOME": str(home), "USERPROFILE": str(home), "TMP": str(home), "TEMP": str(home),
        "TMPDIR": str(home), "LANG": "C.UTF-8",
        **{key: os.environ[key] for key in ("SystemRoot", "SystemDrive") if key in os.environ},
    }
    (root / ".cargo").mkdir()
    (root / ".cargo/config.toml").write_text(
        '[source.crates-io]\nreplace-with = "local"\n[source.local]\ndirectory = "vendor"\n', encoding="utf-8")
    _crate(root, "demo-codec", "1.2.3", "[features]\ndecode = []\n")
    _crate(root, "demo-codec", "2.0.0")
    _crate(root, "demo-bridge", declarations="""
[dependencies]
renamed_codec = { package = "demo-codec", version = "=1.2.3", features = ["decode"] }
""")
    for name in ("demo-win", "demo-extra", "demo-shared"):
        _crate(root, name)
    for name in ("demo-dev", "demo-build"):
        _crate(root, name, declarations='[dependencies]\ndemo-shared = "=1.0.0"\n')
    _crate(root, "demo", vendor=False, declarations="""
[package.metadata.tuning]
scale = 0.25
[features]
extra = ["dep:demo-extra"]
[dependencies]
demo-codec = "=2.0.0"
demo-bridge = "=1.0.0"
demo-extra = { version = "=1.0.0", optional = true }
[dev-dependencies]
demo-dev = "=1.0.0"
[build-dependencies]
demo-build = "=1.0.0"
[target.'cfg(windows)'.dependencies]
demo-win = "=1.0.0"
demo-dev = "=1.0.0"
""")
    (root / "build.rs").write_bytes(b'compile_error!("metadata only");\n')

    def metadata(*args):
        run = subprocess.run([_CARGO, "metadata", "--offline", "--format-version", "1", *args],
                             cwd=root, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        assert run.returncode == 0, run.stderr.decode(errors="replace")
        return run.stdout

    metadata()  # Create Cargo.lock without running any build scripts.
    snapshots = {(target, extra): metadata("--locked", "--filter-platform", target,
                                          *(["--features", "extra"] if extra else []))
                 for target, extra in ((_LINUX, False), (_LINUX, True), (_WINDOWS, False))}
    return root / "Cargo.lock", snapshots


@pytest.mark.parametrize("target,extra", [(_LINUX, False), (_LINUX, True), (_WINDOWS, False)])
def test_cargo_selected_graph(exports, target, extra):
    from scripts.cargo_graph import select

    lock, snapshots = exports
    bom = polyglot.read_lock(lock)
    refs = {row["purl"]: row["bom-ref"] for row in bom["components"]}
    assert {_WIN, _EXTRA, _OLD, _NEW} <= refs.keys()
    graph = select(json.loads(snapshots[target, extra]), polyglot.tomllib.loads(lock.read_text("utf-8")), bom)
    packages = {row["purl"]: row for row in graph["packages"]}
    assert (_WIN in packages) == (target == _WINDOWS)
    assert (_EXTRA in packages) == extra
    assert graph["root"]["features"] == (["extra"] if extra else [])
    assert packages[_OLD]["features"] == ["decode"] and packages[_NEW]["features"] == []
    assert packages[_OLD]["scopes"] == packages[_NEW]["scopes"] == ["normal"]
    # Cargo can retain a Windows-only normal dep_kind alongside a dev
    # edge even for Linux. Never infer that both kinds are active.
    mixed = any(edge["alias"] == "demo_dev" and edge["target"] for edge in graph["edges"])
    uncertain = ["unknown"] if mixed else []
    assert packages["pkg:cargo/demo-dev@1.0.0"]["scopes"] == ["dev", *uncertain]
    assert packages["pkg:cargo/demo-build@1.0.0"]["scopes"] == ["build"]
    assert packages["pkg:cargo/demo-shared@1.0.0"]["scopes"] == ["build", "dev", *uncertain]
    assert all(row["ref"] == refs[purl] for purl, row in packages.items())
    assert {"from": refs["pkg:cargo/demo-bridge@1.0.0"], "to": refs[_OLD],
            "alias": "renamed_codec", "kind": "normal", "target": None} in graph["edges"]
    if target == _WINDOWS:
        assert {"from": "depreach:root", "to": refs[_WIN], "alias": "demo_win",
                "kind": "normal", "target": "cfg(windows)"} in graph["edges"]


@pytest.mark.parametrize("case", ["missing_edge", "wrong_version"])
def test_cargo_inconsistent_export(exports, case):
    from scripts.cargo_graph import select

    lock, snapshots = exports
    metadata = json.loads(snapshots[_LINUX, False])
    ids = {(row["name"], row["version"]): row["id"] for row in metadata["packages"]}
    bridge, = (node for node in metadata["resolve"]["nodes"] if node["id"] == ids["demo-bridge", "1.0.0"])
    if case == "missing_edge":
        bridge["deps"].clear()
    else:
        # A real package in this lock, but never a dependency of this bridge.
        other = ids["demo-codec", "2.0.0"]
        bridge["dependencies"] = [other]
        bridge["deps"][0]["pkg"] = other
    with pytest.raises(ValueError):
        select(metadata, polyglot.tomllib.loads(lock.read_text("utf-8")), polyglot.read_lock(lock))


@pytest.mark.parametrize("target,stale", [(_LINUX, False), (_WINDOWS, False), (_LINUX, True)])
def test_cargo_build_review(exports, tmp_path, offline, target, stale):
    source, snapshots = exports
    inventory = tmp_path / "inventory"
    inventory.mkdir()
    lock = source.read_bytes()
    (inventory / "Cargo.lock").write_bytes(lock)
    metadata = tmp_path / "metadata.json"
    metadata.write_bytes(snapshots[target, stale])
    build = write(tmp_path / "build.json", {
        "schema": 1, "lock_sha256": _digest(lock), "target": target,
        "metadata_sha256": _digest(snapshots[target, False]),
    })
    db = write(tmp_path / "advisories.json", [
        {"id": identifier, "database_specific": {"severity": "HIGH"},
         "affected": [{"package": {"ecosystem": "crates.io", "name": name}, "versions": [version]}]}
        for identifier, name, version in (("TEST-OLD", "demo-codec", "1.2.3"), ("TEST-WIN", "demo-win", "1.0.0"))
    ])
    out = tmp_path / "report"
    code = ci.main([str(inventory), "--offline", "--advisories", str(db), "--cargo-metadata", str(metadata),
                    "--cargo-build", str(build), "--fail-on", "any", "-o", str(out)])
    summary = read(out / "summary.json")
    if stale:
        assert code == summary["exit_code"] == 4 and summary["errors"]
        return
    assert code == summary["exit_code"] == 1 and not summary["errors"], summary
    project, = summary["projects"]
    selected = project["cargo_build"]
    assert selected["target"] == target
    assert selected["metadata_sha256"] == _digest(metadata.read_bytes())
    findings = {finding["purl"]: finding for finding in read(out / "findings.json")}
    assert findings.keys() == {_OLD, _WIN}
    for purl, finding in findings.items():
        proof = finding["cargo_build_evidence"]
        active = purl == _OLD or target == _WINDOWS
        assert proof["status"] == ("selected" if active else "not_in_selection")
        assert proof["target"] == target and bool(proof["packages"]) == active
        assert proof["packages"] == [entry for entry in selected["packages"] if entry["purl"] == purl]
        assert finding["reachability"]["status"] == "unsupported"
        assert finding["reachability"]["is_reachable"] is None
    for path in out.rglob("*"):
        if path.is_file():
            assert b"private-cargo-export" not in path.read_bytes()
