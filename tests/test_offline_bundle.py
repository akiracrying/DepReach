"""A portable directory bound to a specific approved distribution and runner."""
import hashlib
import json
from pathlib import Path

import pytest

from scripts import offline_bundle as bundle, offline_install as install
from tests import test_release_check as artifacts


@pytest.fixture
def wheels(tmp_path, monkeypatch):
    folder = tmp_path / "source"
    folder.mkdir()
    artifacts.wheel(folder, extra={"scripts/offline_install.py": Path(install.__file__).read_bytes()})

    def forbid(*args, **kwargs):
        pytest.fail("The builder must not use a package manager or the network")

    # packaging.markers can probe for the operating system on Windows.
    from packaging.markers import default_environment
    default_environment()
    monkeypatch.setattr("socket.socket.connect", forbid)
    monkeypatch.setattr("subprocess.Popen", forbid)
    return folder


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_transfer_and_check_at_a_different_path(wheels, capsys, tmp_path):
    target = tmp_path / "offline bundle"
    args = ["--wheelhouse", str(wheels), "--output", str(target)]
    assert bundle.main(args) == 0
    data = json.loads(capsys.readouterr().out)
    assert data == {"version": "1.2.3", "wheels": 1, "platform": install.platform_id(), "node": False,
                    "manifest_sha256": _sha(target / "manifest.json"),
                    "installer_sha256": _sha(Path(install.__file__))}
    assert _sha(target / "wheels" / artifacts.WHEEL) == _sha(wheels / artifacts.WHEEL)
    assert str(tmp_path).encode() not in (target / "manifest.json").read_bytes()
    rows = install._verify(target, data["manifest_sha256"])
    assert [row["name"] for row in rows] == ["depreach"]
    duplicate = bundle.build(wheels, tmp_path / "duplicate")
    assert duplicate == data
    with pytest.raises(SystemExit) as exc:
        bundle.main(args)
    assert exc.value.code == 2 and _sha(target / "manifest.json") == data["manifest_sha256"]


@pytest.mark.parametrize("problem", ["node_without_extra", "wrong_installer", "incomplete_record", "missing_dependency",
                                     "source_subdirectory", "sdist"])
def test_inputs_are_rejected_before_delivery(wheels, tmp_path, problem):
    target = tmp_path / "output"
    if problem == "wrong_installer":
        artifacts.wheel(wheels, extra={"scripts/offline_install.py": b"raise SystemExit(0)"})
    elif problem == "incomplete_record":
        artifacts.wheel(wheels, tamper=True)
    elif problem == "missing_dependency":
        artifacts.wheel(wheels, metadata=artifacts.METADATA.rstrip() + b"\nRequires-Dist: example==3\n\n")
    elif problem == "source_subdirectory":
        target = wheels / "output"
    elif problem == "sdist":
        (wheels / "other.tar.gz").write_bytes(b"not a wheel")
    with pytest.raises(ValueError):
        bundle.build(wheels, target, node=problem == "node_without_extra")
    assert not target.exists()


def test_changed_wheel_never_receives_a_manifest(wheels, monkeypatch, tmp_path):
    original = bundle._capture

    def change(folder, row):
        data = original(folder, row)
        (folder / row["filename"]).write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        return data

    monkeypatch.setattr(bundle, "_capture", change)
    target = tmp_path / "incomplete"
    with pytest.raises(ValueError, match="wheel_changed"):
        bundle.build(wheels, target)
    assert not (target / "manifest.json").exists()


@pytest.mark.parametrize("member", ["manifest.json", "install.py", "wheels/" + artifacts.WHEEL])
def test_one_byte_transfer_damage_fails_validation(wheels, tmp_path, member):
    target = tmp_path / "output"
    data = bundle.build(wheels, target)
    file = target / member
    with file.open("ab") as stream:
        stream.write(b"\n")
    with pytest.raises(install._Rejected):
        install._verify(target, data["manifest_sha256"])
