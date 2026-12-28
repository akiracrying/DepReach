"""A valid RECORD or a matching sdist cannot replace the CLI contract."""
import base64
import hashlib
import io
import tarfile
import zipfile
from pathlib import Path

import pytest

try:
    import tomllib
except ImportError:  # Python 3.10
    import tomli as tomllib

from scripts import release_check
from tests import test_release_check as fixtures


_ROOT = Path(__file__).resolve().parents[1]
_WHEEL_NOTICE = fixtures.INFO + "licenses/LICENSE"


def _notice():
    return (_ROOT / "LICENSE").read_bytes().replace(b"\r\n", b"\n")


def _check_notice(body):
    # Avoid assertion rewriting that could include notice text in a failure.
    if body is None:
        raise ValueError("Missing license notice")
    if body.replace(b"\r\n", b"\n") != _notice():
        raise ValueError("License notice differs from LICENSE")


def _check_wheel_notice(data):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = [item for item in archive.infolist() if item.filename == _WHEEL_NOTICE]
        if len(members) > 1:
            raise ValueError("Duplicate license notice")
        _check_notice(archive.read(members[0]) if members else None)


def _check_sdist_notice(data):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        members = [item for item in archive if item.name == fixtures.BASE + "/LICENSE"]
        if len(members) > 1:
            raise ValueError("Duplicate license notice")
        _check_notice(archive.extractfile(members[0]).read() if members and members[0].isreg() else None)


def test_distribution_license_configuration():
    project = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["project"]["license"] == "MIT"
    manifest = (_ROOT / "MANIFEST.in").read_text(encoding="utf-8").splitlines()
    assert any(line.startswith("include ") and "LICENSE" in line.split()[1:] for line in manifest)
    assert _notice().startswith(b"MIT License\n")


@pytest.mark.parametrize("case", ["lf", "crlf", "absent", "stale", "extra-byte"])
def test_distribution_notices_match_checkout(tmp_path, case):
    # Compare each archive to LICENSE even when both carry the same stale attribution.
    notice = _notice()
    body = {"lf": notice, "crlf": notice.replace(b"\n", b"\r\n"), "absent": None,
            "stale": b"MIT License\n\nSynthetic obsolete notice\n", "extra-byte": notice + b" "}[case]
    fixtures.wheel(tmp_path, extra={} if body is None else {_WHEEL_NOTICE: body})
    fixtures.sdist(tmp_path, extra={} if body is None else {"LICENSE": body})
    wheel = (tmp_path / fixtures.WHEEL).read_bytes()
    sdist = (tmp_path / fixtures.SDIST).read_bytes()
    if case in {"lf", "crlf"}:
        assert release_check._wheel(wheel, "1.2.3") == release_check._sdist(
            sdist, "1.2.3", fixtures.NOTES, fixtures.TEXT)
        _check_wheel_notice(wheel)
        _check_sdist_notice(sdist)
        return
    reason = "Missing license notice" if case == "absent" else "License notice differs from LICENSE"
    with pytest.raises(ValueError, match=f"^{reason}$"):
        _check_wheel_notice(wheel)
    with pytest.raises(ValueError, match=f"^{reason}$"):
        _check_sdist_notice(sdist)


def _entry_points():
    project = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    commands = project["project"]["scripts"]
    assert commands == {"depreach": "depreach:main", "depreach-review": "scripts.ai_review:main"}
    return ("[console_scripts]\n" + "".join(f"{key} = {value}\n" for key, value in commands.items())).encode()


def _wheel(files, entry_points):
    """Regenerate each hash to isolate missing files from a stale RECORD."""
    data = io.BytesIO()
    info = fixtures.INFO
    runtime = {**files, info + "METADATA": fixtures.METADATA,
               info + "WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}
    if entry_points is not None:
        runtime[info + "entry_points.txt"] = entry_points
    with zipfile.ZipFile(data, "w") as archive:
        rows = []
        for name, content in runtime.items():
            archive.writestr(name, content)
            digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).decode().rstrip("=")
            rows.append(f"{name},sha256={digest},{len(content)}\n")
        archive.writestr(info + "RECORD", "".join(rows) + info + "RECORD,,\n")
    return data.getvalue()


@pytest.mark.parametrize("missing", ["scripts/ci.py", "scripts/npm_cli.cjs", "scripts/python_pin_graph.py",
                                     "scripts/doctor.py", "scripts/doctor_sources.py", "scripts/uv_contract.py",
                                     "scripts/uv_fix.py", "scripts/uv_resolver.py", "scripts/wheelhouse.py",
                                     "scripts/offline_bundle.py", "scripts/offline_install.py"])
def test_same_omission_in_both_archives_is_still_a_release_error(tmp_path, monkeypatch, missing):
    files = fixtures.FILES.copy()
    monkeypatch.setattr(fixtures, "FILES", files)

    def check_sdist():
        fixtures.sdist(tmp_path)
        return release_check._sdist((tmp_path / fixtures.SDIST).read_bytes(), "1.2.3",
                                    fixtures.NOTES, fixtures.TEXT)

    assert release_check._wheel(_wheel(files, _entry_points()), "1.2.3") == check_sdist()
    del files[missing]
    with pytest.raises(ValueError):
        release_check._wheel(_wheel(files, _entry_points()), "1.2.3")
    with pytest.raises(ValueError):
        check_sdist()


@pytest.mark.parametrize("alter", [
    pytest.param(lambda data: None, id="absent"),
    pytest.param(lambda data: data.replace(b"console_scripts", b"gui_scripts"), id="wrong-group"),
    pytest.param(lambda data: data.replace(b"depreach:main", b"other:main"), id="wrong-command"),
    pytest.param(lambda data: data.replace(b"scripts.ai_review:main", b"other:main"), id="wrong-review"),
    pytest.param(lambda data: data.partition(b"depreach-review")[0], id="missing-review"),
    pytest.param(lambda data: data + b"depreach = other:main\n", id="duplicate-command"),
    pytest.param(lambda data: data + b"extra-command = other:main\n", id="undeclared-command"),
    pytest.param(lambda data: data.replace(b"depreach =", b"DepReach ="), id="changed-case"),
])
def test_wheel_must_install_both_declared_console_scripts(alter):
    valid = _entry_points()
    release_check._wheel(_wheel(fixtures.FILES, valid), "1.2.3")
    with pytest.raises(ValueError):
        release_check._wheel(_wheel(fixtures.FILES, alter(valid)), "1.2.3")
