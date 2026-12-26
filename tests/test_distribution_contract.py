"""A valid RECORD or a matching sdist cannot replace the CLI contract."""
import base64
import hashlib
import io
import zipfile
from pathlib import Path

import pytest

try:
    import tomllib
except ImportError:  # Python 3.10
    import tomli as tomllib

from scripts import release_check
from tests import test_release_check as fixtures


def _entry_points():
    project = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8"))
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
