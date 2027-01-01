"""Exercise Spring discovery on authored archives with no source or JVM."""
import hashlib
from pathlib import Path
import zipfile

import pytest

from scripts import spring_entries
from tests.test_ci import read, write
from tests.test_ci_resolved_exports import _jar, _MAVEN
from tests.test_fleet import offline
from tests.test_jvm_gradle import _prepare, _digest
from tests.test_spring_annotations import _bytes, GET

pytestmark = pytest.mark.usefixtures("offline")


def _build(root, classes=None, *, library=False):
    argv = _prepare(root, mode="unused")
    doc = read(root / "review.json")
    jars = root / "jars"
    artifact = doc["classpath"][0] if library else doc["entry"]
    jar = jars / artifact["file"]
    with zipfile.ZipFile(jar, "a") as out:
        for owner, raw in (classes if classes is not None else {"client/Handler": _bytes()}).items():
            out.writestr(owner + ".class", raw)
    artifact["sha256"] = _digest(jar)
    gateway = _jar("gateway", "2.0.0", _jar("codec", "1.2.3", scope="runtime"))
    path = write(root / "maven" / _MAVEN, _jar("app", "1.0.0", gateway, scope=""))
    doc.update(schema_version=1, input_sha256=_digest(path))
    del doc["gradle_build_sha256"]
    argv = [str(path.parent), *argv[1:4], *argv[8:]]
    catalog = write(root / "review.json", doc)
    return dict(path=path, jars=jars, catalog=catalog, output=Path(argv[-1])), argv


def test_discovery_uses_exact_application_bytes(tmp_path):
    raw = _bytes(literal=True)
    args, _ = _build(tmp_path, {"client/Handler": raw})
    result = spring_entries.discover(**args)
    assert result["candidates"] == [dict(owner="client/Handler", name="handle", descriptor="()V",
                                         mapping=GET, verb="GET", class_sha256=hashlib.sha256(raw).hexdigest())]
    assert result["registration_proven"] is result["runtime_proven"] is False
    assert result["is_reachable"] is None and "private-route" not in repr(result)


@pytest.mark.parametrize("options", [{"flags": f} for f in (2, 9, 0x41, 0x401, 0x101, 0x1001)] +
                         [{"generated": True}, {"controller": None}])
def test_exclude_unsupported_declarations(tmp_path, options):
    args, _ = _build(tmp_path, {"client/Handler": _bytes(**options)})
    assert not spring_entries.discover(**args)["candidates"]


def test_ignore_library_controller(tmp_path):
    args, _ = _build(tmp_path, library=True)
    assert not spring_entries.discover(**args)["candidates"]


def test_reject_duplicate_owner_across_artifacts(tmp_path):
    args, _ = _build(tmp_path, {"client/Gateway": _bytes(owner="client/Gateway")})
    with pytest.raises(ValueError):
        spring_entries.discover(**args)
