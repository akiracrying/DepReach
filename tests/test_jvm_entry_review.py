"""Construct bytecode and archives in memory. Never invoke a JVM."""
from copy import deepcopy
import hashlib
from pathlib import Path
import zipfile

import pytest

from scripts import ci, jvm_entry_review
from tests.test_ci import read, write
from tests.test_ci_resolved_exports import _jar, _MAVEN
from tests.test_fleet import offline
from tests.test_jvm_class import _CALL, _CP, _RETURN, _class, _utf
from tests.test_jvm_gradle import _prepare, _digest

pytestmark = pytest.mark.usefixtures("offline")


def _fixture(root, *, mode="path"):
    argv = _prepare(root, mode="unused")
    doc = read(root / "review.json")
    jar = root / "jars/app.jar"
    pool = list(_CP)
    pool[0], pool[4] = _utf(b"client/Handler"), _utf(b"handle")
    if mode == "gap":
        pool[7] = _utf(b"client/Missing")
    raw = _class(_RETURN if mode == "idle" else b"\x04" + _CALL + _RETURN, pool=pool)
    with zipfile.ZipFile(jar, "a") as out:
        out.writestr("client/Handler.class", raw)
    doc["entry"]["sha256"] = _digest(jar)
    gateway = _jar("gateway", "2.0.0", _jar("codec", "1.2.3", scope="runtime"))
    path = write(root / "maven" / _MAVEN, _jar("app", "1.0.0", gateway, scope=""))
    doc.update(schema_version=1, input_sha256=_digest(path))
    del doc["gradle_build_sha256"]
    argv = [str(path.parent), *argv[1:4], *argv[8:]]
    catalog = write(root / "review.json", doc)
    assert ci.main(argv) == 1
    output = Path(argv[-1])
    project, = read(output / "summary.json")["projects"]
    findings = read(output / "findings.json")
    pin = dict(owner="client/Handler", name="handle", descriptor="()V", class_sha256=hashlib.sha256(raw).hexdigest(),
               fingerprint=findings[0]["fingerprint"], review_sha256=_digest(catalog), input_sha256=_digest(path))
    return dict(path=path, jars=jar.parent, catalog=catalog, output=output, project=project,
                findings=findings, pin=pin), argv


@pytest.mark.parametrize("mode,status", [("path", "path_found"), ("idle", "no_path_found"), ("gap", "unknown")])
def test_conditional_entry_leaves_main_unchanged(tmp_path, mode, status):
    args, _ = _fixture(tmp_path, mode=mode)
    before = deepcopy(args)
    result = jvm_entry_review.review(**args)
    assert args == before and args["findings"][0]["jvm_call_evidence"]["status"] == "no_path_found"
    assert result["status"] == status and result["is_reachable"] is None
    assert result["registration_proven"] is result["runtime_proven"] is False
    assert result["reasons"] == (["unresolved_call"] if mode == "gap" else [])
    if mode == "path":
        witness, = result["witnesses"]
        assert witness["component_ref"] == args["findings"][0]["component_refs"][0]
        assert [step["name"] for step in witness["steps"]] == ["handle", "encode"]


@pytest.mark.parametrize("field", ["descriptor", "owner", "class_sha256", "review_sha256", "input_sha256",
                                   "fingerprint", "dependency", "main"])
def test_wrong_entry_rejected(tmp_path, field):
    args, _ = _fixture(tmp_path)
    if field in {"dependency", "main"}:
        owner, name, descriptor, jar = (("sample/Codec", "encode", "(I)V", "codec.jar") if field == "dependency"
                                        else ("sample/Transit", "main", "([Ljava/lang/String;)V", "app.jar"))
        with zipfile.ZipFile(args["jars"] / jar) as source:
            digest = hashlib.sha256(source.read(owner + ".class")).hexdigest()
        args["pin"].update(owner=owner, name=name, descriptor=descriptor, class_sha256=digest)
    else:
        args["pin"][field] = "(J)V" if field == "descriptor" else "0" * 64
    with pytest.raises(ValueError, match="Invalid JVM entry review"):
        jvm_entry_review.review(**args)
