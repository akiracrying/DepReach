"""Synthetic wheel and CLI checks. Only opt-in Linux CI executes the fixture code."""
import base64
import csv
import hashlib
import io
import json
import os
import re
import sys
import tempfile
import zipfile
from email.parser import BytesHeaderParser
from pathlib import Path

import pytest
from packaging.requirements import Requirement

from scripts import ci, gitlab_sca, isolated_tests


BEFORE = b"demo==1.0\n"
AFTER = b"demo==1.1\n"
IMAGE_ENV = "DEPREACH_PYTHON_SMOKE_IMAGE"
_PYTEST_WHEELS = "DEPREACH_PYTEST_SMOKE_WHEELS"
_SHA = re.compile(r"[a-f0-9]{64}")
_LINUX_DEPENDENCY = 'demo-helper==2.0; sys_platform == "linux"'


def _wheel(directory, version, *, name="demo", broken=False, dependency=None):
    """Write a deterministic, pure Python wheel without invoking any build tools."""
    filename = f"{name}-{version}-py3-none-any.whl"
    info = f"{name}-{version}.dist-info"
    # Omit this requirement from the release index. The package itself
    # doesn't import it, so a runner ignoring wheel metadata would pass.
    requires = f"Requires-Dist: {dependency}\n" if dependency else ""
    members = {
        f"{name}/__init__.py": (
            f'__version__ = "{version}"\n\ndef answer():\n    return {41 if broken else 42}\n'
        ).encode(),
        f"{info}/METADATA": (
            f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\nRequires-Python: >=3.10\n{requires}\n"
        ).encode(),
        f"{info}/WHEEL": (
            b"Wheel-Version: 1.0\nGenerator: depreach-fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n\n"
        ),
    }
    record = io.StringIO(newline="")
    writer = csv.writer(record, lineterminator="\n")
    for path, data in members.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
        writer.writerow((path, "sha256=" + digest, len(data)))
    writer.writerow((f"{info}/RECORD", "", ""))
    members[f"{info}/RECORD"] = record.getvalue().encode()
    with zipfile.ZipFile(directory / filename, "x") as wheel:
        for path, data in members.items():
            member = zipfile.ZipInfo(path, (2025, 1, 1, 0, 0, 0))
            member.create_system = 3
            member.external_attr = 0o100644 << 16
            wheel.writestr(member, data)
    return _release(name, version, filename, (directory / filename).read_bytes(), [], ">=3.10")


def _release(name, version, filename, raw, requires_dist, requires_python):
    key = hashlib.blake2b(raw, digest_size=32).hexdigest()
    return {
        "info": {"name": name, "version": version, "requires_dist": requires_dist, "requires_python": requires_python,
                 "yanked": False},
        "urls": [{
            "filename": filename, "packagetype": "bdist_wheel", "python_version": "py3",
            "requires_python": requires_python, "yanked": False, "size": len(raw),
            "digests": {"sha256": hashlib.sha256(raw).hexdigest(), "blake2b_256": key},
            "url": f"https://files.pythonhosted.org/packages/{key[:2]}/{key[2:4]}/{key[4:]}/{filename}",
        }],
    }


def _tests(scenario):
    # This is data for the disposable checker, never imported on the host.
    prefix = """import unittest
from pathlib import Path
import demo

class VersionTest(unittest.TestCase):
    def check_contract(self):
        manifest = Path(__file__).resolve().parents[1] / "requirements.txt"
        pins = manifest.read_text().splitlines()
        self.assertEqual(pins[0], "demo==" + demo.__version__)
        if len(pins) > 1:
            import helper
            self.assertEqual(pins[1], "helper==" + helper.__version__)
        self.assertEqual(demo.answer(), 42)
"""
    if scenario == "empty":
        return prefix
    if scenario == "skipped":
        return prefix + """
    @unittest.skip("fixture intentionally skipped")
    def test_contract(self):
        self.fail("unreachable")
"""
    if scenario == "changed":
        # Both outcomes pass one real test. Only the test identity changes.
        return prefix + """
    if demo.__version__ == "1.0":
        def test_previous_contract(self):
            self.check_contract()
    else:
        def test_updated_contract(self):
            self.check_contract()
"""
    return prefix + """
    def test_contract(self):
        self.check_contract()
"""


def _pins(scenario):
    helper = b"helper==1\n" if scenario == "conflicting_after" else b""
    return BEFORE + helper, AFTER + helper


def _fixture(tmp_path, scenario):
    root = tmp_path / "project"
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    (root / "tests").mkdir(parents=True)
    (root / "requirements.txt").write_bytes(_pins(scenario)[0])
    if scenario == "shadowed_wheel":
        # With an unpackaged tests directory, unittest discovery puts it first on sys.path.
        # This local copy satisfies the original contract but cannot follow the updated pin.
        (root / "tests/demo").mkdir()
        (root / "tests/demo/__init__.py").write_bytes(b'__version__ = "1.0"\n\ndef answer():\n    return 42\n')
    else:
        (root / "tests" / "__init__.py").write_bytes(b"")
    (root / "tests" / "test_version.py").write_text(_tests(scenario), encoding="utf-8")
    dependencies = {
        "missing_before": (_LINUX_DEPENDENCY, None),
        "missing_after": (None, _LINUX_DEPENDENCY),
        "conflicting_after": ("helper>=1", "helper>=2"),
    }
    original, updated = dependencies.get(scenario, (None, None))
    releases = [_wheel(wheels, "1.0", dependency=original),
                _wheel(wheels, "1.1", dependency=updated, broken=scenario == "regression")]
    if scenario == "conflicting_after":
        releases.append(_wheel(wheels, "1", name="helper"))
    metadata = tmp_path / "releases.json"
    metadata.write_text(json.dumps(releases), encoding="utf-8")
    osv = tmp_path / "advisories.json"
    osv.write_text(json.dumps([{
        "id": "TEST-1", "affected": [{"package": {"name": "demo", "ecosystem": "PyPI"},
                                      "ranges": [{"type": "ECOSYSTEM",
                                                  "events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}],
    }]), encoding="utf-8")
    return root, wheels, [str(root), "--offline", "--advisories", str(osv), "--releases", str(metadata)]


def _json(path):
    return json.loads(path.read_bytes())


def _src_fixture(tmp_path, scenario):
    """Use only the five pre-provisioned, hash-pinned runner distributions."""
    root, wheels, args = _fixture(tmp_path, scenario)
    runner = Path(os.environ[_PYTEST_WHEELS])
    index = tmp_path / "releases.json"
    releases = _json(index)
    pins = []
    lock = Path(__file__).with_name("fixtures") / "pytest-smoke.txt"
    for line in lock.read_text(encoding="ascii").splitlines():
        pin, checksum = line.split(" --hash=sha256:")
        name, version = pin.split("==")
        assert re.fullmatch(r"[a-z0-9]+", name) and re.fullmatch(r"\d+(?:\.\d+)+", version)
        filename = f"{name}-{version}-py3-none-any.whl"
        raw = (runner / filename).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == checksum
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            data = archive.read(f"{name}-{version}.dist-info/METADATA")
        metadata = BytesHeaderParser().parsebytes(data)
        assert (metadata["Name"].lower(), metadata["Version"]) == (name, version)
        releases.append(_release(name, version, filename, raw, metadata.get_all("Requires-Dist", []),
                                 metadata["Requires-Python"]))
        (wheels / filename).write_bytes(raw)
        pins.append(pin)
    assert len(set(pins)) == 5
    index.write_text(json.dumps(releases), encoding="utf-8")
    suffix = "".join(pin + "\n" for pin in pins).encode("ascii")
    (root / "requirements.txt").write_bytes(BEFORE + suffix)
    (root / "pyproject.toml").write_bytes(b'[tool.pytest.ini_options]\npythonpath = ["src"]\n')
    (root / "src/shop").mkdir(parents=True)
    (root / "src/shop/__init__.py").write_bytes(b"import demo\n\ndef total():\n    return demo.answer()\n")
    (root / "tests/test_version.py").write_bytes(b"""from pathlib import Path
import shop

def test_from_src():
    assert Path(shop.__file__).resolve() == Path("/work/src/shop/__init__.py")
    assert shop.total() == 42
""")
    return root, wheels, args, BEFORE + suffix, AFTER + suffix


@pytest.mark.skipif(not os.getenv(_PYTEST_WHEELS), reason="requires the pinned pytest smoke wheelhouse")
def test_pytest_src_inputs_pass_offline_checker_inspection(tmp_path, monkeypatch):
    from scripts import check_python
    from scripts.checked_wheels import prepare_wheels
    from scripts.ci_data import Releases
    from scripts.ci_profile import detect_profile

    def forbidden(*args, **kwargs):
        pytest.fail("Inspect only the staged bytes without installation, project execution or network")

    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("socket.socket.connect", forbidden)
    root, wheels, _, before, after = _src_fixture(tmp_path, "passing")
    assert detect_profile(root)[0] == "pytest"
    staged = tmp_path / "staged"
    releases = Releases(snapshot=tmp_path / "releases.json")
    result = prepare_wheels(before, after, staged, lookup_release=releases.lookup,
                            wheelhouse=wheels, download=False)
    assert result["status"] == "prepared", result
    for side, pins in (("before", before), ("after", after)):
        monkeypatch.setattr(check_python, "_WHEELS", staged / side)
        verified = check_python._verified_pins()
        assert verified == dict(pin.split("==") for pin in pins.decode().splitlines())
        assert check_python.pytest_source(root, verified) == root / "src"


@pytest.mark.parametrize("scenario,missing_in", [
    ("passing", None), ("missing_before", "1.0"), ("missing_after", "1.1"), ("conflicting_after", None),
])
def test_offline_proposal_and_wheel_records_without_execution(tmp_path, monkeypatch, scenario, missing_in):
    from scripts import check_python
    from scripts.checked_wheels import prepare_wheels
    from scripts.ci_data import Releases

    def forbidden(*args, **kwargs):
        pytest.fail("No network, package execution or container calls in the offline fixture check")

    monkeypatch.setattr("subprocess.Popen", forbidden)
    if sys.platform == "win32":
        # Avoid CPython's optional shell-based "ver" probe when packaging
        # first asks for the marker environment.
        info = sys.getwindowsversion()
        os_version = f"{info.major}.{info.minor}.{info.build}"
        monkeypatch.setattr("platform.win32_ver", lambda: (str(info.major), os_version, info.service_pack, ""))
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setitem(sys.modules, "demo", None)
    monkeypatch.setitem(sys.modules, "helper", None)
    root, wheels, args = _fixture(tmp_path, scenario)
    before, after = _pins(scenario)
    assert (root / "tests" / "test_version.py").read_text(encoding="utf-8") == _tests("passing")
    for release in _json(tmp_path / "releases.json"):
        name, version = release["info"]["name"], release["info"]["version"]
        assert release["info"]["requires_dist"] == []
        artifact, = release["urls"]
        path = wheels / artifact["filename"]
        assert path.stat().st_size == artifact["size"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == artifact["digests"]["sha256"]
        record = f"{name}-{version}.dist-info/RECORD"
        with zipfile.ZipFile(path) as wheel:
            headers = BytesHeaderParser().parsebytes(wheel.read(f"{name}-{version}.dist-info/METADATA"))
            requirements = headers.get_all("Requires-Dist", [])
            if version == missing_in:
                requirement, = map(Requirement, requirements)
                assert requirement.name == "demo-helper"
                assert requirement.marker.evaluate({"sys_platform": "linux"})
                assert not requirement.marker.evaluate({"sys_platform": "win32"})
            elif scenario == "conflicting_after" and name == "demo":
                requirement, = map(Requirement, requirements)
                assert requirement.name == "helper" and requirement.marker is None
                assert ("1" in requirement.specifier) == (version == "1.0")
            else:
                assert not requirements
            rows = list(csv.reader(io.StringIO(wheel.read(record).decode())))
            assert [member for member, *_ in rows] == wheel.namelist()
            assert rows[-1] == [record, "", ""]
            for member, digest, size in rows[:-1]:
                data = wheel.read(member)
                algorithm, encoded = digest.split("=", 1)
                assert algorithm == "sha256" and len(data) == int(size)
                assert base64.urlsafe_b64decode(encoded + "=") == hashlib.sha256(data).digest()
    out = tmp_path / "proposal"
    assert ci.main([*args, "-o", str(out)]) == 0
    proposal = _json(out / "project-0001" / "proposal.json")
    assert proposal["status"] == "proposed" and proposal["apply_eligible"]
    assert proposal["project_tests"] == "not_run"
    assert proposal["rescan"]["status"] == "passed" and not proposal["rescan"]["remaining"]
    assert proposal["before_sha256"] == hashlib.sha256(before).hexdigest()
    assert proposal["after_sha256"] == hashlib.sha256(after).hexdigest()
    assert proposal["actions"][0]["wheel_filename"] == "demo-1.1-py3-none-any.whl"
    assert not _json(out / "summary.json")["applied"]
    assert (root / "requirements.txt").read_bytes() == before
    # Validate the trusted input stage too. Only the gated tests below may
    # install packages or run the project, in their disposable containers.
    releases = Releases(snapshot=tmp_path / "releases.json")
    staged = tmp_path / "staged"
    result = prepare_wheels(before, after, staged, lookup_release=releases.lookup,
                            wheelhouse=wheels, download=False)
    assert result["status"] == "prepared", result
    for side, pins in (("before", before), ("after", after)):
        expected = dict(pin.split("==") for pin in pins.decode().splitlines())
        locked = []
        for name, version in expected.items():
            artifact = releases.lookup(name, version)["urls"][0]
            locked.append(f"{name}=={version} --hash=sha256:{artifact['digests']['sha256']}\n")
        assert (staged / side / "locked.txt").read_bytes() == "".join(locked).encode()
        # Both sets of wheels must pass the checker's static inspection.
        # Resolving active markers and version constraints is left to Linux CI.
        monkeypatch.setattr(check_python, "_WHEELS", staged / side)
        assert check_python._verified_pins() == expected


def _passed(side):
    assert side["status"] == "passed" and side["exit_code"] == 0
    assert side["tests"] == 1 and _SHA.fullmatch(side["suite_sha256"])


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv(IMAGE_ENV) or not os.getenv(_PYTEST_WHEELS),
                    reason="requires the Linux Docker Python checker and pinned pytest smoke wheelhouse")
@pytest.mark.parametrize("scenario", ["passing", "regression"])
def test_pytest_src_layout_linux_smoke(tmp_path, scenario):
    root, wheels, args, original, updated = _src_fixture(tmp_path, scenario)
    manifest = root / "requirements.txt"
    previous = manifest.stat()
    unchanged = {path: path.read_bytes() for path in root.rglob("*") if path.is_file() and path != manifest}
    out = tmp_path / "checked"
    code = ci.main([*args, "--verify-python", "pytest", "--wheelhouse", str(wheels),
                    "--verify-image", os.environ[IMAGE_ENV], "--apply", "-o", str(out)])
    summary = _json(out / "summary.json")
    passing = scenario == "passing"
    assert code == (0 if passing else 3), summary
    checks = _json(out / "verification.json")
    assert checks["wheel_preparation"]["status"] == "prepared"
    assert checks["status"] == summary["verification"]
    before, after = checks["before"], checks["after"]
    assert before["snapshot_sha256"] != after["snapshot_sha256"]
    _passed(before)
    suite = hashlib.sha256(b'["tests/test_version.py::test_from_src"]').hexdigest()
    assert before["suite_sha256"] == suite
    proposal = _json(out / "project-0001/proposal.json")
    assert proposal["apply_eligible"] is passing and proposal["project_tests"] == checks["status"]
    assert all(path.read_bytes() == data for path, data in unchanged.items())
    if passing:
        _passed(after)
        assert checks["status"] == "passed" and not checks["reasons"] and after["suite_sha256"] == suite
        assert summary["python_checks"] == {"profile": "pytest", "tests": 1, "suite_sha256": suite}
        assert summary["applied"] == ["requirements.txt"] and manifest.read_bytes() == updated
        rescan = tmp_path / "rescan"
        assert ci.main([*args, "--fail-on", "any", "-o", str(rescan)]) == 0
        assert not _json(rescan / "findings.json")
    else:
        assert checks["status"] == "failed" and checks["reasons"] == ["after_failed"]
        assert after["status"] == "failed" and after["exit_code"] > 0
        assert not summary["applied"] and "python_checks" not in summary
        assert manifest.read_bytes() == original
        assert manifest.stat().st_ino == previous.st_ino and manifest.stat().st_mtime_ns == previous.st_mtime_ns


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv(IMAGE_ENV),
                    reason="requires an explicitly provisioned local Linux Docker Python checker image")
@pytest.mark.parametrize("scenario", [
    "passing", "regression", "empty", "skipped", "changed", "missing_before", "missing_after", "conflicting_after",
])
def test_python_checker_linux_smoke(tmp_path, scenario):
    root, wheels, args = _fixture(tmp_path, scenario)
    original_pins, updated_pins = _pins(scenario)
    pin = root / "requirements.txt"
    original = pin.stat()
    out = tmp_path / "checked"
    code = ci.main([*args, "--verify-python", "unittest", "--wheelhouse", str(wheels),
                    "--verify-image", os.environ[IMAGE_ENV], "--apply", "-o", str(out)])
    summary = _json(out / "summary.json")
    assert code == (0 if scenario == "passing" else 3), summary
    verification = _json(out / "verification.json")
    assert summary["verification"] == verification["status"]
    assert verification["wheel_preparation"]["status"] == "prepared"
    before, after = verification["before"], verification["after"]
    assert before["snapshot_sha256"] != after["snapshot_sha256"]
    if scenario == "passing":
        _passed(before)
        _passed(after)
        assert before["suite_sha256"] == after["suite_sha256"]
        assert verification["status"] == "passed" and not verification["reasons"]
        assert summary["applied"] == ["requirements.txt"] and pin.read_bytes() == updated_pins
        rescan = tmp_path / "rescan"
        assert ci.main([*args, "--fail-on", "any", "-o", str(rescan)]) == 0
        assert _json(rescan / "findings.json") == []
        assert _json(rescan / "summary.json")["projects"][0]["packages"] == ["pkg:pypi/demo@1.1"]
        return
    assert not summary["applied"] and pin.read_bytes() == original_pins
    assert pin.stat().st_mtime_ns == original.st_mtime_ns and pin.stat().st_ino == original.st_ino
    if scenario in {"empty", "skipped", "missing_before"}:
        assert verification["status"] == "blocked" and verification["reasons"] == ["before_failed"]
        assert before["status"] == "failed" and before["exit_code"] > 0
        assert after["status"] == "not_run" and after["exit_code"] is None
    elif scenario in {"regression", "missing_after", "conflicting_after"}:
        _passed(before)
        assert verification["status"] == "failed" and verification["reasons"] == ["after_failed"]
        assert after["status"] == "failed" and after["exit_code"] > 0
    else:
        _passed(before)
        _passed(after)
        assert before["suite_sha256"] != after["suite_sha256"]
        assert verification["status"] == "blocked" and verification["reasons"] == ["test_suite_changed"]


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv(IMAGE_ENV),
                    reason="requires an explicitly provisioned local Linux Docker Python checker image")
@pytest.mark.parametrize("scenario", ["passing", "bad_before", "bad_after", "empty", "skipped", "early_exit", "shadow"])
def test_python_migration_linux_smoke(tmp_path, scenario):
    """The ordinary suite alone passes even when the separate example fails."""
    from scripts.ci_data import Releases
    from scripts.isolated_tests import confirm, run_checks
    from scripts.migration import regression_case

    root, wheels, _ = _fixture(tmp_path, "passing")
    normal_test = root / "tests" / "test_version.py"
    normal_test.write_text(_tests("passing").replace(
        "self.check_contract()", 'self.check_contract()\n        import sys\n        self.assertNotIn("app", sys.modules)'
    ), encoding="utf-8")
    case = regression_case({"file": "app.py", "wrapper": "convert", "args": ["hello"], "expected": "HELLO"})
    before = (b"import demo\n\ndef convert(value):\n"
              b"    return value.upper() if demo.__version__ == '1.0' else value\n")
    after = before.replace(b"'1.0'", b"'1.1'")
    if scenario == "bad_before":
        before = before.replace(b"upper", b"lower")
    if scenario == "bad_after":
        after = after.replace(b"upper", b"lower")
    if scenario == "empty":
        case = b"import app\n"
    if scenario == "skipped":
        case = case.replace(b"    def test_contract", b"    @unittest.skip('skip')\n    def test_contract")
    if scenario == "early_exit":
        before = b"import os\nos._exit(0)\n"
    if scenario == "shadow":
        (root / "app").mkdir()
        (root / "app" / "__init__.py").write_bytes(before)
    app = root / "app.py"
    app.write_bytes(before)
    updates = [(root / "requirements.txt", BEFORE, AFTER), (app, before, after)]
    options = dict(image=os.environ[IMAGE_ENV], timeout=90, exclude=(), wheelhouse=wheels,
                   python_profile="unittest", regression=case,
                   lookup_release=Releases(snapshot=tmp_path / "releases.json").lookup)
    report = run_checks(root, updates, **options)
    assert all(path.read_bytes() == raw for path, raw, _ in updates)
    assert not (root / "regression.py").exists() and report["wheel_preparation"]["status"] == "prepared"
    digest = hashlib.sha256(case).hexdigest()
    assert report["regression_sha256"] == digest
    if scenario == "passing":
        assert report["status"] == "passed", report
        assert confirm(root, updates, report, **options) == report["verified_inputs"]
        suite = hashlib.sha256(b'["tests.test_version.VersionTest.test_contract"]').hexdigest()
        for side in ("before", "after"):
            _passed(report[side])
            assert report[side]["regression_sha256"] == digest
            assert report[side]["suite_sha256"] == suite
        return
    assert not confirm(root, updates, report, **options)
    if scenario == "bad_after":
        _passed(report["before"])
        assert report["before"]["regression_sha256"] == digest
        assert report["status"] == "failed" and report["reasons"] == ["after_failed"], report
    else:
        assert report["status"] == "blocked" and report["reasons"] == ["before_failed"], report
        assert report["after"]["status"] == "not_run"


def _draft_inputs(root, wheels):
    # Both versions are permitted by the same independently declared root.
    (root / "requirements.in").write_bytes(b"demo>=1\n")
    return dict(root=root, cache=wheels, profile="unittest", revision="a" * 40,
                advisories=root.parent / "advisories.json", releases=root.parent / "releases.json")


def _draft_report(output):
    summary = _json(output / "summary.json")
    assert summary["coverage"] == "partial" and summary["applied"] == []
    project, = summary["projects"]
    assert project["pin_graph"]["status"] == "resolved" and project["instances"] == 1
    proposal = _json(output / "project-0001/proposal.json")
    assert proposal["rescan"]["pin_graph"] == project["pin_graph"]
    assert proposal["rescan"]["status"] == "passed" and not proposal["rescan"]["remaining"]
    evidence = _json(output / "verification.json")
    assert evidence["status"] == summary["verification"]
    assert evidence["image"] == isolated_tests.PYTHON_IMAGE
    raw = str(output.parent)
    for path in output.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            if any(value.encode() in data for value in (raw, output.parent.as_posix(), json.dumps(raw)[1:-1])):
                pytest.fail("A draft report exposed a worker path")
    return summary, evidence


def _unexpected(*args):
    pytest.fail("Ineligible draft reached a trusted host callback")


def _refused_draft(inputs, output):
    result = gitlab_sca.request_draft(**inputs, output=output, approval=_unexpected, stage=_unexpected,
                                      lookup=_unexpected, request_once=_unexpected)
    assert result == "refused"
    return _draft_report(output)


def _check_draft_image(tmp_path):
    # The public gate uses the built-in digest. Check it against the provisioned local ID.
    inspect = [isolated_tests._docker(tmp_path), "image", "inspect", "--format", "{{.Id}}",
               isolated_tests.PYTHON_IMAGE]
    with tempfile.TemporaryFile(dir=tmp_path) as stream:
        assert isolated_tests._invoke(inspect, tmp_path, 10, stdout=stream) == 0
        stream.seek(0)
        assert stream.read(74) == (os.environ[IMAGE_ENV] + "\n").encode()


@pytest.mark.parametrize("scenario", ["passing", "shadowed_wheel", "skipped", "changed", "regression"])
def test_python_draft_without_docker(tmp_path, monkeypatch, scenario):
    root, wheels, _ = _fixture(tmp_path, scenario)
    monkeypatch.setenv("PATH", "")
    summary, checks = _refused_draft(_draft_inputs(root, wheels), tmp_path / "blocked")
    assert summary["verification"] == "blocked" and checks["reasons"] == ["docker_unavailable"]
    assert checks["before"]["status"] == checks["after"]["status"] == "not_run"
    assert (root / "requirements.txt").read_bytes() == BEFORE


def _check_case(side, case="tests.test_version.VersionTest.test_contract"):
    _passed(side)
    assert side["suite_sha256"] == hashlib.sha256(json.dumps([case]).encode()).hexdigest()


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv(IMAGE_ENV),
                    reason="requires an explicitly provisioned local Linux Docker Python checker image")
@pytest.mark.parametrize("scenario", ["regression", "skipped", "changed", "shadowed_wheel"])
def test_python_gitlab_draft_refusal_linux_smoke(tmp_path, scenario):
    _check_draft_image(tmp_path)
    root, wheels, _ = _fixture(tmp_path, scenario)
    inputs = _draft_inputs(root, wheels)
    _, checks = _refused_draft(inputs, tmp_path / "request")
    assert (root / "requirements.txt").read_bytes() == BEFORE
    assert checks["wheel_preparation"]["status"] == "prepared"
    before, after = checks["before"], checks["after"]
    if scenario == "skipped":
        assert checks["status"] == "blocked" and checks["reasons"] == ["before_failed"]
        assert before["status"] == "failed" and before["exit_code"] > 0
        assert after["status"] == "not_run"
    elif scenario == "changed":
        _check_case(before, "tests.test_version.VersionTest.test_previous_contract")
        _check_case(after, "tests.test_version.VersionTest.test_updated_contract")
        assert checks["status"] == "blocked" and checks["reasons"] == ["test_suite_changed"]
    else:
        if scenario == "shadowed_wheel":
            _check_case(before, "test_version.VersionTest.test_contract")
        else:
            _check_case(before)
        assert checks["status"] == "failed" and checks["reasons"] == ["after_failed"]
        assert after["status"] == "failed" and after["exit_code"] > 0


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv(IMAGE_ENV),
                    reason="requires an explicitly provisioned local Linux Docker Python checker image")
def test_python_gitlab_draft_linux_smoke(tmp_path):
    from functools import partial
    from scripts import gitlab_create
    from scripts.gitlab_ledger import CreationRecord, DraftLedger
    from scripts.gitlab_lookup import lookup_for_request
    from tests.test_ci_explain import snapshot
    from tests.test_gitlab_lookup import PID, SRC, TGT, _row
    from tests.test_gitlab_sca import _python_stage

    _check_draft_image(tmp_path)
    root, wheels, _ = _fixture(tmp_path, "passing")
    inputs = _draft_inputs(root, wheels)
    original = snapshot(root)
    reference = tmp_path / "reference"
    assert gitlab_sca.prepare_candidate(**inputs, output=reference, approval=lambda: None) is None
    prior, checks = _draft_report(reference)
    assert prior["exit_code"] == 0 and checks["status"] == "passed"
    _check_case(checks["before"])
    _check_case(checks["after"])
    # The synthetic host pins a separate receipt and both independently known byte strings.
    approval = gitlab_sca.PythonApproval(inputs["revision"], prior["repair_evidence"]["sha256"],
                                         hashlib.sha256(BEFORE).hexdigest(), hashlib.sha256(AFTER).hexdigest(),
                                         inputs["advisories"])
    instance, pin = "gitlab.example.invalid", "b" * 40
    identity = (approval.revision, pin, approval.receipt_sha256)
    approved = gitlab_create.DraftApproval(instance, PID, SRC, TGT, identity)
    database = tmp_path / "drafts.sqlite"
    DraftLedger.initialize(database)
    writes = []

    def create(host, path, fields):
        writes.append((host, path, fields.copy()))
        return 201, _row(iid=1, sha=pin)

    def observe():
        assert len(writes) == 1
        return CreationRecord(instance, PID, identity, SRC, TGT, 1), _row(iid=1, sha=pin)

    def stage(candidate, proposal):
        assert proposal == ("requirements.txt", BEFORE, AFTER)
        return _python_stage(root, candidate, proposal)

    for expected in ("confirmed", "existing"):
        output = tmp_path / expected
        ledger = DraftLedger(database, PID)
        lookup = partial(lookup_for_request, approved_identity=identity, ledger=ledger,
                         get_page=lambda *_: (200, [], ""), project_id=PID, source_branch=SRC, target_branch=TGT)
        send = partial(gitlab_create.request_once, ledger=ledger, instance=instance, approved=approved,
                       current=lambda: gitlab_create.CurrentRefs(approved, True, pin, approval.revision),
                       create=create, observe=observe, include_description=True)
        export = tmp_path / f"{expected}-export"
        result = gitlab_sca.request_draft(**inputs, output=output, approval=lambda: approval,
                                         stage=partial(stage, export), lookup=lookup, request_once=send)
        assert result == expected and ledger.lookup(identity) is True
        assert writes == [(instance, f"/projects/{PID}/merge_requests", {
            "source_branch": SRC, "target_branch": TGT, "title": "Draft: Update dependencies with DepReach",
            "description": gitlab_create._DESCRIPTION,
        })]
        summary, evidence = _draft_report(output)
        assert summary["repair_evidence"]["sha256"] == approval.receipt_sha256
        assert evidence["status"] == "passed" and evidence["wheel_preparation"]["source"] == "wheelhouse"
        _check_case(evidence["before"])
        _check_case(evidence["after"])
        assert snapshot(root) == original
