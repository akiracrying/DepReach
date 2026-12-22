"""Offline CLI checks for the single-wheel hash update and its mandatory test gate."""
import json
import sys
from pathlib import Path

import pytest

from scripts import isolated_tests
from tests.test_ci import read, write
from tests.test_hashed_pin_smoke import _SUITE, _case, _run, _sha, _state, _verify


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    if sys.platform == "win32":
        # Avoid CPython's optional shell probe when packaging evaluates markers.
        info = sys.getwindowsversion()
        version = f"{info.major}.{info.minor}.{info.build}"
        monkeypatch.setattr("platform.win32_ver", lambda: (str(info.major), version, info.service_pack, ""))
    for package in ("demo", "helper"):
        monkeypatch.setitem(sys.modules, package, None)

    def forbidden(*args, **kwargs):
        pytest.fail("No network, package execution or external process is expected")

    for path in ("subprocess.Popen", "socket.getaddrinfo", "socket.socket.connect", "requests.Session.request"):
        monkeypatch.setattr(path, forbidden)
    monkeypatch.setattr(isolated_tests, "_docker", forbidden)
    monkeypatch.setattr(isolated_tests, "_invoke", forbidden)


@pytest.mark.parametrize("continued,paired", [(False, False), (True, False), (True, True)])
def test_preview_preserves_input_and_rescans_the_exact_proposed_bytes(tmp_path, continued, paired):
    case = _case(tmp_path, continued=continued, paired=paired)
    original = _state(case.root)
    report, summary = _run(case)
    project = summary["projects"][0]
    directory = report / project["artifacts"]
    proposal = read(directory / "proposal.json")
    assert project["update"] == proposal["status"] == "requires_wheel_validation"
    assert project["hash_mode"] == "declared" and proposal["declared_hashes_verified"] is False
    assert proposal["wheel_validation"] == "pending"
    assert proposal["strategy"] == "hashed_python_pins"
    assert not proposal["apply_eligible"] and proposal["project_tests"] == "not_run"
    assert proposal["before_sha256"] == project["input_sha256"] == _sha(case.before)
    assert proposal["rescan"]["status"] == "passed"
    assert proposal["after_sha256"] == proposal["rescan"]["input_sha256"] == _sha(case.after)
    previous = {c["purl"] for c in read(directory / "sbom.json")["components"]}
    updated = {c["purl"] for c in read(directory / "proposed-sbom.json")["components"]}
    common = {"pkg:pypi/helper@2.0"} if paired else set()
    assert previous == common | {"pkg:pypi/demo@1.0"}
    assert updated == common | {"pkg:pypi/demo@1.1"}
    if paired:
        assert proposal["rescan"]["pin_graph"]["status"] == project["pin_graph"]["status"] == "resolved"
    assert summary["findings"] == 1 and not summary["applied"] and _state(case.root) == original


@pytest.mark.parametrize("args", [
    ["--apply"],
    ["--verify-image", isolated_tests.PYTHON_IMAGE],
    ["--verify-image", isolated_tests.PYTHON_IMAGE, "--apply"],
])
def test_generic_checker_cannot_authorize_hash_changes(tmp_path, args):
    case = _case(tmp_path)
    original = _state(case.root)
    report, summary = _run(case, *args, expected=3)
    assert summary["findings"] == 1 and not summary["applied"]
    assert not read(report / "project-0001/proposal.json")["apply_eligible"]
    assert _state(case.root) == original


@pytest.mark.parametrize("failure", ["mixed", "multiple_hashes", "malformed", "duplicate", "root_conflict"])
def test_unsupported_pins_and_invalidated_roots_refuse_even_with_checker(tmp_path, failure):
    case = _case(tmp_path, paired=failure == "root_conflict")
    if failure == "root_conflict":
        (case.root / "requirements.in").write_bytes(b"demo==1.0\nhelper==2.0\n")
    else:
        case.pin.write_bytes({
            "mixed": case.before + b"other==1.0\n",
            "multiple_hashes": case.before.rstrip() + b" --hash=sha256:" + b"f" * 64 + b"\n",
            "malformed": case.before[:-2] + b"\n",
            "duplicate": case.before * 2,
        }[failure])
    original = _state(case.root)
    report, summary = _run(case, "--verify-python", "unittest", "--wheelhouse", str(case.wheels),
                           "--apply", expected=3)
    proposal = read(report / "project-0001/proposal.json")
    assert proposal["strategy"] == "hashed_python_pins" and not proposal["apply_eligible"]
    if failure == "root_conflict":
        assert summary["projects"][0]["pin_graph"]["status"] == "resolved"
        assert proposal["status"] == "incomplete_constraints" and proposal["reason"] == "proposed_graph_incomplete"
    else:
        assert proposal["status"] == "blocked" and proposal["reason"] == "unsupported_requirements"
    assert summary["verification"] == "blocked" and summary["findings"] == 1
    assert not summary["applied"] and _state(case.root) == original


def test_original_finding_triggers_policy_before_any_verification(tmp_path):
    case = _case(tmp_path)
    original = _state(case.root)
    report, summary = _run(case, "--verify-python", "unittest", "--wheelhouse", str(case.wheels),
                           "--apply", "--fail-on", "any", expected=1)
    assert summary["findings"] == 1 and not summary["applied"] and _state(case.root) == original
    assert not (report / "verification.json").exists()
    proposal = read(report / "project-0001/proposal.json")
    assert proposal["status"] == "requires_wheel_validation" and not proposal["apply_eligible"]


@pytest.mark.parametrize("extra", ["requirements.in", "requirements.txt"])
@pytest.mark.parametrize("flags", [[], ["--apply"]])
def test_extra_service_including_unpaired_root_never_reaches_docker(tmp_path, extra, flags):
    case = _case(tmp_path)
    (case.root / "other").mkdir()
    (case.root / "other" / extra).write_bytes(b"other==1.0\n")
    original = _state(case.root)
    _, summary = _run(case, "--verify-python", "unittest", "--wheelhouse", str(case.wheels),
                      *flags, expected=3)
    if extra == "requirements.in":
        assert [item["path"] for item in summary["skipped"]] == ["other/requirements.in"]
    else:
        assert len(summary["projects"]) == 2 and not summary["skipped"]
    assert summary["verification"] == "blocked" and summary["findings"] == 1
    assert not summary["applied"] and _state(case.root) == original


@pytest.mark.parametrize("failure", ["wrong_source", "wrong_helper", "missing_digest", "new_advisory"])
def test_unconfirmed_metadata_or_unsafe_candidate_blocks_even_before_checks(tmp_path, failure):
    case = _case(tmp_path, paired=failure == "wrong_helper")
    records = read(case.releases)
    if failure in ("wrong_source", "wrong_helper"):
        digest = records[-1 if failure == "wrong_helper" else 0]["urls"][0]["digests"]["sha256"]
        case.pin.write_bytes(case.before.replace(digest.encode(), b"f" * 64))
        assert case.pin.read_bytes() != case.before
    elif failure == "missing_digest":
        del records[1]["urls"][0]["digests"]["sha256"]
        write(case.releases, records)
    else:
        database = tmp_path / "advisories.json"
        write(database, [*read(database), {"id": "TEST-2", "affected": [
            {"package": {"name": "demo", "ecosystem": "PyPI"}, "versions": ["1.1"]}
        ]}])
    original = _state(case.root)
    check = ["--apply", "--verify-python", "unittest", "--wheelhouse", str(case.wheels)]
    for flags, code, name in (([], 0, "preview"), (["--apply"], 3, "apply"), (check, 3, "checked")):
        report, summary = _run(case, *flags, name=name, expected=code)
        proposal = read(report / "project-0001/proposal.json")
        assert proposal["status"] == "blocked" and not proposal["apply_eligible"]
        if failure in ("wrong_source", "wrong_helper"):
            assert proposal["reason"] == "declared_hash_mismatch"
        elif failure == "new_advisory":
            assert proposal["reason"] == "candidate_has_findings"
        assert not (report / "project-0001/proposed-sbom.json").exists()
        assert summary["findings"] == 1 and not summary["applied"] and _state(case.root) == original


def test_clean_checkout_needs_no_runtime_even_with_apply(tmp_path):
    case = _case(tmp_path, continued=True)
    write(tmp_path / "advisories.json", [])
    original = _state(case.root)
    _, summary = _run(case, "--apply")
    assert summary["findings"] == 0 and not summary["applied"] and _state(case.root) == original


@pytest.mark.parametrize("wheel", ["demo-1.0", "demo-1.1", "helper-2.0"])
def test_modified_archive_on_either_side_blocks_before_any_execution(tmp_path, monkeypatch, wheel):
    case = _case(tmp_path, paired=wheel.startswith("helper"))
    original = _state(case.root)
    path = case.wheels / f"{wheel}-py3-none-any.whl"
    data = bytearray(path.read_bytes())
    data[100] ^= 1  # Same length as the archive in the release metadata.
    path.write_bytes(data)
    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-docker")
    report, summary = _run(case, "--verify-python", "unittest", "--wheelhouse", str(case.wheels),
                           "--apply", expected=3)
    checks = read(report / "verification.json")
    assert checks["status"] == summary["verification"] == "blocked"
    stage = checks["wheel_preparation"]
    assert stage["status"] == "blocked" and stage["reasons"] == ["wheel_hash_mismatch"]
    assert not stage.get("declared_hashes_verified")
    assert not summary["applied"] and _state(case.root) == original


@pytest.mark.parametrize("continued,paired,regression", [
    (False, False, False), (True, True, False), (True, False, True),
])
def test_real_staging_checks_both_pin_sets_without_loading_archives(tmp_path, monkeypatch,
                                                                   continued, paired, regression):
    case = _case(tmp_path, continued=continued, paired=paired, regression=regression)
    stages = []

    def invoke(args, cwd, timeout, *, stdout):
        assert args[:2] == ["fixture-docker", "run"] and isolated_tests.PYTHON_IMAGE in args
        assert "--pull=never" in args and args[args.index("--network") + 1] == "none"
        mounts = [args[i + 1] for i, flag in enumerate(args) if flag == "--mount"]
        assert len(mounts) == 3 and all(m.endswith(",readonly") for m in mounts)
        paths = {m.split("target=")[1].split(",")[0]: Path(m.split("source=")[1].split(",target=")[0])
                 for m in mounts}
        assert set(paths) == {"/input", "/wheels", "/checker"}
        after = bool(stages)
        assert case.pin.read_bytes() == case.before
        assert (paths["/input"] / "requirements.txt").read_bytes() == (case.after if after else case.before)
        pins = [("demo", "1.1" if after else "1.0")]
        if paired:
            pins.append(("helper", "2.0"))
        directory = paths["/wheels"]
        rows = []
        for package, version in pins:
            filename = f"{package}-{version}-py3-none-any.whl"
            raw = (case.wheels / filename).read_bytes()
            assert (directory / filename).read_bytes() == raw
            rows.append(f"{package}=={version} --hash=sha256:{_sha(raw)}\n")
        assert len(list(directory.glob("*.whl"))) == len(pins)
        assert (directory / "locked.txt").read_bytes() == "".join(rows).encode("ascii")
        stages.append(directory)
        if regression and after:
            return 1
        stdout.write(json.dumps({"tests": 1, "suite_sha256": _SUITE}).encode() + b"\n")
        return 0

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", invoke)
    _verify(case, isolated_tests.PYTHON_IMAGE)
    assert len(stages) == len(set(stages)) == 2 and not any(path.exists() for path in stages)
