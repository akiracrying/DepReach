"""Offline walkthrough with an authored failure and simulated host authentication."""
import json

import pytest

from scripts import repair_adaptation_preview as api
from tests.test_ci import repo, write
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_repair_adaptation import SOURCE, digest, failed
from tests.test_repair_adaptation_checks import results
from tests.test_repair_adaptation_rescan import fresh


pytestmark = pytest.mark.usefixtures("offline")


@pytest.fixture
def command(tmp_path, fresh):
    checks = fresh["checks"]
    inputs = checks["inputs"]
    paths = dict(root=inputs["root"], run=inputs["run"], destination=checks["destination"], report=fresh["report"],
                 recipe=inputs["recipe"], upgraded=inputs["upgraded"], advisories=fresh["advisories"],
                 releases=fresh["releases"])
    for key, raw in dict(failure=inputs["failure"], receipt=fresh["receipt"],
                         **{k: checks[k][0] for k in api.review._RESULTS}).items():
        paths[key] = tmp_path / (key + ".json")
        paths[key].write_bytes(raw)
    manifest = dict(revision=inputs["revision"], run_id=fresh["run_id"],
                    pins={k: digest(paths[k]) for k in api._FILES}, **{k: checks[k] for k in api._CHECKS})
    paths["manifest"] = write(tmp_path / "host.json", manifest)
    paths["manifest_sha256"] = digest(paths["manifest"])
    return [v for k, p in paths.items() for v in ("--" + k.replace("_", "-"), str(p))]


def test_walkthrough(command, fresh, tmp_path, capsys):
    before = snapshot(tmp_path)
    capsys.readouterr()
    assert api.main(command) == 0
    out, err = capsys.readouterr()
    assert not err and json.loads(out) == api.review.handoff(**fresh)
    assert json.loads(out)["operator_approval"] == "pending"
    assert snapshot(tmp_path) == before
    with capsys.disabled():
        print("Simulated runner and host. Upgrade failed. One rename checked. Offline rescan reviewed.")
        print("Declared pins only. Original risk open. Operator approval pending.")


def test_empty_stdout_on_invalid_evidence(command, tmp_path, capsys):
    capsys.readouterr()
    for flag in ("--manifest-sha256", "--original-suite", "--adapted-regression", "--failure", "--receipt"):
        args = command.copy()
        args[args.index(flag) + 1] = str(tmp_path / "private-sentinel")
        assert api.main(args) == 1
        assert capsys.readouterr() == ("", "Adaptation review withheld.\n")
    with pytest.raises(SystemExit) as exc:
        api.main(command + ["--run", "private-sentinel"])
    assert exc.value.code == 2 and capsys.readouterr() == ("", "Invalid adaptation review arguments.\n")
    (tmp_path / "adapted_suite.json").write_bytes(b"{}")
    assert api.main(command) == 1
    assert capsys.readouterr() == ("", "Adaptation review withheld.\n")


def test_explicit_local_pair(command, fresh, tmp_path, capsysbinary):
    from difflib import unified_diff

    checks = fresh["checks"]
    root = checks["inputs"]["root"]
    candidate = checks["destination"] / "candidate"
    before = snapshot(tmp_path)
    requested = command + ["--show-diff"]
    capsysbinary.readouterr()
    assert api.main(requested) == 0
    expected = b""
    for name in ("requirements.txt", "app.py"):
        left = before[root / name].decode().splitlines(True)
        right = before[candidate / name].decode().splitlines(True)
        expected += "".join(unified_diff(left, right, "a/" + name, "b/" + name)).encode()
    assert b"private comment\r\n" in expected and b"+    return demo.new(text)" in expected
    assert capsysbinary.readouterr() == (expected, b"")
    assert snapshot(tmp_path) == before
    with pytest.raises(SystemExit) as exc:
        api.main(requested + ["--show-diff"])
    assert exc.value.code == 2 and capsysbinary.readouterr().out == b""
    for path in (root / "requirements.txt", candidate / "app.py", candidate / "test_app.py",
                 checks["destination"] / "review.json", fresh["report"] / "summary.json"):
        path.write_bytes(before[path] + b" ")
        assert api.main(requested) == 1
        assert capsysbinary.readouterr() == (b"", b"Adaptation review withheld.\n")
        path.write_bytes(before[path])


@pytest.mark.parametrize("raw", [b"incomplete", b"bad\rline\n", b"\xff\n", b"\x1b[2J\n",
                                 "hidden\u202e\n".encode(), b"x\n" * 4097])
def test_unsupported_text(raw):
    with pytest.raises(ValueError):
        api._lines(raw)


@pytest.mark.parametrize("failed", [(SOURCE, "builtin")],
                         indirect=True)
def test_recorded_baseline_export(command, tmp_path, capsys):
    from tests.test_ci import read

    host = tmp_path / "host.json"
    capsys.readouterr()
    for count, letter in ((3, "a"), (2, "a"), (3, "f"), (2, "f")):
        manifest = dict(read(host), tests=count, suite_sha256=letter * 64)
        for key in ("original_suite", "adapted_suite"):
            path = tmp_path / (key + ".json")
            write(path, dict(read(path), tests=count, suite_sha256=letter * 64))
            manifest["pins"][key] = digest(path)
        write(host, manifest)
        command[command.index("--manifest-sha256") + 1] = digest(host)
        if (count, letter) == (3, "a"):
            assert api.main(command) == 0
            assert json.loads(capsys.readouterr().out)["operator_approval"] == "pending"
        else:
            assert api.main(command) == 1
            assert capsys.readouterr() == ("", "Adaptation review withheld.\n")
