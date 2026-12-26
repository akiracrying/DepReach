"""Replay the distribution sample and both watch Action smoke invocations offline."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys

import pytest

from scripts import ci, watch
from tests import watch_example
from tests.test_ci import read, write


def _isolated(command, folder):
    # No project on sys.path, no site packages and no application checkout as cwd.
    script = Path(watch_example.__file__).absolute()
    env = {key: os.environ[key] for key in ("SystemRoot", "GITHUB_WORKSPACE", "RUNNER_TEMP") if key in os.environ}
    subprocess.run([sys.executable, "-I", "-S", str(script), command, str(folder)], cwd=folder,
                   env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=True)


def test_distribution_watch_report_can_trigger_once_and_remain_open(tmp_path, monkeypatch):
    from packaging.markers import default_environment
    default_environment()
    source = tmp_path / "sample"
    source.mkdir()
    (source / "requirements.txt").write_bytes(b"demo==1.0\n")
    (source / "requirements.in").write_bytes(b"demo>=1.0\n")
    empty = write(tmp_path / "empty.json", [])
    releases = write(tmp_path / "releases.json", {"info": {"name": "demo", "version": "1.0", "requires_dist": []}})
    scan, previous = tmp_path / "scan", tmp_path / "previous"
    first, repeated = tmp_path / "result-1", tmp_path / "result-2"
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("GITHUB_WORKSPACE", str(source))
    _isolated("prepare", tmp_path)

    def forbidden(*args, **kwargs):
        pytest.fail("No network calls, shell commands or project execution during rechecks")

    with monkeypatch.context() as blocked:
        for operation in ("socket.socket.connect", "socket.getaddrinfo", "requests.Session.request",
                          "subprocess.Popen", "os.system"):
            blocked.setattr(operation, forbidden)
        assert ci.main([str(source), "--offline", "--advisories", str(empty), "--releases", str(releases),
                        "-o", str(scan)]) == 0
        assert read(scan / "summary.json")["projects"][0]["pin_graph"]["status"] == "resolved"
        source.rename(tmp_path / "removed-checkout")
        assert watch.main([str(scan), "--offline", "--advisories", str(empty), "-o", str(previous)]) == 0
        assert read(previous / "watch.json")["events"] == []
        flags = ["--offline", "--advisories", str(tmp_path / "new.json"), "--fail-on-event", "new_advisory"]
        assert watch.main([str(previous), *flags, "-o", str(first)]) == 1
        assert watch.main([str(first), *flags, "-o", str(repeated)]) == 0
    for before, after in ((previous, first), (first, repeated)):
        digest = hashlib.sha256((before / "summary.json").read_bytes()).hexdigest()
        assert read(after / "watch.json")["previous_summary_sha256"] == digest
    _isolated("check", first)
    _isolated("repeat", repeated)
    assert read(first / "project-0001/open-risks.json") == read(repeated / "project-0001/open-risks.json")
    with pytest.raises(AssertionError):
        watch_example.main(["check", str(repeated)])
    write(repeated / "project-0001/open-risks.json", [])
    with pytest.raises(AssertionError):
        watch_example.main(["repeat", str(repeated)])


def test_prepare_refuses_relative_paths_and_never_overwrites_a_snapshot(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError):
        watch_example.main(["prepare", "."])
    snapshot = tmp_path / "new.json"
    snapshot.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        watch_example.main(["prepare", str(tmp_path)])
    assert snapshot.read_bytes() == b"existing"


@pytest.mark.parametrize("kind", ["feed", "source", "path"])
def test_reject_private_data_in_other_recheck_outputs(tmp_path, monkeypatch, kind):
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    leak = {"feed": "private-watch-source", "source": "demo==1.0", "path": tmp_path.as_posix()}[kind]
    (tmp_path / "other.txt").write_text(leak, encoding="utf-8")
    with pytest.raises(AssertionError, match="Private fixture data"):
        watch_example.main(["repeat", str(tmp_path)])
