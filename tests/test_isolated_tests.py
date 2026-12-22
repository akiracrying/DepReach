import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from packaging.markers import default_environment

from scripts import isolated_tests as checks


LOCAL = "sha256:" + "a" * 64
IMAGE = "registry.invalid:5000/trusted/check@" + LOCAL
BEFORE = b"demo==1.0\n"
AFTER = b"demo==1.1\n"


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    pin = root / "requirements.txt"
    pin.write_bytes(BEFORE)
    (root / "main.py").write_text("print('fixture')\n", encoding="utf-8")
    (root / ".env").write_text("TOKEN=private")
    return root, [(pin, BEFORE, AFTER)]


@pytest.fixture
def docker(monkeypatch):
    # Windows may probe the OS with a subprocess on its first marker lookup.
    default_environment()
    monkeypatch.setattr(checks, "_docker", lambda _: "trusted-docker")
    calls = []

    def fake(args, **options):
        calls.append((args, options))
        if args[1] == "image":
            options["stdout"].write((LOCAL + "\n").encode())
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(checks.subprocess, "run", fake)
    return calls


@pytest.mark.parametrize("case", ["unittest", "hidden", "outside", "omitted"])
def test_explicit_checks_also_reject_unsafe_or_inconsistent_src_layout(project, docker, case):
    root, updates = project
    config = root / "pyproject.toml"
    source = "../src" if case == "outside" else "src"
    config.write_text(f'[tool.pytest.ini_options]\npythonpath=["{source}"]\n', encoding="utf-8")
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text("raise AssertionError('never import')")
    if case == "hidden":
        (root / ".pytest.ini").write_text("[pytest]\n")
    status = checks.run_checks(root, updates, image=LOCAL, exclude={config} if case == "omitted" else (),
                               python_profile="unittest" if case == "unittest" else "pytest")
    assert status["status"] == "blocked"
    assert status["reasons"] == ["python_source_layout_changed" if case == "omitted" else "unsupported_python_path"]
    assert not docker


def _snapshot(args):
    mount = args[args.index("--mount") + 1]
    assert mount.startswith("type=bind,source=") and mount.endswith(",target=/input,readonly")
    return Path(mount.split("source=")[1].split(",target=")[0])


def test_snapshot_isolation_limits_credentials_and_fixed_command(project, docker, monkeypatch):
    root, updates = project
    for folder in (".git", ".depreach-ci", ".venv", "vendor", "node_modules", ".ssh", "custom-output"):
        (root / folder).mkdir()
        (root / folder / "private").write_bytes(b"secret")
    for name in (".npmrc", ".pypirc", "credentials.json", "server.KEY", "id_ed25519"):
        (root / name).write_bytes(b"secret")
    monkeypatch.setenv("DOCKER_HOST", "tcp://untrusted.invalid")
    monkeypatch.setenv("TOKEN", "secret")
    mounted = []

    def fake(args, **options):
        assert args[:2] == ["trusted-docker", "run"]
        assert args.count("--mount") == 1
        assert args[args.index("--network") + 1] == "none"
        assert args.count("--tmpfs") == 2 and "--volumes-from" not in args
        assert {"--pull=never", "--rm", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                "--read-only", "--no-healthcheck", "--log-driver=none", "--user=65534:65534",
                "--cpus=1", "--memory=1g", "--memory-swap=1g", "--pids-limit=128", "--workdir=/work"} <= set(args)
        assert args[-5:] == ["--entrypoint", "/bin/sh", IMAGE, "-ec",
                            "cp -R /input/. /work/ && exec /usr/local/bin/depreach-check"]
        assert options["shell"] is False and options["timeout"] == 15
        assert options["stdin"] == options["stdout"] == options["stderr"] == subprocess.DEVNULL
        assert not options["cwd"].is_relative_to(root) and list(options["cwd"].iterdir()) == []
        assert set(options["env"]) <= {"HOME", "DOCKER_CONFIG", "SystemRoot"}
        assert str(root) not in str(args) and "secret" not in str(options)
        snapshot = _snapshot(args)
        assert snapshot != root and not snapshot.is_relative_to(root)
        assert sorted(path.name for path in snapshot.iterdir()) == ["main.py", "requirements.txt"]
        assert (snapshot / "requirements.txt").read_bytes() == (AFTER if mounted else BEFORE)
        assert (snapshot / "main.py").read_bytes() == (root / "main.py").read_bytes()
        mounted.append(snapshot)
        # A file visible only to this stub cannot contaminate the other copy.
        (snapshot / "marker").write_text("only here")
        return subprocess.CompletedProcess(args, 0, stdout=b"secret", stderr=b"secret")

    monkeypatch.setattr(checks.subprocess, "run", fake)
    result = checks.run_checks(root, updates, image=IMAGE, timeout=15, exclude={root / "custom-output"})
    assert result["status"] == "passed" and result["reasons"] == []
    assert result["before"]["snapshot_sha256"] != result["after"]["snapshot_sha256"]
    assert result["before"]["command"] == result["after"]["command"]
    assert all(result[side]["exit_code"] == 0 for side in ("before", "after"))
    assert "secret" not in json.dumps(result) and str(root) not in json.dumps(result)
    assert len(set(mounted)) == 2 and not any(path.exists() for path in mounted)
    assert updates[0][0].read_bytes() == BEFORE and not (root / "marker").exists()


def test_local_id_is_checked_before_both_runs_and_hashes_are_reproducible(project, docker):
    result = checks.run_checks(*project, image=LOCAL)
    assert result["status"] == "passed"
    assert [args[1] for args, _ in docker] == ["image", "run", "image", "run"]
    for args, _ in docker[::2]:
        assert args == ["trusted-docker", "image", "inspect", "--format", "{{.Id}}", LOCAL]
    for args, _ in docker[1::2]:
        assert "--pull=never" in args and LOCAL in args
    assert result == checks.run_checks(*project, image=LOCAL)


def test_local_id_mismatch_does_not_run(project, docker, monkeypatch):
    def fake(args, **options):
        assert args[1] == "image"
        options["stdout"].write(b"sha256:" + b"b" * 64 + b"\n")
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(checks.subprocess, "run", fake)
    result = checks.run_checks(*project, image=LOCAL)
    assert result["status"] == "blocked" and result["reasons"] == ["image_id_mismatch"]
    assert result["before"]["status"] == result["after"]["status"] == "not_run"


@pytest.mark.parametrize("image", ["demo", "demo:latest", "demo:latest@" + LOCAL, "--privileged",
                                   "https://host/demo@" + LOCAL, LOCAL[:-1], LOCAL.upper(), LOCAL + "0",
                                   "demo@sha256:123", "demo@sha512:" + "a" * 64, IMAGE + " --network host"])
def test_rejects_mutable_or_non_image_argument(project, docker, image):
    result = checks.run_checks(*project, image=image)
    assert result["status"] == "blocked" and result["reasons"] == ["invalid_image_reference"]
    assert result["image"] is None and not docker


@pytest.mark.parametrize("timeout", [-1, 0, 3601, True, 2.5])
def test_rejects_unbounded_timeouts(project, docker, timeout):
    result = checks.run_checks(*project, image=IMAGE, timeout=timeout)
    assert result["reasons"] == ["invalid_timeout"] and not docker


@pytest.mark.parametrize("codes,expected,reason", [
    ([2], "blocked", "before_failed"), ([125], "blocked", "before_runtime_error"),
    ([0, 1], "failed", "after_failed"), ([0, 127], "blocked", "after_runtime_error"),
])
def test_failures_preserve_order_and_block_on_bad_baseline(project, docker, monkeypatch, codes, expected, reason):
    calls = []

    def fake(args, **options):
        calls.append(args)
        return subprocess.CompletedProcess(args, codes[len(calls)-1], stderr=b"untrusted log")

    monkeypatch.setattr(checks.subprocess, "run", fake)
    result = checks.run_checks(*project, image=IMAGE)
    assert result["status"] == expected and result["reasons"] == [reason]
    assert len(calls) == len(codes) and "untrusted log" not in json.dumps(result)
    if len(codes) == 1:
        assert result["after"]["status"] == "not_run"


@pytest.mark.parametrize("cleanup", [0, 1])
def test_forced_cleanup_on_timeout(project, docker, monkeypatch, cleanup):
    calls = []

    def fake(args, **options):
        calls.append(args)
        if args[1] == "run":
            raise subprocess.TimeoutExpired(args, 5, output=b"untrusted log")
        assert args[1:] == ["rm", "--force", "--volumes", calls[0][calls[0].index("--name") + 1]]
        assert options["timeout"] == 10
        return subprocess.CompletedProcess(args, cleanup)

    monkeypatch.setattr(checks.subprocess, "run", fake)
    result = checks.run_checks(*project, image=IMAGE, timeout=5)
    assert result["status"] == "blocked" and result["reasons"][0] == "before_timeout"
    assert result["before"]["cleanup_confirmed"] == (cleanup == 0)
    assert len(calls) == 2 and "untrusted log" not in json.dumps(result)


def test_stale_duplicate_external_excluded_and_missing_edits_do_not_run(project, docker):
    root, updates = project
    path = updates[0][0]
    for edits in [[], updates + updates, [(path, b"old", AFTER)], [(root / "missing", BEFORE, AFTER)],
                  [(root.parent / "other", BEFORE, AFTER)], [(root / ".env", BEFORE, AFTER)]]:
        result = checks.run_checks(root, edits, image=IMAGE)
        assert result["status"] == "blocked" and result["reasons"] and not docker
    assert path.read_bytes() == BEFORE


def test_hard_link_and_reparse_point_are_blocked(project, docker, monkeypatch):
    root, updates = project
    try:
        (root / "hardlink").hardlink_to(updates[0][0])
    except PermissionError:
        # Some Windows sandboxes allow inspecting link counts but prohibit
        # creating a fixture link. Exercise the same metadata check there.
        original = Path.lstat

        def linked(path):
            info = original(path)
            if path != updates[0][0]:
                return info
            return SimpleNamespace(st_mode=info.st_mode, st_nlink=2)

        monkeypatch.setattr(Path, "lstat", linked)
    assert checks.run_checks(*project, image=IMAGE)["reasons"] == ["unsafe_file"]
    monkeypatch.setattr(checks, "redirected", lambda _: True)
    assert checks.run_checks(*project, image=IMAGE)["reasons"] == ["linked_input"]
    assert not docker


def test_exclusion_is_applied_before_access(project, docker, monkeypatch):
    excluded = project[0] / "private"
    excluded.write_bytes(b"secret")
    original = Path.lstat

    def guarded(path):
        assert path != excluded
        return original(path)

    monkeypatch.setattr(Path, "lstat", guarded)
    assert checks.run_checks(*project, image=IMAGE, exclude={excluded})["status"] == "passed"


def test_docker_must_not_come_from_checkout(project, monkeypatch):
    root, _ = project
    fake = root / ("docker.exe" if os.name == "nt" else "docker")
    fake.write_bytes(b"not an executable")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(root))
    result = checks.run_checks(*project, image=IMAGE)
    assert result["status"] == "blocked" and result["reasons"] == ["docker_unavailable"]


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv("DEPREACH_SMOKE_IMAGE"),
                    reason="requires an explicitly provisioned local Linux Docker checker image")
def test_linux_docker_smoke(project):
    """Trusted checker accepts demo 1.0 and 1.1, rejects 1.2 and writes a private stamp."""
    root, updates = project
    image = os.environ["DEPREACH_SMOKE_IMAGE"]
    good = checks.run_checks(root, updates, image=image, timeout=30)
    assert good["status"] == "passed", good
    bad = checks.run_checks(root, [(updates[0][0], BEFORE, b"demo==1.2\n")], image=image, timeout=30)
    assert bad["status"] == "failed" and bad["reasons"] == ["after_failed"], bad
    assert good["before"]["snapshot_sha256"] == bad["before"]["snapshot_sha256"]
    assert good["after"]["snapshot_sha256"] != bad["after"]["snapshot_sha256"]
    assert not (root / "stamp").exists() and updates[0][0].read_bytes() == BEFORE
