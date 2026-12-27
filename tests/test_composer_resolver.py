"""Exercise resolver boundaries without running an interpreter or using a registry."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace

import pytest

from scripts import composer_resolver as solver


_SECRET = "private-resolver-value"
_ROOT = {"require": {"private/app": "^1"}, "require-dev": {"private/test": "2.*"}}
_PACKAGES = [
    {"name": "private/test", "version": "2.0.0", "scope": "dev", "require": {"private/codec": "^1"}},
    {"name": "private/app", "version": "1.0.0", "scope": "runtime", "require": {"private/codec": "~1.2.0"}},
    {"name": "private/codec", "version": "1.2.4", "scope": "runtime", "require": {}},
]


@pytest.fixture
def worker(tmp_path, monkeypatch):
    php = tmp_path / ("php.exe" if os.name == "nt" else "php")
    php.write_bytes(b"fixture interpreter")
    php.chmod(0o755)
    phar = tmp_path / "trusted test.phar"
    phar.write_bytes(b"fixture package manager")
    monkeypatch.setattr(solver, "PHAR_SHA256", hashlib.sha256(phar.read_bytes()).hexdigest())
    scratch = tmp_path / "scratch space"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    monkeypatch.chdir(checkout)
    (checkout / "composer.json").write_text(_SECRET)
    for name in ("COMPOSER", "COMPOSER_HOME", "COMPOSER_AUTH", "COMPOSER_CACHE_DIR", "COMPOSER_VENDOR_DIR",
                 "COMPOSER_REPO_PACKAGIST", "COMPOSER_ALLOW_SUPERUSER", "COMPOSER_MEMORY_LIMIT",
                 "PHPRC", "PHP_INI_SCAN_DIR", "HTTP_PROXY", "GITHUB_TOKEN", "HOME", "PATH", "TMP"):
        monkeypatch.setenv(name, _SECRET)

    def forbidden(*args, **kwargs):
        pytest.fail("No network or real subprocess in resolver tests")

    def solve(command, **options):
        cwd, env = options["cwd"], options["env"]
        state.calls.append(cwd)
        assert _SECRET not in repr((command, options))
        assert command[:2] == [str(php), "-n"]
        assert "allow_url_fopen=0" in command
        disabled, = [arg for arg in command if arg.startswith("disable_functions=")]
        assert {"exec", "proc_open", "shell_exec", "curl_exec", "stream_socket_client"} <= set(
            disabled.partition("=")[2].split(","))
        assert command[command.index("update") - 1] == str(phar)
        assert set(command[command.index("update") + 1:]) == {
            "--no-install", "--no-plugins", "--no-scripts", "--no-audit", "--no-interaction",
            "--no-progress", "--no-cache",
        }
        assert options["shell"] is False and options["check"] is False and 0 < options["timeout"] <= 60
        assert all(options[key] == subprocess.DEVNULL for key in ("stdin", "stdout", "stderr"))
        assert cwd.parent.parent == scratch and {p.name for p in cwd.iterdir()} == {"composer.json"}
        assert env["COMPOSER_DISABLE_NETWORK"] == env["COMPOSER_NO_INTERACTION"] == "1"
        assert not {"COMPOSER", "COMPOSER_AUTH", "PHPRC", "PHP_INI_SCAN_DIR", "HTTP_PROXY"} & env.keys()
        for key in ("COMPOSER_HOME", "HOME", "USERPROFILE", "APPDATA", "XDG_DATA_HOME", "XDG_CONFIG_HOME",
                    "PATH", "TMPDIR", "TMP", "TEMP"):
            directory = Path(env[key])
            assert directory.parent == cwd.parent and not list(directory.iterdir())
        manifest = (cwd / "composer.json").read_bytes()
        assert b"private" not in manifest
        state.manifests.append(manifest)
        root = json.loads(manifest)
        assert root["require"] == {"depreach/p0": "^1"} and root["require-dev"] == {"depreach/p2": "2.*"}
        assert root["config"] == {"allow-plugins": False, "use-parent-dir": False}
        disabled, repo = root["repositories"]
        assert disabled == {"packagist.org": False} and repo["type"] == "package"
        records = repo["package"]
        assert records == [
            {"name": "depreach/p0", "version": "1.0.0", "type": "library", "require": {"depreach/p1": "~1.2.0"}},
            {"name": "depreach/p1", "version": "1.2.4", "type": "library"},
            {"name": "depreach/p2", "version": "2.0.0", "type": "library", "require": {"depreach/p1": "^1"}},
        ]
        output = cwd / "composer.lock"
        output.write_text(json.dumps({"packages": records[:2], "packages-dev": records[2:],
                                      "aliases": [], "minimum-stability": "stable", "stability-flags": {},
                                      "platform": {}, "platform-dev": {}, "prefer-stable": False,
                                      "prefer-lowest": False}))
        return subprocess.CompletedProcess(command, state.after(cwd, output) or 0, stdout=_SECRET, stderr=_SECRET)

    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(subprocess, "run", solve)
    state = SimpleNamespace(php=php, phar=phar, calls=[], manifests=[], after=lambda *_: None,
                            scratch=scratch, root=deepcopy(_ROOT), records=deepcopy(_PACKAGES))
    return state


def _verify(worker):
    return solver.verify(worker.php, worker.phar, worker.root, worker.records)


def _reject(worker, code="composer_[a-z_]+"):
    with pytest.raises(ValueError, match=f"^{code}$"):
        _verify(worker)
    assert all(not cwd.parent.exists() for cwd in worker.calls)


def test_anonymous_selection_repeats_in_fresh_projects(worker):
    assert _verify(worker) is None
    assert (worker.root, worker.records) == (_ROOT, _PACKAGES)
    worker.records.reverse()
    assert _verify(worker) is None
    assert len(set(worker.calls)) == 2 and len(set(worker.manifests)) == 1
    assert not list(worker.scratch.iterdir())
    assert Path("composer.json").read_text() == _SECRET


@pytest.mark.parametrize("spec", [None, [], {}, True, "1.2.3-beta", "https://private.invalid", "1.0\n",
                                  "dev-main", "self.version", "*@dev", "^1 || ~2", "001.2.3", "1" * 257])
def test_bad_root_or_child_constraint_rejected_before_launch(worker, spec):
    worker.records[0]["require"]["private/codec"] = spec
    _reject(worker)
    worker.records = deepcopy(_PACKAGES)
    worker.root["require"]["private/app"] = spec
    _reject(worker)
    assert not worker.calls


@pytest.mark.parametrize("change", ["platform", "extra", "type", "version", "v", "case", "unknown", "duplicate",
                                   "scope", "empty", "limit", "collision", "cycle", "orphan_root", "invalid"])
def test_inputs_are_closed_and_bounded(worker, change):
    package = worker.records[0]
    if change == "platform":
        worker.root["require"]["php"] = "^8"
    elif change == "extra":
        worker.root["config"] = {"allow-plugins": True}
    elif change == "type":
        package["type"] = "composer-plugin"
    elif change == "version":
        package["version"] = "1.0.0.0"
    elif change == "v":
        package["version"] = "v2.0.0"
    elif change == "case":
        package["name"] = "PRIVATE/test"
    elif change == "unknown":
        package["require"]["missing/name"] = "*"
    elif change == "duplicate":
        worker.records.append(package)
    elif change == "scope":
        package["scope"] = "test"
    elif change == "empty":
        worker.records.clear()
    elif change == "limit":
        worker.records.extend(dict(package, name=f"extra/p{i}") for i in range(126))
    elif change == "collision":
        worker.root["require-dev"].update(worker.root["require"])
    elif change == "cycle":
        worker.records[2]["require"]["private/test"] = "2.*"
    elif change == "orphan_root":
        worker.root = {"require": {}, "require-dev": {}}
    else:
        worker.root = True
    _reject(worker)
    assert not worker.calls


@pytest.mark.parametrize("issue", ["relative", "absent", "suffix", "phar_path", "php_parent", "modified", "empty",
                                  "composer.json", "composer.lock", "auth.json", ".git", "vendor"])
def test_rejects_untrusted_tools_or_ambient_config(worker, issue):
    if issue == "relative":
        worker.php = Path(worker.php.name)
    elif issue == "absent":
        worker.phar = worker.phar.with_name("missing.phar")
    elif issue == "suffix":
        worker.php = worker.php.with_suffix(".cmd")
    elif issue == "phar_path":
        worker.phar = Path(worker.phar.name)
    elif issue == "php_parent":
        worker.php = worker.scratch / ".." / worker.php.name
    elif issue in ("modified", "empty"):
        worker.phar.write_bytes(b"" if issue == "empty" else _SECRET.encode())
    else:
        (worker.scratch.parent / issue).write_text(_SECRET)
    _reject(worker, "composer_phar_digest" if issue in ("modified", "empty") else "composer_[a-z_]+")
    assert not worker.calls


@pytest.mark.parametrize("issue", ["failed", "timeout", "os_error", "missing", "extra_file", "changed_input",
                                  "changed_tool", "changed_phar", "duplicate_json", "limit", "bad_content"])
def test_failures_clean_up_and_keep_diagnostics_private(worker, issue):
    def after(cwd, output):
        if issue == "failed":
            return 1
        if issue == "timeout":
            raise subprocess.TimeoutExpired(_SECRET, 30)
        if issue == "os_error":
            raise OSError(_SECRET)
        if issue == "missing":
            output.unlink()
        elif issue == "extra_file":
            (cwd / "vendor").mkdir()
        elif issue == "changed_input":
            (cwd / "composer.json").write_text(_SECRET)
        elif issue == "changed_tool":
            worker.php.write_bytes(b"changed")
        elif issue == "changed_phar":
            worker.phar.write_bytes(b"changed")
        elif issue == "duplicate_json":
            output.write_bytes(b'{"packages":[],' + output.read_bytes()[1:])
        elif issue == "limit":
            output.write_bytes(b" " * (1 << 20) + output.read_bytes())
        else:
            output.write_text(_SECRET)
    worker.after = after
    _reject(worker, {"timeout": "composer_resolver_timeout", "failed": "composer_resolution_failed"}.get(
        issue, "composer_[a-z_]+"))
    assert len(worker.calls) == 1


@pytest.mark.parametrize("issue", ["version", "scope", "duplicate", "missing", "extra", "renamed", "child",
                                  "metadata", "aliases", "platform", "plugin", "stability", "missing_dev"])
def test_altered_native_lock_cannot_prove_resolution(worker, issue):
    def alter(cwd, output):
        lock = json.loads(output.read_bytes())
        rows = lock["packages"]
        if issue == "version":
            rows[1]["version"] = "1.2.5"
        elif issue == "scope":
            rows[1], lock["packages-dev"][0] = lock["packages-dev"][0], rows[1]
        elif issue == "duplicate":
            rows[1] = rows[0]
        elif issue == "missing":
            rows.pop()
        elif issue == "extra":
            rows.append(rows[1])
        elif issue == "renamed":
            rows[1]["name"] = "other/pkg"
        elif issue == "child":
            rows[0]["require"]["depreach/p1"] = "*"
        elif issue == "metadata":
            lock["scripts"] = {}
        elif issue == "aliases":
            lock["aliases"] = ["something"]
        elif issue == "platform":
            lock["platform"] = {"php": "*"}
        elif issue == "plugin":
            rows[0]["type"] = "composer-plugin"
        elif issue == "stability":
            lock["minimum-stability"] = "dev"
        else:
            del lock["packages-dev"]
        output.write_text(json.dumps(lock))
    worker.after = alter
    _reject(worker, "composer_resolver_output")
    assert len(worker.calls) == 1
