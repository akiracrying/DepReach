"""Offline contract tests for the CI Python inventory boundary."""

import json
import socket
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts.python_locks import read_python_lock


APP = """
[project]
name = "web-app"
version = "1"
requires-python = ">=3.10"
dependencies = ["client[http]>=2", "unix ; sys_platform == 'linux'"]

[dependency-groups]
dev = [{include-group = "test"}, "lint"]
test = ["runner"]

[project.optional-dependencies]
unselected = ["docs"]
"""

LOCK = """
version = 1
revision = 3
requires-python = ">=3.10"

[[package]]
name = "web_app"
version = "1"
source = { virtual = "." }
dependencies = [
  {name = "client", extra = ["http"]},
  {name = "unix", marker = "sys_platform == 'linux'"},
]
[package.dev-dependencies]
dev = [{name = "runner"}, {name = "lint"}]
test = [{name = "runner"}]
[package.optional-dependencies]
unselected = [{name = "docs"}]

[[package]]
name = "client"
version = "2.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
  {name = "transport", version = "1", marker = "python_full_version < '3.12'"},
  {name = "transport", version = "2", marker = "python_full_version >= '3.12'"},
]
[package.optional-dependencies]
http = [{name = "http-codec", extra = ["secure"]}]
ftp = [{name = "ftp-codec"}]

[[package]]
name = "transport"
version = "1"
resolution-markers = ["python_full_version < '3.12'"]
source = { registry = "https://pypi.org/simple" }
dependencies = [{name = "client"}]

[[package]]
name = "transport"
version = "2"
resolution-markers = ["python_full_version >= '3.12'"]
source = { registry = "https://pypi.org/simple" }
dependencies = [{name = "client"}]

[[package]]
name = "http_codec"
version = "1"
source = { registry = "https://pypi.org/simple" }
[package.optional-dependencies]
secure = [{name = "tls"}]
"""


def package(name, version="1", *, source='{ registry = "https://pypi.org/simple" }'):
    return f'\n[[package]]\nname = "{name}"\nversion = "{version}"\nsource = {source}\n'


LOCK += "".join(package(name) for name in ("runner", "lint", "tls", "unix", "docs", "ftp-codec"))


def uv(tmp_path, lock=LOCK, app=APP, *, python="3.11.9", platform="linux", include_dev=True):
    path = tmp_path / "uv.lock"
    path.write_text(lock, encoding="utf-8")
    if app is not None:
        path.with_name("pyproject.toml").write_text(app, encoding="utf-8")
    return read_python_lock(path, environment={"python_full_version": python, "sys_platform": platform},
                            include_dev=include_dev)


def graph(bom):
    refs = {c["bom-ref"]: c["name"] for c in bom["components"]}
    root = bom["metadata"]["component"]
    refs[root["bom-ref"]] = root["name"]
    return {refs[d["ref"]]: {refs[ref] for ref in d["dependsOn"]} for d in bom["dependencies"]}


def properties(bom, name):
    comp = next(c for c in bom["components"] if c["name"] == name)
    return {prop["name"]: prop["value"] for prop in comp["properties"]}


def test_uv_selected_environment_extras_nested_groups_and_cycle(tmp_path):
    bom = uv(tmp_path)
    assert bom["specVersion"] == "1.5"
    assert bom["depreach"]["completeness"] == "complete"
    assert bom["depreach"]["installed_tree_verified"] is False
    assert bom["depreach"]["environment"]["python_version"] == "3.11"
    assert {c["purl"] for c in bom["components"]} == {
        "pkg:pypi/client@2.0", "pkg:pypi/transport@1", "pkg:pypi/http-codec@1",
        "pkg:pypi/tls@1", "pkg:pypi/unix@1", "pkg:pypi/runner@1", "pkg:pypi/lint@1",
    }
    assert graph(bom) == {
        "web-app": {"client", "unix", "runner", "lint"},
        "client": {"transport", "http-codec"}, "http-codec": {"tls"},
        "transport": {"client"}, "runner": set(), "unix": set(), "lint": set(), "tls": set(),
    }
    assert properties(bom, "runner")["depreach:dependency-scope"] == "group:dev,group:test"
    assert json.loads(properties(bom, "http-codec")["depreach:requested-extras"]) == ["secure"]


def test_uv_runtime_only_different_target(tmp_path):
    bom = uv(tmp_path, python="3.12.1", platform="win32", include_dev=False)
    assert {c["purl"] for c in bom["components"]} == {
        "pkg:pypi/client@2.0", "pkg:pypi/transport@2", "pkg:pypi/http-codec@1", "pkg:pypi/tls@1",
    }
    assert graph(bom)["web-app"] == {"client"}
    assert "incompatible_target_python" in uv(tmp_path, python="3.9")["depreach"]["reasons"]


def test_uv_stale_root_metadata_does_not_override_project(tmp_path):
    lock = LOCK.replace("[package.dev-dependencies]", """
[package.metadata]
requires-dist = [{name = "client", specifier = "<2"}, {name = "unix"}]
[package.dev-dependencies]""")
    bom = uv(tmp_path, lock, APP.replace(", \"unix ; sys_platform == 'linux'\"", ""))
    assert {"dependency_version_conflict", "undeclared_dependency"} <= set(bom["depreach"]["reasons"])
    assert graph(bom)["web-app"] == {"runner", "lint"}


def test_uv_local_sources_are_not_matched_as_registry_packages(tmp_path):
    lock = LOCK.replace(package("tls"), package("tls", source='{directory = "../private"}'))
    bom = uv(tmp_path, lock)
    assert not graph(bom)["http-codec"]
    assert "unsupported_package_source" in bom["depreach"]["reasons"]
    assert "private" not in json.dumps(bom)


def test_uv_incompatible_requires_dist_and_stale_project_are_not_edges(tmp_path):
    lock = LOCK.replace('[package.optional-dependencies]\nhttp', """
[package.metadata]
requires-dist = [{ name = "transport", specifier = ">=2" }]
[package.optional-dependencies]
http""")
    bom = uv(tmp_path, lock)
    assert "dependency_version_conflict" in bom["depreach"]["reasons"]
    assert graph(bom)["client"] == {"http-codec"}
    assert "pkg:pypi/transport@1" in {c["purl"] for c in bom["components"]}
    stale = uv(tmp_path, app=APP.replace(">=2", ">=3"))
    assert "dependency_version_conflict" in stale["depreach"]["reasons"]
    assert "client" not in graph(stale)["web-app"]


def test_uv_missing_intermediate_does_not_promote_its_child(tmp_path):
    bom = uv(tmp_path, LOCK.replace('name = "http_codec"\nversion = "1"', 'name = "http_codec"'))
    assert "missing_package_version" in bom["depreach"]["reasons"]
    assert "http-codec" not in graph(bom)["client"]
    assert "tls" not in graph(bom)["web-app"]
    assert all(c.get("purl") for c in bom["components"])


def test_uv_ambiguous_instances_keep_distinct_refs_without_inventing_paths(tmp_path):
    bom = uv(tmp_path, LOCK + package("tls", source='{registry = "https://token@custom.invalid"}'))
    assert "ambiguous_dependency" in bom["depreach"]["reasons"]
    assert graph(bom)["http-codec"] == set()
    assert len({c["bom-ref"] for c in bom["components"] if c["purl"] == "pkg:pypi/tls@1"}) == 2
    assert "token" not in json.dumps(bom)


def test_uv_missing_manifest_and_missing_root_are_explicit(tmp_path):
    assert "missing_project_manifest" in uv(tmp_path, app=None)["depreach"]["reasons"]
    bom = uv(tmp_path, "version = 1\n" + package("lone"))
    assert "missing_project_root" in bom["depreach"]["reasons"]
    assert "component" not in bom["metadata"] and not bom["dependencies"]


def test_pinned_requirements_are_flat_and_never_follow_includes(tmp_path, monkeypatch):
    path = tmp_path / "requirements-prod.txt"
    path.write_text("-r ../outside.txt\n-c constraints.txt\n--index-url https://secret.invalid\n"
                    "client[extra]==2 \\\n --hash=sha256:abc\n# ignored\nfoo>=1\n"
                    "other==1 ; python_version < '3.9'\n", encoding="utf-8")
    original = Path.read_text
    def only_input(self, *args, **kwargs):
        assert self == path
        return original(self, *args, **kwargs)
    monkeypatch.setattr(Path, "read_text", only_input)
    bom = read_python_lock(path, environment={"python_full_version": "3.11"})
    assert [c["purl"] for c in bom["components"]] == ["pkg:pypi/client@2"]
    assert "component" not in bom["metadata"] and not bom["dependencies"]
    assert bom["depreach"]["completeness"] == "partial"
    assert set(bom["depreach"]["reasons"]) == {
        "transitive_closure_not_established", "unsupported_requirements_directive", "unresolved_requirement",
    }
    assert "secret" not in json.dumps(bom)


@pytest.mark.parametrize("filename, text", [
    ("Pipfile.lock", json.dumps({
        "default": {"web": {"version": "==2"}, "skipped": {"version": "==1", "markers": "python_version < '2'"}},
        "develop": {"runner": {"version": "==1"}},
    })),
    ("poetry.lock", """
[[package]]
name = "web"
version = "2"
groups = ["main", "test"]
[[package]]
name = "skipped"
version = "1"
groups = ["main"]
markers = "python_version < '2'"
[[package]]
name = "runner"
version = "1"
groups = ["test"]
"""),
])
def test_other_flat_locks_do_not_imply_direct_edges(tmp_path, filename, text):
    path = tmp_path / filename
    path.write_text(text, encoding="utf-8")
    bom = read_python_lock(path)
    assert not bom["dependencies"]
    assert bom["depreach"]["completeness"] == "partial"
    assert {c["purl"] for c in bom["components"]} == {"pkg:pypi/web@2", "pkg:pypi/runner@1"}
    runtime = read_python_lock(path, include_dev=False)
    assert [c["name"] for c in runtime["components"]] == ["web"]


def test_uv_reads_only_its_two_data_files(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, project interpreter or subprocess allowed")
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    executable = tmp_path / ".venv" / "bin" / "python"
    executable.parent.mkdir(parents=True)
    executable.write_text("raise SystemExit(1)")
    app = APP + '\n[build-system]\nbuild-backend = "trap"\n'
    assert uv(tmp_path, app=app)["depreach"]["completeness"] == "complete"


@pytest.mark.parametrize("kind", ["symlink", "junction"])
def test_reject_redirected_project_manifest_or_parent(tmp_path, monkeypatch, kind):
    # lstat fixtures also exercise these checks on Windows without link privileges.
    original = Path.lstat

    def redirected(self):
        if kind == "symlink" and self.name == "pyproject.toml":
            return SimpleNamespace(st_mode=stat.S_IFLNK)
        if kind == "junction" and self == tmp_path:
            return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        return original(self)

    monkeypatch.setattr(Path, "lstat", redirected)
    with pytest.raises(ValueError):
        uv(tmp_path, app=None)


@pytest.mark.parametrize("filename, text", [
    ("Pipfile.lock", '{"default": {}, "default": {}}'),
    ("uv.lock", "version = 2\npackage = []"),
    ("uv.lock", "version = 1\npackage = [{}]"),
    ("poetry.lock", "package = [3]"),
])
def test_malformed_locks_rejected(tmp_path, filename, text):
    path = tmp_path / filename
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError):
        read_python_lock(path)
