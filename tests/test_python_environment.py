"""Synthetic installed metadata. No target interpreter, environment or network."""
import hashlib
import json
import os
import socket
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import python_environment as env

TARGET = "3.11.8"
SECRET = "private-token-must-never-be-shared"
URL = f"https://user:{SECRET}@example.invalid/private"
MARKERS = {
    "python_full_version": TARGET, "python_version": "3.11", "os_name": "posix",
    "sys_platform": "linux", "platform_system": "Linux", "platform_release": "6.1",
    "platform_machine": "aarch64", "platform_python_implementation": "CPython",
    "implementation_name": "cpython", "implementation_version": TARGET, "platform_version": SECRET,
}


def package(name, version="1", *, requires=(), requested=False, **fields):
    return {"metadata": {"name": name, "version": version, "metadata_version": "2.3",
                         "requires_dist": list(requires), **fields},
            "metadata_location": f"/{SECRET}/not-even-a-directory", "requested": requested}


def inspect_report(tmp_path, *packages, **options):
    path = tmp_path / "pip-inspect.json"
    path.write_text(json.dumps({"installed": packages, "version": "1", "pip_version": "24.3",
                                "environment": MARKERS, **options}), encoding="utf-8")
    return path


def read(path, target=TARGET):
    result = env.read_environment(path, python_version=target)
    assert SECRET not in json.dumps(result)
    return result


def distribution(site, name, headers="", *, version="1", requested=False):
    directory = site / f"{name}-{version}.dist-info"
    directory.mkdir(parents=True)
    (directory / "METADATA").write_text(
        f"Metadata-Version: 2.3\nName: {name}\nVersion: {version}\nHome-page: {URL}\n"
        f"{headers}\nBody line\nRequires-Dist: not-a-dependency\n", encoding="utf-8")
    if requested:
        (directory / "REQUESTED").touch()
    return directory


def graph(result):
    names = {p["bom-ref"]: p["name"] for p in result["components"]}
    root = result["metadata"].get("component")
    if root:
        names[root["bom-ref"]] = "ROOT"
    return {names[row["ref"]]: {names[r] for r in row["dependsOn"]} for row in result["dependencies"]}


def reasons(result):
    return set(result["depreach"]["reasons"])


def test_pip_metadata_requested_transitive_markers_and_cycle(tmp_path):
    path = inspect_report(tmp_path,
                          package("My_App", requested=True,
                                  requires=["Lib[http]>=2", 'skip; sys_platform == "win32"']),
                          package("lib", "2.0", provides_extra=["http", "sftp"], requires=[
                              'HTTP_Codec[TLS]; extra == "http" and sys_platform == "linux"',
                              'not-installed; extra == "sftp"', 'other; python_version < "3.11"']),
                          package("http-codec", provides_extra=["tls"], requires=[
                              'tls>=2; extra == "tls" and platform_machine == "aarch64"']),
                          package("tls", "2.0rc1", requires=["lib[http]"]), package("unrelated"))
    # 2.0rc1 does not satisfy >=2, even if prereleases are allowed.
    result = read(path)
    assert "dependency_version_conflict" in reasons(result)
    assert graph(result)["http-codec"] == set()
    path.write_text(path.read_text().replace("2.0rc1", "2.1rc1"))
    result = read(path)
    coverage = result["depreach"]
    assert coverage["provider"] == "pip-inspect"
    assert coverage["input_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert coverage["evidence"] == "installed_metadata"
    assert coverage["completeness"] == "partial"
    assert coverage["installed_tree_verified"] is coverage["source_artifacts_verified"] is False
    assert reasons(result) == {"environment_scope_unverified", "distribution_origin_unverified"}
    assert {c["purl"] for c in result["components"]} == {
        "pkg:pypi/my-app@1", "pkg:pypi/lib@2.0", "pkg:pypi/http-codec@1", "pkg:pypi/tls@2.1rc1",
        "pkg:pypi/unrelated@1",
    }
    assert graph(result) == {"ROOT": {"my-app"}, "my-app": {"lib"}, "lib": {"http-codec"},
                             "http-codec": {"tls"}, "tls": {"lib"}, "unrelated": set()}


def test_no_guessed_root_or_extra_or_host_marker(tmp_path):
    app = package("app", provides_extra=["ftps"], requires=[
        'maybe; extra == "ftps"', "core", 'maybe; sys_platform != "other"'])
    app.pop("requested")
    result = read(inspect_report(tmp_path, app, package("maybe"), package("core", requested=1),
                                 environment={"python_full_version": TARGET}))
    assert not result["metadata"]
    assert graph(result)["app"] == {"core"}
    assert {"incomplete_marker_environment", "unknown_requested_status", "unknown_requested_extras",
            "unresolved_environment_marker", "missing_project_root"} <= reasons(result)


def test_pip_uses_reported_environment_with_explicit_mismatch(tmp_path):
    result = read(inspect_report(tmp_path, package("app", requires=['backport; python_version < "3.12"'],
                                                    requested=True, requires_python=">=3.12"),
                                 package("backport", requires_python="!")), "3.12")
    assert result["depreach"]["environment"] == {"python_full_version": TARGET, "python_version": "3.11"}
    assert {"target_python_mismatch", "incompatible_target_python", "invalid_requires_python"} <= reasons(result)
    assert graph(result)["app"] == {"backport"}


def test_conflicting_versions_and_duplicate_instances(tmp_path):
    path = inspect_report(tmp_path, package("main", requested=True, requires=["Lib==2", "missing", "x>=2", "x"]),
                          package("lib"), package("lib", "2"), package("LIB", "2"), package("x"))
    result = read(path)
    libs = [c for c in result["components"] if c["name"] == "lib"]
    assert len({c["bom-ref"] for c in libs}) == 3
    assert len({c["purl"] for c in libs}) == 2
    assert graph(result)["main"] == set()
    assert {"ambiguous_dependency", "missing_dependency", "dependency_version_conflict",
            "conflicting_package_instances"} <= reasons(result)


def test_missing_version_alongside_valid_copy_is_ambiguous(tmp_path):
    result = read(inspect_report(tmp_path, package("main", requires=["lib"], requested=True),
                                 package("lib", "2"), package("lib", None)))
    assert {"missing_package_version", "ambiguous_dependency"} <= reasons(result)
    assert graph(result)["main"] == set()


@pytest.mark.parametrize("requirements", [["lib[http]", "lib>=2"], ["lib>=2", "lib[http]"]])
def test_conflicting_requirement_retracts_extras_regardless_of_order(tmp_path, requirements):
    result = read(inspect_report(tmp_path, package("app", requested=True, requires=requirements),
                                 package("lib", provides_extra=["http"], requires=['child; extra == "http"']),
                                 package("child")))
    assert "dependency_version_conflict" in reasons(result)
    assert graph(result) == {"ROOT": {"app"}, "app": set(), "lib": set(), "child": set()}


def test_late_conflict_in_extra_retains_independent_request(tmp_path):
    result = read(inspect_report(tmp_path,
                                 package("app", requested=True, requires=["first[extra]", "lib[sql]"]),
                                 package("first", provides_extra=["extra"],
                                         requires=["lib[http]", 'lib>2; extra == "extra"']),
                                 package("lib", provides_extra=["http", "sql"],
                                         requires=['client; extra == "http"', 'db; extra == "sql"']),
                                 package("client"), package("db")))
    assert "dependency_version_conflict" in reasons(result)
    assert graph(result)["first"] == set()
    assert graph(result)["lib"] == {"db"}


def test_partial_metadata_keeps_other_components_and_no_raw_inputs(tmp_path):
    fallback = package("good", requested=True, requires=[None, "!!" + URL, "lib[unknown]", "invalid"])
    path = inspect_report(tmp_path, fallback, package("lib"), package("invalid", None),
                          package("bad_version", URL), package(URL), {}, {"metadata": None})
    result = read(path)
    assert graph(result)["good"] == {"lib"}
    assert {"invalid_requirement", "invalid_distribution_metadata", "missing_dependency",
            "missing_package_version", "unverified_extra"} <= reasons(result)
    assert len(result["components"]) == 2


def test_editable_and_direct_are_not_index_packages(tmp_path, monkeypatch):
    app = package("app", requires=["first", "urlpin @ " + URL], requested=True)
    app["direct_url"] = {"url": URL, "dir_info": {"editable": True}}
    first = package("first", requires=["second>=2"])
    first["direct_url"] = {"url": URL, "archive_info": {}}
    path = inspect_report(tmp_path, app, first, package("second", "2"), package("urlpin"))
    original = os.open

    def safe_open(filename, *args, **kwargs):
        assert Path(filename) == path
        return original(filename, *args, **kwargs)

    monkeypatch.setattr(os, "open", safe_open)
    result = read(path)
    assert {"editable_install", "unsupported_package_source", "unsupported_dependency_source"} <= reasons(result)
    assert {c["name"] for c in result["components"] if "purl" not in c} == {"app", "first"}
    assert graph(result) == {"ROOT": {"app"}, "app": {"first"}, "first": {"second"},
                             "second": set(), "urlpin": set()}


def test_dist_metadata_only_no_execution_or_other_files(tmp_path, monkeypatch):
    site = tmp_path / SECRET
    app = distribution(site, "App", "Requires-Dist: lib[driver]\nRequires-Dist: other\n"
                       "    ; python_version >= '3.12'\n", requested=True)
    (app / "direct_url.json").write_text(URL)
    (app / "RECORD").write_text(URL)
    (site / "load.pth").write_text("import sys; sys.exit(1)")
    (site / "setup.py").write_text("raise RuntimeError('must never be run')")
    (site / "legacy.egg-info").mkdir()
    distribution(site, "lib", "Provides-Extra: driver\nRequires-Dist: c; extra == 'driver'\n")
    distribution(site, "c")
    original = os.open
    opened = []

    def spy(filename, *args, **kwargs):
        opened.append(Path(filename))
        return original(filename, *args, **kwargs)

    env.target_environment()
    with monkeypatch.context() as scoped:
        scoped.setattr(os, "open", spy)
        scoped.setattr(socket, "socket", lambda *a, **k: pytest.fail("network"))
        scoped.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("subprocess"))
        result = read(site)
    assert {p.name for p in opened} == {"METADATA"}
    assert len(opened) == 3
    assert graph(result) == {"ROOT": {"app"}, "app": {"lib"}, "lib": {"c"}, "c": set()}
    assert {"legacy_distribution_unsupported", "unsupported_package_source", "assumed_marker_environment"} <= (
        reasons(result))
    assert "missing_dependency" not in reasons(result)
    assert result["depreach"]["provider"] == "dist-info"
    assert result["depreach"]["selection"]["scope"] == "all_installed"
    assert result == read(site)
    digest = result["depreach"]["input_sha256"]
    (app / "RECORD").write_text("new content")
    assert digest == read(site)["depreach"]["input_sha256"]
    (app / "REQUESTED").unlink()
    second = read(site)
    assert "missing_project_root" in reasons(second)
    assert second["depreach"]["input_sha256"] != digest
    (app / "METADATA").write_text("Name: new\nVersion: 3\n")
    assert read(site)["depreach"]["input_sha256"] != second["depreach"]["input_sha256"]


def test_invalid_or_missing_metadata_cannot_look_complete(tmp_path):
    (tmp_path / "absent.dist-info").mkdir()
    (distribution(tmp_path, "malformed") / "METADATA").write_text("Name: A\nName: B\nVersion: 1\n")
    (distribution(tmp_path, "partial") / "METADATA").write_text("Name: C\n")
    result = read(tmp_path)
    assert result["components"] == []
    assert {"invalid_distribution_metadata", "missing_distribution_metadata", "missing_package_version",
            "missing_project_root"} <= reasons(result)
    assert result["depreach"]["completeness"] == "unknown"


@pytest.mark.parametrize("data", [
    "{}", '{"version": 1, "installed": []}', '{"version":"2", "installed":[]}',
    '{"version":"1", "installed":[], "unknown":NaN}',
    '{"version":"1", "installed":{}, "environment":{}}',
    '{"version":"1", "installed":[], "installed":[]}',
    '{"version":"1", "installed":[], "environment":{"python_version":"https://user:token@host"}}',
    SECRET, '{"version":"1","installed":[' + SECRET,
])
def test_bad_input_fails_without_exposing_raw_values(tmp_path, data):
    path = tmp_path / "pip-inspect.json"
    path.write_text(data)
    with pytest.raises(ValueError, match="^Invalid or unsafe Python environment metadata$"):
        read(path)


@pytest.mark.parametrize("target", ["parent", "directory", "METADATA", "REQUESTED", "direct_url.json",
                                    "pip-inspect.json", "fifo", "hardlink"])
def test_links_reparse_and_special_files_fail_closed(tmp_path, monkeypatch, target):
    site = tmp_path / "site-packages"
    dist = distribution(site, "app", requested=True)
    path = inspect_report(site, package("app")) if target == "pip-inspect.json" else site
    blocked = {"parent": tmp_path, "directory": dist, "pip-inspect.json": path,
               "fifo": dist / "METADATA", "hardlink": dist / "METADATA"}.get(target, dist / target)
    original = Path.lstat

    def mock(candidate):
        if candidate != blocked:
            return original(candidate)
        if target == "parent":
            return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        if target == "hardlink":
            return SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=2)
        return SimpleNamespace(st_mode=stat.S_IFIFO if target == "fifo" else stat.S_IFLNK)

    monkeypatch.setattr(Path, "lstat", mock)
    with pytest.raises(ValueError):
        read(path)


@pytest.mark.parametrize("limit", ["_MAX_BYTES", "_MAX_METADATA", "_MAX_ENTRIES", "_MAX_DISTRIBUTIONS",
                                   "_MAX_DECLARATIONS", "_MAX_CHECKS"])
def test_bounds(tmp_path, monkeypatch, limit):
    distribution(tmp_path, "x", "Requires-Dist: y\nRequires-Dist: z\n")
    distribution(tmp_path, "y")
    monkeypatch.setattr(env, limit, 1)
    with pytest.raises(ValueError):
        read(tmp_path)


def test_directory_aggregate_and_single_report_bytes_are_limited(tmp_path, monkeypatch):
    first = distribution(tmp_path, "a")
    distribution(tmp_path, "b")
    report = inspect_report(tmp_path, package("a"))
    monkeypatch.setattr(env, "_MAX_BYTES", (first / "METADATA").stat().st_size + 1)
    for path in [report, tmp_path]:
        with pytest.raises(ValueError):
            read(path)
