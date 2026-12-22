"""Mixed services use static inventories and never run a build or project test."""
import json
import os
import stat
from pathlib import Path

import pytest

from scripts import ci_components
from scripts.ci_components import detect_components, select_components
from tests.test_ci_profile import _file, _npm, _python
from tests.test_go_list import _LIB, _local, _record
from tests.test_maven_tree import _node, _tree
from tests.test_pnpm_profile import _project as _pnpm


_POM = """<project><dependencies><dependency>
<groupId>org.example</groupId><artifactId>demo</artifactId><version>1.0</version>
</dependency></dependencies></project>"""
_MOD = "module example.org/service\nrequire example.org/lib v1.2.3\n"
_MAVEN = json.dumps(_tree(_node("demo")))
_GO = json.dumps([_local(Imports=[_LIB]), _record()])


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network calls, commands or imported project tests")

    for operation in ("subprocess.Popen", "os.system", "socket.socket.connect", "socket.getaddrinfo",
                      "requests.Session.request", "runpy.run_path"):
        monkeypatch.setattr(operation, forbidden)


def test_each_scan_remains_visible_without_a_draft_profile(tmp_path):
    _python(tmp_path / "services/api")
    _npm(tmp_path / "web")
    _pnpm(tmp_path / "worker")
    _file(tmp_path, "services/java/pom.xml", _POM)
    _file(tmp_path, "services/go/go.mod", _MOD + "require example.org/extra v1.0.0 // indirect\n")
    _file(tmp_path, "services/go/go.sum", "opaque sidecar\n")
    _file(tmp_path, "archives/maven/maven-deps.json", _MAVEN)
    _file(tmp_path, "archives/go/go-deps.json", _GO)
    profiles, scans, reason = select_components(tmp_path)
    assert reason == "mixed_component_profiles"
    assert profiles == {"services/api": "unittest", "web": "node:test", "worker": "node:test"}
    assert list(scans.items()) == [
        ("archives/go", "go-deps.json"), ("archives/maven", "maven-deps.json"),
        ("services/go", "go.mod"), ("services/java", "pom.xml"),
    ]
    assert detect_components(tmp_path) == (profiles, reason)


def test_only_scans_keep_whole_repo_read_only_and_only_drafts_keep_original_contract(tmp_path):
    _file(tmp_path, "java/pom.xml", _POM)
    _file(tmp_path, "go/go.mod", _MOD)
    assert select_components(tmp_path) == ({}, {}, "unsupported_project")
    assert detect_components(tmp_path) == ({}, "unsupported_project")
    _python(tmp_path / "api")
    assert select_components(tmp_path / "api") == ({}, {}, "unsupported_project")
    _npm(tmp_path / "clients/web")
    assert select_components(tmp_path / "clients") == ({"web": "node:test"}, {}, "component_profiles")


@pytest.mark.parametrize("filename,body", [
    ("pom.xml", ""), ("pom.xml", "<project/>"), ("go.mod", "module example.org/service\n"),
    ("go.mod", "malformed"), ("maven-deps.json", json.dumps(_tree())), ("maven-deps.json", "{}"),
    ("go-deps.json", json.dumps([_local()])), ("go-deps.json", "[]"),
    ("go.mod", _MOD + "replace example.org/other => ../api\n"),
    ("pom.xml", _POM.replace("<project>", "<project><modules><module>../api</module></modules>")),
    ("pom.xml", _POM.replace("<project>", "<project><parent><relativePath>../api</relativePath></parent>")),
    ("go-deps.json", json.dumps([_local(Imports=[_LIB, "missing"]), _record()])),
    ("maven-deps.json", json.dumps(_tree(_node("demo"), {}))),
])
def test_reject_empty_invalid_or_ambiguous_inventory(tmp_path, filename, body):
    _python(tmp_path / "api")
    _file(tmp_path, "private/" + filename, body)
    assert select_components(tmp_path) == ({}, {}, "unsupported_component")


@pytest.mark.parametrize("extra", [
    "pom.xml", "go.mod", "go.work", "apps/.npmrc", "apps/.mvn/maven.config", "pnpm-workspace.yaml",
    "apps/java/go.sum", "apps/java/go.mod", "apps/java/maven-deps.json", "apps/java/requirements.txt",
    "apps/java/nested/go.mod", "apps/api/go.mod", "apps/go.mod", "apps/other/Cargo.lock",
    "apps/other/go.sum", "apps/other/GO-DEPS.JSON", "apps/other/maven-deps.JSON",
    "apps/other/requirements.in", "apps/other/private.lock", "bad.path/go.mod", "a/b/c/d/e/go.mod",
])
def test_either_kind_of_service_can_invalidate_the_layout(tmp_path, extra):
    _python(tmp_path / "apps/api")
    _file(tmp_path, "apps/java/pom.xml", _POM)
    _file(tmp_path, extra, _MOD)
    assert select_components(tmp_path)[:2] == ({}, {})


def test_failing_checker_cannot_be_downgraded_to_inventory_only(tmp_path):
    _python(tmp_path / "api")
    _file(tmp_path, "go/go.mod", _MOD)
    _npm(tmp_path / "web", manifest={"scripts": {"test": "must-not-run"}})
    assert select_components(tmp_path) == ({}, {}, "unsupported_component")


def test_limit_counts_both_kinds_before_any_inventory_read(tmp_path, monkeypatch):
    _python(tmp_path / "api")
    for i in range(7):
        _file(tmp_path, f"go{i}/go.mod", _MOD)
    assert len(select_components(tmp_path)[1]) == 7
    _file(tmp_path, "java/pom.xml", _POM)
    monkeypatch.setattr(ci_components, "load_inventory", lambda *a, **k: pytest.fail("over limit"))
    assert select_components(tmp_path) == ({}, {}, "component_limit")


@pytest.mark.parametrize("name", ["go.mod", "go.sum"])
@pytest.mark.parametrize("link", ["symlink", "hardlink"])
def test_do_not_follow_linked_scan_inputs_or_sidecars(tmp_path, monkeypatch, name, link):
    _python(tmp_path / "api")
    _file(tmp_path, "go/go.mod", _MOD)
    if name == "go.sum":
        _file(tmp_path, "go/go.sum", "opaque sidecar")
    original = Path.lstat

    def linked(path):
        info = original(path)
        if path != tmp_path / "go" / name:
            return info
        fields = list(info)
        if link == "symlink":
            fields[stat.ST_MODE] = stat.S_IFLNK
        else:
            fields[stat.ST_NLINK] = 2
        return os.stat_result(fields)

    monkeypatch.setattr(Path, "lstat", linked)
    assert select_components(tmp_path)[:2] == ({}, {})


def test_go_declaration_limit_checked_before_parsing(tmp_path, monkeypatch):
    _python(tmp_path / "api")
    _file(tmp_path, "go/go.mod", _MOD + "//" + "a" * (1024 * 1024))
    monkeypatch.setattr(ci_components, "load_inventory", lambda *a, **k: pytest.fail("oversized"))
    assert select_components(tmp_path) == ({}, {}, "unsupported_component")


def test_inventory_changed_during_read_rejects_all_profiles(tmp_path, monkeypatch):
    _python(tmp_path / "api")
    _file(tmp_path, "java/pom.xml", _POM)
    load = ci_components.load_inventory

    def changed(path, **kwargs):
        result = load(path, **kwargs)
        path.write_text("<project/>", encoding="utf-8")
        return result

    monkeypatch.setattr(ci_components, "load_inventory", changed)
    assert select_components(tmp_path) == ({}, {}, "unsupported_component")
