"""Offline inventory controls for parent links, registry evidence and selected versions."""
import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_cargo import _lock, _SOURCE
from tests.test_ci_resolved_exports import _jar, _assets
from tests.test_fleet import offline
from tests.test_npm_paths import inventory as npm_inventory
from tests.test_pnpm_lock import WORKSPACE
from tests.test_python_locks import APP, LOCK
from tests.test_python_environment import inspect_report, package, TARGET, URL
from tests.test_xml_inventory import POM
from tests.test_yarn_lock import CLASSIC, MANIFEST


pytestmark = pytest.mark.usefixtures("offline")


@pytest.fixture
def app(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    return root


def _scan(root, ecosystem, name, version, *, flags=(), issues=()):
    affected = {"package": {"ecosystem": ecosystem, "name": name}, "versions": [version]}
    db = write(root.parent / "osv.json", [{"id": "TEST-1", "affected": [affected]}])
    out = root.parent / "out"
    assert ci.main([str(root), "--offline", "--advisories", str(db), *flags, "-o", str(out)]) == 0
    summary = read(out / "summary.json")
    assert not summary["errors"] and not summary["skipped"] and not summary["applied"]
    project, = summary["projects"]
    assert project["lookup_issues"] == list(issues)
    return project, read(out / "findings.json")


def _match(project, rows, purl, *, parent=None, direct=False, paths="dependency_paths"):
    finding, = rows
    assert purl in project["packages"] and finding["purl"] == purl and finding["cve"] == "TEST-1"
    assert finding["installed_version"] == purl.rsplit("@", 1)[1]
    assert finding["reachability"]["status"] == "unsupported" and finding["reachability"]["is_reachable"] is None
    route, = finding[paths]
    assert [route["component_ref"]] == finding["component_refs"]
    if not (parent or direct):
        assert route["status"] == "unknown" and not route["steps"] and route["reasons"]
        return
    assert route["status"] == "resolved"
    assert [step["purl"] for step in route["steps"]] == ([purl] if direct else [parent, purl])


@pytest.mark.parametrize("filename", ["poetry.lock", "Pipfile.lock"])
@pytest.mark.parametrize("local", [False, True], ids=["index", "local"])
def test_flat_lock_registry_boundary(app, filename, local):
    if filename == "poetry.lock":
        extra = '\nsource = {type = "directory", url = "../demo"}' if local else ""
        (app / filename).write_text(
            '[[package]]\nname = "other"\nversion = "1"\ngroups = ["main"]\n'
            '[[package]]\nname = "demo"\nversion = "1.2.3"\ngroups = ["main"]' + extra, encoding="utf-8")
        gap = "unsupported_package_source"
    else:
        entry = {"version": "==1.2.3"}
        if local:
            entry["path"] = "../demo"
        write(app / filename, {"default": {"other": {"version": "==1"}, "demo": entry}})
        gap = "unresolved_requirement"
    project, rows = _scan(app, "PyPI", "demo", "1.2.3")
    assert "dependency_edges_unavailable" in project["inventory_reasons"]
    if local:
        assert gap in project["inventory_reasons"]
        assert project["packages"] == ["pkg:pypi/other@1"] and project["versions_checked"] == 1 and not rows
    else:
        _match(project, rows, "pkg:pypi/demo@1.2.3")


@pytest.mark.parametrize("broken", [False, True], ids=["selected", "conflict"])
def test_uv_environment_and_edge_compatibility(app, broken):
    lock = LOCK
    if broken:
        metadata = '[package.metadata]\nrequires-dist = [{ name = "transport", specifier = ">=2" }]\n'
        marker = "[package.optional-dependencies]\nhttp"
        lock = lock.replace(marker, metadata + marker)
    (app / "uv.lock").write_text(lock, encoding="utf-8")
    (app / "pyproject.toml").write_text(APP, encoding="utf-8")
    project, rows = _scan(app, "PyPI", "transport", "1", flags=("--python-version", "3.11.9"))
    assert "pkg:pypi/transport@2" not in project["packages"]
    assert ("dependency_version_conflict" in project["inventory_reasons"]) is broken
    _match(project, rows, "pkg:pypi/transport@1", parent=None if broken else "pkg:pypi/client@2.0")


@pytest.mark.parametrize("ambiguous", [False, True], ids=["pure", "ambiguous"])
def test_bundler_platform_selection(app, ambiguous):
    extra = "    codec (1.2.3-x86_64-linux)\n" if ambiguous else ""
    (app / "Gemfile.lock").write_text(
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    bridge (1.0.0)\n      codec\n"
        f"    codec (1.2.3)\n{extra}\nDEPENDENCIES\n  bridge\n", encoding="utf-8")
    project, rows = _scan(app, "RubyGems", "codec", "1.2.3")
    assert ("ambiguous_dependency" in project["inventory_reasons"]) is ambiguous
    _match(project, rows, "pkg:gem/codec@1.2.3", parent=None if ambiguous else "pkg:gem/bridge@1.0.0")


@pytest.mark.parametrize("missing", [False, True], ids=["versioned", "unversioned"])
def test_npm_intermediate_identity(app, missing):
    bridge = {"dependencies": {"leaf": "^1"}}
    if not missing:
        bridge["version"] = "2.0.0"
    npm_inventory(app, {"dependencies": {"bridge": "^2"}},
                  {"node_modules/bridge": bridge, "node_modules/leaf": {"version": "1.2.3"}})
    project, rows = _scan(app, "npm", "leaf", "1.2.3", issues=("component_without_purl",) if missing else ())
    _match(project, rows, "pkg:npm/leaf@1.2.3", parent=None if missing else "pkg:npm/bridge@2.0.0",
           paths="installation_paths")


@pytest.mark.parametrize("missing", [False, True], ids=["present", "missing"])
def test_yarn_manifest_controls_root(app, missing):
    if not missing:
        write(app / "package.json", MANIFEST)
    (app / "yarn.lock").write_text(CLASSIC, encoding="utf-8")
    project, rows = _scan(app, "npm", "leaf", "2.2.2")
    assert "pkg:npm/leaf@1.1.2" in project["packages"]
    assert ("yarn_manifest_missing" in project["inventory_reasons"]) is missing
    _match(project, rows, "pkg:npm/leaf@2.2.2", parent=None if missing else "pkg:npm/right@2.0.1")


@pytest.mark.parametrize("missing", [False, True], ids=["explicit", "suffix"])
def test_pnpm_peer_path_requires_an_edge(app, missing):
    data = WORKSPACE.replace("    dependencies:\n      host: 19.0.0", "    optional: true") if missing else WORKSPACE
    (app / "pnpm-lock.yaml").write_text(data, encoding="utf-8")
    project, rows = _scan(app, "npm", "host", "19.0.0")
    assert "pkg:npm/host@18.0.0" in project["packages"]
    assert ("pnpm_peer_unresolved" in project["inventory_reasons"]) is missing
    _match(project, rows, "pkg:npm/host@19.0.0", parent=None if missing else "pkg:npm/%40org/plugin@1.0.0")


@pytest.mark.parametrize("indirect", [False, True], ids=["direct", "indirect"])
def test_go_minimum_does_not_identify_a_parent(app, indirect):
    annotation = " // indirect" if indirect else ""
    (app / "go.mod").write_text("module example.org/app\nrequire example.org/leaf v1.2.3" + annotation + "\n",
                                encoding="utf-8")
    project, rows = _scan(app, "Go", "example.org/leaf", "1.2.3")
    assert "go_requirements_are_minimum_versions" in project["inventory_reasons"]
    assert ("go_indirect_paths_unknown" in project["inventory_reasons"]) is indirect
    _match(project, rows, "pkg:golang/example.org/leaf@v1.2.3", direct=not indirect)


@pytest.mark.parametrize("editable", [False, True], ids=["requested", "editable"])
def test_inspect_parent_identity(app, editable):
    parent = package("root", requires=["demo>=1"], requested=True)
    if editable:
        parent["direct_url"] = {"url": URL, "dir_info": {"editable": True}}
    inspect_report(app, parent, package("demo", "1.0"))
    project, rows = _scan(app, "PyPI", "demo", "1.0", flags=("--python-version", TARGET),
                          issues=("component_without_purl",) if editable else ())
    _match(project, rows, "pkg:pypi/demo@1.0", parent=None if editable else "pkg:pypi/root@1")


def test_cargo_git_copy_does_not_use_public_advisories(app):
    data = _lock(4).replace(_SOURCE.encode(), b"git+https://example.invalid/leaf", 1)
    (app / "Cargo.lock").write_bytes(data)
    project, rows = _scan(app, "crates.io", "leaf", "1.2.0")
    assert "unmodeled_dependency" in project["inventory_reasons"]
    assert project["versions_checked"] == 1 and project["packages"] == ["pkg:cargo/outer@1.0.0"] and not rows


@pytest.mark.parametrize("dynamic", [False, True], ids=["managed", "dynamic"])
def test_maven_management_requires_a_concrete_version(app, dynamic):
    data = POM.replace("<revision>1.2.3</revision>", "<revision>[1,2)</revision>") if dynamic else POM
    (app / "pom.xml").write_text(data, encoding="utf-8")
    project, rows = _scan(app, "Maven", "example:lib", "1.2.3")
    assert "transitive_closure_not_established" in project["inventory_reasons"]
    if dynamic:
        assert "maven_version_unresolved" in project["inventory_reasons"] and not rows
        assert project["versions_checked"] > 0
        assert not any(p.startswith("pkg:maven/example/lib@") for p in project["packages"])
    else:
        _match(project, rows, "pkg:maven/example/lib@1.2.3", direct=True)


@pytest.mark.parametrize("snapshot", [False, True], ids=["stable", "snapshot"])
def test_maven_tree_parent_version(app, snapshot):
    version = "2.0.0-SNAPSHOT" if snapshot else "2.0.0"
    parent = _jar("gateway", version, _jar("codec", "1.2.3", scope="runtime"))
    write(app / "maven-deps.json", _jar("app", "1.0.0", parent, scope=""))
    project, rows = _scan(app, "Maven", "org.example:codec", "1.2.3")
    assert ("maven_version_unresolved" in project["inventory_reasons"]) is snapshot
    _match(project, rows, "pkg:maven/org.example/codec@1.2.3",
           parent=None if snapshot else "pkg:maven/org.example/gateway@2.0.0")


def test_nuget_restore_matches_only_the_affected_framework(app):
    _assets(app)
    project, rows = _scan(app, "NuGet", "sample.codec", "1.2.3")
    assert "pkg:nuget/Sample.Codec@1.2.4" in project["packages"]
    _match(project, rows, "pkg:nuget/Sample.Codec@1.2.3", parent="pkg:nuget/Sample.Gateway@2.0.0")
    assert rows[0]["dependency_paths"][0]["target"] == "net8.0"
