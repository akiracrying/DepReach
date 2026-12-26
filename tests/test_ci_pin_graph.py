"""Independent offline checks for the paired Python input graph in CI and watch."""
import hashlib

import pytest
from packaging.markers import default_environment

from scripts import ci, watch
from tests.test_ci import read, write


_ROOTS = b"First>=1,<2\r\nSecond==1.0  # private-declaration-comment\r\n"
_PINS = b"first==1.0\nsecond==1.0\nbridge==2.0\nleaf==3.0\n"
_URL = "https://private-name:private-token@example.invalid/unpublished.whl"
_FIRST = "pkg:pypi/first@1.0"
_SECOND = "pkg:pypi/second@1.0"
_BRIDGE = "pkg:pypi/bridge@2.0"
_LEAF = "pkg:pypi/leaf@3.0"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _release(name, version, *requirements, **extra):
    return {"info": {"name": name, "version": version, "requires_dist": list(requirements),
                     "yanked": False, **extra}}


def _releases():
    return [_release("first", "1.0", "Bridge>=2,<3"), _release("second", "1.0", "bridge==2.0"),
            _release("bridge", "2.0", "leaf>=3"), _release("leaf", "3.0")]


def _advisory(name, version):
    return {"id": "TEST-" + name, "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "PyPI", "name": name}, "versions": [version]}]}


def _private_data_absent(out):
    for path in out.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert not any(token in data for token in (
                b"private-name", b"private-token", b"example.invalid", b"unpublished.whl", b"private-declaration-comment",
            )), path.relative_to(out)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    default_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("No network, package manager or referenced URL access is permitted")

    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    root = tmp_path / "source"
    root.mkdir()
    (root / "requirements.in").write_bytes(_ROOTS)
    (root / "requirements.txt").write_bytes(_PINS)
    write(tmp_path / "pypi.json", _releases())
    write(tmp_path / "osv.json", [_advisory("first", "1.0"), _advisory("leaf", "3.0")])
    return root


def test_outage_retains_advisories_without_disclosing_error(repo, monkeypatch):
    def outage(url):
        raise ConnectionError(_URL)

    monkeypatch.setattr("scripts.ci_data._fetch_json", outage)
    out = repo.parent / "failure"
    assert ci.main([str(repo), "--advisories", str(repo.parent / "osv.json"),
                    "--allow-pypi", "--apply", "-o", str(out)]) == 4
    project, = read(out / "summary.json")["projects"]
    assert project["status"] == "scanned"
    assert project["update"] == "incomplete_inputs"
    assert project["pin_graph"]["reasons"] == ["pin_graph_lookup_failed"]
    assert {row["purl"] for row in read(out / "findings.json")} == {_LEAF, _FIRST}
    assert (repo / "requirements.txt").read_bytes() == _PINS
    assert "Python dependency graph" in (out / "index.html").read_text(encoding="utf-8")
    _private_data_absent(out)


def test_compare_uses_same_graph_cache_without_proposing_on_base(repo, monkeypatch):
    counts = []
    releases = {r["info"]["name"]: r for r in _releases()}

    def online(url):
        counts.append(url)
        return releases[url.split("/")[-3]]

    monkeypatch.setattr("scripts.ci_data._fetch_json", online)
    base = repo.parent / "base"
    base.mkdir()
    (base / "requirements.txt").write_bytes(_PINS)
    (base / "requirements.in").write_bytes(_ROOTS)
    out = repo.parent / "compare"
    assert ci.main([str(repo), "--advisories", str(repo.parent / "osv.json"),
                    "--base-root", str(base), "--allow-pypi", "-o", str(out)]) == 0
    assert len(set(counts)) == len(counts) == 4
    head = read(out / "summary.json")["projects"][0]
    parent = read(out / "base/summary.json")["projects"][0]
    assert head["pin_graph"]["status"] == "resolved"
    assert head["pin_graph"] == parent["pin_graph"]
    assert read(out / "findings.json") == read(out / "base/findings.json")
    assert parent["update"] == "not_requested"
    assert not (out / "base/project-0001/proposal.json").exists()
    assert "4 of 4 pins linked" in (out / "index.html").read_text(encoding="utf-8")


def test_budget_includes_all_new_graph_requests(monkeypatch):
    from scripts.ci_data import Releases
    requests = []
    monkeypatch.setattr("scripts.ci_data._fetch_json", lambda url: requests.append(url) or {})
    registry = Releases(network=True)
    for index in range(64):
        assert registry.graph_lookup(f"package{index}", "1") == {}
    assert registry.graph_lookup("package0", "1") == {}
    with pytest.raises(RuntimeError):
        registry.graph_lookup("overflow", "1")
    assert len(requests) == 64


def _scan(root, *, registry=True, offline=True, version="3.11.9", name="ci"):
    out = root.parent / name
    options = ["--offline"] if offline else []
    if registry:
        options += ["--releases", str(root.parent / "pypi.json")]
    code = ci.main([str(root), "--advisories", str(root.parent / "osv.json"),
                    "--python-version", version, *options, "-o", str(out)])
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == 0 and not summary["errors"], summary.get("errors")
    assert summary["projects_scanned"] == 1 and not summary["skipped"] and not summary["applied"]
    assert summary["coverage"] == "partial"
    project, = summary["projects"]
    assert project["provider"] == "pinned_requirements" and project["manifest"] == "requirements.txt"
    assert "transitive_closure_not_established" in project["inventory_reasons"]
    inventory = read(out / project["artifacts"] / "inventory.json")
    assert project["input_sha256"] == inventory["input_sha256"] == _sha((root / "requirements.txt").read_bytes())
    if (root / "requirements.in").exists():
        assert project["manifest_sha256"] == inventory["manifest_sha256"] == _sha((root / "requirements.in").read_bytes())
        assert project["pin_graph"] == inventory["pin_graph"]
    _private_data_absent(out)
    return out, inventory


def _paths(out):
    rows = read(out / "findings.json")
    assert read(out / "project-0001/findings.json") == rows
    results = read(out / "results.sarif")["runs"][0]["results"]
    assert len(rows) == len(results) > 0
    paths = {}
    for row, result in zip(rows, results):
        assert result["properties"]["dependency_paths"] == row["dependency_paths"]
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        assert "codeFlows" not in result
        path, = row["dependency_paths"]
        assert row["component_refs"] == [path["component_ref"]]
        paths[row["purl"]] = path
    return paths


def _graph(out):
    bom = read(out / "project-0001/sbom.json")
    refs = {c["purl"]: c["bom-ref"] for c in bom["components"]}
    root = bom["metadata"]["component"]["bom-ref"]
    edges = {(row["ref"], child) for row in bom["dependencies"] for child in row["dependsOn"]}
    return root, refs, edges


def test_paired_inputs_preserve_direct_indirect_and_alternate_parents(repo):
    out, inventory = _scan(repo)
    graph = inventory["pin_graph"]
    assert graph["status"] == "resolved" and not graph["reasons"]
    assert graph["roots"] == 2 and graph["edges"] == 5
    assert graph["pins"] == graph["reachable"] == graph["metadata_checked"] == 4
    root, refs, edges = _graph(out)
    assert edges == {(root, refs[_FIRST]), (root, refs[_SECOND]), (refs[_FIRST], refs[_BRIDGE]),
                     (refs[_SECOND], refs[_BRIDGE]), (refs[_BRIDGE], refs[_LEAF])}
    paths = _paths(out)
    assert paths.keys() == {_FIRST, _LEAF}
    assert [s["purl"] for s in paths[_FIRST]["steps"]] == [_FIRST]
    assert paths[_LEAF]["status"] == "resolved"
    parent, bridge, leaf = paths[_LEAF]["steps"]
    assert parent["from"] == root and parent["purl"] in {_FIRST, _SECOND}
    assert {parent["to"], *bridge["alternate_parents"]} == {refs[_FIRST], refs[_SECOND]}
    assert bridge["from"] == parent["to"] and bridge["to"] == leaf["from"] == refs[_BRIDGE]
    assert leaf["purl"] == _LEAF and leaf["to"] == refs[_LEAF]
    assert (repo / "requirements.in").read_bytes() == _ROOTS and (repo / "requirements.txt").read_bytes() == _PINS


def test_watch_reuses_recorded_edges_to_report_a_new_leaf_without_checkout(repo, monkeypatch):
    db = repo.parent / "osv.json"
    write(db, [_advisory("first", "1.0")])
    before, inventory = _scan(repo)
    assert _paths(before).keys() == {_FIRST}
    repo.rename(repo.parent / "removed-example")
    (repo.parent / "pypi.json").rename(repo.parent / "removed-index.json")
    monkeypatch.setattr(ci.Releases, "lookup", lambda *a, **k: pytest.fail("Unexpected metadata lookup"))
    write(db, [_advisory("first", "1.0"), _advisory("leaf", "3.0")])
    out = repo.parent / "replay"
    assert watch.main([str(before), "--offline", "--advisories", str(db), "-o", str(out)]) == 0
    assert _graph(out) == _graph(before)
    assert read(out / "summary.json")["projects"][0]["manifest_sha256"] == inventory["manifest_sha256"]
    event, = read(out / "watch.json")["events"]
    assert event["kind"] == "new_advisory" and event["purl"] == _LEAF
    path = _paths(out)[_LEAF]
    assert path["status"] == "resolved" and [s["purl"] for s in path["steps"]][1:] == [_BRIDGE, _LEAF]
    assert len(path["steps"][1]["alternate_parents"]) == 1
    _private_data_absent(out)


@pytest.mark.parametrize("offline", [True, False])
def test_local_advisories_never_authorize_pypi_metadata_or_inferred_paths(repo, monkeypatch, offline):
    monkeypatch.setattr(ci.Releases, "lookup", lambda *a, **k: pytest.fail("Unexpected metadata lookup"))
    out, inventory = _scan(repo, registry=False, offline=offline)
    assert inventory["pin_graph"]["status"] == "not_requested"
    assert inventory["pin_graph"]["metadata_checked"] == 0
    paths = _paths(out)
    assert paths.keys() == {_FIRST, _LEAF}
    assert all(p["status"] == "unknown" and not p["steps"] for p in paths.values())


def test_pins_without_the_declaration_do_not_establish_direct_or_indirect_edges(repo):
    (repo / "requirements.in").rename(repo.parent / "removed-declaration")
    out, inventory = _scan(repo)
    assert not inventory.get("manifest_sha256")
    assert all(p["status"] == "unknown" and not p["steps"] for p in _paths(out).values())


def test_identical_pin_files_do_not_share_a_different_projects_roots(repo):
    for folder in ("direct", "unpaired"):
        nested = repo / folder
        nested.mkdir()
        (nested / "requirements.txt").write_bytes(_PINS)
    (repo / "direct/requirements.in").write_bytes(b"leaf>=3\n")
    out = repo.parent / "combined"
    code = ci.main([str(repo), "--offline", "--advisories", str(repo.parent / "osv.json"),
                    "--releases", str(repo.parent / "pypi.json"), "-o", str(out)])
    summary = read(out / "summary.json")
    assert code == 0 and summary["projects_scanned"] == 3 and not summary["errors"]
    projects = {p["manifest"]: p for p in summary["projects"]}
    assert {p["input_sha256"] for p in projects.values()} == {_sha(_PINS)}
    assert projects["direct/requirements.txt"]["manifest_sha256"] == _sha(b"leaf>=3\n")
    assert projects["requirements.txt"]["manifest_sha256"] == _sha(_ROOTS)
    assert projects["unpaired/requirements.txt"].get("manifest_sha256") is None
    paths = {r["manifest"]: r["dependency_paths"][0] for r in read(out / "findings.json") if r["purl"] == _LEAF}
    assert len(paths["requirements.txt"]["steps"]) == 3
    assert [s["purl"] for s in paths["direct/requirements.txt"]["steps"]] == [_LEAF]
    assert paths["unpaired/requirements.txt"]["status"] == "unknown"
    _private_data_absent(out)


def test_missing_sibling_dependency_preserves_the_other_verified_chain(repo):
    releases = _releases()
    releases[0]["info"]["requires_dist"] = ["absent>=1"]
    write(repo.parent / "pypi.json", releases)
    out, inventory = _scan(repo)
    assert inventory["pin_graph"]["status"] == "incomplete" and "missing_pin" in inventory["reasons"]
    leaf = _paths(out)[_LEAF]
    assert leaf["status"] == "resolved"
    assert [s["purl"] for s in leaf["steps"]] == [_SECOND, _BRIDGE, _LEAF]
    assert not leaf["steps"][1]["alternate_parents"]


def test_unpaired_requirements_in_is_reported_as_a_gap(repo):
    (repo / "requirements.txt").rename(repo.parent / "removed-pins")
    out = repo.parent / "missing"
    assert ci.main([str(repo), "--offline", "--advisories", str(repo.parent / "osv.json"), "-o", str(out)]) == 3
    summary = read(out / "summary.json")
    assert summary["projects_scanned"] == summary["versions_checked"] == 0
    assert summary["skipped"] == [{"path": "requirements.in", "reason": "unsupported_or_missing_lock"}]
    _private_data_absent(out)


def test_root_includes_do_not_read_external_declarations_or_follow_urls(repo, monkeypatch):
    (repo.parent / "private.in").write_bytes(b"leaf>=3\n")
    (repo / "requirements.in").write_bytes(f"-r ../private.in\n--index-url {_URL}\n".encode())
    monkeypatch.setattr(ci.Releases, "lookup", lambda *a, **k: pytest.fail("No verified root"))
    out, inventory = _scan(repo)
    graph = inventory["pin_graph"]
    assert graph["status"] == "incomplete" and "unsupported_root_directive" in graph["reasons"]
    assert graph["roots"] == graph["edges"] == graph["metadata_checked"] == 0
    assert all(p["status"] == "unknown" and not p["steps"] for p in _paths(out).values())


@pytest.mark.parametrize("case,reason", [
    ("missing_pin", "missing_pin"), ("missing_record", "pin_metadata_unavailable"),
    ("no_requirements", "missing_requires_dist"), ("unsatisfied", "pin_version_conflict"),
    ("ambiguous", "pin_graph_requires_plain_pins"), ("direct_url", "direct_url_dependency"),
    ("metadata_url", "direct_url_dependency"),
])
def test_unconfirmed_edges_never_promote_the_leaf_to_a_root(repo, case, reason):
    releases = _releases()
    if case == "missing_pin":
        (repo / "requirements.txt").write_bytes(_PINS.replace(b"bridge==2.0\n", b""))
    elif case == "missing_record":
        releases.pop(2)
    elif case == "no_requirements":
        del releases[2]["info"]["requires_dist"]
    elif case == "unsatisfied":
        releases[2]["info"]["requires_dist"] = ["leaf>=4"]
    elif case == "ambiguous":
        (repo / "requirements.txt").write_bytes(_PINS + b"bridge==2.1\n")
        releases[1]["info"]["requires_dist"] = ["bridge>=2,<3"]
        releases.append(_release("bridge", "2.1", "leaf>=3"))
    elif case == "direct_url":
        (repo / "requirements.in").write_bytes(f"leaf @ {_URL}  # private-declaration-comment\n".encode())
    else:
        releases[2]["info"]["requires_dist"] = [f"leaf @ {_URL}"]
    write(repo.parent / "pypi.json", releases)
    out, inventory = _scan(repo)
    graph = inventory["pin_graph"]
    assert graph["status"] == "incomplete" and reason in graph["reasons"], graph
    assert reason in inventory["reasons"]
    if case == "ambiguous":
        assert graph["edges"] == graph["metadata_checked"] == 0
    leaf = _paths(out)[_LEAF]
    assert leaf["status"] == "unknown" and not leaf["steps"] and leaf["reasons"]


@pytest.mark.parametrize("version,extra,active", [
    ("3.11.9", "[fast]", True), ("3.11.9", "", False), ("3.12.0", "[fast]", False),
])
def test_markers_and_extras_select_paths_in_the_requested_python_environment(repo, version, extra, active):
    (repo / "requirements.in").write_bytes(f"First{extra}>=1\n".encode())
    (repo / "requirements.txt").write_bytes(b"first==1.0\nleaf==3.0\n")
    write(repo.parent / "pypi.json", [
        _release("first", "1.0", 'leaf>=3; extra == "fast" and python_version < "3.12"', provides_extra=["fast"]),
        _release("leaf", "3.0"),
    ])
    out, inventory = _scan(repo, version=version)
    graph = inventory["pin_graph"]
    leaf = _paths(out)[_LEAF]
    if active:
        assert graph["status"] == "resolved" and leaf["status"] == "resolved"
        assert [step["purl"] for step in leaf["steps"]] == [_FIRST, _LEAF]
    else:
        assert "unreachable_pin" in graph["reasons"]
        assert leaf["status"] == "unknown" and not leaf["steps"]
