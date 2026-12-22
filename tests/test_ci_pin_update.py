"""Offline end-to-end pin updates bound to authored roots and exact release metadata."""
import hashlib
import sys

import pytest

from scripts import ci
from tests.test_ci import advisory, read, release, write


_ROOTS = b"# private-root-comment\r\nOuter>=2,<3\r\ngate>=3,<4\r\nhelper~=1.0\r\n"
_PINS = b"outer==2.0.0\r\ngate==3.1.0\r\nLeaf == 1.2.0   # private-pin-comment\r\nhelper==1.0.0\r\n"
_UPDATED = _PINS.replace(b"1.2.0", b"1.3.0")
_OLD, _NEW = "pkg:pypi/leaf@1.2.0", "pkg:pypi/leaf@1.3.0"
_OUTER, _GATE, _HELPER = "pkg:pypi/outer@2.0.0", "pkg:pypi/gate@3.1.0", "pkg:pypi/helper@1.0.0"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _release(name, version, *requirements):
    record = release(version)
    record["info"].update(name=name, requires_dist=list(requirements))
    record["urls"][0]["filename"] = f"{name}-{version}-py3-none-any.whl"
    return record


def _records():
    return {
        "outer": _release("outer", "2.0.0", "leaf>=1,<1.5"),
        "gate": _release("gate", "3.1.0", "Leaf>=1.2,<2"),
        "helper": _release("helper", "1.0.0"),
        "old": _release("leaf", "1.2.0"),
        "new": _release("leaf", "1.3.0", "helper>=1.0"),
    }


@pytest.fixture
def repo(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, package manager or project execution")

    if sys.platform == "win32":
        info = sys.getwindowsversion()
        version = f"{info.major}.{info.minor}.{info.build}"
        monkeypatch.setattr("platform.win32_ver", lambda: (str(info.major), version, info.service_pack, ""))
    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("socket.socket.connect", forbidden)
    root = tmp_path / "source"
    root.mkdir()
    (root / "requirements.txt").write_bytes(_PINS)
    write(tmp_path / "osv.json", [advisory(name="leaf")])
    return root


def _source(repo, roots=_ROOTS, records=None):
    if roots is not None:
        (repo / "requirements.in").write_bytes(roots)
    write(repo.parent / "releases.json", list((_records() if records is None else records).values()))


def _scan(repo, *options, name="report"):
    out = repo.parent / name
    code = ci.main([str(repo), "--offline", "--python-version", "3.11",
                    "--advisories", str(repo.parent / "osv.json"),
                    "--releases", str(repo.parent / "releases.json"), *options, "-o", str(out)])
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] and summary["projects_scanned"] == 1, summary
    project, = summary["projects"]
    assert project["provider"] == "pinned_requirements" and project["manifest"] == "requirements.txt"
    assert project["versions_checked"] == 4 and project["completeness"] == "partial"
    assert summary["coverage"] != "complete_for_inputs"
    folder = out / project["artifacts"]
    inventory = read(folder / "inventory.json")
    assert inventory["installed_tree_verified"] is inventory["source_artifacts_verified"] is False
    assert (out / "index.html").is_file(), summary["errors"]
    for path in out.rglob("*"):
        if path.is_file():
            raw = path.read_bytes()
            assert all(secret not in raw for secret in (b"private-root-comment", b"private-pin-comment",
                                                        b"private-token", b"private.invalid"))
    return summary, project, folder, inventory


def _edges(bom):
    refs = {item["bom-ref"]: item["purl"] for item in bom["components"]}
    assert len(refs) == len(bom["components"]) == 4
    refs[bom["metadata"]["component"]["bom-ref"]] = "root"
    return {(refs[entry["ref"]], refs[child]) for entry in bom["dependencies"] for child in entry["dependsOn"]}


def _finding(folder):
    row, = read(folder / "findings.json")
    assert row["purl"] == _OLD and row["reachability"]["is_reachable"] is None
    assert row["reachability"]["status"] == "unsupported"
    path, = row["dependency_paths"]
    return path


def _transitive_proposal(result, roots):
    summary, project, folder, inventory = result
    assert summary["exit_code"] == 0 and summary["findings"] == 1 and not summary["errors"]
    assert project["update"] == "proposed" and project["input_sha256"] == _sha(_PINS)
    assert project["manifest_sha256"] == inventory["manifest_sha256"] == _sha(roots)
    graph = inventory["pin_graph"]
    assert graph["status"] == "resolved" and not graph["reasons"]
    assert graph["pins"] == graph["reachable"] == graph["metadata_checked"] == 4
    assert graph["roots"] == 3 and graph["edges"] == 5
    assert set(project["packages"]) == {_OUTER, _GATE, _OLD, _HELPER}
    path = _finding(folder)
    assert path["status"] == "resolved"
    first, last = path["steps"]
    assert first["purl"] in {_OUTER, _GATE} and last["purl"] == _OLD
    assert first["to"] == last["from"] and len(last["alternate_parents"]) == 1
    proposal = read(folder / "proposal.json")
    assert proposal["status"] == "proposed" and proposal["apply_eligible"]
    assert proposal["project_tests"] == "not_run"
    assert proposal["before_sha256"] == _sha(_PINS) and proposal["after_sha256"] == _sha(_UPDATED)
    rescan = proposal["rescan"]
    assert rescan["status"] == "passed" and not rescan["remaining"]
    assert rescan["versions_checked"] == 4 and rescan["input_sha256"] == _sha(_UPDATED)
    assert rescan["pin_graph"]["status"] == "resolved" and rescan["pin_graph"]["edges"] == 6
    assert rescan["completeness"] == "partial"
    assert [item["purl"] for item in rescan["removed"]] == [_OLD]
    original, proposed = read(folder / "sbom.json"), read(folder / "proposed-sbom.json")
    direct = {("root", purl) for purl in (_OUTER, _GATE, _HELPER)}
    assert _edges(original) == direct | {(_OUTER, _OLD), (_GATE, _OLD)}
    # The new release introduces a genuine edge to a pin already in the graph.
    assert _edges(proposed) == direct | {(_OUTER, _NEW), (_GATE, _NEW), (_NEW, _HELPER)}
    action, = read(folder / "plan.json")["actions"]
    instance, = action["instances"]
    assert instance["relationship"] == "transitive" and instance["review_other_parents"]
    assert instance["declaration_group"] == "requirements.in" and instance["partial"] is True
    assert instance["root_dependency"] == first["purl"]


@pytest.mark.parametrize("extra", [False, True])
def test_preview_apply_and_rescan_reconstruct_proposed_graph(repo, extra):
    roots, records = _ROOTS, _records()
    if extra:
        roots = roots.replace(b"gate>", b"gate[fast]>") + b'absent>=1; python_version < "3.10"\r\n'
        records["gate"]["info"].update(provides_extra=["fast"], requires_dist=['leaf>=1.2; extra == "fast"'])
    _source(repo, roots, records)
    manifest, lock = repo / "requirements.in", repo / "requirements.txt"
    initial = manifest.stat()
    preview = _scan(repo)
    _transitive_proposal(preview, roots)
    assert not preview[0]["applied"] and lock.read_bytes() == _PINS
    applied = _scan(repo, "--apply", name="applied")
    _transitive_proposal(applied, roots)
    assert applied[0]["applied"] == ["requirements.txt"] and lock.read_bytes() == _UPDATED
    assert manifest.read_bytes() == roots and manifest.stat().st_mtime_ns == initial.st_mtime_ns
    summary, project, folder, inventory = _scan(repo, "--apply", "--fail-on", "any", name="clean")
    assert summary["exit_code"] == 0 and not summary["findings"] and not summary["applied"]
    assert project["manifest_sha256"] == _sha(roots) and inventory["pin_graph"]["status"] == "resolved"
    assert _edges(read(folder / "sbom.json")) == _edges(read(applied[2] / "proposed-sbom.json"))


def test_direct_leaf_keeps_alternate_parents_and_only_active_root_bound(repo):
    roots = (_ROOTS + b'leaf<1.3; python_version < "3.11"\r\n'
             b'LEAF >=1.2,<1.4; python_version >= "3.11"\r\n')
    _source(repo, roots)
    summary, project, folder, inventory = _scan(repo, "--apply")
    assert summary["exit_code"] == 0 and summary["applied"] == ["requirements.txt"]
    assert project["manifest_sha256"] == _sha(roots) and inventory["pin_graph"]["roots"] == 4
    step, = _finding(folder)["steps"]
    assert step["purl"] == _OLD and len(step["alternate_parents"]) == 2
    edges = _edges(read(folder / "proposed-sbom.json"))
    assert {("root", _NEW), (_OUTER, _NEW), (_GATE, _NEW)} <= edges
    assert (repo / "requirements.in").read_bytes() == roots
    assert (repo / "requirements.txt").read_bytes() == _UPDATED


def _refused(repo, roots, records, *, resolved):
    _source(repo, roots, records)
    summary, project, folder, inventory = _scan(repo, "--apply")
    assert not summary["applied"] and summary["findings"] == 1 and not summary["errors"]
    assert (repo / "requirements.txt").read_bytes() == _PINS
    assert (repo / "requirements.in").read_bytes() == roots
    assert project["manifest_sha256"] == _sha(roots) and project["update"] != "proposed"
    _finding(folder)
    graph = inventory["pin_graph"]
    assert (graph["status"] == "resolved") is resolved
    if not resolved:
        assert graph["reasons"] and set(graph["reasons"]) <= set(inventory["reasons"])
    if (folder / "proposal.json").exists():
        proposal = read(folder / "proposal.json")
        assert proposal["status"] == project["update"]
        assert not proposal.get("apply_eligible")
        assert proposal.get("rescan", {}).get("status") != "passed"
        if project["update"] == "incomplete_constraints":
            action, = proposal["actions"]
            assert action["status"] == "blocked" and action["reasons"] == [proposal["reason"]]
    assert not (folder / "proposed-sbom.json").exists()
    return folder


@pytest.mark.parametrize("case", [
    "gate", "outer", "extra", "direct", "new_missing_pin", "new_missing_metadata", "orphan_after",
])
def test_every_parent_and_root_bound_must_survive_update(repo, case):
    roots, records = _ROOTS, _records()
    if case in {"gate", "outer"}:
        records[case]["info"]["requires_dist"] = ["leaf>=1.2,<1.3"]
    elif case == "extra":
        roots = roots.replace(b"gate>", b"gate[fast]>")
        records["gate"]["info"].update(provides_extra=["fast"], requires_dist=['leaf<1.3; extra == "fast"'])
    elif case == "direct":
        # Both parents allow the candidate. Only the active root declaration excludes it.
        roots += b'LEAF >=1.2, <1.3; python_version >= "3.11"\r\n'
    elif case == "new_missing_pin":
        records["new"]["info"]["requires_dist"] = ["unlocked>=1"]
    elif case == "new_missing_metadata":
        records["new"]["info"]["requires_dist"] = None
    else:
        roots = roots.replace(b"helper~=1.0\r\n", b"")
        records["old"]["info"]["requires_dist"] = ["helper>=1"]
        records["new"]["info"]["requires_dist"] = []
    folder = _refused(repo, roots, records, resolved=True)
    if case in {"new_missing_pin", "new_missing_metadata"}:
        proposal = read(folder / "proposal.json")
        assert proposal["status"] == "incomplete_constraints" and "rescan" not in proposal
        if case == "new_missing_pin":
            assert proposal["constraints"]["unresolved_dependencies"] == ["unlocked"]
        else:
            assert proposal["constraints"]["missing_requires_dist"] == ["leaf"]
    if case in {"extra", "direct", "orphan_after"}:
        proposal = read(folder / "proposal.json")
        rescan = proposal["rescan"]
        assert rescan["status"] == "blocked" and rescan["pin_graph"]["status"] == "incomplete"
        assert rescan["pin_graph"]["reasons"] and proposal["status"] != "proposed"
    if case == "direct":
        path = _finding(folder)
        assert path["status"] == "resolved" and [step["purl"] for step in path["steps"]] == [_OLD]
        action, = read(folder / "plan.json")["actions"]
        assert action["instances"][0]["relationship"] == "direct"


@pytest.mark.parametrize("case", [
    "old_metadata", "missing_requires_dist", "bad_requirement", "incompatible_python", "conflict",
    "unknown_root", "root_conflict", "orphan_before", "directive", "non_registry",
])
def test_source_graph_must_be_resolved_even_if_candidate_metadata_looks_good(repo, case):
    roots, records = _ROOTS, _records()
    if case == "old_metadata":
        del records["old"]
    elif case == "missing_requires_dist":
        records["old"]["info"]["requires_dist"] = None
    elif case == "bad_requirement":
        records["old"]["info"]["requires_dist"] = ["helper >< 1.0"]
    elif case == "incompatible_python":
        records["old"]["info"]["requires_python"] = ">=3.12"
    elif case == "conflict":
        records["outer"]["info"]["requires_dist"] = ["leaf>=1.3"]
    elif case == "unknown_root":
        roots += b"absent>=1\r\n"
    elif case == "root_conflict":
        roots = roots.replace(b"Outer>=2", b"Outer>=2.1")
    elif case == "orphan_before":
        roots = roots.replace(b"helper~=1.0\r\n", b"")
    elif case == "directive":
        roots += b"-r ../private-token.in\r\n"
    else:
        roots += b"extra @ https://private-token@private.invalid/extra.whl\r\n"
    _refused(repo, roots, records, resolved=False)


@pytest.mark.parametrize("existing", [True, False])
def test_manifest_changed_between_prepare_and_apply_invalidates_update(repo, monkeypatch, existing):
    _source(repo, roots=_ROOTS if existing else None)
    original = ci.prepare
    changed = _ROOTS + b"# changed after validation\r\n"
    prepared = []

    def drift(*args, **kwargs):
        status, proposal = original(*args, **kwargs)
        if status == "proposed" and proposal:
            prepared.append(proposal)
            (repo / "requirements.in").write_bytes(changed)
        return status, proposal

    monkeypatch.setattr(ci, "prepare", drift)
    summary, project, _, _ = _scan(repo, "--apply")
    assert prepared == [(repo / "requirements.txt", _PINS, _UPDATED)]
    assert summary["exit_code"] == 4 and summary["errors"][0]["stage"] == "apply"
    assert not summary["applied"] and project["manifest_sha256"] == (_sha(_ROOTS) if existing else None)
    assert (repo / "requirements.in").read_bytes() == changed
    assert (repo / "requirements.txt").read_bytes() == _PINS


@pytest.mark.parametrize("flag,code", [("--require-complete", 3), ("--fail-on=high", 1)])
def test_declared_paths_and_successful_rescan_leave_input_policy_intact(repo, flag, code):
    _source(repo)
    summary, _, folder, inventory = _scan(repo, "--apply", flag)
    assert inventory["pin_graph"]["status"] == "resolved"
    assert read(folder / "proposal.json")["rescan"]["status"] == "passed"
    assert summary["exit_code"] == code and summary["findings"] == 1 and not summary["applied"]
    assert (repo / "requirements.txt").read_bytes() == _PINS
    assert (repo / "requirements.in").read_bytes() == _ROOTS


def test_standalone_pins_keep_legacy_behavior_without_claiming_edges(repo):
    records = _records()
    del records["old"]
    _source(repo, roots=None, records=records)
    summary, project, folder, inventory = _scan(repo, "--apply")
    assert summary["exit_code"] == 0 and summary["applied"] == ["requirements.txt"]
    assert not project.get("manifest_sha256") and inventory.get("pin_graph", {}).get("status") != "resolved"
    assert _finding(folder)["status"] == "unknown" and not read(folder / "sbom.json")["dependencies"]
    assert (repo / "requirements.txt").read_bytes() == _UPDATED
    assert not (repo / "requirements.in").exists()
