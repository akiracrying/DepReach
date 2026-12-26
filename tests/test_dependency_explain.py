"""Rebuild anonymous dependency evidence from synthetic CI artifacts, offline."""
from collections import Counter
import hashlib
import json

import pytest

from scripts import ci, dependency_explain, watch
from tests import test_ci_go_list as go, test_ci_pin_update as pins, test_composer_paths as composer
from tests.test_ci import advisory, read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_risk import _project as npm_project
from tests.test_fleet import offline as offline


def _scan(root, records, *flags, code=0):
    output = root.parent / "report"
    db = write(root.parent / "input.json", records)
    assert ci.main([str(root), "--offline", "--advisories", str(db), *flags, "-o", str(output)]) == code
    return output


def _packet(*, direct=0, transitive=0, unknown=0, depth=0, alternate=False, hints=0, complete=False, lookup=True):
    return {"scope": "dependency_paths_only", "includes_code": False, "evidence": [
        {"id": "e1", "kind": "dependency_paths", "value": {
            "instances": direct + transitive + unknown, "direct": direct, "transitive": transitive,
            "unknown": unknown, "max_depth": depth, "alternate_parents": alternate}},
        {"id": "e2", "kind": "remediation_signals", "value": {
            "fix_hints": hints, "inventory_complete": complete, "lookup_complete": lookup}},
        {"id": "e3", "kind": "dependency_limits", "value": {"runtime_verified": False, "fix_verified": False}},
    ]}


def _rejected(folder, limit=1):
    with pytest.raises(ValueError) as caught:
        dependency_explain.packets(folder, limit)
    assert caught.value.args == ("invalid_dependency_evidence",)


def _save(folder, rows):
    # Keep both copies and the outer digest coherent to exercise semantic checks.
    summary = read(folder / "summary.json")
    start = 0
    for project in summary["projects"]:
        end = start + project["findings"]
        write(folder / project["artifacts"] / "findings.json", rows[start:end])
        start = end
    summary["findings_sha256"] = hashlib.sha256(write(folder / "findings.json", rows).read_bytes()).hexdigest()
    write(folder / "summary.json", summary)


@pytest.mark.parametrize("linked", [True, False])
def test_composer_parent_or_unknown_without_disclosing_the_project(tmp_path, linked):
    root = tmp_path / "private-checkout"
    composer._project(root)
    if not linked:
        (root / "composer.json").unlink()
    record = {**composer._record(), "summary": "private text, include the project name",
              "references": [{"type": "WEB", "url": "https://private.invalid"}]}
    folder = _scan(root, [record], "--require-complete", code=3)
    root.rename(tmp_path / "gone")
    before = snapshot(folder)
    expected = _packet(transitive=1, depth=2) if linked else _packet(unknown=1)
    output = dependency_explain.packets(folder, 1)
    assert output == (3, [(1, 1, expected)], Counter())
    assert snapshot(folder) == before
    for secret in ("example", "leaf", "bridge", "private", "TEST", "pkg:", "1.2.3", "composer"):
        assert secret not in json.dumps(output)


@pytest.mark.parametrize("nested", [False, True])
def test_npm_uses_only_validated_installations_and_checks_all_copies(tmp_path, nested):
    root = tmp_path / "web"
    npm_project(root, nested=nested)
    folder = _scan(root, [advisory("npm")])
    expected = _packet(direct=1, transitive=int(nested), alternate=not nested, depth=2 if nested else 1,
                       hints=1, complete=True)
    assert dependency_explain.packets(folder, 1) == (0, [(1, 1, expected)], Counter())
    rows = read(folder / "findings.json")
    rows[0]["installation_paths"][-1]["steps"][-1]["omitted_parent_count"] = False
    _save(folder, rows)
    _rejected(folder)


def test_pin_graph_multiple_parents_keeps_limits_without_implying_a_verified_fix(tmp_path):
    root = tmp_path / "python"
    root.mkdir()
    (root / "requirements.txt").write_bytes(pins._PINS)
    pins._source(root)
    folder = _scan(root, [advisory(name="leaf")], "--releases", str(tmp_path / "releases.json"),
                   "--fail-on", "any", code=1)
    expected = _packet(transitive=1, depth=2, alternate=True, hints=1)
    assert dependency_explain.packets(folder, 1) == (1, [(1, 1, expected)], Counter())
    summary = read(folder / "summary.json")
    summary["projects"][0]["pin_graph"]["edges"] -= 1
    write(folder / "summary.json", summary)
    _rejected(folder)


def test_pin_without_roots_is_unknown_even_with_fix_hints_and_lookup_gaps(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "requirements.txt").write_bytes(b"demo==1.2.0\n")
    record = advisory()
    record["affected"][0]["ranges"].append({"type": "unknown", "events": []})
    folder = _scan(root, [record])
    expected = _packet(unknown=1, hints=1, lookup=False)
    assert dependency_explain.packets(folder, 1) == (0, [(1, 1, expected)], Counter())
    # A hand-added root and a plausible matching path still lack a verified
    # requirements.in graph.
    summary, rows = read(folder / "summary.json"), read(folder / "findings.json")
    sbom = folder / "project-0001/sbom.json"
    bom = read(sbom)
    bom["metadata"]["component"] = {"type": "application", "name": "project", "bom-ref": "depreach:root"}
    ref = rows[0]["component_refs"][0]
    bom["dependencies"] = [{"ref": "depreach:root", "dependsOn": [ref]}]
    summary["projects"][0]["sbom_sha256"] = hashlib.sha256(write(sbom, bom).read_bytes()).hexdigest()
    write(folder / "summary.json", summary)
    rows[0]["dependency_paths"][0].update(status="resolved", reasons=[], steps=[
        {"from": "depreach:root", "to": ref, "purl": rows[0]["purl"],
         "alternate_parents": [], "omitted_parent_count": 0}])
    _save(folder, rows)
    _rejected(folder)


def test_complete_go_build_and_normalized_version_hints(tmp_path):
    root = tmp_path / "source"
    go._save(root, go._records())
    record = go._advisory(interval=True)
    duplicate = go._advisory(interval=True)
    duplicate.update(id="TEST-ALIAS", aliases=[record["id"]])
    duplicate["affected"][0]["ranges"][0]["events"][-1]["fixed"] = "v1.2.4"
    folder = _scan(root, [record, duplicate])
    expected = _packet(transitive=1, depth=2, complete=True, hints=1)
    assert dependency_explain.packets(folder, 1) == (0, [(1, 1, expected)], Counter())


@pytest.mark.parametrize("source", ["osv", "vdb"])
def test_provider_specific_hints_without_accessing_provider(tmp_path, monkeypatch, source):
    root = tmp_path / "source"
    root.mkdir()
    (root / "requirements.txt").write_bytes(b"demo==1.2.0\n")
    folder = tmp_path / "report"
    args = [str(root), "-o", str(folder)]
    if source == "osv":
        from scripts import ci_data
        from scripts.osv import OsvIndex

        # The server matched a record outside locally applicable ranges.
        index = OsvIndex([advisory(fix="1.1.0")])
        monkeypatch.setattr(ci_data, "_osv_query", lambda purl: index.lookup(purl, server_matched=True))
        args += ["--source", "osv"]
        expected = _packet(unknown=1, hints=0, lookup=False)
    else:
        from scripts import composition_analysis as local, update_db

        monkeypatch.setattr(local, "ensure_vdb_available", lambda: None)
        monkeypatch.setattr(local, "search_by_any", lambda *a, **k: [
            {"cve_id": "TEST-FIX", "source_data": {}, "fix_version": "1.3.0", "purl_prefix": "pkg:pypi/demo"}])
        monkeypatch.setattr(update_db, "snapshot_time", lambda: None)
        args += ["--offline"]
        expected = _packet(unknown=1, hints=1)
    assert ci.main(args) == 0
    assert dependency_explain.packets(folder, 1) == (0, [(1, 1, expected)], Counter())
    rows = read(folder / "findings.json")
    rows[0][source + "_fix_versions"] = ["unsupported"]
    _save(folder, rows)
    _rejected(folder)


def test_hint_replay_binds_snapshot_match_and_bounds_untrusted_records(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "requirements.txt").write_bytes(b"demo==1.2.0\n")
    folder = _scan(root, [advisory()])
    rows = read(folder / "findings.json")
    row, = rows
    record, = row["source_records"]
    for data, key, value in (
        (row, "osv_fix_versions", []), (row, "osv_fix_versions", ["1.4.0"]),
        (record, "matched", 1), (record, "matched", False), (record, "id", "unrelated"),
        (record, "versions", ["1" * 257]), (record, "versions", ["1.2.0"] * 100_000),
        (record, "ranges", [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.4.0"}]}]),
    ):
        previous, data[key] = data[key], value
        _save(folder, rows)
        _rejected(folder)
        data[key] = previous


def test_unmatched_alias_record_cannot_contribute_a_fix_hint(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "requirements.txt").write_bytes(b"demo==1.2.0\n")
    other = {**advisory(fix="1.1.0"), "id": "TEST-OTHER"}
    report = _scan(root, [advisory(), other])
    rows = read(report / "findings.json")
    row, = rows
    assert {record["id"]: record["matched"] for record in row["source_records"]} == {
        "TEST-1": True, "TEST-OTHER": False}
    expected = _packet(unknown=1, hints=1, lookup=False)
    assert dependency_explain.packets(report, 1) == (0, [(1, 1, expected)], Counter())
    row["osv_fix_versions"] = ["1.1.0", "1.3.0"]
    _save(report, rows)
    _rejected(report)


def test_indices_are_local_to_each_project_and_rows_after_limit_are_checked(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    for name in ("api", "worker"):
        composer._project(root / name)
    folder = _scan(root, [composer._record("bridge"), composer._record()])
    direct, indirect = _packet(direct=1, depth=1), _packet(transitive=1, depth=2)
    assert dependency_explain.packets(folder, 3) == (
        0, [(1, 1, direct), (1, 2, indirect), (2, 1, direct)], Counter(limit=1))
    rows = read(folder / "findings.json")
    rows[-1]["dependency_paths"][0]["steps"][-1]["from"] = "depreach:root"
    _save(folder, rows)
    _rejected(folder, 3)


@pytest.fixture
def report(tmp_path):
    root = tmp_path / "service"
    composer._project(root)
    return _scan(root, [composer._record()])


def test_recomputed_finding_digest_cannot_authorize_inconsistent_evidence(report):
    rows = read(report / "findings.json")
    row, = rows
    path, = row["dependency_paths"]
    first, last = path["steps"]
    for target, key, value in (
        (row, "installed_version", "1.2.0"), (row, "package", "private"), (row, "source", "vdb"),
        (row, "manifest", "other/composer.lock"), (row, "component_refs", ["depreach:composer:1"]),
        (row["reachability"], "is_reachable", False), (path, "status", "unknown"), (path, "steps", [last]),
        (path, "component_ref", first["to"]), (first, "from", "unknown"), (first, "purl", row["purl"]),
        (last, "alternate_parents", ["extra"]), (last, "omitted_parent_count", False),
        (last, "omitted_parent_count", 1), (last, "to", first["to"]),
    ):
        previous, target[key] = target[key], value
        _save(report, rows)
        _rejected(report)
        target[key] = previous
    row["installation_paths"] = []
    _save(report, rows)
    _rejected(report)


def test_checksums_and_exact_local_rows_and_risks_are_required(report):
    for name in ("findings.json", "project-0001/sbom.json", "project-0001/open-risks.json"):
        path = report / name
        raw = path.read_bytes()
        path.write_bytes(raw + b" ")
        _rejected(report)
        path.write_bytes(raw)
    local = report / "project-0001/findings.json"
    records = read(local)
    write(local, [{**records[0], "description": "changed"}])
    _rejected(report)
    write(local, records)
    summary = read(report / "summary.json")
    risks = report / "project-0001/open-risks.json"
    risk, = read(risks)
    changed = write(risks, [{**risk, "component_refs": ["depreach:composer:1"]}])
    summary["projects"][0]["open_risks_sha256"] = hashlib.sha256(changed.read_bytes()).hexdigest()
    write(report / "summary.json", summary)
    _rejected(report)


def test_reject_recheck_unbound_summary_non_scan_and_bad_limit(report):
    replay = report.parent / "again"
    assert watch.main([str(report), "--offline", "--advisories", str(report.parent / "input.json"),
                       "-o", str(replay)]) == 0
    _rejected(replay)
    for limit in (True, 1.0, 0, 51):
        _rejected(report, limit)
    path = report / "summary.json"
    original = path.read_bytes()
    for key in ("findings_sha256", "sbom_sha256", "open_risks_sha256"):
        data = json.loads(original)
        del (data if key == "findings_sha256" else data["projects"][0])[key]
        write(path, data)
        _rejected(report)
    for changes in ({"applied": ["private"]}, {"exit_code": False}, {"errors": ["private"]}, {"delivery": {}},
                    {"scope": "private"}, {"coverage": "complete_for_inputs"}, {"verification": "passed"},
                    {"inventory_reused": False}, {"inventory_precedes_update": True}):
        write(path, {**json.loads(original), **changes})
        _rejected(report)
    path.write_bytes(b'{"findings":1,' + original.lstrip()[1:])
    _rejected(report)
