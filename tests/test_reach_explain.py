"""Use real offline CI fixtures. The model and the application never run."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import shutil

import pytest

from scripts import reach_explain, watch
from tests.test_ci import read, write
from tests.test_ci_evidence_bundle import _cli, bundle, offline, project
from tests.test_ci_explain import snapshot


_HASH = "f" * 64


def _scan(bundle, monkeypatch, *options, name="report", code=0):
    out = bundle.root.parent / name
    status = _cli(monkeypatch, bundle.root, bundle.db, out, *options)
    assert status == code, read(out / "summary.json")
    return out


def _packet(eco, status, observations):
    copies = 1 if eco == "pypi" else 2
    return {"scope": "reviewed_reachability_only", "includes_code": False, "evidence": [
        {"id": "e1", "kind": "static_review",
         "value": {"ecosystem": eco, "status": "reviewed_static_path", "paths": copies, "instances": copies}},
        {"id": "e2", "kind": "test_observation", "value": {"status": status, "observations": observations}},
        {"id": "e3", "kind": "assessment_limits", "value": {
            "runtime_proven": False, "build_identity_verified": False, "conditions_evaluated": False,
            "is_reachable": None}},
    ]}


def _reject(directory, limit=1):
    with pytest.raises(ValueError, match="^invalid_reachability_evidence$"):
        reach_explain.packets(directory, limit)


def _rewrite(out, summary, rows):
    # Keep both finding copies and their outer checksum consistent so tests
    # also exercise checks on the meaning of the recorded evidence.
    write(out / "project-0001/findings.json", rows)
    raw = write(out / "findings.json", rows).read_bytes()
    summary["findings_sha256"] = hashlib.sha256(raw).hexdigest()
    write(out / "summary.json", summary)


@pytest.mark.parametrize("mode", ["positive", "zero", "changed", "static"])
def test_closed_anonymous_packet_survives_removal_of_the_checkout_and_sources(bundle, monkeypatch, mode):
    ecosystem = bundle.ecosystem
    expected, observations = bundle.observed, 1 if ecosystem == "pypi" else 2
    options = bundle.review + bundle.extra
    if mode == "static":
        options = bundle.review
        expected, observations = "not_provided", None
    elif mode == "changed":
        bundle.source.write_bytes(bundle.source.read_bytes() + b"\n")
        expected, observations = "unknown", None
    elif mode == "zero":
        path = Path(bundle.extra[1])
        report = read(path)
        if ecosystem == "pypi":
            record, = report["files"].values()
            record.update(executed_lines=[1], missing_lines=[2])
            record["functions"]["run"].update(executed_lines=[], missing_lines=[2])
        else:
            for script in report["result"]:
                for function in script["functions"]:
                    if function["functionName"] == "run":
                        function["ranges"][0]["count"] = 0
                        function["isBlockCoverage"] = False
        write(path, report)
        expected, observations = "not_observed", 0
    out = _scan(bundle, monkeypatch, *options, "--fail-on", "any", code=1)
    bundle.root.rename(out.parent / "removed-checkout")
    bundle.config.parent.rename(out.parent / "removed-review")
    before = snapshot(out)
    packet = _packet(ecosystem, expected, observations)
    assert reach_explain.packets(out, 1) == (1, [(1, 1, packet)], Counter())
    assert snapshot(out) == before


def test_no_review_and_no_applicable_advisory_count_as_omissions(bundle, monkeypatch):
    plain = _scan(bundle, monkeypatch, name="plain")
    assert reach_explain.packets(plain, 1) == (0, [], Counter(unreviewed_finding=1))
    db = read(bundle.db)
    for row in db:
        row.update(id="TEST-UNRELATED", aliases=[])
    write(bundle.db, db)
    unreviewed = _scan(bundle, monkeypatch, *bundle.review, *bundle.extra)
    assert reach_explain.packets(unreviewed, 1) == (0, [], Counter(unreviewed_finding=1))


def test_no_valid_static_path_never_becomes_a_negative_conclusion(project, monkeypatch):
    out = project.parent / "unknown"
    assert _cli(monkeypatch, project, project.parent / "db.json", out, "--python-reviewed-targets",
                str(project.parent / "catalog.json"), "--python-wheel-cache", str(project.parent / "trusted-wheels"),
                "--python-entrypoint", "app.missing", "--require-complete") == 3
    packet = _packet("pypi", "not_provided", None)
    packet["evidence"][0]["value"].update(status="unknown", paths=0)
    assert reach_explain.packets(out, 1) == (3, [(1, 1, packet)], Counter())


def test_index_is_local_to_project_and_limit_does_not_skip_validation(project, monkeypatch):
    root, out = project.parent / "services", project.parent / "multiple"
    for directory in ("api", "worker"):
        shutil.copytree(project, root / directory)
    assert _cli(monkeypatch, root, project.parent / "db.json", out, "--python-reviewed-targets",
                str(project.parent / "catalog.json"), "--python-wheel-cache", str(project.parent / "trusted-wheels"),
                "--python-entrypoint", "app.main") == 0
    packet = _packet("pypi", "not_provided", None)
    assert reach_explain.packets(out, 2) == (0, [(1, 1, packet), (2, 1, packet)], Counter())
    assert reach_explain.packets(out, 1) == (0, [(1, 1, packet)], Counter(limit=1))
    rows = read(out / "findings.json")
    rows[-1]["reviewed_static_evidence"]["witnesses"][0]["steps"][-1]["target"]["purl"] = "pkg:pypi/outer@1.0.0"
    write(out / "project-0002/findings.json", rows[1:])
    summary = read(out / "summary.json")
    summary["findings_sha256"] = hashlib.sha256(write(out / "findings.json", rows).read_bytes()).hexdigest()
    write(out / "summary.json", summary)
    _reject(out, limit=1)


def test_watch_rechecks_and_damaged_or_missing_report_files_never_produce_packets(bundle, monkeypatch):
    out = _scan(bundle, monkeypatch, *bundle.review)
    replay = out.parent / "replay"
    assert watch.main([str(out), "-o", str(replay), "--offline", "--advisories", str(bundle.db)]) == 0
    _reject(replay)
    for limit in (True, 0, 51, 1.0):
        _reject(out, limit)
    for file in ("findings.json", "project-0001/findings.json", "project-0001/sbom.json",
                 "project-0001/open-risks.json"):
        path = out / file
        raw = path.read_bytes()
        path.write_bytes(b"[]" if file == "project-0001/findings.json" else raw + b" ")
        _reject(out)
        path.write_bytes(raw)
    path = out / "summary.json"
    raw = path.read_bytes()
    path.write_bytes(b'{"findings":1,' + raw.lstrip()[1:])
    _reject(out)
    for key in ("findings_sha256", "open_risks_sha256", "sbom_sha256"):
        summary = json.loads(raw)
        del (summary if key == "findings_sha256" else summary["projects"][0])[key]
        write(path, summary)
        _reject(out)
    for change in ({"applied": ["modified"]}, {"exit_code": False}, {"errors": [{"kind": "private-input"}]},
                   {"status": "error", "exit_code": 4}, {"delivery": {}}, {"verification": "failed"}):
        write(path, {**json.loads(raw), **change})
        _reject(out)


def test_review_and_test_identity_checked_beyond_outer_file_digests(bundle, monkeypatch):
    out = _scan(bundle, monkeypatch, *bundle.review, *bundle.extra)
    summary = read(out / "summary.json")
    service = summary["projects"][0]
    rows = read(out / "findings.json")
    row, = rows
    review, test = row["reviewed_static_evidence"], row["test_evidence"]
    path = review["witnesses"][-1]
    final = path["steps"][-1]
    edits = [
        (row, "installed_version", "9.0.0"), (row, "component_refs", ["wrong"]),
        (row["reachability"], "is_reachable", False), (row["reachability"], "status", "reachable"),
        (review, "status", "unknown"), (review, "runtime_proven", True),
        (review, "is_reachable", False), (review, "conditions_evaluated", 0),
        (review, "catalog_sha256", _HASH), (review, "inventory_sha256", _HASH),
        (review, "input_sha256", _HASH), (review, "witnesses", []),
        (path, "advisory", "TEST-other"), (path, "entry", "extra"), (path, "component_ref", "wrong"),
        (path, "purl", "pkg:pypi/other@1.0.0"), (path, "steps", []),
        (final, "line", True), (final["caller"], "symbol", "private-data"),
        (final["target"], "module_source_sha256", _HASH), (final["target"], "purl", None),
        (test, "scope", "other"), (test, "status", "not_observed"), (test, "build_identity_verified", True),
        (test, "runtime_proven", True), (test, "conditions_evaluated", True), (test, "is_reachable", False),
        (test, "catalog_sha256", _HASH), (test, "report_sha256", _HASH),
        (service["static_evidence"], "scope", "other"), (service["static_evidence"], "counts", {}),
        (service["test_evidence"], "counts", {bundle.observed: True}),
        (service["test_evidence"], "report_sha256", _HASH), (service["test_evidence"], "status", "incomplete"),
    ]
    if bundle.ecosystem == "npm":
        item = test["instances"][-1]
        edits += [(test, "instances", [item, item]), (item, "component_ref", row["component_refs"][0]),
                  (item, "count", True), (item, "count", -1), (item, "count", 0), (item, "count", 1.5),
                  (item, "start_byte", 0), (item, "qualified_name", "changed"), (item, "source_sha256", _HASH),
                  (final["target"], "instance_ref", row["component_refs"][0]),
                  (service["test_evidence"], "target_counts", {"function_count_reported": 2})]
    else:
        edits += [(test, "lines_reported", True), (test, "first_line", 1), (test, "wheel_sha256", _HASH),
                  (test, "qualified_name", "other.run"), (path, "definition_line", 4)]
    for node, field, value in edits:
        saved = node[field]
        node[field] = value
        _rewrite(out, summary, rows)
        with pytest.raises(ValueError, match="^invalid_reachability_evidence$"):
            reach_explain.packets(out, 1)
        node[field] = saved
    _rewrite(out, summary, rows)
    assert len(reach_explain.packets(out, 1)[1]) == 1


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
def test_v8_observations_capped_and_legacy_pair_of_summary_counters_optional(bundle, monkeypatch):
    out = _scan(bundle, monkeypatch, *bundle.review, *bundle.extra)
    summary, rows = read(out / "summary.json"), read(out / "findings.json")
    rows[0]["test_evidence"]["instances"][-1]["count"] = 50000
    stats = summary["projects"][0]["test_evidence"]
    _rewrite(out, summary, rows)
    expected = (0, [(1, 1, _packet("npm", bundle.observed, 10000))], Counter())
    assert reach_explain.packets(out, 1) == expected
    del stats["status"]
    _rewrite(out, summary, rows)
    _reject(out)
    del stats["target_counts"]
    _rewrite(out, summary, rows)
    assert reach_explain.packets(out, 1) == expected


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
def test_two_copies_cannot_claim_different_catalog_identities_for_the_same_symbol(bundle, monkeypatch):
    out = _scan(bundle, monkeypatch, *bundle.review, *bundle.extra)
    summary, rows = read(out / "summary.json"), read(out / "findings.json")
    target = rows[0]["reviewed_static_evidence"]["witnesses"][1]["steps"][-1]["target"]
    instance = rows[0]["test_evidence"]["instances"][1]
    target["source_sha256"] = instance["source_sha256"] = _HASH
    _rewrite(out, summary, rows)
    _reject(out)


def test_fix_command_emits_only_bounded_numeric_positions(tmp_path, monkeypatch, capsys):
    from scripts import osv

    report, evidence, database = tmp_path / "private-report", tmp_path / "private-dir", tmp_path / "private-db"
    report.mkdir()
    evidence.mkdir()
    database.write_bytes(b"[]")
    args = ["--approved-fixes", str(report), "--advisories", str(database),
            "--reachability-dir", str(evidence), "--evidence-sha256", _HASH]
    positions = [(i, 1, 2) for i in range(1, 34)]

    def select(folder, *, snapshot, directory, manifest_sha256):
        assert (folder, snapshot, directory, manifest_sha256) == (report, database, evidence, _HASH)
        return tuple(positions)

    monkeypatch.setattr(osv, "approved_fix_targets", select)
    for case in (args, args[2:] + args[:2]):
        assert reach_explain.main(case) == 0
        out, err = capsys.readouterr()
        assert err == "" and json.loads(out) == {"status": "partial", "positions": [list(p) for p in positions[:32]]}
    positions.clear()
    assert reach_explain.main(args) == 0
    assert json.loads(capsys.readouterr().out) == {"status": "empty", "positions": []}
    for bad in (True, 0, 2 ** 31, "private-url"):
        positions[:] = [(1, 2, bad)]
        assert reach_explain.main(args) == 4
        assert capsys.readouterr() == ("", "")


def test_fix_command_rejects_missing_or_ambiguous_inputs_privately(tmp_path, monkeypatch, capsys):
    from scripts import osv

    def unexpected(*args, **kwargs):
        pytest.fail("Do not select with incomplete inputs")

    monkeypatch.setattr(osv, "approved_fix_targets", unexpected)
    report, evidence, database = tmp_path / "private-report", tmp_path / "private-dir", tmp_path / "private-db"
    report.mkdir()
    evidence.mkdir()
    database.write_bytes(b"[]")
    args = ["--approved-fixes", str(report), "--advisories", str(database),
            "--reachability-dir", str(evidence), "--evidence-sha256", _HASH]
    for i in range(0, len(args), 2):
        for case in (args[:i] + args[i + 2:], args + args[i:i + 2]):
            assert reach_explain.main(case) == 4
            assert capsys.readouterr() == ("", "")
    for case in ([], args + ["--help"], args + ["private"], args[:-1] + [_HASH.upper()],
                 ["--approved", *args[1:]], [args[0], "relative", *args[2:]],
                 [args[0], "//private/share/file", *args[2:]], [args[0], str(evidence), *args[2:]]):
        assert reach_explain.main(case) == 4
        assert capsys.readouterr() == ("", "")


def test_offline_fix_command_from_trusted_job(bundle, tmp_path, monkeypatch, capsys):
    import sys
    from tests.test_auto_reachability import _prepare_approved

    sealed, digest, options = _prepare_approved(bundle, tmp_path, monkeypatch, capsys, "single")
    report = _scan(bundle, monkeypatch, *options, name="verified")
    record, = read(bundle.db)
    record["references"][0]["type"] = "WEB"
    snapshot_file = write(tmp_path / "other.json", [record])
    empty = tmp_path / "empty"
    assert _cli(monkeypatch, bundle.root, snapshot_file, empty, *options) == 0
    unsupported = tmp_path / "unsupported"
    other = tmp_path / "different-project"
    other.mkdir()
    (other / "go.mod").write_bytes(b"module example.invalid/app\nrequire example.invalid/demo v1.0.0\n")
    assert _cli(monkeypatch, other, bundle.db, unsupported) == 0
    assert "evidence_provenance" not in read(unsupported / "summary.json")

    # The job has access to reports, approved evidence and local OSV data, not the checkout.
    bundle.root.rename(tmp_path / "unavailable")
    job = tmp_path / "job"
    job.mkdir()
    monkeypatch.chdir(job)
    original = snapshot(tmp_path)
    capsys.readouterr()

    def invoke(folder, database, pin, code):
        monkeypatch.setattr(sys, "argv", ["scripts.reach_explain", "--approved-fixes", str(folder),
                                          "--advisories", str(database), "--reachability-dir", str(sealed),
                                          "--evidence-sha256", pin])
        assert reach_explain.main() == code
        out, err = capsys.readouterr()
        assert err == ""
        if code == 4:
            assert out == ""
        else:
            return json.loads(out)

    positions = [[1, 1, 1], [1, 2, 1]] if bundle.ecosystem == "npm" else [[1, 1, 1]]
    assert invoke(report, bundle.db, digest, 0) == {"status": "partial", "positions": positions}
    assert invoke(empty, snapshot_file, digest, 0) == {"status": "empty", "positions": []}
    invoke(report, snapshot_file, digest, 4)
    invoke(report, bundle.db, _HASH, 4)
    invoke(unsupported, bundle.db, digest, 4)
    assert snapshot(tmp_path) == original


def test_fix_command_rejects_mismatched_target_and_typed_receipt(bundle, tmp_path, monkeypatch, capsys):
    from tests.test_auto_reachability import _prepare_approved

    sealed, digest, options = _prepare_approved(bundle, tmp_path, monkeypatch, capsys, "single")
    report = _scan(bundle, monkeypatch, *options, name="verified")
    args = ["--approved-fixes", str(report), "--advisories", str(bundle.db),
            "--reachability-dir", str(sealed), "--evidence-sha256", digest]
    path = report / "summary.json"
    original = path.read_bytes()
    capsys.readouterr()
    assert reach_explain.main(args) == 0
    assert json.loads(capsys.readouterr().out)["positions"]
    changes = [("evidence_provenance", "targets", True), ("evidence_provenance", "runtime_proven", 0),
               ("evidence_provenance", "coverage", 1), ("advisories", "records", True),
               ("advisories", "withdrawn", False)]
    for key in read(sealed / "provenance.json")["target"]:
        changes.append((None, key, {"python_version": "3.8.9", "target_cpu": "arm64", "target_os": "darwin",
                                    "node_version": "22.0.0", "libc": "musl"}[key]))
    for section, key, value in changes:
        summary = json.loads(original)
        fields = summary[section] if section else summary
        assert json.dumps(fields[key]) != json.dumps(value)
        fields[key] = value
        write(path, summary)
        before = snapshot(report)
        assert reach_explain.main(args) == 4, key
        assert capsys.readouterr() == ("", "") and snapshot(report) == before
    path.write_bytes(original)
    assert reach_explain.main(args) == 0
    assert json.loads(capsys.readouterr().out)["positions"]


def test_fix_command_binds_inventory_and_entries_to_sealed_inputs(bundle, tmp_path, monkeypatch, capsys):
    from tests.test_auto_reachability import _prepare_approved

    sealed, digest, options = _prepare_approved(bundle, tmp_path, monkeypatch, capsys, "single")
    report = _scan(bundle, monkeypatch, *options, name="verified")
    args = ["--approved-fixes", str(report), "--advisories", str(bundle.db),
            "--reachability-dir", str(sealed), "--evidence-sha256", digest]
    capsys.readouterr()
    assert reach_explain.main(args) == 0
    assert json.loads(capsys.readouterr().out)["positions"]
    original = snapshot(report)
    inventory_path = report / "project-0001/inventory.json"
    for case in ("inventory", "entries", "count", "discovery", "include_dev", "environment"):
        summary, rows = read(report / "summary.json"), read(report / "findings.json")
        project, = summary["projects"]
        review = project["static_evidence"]
        inventory = read(inventory_path)
        if case == "inventory":
            inventory["input_sha256"] = project["input_sha256"] = _HASH
            if bundle.ecosystem == "pypi":
                review["inventory_sha256"] = _HASH
            rows[0]["reviewed_static_evidence"]["inventory_sha256"] = _HASH
        elif case == "entries":
            review["entries"].append("other.cjs" if bundle.ecosystem == "npm" else "other.main")
            project["entrypoint_discovery"]["count"] += 1
        elif case == "count":
            project["instances"] += 1
        elif case == "discovery":
            project["entrypoint_discovery"]["count"] = True
        elif case == "include_dev":
            summary["include_dev"] = inventory["include_dev"] = False
        elif bundle.ecosystem == "npm":
            inventory["selection"]["omit_optional"] = 0
        else:
            inventory["environment"]["python_full_version"] = "3.8.9"
        write(inventory_path, inventory)
        _rewrite(report, summary, rows)
        if case in ("entries", "inventory"):
            # These edits are consistent within the saved run. Only independent approval can reject them.
            assert reach_explain.packets(report, 1)[1]
        before = snapshot(report)
        assert reach_explain.main(args) == 4, case
        assert capsys.readouterr() == ("", "") and snapshot(report) == before
        for path, data in original.items():
            path.write_bytes(data)
    # A different authenticated set of instances cannot support these BOM pairs even at the same count.
    from scripts import review_provenance

    conflicting = shutil.copytree(sealed, tmp_path / "conflicting")
    receipt = read(conflicting / "provenance.json")
    receipt["instances_sha256"] = _HASH
    raw = review_provenance._encode(receipt)
    (conflicting / "provenance.json").write_bytes(raw)
    pin = hashlib.sha256(raw).hexdigest()
    summary = read(report / "summary.json")
    summary["evidence_provenance"]["manifest_sha256"] = pin
    write(report / "summary.json", summary)
    assert reach_explain.main([*args[:-3], str(conflicting), "--evidence-sha256", pin]) == 4
    assert capsys.readouterr() == ("", "")
    (report / "summary.json").write_bytes(original[report / "summary.json"])
    assert reach_explain.main(args) == 0
    assert json.loads(capsys.readouterr().out)["positions"]


def _ambiguous_review(bundle, monkeypatch, *, one_path=False, reviewed=True):
    """Keep package imports intact while withholding a dynamic call target."""
    if bundle.ecosystem == "npm":
        pytest.importorskip("tree_sitter_javascript")
        pytest.importorskip("tree_sitter_typescript")
        entry = b"const outer = require('outer'); const lib = require('inner');\n"
        (bundle.root / "main.cjs").write_bytes(entry + (
            b"outer.start(); lib[privateSelector]();\n" if one_path else b"outer[privateSelector]();\n"))
    else:
        (bundle.root / "app.py").write_bytes(
            b"import outer.api\ndef main(privateSelector):\n    return getattr(outer.api, privateSelector)('private')\n")
    record, = read(bundle.db)
    write(bundle.db, [record, dict(record, id="TEST-PRIVATE-SIBLING", aliases=["CVE-2099-9999"])])
    return _scan(bundle, monkeypatch, "--fail-on", "any", *(bundle.review if reviewed else []), code=1)


@pytest.mark.parametrize("bundle,one_path", [("pypi", False), ("npm", False), ("npm", True)], indirect=["bundle"])
def test_ambiguous_call_packet_never_includes_the_unsupported_sibling(bundle, one_path, monkeypatch, capsys):
    from tests.test_ci_explain import mock_provider
    from tests.test_ci_explain_reach import _explain, _private_absent

    report = _ambiguous_review(bundle, monkeypatch, one_path=one_path)
    row, sibling = read(report / "findings.json")
    assert sibling["reviewed_static_evidence"]["status"] == "unsupported"
    assert row["reachability"]["is_reachable"] is sibling["reachability"]["is_reachable"] is None
    expected = _packet(bundle.ecosystem, "not_provided", None)
    expected["evidence"][0]["value"].update(status="reviewed_static_path" if one_path else "unknown",
                                             paths=int(one_path))
    assert reach_explain.packets(report, 2) == (1, [(1, 1, expected)], Counter(unreviewed_finding=1))
    answer = dict(focus="collect_test_coverage", next_steps=[], evidence_ids=["e1", "e2", "e3"])
    calls = mock_provider(monkeypatch, "openai", answer)
    result, _ = _explain(report, monkeypatch, capsys)
    request, = calls
    assert json.loads(request["input"]) == expected
    _private_absent(json.dumps(request))
    assert "privateSelector" not in json.dumps(request) and "TEST-PRIVATE-SIBLING" not in json.dumps(request)
    assert result["omitted"] == {"unreviewed_finding": 1}
    entry, = result["entries"]
    assert entry["opinion"]["next_steps"] == ["collect_test_coverage"]
    assert entry["evidence"] == expected["evidence"]


@pytest.mark.parametrize("provider", ["openai", "deepseek", "claude"])
def test_ambiguous_call_advice_cannot_supply_a_path_or_a_different_installation(bundle, provider, monkeypatch, capsys):
    import requests

    from tests.test_ci_explain import mock_provider
    from tests.test_ci_explain_reach import _explain, _private_absent

    report = _ambiguous_review(bundle, monkeypatch)
    row, _ = read(report / "findings.json")
    review = row["reviewed_static_evidence"]
    assert review["status"] == "unknown" and review["is_reachable"] is None and not review["witnesses"]
    answer = dict(focus="extend_path_analysis", next_steps=["collect_test_coverage"], evidence_ids=["e1", "e2", "e3"])
    expected = _packet(bundle.ecosystem, "not_provided", None)
    expected["evidence"][0]["value"].update(status="unknown", paths=0)
    for name, response in (
        ("valid", answer),
        ("invented", dict(answer, witnesses=[{"entry": "private-selector"}])),
        ("conflict", dict(answer, component_ref="private-other-installation")),
        ("unsupported", dict(answer, focus="add_targeted_tests")),
        ("timeout", requests.Timeout("private-timeout")),
    ):
        calls = mock_provider(monkeypatch, provider, response)
        data, _ = _explain(report, monkeypatch, capsys, provider=provider, name=name)
        request, = calls
        _private_absent(json.dumps(request))
        body = request["input"] if provider == "openai" else request["messages"][-1]["content"]
        assert json.loads(body) == expected
        assert data["status"] == "partial" and data["omitted"] == {"unreviewed_finding": 1}
        entry, = data["entries"]
        assert entry["evidence"] == expected["evidence"]
        if name == "valid":
            assert entry["opinion"]["next_steps"] == ["extend_path_analysis", "collect_test_coverage"]
        else:
            assert entry["status"] == "error" and "opinion" not in entry
    assert read(report / "findings.json")[0] == row


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
@pytest.mark.parametrize("reviewed", [False, True])
def test_ambiguous_call_without_review_or_with_cross_copy_witness_never_sends(bundle, reviewed, monkeypatch, capsys):
    from tests.test_ci_explain import mock_provider
    from tests.test_ci_explain_reach import _explain

    report = _ambiguous_review(bundle, monkeypatch, reviewed=reviewed, one_path=True)
    calls = mock_provider(monkeypatch, "openai", {})
    if reviewed:
        rows = read(report / "findings.json")
        witness, = rows[0]["reviewed_static_evidence"]["witnesses"]
        other, = set(rows[0]["component_refs"]) - {witness["component_ref"]}
        witness["component_ref"] = other
        _rewrite(report, read(report / "summary.json"), rows)
        _explain(report, monkeypatch, capsys, reject=True)
    else:
        data, _ = _explain(report, monkeypatch, capsys)
        assert not data["entries"] and data["omitted"] == {"unreviewed_finding": 2}
    assert not calls
