"""Verify automatic entry point selection through the offline CI and explain commands."""
import shutil

import pytest

from scripts.npm_paths import instance_ref
from tests.test_ci import read, write
from tests.test_ci_evidence_bundle import _cli, _scan, bundle, project
from tests.test_ci_explain import snapshot
from tests.test_ci_explain_reach import _explain
from tests.test_fleet import offline
from tests.test_node_reviewed import INNER, OTHER


def _prepare_approved(bundle, tmp_path, monkeypatch, capsys, case):
    from tests.test_ci_review_store import _index
    from tests.test_review_provenance import _artifact, _digest, _REPO, _REVISION

    if bundle.ecosystem == "npm":
        pytest.importorskip("tree_sitter_javascript")
        pytest.importorskip("tree_sitter_typescript")
    record, = read(bundle.db)
    fix = "https://example.invalid/review/commit/" + "a" * 40
    record["references"] = [{"type": "FIX", "url": fix}]
    other = fix.replace('/review/', '/other/')
    path = bundle.config.parent / "reviewed.json"
    catalog = read(path)
    target, = catalog["targets"]
    if bundle.ecosystem == "npm":
        catalog["review"]["references"] = [fix]
    else:
        target["reference"] = fix
    if case == "collision":
        record["references"].append({"type": "WEB", "url": other})
    if case in ("two_targets", "two_links"):
        if bundle.ecosystem == "pypi":
            competitor = dict(target, line=3, qualified_name="inner.core.other",
                              reference=other if case == "two_links" else fix)
            catalog["targets"].insert(0, competitor)
        elif case == "two_links":
            catalog["review"]["references"].insert(0, other)
        else:
            catalog["targets"].insert(0, dict(target, qualified_name="other", start_byte=0, source_sha256="b" * 64))
    write(bundle.db, [record])
    write(path, catalog)
    bundle.config.unlink()
    assert _artifact(bundle, monkeypatch) == 0
    capsys.readouterr()
    digest = _digest(bundle)
    store = tmp_path / "approved"
    directory = shutil.copytree(bundle.config.parent, store / digest)
    pin = _index(store, dict(repository=_REPO, revision=_REVISION, run_id="438", manifest_sha256=digest))
    args = ["--evidence-store", str(store), "--evidence-index-sha256", pin,
            "--evidence-repository", _REPO, "--evidence-revision", _REVISION]
    return directory, digest, args


@pytest.mark.parametrize("case", ["collision", "two_targets", "two_links"])
def test_sealed_fix_conflicts_never_replace_a_witness(bundle, tmp_path, monkeypatch, capsys, case):
    from scripts.osv import approved_fix_targets

    _static_only(bundle)
    directory, digest, args = _prepare_approved(bundle, tmp_path, monkeypatch, capsys, case)
    inputs = dict(snapshot=bundle.db, directory=directory, manifest_sha256=digest)
    summary, row, _, _ = _scan(bundle, monkeypatch, "verified", *args)
    report = tmp_path / "verified"
    saved = snapshot(report)
    review = row["reviewed_static_evidence"]
    assert review["witnesses"] and review["is_reachable"] is None and not review["runtime_proven"]
    assert all(w["steps"][-1]["target"]["symbol"].split("@")[0].split(".")[-1] == "run"
               for w in review["witnesses"])
    # Python can distinguish an unrelated per-target URL. npm links apply to the entire catalog.
    expected = ((1, 1, 2),) if case == "two_links" and bundle.ecosystem == "pypi" else ()
    if case == "collision":
        expected = tuple((1, i, 1) for i in range(1, len(row["component_refs"]) + 1))
    assert approved_fix_targets(report, **inputs) == expected
    assert snapshot(report) == saved
    if case != "collision":
        return

    # Swap the type tags only. Public URLs, byte count and filesystem timestamp stay the same.
    import os
    record, = read(bundle.db)
    first, second = record["references"]
    first["type"], second["type"] = second["type"], first["type"]
    stamp = bundle.db.stat()
    write(bundle.db, [record])
    assert bundle.db.stat().st_size == stamp.st_size
    os.utime(bundle.db, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    with pytest.raises(ValueError, match="^invalid_fix_evidence$"):
        approved_fix_targets(report, **inputs)
    updated, again, _, _ = _scan(bundle, monkeypatch, "fresh", *args)
    assert updated["advisories"]["sha256"] != summary["advisories"]["sha256"]
    assert updated["policy"] == summary["policy"] and again == row
    assert approved_fix_targets(tmp_path / "fresh", **inputs) == ()
    assert snapshot(report) == saved


def test_offline_fix_workflow(bundle, tmp_path, monkeypatch, capsys):
    """One trusted build selection covers the run. A normal GitLab job needs no store."""
    from pathlib import Path
    from scripts import ci, sca_brief
    from scripts.osv import approved_fix_targets
    from scripts.review_store import select_build
    from tests.test_ci_setup import preview
    from tests.test_gitlab_sca import SCA, _scan_args

    _, _, args = _prepare_approved(bundle, tmp_path, monkeypatch, capsys, "single")
    options = dict(zip(args[::2], args[1::2]))
    record, = read(bundle.db)
    record["database_specific"]["severity"] = "CRITICAL"
    # Same package, version and FIX, but no approved target naming this other advisory.
    sibling = dict(record, id="TEST-OTHER", aliases=["CVE-2099-9999"])
    write(bundle.db, [record, sibling])
    report = tmp_path / "trusted-scan"
    directory, run_id, digest = select_build(
        Path(options["--evidence-store"]), root=bundle.root, output=report,
        repository=options["--evidence-repository"], revision=options["--evidence-revision"],
        index_sha256=options["--evidence-index-sha256"])
    inputs = dict(snapshot=bundle.db, directory=directory, manifest_sha256=digest)
    assert _cli(monkeypatch, bundle.root, bundle.db, report, "--fail-on", "critical", *args) == 1
    summary = read(report / "summary.json")
    assert summary["evidence_provenance"]["run_id"] == run_id and summary["policy"]["triggered"]
    first, other = read(report / "findings.json")
    assert other["cve"] == sibling["aliases"][0] and first["purl"] == other["purl"]
    assert other["reviewed_static_evidence"]["status"] == "unsupported"
    assert not other["reviewed_static_evidence"]["witnesses"]
    assert approved_fix_targets(report, **inputs) == tuple(
        (1, i, 1) for i in range(1, len(first["component_refs"]) + 1))

    ambiguous = tmp_path / "ambiguous"
    record["references"].append({"type": "FIX", "url": "https://example.invalid/another"})
    write(bundle.db, [record, sibling])
    assert _cli(monkeypatch, bundle.root, bundle.db, ambiguous, "--fail-on", "critical", *args) == 1
    again, _ = read(ambiguous / "findings.json")
    assert again["reviewed_static_evidence"] == first["reviewed_static_evidence"]
    assert approved_fix_targets(ambiguous, **inputs) == ()

    capsys.readouterr()
    workflow, _ = preview(bundle.root, capsys, *SCA)
    plain = _scan_args(workflow["depreach-sca"]["script"][0], bundle.root)
    assert not any(arg.startswith("--evidence-") for arg in plain)
    assert ci.main([*plain, "--offline", "--advisories", str(bundle.db)]) == 1
    output = Path(plain[2])
    assert sca_brief.main([str(output)]) == 0
    assert "evidence_provenance" not in read(output / "summary.json")
    rows = read(output / "findings.json")
    assert len(rows) == 2 and all("reviewed_static_evidence" not in row for row in rows)
    with pytest.raises(ValueError, match="^invalid_fix_evidence$"):
        approved_fix_targets(output, **inputs)


def test_indexed_review_binds_the_approved_catalog_to_the_installed_target(bundle, tmp_path, monkeypatch, capsys):
    import hashlib
    from scripts.osv import approved_fix_targets
    from tests.test_ci_review_store import _reject
    from tests.test_review_provenance import _receipt

    directory, digest, args = _prepare_approved(bundle, tmp_path, monkeypatch, capsys, "single")
    path = directory / "reviewed.json"
    target, = read(path)["targets"]
    fix = read(bundle.db)[0]["references"][0]["url"]
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    assert read(_receipt(bundle))["catalog_sha256"] == sha
    summary, row, _, _ = _scan(bundle, monkeypatch, "approved-scan", *args)
    assert summary["evidence_provenance"]["manifest_sha256"] == digest
    assert row["references"] == [fix] and target["advisory"] in {row["cve"], *row["aliases"]}
    evidence = row["reviewed_static_evidence"]
    assert evidence["catalog_sha256"] == sha and evidence["status"] == "reviewed_static_path"
    assert evidence["is_reachable"] is None and not evidence["runtime_proven"]
    assert evidence["witnesses"]
    for witness in evidence["witnesses"]:
        assert witness["purl"] == row["purl"] == target["purl"]
        assert witness["advisory"] == target["advisory"] and witness["component_ref"] in row["component_refs"]
        final = witness["steps"][-1]["target"]
        assert final["module_source_sha256"] == target["module_source_sha256"]
        if bundle.ecosystem == "npm":
            assert final["qualified_name"] == target["qualified_name"]
            assert final["start_byte"] == target["start_byte"]
            assert final["source_sha256"] == target["source_sha256"]
            assert final["instance_ref"] == witness["component_ref"]
        else:
            assert final["symbol"] == target["qualified_name"]
            assert witness["definition_line"] == target["line"]

    report = tmp_path / "approved-scan"
    inputs = dict(snapshot=bundle.db, directory=directory, manifest_sha256=digest)
    saved = snapshot(report)
    expected = ((1, 1, 1), (1, 2, 1)) if bundle.ecosystem == "npm" else ((1, 1, 1),)
    assert approved_fix_targets(report, **inputs) == expected
    assert snapshot(report) == saved

    # A reference-only change still invalidates the previously approved catalog.
    approved = directory / "reviewed.json"
    approved.write_bytes(approved.read_bytes().replace(b"commit/", b"change/"))
    with pytest.raises(ValueError, match="^invalid_fix_evidence$"):
        approved_fix_targets(report, **inputs)
    _reject(bundle, args, monkeypatch, capsys, "evidence_inputs_changed")


@pytest.mark.parametrize("kind", ["FIX", "WEB", "missing", "same_suffix", "competing"])
def test_fix_selection_requires_typed_provenance_and_an_exact_witness(bundle, monkeypatch, kind):
    from scripts import node_reviewed, python_reviewed
    from scripts.osv import OsvIndex

    _static_only(bundle)
    path = bundle.config.parent / "reviewed.json"
    catalog = read(path)
    target, = catalog["targets"]
    fix = "https://example.invalid/approved/change"
    other = "https://example.invalid/unrelated/change"
    if bundle.ecosystem == "npm":
        pytest.importorskip("tree_sitter_javascript")
        pytest.importorskip("tree_sitter_typescript")
        catalog["review"]["references"] = [fix]
        adapter = node_reviewed
    else:
        target["reference"] = fix
        adapter = python_reviewed
    write(path, catalog)
    record, = read(bundle.db)
    ref = {"url": other if kind == "same_suffix" else fix}
    if kind != "missing":
        ref["type"] = "WEB" if kind == "WEB" else "FIX"
    record["references"] = [ref]
    if kind == "competing":
        record["references"].append({"type": "FIX", "url": other})
    write(bundle.db, [record])
    _, row, _, _ = _scan(bundle, monkeypatch, "typed", "--reachability-dir", str(bundle.config.parent))
    findings, gaps, bindings = OsvIndex([record]).lookup_with_fixes(row["purl"])
    assert len(findings) == 1 and not gaps
    model = adapter.load_reviewed(path) if adapter is node_reviewed else adapter.load_catalog(path)
    saved = snapshot(bundle.root.parent / "typed")
    assert row["reviewed_static_evidence"]["witnesses"]
    for component in row["component_refs"]:
        assert adapter.select_fix_target(row, model, bindings, component) == (1 if kind == "FIX" else None)
    assert adapter.select_fix_target(row, model, bindings, "unrelated") is None
    assert snapshot(bundle.root.parent / "typed") == saved


def _static_only(bundle):
    directory = bundle.config.parent
    for name in ("coverage.json", "installed"):
        (directory / name).rename(directory.parent / ("unused-" + name))


@pytest.mark.parametrize("mode", ["static", "covered", "stale"])
def test_automatic_entry_matches_explicit_evidence_and_preserves_gate(bundle, monkeypatch, capsys, mode):
    directory = bundle.config.parent
    if mode == "static":
        _static_only(bundle)
    if mode == "stale":
        bundle.source.write_bytes(bundle.source.read_bytes() + b"\n")
    explicit = bundle.review + (bundle.extra if mode != "static" else [])
    direct, *baseline = _scan(bundle, monkeypatch, "manual", *explicit)
    # Even an unrelated malformed descriptor must never select the trusted inputs.
    bundle.config.rename(directory / "bundle.json").write_bytes(b"invalid descriptor")
    before = snapshot(bundle.root), snapshot(directory)
    actual, row, risk, sarif = _scan(bundle, monkeypatch, "automatic", "--reachability-dir", str(directory))
    assert [row, risk, sarif] == baseline
    assert direct["policy"] == actual["policy"]
    service, = actual["projects"]
    assert service == {**direct["projects"][0], "entrypoint_discovery": {"mode": "automatic", "count": 1}}
    static = row["reviewed_static_evidence"]
    assert static["status"] == "reviewed_static_path" and static["witnesses"]
    assert not static["runtime_proven"] and static["is_reachable"] is None
    run = bundle.root.parent / "automatic"
    assert "Automatic entry point discovery" in (run / "index.html").read_text(encoding="utf-8")
    if mode == "static":
        assert "test_evidence" not in row
    else:
        expected = "unknown" if mode == "stale" else bundle.observed
        assert row["test_evidence"]["status"] == expected
        assert row["test_evidence"]["is_reachable"] is None
        assert not row["test_evidence"]["runtime_proven"]
    preview, _ = _explain(run, monkeypatch, capsys, "--dry-run")
    assert preview["dry_run"] and preview["status"] == "preview"
    entry, = preview["entries"]
    assert entry["evidence"][0]["value"]["paths"] == len(static["witnesses"])
    assert (snapshot(bundle.root), snapshot(directory)) == before


def test_declared_import_only_entry_takes_precedence_over_a_conventional_call(bundle, monkeypatch):
    _static_only(bundle)
    if bundle.ecosystem == "pypi":
        (bundle.root / "pyproject.toml").write_bytes(b'[project.scripts]\nlaunch = "cli:start"\n')
        (bundle.root / "cli.py").write_bytes(b"from outer.api import forward\n\ndef start():\n    return 0\n")
    else:
        manifest = bundle.root / "package.json"
        write(manifest, {**read(manifest), "main": "./cli.cjs"})
        (bundle.root / "cli.cjs").write_bytes(b"const outer = require('outer');\n")
    summary, row, _, _ = _scan(bundle, monkeypatch, "declared", "--reachability-dir", str(bundle.config.parent))
    assert not summary["skipped"]
    assert summary["projects"][0]["entrypoint_discovery"] == {"mode": "automatic", "count": 1}
    evidence = row["reviewed_static_evidence"]
    assert evidence["status"] == "unknown" and evidence["is_reachable"] is None
    assert evidence["reasons"] and not evidence["witnesses"]


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
@pytest.mark.parametrize("case", ["approved", "stale", "other_reference", "position_only"])
def test_shared_reference_never_moves_the_nested_path(bundle, monkeypatch, capsys, case):
    from scripts import node_reviewed, sca_brief
    from tests.test_ci_node_coverage import _NESTED

    pytest.importorskip("tree_sitter_javascript")
    pytest.importorskip("tree_sitter_typescript")
    _static_only(bundle)
    (bundle.root / "main.cjs").write_text(_NESTED, encoding="utf-8")
    path = bundle.config.parent / "reviewed.json"
    catalog = read(path)
    target, = catalog["targets"]
    fix = "https://example.invalid/approved/commit/" + "a" * 40
    catalog["review"]["references"] = [fix]
    if case == "stale":
        target["module_source_sha256"] = "0" * 64
    elif case == "position_only":
        target["qualified_name"] = "unrelated"
    write(path, catalog)
    record, = read(bundle.db)
    supplied = fix.replace("/approved/", "/another/") if case == "other_reference" else fix
    record.update(id="CVE-2099-0010", aliases=[target["advisory"]], references=[{"type": "FIX", "url": supplied}])
    write(bundle.db, [record])
    _, row, _, _ = _scan(bundle, monkeypatch, "two-copies", "--reachability-dir", str(bundle.config.parent))
    assert target["advisory"] in row["aliases"] and row["references"] == [supplied]
    review = row["reviewed_static_evidence"]
    assert review["is_reachable"] is None and not review["runtime_proven"]
    reason = node_reviewed.selection_reason(row, node_reviewed.load_reviewed(path))
    if case in ("stale", "position_only"):
        assert review["status"] == "unknown" and not review["witnesses"]
        if case == "stale":
            assert reason == "module_capture_mismatch"
    else:
        # The existing explicit catalog authorizes a target independently of untyped URLs.
        assert reason == ("reviewed_reference_unmatched" if case == "other_reference" else None)
        witness, = review["witnesses"]
        assert witness["component_ref"] == instance_ref(INNER) and witness["advisory"] == target["advisory"]

    out = bundle.root.parent / "two-copies"
    monkeypatch.setenv("DEPREACH_CALLS_ROOT", str(bundle.root))
    monkeypatch.setenv("DEPREACH_CALLS_REVISION", "a" * 40)
    assert sca_brief.main([str(out)]) == 0
    data = read(out / "sca-brief.json")
    by_ref = {entry["component_ref"]: entry for entry in data["entries"]}
    nested, direct = by_ref[instance_ref(INNER)], by_ref[instance_ref(OTHER)]
    assert nested["application"]["kind"] == "parent_call"
    assert nested["status"] == review["status"]
    assert direct["application"] == {"kind": "unknown", "sites": []} and direct["status"] == "unknown"
    assert all(e["is_reachable"] is None and not e["runtime_proven"] for e in by_ref.values())
    assert data["scan_exit_code"] == 1 and data["policy_triggered"]


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
def test_one_npm_call_cannot_prove_a_call_into_another_copy(bundle, monkeypatch, capsys):
    _static_only(bundle)
    # Both parents import the exact same version. Only the nested copy is called.
    (bundle.root / "main.cjs").write_bytes(
        b"const lib = require('inner');\nconst outer = require('outer'); outer.start();\n")
    _, row, _, sarif = _scan(bundle, monkeypatch, "two-copies", "--reachability-dir", str(bundle.config.parent))
    assert set(row["component_refs"]) == {instance_ref(INNER), instance_ref(OTHER)}
    evidence = row["reviewed_static_evidence"]
    witness, = evidence["witnesses"]
    assert witness["component_ref"] == instance_ref(INNER)
    assert "reviewed_instance_path_unconfirmed" in evidence["reasons"]
    assert evidence["is_reachable"] is None and not evidence["runtime_proven"]
    assert sarif["runs"][0]["results"][0]["properties"]["reviewedStaticEvidence"] == evidence
    data, _ = _explain(bundle.root.parent / "two-copies", monkeypatch, capsys, "--dry-run")
    static = data["entries"][0]["evidence"][0]["value"]
    assert static["instances"] == 2 and static["paths"] == 1


@pytest.mark.parametrize("case", [
    "relative", "internal", "missing_catalog", "missing_archives", "missing_install", "missing_coverage",
    "ambiguous", "missing_entry", "mixed_root", "apply", "draft", "compare", "repeated", "explicit",
])
def test_ambiguous_or_unsafe_request_is_rejected_before_output(bundle, tmp_path, monkeypatch, capsys, case):
    directory = bundle.config.parent
    output = tmp_path / "unused-output"
    missing = {"missing_catalog": "reviewed.json", "missing_archives": "archives",
               "missing_install": "installed", "missing_coverage": "coverage.json"}
    if case in missing:
        (directory / missing[case]).rename(tmp_path / "absent")
    elif case == "internal":
        directory = shutil.copytree(directory, bundle.root / "private-bundle")
    elif case == "relative":
        monkeypatch.chdir(tmp_path)
        directory = directory.relative_to(tmp_path)
    elif case == "ambiguous":
        name = "main.py" if bundle.ecosystem == "pypi" else "index.js"
        (bundle.root / name).write_bytes(b"def main(): pass\n" if name.endswith(".py") else b"module.exports = {};")
    elif case == "missing_entry":
        name = "app.py" if bundle.ecosystem == "pypi" else "main.cjs"
        (bundle.root / name).rename(tmp_path / "disabled")
    elif case == "mixed_root":
        name = "package-lock.json" if bundle.ecosystem == "pypi" else "requirements.txt"
        (bundle.root / name).write_bytes(b"")
    flags = {
        "apply": ["--apply"], "draft": ["--github-draft"], "compare": ["--base-root", str(bundle.root)],
        "repeated": ["--reachability-dir", str(directory)], "explicit": ["--reviewed-evidence", str(bundle.config)],
    }
    before = snapshot(tmp_path)
    with pytest.raises(SystemExit) as exc:
        _cli(monkeypatch, bundle.root, bundle.db, output, "--reachability-dir", str(directory), *flags.get(case, []))
    assert exc.value.code == 2 and not output.exists()
    assert snapshot(tmp_path) == before
    assert "private-bundle" not in capsys.readouterr().err


@pytest.mark.parametrize("name", ["reviewed.json", "coverage.json"])
def test_malformed_evidence_cannot_be_silently_dropped(bundle, monkeypatch, tmp_path, name):
    directory = bundle.config.parent
    (directory / name).write_bytes(b'{"private-source-marker":')
    output = tmp_path / "bad-report"
    before = snapshot(directory)
    code = _cli(monkeypatch, bundle.root, bundle.db, output, "--reachability-dir", str(directory))
    summary = read(output / "summary.json")
    assert code == summary["exit_code"] == 4 and summary["errors"] and not summary["applied"]
    assert not any(b"private-source-marker" in raw for raw in snapshot(output).values())
    assert snapshot(directory) == before


def test_automatic_entry_does_not_hide_another_unlocked_service(bundle, tmp_path, monkeypatch):
    _static_only(bundle)
    if bundle.ecosystem == "pypi":
        (bundle.root / "pyproject.toml").write_bytes(b'[project.scripts]\nlaunch = "app:main"\n')
    service = bundle.root / "other"
    service.mkdir()
    (service / "Cargo.toml").write_bytes(b"[package]\n")
    output = tmp_path / "multiple"
    before = snapshot(bundle.root)
    code = _cli(monkeypatch, bundle.root, bundle.db, output, "--reachability-dir", str(bundle.config.parent))
    summary = read(output / "summary.json")
    error, = summary["errors"]
    assert code == summary["exit_code"] == 4 and error["stage"] == "reviewed_evidence"
    assert not summary["projects"] and not summary["applied"] and not summary["findings"]
    assert snapshot(bundle.root) == before
