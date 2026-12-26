"""Compare portable review bundles with explicit CI inputs, using only synthetic captures."""
import shutil
import sys
from types import SimpleNamespace

import pytest

import depreach
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_node_coverage import _checkout, _script
from tests.test_ci_profile import _file, _npm, _python
from tests.test_ci_python_review import _private_data_absent, project
from tests.test_fleet import offline
from tests.test_node_reviewed import INNER, OTHER
from tests.test_python_coverage_ci import _capture


@pytest.fixture(params=["pypi", "npm"])
def bundle(request, tmp_path):
    ecosystem = request.param
    directory = tmp_path / "private-bundle"
    directory.mkdir()
    targets, archives = directory / "reviewed.json", directory / "archives"
    coverage, installed = directory / "coverage.json", directory / "installed"
    if ecosystem == "pypi":
        root = request.getfixturevalue("project")
        db, entry = tmp_path / "db.json", "app.main"
        shutil.copyfile(tmp_path / "catalog.json", targets)
        shutil.copytree(tmp_path / "trusted-wheels", archives)
        sources, capture = _capture(root, relative=True)
        shutil.copytree(sources, installed)
        shutil.copyfile(capture, coverage)
        source = installed / "inner/core.py"
        review = ["--python-reviewed-targets", str(targets), "--python-wheel-cache", str(archives),
                  "--python-entrypoint", entry]
        extra = ["--python-coverage", str(coverage), "--python-coverage-root", str(installed)]
        observed = "body_line_reported"
    else:
        case = _checkout(tmp_path)
        root, db, entry = case.root, case.db, "main.cjs"
        shutil.copyfile(case.review, targets)
        shutil.copytree(case.cache, archives)
        shutil.copytree(case.installed, installed)
        write(coverage, {"result": [_script(installed, OTHER, 51, 0), _script(installed, INNER, 52, 2)]})
        source = installed / INNER / "index.js"
        review = ["--npm-reviewed-targets", str(targets), "--npm-archive-cache", str(archives),
                  "--npm-entry-file", entry]
        extra = ["--npm-coverage", str(coverage), "--npm-coverage-root", str(installed)]
        observed = "function_count_reported"
    config = write(directory / "inputs.json", {
        "schema_version": 1, "ecosystem": ecosystem, "entrypoints": [entry],
        "targets": targets.name, "archives": archives.name,
        "coverage": {"report": coverage.name, "root": installed.name},
    })
    return SimpleNamespace(root=root, db=db, config=config, source=source, ecosystem=ecosystem,
                           review=review, extra=extra, observed=observed)


def _cli(monkeypatch, root, database, output, *options):
    monkeypatch.setattr(sys, "argv", ["depreach", "ci", str(root), "-o", str(output), "--offline",
                                      "--advisories", str(database), *options])
    return depreach.main()


def _scan(bundle, monkeypatch, name, *options):
    out = bundle.root.parent / name
    code = _cli(monkeypatch, bundle.root, bundle.db, out, "--fail-on", "any", *options)
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == 1 and summary["policy"]["triggered"], summary
    assert not summary["errors"] and not summary["applied"] and summary["findings"] == 1
    service, = summary["projects"]
    directory = out / service["artifacts"]
    row, = read(out / "findings.json")
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    assert read(directory / "findings.json") == [row]
    risk, = read(directory / "open-risks.json")
    assert risk["status"] == "open" and risk["purl"] == row["purl"]
    assert not (directory / "proposal.json").exists() and not (out / "verification.json").exists()
    _private_data_absent(out)
    for data in snapshot(out).values():
        assert not any(token in data for token in (b"private-bundle", b"private-test-context",
                                                   b"privateSourceValue", b"privateArgument", b"file:///"))
    return summary, row, risk, read(out / "results.sarif")


@pytest.mark.parametrize("mode", ["static", "covered", "stale"])
def test_bundle_and_separate_flags_return_identical_evidence_without_changing_policy(bundle, monkeypatch, mode):
    config = read(bundle.config)
    if mode == "static":
        del config["coverage"]
        write(bundle.config, config)
    elif mode == "stale":
        bundle.source.write_bytes(bundle.source.read_bytes() + b"\n")
    original = snapshot(bundle.root), snapshot(bundle.config.parent)
    # Resolve relative catalog, archive and coverage paths from the configuration
    # directory, even when the working directory is the application checkout.
    monkeypatch.chdir(bundle.root)
    baseline, old, risk, _ = _scan(bundle, monkeypatch, "baseline")
    explicit = bundle.review + (bundle.extra if mode != "static" else [])
    direct = _scan(bundle, monkeypatch, "direct", *explicit)
    result = _scan(bundle, monkeypatch, "bundled", "--reviewed-evidence", str(bundle.config))
    summary, row, current, sarif = result
    assert result[1:] == direct[1:]
    assert summary["projects"] == direct[0]["projects"]
    for key in ("policy", "status", "exit_code", "versions_checked", "coverage", "findings"):
        assert summary[key] == direct[0][key] == baseline[key]
    assert current == risk
    assert {k: v for k, v in row.items() if k not in ("reviewed_static_evidence", "test_evidence")} == old
    static = row["reviewed_static_evidence"]
    assert static["status"] == "reviewed_static_path" and static["witnesses"]
    assert not static["runtime_proven"] and not static["conditions_evaluated"]
    issue, = sarif["runs"][0]["results"]
    assert issue["properties"]["reviewedStaticEvidence"] == static and "codeFlows" not in issue
    if mode == "static":
        for item in (row, summary["projects"][0], issue["properties"]):
            assert "test_evidence" not in item
    else:
        evidence = row["test_evidence"]
        status = "unknown" if mode == "stale" else bundle.observed
        assert evidence["status"] == status and evidence["is_reachable"] is None
        assert not evidence["runtime_proven"] and not evidence["build_identity_verified"]
        assert summary["projects"][0]["test_evidence"]["counts"] == {status: 1}
        assert issue["properties"]["test_evidence"] == evidence
        if bundle.ecosystem == "npm":
            assert {item["status"] for item in evidence["instances"]} == {status, "not_observed"}
    assert (snapshot(bundle.root), snapshot(bundle.config.parent)) == original


@pytest.mark.parametrize("layout", ["other", "nested", "second", "skipped", "empty"])
def test_bundle_requires_one_matching_manifest_at_the_checkout_root(bundle, tmp_path, monkeypatch, layout):
    root = tmp_path / "wrong-root"
    if layout in ("other", "second"):
        # Also bind the layout for a static-only review where the existing
        # standalone coverage options would impose no single-project gate.
        data = read(bundle.config)
        del data["coverage"]
        write(bundle.config, data)
    if layout == "other":
        (_npm if bundle.ecosystem == "pypi" else _python)(root)
    elif layout == "nested":
        shutil.copytree(bundle.root, root / "service")
    elif layout == "empty":
        root.mkdir()
    else:
        root = bundle.root
        if layout == "second":
            _python(root / "other-project")
        else:
            _file(root, "extra/Cargo.toml", "[package]\n")
    out = tmp_path / "layout-check"
    before = snapshot(root)
    code = _cli(monkeypatch, root, bundle.db, out, "--reviewed-evidence", str(bundle.config))
    report = read(out / "summary.json")
    assert code == report["exit_code"] == 4 and snapshot(root) == before
    error, = report["errors"]
    assert error["stage"] == "reviewed_evidence"
    assert not report["projects"] and not report["applied"] and not report["findings"]
    _private_data_absent(out)


def _usage_error(bundle, monkeypatch, config, *extra, output=None):
    out = output or bundle.root.parent / "unused"
    before = snapshot(bundle.root), snapshot(bundle.config.parent)
    with pytest.raises(SystemExit) as exc:
        _cli(monkeypatch, bundle.root, bundle.db, out, "--reviewed-evidence", str(config), *extra)
    assert exc.value.code == 2 and not out.exists()
    assert (snapshot(bundle.root), snapshot(bundle.config.parent)) == before


@pytest.mark.parametrize("resource", ["archives", "installed"])
def test_output_cannot_be_created_under_an_evidence_input(bundle, monkeypatch, resource):
    output = bundle.config.parent / resource / "unused"
    _usage_error(bundle, monkeypatch, bundle.config, output=output)


def test_two_valid_bundles_are_ambiguous_even_if_the_last_would_pass(bundle, monkeypatch):
    data = read(bundle.config)
    del data["coverage"]
    other = write(bundle.config.parent / "static-only.json", data)
    _usage_error(bundle, monkeypatch, other, "--reviewed-evidence", str(bundle.config))


@pytest.mark.parametrize("extra", [
    "comparison", "same_flags", "other_ecosystem", "explicit_coverage", "registry", "apply", "checker", "draft",
])
def test_bundle_is_exclusive_with_unrelated_scan_or_delivery_modes(bundle, tmp_path, monkeypatch, extra):
    other = ["--npm-entry-file", "main.cjs"] if bundle.ecosystem == "pypi" else ["--python-entrypoint", "app.main"]
    registry = ["--releases" if bundle.ecosystem == "pypi" else "--npm-releases",
                str(write(tmp_path / "releases.json", []))]
    image = ["--verify-image", "example.invalid/check@sha256:" + "a" * 64]
    options = {
        "comparison": ["--base-root", str(tmp_path / "base")],
        "same_flags": bundle.review, "other_ecosystem": other, "explicit_coverage": bundle.extra,
        "registry": registry, "apply": [*registry, "--apply"], "checker": [*registry, *image],
        "draft": [*registry, *image, "--github-draft"],
    }
    if extra == "comparison":
        shutil.copytree(bundle.root, tmp_path / "base")
    _usage_error(bundle, monkeypatch, bundle.config, *options[extra])


@pytest.mark.parametrize("invalid", ["internal", "relative", "malformed", "absolute_member", "escape",
                                     "empty_entries", "partial_coverage", "unknown_option"])
def test_invalid_or_untrusted_bundle_fails_as_cli_input_before_output(bundle, monkeypatch, capsys, invalid):
    path = bundle.config
    data = read(path)
    if invalid == "internal":
        path = shutil.copytree(path.parent, bundle.root / "private-bundle") / path.name
    elif invalid == "relative":
        monkeypatch.chdir(path.parent)
        path = path.name
    elif invalid == "malformed":
        path.write_bytes(b'{"private-bundle-marker":')
    else:
        if invalid == "absolute_member":
            data["targets"] = str(path.parent / "reviewed.json")
        elif invalid == "escape":
            data["targets"] = "../private-bundle/reviewed.json"
        elif invalid == "empty_entries":
            data["entrypoints"] = []
        elif invalid == "partial_coverage":
            del data["coverage"]["root"]
        elif invalid == "unknown_option":
            data["command"] = "private-bundle-marker"
        write(path, data)
    _usage_error(bundle, monkeypatch, path)
    capture = capsys.readouterr()
    assert "private-bundle-marker" not in capture.err + capture.out
