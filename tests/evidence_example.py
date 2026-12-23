"""Prepare an authored V8 example and verify its offline CI artifact."""
import argparse
import json
import os
from pathlib import Path
import re

from scripts.discovery import check_path


def _absolute(path):
    if not path.is_absolute() or ".." in path.parts or str(path).startswith(("\\\\", "//")):
        raise ValueError("Expected an absolute local path")
    check_path(path, allow_missing=True)


def prepare(workspace, trusted):
    for path in (workspace, trusted):
        _absolute(path)
    if trusted.exists() or workspace.is_relative_to(trusted) or trusted.is_relative_to(workspace):
        raise ValueError("Expected a new independent trusted directory")
    # A hosted runner may keep its own pinned checkout under the excluded .cache.
    # Never traverse or modify the checkout.
    existing = workspace.exists()
    if existing:
        if not workspace.is_dir():
            raise ValueError("Expected an empty workspace")
        for entry in workspace.iterdir():
            check_path(entry)
            if entry.name != ".cache" or not entry.is_dir():
                raise ValueError("Unexpected workspace contents")
    from tests.test_node_coverage_smoke import _collect, _NODE, _project
    if not _NODE or not Path(_NODE).is_absolute():
        raise ValueError("Set DEPREACH_COVERAGE_NODE_BINARY to a trusted absolute Node path")
    if not existing:
        workspace.mkdir(mode=0o700, parents=True, exist_ok=False)
    trusted.mkdir(mode=0o700, parents=True, exist_ok=False)
    _project(workspace, trusted)
    report = _collect(trusted, call=True)
    bundle = {
        "schema_version": 1, "ecosystem": "npm", "targets": "reviewed.json", "archives": "archives",
        "entrypoints": ["main.cjs"],
        "coverage": {"report": report.relative_to(trusted).as_posix(), "root": "installed"},
    }
    (trusted / "bundle.json").write_text(json.dumps(bundle), encoding="utf-8")


def _private_data(report):
    markers = {b"privateSourceValue", b"privateArgument", b"private-marker", b"_verified_modules",
               b"collect.cjs", b"file://", b"example.invalid/fixture", b"fixture source review"}
    for key in ("GITHUB_WORKSPACE", "RUNNER_TEMP"):
        if value := os.getenv(key):
            path = Path(value)
            markers.update(s.encode() for s in (str(path), path.as_posix(), json.dumps(str(path))[1:-1]))
    for path in report.rglob("*"):
        check_path(path)
        if path.is_file():
            contents = path.read_bytes()
            if any(marker in contents for marker in markers) or re.search(rb"coverage-\d+-\d+-\d+\.json", contents):
                raise AssertionError("Private fixture data in CI artifact")


def check(report, *, preview=False):
    _absolute(report)
    _private_data(report)

    def read(name):
        return json.loads((report / name).read_bytes())

    summary = read("summary.json")
    assert summary["format"] == "depreach.ci" and summary["exit_code"] == 0
    assert summary["policy"]["fail_on"] == "never" and not summary["policy"]["triggered"]
    assert summary["findings"] == 1 and not (summary["errors"] or summary["skipped"] or summary["applied"])
    project, = summary["projects"]
    finding, = read("findings.json")
    assert finding["purl"] == "pkg:npm/inner@1.2.3" and "TEST-1" in {finding["cve"], *finding["aliases"]}
    assert finding["reachability"]["status"] == "unsupported" and finding["reachability"]["is_reachable"] is None
    reviewed = finding["reviewed_static_evidence"]
    assert reviewed["status"] == "reviewed_static_path"
    witness, = reviewed["witnesses"]
    assert witness["entry"] == "main.cjs" and witness["advisory"] == "TEST-1"
    evidence = finding["test_evidence"]
    assert evidence["scope"] == "node_v8_function_ranges" and evidence["installation_matches_inputs"] is True
    assert evidence["status"] == "function_count_reported" and evidence["is_reachable"] is None
    assert evidence["runtime_proven"] is evidence["conditions_evaluated"] is evidence["build_identity_verified"] is False
    instance, = evidence["instances"]
    assert instance["component_ref"] == witness["component_ref"] == "npm-instance:node_modules/inner"
    assert instance["qualified_name"] == "run" and instance["count"] == 2 and instance["status"] == evidence["status"]
    stats = project["test_evidence"]
    assert stats["status"] == "analyzed" and stats["report_sha256"] == evidence["report_sha256"]
    assert stats["counts"] == stats["target_counts"] == {"function_count_reported": 1}
    result, = read("results.sarif")["runs"][0]["results"]
    assert result["properties"]["test_evidence"] == evidence
    assert "Node V8 function counts" in (report / "index.html").read_text(encoding="utf-8")
    if preview:
        explanation = read("ai-review.json")
        assert explanation["scope"] == "reachability" and explanation["dry_run"] is True
        entry, = explanation["entries"]
        assert entry["status"] == "preview" and entry["finding_index"] == 1
        static, test, limits = entry["evidence"]
        assert static["value"]["status"] == "reviewed_static_path"
        assert test["value"] == {"observations": 2, "status": "function_count_reported"}
        assert limits["value"]["is_reachable"] is None
        page = (report / "ai-review.html").read_text(encoding="utf-8")
        assert "Reviewed reachability" in page
        for marker in ("TEST-1", "inner", "index.js", "main.cjs", evidence["report_sha256"]):
            assert marker not in json.dumps(entry) and marker not in page


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("prepare")
    setup.add_argument("workspace", type=Path)
    setup.add_argument("trusted", type=Path)
    verify = commands.add_parser("check")
    verify.add_argument("report", type=Path)
    verify.add_argument("--with-preview", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "prepare":
        prepare(args.workspace, args.trusted)
    else:
        check(args.report, preview=args.with_preview)


if __name__ == "__main__":
    main()
