"""Extend the synthetic V8 app with a typed entry after verifying its original files."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile

from scripts.review_files import project_files
from tests.evidence_example import _absolute, _private_data
from tests.test_ci import read, write
from tests.test_node_coverage_smoke import _project


_PROFILE = "node24-strip"
_ENTRY = (
    "const inner = require('inner');\r\n"
    "function forward(value: number): void { inner.run(value); }\r\n"
    "/* π 🟢 private-marker */ forward(42);\r\n"
).encode()


def prepare(workspace, trusted=None):
    """Recreate the same typed application without executing it or reading the download."""
    _absolute(workspace)
    if trusted is not None:
        _absolute(trusted)
        if trusted.exists() or trusted.is_relative_to(workspace) or workspace.is_relative_to(trusted):
            raise ValueError("Expected a fresh external review directory")
    with tempfile.TemporaryDirectory() as temporary:
        source, fixture = Path(temporary) / "app", Path(temporary) / "fixtures"
        _project(source, fixture)
        if project_files(workspace, "npm") != project_files(source, "npm"):
            raise ValueError("Expected only the original synthetic V8 application")
        if trusted is not None:
            trusted.mkdir(mode=0o700)
            shutil.copyfile(fixture / "reviewed.json", trusted / "reviewed.json")
            shutil.copytree(fixture / "archives", trusted / "archives")
            write(trusted / "typescript.json", {"schema_version": 1, "typescript_profile": _PROFILE})
        with (workspace / "main.cts").open("xb") as stream:
            stream.write(_ENTRY)
        write(workspace / "package.json", dict(read(source / "package.json"), main="main.cts"))


def check(report, priority):
    _absolute(report)
    _private_data(report)
    summary = read(report / "summary.json")
    assert summary["exit_code"] == 0 and not (summary["errors"] or summary["skipped"] or summary["applied"])
    identity = summary["evidence_provenance"]
    assert identity["status"] == "verified" and identity["manifest_sha256"] == os.environ["TS_DIGEST"]
    assert identity["revision"] == os.environ["GITHUB_SHA"] and identity["run_id"] == os.environ["GITHUB_RUN_ID"]
    assert identity["target"]["node_version"] == "24.22.3"
    assert identity["coverage"] is identity["runtime_proven"] is False
    project, = summary["projects"]
    row, = read(report / "findings.json")
    assert "test_evidence" not in project and "test_evidence" not in row
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    review = row["reviewed_static_evidence"]
    assert identity["typescript_profile"] == project["static_evidence"]["typescript_profile"] == _PROFILE
    assert review["typescript_profile"] == _PROFILE and review["status"] == "reviewed_static_path"
    assert review["runtime_proven"] is review["conditions_evaluated"] is False
    path, = review["witnesses"]
    assert path["entry"] == "main.cts" and path["component_ref"] == "npm-instance:node_modules/inner"
    start, call = path["steps"]
    assert [step["target"]["qualified_name"] for step in (start, call)] == ["forward", "run"]
    for step, text in ((start, b"forward(42)"), (call, b"inner.run(value)")):
        assert step["caller"]["module_source_sha256"] == hashlib.sha256(_ENTRY).hexdigest()
        assert _ENTRY[step["start_byte"]:step["end_byte"]] == text
    data = read(priority)
    assert data["status"] == "preview" and data["requests"] == 0
    candidate, = data["candidates"]
    flags = candidate["features"]
    assert flags["language"] == "typescript" and flags["path_status"] == "witnessed"
    assert flags["test_status"] == "absent"
    assert not any(token in json.dumps(data["body"]) for token in ("inner", "forward", "main.cts", "private-marker"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("prepare")
    setup.add_argument("workspace", type=Path)
    setup.add_argument("--trusted", type=Path)
    verify = commands.add_parser("check")
    verify.add_argument("report", type=Path)
    verify.add_argument("priority", type=Path)
    args = parser.parse_args()
    if args.command == "prepare":
        prepare(args.workspace, args.trusted)
    else:
        check(args.report, args.priority)
