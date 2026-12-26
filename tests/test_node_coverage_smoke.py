"""Use Node's V8 collector on hand-written fixtures only, before invoking the offline scanner."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys

import pytest

import depreach
from tests.test_ci import advisory, read, write
from tests.test_node_checker_smoke import _archive, _entry
from tests.test_node_reviewed import FUNCTION, catalog, target


_NODE = os.getenv("DEPREACH_COVERAGE_NODE_BINARY")
_PREFIX = "/* π 🟢 private-marker */ "
_MODULE = (_PREFIX + FUNCTION + "\nmodule.exports = {run};\n").encode()
_ENTRY = b"const lib = require('inner'); lib.run('privateSourceValue');\n"


def _project(source, trusted):
    cache, installed = trusted / "archives", trusted / "installed"
    cache.mkdir(parents=True)
    inner = {"name": "inner", "version": "1.2.3"}
    release = _archive(cache, inner, _MODULE)
    manifest = {"name": "app", "dependencies": {"inner": "1.2.3"}}
    for folder in (source, installed):
        write(folder / "package.json", manifest)
        write(folder / "package-lock.json", {"lockfileVersion": 3, "packages": {
            "": manifest, "node_modules/inner": _entry(release)}})
        (folder / "main.cjs").write_bytes(_ENTRY)
    leaf = installed / "node_modules" / "inner"
    write(leaf / "package.json", inner)
    (leaf / "index.js").write_bytes(_MODULE)
    write(trusted / "advisories.json", [advisory("npm", "inner")])
    write(trusted / "reviewed.json", catalog(target(start_byte=len(_PREFIX.encode()),
                                                    module_source_sha256=hashlib.sha256(_MODULE).hexdigest())))
    return leaf / "index.js"


def _collect(trusted, call):
    assert Path(_NODE).is_absolute()
    installed, folder = trusted / "installed", trusted / "coverage"
    env = {k: os.environ[k] for k in ("SystemRoot",) if k in os.environ}
    version = subprocess.run([_NODE, "--version"], env=env, cwd=installed, capture_output=True, timeout=10, check=True)
    assert version.stdout.startswith((b"v22.", b"v24."))
    # Execute only a tiny, test-authored consumer of the authored file. Never
    # run a package manager, package script, or any extracted archive bytes.
    code = b"const lib = require('./node_modules/inner/index.js');\n"
    (installed / "collect.cjs").write_bytes(code + (b"lib.run(42); lib.run(12);\n" if call else b""))
    run = subprocess.run([_NODE, "--no-global-search-paths", "collect.cjs"], cwd=installed,
                         env={**env, "NODE_V8_COVERAGE": str(folder)}, timeout=15,
                         stdin=subprocess.DEVNULL, capture_output=True)
    assert run.returncode == 0 and not run.stdout and not run.stderr
    report, = folder.glob("*.json")
    script, = [s for s in read(report)["result"] if s["url"].endswith("/node_modules/inner/index.js")]
    assert script["functions"][0]["ranges"][0]["count"] == 1
    fn, = [f for f in script["functions"] if f["functionName"] == "run"]
    start = len(_PREFIX.encode("utf-16-le")) // 2
    assert start != len(_PREFIX) and start != len(_PREFIX.encode())
    assert fn["ranges"][0] == {"startOffset": start, "endOffset": start + len(FUNCTION), "count": 2 if call else 0}
    return report


@pytest.mark.skipif(not _NODE, reason="requires an explicitly provisioned Node 22 or 24")
@pytest.mark.parametrize("call,changed,status", [
    (False, False, "not_observed"), (True, False, "function_count_reported"), (True, True, "unknown"),
], ids=["import-only", "called", "changed-source"])
def test_v8_function_counts_on_the_reviewed_installation(tmp_path, monkeypatch, capsys, call, changed, status):
    source, trusted, out = tmp_path / "source", tmp_path / "trusted", tmp_path / "report"
    leaf = _project(source, trusted)
    report = _collect(trusted, call)
    if changed:
        leaf.write_bytes(_MODULE.replace(b"privateArgument", b"changedArgument"))

    def forbidden(*args, **kwargs):
        pytest.fail("No network calls or project execution during scanning")

    for operation in ("subprocess.Popen", "os.system", "socket.getaddrinfo", "socket.socket.connect",
                      "requests.Session.request"):
        monkeypatch.setattr(operation, forbidden)
    monkeypatch.setattr(sys, "argv", [
        "depreach", "ci", str(source), "--offline", "--advisories", str(trusted / "advisories.json"),
        "--npm-reviewed-targets", str(trusted / "reviewed.json"), "--npm-entry-file", "main.cjs",
        "--npm-archive-cache", str(trusted / "archives"), "--npm-coverage", str(report),
        "--npm-coverage-root", str(trusted / "installed"), "-o", str(out)])
    assert depreach.main() == 0
    finding, = read(out / "findings.json")
    assert finding["reviewed_static_evidence"]["status"] == "reviewed_static_path"
    assert finding["reachability"]["is_reachable"] is None
    evidence = finding["test_evidence"]
    assert evidence["scope"] == "node_v8_function_ranges" and evidence["status"] == status
    assert evidence["report_sha256"] == hashlib.sha256(report.read_bytes()).hexdigest()
    assert evidence["installation_matches_inputs"] is True and evidence["is_reachable"] is None
    assert evidence["runtime_proven"] is evidence["conditions_evaluated"] is evidence["build_identity_verified"] is False
    instance, = evidence["instances"]
    assert instance["component_ref"] == finding["component_refs"][0] == "npm-instance:node_modules/inner"
    assert instance["status"] == status and instance["qualified_name"] == "run"
    assert instance["count"] == (None if changed else 2 if call else 0)
    assert instance["reason"] == ("source_mismatch" if changed else None)
    stats = read(out / "summary.json")["projects"][0]["test_evidence"]
    assert stats["counts"] == stats["target_counts"] == {status: 1}
    assert stats["status"] == ("incomplete" if changed else "analyzed")
    page = (out / "index.html").read_text(encoding="utf-8")
    assert "Test evidence" in page and "Node V8 function counts" in page
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["test_evidence"] == evidence
    captured = capsys.readouterr()
    assert str(trusted) not in captured.out + captured.err
    for file in out.rglob("*"):
        if file.is_file():
            contents = file.read_bytes()
            for value in (str(tmp_path), tmp_path.as_posix(), tmp_path.name, report.name,
                          "private-marker", "privateArgument", "changedArgument", "privateSourceValue"):
                assert value.encode() not in contents
