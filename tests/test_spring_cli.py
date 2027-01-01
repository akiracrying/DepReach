"""Run Spring discovery from the actual original report without handler names."""
import hashlib
import json

import pytest

from scripts import spring_entry_review
from tests.test_ci import read, write
from tests.test_fleet import offline
from tests.test_spring_review import _scan

pytestmark = pytest.mark.usefixtures("offline")


def _argv(args):
    return [str(args["path"]), "--report", str(args["output"]), "--jvm-jars", str(args["jars"]),
            "--jvm-reviewed-targets", str(args["catalog"]), "--fingerprint", args["finding_id"],
            "--input-sha256", args["project"]["input_sha256"],
            "--review-sha256", args["project"]["jvm_calls"]["review_sha256"]]


@pytest.mark.parametrize("case", ["valid", "stale", "catalog", "input", "review", "fingerprint", "class",
                                  "target", "version", "ambiguous", "inventory"])
def test_operator_command(tmp_path, case, capsys):
    args, _ = _scan(tmp_path)
    argv = _argv(args)
    summary = args["output"] / "summary.json"
    findings = args["output"] / "findings.json"
    report = read(summary)
    if case == "stale":
        findings.write_bytes(findings.read_bytes() + b" ")
    elif case in {"input", "review", "fingerprint"}:
        flag = "--fingerprint" if case == "fingerprint" else f"--{case}-sha256"
        argv[argv.index(flag) + 1] = "0" * 64
    elif case in {"catalog", "inventory"}:
        path = args["catalog" if case == "catalog" else "path"]
        path.write_bytes(path.read_bytes() + b" ")
    elif case == "class":
        (args["jars"] / "app.jar").write_bytes(b"other")
    elif case == "ambiguous":
        report["projects"] *= 2
        write(summary, report)
    elif case in {"target", "version"}:
        rows = read(findings)
        if case == "target":
            rows[0]["component_refs"] = ["substituted"]
        else:
            rows[0]["installed_version"] = "9.0.0"
        write(findings, rows)
        report["findings_sha256"] = hashlib.sha256(findings.read_bytes()).hexdigest()
        write(summary, report)
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    capsys.readouterr()
    code = spring_entry_review.main(argv)
    out, err = capsys.readouterr()
    assert before == {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    if case == "valid":
        assert code == 0 and not err
        handler, = json.loads(out)["handlers"]
        assert handler["name"] == "handle" and handler["status"] == "path_found"
    else:
        assert code == 4 and not out and err.strip() == "Invalid Spring entry review"


@pytest.mark.parametrize("case", ["valid", "graph", "copy", "configuration", "missing", "order"])
def test_gradle_runtime_binding(tmp_path, case, capsys):
    args, _ = _scan(tmp_path, gradle=True)
    argv = _argv(args) + ["--gradle-graph", str(args["gradle_graph"]), "--gradle-build", str(args["gradle_build"])]
    summary = args["output"] / "summary.json"
    report = read(summary)
    build = report["projects"][0]["gradle_build"]
    if case == "graph":
        args["gradle_graph"].write_bytes(args["gradle_graph"].read_bytes() + b" ")
    elif case == "copy":
        build["packages"][-1]["ref"] = args["findings"][0]["gradle_build_evidence"]["instances"][0]["component_ref"]
    elif case == "configuration":
        build["configuration"] = "testRuntimeClasspath"
    elif case == "missing":
        (args["jars"] / "app.jar").write_bytes(b"")
    elif case == "order":
        build["packages"].reverse()
    write(summary, report)
    capsys.readouterr()
    code = spring_entry_review.main(argv)
    out, err = capsys.readouterr()
    if case == "valid":
        assert code == 0
        data = json.loads(out)
        test, runtime = args["findings"][0]["gradle_build_evidence"]["instances"]
        assert data["component_ref"] == runtime["component_ref"] != test["component_ref"]
        assert data["configuration"] == "runtimeClasspath"
        assert data["classpath_sha256"] == args["project"]["jvm_calls"]["classpath_sha256"]
        assert data["handlers"][0]["witnesses"][0]["component_ref"] == data["component_ref"]
    else:
        assert code == 4 and not out and err.strip() == "Invalid Spring entry review"
