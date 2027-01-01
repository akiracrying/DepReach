"""Automatic offline Spring review over original Maven and Gradle reports."""
import json

import pytest

from scripts import spring_auto_review as auto
from tests.test_ci import read, write
from tests.test_fleet import offline
from tests.test_spring_auto import _mixed

pytestmark = pytest.mark.usefixtures("offline")


def _argv(args):
    argv = [str(args["path"]), "--report", str(args["output"]), "--jvm-jars", str(args["jars"]),
            "--jvm-reviewed-targets", str(args["catalog"]), "--input-sha256", args["project"]["input_sha256"],
            "--review-sha256", args["project"]["jvm_calls"]["review_sha256"]]
    if "gradle_graph" in args:
        argv.extend(["--gradle-graph", str(args["gradle_graph"]), "--gradle-build", str(args["gradle_build"])])
    return argv


@pytest.mark.parametrize("gradle", [False, True])
def test_review_without_fingerprint(tmp_path, capsys, gradle):
    args, _ = _mixed(tmp_path, gradle=gradle)
    argv = _argv(args)
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    capsys.readouterr()
    assert auto.main(argv) == 0
    out, err = capsys.readouterr()
    assert not err and json.loads(out) == auto.review(**args)
    assert auto.main(argv) == 0 and capsys.readouterr().out == out
    assert before == {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}


@pytest.mark.parametrize("case", ["findings", "inventory", "catalog", "build", "graph", "jar", "pin", "missing"])
def test_stale_auto_report(tmp_path, capsys, case):
    args, _ = _mixed(tmp_path, gradle=True)
    argv = _argv(args)
    files = {"findings": args["output"] / "findings.json", "inventory": args["path"], "catalog": args["catalog"],
             "build": args["gradle_build"], "graph": args["gradle_graph"], "jar": args["jars"] / "app.jar"}
    if case in files:
        files[case].write_bytes(files[case].read_bytes() + b" ")
    elif case == "pin":
        argv[argv.index("--review-sha256") + 1] = "0" * 64
    else:
        path = args["output"] / "summary.json"
        summary = read(path)
        del summary["findings_sha256"]
        write(path, summary)
    capsys.readouterr()
    assert auto.main(argv) == 4
    out, err = capsys.readouterr()
    assert not out and err.strip() == "Invalid Spring entry review"


def test_summary_is_opt_in_and_excludes_untrusted_text(tmp_path, capsys):
    args, _ = _mixed(tmp_path)
    argv = _argv(args)
    capsys.readouterr()
    assert auto.main([*argv, "--summary"]) == 0
    text = capsys.readouterr().out
    assert "eligible 2" in text and "unavailable 1" in text
    assert "client/Handler.handle()V -> client/Gateway.forward()V -> sample/Codec.encode(I)V" in text
    assert "supply an exact reviewed target" in text and "depreach:maven-tree:" in text
    assert "Verify registration" in text and "private-route" not in text
    result = auto.review(**args)
    result["truncated"] = True
    result["totals"]["omitted"] = 9
    result["findings"][0].update(advisory="other\n::warning::message", description="private-source")
    result["findings"][0]["target"]["owner"] = "\x1b[31munsafe"
    result["findings"][0]["handlers"][0]["reasons"] = ["private-message"]
    text = auto.summary(result)
    assert "omitted findings 9" in text and "Results truncated" in text
    assert "dispatch gaps" in text
    assert not any(word in text for word in ("message", "private", "unsafe", "::warning", "\x1b"))
    assert auto.main(argv) == 0 and json.loads(capsys.readouterr().out)["totals"]["total"] == 3
