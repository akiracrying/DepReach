"""Run the Express npm CLI against authored lockfiles and offline archives."""
import json

import pytest

from scripts import routes
from scripts.npm_paths import instance_ref
from tests.test_express_package_calls import CALLER, NESTED, TYPED, api, example, offline
from tests.test_routes_express_cli import _args, _cli


def flags(args):
    return ["--framework", "express", "--handler", args["handler"], "--source-sha256", args["source_sha256"],
            "--npm-reviewed-targets", str(args["root"].parent / "targets.json"),
            "--catalog-sha256", args["catalog"].sha256, "--target-index", str(args["target_index"]),
            "--component-ref", args["component_ref"], "--inventory-sha256", args["inventory_sha256"],
            "--npm-archive-cache", str(args["archive_cache"])]


@pytest.mark.parametrize("caller", [CALLER, TYPED])
@pytest.mark.parametrize("nested", [False, True])
def test_module_matches_package_review(tmp_path, monkeypatch, capsys, caller, nested):
    args = example(tmp_path, caller)
    if nested:
        args["component_ref"] = instance_ref(NESTED)
    output = _cli(args["root"], monkeypatch, capsys, *flags(args), "--json",
                  source=args["source"], code=3 if nested else 0)
    report = json.loads(output)
    assert report == api.review(**args)
    assert report["status"] == ("unknown" if nested else "path_found")


@pytest.mark.usefixtures("offline")
@pytest.mark.parametrize("case", ["exact", "nested", "unsupported", "drift", "cache"])
def test_text_and_offline_limits(tmp_path, monkeypatch, capsys, case):
    args = example(tmp_path, kind="commonjs" if case == "unsupported" else "module")
    if case == "nested":
        args["component_ref"] = instance_ref(NESTED)
    elif case == "drift":
        args["source_sha256"] = "0" * 64
    elif case == "cache":
        for path in args["archive_cache"].glob("*.tgz"):
            path.write_bytes(b"bad")
    text = _cli(args["root"], monkeypatch, capsys, *flags(args), code=0 if case == "exact" else 3)
    assert "unverified" in text
    if case == "exact":
        for value in ("path_found", "POST /items", "TEST-1", args["component_ref"], "pkg:npm/demo@1.0.0",
                      "api.js:4 submit -> index.js:1 parse via read"):
            assert value in text
    else:
        assert ("unsupported" if case == "unsupported" else "unknown") in text
        assert "Review gaps" in text and "Static call |" not in text


def test_each_pin_required_once(tmp_path, offline):
    args = example(tmp_path)
    pins = flags(args)
    for i in range(0, len(pins), 2):
        for changed in (pins[:i] + pins[i + 2:], pins + pins[i:i + 2]):
            with pytest.raises(SystemExit) as exc:
                routes.main(_args(args["root"], "api.js", *changed)[1:])
            assert exc.value.code == 2


@pytest.mark.parametrize("extra", [
    ["--target", "parse"], ["--via", "prepare"] * 2, ["--via", "obj.prepare"],
    ["--target-source", "other.js"], ["--depends"],
    ["--provider", "dep"], ["--target-start-byte", "7"], ["--target-sha256", "0" * 64], ["--json", "--json"],
])
def test_reject_other_modes(tmp_path, offline, extra):
    args = example(tmp_path)
    with pytest.raises(SystemExit) as exc:
        routes.main(_args(args["root"], "api.js", *flags(args), *extra)[1:])
    assert exc.value.code == 2


@pytest.mark.parametrize("option,value", [
    ("--framework", "fastapi"), ("--catalog-sha256", "0" * 64), ("--inventory-sha256", "X" * 64),
    ("--target-index", "0"), ("--target-index", "2"), ("--component-ref", "demo"),
    ("--npm-archive-cache", None), ("--npm-reviewed-targets", None),
])
def test_reject_untrusted_inputs(tmp_path, offline, option, value):
    args = example(tmp_path)
    pins = flags(args)
    if value is None:
        local = args["root"]
        if option == "--npm-reviewed-targets":
            local = local / "targets.json"
            local.write_bytes((tmp_path / "targets.json").read_bytes())
        value = str(local)
    pins[pins.index(option) + 1] = value
    with pytest.raises(SystemExit) as exc:
        routes.main(_args(args["root"], "api.js", *pins)[1:])
    assert exc.value.code == 2


@pytest.mark.parametrize("available", [True, False])
def test_auto_requires_resolved_export(tmp_path, monkeypatch, capsys, available):
    args = example(tmp_path, export="./index.js" if available else "./missing.js")
    expected = api.review(**args)
    args["component_ref"] = "auto"
    code = 0 if available else 3
    report = json.loads(_cli(args["root"], monkeypatch, capsys, *flags(args), "--json", code=code))
    assert report == expected
    text = _cli(args["root"], monkeypatch, capsys, *flags(args), code=code)
    if available:
        assert report["component_ref"] == instance_ref("node_modules/demo")
        assert report["component_ref"] in text and "| auto" not in text
    else:
        assert report["status"] == "unknown" and "Locked installation" not in text


@pytest.mark.parametrize("case", ["valid", "stale", "nested"])
def test_routes_package_helper(tmp_path, monkeypatch, capsys, offline, case):
    from tests.test_express_package_calls import VIA

    args = example(tmp_path, VIA)
    args["component_ref"] = instance_ref(NESTED) if case == "nested" else "auto"
    if case == "stale":
        (args["root"] / args["source"]).write_bytes(VIA.replace("read(req)", "other(req)").encode())
    opts = [*flags(args), "--via", "prepare"]
    code = 0 if case == "valid" else 3
    report = json.loads(_cli(args["root"], monkeypatch, capsys, *opts, "--json", code=code))
    assert report == api.review(**args, via="prepare")
    text = _cli(args["root"], monkeypatch, capsys, *opts, code=code)
    if code:
        assert report["status"] == "unknown" and "Static call |" not in text
        return
    assert text.index("api.js:4 submit -> api.js:7 prepare") < text.index("api.js:7 prepare -> index.js:1 parse via read")
    assert report["calls"][1]["component_ref"] == instance_ref("node_modules/demo")
