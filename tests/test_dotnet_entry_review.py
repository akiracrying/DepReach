"""Use authored IL records only. No assembly or SDK execution."""
from copy import deepcopy
import hashlib
from pathlib import Path

import pytest

from scripts import dotnet_entry_review as entry
from scripts import ci, nuget_assets
from tests.test_ci import read
from tests.test_ci_dotnet_calls import _prepare
from tests.test_dotnet_capture import _fixture
from tests.test_fleet import offline

pytestmark = pytest.mark.usefixtures("offline")


def _inputs(root, mode="path"):
    assets, il, review = _fixture()
    app = il["assemblies"][0]
    main, = app["methods"]
    handler = dict(main, owner="Demo.Controller", name="Handle", signature="instance Void(Int32)",
                   token=main["token"] + 1, gaps=[])
    main["calls"] = []
    app["methods"].append(handler)
    if mode in {"missing_body", "virtual_dispatch", "unsupported_il"}:
        handler.update(calls=[], gaps=[mode])
    if mode == "depth":
        caller = handler
        for index in range(65):
            child = dict(handler, name=f"Next{index}", token=handler["token"] + index + 1, calls=[])
            caller["calls"] = [dict(assembly=app["id"], owner=child["owner"], name=child["name"],
                                    signature=child["signature"], offset=0, opcode="call")]
            app["methods"].append(child)
            caller = child
    if mode == "mixed":
        handler["gaps"] = ["virtual_dispatch"]
    if mode == "copies":
        assets["targets"]["net8.0/linux-x64"] = deepcopy(assets["targets"]["net8.0"])
        il["target"] = review["target"] = "net8.0/linux-x64"
    argv = _prepare(root, assets, il, review)
    catalog = Path(argv[7])
    pin = dict(input_sha256=il["input_sha256"], il_sha256=review["il_sha256"], target=il["target"],
               review_sha256=hashlib.sha256(catalog.read_bytes()).hexdigest(),
               assembly=app["id"], sha256=app["sha256"], mvid=app["mvid"],
               **{k: handler[k] for k in ("token", "owner", "name", "signature")})
    args = dict(path=Path(argv[0]) / "project.assets.json", il=Path(argv[5]), catalog=catalog,
                output=Path(argv[-1]), pin=pin)
    return args, argv


@pytest.mark.parametrize("mode", ["path", "virtual_dispatch"])
def test_inspect_pinned_handler(tmp_path, mode):
    args, _ = _inputs(tmp_path, mode)
    before = deepcopy(args)
    result = entry.inspect_method(**args)
    assert args == before and result["entry"]["name"] == "Handle"
    assert result["targets"][0]["path_found"] is (mode == "path")
    assert result["reasons"] == ([] if mode == "path" else [mode])
    assert result["runtime_proven"] is result["registration_proven"] is False
    assert result["is_reachable"] is None


@pytest.mark.parametrize("case", ["signature", "assembly", "owner", "name", "target", "sha256", "mvid", "token",
                                  "input_sha256", "il_sha256", "review_sha256", "depth", "missing_body",
                                  "unsupported_il"])
def test_unbound_or_incomplete_capture(tmp_path, case):
    args, _ = _inputs(tmp_path, case)
    if case in args["pin"]:
        args["pin"][case] = {"signature": "instance Void(String)", "token": True}.get(case, "0" * 64)
    with pytest.raises(ValueError, match="Invalid .NET entry review"):
        entry.inspect_method(**args)


def _scan(root, mode="path"):
    args, argv = _inputs(root, mode)
    assert ci.main(argv) == 0
    project, = read(args["output"] / "summary.json")["projects"]
    rows = read(args["output"] / "findings.json")
    ref = nuget_assets.component_ref(args["pin"]["target"], "Sample.Codec", "1.2.3")
    return dict(args, project=project, findings=rows, finding_id=rows[0]["fingerprint"], component_ref=ref), argv


@pytest.mark.parametrize("mode", ["path", "virtual_dispatch", "copies", "mixed"])
def test_one_exact_transitive_installation(tmp_path, mode):
    args, _ = _scan(tmp_path, mode)
    before = deepcopy(args)
    result = entry.review(**args)
    assert args == before and args["findings"][0]["dotnet_call_evidence"]["status"] == "no_path_found"
    assert result["status"] == ("unknown" if mode == "virtual_dispatch" else "path_found")
    assert result["reasons"] == (["virtual_dispatch"] if mode in {"mixed", "virtual_dispatch"} else [])
    if mode == "copies":
        assert len(args["findings"][0]["component_refs"]) == 2
        witness, = result["witnesses"]
        assert witness["target"] == "net8.0/linux-x64"
        assert witness["component_ref"] == args["component_ref"]
        assert [step["name"] for step in witness["steps"]] == ["Handle", "Forward", "Encode"]


@pytest.mark.parametrize("case", ["copy", "target", "catalog", "path", "version", "main", "ambiguous"])
def test_refuse_substitution(tmp_path, case):
    args, _ = _scan(tmp_path, "copies")
    row, = args["findings"]
    if case == "copy":
        args["component_ref"] = nuget_assets.component_ref("net8.0", "Sample.Codec", "1.2.3")
    elif case == "target":
        args["pin"]["target"] = "net8.0"
    elif case == "catalog":
        args["catalog"].write_bytes(args["catalog"].read_bytes() + b" ")
    elif case == "path":
        row["dependency_paths"][0]["steps"][0]["to"] = "other"
    elif case == "version":
        row["installed_version"] = "1.2.4"
    elif case == "main":
        row["dotnet_call_evidence"]["status"] = "reachable"
    else:
        args["findings"].append(row)
        args["project"]["findings"] = 2
    with pytest.raises(ValueError):
        entry.review(**args)
