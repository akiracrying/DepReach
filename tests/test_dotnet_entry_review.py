"""Use authored IL records only. No assembly or SDK execution."""
from copy import deepcopy
import hashlib
from pathlib import Path

import pytest

from scripts import dotnet_entry_review as entry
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
