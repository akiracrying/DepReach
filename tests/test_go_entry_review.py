"""Exercise conditional entries without a checkout, Go toolchain or network."""
from copy import deepcopy

import pytest

from scripts import ci
from scripts.go_entry_review import review
from tests.test_ci import read
from tests.test_ci_go_calls import _save
from tests.test_ci_go_list import _APP, _CODEC, _HELPER, offline
from tests.test_go_capture import _fixture

pytestmark = pytest.mark.usefixtures("offline")


def _case(root, *, connected=True, gaps=(), ambiguous=False):
    records, calls, catalog = _fixture()
    main, _, _, codec = calls["functions"]
    source = next(item for item in calls["files"] if item["package"] == _APP)
    handler = dict(main, symbol="Handle", line=10, gaps=list(gaps),
                   calls=[dict(main["calls"][0], line=11)] if connected else [])
    main["calls"] = []
    calls["functions"].append(handler)
    if ambiguous:
        calls["functions"].append(dict(codec, symbol="Other", line=20))
        catalog["targets"].append(dict(catalog["targets"][0], symbol="Other", line=20))
    assert ci.main(_save(root, records, calls, catalog)) == 0
    out = root / "report"
    project, = read(out / "summary.json")["projects"]
    finding, = read(out / "findings.json")
    return dict(path=root / "inventory/go-deps.json", calls=root / "calls.json",
                catalog=root / "review.json", output=out, project=project, finding=finding,
                symbol="Handle", line=10, **source)


@pytest.mark.parametrize("connected,gaps,status", [
    (True, [], "path_found"), (True, ["reflection"], "path_found"),
    (False, [], "no_path_found"), (False, ["interface_dispatch"], "unknown"),
])
def test_conditional_entry_is_separate_from_main(tmp_path, connected, gaps, status):
    args = _case(tmp_path, connected=connected, gaps=gaps)
    original = deepcopy(args)
    result = review(**args)
    assert args == original
    assert args["finding"]["go_call_evidence"]["status"] == "no_path_found"
    assert result["status"] == status and result["reasons"] == gaps
    assert result["registration_proven"] is result["runtime_proven"] is False
    assert result["is_reachable"] is None
    assert result["target"]["package"] == _CODEC
    assert result["fingerprint"] == args["finding"]["fingerprint"]
    if connected:
        witness, = result["witnesses"]
        assert witness["component_ref"] == "go-import:" + _CODEC
        assert [s["symbol"] for s in witness["steps"]] == ["Handle", "Run", "Forward", "Writer.Encode"]
        assert witness["steps"][0]["call_line"] == 11
    else:
        assert not result["witnesses"]


@pytest.mark.parametrize("case", [
    "dependency", "helper", "file", "line", "float", "sha256", "ambiguous", "catalog",
    "component_refs", "dependency_paths", "installed_version", "cve", "fingerprint", "main",
])
def test_reject_mismatched_entry_target_or_finding(tmp_path, case):
    args = _case(tmp_path, ambiguous=case == "ambiguous")
    if case in {"dependency", "helper", "main"}:
        package, symbol = {"dependency": (_CODEC, "Writer.Encode"), "helper": (_HELPER, "Run"),
                           "main": (_APP, "main")}[case]
        args.update(next(f for f in read(args["calls"])["files"] if f["package"] == package),
                    symbol=symbol, line=3)
    elif case in {"line", "float"}:
        args["line"] = 10.0 if case == "float" else 11
    elif case in {"file", "sha256"}:
        args[case] = "0" * 64
    elif case == "catalog":
        args["catalog"].write_bytes(args["catalog"].read_bytes() + b" ")
    elif case == "dependency_paths":
        args["finding"][case][0]["steps"][0]["from"] = "other"
    elif case != "ambiguous":
        args["finding"][case] = [] if case == "component_refs" else "other"
    with pytest.raises(ValueError, match="Invalid Go entry review"):
        review(**args)
