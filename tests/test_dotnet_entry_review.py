"""Use authored IL records only. No assembly or SDK execution."""
from copy import deepcopy
import hashlib
import json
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


def _selection(root, args):
    doc = dict(schema_version=1, entry=args["pin"], fingerprint=args["finding_id"],
               component_ref=args["component_ref"])
    file = root / "selection.json"
    file.write_bytes(json.dumps(doc).encode())
    return file, hashlib.sha256(file.read_bytes()).hexdigest()


@pytest.mark.parametrize("case", ["valid", "stale", "digest", "findings", "duplicate", "version", "size",
                                  "extra", "ambiguous", "missing_body", "target"])
def test_offline_cli_is_read_only(tmp_path, case, capsys):
    args, _ = _scan(tmp_path, "missing_body" if case == "missing_body" else "copies")
    if case == "target":
        args["pin"]["target"] = "net9.0"
    file, digest = _selection(tmp_path, args)
    if case == "stale":
        args["il"].write_bytes(args["il"].read_bytes() + b" ")
    elif case == "digest":
        digest = "f" * 64
    elif case == "findings":
        findings = args["output"] / "findings.json"
        findings.write_bytes(findings.read_bytes() + b" ")
    elif case == "ambiguous":
        summary = args["output"] / "summary.json"
        data = read(summary)
        data["projects"] *= 2
        summary.write_bytes(json.dumps(data).encode())
    elif case in {"duplicate", "extra", "version", "size"}:
        raw = file.read_bytes()
        raw = {"duplicate": b'{"schema_version":1,' + raw[1:], "extra": b'{"x":true,' + raw[1:],
               "version": raw.replace(b'"schema_version": 1', b'"schema_version": true'),
               "size": raw + b" " * 16384}[case]
        file.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()

    def snapshot():
        return {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}

    argv = [str(args["path"]), "--report", str(args["output"]), "--dotnet-il", str(args["il"]),
            "--dotnet-reviewed-targets", str(args["catalog"]), "--dotnet-entry", str(file), digest]
    before = snapshot()
    capsys.readouterr()
    code = entry.main(argv)
    out, err = capsys.readouterr()
    assert before == snapshot()
    if case == "valid":
        assert code == 0 and not err
        result = json.loads(out)
        assert result["selection_sha256"] == digest
        assert [step["name"] for step in result["witnesses"][0]["steps"]] == ["Handle", "Forward", "Encode"]
    else:
        assert code == 4 and not out and err.strip() == "Invalid .NET entry review"
