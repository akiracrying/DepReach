"""Static Express review with synthetic, integrity-checked npm archives."""
import json

import pytest

from scripts import express_package_calls as api
from scripts.npm_inventory import read_npm_inventory
from scripts.npm_paths import instance_ref
from tests.test_express_imports import JS, TS
from tests.test_node_reviewed import digest, load, target
from tests.test_node_resolution import write
from tests.test_npm_sources import archive, sri


ROOT = "node_modules/demo"
NESTED = "node_modules/parent/node_modules/demo"
FUNCTION = "function parse(value) { return value; }"
MODULE = "export " + FUNCTION + "\n"
CALLER = JS.replace("./util.js", "demo")
TYPED = TS.replace("./util.ts", "demo")


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network or project execution")
    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)


def example(base, caller=CALLER, module=MODULE, kind="module", export="./index.js", **changes):
    root, cache = base / "app", base / "cache"
    cache.mkdir()
    source = "api.ts" if ": Request" in caller else "api.js"
    write(root / source, caller)
    manifest = dict(name="fixture", type="module", dependencies={"demo": "1.0.0", "parent": "1.0.0"})
    write(root / "package.json", manifest)
    packages = {"": manifest}
    for name in ("demo", "parent"):
        package = dict(name=name, version="1.0.0", type=kind, exports=export)
        raw = archive(name, extra={"package/package.json": json.dumps(package).encode(),
                                   "package/index.js": module.encode()})
        url = f"https://registry.npmjs.org/{name}/-/{name}-1.0.0.tgz"
        packages["node_modules/" + name] = dict(version="1.0.0", resolved=url, integrity=sri(raw))
        key = digest(json.dumps(["pkg:npm/" + name + "@1.0.0", url, sri(raw)]))
        (cache / (key + ".tgz")).write_bytes(raw)
    packages[NESTED] = packages[ROOT]
    packages["node_modules/parent"]["dependencies"] = {"demo": "1.0.0"}
    write(root / "package-lock.json", dict(lockfileVersion=3, packages=packages))
    selected = target("parse", changes.pop("purl", "pkg:npm/demo@1.0.0"), **{
        "source_sha256": digest(FUNCTION), "module_source_sha256": digest(MODULE), "start_byte": 7, **changes})
    return dict(root=root, source=source, source_sha256=digest(caller), app="app", handler="submit",
                catalog=load(base, selected), target_index=1, component_ref=instance_ref(ROOT),
                inventory_sha256=read_npm_inventory(root)["input_sha256"], archive_cache=cache)


@pytest.mark.parametrize("caller,local", [(CALLER, "read"), (TYPED, "parse")])
def test_review_exact_copy(tmp_path, caller, local):
    args = example(tmp_path, caller)
    result = api.review(**args)
    assert result["status"] == "path_found", result
    assert result["runtime_proven"] is False and result["is_reachable"] is None
    assert [step["name"] for step in result["path"]] == ["submit", "parse"]
    assert result["path"][1]["start_byte"] == 7
    assert result["installation"]["component_ref"] == result["path"][1]["component_ref"] == instance_ref(ROOT)
    assert result["import_site"]["local"] == result["calls"][0]["local"] == local
    assert result["calls"][0]["start_byte"] == caller.index(local + "(req)")
    assert result["target"]["source_sha256"] == digest(FUNCTION)
    assert result["catalog_sha256"] == args["catalog"].sha256
    assert json.dumps(result)
    args["component_ref"] = "auto"
    assert api.review(**args) == result
    args["component_ref"] = instance_ref(NESTED)
    assert api.review(**args)["status"] == "unknown"


@pytest.mark.parametrize("caller", [
    CALLER.replace("read(req)", ""), CALLER.replace("submit(req)", "submit(read)"),
    CALLER.replace("read(req)", "later(() => read(req))"), CALLER.replace("read(req)", "parse(req)"),
    CALLER.replace("parse as read", "other as read"), CALLER.replace('"demo"', '"parent"'),
])
def test_no_binding_or_invocation(tmp_path, caller):
    assert api.review(**example(tmp_path, caller))["status"] == "unknown"


@pytest.mark.parametrize("change", ["source", "lock", "cache", "symbol", "offset", "module", "name", "index"])
def test_identity_required(tmp_path, change):
    overrides = {"symbol": {"source_sha256": "a" * 64}, "offset": {"start_byte": 8},
                 "module": {"module": MODULE + "// changed"}}
    args = example(tmp_path, **overrides.get(change, {}))
    if change == "source":
        write(args["root"] / args["source"], CALLER + "// drift")
    elif change == "lock":
        args["inventory_sha256"] = "0" * 64
    elif change == "cache":
        for path in args["archive_cache"].glob("*.tgz"):
            path.write_bytes(b"corrupt")
    elif change == "name":
        args["component_ref"] = "demo"
    elif change == "index":
        args["target_index"] = True
    result = api.review(**args)
    assert result["status"] == "unknown" and not result.get("path")


def test_commonjs_unsupported(tmp_path):
    result = api.review(**example(tmp_path, kind="commonjs"))
    assert result["status"] == "unsupported" and result["is_reachable"] is None


def test_other_reviewed_version(tmp_path):
    args = example(tmp_path, purl="pkg:npm/demo@1.0.1")
    assert api.review(**args)["status"] == "unknown"


def test_orphan_copy_is_not_installation_evidence(tmp_path):
    args = example(tmp_path)
    root = args["root"]
    for name in ("package.json", "package-lock.json"):
        data = json.loads((root / name).read_bytes())
        app = data if name == "package.json" else data["packages"][""]
        del app["dependencies"]["demo"]
        write(root / name, data)
    args["inventory_sha256"] = read_npm_inventory(root)["input_sha256"]
    assert api.review(**args)["reasons"] == ["unverified_installation"]
    args["component_ref"] = "auto"
    assert api.review(**args)["reasons"] == ["unverified_installation"]


def test_late_application_drift(tmp_path, monkeypatch):
    args = example(tmp_path)
    resolve = api.NodeResolver.resolve

    def change(*values, **opts):
        result = resolve(*values, **opts)
        write(args["root"] / args["source"], CALLER + "// drift")
        return result

    monkeypatch.setattr(api.NodeResolver, "resolve", change)
    assert api.review(**args)["reasons"] == ["source_mismatch"]


@pytest.mark.parametrize("source", ["src/server.ts", "./src/server.ts", "src//server.ts",
                                    "src/./server.ts", "src/../src/server.ts", r"src\server.ts", "SRC/server.ts"])
def test_nested_source_identity(tmp_path, source):
    args = example(tmp_path, TYPED)
    write(args["root"] / "src/server.ts", TYPED)
    args["source"] = source
    result = api.review(**args)
    if source != "src/server.ts":
        assert result["status"] == "unknown" and not result.get("path")
        return
    assert result["status"] == "path_found", result
    assert result["source_sha256"] == digest(TYPED)
    assert result["path"][0]["source"] == result["calls"][0]["source"] == source
    assert result["routes"][0]["source"] == result["import_site"]["source"] == source


NAMESPACE = CALLER.replace("{ parse as read }", "* as codec").replace("read(req)", "codec.parse(req)")
NS_TYPED = TYPED.replace("{ parse }", "* as codec").replace("parse(req)", "codec.parse(req)")


@pytest.mark.parametrize("caller", [NAMESPACE, NS_TYPED])
def test_namespace_export_exact_copy(tmp_path, caller):
    args = example(tmp_path, caller)
    result = api.review(**args)
    assert result["status"] == "path_found", result
    assert result["import_site"]["local"] == "codec"
    assert result["import_site"]["exported"] == "parse"
    call, = result["calls"]
    assert call["local"] == "codec.parse" and call["callee"] == "parse"
    assert call["start_byte"] == caller.encode().index(b"codec.parse(req)")
    assert call["component_ref"] == result["installation"]["component_ref"] == instance_ref(ROOT)
    assert result["runtime_proven"] is False and result["is_reachable"] is None
    args["component_ref"] = "auto"
    assert api.review(**args) == result
    args["component_ref"] = instance_ref(NESTED)
    assert api.review(**args)["status"] == "unknown"


@pytest.mark.parametrize("replacement", [
    "codec[key](req)", 'codec["parse"](req)', "codec?.parse(req)", "codec.parse?.(req)",
    "codec.parse.call(null, req)", "codec.other(req)", "other.parse(req)", "codec(req)",
    "const alias = codec; alias.parse(req)", "const { parse } = codec; parse(req)",
    "later(() => codec.parse(req))", "const codec = other; codec.parse(req)",
    "codec = other; codec.parse(req)", "codec.parse = other; codec.parse(req)",
    "{ let codec = other; codec.parse(req) }",
])
def test_namespace_requires_direct_member(tmp_path, replacement):
    args = example(tmp_path, NAMESPACE.replace("codec.parse(req)", replacement))
    result = api.review(**args)
    assert result["status"] == "unknown" and not result.get("path")


@pytest.mark.parametrize("caller", [
    NS_TYPED.replace("import *", "import type *"),
    NS_TYPED.replace("(req: Request)", "(codec: Request)"),
    NAMESPACE.replace("* as codec", "other, * as codec"),
    NAMESPACE + 'import * as second from "demo";',
    NAMESPACE + "const codec = other;",
])
def test_unverified_namespace(tmp_path, caller):
    assert api.review(**example(tmp_path, caller))["status"] == "unknown"


def through_helper(caller, local):
    return (caller.replace(local + "(req)", "prepare(req)")
            + f"function prepare(req) {{ {local}(req); }}\n")


@pytest.mark.parametrize("caller,local", [
    (CALLER, "read"), (TYPED, "parse"), (NAMESPACE, "codec.parse"), (NS_TYPED, "codec.parse"),
])
def test_review_via_local_helper(tmp_path, caller, local):
    text = "// café\n" + through_helper(caller, local)
    args = example(tmp_path, text)
    assert api.review(**args)["status"] == "unknown"
    result = api.review(**args, via="prepare")
    assert result["status"] == "path_found" and result["runtime_proven"] is False
    assert [step["name"] for step in result["path"]] == ["submit", "prepare", "parse"]
    handler, helper, export = result["path"]
    raw = text.encode()
    assert handler["start_byte"] == raw.index(b"async (req" if ": Request" in text else b"function submit")
    assert helper["start_byte"] == raw.index(b"function prepare")
    assert export["start_byte"] == 7 and export["component_ref"] == instance_ref(ROOT)
    first, second = result["calls"]
    assert (first["caller"], first["callee"], first["local"]) == ("submit", "prepare", "prepare")
    assert (second["caller"], second["callee"], second["local"]) == ("prepare", "parse", local)
    assert "component_ref" not in first and second["component_ref"] == instance_ref(ROOT)
    for edge in result["calls"]:
        offset = raw.index(edge["local"].encode() + b"(req)")
        assert edge["source"] == args["source"] and edge["start_byte"] == offset
        assert edge["line"] == 1 + raw[:offset].count(b"\n")
        assert edge["column"] == len(raw[:offset].split(b"\n")[-1])
    args["component_ref"] = "auto"
    assert api.review(**args, via="prepare") == result
    args["component_ref"] = instance_ref(NESTED)
    assert api.review(**args, via="prepare")["status"] == "unknown"


VIA = through_helper(CALLER, "read")


@pytest.mark.parametrize("text", [
    VIA.replace("prepare(req);", "read(req);"),
    VIA.replace("submit(req)", "submit(prepare)"),
    VIA.replace("function prepare(req)", "function prepare(read)"),
    VIA.replace("prepare(req);", "later(() => prepare(req));"),
    VIA.replace("read(req);", "later(() => read(req));"),
    VIA.replace("prepare(req);", "bridge(req);") + "function bridge(req) { prepare(req); }",
    VIA + "function prepare(req) { read(req); }",
    VIA + "prepare = other;",
    through_helper(NS_TYPED, "codec.parse").replace("function prepare(req)", "function prepare(codec)"),
])
def test_via_needs_two_direct_unshadowed_calls(tmp_path, text):
    result = api.review(**example(tmp_path, text), via="prepare")
    assert result["status"] == "unknown" and not result.get("calls") and not result.get("path")


def test_via_selection_and_shared_budget(tmp_path, monkeypatch):
    args = example(tmp_path, VIA)
    for name in ("submit", "absent", "", False, "lib.prepare"):
        assert api.review(**args, via=name)["status"] == "unknown"
    monkeypatch.setattr(api.paths, "MAX_CALLS", 1)
    result = api.review(**args, via="prepare")
    assert result["status"] == "unknown" and result["reasons"] == ["call_limit"]
    monkeypatch.setattr(api.paths, "MAX_CALLS", 2)
    assert api.review(**args, via="prepare")["status"] == "path_found"
