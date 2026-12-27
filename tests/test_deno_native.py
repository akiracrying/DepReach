"""Compare Deno's cached resolver, frozen module graph and DepReach on authored metadata."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess

import pytest

from scripts import ci, watch
from tests.test_ci import advisory, read, write
from tests.test_fleet import offline


_DENO = Path(os.environ.get("DEPREACH_DENO_BINARY", ""))
pytestmark = pytest.mark.skipif(not _DENO.is_absolute(), reason="requires explicitly provisioned Deno 2.9.10")
_REGISTRY = "https://registry.npmjs.org"
_CODEC = "codec@1.2.3"
_GATEWAY = "gateway@2.0.0"
_VIEWER = "viewer@1.0.0"
_SCOPED = "@scope/codec@1.2.3"
_CASES = {
    "direct": ([_CODEC], {_CODEC: {}}),
    "alias": ([_GATEWAY], {_GATEWAY: {"alias": "npm:" + _CODEC}, _CODEC: {}}),
    "scoped": ([_GATEWAY], {_GATEWAY: {"alias": "npm:" + _SCOPED}, _SCOPED: {}}),
    "scoped_root": (["@scope/main@1.0.0"], {"@scope/main@1.0.0": {"codec": "^1"}, _CODEC: {}}),
    "shared": ([_GATEWAY, _VIEWER], {_GATEWAY: {"codec": "*"}, _VIEWER: {"codec": "^1"}, _CODEC: {}}),
    "chain": ([_GATEWAY], {_GATEWAY: {"viewer": "1.0.0"}, _VIEWER: {"codec": "1.2.3"}, _CODEC: {}}),
    "conflicting": (["gateway@^2", _VIEWER], {
        _GATEWAY: {"codec": "1.2.3"}, _VIEWER: {"codec": "1.2.4"}, _CODEC: {}, "codec@1.2.4": {}}),
    "peer": ([_GATEWAY, _VIEWER], {
        _GATEWAY: {"codec": "1.2.3", "@scope/host": "1.0.0"}, _VIEWER: {"codec": "1.2.3", "@scope/host": "2.0.0"},
        _CODEC: {}, "@scope/host@1.0.0": {}, "@scope/host@2.0.0": {}}),
}


def _seed(cache, packages, peer):
    """Provide complete offline packuments and inert packages. No registry or tarball is fetched."""
    docs = {}
    for key, dependencies in packages.items():
        name, version = key.rsplit("@", 1)
        folder = cache / "npm" / "registry.npmjs.org" / name
        package = {"name": name, "version": version, "main": "index.js", "dependencies": dependencies}
        copies = [version]
        if peer and key == _CODEC:
            package["peerDependencies"] = {"@scope/host": "*"}
            copies.append(version + "_1")  # Preload the second copy without requiring Windows hard links.
        for copy in copies:
            write(folder / copy / "package.json", package)
            (folder / copy / "index.js").write_bytes(b'throw new Error("Package execution is forbidden");\n')
        doc = docs.setdefault(name, {"name": name, "dist-tags": {"latest": version}, "versions": {}, "time": {}})
        dist = {"tarball": f"{_REGISTRY}/{name}/-/{name.split('/')[-1]}-{version}.tgz",
                "integrity": "sha512-" + base64.b64encode(hashlib.sha512(key.encode()).digest()).decode()}
        doc["versions"][version] = dict(package, dist=dist)
        doc["time"][version] = "2024-01-01T00:00:00.000Z"
        write(folder / "registry.json", doc)


def _native(root, case):
    imports, packages = _CASES[case]
    env = {k: str(root) for k in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "TMPDIR")}
    env.update({k: os.environ[k] for k in ("SYSTEMROOT", "SYSTEMDRIVE") if k in os.environ})
    env.update(PATH=str(_DENO.parent), DENO_DIR=str(root / "cache"), DENO_NO_UPDATE_CHECK="1",
               NPM_CONFIG_REGISTRY=_REGISTRY, HTTP_PROXY="http://127.0.0.1:1", HTTPS_PROXY="http://127.0.0.1:1",
               NO_COLOR="1", CI="true", LANG="C.UTF-8")
    _seed(root / "cache", packages, case == "peer")
    (root / "entry.ts").write_bytes("".join(f'import "npm:{item}";\n' for item in imports).encode())

    def run(*args):
        process = subprocess.run([_DENO, *args], env=env, cwd=root, stdin=subprocess.DEVNULL,
                                 capture_output=True, timeout=60, check=True)
        assert b"Download" not in process.stderr
        return process.stdout

    assert run("--version").startswith(b"deno 2.9.10 ")
    options = ["--no-config", "--node-modules-dir=none", "--lock=deno.lock", "entry.ts"]
    run("check", "--cached-only", *options)
    lock = (root / "deno.lock").read_bytes()
    graph = json.loads(run("info", "--json", "--frozen-lockfile", *options))
    assert lock == (root / "deno.lock").read_bytes() and json.loads(lock)["version"] == "5"
    assert all("error" not in module for module in graph["modules"])
    entry, = [module for module in graph["modules"] if module["specifier"] in graph["roots"]]
    roots = {item["npmPackage"] for item in entry["dependencies"]}
    nodes = graph["npmPackages"]
    assert roots and set(nodes) == set(json.loads(lock)["npm"])
    assert all(row["registryUrl"] == _REGISTRY + "/" for row in nodes.values())
    return lock, roots, nodes


@pytest.fixture(scope="module", params=list(_CASES))
def selected(request, tmp_path_factory):
    return request.param, _native(tmp_path_factory.mktemp("deno"), request.param)


@pytest.fixture(scope="module")
def alias(tmp_path_factory):
    return _native(tmp_path_factory.mktemp("deno-alias"), "alias")[0]


def _prepare(root, lock, name="codec"):
    inventory = root / "inventory"
    inventory.mkdir()
    (inventory / "deno.lock").write_bytes(lock)
    data = json.loads(lock)
    receipt = write(root / "approval.json", {
        "schema": 1, "lock_sha256": hashlib.sha256(lock).hexdigest(), "registry": _REGISTRY,
        "packages": [{"id": key, "integrity": row["integrity"]} for key, row in data["npm"].items()],
        "roots": list(data["specifiers"]),
    })
    db = write(root / "osv.json", [advisory("npm", name, "1.2.4")])
    return [str(inventory), "--offline", "--advisories", str(db), "--deno-build", str(receipt),
            "--fail-on", "any", "-o", str(root / "out")]


def test_frozen_graph_matches_selected_instances(selected, tmp_path, offline):
    case, (lock, roots, nodes) = selected
    name = "@scope/codec" if case == "scoped" else "codec"
    argv = _prepare(tmp_path, lock, name)
    assert ci.main(argv) == 1
    out = Path(argv[-1])
    saved, boms = watch._load(out)[:2]
    project, = saved["summary"]["projects"]
    assert project["provider"] == "deno" and project["completeness"] == "partial"
    bom = boms["deno.lock"]
    ids = {hashlib.sha256(key.encode()).hexdigest(): key for key in nodes}
    actual = {}
    for component in bom["components"]:
        props = {p["name"]: p["value"] for p in component["properties"]}
        key = ids[props["depreach:deno_id"]]
        actual[component["bom-ref"]] = key
        expected = nodes[key]
        full_name = "/".join(filter(None, (component.get("group"), component["name"])))
        assert (full_name, component["version"]) == (expected["name"], expected["version"])
    assert len(actual) == len(nodes) and set(actual.values()) == set(nodes)
    edges = {row["ref"]: {actual[ref] for ref in row["dependsOn"]} for row in bom["dependencies"]}
    assert edges[bom["metadata"]["component"]["bom-ref"]] == roots
    for ref, key in actual.items():
        assert edges.get(ref, set()) == set(nodes[key]["dependencies"])
    row, = read(out / "findings.json")
    assert row["installed_version"] == "1.2.3" and row["reachability"]["status"] == "unsupported"
    affected = {key for key, data in nodes.items() if data["name"] == name and data["version"] == "1.2.3"}
    assert {actual[ref] for ref in row["component_refs"]} == affected
    assert len(row["dependency_paths"]) == len(affected) == (2 if case == "peer" else 1)
    for path in row["dependency_paths"]:
        assert path["status"] == "resolved" and path["deno"]["peer"] is (case == "peer")
        steps = path["steps"]
        assert actual[steps[0]["to"]] in roots and steps[-1]["to"] == path["component_ref"]
        for parent, child in zip(steps, steps[1:]):
            assert actual[child["to"]] in nodes[actual[parent["to"]]]["dependencies"]
        if case in ("alias", "scoped"):
            assert steps[-1]["deno_aliases"] == ["alias"]
        if case == "shared":
            parents = [steps[-1]["from"], *steps[-1]["alternate_parents"]]
            assert {actual[ref] for ref in parents} == roots
        if case == "conflicting":
            assert actual[steps[0]["to"]] == _GATEWAY


@pytest.mark.parametrize("change", ["raw", "rootless", "excluded", "stale", "registry", "integrity", "root", "tarball"])
def test_frozen_lock_alone_cannot_authorize_public_paths(alias, tmp_path, change, monkeypatch, offline):
    argv = _prepare(tmp_path, alias)
    out, receipt = Path(argv[-1]), Path(argv[5])
    approval = read(receipt)
    if change == "raw":
        del argv[4:6]
    elif change == "rootless":
        approval["roots"] = []
    elif change == "excluded":
        approval["packages"] = [p for p in approval["packages"] if p["id"] == _GATEWAY]
    elif change == "stale":
        approval["lock_sha256"] = "0" * 64
    elif change == "registry":
        approval["registry"] = "https://private.invalid"
    elif change == "integrity":
        approval["packages"][0]["integrity"] = approval["packages"][1]["integrity"]
    elif change == "root":
        approval["roots"].append("npm:codec@1.2.3")
    else:
        lock = json.loads(alias)
        lock["npm"][_CODEC]["tarball"] = "https://private.invalid/codec.tgz"
        file = write(Path(argv[0]) / "deno.lock", lock)
        approval["lock_sha256"] = hashlib.sha256(file.read_bytes()).hexdigest()
    write(receipt, approval)
    if change == "rootless":
        assert ci.main(argv) == 1
        row, = read(out / "findings.json")
        path, = row["dependency_paths"]
        assert path["status"] == "unknown" and not path["steps"]
    elif change in ("raw", "excluded"):
        assert ci.main(argv) == (3 if change == "raw" else 0)
        project, = read(out / "summary.json")["projects"]
        assert project["packages"] == ([] if change == "raw" else ["pkg:npm/gateway@2.0.0"])
        assert not read(out / "findings.json")
    else:
        monkeypatch.setattr(ci, "Advisories", lambda *a, **k: pytest.fail("unexpected provider"))
        assert ci.main(argv) == 4
        report = read(out / "summary.json")
        assert report["errors"][0]["stage"] == "deno_build" and not report["projects"]
