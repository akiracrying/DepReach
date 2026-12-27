"""Compare static witnesses to Deno's cached npm identities, without executing any JavaScript."""
import base64
import gzip
from hashlib import sha256, sha512
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import tarfile

from packageurl import PackageURL
import pytest

from scripts import ci, deno_build
from tests.deno_calls_example import digest, read, target, write
from tests.test_deno_native import _CASES, _DENO, _GATEWAY, _REGISTRY, _prepare, _seed
from tests.test_fleet import offline


pytestmark = pytest.mark.skipif(not _DENO.is_absolute(), reason="requires explicitly provisioned Deno 2.9.10")
_VARIANTS = {"unused": "alias", "dynamic": "alias", "other": "alias", "fixed": "conflicting",
             "peer_gap": "peer", "shared_right": "shared"}
_RANGES = {"2.x": "2", "2.X": "2", "2.*": "2", "^2.0": "2", "^2.0.0": "2", "2.0.x": "2.0"}
_EXPECTED = {"unused": "no_path_found", "dynamic": "unknown", "other": "unsupported",
             "fixed": "no_path_found", "peer_gap": "unknown"}


def _integrity(folder):
    """Use a real SHA-512 of an in-memory npm tarball of these two synthetic files."""
    buffer = BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name in ("package.json", "index.js"):
            raw = (folder / name).read_bytes()
            info = tarfile.TarInfo("package/" + name)
            info.size = len(raw)
            archive.addfile(info, BytesIO(raw))
    raw = gzip.compress(buffer.getvalue(), mtime=0)
    return "sha512-" + base64.b64encode(sha512(raw).digest()).decode()


def _modules(cache, packages, peer):
    _seed(cache, packages, peer)
    integrity = {}
    for manifest in cache.rglob("package.json"):
        package = read(manifest)
        package["type"] = "module"
        write(manifest, package)
        source = "export function decode() { return 7; }\n"
        if package["dependencies"]:
            spec, = [name for name in package["dependencies"] if name != "@scope/host"]
            symbol = "send" if spec == "viewer" else "decode"
            source = (f'import {{ {symbol} as invoke }} from "{spec}";\n'
                      'export function send() { return invoke(); }\n')
        (manifest.parent / "index.js").write_bytes(source.encode())
        registry = manifest.parent.parent / "registry.json"
        doc = read(registry)
        key = package["name"], package["version"]
        value = _integrity(manifest.parent)
        assert integrity.setdefault(key, value) == value
        version = doc["versions"][package["version"]]
        version["type"] = "module"
        version["dist"]["integrity"] = value
        write(registry, doc)
    return integrity


def _entry(root, mode, imports):
    symbol = "decode" if mode == "direct" else "send"
    code = "".join(f'import {{ {symbol} as call{i} }} from "npm:{item}";\n' for i, item in enumerate(imports))
    if mode == "dynamic":
        code = f'await import("npm:{imports[0]}");\n'
    elif mode != "unused":
        code += "call1();\n" if mode in ("fixed", "peer_gap", "shared_right") else "call0();\n"
    entry = root / ("main.js" if mode in ("unused", "shared_right") else "main.ts")
    entry.write_bytes(code.encode())
    return entry


def _requests(mode):
    case = "conflicting" if mode in _RANGES else _VARIANTS.get(mode, mode)
    imports, packages = _CASES[case]
    if mode == "fixed":
        imports = [_GATEWAY, *imports[1:]]
    elif mode in _RANGES:
        imports = ["gateway@" + mode, *imports[1:]]
    return imports, packages


def _native(root, mode):
    imports, packages = _requests(mode)
    cache = root / "cache"
    integrity = _modules(cache, packages, mode in ("peer", "peer_gap"))
    entry = _entry(root, mode, imports)
    env = {k: str(root) for k in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "TMPDIR")}
    env.update({k: os.environ[k] for k in ("SYSTEMROOT", "SYSTEMDRIVE") if k in os.environ})
    env.update(PATH=str(_DENO.parent), DENO_DIR=str(cache), DENO_NO_UPDATE_CHECK="1",
               NPM_CONFIG_REGISTRY=_REGISTRY, HTTP_PROXY="http://127.0.0.1:1", HTTPS_PROXY="http://127.0.0.1:1",
               NO_COLOR="1", CI="true", LANG="C.UTF-8")

    def run(*args):
        process = subprocess.run([_DENO, *args], env=env, cwd=root, stdin=subprocess.DEVNULL,
                                 capture_output=True, timeout=60)
        assert process.returncode == 0 and b"Download" not in process.stderr, process.stderr
        return process.stdout

    assert run("--version").startswith(b"deno 2.9.10 ")
    options = ["--no-config", "--node-modules-dir=none", "--lock=deno.lock", entry.name]
    run("check", "--cached-only", *options)
    lock = (root / "deno.lock").read_bytes()
    graph = json.loads(run("info", "--json", "--frozen-lockfile", *options))
    assert lock == (root / "deno.lock").read_bytes() and json.loads(lock)["version"] == "5"
    assert all("error" not in module for module in graph["modules"])
    main, = [module for module in graph["modules"] if module["specifier"] in graph["roots"]]
    assert all(dep.get("isDynamic", False) is (mode == "dynamic") for dep in main["dependencies"])
    roots = {dep["specifier"]: dep["npmPackage"] for dep in main["dependencies"]}
    assert set(roots) == {"npm:" + item for item in imports}
    if mode == "conflicting" or mode in _RANGES:
        # The module graph retains the source request. The lock folds these
        # spellings to the major or minor key, even with multiple versions.
        specifiers = json.loads(lock)["specifiers"]
        assert "npm:" + imports[0] not in specifiers
        assert specifiers["npm:gateway@" + _RANGES.get(mode, "2")] == "2.0.0"
        assert roots["npm:" + imports[0]] == _GATEWAY
    nodes = graph["npmPackages"]
    npm = json.loads(lock)["npm"]
    assert set(nodes) == set(npm)
    modules = []
    for key, node in nodes.items():
        folder = Path(node["localPath"])
        assert folder.resolve().is_relative_to(cache.resolve())
        assert node["registryUrl"] == _REGISTRY + "/"
        assert npm[key]["integrity"] == integrity[node["name"], node["version"]] == _integrity(folder)
        modules.append({"id": key, "file": "index.js", "source": (folder / "index.js").read_bytes().decode()})
    bundle = {"schema": 1, "deno_version": "2.9.10", "packages": modules,
              "entry": {"file": entry.name, "source": entry.read_bytes().decode()}}
    return lock, roots, nodes, bundle


def _scan(root, snapshot, mode):
    lock, roots, nodes, bundle = snapshot
    name = "@scope/codec" if mode == "scoped" else "codec"
    argv = _prepare(root, lock, name)
    approval = Path(argv[argv.index("--deno-build") + 1])
    sources = write(root / "sources.json", bundle)
    # Review only the instance belonging to gateway in the two-peer graph.
    candidates = [key for key, node in nodes.items() if node["name"] == name and node["version"] == "1.2.3"]
    if mode in ("peer", "peer_gap"):
        assert len(candidates) == 2
        candidates = [key for key in candidates if key in nodes[_GATEWAY]["dependencies"]]
    chosen, = candidates
    module, = [row for row in bundle["packages"] if row["id"] == chosen]
    namespace, _, short = name.rpartition("/")
    purl = PackageURL(type="npm", namespace=namespace or None, name=short, version="1.2.3").to_string()
    review = write(root / "review.json", {
        "schema": 1, "deno_build_sha256": digest(approval), "sources_sha256": digest(sources),
        "targets": [target(module, "TEST-OTHER" if mode == "other" else "TEST-1", purl=purl)]})
    start = argv.index("-o")
    argv[start:start] = ["--deno-sources", str(sources), "--deno-reviewed-targets", str(review)]
    selected = deno_build.Selection(Path(argv[0]) / "deno.lock", approval, Path(argv[-1]))
    identities = {sha256(key.encode()).hexdigest(): key for key in nodes}
    actual = {item["bom-ref"]: identities[deno_build.details(item)["deno_id"]] for item in selected.bom["components"]}
    assert len(actual) == len(nodes) and set(actual.values()) == set(nodes)
    assert {actual[ref] for ref in selected.bindings[None].values()} == set(roots.values())
    for specifier, key in roots.items():
        assert actual[selected.bindings[None][specifier]] == key
    for parent, key in actual.items():
        children = {label: actual[ref] for label, ref in selected.bindings[parent].items()}
        assert set(children.values()) == set(nodes[key]["dependencies"])
        if key == _GATEWAY and mode in ("alias", "scoped", "dynamic", "unused", "other"):
            assert children == {"alias": chosen}
    return argv, actual, chosen


@pytest.fixture(scope="module", params=[*_CASES, *_VARIANTS, *_RANGES])
def resolved(request, tmp_path_factory):
    return request.param, _native(tmp_path_factory.mktemp("deno-esm"), request.param)


def test_native_selection_and_reviewed_calls(resolved, tmp_path, offline):
    mode, snapshot = resolved
    argv, actual, chosen = _scan(tmp_path, snapshot, mode)
    assert ci.main(argv) == 1
    row, = read(Path(argv[-1]) / "findings.json")
    proof = row["deno_call_evidence"]
    status = _EXPECTED.get(mode, "reachable")
    assert proof["status"] == status and proof["runtime_proven"] is False
    assert proof["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert row["reachability"]["status"] == "unsupported"
    if mode in ("peer", "peer_gap"):
        assert len(row["component_refs"]) == 2 and "unreviewed_instances" in proof["reasons"]
    if mode == "dynamic":
        assert "dynamic_import" in proof["reasons"]
    if status != "reachable":
        assert not proof["witnesses"]
        return
    witness, = proof["witnesses"]
    _, roots, nodes, bundle = snapshot
    imports, _ = _requests(mode)
    first = roots["npm:" + imports[1 if mode == "shared_right" else 0]]
    steps = witness["steps"]
    assert actual[witness["component_ref"]] == chosen
    assert steps[0]["name"] == "@init" and steps[0]["component_ref"] is None
    assert steps[0]["source_sha256"] == sha256(bundle["entry"]["source"].encode()).hexdigest()
    assert steps[0]["call_line"] == len(roots) + 1
    assert len(steps) == (2 if mode == "direct" else 4 if mode == "chain" else 3)
    path = [actual[step["component_ref"]] for step in steps[1:]]
    assert path[0] == first and path[-1] == chosen
    for parent, child in zip(path, path[1:]):
        assert child in nodes[parent]["dependencies"]
    sources = {row["id"]: row["source"] for row in bundle["packages"]}
    for step, key in zip(steps[1:], path, strict=True):
        assert step["deno_id"] == sha256(key.encode()).hexdigest()
        assert step["file"] == "index.js" and step["source_sha256"] == sha256(sources[key].encode()).hexdigest()
        assert step["name"] == ("decode" if key == chosen else "send")
        assert step["line"] == (1 if key == chosen else 2)
        assert step["call_line"] == (None if key == chosen else 2)


@pytest.fixture(scope="module")
def alias(tmp_path_factory):
    return _native(tmp_path_factory.mktemp("deno-alias"), "alias")


@pytest.mark.parametrize("change", ["entry", "parent", "owner", "file", "line", "name", "source",
                                    "ref", "receipt", "lock"])
def test_native_resolution_cannot_override_a_mismatched_review(alias, tmp_path, change, monkeypatch, offline):
    argv, _, chosen = _scan(tmp_path, alias, "alias")
    approval, sources, review = (Path(argv[argv.index(flag) + 1])
                                 for flag in ("--deno-build", "--deno-sources", "--deno-reviewed-targets"))
    checked, capture = read(review), read(sources)
    target_row, = checked["targets"]
    if change == "entry":
        capture["entry"]["source"] += "\n"
    elif change == "parent":
        parent, = [item for item in capture["packages"] if item["id"] == _GATEWAY]
        parent["source"] = parent["source"].replace("alias", "codec")
    elif change == "source":
        item, = [item for item in capture["packages"] if item["id"] == chosen]
        item["source"] += "\n"
        checked["sources_sha256"] = digest(write(sources, capture))
    elif change == "receipt":
        approval.write_bytes(approval.read_bytes() + b"\n")
    elif change == "lock":
        lock = Path(argv[0]) / "deno.lock"
        lock.write_bytes(lock.read_bytes() + b"\n")
    elif change == "owner":
        target_row["purl"] = "pkg:npm/gateway@2.0.0"
    elif change == "ref":
        target_row["id"] = _GATEWAY
    else:
        target_row[change] = {"name": "run", "file": "other.js", "line": 2}[change]
    write(sources, capture)
    write(review, checked)
    monkeypatch.setattr(ci, "Advisories", lambda *a, **k: pytest.fail("unexpected provider"))
    assert ci.main(argv) == 4
    saved = read(Path(argv[-1]) / "summary.json")
    assert not saved["projects"] and saved["errors"][0]["stage"] == (
        "deno_build" if change == "lock" else "deno_calls")
