"""Use Julia and Pkg only on authored offline data. Never load project code."""
from itertools import product
import os
from pathlib import Path
import subprocess

import pytest
from packageurl import PackageURL

from scripts import osv, polyglot
from scripts.julia_version import key


_JULIA = Path(os.environ.get("DEPREACH_JULIA_BINARY", ""))
pytestmark = pytest.mark.skipif(not _JULIA.is_absolute(), reason="requires explicitly provisioned Julia")
_VERSIONS = (
    "0.0.0", "0.0.0-0", "0.0.1", "0.2.0", "0.10.0", "1.0.0-a", "1.0.0-A", "1.0.0-1",
    "1.0.0-18446744073709551615", "1.0.0-rc.2", "1.0.0-rc.10", "1.0.0-rc.a", "1.0.0-rc.2+1",
    "1.0.0-rc.2+0", "1.0.0", "1.0.0+0", "1.0.0+1", "1.0.0+2", "1.0.0+10", "1.0.0+2.10",
    "1.0.0+18446744073709551615", "1.0.0+abc-2", "1.0.0+abc.2", "1.0.1-rc1", "1.1.0",
    "2.0.0", "10.0.0", "4294967295.4294967295.4294967295",
)
_PROJECT = """
[deps]
Gateway = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
Optional = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

[weakdeps]
Optional = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
"""
_MANIFEST = """
julia_version = "1.13.5"
manifest_format = "2.1"

[registries.General]
uuid = "23338594-aafe-5451-b93e-139f81909106"
url = "https://github.com/JuliaRegistries/General.git"

[[deps.Gateway]]
uuid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
version = "2.0.0"
registries = "General"
git-tree-sha1 = "1111111111111111111111111111111111111111"
deps = { Codec_jll = "cccccccc-cccc-4ccc-8ccc-cccccccccccc" }
weakdeps = ["Optional"]

[deps.Gateway.extensions]
GatewayExt = "Optional"

[[deps.Optional]]
uuid = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
version = "1.0.0"
registries = ["General"]
git-tree-sha1 = "2222222222222222222222222222222222222222"

[[deps.Codec_jll]]
uuid = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
version = "1.0.0+1"
path = "unselected"

[[deps.Codec_jll]]
uuid = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
version = "1.0.0+1"
registries = "General"
git-tree-sha1 = "3333333333333333333333333333333333333333"
"""
_AMBIGUOUS = _MANIFEST.replace('deps = { Codec_jll = "cccccccc-cccc-4ccc-8ccc-cccccccccccc" }',
                               'deps = ["Codec_jll"]')
_PROGRAM = """
using Pkg
project = Pkg.Types.read_project("Project.toml")
manifest = Pkg.Types.read_manifest("Manifest.toml")
try
    Pkg.Types.read_manifest("Ambiguous.toml")
    error("Expected Pkg to reject duplicate names without a UUID")
catch err
    occursin("ambiguous", sprint(showerror, err)) || rethrow()
end
println(join(sort!(string.(collect(values(project.deps)))), ","))
gateway = manifest.deps[project.deps["Gateway"]]
println(join(sort!(string.(collect(values(gateway.deps)))), ","))
codec = manifest.deps[gateway.deps["Codec_jll"]]
println(codec.version)
versions = VersionNumber.(ARGS)
for a in versions
    println(join([cmp(a, b) for b in versions], " "))
end
"""


@pytest.fixture(scope="module")
def native(tmp_path_factory):
    root = tmp_path_factory.mktemp("julia-offline")
    (root / "Project.toml").write_bytes(_PROJECT.encode("ascii"))
    (root / "Manifest.toml").write_bytes(_MANIFEST.encode("ascii"))
    (root / "Ambiguous.toml").write_bytes(_AMBIGUOUS.encode("ascii"))
    script = root / "authored.jl"
    script.write_bytes(_PROGRAM.encode("ascii"))
    env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR") if k in os.environ}
    env.update(HOME=str(root), USERPROFILE=str(root), TEMP=str(root), TMP=str(root), TMPDIR=str(root),
               JULIA_DEPOT_PATH=str(root / "depot"), JULIA_LOAD_PATH="@stdlib", JULIA_PKG_OFFLINE="true",
               JULIA_PKG_SERVER="", JULIA_PKG_PRECOMPILE_AUTO="0", JULIA_NUM_THREADS="1")
    result = subprocess.run(
        [_JULIA, "--startup-file=no", "--history-file=no", "--compiled-modules=existing", "--compile=min",
         script, *_VERSIONS], cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        text=True, encoding="utf-8", timeout=90, check=True,
    )
    roots, children, version, *rows = result.stdout.splitlines()
    return roots.split(","), children.split(","), version, [int(x) for line in rows for x in line.split()]


def test_native_version_number_order(native):
    *_, relations = native
    assert len(relations) == len(_VERSIONS) ** 2
    for relation, (left, right) in zip(relations, product(_VERSIONS, repeat=2), strict=True):
        a, b = key(left), key(right)
        assert (a > b) - (a < b) == relation, (left, right)


def test_native_ecosystem_event_boundaries(native):
    *_, relations = native
    for relation, (left, right) in zip(relations, product(_VERSIONS, repeat=2), strict=True):
        for operation, hit in (("fixed", relation < 0), ("last_affected", relation <= 0)):
            interval = {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {operation: right}]}
            fixes = [right] if operation == "fixed" and hit else []
            assert osv._range(interval, "Julia", left) == (hit, fixes), (left, operation, right)


def test_native_pkg_resolves_uuid_and_excludes_weak_dependencies(native):
    from scripts.julia_manifest import read_julia

    roots, children, version, _ = native
    doc = polyglot.tomllib.loads(_MANIFEST)
    project = polyglot.tomllib.loads(_PROJECT)
    packages = [{"name": name, "version": row["version"], "uuid": row["uuid"],
                 "git_tree_sha1": row["git-tree-sha1"]}
                for name, entries in doc["deps"].items() for row in entries if "path" not in row]
    inv = polyglot._Inventory("julia", include_dev=True)
    counts = read_julia(inv, doc, project=project, packages=packages)
    assert counts["approved"] == 3 and counts["other"] == 1
    assert counts["roots"] == counts["edges"] == 1
    pins = {row["bom-ref"]: PackageURL.from_string(row["purl"]) for row in inv.components}
    gateway, = inv.edges[polyglot._ROOT]
    codec, = inv.edges[gateway]
    assert roots == [pins[gateway].qualifiers["uuid"]] == [project["deps"]["Gateway"]]
    assert children == [pins[codec].qualifiers["uuid"]] == [doc["deps"]["Codec_jll"][1]["uuid"]]
    assert pins[codec].version == version == "1.0.0+1"

    # Pkg rejects the ambiguous graph. Keep only the independently verified pins and root.
    partial = polyglot._Inventory("julia", include_dev=True)
    counts = read_julia(partial, polyglot.tomllib.loads(_AMBIGUOUS), project=project, packages=packages)
    assert counts["edges"] == 0 and counts["missing_edges"] == 1
    assert partial.edges == {polyglot._ROOT: {gateway}}
