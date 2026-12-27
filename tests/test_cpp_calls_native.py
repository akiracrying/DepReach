"""Cross-check approved C and C++ objects against Clang assembly. Never link or run a target."""
from hashlib import sha256
import os
from pathlib import Path
import subprocess

import pytest

from scripts import ci
from tests import test_ci_conan_build as conan, test_ci_vcpkg_build as vcpkg
from tests.test_ci import read, write
from tests.test_fleet import offline


_CLANG = Path(os.environ.get("DEPREACH_CPP_CLANG_BINARY", ""))
pytestmark = [
    pytest.mark.skipif(not _CLANG.is_absolute(), reason="requires an explicitly provisioned Clang binary"),
    pytest.mark.parametrize("provider", ["conan", "vcpkg"]),
]
_TRIPLE = "x86_64-unknown-linux-gnu"


def _compile(root, name, ext, source, triple=_TRIPLE):
    source_file, ir, obj = name + "." + ext, name + ".ll", name + ".o"
    (root / source_file).write_text(source, encoding="ascii")
    env = {k: str(root) for k in ("TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE")}
    env.update(PATH=str(root / "no-tools"), ZIG_GLOBAL_CACHE_DIR=str(root / "global"),
               ZIG_LOCAL_CACHE_DIR=str(root / "local"))
    if os.name == "nt":
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    args = [_CLANG, *(["clang"] if _CLANG.stem.lower() == "zig" else []),
            "-target", triple, "-O0", "-g0", "-ffreestanding", "-fno-stack-protector", "-fno-pic",
            "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-exceptions", "-nostdinc"]

    def clang(*flags):
        return subprocess.check_output([*args, *flags], cwd=root, env=env, stdin=subprocess.DEVNULL, timeout=45)

    clang("-S", "-emit-llvm", source_file, "-o", ir)
    clang("-c", ir, "-o", obj)
    assembly = clang("-S", ir, "-o", "-").decode("ascii")
    calls = []
    for line in assembly.splitlines():
        words = line.split("#", 1)[0].split()
        if words and words[0] in ("callq", "call"):
            calls.append("*" if words[1].startswith("*") else words[1].removesuffix("@PLT"))
    return (root / ir).read_bytes(), (root / obj).read_bytes(), calls


@pytest.fixture(scope="module")
def compiled(tmp_path_factory):
    root = tmp_path_factory.mktemp("authored-clang")
    pairs = {}
    for ext in ("c", "cpp"):
        c_link = 'extern "C" ' if ext == "cpp" else ""
        (root / "codec.h").write_text("int codec(int);" + (" int codec(double);" if c_link else "") + "\n",
                                     encoding="ascii")
        include = '#include "codec.h"\n'
        pairs[ext, "app"] = _compile(root, ext + "_app", ext, (
            c_link + "int gateway(int);\n" + c_link + "int start(void) { return gateway(7); }\n"))
        pairs[ext, "codec"] = _compile(root, ext + "_codec", ext, (
            include + "int codec(int n) { return n; }\n" + ("int codec(double d) { return 2; }\n" if c_link else "")))
        bodies = {
            "direct": "return codec(n);",
            "helper": "return helper(n);",
            "header": "return n;",
            "callback": "int (*cb)(int) = codec; return cb(n);",
            "branch": "if (n) return codec(n); return n;",
        }
        if c_link:
            bodies["overload"] = "return codec(1.0);"
        for mode, body in bodies.items():
            helper = "static int helper(int n) { return codec(n); }\n" if mode == "helper" else ""
            pairs[ext, mode] = _compile(root, ext + "_" + mode, ext, (
                include + helper + c_link + "int gateway(int n) { " + body + " }\n"))
    pairs["c", "other"] = _compile(root, "other", "c", "int codec(int n) { return n; }\n", "i386-unknown-linux-gnu")
    pairs["c", "collision"] = _compile(root, "collision", "c", (
        "int codec;\nint gateway(int);\nint start(void) { return gateway(7); }\n"))
    return pairs


def _sha(path):
    return sha256(path.read_bytes()).hexdigest()


def _inventory(root, provider):
    if provider == "conan":
        args = conan._prepare(root)
        graph, approval = Path(args[5]), Path(args[7])
        export = read(graph)
        for key in ("1", "2"):
            export["graph"]["nodes"][key]["settings"]["arch"] = "x86_64"
        write(graph, export)
        write(approval, dict(read(approval), graph_sha256=_sha(graph)))
        return [*args[:-2], "--fail-on", "any", *args[-2:]], {"gateway": "conan:1", "codec": "conan:2"}
    args = vcpkg._prepare(root)
    abi = "a" * 64
    vcpkg._replace_status(args, "Version: 1.0.0\n", "Version: 1.0.0\nAbi: " + abi + "\n")
    approval = Path(args[7])
    receipt = read(approval)
    receipt["public_ports"][0]["abi"] = abi
    write(approval, receipt)
    components = vcpkg._selection(args).bom["components"]
    return args, {c["name"]: c["bom-ref"] for c in components if c["purl"] in (vcpkg._CODEC, vcpkg._GATEWAY)}


def _prepare(root, compiled, provider, ext, mode, target, *, reviewed=True):
    args, refs = _inventory(root, provider)
    folder = root / "objects"
    folder.mkdir()
    objects = []
    for name in ("app", "gateway", "codec"):
        ir, binary, _ = compiled[ext, mode if name == "gateway" else name]
        (folder / (name + ".ll")).write_bytes(ir)
        (folder / (name + ".o")).write_bytes(binary)
        objects.append({"name": name, "component_ref": refs.get(name),
                        "ir_sha256": sha256(ir).hexdigest(), "object_sha256": sha256(binary).hexdigest()})
    advisory = "TEST-ConanCenter" if provider == "conan" else "TEST-vcpkg"
    purl = "pkg:conan/codec@1.2.3" if provider == "conan" else vcpkg._CODEC
    review = write(root / "review.json", {
        "schema": 1, "provider": provider, "build_sha256": _sha(Path(args[7])), "objects": objects,
        "entry": {"object": "app", "symbol": "start"},
        "targets": [{"advisory": advisory if reviewed else "TEST-Other", "purl": purl,
                     "object": "codec", "symbol": target}],
    })
    return [*args[:-2], "--cpp-objects", str(folder), "--cpp-reviewed-targets", str(review), *args[-2:]]


def _scan(root, args, expected):
    out = Path(args[-1])
    code = ci.main(args)
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == 1, summary["errors"]
    project, = summary["projects"]
    assert project["cpp_calls"]["review_sha256"] == _sha(root / "review.json")
    row, = read(out / "findings.json")
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    proof = row["cpp_call_evidence"]
    assert proof["status"] == expected
    assert proof["is_reachable"] is {"reachable": True, "no_path_found": False}.get(expected)
    assert proof["calls_evaluated"] is (expected != "unsupported") and proof["runtime_proven"] is False
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["cpp_call_evidence"] == proof
    return row, proof


@pytest.mark.parametrize("ext,mode,target", [
    ("c", "direct", "codec"), ("c", "helper", "codec"),
    ("cpp", "direct", "_Z5codeci"), ("cpp", "helper", "_Z5codeci"), ("cpp", "overload", "_Z5codecd"),
])
def test_reviewed_symbol_path_matches_clang_assembly(tmp_path, compiled, provider, ext, mode, target, offline):
    args = _prepare(tmp_path, compiled, provider, ext, mode, target)
    row, proof = _scan(tmp_path, args, "reachable")
    route, = [path for path in row["dependency_paths"] if len(path["steps"]) == 2]
    witness, = proof["witnesses"]
    assert witness["advisory"] == row["cve"] and witness["component_ref"] == route["component_ref"]
    calls = compiled[ext, "app"][2] + compiled[ext, mode][2]
    helper = "_ZL6helperi" if ext == "cpp" else "helper"
    assert calls == ["gateway", *([helper] if mode == "helper" else []), target]
    steps = witness["steps"]
    assert [s["symbol"] for s in steps] == ["start", *calls]
    assert [s["object"] for s in steps] == ["app", *(["gateway"] * (len(calls) - 1)), "codec"]
    gateway, codec = (edge["to"] for edge in route["steps"])
    refs = {"app": None, "gateway": gateway, "codec": codec}
    for index, step in enumerate(steps):
        name = step["object"]
        ir, binary, _ = compiled[ext, mode if name == "gateway" else name]
        assert step["component_ref"] == refs[name] and step["local"] is (step["symbol"] == helper)
        assert step["object_sha256"] == sha256(binary).hexdigest() and step["ir_sha256"] == sha256(ir).hexdigest()
        assert 0 < step["offset"] < step["offset"] + step["size"] <= len(binary)
        lines = ir.decode("ascii").splitlines()
        definition = lines[step["line"] - 1]
        assert definition.startswith("define ") and "@" + step["symbol"] + "(" in definition
        if index < len(calls):
            call = lines[step["call_line"] - 1]
            assert " call " in call and "@" + calls[index] + "(" in call
        else:
            assert step["call_line"] is None


@pytest.mark.parametrize("ext,mode,reason", [
    ("c", "header", None), ("cpp", "header", None), ("cpp", "overload", None),
    ("c", "callback", "cpp_indirect_call"), ("cpp", "callback", "cpp_indirect_call"),
    ("c", "branch", "cpp_control_flow"), ("cpp", "branch", "cpp_control_flow"),
    ("c", "direct", "no_reviewed_cpp_target"),
])
def test_declarations_other_overloads_and_uncertainty(tmp_path, compiled, provider, ext, mode, reason, offline):
    target = "codec" if ext == "c" else "_Z5codeci"
    # Even though the branch emits a direct call, a straight-line profile cannot conclude it is taken.
    assert compiled[ext, mode][2] == {
        "header": [], "overload": ["_Z5codecd"], "callback": ["*"], "branch": [target], "direct": [target],
    }[mode]
    args = _prepare(tmp_path, compiled, provider, ext, mode, target, reviewed=mode != "direct")
    expected = "unsupported" if mode == "direct" else "unknown" if reason else "no_path_found"
    _, proof = _scan(tmp_path, args, expected)
    assert not proof["witnesses"] and proof["reasons"] == ([reason] if reason else [])


@pytest.mark.parametrize("reverse", [True, False])
def test_global_data_cannot_duplicate_a_function(tmp_path, compiled, provider, reverse, offline):
    pairs = dict(compiled)
    pairs["c", "app"] = pairs["c", "collision"]
    args = _prepare(tmp_path, pairs, provider, "c", "direct", "codec")
    if reverse:
        path = tmp_path / "review.json"
        doc = read(path)
        doc["objects"].reverse()
        write(path, doc)
    assert ci.main(args) == 4


@pytest.mark.parametrize("damage", ["ir", "object", "address_only", "wrong_arch", "wrong_instance"])
def test_mixed_objects_stop_before_lookup(tmp_path, compiled, provider, damage, monkeypatch, offline):
    args = _prepare(tmp_path, compiled, provider, "c", "direct", "codec")
    path = tmp_path / "review.json"
    review = read(path)
    folder = tmp_path / "objects"
    if damage == "ir":
        (folder / "gateway.ll").write_bytes(compiled["c", "direct"][0] + b"; same calls, changed bytes\n")
    elif damage == "object":
        (folder / "codec.o").write_bytes(compiled["cpp", "codec"][1])
    elif damage == "wrong_instance":
        review["objects"][2]["component_ref"] = "conan:3" if provider == "conan" else "depreach:vcpkg:1"
    else:
        # Approve the replacement digest so the scanner must also check its actual content.
        if damage == "address_only":
            replacement = compiled["c", "callback"][1]
            obj, item = folder / "gateway.o", review["objects"][1]
        else:
            replacement = compiled["c", "other"][1]
            obj, item = folder / "codec.o", review["objects"][2]
        obj.write_bytes(replacement)
        item["object_sha256"] = _sha(obj)
    write(path, review)

    def unexpected(*args, **kwargs):
        pytest.fail("A failed review must not request advisories")

    monkeypatch.setattr(ci.Advisories, "lookup", unexpected)
    monkeypatch.setattr(ci.Advisories, "prefetch", unexpected)
    assert ci.main(args) == 4
    assert not (tmp_path / "out/findings.json").exists()
