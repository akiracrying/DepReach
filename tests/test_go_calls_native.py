"""Use authored Go files offline. Only the trusted metadata producer is executed."""
import hashlib
import os
from pathlib import Path
import subprocess

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_go_native import _GO, _LEAF, _module


pytestmark = pytest.mark.skipif(not _GO.is_absolute(), reason="requires an explicitly provisioned Go binary")
_APP = "example.org/app"
_CODEC = "example.org/leaf/codec"
_BRIDGE = "example.org/bridge"
_SELECTED = (b"//go:build prod\n\npackage codec\n\nfunc Encode() {}\n"
             b"type Writer struct{}\nfunc (*Writer) Encode() {}\n")
_BRIDGE_FILE = b'package bridge\nimport c "example.org/leaf/codec"\nfunc Forward() { c.Encode() }\n'
_MAIN = b'module example.org/app\n\ngo 1.22.0\n\nrequire example.org/bridge v1.0.0\nrequire example.org/leaf v1.2.3\n'
_TOOL = Path(__file__).resolve().parents[1] / "scripts/go_calls.go"


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _offline(root):
    proxy = root / "proxy"
    _module(proxy, "example.org/leaf", "v1.2.3", {
        "go.mod": b"module example.org/leaf\n\ngo 1.22.0\n",
        "codec/private_linux.go": _SELECTED,
        "codec/other_linux.go": b"//go:build !prod\n\npackage codec\n\nfunc Encode() {}\n",
        "codec/discard_windows.go": b"package codec\n\nfunc Encode() {}\n",
    })
    _module(proxy, _BRIDGE, "v1.0.0", {
        "go.mod": b"module example.org/bridge\n\ngo 1.22.0\n\nrequire example.org/leaf v1.2.3\n",
        "forward.go": _BRIDGE_FILE,
    })
    config = root / "config"
    mode = config / "go/telemetry/mode"
    mode.parent.mkdir(parents=True)
    mode.write_bytes(b"off\n")
    return {
        "HOME": str(root), "USERPROFILE": str(root), "XDG_CONFIG_HOME": str(config),
        "APPDATA": str(config), "LOCALAPPDATA": str(config), "TEMP": str(root), "TMP": str(root),
        "TMPDIR": str(root), "PATH": str(root / "no-tools"),
        **({"SYSTEMROOT": os.environ["SYSTEMROOT"]} if os.name == "nt" else {}),
        "GOENV": "off", "GOWORK": "off", "GOTOOLCHAIN": "local", "CGO_ENABLED": "0",
        "GOPATH": str(root / "gopath"), "GOCACHE": str(root / "cache"), "GOMODCACHE": str(root / "modules"),
        "GOPROXY": proxy.as_uri(), "GONOPROXY": "none", "GOSUMDB": "off", "GOVCS": "*:off", "GOAUTH": "off",
    }


@pytest.fixture(scope="module")
def tool(tmp_path_factory):
    root = tmp_path_factory.mktemp("trusted-go")
    env = _offline(root)
    binary = root / ("collect.exe" if os.name == "nt" else "collect")
    subprocess.run([_GO, "build", "-buildvcs=false", "-o", binary, _TOOL], cwd=root,
                   env=env, stdin=subprocess.DEVNULL, check=True, timeout=180)
    version = subprocess.check_output([_GO, "env", "GOVERSION"], env=env, cwd=root, timeout=20).decode().strip()
    return binary, env, version


def _export(root, env, source):
    app, capture = root / "app", root / "capture"
    app.mkdir()
    capture.mkdir()
    (app / "go.mod").write_bytes(_MAIN)
    (app / "main.go").write_bytes(source)
    raw = subprocess.check_output(
        [_GO, "list", "-buildvcs=false", "-mod=mod", "-modcacherw", "-tags=prod", "-deps", "-json", "."],
        cwd=app, timeout=60, stdin=subprocess.DEVNULL, env={**env, "GOOS": "linux", "GOARCH": "amd64"})
    deps = capture / "go-deps.json"
    deps.write_bytes(raw)
    return app, deps


def _produce(tool, app, deps, tags="prod", *, check=True):
    binary, env, _ = tool
    return subprocess.run([binary, "-deps", deps, "-app", app, "-modules", env["GOMODCACHE"],
                           "-goos", "linux", "-goarch", "amd64", "-tags", tags],
                          cwd=binary.parent, timeout=30, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          env=env, check=check)


def test_wrong_build_tags_cannot_reuse_selected_files(tool, tmp_path):
    app, deps = _export(tmp_path, tool[1], b'package main\nimport _ "example.org/leaf/codec"\nfunc main() {}\n')
    result = _produce(tool, app, deps, "other", check=False)
    assert result.returncode != 0 and not result.stdout
    (app / "added_linux.go").write_bytes(b"package main\nfunc helper() {}\n")
    result = _produce(tool, app, deps, check=False)
    assert result.returncode != 0 and not result.stdout


def test_ambiguous_names_in_go_listing_do_not_bind(tool, tmp_path):
    app, deps = _export(tmp_path, tool[1], b'package main\nimport _ "example.org/leaf/codec"\nfunc main() {}\n')
    raw = deps.read_bytes()
    for key, duplicate in ((b'"Name":', b'"Name":"codec",'), (b'"Name":', b'"name":"codec",'),
                           (b'"Path":', b'"path":"example.org/leaf",')):
        assert key in raw
        deps.write_bytes(raw.replace(key, duplicate + key, 1))
        result = _produce(tool, app, deps, check=False)
        assert result.returncode != 0 and not result.stdout


@pytest.mark.parametrize("dependency,body,target,status,reason", [
    ('c "example.org/leaf/codec"', "c.Encode()", "Encode", "reachable", None),
    ('b "example.org/bridge"', "b.Forward()", "Encode", "reachable", None),
    ('c "example.org/leaf/codec"', "var w c.Writer; w.Encode()", "Writer.Encode", "reachable", None),
    ('_ "example.org/leaf/codec"', "", "Encode", "no_path_found", None),
    ('c "example.org/leaf/codec"', "var w interface{ Encode() } = &c.Writer{}; w.Encode()",
     "Writer.Encode", "unknown", "interface_dispatch"),
    ('c "example.org/leaf/codec"', "f := c.Encode; f()", "Encode", "unknown", "indirect_call"),
    ('c "example.org/leaf/codec"', "_ = func() { c.Encode() }", "Encode", "unknown", "closure"),
    ('c "example.org/leaf/codec"', "if false { c.Encode() }", "Encode", "no_path_found", None),
    ('c "example.org/leaf/codec"', "return; c.Encode()", "Encode", "no_path_found", None),
    ('c "example.org/leaf/codec"', "if true { return }; c.Encode()", "Encode", "no_path_found", None),
    ('c "example.org/leaf/codec"', "switch 0 { case 1: c.Encode() }", "Encode", "no_path_found", None),
    ('c "example.org/leaf/codec"', "c.Encode(1)", "Encode", "unknown", "type_error"),
], ids=["direct", "transitive", "pointer", "blank", "interface", "callback", "closure",
        "dead_branch", "after_return", "if_return", "switch", "invalid_arguments"])
def test_selected_go_calls(tool, tmp_path, monkeypatch, dependency, body, target, status, reason):
    _, env, version = tool
    source = f"package main\nimport {dependency}\nfunc main() {{\n{body}\n}}\n".encode()
    app, deps = _export(tmp_path, env, source)
    calls = tmp_path / "calls.json"
    calls.write_bytes(_produce(tool, app, deps).stdout)
    graph = read(calls)
    build = {"go_version": version, "goos": "linux", "goarch": "amd64", "tags": ["prod"], "cgo": False}
    assert graph["build"] == build and graph["entry"] == _APP
    assert graph["input_sha256"] == _digest(deps.read_bytes())
    wanted = {(_APP, "main.go", _digest(source)), (_CODEC, "private_linux.go", _digest(_SELECTED))}
    if _BRIDGE in dependency:
        wanted.add((_BRIDGE, "forward.go", _digest(_BRIDGE_FILE)))
    assert {(f["package"], f["file"], f["sha256"]) for f in graph["files"]} == wanted
    line = 5 if target == "Encode" else 7
    advisory = "TEST-GO-LEAF"
    review = write(tmp_path / "review.json", {
        "format": "depreach.go.review", "schema_version": 1, "calls_sha256": _digest(calls.read_bytes()),
        "entry": _APP, "build": build,
        "targets": [{"purl": _LEAF, "advisory": advisory, "package": _CODEC, "symbol": target,
                     "file": "private_linux.go", "line": line, "sha256": _digest(_SELECTED)}],
    })
    db = write(tmp_path / "osv.json", [{"id": advisory, "affected": [
        {"package": {"ecosystem": "Go", "name": "example.org/leaf"}, "versions": ["1.2.3"],
         "ecosystem_specific": {"imports": [{"path": _CODEC, "symbols": [target]}]}}]}])

    def forbidden(*args, **kwargs):
        pytest.fail("The offline scanner may not launch Go, execute target code or use the network")

    report = tmp_path / "report"
    with monkeypatch.context() as blocked:
        for operation in ("subprocess.Popen", "os.system", "socket.socket.connect",
                          "socket.getaddrinfo", "requests.Session.request"):
            blocked.setattr(operation, forbidden)
        code = ci.main([str(deps.parent), "--offline", "--advisories", str(db), "--go-calls", str(calls),
                        "--go-reviewed-targets", str(review), "--fail-on", "any", "-o", str(report)])
    summary = read(report / "summary.json")
    assert code == summary["exit_code"] == 1, summary["errors"]
    project, = summary["projects"]
    assert project["go_calls"]
    finding, = read(report / "findings.json")
    risk, = read(report / project["artifacts"] / "open-risks.json")
    assert risk["status"] == "open" and finding["reachability"]["is_reachable"] is None
    assert finding["go_package_evidence"]["status"] == "imported"
    assert finding["go_package_evidence"]["calls_evaluated"] is False
    proof = finding["go_call_evidence"]
    assert proof["status"] == status and proof["runtime_proven"] is False
    assert proof["is_reachable"] is {"reachable": True, "unknown": None, "no_path_found": False}[status]
    if reason:
        assert reason in proof["reasons"]
    if status == "reachable":
        witness, = proof["witnesses"]
        assert witness["component_ref"] == "go-import:" + _CODEC and witness["advisory"] == advisory
        route = [(_APP, "main", 3, 4, _digest(source))]
        if _BRIDGE in dependency:
            route.append((_BRIDGE, "Forward", 3, 3, _digest(_BRIDGE_FILE)))
        route.append((_CODEC, target, line, None, _digest(_SELECTED)))
        assert [(s["package"], s["symbol"], s["line"], s["call_line"], s["sha256"])
                for s in witness["steps"]] == route
    else:
        assert not proof["witnesses"]
    result, = read(report / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["go_call_evidence"] == proof
    for path in report.rglob("*"):
        if path.is_file():
            contents = path.read_bytes()
            assert b"private_linux.go" not in contents and str(tmp_path).encode() not in contents
