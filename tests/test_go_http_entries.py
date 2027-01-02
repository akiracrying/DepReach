"""Compile only the repository parser and feed it synthetic source bytes."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest


@pytest.fixture(scope="module")
def helper(tmp_path_factory):
    go = shutil.which("go")
    if not go:
        pytest.skip("Offline Go toolchain unavailable")
    folder = tmp_path_factory.mktemp("http-parser")
    env = dict(os.environ, GOENV="off", GOFLAGS="", GOWORK="off", GOTOOLCHAIN="local",
               GOPROXY="off", GO111MODULE="off", CGO_ENABLED="0")
    binary = folder / "parser.exe"
    src = Path(__file__).resolve().parents[1] / "scripts/go_http_entries.go"
    subprocess.run([go, "build", "-o", binary, src], cwd=folder, env=env, check=True, timeout=180)
    version = subprocess.check_output([go, "version"], env=env, cwd=folder).decode().split()[2]
    return binary, version


_SOURCE = """package main
import web "net/http"
func Handle(w web.ResponseWriter, r *web.Request) {}
func main() {
web.HandleFunc("/secret", Handle)
}
"""


def _run(helper, root, body):
    binary, version = helper
    (root / "app.go").write_bytes(body.encode())
    pin = dict(package="example.org/app", file="app.go", sha256=hashlib.sha256(body.encode()).hexdigest())
    calls = root / "calls.json"
    calls.write_text(json.dumps(dict(entry=pin["package"], files=[pin], build=dict(go_version=version))))
    raw = subprocess.check_output([binary, calls, root, "app.go"], timeout=10)
    assert b"secret" not in raw
    return json.loads(raw)


def test_direct(helper, tmp_path):
    result = _run(helper, tmp_path, _SOURCE)
    assert result["entries"] == [dict(result["source"], symbol="Handle", line=3, registration_line=5, mux="default")]
    assert not result["registration_proven"]


@pytest.mark.parametrize("old,new", [
    ("net/http", "example.org/http"), ("web.Handle", "web := fake\nweb.Handle"),
    ("web.Handle", "Handle := local\nweb.Handle"), ('"/secret"', "pattern"),
    ("web.Request", "web.Other"), (", Handle)", ", wrap(Handle))"),
])
def test_unresolved(helper, tmp_path, old, new):
    result = _run(helper, tmp_path, _SOURCE.replace(old, new))
    assert not result["entries"] and result["reasons"]


_MUX = _SOURCE.replace("web.HandleFunc", "mux := web.NewServeMux()\nmux.HandleFunc")


def test_custom(helper, tmp_path):
    result = _run(helper, tmp_path, _MUX)
    assert result["entries"][0]["mux"] == "custom"
    assert result["entries"][0]["registration_line"] == 6


@pytest.mark.parametrize("change", ["mux = other", "if ok { mux = other }", "alias := mux", "x := web.NewServeMux()"])
def test_unstable_mux(helper, tmp_path, change):
    result = _run(helper, tmp_path, _MUX.replace("mux.Handle", change + "\nmux.Handle"))
    assert not result["entries"] and result["reasons"]


def test_branch(helper, tmp_path):
    result = _run(helper, tmp_path, _MUX.replace("mux.Handle", "if ok { mux.Handle").replace("Handle)", "Handle) }"))
    assert not result["entries"]


@pytest.mark.parametrize("kind", ["active", "inactive", "test", "stale"])
def test_sibling(helper, tmp_path, kind):
    binary, version = helper
    body = _SOURCE.split("func Handle")[0] + "func main() {web.HandleFunc(\"/secret\", Handle)}"
    sibling = _SOURCE.split("func main")[0].replace("web", "h")
    files = []
    for name, text in [("app.go", body), ("view_test.go" if kind == "test" else "view.go", sibling)]:
        (tmp_path / name).write_bytes(text.encode())
        if kind != "inactive" or name == "app.go":
            files.append(dict(package="example.org/app", file=name, sha256=hashlib.sha256(text.encode()).hexdigest()))
    if kind == "stale":
        (tmp_path / "view.go").write_text("package main")
    calls = tmp_path / "calls.json"
    calls.write_text(json.dumps(dict(entry="example.org/app", files=files, build=dict(go_version=version))))
    run = subprocess.run([binary, calls, tmp_path, "app.go"], capture_output=True, timeout=10)
    if kind in {"test", "stale"}:
        assert run.returncode == 2 and not run.stdout
    elif kind == "inactive":
        assert not json.loads(run.stdout)["entries"]
    else:
        assert json.loads(run.stdout)["entries"] == [dict(files[1], symbol="Handle", line=3,
                                                          registration_line=3, mux="default")]


_INLINE = _SOURCE.replace("web.HandleFunc", "web.Handle").replace(", Handle)", ", web.HandlerFunc(Handle))")


def test_inline(helper, tmp_path):
    result = _run(helper, tmp_path, _INLINE)
    assert result["entries"] == [dict(result["source"], symbol="Handle", line=3, registration_line=5, mux="default")]


@pytest.mark.parametrize("old,new", [
    ("web.HandlerFunc", "fake.HandlerFunc"), ("web.Handle(", "web := fake\nweb.Handle("),
    ("web.HandlerFunc(Handle)", "Handle"), ("HandlerFunc(Handle)", "HandlerFunc(factory())"),
    ("net/http", "example.org/http"), ("web.Handle(", "Handle := fake\nweb.Handle("),
])
def test_bad_inline(helper, tmp_path, old, new):
    result = _run(helper, tmp_path, _INLINE.replace(old, new))
    assert not result["entries"] and result["reasons"]


@pytest.mark.parametrize("extra", ["", "mux = other", "escape(mux)", "if cond { mux = other }", "web := fake"])
def test_inline_mux(helper, tmp_path, extra):
    source = _INLINE.replace("web.Handle(", "mux := web.NewServeMux()\n" + extra + "\nmux.Handle(")
    report = _run(helper, tmp_path, source)
    if extra:
        assert not report["entries"] and report["reasons"]
    else:
        assert report["entries"][0]["mux"] == "custom"
        branch = source.replace("mux.Handle(", "if cond { mux.Handle(").replace("Handle))", "Handle)) }")
        assert not _run(helper, tmp_path, branch)["entries"]
