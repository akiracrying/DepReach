"""Compare Conan's host and tool contexts using empty, authored recipes offline."""
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess

import pytest

from tests.test_fleet import offline


_CONAN = Path(os.environ.get("DEPREACH_CONAN_BINARY", ""))
pytestmark = pytest.mark.skipif(not _CONAN.is_absolute(), reason="requires explicitly provisioned Conan")


def _capture(root):
    root.mkdir(exist_ok=True)
    home = root / "home"
    home.mkdir()
    env = {key: os.environ[key] for key in ("SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC") if key in os.environ}
    env.update(HOME=str(home), USERPROFILE=str(home), TMP=str(home), TEMP=str(home), TMPDIR=str(home),
               CONAN_HOME=str(home / "cache"), PATH=str(_CONAN.parent), LANG="C.UTF-8",
               http_proxy="http://127.0.0.1:1", https_proxy="http://127.0.0.1:1")
    for arch in ("x86", "x86_64"):
        (root / arch).write_text(f"[settings]\nos=Linux\narch={arch}\n", encoding="utf-8")

    def run(*args, host="x86_64"):
        return subprocess.run([_CONAN, *args, "--no-remote", "-pr:h", str(root / host),
                               "-pr:b", str(root / "x86_64")], cwd=root, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, timeout=60, check=True).stdout

    for name in ("codec", "gateway"):
        folder = root / name
        folder.mkdir()
        dependency = '    requires = "codec/1.2.3"\n' if name == "gateway" else ""
        (folder / "conanfile.py").write_text(
            'from conan import ConanFile\n\nclass Authored(ConanFile):\n'
            f'    name = "{name}"\n    version = "1.2.3"\n'
            '    settings = "os", "arch"\n    package_type = "static-library"\n'
            + dependency, encoding="utf-8")
        run("create", name, host="x86")
        if name == "codec":
            run("create", name)
    (root / "conanfile.txt").write_text("[requires]\ngateway/1.2.3\n[tool_requires]\ncodec/1.2.3\n",
                                       encoding="utf-8")
    run("lock", "create", ".", host="x86")
    lock = (root / "conan.lock").read_bytes()
    graph = run("graph", "info", ".", "--format=json", "--lockfile=conan.lock", host="x86")
    assert (root / "conan.lock").read_bytes() == lock
    return json.loads(lock), json.loads(graph)


@pytest.fixture(scope="module")
def capture(tmp_path_factory):
    lock, export = _capture(tmp_path_factory.mktemp("conan"))
    nodes = export["graph"]["nodes"]
    recipes = sorted({entry.split("%")[0] for key in ("requires", "build_requires") for entry in lock[key]})
    assert len(recipes) == 2 and len(nodes) == 4
    assert nodes["0"]["dependencies"]["2"]["direct"] is False
    assert nodes["0"]["dependencies"]["3"]["build"] is True
    assert nodes["2"]["ref"] == nodes["3"]["ref"]
    assert nodes["2"]["package_id"] != nodes["3"]["package_id"]
    return lock, export, recipes


def test_native_conan_preserves_binary_contexts_and_direct_edges(capture, offline):
    from scripts.conan_graph import select

    graph = select(*deepcopy(capture))
    packages = {item["ref"]: item for item in graph["packages"]}
    assert len(packages) == len(graph["packages"]) == 3
    assert {(e["from"], e["to"]) for e in graph["edges"]} == {
        ("depreach:root", "conan:1"), ("conan:1", "conan:2"), ("depreach:root", "conan:3")}
    for key in ("1", "2", "3"):
        source = capture[1]["graph"]["nodes"][key]
        package = packages["conan:" + key]
        assert package["name"] == source["name"] and package["version"] == "1.2.3"
        assert package["context"] == source["context"] == ("build" if key == "3" else "host")
        assert package["recipe_revision"] == source["rrev"] and package["package_revision"] == source["prev"]
        assert package["package_id"] == source["package_id"]
    assert packages["conan:2"]["configuration_sha256"] != packages["conan:3"]["configuration_sha256"]
    assert "x86" not in json.dumps(graph) and "conanfile" not in json.dumps(graph)


@pytest.mark.parametrize("damage", ["receipt", "revision", "context", "lock", "edge", "binary", "shortcut"])
def test_native_conan_rejects_inconsistent_evidence(capture, damage, offline):
    from scripts.conan_graph import select

    lock, export, recipes = deepcopy(capture)
    nodes = export["graph"]["nodes"]
    if damage == "receipt":
        recipes.pop()
    elif damage == "revision":
        nodes["2"]["rrev"] = "a" * 32
    elif damage == "context":
        nodes["3"]["context"] = "host"
    elif damage == "lock":
        lock["build_requires"].clear()
    elif damage == "edge":
        nodes["0"]["dependencies"]["3"]["build"] = False
    elif damage == "binary":
        nodes["1"]["binary"] = "Missing"
    else:
        del nodes["1"]["dependencies"]["2"]
    with pytest.raises(ValueError):
        select(lock, export, recipes)
