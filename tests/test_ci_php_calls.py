"""Verify PSR-4 evidence independently of the Composer lock policy."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_composer_graph import _manifest
from tests.test_composer_paths import _record, _BRIDGE, _LEAF
from tests.test_fleet import offline


pytest.importorskip("tree_sitter_php")
pytestmark = pytest.mark.usefixtures("offline")
_ENTRY = r"App\Entry::run"
_TARGET = r"Codec\Decoder::read"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _package(name, version, prefix, ref, **extra):
    return {"name": name, "version": version, "autoload": {"psr-4": {prefix + "\\": "src/"}},
            "source": {"type": "git", "url": f"https://github.com/{name}.git", "reference": ref},
            "dist": {"type": "zip", "url": f"https://api.github.com/repos/{name}/zipball/{ref}", "reference": ref},
            **extra}


def _prepare(tmp_path, body="Decode::READ();", *, advisory="TEST-LEAF"):
    root = tmp_path / "inventory"
    root.mkdir()
    manifest, lock = _manifest(
        {"require": {"example/bridge": "^1"}, "autoload": {"psr-4": {"App\\": "src/"}}},
        [_package("example/bridge", "v1.0.0", "Bridge", "a" * 40, require={"example/leaf": "^1.2"}),
         _package("example/leaf", "1.2.3", "Codec", "b" * 40)])
    (root / "composer.json").write_bytes(manifest)
    path = write(root / "composer.lock", lock)
    sources = tmp_path / "sources"
    sources.mkdir()
    files = []
    for purl, namespace, name, revision, uses, method in [
        ("root", "App", "Entry", None, "", r"public static function run() { \Bridge\Proxy::route(); }"),
        (_BRIDGE, "Bridge", "Proxy", "a" * 40, r"use Codec\Decoder as Decode;",
         "public static function route() { " + body + " }"),
        (_LEAF, "Codec", "Decoder", "b" * 40, "", "public static function read() {}"),
    ]:
        source = (f"<?php\n// private-class-source\nnamespace {namespace};\n{uses}\n"
                  f"final class {name} {{\n{method}\n}}\n").encode()
        digest = _sha(source)
        (sources / (digest + ".php")).write_bytes(source)
        files.append({"purl": purl, "class": namespace + "\\" + name, "path": f"src/{name}.php",
                      "sha256": digest, "reference": revision})
    review = write(tmp_path / "review.json", {
        "schema": 1, "lock_sha256": _sha(path.read_bytes()), "manifest_sha256": _sha(manifest),
        "entry": _ENTRY, "files": files, "targets": [{"purl": _LEAF, "advisory": advisory, "symbol": _TARGET}],
    })
    db = write(tmp_path / "osv.json", [dict(_record(), aliases=["CVE-2025-12345"])])
    return [str(root), "--offline", "--advisories", str(db), "--php-sources", str(sources),
            "--php-reviewed-targets", str(review), "-o", str(tmp_path / "out")]


@pytest.mark.parametrize("body,status", [
    ("Decode::READ();", "reachable"), ("if (false) { Decode::read(); }", "no_path_found"),
    ("include $location;", "unknown"), (r"\Missing\ClassName::call();", "unknown"),
    ("$callback();", "unknown"), ("return; Decode::read();", "no_path_found"),
])
def test_review_does_not_change_findings_or_policy(tmp_path, body, status):
    argv = _prepare(tmp_path, body, advisory="CVE-2025-12345")
    assert ci.main([*argv, "--fail-on", "high"]) == 1
    out = tmp_path / "out"
    project, = read(out / "summary.json")["projects"]
    summary = project["php_calls"]
    assert summary["counts"] == {status: 1} and summary["runtime_proven"] is False
    assert summary["entry"]["symbol"] == _ENTRY and summary["unmatched_reviews"] == 0
    row, = read(out / "findings.json")
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    data = row["php_call_evidence"]
    assert data["status"] == status and data["runtime_proven"] is False
    assert data["is_reachable"] is {"reachable": True, "no_path_found": False, "unknown": None}[status]
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["php_call_evidence"] == data and "codeFlows" not in result
    page = (out / "index.html").read_text(encoding="utf-8")
    assert "PHP static call review" in page and _ENTRY in page
    assert "PHP static call review" in (out / "summary.md").read_text(encoding="utf-8")
    if status == "reachable":
        witness, = data["witnesses"]
        assert witness["reference"] == "b" * 40 and witness["reference"] in page
        assert [node["purl"] for node in witness["steps"]] == ["root", _BRIDGE, _LEAF]
        assert [node["call_line"] for node in witness["steps"]] == [6, 6, None]
        assert witness["steps"][-1]["symbol"] == _TARGET and _TARGET in page
    else:
        assert not data["witnesses"] and bool(data["reasons"]) == (status == "unknown")
    assert all(b"private-class-source" not in f.read_bytes() for f in out.rglob("*") if f.is_file())
    assert ci.main([*argv[:4], "-o", str(tmp_path / "plain"), "--fail-on", "high"]) == 1
    row.pop("php_call_evidence")
    assert [row] == read(tmp_path / "plain/findings.json")


def test_unknown_review_id_cannot_be_borrowed(tmp_path):
    argv = _prepare(tmp_path, advisory="TEST-OTHER")
    assert ci.main([*argv, "--require-complete"]) == 3
    proof = read(tmp_path / "out/findings.json")[0]["php_call_evidence"]
    assert proof["status"] == "unsupported" and proof["is_reachable"] is None


@pytest.mark.parametrize("change", ["target", "entry", "stale", "revision", "other"])
def test_inconsistent_review_is_rejected(tmp_path, change):
    argv = _prepare(tmp_path)
    path = Path(argv[7])
    doc = read(path)
    if change == "target":
        doc["targets"][0]["symbol"] = r"Codec\Decoder::missing"
    elif change == "entry":
        doc["entry"] = r"App\Entry::missing"
    elif change == "revision":
        doc["files"][-1]["reference"] = "a" * 40
    elif change == "stale":
        (Path(argv[0]) / "composer.json").write_bytes(b"{}")
    else:
        (Path(argv[0]) / "requirements.txt").write_bytes(b"extra==1.0\n")
    write(path, doc)
    assert ci.main(argv) == 4
    assert read(tmp_path / "out/summary.json")["errors"][0]["stage"] == "php_calls"
    assert not (tmp_path / "out/findings.json").exists()


@pytest.mark.parametrize("extra", [["--php-sources", "other"], ["--omit-dev"], ["--apply"]])
def test_review_is_dedicated(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*_prepare(tmp_path), *extra])
    assert exc.value.code == 2
