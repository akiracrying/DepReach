"""Ruby method paths supplement the Gemfile.lock finding across CI exports."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_fleet import offline


pytest.importorskip("tree_sitter_ruby")
pytestmark = pytest.mark.usefixtures("offline")
_CODEC = "pkg:gem/demo-codec@1.2.3"
_BRIDGE = "pkg:gem/demo-bridge@1.0.0"
_LOCK = """GEM
  remote: https://rubygems.org/
  specs:
    demo-bridge (1.0.0)
      demo-codec (~> 1.2)
    demo-codec (1.2.3)

PLATFORMS
  ruby

DEPENDENCIES
  demo-bridge (~> 1.0)

BUNDLED WITH
   2.5.0
"""


def _args(tmp_path, body="::Codec.decode", *, lock=_LOCK, advisory="TEST-OLD"):
    root = tmp_path / "inventory"
    root.mkdir()
    path = root / "Gemfile.lock"
    path.write_bytes(lock.encode())
    sources = tmp_path / "sources"
    sources.mkdir()
    files = []
    for purl, owner, methods in [
        ("root", "App", "def self.run\n    Bridge.route\n  end"),
        (_BRIDGE, "Bridge", f"def self.route\n    {body}\n  end"),
        (_CODEC, "Codec", "def self.decode\n    :decoded\n  end\ndef self.skip\n    :skipped\n  end"),
    ]:
        raw = f"# private-ruby-source\nmodule {owner}\n  {methods}\nend\n".encode()
        digest = hashlib.sha256(raw).hexdigest()
        (sources / (digest + ".rb")).write_bytes(raw)
        files.append({"purl": purl, "owner": owner, "sha256": digest})
    catalog = write(tmp_path / "review.json", {
        "schema": 1, "lock_sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "platform": "ruby",
        "entry": "App.run",
        "files": files, "targets": [{"purl": _CODEC, "advisory": advisory, "symbol": "Codec.decode"}],
    })
    db = write(tmp_path / "osv.json", [
        {"id": "TEST-OLD", "aliases": ["CVE-2025-12345"], "database_specific": {"severity": "HIGH"},
         "affected": [{"package": {"ecosystem": "RubyGems", "name": "demo-codec"}, "versions": ["1.2.3"]}]}
    ])
    return [str(root), "--offline", "--advisories", str(db), "--ruby-sources", str(sources),
            "--ruby-reviewed-targets", str(catalog), "-o", str(tmp_path / "out")]


@pytest.mark.parametrize("body,status", [
    ("::Codec.decode", "reachable"), ("Codec.skip", "no_path_found"), ("Codec.send(:decode)", "unknown"),
    ("Other.decode", "unknown"), ("return\n    Codec.decode", "no_path_found"),
])
def test_reviewed_ruby_gem_path_keeps_lock_policy(tmp_path, body, status):
    argv = _args(tmp_path, body, advisory="CVE-2025-12345")
    assert ci.main([*argv, "--fail-on", "high"]) == 1
    out = tmp_path / "out"
    project, = read(out / "summary.json")["projects"]
    summary = project["ruby_calls"]
    assert summary["counts"] == {status: 1} and summary["runtime_proven"] is False
    assert summary["platform"] == "ruby" and summary["entry"]["symbol"] == "App.run"
    assert summary["review_sha256"] == hashlib.sha256(Path(argv[7]).read_bytes()).hexdigest()
    row, = read(out / "findings.json")
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    data = row["ruby_call_evidence"]
    assert data["status"] == status and data["runtime_proven"] is False
    assert data["is_reachable"] is {"reachable": True, "no_path_found": False, "unknown": None}[status]
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["ruby_call_evidence"] == data and "codeFlows" not in result
    page = (out / "index.html").read_text(encoding="utf-8")
    assert "Ruby singleton call review" in page and "App.run" in page
    assert "Ruby singleton call review" in (out / "summary.md").read_text(encoding="utf-8")
    if status == "reachable":
        witness, = data["witnesses"]
        assert [node["purl"] for node in witness["steps"]] == ["root", _BRIDGE, _CODEC]
        assert [node["call_line"] for node in witness["steps"]] == [4, 4, None]
        assert witness["steps"][-1]["symbol"] == "Codec.decode" and "Codec.decode" in page
        assert witness["component_ref"] == row["component_refs"][0]
    else:
        assert not data["witnesses"] and bool(data["reasons"]) == (status == "unknown")
    assert all(b"private-ruby-source" not in f.read_bytes() for f in out.rglob("*") if f.is_file())
    assert ci.main([*argv[:4], "-o", str(tmp_path / "plain"), "--fail-on", "high"]) == 1
    row.pop("ruby_call_evidence")
    assert [row] == read(tmp_path / "plain/findings.json")


def test_reviewed_id_does_not_match_an_unrelated_advisory(tmp_path):
    argv = _args(tmp_path, advisory="TEST-OTHER")
    assert ci.main([*argv, "--require-complete"]) == 3
    proof = read(tmp_path / "out/findings.json")[0]["ruby_call_evidence"]
    assert proof["status"] == "unsupported" and proof["is_reachable"] is None


@pytest.mark.parametrize("change", ["target", "entry", "stale", "platform", "constraint", "source", "ambiguous"])
def test_binding_failure_does_not_export_call_evidence(tmp_path, change):
    lock = _LOCK
    if change == "ambiguous":
        lock = lock.replace("  ruby\n", "  ruby\n  x86_64-linux\n")
    elif change == "constraint":
        lock = lock.replace("~> 1.2", "~> 2.0")
    argv = _args(tmp_path, lock=lock)
    path = Path(argv[7])
    doc = read(path)
    if change == "target":
        doc["targets"][0]["symbol"] = "Codec.missing"
    elif change == "entry":
        doc["entry"] = "App.start"
    elif change == "platform":
        doc["platform"] = "x86_64-linux"
    elif change == "stale":
        (Path(argv[0]) / "Gemfile.lock").write_bytes((_LOCK + "\n").encode())
    elif change == "source":
        (Path(argv[5]) / (doc["files"][0]["sha256"] + ".rb")).write_bytes(b"module App;end")
    write(path, doc)
    assert ci.main(argv) == 4
    assert read(tmp_path / "out/summary.json")["errors"][0]["stage"] == "ruby_calls"
    assert not (tmp_path / "out/findings.json").exists()


@pytest.mark.parametrize("extra", [["--ruby-sources", "other"], ["--base-root", "."], ["--apply"]])
def test_review_is_dedicated(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*_args(tmp_path), *extra])
    assert exc.value.code == 2
