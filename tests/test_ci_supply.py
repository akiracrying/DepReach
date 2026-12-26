"""A lock declaration change and an advisory finding are independent CI decisions."""
from collections import Counter

import pytest
from packaging.markers import default_environment

from scripts import ci
from tests.test_ci import advisory, read, write
from tests.test_ci_risk import _dist, _finding, _installed, _project


_LOCK = "package-lock.json"
_DIRECT = "node_modules/demo"
_NESTED = "node_modules/wrapper/node_modules/demo"
_GATE = "--fail-on-supply-chain"
_SECRETS = ("private-hook", "private-login", "private-password", "private-query", "private-fragment",
            "private-mirror.invalid", "private-directory")


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    default_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("A supply comparison must not fetch an artifact or execute a command")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo",
                      "subprocess.Popen", "os.system"):
        monkeypatch.setattr(operation, forbidden)


def _checkout(root, *, nested=False):
    _project(root, nested=nested)
    package = read(root / "package.json")
    package["scripts"] = {"postinstall": "private-hook"}
    write(root / "package.json", package)


def _inputs(folder):
    return {path.relative_to(folder): path.read_bytes() for path in folder.rglob("*") if path.is_file()}


def _compare(tmp_path, capsys, *options, expected=0, name="result", records=()):
    base, head, output = tmp_path / "base", tmp_path / "head", tmp_path / name
    before = _inputs(base), _inputs(head)
    db = write(tmp_path / "advisories.json", list(records))
    code = ci.main([str(head), "--base-root", str(base), "--offline", "--advisories", str(db),
                    *options, "-o", str(output)])
    stdout, stderr = capsys.readouterr()
    assert before == (_inputs(base), _inputs(head))
    for content in [stdout.encode(), stderr.encode(), *_inputs(output).values()]:
        assert not any(token.encode() in content for token in _SECRETS)
    summary = read(output / "summary.json")
    assert expected == code == summary["exit_code"], summary
    assert not summary["applied"] and not summary["errors"]
    assert read(output / "diff.json")["new"] == []
    assert len(read(output / "results.sarif")["runs"][0]["results"]) == summary["findings"]
    evidence = read(output / "supply-chain.json")
    assert evidence["schema_version"] == 1 and isinstance(evidence["projects"], list)
    signals = evidence["summary"]
    assert signals == summary["supply_chain"]
    assert signals["events"] == len(evidence["events"])
    assert signals["counts"] == dict(Counter(item["kind"] for item in evidence["events"]))
    assert signals["fail_on"] == (_GATE in options)
    assert signals["triggered"] == (_GATE in options and bool(evidence["events"]))
    assert "Supply chain changes" in (output / "summary.md").read_text(encoding="utf-8")
    html = (output / "index.html").read_text(encoding="utf-8")
    assert 'id="supply-chain"' in html and "Supply chain changes" in html
    panel = html.split('id="supply-chain"', 1)[1].split("</section>", 1)[0]
    assert panel.count("<article ") == signals["events"]
    for event in evidence["events"]:
        assert event["purl"] in panel and event["location"] in panel
    return output, summary, evidence


def test_new_source_hash_and_hook_are_actionable_without_an_advisory(tmp_path, capsys):
    for side in ("base", "head"):
        root = tmp_path / side
        _checkout(root, nested=True)
        lock = read(root / _LOCK)
        # Two versions of demo coexist. Only the transitive installation changed.
        nested = lock["packages"][_NESTED] = _installed("demo", "1.0.2")
        if side == "head":
            nested.update(hasInstallScript=True, integrity=_dist("other", "1.0.2")["integrity"],
                          resolved="https://private-mirror.invalid/private-directory/demo-1.0.2.tgz")
        write(root / _LOCK, lock)
    _, default, observed = _compare(tmp_path, capsys)
    output, summary, gated = _compare(tmp_path, capsys, _GATE, "--new-only", "--fail-on", "never",
                                       expected=1, name="gated")
    assert summary["status"] == "policy_failed" and not summary["policy"]["triggered"]
    assert summary["findings"] == default["findings"] == 0 and not read(output / "findings.json")
    assert summary["comparison"]["comparable"] and not read(output / "base/findings.json")
    assert gated["summary"]["coverage"] == "complete_for_inputs"
    assert gated["summary"]["counts"] == {"integrity_changed": 1, "source_changed": 1, "install_script_added": 1}
    assert observed["events"] == gated["events"]
    for item in gated["events"]:
        assert item["manifest"] == _LOCK and item["location"] == _NESTED
        assert item["purl"] == item["previous_purl"] == "pkg:npm/demo@1.0.2"


def test_normal_version_upgrade_with_a_different_tarball_and_digest_is_not_a_replacement(tmp_path, capsys):
    for side in ("base", "head"):
        _checkout(tmp_path / side, nested=True)
    path = tmp_path / "head" / _LOCK
    lock = read(path)
    lock["packages"][_DIRECT] = _installed("demo", "1.1.0")
    write(path, lock)
    _, summary, evidence = _compare(tmp_path, capsys, _GATE)
    assert not evidence["events"] and evidence["summary"]["coverage"] == "complete_for_inputs"
    assert "pkg:npm/demo@1.1.0" in summary["projects"][0]["packages"]
    assert "pkg:npm/demo@1.0.0" in summary["projects"][0]["packages"]


def test_switching_to_a_shrinkwrap_retains_the_previous_source_identity(tmp_path, capsys):
    for side in ("base", "head"):
        _checkout(tmp_path / side)
    root = tmp_path / "head"
    lock = read(root / _LOCK)
    lock["packages"][_DIRECT]["resolved"] = "https://private-mirror.invalid/demo-1.0.0.tgz"
    # npm-shrinkwrap.json supersedes the otherwise identical package-lock.json.
    write(root / "npm-shrinkwrap.json", lock)
    _, _, evidence = _compare(tmp_path, capsys, _GATE, expected=1)
    project, = evidence["projects"]
    assert project["base_manifest"] == _LOCK and project["head_manifest"] == "npm-shrinkwrap.json"
    event, = evidence["events"]
    assert event["kind"] == "source_changed" and event["manifest"] == "npm-shrinkwrap.json"


def test_invalid_source_preserves_independent_install_script_evidence(tmp_path, capsys):
    for side in ("base", "head"):
        _checkout(tmp_path / side)
    path = tmp_path / "head" / _LOCK
    lock = read(path)
    lock["packages"][_DIRECT].update(resolved="https://[private-mirror.invalid/path", hasInstallScript=True)
    write(path, lock)
    _, summary, evidence = _compare(tmp_path, capsys, _GATE, expected=3)
    assert summary["status"] == "incomplete" and evidence["summary"]["coverage"] == "partial"
    project, = evidence["projects"]
    assert "npm_source_invalid" in project["gaps"]
    event, = evidence["events"]
    assert event["kind"] == "install_script_added" and event["location"] == _DIRECT
    assert event["purl"] == event["previous_purl"] == "pkg:npm/demo@1.0.0"


def test_conflicting_copies_keep_the_precise_event_but_block_a_complete_comparison(tmp_path, capsys):
    for side in ("base", "head"):
        _checkout(tmp_path / side, nested=True)
    path = tmp_path / "head" / _LOCK
    lock = read(path)
    lock["packages"][_NESTED]["integrity"] = _dist("different", "1.0.0")["integrity"]
    write(path, lock)
    _, summary, evidence = _compare(tmp_path, capsys, _GATE, expected=3)
    assert summary["status"] == "incomplete" and evidence["summary"]["coverage"] == "partial"
    project, = evidence["projects"]
    assert "npm_integrity_conflict" in project["gaps"]
    event, = evidence["events"]
    assert event["kind"] == "integrity_changed" and event["location"] == _NESTED
    assert event["purl"] == event["previous_purl"] == "pkg:npm/demo@1.0.0"


@pytest.mark.parametrize("incomplete", ["base", "head"])
def test_unresolved_lock_reference_on_either_side_cannot_pass_the_supply_gate(tmp_path, capsys, incomplete):
    for side in ("base", "head"):
        _checkout(tmp_path / side)
    path = tmp_path / incomplete / _LOCK
    lock = read(path)
    # Both declarations still require demo. The wrapper is present and comparable.
    del lock["packages"][_DIRECT]
    write(path, lock)
    output, summary, evidence = _compare(tmp_path, capsys, _GATE, expected=3)
    source = read(output / "base/summary.json") if incomplete == "base" else summary
    assert "dependency_instance_unresolved" in source["projects"][0]["inventory_reasons"]
    assert evidence["summary"]["coverage"] == "partial" and not evidence["events"]
    project, = evidence["projects"]
    assert "npm_inventory_incomplete" in project["gaps"] and project["compared"] == 1


def test_redacted_source_and_removed_integrity_do_not_overwrite_the_existing_advisory(tmp_path, capsys):
    for side in ("base", "head"):
        root = tmp_path / side
        _checkout(root)
        lock = read(root / _LOCK)
        item = lock["packages"][_DIRECT]
        item["resolved"] = ("https://private-login:private-password@private-mirror.invalid/"
                            f"private-directory/demo.tgz?signature=private-query-{side}#private-fragment")
        if side == "head":
            del item["integrity"]
        write(root / _LOCK, lock)
    records = [advisory("npm")]
    plain, _, observed = _compare(tmp_path, capsys, records=records)
    gated, summary, evidence = _compare(tmp_path, capsys, _GATE, records=records, expected=3, name="gated")
    assert summary["findings"] == summary["comparison"]["unchanged"] == 1
    assert _finding(plain) == _finding(gated)
    assert read(plain / "results.sarif") == read(gated / "results.sarif")
    assert observed["summary"]["coverage"] == evidence["summary"]["coverage"] == "partial"
    assert evidence["summary"]["counts"] == {"integrity_removed": 1}
    project, = evidence["projects"]
    assert {"npm_source_redacted", "npm_integrity_missing"} <= set(project["gaps"])


@pytest.mark.parametrize("case,coverage", [("no_npm", "unsupported"), ("skipped", "partial")])
def test_explicit_gate_does_not_pass_for_absent_or_skipped_npm_inputs(tmp_path, capsys, case, coverage):
    for side in ("base", "head"):
        root = tmp_path / side
        if case == "no_npm":
            root.mkdir()
            (root / "requirements.txt").write_bytes(b"demo==1.0\n")
        else:
            _checkout(root)
            write(root / "other" / "package.json", {"name": "unlocked", "dependencies": {"demo": "^1"}})
    _, summary, evidence = _compare(tmp_path, capsys, _GATE, expected=3)
    assert summary["status"] == "incomplete" and not evidence["events"]
    assert evidence["summary"]["coverage"] == coverage


def test_supply_gate_requires_a_baseline_even_on_a_valid_npm_checkout(tmp_path, capsys):
    root = tmp_path / "head"
    _checkout(root)
    db = write(tmp_path / "advisories.json", [])
    output = tmp_path / "result"
    with pytest.raises(SystemExit) as exc:
        ci.main([str(root), "--offline", "--advisories", str(db), _GATE, "-o", str(output)])
    assert exc.value.code == 2 and not output.exists()
    assert "--base-root" in capsys.readouterr().err.splitlines()[-1]
    assert ci.main([str(root), "--offline", "--advisories", str(db), "-o", str(output)]) == 0
    assert "supply_chain" not in read(output / "summary.json")
    assert not (output / "supply-chain.json").exists()
