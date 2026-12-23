"""Compare pnpm v9 package declarations through CI without resolving or installing packages."""
import hashlib
import re

import pytest

from tests.test_ci import advisory, read, write
from tests.test_ci_risk import _dist
from tests.test_ci_supply import _DIRECT, _GATE, _LOCK as NPM, _checkout, _compare, offline
from tests.test_pnpm_lock import WORKSPACE
from tests.test_pnpm_profile import _LOCK, _SRI, _project


_PNPM = "pnpm-lock.yaml"
_DEMO = "pkg:npm/demo@1.0.0"
_REPLACED = _dist("changed", "1.0.0")["integrity"]
_CANONICAL = "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz"
_EXTERNAL = "https://private-login:private-password@private-mirror.invalid/private-directory/demo.tgz?key=private-query"


def _pnpm(root, *, version="1.0.0", integrity=_SRI[2], tarball=None):
    lock = _LOCK.replace("demo@1.0.0", "demo@" + version).replace("demo: 1.0.0", "demo: " + version)
    resolution = "integrity: " + integrity
    if tarball:
        resolution += f", tarball: '{tarball}'"
    lock = lock.replace("integrity: " + _SRI[2], resolution)
    _project(root, lock=lock, manifest={"scripts": {"postinstall": "private-hook"}})


def _supply(tmp_path, capsys, *args, provider="pnpm", coverage="complete_for_inputs", **kwargs):
    output, summary, data = _compare(tmp_path, capsys, *args, **kwargs)
    assert data["format"] == "depreach.supply-chain"
    signals = data["summary"]
    assert signals["provider"] == provider and signals["coverage"] == coverage
    assert signals["projects"] == len(data["projects"])
    raw = (output / "supply-chain.json").read_bytes()
    assert summary["supply_chain_sha256"] == hashlib.sha256(raw).hexdigest()
    assert not re.search(rb"https?://|sha(?:1|256|384|512)-|[0-9a-f]{64}|install_script_added|has_install_script", raw)
    label = "npm + pnpm" if provider == "mixed" else provider
    line, = [line for line in (output / "summary.md").read_text(encoding="utf-8").splitlines()
             if "Supply chain changes" in line]
    assert label in line and str(signals["events"]) in line and coverage.replace("_", " ") in line
    panel = (output / "index.html").read_text(encoding="utf-8").split('id="supply-chain"', 1)[1]
    panel = panel.split("</section>", 1)[0]
    assert label in panel and "New install script flag" not in panel
    assert all(value not in panel + line for value in ("sha512-", "registry.npmjs.org", "private-"))
    if provider in ("pnpm", "mixed"):
        assert "Install scripts are outside this check" in panel
    for event in data["events"]:
        if event["manifest"].endswith(_PNPM):
            assert event["location"] == event["purl"] == event["previous_purl"]
            assert event["manifest"] in panel and "Shared version declaration" in panel
            if event["kind"] == "source_changed":
                assert "Tarball declaration changed" in panel
    return output, summary, data


def _counts(project):
    return project["compared"], project["added"], project["removed"]


def test_transitive_checksum_change_blocks_only_the_explicit_gate_and_preserves_advisories(tmp_path, capsys):
    _pnpm(tmp_path / "base")
    _pnpm(tmp_path / "head", integrity=_REPLACED)
    records = [advisory("npm")]
    before, initial, plain = _supply(tmp_path, capsys, records=records)
    gated, summary, data = _supply(tmp_path, capsys, _GATE, "--new-only", "--fail-on", "never",
                                  name="gated", records=records, expected=1)
    assert not initial["policy"]["triggered"] and not summary["policy"]["triggered"]
    assert summary["status"] == "policy_failed" and summary["comparison"]["unchanged"] == 1
    assert read(gated / "findings.json") == read(before / "findings.json")
    assert read(gated / "results.sarif") == read(before / "results.sarif")
    assert data["events"] == plain["events"] == [{
        "manifest": _PNPM, "kind": "integrity_changed", "purl": _DEMO, "previous_purl": _DEMO, "location": _DEMO,
    }]
    project, = data["projects"]
    assert _counts(project) == (3, 0, 0) and not project["gaps"]


def test_normal_transitive_upgrade_is_a_distinct_pair_of_declarations(tmp_path, capsys):
    _pnpm(tmp_path / "base")
    _pnpm(tmp_path / "head", version="1.0.1", integrity=_dist("demo", "1.0.1")["integrity"])
    _, summary, data = _supply(tmp_path, capsys, _GATE)
    assert not data["events"] and not summary["findings"]
    assert "pkg:npm/demo@1.0.1" in summary["projects"][0]["packages"]
    assert _DEMO not in summary["projects"][0]["packages"]
    assert _counts(data["projects"][0]) == (2, 1, 1)


@pytest.mark.parametrize("explicit", ["base", "head"])
def test_declaring_the_public_tarball_and_leaving_the_registry_implicit_are_distinct(tmp_path, capsys, explicit):
    for side in ("base", "head"):
        _pnpm(tmp_path / side, tarball=_CANONICAL if side == explicit else None)
    _, summary, data = _supply(tmp_path, capsys, _GATE, expected=1)
    assert not summary["findings"]
    change, = data["events"]
    assert change["kind"] == "source_changed" and change["purl"] == _DEMO


@pytest.mark.parametrize("external", ["base", "head"])
def test_external_tarball_is_a_gap_without_disclosing_the_address_or_inventing_a_removal(tmp_path, capsys, external):
    for side in ("base", "head"):
        _pnpm(tmp_path / side, tarball=_EXTERNAL if side == external else None)
    _, _, observed = _supply(tmp_path, capsys, coverage="partial")
    _, summary, data = _supply(tmp_path, capsys, _GATE, name="gated", coverage="partial", expected=3)
    assert summary["status"] == "incomplete" and not observed["events"] and not data["events"]
    project, = data["projects"]
    assert "pnpm_source_unmodeled" in project["gaps"]
    assert _counts(project) == (2, 0, 0)


def test_unresolved_source_keeps_independent_digest_evidence_and_incomplete_takes_priority(tmp_path, capsys):
    _pnpm(tmp_path / "base")
    root = tmp_path / "head"
    _pnpm(root, tarball=_EXTERNAL)
    lock = root / _PNPM
    lock.write_text(lock.read_text(encoding="utf-8").replace(_SRI[1], _REPLACED), encoding="utf-8")
    _, summary, data = _supply(tmp_path, capsys, _GATE, coverage="partial", expected=3)
    assert summary["status"] == "incomplete" and data["summary"]["triggered"]
    change, = data["events"]
    assert change["kind"] == "integrity_changed" and change["location"] == "pkg:npm/helper@2.0.0"
    assert _counts(data["projects"][0]) == (2, 0, 0)


def _peer_lock(root, digest=_SRI[0]):
    lock = WORKSPACE.replace("sha512-test", digest, 1).replace("sha512-test", _SRI[1])
    for major in (18, 19):
        lock = lock.replace(f"sha512-fixture-{major}", _dist("host", f"{major}.0.0")["integrity"])
    root.mkdir()
    (root / _PNPM).write_text(lock, encoding="utf-8")


def test_one_integrity_event_per_release_across_two_peer_contexts(tmp_path, capsys):
    _peer_lock(tmp_path / "base")
    _peer_lock(tmp_path / "head", _REPLACED)
    _, summary, data = _supply(tmp_path, capsys, _GATE, expected=1)
    assert summary["projects"][0]["instances"] == 5
    assert _counts(data["projects"][0]) == (4, 0, 0)
    event, = data["events"]
    assert event["kind"] == "integrity_changed" and event["location"] == "pkg:npm/%40org/plugin@1.0.0"


@pytest.mark.parametrize("drift", [None, "base", "head"])
def test_workspace_member_manifests_must_agree_with_their_own_importers(tmp_path, capsys, drift):
    for side in ("base", "head"):
        root = tmp_path / side
        _peer_lock(root)
        (root / "pnpm-workspace.yaml").write_text("packages: ['apps/*']\n", encoding="utf-8")
        write(root / "package.json", {"private": True, "devDependencies": {"helper": "^3"}})
        # Both ranges include the selected 1.0.0, but only one is the locked specifier.
        specifier = "~1" if side == drift else "^1"
        write(root / "apps/one/package.json", {"dependencies": {"@org/plugin": specifier}})
        write(root / "apps/two/package.json", {"dependencies": {"alias": "npm:@org/plugin@1"}})
    output, head, data = _supply(tmp_path, capsys, _GATE, expected=3 if drift else 0, provider="pnpm",
                                 coverage="partial" if drift else "complete_for_inputs")
    assert not data["events"] and not data["summary"]["triggered"]
    base = read(output / "base/summary.json")
    for side, report in (("base", base), ("head", head)):
        if side != drift:
            assert report["skipped"] == []
            project, = report["projects"]
            assert project["manifest"] == _PNPM and project["instances"] == 5
    if drift:
        assert data["summary"]["gaps"] == ["pnpm_workspace_unconfirmed"] and head["status"] == "incomplete"
        assert data["summary"]["projects"] == 1
    else:
        project, = data["projects"]
        assert _counts(project) == (4, 0, 0) and not project["gaps"]


def test_dev_only_release_disappears_from_both_sides_of_production_comparison(tmp_path, capsys):
    _project(tmp_path / "base")
    _project(tmp_path / "head", lock=_LOCK.replace(_SRI[1], _REPLACED))
    _, _, all_inputs = _supply(tmp_path, capsys, _GATE, expected=1)
    change, = all_inputs["events"]
    assert change["purl"] == "pkg:npm/helper@2.0.0"
    _, summary, production = _supply(tmp_path, capsys, _GATE, "--omit-dev", name="production")
    assert not production["events"] and _counts(production["projects"][0]) == (2, 0, 0)
    assert change["purl"] not in summary["projects"][0]["packages"]


def test_independent_locations_preserve_each_managers_event_identity(tmp_path, capsys):
    for side in ("base", "head"):
        root = tmp_path / side
        _pnpm(root / "unchanged", integrity=_SRI[0])
        _pnpm(root / "pnpm", integrity=_SRI[2] if side == "base" else _REPLACED)
        _checkout(root / "npm")
    path = tmp_path / "head/npm" / NPM
    lock = read(path)
    lock["packages"][_DIRECT]["integrity"] = _REPLACED
    write(path, lock)
    _, _, data = _supply(tmp_path, capsys, _GATE, provider="mixed", expected=1)
    assert data["summary"]["counts"] == {"integrity_changed": 2}
    assert data["summary"]["projects"] == 3 and not data["summary"]["gaps"]
    assert {(item["manifest"], item["location"]) for item in data["events"]} == {
        ("npm/" + NPM, _DIRECT), ("pnpm/" + _PNPM, _DEMO),
    }


@pytest.mark.parametrize("base,head", [("npm", "pnpm"), ("pnpm", "npm"), ("both", "both"), ("pnpm", "both")])
def test_parallel_or_switched_managers_at_one_path_are_not_interchangeable(tmp_path, capsys, base, head):
    for side, manager in (("base", base), ("head", head)):
        root = tmp_path / side
        if manager != "npm":
            _pnpm(root)
        if manager != "pnpm":
            _checkout(root)
    _, summary, data = _supply(tmp_path, capsys, _GATE, provider="mixed", coverage="partial", expected=3)
    assert summary["status"] == "incomplete" and not data["events"]
    assert {item["manifest"] for item in data["projects"]} == {NPM, _PNPM}
    assert all("npm_multiple_managers" in item["gaps"] for item in data["projects"])


def test_npm_without_pnpm_keeps_the_existing_provider_and_location_counts(tmp_path, capsys):
    for side in ("base", "head"):
        _checkout(tmp_path / side)
    _, _, data = _supply(tmp_path, capsys, _GATE, provider="npm")
    assert not data["events"] and _counts(data["projects"][0]) == (2, 0, 0)
