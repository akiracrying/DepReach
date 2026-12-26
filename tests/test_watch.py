"""Replay authored CI inventories offline. The project need not exist anymore."""
import hashlib
import json
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import ci, watch


def write(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def advisory(identifier="TEST-1", *, fix=None, **extra):
    events = [{"introduced": "0"}]
    if fix:
        events.append({"fixed": fix})
    return {"id": identifier, **extra, "affected": [{"package": {"name": "demo", "ecosystem": "PyPI"},
                                                     "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}


@pytest.fixture
def previous(tmp_path, monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("No network allowed")

    monkeypatch.setattr("requests.Session.request", offline)
    source = tmp_path / "checkout"
    source.mkdir()
    (source / "requirements.txt").write_text("demo==1.0\n", encoding="utf-8")
    snapshot = write(tmp_path / "snapshot.json", [advisory()])
    report = tmp_path / "ci"
    assert ci.main([str(source), "-o", str(report), "--offline", "--advisories", str(snapshot)]) == 0
    source.rename(tmp_path / "removed-checkout")
    return report


def recheck(previous, records, name="new", *, code=0, options=()):
    output = previous.parent / name
    snapshot = write(previous.parent / "snapshot.json", records)
    actual = watch.main([str(previous), "-o", str(output), "--advisories", str(snapshot), "--offline", *options])
    state = read(output / "watch.json")
    assert actual == state["exit_code"] == code, state
    return output, state


def test_new_alias_fix_hints_and_dedup_without_checkout(previous):
    records = [advisory("TEST-a", aliases=["TEST-1", "CVE-2099-0001"], fix="1.1"),
               advisory("TEST-new", fix="1.2")]
    current, state = recheck(previous, records)
    assert state["coverage"] == "partial"
    events = {event["kind"]: event for event in state["events"]}
    assert set(events) == {"new_advisory", "fix_hints_changed"}
    assert events["new_advisory"]["cve"] == "TEST-new"
    assert events["fix_hints_changed"]["fix_hints"] == ["1.1"]
    assert events["fix_hints_changed"]["previous_fix_hints"] == []
    assert events["fix_hints_changed"]["status"] == "open"
    assert len({e["id"] for e in state["events"]}) == 2
    assert read(current / "summary.json")["versions_checked"] == 1
    assert read(current / "diff.json")["new_advisories"][0]["cve"] == "TEST-new"
    assert read(current / "project-0001/plan.json")["actions"][0]["verification"] == "not_run"
    assert all(r["reachability"]["is_reachable"] is None for r in read(current / "findings.json"))
    _, repeat = recheck(current, records[::-1], "repeated")
    assert not repeat["events"]


def test_withdrawal_cannot_close_a_risk_or_trigger_repeated_events(previous):
    missing, state = recheck(previous, [advisory(withdrawn="2026-02-01T00:00:00Z")])
    assert [row["kind"] for row in state["events"]] == ["advisory_unconfirmed"]
    diff = read(missing / "diff.json")
    assert not diff["resolved"] and diff["uncertain"][0]["diff_side"] == "base"
    repeated, state = recheck(missing, [], "still-missing")
    assert not state["events"] and state["unconfirmed"] == 1
    returned, state = recheck(repeated, [advisory(fix="1.1")], "returned")
    assert [row["kind"] for row in state["events"]] == ["fix_hints_changed"]
    assert not read(returned / "summary.json")["unconfirmed"]


def test_wrong_or_unsupported_range_is_visible(previous):
    row = advisory()
    row["affected"][0]["ranges"][0]["type"] = "GIT"
    output, state = recheck(previous, [row], code=3)
    assert state["status"] == "incomplete" and state["unconfirmed"] == 1
    assert read(output / "summary.json")["projects"][0]["lookup_issues"] == ["osv_range_unresolved"]


@pytest.mark.parametrize("parent_version", ["2.0.0", None])
def test_scoped_npm_inventory_preserves_edges_only_through_known_identities(tmp_path, parent_version):
    source = tmp_path / "source"
    source.mkdir()
    root = {"name": "app", "dependencies": {"parent": "^2.0.0"}}
    parent = {"dependencies": {"@scope/client": "1.0.0"}}
    if parent_version:
        parent["version"] = parent_version
    write(source / "package.json", root)
    write(source / "package-lock.json", {"lockfileVersion": 3, "packages": {
        "": root, "node_modules/parent": parent,
        "node_modules/@scope/client": {"version": "1.0.0"},
    }})
    snapshot = write(tmp_path / "snapshot.json", [])
    report = tmp_path / "ci"
    assert ci.main([str(source), "-o", str(report), "--offline", "--advisories", str(snapshot)]) == 0
    rec = advisory()
    rec["affected"][0]["package"] = {"ecosystem": "npm", "name": "@scope/client"}
    output, state = recheck(report, [rec], code=0 if parent_version else 3)
    row = read(output / "findings.json")[0]
    assert row["purl"] == "pkg:npm/%40scope/client@1.0.0"
    assert "installation_paths" not in row
    route = row["dependency_paths"][0]
    assert len(route["steps"]) == (2 if parent_version else 0)
    assert route["status"] == ("resolved" if parent_version else "unknown")
    assert state["events"][0]["kind"] == "new_advisory"


def rewrite_bom(previous, mutate):
    path = previous / "project-0001/sbom.json"
    bom = read(path)
    mutate(bom)
    write(path, bom)
    summary = read(previous / "summary.json")
    summary["projects"][0]["sbom_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    write(previous / "summary.json", summary)


def test_drops_opaque_fields_and_properties(previous):
    def mutate(bom):
        bom["metadata"]["properties"] = [{"name": "private", "value": "do-not-export"}]
        bom["components"][0]["properties"] = [{"name": "private", "value": "do-not-export"}]
        bom["externalReferences"] = [{"url": "https://do-not-export.invalid"}]

    rewrite_bom(previous, mutate)
    output, _ = recheck(previous, [advisory()])
    assert all("do-not-export" not in p.read_text(encoding="utf-8") for p in output.rglob("*.json"))


@pytest.mark.parametrize("filename, mutate", [
    ("summary.json", lambda s: s.update(format="other")),
    ("summary.json", lambda s: s["projects"][0].update(artifacts="../other")),
    ("summary.json", lambda s: s["projects"][0].update(packages=["pkg:pypi/other@1"])),
    ("summary.json", lambda s: s["projects"][0].update(manifest="../private.txt")),
    ("summary.json", lambda s: s["projects"][0].update(sbom_sha256="a" * 64)),
    ("summary.json", lambda s: s.update(projects=None)),
    ("findings.json", lambda rows: rows[0].update(component_refs=["foreign"])),
    ("findings.json", lambda rows: rows[0].update(manifest="other.txt")),
    ("findings.json", lambda rows: rows[0].update(purl="pkg:pypi/other@1")),
    ("findings.json", lambda rows: rows.clear()),
    ("project-0001/sbom.json", lambda bom: bom["components"][0].update(version="1.1")),
])
def test_tampering_is_rejected_before_provider_access(previous, filename, mutate, monkeypatch):
    path = previous / filename
    data = read(path)
    mutate(data)
    write(path, data)
    monkeypatch.setattr(watch, "Advisories", lambda *a, **k: pytest.fail("unexpected provider"))
    output, state = recheck(previous, [], code=4)
    assert state["error"]["stage"] == "previous_report" and not state["events"]
    assert not (output / "summary.json").exists()


def test_dangling_edge_is_rejected_even_with_recomputed_hash(previous):
    rewrite_bom(previous, lambda bom: bom["dependencies"].append({"ref": "missing", "dependsOn": []}))
    _, state = recheck(previous, [], code=4)
    assert state["error"]["stage"] == "previous_report"


def test_rejects_linked_artifact_directory(previous, monkeypatch):
    original = Path.lstat

    def redirect(path):
        if path == previous / "project-0001":
            return SimpleNamespace(st_mode=stat.S_IFLNK)
        return original(path)

    monkeypatch.setattr(Path, "lstat", redirect)
    _, state = recheck(previous, [], code=4)
    assert state["error"]["stage"] == "previous_report"


def test_refuse_overwrite_and_invalid_flags(previous):
    before = (previous / "summary.json").read_bytes()
    assert watch.main([str(previous), "-o", str(previous), "--offline"]) == 4
    assert (previous / "summary.json").read_bytes() == before
    with pytest.raises(SystemExit) as exc:
        watch.main([str(previous), "-o", str(previous), "--offline", "--source", "osv"])
    assert exc.value.code == 2


def release():
    return {"info": {"name": "demo", "version": "1.1", "yanked": False, "requires_dist": []},
            "urls": [{"packagetype": "bdist_wheel", "filename": "demo-1.1-py3-none-any.whl", "yanked": False}]}


def test_release_metadata_event_waits_for_publication_and_survives_skipped_checks(previous):
    snapshot = write(previous.parent / "releases.json", [])
    options = ["--releases", str(snapshot)]
    records = [advisory(fix="1.1")]
    first, state = recheck(previous, records, options=options)
    assert [row["kind"] for row in state["events"]] == ["fix_hints_changed"]
    assert state["release_checks"][0]["status"] == "release_not_found"
    write(snapshot, release())
    second, state = recheck(first, records, "published", options=options)
    assert len(state["events"]) == 1
    event = state["events"][0]
    assert event["kind"] == "release_metadata_available"
    assert event["status"] == "open" and event["verification"] == "not_run"
    assert event["target_purl"] == "pkg:pypi/demo@1.1"
    assert "checkout" in event["next_action"]
    skipped, state = recheck(second, records, "no-registry")
    assert not state["release_checks"] and not state["events"]
    _, state = recheck(skipped, records, "repeated", options=options)
    assert state["release_checks"][0]["status"] == "available" and not state["events"]


def test_prior_ci_proposal_is_not_a_new_release(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "requirements.txt").write_text("demo==1.0\n", encoding="utf-8")
    records = [advisory(fix="1.1")]
    advisories = write(tmp_path / "snapshot.json", records)
    options = ["--releases", str(write(tmp_path / "releases.json", release()))]
    previous = tmp_path / "ci"
    assert ci.main([str(root), "-o", str(previous), "--offline", "--advisories", str(advisories), *options]) == 0
    assert read(previous / "summary.json")["projects"][0]["update"] == "proposed"
    _, state = recheck(previous, records, options=options)
    assert not state["events"] and state["release_checks"][0]["status"] == "available"


def test_registry_service_failure_does_not_drop_the_advisory(previous, monkeypatch):
    calls = []

    def unavailable(url):
        calls.append(url)
        raise RuntimeError("private details")

    monkeypatch.setattr("scripts.ci_data._fetch_json", unavailable)
    output = previous.parent / "watch"
    advisories = write(previous.parent / "snapshot.json", [advisory(fix="1.1")])
    assert watch.main([str(previous), "-o", str(output), "--advisories", str(advisories), "--allow-pypi"]) == 3
    assert calls == ["https://pypi.org/pypi/demo/1.1/json"]
    state = read(output / "watch.json")
    assert [row["kind"] for row in state["events"]] == ["fix_hints_changed"]
    assert state["release_checks"][0]["status"] == "release_lookup_failed"
    assert "private details" not in str(state) and len(read(output / "findings.json")) == 1


@pytest.mark.parametrize("reason", ["yanked", "wrong_name", "wrong_file", "incomplete", "vulnerable", "gap"])
def test_unusable_release_does_not_notify(previous, reason):
    data = release()
    records = [advisory(fix="1.1")]
    if reason == "yanked":
        data["info"]["yanked"] = True
    elif reason == "wrong_name":
        data["info"]["name"] = "other"
    elif reason == "wrong_file":
        data["urls"][0]["filename"] = "other-1.1-py3-none-any.whl"
    elif reason == "incomplete":
        data["info"]["requires_dist"] = None
    elif reason == "vulnerable":
        additional = advisory("TEST-new")
        additional["affected"][0]["ranges"][0]["events"] = [{"introduced": "1.1"}]
        records.append(additional)
    elif reason == "gap":
        additional = advisory("TEST-gap")
        additional["affected"][0]["ranges"][0]["type"] = "GIT"
        records.append(additional)
    snapshot = write(previous.parent / "releases.json", data)
    _, state = recheck(previous, records, options=["--releases", str(snapshot)], code=3 if reason == "gap" else 0)
    assert all(event["kind"] != "release_metadata_available" for event in state["events"])
    assert state["release_checks"][0]["status"] != "available"


def test_npm_registry_requires_exact_distribution_and_matching_identity(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    data = {"name": "app", "dependencies": {"@scope/client": "^1.0.0"}}
    write(root / "package.json", data)
    write(root / "package-lock.json", {"lockfileVersion": 3, "packages": {
        "": data, "node_modules/@scope/client": {"version": "1.0.0"},
    }})
    row = advisory(fix="1.1.0")
    row["affected"][0]["package"] = {"ecosystem": "npm", "name": "@scope/client"}
    snapshot = write(tmp_path / "snapshot.json", [row])
    report = tmp_path / "ci"
    assert ci.main([str(root), "-o", str(report), "--offline", "--advisories", str(snapshot)]) == 0
    metadata = {"name": "@scope/client", "version": "1.1.0",
                "dist": {"tarball": "https://registry.npmjs.org/@scope/client/-/client-1.1.0.tgz",
                         "integrity": "sha512-" + "A" * 86 + "=="}}
    registry = write(tmp_path / "npm.json", {**metadata, "deprecated": "unavailable"})
    options = ["--npm-releases", str(registry)]
    old, state = recheck(report, [row], options=options)
    assert not state["events"] and state["release_checks"][0]["status"] == "deprecated_release"
    write(registry, {**metadata, "dist": {}})
    old, state = recheck(old, [row], "invalid", options=options)
    assert not state["events"] and state["release_checks"][0]["status"] == "invalid_release_distribution"
    write(registry, metadata)
    _, state = recheck(old, [row], "available", options=options)
    assert state["events"][0]["target_purl"] == "pkg:npm/%40scope/client@1.1.0"
    assert state["events"][0]["kind"] == "release_metadata_available"


@pytest.mark.parametrize("flag", ["--allow-pypi", "--allow-npm"])
def test_offline_forbids_registry_access_before_creating_output(previous, flag):
    output = previous.parent / "new"
    with pytest.raises(SystemExit) as exc:
        watch.main([str(previous), "-o", str(output), "--offline", flag])
    assert exc.value.code == 2 and not output.exists()
