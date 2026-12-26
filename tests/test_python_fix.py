import codecs
import copy
import hashlib
import json

import pytest

from scripts.python_fix import propose_updates
from scripts.remediation import build_plan


RAW = b"demo==1.0\n"


def _finding(name="demo", version="1.0", candidate="1.1", source="vdb"):
    return {"purl": f"pkg:pypi/{name}@{version}", "cve": "TEST-1", "source": source,
            f"{source}_fix_versions": [candidate] if candidate else []}


def _release(name="demo", version="1.1", dependencies=()):
    return {"info": {"name": name, "version": version, "requires_python": ">=3.9", "yanked": False,
                     "requires_dist": list(dependencies)},
            "urls": [{"packagetype": "bdist_wheel", "yanked": False, "requires_python": ">=3.9",
                      "filename": f"{name.replace('-', '_')}-{version}-py3-none-any.whl"}]}


def _unexpected(*args):
    pytest.fail(f"Unexpected lookup: {args!r}")


def _propose(raw=RAW, *, rows=None, plan=None, release=_release, findings=lambda _: [], python="3.11.0"):
    if plan is None:
        plan = build_plan([_finding()] if rows is None else rows, raw)
    return propose_updates(raw, plan, lookup_release=release, lookup_findings=findings, python_version=python)


def _blocked(result, reason, raw=RAW):
    updated, evidence = result
    assert updated == raw
    assert evidence["status"] == "blocked" and evidence["diff"] == ""
    assert evidence["updated_sha256"] == evidence["requirements_sha256"] == hashlib.sha256(raw).hexdigest()
    assert evidence["actions"][0]["reasons"] == [reason]
    assert all(item["status"] == "blocked" for item in evidence["actions"])


@pytest.mark.parametrize("sources", [("vdb",), ("osv",), ("vdb", "osv")])
def test_normalized_diff_byte_preservation_and_exact_lookups(sources):
    raw = codecs.BOM_UTF8 + "# пароль\r\n\tDemo_Lib == 1.0   # private 1.0\nother==2".encode()
    rows = [_finding("demo.lib", source=source) for source in sources]
    plan = build_plan(rows, raw)
    original = copy.deepcopy(plan)
    calls = []

    def release(name, version):
        calls.append((name, version))
        return _release(name, version)

    updated, evidence = _propose(raw, plan=plan, release=release, findings=lambda purl: calls.append(purl) or [])
    assert calls == [("demo-lib", "1.1"), "pkg:pypi/demo-lib@1.1", ("other", "2")]
    assert plan == original
    assert updated == raw.replace(b"1.0", b"1.1", 1)
    assert evidence["updated_sha256"] == hashlib.sha256(updated).hexdigest()
    assert evidence["status"] == "proposed" and evidence["project_tests"] == "not_run"
    item, = evidence["actions"]
    assert item["status"] == "proposed" and item["target_findings"] == 0
    assert item["wheel_filename"] == "demo_lib-1.1-py3-none-any.whl"
    assert evidence["diff"] == ("--- a/requirements.txt\n+++ b/requirements.txt\n"
                                "@@ -2 +2 @@\n-Demo_Lib==1.0\n+Demo_Lib==1.1\n")
    assert "private" not in json.dumps(evidence)
    assert _propose(raw, plan=plan) == (updated, evidence)


@pytest.mark.parametrize("action_patch", [
    {"status": "fixed"}, {"verification": "verified"}, {"candidate_version": "1.2"},
    {"candidate_version": "1.1\n-r other.txt"}, {"advisories": []}, {"advisories": [{}]},
    {"purl": "pkg:pypi/other@1.0"}, {"purl": "pkg:pypi/demo@1.0?repository_url=private"},
    {"pin_preview": {"line": 2, "before": "demo==1.0", "after": "demo==1.1"}},
    {"pin_preview": {"line": 1, "before": "demo==1.0", "after": "demo==1.1\nother==3"}},
])
def test_rejects_mutated_plan_before_lookups(action_patch):
    plan = build_plan([_finding()], RAW)
    plan["actions"][0].update(action_patch)
    with pytest.raises(ValueError):
        _propose(plan=plan, release=_unexpected, findings=_unexpected)


@pytest.mark.parametrize("patch", [
    {"schema_version": True}, {"mode": "apply"}, {"scope": "all"}, {"candidate_source": "unverified_osv_fix_version"},
    {"requirements_sha256": hashlib.sha256(RAW.rstrip()).hexdigest()}, {"actions": None},
])
def test_rejects_invalid_plan_header(patch):
    with pytest.raises(ValueError):
        _propose(plan={**build_plan([_finding()], RAW), **patch}, release=_unexpected)


@pytest.mark.parametrize("raw", [b"demo==1.0 --hash=sha256:123", b"demo==1.0; python_version>'3'",
                                 b"demo==1.0\nDemo==1.0", b"demo==1.0\n-r more.txt", b"demo[extra]==1.0",
                                 b"demo==1.0\ninvalid-==1", b"# continued\\\ndemo==1.0", b"demo==1.0\x0b"])
def test_unsupported_requirements_do_not_fetch_metadata(raw):
    _blocked(_propose(raw, release=_unexpected, findings=_unexpected), "unsupported_requirements", raw)


@pytest.mark.parametrize("candidate", [None, "0.9", "1.0.0", "99.99.9", "1.1rc1", ">=1.1", "1.1+local"])
def test_unusable_version_cannot_trigger_lookups(candidate):
    _blocked(_propose(rows=[_finding(candidate=candidate)], release=_unexpected), "no_version_evidence")


def test_unresolved_advisories_and_other_ecosystems():
    assert _propose(rows=[], release=_unexpected)[1]["status"] == "no_changes"
    _blocked(_propose(rows=[_finding(), _finding(candidate=None)], release=_unexpected), "no_version_evidence")
    _blocked(_propose(rows=[_finding(), _finding(candidate="2")], release=_unexpected), "conflicting_versions")
    _blocked(_propose(rows=[_finding(), _finding(version="1.1.0")], release=_unexpected), "candidate_has_findings")
    _blocked(_propose(rows=[_finding(version="1.0.0")], release=_unexpected), "no_matching_plain_pin")
    npm = {"purl": "pkg:npm/demo@1.0.0", "cve": "TEST-1", "vdb_fix_versions": ["1.1.0"]}
    _blocked(_propose(rows=[npm], release=_unexpected), "unsupported_ecosystem")


@pytest.mark.parametrize("part,fields,reason", [
    ("info", {"name": "unrelated"}, "release_identity_mismatch"),
    ("info", {"version": "1.2"}, "release_identity_mismatch"),
    ("info", {"yanked": True}, "release_yanked_or_unknown"),
    ("info", {"yanked": None}, "release_yanked_or_unknown"),
    ("info", {"requires_python": ">=3.11.1"}, "incompatible_requires_python"),
    ("info", {"requires_python": "bad"}, "incompatible_requires_python"),
    ("file", {"requires_python": "<3.11"}, "no_compatible_non_yanked_wheel"),
    ("file", {"yanked": True}, "no_compatible_non_yanked_wheel"),
    ("file", {"filename": "demo-1.1-cp39-cp39-any.whl"}, "no_compatible_non_yanked_wheel"),
    ("file", {"filename": "different-1.1-py3-none-any.whl"}, "no_compatible_non_yanked_wheel"),
    ("file", {"filename": "demo-1.2-py3-none-any.whl"}, "no_compatible_non_yanked_wheel"),
    ("file", {"filename": "demo-1.1.tar.gz", "packagetype": "sdist"}, "no_compatible_non_yanked_wheel"),
])
def test_release_or_wheel_not_usable(part, fields, reason):
    release = _release()
    (release["info"] if part == "info" else release["urls"][0]).update(fields)
    _blocked(_propose(release=lambda *_: release, findings=_unexpected), reason)


def test_absent_release_and_file_or_active_advisory():
    _blocked(_propose(release=lambda *_: None, findings=_unexpected), "release_not_found")
    _blocked(_propose(release=lambda *_: {**_release(), "urls": []}, findings=_unexpected), "no_published_files")
    _blocked(_propose(findings=lambda _: [{"cve": "OTHER"}]), "candidate_has_findings")
    release = _release()
    release["urls"].insert(0, {**release["urls"][0], "yanked": True})
    assert _propose(release=lambda *_: release)[0] == b"demo==1.1\n"


def test_provider_failures_are_not_discarded():
    def unavailable(*_):
        raise OSError("offline")

    for lookup in ("release", "findings"):
        with pytest.raises(OSError, match="offline"):
            _propose(**{lookup: unavailable})
    with pytest.raises(ValueError, match="findings array"):
        _propose(findings=lambda _: None)


def test_target_markers_reverse_constraints_and_extras():
    raw = RAW + b"other==2\n"

    def release(name, version):
        dependencies = {"demo": ['other[fast]>=2'], "other": ['demo<1.1; extra=="fast" and python_version < "3.12"']}
        return _release(name, version, dependencies[name])

    result = _propose(raw, release=release, python="3.11")
    _blocked(result, "pinned_dependency_conflict", raw)
    assert result[1]["constraints"]["issues"] == [{"source": "other", "target": "demo", "requires": "<1.1",
                                                  "selected": "1.1", "reason": "pinned_dependency_conflict"}]
    assert _propose(raw, release=release, python="3.12")[0] == b"demo==1.1\nother==2\n"


def test_batch_uses_remaining_current_pin_when_other_update_is_rejected():
    raw = RAW + b"other==2"
    rows = [_finding(), _finding("other", "2", "3")]

    def release(name, version):
        return _release(name, version, ["other>=3"] if name == "demo" else [])

    updated, result = _propose(raw, rows=rows, release=release)
    assert updated == b"demo==1.1\nother==3"
    assert [a["status"] for a in result["actions"]] == ["proposed", "proposed"]
    result = _propose(raw, rows=rows, release=release, findings=lambda purl: [{}] if "other" in purl else [])
    _blocked(result, "pinned_dependency_conflict", raw)
    assert result[1]["actions"][1]["reasons"] == ["candidate_has_findings"]


def test_gaps_and_bad_constraints_are_visible_without_exposing_urls():
    raw = RAW + b"other==2"
    _blocked(_propose(raw, release=lambda name, _: _release() if name == "demo" else None),
             "pin_metadata_unavailable", raw)
    _blocked(_propose(release=lambda *_: _release(dependencies=["bad < ???"])), "invalid_requires_dist")
    result = _propose(release=lambda *_: _release(dependencies=["other @ https://secret.invalid/package"]))
    _blocked(result, "direct_url_dependency")
    assert "secret" not in json.dumps(result[1])
    metadata = _release()
    metadata["info"]["requires_dist"] = None
    assert _propose(release=lambda *_: metadata)[1]["constraints"]["missing_requires_dist"] == ["demo"]
    evidence = _propose(release=lambda *_: _release(dependencies=["missing>1"]))[1]
    assert evidence["constraints"]["unresolved_dependencies"] == ["missing"]
    assert evidence["transitive_resolution"] == "not_run"
