"""Synthetic release catalogs for whole-pin, same-branch alternative selection."""
import codecs
import copy
import hashlib
import json

import pytest

from scripts.python_alternatives import propose_alternatives
from scripts.remediation import build_plan


RAW = b"demo==1.0\n"


def issue(*hints, name="demo", installed="1.0", identifier="TEST-1", source="osv"):
    return {"purl": f"pkg:pypi/{name}@{installed}", "cve": identifier,
            "source": source, f"{source}_fix_versions": list(hints)}


def release(version, name="demo", *, dependencies=(), **overrides):
    info = {"name": name, "version": version, "requires_python": ">=3.9", "yanked": False,
            "requires_dist": list(dependencies), **overrides}
    return {"info": info, "urls": [
        {"filename": f"{name}-{version}-py3-none-any.whl", "packagetype": "bdist_wheel", "yanked": False},
    ]}


def propose(records, raw=RAW, *, rows=None, lookup=lambda _: [], attempts=64, plan=None):
    if plan is None:
        plan = build_plan([issue("1.1")] if rows is None else rows, raw)
    original = copy.deepcopy((records, plan))
    result = propose_alternatives(raw, plan, release_records=records, lookup_findings=lookup,
                                  python_version="3.11.9", max_attempts=attempts)
    assert (records, plan) == original
    return result


def blocked(result, reason, raw=RAW):
    updated, evidence = result
    assert raw == updated and evidence["status"] == "blocked" and evidence["diff"] == ""
    assert evidence["requirements_sha256"] == evidence["updated_sha256"] == hashlib.sha256(raw).hexdigest()
    assert all(row["status"] == "blocked" and row["reasons"] == [reason] for row in evidence["actions"])


def test_different_exact_hints_and_alternate_branches_preserve_evidence():
    raw = codecs.BOM_UTF8 + b"# confidential\r\nDemo == 1.0   # confidential\n"
    rows = [issue("1.1", "2.0"), issue("1.3", identifier="TEST-2", source="vdb")]
    plan = build_plan(rows, raw)
    assert plan["actions"][0]["status"] == "conflicting_versions"
    releases = [release(v) for v in ("1.10", "1.1", "1.3", "2.0", "1.2", "1.3rc1")]
    calls = []
    updated, evidence = propose(releases, raw, plan=plan, lookup=lambda purl: calls.append(purl) or [])
    assert updated == raw.replace(b"1.0", b"1.3") and calls == ["pkg:pypi/demo@1.3"]
    assert evidence["selection"] == "minimum_compatible_snapshot" and evidence["attempts"] == 1
    assert evidence["updated_sha256"] == hashlib.sha256(updated).hexdigest()
    assert "confidential" not in json.dumps(evidence)
    assert evidence["status"] == "proposed" and evidence["verification"] == "metadata_only"
    row, = evidence["actions"]
    assert row["advisory_floors"] == [
        {"id": "TEST-1", "source": "osv", "fixed_version": "1.1"},
        {"id": "TEST-2", "source": "vdb", "fixed_version": "1.3"},
    ]
    assert row["target_purl"] == "pkg:pypi/demo@1.3" and row["original_candidate_version"] is None
    assert row["candidate_version"] == row["minimum_version"] == "1.3"


def test_skip_yanked_incompatible_and_still_affected_releases_in_version_order():
    releases = [release("1.10"), release("1.1", yanked=True), release("1.2", requires_python=">=3.12"),
                release("1.4"), release("1.3"), release("1.4.dev1"), release("2.0")]
    calls = []

    def lookup(purl):
        calls.append(purl)
        return [{"cve": "OTHER"}] if purl.endswith("@1.3") else []

    updated, evidence = propose(releases, lookup=lookup)
    assert updated == b"demo==1.4\n"
    assert calls == ["pkg:pypi/demo@1.3", "pkg:pypi/demo@1.4"]
    assert [r["reason"] for r in evidence["rejections"]] == [
        "release_yanked", "incompatible_requires_python", "candidate_has_findings",
    ]
    assert evidence["actions"][0]["minimum_version"] == "1.1"
    assert evidence["actions"][0]["original_candidate_version"] == "1.1"
    assert evidence["attempts"] == 4


def test_prerelease_branch_boundaries_and_hint_ambiguity():
    raw = b"demo==0.4.0"
    releases = [release("0.4.1", yanked=True), release("0.5.0"), release("1.0")]
    rows = [issue("0.4.1", "0.5.0", installed="0.4.0")]
    blocked(propose(releases, raw, rows=rows), "no_compatible_release", raw)
    assert propose(releases + [release("0.4.4")], raw, rows=rows)[0] == b"demo==0.4.4"
    blocked(propose([release("2.0")], rows=[issue("2.0")]), "no_same_branch_fix_hint")
    blocked(propose([release("1.1")], rows=[issue("1.1", "1.2")]), "ambiguous_fixed_branch")
    blocked(propose([release("1.1")], rows=[issue("1.1"), issue()]), "no_version_evidence")
    blocked(propose([release("1.1")], rows=[issue("1.1rc1")]), "no_version_evidence")


@pytest.mark.parametrize("rows,reason", [
    ([issue("1.1"), issue("1.2")], "ambiguous_fixed_branch"),
    ([issue("1.1"), issue("1.2", source="vdb")], "ambiguous_fixed_branch"),
    ([issue("1.1"), issue("1.1.0", identifier="OTHER")], "ambiguous_release_identity"),
    ([issue("1.1"), issue("1.1.0", identifier="OTHER"), issue("1.2", identifier="THIRD")],
     "ambiguous_release_identity"),
    ([issue("1.1.0")], "missing_fixed_release_metadata"),
])
def test_snapshot_boundaries_are_unambiguous_before_any_lookup(rows, reason):
    result = propose([release("1.1"), release("1.2")], rows=rows,
                     lookup=lambda _: pytest.fail("unexpected lookup"))
    blocked(result, reason)


def test_consistent_repeat_evidence_allows_a_different_advisory_to_raise_the_floor():
    rows = [issue("1.1"), issue("1.1", source="vdb"), issue("1.2", identifier="OTHER")]
    after, report = propose([release("1.2")], rows=rows)
    assert after == b"demo==1.2\n"
    assert [f["source"] for f in report["actions"][0]["advisory_floors"]] == ["osv", "vdb", "osv"]


def test_reverse_constraint_and_extra_marker_can_select_next_release():
    raw = RAW + b"api==2.0\nbase==1.0\n"
    releases = [release("2.0", "api", dependencies=["base[tls]"]),
                release("1.0", "base", dependencies=[
                    "demo>=1.2 ; extra == 'tls'", "missing==1 ; python_version < '3.10'",
                ]), release("1.1"), release("1.2")]
    updated, evidence = propose(releases, raw)
    assert updated == raw.replace(b"demo==1.0", b"demo==1.2")
    assert evidence["rejections"][0]["reason"] == "pinned_dependency_conflict"
    assert not any(evidence["constraints"].values())


def test_joint_search_finds_unique_minimum_without_rewriting_one_pin_only():
    raw = b"demo==1.0\nother==1.0\n"
    rows = [issue("1.1"), issue("1.1", name="other", identifier="TEST-2")]
    releases = [release("1.1", dependencies=["other>=1.2"]), release("1.2", dependencies=["other>=1.2"]),
                release("1.1", "other"), release("1.2", "other")]
    updated, evidence = propose(releases, raw, rows=rows)
    assert updated == b"demo==1.1\nother==1.2\n"
    assert all(row["status"] == "proposed" for row in evidence["actions"])
    # Both (1.1, 1.2) and (1.2, 1.1) are feasible. Neither is least.
    releases[1] = release("1.2")
    blocked(propose(releases, raw, rows=rows), "ambiguous_minimum", raw)


def test_limits_never_allow_a_partially_checked_result():
    releases = [release("1.1", yanked=True), release("1.2")]
    result = propose(releases, attempts=1)
    blocked(result, "attempt_limit")
    assert result[1]["attempts"] == 1
    with pytest.raises(ValueError):
        propose(releases, attempts=0)


@pytest.mark.parametrize("release_rows,reason", [
    ([release("1.2")], "missing_fixed_release_metadata"),
    ([release("1.1"), release("1.1.0")], "ambiguous_release_identity"),
    ([release("1.1", requires_dist=None), release("1.2")], "incomplete_constraints"),
    ([release("1.1", dependencies=["missing>=1"]), release("1.2")], "incomplete_constraints"),
    ([release("1.1", dependencies=["demo @ https://secret.invalid"])], "unsupported_constraints"),
    ([release("1.1", requires_python="broken"), release("1.2")], "invalid_release_metadata"),
    ([release("1.1", yanked=None), release("1.2")], "incomplete_release_metadata"),
])
def test_bad_or_missing_metadata_cannot_be_bypassed(release_rows, reason):
    result = propose(release_rows)
    blocked(result, reason)
    assert "secret" not in json.dumps(result[1])


def test_missing_reverse_evidence_and_unavailable_advisory_lookup_block_writes():
    raw = RAW + b"other==1.0\n"
    blocked(propose([release("1.1")], raw), "pin_metadata_unavailable", raw)

    def outage(*args):
        raise RuntimeError("private credentials")

    result = propose([release("1.1"), release("1.2")], lookup=outage)
    blocked(result, "advisory_lookup_unavailable")
    assert "private" not in json.dumps(result[1])
    blocked(propose([release("1.1")], lookup=lambda _: None), "advisory_lookup_unavailable")


def test_unrelated_wheel_prevents_fallback_to_a_later_version():
    first = release("1.1")
    first["urls"][0]["filename"] = "other-1.1-py3-none-any.whl"
    blocked(propose([first, release("1.2")]), "release_identity_mismatch")


def test_proposal_can_be_independently_reparsed_by_ci(tmp_path):
    from scripts.ci_proposals import _rescan
    from scripts.python_locks import read_python_lock

    path = tmp_path / "requirements.txt"
    path.write_bytes(RAW)
    findings = [issue("1.1"), issue("1.2", identifier="OTHER")]
    original = read_python_lock(path)
    updated, evidence = propose([release("1.2")], rows=findings)
    assert updated != RAW

    class Provider:
        def checked(self, purl):
            assert purl == "pkg:pypi/demo@1.2"
            return []

    check = _rescan(path, updated, original, evidence, {"python_version": "3.11.9", "include_dev": True},
                    Provider(), tmp_path, findings)
    assert check["status"] == "passed" and len(check["removed"]) == 2
    assert path.read_bytes() == RAW


@pytest.mark.parametrize("raw", [
    RAW + b"-c sibling.txt", b"demo==1.0 --hash=sha256:x", b"demo==1.0\r\nDemo==1.0",
    b"# continuation\\\ndemo==1.0", b"demo==1.0\x0b", b"demo==1.0 ; python_version > '3'",
])
def test_unsupported_requirements_never_trigger_lookups(raw):
    result = propose([release("1.1")], raw, lookup=lambda _: pytest.fail("unexpected lookup"))
    blocked(result, "unsupported_requirements", raw)


def test_plan_and_input_hash_must_match_before_lookups():
    plan = build_plan([issue("1.1")], RAW)
    for field in ("status", "candidate_version", "pin_preview"):
        forged = copy.deepcopy(plan)
        forged["actions"][0][field] = "forged"
        with pytest.raises(ValueError):
            propose([], plan=forged, lookup=lambda _: pytest.fail("unexpected lookup"))
    with pytest.raises(ValueError):
        propose([], raw=RAW + b"# changed", plan=plan)
