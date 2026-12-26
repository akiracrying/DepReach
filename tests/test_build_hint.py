"""Maven and NuGet release advice stays an offline preview for one exact coordinate."""
from copy import deepcopy

import pytest

from scripts.remediation import build_plan, version_hint


_MAVEN = "pkg:maven/org.example/codec-core"
_NUGET = "pkg:nuget/Sample.Codec"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("A preview cannot run build tools or resolve package metadata")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo",
                      "subprocess.Popen", "os.system"):
        monkeypatch.setattr(operation, forbidden)


def _finding(purl, *hints, source="osv", identifier="TEST-1"):
    return {"purl": purl, "source": source, "cve": identifier, source + "_fix_versions": list(hints)}


def _actions(*rows):
    before = deepcopy(rows)
    plan = build_plan(list(rows), requirements=b"codec-core==1.2.3\nSample.Codec==1.2.3\n")
    assert before == rows and plan["schema_version"] == 1
    assert plan["mode"] == "dry_run" and plan["scope"] == "reported_findings_only"
    for action in plan["actions"]:
        assert action["verification"] == "not_run"
        assert not {"pin_preview", "pin_preview_unavailable", "command", "target_purl"} & action.keys()
    return {action["purl"]: action for action in plan["actions"]}


@pytest.mark.parametrize("prefix", [_MAVEN, _NUGET])
@pytest.mark.parametrize("candidate", ["2", "1.3", "1.2.10", "1.2.3.1", "999999999.0.0.999999999"])
def test_plain_stable_targets_keep_their_exact_spelling(prefix, candidate):
    purl = prefix + "@1.2.3"
    assert version_hint(purl, prefix, candidate) == candidate
    action = _actions(_finding(purl, candidate, candidate))[purl]
    assert action["candidate_version"] == candidate and action["status"] == "review_candidate"
    assert action["advisories"] == [{"id": "TEST-1", "osv_fix_versions": [candidate]}]


@pytest.mark.parametrize("prefix,current,candidate,eligible", [
    (_MAVEN, "1.2.3-RC1", "1.2.3", True),
    (_MAVEN, "1.2.3.Final", "1.2.3", False),
    (_MAVEN, "1.2.3.RELEASE", "1.2.3.0", False),
    (_MAVEN, "1.2.3-ga", "1.2.3.1", True),
    (_MAVEN, "1.2.3-SP1", "1.2.3", False),
    (_MAVEN, "1.2.3-SP1", "1.2.4", True),
    (_MAVEN, "1.2.3-private", "1.2.4", False),
    (_NUGET, "1.2.3-rc.2", "1.2.3", True),
    (_NUGET, "1.2.3-RC1%2Bbuild.55", "1.2.3.0", True),
    (_NUGET, "1.2.3%2Bbuild.42", "1.2.3.0", False),
    (_NUGET, "1.2.3%2Bbuild.42", "1.2.4", True),
    (_NUGET, "1.2.3.5", "1.2.3.4", False),
    (_NUGET, "1.2.3.5", "1.2.4", True),
])
def test_installed_version_uses_native_order(prefix, current, candidate, eligible):
    purl = prefix + "@" + current
    expected = candidate if eligible else None
    assert version_hint(purl, prefix, candidate) == expected
    item = _actions(_finding(purl, candidate))[purl]
    assert item["candidate_version"] == expected
    assert item["status"] == ("review_candidate" if eligible else "no_version_evidence")


@pytest.mark.parametrize("prefix", [_MAVEN, _NUGET])
@pytest.mark.parametrize("hint", [
    "1.2.3", "1.2.3.0", "1.2.2.999999999", "1.2", "1", "0", "99.99.9", "88.88.8", "99.99.9.0", "88.88.8.0",
    "02", "1.03", "1.2.04", "1.2.3.01", "2.00", "1.2.3.4.5", "1000000000", "1.2.1000000000",
    "1.2.4-rc1", "1.2.4.Final", "1.2.4%2Bbuild", "1.2.4+local", "1.2.4-SNAPSHOT", "1.2.4-ga", "1.2.4-sp",
    "1.2.4\n", " 1.2.4", "v2", "2.", ".2", "1..3", "1.2.*", "[1.2.4,)", ">=1.2.4", "1.2.４", "2" * 1000,
    "https://private.invalid/", "", None, 2, False, [], {},
])
def test_unusable_hints_do_not_create_advice(prefix, hint):
    purl = prefix + "@1.2.3"
    assert version_hint(purl, prefix, hint) is None
    item = _actions(_finding(purl, hint, source="vdb"))[purl]
    assert item["status"] == "no_version_evidence" and item["candidate_version"] is None
    assert item["advisories"] == [{"id": "TEST-1", "vdb_fix_versions": []}]


@pytest.mark.parametrize("prefix,wrong", [
    (_MAVEN, "pkg:maven/org.other/codec-core"),
    (_MAVEN, "pkg:maven/Org.example/codec-core"),
    (_MAVEN, "pkg:maven/org.example/Codec-core"),
    (_MAVEN, "pkg:maven/org.example/codec%2Dcore"),
    (_NUGET, "pkg:nuget/sample.CODEC"),
    (_NUGET, "pkg:nuget/Sample-Codec"),
    (_NUGET, "pkg:nuget/Sample%2ECodec"),
    (_NUGET, _MAVEN), (_MAVEN, _NUGET),
])
def test_release_prefix_must_match_the_complete_coordinate(prefix, wrong):
    purl = prefix + "@1.2.3"
    for value in (wrong, purl, prefix + "?type=jar", prefix + "#sub", None):
        assert version_hint(purl, value, "1.2.4") is None


@pytest.mark.parametrize("prefix", [_MAVEN, _NUGET])
@pytest.mark.parametrize("suffix", ["?type=jar", "?classifier=tests", "?os=linux", "#lib", "#sub/path"])
def test_even_matching_qualified_coordinates_are_not_build_advice(prefix, suffix):
    purl = prefix + "@1.2.3" + suffix
    assert version_hint(purl, prefix, "1.2.4") is None
    assert version_hint(purl, prefix + suffix, "1.2.4") is None
    item = _actions(_finding(purl, "1.2.4"))[purl]
    assert item["candidate_version"] is None and item["status"] == "no_version_evidence"


@pytest.mark.parametrize("prefix", [
    "pkg:maven/no-group", "pkg:maven/org/example/codec", "pkg:maven/org..example/codec",
    "pkg:maven/org.example/other%20codec", "pkg:maven/org.example/codec%2Dcore",
    "pkg:maven/" + "g" * 256 + "/codec", "pkg:maven/org.example/" + "c" * 256,
    "pkg:nuget/org/codec", "pkg:nuget/Sample..Codec", "pkg:nuget/Sample%2ECodec",
    "pkg:nuget/Sample%2BCodec", "pkg:nuget/other%20codec", "pkg:nuget/" + "c" * 101,
])
def test_invalid_or_noncanonical_package_identity_is_unsupported(prefix):
    assert version_hint(prefix + "@1.2.3", prefix, "1.2.4") is None


@pytest.mark.parametrize("purl,prefix", [
    ("pkg:nuget/Sample.Codec@1.2.3+build", _NUGET),
    ("pkg:nuget/Sample%2ECodec@1.2.3", _NUGET),
    ("pkg:maven/org.example/codec%2Dcore@1.2.3", _MAVEN),
])
def test_noncanonical_installed_identity_is_not_bypassed_by_a_canonical_prefix(purl, prefix):
    assert version_hint(purl, prefix, "1.2.4") is None
    item = _actions(_finding(purl, "1.2.4"))[purl]
    assert item["status"] == "no_version_evidence" and item["candidate_version"] is None


@pytest.mark.parametrize("prefix", [_MAVEN, _NUGET])
def test_all_sources_must_offer_nonconflicting_evidence(prefix):
    purl = prefix + "@1.2.3"
    osv = _finding(purl, "1.2.4")
    vdb = _finding(purl, "1.2.4", identifier="TEST-2", source="vdb")
    item = _actions(osv, vdb)[purl]
    assert item["candidate_version"] == "1.2.4"
    assert item["advisories"] == [{"id": "TEST-1", "osv_fix_versions": ["1.2.4"]},
                                  {"id": "TEST-2", "vdb_fix_versions": ["1.2.4"]}]
    for rows, reason in [
        ([_finding(purl, "1.2.4", "1.3.0")], "conflicting_versions"),
        ([_finding(purl, "1.2.4", "1.2.4.0")], "conflicting_versions"),
        ([osv, dict(vdb, vdb_fix_versions=["1.3.0"])], "conflicting_versions"),
        ([osv, dict(vdb, vdb_fix_versions=["1.2.4.0"])], "conflicting_versions"),
        ([osv, dict(vdb, vdb_fix_versions=[])], "no_version_evidence"),
        ([osv, dict(vdb, vdb_fix_versions=["99.99.9.0"])], "no_version_evidence"),
    ]:
        rejected = _actions(*rows)[purl]
        assert rejected["status"] == reason and rejected["candidate_version"] is None


@pytest.mark.parametrize("prefix", [_MAVEN, _NUGET])
@pytest.mark.parametrize("unusable", ["1.2.5-RC1", "99.99.9.0", "88.88.8", "1.02.5"])
def test_valid_number_does_not_hide_unusable_evidence_in_the_same_advisory(prefix, unusable):
    purl = prefix + "@1.2.3"
    for hints in ((unusable, "1.2.4"), ("1.2.4", unusable)):
        item = _actions(_finding(purl, *hints, source="vdb"))[purl]
        assert item["status"] in {"no_version_evidence", "conflicting_versions"}
        assert item["candidate_version"] is None


@pytest.mark.parametrize("prefix,other,blocked", [
    (_MAVEN, _MAVEN + "@1.2.4.Final", True),
    (_MAVEN, _MAVEN + "@1.2.4.0", True),
    (_MAVEN, _MAVEN + "@1.2.4-ga", True),
    (_MAVEN, _MAVEN + "@1.2.4-RC1", False),
    (_MAVEN, "pkg:maven/Org.example/codec-core@1.2.4", False),
    (_MAVEN, "pkg:maven/org.example/Codec-core@1.2.4", False),
    (_NUGET, "pkg:nuget/sample.CODEC@1.2.4", True),
    (_NUGET, "pkg:nuget/SAMPLE.CODEC@1.2.4.0%2Bbuild.55", True),
    (_NUGET, "pkg:nuget/Sample.Codec@1.2.4-rc1", False),
    (_NUGET, "pkg:nuget/Sample-Codec@1.2.4", False),
])
def test_known_advisory_for_equivalent_target_blocks_only_its_package(prefix, other, blocked):
    purl = prefix + "@1.2.3"
    current = _finding(purl, "1.2.4")
    different = _finding(other, identifier="TEST-OTHER", source="vdb")
    for rows in ((current, different), (different, current)):
        actions = _actions(*rows)
        assert set(actions) == {purl, other}
        assert actions[other]["status"] == "no_version_evidence"
        assert actions[purl]["status"] == ("candidate_has_findings" if blocked else "review_candidate")
        assert actions[purl]["candidate_version"] == (None if blocked else "1.2.4")


@pytest.mark.parametrize("prefix,noncanonical", [
    (_MAVEN, "pkg:maven/org.example/codec%2Dcore"),
    (_NUGET, "pkg:nuget/Sample%2ECodec"),
])
def test_noncanonical_record_cannot_borrow_the_first_advisory_coordinate(prefix, noncanonical):
    correct = _finding(prefix + "@1.2.3", "1.2.4")
    alias = _finding(noncanonical + "@1.2.3", "1.2.4", source="vdb", identifier="TEST-2")
    for rows in ((correct, alias), (alias, correct)):
        actions = _actions(*rows)
        assert actions and all(item["status"] == "no_version_evidence" and item["candidate_version"] is None
                               for item in actions.values())
        advisory, = [a for item in actions.values() for a in item["advisories"] if a["id"] == "TEST-2"]
        assert advisory["vdb_fix_versions"] == []


@pytest.mark.parametrize("prefix,alias", [
    (_MAVEN, _MAVEN + "@1.2.3.Final"),
    (_MAVEN, _MAVEN + "@1.2.3.0"),
    (_NUGET, "pkg:nuget/sample.CODEC@1.2.3"),
    (_NUGET, "pkg:nuget/Sample.Codec@1.2.3.0"),
    (_NUGET, "pkg:nuget/sample.CODEC@1.2.3.0%2Bbuild.55"),
])
@pytest.mark.parametrize("hints,status", [
    (["1.2.5"], "conflicting_versions"), (["1.2.4.0"], "conflicting_versions"),
    (["1.2.4", "1.2.5"], "conflicting_versions"), ([], "no_version_evidence"),
    (["88.88.8"], "no_version_evidence"), (["1.2.4"], "review_candidate"),
])
def test_aliases_keep_separate_actions_but_require_agreement_on_the_release(prefix, alias, hints, status):
    purl = prefix + "@1.2.3"
    original = _finding(purl, "1.2.4")
    sibling = _finding(alias, *hints, source="vdb", identifier="TEST-2")
    for rows in ((original, sibling), (sibling, original)):
        items = _actions(*rows)
        assert set(items) == {purl, alias}
        assert [a["id"] for a in items[purl]["advisories"]] == ["TEST-1"]
        assert [a["id"] for a in items[alias]["advisories"]] == ["TEST-2"]
        assert {item["status"] for item in items.values()} == {status}
        expected = "1.2.4" if status == "review_candidate" else None
        assert {item["candidate_version"] for item in items.values()} == {expected}


@pytest.mark.parametrize("prefix,other", [
    (_MAVEN, "pkg:maven/Org.example/codec-core@1.2.3"),
    (_MAVEN, _MAVEN + "@1.2.3?classifier=tests"),
    (_NUGET, "pkg:nuget/Sample-Codec@1.2.3"),
    (_NUGET, _NUGET + "@1.2.3#tools"),
])
def test_unrelated_installed_identity_cannot_suppress_an_advisory(prefix, other):
    purl = prefix + "@1.2.3"
    actions = _actions(_finding(purl, "1.2.4"), _finding(other, identifier="TEST-2"))
    assert actions[purl]["candidate_version"] == "1.2.4"
    assert actions[other]["status"] == "no_version_evidence"
