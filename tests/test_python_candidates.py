"""Exercise the bounded live-mode adapter using only synthetic transports."""
import copy
import json
import socket

import pytest

from scripts import python_candidates as candidates
from scripts.python_alternatives import propose_alternatives
from scripts.remediation import build_plan
from tests.test_python_alternatives import RAW, issue, release


SECRET = "never-forward-private-token"
URL = f"https://user:{SECRET}@example.invalid/private"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network expected")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)


def index(*versions, name="demo"):
    return {"meta": {"api-version": "1.4"}, "name": name, "versions": list(versions),
            "files": [{"url": URL, "filename": "../not-used.tar.gz"}]}


def collect(*, raw=RAW, actions=None, plan=None, fetch=None, lookup=None):
    if plan is None:
        plan = build_plan(actions if actions is not None else [issue("1.1")], raw)
    before = copy.deepcopy(plan)
    calls = []

    def project(url):
        calls.append(url)
        return fetch(url) if fetch else index("1.1", "1.2")

    def get(name, version):
        calls.append((name, version))
        return lookup(name, version) if lookup else release(version, name)

    records, stats = candidates.alternative_records(raw, plan, fetch=project, lookup_release=get)
    assert plan == before and SECRET not in json.dumps(stats)
    assert stats["requests"] == stats["index_requests"] + stats["release_requests"] == len(calls)
    assert len(calls) <= stats["max_requests"] == 32
    assert stats["max_versions_per_package"] == 8
    assert stats["scope"] == "bounded_pypi"
    if not records:
        assert stats["reason"]
    return records, stats, calls


def test_fixed_endpoint_preserves_max_boundary_then_ascends_only_in_same_branch():
    raw = b"Demo_pkg==1.0\nparent==4.5\n"
    plan = build_plan([issue("1.1", "2.0", name="demo-pkg"),
                       issue("1.3", name="demo-pkg", identifier="TEST-2", source="vdb")], raw)
    response = index("1.10", "1.1", "1.3", "2.0", "1.4", "1.4rc1", "1.3.dev0", "1.3.post1",
                     "1.4+local", "legacy", URL, name="demo-pkg")
    before = copy.deepcopy(response)

    def metadata(name, version):
        row = release(version, name.replace("-", "_"), dependencies=["demo-pkg>=1.4"] if name == "parent" else [])
        row["urls"][0]["url"] = URL
        row["info"]["home_page"] = URL
        return row

    records, stats, calls = collect(raw=raw, plan=plan, fetch=lambda _: response, lookup=metadata)
    assert response == before and SECRET not in json.dumps(records)
    assert calls == ["https://pypi.org/simple/demo-pkg/", ("parent", "4.5"),
                     ("demo-pkg", "1.3"), ("demo-pkg", "1.4"), ("demo-pkg", "1.10")]
    assert not stats["truncated"] and stats["reason"] is None
    checked = []
    result, evidence = propose_alternatives(raw, plan, release_records=records, python_version="3.11",
                                             lookup_findings=lambda purl: checked.append(purl) or [])
    assert result == b"Demo_pkg==1.4\nparent==4.5\n"
    assert checked == ["pkg:pypi/parent@4.5", "pkg:pypi/demo-pkg@1.3", "pkg:pypi/demo-pkg@1.4"]
    action, = evidence["actions"]
    assert action["minimum_version"] == "1.3" and action["candidate_version"] == "1.4"
    assert [row["fixed_version"] for row in action["advisory_floors"]] == ["1.1", "1.3"]


def test_pre_1_branch_and_yanked_minimum_not_silently_removed():
    raw = b"demo==0.4.0"
    plan = build_plan([issue("0.4.1", "0.5.0", installed="0.4.0")], raw)
    records, stats, calls = collect(raw=raw, plan=plan, fetch=lambda _: index("0.4.1", "0.4.2", "0.5.0", "1.0"),
                                    lookup=lambda name, v: release(v, name, yanked=v == "0.4.1"))
    assert calls[1:] == [("demo", "0.4.1"), ("demo", "0.4.2")]
    assert not stats["truncated"]
    result, evidence = propose_alternatives(raw, plan, release_records=records, python_version="3.11",
                                             lookup_findings=lambda _: [])
    assert result == b"demo==0.4.2"
    assert evidence["rejections"] == [{"versions": {"demo": "0.4.1"}, "reason": "release_yanked"}]


@pytest.mark.parametrize("actions,reason", [
    ([], "no_actions"), ([issue()], "no_version_evidence"), ([issue("2.0")], "no_same_branch_fix_hint"),
    ([issue("1.1", "1.2")], "ambiguous_fixed_branch"), ([issue("1.1"), issue("1.2")], "ambiguous_fixed_branch"),
    ([issue("1.1"), issue("1.2", source="vdb")], "ambiguous_fixed_branch"),
    ([issue("1.1"), issue("1.1.0", identifier="OTHER")], "ambiguous_release_identity"),
    ([issue("1.1"), issue("1.1.0", identifier="OTHER"), issue("1.2", identifier="THIRD")],
     "ambiguous_release_identity"),
    ([issue("1.1", name="other")], "no_matching_plain_pin"),
    ([issue("1.1", identifier=None)], "missing_advisory_identity"),
    ([{**issue("1.1"), "purl": "pkg:pypi/demo@1.0?repository_url=private"}], "no_matching_plain_pin"),
])
def test_bad_plan_or_branch_rejected_before_first_lookup(actions, reason):
    records, stats, calls = collect(actions=actions)
    assert not records and not calls and stats["reason"] == reason


@pytest.mark.parametrize("raw", [
    b"demo==1.0\n-r ../other", b"demo==1.0\nfoo-==2", b"demo==1.0\n# line \\\n",
    b"demo==1.0\n# \0secret", b"demo==1.0\nDemo==2.0", b"demo==1.0 --hash=sha256:123",
])
def test_unsupported_requirements_are_not_sent(raw):
    records, stats, calls = collect(raw=raw)
    assert not records and not calls and stats["reason"] == "unsupported_requirements"


def test_invalid_digest_or_rewritten_plan_rejected_before_disclosure():
    plan = build_plan([issue("1.1")], RAW)
    for field in ("requirements_sha256", "status", "candidate_version"):
        changed = copy.deepcopy(plan)
        target = changed if field == "requirements_sha256" else changed["actions"][0]
        target[field] = SECRET
        records, stats, calls = collect(plan=changed)
        assert not records and not calls and stats["reason"] == "invalid_plan"


@pytest.mark.parametrize("response", [
    None, [], {}, {**index("1.1"), "error": URL}, {**index("1.1"), "name": "other"},
    {**index("1.1"), "name": URL}, {**index("1.1"), "files": None},
    {**index("1.1"), "project-status": {"status": "quarantined", "reason": URL}},
    {**index("1.1"), "meta": {"api-version": "1.0"}}, {**index("1.1"), "meta": {"api-version": "2.0"}},
    index("1.1", None), index("1.1", "1.1"), index("1.1", "1.1.0"), index("1.1.0"),
    index("1.0", "1.2"), index("1.1", "1.2", "1.2.0"),
])
def test_invalid_incomplete_or_ambiguous_simple_metadata_discarded(response):
    records, _, calls = collect(fetch=lambda _: response)
    assert not records and calls == ["https://pypi.org/simple/demo/"]


@pytest.mark.parametrize("response", [
    None, {}, release("1.2", "other"), release("1.3"), release("1.2", yanked=None),
    release("1.2", requires_dist=None), release("1.2", requires_python="invalid"),
    release("1.2", dependencies=["x @ " + URL]), {**release("1.2"), "urls": []},
    {**release("1.2"), "urls": release("1.2", "other")["urls"]},
    {**release("1.2"), "urls": [{"packagetype": "bdist_wheel", "filename": URL, "yanked": False}]},
])
def test_bad_later_release_discards_even_an_already_collected_boundary(response):
    records, _, calls = collect(lookup=lambda name, v: release(v, name) if v == "1.1" else response)
    assert not records and len(calls) == 3


@pytest.mark.parametrize("stage", ["index", "release"])
def test_failed_transport_never_returns_a_partial_snapshot_or_logs_credentials(stage):
    def fail(*args):
        raise RuntimeError(URL)

    records, stats, _ = collect(fetch=fail if stage == "index" else None, lookup=fail)
    assert not records and stats["reason"] == f"{stage}_lookup_unavailable"


def test_index_window_preserves_first_eight_numeric_versions_only():
    versions = [f"1.{i}" for i in range(20, 0, -1)]
    records, stats, calls = collect(fetch=lambda _: index(*versions))
    assert len(records) == 8 and stats["truncated"] is True
    assert calls[1:] == [("demo", f"1.{i}") for i in range(1, 9)]


def test_global_budget_reserves_every_floor_and_uses_contiguous_ranks():
    names = ["p1", "p2", "p3", "p4"]
    raw = "".join(f"{n}==1.0\n" for n in names).encode()
    versions = [f"1.{i}" for i in range(1, 9)]
    records, stats, calls = collect(raw=raw, actions=[issue("1.1", name=n) for n in names],
                                    fetch=lambda url: index(*versions, name=url.split("/")[-2]))
    assert len(records) == 28 and stats["truncated"] and len(calls) == 32
    assert calls[4:] == [(name, f"1.{i}") for i in range(1, 8) for name in names]


def test_insufficient_budget_for_unchanged_pins_rejects_before_network():
    raw = RAW + b"".join(f"pin{i}==1\n".encode() for i in range(31))
    records, stats, calls = collect(raw=raw)
    assert not records and not calls and stats["reason"] == "request_limit" and stats["truncated"]


def test_missing_reverse_pin_metadata_discards_all_candidates():
    raw = RAW + b"api==2.0\n"
    records, stats, calls = collect(raw=raw, lookup=lambda name, v: release(v, name, requires_dist=None))
    assert not records and stats["reason"] == "incomplete_constraints"
    assert calls == ["https://pypi.org/simple/demo/", ("api", "2.0")]


def test_a_release_outside_the_window_is_never_treated_as_a_fix():
    plan = build_plan([issue("1.1")], RAW)
    records, stats, calls = collect(plan=plan, fetch=lambda _: index(*(f"1.{i}" for i in range(1, 10))),
                                    lookup=lambda name, v: release(v, name, yanked=v != "1.9"))
    assert stats["truncated"] and ("demo", "1.9") not in calls
    new, evidence = propose_alternatives(RAW, plan, release_records=records, python_version="3.11",
                                        lookup_findings=lambda _: pytest.fail("No usable candidate"))
    assert new == RAW and evidence["status"] == "blocked"
    assert evidence["actions"][0]["reasons"] == ["no_compatible_release"]


def test_source_archive_is_not_followed_or_used_as_a_wheel():
    plan = build_plan([issue("1.1")], RAW)

    def metadata(name, version):
        row = release(version, name)
        if version == "1.1":
            row["urls"] = [{"packagetype": "sdist", "url": URL}]
        return row

    records, stats, calls = collect(plan=plan, lookup=metadata)
    assert not stats["truncated"] and SECRET not in json.dumps(records)
    assert calls == ["https://pypi.org/simple/demo/", ("demo", "1.1"), ("demo", "1.2")]
    new, evidence = propose_alternatives(RAW, plan, release_records=records, python_version="3.11",
                                        lookup_findings=lambda _: [])
    assert new == b"demo==1.2\n"
    assert evidence["rejections"][0]["reason"] == "no_compatible_non_yanked_wheel"
