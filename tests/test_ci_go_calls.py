"""Static call evidence is distinct from Go package selection and runtime risk."""
import json

import pytest

from scripts import build_calls, ci, ci_html, watch
from tests.test_ci import read, write
from tests.test_ci_go_list import _APP, _HELPER, _API, _CODEC, _SECRET, _advisory, offline
from tests.test_go_capture import _fixture, _seal


pytestmark = pytest.mark.usefixtures("offline")


def _save(root, records, calls, review, *, advisory=None):
    raw, _, _, _ = _seal(records, calls, review)
    inventory = root / "inventory"
    inventory.mkdir()
    (inventory / "go-deps.json").write_bytes(raw)
    (root / "calls.json").write_bytes(json.dumps(calls).encode())
    targets = write(root / "review.json", review)
    db = write(root / "osv.json", [advisory or _advisory()])
    return [str(inventory), "--offline", "--advisories", str(db), "--go-calls", str(root / "calls.json"),
            "--go-reviewed-targets", str(targets), "-o", str(root / "report")]


@pytest.mark.parametrize("case,status,expected", [
    ("transitive", "reachable", 1), ("blank", "no_path_found", 1), ("interface", "unknown", 3),
    ("alias", "reachable", 1), ("mixed", "reachable", 3), ("other", "unsupported", 3),
    ("unrelated", "no_path_found", 1),
])
def test_go_calls_do_not_reclassify_inventory_or_close_risks(tmp_path, case, status, expected):
    records, calls, review = _fixture()
    advisory = _advisory()
    advisory["affected"][0]["ecosystem_specific"] = {"imports": [{"path": _CODEC}]}
    main, helper, _, _ = calls["functions"]
    if case in {"blank", "interface", "unrelated"}:
        main["calls"] = []
    if case == "unrelated":
        helper["gaps"] = ["reflection"]
    if case in {"interface", "mixed"}:
        main["gaps"] = ["interface_dispatch"]
    if case in {"other", "alias"}:
        review["targets"][0]["advisory"] = "CVE-2025-12345"
        if case == "alias":
            advisory["aliases"] = ["CVE-2025-12345"]
    argv = _save(tmp_path, records, calls, review, advisory=advisory)
    assert ci.main([*argv, "--fail-on", "any", "--require-complete"]) == expected
    out = tmp_path / "report"
    summary = read(out / "summary.json")
    assert summary["policy"]["triggered"] and summary["exit_code"] == expected
    project, = summary["projects"]
    analysis = project["go_calls"]
    assert analysis["counts"] == {status: 1} and analysis["build"] == review["build"]
    assert analysis["calls_sha256"] == review["calls_sha256"] and analysis["runtime_proven"] is False
    assert "Go static call review" in (out / "summary.md").read_text(encoding="utf-8")
    finding, = read(out / "findings.json")
    assert read(out / project["artifacts"] / "findings.json") == [finding]
    risk, = read(out / project["artifacts"] / "open-risks.json")
    assert risk["status"] == "open"
    assert finding["go_package_evidence"]["status"] == "imported"
    assert finding["go_package_evidence"]["calls_evaluated"] is False
    assert finding["reachability"]["is_reachable"] is None
    data = finding["go_call_evidence"]
    assert data["status"] == status and data["calls_evaluated"] is (status != "unsupported")
    assert data["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert data["runtime_proven"] is False
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["go_call_evidence"] == data and "codeFlows" not in result
    page = (out / "index.html").read_text(encoding="utf-8")
    assert "Go static call review" in page and "Calls and platform conditions were not assessed" not in page
    assert "linux/amd64" in page and "Tags prod" in page
    for path in out.rglob("*"):
        if path.is_file():
            assert _SECRET.encode() not in path.read_bytes()
    if status == "reachable":
        witness, = data["witnesses"]
        assert witness["advisory"] == review["targets"][0]["advisory"]
        assert witness["component_ref"] == "go-import:" + _CODEC
        assert [node["package"] for node in witness["steps"]] == [_APP, _HELPER, _API, _CODEC]
        assert [node["call_line"] for node in witness["steps"]] == [4, 4, 4, None]
        assert "Writer.Encode" in page
    else:
        assert data["witnesses"] == [] and "Writer.Encode" not in page
    if case == "transitive":
        fresh = tmp_path / "watch"
        assert watch.main([str(out), "--offline", "--advisories", str(tmp_path / "osv.json"), "-o", str(fresh)]) == 0
        row, = read(fresh / "findings.json")
        assert "go_call_evidence" not in row
        assert "go_calls" not in read(fresh / "summary.json")["projects"][0]


@pytest.mark.parametrize("case", ["digest", "inventory", "duplicate", "inside", "second", "conflict", "late"])
def test_go_call_rejections_do_not_publish_a_witness(tmp_path, case, monkeypatch):
    advisory = _advisory()
    if case == "conflict":
        advisory["affected"][0]["ecosystem_specific"] = {"imports": [{"path": "example.org/leaf/other"}]}
    args = _save(tmp_path, *_fixture(), advisory=advisory)
    calls = tmp_path / "calls.json"
    inventory = tmp_path / "inventory"
    if case == "digest":
        calls.write_bytes(calls.read_bytes() + b" ")
    elif case == "inventory":
        path = inventory / "go-deps.json"
        path.write_bytes(path.read_bytes() + b" ")
    elif case == "duplicate":
        catalog = tmp_path / "review.json"
        catalog.write_bytes(b'{"schema_version":1,' + catalog.read_bytes()[1:])
    elif case == "inside":
        copy = inventory / "calls.json"
        copy.write_bytes(calls.read_bytes())
        args[args.index(str(calls))] = str(copy)
    elif case == "second":
        (inventory / "go.mod").write_bytes(b"module example.org/app\n")
    elif case == "late":
        original = ci._matches

        def changed(*a, **kw):
            calls.write_bytes(calls.read_bytes() + b" ")
            return original(*a, **kw)

        monkeypatch.setattr(ci, "_matches", changed)
    assert ci.main(args) == 4
    out = tmp_path / "report"
    assert read(out / "summary.json")["errors"]
    for path in out.rglob("*"):
        if path.is_file():
            assert b"Writer.Encode" not in path.read_bytes()


@pytest.mark.parametrize("extra", [
    ["--go-calls", "a"], ["--go-reviewed-targets", "a"],
    ["--go-calls", "a", "--go-calls", "b", "--go-reviewed-targets", "c"],
    ["--go-calls", "a", "--go-reviewed-targets", "b", "--apply"],
    ["--go-calls", "a", "--go-reviewed-targets", "b", "--base-root", "c"],
    ["--go-calls", "a", "--mitigations", "policy"],
    ["--go-reviewed-targets", "b", "--mitigations", "policy"],
    ["--jvm-jars", "a", "--jvm-reviewed-targets", "b", "--mitigations", "policy"],
    ["--dotnet-il", "a", "--dotnet-reviewed-targets", "b", "--mitigations", "policy"],
])
def test_dedicated_call_review(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([str(tmp_path), "-o", str(tmp_path / "out"), *extra])
    assert exc.value.code == 2 and not (tmp_path / "out").exists()


def test_escape_rendered_symbols():
    data = build_calls.evidence([{"component_ref": "x", "advisory": "A", "steps": [
        {"package": "<img>", "symbol": "<script>", "line": 1, "call_line": None}]}], [], reviewed=True)
    html = ci_html._source_calls(data, "Go")
    assert "&lt;img&gt;" in html and "&lt;script&gt;" in html and "<script>" not in html


def test_bounded_walk_reports_limits_and_ignores_recursive_back_edges():
    def outgoing(n):
        return [(n, 1), (n + 1, 2)], []

    for option in ("depth", "node", "edge"):
        previous, gaps = build_calls.walk(0, outgoing, **{option + "_limit": 2})
        assert list(build_calls.trace(previous, 1)) == [(0, 2), (1, None)]
        assert gaps == {"call_" + option + "_limit"} and 3 not in previous
        assert build_calls.evidence([], gaps, reviewed=True)["is_reachable"] is None


def _critical_review(root, *, indirect=False):
    from tests.test_ci_go_list import _LEAF
    from tests.test_mitigations import _entry, _policy

    records, calls, review = _fixture()
    if indirect:
        calls["functions"][0].update(calls=[], gaps=["indirect_call"])
    advisory = _advisory()
    advisory["database_specific"]["severity"] = "CRITICAL"
    advisory["affected"][0]["ecosystem_specific"] = {"imports": [{"path": _CODEC}]}
    args = _save(root, records, calls, review, advisory=advisory)
    entry = _entry(purl=_LEAF, advisory=advisory["id"], review_by="2099-12-31")
    return [*args, "--fail-on", "critical", "--require-complete"], write(root / "policy.json", _policy(entry))


@pytest.mark.parametrize("case", ["missing", "duplicate_key", "duplicate_entry", "exemption", "inside", "changed",
                                  "second_build"])
def test_go_review_rejects_invalid_policy_or_build(tmp_path, monkeypatch, case):
    args, policy = _critical_review(tmp_path)
    data = read(policy)
    if case == "missing":
        policy = tmp_path / "missing.json"
    elif case == "duplicate_key":
        policy.write_bytes(b'{"schema_version":1,' + policy.read_bytes()[1:])
    elif case == "duplicate_entry":
        data["mitigations"].append(dict(data["mitigations"][0], upstream="fix_available"))
        write(policy, data)
    elif case == "exemption":
        data["mitigations"][0]["exempt"] = True
        write(policy, data)
    elif case == "inside":
        policy = write(tmp_path / "inventory/policy.json", data)
    elif case == "second_build":
        (tmp_path / "inventory/go.mod").write_bytes(b"module example.org/other\n")
    else:
        original = ci._matches

        def changed(*a, **kw):
            policy.write_bytes(policy.read_bytes().replace(b"payments", b"shipping"))
            return original(*a, **kw)

        monkeypatch.setattr(ci, "_matches", changed)
    assert ci.main([*args, "--mitigations", str(policy)]) == 4
    out = tmp_path / "report"
    assert read(out / "summary.json")["errors"]
    assert not (out / "project-0001/findings.json").exists()


@pytest.mark.parametrize("extra", [
    ["--mitigations", "other"], ["--mitigation-rule", "rule"], ["--apply"], ["--github-draft"],
    ["--verify-go"], ["--go-releases", "releases"], ["--new-only"], ["--base-root", "old"],
    ["--jvm-jars", "jars", "--jvm-reviewed-targets", "catalog"],
])
def test_go_policy_remains_a_dedicated_read_only_review(tmp_path, extra):
    args, policy = _critical_review(tmp_path)
    with pytest.raises(SystemExit) as exc:
        ci.main([*args, "--mitigations", str(policy), *extra])
    assert exc.value.code == 2 and not (tmp_path / "report").exists()


@pytest.mark.parametrize("with_policy", [False, True])
@pytest.mark.parametrize("extra,first", [
    ("--fail-on=never", False), ("--fail-on=never", True), ("--fail-on=critical", False),
])
def test_repeated_severity_threshold_cannot_override_go_critical(tmp_path, with_policy, extra, first):
    args, policy = _critical_review(tmp_path)
    if with_policy:
        args.extend(["--mitigations", str(policy)])
    with pytest.raises(SystemExit) as exc:
        ci.main([extra, *args] if first else [*args, extra])
    out = tmp_path / "report"
    assert exc.value.code == 2 and not out.exists()

    assert ci.main(args) == 1
    summary = read(out / "summary.json")
    assert summary["policy"]["fail_on"] == "critical" and summary["policy"]["triggered"]
    assert ("mitigations_sha256" in summary) is with_policy
    row, = read(out / "findings.json")
    assert row["severity"] == "CRITICAL" and row["go_call_evidence"]["status"] == "reachable"
