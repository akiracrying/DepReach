"""Verify the opam call projection, policy and persistence without a compiler."""
from pathlib import Path

import pytest

from scripts import ci, watch
from tests.ocaml_fixtures import PURL, prepare, read, write
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
_CASES = {
    "transitive": ("reachable", []),
    "direct": ("reachable", []),
    "unused": ("no_path_found", []),
    "deferred": ("unknown", ["deferred_argument"]),
    "higher": ("unknown", ["higher_order"]),
    "partial": ("unknown", ["partial_application"]),
    "missing": ("unknown", ["unresolved_call"]),
    "unrelated": ("unsupported", ["no_reviewed_ocaml_target"]),
}


@pytest.mark.parametrize("case", _CASES)
def test_selected_ocaml_calls(tmp_path, case):
    argv = prepare(tmp_path, case)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    summary = read(saved / "summary.json")
    project, = summary["projects"]
    row, = read(saved / "findings.json")
    assert summary["exit_code"] == 1 and project["update"] == "not_requested"
    assert row["purl"] == PURL and row["reachability"]["status"] == "unsupported"
    assert row["reachability"]["is_reachable"] is None
    status, gaps = _CASES[case]
    proof = row["ocaml_call_evidence"]
    stats = project["ocaml_calls"]
    assert stats["counts"] == {status: 1} and proof["status"] == status and proof["reasons"] == gaps
    assert proof["runtime_proven"] is stats["runtime_proven"] is False
    assert proof["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert proof["calls_evaluated"] is (status != "unsupported")
    assert stats["unmatched_reviews"] == int(case == "unrelated")
    results, = read(saved / "results.sarif")["runs"][0]["results"]
    assert results["properties"]["ocaml_call_evidence"] == proof
    html = (saved / "index.html").read_text(encoding="utf-8")
    assert "OCaml static call review" in (saved / "summary.md").read_text(encoding="utf-8")
    assert "OCaml static call review" in html and "typed units" in html and "/sensitive/" not in html
    if status == "reachable":
        witness, = proof["witnesses"]
        edge = [(2, "Main", "@init", 0), (None, "Codec", "bad", 1)]
        if case == "transitive":
            edge.insert(1, (1, "Gateway", "forward", 1))
        assert [(n["call_line"], n["module"], n["name"], n["arity"]) for n in witness["steps"]] == edge
        assert witness["component_ref"] == row["component_refs"][0]
        assert all(f"{m}.{f}/{a}" in html for _, m, f, a in edge)
        assert "Call at line 2" in html and "Interface digest" in html
        assert stats["visited"] == len(edge)
    else:
        assert not proof["witnesses"] and "Codec.bad/1" not in html
    snapshot = str(tmp_path / "osv.json")
    out = tmp_path / "refresh"
    assert watch.main([str(saved), "--offline", "--previous-advisories", snapshot,
                       "--advisories", snapshot, "-o", str(out)]) == 0
    assert not read(out / "watch.json")["events"]
    current, = read(out / "findings.json")
    assert current["dependency_paths"] == row["dependency_paths"]
    assert "ocaml_call_evidence" not in current
    assert "ocaml_calls" not in read(out / "summary.json")["projects"][0]


@pytest.mark.parametrize("option", ["--opam-build", "--ocaml-reviewed-targets", "--ocaml-calls"])
@pytest.mark.parametrize("repeat", [True, False])
def test_review_requires_exactly_one_of_each_input(tmp_path, option, repeat):
    argv = prepare(tmp_path)
    index = argv.index(option)
    if repeat:
        argv.extend(argv[index:index + 2])
    else:
        del argv[index:index + 2]
    with pytest.raises(SystemExit) as exc:
        ci.main(argv)
    assert exc.value.code == 2 and not (tmp_path / "out").exists()


@pytest.mark.parametrize("option", [("--apply",), ("--exclude-dev",), ("--base-root", "untrusted"),
                                    ("--python-entrypoint", "app:main"), ("--julia-calls", "other")])
def test_opam_call_review_is_a_dedicated_read_only_scan(tmp_path, option):
    with pytest.raises(SystemExit) as exc:
        ci.main([*prepare(tmp_path), *option])
    assert exc.value.code == 2 and not (tmp_path / "out").exists()


def test_stale_review_refuses_provider_before_scanning(tmp_path, monkeypatch):
    argv = prepare(tmp_path)
    path = tmp_path / "calls.json"
    capture = read(path)
    capture["modules"][0]["functions"][0]["body"] = {"kind": "pure"}
    write(path, capture)
    monkeypatch.setattr(ci, "Advisories", lambda *a, **k: pytest.fail("unexpected provider"))
    assert ci.main(argv) == 4
    report = read(tmp_path / "out/summary.json")
    assert report["errors"][0]["stage"] == "ocaml_calls" and not report["projects"]
