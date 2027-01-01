"""Offline CI linkage of a reviewed npm export to exactly one installation."""
import json

import pytest

from scripts import ci
from scripts.npm_paths import instance_ref
from tests.test_ci import advisory, run, write
from tests.test_express_package_calls import CALLER, NESTED, TYPED, api, example, offline


def options(args):
    return ["--route-package", args["handler"], args["component_ref"],
            str(args["root"].parent / "targets.json"), args["catalog"].sha256, str(args["target_index"]),
            args["source_sha256"], args["inventory_sha256"], str(args["archive_cache"])]


@pytest.mark.parametrize("caller", [CALLER, TYPED])
def test_same_version_copies_preserve_gate(tmp_path, caller, offline):
    args = example(tmp_path, caller)
    write(tmp_path / "db.json", [advisory("npm", "demo")])
    root = args["root"]
    flags = ["--routes", "express", args["source"], "app", "--fail-on", "high"]
    before, original, baseline = run(root, *flags)
    assert before == 1 and "express_package_review" not in baseline
    findings = (original / "findings.json").read_bytes()
    row, = json.loads(findings)
    assert len(row["component_refs"]) == 2
    for name in ("exact", "auto", "nested"):
        if name == "auto":
            args["component_ref"] = "auto"
        if name == "nested":
            args["component_ref"] = instance_ref(NESTED)
        code, out, summary = run(root, *flags, *options(args), name=name)
        assert before == code and (out / "findings.json").read_bytes() == findings
        review = summary.pop("express_package_review")
        assert summary == baseline
        expected = api.review(**args)
        if name == "exact":
            explicit = review.copy()
        if name == "auto":
            assert review == explicit
        if name != "nested":
            assert review["status"] == "path_found", review
            assert review.pop("manifest") == row["manifest"]
            assert review.pop("finding_fingerprint") == row["fingerprint"]
        else:
            assert review["status"] == "unknown" and not review.get("path")
        assert review == expected


@pytest.mark.parametrize("change", ["source", "inventory", "catalog", "advisory", "missing", "nested_service"])
def test_changed_or_missing_evidence(tmp_path, offline, change):
    args = example(tmp_path)
    root = args["root"]
    record = advisory("npm", "demo")
    if change == "advisory":
        record["id"] = "OTHER-1"
    write(tmp_path / "db.json", [] if change == "missing" else [record])
    pins = options(args)
    if change == "source":
        (root / args["source"]).write_bytes(CALLER.encode() + b"// drift")
    elif change == "inventory":
        path = root / "package-lock.json"
        path.write_bytes(path.read_bytes() + b" ")
    elif change == "catalog":
        pins[4] = "0" * 64
    elif change == "nested_service":
        args["source"] = "other/api.js"
        (root / "other").mkdir()
        (root / args["source"]).write_bytes(CALLER.encode())
        for name in ("package.json", "package-lock.json"):
            (root / "other" / name).write_bytes((root / name).read_bytes())
    code, _, summary = run(root, "--routes", "express", args["source"], "app", *pins)
    review = summary["express_package_review"]
    assert code == 0 and review["status"] == "unknown" and not review.get("path")
    assert "finding_fingerprint" not in review


@pytest.mark.parametrize("case", ["missing", "fastapi", "target", "duplicate", "partial", "via", "invalid", "mixed", "apply"])
def test_reject_unrelated_options(tmp_path, offline, case):
    args = example(tmp_path)
    pins = options(args)
    routes = ["--routes", "express", "api.js", "app"]
    flags = {"missing": pins, "fastapi": ["--routes", "fastapi", "api.py", "app", *pins],
             "target": routes + pins + ["--route-target", "parse"], "duplicate": routes + pins * 2,
             "partial": routes + pins[:-1], "via": routes + pins + ["--route-via", "prepare"] * 2,
             "invalid": routes + pins + ["--route-via", "obj.prepare"],
             "mixed": routes + pins + ["--route-via", "prepare", "--route-import", "a", "b", "c", "d", "e"],
             "apply": routes + pins + ["--apply"]}[case]
    with pytest.raises(SystemExit) as exc:
        run(args["root"], *flags)
    assert exc.value.code == 2 and not (tmp_path / "out").exists()

@pytest.mark.parametrize("change", ["duplicate", "fingerprint", "path", "matched", "project"])
def test_ambiguous_or_inconsistent_scan_binding(tmp_path, offline, change):
    args = example(tmp_path)
    write(tmp_path / "db.json", [advisory("npm", "demo")])
    _, out, summary = run(args["root"])
    rows = json.loads((out / "findings.json").read_bytes())
    projects = summary["projects"]
    catalog = args.pop("catalog")
    args.update(catalog_path=tmp_path / "targets.json", catalog_sha256=catalog.sha256)
    assert ci._package_review(projects=projects, rows=rows, **args)["status"] == "path_found"
    if change == "duplicate":
        rows.append(rows[0])
    elif change == "fingerprint":
        rows[0]["fingerprint"] = "0" * 64
    elif change == "path":
        rows[0]["installation_paths"][0]["steps"] = []
    elif change == "matched":
        rows[0]["source_records"][0]["matched"] = False
    else:
        projects[0]["input_sha256"] = "0" * 64
    result = ci._package_review(projects=projects, rows=rows, **args)
    assert result["status"] == "unknown" and "finding_fingerprint" not in result


@pytest.mark.parametrize("drift", [False, True])
def test_nested_typescript_cli(tmp_path, monkeypatch, offline, drift):
    import sys

    import depreach

    args = example(tmp_path, TYPED)
    source = "src/server.ts"
    (args["root"] / "src").mkdir()
    (args["root"] / source).write_bytes(TYPED.encode() + (b"// changed" if drift else b""))
    snapshot = write(tmp_path / "db.json", [advisory("npm", "demo")])
    out = tmp_path / "report"
    monkeypatch.setattr(sys, "argv", [
        "depreach", "ci", str(args["root"]), "--offline", "--advisories", str(snapshot),
        "--output", str(out), "--routes", "express", source, "app", *options(args), "--fail-on", "high"])
    assert depreach.main() == 1
    review = json.loads((out / "summary.json").read_bytes())["express_package_review"]
    if drift:
        assert review["status"] == "unknown" and not review.get("path")
        return
    assert review["status"] == "path_found", review
    assert review["path"][0]["source"] == source
    assert review["source_sha256"] == args["source_sha256"]
    row, = json.loads((out / "findings.json").read_bytes())
    assert review["finding_fingerprint"] == row["fingerprint"]


@pytest.mark.parametrize("case", ["exact", "nested", "shadow", "computed"])
def test_namespace_cli_binding(tmp_path, monkeypatch, offline, case):
    import sys

    import depreach
    from tests.test_express_package_calls import NAMESPACE

    caller = {"shadow": NAMESPACE.replace("submit(req)", "submit(codec)"),
              "computed": NAMESPACE.replace("codec.parse", 'codec["parse"]')}.get(case, NAMESPACE)
    args = example(tmp_path, caller)
    if case == "nested":
        args["component_ref"] = instance_ref(NESTED)
    snapshot = write(tmp_path / "db.json", [advisory("npm", "demo")])
    flags = ["--routes", "express", args["source"], "app", "--fail-on", "high"]
    before, original, baseline = run(args["root"], *flags)
    out = tmp_path / "review"
    monkeypatch.setattr(sys, "argv", [
        "depreach", "ci", str(args["root"]), "--offline", "--advisories", str(snapshot),
        "--output", str(out), *flags, *options(args)])
    assert depreach.main() == before == 1
    summary = json.loads((out / "summary.json").read_bytes())
    review = summary.pop("express_package_review")
    assert summary == baseline
    findings = (out / "findings.json").read_bytes()
    assert findings == (original / "findings.json").read_bytes()
    row, = json.loads(findings)
    assert len(row["component_refs"]) == 2
    if case == "exact":
        assert review["status"] == "path_found"
        assert review["calls"][0]["local"] == "codec.parse"
        assert review["component_ref"] == args["component_ref"]
        assert review["finding_fingerprint"] == row["fingerprint"]
    else:
        assert review["status"] == "unknown" and "finding_fingerprint" not in review


def test_auto_without_resolvable_export(tmp_path, offline):
    args = example(tmp_path, export="./missing.js")
    args["component_ref"] = "auto"
    write(tmp_path / "db.json", [advisory("npm", "demo")])
    code, out, summary = run(args["root"], "--routes", "express", args["source"], "app",
                             "--fail-on", "high", *options(args))
    row, = json.loads((out / "findings.json").read_bytes())
    assert code == 1 and len(row["component_refs"]) == 2
    review = summary["express_package_review"]
    assert review["status"] == "unknown" and review["reasons"] == ["package_resolution_failed"]
    assert "finding_fingerprint" not in review and not review.get("path")


def test_auto_index_uses_matched_record_in_root_project(tmp_path, offline):
    from dataclasses import asdict
    from tests.test_node_reviewed import load

    args = example(tmp_path)
    target = asdict(args["catalog"].targets[0])
    args["catalog"] = load(tmp_path, dict(target, advisory="CVE-2000-0001"),
                           dict(target, purl="pkg:npm/demo@1.0.1"), target, dict(target, advisory="OTHER-2"))
    write(tmp_path / "db.json", [advisory("npm", "demo")])
    args.update(component_ref="auto", target_index=3)
    flags = ["--routes", "express", args["source"], "app", "--fail-on", "high"]
    before, original, baseline = run(args["root"], *flags, *options(args))
    args["target_index"] = "auto"
    code, out, summary = run(args["root"], *flags, *options(args), name="automatic")
    assert code == before == 1 and summary == baseline
    assert (out / "findings.json").read_bytes() == (original / "findings.json").read_bytes()
    review = summary["express_package_review"]
    assert review["status"] == "path_found" and review["target_index"] == 3
    assert review["component_ref"] == instance_ref("node_modules/demo")
    assert review["target"] == target


@pytest.mark.parametrize("case", ["ambiguous", "alias", "version", "catalog", "inventory", "source", "nested"])
def test_auto_target_withheld(tmp_path, offline, case):
    from dataclasses import asdict
    from tests.test_node_reviewed import load

    args = example(tmp_path, TYPED)
    write(tmp_path / "db.json", [advisory("npm", "demo")])
    target = asdict(args["catalog"].targets[0])
    if case == "ambiguous":
        args["catalog"] = load(tmp_path, target, dict(target, relative_file="other.js"))
    elif case == "alias":
        args["catalog"] = load(tmp_path, dict(target, advisory="CVE-2000-0001"))
    elif case == "version":
        args["catalog"] = load(tmp_path, dict(target, purl="pkg:npm/demo@1.0.1"))
    args.update(component_ref="auto", target_index="auto")
    pins = options(args)
    if case in {"catalog", "inventory", "source"}:
        pins[{"catalog": 4, "inventory": 7, "source": 6}[case]] = "0" * 64
    elif case == "nested":
        pins[2] = instance_ref(NESTED)
    code, _, summary = run(args["root"], "--routes", "express", args["source"], "app", *pins)
    review = summary["express_package_review"]
    assert code == 0 and review["status"] == "unknown"
    assert not review.get("path") and "finding_fingerprint" not in review
    if case == "ambiguous":
        args["target_index"] = 1
        _, _, explicit = run(args["root"], "--routes", "express", args["source"], "app",
                             *options(args), name="explicit")
        assert explicit["express_package_review"]["status"] == "path_found"


def test_auto_index_ignores_nested_manifest_and_unmatched_record(tmp_path, offline):
    args = example(tmp_path)
    project = dict(manifest="package-lock.json", provider="npm", status="scanned",
                   input_sha256=args["inventory_sha256"], completeness="complete", lookup_issues=[])
    record = dict(id="TEST-1", matched=True)
    row = dict(manifest="other/package-lock.json", source="osv", purl=args["catalog"].targets[0].purl,
               source_records=[record])
    for candidate in (row, dict(row, manifest=project["manifest"], source_records=[dict(record, matched=False)])):
        with pytest.raises(ValueError):
            ci._package_target_index([project], [candidate], args["catalog"], args["inventory_sha256"])


@pytest.mark.parametrize("case", ["valid", "stale", "nested"])
def test_ci_package_helper(tmp_path, offline, case):
    from tests.test_express_package_calls import NS_TYPED, through_helper

    caller = through_helper(NS_TYPED, "codec.parse")
    args = example(tmp_path, caller)
    args.update(component_ref=instance_ref(NESTED) if case == "nested" else "auto", target_index="auto")
    if case == "stale":
        (args["root"] / args["source"]).write_bytes(caller.replace("codec.parse", "codec.other").encode())
    write(tmp_path / "db.json", [advisory("npm", "demo")])
    flags = ["--routes", "express", args["source"], "app", "--fail-on", "high"]
    before, original, baseline = run(args["root"], *flags)
    code, out, summary = run(args["root"], *flags, *options(args), "--route-via", "prepare", name="via")
    review = summary.pop("express_package_review")
    assert summary == baseline and code == before == 1
    findings = (out / "findings.json").read_bytes()
    assert findings == (original / "findings.json").read_bytes()
    if case != "valid":
        assert review["status"] == "unknown" and not review.get("calls") and "finding_fingerprint" not in review
        return
    row, = json.loads(findings)
    assert len(row["component_refs"]) == 2 and review.pop("finding_fingerprint") == row["fingerprint"]
    assert review.pop("manifest") == row["manifest"]
    assert [edge["local"] for edge in review["calls"]] == ["prepare", "codec.parse"]
    args["target_index"] = 1
    assert review == api.review(**args, via="prepare")


@pytest.mark.parametrize("case,expected", [
    ("direct", "Found a direct static call to the reported npm installation."),
    ("helper", "Found a static path through one local helper to the reported npm installation (2 calls)."),
    ("unknown", "The static call path is unknown."),
    ("unsupported", "This static call review is unsupported."),
])
def test_package_markdown_cli(tmp_path, monkeypatch, offline, case, expected):
    import sys

    import depreach
    from tests.test_express_package_calls import VIA

    caller = (VIA if case == "helper" else CALLER).replace("/items", "/private-route")
    args = example(tmp_path, caller, kind="commonjs" if case == "unsupported" else "module")
    args.update(component_ref=instance_ref(NESTED) if case == "unknown" else "auto", target_index="auto")
    snapshot = write(tmp_path / "db.json", [advisory("npm", "demo")])
    flags = ["--routes", "express", args["source"], "app", "--fail-on", "high"]
    before, original, baseline = run(args["root"], *flags)
    original_text = (original / "summary.md").read_text(encoding="utf-8")
    assert "Express npm" not in original_text
    out = tmp_path / "review"
    via = ["--route-via", "prepare"] if case == "helper" else []
    monkeypatch.setattr(sys, "argv", [
        "depreach", "ci", str(args["root"]), "--offline", "--advisories", str(snapshot),
        "--output", str(out), *flags, *options(args), *via])
    assert depreach.main() == before == 1
    summary = json.loads((out / "summary.json").read_bytes())
    review = summary.pop("express_package_review")
    assert summary == baseline
    assert (out / "findings.json").read_bytes() == (original / "findings.json").read_bytes()
    text = (out / "summary.md").read_text(encoding="utf-8")
    assert text == original_text + (
        "\n### Express npm review\n\n" + expected + "\n"
        "Runtime execution and exploitability remain unverified. "
        "See `express_package_review` in `summary.json` for evidence and limitations.\n")
    assert all(value not in text for value in ("/private-route", "api.js", "TEST-1", "node_modules", "submit"))
    hostile = "[run](https://example.invalid)\n## forged\n```\n::error::\x1b[31m"
    review.update(manifest=hostile, component_ref=hostile, reasons=[hostile], limitations=[hostile],
                  routes=[{"route": hostile}], target={"advisory": hostile})
    for call in review.get("calls", []):
        call.update(caller=hostile, source=hostile, local=hostile)
    assert ci._markdown(dict(summary, express_package_review=review)) == text
    review["status"] = hostile
    assert hostile not in ci._markdown(dict(summary, express_package_review=review))


@pytest.mark.parametrize("value", [None, [], {"status": ["path_found"]}, {"status": "path_found"},
                                    {"status": "path_found", "runtime_proven": False,
                                     "finding_fingerprint": "a" * 64, "calls": [{}] * 1000, "path": [{}] * 1001}])
def test_malformed_review_markdown_abstains(value):
    assert ci._express_package_summary(value) == "The static call path is unknown."
