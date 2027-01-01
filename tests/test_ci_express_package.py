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


@pytest.mark.parametrize("case", ["missing", "fastapi", "target", "duplicate", "partial", "via", "apply"])
def test_reject_unrelated_options(tmp_path, offline, case):
    args = example(tmp_path)
    pins = options(args)
    routes = ["--routes", "express", "api.js", "app"]
    flags = {"missing": pins, "fastapi": ["--routes", "fastapi", "api.py", "app", *pins],
             "target": routes + pins + ["--route-target", "parse"], "duplicate": routes + pins * 2,
             "partial": routes + pins[:-1], "via": routes + pins + ["--route-via", "prepare"],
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
