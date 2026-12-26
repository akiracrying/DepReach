"""Exercise the offline CI review from two authored wheels to portable reports."""
import base64
import csv
import hashlib
import io
import json
import zipfile

import pytest
from packaging.markers import default_environment

from scripts import ci
from tests.test_ci import advisory, read, write


_CVE = "CVE-2099-1111"
_INNER = b"def run(value):\n    return value  # private-inner-source\n"
_OUTER = b"from inner.core import run\n\ndef forward(value):\n    return run(value)  # private-outer-source\n"
_APP = b"from outer.api import forward\n\ndef main():\n    return forward('private-app-argument')\n"
_PINS = b"outer==1.0.0\ninner==1.0.0\n"
_OPTIONS = ("--python-reviewed-targets", "--python-wheel-cache", "--python-entrypoint")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _wheel(cache, name, module, source, requires=""):
    """Write a pure Python archive without invoking a backend or installer."""
    path = cache / f"{name}-1.0.0-py3-none-any.whl"
    info = f"{name}-1.0.0.dist-info"
    files = {
        f"{name}/__init__.py": b"",
        f"{name}/{module}.py": source,
        f"{info}/METADATA": (
            f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0.0\nRequires-Python: >=3.10\n{requires}\n"
        ).encode(),
        f"{info}/WHEEL": (
            b"Wheel-Version: 1.0\nGenerator: depreach-fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n\n"
        ),
    }
    record = io.StringIO(newline="")
    writer = csv.writer(record, lineterminator="\n")
    for filename, data in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        writer.writerow((filename, "sha256=" + digest, len(data)))
    writer.writerow((f"{info}/RECORD", "", ""))
    files[f"{info}/RECORD"] = record.getvalue().encode()
    with zipfile.ZipFile(path, "x") as archive:
        for filename, data in files.items():
            entry = zipfile.ZipInfo(filename, (2025, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data)
    return {"purl": f"pkg:pypi/{name}@1.0.0", "filename": path.name, "sha256": _sha(path.read_bytes())}


@pytest.fixture
def project(tmp_path, monkeypatch):
    # Windows CPython can query the OS through a shell on first use.
    default_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("No network, package installation or project execution is permitted")

    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    root = tmp_path / "checkout"
    root.mkdir()
    (root / "requirements.txt").write_bytes(_PINS)
    (root / "app.py").write_bytes(_APP)
    cache = tmp_path / "trusted-wheels"
    cache.mkdir()
    outer = _wheel(cache, "outer", "api", _OUTER, "Requires-Dist: inner==1.0.0\n")
    inner = _wheel(cache, "inner", "core", _INNER)
    target = {"advisory": _CVE, "purl": inner["purl"], "relative_file": "inner/core.py",
              "qualified_name": "inner.core.run", "line": 1, "module_source_sha256": _sha(_INNER),
              "reference": "https://example.org/advisory"}
    write(tmp_path / "catalog.json", {"schema": 1, "wheels": [outer, inner], "targets": [target]})
    write(tmp_path / "db.json", [{**advisory(name="inner"), "aliases": [_CVE]}])
    return root


def _args(root, out, *, review=True, entrypoint="app.main", threshold="never"):
    args = [str(root), "--offline", "--advisories", str(root.parent / "db.json"), "--fail-on", threshold,
            "-o", str(out)]
    if review:
        args.extend(["--python-reviewed-targets", str(root.parent / "catalog.json"),
                     "--python-wheel-cache", str(root.parent / "trusted-wheels"),
                     "--python-entrypoint", entrypoint])
    return args


def _private_data_absent(out):
    base = out.parent
    forbidden = [str(base), base.as_posix(), json.dumps(str(base))[1:-1],
                 "private-app-argument", "private-outer-source", "private-inner-source", "private-catalog-value",
                 "from outer.api import", "from inner.core import", "def run(value)", "_verified_modules"]
    for path in out.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert not any(token.encode() in data for token in forbidden), path.relative_to(out)


def _scan(root, output="report", *, review=True, entrypoint="app.main", threshold="never"):
    out = root.parent / output
    code = ci.main(_args(root, out, review=review, entrypoint=entrypoint, threshold=threshold))
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == (1 if threshold == "high" else 0), summary
    assert summary["versions_checked"] == 2 and summary["findings"] == 1 and not summary["errors"]
    _private_data_absent(out)
    assert (root / "requirements.txt").read_bytes() == _PINS
    assert not list(root.rglob("__pycache__"))
    row, = read(out / "findings.json")
    project, = summary["projects"]
    assert read(out / project["artifacts"] / "findings.json") == [row]
    assert row["purl"] == "pkg:pypi/inner@1.0.0" and row["cve"] == _CVE
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    result, = read(out / "results.sarif")["runs"][0]["results"]
    props = result["properties"]
    assert props["reachability"] == row["reachability"] and "codeFlows" not in result
    assert props["isReachable"] is None and props["reachabilityStatus"] == "unsupported"
    html = (out / "index.html").read_text(encoding="utf-8")
    if review:
        evidence = row["reviewed_static_evidence"]
        assert props["reviewedStaticEvidence"] == evidence
        assert project["static_evidence"]["counts"] == {evidence["status"]: 1}
        assert "reviewed_python_analysis_unavailable" not in evidence["reasons"]
    else:
        assert "reviewedStaticEvidence" not in props and "reviewed_static_evidence" not in row
        assert "Reviewed Python evidence" not in html
    return row, html


def test_plain_ci_never_discovers_trusted_wheels_implicitly(project):
    _scan(project, review=False)


@pytest.mark.parametrize("threshold,identity", [("never", _CVE), ("high", "TEST-1")])
def test_reviewed_application_path_through_two_wheels_preserves_policy(project, threshold, identity):
    path = project.parent / "catalog.json"
    catalog = read(path)
    catalog["targets"][0]["advisory"] = identity
    write(path, catalog)
    original, _ = _scan(project, "ordinary", review=False, threshold=threshold)
    row, html = _scan(project, threshold=threshold)
    evidence = row.pop("reviewed_static_evidence")
    assert row == original
    assert evidence["status"] == "reviewed_static_path", evidence
    assert not evidence["runtime_proven"] and not evidence["conditions_evaluated"]
    assert evidence["is_reachable"] is None and evidence["catalog_sha256"] == _sha(path.read_bytes())
    witness, = evidence["witnesses"]
    assert witness["entry"] == "app.main" and witness["advisory"] == identity
    assert witness["component_ref"] == row["component_refs"][0]
    assert witness["wheel_sha256"] == catalog["wheels"][1]["sha256"] and witness["definition_line"] == 1
    first, final = witness["steps"]
    assert first["caller"]["symbol"] == "app.main" and first["caller"]["relative_file"] == "app.py"
    assert first["caller"]["module_source_sha256"] == _sha(_APP)
    assert first["target"]["symbol"] == final["caller"]["symbol"] == "outer.api.forward"
    assert first["target"]["purl"] == "pkg:pypi/outer@1.0.0"
    assert first["target"]["module_source_sha256"] == final["caller"]["module_source_sha256"] == _sha(_OUTER)
    assert final["target"]["symbol"] == "inner.core.run"
    assert final["target"]["purl"] == row["purl"] and final["target"]["relative_file"] == "inner/core.py"
    assert final["target"]["module_source_sha256"] == _sha(_INNER)
    assert "Reviewed Python evidence · static path" in html and "Reviewed npm evidence" not in html
    assert html.index("app.main") < html.index("outer.api.forward") < html.index("inner.core.run")


@pytest.mark.parametrize("case", [
    "shadow", "module_digest", "target_line", "target_symbol", "entrypoint", "unused_import", "unused_helper",
    "wheel_digest", "missing_wheel", "wrong_outer_version", "other_advisory", "ambiguous_alias",
])
def test_unconfirmed_path_keeps_the_match_and_never_promotes_a_verdict(project, case):
    path = project.parent / "catalog.json"
    catalog = read(path)
    target = catalog["targets"][0]
    entrypoint = "app.main"
    if case == "shadow":
        # Identical local bytes do not establish that the call targets the reviewed wheel.
        local = project / "inner"
        local.mkdir()
        (local / "__init__.py").write_bytes(b"")
        (local / "core.py").write_bytes(_INNER)
    elif case == "module_digest":
        target["module_source_sha256"] = "a" * 64
    elif case == "target_line":
        target["line"] = 2
    elif case == "target_symbol":
        target["qualified_name"] = "inner.core.other"
    elif case == "entrypoint":
        entrypoint = "app.missing"
    elif case == "unused_import":
        (project / "app.py").write_bytes(b"from outer.api import forward\n\ndef main():\n    return 0\n")
    elif case == "unused_helper":
        (project / "app.py").write_bytes(_APP.replace(b"def main", b"def helper") + b"\ndef main():\n    return 0\n")
    elif case == "wheel_digest":
        catalog["wheels"][0]["sha256"] = "b" * 64
    elif case == "wrong_outer_version":
        catalog["wheels"][0].update(purl="pkg:pypi/outer@1.0.1", filename="outer-1.0.1-py3-none-any.whl")
    elif case == "other_advisory":
        target["advisory"] = "CVE-2099-2222"
    elif case == "ambiguous_alias":
        catalog["targets"].append({**target, "advisory": "TEST-1"})
    else:
        wheel = project.parent / "trusted-wheels" / catalog["wheels"][0]["filename"]
        wheel.rename(wheel.with_suffix(".missing"))
    write(path, catalog)
    original, _ = _scan(project, "ordinary", review=False, threshold="high")
    row, html = _scan(project, entrypoint=entrypoint, threshold="high")
    evidence = row.pop("reviewed_static_evidence")
    assert row == original
    assert evidence["status"] == ("unsupported" if case == "other_advisory" else "unknown")
    assert not evidence["witnesses"] and evidence["reasons"]
    if case in {"missing_wheel", "wheel_digest"}:
        assert "reviewed_python_wheel_unverified" in evidence["reasons"]
    if case == "wrong_outer_version":
        assert "reviewed_python_incomplete_wheel_set" in evidence["reasons"]
    if case == "module_digest":
        stats = read(project.parent / "report/summary.json")["projects"][0]["static_evidence"]
        assert "reviewed_python_module_mismatch" in evidence["reasons"]
        assert stats["status"] == "incomplete" and "reviewed_python_module_mismatch" in stats["reasons"]
    assert "Reviewed Python evidence · static path" not in html


def test_malformed_catalog_never_produces_a_partial_success(project):
    (project.parent / "catalog.json").write_bytes(b'{"schema": 1, "private-catalog-value": ')
    out = project.parent / "bad-catalog"
    assert ci.main(_args(project, out)) == 4
    summary = read(out / "summary.json")
    assert summary["status"] == "error" and summary["errors"] and summary["exit_code"] == 4
    _private_data_absent(out)


def test_unconfirmed_target_does_not_change_another_findings_evidence(project):
    path = project.parent / "catalog.json"
    catalog = read(path)
    catalog["targets"][0]["module_source_sha256"] = "a" * 64
    catalog["targets"].append({
        "advisory": "CVE-2099-3333", "purl": catalog["wheels"][0]["purl"], "relative_file": "outer/api.py",
        "qualified_name": "outer.api.forward", "line": 3, "module_source_sha256": _sha(_OUTER),
        "reference": "https://example.org/second",
    })
    write(path, catalog)
    db = project.parent / "db.json"
    write(db, read(db) + [{**advisory(name="outer"), "id": "TEST-2", "aliases": ["CVE-2099-3333"]}])
    out = project.parent / "multiple"
    assert ci.main(_args(project, out)) == 0
    evidence = {row["package"]: row["reviewed_static_evidence"] for row in read(out / "findings.json")}
    assert evidence["inner"]["status"] == "unknown"
    assert "reviewed_python_module_mismatch" in evidence["inner"]["reasons"]
    assert evidence["outer"]["status"] == "reviewed_static_path"
    assert "reviewed_python_module_mismatch" not in evidence["outer"]["reasons"]
    stats = read(out / "summary.json")["projects"][0]["static_evidence"]
    assert stats["counts"] == {"reviewed_static_path": 1, "unknown": 1} and stats["status"] == "incomplete"
    _private_data_absent(out)


@pytest.mark.parametrize("difference", ["call_site", "root_package"])
def test_identical_pins_in_base_and_head_keep_separate_application_evidence(project, difference):
    base = project.parent / "baseline"
    base.mkdir()
    (base / "requirements.txt").write_bytes(_PINS)
    if difference == "root_package":
        # With an __init__.py at the root, its name participates in import resolution.
        # The same bytes here expose baseline.app.main and checkout.app.main respectively.
        for root in (project, base):
            (root / "__init__.py").write_bytes(b"")
        (base / "app.py").write_bytes(_APP)
        entrypoint = "checkout.app.main"
    else:
        (base / "app.py").write_bytes(b"from outer.api import forward\n\ndef main():\n    return 0\n")
        entrypoint = "app.main"
    out = project.parent / "comparison"
    assert ci.main([*_args(project, out, entrypoint=entrypoint), "--base-root", str(base)]) == 0
    before, = read(out / "base/findings.json")
    after, = read(out / "findings.json")
    assert before["fingerprint"] == after["fingerprint"]
    assert not before["reviewed_static_evidence"]["witnesses"]
    assert after["reviewed_static_evidence"]["status"] == "reviewed_static_path"
    old, new = (read(folder / "summary.json")["projects"][0]["static_evidence"] for folder in (out / "base", out))
    assert old["inventory_sha256"] == new["inventory_sha256"] and old["input_sha256"] != new["input_sha256"]
    assert old["app_sha256"] != new["app_sha256"]
    _private_data_absent(out)


@pytest.mark.parametrize("option", ["--python-reviewed-targets", "--python-wheel-cache"])
def test_checkout_cannot_supply_trusted_inputs(project, option):
    out = project.parent / "untrusted"
    args = _args(project, out)
    if option == "--python-reviewed-targets":
        supplied = project / "catalog.json"
        supplied.write_bytes((project.parent / "catalog.json").read_bytes())
    else:
        supplied = project / "wheels"
        supplied.mkdir()
        for wheel in (project.parent / "trusted-wheels").glob("*.whl"):
            (supplied / wheel.name).write_bytes(wheel.read_bytes())
    args[args.index(option) + 1] = str(supplied)
    assert ci.main(args) == 4
    assert read(out / "summary.json")["errors"][0]["stage"] == "python_reviewed_targets"
    _private_data_absent(out)


@pytest.mark.parametrize("missing", _OPTIONS)
def test_review_requires_all_three_explicit_options(project, missing):
    out = project.parent / "incomplete-options"
    args = _args(project, out)
    start = args.index(missing)
    del args[start:start + 2]
    with pytest.raises(SystemExit) as exc:
        ci.main(args)
    assert exc.value.code == 2 and not out.exists()
