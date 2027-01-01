"""Offline rehearsal with two authored lockfiles and a fixed, benign preview app."""
import argparse
from contextlib import redirect_stdout
from difflib import unified_diff
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from scripts import ci


SERVICES = ("web", "worker")
OLD, FIXED = "1.0.0", "1.1.0"
ADVISORY = "DEMO-PREVIEW-1"
SNAPSHOT = json.dumps([{"id": ADVISORY, "affected": [
    {"package": {"ecosystem": "PyPI", "name": "fictional-preview"}, "versions": [OLD]}
]}]).encode()
PROJECT = b'[project]\nname = "demo-app"\nversion = "0.1.0"\ndependencies = ["fictional-preview"]\n'
ORIGINAL = """def preview(document, render):
    return render(document)
"""
PROTECTED = """def preview(document, render):
    if len(document) > 1024:
        return None
    return render(document)
"""
CHOICE = {"restriction": "preview_max_bytes", "limit": 1024}
# Trusted doubles, never imported from a package or derived from model text.
DOUBLES = {
    OLD: "def render(data): return data[:16]\n",
    FIXED: "def render(data): return None if len(data) > 1024 else data[:16]\n",
}
CHECKS = """
import json
original = (preview(b'', render) == b'' and preview(b'hello', render) == b'hello'
            and preview(b'x' * 1024, render) == b'x' * 16)
regression = preview(b'x' * 1025, render) is None
print(json.dumps([original, regression]))
"""


class Withheld(Exception):
    """No removal evidence may be issued."""


def _require(condition, reason="incomplete evidence"):
    if not condition:
        raise Withheld(reason)


def _select(choice):
    _require(type(choice) is dict and choice == {"restriction": "preview_max_bytes", "limit": 1024} and type(choice["limit"]) is int,
             "unsupported recorded choice")
    return PROTECTED


def _lock(version):
    return f"""version = 1
requires-python = ">=3.10"
[[package]]
name = "demo-app"
version = "0.1.0"
source = {{ virtual = "." }}
dependencies = [{{ name = "fictional-preview" }}]
[[package]]
name = "fictional-preview"
version = "{version}"
source = {{ registry = "https://pypi.org/simple" }}
""".encode()


def _hash(data):
    return sha256(data).hexdigest()


def _diff(before, after):
    return "".join(unified_diff(before.splitlines(True), after.splitlines(True),
                                "a/preview.py", "b/preview.py"))


def _scan(root, output, versions, history):
    """Bind the two expected copies to a fresh scan, including clean copies."""
    db = output.parent / "advisories.json"
    _require(db.read_bytes() == SNAPSHOT)
    with redirect_stdout(io.StringIO()):
        code = ci.main([str(root), "--offline", "--advisories", str(db), "--fail-on", "any",
                        "--require-complete", "-o", str(output)])
    scan, validated = _validate(root, output, versions, code)
    files = _digests(output, output.parent)
    _require(validated.items() <= files.items(), "scan evidence changed")
    history.update(files)
    return scan


def _validate(root, output, versions, code):
    _require((output.parent / "advisories.json").read_bytes() == SNAPSHOT)
    validated = {}

    def read(path):
        data = path.read_bytes()
        validated[path.relative_to(output.parent).as_posix()] = _hash(data)
        return data

    summary = json.loads(read(output / "summary.json"))
    findings = json.loads(read(output / "findings.json"))
    _require(summary["status"] == ("policy_failed" if findings else "scanned")
             and summary["coverage"] == "complete_for_inputs" and summary["errors"] == summary["skipped"] == []
             and summary["advisories"]["sha256"] == _hash(SNAPSHOT) and len(summary["projects"]) == 2
             and summary["projects_scanned"] == 2 and summary["findings"] == len(findings)
             and code == summary["exit_code"] == int(bool(findings)))
    copies = []
    expected = []
    for index, (service, version) in enumerate(zip(SERVICES, versions, strict=True), 1):
        manifest = f"{service}/uv.lock"
        project = summary["projects"][index - 1]
        directory = f"project-{index:04d}"
        purl = f"pkg:pypi/fictional-preview@{version}"
        ref = f"python:fictional-preview@{version}#1"
        _require((root / manifest).read_bytes() == _lock(version)
                 and (root / service / "pyproject.toml").read_bytes() == PROJECT
                 and project["manifest"] == manifest and project["artifacts"] == directory
                 and project["status"] == "scanned" and project["completeness"] == "complete"
                 and project["inventory_reasons"] == project["lookup_issues"] == []
                 and project["instances"] == project["versions_checked"] == 1
                 and project["packages"] == [purl] and project["findings"] == int(version == OLD)
                 and project["input_sha256"] == _hash(_lock(version))
                 and project["manifest_sha256"] == _hash(PROJECT))
        raw = read(output / directory / "sbom.json")
        _require(_hash(raw) == project["sbom_sha256"])
        component, = json.loads(raw)["components"]
        _require(component["purl"] == purl and component["bom-ref"] == ref and component["version"] == version)
        copies.append(dict(manifest=manifest, purl=purl, component_ref=ref, affected=version == OLD))
        if version == OLD:
            expected.append((manifest, purl, [ref], ADVISORY))
    _require(sorted((r["manifest"], r["purl"], r["component_refs"], r["cve"]) for r in findings) == expected)
    return dict(copies=copies, exit_code=code, risk="open" if findings else "fixed_in_fixture"), validated


def _check(source, expected, versions, regression):
    # Compare disk bytes, then run only the corresponding authored constants.
    _require(source.read_bytes() == expected.encode(), "source drift")
    results = {}
    for service, version in zip(SERVICES, versions, strict=True):
        program = {ORIGINAL: ORIGINAL, PROTECTED: PROTECTED}[expected] + DOUBLES[version] + CHECKS
        run = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", program],
                             cwd=source.parent, capture_output=True, timeout=10)
        _require(run.returncode == 0, "test runner failed")
        original, boundary = json.loads(run.stdout)
        _require(original is True and boundary is regression, "unexpected test result")
        results[service] = dict(original=original, regression=boundary)
    return results


def _eligible(scan):
    return scan["exit_code"] == 0 and scan["risk"] == "fixed_in_fixture" and scan["copies"] == [
        dict(manifest=f"{service}/uv.lock", purl=f"pkg:pypi/fictional-preview@{FIXED}",
             component_ref=f"python:fictional-preview@{FIXED}#1", affected=False)
        for service in SERVICES
    ]


def _digests(folder, base):
    files = {}
    for path in folder.rglob("*"):
        _require(not path.is_symlink(), "linked evidence")
        if not path.is_dir():
            _require(path.is_file() and path.stat().st_nlink == 1, "invalid evidence file")
            files[path.relative_to(base).as_posix()] = _hash(path.read_bytes())
    return files


def _publish(staged, destination):
    """Atomically rename without replacing even an empty directory created by a racer."""
    if os.name == "nt":
        staged.rename(destination)
        return
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    src, dst = os.fsencode(staged), os.fsencode(destination)
    if sys.platform.startswith("linux") and hasattr(libc, "renameat2"):
        result = libc.renameat2(-100, src, -100, dst, 1)  # AT_FDCWD, RENAME_NOREPLACE
    elif sys.platform == "darwin" and hasattr(libc, "renamex_np"):
        result = libc.renamex_np(src, dst, 4)  # RENAME_EXCL
    else:
        raise Withheld("exclusive directory rename unavailable")
    if result:
        raise OSError(ctypes.get_errno(), "Cannot publish evidence")


def _remove(source, scan, versions, evidence, history):
    _require(versions == (FIXED, FIXED) and _eligible(scan), "affected copy or incomplete evidence")
    _require(source.read_bytes() == PROTECTED.encode(), "source drift")
    candidate = source.with_name("candidate.py")
    candidate.write_bytes(ORIGINAL.encode())
    checks = _check(candidate, ORIGINAL, versions, True)
    _require(source.read_bytes() == PROTECTED.encode() and candidate.read_bytes() == ORIGINAL.encode(),
             "source drift")
    _require(_validate(source.parent, evidence, versions, scan["exit_code"])[0] == scan)
    _require(_digests(evidence.parent, evidence.parent) == history, "protection evidence changed")
    candidate.replace(source)
    return checks


def _rehearse(root, output):
    source = root / "preview.py"
    source.write_bytes(ORIGINAL.encode())
    history = {}

    def save(name, data):
        (output / name).write_bytes(data)
        history[name] = _hash(data)

    save("advisories.json", SNAPSHOT)
    for service in SERVICES:
        folder = root / service
        folder.mkdir()
        (folder / "pyproject.toml").write_bytes(PROJECT)
        (folder / "uv.lock").write_bytes(_lock(OLD))
    versions = (OLD, OLD)
    before = _scan(root, output / "before", versions, history)
    before["checks"] = _check(source, ORIGINAL, versions, False)
    protected = _select(CHOICE.copy())
    _require(source.read_bytes() == ORIGINAL.encode(), "source drift")
    source.write_bytes(protected.encode())
    protected_scan = _scan(root, output / "protected", versions, history)
    protected_scan["checks"] = _check(source, PROTECTED, versions, True)
    _require(protected_scan["copies"] == before["copies"] and protected_scan["risk"] == "open")
    save("protect.diff", _diff(ORIGINAL, protected).encode())
    record = dict(source="preview.py", owner="Demo Preview Team", deadline="2030-01-31", advisory=ADVISORY,
                  recorded_choice=CHOICE, original_sha256=_hash(ORIGINAL.encode()),
                  protected_sha256=_hash(protected.encode()), tests_sha256=_hash(CHECKS.encode()),
                  before=before, protected=protected_scan)
    save("protection.json", json.dumps(record, indent=2).encode())

    (root / "web/uv.lock").write_bytes(_lock(FIXED))
    mixed = _scan(root, output / "mixed", (FIXED, OLD), history)
    mixed["removal_allowed"] = _eligible(mixed)
    _require(mixed["exit_code"] == 1 and not mixed["removal_allowed"])
    (root / "worker/uv.lock").write_bytes(_lock(FIXED))
    versions = (FIXED, FIXED)
    fixed = _scan(root, output / "fixed", versions, history)
    fixed["checks_without_protection"] = _remove(source, fixed, versions, output / "fixed", history)
    _require(source.read_bytes() == ORIGINAL.encode(), "source drift")
    record.update(mixed=mixed, fixed=fixed, evidence_sha256=history.copy(), restored_sha256=_hash(source.read_bytes()))
    save("result.json", json.dumps(record, indent=2).encode())
    save("remove.diff", _diff(protected, ORIGINAL).encode())
    return history


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--output", type=Path, required=True, help="New evidence directory")
    args = parser.parse_args(argv)
    try:
        destination = args.output.absolute()
        _require(not os.path.lexists(destination), "destination already exists")
        with TemporaryDirectory(dir=destination.parent, prefix=".preview-") as staging:
            output = Path(staging) / "evidence"
            output.mkdir(mode=0o700)
            with TemporaryDirectory(prefix="depreach-preview-") as directory:
                history = _rehearse(Path(directory), output)
            _require(_digests(output, output) == history, "final evidence changed")
            _publish(output, destination)
    except (Withheld, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("Removal withheld:", str(exc) if isinstance(exc, Withheld) else "evidence unavailable")
        return 1
    print("Fictional preview, recorded choice, simulated releases. No model or package executed.")
    print("Regression failed before and passed with the limit. Risk open on two copies.")
    print("One remaining copy blocked removal. Offline rescan confirmed both fixed.")
    print("Original tests and retained regression passed without the limit. See remove.diff.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
