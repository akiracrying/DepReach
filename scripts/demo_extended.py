"""Additional offline demos. All releases, advisories, scores and checksums are invented."""
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from scripts import ci
from scripts.discovery import check_path
from scripts.scan_summary import write_json


_CVE = "CVE-2099-1111"
_APP = b"import demo\n\ndef convert(x):\n    return demo.old(x)\n"
_PIN = b"demo==1.2.0\n"
_CONTROL_PIN = b"demo-render==1.0.0\n"
_CONTROL_PURL = "pkg:pypi/demo-render@1.0.0"
_CONTROL_ID = "EXAMPLE-CONTROL"
_SERVICES = {"storefront": "watch", "inventory": "rust-after", "converter": "migration", "renderer": "control"}
_FLAGS = (b'{\n  "options": {"renderPreviews": true, "keepHistory": true},\n'
          b'  "profile": "sample-renderer"\n}\n')
_DISABLED = _FLAGS.replace(b'"renderPreviews": true', b'"renderPreviews": false')
_MANIFEST = b"""[package]
name = "app"
version = "0.1.0"
edition = "2021"

[dependencies]
outer = "1"
"""


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _advisory(key, ecosystem, name, fix):
    kind = "SEMVER" if ecosystem == "crates.io" else "ECOSYSTEM"
    return {"id": key, "database_specific": {"severity": "HIGH"},
            "summary": "Synthetic DepReach example. The advisory and all risk data are fictional.",
            "affected": [{"package": {"ecosystem": ecosystem, "name": name},
                          "ranges": [{"type": kind, "events": [{"introduced": "1.2.0"}, {"fixed": fix}]}]}]}


def _crate(name, version, *deps):
    return {"name": name, "vers": version, "deps": list(deps), "features": {}, "yanked": False,
            "cksum": _sha(f"Synthetic crate {name} {version}".encode())}


def _lock(version):
    return f'''version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "outer",
]

[[package]]
name = "leaf"
version = "{version}"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{_crate("leaf", version)["cksum"]}"

[[package]]
name = "outer"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{_crate("outer", "1.0.0")["cksum"]}"
dependencies = [
 "leaf",
]
'''.encode()


def _rust(project, data):
    (project / "src").mkdir()
    (project / "src/main.rs").write_bytes(b"fn main() {}\n")
    (project / "Cargo.toml").write_bytes(_MANIFEST)
    (project / "Cargo.lock").write_bytes(_lock("1.2.0"))
    dep = {"name": "leaf", "req": "^1.2", "kind": "normal", "target": None, "registry": None,
           "optional": False, "default_features": True, "features": []}
    write_json(data / "cargo.json", [
        _crate("outer", "1.0.0", dep), _crate("leaf", "1.2.0"), _crate("leaf", "1.2.1"),
    ])
    write_json(data / "rust-osv.json", [_advisory("EXAMPLE-RUST", "crates.io", "leaf", "1.2.1")])


def _python(project, data):
    (project / "app.py").write_bytes(_APP)
    (project / "requirements.txt").write_bytes(_PIN)
    advisory = _advisory("EXAMPLE-MIGRATION", "PyPI", "demo", "1.3.0")
    write_json(data / "python-osv.json", [{**advisory, "aliases": [_CVE]}])
    write_json(data / "pypi.json", [
        {"info": {"name": "demo", "version": version, "requires_dist": [], "yanked": False},
         "urls": [{"packagetype": "bdist_wheel", "yanked": False, "filename": f"demo-{version}-py3-none-any.whl"}]}
        for version in ("1.2.0", "1.3.0")
    ])
    write_json(data / "rule.json", {
        "schema": 1, "purl": "pkg:pypi/demo@1.2.0", "target_purl": "pkg:pypi/demo@1.3.0",
        "file": "app.py", "sha256": _sha(_APP), "module": "demo", "old": "old", "new": "new",
        "wrapper": "convert", "args": ["hello"], "expected": "HELLO", "reference": "https://example.org/upgrade",
    })
    today = datetime.now(timezone.utc).date().isoformat()
    write_json(data / "kev.json", {
        "catalogVersion": today.replace("-", "."), "dateReleased": today + "T00:00:00Z", "count": 1,
        "vulnerabilities": [{
            "cveID": _CVE, "dateAdded": today, "dueDate": today, "vendorProject": "DepReach demonstration",
            "product": "Synthetic example", "vulnerabilityName": "Fictional advisory",
            "shortDescription": "Offline example only", "requiredAction": "Review the example migration.",
        }],
    })
    (data / "epss.csv").write_bytes((
        f"#model_version:v{today.replace('-', '.')},score_date:{today}\ncve,epss,percentile\n{_CVE},0.125,0.95\n"
    ).encode())


def _control(project, data):
    (project / "requirements.txt").write_bytes(_CONTROL_PIN)
    (project / "feature-flags.json").write_bytes(_FLAGS)
    write_json(data / "control-osv.json", [{
        "id": _CONTROL_ID, "database_specific": {"severity": "HIGH"},
        "summary": "Fictional advisory about document previews in the demo application.",
        "affected": [{"package": {"ecosystem": "PyPI", "name": "demo-render"}, "versions": ["1.0.0"]}],
    }])
    policy = data / "control-policy.json"
    write_json(policy, {"schema_version": 1, "mitigations": [{
        "purl": _CONTROL_PURL, "advisory": _CONTROL_ID, "upstream": "no_fix_available",
        "owner": "demo-operations", "review_by": (datetime.now(timezone.utc).date() + timedelta(days=14)).isoformat(),
        "reference": "https://example.org/advisories/EXAMPLE-CONTROL",
        "measures": ["Temporarily disable document previews and test the change in an isolated copy."],
    }]})
    write_json(data / "control-rule.json", {
        "schema_version": 1, "manifest": "requirements.txt", "purl": _CONTROL_PURL, "advisory": _CONTROL_ID,
        "file": "feature-flags.json", "keys": ["options", "renderPreviews"],
        "before_sha256": _sha(_FLAGS), "after_sha256": _sha(_DISABLED),
        "mitigations_sha256": _sha(policy.read_bytes()),
    })


def control_is_preview(root):
    """Only show the authored walkthrough if the risk is open and the checkout is untouched."""
    project, report = root / "control-app", root / "control"
    summary = json.loads((report / "summary.json").read_bytes())
    proposal = json.loads((report / "mitigation-control.json").read_bytes())
    risks = json.loads((report / "project-0001/open-risks.json").read_bytes())
    return (
        summary["findings"] == 1 and summary["applied"] == [] and "verification" not in summary
        and (report / "index.html").is_file() and not (report / "verification.json").exists()
        and summary["mitigation_control"] == proposal and proposal["status"] == "proposed"
        and proposal["project_tests"] == "not_run" and proposal["effect"] == "unverified"
        and proposal["before_sha256"] == _sha(_FLAGS) and proposal["after_sha256"] == _sha(_DISABLED)
        and len(risks) == 1 and risks[0]["purl"] == _CONTROL_PURL and risks[0]["advisory"] == _CONTROL_ID
        and risks[0]["status"] == "open" and risks[0]["fix_status"] == "no_fix_available"
        and risks[0]["next_action"]["kind"] == "verify_mitigation"
        and {path.name for path in project.iterdir()} == {"requirements.txt", "feature-flags.json"}
        and (project / "requirements.txt").read_bytes() == _CONTROL_PIN
        and (project / "feature-flags.json").read_bytes() == _FLAGS
    )


def _complete(root):
    before, after, preview = (json.loads((root / name / "summary.json").read_bytes())
                              for name in ("rust-before", "rust-after", "migration"))
    edit = json.loads((root / "migration/migration.json").read_bytes())
    return (
        before["findings"] == 1 and before["applied"] == ["Cargo.lock"]
        and after["findings"] == 0 and not after["applied"]
        and before["versions_checked"] == after["versions_checked"] == 2
        and (root / "rust/Cargo.lock").read_bytes() == _lock("1.2.1")
        and (root / "rust/Cargo.toml").read_bytes() == _MANIFEST
        and preview["findings"] == preview["risk"]["epss_findings"] == preview["risk"]["kev_findings"] == 1
        and not preview["applied"] and edit["status"] == "preview" and len(edit["edits"]) == 1
        and edit["regression_sha256"] == _sha((root / "migration/regression.py").read_bytes())
        and (root / "python-app/app.py").read_bytes() == _APP
        and (root / "python-app/requirements.txt").read_bytes() == _PIN
        and control_is_preview(root)
    )


def run_fleet(root: Path) -> int:
    """Keep only the latest verified inventory of each authored example for offline replay."""
    from scripts import fleet
    from scripts.fleet_sources import Budget, load_service

    check_path(root)
    services = root / "services"
    budget = Budget()
    snapshots = {}
    for label, source in _SERVICES.items():
        # The fleet reader supplies only its allowlisted JSON artifacts, after
        # validating their relationships, checksums and file identities.
        snapshots[label] = {}
        load_service(root / source, label, budget, capture=snapshots[label])
    services.mkdir(mode=0o700)
    for label, captured in snapshots.items():
        directory = services / label
        check_path(services)
        directory.mkdir(mode=0o700)
        for key, raw in captured.items():
            path = directory / key
            check_path(directory)
            path.parent.mkdir(mode=0o700, exist_ok=True)
            check_path(path.parent)
            with path.open("xb") as stream:
                stream.write(raw)
    return fleet.main([str(services), "-o", str(root / "fleet")])


def run(root: Path) -> int:
    """Update a Rust lockfile and preview a Python migration and temporary control."""
    rust, python, data = root / "rust", root / "python-app", root / "extended-data"
    control = root / "control-app"
    print("Extended demo uses synthetic Rust and Python releases, advisories, KEV records and EPSS scores.")
    try:
        check_path(root.absolute())
        for directory in (rust, python, control, data):
            directory.mkdir(mode=0o700)
        _rust(rust, data)
        _python(python, data)
        _control(control, data)
        options = [str(rust), "--offline", "--advisories", str(data / "rust-osv.json")]
        for args in (
            [*options, "--cargo-releases", str(data / "cargo.json"), "--apply", "-o", str(root / "rust-before")],
            [*options, "-o", str(root / "rust-after")],
            [str(python), "--offline", "--advisories", str(data / "python-osv.json"),
             "--releases", str(data / "pypi.json"), "--python-migration", str(data / "rule.json"),
             "--kev", str(data / "kev.json"), "--epss", str(data / "epss.csv"), "-o", str(root / "migration")],
            [str(control), "--offline", "--advisories", str(data / "control-osv.json"),
             "--mitigations", str(data / "control-policy.json"), "--mitigation-rule", str(data / "control-rule.json"),
             "-o", str(root / "control")],
        ):
            status = ci.main(args)
            if status:
                return status
        if not _complete(root):
            return 4
    except (OSError, ValueError, KeyError, TypeError):
        print("Extended demo could not create or validate the example reports.")
        return 4
    print("Rust | 1 initial finding | Cargo.lock updated | 0 remaining")
    print("Python | 1 migration preview | 1 regression test generated | no changes written")
    print("Temporary control | Disable document previews (proposal only) | Project unchanged | Tests not run | Risk open")
    return 0
