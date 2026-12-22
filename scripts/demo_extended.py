"""Additional offline demos. All releases, advisories, scores and checksums are invented."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from scripts import ci
from scripts.discovery import check_path
from scripts.scan_summary import write_json


_CVE = "CVE-2099-1111"
_APP = b"import demo\n\ndef convert(x):\n    return demo.old(x)\n"
_PIN = b"demo==1.2.0\n"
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
    )


def run(root: Path) -> int:
    """Apply one lockfile change in a new fixture and preview one Python migration."""
    rust, python, data = root / "rust", root / "python-app", root / "extended-data"
    print("Extended demo uses synthetic Rust and Python releases, advisories, KEV records and EPSS scores.")
    try:
        check_path(root.absolute())
        for directory in (rust, python, data):
            directory.mkdir(mode=0o700)
        _rust(rust, data)
        _python(python, data)
        options = [str(rust), "--offline", "--advisories", str(data / "rust-osv.json")]
        for args in (
            [*options, "--cargo-releases", str(data / "cargo.json"), "--apply", "-o", str(root / "rust-before")],
            [*options, "-o", str(root / "rust-after")],
            [str(python), "--offline", "--advisories", str(data / "python-osv.json"),
             "--releases", str(data / "pypi.json"), "--python-migration", str(data / "rule.json"),
             "--kev", str(data / "kev.json"), "--epss", str(data / "epss.csv"), "-o", str(root / "migration")],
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
    return 0
