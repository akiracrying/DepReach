"""Authored CocoaPods locks with independently selected public components."""
import hashlib

from tests.purl_fixtures import KIT, read, record, write


PARENT = "pkg:cocoapods/ExampleGateway@2.0.0"
SIBLING = "pkg:cocoapods/ExampleKit@1.2.3#Extra"
REGISTRY = "https://cdn.cocoapods.org/"


def approval(lock, packages):
    return {"schema": 1, "lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
            "registry": REGISTRY, "packages": [
                {"purl": p, "spec_sha1": ("b" if p == PARENT else "a") * 40} for p in packages]}


def prepare(tmp_path, case="transitive"):
    assert case in {"transitive", "direct", "unknown", "sibling", "local", "private", "raw", "missing"}
    inventory = tmp_path / "inventory"
    inventory.mkdir(parents=True)
    spec = "ExampleKit/Core"
    direct = case == "direct"
    source = case in ("local", "private")
    parts = ["PODS:"]
    if not direct:
        parts += ["  - ExampleGateway (2.0.0):", f"    - {spec} (~> 1.2)"]
    if case != "missing":
        parts += [f"  - {spec} (1.2.3)"]
    if case == "sibling":
        parts += ["  - ExampleKit/Extra (1.2.3)"]
    if case != "unknown":
        parts += ["", "DEPENDENCIES:", f"  - {spec} (= 1.2.3)" if direct else "  - ExampleGateway (~> 2.0)"]
        if case == "local":
            parts += ["  - " + spec + " (from `../private-source`)"]
        elif case == "sibling":
            parts += ["  - ExampleKit/Extra"]
    parts += ["", "SPEC REPOS:", "  trunk:"]
    if not direct:
        parts += ["    - ExampleGateway"]
    if case == "private":
        parts += ["  https://private.invalid/specs:"]
    if case == "local":
        parts += ["", "EXTERNAL SOURCES:", "  ExampleKit:", "    :path: ../private-source"]
    elif case != "missing":
        parts += ["    - ExampleKit"]
    parts += ["", "SPEC CHECKSUMS:"]
    if not direct:
        parts += ["  ExampleGateway: " + "b" * 40]
    if case != "missing":
        parts += ["  ExampleKit: " + "a" * 40]
    parts += ["", "PODFILE CHECKSUM: " + "c" * 40, "", "COCOAPODS: 1.17.0", ""]
    lock = inventory / "Podfile.lock"
    lock.write_bytes("\n".join(parts).encode())
    packages = [] if direct else [PARENT]
    if not source and case != "missing":
        packages.append(KIT)
    if case == "sibling":
        packages.append(SIBLING)
    build = write(tmp_path / "approval.json", approval(lock, packages))
    catalog = write(tmp_path / "catalog.json", {
        "format": "depreach.purl.advisories", "schema_version": 1, "records": [record(KIT)]})
    if case == "raw":
        options = ["--advisories", str(write(tmp_path / "empty.json", []))]
    else:
        options = ["--purl-advisories", str(catalog), "--cocoapods-build", str(build)]
    return [str(inventory), "--offline", *options, "--fail-on", "any", "-o", str(tmp_path / "out")]
