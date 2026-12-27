"""Authored CycloneDX selections and independent exact-release advisories."""
import hashlib

from packageurl import PackageURL

from tests.test_ci import read, write


KIT = "pkg:cocoapods/ExampleKit@1.2.3#Core"
CODEC = "pkg:cpan/Example-Codec@1.02?author=DEMO"
LUA = "pkg:luarocks/example@1.0-1"
REGISTRIES = {"cocoapods": "https://cdn.cocoapods.org/", "cpan": "https://www.cpan.org/",
              "luarocks": "https://luarocks.org", "github": "https://github.com"}


def record(purl=CODEC):
    return {"registry": REGISTRIES[PackageURL.from_string(purl).type], "purl": purl, "id": "LOCAL-1",
            "severity": "HIGH", "summary": "Example", "references": ["https://example.invalid/advisory"]}


def component(ref, purl):
    pkg = PackageURL.from_string(purl)
    return {"type": "library", "bom-ref": ref, "name": pkg.name, "version": pkg.version, "purl": purl,
            **({"group": pkg.namespace} if pkg.namespace else {})}


def approval(path, components):
    return {"schema": 1, "inventory_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "packages": [{"ref": row["bom-ref"], "purl": row["purl"],
                          "registry": REGISTRIES[PackageURL.from_string(row["purl"]).type]}
                         for row in components]}


def prepare(tmp_path, case="transitive"):
    assert case in {"transitive", "direct", "unknown", "missing", "excluded"}
    inventory = tmp_path / "inventory"
    components = [component("kit", KIT), component("codec", CODEC)]
    if case == "direct":
        components = components[1:]
    graph = {"app": [] if case == "unknown" else [components[0]["bom-ref"]], "codec": []}
    if case != "direct":
        graph["kit"] = ["codec"]
    path = write(inventory / "purl-inventory.json", {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"component": {"type": "application", "name": "app", "bom-ref": "app"}},
        "components": components,
        "dependencies": [{"ref": key, "dependsOn": deps} for key, deps in graph.items()]})
    build = write(tmp_path / "approval.json", approval(path, components[:1] if case == "excluded" else components))
    catalog = write(tmp_path / "catalog.json", {
        "format": "depreach.purl.advisories", "schema_version": 1,
        "records": [] if case == "missing" else [record()]})
    return [str(inventory), "--offline", "--purl-advisories", str(catalog), "--purl-build", str(build),
            "--fail-on", "any", "-o", str(tmp_path / "out")]
