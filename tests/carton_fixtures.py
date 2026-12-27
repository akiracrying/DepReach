"""Authored Carton snapshots. Distribution and module versions differ on purpose."""
import hashlib

from tests.purl_fixtures import CODEC, read, record, write


PARENT = "pkg:cpan/Example-Gateway@0.12?author=DEMO"
GATEWAY_PATH = "D/DE/DEMO/Example-Gateway-0.12.tar.gz"
CODEC_PATH = "D/DE/DEMO/Example-Codec-1.02.tar.gz"
REGISTRY = "https://www.cpan.org/"
GATEWAY = {"purl": PARENT, "pathname": GATEWAY_PATH}
TARGET = {"purl": CODEC, "pathname": CODEC_PATH}
ROOT = {"module": "Example::Gateway", "requirement": "0.12"}
ENTRY = {"module": "Example::Codec", "requirement": ">= 2.001, != 2.004"}


def approval(lock, packages, roots):
    return {"schema": 1, "snapshot_sha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
            "registry": REGISTRY, "packages": packages, "roots": roots}


def distribution(path, provides, requirements):
    name = path.split("/")[-1].removesuffix(".tar.gz")
    rows = [f"  {name}", f"    pathname: {path}", "    provides:"]
    rows.extend(f"      {key} {version}" for key, version in sorted(provides.items()))
    rows.append("    requirements:")
    rows.extend(f"      {key} {version}" for key, version in sorted(requirements.items()))
    return "\n".join(rows) + "\n"


def prepare(tmp_path, case="transitive"):
    assert case in {"transitive", "direct", "aliases", "unknown", "missing", "private", "excluded", "core", "raw"}
    inventory = tmp_path / "inventory"
    inventory.mkdir(parents=True)
    data = "# carton snapshot format: version 1.0\nDISTRIBUTIONS\n"
    packages, roots = [], [ROOT]
    if case == "unknown":
        roots = []
    elif case == "direct":
        roots = [ENTRY]
    if case != "missing":
        modules = {"Example::Codec": "2.003"}
        if case == "aliases":
            modules.update({f"Example::Codec::Part{n:02d}": "v1.2.3" for n in range(10)})
        path = "private/Example-Codec-1.02.tar.gz" if case == "private" else CODEC_PATH
        data += distribution(path, modules, {"perl": "5.010001"} if case == "core" else {})
        if case not in {"excluded", "private"}:
            packages.append(TARGET)
    if case != "direct":
        deps = {ENTRY["module"]: ENTRY["requirement"]}
        if case == "aliases":
            deps.update({f"Example::Codec::Part{n:02d}": ">= 1.002" for n in range(10)})
        data += distribution(GATEWAY_PATH, {"Example::Gateway": "0.12"}, deps)
        packages.append(GATEWAY)
    lock = inventory / "cpanfile.snapshot"
    lock.write_bytes(data.encode("ascii"))
    build = write(tmp_path / "approval.json", approval(lock, packages, roots))
    catalog = write(tmp_path / "catalog.json", {
        "format": "depreach.purl.advisories", "schema_version": 1, "records": [record(CODEC)]})
    if case == "raw":
        options = ["--advisories", str(write(tmp_path / "empty.json", []))]
    else:
        options = ["--purl-advisories", str(catalog), "--carton-build", str(build)]
    return [str(inventory), "--offline", *options, "--fail-on", "any", "-o", str(tmp_path / "out")]
