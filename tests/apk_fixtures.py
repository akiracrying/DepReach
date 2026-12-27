"""Synthetic Alpine installed metadata and an independent origin selection."""
from base64 import b64encode
from hashlib import sha256

from tests.test_ci import advisory, write


VERSION = "1.2.3_rc1-r2"
PURL = f"pkg:apk/alpine/codec@{VERSION}?arch=source&distro=alpine-3.24"
FIX = "1.2.3-r0"


def prepare(tmp_path, case="transitive"):
    directory = tmp_path / "inventory"
    directory.mkdir(parents=True)
    records, packages = [], []

    def add(binary, version="1.0-r0", architecture="x86_64", *, origin=None, root=False,
            depends=None, provides=None, approve=True):
        checksum = b64encode(sha256(binary.encode()).digest()[:20]).decode()
        lines = [f"C:Q1{checksum}", f"P:{binary}", f"V:{version}", f"A:{architecture}",
                 "S:1024", "I:4096", "T:Private description", "U:https://example.invalid",
                 "L:MIT", f"o:{origin or binary}", "m:Private Tester <tester@example.invalid>"]
        if depends:
            lines.append(f"D:{depends}")
        if provides:
            lines.append(f"p:{provides}")
        lines.extend(["F:usr/lib", f"R:{binary}.so", "F:usr/share", f"R:private-{binary}.txt"])
        records.append("\n".join(lines))
        if approve:
            packages.append({"binary": binary, "version": version, "architecture": architecture,
                             "origin": origin or binary, "root": root})

    parent = "private-parent" if case == "excluded" else "renderer"
    requirement = {
        "conflict": f"codec-libs>={FIX}", "virtual": "so:libcodec.so.1",
        "fuzzy": "codec-libs~1.2", "missing": "private-lib", "negative": "!codec-libs",
    }.get(case, f"codec-libs>={VERSION}")
    add("viewer", root=case != "unrooted", depends=parent)
    add(parent, depends=requirement, approve=case != "excluded")
    add("codec-libs", VERSION, origin="codec", provides="so:libcodec.so.1=1",
        depends="renderer" if case == "cycle" else None)
    if case == "siblings":
        add("codec-data", VERSION, "noarch", origin="codec", root=True)
        add("codec-doc", VERSION, "noarch", origin="codec")
    elif case == "collision":
        add("private-provider", provides="codec-libs", approve=False)
    add("private-app", depends="private-lib", approve=False)
    raw = ("\n\n".join(records) + "\n\n").encode()
    (directory / "apk-installed").write_bytes(raw)
    receipt = write(tmp_path / "approval.json", {
        "schema": 1, "distribution": "alpine", "release": "3.24",
        "installed_sha256": sha256(raw).hexdigest(), "packages": packages})
    item = advisory("Alpine:v3.23" if case == "other_release" else "Alpine:v3.24", "codec", FIX)
    item["affected"][0]["package"]["purl"] = "pkg:apk/alpine/codec?arch=source"
    osv = write(tmp_path / "osv.json", [item])
    flags = [] if case == "raw" else ["--apk-build", str(receipt)]
    return [str(directory), "--offline", "--advisories", str(osv), *flags,
            "--fail-on", "any", "-o", str(tmp_path / "out")]
