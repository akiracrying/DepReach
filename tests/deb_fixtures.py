"""An isolated Debian status export with synthetic package and advisory metadata."""
from hashlib import sha256

from tests.test_ci import advisory, write


VERSION = "1:1.2.3~rc1-1"
PURL = f"pkg:deb/debian/codec@{VERSION}?arch=source&distro=13"
BINARY = VERSION + "+b1"


def prepare(tmp_path, case="transitive"):
    directory = tmp_path / "inventory"
    directory.mkdir(parents=True)
    records, packages = [], []

    def add(binary, version="1.0-1", arch="amd64", *, source=None, root=False, fields=(),
            status="install ok installed", approve=True):
        lines = [f"Package: {binary}", f"Status: {status}", "Priority: optional", "Section: utils",
                 "Maintainer: Private Tester <tester@example.invalid>", f"Architecture: {arch}"]
        name, release = source or (binary, version)
        if source:
            lines.append(f"Source: {name}" + (f" ({release})" if version != release else ""))
        lines.extend([f"Version: {version}", *fields, "Description: Synthetic package",
                      " Private description that must stay local."])
        records.append("\n".join(lines))
        if approve:
            packages.append({"binary": binary, "version": version, "architecture": arch, "source": name,
                             "source_version": release, "root": root})

    parent = "renderer"
    requirement = f"libcodec1 (>= {BINARY})"
    if case == "missing":
        requirement = "private-lib"
    elif case == "conflict":
        requirement = "libcodec1 (>= 1:1.2.3-1)"
    elif case == "alternative":
        requirement = "libcodec1 | private-lib"
    elif case == "excluded":
        parent = "private-parent"
    else:
        assert case in {"transitive", "raw", "multiarch", "cycle", "unrooted", "other_release", "held"}
    add("viewer", root=case != "unrooted", fields=[f"Pre-Depends: {parent}"])
    add(parent, fields=[f"Depends: {requirement}"], approve=case != "excluded")
    fields = ["Multi-Arch: same"]
    if case == "cycle":
        fields.append("Depends: renderer")
    add("libcodec1", BINARY, source=("codec", VERSION), fields=fields,
        status="hold ok installed" if case == "held" else "install ok installed")
    if case == "multiarch":
        add("libcodec1", BINARY, "i386", source=("codec", VERSION), fields=fields)
        add("codec-data", VERSION, "all", source=("codec", VERSION), root=True)
    add("private-app", status="deinstall ok config-files", approve=False)
    raw = ("\n\n".join(records) + "\n\n").encode()
    (directory / "dpkg-status").write_bytes(raw)
    receipt = write(tmp_path / "approval.json", {
        "schema": 1, "distribution": "debian", "release": "13",
        "status_sha256": sha256(raw).hexdigest(), "packages": packages})
    osv = write(tmp_path / "osv.json", [
        advisory("Debian:12" if case == "other_release" else "Debian:13", "codec", "1:1.2.3-1")])
    flags = [] if case == "raw" else ["--dpkg-build", str(receipt)]
    return [str(directory), "--offline", "--advisories", str(osv), *flags,
            "--fail-on", "any", "-o", str(tmp_path / "out")]
