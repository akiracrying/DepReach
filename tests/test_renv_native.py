"""Compare CRAN ordering and required dependency names with trusted base R tools."""
import itertools
import json
import os
from pathlib import Path
import subprocess

import pytest

from scripts import osv, polyglot
from scripts.renv_version import key


_RSCRIPT = Path(os.environ.get("DEPREACH_RSCRIPT_BINARY", ""))
pytestmark = pytest.mark.skipif(not _RSCRIPT.is_absolute(), reason="requires explicitly provisioned Rscript")
_VERSIONS = (
    "0.0", "0.0.0", "0.0.1", "0.1", "0.9-10", "1.0", "1-0", "01.00", "1.0-0",
    "1.0.0.0", "1.0.0.1", "1.0-1", "1.0.01", "1.0-2", "1.0.10", "1.0-10-0",
    "1.1", "1.9", "1.10", "1.10.0.1", "2.0", "10.0", "2024.09-12", "2024.10",
)

# Only this constant program and an authored DESCRIPTION database are supplied to R.
_PROGRAM = """
db <- read.dcf("authored.dcf")
rownames(db) <- db[, "Package"]
parents <- tools::package_dependencies(
    "Gateway", db = db, which = c("Depends", "Imports", "LinkingTo"), recursive = FALSE
)
cat(paste(setdiff(parents[["Gateway"]], "R"), collapse = ","), "\\n", sep = "")
versions <- package_version(commandArgs(trailingOnly = TRUE))
for (i in seq_along(versions)) {
    left <- versions[i]
    cat(as.integer(left > versions) - as.integer(left < versions), "\\n")
}
"""
_DCF = """Package: Gateway
Version: 1.0-1
Depends: R (>= 4.0.0), Required
Imports: Codec (>= 1.0.1)
LinkingTo: Headers
Suggests: Optional
Enhances: Extra

Package: Required
Version: 1.0

Package: Codec
Version: 1.0-1

Package: Headers
Version: 2.0

Package: Optional
Version: 3.0

Package: Extra
Version: 1.2
"""


@pytest.fixture(scope="module")
def native(tmp_path_factory):
    root = tmp_path_factory.mktemp("r-offline")
    (root / "authored.dcf").write_bytes(_DCF.encode("ascii"))
    script = root / "authored.R"
    script.write_bytes(_PROGRAM.encode("ascii"))
    env = {"HOME": str(root), "TMPDIR": str(root), "LC_ALL": "C", "R_LIBS_USER": str(root),
           "PATH": os.pathsep.join((str(_RSCRIPT.parent), "/usr/bin", "/bin"))}
    result = subprocess.run([_RSCRIPT, "--vanilla", script, *_VERSIONS], cwd=root, env=env,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            text=True, encoding="utf-8", timeout=60, check=True)
    dependencies, *relations = result.stdout.splitlines()
    return set(dependencies.split(",")), [int(x) for line in relations for x in line.split()]


def test_native_r_package_versions_and_advisory_boundaries(native):
    _, relations = native
    assert len(relations) == len(_VERSIONS) ** 2
    for relation, (left, right) in zip(relations, itertools.product(_VERSIONS, repeat=2), strict=True):
        a, b = key(left), key(right)
        assert (a > b) - (a < b) == relation, (left, right)
        for operation, hit in (("fixed", relation < 0), ("last_affected", relation <= 0)):
            interval = {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {operation: right}]}
            fixes = [right] if operation == "fixed" and hit else []
            assert osv._range(interval, "CRAN", left) == (hit, fixes), (left, operation, right)


def test_native_required_packages_match_recorded_edges(native, tmp_path):
    dependencies, _ = native
    assert dependencies == {"Required", "Codec", "Headers"}
    packages = {}
    for paragraph in _DCF.strip().split("\n\n"):
        fields = dict(line.split(": ", 1) for line in paragraph.splitlines())
        name, version = fields.pop("Package"), fields.pop("Version")
        packages[name] = {"Package": name, "Version": version, "Source": "Repository", "Repository": "CRAN",
                          **{k: v.split(", ") for k, v in fields.items()}}
    lock = tmp_path / "renv.lock"
    lock.write_text(json.dumps({
        "R": {"Version": "4.4.2", "Repositories": [{"Name": "CRAN", "URL": "https://cloud.r-project.org"}]},
        "Packages": packages,
    }), encoding="utf-8")
    bom = polyglot.read_lock(lock)
    names = {node["bom-ref"]: node["name"] for node in bom["components"]}
    assert set(names.values()) == packages.keys()
    edge, = bom["dependencies"]
    assert names[edge["ref"]] == "Gateway" and {names[ref] for ref in edge["dependsOn"]} == dependencies
    assert "renv_roots_unknown" in bom["depreach"]["reasons"]
