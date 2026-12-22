"""A real offline uv invocation with an invented starting release and advisory."""
import os
import sys

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_uv_fix import _advisory, _package, _release


@pytest.mark.skipif(sys.version_info[:2] != (3, 11) or not os.getenv("DEPREACH_UV_SMOKE_BINARY"),
                    reason="requires explicitly provisioned uv and a Python 3.11 wheel cache")
def test_real_offline_uv_lock_and_exact_upgrade(tmp_path):
    project = tmp_path / "example"
    project.mkdir()
    manifest = b'''[project]
name = "depreach-local-test"
version = "0.1.0"
requires-python = ">=3.11,<3.12"
dependencies = ["packaging"]
'''
    header = '''version = 1
revision = 5
requires-python = "==3.11.*"

[[package]]
name = "depreach-local-test"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "packaging" },
]

[package.metadata]
requires-dist = [{ name = "packaging" }]
'''
    raw = (header + _package("packaging", "0.9.9")).encode()
    (project / "pyproject.toml").write_bytes(manifest)
    (project / "uv.lock").write_bytes(raw)
    # A fixture for the two files in a warmed cache. This is a resolver
    # compatibility check. It makes no claim about a real vulnerability.
    target = _release("packaging", "26.4")
    for row, path, digest, size, stamp in zip(
        target["urls"],
        ["c3/75/ffb1dc0ed12352139fb4ca0e3fde4325a23e3d0f3f40efe89717bc4f557b",
         "ba/7b/5504f91c9c2733f693d7759e50ede5d27119d4da7e5836c46d3b5ff81d56"],
        ["c4b671c41ddb9bf26e543c37723610d28fb6bf7affc4da17cf048d419d2c062a",
         "81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2"],
        [355877, 140049], ["2026-11-23T21:44:11.152Z", "2026-11-23T21:44:09.531Z"],
    ):
        row.update(size=size, url="https://files.pythonhosted.org/packages/" + path + "/" + row["filename"],
                   digests={"sha256": digest}, upload_time_iso_8601=stamp)
    releases = write(tmp_path / "metadata.json", [_release("packaging", "0.9.9"), target])
    source = write(tmp_path / "synthetic.json", [_advisory("packaging", "SYNTHETIC-DEMO", "0.9.9", "26.4")])
    output = tmp_path / "preview"
    code = ci.main([str(project), "--offline", "--advisories", str(source), "--releases", str(releases),
                    "--uv-binary", os.environ["DEPREACH_UV_SMOKE_BINARY"],
                    "--uv-cache", os.environ["DEPREACH_UV_SMOKE_CACHE"], "-o", str(output)])
    assert code == 0
    proposal = read(output / "project-0001/proposal.json")
    assert proposal["status"] == "proposed", proposal.get("reason", "missing_reason")
    assert proposal["lock_checks"] == "passed", proposal.get("lock_checks")
    assert proposal["rescan"]["remaining"] == [] and proposal["apply_eligible"] is False
    assert proposal["actions"][0]["target_purl"] == "pkg:pypi/packaging@26.4"
    assert (project / "uv.lock").read_bytes() == raw and (project / "pyproject.toml").read_bytes() == manifest
