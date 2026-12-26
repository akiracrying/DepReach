"""Verify Linux kit identity on both CPU families using inert files and process doubles."""

import pytest

from scripts import offline_install as installer
from tests.test_offline_install import _all_parsers, bundle as bundle
from tests.test_offline_install_archive import _archive, _args


def _ubuntu(machine):
    return {
        "implementation": "cpython", "python": "3.11.18", "os": "linux", "runtime": "glibc-2.39",
        "machine": machine, "platform": f"linux-{machine}", "abi": f"cpython-311-{machine}-linux-gnu",
    }


@pytest.mark.parametrize("machine", ["aarch64", "x86_64"])
@pytest.mark.parametrize("delivery", ["directory", "archive"])
@pytest.mark.parametrize("change", ["none", "machine", "architecture"])
def test_authenticated_kit_requires_exact_linux_architecture(bundle, monkeypatch, capsys, machine, delivery, change):
    bundle.doc["platform"] = _ubuntu(machine)
    # Give the fixture's single native wheel a tag for the builder's CPU.
    native, = (row for row in bundle.rows if row["name"] == "z-package")
    filename = f"z.package-1.0-cp311-abi3-manylinux_2_17_{machine}.whl"
    (bundle.wheels / native["filename"]).rename(bundle.wheels / filename)
    native["filename"] = filename
    _all_parsers(bundle)
    args = _args(_archive(bundle)) if delivery == "archive" else ["--sha256", bundle.sha]

    other = "x86_64" if machine == "aarch64" else "aarch64"
    runner = _ubuntu(other if change == "architecture" else machine)
    if change == "machine":
        runner["machine"] = other
    monkeypatch.setattr(installer, "platform_id", lambda: runner)
    install = [*args, "--venv", str(bundle.target)]
    if change == "none":
        assert installer.main([*args, "--check"]) == 0
        assert capsys.readouterr() == ("verified\n", "")
        assert not bundle.target.exists() and not bundle.calls
        assert installer.main(install) == 0
        assert capsys.readouterr() == ("installed\n", "")
        assert len(bundle.calls) == 3
        return

    def forbidden(*args, **kwargs):
        pytest.fail("A foreign kit reached installation")

    monkeypatch.setattr(installer, "_install", forbidden)
    for command in ([*args, "--check"], install):
        assert installer.main(command) == 1
        assert capsys.readouterr() == ("", "platform_mismatch\n")
        assert not bundle.target.exists() and not bundle.calls
