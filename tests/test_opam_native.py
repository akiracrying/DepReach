"""Use a trusted opam 2.5.2 on authored data in an isolated offline root."""
import os
from pathlib import Path
import subprocess

import pytest

from scripts import osv, polyglot
from scripts.opam_version import key


_OPAM = Path(os.environ.get("DEPREACH_OPAM_BINARY", ""))
pytestmark = pytest.mark.skipif(not _OPAM.is_absolute(), reason="requires explicitly provisioned opam")
_PAIRS = (
    ("0", "00"), ("01.0", "1.00"), ("0.10", "0.9"), ("1.2", "1.2.0"), ("1.0", "1.0-0"),
    ("1.0", "1.0~rc1"), ("1.0~rc1", "1.0~rc10"), ("1.0~~", "1.0~"), ("1.0~", "1.0~0"),
    ("1.0-2", "1.0-10"), ("1.0-rc", "1.0-rc1"), ("1.0-rc-1", "1.0-rc-10"),
    ("1.0-999", "1.0-a-1"), ("1.0-~", "1.0"), ("1.0-01", "1.0-1"), ("1.0+1", "1.0-999"),
    ("1.0+flambda", "1.0+flambda2"), ("1.0+foo2", "1.0+foo11"), ("1.0+1", "1.0_1"),
    ("1.0.", "1.0+"), ("1.0b", "1.0A"), ("1.0a", "1.0a0"), ("1.0a0~", "1.0a"),
    ("1.0a0~", "1.0a~"), ("1.0a00b", "1.0ab"), ("dev", "1.0"), ("v2.5", "v2.05"),
    ("1a", "1+"), ("2.0~beta", "2.0-~beta"), ("1.0-2.0-03", "1.0-2.0-3"),
)
_SELECTION = """opam-version: "2.0"
compiler: ["compiler.5.2.0"]
roots: ["gateway.2.0"]
installed: ["compiler.5.2.0" "gateway.2.0" "codec.1.0~rc2"]
"""


def _run(root, *args):
    env = {
        "HOME": str(root), "TMPDIR": str(root), "OPAMROOT": str(root / "opam-root"),
        "OPAMCOLOR": "never", "OPAMROOTISOK": "true", "OPAMNOSELFUPGRADE": "true",
        # A local repository uses rsync. Any HTTP fallback must fail closed.
        "OPAMFETCH": "/usr/bin/false", "GIT_ALLOW_PROTOCOL": "file",
        "PATH": os.pathsep.join((str(_OPAM.parent), "/usr/bin", "/bin")), "LC_ALL": "C.UTF-8",
    }
    return subprocess.run(
        [_OPAM, *args], cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        text=True, encoding="utf-8", timeout=60, check=True,
    ).stdout


def test_native_opam_order_and_advisory_boundaries(tmp_path):
    for pair in _PAIRS:
        for a, b in (pair, pair[::-1]):
            result = _run(tmp_path, "admin", "compare-versions", a, b)
            left, relation, right = result.strip().split()
            assert (left, right) == (a, b)
            expected = {"<": -1, "=": 0, ">": 1}[relation]
            assert (key(a) > key(b)) - (key(a) < key(b)) == expected, (a, b)
            for operation, hit in (("fixed", expected < 0), ("last_affected", expected <= 0)):
                interval = {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {operation: b}]}
                fixes = [b] if operation == "fixed" and hit else []
                assert osv._range(interval, "opam", a) == (hit, fixes), (a, operation, b)


def test_native_export_preserves_selection_without_inventing_parents(tmp_path):
    from scripts.opam_switch import read_opam

    # No package files, compilers or install actions. Only opam's selection
    # reader and switch export writer see the synthetic switch-state.
    repo = tmp_path / "empty-repository"
    (repo / "packages").mkdir(parents=True)
    (repo / "repo").write_text('opam-version: "2.0"\n', encoding="ascii")
    _run(tmp_path, "init", "--bare", "--no-setup", "--no-opamrc", "--yes", "local", repo.as_uri())
    _run(tmp_path, "switch", "create", "evidence", "--empty", "--yes")
    state = tmp_path / "opam-root" / "evidence" / ".opam-switch" / "switch-state"
    state.write_text(_SELECTION, encoding="ascii")
    exported = tmp_path / "opam-switch.export"
    _run(tmp_path, "switch", "export", "--switch=evidence", exported)
    text = exported.read_text(encoding="utf-8")
    raw = polyglot._Inventory("opam", include_dev=True)
    counts = read_opam(raw, text)
    assert counts["installed"] == 3 and counts["roots"] == counts["compiler"] == 1
    assert not raw.components and not raw.edges
    # The public metadata approvals in this control are synthetic.
    packages = [{"name": "gateway", "version": "2.0", "opam_sha256": "1" * 64},
                {"name": "codec", "version": "1.0~rc2", "opam_sha256": "2" * 64}]
    selected = polyglot._Inventory("opam", include_dev=True)
    counts = read_opam(selected, text, packages=packages, edges=[])
    assert counts["approved"] == 2 and counts["edges"] == 0
    refs = {item["name"]: item["bom-ref"] for item in selected.components}
    assert selected.edges == {polyglot._ROOT: {refs["gateway"]}}
    assert "opam_parentage_incomplete" in selected.reasons
