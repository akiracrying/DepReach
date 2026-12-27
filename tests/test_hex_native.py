"""Compare authored Hex locks and version ordering with a provisioned Elixir runtime."""
import itertools
import json
import os
from pathlib import Path
import subprocess

import pytest

from scripts import osv, polyglot
from tests.test_fleet import offline


_ELIXIR = Path(os.environ.get("DEPREACH_ELIXIR_BINARY", ""))
_ERL = Path(os.environ.get("DEPREACH_ERL_BINARY", ""))
pytestmark = pytest.mark.skipif(
    not _ELIXIR.is_absolute() or (os.name == "nt" and not _ERL.is_absolute()),
    reason="requires explicitly provisioned Elixir plus an Erlang path on Windows",
)

_VERSIONS = (
    "0.0.0", "0.1.0", "0.9.9", "1.0.0-0", "1.0.0-2", "1.0.0-10",
    "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.2", "1.0.0-alpha.10",
    "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-rc.1", "1.0.0-rc.1+build",
    "1.0.0", "1.0.0+build.1", "1.0.0+other", "1.0.1", "1.9.0", "1.10.0", "2.0.0",
)

# Only this constant program runs. It serializes authored data without reading any project files.
_PROGRAM = """
checksum = String.duplicate("ab", 32)
dependency = {:private_leaf, "~> 1.0", [hex: :public_codec, repo: "hexpm", optional: false]}
locks = [
  {:private_app, {:hex, :gateway, "2.0.0", checksum, [:mix], [dependency], "hexpm", checksum}},
  {:private_leaf, {:hex, :public_codec, "1.0.0", checksum, [:make, :rebar3], [], "hexpm", checksum}},
  {:private_only, {:hex, :private_codec, "3.0.0", checksum, [:mix], [], "hexpm:private_org", checksum}}
]
IO.puts("%{")
for {app, tuple} <- locks do
  IO.puts("  " <> inspect(Atom.to_string(app)) <> ": " <> inspect(tuple, limit: :infinity) <> ",")
end
IO.puts("}")
versions = """ + json.dumps(_VERSIONS) + """
for left <- versions, right <- versions do
  IO.puts(Version.compare(left, right))
end
"""


def _elixir(root, program):
    """Run an authored oracle in a fresh directory with fixed launcher arguments."""
    env = {"HOME": str(root), "TMPDIR": str(root), "LANG": "C.UTF-8",
           "MIX_ENV": "prod", "MIX_HOME": str(root / ".mix"), "HEX_OFFLINE": "1",
           "PATH": os.pathsep.join((str(_ELIXIR.parent), "/usr/bin", "/bin"))}
    if os.name == "nt":
        assert _ERL.name.lower() == "erl.exe" and _ERL.is_file()
        env.update(SYSTEMROOT=os.environ["SYSTEMROOT"], USERPROFILE=str(root), TEMP=str(root), TMP=str(root),
                   PATH=os.pathsep.join((str(_ERL.parent), str(_ELIXIR.parent))))
    script = root / "authored.exs"
    script.write_text(program, encoding="utf-8")
    result = subprocess.run([_ELIXIR, script.name], cwd=root, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, text=True, encoding="utf-8", timeout=60, check=True)
    return result.stdout


@pytest.fixture(scope="module")
def native(tmp_path_factory):
    root = tmp_path_factory.mktemp("elixir-offline")
    data, end, comparisons = _elixir(root, _PROGRAM).partition("\n}\n")
    assert end and data.startswith("%{\n")
    return data + end, comparisons.splitlines()


def test_native_lock_uses_hex_names_without_exposing_private_aliases(native, tmp_path, offline):
    document, _ = native
    lock = tmp_path / "mix.lock"
    lock.write_text(document, encoding="utf-8")
    bom = polyglot.read_lock(lock)
    refs = {item["name"]: item["bom-ref"] for item in bom["components"]}
    assert set(refs) == {"gateway", "public_codec"} and len(bom["components"]) == 2
    assert bom["dependencies"] == [{"ref": refs["gateway"], "dependsOn": [refs["public_codec"]]}]
    assert "private" not in json.dumps(bom)
    assert "hex_roots_unknown" in bom["depreach"]["reasons"]


@pytest.mark.parametrize("kind", ["SEMVER", "ECOSYSTEM"])
def test_native_hex_order_for_fixed_and_inclusive_boundaries(native, kind, offline):
    _, comparisons = native
    assert len(comparisons) == len(_VERSIONS) ** 2
    for relation, (left, right) in zip(comparisons, itertools.product(_VERSIONS, repeat=2), strict=True):
        assert relation in ("lt", "eq", "gt")
        for operation, hit in (("fixed", relation == "lt"), ("last_affected", relation != "gt")):
            interval = {"type": kind, "events": [{"introduced": "0"}, {operation: right}]}
            fixes = [right] if operation == "fixed" and hit else []
            assert osv._range(interval, "Hex", left) == (hit, fixes), (left, operation, right)
