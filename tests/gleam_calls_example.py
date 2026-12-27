"""An authored Gleam main and two selected Hex owners with minimal OTP bytecode."""
from pathlib import Path

from tests.gleam_fixtures import PURL, prepare as inventory
from tests.test_ci import write
from tests.test_ci_erlang_calls import _beam, _digest


def prepare(tmp_path, case="reachable"):
    args = inventory(tmp_path, "shared")
    folder = tmp_path / "modules"
    folder.mkdir()
    entries = []

    def add(module, app, function, **kwargs):
        path = folder / (module + ".beam")
        path.write_bytes(_beam(module, function, **kwargs))
        entries.append({"app": app, "module": module, "sha256": _digest(path)})

    leaf = "codec@decoder"
    if case == "shortcut":
        first = (leaf, "read")
    elif case == "unused":
        first = None
    else:
        first = ("gateway", "pass")
    add("app", None, "main", remote=first)
    add("gateway", "gateway", "pass", remote=("unknown@helper" if case == "unresolved" else leaf, "read"))
    add(leaf, "codec", "read", exported=case != "private")
    review = write(tmp_path / "review.json", {
        "format": "depreach.gleam.review", "schema_version": 1, "otp": 27,
        "gleam_version": "1.19.2", "backend": "erlang",
        "lock_sha256": _digest(Path(args[0]) / "manifest.toml"),
        "gleam_build_sha256": _digest(tmp_path / "approval.json"), "modules": entries,
        "entry": {"module": "app", "function": "main", "arity": 0},
        "targets": [{"app": "codec", "purl": PURL, "advisory": "TEST-OTHER" if case == "other" else "TEST-1",
                     "module": leaf, "function": "read", "arity": 0}],
    })
    return [*args[:-2], "--gleam-beams", str(folder), "--gleam-reviewed-targets", str(review), *args[-2:]]
