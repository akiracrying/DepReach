"""Compare a compact authored Rebar lock with the same terms printed by Erlang."""
from hashlib import sha256
import os
from pathlib import Path
import subprocess

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_fleet import offline


_ERL = Path(os.environ.get("DEPREACH_ERL_BINARY", ""))
_CODEC = "pkg:hex/public_codec@1.2.3"
_COUNTS = {"pins": 7, "packages": 6, "other": 1, "direct": 4}

# This constant program runs in a fresh directory, before any project exists.
# No project data, file path or caller-supplied argument is evaluated.
_PROGRAM = """
Pins = [
  {<<"local_a">>, {pkg, <<"public_codec">>, <<"1.2.3">>}, 1},
  {<<"local_b">>, {pkg, <<"public_codec">>, <<"1.2.3">>}, 2},
  {<<"local_c">>, {pkg, <<"public_codec">>, <<"1.0.0">>}, 0},
  {<<"local_d">>, {pkg, <<"gateway">>, <<"2.0.0">>}, 0},
  {<<"local_e">>, {pkg, <<"bridge">>, <<"3.0.0">>}, 1},
  {<<"local_f">>, {pkg, <<"private_codec">>, <<"9.8.7">>}, 0},
  {<<"local_g">>, {git, "https://private.invalid/lib", {ref, lists:duplicate(40, $c)}}, 0}
],
Hashes = [{<<"local_f">>, <<"EF">>}, {<<"local_e">>, <<"DE">>},
          {<<"local_d">>, <<"CD">>}, {<<"local_c">>, <<"BC">>},
          {<<"local_b">>, <<"AB">>}, {<<"local_a">>, <<"AB">>}],
Inner = [{App, binary:copy(<<"12">>, 32)} || {App, _} <- Hashes],
Outer = [{App, binary:copy(Pair, 32)} || {App, Pair} <- Hashes],
io:format("{~p,~n~p}.~n", ["1.2.0", Pins]),
io:format("[~n {pkg_hash,~p},~n {pkg_hash_ext,~p}~n].~n", [Inner, Outer]),
halt().
"""

_PINS = [
    ("local_a", "public_codec", "1.2.3", 1, "ab"),
    ("local_b", "public_codec", "1.2.3", 2, "ab"),
    ("local_c", "public_codec", "1.0.0", 0, "bc"),
    ("local_d", "gateway", "2.0.0", 0, "cd"),
    ("local_e", "bridge", "3.0.0", 1, "de"),
    ("local_f", "private_codec", "9.8.7", 0, "ef"),
]


def _literal():
    pins = [f'{{<<"{app}">>,{{pkg,<<"{name}">>,<<"{version}">>}}, {level}}}'
            for app, name, version, level, _ in _PINS]
    pins.append('{<<"local_g">>,{git,"https://private.invalid/lib",{ref,"' + "c" * 40 + '"}},0}')
    inner = [f'{{<<"{app}">>,<<"{"12" * 32}">>}}' for app, *_ in reversed(_PINS)]
    outer = [f'{{<<"{app}">>,<<"{pair.upper() * 32}">>}}' for app, *_, pair in reversed(_PINS)]
    return ('{"1.2.0",[' + ",".join(pins) + ']}.\n[{pkg_hash,[' + ",".join(inner)
            + ']},{pkg_hash_ext,[' + ",".join(outer) + ']}].\n').encode()


@pytest.fixture(scope="module", params=[
    "literal",
    pytest.param("erl", marks=pytest.mark.skipif(not _ERL.is_absolute(), reason="requires explicitly provisioned erl")),
])
def lock_bytes(request, tmp_path_factory):
    if request.param == "literal":
        return _literal()
    home = tmp_path_factory.mktemp("erl-offline")
    env = {"HOME": str(home), "TMPDIR": str(home), "LANG": "C.UTF-8",
           "PATH": os.pathsep.join((str(_ERL.parent), "/usr/bin", "/bin"))}
    if os.name == "nt":
        env.update(SYSTEMROOT=os.environ["SYSTEMROOT"], USERPROFILE=str(home), TEMP=str(home), TMP=str(home))
    result = subprocess.run([_ERL, "-noshell", "-noinput", "-eval", _PROGRAM],
                            cwd=home, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, timeout=60, check=True)
    return result.stdout


def _prepare(root, raw, *, graph=True):
    folder = root / "inventory"
    folder.mkdir()
    (folder / "rebar.lock").write_bytes(raw)
    (folder / "rebar.config").write_bytes(b"% Private project configuration is out of scope.\n")
    approval = {
        "schema": 1, "lock_sha256": sha256(raw).hexdigest(),
        "public_packages": [
            {"app": app, "name": name, "version": version, "outer_sha256": pair * 32}
            for app, name, version, _, pair in reversed(_PINS[:-1])
        ],
    }
    if graph:
        approval["edges"] = [{"from": "local_d", "to": "local_e"}, {"from": "local_d", "to": "local_a"},
                             {"from": "local_e", "to": "local_b"}]
    receipt = write(root / "approval.json", approval)
    db = write(root / "osv.json", [
        record("Hex", "public_codec"),
        dict(record("Hex", "private_codec", "9.8.7"), id="TEST-Excluded"),
    ])
    return [str(folder), "--offline", "--advisories", str(db), "--rebar-build", str(receipt),
            "--fail-on", "any", "-o", str(root / "report")]


def _check_privacy(report):
    for path in report.rglob("*"):
        if path.is_file():
            contents = path.read_bytes().lower()
            assert all(value not in contents for value in (b"local_a", b"local_b", b"local_g",
                                                           b"private_codec", b"private.invalid", b"9.8.7"))


def test_alias_keyed_hashes_and_git_boundary(lock_bytes, offline):
    from scripts import rebar_lock

    records = rebar_lock.parse(lock_bytes.decode("utf-8"))
    assert rebar_lock.counts(records) == _COUNTS
    for actual, (alias, name, version, level, pair) in zip(records[:-1], _PINS, strict=True):
        assert actual == {"app": alias, "level": level, "package": name, "version": version,
                          "inner_sha256": "12" * 32, "outer_sha256": pair * 32}
    assert records[-1] == {"app": "local_g", "level": 0, "package": None, "version": None,
                           "inner_sha256": None, "outer_sha256": None}


def test_registry_is_unknown_without_independent_approval(tmp_path, lock_bytes, offline):
    argv = _prepare(tmp_path, lock_bytes)
    assert ci.main([*argv[:4], *argv[6:]]) == 3
    out = Path(argv[-1])
    summary = read(out / "summary.json")
    project, = summary["projects"]
    assert summary["versions_checked"] == 0 and not read(out / "findings.json")
    assert project["rebar_counts"] == _COUNTS and not project["packages"]
    assert "rebar_registry_unknown" in project["inventory_reasons"]
    _check_privacy(out)


@pytest.mark.parametrize("graph", [False, True])
def test_approved_instances_need_edges_to_explain_their_depth(tmp_path, lock_bytes, offline, graph):
    argv = _prepare(tmp_path, lock_bytes, graph=graph)
    assert ci.main(argv) == 1
    out = Path(argv[-1])
    summary = read(out / "summary.json")
    project, = summary["projects"]
    assert summary["coverage"] == "partial" and summary["versions_checked"] == 4
    assert project["instances"] == 5 and project["rebar_build"]["counts"] == _COUNTS
    assert project["rebar_build"]["graph"] is graph
    row, = read(out / "findings.json")
    assert row["purl"] == _CODEC
    assert row["component_refs"] == ["depreach:rebar:1", "depreach:rebar:2"]
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["dependency_paths"] == row["dependency_paths"]
    for level, path in enumerate(row["dependency_paths"], 1):
        assert path["rebar_level"] == level and path["outer_sha256"] == "ab" * 32
        if graph:
            assert path["status"] == "resolved" and len(path["steps"]) == level + 1
            assert path["steps"][-1]["to"] == row["component_refs"][level - 1]
        else:
            assert path["status"] == "unknown" and not path["steps"]
    _check_privacy(out)


@pytest.mark.parametrize("damage", ["inner_hash", "wrong_version", "shorter_path"])
def test_mismatched_receipt_fails_before_findings(tmp_path, lock_bytes, offline, damage):
    argv = _prepare(tmp_path, lock_bytes)
    receipt = Path(argv[5])
    approval = read(receipt)
    if damage == "inner_hash":
        approval["public_packages"][-1]["outer_sha256"] = "12" * 32
    elif damage == "wrong_version":
        approval["public_packages"][-1]["version"] = "1.0.0"
    else:
        approval["edges"].append({"from": "local_d", "to": "local_b"})
    write(receipt, approval)
    assert ci.main(argv) == 4
    summary = read(Path(argv[-1]) / "summary.json")
    assert summary["errors"] and not summary["findings"]
