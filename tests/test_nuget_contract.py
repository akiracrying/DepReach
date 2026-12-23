"""Use authored XML, JSON and release metadata. No SDK or external service is needed."""
import base64
from codecs import BOM_UTF8
from copy import deepcopy
import hashlib
import json

import pytest

from scripts.nuget_contract import prepare
from scripts.nuget_packages import Feed
from tests.nuget_example import build


_NAME = "Sample.Codec"
_OLD = "1.2.3"
_NEW = "1.2.4"


def _digest(name, version):
    return base64.b64encode(hashlib.sha512(f"{name}/{version}".encode()).digest()).decode()


def _row(name, version, children=None, *, direct=False):
    row = {"type": "Transitive", "resolved": version, "contentHash": _digest(name, version)}
    if direct:
        row.update(type="Direct", requested=f"[{version}, )")
    if children is not None:
        row["dependencies"] = children
    return row


def _project(requests):
    refs = "".join(f'    <PackageReference Include="{name}" Version="{spec}" />\n'
                   for name, spec in requests.items())
    return f"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>
  </PropertyGroup>
  <ItemGroup>
{refs}  </ItemGroup>
</Project>
""".encode()


def _graph(spec="[1.2.3, 1.3.0)"):
    project = _project({"Left": "2.0.0", "RIGHT": "3.0.0"})
    packages = {
        "Left": _row("Left", "2.0.0", {"sample.CODEC": "1.2.3"}, direct=True),
        "Right": _row("Right", "3.0.0", {_NAME: spec}, direct=True),
        _NAME: _row(_NAME, _OLD, {"Child": "1.0.0"}),
        "Child": _row("Child", "1.0.0"),
    }
    return project, packages


def _lock(packages):
    return json.dumps({"version": 1, "dependencies": {"net8.0": packages}}, indent=2).encode()


def _lookup(packages):
    def lookup(name, version):
        return {"id": name.lower(), "version": version, "sha512": _digest(name, version),
                "dependencies": dict(packages[name].get("dependencies", {}))}

    return lookup


def _blocked(project, lock, *, lookup=None, name=_NAME, version=_NEW, reason=None):
    if lookup is None:
        lookup = lambda *_: pytest.fail("Invalid inputs should be rejected before consulting the feed")
    with pytest.raises(ValueError, match=r"^nuget_[a-z_]+$") as exc:
        prepare(project, lock, name, version, lookup=lookup)
    if reason:
        assert str(exc.value) == "nuget_" + reason


@pytest.mark.parametrize("transitive", [False, True])
def test_offline_feed_matches_a_single_direct_or_transitive_pin(tmp_path, transitive):
    directory, feed, manifest, _ = build(tmp_path, transitive=transitive)
    packages = Feed(feed, manifest, outside=(directory,))
    project = (directory / "Sample.csproj").read_bytes()
    lock = (directory / "packages.lock.json").read_bytes()
    after, frozen, proof = prepare(project, lock, "sample.codec", _NEW, lookup=packages.lookup)
    assert proof == {"strategy": "nuget_transitive_pin" if transitive else "nuget_direct_pin",
                     "previous_version": _OLD, "affected_id": _NAME, "incoming_requirements": int(transitive),
                     "packages_checked": 1 + int(transitive)}
    if transitive:
        assert after == project.replace(b"  </ItemGroup>",
                                        b'    <PackageReference Include="Sample.Codec" Version="[1.2.4]" />\n'
                                        b"  </ItemGroup>")
    else:
        assert after == project.replace(b'Version="1.2.3"', b'Version="[1.2.4]"')
    expected = json.loads(lock)
    archive = feed / "sample.codec.1.2.4.nupkg"
    expected["dependencies"]["net8.0"][_NAME] = {
        "type": "Direct", "requested": "[1.2.4, 1.2.4]", "resolved": _NEW,
        "contentHash": base64.b64encode(hashlib.sha512(archive.read_bytes()).digest()).decode(),
    }
    assert frozen == json.dumps(expected, indent=2).encode()
    _blocked(after, frozen, reason="not_patch_upgrade")


@pytest.mark.parametrize("exact", [False, True])
def test_direct_patch_preserves_bom_crlf_comments_quoting_and_unrelated_versions(exact):
    previous = "[1.2.3]" if exact else _OLD
    project = _project({_NAME: previous, "Child": _OLD})
    project = project.replace(b'<PackageReference Include="Sample.Codec" Version="' + previous.encode() + b'" />',
                              b"<PackageReference Version = '" + previous.encode() + b"' Include='Sample.Codec'/>")
    decoy = '<!-- résumé <PackageReference Include="Sample.Codec" Version="1.2.3" /> -->\n'.encode()
    project = BOM_UTF8 + (b'<?xml version="1.0" encoding="utf-8"?>\n' + decoy + project).replace(b"\n", b"\r\n")
    rows = {_NAME: _row(_NAME, _OLD, direct=True), "Child": _row("Child", _OLD, direct=True)}
    if exact:
        rows[_NAME]["requested"] = "[1.2.3, 1.2.3]"
    lock = BOM_UTF8 + _lock(rows).replace(b"\n", b"\r\n") + b"\r\n"
    after, frozen, proof = prepare(project, lock, _NAME, _NEW, lookup=_lookup(rows))
    assert after == project.replace(f"'{previous}'".encode(), b"'[1.2.4]'")
    assert proof["strategy"] == "nuget_direct_pin" and proof["incoming_requirements"] == 0
    assert frozen.startswith(BOM_UTF8) and frozen.endswith(b"\r\n") and b"\n" not in frozen.replace(b"\r\n", b"")
    assert json.loads(frozen)["dependencies"]["net8.0"]["Child"] == rows["Child"]


def test_shared_transitive_package_with_children_checks_each_release_once_and_preserves_every_edge():
    project, packages = _graph()
    calls = []

    def lookup(name, version):
        calls.append((name, version))
        record = _lookup(packages)(name, version)
        if name == "Left":
            record["dependencies"] = {_NAME: "[1.2.3, )"}
        return record

    project = BOM_UTF8 + project.replace(b"    <", b"\t<").replace(b"\n", b"\r\n")
    lock = _lock(packages)
    after, frozen, proof = prepare(project, lock, "SAMPLE.CODEC", _NEW, lookup=lookup)
    assert after == project.replace(b"  </ItemGroup>",
                                    b'\t<PackageReference Include="Sample.Codec" Version="[1.2.4]" />\r\n'
                                    b"  </ItemGroup>")
    assert proof["incoming_requirements"] == 2 and proof["packages_checked"] == 4
    assert sorted(calls) == sorted([(name, row["resolved"]) for name, row in packages.items()] + [(_NAME, _NEW)])
    expected = deepcopy(packages)
    expected[_NAME].update(type="Direct", requested="[1.2.4, 1.2.4]", resolved=_NEW, contentHash=_digest(_NAME, _NEW))
    assert json.loads(frozen)["dependencies"]["net8.0"] == expected


def test_unrelated_lock_bytes_survive_escaped_keys_mixed_whitespace_and_type_last():
    project, packages = _graph()
    row = packages[_NAME]
    row["type"] = row.pop("type")
    raw = b"\n\t" + _lock(packages) + b"  \r\n"
    raw = raw.replace(b'"Sample.Codec": {', b'"Sample\\u002eCodec" : {')
    raw = raw.replace(b'"type": "Transitive"', b'"type" :\t"Transitive"', 1)
    raw = raw.replace(b'"dependencies": {', b'"dependencies":\t{')
    expected = raw.replace(b'"resolved": "1.2.3"', b'"resolved": "1.2.4"')
    expected = expected.replace(_digest(_NAME, _OLD).encode(), _digest(_NAME, _NEW).encode())
    expected = expected.replace(b'"type" :\t"Transitive"',
                                b'"type" :\t"Direct",\n        "requested" :\t"[1.2.4, 1.2.4]"')
    assert prepare(project, raw, _NAME, _NEW, lookup=_lookup(packages))[1] == expected


@pytest.mark.parametrize("name", ["dependencies", "net8.0", "version", "type", "requested"])
def test_schema_names_as_package_ids_do_not_redirect_the_update(name):
    packages = {key: _row(key, _OLD, direct=True) for key in ("Other", name)}
    project = _project(dict.fromkeys(packages, _OLD))
    original = _lock(packages)
    _, updated, _ = prepare(project, original, name, _NEW, lookup=_lookup(packages))
    assert json.loads(updated)["dependencies"]["net8.0"]["Other"] == packages["Other"]
    assert json.loads(updated)["dependencies"]["net8.0"][name]["resolved"] == _NEW


def test_direct_pin_may_not_override_a_parents_upper_bound():
    _, packages = _graph("(, 1.2.4)")
    packages[_NAME].update(type="Direct", requested="[1.2.3, 1.2.3]")
    project = _project({"Left": "2.0.0", "Right": "3.0.0", _NAME: "[1.2.3]"})
    _blocked(project, _lock(packages), reason="dependency_conflict")


@pytest.mark.parametrize("spec", ["1.2.3", "(1.2.2, 1.2.4]", "(,1.2.5)", "[1.2.0, )", "[1.2.3,1.2.10)"])
def test_both_existing_and_next_version_satisfy_all_numeric_intervals(spec):
    project, packages = _graph(spec)
    assert prepare(project, _lock(packages), _NAME, _NEW, lookup=_lookup(packages))[2]["incoming_requirements"] == 2


@pytest.mark.parametrize("spec", ["[1.2.3]", "[1.2.3, 1.2.3]", "(,1.2.4)", "[1.2.0,1.2.4)", "(1.2.3,)", "1.2.4"])
def test_one_incompatible_parent_rejects_the_whole_diamond(spec):
    project, packages = _graph(spec)
    _blocked(project, _lock(packages), reason="dependency_conflict")


@pytest.mark.parametrize("spec", ["", "1.*", "(,)", "1.2", "1.0.0-beta", "01.2.3", "1.2.3.4", "[1.2.3, )extra"])
def test_unsupported_dependency_ranges_are_not_unbounded(spec):
    project, packages = _graph(spec)
    _blocked(project, _lock(packages), reason="dependency_mismatch")


@pytest.mark.parametrize("version", ["1.2.2", "1.2.3", "1.3.0", "2.0.0", "1.2.4-rc1", "1.2.04", "1.2.4+build",
                                     "1.2.4.0", "1.2.1234567890", "v1.2.4", None])
def test_requires_a_strict_stable_patch_upgrade(version):
    project, packages = _graph()
    _blocked(project, _lock(packages), version=version)


@pytest.mark.parametrize("problem", ["cycle", "orphan", "missing", "ambiguous", "duplicate_edge", "request",
                                     "direct", "unlisted_direct", "transitive_request", "unknown_target"])
def test_all_nodes_must_belong_to_one_consistent_restore(problem):
    project, packages = _graph()
    if problem == "cycle":
        packages["Child"]["dependencies"] = {"LEFT": "2.0.0"}
    elif problem == "orphan":
        packages["Other"] = _row("Other", "5.0.0")
    elif problem == "missing":
        del packages["Child"]
    elif problem == "ambiguous":
        packages["left"] = packages["Left"]
    elif problem == "duplicate_edge":
        packages["Left"]["dependencies"][_NAME] = _OLD
    elif problem == "request":
        packages["Left"]["requested"] = "[2.0.0, 2.0.0]"
    elif problem == "direct":
        packages["Left"]["resolved"] = "1.9.9"
    elif problem == "unlisted_direct":
        packages["Child"].update(type="Direct", requested="[1.0.0, )")
    elif problem == "transitive_request":
        packages[_NAME]["requested"] = "[1.2.3, )"
    _blocked(project, _lock(packages), name="Absent" if problem == "unknown_target" else _NAME)


@pytest.mark.parametrize("package", [("Left", "2.0.0"), ("Child", "1.0.0"), (_NAME, _OLD), (_NAME, _NEW)])
@pytest.mark.parametrize("problem", ["id", "version", "hash", "deps", "missing", "exception", "extra"])
def test_every_release_must_be_verified_and_the_candidate_graph_must_match(package, problem):
    project, packages = _graph()

    def lookup(name, version):
        row = _lookup(packages)(name, version)
        if (name, version) == package:
            if problem == "id":
                row["id"] = "Private.Other"
            elif problem == "version":
                row["version"] = "7.0.1"
            elif problem == "hash":
                row["sha512"] = _digest(_NAME, _OLD) if version == _NEW else _digest("Wrong", version)
            elif problem == "deps":
                row["dependencies"] = {"Child": "0.9.9"}
            elif problem == "missing":
                return None
            elif problem == "extra":
                row["listed"] = False
            else:
                raise ValueError("private-release-failure")
        return row

    _blocked(project, _lock(packages), lookup=lookup)


@pytest.mark.parametrize("old,new", [
    ("Microsoft.NET.Sdk", "Microsoft.NET.Sdk.Web"), ("net8.0", "net9.0"),
    ("<PropertyGroup>", '<PropertyGroup Condition="true">'),
    ("<ItemGroup>", '<ItemGroup Condition="true">'), ("<ItemGroup>", "<ItemGroup/><ItemGroup>"),
    ("</Project>", '<Import Project="private-build.props"/></Project>'),
    ("</Project>", '<Target Name="inert"/></Project>'),
    ("</PropertyGroup>", "<Version>1.0.0</Version></PropertyGroup>"),
    ("</PropertyGroup>", "<TargetFramework>net8.0</TargetFramework></PropertyGroup>"),
    ('Include="Left"', 'Update="Left"'), ('Include="Left"', 'Include="right"'),
    ('Include="Left"', 'Condition="true" Include="Left"'),
    ('Version="2.0.0"', 'Version="$(Private)"'), ('Version="2.0.0"', 'Version="[2.0.0, )"'),
    ('Version="2.0.0"', 'Version="2.0.0-rc"'), ('Version="2.0.0"', 'Version="2.0.00"'),
    ('Version="2.0.0"', 'Version="2.0.0" PrivateAssets="all"'),
    ("<Project", "<!DOCTYPE Project><Project"), ("<Project", "<?private data?><Project"),
    ("<Project", '<Project xmlns:t="private"'), ("<Project", "<Wrong"),
])
def test_only_literal_unconditional_sdk_inputs_can_be_edited(old, new):
    project, packages = _graph()
    _blocked(project.replace(old.encode(), new.encode()), _lock(packages), reason="project_invalid")


@pytest.mark.parametrize("old,new", [
    (b'"version": 1', b'"version": 2'), (b'"version": 1', b'"version": true'),
    (b'"version": 1', b'"version": 1, "version": 1'), (b'"version": 1', b'"version": 1, "other": true'),
    (b'"net8.0":', b'"net7.0": {}, "net8.0":'), (b'"Direct"', b'"Project"'),
    (b'"Transitive"', b'"CentralTransitive"'), (b'"resolved": "1.2.3"', b'"resolved": "1.2.03"'),
    (b'"contentHash": "', b'"contentHash": "private-'), (b'"Left":', b'"private/name":'),
])
def test_only_a_strict_v1_lock_for_the_expected_target_is_accepted(old, new):
    project, packages = _graph()
    _blocked(project, _lock(packages).replace(old, new), reason="lock_invalid")


@pytest.mark.parametrize("count", [63, 64])
def test_leave_room_for_the_candidate_lookup(count):
    packages = {_NAME: _row(_NAME, _OLD, direct=True)}
    packages.update({f"Lib{i}": _row(f"Lib{i}", _OLD, direct=True) for i in range(1, count)})
    project = _project(dict.fromkeys(packages, _OLD))
    if count > 63:
        _blocked(project, _lock(packages), reason="package_limit")
    else:
        assert prepare(project, _lock(packages), _NAME, _NEW, lookup=_lookup(packages))[2]["packages_checked"] == count
