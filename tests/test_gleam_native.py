"""Compare saved Hex selections and generated path locks with offline Gleam 1.19.2."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess

import pytest

from scripts import polyglot


_GLEAM = Path(os.environ.get("DEPREACH_GLEAM_BINARY", ""))
pytestmark = pytest.mark.skipif(not _GLEAM.is_absolute(), reason="requires explicitly provisioned Gleam 1.19.2")
_CASES = {
    # Main roots, development roots and the requirements of each parent.
    "direct": (["leaf"], [], {}),
    "dev_alias": ([], ["debug_tool"], {"debug_tool": ["leaf"]}),
    "nested": (["bridge"], [], {"bridge": ["middle"], "middle": ["leaf"]}),
    "diamond": (["left"], ["right"], {"left": ["leaf"], "right": ["leaf"]}),
    "shared_root": (["leaf"], ["right"], {"right": ["leaf"]}),
    "multiple": (["bridge", "left"], ["debug_tool"], {
        "bridge": ["middle", "leaf"], "left": ["middle"], "middle": ["leaf"],
        "debug_tool": ["second_leaf"],
    }),
}


def _run(folder, *args):
    env = {k: os.environ[k] for k in ("SystemDrive", "SystemRoot") if k in os.environ}
    env.update(dict.fromkeys(("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CACHE_HOME",
                              "TMP", "TEMP", "TMPDIR"), str(folder.parent)))
    env.update(HTTPS_PROXY="http://127.0.0.1:1", HTTP_PROXY="http://127.0.0.1:1", NO_COLOR="1", LANG="C.UTF-8")
    result = subprocess.run([_GLEAM, *args], cwd=folder, env=env, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=30, check=True)
    assert b"Downloading" not in result.stderr
    return result.stdout.decode("utf-8").splitlines()


def _paths(lines, versions):
    paths, stack = set(), []
    for line in lines:
        match = re.fullmatch(r"([ │├─└]*)([a-z_]+) v([0-9.]+)", line)
        assert match, line
        prefix, name, version = match.groups()
        depth, partial = divmod(len(prefix), 4)
        assert not partial and depth <= len(stack) and versions[name] == version
        stack[depth:] = [name]
        paths.add(tuple(stack))
    return paths


def _snapshot(folder, main, dev, edges):
    assert _run(folder, "--version") == ["gleam 1.19.2"]
    before = (folder / "manifest.toml").read_bytes()
    heading, _, *rows = _run(folder, "deps", "list")
    assert heading.split() == ["Package", "Version"]
    versions = dict(line.split() for line in rows)
    paths = _paths(_run(folder, "deps", "tree"), {**versions, "sample": "1.0.0"})
    assert len(versions) == len(rows) and set(versions) == {path[-1] for path in paths if len(path) > 1}
    assert {path[-1] for path in paths if len(path) == 2} == set(main + dev)
    assert {path[-2:] for path in paths if len(path) > 2} == {
        (parent, child) for parent, deps in edges.items() for child in deps
    }
    for name in versions:
        reverse = _paths(_run(folder, "deps", "tree", "--invert", name), {**versions, "sample": "1.0.0"})
        assert {path[::-1] for path in reverse if path[-1] == "sample"} == {path for path in paths if path[-1] == name}
    assert before == (folder / "manifest.toml").read_bytes()
    return versions, paths


def _hex(folder, case):
    """Supply complete matching metadata. Never ask the CLI to resolve a missing Hex release."""
    main, dev, edges = _CASES[case]
    project = ['name = "sample"', 'version = "1.0.0"']
    requirements = ["[requirements]"]
    key = "dev-dependencies" if case == "dev_alias" else "dev_dependencies"
    for section, names, spec in [("dependencies", main, ">= 1.0.0 and < 2.0.0"), (key, dev, "~> 1.0")]:
        project.append(f"[{section}]")
        for name in names:
            project.append(f'{name} = "{spec}"')
            requirements.append(f'{name} = {{ version = "{spec}" }}')
    names = set(main + dev).union(*edges.values())
    releases, rows = [], ["packages = ["]
    for index, name in enumerate(sorted(names, reverse=True)):
        version = f"1.{index}.3"
        digest = sha256(f"{name}-{version}".encode()).hexdigest()
        releases.append({"name": name, "version": version, "outer_sha256": digest})
        tools = '["rebar3"], otp_app = "other_app"' if name == "middle" else '["gleam"]'
        deps = json.dumps(edges.get(name, []))
        rows.append(f'  {{ name = "{name}", version = "{version}", build_tools = {tools}, '
                    f'requirements = {deps}, source = "hex", outer_checksum = "{digest.upper()}" }},')
    spec = "\n".join(project) + "\n"
    manifest = "\n".join([*rows, "]", "", *requirements]) + "\n"
    (folder / "gleam.toml").write_bytes(spec.encode())
    (folder / "manifest.toml").write_bytes(manifest.encode())
    versions, paths = _snapshot(folder, main, dev, edges)
    assert versions == {r["name"]: r["version"] for r in releases}
    assert not (folder / "build").exists()
    return polyglot.tomllib.loads(manifest), polyglot.tomllib.loads(spec), releases, versions, paths


def _scan(manifest, **kwargs):
    from scripts.gleam_manifest import read_gleam

    inv = polyglot._Inventory("gleam", include_dev=True)
    counts = read_gleam(inv, manifest, **kwargs)
    return inv, counts


@pytest.mark.parametrize("case", list(_CASES))
def test_approved_public_packages_match_native_forward_and_reverse_trees(tmp_path, case):
    manifest, project, releases, versions, paths = _hex(tmp_path, case)
    inv, counts = _scan(manifest, project=project, packages=releases)
    assert counts["approved"] == len(versions) and not counts["other"]
    names = {row["bom-ref"]: row["name"] for row in inv.components}
    names[polyglot._ROOT] = "sample"
    assert {(names[parent], names[child]) for parent, deps in inv.edges.items() for child in deps} == {
        path[-2:] for path in paths if len(path) > 1
    }
    main, dev, _ = _CASES[case]
    assert {key: sorted(names[ref] for ref in refs) for key, refs in inv.gleam_roots.items()} == {
        "main": sorted(main), "dev": sorted(dev),
    }
    assert {row["name"]: row["version"] for row in inv.components} == versions
    for row in inv.components:
        name = row["name"]
        roots = {path[1] for path in paths if path[-1] == name}
        scopes = {("main" if root in main else "dev") for root in roots}
        expected = "both" if len(scopes) == 2 else scopes.pop()
        assert row["purl"] == f"pkg:hex/{name}@{versions[name]}"
        assert {prop["name"]: prop["value"] for prop in row["properties"]} == {
            "depreach:outer_sha256": sha256(f"{name}-{versions[name]}".encode()).hexdigest(),
            "depreach:scope": expected,
        }


@pytest.mark.parametrize("case", list(_CASES))
def test_native_listing_and_checksum_do_not_approve_hex_packages(tmp_path, case):
    manifest, _, _, versions, _ = _hex(tmp_path, case)
    inv, counts = _scan(manifest)
    assert counts["entries"] == counts["other"] == len(versions)
    assert not inv.components and not inv.edges and "gleam_registry_unapproved" in inv.reasons


@pytest.mark.parametrize("case", ["direct", "diamond"])
def test_native_path_only_generated_lock_stays_private(tmp_path, case):
    main, dev, edges = _CASES[case]
    names = set(main + dev).union(*edges.values())
    for name in sorted(names | {"sample"}):
        folder = tmp_path / name
        folder.mkdir()
        rows = [f'name = "{name}"', 'version = "1.0.0"']
        for key, deps in (("dependencies", main if name == "sample" else edges.get(name, [])),
                          ("dev_dependencies", dev if name == "sample" else [])):
            rows.append(f"[{key}]")
            rows.extend(f'{child} = {{ path = "../{child}" }}' for child in deps)
        (folder / "gleam.toml").write_bytes(("\n".join(rows) + "\n").encode())
    # Only local sibling directories with authored metadata, no registry pins or source files.
    app = tmp_path / "sample"
    _run(app, "deps", "download")
    versions, _ = _snapshot(app, main, dev, edges)
    assert set(versions) == names
    manifest = polyglot.tomllib.loads((app / "manifest.toml").read_text(encoding="utf-8"))
    assert all(package["source"] == "local" for package in manifest["packages"])
    inv, counts = _scan(manifest)
    assert counts["entries"] == counts["other"] == len(names)
    assert not inv.components and not inv.edges


@pytest.mark.parametrize("change", ["version", "hash", "missing_parent", "missing_leaf"])
def test_native_tree_cannot_fill_missing_or_conflicting_provenance(tmp_path, change):
    manifest, project, releases, versions, _ = _hex(tmp_path, "nested")
    if change in {"version", "hash"}:
        leaf, = [r for r in releases if r["name"] == "leaf"]
        if change == "version":
            leaf["version"] = "1.99.0"
        else:
            leaf["outer_sha256"] = "0" * 64
        with pytest.raises(ValueError):
            _scan(manifest, project=project, packages=releases)
        return
    omitted = "middle" if change == "missing_parent" else "leaf"
    inv, counts = _scan(manifest, project=project, packages=[r for r in releases if r["name"] != omitted])
    assert {row["name"] for row in inv.components} == set(versions) - {omitted}
    assert counts["other"] == counts["missing_edges"] == 1
    assert counts["unrooted"] == int(change == "missing_parent")
