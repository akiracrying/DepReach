"""Cabal projections use authored plans only. No package or compiler is invoked."""
import json

import pytest

from scripts import cabal_plan, polyglot


_ROOT = "depreach:root"
_URL = "https://hackage.haskell.org"


def _local(uid="app-1-inplace-app", *, component="exe:app", deps=(), tools=()):
    return {"id": uid, "type": "configured", "style": "local", "pkg-name": "app", "pkg-version": "1",
            "pkg-src": {"type": "local", "path": "../private-app"}, "component-name": component,
            "depends": list(deps), "exe-depends": list(tools)}


def _public(uid, name, *, version="1.2.3", digest="a" * 64, component="lib", deps=(), tools=()):
    return {"id": uid, "type": "configured", "style": "global", "pkg-name": name, "pkg-version": version,
            "pkg-src-sha256": digest, "pkg-src": {"type": "repo-tar", "repo": {"type": "secure-repo", "uri": _URL}},
            "component-name": component, "depends": list(deps), "exe-depends": list(tools)}


def _approval(row):
    return {"unit_id": row["id"], "name": row["pkg-name"], "version": row["pkg-version"],
            "sha256": row["pkg-src-sha256"]}


def _fixture():
    root = _local(deps=["gateway-2.0-a", "base-4.18"])
    gateway = _public("gateway-2.0-a", "gateway", version="2.0", digest="b" * 64, deps=["codec-1.2.3-b"])
    codec = _public("codec-1.2.3-b", "Codec")
    base = {"type": "pre-existing", "id": "base-4.18", "pkg-name": "base", "pkg-version": "4.18",
            "depends": []}
    return [root, gateway, codec, base], [root["id"]], [_approval(gateway), _approval(codec)]


def _scan(rows, roots=None, packages=None):
    doc = {"install-plan": rows, "programs": {"ghc": {"path": "/private-ghc", "args": ["private-arg"]}}}
    inv = polyglot._Inventory("cabal", include_dev=True)
    original = json.dumps([doc, roots, packages])
    counts = cabal_plan.read_cabal(inv, doc, roots=roots, packages=packages)
    assert original == json.dumps([doc, roots, packages])
    assert counts["units"] == sum(counts[k] for k in ("approved", "local", "pre_existing", "other"))
    assert counts["approved"] == len(inv.components)
    assert counts["edges"] + counts["direct"] == sum(map(len, inv.edges.values()))
    assert "cabal_installation_unverified" in inv.reasons and inv.reasons <= cabal_plan.REASONS
    result = inv.export(b"")
    assert "private" not in json.dumps(result)
    assert result["depreach"]["completeness"] == ("partial" if packages else "unknown")
    return result, counts


def _props(item):
    return {p["name"].removeprefix("depreach:"): p["value"] for p in item["properties"]}


def _inbound(node):
    raw = _props(node)["incoming"]
    records = json.loads(raw)
    assert json.dumps(sorted(records), separators=(",", ":")) == raw
    return records


def test_unapproved_plan_does_not_authorize_public_origins_or_paths():
    rows, _, _ = _fixture()
    result, counts = _scan(rows)
    assert not result["components"] and not result["dependencies"]
    assert counts == {"units": 4, "pre_existing": 1, "local": 1, "approved": 0, "other": 2, "roots": 0,
                      "edges": 0, "direct": 0, "missing_edges": 0, "setup": 0, "tools": 0}
    assert "cabal_registry_unapproved" in result["depreach"]["reasons"]
    assert "gateway" not in json.dumps(result)


@pytest.mark.parametrize("kind", ["installed", "configured"])
@pytest.mark.parametrize("suffix", ["", "/"])
def test_only_selected_global_units_produce_components(kind, suffix):
    rows, roots, packages = _fixture()
    rows[1]["type"] = kind
    rows[1]["pkg-src"]["repo"]["uri"] += suffix
    result, counts = _scan(rows, roots, packages)
    assert _scan(rows[::-1], roots, packages[::-1]) == (result, counts)
    assert counts == {"units": 4, "pre_existing": 1, "local": 1, "approved": 2, "other": 0, "roots": 1,
                      "edges": 1, "direct": 1, "missing_edges": 1, "setup": 0, "tools": 0}
    assert set(result["depreach"]["reasons"]) == {"cabal_installation_unverified", "cabal_pre_existing",
                                                "cabal_missing_dependency"}
    codec, gateway = result["components"]
    assert codec["purl"] == "pkg:hackage/Codec@1.2.3" and gateway["purl"] == "pkg:hackage/gateway@2.0"
    assert _props(gateway) == {"unit_id": "gateway-2.0-a", "component": "lib", "source_sha256": "b" * 64,
                               "incoming": '[["depreach:root","library","exe:app","app-1-inplace-app"]]'}
    assert _inbound(codec) == [["depreach:cabal:2", "library", "lib", ""]]
    assert result["dependencies"] == [{"ref": "depreach:cabal:2", "dependsOn": ["depreach:cabal:1"]},
                                      {"ref": _ROOT, "dependsOn": ["depreach:cabal:2"]}]


def test_repeated_builds_and_versions_do_not_exchange_edges():
    rows, roots, packages = _fixture()
    other = _public("codec-1.2.3-a", "Codec", component="lib:alternate")
    different = _public("codec-1.2.3.0-c", "Codec", version="1.2.3.0", digest="c" * 64)
    rows[2]["flags"] = {"fast": True}
    other["flags"] = {"fast": False}
    result, counts = _scan([*rows, other, different], roots, [*packages, _approval(other), _approval(different)])
    builds = {_props(n)["unit_id"]: n for n in result["components"]}
    assert counts["approved"] == 4 and counts["edges"] == counts["direct"] == 1
    assert builds["codec-1.2.3-b"]["purl"] == builds[other["id"]]["purl"]
    assert builds[different["id"]]["purl"] == "pkg:hackage/Codec@1.2.3.0"
    assert not _inbound(builds[other["id"]]) and not _inbound(builds[different["id"]])
    assert _inbound(builds["codec-1.2.3-b"]) == [[builds["gateway-2.0-a"]["bom-ref"], "library", "lib", ""]]


def test_component_roles_are_retained_even_when_graph_edges_are_shared():
    root, second = _local("multi"), _local("second", component="test:other", deps=["tool", "codec"])
    root = {k: v for k, v in root.items() if k not in ("depends", "exe-depends", "component-name")}
    root["components"] = {"lib": {"depends": ["gateway", "gateway"], "exe-depends": ["tool", "tool"]},
                          "setup": {"depends": ["gateway"]}, "test:unit": {"depends": ["gateway"]},
                          "bench:timings": {"depends": ["gateway"]}, "exe:app": {"depends": ["codec"]}}
    gateway = _public("gateway", "gateway")
    for field in ("depends", "exe-depends", "component-name"):
        del gateway[field]
    gateway["components"] = {"lib": {"depends": ["codec"], "exe-depends": ["tool"]},
                             "setup": {"depends": ["codec"], "exe-depends": ["tool"]}}
    codec = _public("codec", "Codec", component="lib:inner")
    tool = _public("tool", "make-tool", component="exe:make")
    result, counts = _scan([root, second, gateway, codec, tool], ["second", "multi"],
                           [_approval(node) for node in [gateway, codec, tool]])
    assert counts["roots"] == 2 and counts["direct"] == 3 and counts["edges"] == 2
    assert counts["setup"] == 3 and counts["tools"] == 2 and counts["missing_edges"] == 1
    codec, gateway, tool = result["components"]
    parent = gateway["bom-ref"]
    assert _props(gateway)["component"] == "lib+setup"
    assert _inbound(gateway) == [[_ROOT, "bench", "bench:timings", "multi"], [_ROOT, "library", "lib", "multi"],
                                 [_ROOT, "setup", "setup", "multi"], [_ROOT, "test", "test:unit", "multi"]]
    assert _inbound(codec) == [[parent, "library", "lib", ""], [parent, "setup", "setup", ""],
                               [_ROOT, "library", "exe:app", "multi"], [_ROOT, "test", "test:other", "second"]]
    assert _inbound(tool) == [[parent, "setup", "setup", ""], [parent, "tool", "lib", ""],
                              [_ROOT, "tool", "lib", "multi"]]


@pytest.mark.parametrize("bridge", ["unapproved", "local", "compiler", "absent"])
def test_missing_parent_never_creates_a_shortcut(bridge):
    rows, roots, packages = _fixture()
    gateway = rows[1]
    if bridge == "local":
        rows[1] = _local(gateway["id"], deps=gateway["depends"])
    elif bridge == "compiler":
        rows[1] = dict(rows[3], id=gateway["id"], depends=gateway["depends"])
    elif bridge == "absent":
        del rows[1]
    result, counts = _scan(rows, roots, packages[1:])
    assert counts["missing_edges"] == 2 and counts["direct"] == counts["edges"] == 0
    assert not result["dependencies"] and not _inbound(result["components"][0])
    assert ("cabal_unverified_unit" in result["depreach"]["reasons"]) == (bridge in ("unapproved", "local"))


def test_wrong_component_kind_does_not_contribute_edges():
    rows, roots, packages = _fixture()
    rows[0]["exe-depends"] = [rows[1]["id"]]
    rows[2]["component-name"] = "exe:codec"
    result, counts = _scan(rows, roots, packages)
    assert counts["missing_edges"] == 3 and counts["edges"] == counts["tools"] == 0
    assert not _inbound(result["components"][0])


@pytest.mark.parametrize("field,value", [
    ("type", "pre-existing"), ("type", "local"), ("style", "inplace"), ("style", "local"),
    ("pkg-name", "Gateway"), ("pkg-version", "2.0.0"), ("pkg-src-sha256", "9" * 64), ("pkg-src", None),
    ("pkg-src", {"type": "local", "path": "x"}), ("pkg-src", {"type": "source-repo"}),
    ("pkg-src", {"type": "repo-tar", "repo": {"type": "remote-repo", "uri": _URL}}),
    ("pkg-src", {"type": "repo-tar", "repo": {"type": "secure-repo", "uri": _URL + "/other"}}),
    ("pkg-src", {"type": "repo-tar", "repo": {"type": "secure-repo", "uri": _URL, "path": "override"}}),
    ("pkg-src", {"type": "repo-tar", "repo": {"type": "secure-repo", "uri": _URL}, "uri": "elsewhere"}),
    ("pkg-src-uri", _URL), ("repo", "another"), ("pkg-src-sha256", True),
])
def test_approval_cannot_override_plan_identity(field, value):
    rows, roots, packages = _fixture()
    rows[1][field] = value
    with pytest.raises(ValueError):
        _scan(rows, roots, packages)


@pytest.mark.parametrize("case", ["missing", "extra", "type", "digest", "version", "name", "duplicate",
                                  "unknown", "conflict", "empty", "no_roots", "no_packages", "root_duplicate",
                                  "unlisted", "global_root", "compiler_root", "local_source", "other_root"])
def test_approval_is_explicit_and_unambiguous(case):
    rows, roots, packages = _fixture()
    if case == "missing":
        del packages[0]["sha256"]
    elif case == "extra":
        packages[0]["repo"] = "elsewhere"
    elif case == "type":
        packages[0]["unit_id"] = []
    elif case in ("digest", "version", "name"):
        field, target, bad = {"digest": ("sha256", "pkg-src-sha256", "G" * 64),
                              "version": ("version", "pkg-version", "1.0-alpha"),
                              "name": ("name", "pkg-name", "name-123")}[case]
        packages[0][field] = rows[1][target] = bad
    elif case == "duplicate":
        packages.append(packages[0])
    elif case == "unknown":
        packages[0]["unit_id"] = "missing"
    elif case == "conflict":
        other = _public("alternate", "Codec", digest="c" * 64)
        rows.append(other)
        packages.append(_approval(other))
    elif case == "empty":
        packages = []
    elif case == "no_roots":
        roots = None
    elif case == "no_packages":
        packages = None
    elif case == "root_duplicate":
        roots *= 2
    elif case == "unlisted":
        roots = ["missing"]
    elif case in ("global_root", "compiler_root"):
        roots = [rows[1 if case == "global_root" else 3]["id"]]
    elif case == "local_source":
        rows[0]["pkg-src"]["type"] = "remote-tar"
    else:
        rows[0]["type"] = "installed"
    with pytest.raises(ValueError):
        _scan(rows, roots, packages)


@pytest.mark.parametrize("case", ["cycle", "self", "duplicate", "dual", "empty", "nolist", "tool", "invalid",
                                  "aggregate", "aggregate_ambiguous", "aggregate_setup", "nonobject"])
def test_conflicting_components_and_cycles_are_rejected(case):
    rows, roots, packages = _fixture()
    if case in ("cycle", "self"):
        rows[2]["depends"] = [rows[1 if case == "cycle" else 2]["id"]]
    elif case == "duplicate":
        rows[3]["id"] = rows[1]["id"]
    elif case == "dual":
        rows[1]["components"] = {"lib": {"depends": []}}
    elif case == "empty":
        rows[0]["component-name"] = ""
    elif case == "nolist":
        rows[0]["depends"] = {}
    elif case == "tool":
        rows[1]["exe-depends"] = [None]
    elif case == "invalid":
        rows[1]["component-name"] = []
    elif case.startswith("aggregate"):
        for field in ("component-name", "depends", "exe-depends"):
            del rows[1][field]
        rows[1]["components"] = {"aggregate": {}, "aggregate_setup": {"setup": {"depends": []}},
                                  "aggregate_ambiguous": {"lib": {"depends": []}, "lib:extra": {"depends": []}}}[case]
    else:
        rows[2] = []
    with pytest.raises(ValueError):
        _scan(rows, roots, packages)


@pytest.mark.parametrize("bad", [None, [], {}, True, "", "x\n", "pkg:foo", "a" * 257, "pkg/x", "pkg\\x", "Å"])
def test_reject_unsafe_unit_identities(bad):
    assert not cabal_plan.valid_unit(bad)


@pytest.mark.parametrize("bad", [None, [], {}, True, "", "exe:", "lib+setup", "lib:foo/bar", "exe:x\n", "tool:a"])
def test_reject_unsafe_individual_component_identities(bad):
    assert not cabal_plan.valid_component(bad)


def test_limits_include_unapproved_units_and_repeated_dependencies():
    rows = [_local(str(i)) for i in range(10_000)]
    assert _scan(rows)[1]["local"] == 10_000
    with pytest.raises(ValueError):
        _scan([*rows, _local("extra")])
    other = _local("unapproved", deps=["duplicate"] * 50_000)
    assert _scan([other])[1]["units"] == 1
    other["exe-depends"] = ["extra"]
    with pytest.raises(ValueError):
        _scan([other])
