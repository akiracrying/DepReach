"""WordPress exports are untrusted metadata. An installed slug does not authorize an OSV lookup."""
import json

import pytest

from scripts import polyglot, wordpress_inventory as wp


def extension(slug="viewer", *, kind="plugin", version="1.0", status="active", requires=()):
    return dict(kind=kind, slug=slug, version=version, status=status, requires=list(requires))


def approval(row, root=False):
    return dict(kind=row["kind"], slug=row["slug"], version=row["version"], root=root,
                origin=f'https://wordpress.org/{row["kind"]}s/{row["slug"]}/')


def dump(rows):
    return json.dumps(dict(schema=1, extensions=rows))


def graph(rows, packages):
    inv = polyglot._Inventory("wordpress", True)
    records, selected = wp.read(dump(rows), packages)
    counts = wp.project(inv, records, selected)
    return inv, counts


@pytest.mark.parametrize("text", [
    "null", "true", "[]", "not-json", '{"extensions":[]}', '{"schema":1}',
    '{"schema":1,"extensions":[],"extra":{}}', '{"schema":true,"extensions":[]}',
    '{"schema":1.0,"extensions":[]}', '{"schema":1,"extensions":null}',
    '{"schema":1,"schema":1,"extensions":[]}', '{"schema":1,"extensions":[],"extensions":[]}',
    '{"schema":1,"extensions":[{"slug":"private","slug":"viewer","version":"1.0",'
    '"kind":"plugin","status":"active","requires":[]}]}',
    '{"schema":1,"extensions":[NaN]}', '{"schema":1,"extensions":[Infinity]}', "[" * 1500 + "]" * 1500,
])
def test_invalid_documents_do_not_return_private_inputs(text):
    with pytest.raises(ValueError) as err:
        wp.read(text)
    assert "private" not in str(err.value)


@pytest.mark.parametrize("change", [
    {"slug": ""}, {"slug": "bad slug"}, {"slug": "Viewer"}, {"slug": "_viewer"}, {"slug": "viewer."},
    {"slug": "../private"}, {"slug": "plugins/viewer"}, {"slug": "plugin.php\\viewer"}, {"slug": "v..x"},
    {"slug": "a" * 129}, {"slug": None}, {"slug": "vіewer"}, {"slug": []}, {"slug": "viewer\x00"},
    {"kind": "core"}, {"kind": []}, {"kind": "Plugin"}, {"kind": "plugin/"},
    {"version": ""}, {"version": True}, {"version": "1" * 257}, {"version": "1.0\n"}, {"version": "1.0 "},
    {"status": "active-network "}, {"status": "parent"}, {"status": []}, {"status": "must-use"},
    {"requires": "other"}, {"requires": ["viewer"]}, {"requires": ["one", "one"]},
    {"requires": ["../path"]}, {"requires": [1]}, {"requires": [{}]}, {"requires": None},
    {"origin": "https://wordpress.org/plugins/viewer/"}, {"root": True},
])
def test_invalid_or_ambiguous_raw_fields(change):
    with pytest.raises(ValueError):
        wp.read(dump([dict(extension(), **change)]))


@pytest.mark.parametrize("field", ["kind", "status", "version", "slug", "requires"])
def test_missing_raw_fields(field):
    row = extension()
    del row[field]
    with pytest.raises(ValueError):
        wp.read(dump([row]))


@pytest.mark.parametrize("second", [extension(), extension(version="2.0"), extension(status="inactive")])
def test_single_site_has_one_version_and_status_per_kind_and_slug(second):
    with pytest.raises(ValueError):
        wp.read(dump([extension(), second]))


def theme(slug, status, *requires):
    return extension(slug, kind="theme", status=status, requires=requires)


@pytest.mark.parametrize("rows", [
    [theme("a", "active"), theme("b", "active")],
    [theme("a", "active-network")],
    [theme("a", "active", "a")],
    [theme("a", "parent")],
    [theme("a", "active", "b"), theme("b", "inactive")],
    [theme("a", "active", "b"), theme("c", "parent")],
    [theme("a", "active", "b"), theme("b", "parent"), theme("c", "parent")],
    [theme("a", "active", "b"), theme("b", "parent", "c")],
    [theme("a", "inactive", "b"), theme("b", "inactive", "c")],
    [theme("a", "inactive", "b"), theme("b", "inactive", "a")],
    [theme("a", "active", "b", "c")],
    [theme("a", "inactive", "b", "c")],
])
def test_parent_state_including_unapproved_themes(rows):
    with pytest.raises(ValueError):
        wp.read(dump(rows))


def test_unapproved_names_and_versions_never_enter_an_export():
    public = extension(requires=["private.custom", "private_tool", "private-absent", "child"])
    rows = [public, extension("private.custom", version="private/internal"), extension("private_tool"),
            extension("child", status="inactive")]
    inv, counts = graph(rows, [approval(public, True), approval(rows[-1])])
    assert counts == dict(records=4, approved=2, other=2, plugins=2, themes=0, inactive=1,
                          roots=1, requirements=4, edges=1, missing=3, unrooted=0)
    assert "wordpress_unverified_extension" in inv.reasons and "wordpress_missing_dependency" in inv.reasons
    assert "private" not in json.dumps(inv.export(b""))
    assert "private" not in str(wp.read(dump(rows), [approval(public)]))


@pytest.mark.parametrize("kind", ["plugin", "theme"])
def test_a_same_named_extension_of_the_other_kind_cannot_satisfy_an_edge(kind):
    rows = [extension("viewer", kind=kind, requires=["renderer"]),
            extension("renderer", kind="plugin" if kind == "theme" else "theme")]
    inv, counts = graph(rows, [approval(rows[0], True), approval(rows[1])])
    assert counts["edges"] == 0 and counts["requirements"] == counts["missing"] == counts["unrooted"] == 1
    assert "wordpress_missing_dependency" in inv.reasons
    assert set(inv.edges) == {polyglot._ROOT}


def test_cycles_remain_declarations_and_do_not_create_roots():
    rows = [extension("a", requires=["b"]), extension("b", requires=["a"])]
    inv, counts = graph(rows, [approval(row) for row in rows])
    assert counts["roots"] == 0 and counts["unrooted"] == counts["edges"] == 2
    assert polyglot._ROOT not in inv.edges and "wordpress_dependency_cycle" in inv.reasons


def test_empty_inventory_retains_explicit_gaps():
    inv, counts = graph([], None)
    assert not any(counts.values())
    assert "wordpress_registry_unapproved" in inv.reasons
    assert inv.export(b"")["depreach"]["completeness"] == "unknown"


def test_full_capacity_with_transitive_edges_and_canonical_order():
    names = [f"plugin-{i:04d}" for i in range(2048)]
    rows = [extension(name, requires=[names[(n + offset) % len(names)] for offset in range(1, 5)])
            for n, name in enumerate(names)]
    packages = [approval(row, n == 0) for n, row in enumerate(rows)]
    inv, counts = graph(rows, packages)
    assert counts["records"] == counts["approved"] == 2048 and not counts["unrooted"]
    assert counts["edges"] == counts["requirements"] == 8192
    reordered, _ = graph(rows[::-1], packages[::-1])
    assert inv.export(b"") == reordered.export(b"")
    with pytest.raises(ValueError):
        wp.read(dump(rows + [extension()]))
    rows[0]["requires"].append("extra")
    with pytest.raises(ValueError):
        wp.read(dump(rows))
