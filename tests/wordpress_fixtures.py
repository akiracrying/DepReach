"""Synthetic single-site snapshot. No site or target code is needed."""
from hashlib import sha256

from tests.test_ci import advisory, write


def coordinate(kind, slug="reader", version="1.0"):
    return f"pkg:generic/wordpress/{slug}@{version}?extension={kind}&registry=wordpress.org"


def prepare(tmp_path, case="transitive"):
    directory = tmp_path / "inventory"
    extensions, packages = [], []

    def add(kind, slug, status, *, requires=(), root=False, public=True, version="1.0"):
        identity = {"kind": kind, "slug": slug, "version": version}
        extensions.append(dict(identity, status=status, requires=list(requires)))
        if public:
            origin = f"https://wordpress.org/{kind}s/{slug}/"
            packages.append(dict(identity, origin=origin, root=root))

    requirement = {"missing": "private-missing", "hidden": "private-bridge",
                   "wrong_kind": "layout"}.get(case, "reader")
    add("plugin", "viewer", "active-network", root=case != "unrooted", requires=["gallery"])
    add("plugin", "gallery", "active", requires=[requirement])
    add("plugin", "reader", "inactive", requires=["gallery"] if case == "cycle" else [])
    if case == "diamond":
        add("plugin", "other", "active", root=True, requires=["gallery"])
    add("theme", "layout", "active", root=True, requires=["reader"])
    add("theme", "reader", "parent")
    add("plugin", "private-bridge", "inactive", requires=["reader"], public=False, version="internal-build")
    add("theme", "private-theme", "inactive", public=False, version="preview-only")
    path = write(directory / "wordpress-inventory.json", {"schema": 1, "extensions": extensions})
    receipt = write(tmp_path / "approval.json", {
        "schema": 1, "inventory_sha256": sha256(path.read_bytes()).hexdigest(), "packages": packages})
    plugin = advisory("WordPress:Plugin", "reader", "1.0.0" if case != "fixed" else "1.0")
    theme = dict(advisory("WordPress:Theme", "reader", "1.1"), id="TEST-2", aliases=[])
    records = {"theme": [theme], "both": [plugin, theme],
               "core": [advisory("WordPress:Core", "reader")],
               "unscoped": [advisory("WordPress", "reader")]}.get(case, [plugin])
    database = write(tmp_path / "osv.json", records)
    flags = [] if case == "raw" else ["--wordpress-build", str(receipt)]
    return [str(directory), "--offline", "--advisories", str(database), *flags,
            "--fail-on", "any", "-o", str(tmp_path / "out")]
