"""Build a closed, offline set of authored RubyGems archives and a checksummed Bundler lock."""
from hashlib import sha256
from types import SimpleNamespace

from tests.gem_fixtures import archive
from tests.test_ci import write


PURL = "pkg:gem/leaf@1.2.0"


def advisory(name="leaf", fixed="1.2.1", *, ident="TEST-LEAF"):
    row = {"package": {"ecosystem": "RubyGems", "name": name}}
    if fixed:
        row["ranges"] = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]
    else:
        row["versions"] = ["1.2.0" if name == "leaf" else "1.0.0"]
    return {"id": ident, "database_specific": {"severity": "HIGH"}, "affected": [row]}


def build(root, ruby, *, mode="diamond", constraint="~> 1.2", candidate="1.2.1", newline="\n", changed=False):
    app, archives = root / "app", root / "archives"
    app.mkdir(parents=True)
    archives.mkdir()
    roots = {"leaf": constraint} if mode == "direct" else {"left": "~> 1.0", "right": "~> 1.0"}
    if mode == "both":
        roots["leaf"] = "~> 1.2"
    records = {"leaf": ("1.2.0", {})}
    if mode != "direct":
        records.update(left=("1.0.0", {"leaf": "~> 1.2"}), right=("1.0.0", {"leaf": constraint}))
    packages, digests = [], {}

    def add(name, version, requirements):
        body = archive(name, version, requirements)
        digest = sha256(body).hexdigest()
        (archives / (digest + ".gem")).write_bytes(body)
        packages.append({"name": name, "version": version, "sha256": digest})
        digests[name, version] = digest

    for name, (version, require) in records.items():
        add(name, version, require)
    add("leaf", candidate, {"left": "~> 1.0"} if changed else {})
    approved = write(root / "approved.json", {"schema_version": 1, "packages": packages})
    db = write(root / "osv.json", [advisory(fixed=candidate)])
    project, lock = app / "Gemfile", app / "Gemfile.lock"
    project.write_bytes(newline.join(['source "https://rubygems.org"', "",
                                      *(f'gem "{n}", "{r}"' for n, r in roots.items()), ""]).encode())

    def render(leaf):
        lines = ["GEM", "  remote: https://rubygems.org/", "  specs:"]
        checksums = []
        for name, (version, deps) in records.items():
            selected = leaf if name == "leaf" else version
            lines.append(f"    {name} ({selected})")
            lines.extend(f"      {n} ({r})" for n, r in deps.items())
            checksums.append(f"  {name} ({selected}) sha256={digests[name, selected]}")
        lines.extend(["", "PLATFORMS", "  ruby", "", "DEPENDENCIES"])
        lines.extend(f"  {n} ({r})" for n, r in roots.items())
        lines.extend(["", "CHECKSUMS", *checksums, "", "BUNDLED WITH", "   2.6.9", ""])
        return newline.join(lines).encode()

    lock.write_bytes(render("1.2.0"))
    args = [str(app), "--offline", "--advisories", str(db), "--gem-archives", str(archives),
            "--gem-releases", str(approved), "--gem-ruby", str(ruby)]
    return SimpleNamespace(root=root, args=args, app=app, lock=lock, project=project, approved=approved, db=db,
                           archives=archives, ruby=ruby, digests=digests, updated=render(candidate))
