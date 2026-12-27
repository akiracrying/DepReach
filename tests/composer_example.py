"""Produce a local packagist.org selection with no executable package code."""
from hashlib import sha256
from io import BytesIO
import json
from types import SimpleNamespace
import zipfile

from scripts import composer_graph
from tests.test_ci import write


LEAF = "example/codec"
TARGET = "1.2.4"
PURL = "pkg:composer/example/codec@1.2.3"


def package(name, version, requirements=None):
    ref = sha256(f"{name}@{version}".encode()).hexdigest()[:40]
    row = {"name": name, "version": version, "type": "library",
           "source": {"type": "git", "url": f"https://github.com/{name}.git", "reference": ref},
           "dist": {"type": "zip", "url": f"https://api.github.com/repos/{name}/zipball/{ref}",
                    "reference": ref, "shasum": ""}}
    if requirements:
        row["require"] = requirements
    return row


def add_release(archives, row):
    body = BytesIO()
    name = row["name"].replace("/", "-") + "-" + row["source"]["reference"][:7]
    public = {key: value for key, value in row.items() if key not in {"source", "dist"}}
    with zipfile.ZipFile(body, "w") as archive:
        archive.writestr(zipfile.ZipInfo(name + "/composer.json"), json.dumps(public).encode())
        archive.writestr(zipfile.ZipInfo(name + "/README.md"), b"Offline package fixture\n")
    digest = sha256(body.getvalue()).hexdigest()
    (archives / (digest + ".zip")).write_bytes(body.getvalue())
    return {"package": row, "sha256": digest}


def advisory(name=LEAF, *, fixed=TARGET, ident="TEST-CODEC", kind="SEMVER"):
    affected = {"package": {"ecosystem": "Packagist", "name": name}}
    if fixed:
        affected["ranges"] = [{"type": kind, "events": [{"introduced": "0"}, {"fixed": fixed}]}]
    else:
        affected["versions"] = ["1.2.3" if name == LEAF else "2.0.0"]
    return {"id": ident, "database_specific": {"severity": "HIGH"}, "affected": [affected]}


def build(root, php, phar, *, mode="transitive", constraint="^1.2", candidate=TARGET,
          child=False, prefix="", kind="SEMVER"):
    app = root / "app"
    archives = root / "archives"
    app.mkdir(parents=True)
    archives.mkdir()
    manifest = {"name": "example/app", "type": "project"}
    lock = {"packages": [], "packages-dev": [], "minimum-stability": "stable", "aliases": [],
            "platform": {}, "platform-dev": {}}
    scope = "-dev" if mode == "dev" else ""
    if mode == "direct":
        manifest["require"] = {LEAF: constraint}
    else:
        manifest["require" + scope] = {"example/bridge": "^2.0"}
        lock["packages" + scope].append(package("example/bridge", "2.0.0", {LEAF: "~1.2.0"}))
        if mode in ("diamond", "both"):
            other = "-dev" if mode == "both" else ""
            manifest.setdefault("require" + other, {})["example/second"] = "2.*"
            lock["packages" + other].append(package("example/second", "2.0.0", {LEAF: constraint}))
    deps = {"example/utility": "^3.0"} if child else {}
    lock["packages" + scope].append(package(LEAF, prefix + "1.2.3", deps))
    if child:
        lock["packages" + scope].append(package("example/utility", "3.0.0"))
    lock["content-hash"] = composer_graph._content_hash(manifest)
    project = write(app / "composer.json", manifest)
    path = write(app / "composer.lock", lock)
    releases = [*lock["packages"], *lock["packages-dev"], package(LEAF, prefix + candidate, deps)]
    approved = write(root / "approved.json", {"schema": 1, "packages": [add_release(archives, r) for r in releases]})
    snapshot = write(root / "osv.json", [advisory(fixed=candidate, kind=kind)])
    args = [str(app), "--offline", "--advisories", str(snapshot),
            "--composer-archives", str(archives), "--composer-releases", str(approved),
            "--composer-php", str(php), "--composer-phar", str(phar)]
    return SimpleNamespace(app=app, project=project, lock=path, archives=archives, approved=approved, db=snapshot,
                           args=args, root=root, php=php, phar=phar)
