"""Build synthetic, fully local Shards 0.20.0 production selections."""
from hashlib import sha256
import json
from types import SimpleNamespace


REGISTRY = "https://github.com"
PURL = "pkg:github/acme/demo@" + "a" * 40


def write(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def read(path):
    return json.loads(path.read_bytes())


def record(purl=PURL, severity="HIGH", ident="TEST-DEMO"):
    return {"registry": REGISTRY, "purl": purl, "severity": severity, "id": ident,
            "summary": "Authored commit advisory", "references": ["https://example.invalid/advisory"]}


def declaration(name, kind="version", value="1.0.0"):
    return f'  {name}:\n    github: acme/{name}\n    {kind}: "{value}"\n'


def manifest(name, entries="", *, dev=""):
    text = f"name: {name}\nversion: 1.0.0\n"
    if entries:
        text += "dependencies:\n" + entries
    if dev:
        text += "development_dependencies:\n" + dev
    return text


def locked(name, suffix="", *, source=None):
    source = source or f"git: {REGISTRY}/acme/{name}.git"
    return f"  {name}:\n    {source}\n    version: 1.0.0{suffix}\n\n"


def package(name, commit, entries="", *, selector="tag", value="v1.0.0"):
    return {"name": name, "purl": f"pkg:github/acme/{name}@{commit}", "manifest": manifest(name, entries),
            "selector": {"kind": selector, "value": value}}


def build(root, *, mode="diamond"):
    app = root / "app"
    app.mkdir(parents=True)
    rows = {"demo": package("demo", "a" * 40)}
    locks = {"demo": locked("demo")}
    entries, dev = declaration("demo"), ""
    if mode == "diamond":
        entries = declaration("left") + declaration("right")
        for name, commit, req in (("left", "b", "~> 1.0"), ("right", "c", ">= 1.0.0, < 2.0.0")):
            rows[name] = package(name, commit * 40, declaration("demo", "version", req))
            locks[name] = locked(name)
    elif mode in ("tag", "branch", "commit"):
        value = {"tag": "release-1", "branch": "topic-demo", "commit": "a" * 40}[mode]
        entries = declaration("demo", mode, value)
        rows["demo"] = package("demo", "a" * 40, selector=mode, value=value)
        locks["demo"] = locked("demo", "+git.commit." + "a" * 40)
    elif mode == "missing":
        entries += "  private:\n    git: https://private.invalid/repo.git\n    version: 1.0.0\n"
        locks["private"] = locked("private", source="git: https://private.invalid/repo.git")
    elif mode == "local":
        entries += "  private:\n    path: ../secret-local\n"
        locks["private"] = locked("private", source="path: ../secret-local")
    elif mode == "dev":
        entries, dev = declaration("left"), entries
        rows = {"left": package("left", "b" * 40)}
        locks = {"left": locked("left")}
    elif mode != "direct":
        raise ValueError("Unknown Shards test case")
    spec, lock = app / "shard.yml", app / "shard.lock"
    spec.write_bytes(manifest("application", entries, dev=dev).encode())
    lock.write_bytes(("version: 2.0\nshards:\n" + "".join(locks[k] for k in sorted(locks))).encode())
    approval = write(root / "build.json", {
        "schema": 1, "lock_sha256": sha256(lock.read_bytes()).hexdigest(),
        "manifest_sha256": sha256(spec.read_bytes()).hexdigest(), "shards_version": "0.20.0",
        "production": True, "overrides": False, "packages": list(rows.values())})
    catalog = write(root / "catalog.json", {"format": "depreach.purl.advisories", "schema_version": 1,
                                          "records": [record()]})
    args = [str(app), "--offline", "--purl-advisories", str(catalog), "--shards-build", str(approval)]
    return SimpleNamespace(root=root, app=app, manifest=spec, lock=lock, approval=approval, catalog=catalog,
                           args=args, rows=rows)
