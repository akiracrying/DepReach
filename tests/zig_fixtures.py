"""Build inert Zig dependency manifests and independently hashed offline archives."""
from base64 import urlsafe_b64encode
import gzip
from hashlib import sha256
from io import BytesIO
import json
import tarfile
from types import SimpleNamespace
import zlib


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


def declaration(alias, row, *, lazy=False):
    repo, commit = row["purl"].removeprefix("pkg:github/").split("@")
    url = f"{REGISTRY}/{repo}/archive/{commit}.tar.gz"
    return f'.@"{alias}" = .{{ .url = "{url}", .hash = "{row["hash"]}", .lazy = {str(lazy).lower()} }},'


def zon(name, entries=(), version="1.0.0"):
    fp = zlib.crc32(name.encode())
    spec = (f'.{{\n .name = .{name}, .version = "{version}", .fingerprint = 0x{fp:08x}12345678,\n'
            ' .paths = .{ "build.zig.zon", "src" },\n .dependencies = .{\n'
            + "\n".join(entries) + '\n },\n}\n')
    return spec.encode("ascii")


def add_package(archives, name, commit, entries=(), version="1.0.0", *, ignored=b"documentation"):
    """Three files, of which only the first two are part of the Zig selection."""
    files = {"build.zig.zon": zon(name, entries, version), "src/data.txt": name.encode()}
    digests = b"".join(sha256(path.encode() + b"\0\0" + body).digest() for path, body in files.items())
    size = sum(map(len, files.values()))
    native = bytes.fromhex("78563412") + size.to_bytes(4, "little") + sha256(digests).digest()[:25]
    token = f"{name}-{version}-" + urlsafe_b64encode(native).decode()
    buf = BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path, body in {**files, "README.md": ignored}.items():
            info = tarfile.TarInfo(f"{name}-{commit}/{path}")
            info.size = len(body)
            tar.addfile(info, BytesIO(body))
    packed = gzip.compress(buf.getvalue(), mtime=0)
    digest = sha256(packed).hexdigest()
    (archives / (digest + ".tar.gz")).write_bytes(packed)
    return {"purl": f"pkg:github/acme/{name}@{commit}", "hash": token, "archive_sha256": digest}


def build(root, *, mode="diamond"):
    app, archives = root / "app", root / "archives"
    app.mkdir(parents=True)
    archives.mkdir()
    rows = {"demo": add_package(archives, "demo", "a" * 40)}
    demo = rows["demo"]
    left = declaration("private-child", demo, lazy=mode == "nested_lazy")
    lazy = []
    if mode in ("diamond", "nested_lazy"):
        rows["left"] = add_package(archives, "left", "b" * 40, [left])
        rows["right"] = add_package(archives, "right", "c" * 40, [declaration("codec", demo)])
        entries = [declaration("primary", rows["left"]), declaration("secondary", rows["right"])]
        if mode == "nested_lazy":
            lazy.append({"parent": rows["left"]["hash"], "alias": "private-child"})
    elif mode == "conflict":
        rows["other"] = add_package(archives, "demo", "d" * 40, version="2.0.0")
        entries = [declaration("old", demo), declaration("newer", rows["other"])]
    elif mode == "lazy":
        entries = [declaration("wanted", demo, lazy=True), declaration("alternate", demo, lazy=True)]
        lazy.append({"parent": "root", "alias": "wanted"})
    elif mode == "skipped":
        rows = {"left": add_package(archives, "left", "b" * 40)}
        entries = [declaration("primary", rows["left"]), declaration("optional", demo, lazy=True)]
    elif mode in ("direct", "aliases", "missing"):
        entries = [declaration("private-root", demo)]
        if mode == "aliases":
            entries.append(declaration("alternate", demo))
        if mode == "missing":
            entries.extend(['.secret = .{ .url = "https://private.invalid/kit", .hash = "opaque" },',
                            '.internal = .{ .path = "../private" },'])
    else:
        raise ValueError("Invalid fixture")
    manifest = app / "build.zig.zon"
    manifest.write_bytes(zon("application", entries))
    approval = write(root / "build.json", {"schema": 1, "manifest_sha256": sha256(manifest.read_bytes()).hexdigest(),
                                         "zig_version": "0.15.2", "packages": list(rows.values()), "lazy": lazy})
    catalog = write(root / "catalog.json", {"format": "depreach.purl.advisories", "schema_version": 1,
                                          "records": [record()]})
    args = [str(app), "--offline", "--purl-advisories", str(catalog), "--zig-build", str(approval),
            "--zig-archives", str(archives)]
    return SimpleNamespace(root=root, app=app, manifest=manifest, approval=approval, archives=archives,
                           catalog=catalog, args=args, rows=rows)
