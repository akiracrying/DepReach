"""Join literal Zig declarations to reviewed GitHub archives and selected lazy edges."""
from base64 import urlsafe_b64encode
from collections import defaultdict
from dataclasses import dataclass
import hashlib
import json

from packageurl import PackageURL

from scripts import polyglot, purl_catalog, snapshot_graph, zig_archive, zig_manifest
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths, check_path
from scripts.go_graph import _cyclic
from scripts.review_catalog import _SHA, _exact, _text


_FILE = "build.zig.zon"
_VERSION = "0.15.2"
_REGISTRY = purl_catalog.REGISTRIES["github"]
_MAX_PACKAGES = 128
_MAX_LINKS = 2048
_MAX_BYTES = 128 << 20
_COUNTS = {"approved", "roots", "edges", "declarations", "aliases", "missing", "local", "lazy", "skipped_lazy"}
_PROPERTIES = ("hash", "archive_sha256", "incoming")
_HEADER = {"schema", "manifest_sha256", "zig_version"}


@dataclass(frozen=True)
class _Package:
    pkg: PackageURL
    token: str
    archive: str
    size: int

    @property
    def ref(self):
        # Keep the same instance across added or reordered unrelated approvals.
        digest = hashlib.sha256((self.token + "\0" + self.pkg.to_string()).encode("ascii")).digest()
        return "depreach:zig:" + urlsafe_b64encode(digest).decode().rstrip("=")

    @property
    def url(self):
        return f"{_REGISTRY}/{self.pkg.namespace}/{self.pkg.name}/archive/{self.pkg.version}.tar.gz"


def _identity(purl, token, archive):
    pkg = purl_catalog.coordinate(purl)
    require(pkg.type == "github" and _text(token, 110) and _text(archive, 64, _SHA))
    _, _, _, size = zig_manifest.identity(token)
    # Even a single selected file has a USTAR header and two end blocks.
    require(0 < size <= (32 << 20) - 1536)
    return _Package(pkg, token, archive, size)


def _header(data, digest):
    require(type(data["schema"]) is int and data["schema"] == 1 and data["zig_version"] == _VERSION
            and data["manifest_sha256"] == digest and _text(digest, 64, _SHA))


def _approved(inputs, archives, approval, digest, manifests):
    data, build_hash = approval
    require(_exact(data, _HEADER | {"packages", "lazy"}) and type(data["packages"]) is list
            and 0 < len(data["packages"]) <= _MAX_PACKAGES and type(data["lazy"]) is list
            and len(data["lazy"]) <= _MAX_LINKS)
    _header(data, digest)
    packages, urls, hashes = {}, set(), set()
    compressed = expanded = _MAX_BYTES
    remaining = _MAX_LINKS - len(manifests["root"]["dependencies"])
    for row in data["packages"]:
        require(_exact(row, {"purl", "hash", "archive_sha256"}))
        item = _identity(row["purl"], row["hash"], row["archive_sha256"])
        require(item.token not in packages and item.url not in urls and item.archive not in hashes)
        raw, actual = inputs.capture(archives / (item.archive + ".tar.gz"), min(compressed, 16 << 20))
        require(actual == item.archive)
        manifest, token, size = zig_archive.inspect(raw, item.pkg.version)
        compressed -= len(raw)
        expanded -= size
        remaining -= len(manifest["dependencies"])
        require(expanded >= 0 and remaining >= 0 and token == item.token)
        manifests[token] = manifest
        packages[token] = item
        urls.add(item.url)
        hashes.add(item.archive)
    lazy = set()
    for entry in data["lazy"]:
        require(_exact(entry, {"parent", "alias"}) and _text(entry["parent"], 110)
                and entry["parent"] in manifests and _text(entry["alias"], 128))
        pair = entry["parent"], entry["alias"]
        require(pair not in lazy)
        lazy.add(pair)
    build = dict(schema=1, manifest_sha256=digest, zig_version=_VERSION, registry=_REGISTRY, build_sha256=build_hash)
    return packages, lazy, build


def _links(manifests, packages, lazy):
    """Authorize one parent and alias at a time, even for an already selected target."""
    urls = {item.url: token for token, item in packages.items()}
    incoming = defaultdict(list)
    missing = local = skipped = 0
    for parent, manifest in manifests.items():
        ref = polyglot._ROOT if parent == "root" else packages[parent].ref
        for alias, dep in manifest["dependencies"].items():
            token = dep["hash"]
            matched = token in packages
            if matched or dep["url"] in urls:
                require(matched and urls.get(dep["url"]) == token)
            if dep["lazy"]:
                if (parent, alias) not in lazy:
                    skipped += 1
                    continue
                require(matched)
                lazy.remove((parent, alias))
            if not matched:
                missing += 1
                local += int(dep["path"] is not None)
                continue
            alias_hash = hashlib.sha256(alias.encode()).hexdigest()
            incoming[token].append((ref, alias_hash, dep["lazy"]))
    require(not lazy and incoming.keys() == packages.keys())
    return incoming, dict(missing=missing, local=local, skipped_lazy=skipped)


def _encode(rows):
    return json.dumps(sorted(rows), separators=(",", ":"))


def _project(inv, packages, incoming, gaps, build):
    """Every selected node must have a parent. In a finite DAG that implies a path from the root."""
    edges = {item.ref: set() for item in packages.values()}
    require(len(edges) == len(packages) and len({p.url for p in packages.values()}) == len(packages)
            and len({p.archive for p in packages.values()}) == len(packages)
            and sum(p.size + 1536 for p in packages.values()) <= _MAX_BYTES)
    edges[polyglot._ROOT] = set()
    seen = defaultdict(set)
    aliases = enabled = 0
    selection = []
    for token, item in sorted(packages.items()):
        rows = incoming[token]
        require(rows and aliases + len(rows) <= _MAX_LINKS)
        for parent, alias, lazy in rows:
            require(parent in edges and parent != item.ref and alias not in seen[parent] and len(seen[parent]) < 512)
            seen[parent].add(alias)
            edges[parent].add(item.ref)
            aliases += 1
            enabled += int(lazy)
        selection.append([item.pkg.to_string(), token, item.archive, sorted(rows)])
        inv.add(item.pkg, ref=item.ref, hash=token, archive_sha256=item.archive, incoming=_encode(rows))
    require(not _cyclic(edges))
    for parent, children in edges.items():
        for child in children:
            inv.link(parent, [child])
    roots = len(edges[polyglot._ROOT])
    declarations = aliases + gaps["missing"] + gaps["skipped_lazy"]
    require(0 <= gaps["local"] <= gaps["missing"] and declarations <= min(_MAX_LINKS, 512 * len(edges)))
    counts = dict(gaps, declarations=declarations, approved=len(packages), roots=roots, aliases=aliases,
                  lazy=enabled + gaps["skipped_lazy"], edges=sum(map(len, edges.values())) - roots)
    inv.reasons.add("zig_installation_unverified")
    if not packages:
        inv.reasons.add("zig_registry_unapproved")
    if counts["missing"] > counts["local"]:
        inv.reasons.add("zig_source_unapproved")
    if counts["local"]:
        inv.reasons.add("zig_local_dependency")
    if counts["skipped_lazy"]:
        inv.reasons.add("zig_lazy_skipped")
    header = {k: v for k, v in (build or {}).items() if k != "selection_sha256"}
    data = json.dumps([header, selection, gaps], sort_keys=True, separators=(",", ":"))
    return counts, hashlib.sha256(data.encode()).hexdigest()


def project(inv, text, raw, *, approval=None, archives=None, inputs=None):
    require(inv.provider == "zig" and type(raw) is bytes and len(raw) <= 256 << 10 and text == raw.decode("utf-8-sig"))
    manifests = {"root": zig_manifest.read(raw)}
    packages, lazy, build = {}, set(), None
    if approval is not None:
        require(inv.include_dev and inputs is not None and archives is not None)
        packages, lazy, build = _approved(inputs, archives, approval, hashlib.sha256(raw).hexdigest(), manifests)
    incoming, gaps = _links(manifests, packages, lazy)
    counts, digest = _project(inv, packages, incoming, gaps, build)
    if build:
        build["selection_sha256"] = digest
    bom = inv.export(raw)
    inventory = bom.pop("depreach")
    inventory["evidence"] = "declaration"
    inventory["zig_counts"] = counts
    inventory["zig_graph_sha256"] = snapshot_graph.digest(
        bom, inventory["input_sha256"], counts, inventory["reasons"], build)
    return bom, inventory, build


class Selection:
    def __init__(self, path, approval, output, archives):
        try:
            require(path.name == _FILE)
            self.inputs = Inputs(path.parent, output)
            for source in (approval, archives):
                require(".." not in source.parts and not str(source).startswith(("//", "\\"))
                        and not (source.drive and not source.is_absolute())
                        and not any(":" in part for part in source.parts[1:]))
                check_path(source.absolute())
            folder = archives.resolve(strict=True)
            require(folder.is_dir() and not approval.resolve().is_relative_to(folder)
                    and all(not (folder.is_relative_to(base) or base.is_relative_to(folder))
                            for base in self.inputs.excluded))
            raw, _ = self.inputs.capture(path, 256 << 10, inventory=True)
            inv = polyglot._Inventory("zig", include_dev=True)
            self.bom, self.inventory, self.build = project(
                inv, raw.decode("utf-8-sig"), raw, approval=self.inputs.document(approval, 1 << 20),
                archives=archives, inputs=self.inputs)
            self.inputs.confirm()
        except (ValueError, OSError, RuntimeError):
            raise ValueError("Invalid reviewed Zig selection") from None

    def scan(self):
        try:
            self.inputs.confirm()
        except (ValueError, OSError, RuntimeError):
            raise ValueError("Reviewed Zig inputs changed") from None
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="zig"), None


def package(item):
    require(type(item) is dict and item.get("type") == "library")
    pkg = purl_catalog.coordinate(item.get("purl"))
    require(pkg.type == "github" and item.get("group") == pkg.namespace
            and item.get("name") == pkg.name and item.get("version") == pkg.version)
    return pkg


def _decode(item):
    require(type(item) is dict)
    props = item.get("properties")
    require(type(props) is list and len(props) == len(_PROPERTIES)
            and all(_exact(p, {"name", "value"}) and p["name"] == "depreach:" + name
                    for p, name in zip(props, _PROPERTIES)))
    token, archive, data = (prop["value"] for prop in props)
    selected = _identity(item.get("purl"), token, archive)
    require(type(data) is str and len(data) <= 512 << 10 and data.count("[") <= _MAX_LINKS + 1 and "{" not in data)
    try:
        rows = json.loads(data, parse_constant=polyglot._invalid_constant)
    except (ValueError, RecursionError, OverflowError):
        raise ValueError("Invalid Zig edge evidence") from None
    require(type(rows) is list and 0 < len(rows) <= _MAX_LINKS
            and all(type(row) is list and len(row) == 3 and _text(row[0], 64)
                    and _text(row[1], 64, _SHA) and type(row[2]) is bool for row in rows)
            and data == _encode(rows))
    return selected, rows


def details(item):
    selected, rows = _decode(item)
    return {"hash": selected.token, "archive_sha256": selected.archive, "aliases": len(rows),
            "root": any(row[0] == polyglot._ROOT for row in rows)}


def validate_saved(saved, bom, include_dev):
    """Rebuild the approved selection from its alias commitments without opening project files."""
    counts = saved["zig_counts"]
    require(type(include_dev) is bool and _exact(counts, _COUNTS)
            and all(type(n) is int and 0 <= n <= _MAX_LINKS for n in counts.values())
            and counts["approved"] <= _MAX_PACKAGES
            and saved["provider"] == "zig" and saved["update"] == "not_requested"
            and _text(saved["manifest"], 4096) and saved["manifest"].rsplit("/", 1)[-1] == _FILE
            and saved["manifest_sha256"] is None and _text(saved["input_sha256"], 64, _SHA)
            and type(saved["instances"]) is int and saved["instances"] == counts["approved"]
            and type(bom["components"]) is list and len(bom["components"]) == counts["approved"]
            and type(bom["version"]) is int and type(bom["dependencies"]) is list
            and saved["completeness"] == ("partial" if counts["approved"] else "unknown"))
    build = saved.get("zig_build")
    if "zig_build" in saved:
        require(include_dev and counts["approved"] and saved["manifest"] == _FILE
                and _exact(build, _HEADER | {"registry", "build_sha256", "selection_sha256"})
                and build["registry"] == _REGISTRY and _text(build["build_sha256"], 64, _SHA))
        _header(build, saved["input_sha256"])
    else:
        require(not counts["approved"])
    packages, incoming = {}, {}
    remaining = _MAX_LINKS
    for component in bom["components"]:
        require(type(component) is dict)
        item, rows = _decode(component)
        remaining -= len(rows)
        require(item.token not in packages and remaining >= 0)
        packages[item.token], incoming[item.token] = item, rows
    inv = polyglot._Inventory("zig", include_dev=include_dev)
    gaps = {key: counts[key] for key in ("missing", "local", "skipped_lazy")}
    rebuilt, digest = _project(inv, packages, incoming, gaps, build)
    expected = inv.export(b"")
    reasons = expected.pop("depreach")["reasons"]
    require(rebuilt == counts and expected == bom and saved["inventory_reasons"] == reasons
            and (build is None or build["selection_sha256"] == digest)
            and saved["zig_graph_sha256"] == snapshot_graph.digest(
                bom, saved["input_sha256"], counts, reasons, build))
