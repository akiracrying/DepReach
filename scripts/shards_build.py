"""Bind approved Crystal Shards production manifests to exact Git source commits."""
from base64 import urlsafe_b64encode
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
import json

from packageurl import PackageURL

from scripts import polyglot, purl_catalog, shards_lock, snapshot_graph
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths, _entry_present
from scripts.go_graph import _cyclic
from scripts.review_catalog import _SHA, _exact, _text


_FILE = "shard.lock"
_REGISTRY = purl_catalog.REGISTRIES["github"]
_MAX_PACKAGES = 512
_MAX_LINKS = 4096
_HEADER = {"schema", "lock_sha256", "manifest_sha256", "shards_version", "production", "overrides"}
_GAPS = {"unapproved", "local", "missing", "development"}
_COUNTS = _GAPS | {"locked", "approved", "roots", "edges"}
_PROPERTIES = ("shard", "shard_version", "manifest_sha256", "resolution", "selector", "selector_sha256", "incoming")


def _hash(value):
    return sha256(value.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class _Package:
    pkg: PackageURL
    name: str
    version: str
    manifest_sha256: str
    resolution: str
    kind: str
    selector_sha256: str

    @property
    def ref(self):
        # The shard name need not match the repository name.
        digest = sha256((self.name + "\0" + self.pkg.to_string()).encode()).digest()
        return "depreach:shards:" + urlsafe_b64encode(digest).decode().rstrip("=")

    @property
    def source(self):
        return f"{_REGISTRY}/{self.pkg.namespace}/{self.pkg.name}.git"


def _identity(purl, name, version, manifest, resolution, kind, selector):
    pkg = purl_catalog.coordinate(purl)
    require(pkg.type == "github" and _text(manifest, 64, _SHA) and _text(selector, 64, _SHA)
            and kind in ("tag", "branch", "commit") and resolution in ("release", "ref"))
    shards_lock.validate(name, version, "version", version)
    if resolution == "release":
        require(kind == "tag" and selector == _hash("v" + version))
    elif kind == "commit":
        require(selector == _hash(pkg.version))
    return _Package(pkg, name, version, manifest, resolution, kind, selector)


def _header(data, digest):
    require(type(data["schema"]) is int and data["schema"] == 1 and data["shards_version"] == "0.20.0"
            and data["production"] is True and data["overrides"] is False
            and data["lock_sha256"] == digest and _text(digest, 64, _SHA)
            and _text(data["manifest_sha256"], 64, _SHA))


def _approved(locked, digest, manifest, approval):
    data, build_hash = approval
    require(_exact(data, _HEADER | {"packages"}) and type(data["packages"]) is list
            and 0 < len(data["packages"]) <= len(locked))
    _header(data, digest)
    require(sha256(manifest).hexdigest() == data["manifest_sha256"])
    root = shards_lock.manifest(manifest)
    remaining = _MAX_LINKS - len(root["dependencies"])
    packages, manifests = {}, {polyglot._ROOT: root}
    for row in data["packages"]:
        require(_exact(row, {"name", "purl", "manifest", "selector"})
                and _exact(row["selector"], {"kind", "value"}) and type(row["manifest"]) is str)
        name, selector = row["name"], row["selector"]
        require(type(name) is str and name in locked and name not in packages and name != root["name"])
        lock = locked[name]
        child = shards_lock.manifest(row["manifest"].encode("utf-8"))
        remaining -= len(child["dependencies"])
        require(remaining >= 0 and child["name"] == name and child["version"] == lock["version"])
        shards_lock.validate(name, lock["version"], selector["kind"], selector["value"])
        item = _identity(row["purl"], name, lock["version"], _hash(row["manifest"]),
                         "ref" if lock["commit"] else "release", selector["kind"], _hash(selector["value"]))
        require(lock["git"] == item.source and lock["commit"] in (None, item.pkg.version))
        packages[name], manifests[item.ref] = item, child
    build = {key: data[key] for key in sorted(_HEADER)}
    build.update(registry=_REGISTRY, build_sha256=build_hash)
    return packages, manifests, build


def _links(locked, packages, manifests):
    """Only production declarations from the reviewed manifests can introduce edges."""
    incoming = defaultdict(list)
    refs = {(p.source, p.kind, p.selector_sha256): p.pkg.version for p in packages.values()}
    missing = 0
    for parent, spec in manifests.items():
        for name, dep in spec["dependencies"].items():
            require(name in locked)
            lock = locked[name]
            require(lock["git"] == dep["git"] and lock["path"] == dep["path"])
            kind, value = dep["kind"], dep["value"]
            # Missing approval withholds attribution, but cannot excuse a contradictory lock.
            if kind in ("default", "version"):
                require(lock["commit"] is None)
                if kind == "version":
                    require(shards_lock.matches(lock["version"], value))
            else:
                commit = lock["commit"]
                require(commit is not None and (kind != "commit" or value == commit))
                ref = (lock["git"], kind, _hash(value))
                require(refs.setdefault(ref, commit) == commit)
            if name not in packages:
                missing += 1
                continue
            # Keep version requirements for replay. A protected ref is represented by its digest.
            evidence = value if kind in ("default", "version") else _hash(value)
            incoming[name].append((parent, kind, evidence))
    require(incoming.keys() == packages.keys())
    return incoming, dict(unapproved=len(locked) - len(packages), missing=missing,
                          local=sum(row["path"] is not None for row in locked.values()),
                          development=len(manifests.get(polyglot._ROOT, {}).get("development_dependencies", {})))


def _check_selector(item, kind, value):
    if item.resolution == "release":
        require(kind in ("version", "default"))
        shards_lock.validate(item.name, item.version, kind, value)
        if kind == "version":
            require(shards_lock.matches(item.version, value))
    else:
        require(kind == item.kind and value == item.selector_sha256)


def _encode(rows):
    return json.dumps(sorted(rows), separators=(",", ":"))


def _project(inv, packages, incoming, gaps, build):
    edges = {item.ref: set() for item in packages.values()}
    require(len(edges) == len(packages) == len({item.pkg.to_string() for item in packages.values()}))
    # A release and an explicit tag can resolve through the same Git ref.
    # One reviewed selection must bind each ref to a single commit across all shard names.
    refs = {(item.source, item.kind, item.selector_sha256) for item in packages.values()}
    require(len(refs) == len(packages))
    edges[polyglot._ROOT] = set()
    links = 0
    for name, item in sorted(packages.items()):
        entries = incoming[name]
        links += len(entries)
        require(entries and links <= _MAX_LINKS)
        for parent, kind, value in entries:
            require(parent in edges and parent != item.ref and item.ref not in edges[parent])
            _check_selector(item, kind, value)
            edges[parent].add(item.ref)
        inv.add(item.pkg, ref=item.ref, shard=name, shard_version=item.version,
                manifest_sha256=item.manifest_sha256, resolution=item.resolution,
                selector=item.kind, selector_sha256=item.selector_sha256, incoming=_encode(entries))
    # With one or more incoming edges per package, a DAG is rooted at the application.
    require(not _cyclic(edges))
    for parent, children in edges.items():
        for child in children:
            inv.link(parent, [child])
    roots = len(edges[polyglot._ROOT])
    locked = len(packages) + gaps["unapproved"]
    require(gaps["local"] <= gaps["unapproved"] and locked <= _MAX_PACKAGES
            and gaps["development"] + roots <= _MAX_PACKAGES
            and gaps["missing"] <= gaps["unapproved"] * len(edges)
            and gaps["missing"] + links <= _MAX_LINKS)
    counts = dict(gaps, locked=locked, approved=len(packages), roots=roots, edges=links - roots)
    inv.reasons.add("shards_installation_unverified")
    if not packages:
        inv.reasons.add("shards_registry_unapproved")
    if gaps["unapproved"] > gaps["local"]:
        inv.reasons.add("shards_source_unapproved")
    if gaps["local"]:
        inv.reasons.add("shards_local_dependency")
    if gaps["missing"]:
        inv.reasons.add("shards_missing_dependency")
    if gaps["development"]:
        inv.reasons.add("shards_development_excluded")
    header = {k: v for k, v in (build or {}).items() if k != "selection_sha256"}
    payload = json.dumps([header, inv.components, counts], sort_keys=True, separators=(",", ":"))
    return counts, _hash(payload)


def project(inv, text, raw, *, approval=None, manifest=None):
    require(inv.provider == "shards" and type(raw) is bytes and text == raw.decode("utf-8-sig"))
    locked = shards_lock.read(raw)
    packages, manifests, build = {}, {}, None
    if approval is not None:
        require(inv.include_dev and type(manifest) is bytes)
        packages, manifests, build = _approved(locked, sha256(raw).hexdigest(), manifest, approval)
    incoming, gaps = _links(locked, packages, manifests)
    counts, digest = _project(inv, packages, incoming, gaps, build)
    if build:
        build["selection_sha256"] = digest
    bom = inv.export(raw)
    inventory = bom.pop("depreach")
    inventory["shards_counts"] = counts
    inventory["shards_graph_sha256"] = snapshot_graph.digest(
        bom, inventory["input_sha256"], counts, inventory["reasons"], build)
    return bom, inventory, build


class _ShardsInputs(Inputs):
    """Recheck the missing override on every confirmation, including the final CI gate."""

    def __init__(self, path, output):
        super().__init__(path.parent, output)
        self.lock = path
        self.manifest = path.with_name("shard.yml")
        self.override = path.with_name("shard.override.yml")

    def confirm(self):
        super().confirm()
        require(self.lock.resolve(strict=True).name == _FILE
                and self.manifest.resolve(strict=True).name == "shard.yml"
                and not _entry_present(self.override))


class Selection:
    def __init__(self, path, approval, output):
        try:
            require(path.name == _FILE)
            self.inputs = _ShardsInputs(path, output)
            raw, _ = self.inputs.capture(path, 1 << 20, inventory=True)
            manifest, _ = self.inputs.capture(self.inputs.manifest, 128 << 10, inventory=True)
            inv = polyglot._Inventory("shards", include_dev=True)
            self.bom, self.inventory, self.build = project(
                inv, raw.decode("utf-8-sig"), raw, manifest=manifest,
                approval=self.inputs.document(approval, 8 << 20))
            self.inputs.confirm()
        except (ValueError, OSError, RuntimeError):
            raise ValueError("Invalid reviewed Shards selection") from None

    def scan(self):
        try:
            self.inputs.confirm()
        except (ValueError, OSError, RuntimeError):
            raise ValueError("Reviewed Shards inputs changed") from None
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="shards"), None


def package(item):
    require(type(item) is dict and item.get("type") == "library")
    pkg = purl_catalog.coordinate(item.get("purl"))
    require(pkg.type == "github" and item.get("group") == pkg.namespace
            and item.get("name") == pkg.name and item.get("version") == pkg.version)
    return pkg


def _decode(component):
    require(type(component) is dict)
    props = component.get("properties")
    require(type(props) is list and len(props) == len(_PROPERTIES)
            and all(_exact(p, {"name", "value"}) and p["name"] == "depreach:" + name
                    for p, name in zip(props, _PROPERTIES)))
    name, version, manifest, resolution, kind, selector, data = (p["value"] for p in props)
    item = _identity(component.get("purl"), name, version, manifest, resolution, kind, selector)
    require(type(data) is str and len(data) <= 512 << 10 and data.count("[") <= _MAX_PACKAGES + 2
            and "{" not in data)
    try:
        entries = json.loads(data, parse_constant=polyglot._invalid_constant)
    except (ValueError, RecursionError, OverflowError):
        raise ValueError("Invalid Shards parent evidence") from None
    require(type(entries) is list and 0 < len(entries) <= _MAX_PACKAGES
            and all(type(row) is list and len(row) == 3 and _text(row[0], 64)
                    and _text(row[1], 16) and type(row[2]) is str for row in entries)
            and data == _encode(entries))
    return item, entries


def details(component):
    item, entries = _decode(component)
    return {"name": item.name, "version": item.version, "selector": item.kind,
            "selector_sha256": item.selector_sha256, "manifest_sha256": item.manifest_sha256,
            "root": any(row[0] == polyglot._ROOT for row in entries)}


def validate_saved(saved, bom, include_dev):
    """Reconstruct every production edge without reading the original checkout."""
    counts = saved["shards_counts"]
    require(type(include_dev) is bool and _exact(counts, _COUNTS)
            and all(type(n) is int and 0 <= n <= _MAX_LINKS for n in counts.values())
            and counts["locked"] <= _MAX_PACKAGES and counts["approved"] <= counts["locked"]
            and saved["provider"] == "shards" and saved["update"] == "not_requested"
            and _text(saved["manifest"], 4096) and saved["manifest"].rsplit("/", 1)[-1] == _FILE
            and saved["manifest_sha256"] is None and _text(saved["input_sha256"], 64, _SHA)
            and type(saved["instances"]) is int and saved["instances"] == counts["approved"]
            and type(bom["components"]) is list and len(bom["components"]) == counts["approved"]
            and type(bom["version"]) is int and type(bom["dependencies"]) is list
            and saved["completeness"] == ("partial" if counts["approved"] else "unknown"))
    build = saved.get("shards_build")
    if "shards_build" in saved:
        require(include_dev and counts["approved"] and saved["manifest"] == _FILE
                and _exact(build, _HEADER | {"registry", "build_sha256", "selection_sha256"})
                and build["registry"] == _REGISTRY and _text(build["build_sha256"], 64, _SHA))
        _header(build, saved["input_sha256"])
    else:
        require(not counts["approved"] and not counts["missing"] and not counts["development"])
    packages, incoming = {}, {}
    remaining = _MAX_LINKS
    for component in bom["components"]:
        item, entries = _decode(component)
        remaining -= len(entries)
        require(item.name not in packages and remaining >= 0)
        packages[item.name], incoming[item.name] = item, entries
    inv = polyglot._Inventory("shards", include_dev=include_dev)
    rebuilt, digest = _project(inv, packages, incoming, {k: counts[k] for k in _GAPS}, build)
    expected = inv.export(b"")
    reasons = expected.pop("depreach")["reasons"]
    require(rebuilt == counts and expected == bom and saved["inventory_reasons"] == reasons
            and (build is None or build["selection_sha256"] == digest)
            and saved["shards_graph_sha256"] == snapshot_graph.digest(
                bom, saved["input_sha256"], counts, reasons, build))
