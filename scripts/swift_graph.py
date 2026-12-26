"""Reconcile a SwiftPM dependency tree and observed checkout revisions with one lock."""
from pathlib import PurePosixPath, PureWindowsPath
import re

from scripts import polyglot, swift_lock
from scripts.build_calls import require


_FIELDS = {"identity", "name", "url", "version", "path", "dependencies"}
_MAX_DEPTH = 64
_MAX_OCCURRENCES = 50_000


def _bind(lock, revisions, bom):
    schema, pins = swift_lock._pins(lock)
    inventory = polyglot._Inventory("swift", include_dev=True)
    swift_lock.read_swift(inventory, lock)
    # The lock reader can legitimately omit unsupported pins. A selected
    # graph requires a public component and a checkout for every pin.
    require(len(pins) == len(inventory.components) == len(revisions))
    require(all(bom.get(k) == v for k, v in inventory.export(b"").items() if k != "depreach"))
    packages, coordinates = {}, {}
    for pin, component in zip(pins, inventory.components, strict=True):
        name, url = swift_lock._source(pin, schema)
        identity = name.lower()
        revision = pin["state"]["revision"]
        require(revision and revision.strip("0") and revisions[identity] == revision)
        coordinates[identity] = (url.removesuffix(".git"), component["version"])
        packages[identity] = {"ref": component["bom-ref"], "purl": component["purl"], "revision": revision}
    return packages, coordinates


def _path(value):
    # Compare local paths as data only, independently of the scanner's OS.
    swift_lock._text(value, 4096)
    if re.match(r"^[A-Za-z]:[/\\]", value):
        path = PureWindowsPath(value)
        for part in path.parts[1:]:
            require(not part.endswith((" ", ".")) and not re.search(r'[<>:"|?*]', part)
                    and not re.fullmatch(r"CON|PRN|AUX|NUL|(?:COM|LPT)[1-9¹²³]", part.split(".")[0].rstrip(), re.I))
    else:
        require(not value.startswith("//") and "\\" not in value)
        path = PurePosixPath(value)
    require(path.is_absolute() and ".." not in path.parts)
    return path


def _edges(root, packages, coordinates):
    active, edges = set(), set()
    seen, checkouts = {}, {}
    remaining = _MAX_OCCURRENCES
    root_path = _path(root["url"])

    def visit(node, depth):
        nonlocal remaining
        require(depth <= _MAX_DEPTH)
        swift_lock._fields(node, _FIELDS, {"traits"})
        identity = swift_lock._text(node["identity"], 256)
        display = swift_lock._text(node["name"], 256)
        checkout = _path(node["path"])
        require(type(checkout) is type(root_path) and identity not in active
                and checkouts.setdefault(checkout, identity) == identity)
        if depth == 0:
            require(identity.casefold() not in packages and identity not in {".", ".."}
                    and "/" not in identity and "\\" not in identity
                    and node["version"] == "unspecified" and root_path == checkout)
            ref = polyglot._ROOT
        else:
            url = swift_lock._text(node["url"], 2048).removesuffix(".git")
            require(coordinates[identity] == (url, node["version"]))
            ref = packages[identity]["ref"]
        traits = node.get("traits", [])
        require(type(traits) is list and len(traits) <= 256
                and all(swift_lock._text(t, 256) for t in traits) and len(set(traits)) == len(traits))
        children = node["dependencies"]
        require(type(children) is list and len(children) <= min(remaining, len(packages)))
        remaining -= len(children)
        active.add(identity)
        targets = frozenset(visit(child, depth + 1) for child in children)
        active.remove(identity)
        require(len(targets) == len(children))
        # SwiftPM repeats the entire subtree for shared packages. Compare
        # every occurrence, even if an earlier parent already supplied it.
        signature = (display, checkout, frozenset(traits) if "traits" in node else None, targets)
        require(seen.setdefault(identity, signature) == signature)
        edges.update((ref, target) for target in targets)
        return ref

    visit(root, 0)
    require(len(seen) == len(packages) + 1)
    return [{"from": parent, "to": child} for parent, child in sorted(edges)]


def select(lock: dict, deps: dict, revisions: dict, bom: dict) -> dict:
    """Return selected package edges only. Display names never identify packages or modules."""
    try:
        require(all(type(doc) is dict for doc in (lock, deps, revisions, bom)))
        packages, coordinates = _bind(lock, revisions, bom)
        return {"packages": sorted(packages.values(), key=lambda p: p["ref"]),
                "edges": _edges(deps, packages, coordinates)}
    except (ValueError, KeyError, TypeError):
        raise ValueError("Invalid SwiftPM package selection") from None
