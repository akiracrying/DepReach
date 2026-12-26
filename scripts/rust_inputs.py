"""Bind approved Rust sources and targets to the normal paths of one Cargo selection."""
from collections import defaultdict
import unicodedata

from scripts.build_calls import require
from scripts.cargo_graph import _ROOT, _features
from scripts.review_catalog import _ID, _SHA, _exact, _text


_MAX_CRATES = 256
_MAX_FILE = 1 << 20
_MAX_TOTAL = 8 << 20
_MAX_TARGETS = 4096


def _identifier(name):
    return (name.isidentifier() and name not in {"_", "crate", "self", "super", "Self"}
            and unicodedata.is_normalized("NFC", name))


def _normal_graph(build):
    """Project the already validated Cargo graph. Never infer an edge from a PURL."""
    refs = {_ROOT: "root"}
    features = {"root": build["root"]["features"]}
    seen = set()
    for package in build["packages"]:
        ref, purl = package["ref"], package["purl"]
        require(ref not in refs and purl not in seen and purl.startswith("pkg:cargo/"))
        refs[ref] = purl
        seen.add(purl)
        if "normal" in package["scopes"]:
            features[purl] = package["features"]
    require(len(features) <= _MAX_CRATES)

    declarations = defaultdict(set)
    for edge in build["edges"]:
        pair = edge["from"], edge["to"]
        require(pair[0] in refs and pair[1] in refs and pair[1] != _ROOT)
        declarations[pair].add((edge["kind"], edge["alias"]))
    aliases = {purl: {} for purl in features}
    for edge in build["edges"]:
        pair = edge["from"], edge["to"]
        parent, child = refs[pair[0]], refs[pair[1]]
        if parent not in features or edge["kind"] != "normal":
            continue
        # A filtered export selects the pair. It may retain alternative
        # declarations for a different platform, kind or import name.
        require(edge["target"] is None or len(declarations[pair]) == 1)
        name = edge["alias"]
        require(child in features and _identifier(name) and aliases[parent].setdefault(name, child) == child)

    reached = {"root"}
    pending = ["root"]
    while pending:
        for child in aliases[pending.pop()].values():
            if child not in reached:
                pending.append(child)
                reached.add(child)
    require(reached == features.keys())
    return features, aliases


def _targets(items, selected):
    require(isinstance(items, list) and 1 <= len(items) <= _MAX_TARGETS)
    result = defaultdict(list)
    seen = set()
    for item in items:
        require(_exact(item, {"purl", "advisory", "function"}))
        purl, advisory, function = item["purl"], item["advisory"], item["function"]
        require(_text(purl, 2048) and purl != "root" and purl in selected
                and _text(advisory, 192, _ID) and _text(function, 512)
                and all(_identifier(part) for part in function.split("::")))
        key = purl, advisory, function
        require(key not in seen)
        seen.add(key)
        result[purl, advisory].append(function)
    return dict(result)


def load(inputs, build, review, sources):
    """Snapshot each content address once, charging repeated parses against the byte limit."""
    doc, digest = inputs.document(review, 1 << 20)
    require(_exact(doc, {"schema", "build_sha256", "crates", "targets"})
            and type(doc["schema"]) is int and doc["schema"] == 1
            and _text(doc["build_sha256"], 64, _SHA) and doc["build_sha256"] == build["build_sha256"])
    features, aliases = _normal_graph(build)
    require(isinstance(doc["crates"], list) and len(doc["crates"]) == len(features))
    targets = _targets(doc["targets"], features)
    crates, captured = {}, {}
    remaining = _MAX_TOTAL
    for item in doc["crates"]:
        require(_exact(item, {"purl", "sha256", "features"}))
        purl, sha = item["purl"], item["sha256"]
        require(_text(purl, 2048) and purl in features and purl not in crates and _text(sha, 64, _SHA))
        active = frozenset(_features(item["features"]))
        require(active.issubset(features[purl]))
        if sha not in captured:
            raw, actual = inputs.capture(sources / (sha + ".rs"), min(remaining, _MAX_FILE))
            require(actual == sha and raw and b"\x00" not in raw)
            raw.decode("utf-8")
            captured[sha] = raw
        remaining -= len(captured[sha])
        require(remaining >= 0)
        crates[purl] = {"source": captured[sha], "features": active, "aliases": aliases[purl]}
    inputs.confirm()
    return crates, targets, digest
