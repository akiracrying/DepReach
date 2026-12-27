"""Reconcile an sbt runtime resolution with its ordered dependency JARs."""
from collections import defaultdict, deque

from packageurl import PackageURL

from scripts import polyglot
from scripts.build_calls import require
from scripts.review_catalog import _SHA, _exact, _text


def _coordinate(value):
    require(_text(value, 767))
    parts = value.split(":")
    require(len(parts) == 3)
    group, name, version = parts
    require(all(_text(part, 255, polyglot._ID) and ".." not in part and not part.endswith(".")
                for part in (group, name)))
    require(_text(version, 255, polyglot._VERSION) and not version.upper().endswith("-SNAPSHOT"))
    return group, name, version


def select(graph):
    """Keep evicted revisions as requests only. Preserve Scala binary suffixes."""
    require(_exact(graph, {"schema", "configuration", "selected", "evicted", "classpath", "edges"})
            and type(graph["schema"]) is int and graph["schema"] == 1
            and graph["configuration"] == "runtime")
    for key, limit in (("selected", 128), ("evicted", 4096), ("classpath", 128), ("edges", 8192)):
        require(type(graph[key]) is list and len(graph[key]) <= limit)
    require(0 < len(graph["selected"]) == len(graph["classpath"]))

    winners, purls = {}, {"root": "root"}
    for module in graph["selected"]:
        group, name, version = _coordinate(module)
        require((group, name) not in winners)
        winners[group, name] = module
        purls[module] = PackageURL(type="maven", namespace=group, name=name, version=version).to_string()

    replacements = {}
    for module in graph["evicted"]:
        group, name, _ = _coordinate(module)
        require((group, name) in winners and module not in purls and module not in replacements)
        replacements[module] = winners[group, name]

    packages, jars, digests = [], set(), set()
    for entry in graph["classpath"]:
        require(_exact(entry, {"module", "sha256"}))
        module, digest = entry["module"], entry["sha256"]
        require(_text(module, 767) and module in purls and module != "root" and module not in jars
                and _text(digest, 64, _SHA) and digest not in digests)
        jars.add(module)
        digests.add(digest)
        packages.append({"purl": purls[module], "sha256": digest})

    edges, seen, requested = [], set(), set()
    children = defaultdict(set)
    for edge in graph["edges"]:
        require(_exact(edge, {"from", "to", "requested"}))
        parent, target, request = edge["from"], edge["to"], edge["requested"]
        require(all(_text(item, 767) for item in (parent, target, request)))
        require(parent in purls and target in jars and parent != target
                and replacements.get(request, request) == target and (parent, request) not in seen)
        seen.add((parent, request))
        requested.add(request)
        children[parent].add(target)
        edges.append({"from": purls[parent], "to": purls[target], "requested": request})
    require(replacements.keys() <= requested)

    pending, reached = deque(["root"]), set()
    while pending:
        for child in children[pending.popleft()] - reached:
            reached.add(child)
            pending.append(child)
    require(reached == jars)
    return {"packages": packages, "edges": edges, "evicted": sorted(replacements)}


def verify_classpath(graph, entry_sha256, selected):
    """Compare the export with the ordered PURL and digest map from JVM review."""
    selection = select(graph)
    require(_text(entry_sha256, 64, _SHA) and isinstance(selected, dict)
            and len(selected) == len(selection["packages"])
            and entry_sha256 not in selected.values())
    require([(item["purl"], item["sha256"]) for item in selection["packages"]] == list(selected.items()))
    return selection
