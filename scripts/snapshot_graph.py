"""Bind a canonical package graph to the saved approval and inventory metadata."""
import hashlib
import json

from scripts.build_calls import require
from scripts.go_graph import _cyclic
from scripts.polyglot import _ROOT
from scripts.review_catalog import _text


def digest(bom, input_digest, counts, reasons, build):
    data = json.dumps([bom, input_digest, counts, reasons, build], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(data.encode()).hexdigest()


def validate_links(inv, bom, refs, edge_count, roots, *, allow_cycles=False):
    """Rebuild the exact projected edges. Root declarations never count as package edges."""
    require(type(roots) is list and len(roots) <= len(refs)
            and all(_text(r, 64) and r in refs for r in roots) and roots == sorted(set(roots)))
    if roots:
        inv.edges[_ROOT].update(roots)
    require(type(bom["dependencies"]) is list and len(bom["dependencies"]) <= len(refs) + 1)
    for edge in bom["dependencies"]:
        parent, children = edge["ref"], edge["dependsOn"]
        if parent == _ROOT:
            continue
        require(_text(parent, 64) and parent in refs and type(children) is list and 0 < len(children) <= edge_count)
        edge_count -= len(children)
        for child in children:
            require(_text(child, 64) and child in refs and child != parent)
            inv.link(parent, [child])
    require(edge_count == 0 and (allow_cycles or not _cyclic(
        {ref: inv.edges.get(ref, ()) for ref in refs | {_ROOT}})))
    expected = inv.export(b"")
    expected.pop("depreach")
    require(expected == bom)
