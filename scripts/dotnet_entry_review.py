"""Conditional application method paths within one reviewed .NET IL capture."""
from scripts import build_calls, dotnet_review
from scripts.build_calls import require


_FIELDS = {"input_sha256", "il_sha256", "review_sha256", "target", "assembly", "sha256", "mvid",
           "owner", "name", "signature", "token"}
_LIMITS = {"missing_body", "unsupported_il", "call_depth_limit", "call_node_limit", "call_edge_limit"}


def _select(capture, pin):
    require(type(pin) is dict and set(pin) == _FIELDS and type(pin["token"]) is int
            and all(type(pin[k]) is str for k in _FIELDS - {"token"}))
    require(pin["input_sha256"] == capture.input_sha256 and pin["il_sha256"] == capture.il_sha256
            and pin["review_sha256"] == capture.review_sha256 and pin["target"] == capture.target)
    entry = dotnet_review._key(pin["assembly"], pin)
    require(entry[0] == capture.graph["entry"][0] and entry != capture.graph["entry"]
            and entry[2] not in {".ctor", ".cctor"})
    step = capture._step(entry, None)
    require(all(pin[k] == step[k] for k in ("sha256", "mvid", "token")))
    capture.traverse(entry)
    require(not _LIMITS.intersection(capture.gaps))
    return dict(step, assembly=entry[0])


def inspect_method(path, il, catalog, output, *, pin):
    """Report only modeled paths from a pinned method, without a finding verdict."""
    try:
        require(path.name == "project.assets.json")
        capture = dotnet_review.Review(path, il, catalog, output)
        entry = _select(capture, pin)
        targets = []
        for (purl, advisory), methods in capture.targets.items():
            for method in methods:
                require("missing_body" not in capture.graph["methods"][method]["gaps"])
                targets.append(dict(purl=purl, advisory=advisory, method=capture._step(method, None),
                                    path_found=method in capture.previous))
        capture.confirm()
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError):
        raise ValueError("Invalid .NET entry review") from None
    return dict(entry=entry, target=capture.target, targets=targets, reasons=sorted(capture.gaps),
                input_sha256=capture.input_sha256, il_sha256=capture.il_sha256, review_sha256=capture.review_sha256,
                registration_proven=False, runtime_proven=False, is_reachable=None)
