"""Conditional application method paths within one reviewed .NET IL capture."""
import json

from packageurl import PackageURL

from scripts.ci_diff import fingerprint
from scripts.discovery import load_inventory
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


def _same(left, right):
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def review(path, il, catalog, output, *, pin, project, findings, finding_id, component_ref):
    """Bind the conditional path to one installation on the exact CI target."""
    try:
        require(path.name == project["manifest"] == "project.assets.json" and project["status"] == "scanned"
                and project["provider"] == "nuget-assets" and project["completeness"] == "complete"
                and project["findings"] == len(findings))
        capture = dotnet_review.Review(path, il, catalog, output)
        require(project["input_sha256"] == capture.input_sha256)
        bom, inventory, paths, _ = load_inventory(path, include_dev=True, python_version=None)
        rows = [dict(r) for r in findings]
        row, = (r for r in rows if r["fingerprint"] == finding_id)
        require(row["manifest"] == path.name and fingerprint(row) == finding_id)
        package = PackageURL.from_string(row["purl"])
        require(package.type == "nuget" and package.name.lower() == row["package"].lower()
                and package.version == row["installed_version"])
        refs = sorted(c["bom-ref"] for c in bom["components"] if c.get("purl") == row["purl"])
        require(row["component_refs"] == refs and _same(row["dependency_paths"], paths.for_finding(row)))
        summary = capture.attach(inventory, rows, paths)
        require(_same(summary, project["dotnet_calls"]) and all(
            _same(r["dotnet_call_evidence"], saved["dotnet_call_evidence"]) for r, saved in zip(rows, findings)))
        key = build_calls.match(row, capture.targets, set())
        require(key is not None)
        target, = capture.targets[key]
        require(capture.refs[target[0]] == component_ref
                and not _LIMITS.intersection(capture.graph["methods"][target]["gaps"]))
        installed, = (p for p in row["dependency_paths"] if p["component_ref"] == component_ref)
        require(installed["target"] == capture.target and installed["status"] == "resolved"
                and not installed.get("truncated") and installed["steps"][-1]["to"] == component_ref)
        entry = _select(capture, pin)
        capture.used.clear()
        evidence = capture._assess(row)
        capture.confirm()
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError):
        raise ValueError("Invalid .NET entry review") from None
    return dict(scope="dotnet_selected_entry_static_v1", entry=entry, target=capture.target,
                input_sha256=capture.input_sha256, il_sha256=capture.il_sha256, review_sha256=capture.review_sha256,
                fingerprint=finding_id, component_ref=component_ref, advisory=key[1], purl=key[0],
                reviewed_method=capture._step(target, None), witnesses=evidence["witnesses"],
                status="path_found" if evidence["witnesses"] else evidence["status"], reasons=evidence["reasons"],
                registration_proven=False, runtime_proven=False, is_reachable=None)
