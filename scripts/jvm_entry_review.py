"""Review a conditional application method on a pinned JVM classpath."""
import hashlib
import io
import json
import zipfile

from scripts import build_calls, jvm_review
from scripts.build_calls import require
from scripts.ci_diff import fingerprint
from scripts.discovery import declaration_bytes, load_inventory

_FIELDS = {"owner", "name", "descriptor", "class_sha256", "input_sha256", "review_sha256", "fingerprint"}


def _same(left, right):
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def _entry(capture, pin):
    method = jvm_review._identity(pin)
    declared = capture._method(method)
    require(declared and method != capture.entry and not method[1].startswith("<")
            and not declared.access & (0x0400 | 0x0100) and capture.packages[method[0]] is None)
    # Read only the already validated application archive and check its bytes again.
    digest = capture.digests[method[0]]
    jar, = (p for p, value in capture.inputs.digests.items() if value == digest)
    raw = declaration_bytes(jar, 16 << 20)
    require(hashlib.sha256(raw).hexdigest() == digest)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        require(hashlib.sha256(archive.read(method[0] + ".class")).hexdigest() == pin["class_sha256"])
    return method


def review(path, jars, catalog, output, *, project, findings, pin):
    """Rebuild the original main evidence before inspecting a separate entry."""
    try:
        require(type(pin) is dict and set(pin) == _FIELDS and all(type(v) is str for v in pin.values()))
        require(path.name == "maven-deps.json" and project["manifest"] == path.name and project["status"] == "scanned")
        capture = jvm_review.Review(path, jars, catalog, output)
        require(project["input_sha256"] == capture.input_sha256 == pin["input_sha256"]
                and capture.catalog_sha256 == pin["review_sha256"])
        entry = _entry(capture, pin)
        bom, inventory, paths, _ = load_inventory(path, include_dev=True, python_version=None)
        require(project["provider"] == inventory["provider"] and project["findings"] == len(findings))
        rows = [dict(row) for row in findings]
        row, = (r for r in rows if r["fingerprint"] == pin["fingerprint"])
        require(row["manifest"] == path.name and fingerprint(row) == pin["fingerprint"])
        refs = sorted(c["bom-ref"] for c in bom["components"] if c.get("purl") == row["purl"])
        require(refs == row["component_refs"] and _same(paths.for_finding(row), row["dependency_paths"]))
        summary = capture.attach(inventory, rows, paths)
        require(_same(project["jvm_calls"], summary) and all(
            _same(r["jvm_call_evidence"], saved["jvm_call_evidence"]) for r, saved in zip(rows, findings)))
        key = build_calls.match(row, capture.targets, set())
        require(key is not None)
        target, = capture.targets[key]
        installations = jvm_review._runtime_refs(paths, capture.selected.keys())
        capture.used.clear()
        capture.traverse(entry)
        data = capture._assess(row, installations)
        capture.confirm()
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, zipfile.BadZipFile):
        raise ValueError("Invalid JVM entry review") from None
    return {
        "scope": "jvm_selected_entry_static_v1", "entry": capture._step(entry, None),
        "class_sha256": pin["class_sha256"], "fingerprint": pin["fingerprint"],
        "input_sha256": capture.input_sha256, "review_sha256": capture.catalog_sha256,
        "java": capture.java, "target": capture._step(target, None), "purl": key[0],
        "advisory": key[1], "component_ref": installations[key[0]],
        "status": "path_found" if data["witnesses"] else data["status"],
        "witnesses": data["witnesses"], "reasons": data["reasons"],
        "runtime_proven": False, "registration_proven": False, "is_reachable": None,
    }
