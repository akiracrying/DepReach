"""Inspect discovered Spring MVC handlers against one exact JVM finding."""
import json
import zipfile

from scripts import jvm_entry_review, spring_entries
from scripts.build_calls import require


def review(path, jars, catalog, output, *, project, findings, finding_id):
    """Return conditional handler paths without changing the saved Main analysis."""
    try:
        require(path.name == "maven-deps.json")
        capture, row, installations, key, target = jvm_entry_review._bind(
            path, jars, catalog, output, project, findings, finding_id)
        discovery = spring_entries._discover(capture)
        reasons = set(discovery["reasons"])
        handlers = []
        budget = 1024 * 1024
        for pin in discovery["candidates"]:
            entry = pin["owner"], pin["name"], pin["descriptor"]
            data = jvm_entry_review._walk(capture, row, installations, entry)
            result = dict(pin, status="path_found" if data["witnesses"] else data["status"],
                          witnesses=data["witnesses"], reasons=data["reasons"],
                          runtime_proven=False, registration_proven=False, is_reachable=None)
            budget -= len(json.dumps(result))
            if budget < 0:
                reasons.add("handler_output_limit")
                break
            handlers.append(result)
            reasons.update(data["reasons"])
        capture.confirm()
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, zipfile.BadZipFile):
        raise ValueError("Invalid Spring entry review") from None
    return dict(scope="spring_mvc_conditional_v1", fingerprint=finding_id, purl=key[0], advisory=key[1],
                component_ref=installations[key[0]], target=capture._step(target, None),
                input_sha256=capture.input_sha256, review_sha256=capture.catalog_sha256,
                entry_sha256=discovery["entry_sha256"], java=capture.java, handlers=handlers,
                status="incomplete" if reasons else "analyzed", reasons=sorted(reasons),
                truncated=discovery["truncated"] or "handler_output_limit" in reasons,
                runtime_proven=False, registration_proven=False, is_reachable=None)
