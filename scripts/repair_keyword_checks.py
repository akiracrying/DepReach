"""Replay a declarative keyword regression without evaluating expressions."""
import ast
import json

from scripts import python_keyword_migrate as syntax, repair_keyword_preview as preview
from scripts.protection_checks import _digest
from scripts.temporary_protection import _local, _read, _require


def _expressions(raw, rule, label):
    _, sites = syntax._sites(raw, module=rule["module"], function=rule["function"],
                             wrapper=rule["wrapper"], old=label)
    text = raw.decode("utf-8-sig")
    rows = []
    for _, _, keyword, call in sites:
        value = ast.get_source_segment(text, keyword.value)
        _require(value)
        rows.append(dict(receiver=call.func.value.id, expression_sha256=_digest(value.encode())))
    return rows


def regression(inputs, destination):
    try:
        review = preview.verify(inputs, destination)
        _, rule, raw, updated, _, _ = preview.selection._select(**inputs)
        original = _read(_local(inputs["root"]) / rule["file"], 256 << 10)
        candidate = _read(_local(destination) / "candidate" / rule["file"], 256 << 10)
        _require(original == raw and candidate == updated)
        sites = _expressions(original, rule, rule["old"])
        _require(sites == _expressions(candidate, rule, rule["new"]) and len(sites) == rule["sites"])
        record = dict(schema="depreach.keyword-regression.v1", review_sha256=_digest(preview._serialize(review)),
                      module=rule["module"], function=rule["function"], wrapper=rule["wrapper"],
                      old=rule["old"], new=rule["new"], sites=sites)
        return (json.dumps(record, sort_keys=True) + "\n").encode()
    except Exception:
        pass
    raise ValueError("Keyword regression withheld")


def validate_case(inputs, destination, raw):
    return type(raw) is bytes and raw == regression(inputs, destination)


def compare_results(**checks):
    from scripts import repair_adaptation_checks
    return repair_adaptation_checks._compare(True, **checks)


def _replay(*, installed=None, **inputs):
    from scripts import repair_adaptation_rescan
    return repair_adaptation_rescan._scan_replay(True, installed, **inputs)


def eligible(**inputs):
    try:
        _replay(**inputs)
        return True
    except Exception:
        return False
