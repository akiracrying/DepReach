"""Build a minimal optional rename request. No provider, imports or candidate writes."""
import re

from scripts import isolated_tests, migration, python_migrate, repair_diagnosis, repair_rank
from scripts.protection_checks import _authenticated, _digest
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _require


def _context(*, root, run, upgraded, revision, project_id, attempt_id, permission, permission_sha256, opt_in):
    return _scope(False, root=root, run=run, upgraded=upgraded, revision=revision, project_id=project_id,
                  attempt_id=attempt_id, permission=permission, permission_sha256=permission_sha256, opt_in=opt_in)


def _scope(keyword, /, *, root, run, upgraded, revision, project_id, attempt_id, permission, permission_sha256, opt_in):
    _require(opt_in is True)
    grant = _authenticated((permission, permission_sha256))
    fields = {"function", "sites"} if keyword else set()
    _require(grant.keys() == fields | {"schema", "project_id", "attempt_id", "revision", "approved_rule_available",
                              "share_symbols", "summary_sha256", "verification_sha256", "proposal_sha256",
                              "baseline_sha256", "failed_sha256", "source_sha256", "file", "module", "wrapper",
                              "old", "purl", "target_purl"})
    schema = "depreach.keyword-permission.v1" if keyword else "depreach.rename-permission.v1"
    _require(grant["schema"] == schema and grant["approved_rule_available"] is False
             and grant["share_symbols"] is True)
    for key, value in (("project_id", project_id), ("attempt_id", attempt_id)):
        _require(type(value) is str and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", value) and value == grant[key])
    _require(type(revision) is str and revision.strip("0") and re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", revision)
             and revision == grant["revision"])
    root, run, upgraded = _root(_local(root)), _root(_local(run)), _local(upgraded)
    _require(not run.is_relative_to(root) and not root.is_relative_to(run)
             and not upgraded.is_relative_to(root) and not upgraded.is_relative_to(run))
    _require(repair_diagnosis.diagnose(run)["diagnosis"] == "after_failed")
    reader = repair_rank._Reader(repair_rank._MAX_RUN)
    summary, summary_pin = reader(run / "summary.json")
    verification, verification_pin = reader(run / "verification.json")
    proposal, proposal_pin = reader(run / "project-0001/proposal.json")
    _require((summary_pin, verification_pin, proposal_pin) == tuple(
        grant[k] for k in ("summary_sha256", "verification_sha256", "proposal_sha256")))
    _require(repair_rank._receipt(run, summary, lambda path: reader(path)[1]) == summary["repair_evidence"])
    action, = proposal["actions"]
    for key in ("purl", "target_purl"):
        _require(action[key] == grant[key] and len(grant[key]) <= 256 and migration._PIN.fullmatch(grant[key]))
    _require(action["status"] == "proposed" and verification["excluded_entries"] == 0)
    _require(all(migration._identifier(grant[k]) for k in ("module", "old", "wrapper")))
    file = grant["file"]
    _require(file.endswith(".py") and migration._identifier(file[:-3])
             and not file.lower().startswith("test") and not file.lower().endswith("_test.py")
             and file[:-3].lower() != grant["module"].lower())
    for name in (file[:-3], grant["module"]):
        _require(name.lower() not in migration._RESERVED | migration.sys.stdlib_module_names)
    manifest = root / "requirements.txt"
    changes = [(manifest, migration._source(manifest, proposal["before_sha256"]),
                migration._source(upgraded, proposal["after_sha256"]))]
    migration._bind(root, summary, changes, grant)
    raw = migration._source(root / file, grant["source_sha256"])
    if keyword:
        from scripts import python_keyword_migrate
        _require(type(grant["sites"]) is int and migration._identifier(grant["function"]))
        sites = python_keyword_migrate.discover(raw, **{k: grant[k] for k in ("module", "function", "old", "wrapper")})
        _require(len(sites) == grant["sites"])
    else:
        sites = python_migrate._calls(python_migrate._parse(raw), grant["module"], grant["old"], grant["wrapper"])
        _require(len(sites) == 1)
    snapshots, excluded, _ = isolated_tests._snapshots(root, changes, (None, None), set())
    _require(not excluded and snapshots == [verification[k]["snapshot_sha256"] for k in ("before", "after")]
             and snapshots == [grant["baseline_sha256"], grant["failed_sha256"]])
    reader.confirm()
    return grant, raw


def _request(grant, pin):
    return dict(schema="depreach.rename-request.v1", problem="after_failed", change="python_call_rename",
                binding_sha256=pin, **{k: grant[k] for k in ("purl", "target_purl", "wrapper", "old")})


def request(*, opt_in=False, **inputs):
    """Return no payload without both explicit opt-in and a matching host permission."""
    if opt_in is True:
        try:
            grant, _ = _context(opt_in=True, **inputs)
            return _request(grant, inputs["permission_sha256"])
        except Exception:
            pass
    return None


def encode_request(payload):
    """Canonical JSON bytes including the final LF for offline recording."""
    import json
    return (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def _record(*, inputs, request_sha256, suggestion, suggestion_sha256):
    grant, raw = _context(**inputs)
    expected = encode_request(_request(grant, inputs["permission_sha256"]))
    _require(_digest(expected) == request_sha256)
    value = _authenticated((suggestion, suggestion_sha256))
    _require(value.keys() == {"schema", "request_sha256", "new"}
             and value["schema"] == "depreach.rename-suggestion.v1"
             and value["request_sha256"] == request_sha256)
    new = value["new"]
    _require(migration._identifier(new) and new != grant["old"])
    return grant, raw, new


def review(**evidence):
    """A model-supplied identifier can only be pending independent review."""
    try:
        grant, _, new = _record(**evidence)
        return dict(old=grant["old"], new=new, status="pending_independent_review",
                    request_sha256=evidence["request_sha256"], suggestion_sha256=evidence["suggestion_sha256"])
    except Exception:
        pass
    raise ValueError("Suggestion withheld")


def _rename(evidence):
    grant, raw, new = _record(**evidence)
    updated, edits = python_migrate.rename_calls(raw, module=grant["module"], old=grant["old"],
                                                new=new, wrapper=grant["wrapper"])
    _require(len(edits) == 1 and updated != raw)
    return grant, raw, updated, new


def local_diff(*, allow_local_diff=False, **evidence):
    """Return sensitive local text only under a separate explicit permission."""
    from difflib import unified_diff
    from scripts.repair_adaptation_preview import _lines

    try:
        _require(allow_local_diff is True)
        grant, raw, updated, _ = _rename(evidence)
        result = "".join(unified_diff(_lines(raw), _lines(updated), "a/" + grant["file"], "b/" + grant["file"]))
        _require(result and _context(**evidence["inputs"]) == (grant, raw))
        return result
    except Exception:
        pass
    raise ValueError("Local suggestion diff withheld")


def compare_approval(*, approval, **evidence):
    """Match an independent catalog entry without authorizing or staging anything."""
    from scripts import repair_adaptation, repair_adaptation_selection

    try:
        grant, source, candidate, new = _rename(evidence)
        _require(approval["attempt_id"] == grant["attempt_id"] and approval["project_id"] == grant["project_id"])
        chosen = repair_adaptation_selection._select(**approval)
        for key in ("root", "run", "upgraded"):
            _require(_local(chosen[key]).resolve(strict=True) == _local(evidence["inputs"][key]).resolve(strict=True))
        plan, raw, updated = repair_adaptation._plan(chosen)
        rule, pin = migration.load_rule(_local(chosen["recipe"]), [_local(chosen[k]) for k in ("root", "run")])
        _require(pin == chosen["rule_sha256"] and raw == source and updated == candidate and rule["new"] == new)
        _require(all(rule[k] == grant[k] for k in ("file", "module", "wrapper", "old")))
        _require(all(plan["evidence"][k] == grant[k] for k in (
            "revision", "summary_sha256", "verification_sha256", "proposal_sha256", "baseline_sha256",
            "failed_sha256", "source_sha256", "purl", "target_purl")))
        _require(_context(**evidence["inputs"]) == (grant, raw))
        return dict(status="matches_independent_rule", rule_sha256=pin, next_action="revalidate_selection")
    except Exception:
        pass
    raise ValueError("Approval match withheld")
