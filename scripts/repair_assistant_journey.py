"""Read-only operator decisions for a selected npm advisory and installation."""
from scripts import repair_assistant_compare as comparison
from scripts.protection_checks import _authenticated
from scripts.protection_proposal import _pin
from scripts.temporary_protection import _require


def _binding(view):
    return _pin({k: view[k] for k in comparison._BIND})


def _update(view, update):
    if update is None:
        return "missing"
    try:
        record = _authenticated(update)
        _require(record == dict(schema="depreach.npm-update.v1", binding=_binding(view),
                                original=view["original_purl"], candidate=view["candidate_purl"])
                 and view["mapping"] == "same_slot" and view["original_input"] != view["candidate_input"])
        return "matched" if view["original_purl"] != view["candidate_purl"] else "unchanged"
    except Exception:
        return "unverified"


def _ancestry(before, after, view):
    if view["mapping"] != "same_slot":
        return view["mapping"]
    initial, _, original, _, current, item, boms, _, _ = comparison._pair(before=before, after=after)
    if any(s["coverage"] != "complete_for_inputs" for s in (initial, current)):
        return "incomplete"

    def incoming(bom):
        edges = {}
        for edge in bom["dependencies"]:
            for child in edge["dependsOn"]:
                edges.setdefault(child, set()).add(edge["ref"])
        nodes = {c["bom-ref"]: c.get("purl") for c in bom["components"]}
        root = bom["metadata"]["component"]["bom-ref"]
        queue, seen = [view["component"]], {}
        while queue:
            ref = queue.pop()
            if ref in seen:
                continue
            if ref != root and not nodes.get(ref):
                return None
            parents = edges.get(ref, set())
            seen[ref] = (None if ref == root else comparison._identity(nodes[ref]), parents)
            queue.extend(parents)
        return seen if root in seen else None

    old, new = incoming(original), incoming(boms[item["manifest"]])
    if not old or not new:
        return "incomplete"
    return "same" if old == new else "changed"


def _parents(view, before, names):
    versions = view["versions"]
    changed = [p for p in versions["parents"] if p["same_package"] and p["original"] != p["candidate"]]
    result = dict(changed=[_pin(p["component"]) for p in changed], omitted=versions["omitted"],
                  partial=view["status"] == "unaffected_in_snapshot" and view["remaining"]["affected"] > 0)
    if names:
        _, _, bom, _, _ = comparison.npm._selection(**before)
        index = {c["bom-ref"]: c["name"] for c in bom["components"] if c.get("purl")}
        result["local_names"] = [index[p["component"]] for p in changed]
    return result


def _recovery(view, evidence, snapshot):
    if view["application_tests"] != "candidate_failed":
        return "not_requested"
    try:
        scope = _authenticated(evidence["scope"])
        _require(_authenticated(snapshot) == dict(schema="depreach.original-snapshot.v1",
                 binding=_binding(view), report=view["before"], source=scope["original_source"],
                 inventory=view["original_input"]))
        return "recreate_original_in_disposable_copy_and_retest"
    except Exception:
        return "obtain_verified_original_snapshot"


def adaptation(*, upgrade, approval, project, finding, report_sha256):
    """Reuse the independently approved Python catalog only for its own failed upgrade."""
    from scripts import repair_assistant

    case = dict(upgrade=upgrade, project=project, finding=finding, report_sha256=report_sha256)
    if repair_assistant.assistant(**case, approval=approval)["reason"] != "approved_rename":
        return dict(status="no_matching_approval", change_authorized=False)
    chosen = repair_assistant._approved(case, approval)
    return dict(status="review_python_rename", rule_sha256=chosen["rule_sha256"], change_authorized=False)


def _availability(view, after, registry):
    if view["status"] != "still_affected":
        return "not_applicable" if view["status"] == "unaffected_in_snapshot" else "unknown"
    current = dict(after, component=view["component"], finding=view["finding"])
    try:
        base = comparison.npm.availability(**current)["state"]
        if registry is None:
            return base
        record = _authenticated(registry)
        status = record["outcome"]
        _require(status in ("registry_lookup_failed", "incompatible_candidate")
                 and record == dict(schema="depreach.npm-availability.v1", binding=_binding(view),
                                    purl=view["candidate_purl"], outcome=status))
        if status == "incompatible_candidate" and base != "published_hint":
            return "conflicting"
        return status
    except Exception:
        return "unverified"


def _protection(view, availability, protection, after):
    from datetime import datetime, timezone
    from scripts.mitigations import _date
    from scripts.protection_followup import _pin as digest

    base = dict(status="not_supplied", automatic_edit=False)
    if protection is None:
        return base
    try:
        row = _authenticated(protection)
        _require(availability == "host_attested_no_fix" and row == dict(
            schema="depreach.npm-control.v1", binding=_binding(view), component=view["component"],
            finding=view["finding"], proposal_sha256=digest(row["proposal_sha256"]),
            review_by=row["review_by"], decision="review_only"))
        current = dict(after, component=view["component"], finding=view["finding"])
        expiry = _date(row["review_by"])
        _require(expiry <= _date(comparison.npm.availability(**current)["review_by"]))
        state = "expired" if expiry < datetime.now(timezone.utc).date() else "manual_review"
        return dict(base, status=state, review_by=expiry.isoformat(), proposal_sha256=row["proposal_sha256"])
    except Exception:
        return dict(base, status="withheld")


def _cleanup(view, update, ancestry, wrapper):
    from scripts.protection_followup import _pin as digest

    missing = []
    remaining = view["remaining"]
    if (view["status"] != "unaffected_in_snapshot" or ancestry != "same" or remaining["affected"]
            or remaining["unconfirmed"] != 0 or remaining["unaccounted"]
            or remaining["coverage"] != "complete_for_inputs"):
        missing.append("verify_all_installations")
    if update != "matched":
        missing.append("verify_update")
    if view["application_tests"] != "passed":
        missing.append("rerun_regression")
    try:
        record = _authenticated(wrapper)
        _require(record == dict(schema="depreach.wrapper-observation.v1", binding=_binding(view),
                                expected=digest(record["observed"]), observed=record["observed"]))
    except Exception:
        missing.append("verify_original_wrapper")
    return dict(pending=missing + ["verify_inverse", "rescan_without_guard", "obtain_owner_approval"],
                state="retain" if missing else "review_inverse", removal_authorized=False)


def _summary(view):
    remaining = view["remaining"]
    return dict(schema="depreach.npm-review.v1", sources=[view["before"], view["after"]],
                selected={key: _pin(view[key]) for key in ("original_project", "candidate_project",
                                                           "component", "finding")},
                remaining={k: remaining[k] for k in ("affected", "omitted", "coverage", "unaccounted", "unconfirmed")},
                affected_slots=[_pin([r["project"], r["component"]]) for r in remaining["chains"]],
                limits=["snapshot_only", "runtime_unverified", "deployment_unverified"])


def decision(*, before, after, update=None, evidence=None, show_parents=False, snapshot=None, registry=None, protection=None, wrapper=None):
    """The host authenticates the scan pair, update record and runner results separately."""
    view = comparison.compare(before=before, after=after, evidence=evidence)
    state = _update(view, update)
    step = view["next_step"]
    if step == "request_independent_review" and state != "matched":
        step = "verify_update_record"
    ancestry = _ancestry(before, after, view)
    if ancestry != "same" and step != "investigate_failed_upgrade":
        step = "review_changed_ancestry" if ancestry == "changed" else "complete_comparison"
    _require(type(show_parents) is bool)
    adaptation_status = "unsupported_npm_wrapper" if view["application_tests"] == "candidate_failed" else "not_requested"
    availability = _availability(view, after, registry)
    if step in ("review_affected_version", "review_temporary_controls"):
        step = {"registry_lookup_failed": "retry_registry_lookup",
                "incompatible_candidate": "review_parent_constraints",
                "host_attested_no_fix": "review_temporary_controls",
                "conflicting": "reconcile_release_evidence",
                "unverified": "verify_release_evidence"}.get(availability, step)
    return dict(**_summary(view), cleanup=_cleanup(view, state, ancestry, wrapper),
                protection=_protection(view, availability, protection, after),
                availability=availability, adaptation=adaptation_status,
                recovery=_recovery(view, evidence, snapshot), ancestry=ancestry, parents=_parents(view, before, show_parents), binding=_binding(view), update=state, tests=view["application_tests"], rescan=view["status"],
                next_check=step, risk="open", change_authorized=False)


def _inputs(path, pin):
    from scripts.temporary_protection import _local, _read

    packet = _authenticated((_read(_local(path), 8192), pin))
    _require(packet.pop("schema") == "depreach.npm-inputs.v1")
    _require(packet.keys() <= {"update", "snapshot", "registry", "protection", "wrapper", "evidence"})

    def decode(pair):
        _require(type(pair) is list and len(pair) == 2 and type(pair[0]) is str)
        return pair[0].encode("utf-8"), pair[1]

    if "evidence" in packet:
        tests = packet.pop("evidence")
        _require(tests.keys() == {"original", "candidate", "scope", "observed"}
                 and type(tests["observed"]) is list)
        observed = tuple(tests.pop("observed"))
        return dict({k: decode(v) for k, v in packet.items()},
                    evidence=dict({k: decode(v) for k, v in tests.items()}, observed=observed))
    return {k: decode(v) for k, v in packet.items()}


def main(argv=None):
    """Emit the bounded decision to stdout and a brief operator note to stderr."""
    import json
    import sys

    try:
        old, old_pin, project, component, finding, new, new_pin, other, *extra = sys.argv[1:] if argv is None else argv
        _require(len(extra) in (0, 2))
        inputs = _inputs(*extra) if extra else {}
        view = decision(before=dict(report=old, report_sha256=old_pin, project=project,
                                    component=component, finding=finding),
                        after=dict(report=new, report_sha256=new_pin, project=other), **inputs)
    except Exception:
        print("Review withheld. Check the selection and evidence.", file=sys.stderr)
        return 1
    print(json.dumps(view, sort_keys=True))
    print(f"Risk remains open. {view['remaining']['affected']} affected copies reported. "
          f"Next step is to {view['next_check'].replace('_', ' ')}.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
