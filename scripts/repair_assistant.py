"""Local operator guidance over one immutable host-selected case."""
from queue import Empty, Queue
from threading import BoundedSemaphore, Thread

from scripts import protection_proposal as limit
from scripts import repair_adaptation_suggestion as rename
from scripts.temporary_protection import _require


def _route(*, protection=None, upgrade=None):
    _require((protection is None) != (upgrade is None))
    if protection is not None:
        _, _, scope = limit._validated(**protection)
        return "limit_bytes", scope
    grant, _ = rename._context(**upgrade)
    return "rename_call", grant


def _selected(*, project, finding, report_sha256, language="python", **case):
    from scripts.temporary_protection import _local, _read

    _require(type(language) is str and language == "python")
    operation, scope = _route(**case)
    _require(type(project) is type(finding) is type(report_sha256) is str
             and report_sha256 == scope["summary_sha256"])
    if operation == "limit_bytes":
        _require(project == scope["project"] and finding == scope["advisory"])
    else:
        _require(project == scope["project_id"])
        run = _local(case["upgrade"]["run"])
        summary = _read(run / "summary.json", 8 << 20)
        rows = _read(run / "findings.json", 8 << 20)
        _require(limit._digest(summary) == report_sha256
                 and limit._digest(rows) == limit.evidence._json(summary)["findings_sha256"])
        row, = [r for r in limit.evidence._json(rows) if r["purl"] == scope["purl"]
                and finding in (r["cve"], *r["aliases"])]
        _require(row["manifest"] == "requirements.txt")
    return operation, scope


def _approved(case, approval):
    from scripts import repair_adaptation, repair_adaptation_selection

    operation, grant = _selected(**case)
    _require(operation == "rename_call")
    chosen = repair_adaptation_selection._select(**approval)
    _, rule, _, _ = repair_adaptation._bound(**chosen)
    payload = rename.encode_request(rename.request(**case["upgrade"]))
    pin = limit._digest(payload)
    raw = rename.encode_request(dict(schema="depreach.rename-suggestion.v1", request_sha256=pin, new=rule["new"]))
    rename.compare_approval(approval=approval, inputs=case["upgrade"], request_sha256=pin,
                            suggestion=raw, suggestion_sha256=limit._digest(raw))
    return chosen


def assistant(*, approval=None, **case):
    """Report one available operation without staging, running or transmitting anything."""
    try:
        operation, _ = _selected(**case)
        if approval is not None:
            _approved(case, approval)
            return dict(operation=operation, reason="approved_rename", risk="open", next_step="preview_rule")
        return dict(operation=operation, reason="no_fix_available" if operation == "limit_bytes" else "after_failed",
                    risk="open", next_step="preview_request")
    except Exception:
        return dict(operation="withheld", reason="stale_or_unverified", risk="open", next_step="refresh_selection")


def request(*, include_source=False, **case):
    """Return the exact local request bytes without dispatching them."""
    operation, _ = _selected(**case)
    _require(type(include_source) is bool)
    if operation == "limit_bytes":
        payload = limit.prompt(**case["protection"], include_source=include_source)
    else:
        _require(not include_source)
        payload = rename.request(**case["upgrade"])
        _require(payload is not None)
    raw = rename.encode_request(payload)
    _require(len(raw) <= 4096)
    return raw


_SLOT = BoundedSemaphore(1)


def dispatch(*, provider, approved_sha256, timeout_ms=1000, include_source=False, **case):
    """Call one trusted local adapter. The adapter owns cancellation and credentials."""
    raw = request(include_source=include_source, **case)
    maximum = 64 if case.get("protection") is not None else 8192
    result = _invoke(raw, provider, approved_sha256, timeout_ms, maximum)
    _require(request(include_source=include_source, **case) == raw)
    return result


def _invoke(raw, provider, approved_sha256, timeout_ms, maximum):
    _require(type(approved_sha256) is str and limit._digest(raw) == approved_sha256
             and type(timeout_ms) is int and 1 <= timeout_ms <= 5000 and callable(provider))
    answers = Queue(maxsize=1)

    def invoke():
        try:
            response = provider(raw, timeout_ms)
            _require(type(response) is bytes and 0 < len(response) <= maximum)
            answers.put(response)
        except Exception:
            answers.put(None)
        finally:
            _SLOT.release()

    worker = Thread(target=invoke, daemon=True)
    _require(_SLOT.acquire(blocking=False))
    try:
        worker.start()
    except Exception:
        _SLOT.release()
        raise
    try:
        result = answers.get(timeout=timeout_ms / 1000)
    except Empty:
        raise TimeoutError("Local response timed out") from None
    _require(result is not None)
    return result


def _record(case, response):
    _require(type(response) is bytes and 0 < len(response) <= 8192)
    return dict(inputs=case["upgrade"], request_sha256=limit._digest(request(**case)),
                suggestion=response, suggestion_sha256=limit._digest(response))


def parse(*, response, **case):
    """Treat the recorded reply as untrusted data, never as approval."""
    operation, _ = _selected(**case)
    if operation == "limit_bytes":
        choice = limit.suggest(**case["protection"], recorded=response)["choice"]
    else:
        rename.review(**_record(case, response))
        choice = "rename_call"
    return dict(choice=choice, risk="open", approved=False)


def preview(*, response, include_diff=False, **case):
    """Compare local wrappers separately from the metadata-only request."""
    _require(type(include_diff) is bool)
    choice = parse(response=response, **case)["choice"]
    _require(choice != "abstain")
    if choice == "limit_bytes":
        inputs = case["protection"]
        change = limit.candidate(**inputs, recorded=response, include_diff=include_diff)
        check = limit.regression(**inputs, recorded=response)
    else:
        record = _record(case, response)
        _, before, after, _ = rename._rename(record)
        change = dict(original_sha256=limit._digest(before), candidate_sha256=limit._digest(after))
        if include_diff:
            change["diff"] = rename.local_diff(allow_local_diff=True, **record)
        check = dict(required="same_wrapper_result_on_original_and_adapted_builds",
                     expected_source="independent_catalog")
    return dict(change=change, regression=check, risk="open",
                omitted_from_default=["source", "test_code", "logs", "report_files", "credentials"])


def _matched(case, response, approval):
    from scripts import repair_adaptation_selection

    record = _record(case, response)
    match = rename.compare_approval(approval=approval, **record)
    chosen = repair_adaptation_selection._select(**approval)
    _require(chosen["rule_sha256"] == match["rule_sha256"])
    return chosen


def stage(*, response, approval, destination, confirm=False, **case):
    """Only explicit preparation may create a new private disposable export."""
    from scripts import repair_adaptation

    _require(confirm is True)
    choice = parse(response=response, **case)["choice"]
    if choice == "limit_bytes":
        _require(approval.keys() == {"owner", "reviewer"})
        return limit.stage(**case["protection"], recorded=response, destination=destination, **approval)
    _require(choice == "rename_call")
    chosen = _matched(case, response, approval)
    repair_adaptation.export(destination=destination, **chosen)
    return dict(staged=True, applied=False, risk="open")


def checks(*, response, results, approval=None, **case):
    """Distinguish a reported failure from a missing or inconsistent host binding."""
    from scripts import repair_adaptation_checks
    from scripts.protection_checks import _authenticated

    step = "selection"
    try:
        choice = parse(response=response, **case)["choice"]
        _require(choice != "abstain")
        temporary = choice == "limit_bytes"
        if not temporary:
            step = "approval"
            _require(_matched(case, response, approval) == results["inputs"]
                     and results["attempt_id"] == approval["attempt_id"])
        for side in (("before", "after") if temporary else ("original", "adapted")):
            for kind in ("suite", "regression"):
                step = side + "_" + kind
                row = _authenticated(results[step])
                _require(row["side"] == side)
                if temporary and kind == "regression":
                    expected = ("failed", "oversize_forwarded") if side == "before" else ("passed", None)
                    _require((row["regression"], row["reason"]) == expected)
                else:
                    _require(row["status"] == "passed" and row["exit_code"] == row["skipped"] == 0)
        step = "receipt_binding"
        if temporary:
            limit.checked(**case["protection"], recorded=response, results=results)
        else:
            repair_adaptation_checks.compare_results(**results)
        return dict(checks="passed", risk="open", next_step="independent_review")
    except Exception:
        return dict(checks="withheld", condition=step, risk="open", next_step="verify_" + step)


def status(*, rescan=None, **checked):
    from scripts import repair_adaptation_handoff

    result = checks(**checked)
    if result["checks"] != "passed":
        return result
    if checked.get("protection") is not None:
        _require(rescan is None)
        packet = limit.checked(**checked["protection"], recorded=checked["response"],
                               results=checked["results"])["packet"]
        return dict(result, outcome="temporary_only", review_by=packet["review_by"],
                    next_step="owner_review_and_upstream_rescan")
    if rescan is None:
        return dict(result, outcome="upgrade_candidate", next_step="fresh_candidate_rescan")
    _require(rescan["checks"] == checked["results"])
    handoff = repair_adaptation_handoff.handoff(**rescan)
    return dict(result, outcome="candidate_rescanned", coverage=handoff["coverage"],
                installation="unverified", next_step="review_then_verify_installation")


def rollback(*, project, finding, report_sha256, packet, follow, rescan, include_diff=False):
    """Use archived pins because the original no-fix selection may now be historical."""
    from scripts import protection_decision, protection_followup
    from scripts.protection_checks import _authenticated

    try:
        forward = protection_followup._packet(packet)
        scope = _authenticated((follow["scope"], forward["scope_sha256"]))
        _require(type(project) is type(finding) is type(report_sha256) is str
                 and project == scope["project"] and finding == scope["advisory"] == forward["advisory"]
                 and scope["summary_sha256"] == report_sha256)
        return protection_decision.cleanup(packet=packet, follow=follow, rescan=rescan, include_diff=include_diff)
    except Exception:
        return dict(guard="retain", risk="open", removal_authorized=False, next_check="verify_cleanup_evidence")


def summary(*, response=None, approval=None, results=None, **case):
    """Project fixed operator labels only. Never echo provider text or source."""
    view = assistant(**case)
    operation = view["operation"]
    base = dict(operation=operation, risk="open", model="not_used", staging="unverified",
                fallback="host_rule" if operation == "limit_bytes" else "review_catalog",
                checks="unverified", missing="response", next_step="review_rule")
    if operation == "withheld":
        return dict(base, fallback="none", missing="selection", next_step="refresh_selection")
    if response is None:
        return base
    try:
        choice = parse(response=response, **case)["choice"]
    except Exception:
        return dict(base, model="rejected", missing="valid_response")
    if choice == "abstain":
        return dict(base, model="abstained")
    base.update(model="duplicates_rule" if choice == "limit_bytes" else "suggested_identifier",
                missing="check_receipts", next_step="verify_staging_and_checks")
    if results is None:
        return base
    verified = checks(response=response, approval=approval, results=results, **case)
    if verified["checks"] != "passed":
        return dict(base, checks="withheld", missing=verified["condition"], next_step=verified["next_step"])
    return dict(base, checks="passed", staging="verified", missing="owner_review",
                next_step="independent_review")


def command(*, case, provider=None, approved_sha256=None, timeout_ms=1000):
    """Emit one sanitized JSON result. The host supplies no callback without credentials."""
    import json

    view = summary(**case)
    code = 1
    if view["operation"] != "withheld":
        if provider is None:
            view.update(missing="provider_unavailable")
        else:
            try:
                raw = dispatch(**case, provider=provider, approved_sha256=approved_sha256, timeout_ms=timeout_ms)
                view = summary(**case, response=raw)
                code = int(view["model"] not in ("duplicates_rule", "suggested_identifier"))
            except TimeoutError:
                view.update(missing="provider_timeout")
            except Exception:
                view.update(missing="provider_failure")
    print(json.dumps(view, sort_keys=True))
    return code


def decline(*, response, **case):
    """Stop the local proposal path without creating an approval or changing evidence."""
    _require(parse(response=response, **case)["choice"] != "abstain")
    return dict(decision="declined", risk="open", authorized=False, next_step="review_alternatives")
