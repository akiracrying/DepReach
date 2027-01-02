"""Review and disposable export of one direct npm CommonJS method failure."""
import re
from hashlib import sha256

from packageurl import PackageURL
from semver import Version

from scripts import repair_assistant_journey as journey
from scripts.protection_checks import _authenticated
from scripts.protection_proposal import _pin
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _read, _require


def _digest(data):
    return sha256(data).hexdigest()


def _method(name):
    _require(type(name) is str and re.fullmatch("[a-zA-Z][a-zA-Z0-9_]{0,63}", name)
             and name not in ("constructor", "prototype", "then", "toString", "valueOf"))
    return name


def _failure(*, before, after, update, evidence, failure, root, source):
    view = journey.comparison.compare(before=before, after=after, evidence=evidence)
    _require(view["application_tests"] == "candidate_failed"
             and journey._update(view, update) == "matched"
             and journey._ancestry(before, after, view) == "same")
    original, candidate = (PackageURL.from_string(view[key]) for key in ("original_purl", "candidate_purl"))
    package = "/".join(filter(None, (original.namespace, original.name)))
    _require(Version.parse(original.version) < Version.parse(candidate.version)
             and re.fullmatch(r"(?:@[a-z0-9_-]+/)?[a-z0-9][a-z0-9_.-]*", package)
             and view["component"] == "npm-instance:node_modules/" + package)
    path = journey.comparison.npm.provenance(**before)
    _require(not path["unresolved"] and path["parent"] == "project_root" and len(path["path"]) == 1)
    _require(type(source) is str and re.fullmatch(r"[a-z][a-z0-9_-]{0,62}\.cjs", source))
    raw = _read(_root(_local(root)) / source, 16384)
    record = _authenticated(failure)
    _require(record == dict(schema="depreach.npm-method-failure.v1", binding=journey._binding(view),
                            result=evidence["candidate"][1], component=view["component"],
                            original=view["original_purl"], candidate=view["candidate_purl"],
                            source=source, source_sha256=_digest(raw), method=_method(record["method"]),
                            reason="missing_method"))
    return record, raw, package


def review(**inputs):
    try:
        _failure(**inputs)
        return dict(status="review_mapping", risk="open", change_authorized=False)
    except Exception:
        return dict(status="verify_failure", risk="open", change_authorized=False)


def _mapping(*, approval, **inputs):
    record, raw, package = _failure(**inputs)
    rule = _authenticated(approval)
    _require(rule == dict(schema="depreach.npm-method-rule.v1", failure=inputs["failure"][1],
                          component=record["component"], original=record["original"], candidate=record["candidate"],
                          source=record["source"], source_sha256=record["source_sha256"],
                          old=record["method"], new=_method(rule["new"]), decision="approve_mapping")
             and rule["new"] != rule["old"])
    return rule, raw, package


def _site(raw, package, method):
    """Accept only the canonical root wrapper and check its actual syntax node."""
    from scripts.javascript_syntax import _parser

    expected = (f'const lib = require("{package}");\n'
                'module.exports = function wrap(value) {\n'
                f'  return lib.{method}(value);\n'
                '};\n').encode()
    _require(raw == expected)
    parser, _ = _parser(".cjs")
    tree = parser.parse(raw)
    _require(not tree.root_node.has_error)
    declaration, export = tree.root_node.named_children
    _require(declaration.type == "lexical_declaration" and export.type == "expression_statement")
    assignment, = export.named_children
    wrapper = assignment.child_by_field_name("right")
    statement, = wrapper.child_by_field_name("body").named_children
    call, = statement.named_children
    member = call.child_by_field_name("function")
    key = member.child_by_field_name("property")
    _require(statement.type == "return_statement" and call.type == "call_expression"
             and member.type == "member_expression" and member.child_by_field_name("object").text == b"lib"
             and key.type == "property_identifier" and key.text == method.encode())
    return key.start_byte, key.end_byte


def _candidate(rule, raw, package):
    start, end = _site(raw, package, rule["old"])
    changed = raw[:start] + rule["new"].encode() + raw[end:]
    _site(changed, package, rule["new"])
    return changed


def preview(**inputs):
    base = dict(risk="open", change_authorized=False)
    try:
        rule, raw, package = _mapping(**inputs)
    except Exception:
        return dict(base, status="verify_failure_and_mapping")
    try:
        changed = _candidate(rule, raw, package)
    except Exception:
        return dict(base, status="require_single_static_wrapper")
    return dict(base, status="preview", before=f'lib.{rule["old"]}(value)',
                after=f'lib.{rule["new"]}(value)', original_sha256=_digest(raw),
                candidate_sha256=_digest(changed))


def _selection(*, response, **inputs):
    from scripts.protection_evidence import _json

    _require(type(response) is bytes and 0 < len(response) <= 8192)
    rule, raw, package = _mapping(**inputs)
    _require(_json(response) == dict(schema="depreach.npm-method-choice.v1",
                                     choice="rename_method", mapping_sha256=inputs["approval"][1]))
    return raw, _candidate(rule, raw, package)


def select(**inputs):
    """A recorded response may reference one independently approved rule only."""
    base = dict(risk="open", change_authorized=False)
    try:
        raw, candidate = _selection(**inputs)
        return dict(base, status="preview", mapping_sha256=inputs["approval"][1],
                    original_sha256=_digest(raw), candidate_sha256=_digest(candidate))
    except Exception:
        return dict(base, status="withheld")


def _prepared(inputs):
    raw, changed = _selection(**inputs)
    request = dict(schema="depreach.npm-method-stage.v1", mapping_sha256=inputs["approval"][1],
                   response_sha256=_digest(inputs["response"]), original_sha256=_digest(raw),
                   candidate_sha256=_digest(changed), required=["wrapper_owner", "regression_reviewer"])
    return request, changed


def approval_request(**inputs):
    return _prepared(inputs)[0]


def _authorize(request, owner, reviewer):
    actors = set()
    for role, pair in zip(request["required"], (owner, reviewer), strict=True):
        row = _authenticated(pair)
        actor = row.get("actor")
        _require(type(actor) is str and re.fullmatch("[a-z0-9_-]{1,64}", actor)
                 and row == dict(role=role, actor=actor, request_sha256=_pin(request), decision="approve_stage"))
        actors.add(actor)
    _require(len(actors) == 2)


def _outside(inputs, parent):
    for path in (inputs["root"], inputs["before"]["report"], inputs["after"]["report"]):
        _require(not parent.resolve(strict=True).is_relative_to(_root(_local(path)).resolve(strict=True)))


def stage(*, destination, confirm=False, owner=None, reviewer=None, **inputs):
    """Export a single wrapper to a fresh directory under a private host-owned parent."""
    from pathlib import Path
    from tempfile import TemporaryDirectory
    from scripts.temporary_protection_demo import _publish

    if confirm is not True or owner is None or reviewer is None:
        return select(**inputs)
    request, changed = _prepared(inputs)
    _authorize(request, owner, reviewer)
    output = _local(destination)
    parent = _root(output.parent)
    _outside(inputs, parent)
    _require(not output.exists() and not output.is_symlink())
    with TemporaryDirectory(prefix=".preview-", dir=parent) as work:
        staged = Path(work) / "export"
        staged.mkdir(mode=0o700)
        with (staged / "candidate.cjs").open("xb") as stream:
            stream.write(changed)
        _require(_prepared(inputs) == (request, changed))
        _require({item.name for item in staged.iterdir()} == {"candidate.cjs"}
                 and _read(staged / "candidate.cjs", 16384) == changed)
        _publish(staged, output)
    return dict(status="staged", applied=False, risk="open", change_authorized=False)


def checks(*, destination, owner, reviewer, observed, regression_sha256, original, adapted, **inputs):
    """Compare host-pinned isolated results. Never infer a clean rescan from tests."""
    from scripts.protection_followup import _pin as valid_digest

    base = dict(risk="open", change_authorized=False, finding_retained=True)
    try:
        request, changed = _prepared(inputs)
        _authorize(request, owner, reviewer)
        folder = _root(_local(destination))
        _outside(inputs, folder)
        _require({item.name for item in folder.iterdir()} == {"candidate.cjs"}
                 and _read(folder / "candidate.cjs", 16384) == changed)
        scope = _authenticated(inputs["evidence"]["scope"])
        baseline, candidate = observed
        _require(baseline == scope["original_source"]
                 and valid_digest(candidate) not in (baseline, scope["candidate_source"]))
        shared = dict(schema="depreach.npm-method-regression.v1", request_sha256=_pin(request),
                      regression_sha256=valid_digest(regression_sha256), environment=scope["environment"])
        for side, receipt, snapshot, wrapper, inventory in (
                ("original", original, baseline, "original_sha256", "original_input"),
                ("adapted", adapted, candidate, "candidate_sha256", "candidate_input")):
            row = _authenticated(receipt)
            _require(type(row["exit_code"]) is int and type(row["skipped"]) is int
                     and row == dict(**shared, side=side, snapshot_sha256=snapshot,
                                     wrapper_sha256=request[wrapper], input_sha256=scope[inventory],
                                     status="passed", exit_code=0, skipped=0))
        return dict(base, regression="passed", next_step="require_suite_and_rescan")
    except Exception:
        return dict(base, regression="withheld", next_step="verify_regression")
