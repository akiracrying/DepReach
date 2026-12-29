"""Project reviewed CI evidence onto anonymous facts without accessing the checkout.

The operator supplies a trusted CI output. These checks bind saved records to
one another. They cannot authenticate the report or re-create a source capture.
"""
from collections import Counter
from functools import partial
import json
from pathlib import Path
import re

from packageurl import PackageURL

from scripts import fleet_sources, node_reviewed as js, node_test_evidence, python_reviewed as py, watch
from scripts.discovery import NPM
from scripts.node_entrypoints import validate_entry_files
from scripts.npm_paths import instance_ref
from scripts.review_catalog import _ID, _SHA, _text


_LIMITS = {"runtime_proven": False, "conditions_evaluated": False,
           "build_identity_verified": False, "is_reachable": None}
_SCOPES = {"npm": ("reviewed_js_static_paths", "node_v8_function_ranges"),
           "pinned_requirements": ("reviewed_python_static_paths", "coverage_py_function_lines")}
_STATIC = {"runtime_proven", "conditions_evaluated", "is_reachable", "catalog_sha256",
           "status", "reasons", "witnesses"}
_WITNESS = {"entry", "steps", "purl", "advisory", "component_ref"}
_PYTHON_NODE = {"purl", "relative_file", "symbol", "module_source_sha256"}
_PYTHON_TARGET = {"module_source_sha256", "wheel_sha256", "definition_line", "qualified_name"}
_CODE = re.compile(r"[a-z][a-z0-9_]{0,127}")


def _check(condition):
    if not condition:
        raise ValueError("invalid_reachability_evidence")


def _same(actual, expected):
    # Treat a bool in place of a number as a mismatch, including nested fields.
    _check(json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True))


def _int(value, minimum=0, maximum=2**31 - 1):
    _check(type(value) is int and minimum <= value <= maximum)
    return value


def _hash(value):
    _check(_text(value, 64, _SHA))
    return value


def _reasons(values):
    _check(type(values) is list and len(values) <= 512 and all(_CODE.fullmatch(v) for v in values))


def _flags(record):
    _check(all(record[key] is expected for key, expected in _LIMITS.items()))


def _python_path(path, packages):
    _check(path.keys() == _WITNESS | {"wheel_sha256", "definition_line"})
    _hash(path["wheel_sha256"])
    _int(path["definition_line"], 1, py.MAX_FILE)
    previous, seen = None, set()
    for step in path["steps"]:
        _check(step.keys() == {"caller", "target", "line"})
        _int(step["line"], 1, py.MAX_FILE)
        caller, target = step["caller"], step["target"]
        if previous is None:
            _check(caller["purl"] is None and caller["symbol"] == path["entry"])
        else:
            _check(caller == previous)
        for node in (caller, target):
            _check(node.keys() == _PYTHON_NODE and py._symbol(node["symbol"]))
            _hash(node["module_source_sha256"])
            file = node["relative_file"]
            _check(_text(file, 512) and file.endswith(".py")
                   and all(py._identifier(part) for part in file[:-3].split("/")))
            if node["purl"] is not None:
                module = file[:-3].removesuffix("/__init__").replace("/", ".")
                _check(node["purl"] in packages and module == node["symbol"].rpartition(".")[0])
        _check(target["symbol"] not in seen and target["symbol"] != path["entry"])
        seen.add(target["symbol"])
        previous = target
    _check(previous["purl"] == path["purl"])


def _node_path(path, by_ref, *, typescript=False):
    """Recheck the recorded chain and installation IDs. No parser or package import."""
    _check(path.keys() == _WITNESS and (js.typescript_entry(path["entry"]) if typescript else js._module(path["entry"])))
    previous, seen = None, set()
    for step in path["steps"]:
        caller, target = step["caller"], step["target"]
        _check(step.keys() == js._STEP and caller.keys() == js._CALLER | {"instance_ref"}
               and target.keys() == js._TARGET | {"instance_ref"} and js._span(step)
               and js._offset(step["column"]) and js._span(target)
               and step["invocation_semantics"] in ("direct_call", "constructor_call"))
        if previous is None:
            _check((caller["instance"], caller["relative_file"], caller["symbol"]) == ("", path["entry"], "<module>"))
        else:
            _check(all(previous[key] == caller[key] for key in caller)
                   and previous["start_byte"] <= step["start_byte"] < step["end_byte"] <= previous["end_byte"]
                   and step["line"] >= previous["line"])
        for node in (caller, target):
            _check(js._module(node["relative_file"])
                   or (typescript and node["instance"] == "" and js.typescript_entry(node["relative_file"])))
            _check(node["instance_ref"] == instance_ref(node["instance"]))
            _hash(node["module_source_sha256"])
        if target["instance"] == "":
            _check(target["purl"] is None)
        else:
            _check(js._relative(target["instance"]) and "node_modules" in target["instance"].split("/")
                   and target["purl"] == by_ref[target["instance_ref"]])
            name, _ = js._package(target["purl"])
            _check(target["instance"].removeprefix("node_modules/").rsplit("/node_modules/", 1)[-1] == name)
        _hash(target["source_sha256"])
        key = target["instance"], target["relative_file"], target["symbol"]
        _check(_text(target["qualified_name"], 256, js._FUNCTION)
               and target["symbol"] == f'{target["qualified_name"]}@{target["start_byte"]}' and key not in seen)
        seen.add(key)
        previous = target
    _check(previous["purl"] == path["purl"] and previous["instance_ref"] == path["component_ref"])
    return path["entry"], *key


def _review(row, project, by_ref, packages, npm, identities):
    stats, record = project["static_evidence"], row["reviewed_static_evidence"]
    state, paths = record["status"], record["witnesses"]
    _check(state in ("reviewed_static_path", "unknown", "unsupported")
           and record["catalog_sha256"] == stats["catalog_sha256"]
           and record["conditions_evaluated"] is record["runtime_proven"] is False
           and record["is_reachable"] is None and type(paths) is list and len(paths) <= (js.MAX_WITNESSES if npm else 1)
           and bool(paths) == (state == "reviewed_static_path"))
    _reasons(record["reasons"])
    fields = _STATIC if npm else _STATIC | {"scope"}
    if "typescript_profile" in stats:
        _check(npm and record["typescript_profile"] == stats["typescript_profile"]
               and (not paths or stats["typescript_modules"] > 0))
        fields = fields | {"typescript_profile"}
    if not npm:
        _check(record["scope"] == stats["scope"])
    if paths or "input_sha256" in record:
        fields = fields | {"input_sha256", "inventory_sha256"}
        _check((paths or record["reasons"] == ["reviewed_scan_evidence_limit"])
               and record["input_sha256"] == stats["input_sha256"]
               and record["inventory_sha256"] == project["input_sha256"])
    _check(record.keys() == fields and (paths or record["reasons"]))
    if state == "unsupported":
        return state
    pkg = PackageURL.from_string(row["purl"])
    refs = set(row["component_refs"])
    _check(pkg.type == ("npm" if npm else "pypi") and pkg.version == row["installed_version"]
           and not pkg.subpath and not pkg.qualifiers and stats["status"] != "not_applicable")
    if not npm and paths:
        _check(refs == {f"python:{pkg.name}@{pkg.version}"})
    seen, witnessed, ids = set(), set(), set()
    aliases = {row["cve"], *row.get("aliases", [])}
    for path in paths:
        _check(path["purl"] == row["purl"] and path["component_ref"] in refs
               and _text(path["advisory"], 192, _ID) and path["advisory"] in aliases
               and path["entry"] in stats["entries"] and type(path["steps"]) is list
               and 1 <= len(path["steps"]) <= 24)
        ids.add(path["advisory"])
        witnessed.add(path["component_ref"])
        if npm:
            key = _node_path(path, by_ref, typescript="typescript_profile" in stats)
            _check(key not in seen)
            seen.add(key)
        else:
            _python_path(path, packages)
        # A recorded module has one digest per installation. A reviewed
        # target also has one catalog identity across copies of that release.
        for step in path["steps"]:
            for node in (step["caller"], step["target"]):
                owner = node["instance_ref"] if npm else node["purl"]
                key = "module", owner, node["relative_file"]
                digest = node["module_source_sha256"]
                _check(identities.setdefault(key, digest) == digest)
        target = path["steps"][-1]["target"]
        if npm:
            module = "reviewed", row["purl"], target["relative_file"]
            identity = target["qualified_name"], target["source_sha256"], target["end_byte"]
            _check(identities.setdefault(module, target["module_source_sha256"]) == target["module_source_sha256"]
                   and identities.setdefault((module, target["start_byte"]), identity) == identity)
        else:
            _check(identities.setdefault(("wheel", row["purl"]), path["wheel_sha256"]) == path["wheel_sha256"])
    _check(len(ids) <= 1)
    if npm and paths:
        _check((witnessed != refs) == ("reviewed_instance_path_unconfirmed" in record["reasons"])
               and len(paths) <= stats["entrypoint_candidates"])
    return state


def _python_observation(row, fields):
    test = row["test_evidence"]
    state = test["status"]
    fields = fields | {"first_line", "lines_reported"}
    lines = _int(test["lines_reported"], maximum=16384)
    if state in ("unknown", "unsupported"):
        _check(test.keys() == fields and not lines and test["first_line"] is None and _CODE.fullmatch(test["reason"]))
        return None
    _check(test.keys() == fields | _PYTHON_TARGET and state in ("body_line_reported", "not_observed")
           and test["reason"] is None and py._symbol(test["qualified_name"])
           and len(row["component_refs"]) == 1 and row["reviewed_static_evidence"]["status"] != "unsupported")
    _hash(test["module_source_sha256"])
    _hash(test["wheel_sha256"])
    line = _int(test["definition_line"], 1, py.MAX_FILE)
    if state == "body_line_reported":
        _check(lines and _int(test["first_line"], line + 1, py.MAX_FILE))
    else:
        _check(not lines and test["first_line"] is None)
    for path in row["reviewed_static_evidence"]["witnesses"]:
        target = path["steps"][-1]["target"]
        _check(path["definition_line"] == line and path["wheel_sha256"] == test["wheel_sha256"]
               and target["symbol"] == test["qualified_name"]
               and target["module_source_sha256"] == test["module_source_sha256"])
    return lines


def _node_observation(row, fields, targets):
    test = row["test_evidence"]
    items = test["instances"]
    _check(test.keys() == fields | {"instances"} and type(items) is list and len(items) <= 256 + js.MAX_WITNESSES)
    if not items and test["status"] == "unknown" and test["reason"] == "test_evidence_limit":
        return None
    # Reuse the producer's exact target deduplication and aggregate semantics.
    # Only the saved count or bounded omission code comes from each observation.
    saved = iter(items)

    class Observations:
        @staticmethod
        def observe(target):
            item = next(saved)
            count, reason = item["count"], item["reason"]
            if count is None:
                _check(_CODE.fullmatch(reason))
            else:
                _int(count)
                _check(reason is None)
            return count, reason

    expected = node_test_evidence._evaluate(row, Observations, test["installation_matches_inputs"])
    _same((test["status"], items, test["reason"]), expected)
    targets.update(item["status"] for item in items)
    if test["status"] in ("unknown", "unsupported"):
        return None
    return sum(item["count"] or 0 for item in items)


def _packet(row, npm, observations):
    review = row["reviewed_static_evidence"]
    state = row["test_evidence"]["status"] if "test_evidence" in row else "not_provided"
    return {"scope": "reviewed_reachability_only", "includes_code": False, "evidence": [
        {"id": "e1", "kind": "static_review", "value": {
            "ecosystem": "npm" if npm else "pypi", "status": review["status"],
            "paths": len(review["witnesses"]), "instances": min(10000, len(row["component_refs"])),
        }},
        {"id": "e2", "kind": "test_observation", "value": {
            "status": "unknown" if state == "unsupported" else state,
            "observations": None if observations is None else min(10000, observations),
        }},
        {"id": "e3", "kind": "assessment_limits", "value": dict(_LIMITS)},
    ]}


def _review_stats(project, npm):
    review = project["static_evidence"]
    _hash(review["catalog_sha256"])
    _reasons(review["reasons"])
    scope, test_scope = _SCOPES[project["provider"]]
    name = project["manifest"].rsplit("/", 1)[-1]
    _check(name in NPM if npm else re.fullmatch(r"requirements(?:-.+)?\.txt", name))
    _check(review["scope"] == scope and review["runtime_proven"] is False
           and review["status"] in ("analyzed", "incomplete", "not_applicable")
           and bool(review["reasons"]) == (review["status"] == "incomplete"))
    entries = review["entries"]
    _check(type(entries) is list and entries and entries == (
        validate_entry_files(entries) if npm else py.validate_entries(entries)))
    keys = {"catalog_sha256", "entries", "scope", "runtime_proven", "status", "reasons", "counts"}
    if "typescript_profile" in review:
        _check(npm and review["typescript_profile"] == "node24-strip" and "test_evidence" not in project
               and all(js.typescript_entry(entry) for entry in entries))
        _int(review["typescript_modules"], maximum=20_000)
        _check("input_sha256" in review or review["typescript_modules"] == 0)
        keys.update(("typescript_profile", "typescript_modules"))
    if not npm:
        _check(review["inventory_sha256"] == project["input_sha256"])
        keys.add("inventory_sha256")
    if "input_sha256" in review:
        _check(review["status"] != "not_applicable")
        _hash(review["input_sha256"])
        keys.add("input_sha256")
        if npm:
            keys.update(("archives_sha256", "entrypoint_candidates", "parser_versions"))
            _hash(review["archives_sha256"])
            _int(review["entrypoint_candidates"], maximum=js.MAX_PATHS)
            _check(type(review["parser_versions"]) is dict and review["parser_versions"])
            if "typescript_profile" in review:
                parsers = review["parser_versions"]
                _check(parsers.keys() == {"tree-sitter", "tree-sitter-javascript", "tree-sitter-typescript"}
                       and all(_text(value, 128, re.compile(r"[0-9][0-9A-Za-z.+_-]*"))
                               for value in parsers.values()))
        else:
            keys.update(("app_sha256", "wheels"))
            _hash(review["app_sha256"])
            _check(_int(review["wheels"], 1, py.MAX_WHEELS) == project["instances"])
    _check(keys == review.keys() and (review["status"] != "analyzed" or "input_sha256" in review))
    if "test_evidence" not in project:
        return None
    stats = project["test_evidence"]
    _flags(stats)
    shared = {**_LIMITS, "scope": test_scope, "catalog_sha256": review["catalog_sha256"],
              "report_sha256": _hash(stats["report_sha256"])}
    if npm:
        matched = stats["installation_matches_inputs"]
        _check(type(matched) is bool)
        shared["installation_matches_inputs"] = matched
    return shared


def _project(project, rows, bom):
    if "static_evidence" not in project:
        _check("test_evidence" not in project and
               all("reviewed_static_evidence" not in r and "test_evidence" not in r for r in rows))
        for _ in rows:
            yield None
        return
    npm = project["provider"] == "npm"
    shared = _review_stats(project, npm)
    by_ref = {item["bom-ref"]: item.get("purl") for item in bom["components"]}
    packages = set(project["packages"])
    identities = {}
    counts, tests, targets = Counter(), Counter(), Counter()
    for row in rows:
        reach = row["reachability"]
        _check(reach.keys() == {"status", "is_reachable", "paths", "reasons", "analyzer_version"}
               and _text(reach["analyzer_version"], 128)
               and reach["status"] == "unsupported" and reach["is_reachable"] is None
               and reach["paths"] == [] and reach["reasons"] == ["inventory_only"])
        state = _review(row, project, by_ref, packages, npm, identities)
        counts[state] += 1
        observations = None
        _check(("test_evidence" in row) == bool(shared))
        if shared:
            test = row["test_evidence"]
            _same({key: test[key] for key in shared}, shared)
            fields = shared.keys() | {"status", "reason"}
            observations = (_node_observation(row, fields, targets) if npm else _python_observation(row, fields))
            tests[test["status"]] += 1
        yield None if state == "unsupported" else _packet(row, npm, observations)
    _same(project["static_evidence"]["counts"], counts)
    if "typescript_profile" in project["static_evidence"]:
        stats = project["static_evidence"]
        modules = {key[2] for key in identities if key[0] == "module" and js.typescript_entry(key[2])}
        if stats["status"] == "analyzed":
            modules.update(stats["entries"])
        _check(len(modules) <= stats["typescript_modules"])
    if shared:
        incomplete = targets["unknown"] or tests["unsupported"] or tests["unknown"]
        status = "incomplete" if incomplete else "analyzed" if rows else "not_applicable"
        expected = {**shared, "status": status, "counts": tests}
        if npm and not {"status", "target_counts"}.intersection(project["test_evidence"]):
            # Early V8 reports predate the aggregate status and per-target
            # histogram. The per-row observations above are still required.
            del expected["status"]
        elif npm:
            expected["target_counts"] = targets
        _same(project["test_evidence"], expected)


def _typescript_review(summary, project, review):
    """Check consistency only. A saved report cannot re-approve a build artifact."""
    receipt = summary.get("evidence_provenance")
    if not review or "typescript_profile" not in review:
        _check(receipt is None or "typescript_profile" not in receipt)
        return
    _check(len(summary["projects"]) == 1 and not summary["skipped"] and summary["include_dev"]
           and project["manifest"] in NPM and (summary["node_version"] is None
           or js.typescript_version(summary["node_version"])))
    _check("evidence_provenance" not in summary or type(receipt) is dict)
    if "entrypoint_discovery" in project or receipt is not None:
        _same(project["entrypoint_discovery"], {"mode": "automatic", "count": 1})
        _check(len(review["entries"]) == 1)
    if receipt is None:
        return
    from scripts.review_files import MAX_FILES
    from scripts.review_provenance import _target
    _check(receipt.keys() == {"status", "manifest_sha256", "revision", "run_id", "ecosystem", "target",
                              "instances", "targets", "sources", "files", "coverage", "runtime_proven",
                              "typescript_profile"})
    _check(receipt["status"] == "verified" and receipt["ecosystem"] == "npm"
           and receipt["typescript_profile"] == review["typescript_profile"]
           and receipt["coverage"] is receipt["runtime_proven"] is False
           and _int(receipt["instances"], 1) == project["instances"])
    _hash(receipt["manifest_sha256"])
    _check(re.fullmatch(r"[a-f0-9]{40}", receipt["revision"]) and receipt["revision"] != "0" * 40
           and re.fullmatch(r"[1-9][0-9]{0,15}", receipt["run_id"]))
    _int(receipt["targets"], 1, js.MAX_TARGETS)
    # Sources include package.json and the lock. The artifact includes
    # the marker and catalog plus at most one tarball per lock instance.
    _int(receipt["sources"], max(3, review["typescript_modules"] + 2), MAX_FILES)
    _int(receipt["files"], 3, min(MAX_FILES, receipt["instances"] + 2))
    target = _target("npm", receipt["target"])
    _same(target, {key: summary[key] for key in target})


def _packets(root, limit, *, return_records=False, reader_factory=None):
    if reader_factory is None:
        reader_factory = partial(fleet_sources._Reader, budget=fleet_sources.Budget())
    reader = reader_factory(root)
    summary, summary_digest = reader(root / "summary.json")
    fleet_sources._preflight(summary, reader.budget)
    _check(not ({"inventory_reused", "unconfirmed", "delivery", "verification", "inventory_precedes_update"}
                & summary.keys()) and not summary["applied"])
    _, boms, *_ = watch._load(root, read=reader)
    rows, _ = reader(root / "findings.json")
    result, omitted, start, catalogs = [], Counter(), 0, {}
    for number, project in enumerate(summary["projects"], 1):
        review = project.get("static_evidence")
        _typescript_review(summary, project, review)
        identity = (review["catalog_sha256"], review["entries"]) if review is not None else None
        _check(catalogs.setdefault(project["provider"], identity) == identity)
        manifest = project["manifest"]
        directory = root / f"project-{number:04d}"
        local = reader_factory(directory)
        findings, _ = local(directory / "findings.json")
        reader.states.update(local.states)
        end = start + project["findings"]
        _check(all(r["manifest"] == manifest for r in findings))
        _same(findings, rows[start:end])
        start = end
        for index, packet in enumerate(_project(project, findings, boms[manifest]), 1):
            if packet is None:
                omitted["unreviewed_finding"] += 1
            elif len(result) >= limit:
                omitted["limit"] += 1
            else:
                result.append((number, index, packet))
    _check(start == len(rows))
    reader.confirm()
    if return_records:
        # Local projections can reuse these exact records after all validation.
        return summary, rows, summary_digest, boms
    return summary["exit_code"], result, omitted


def packets(root: Path, limit: int) -> tuple[int, list[tuple[int, int, dict]], Counter]:
    """Validate every project and finding, even beyond the request limit, before returning any facts."""
    try:
        _check(type(limit) is int and 1 <= limit <= 50 and ".." not in root.parts
               and not str(root).startswith(("//", "\\\\")))
        return _packets(root.absolute(), limit)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, StopIteration, RuntimeError,
            OverflowError):
        raise ValueError("invalid_reachability_evidence") from None


def _fix_inputs(argv):
    import argparse
    from scripts import evidence_bundle

    class Parser(argparse.ArgumentParser):
        def error(self, message):
            raise ValueError("invalid_fix_arguments")

    parser = Parser(prog="scripts.reach_explain", add_help=False, allow_abbrev=False)
    for option in ("--approved-fixes", "--advisories", "--reachability-dir", "--evidence-sha256"):
        parser.add_argument(option, required=True, action="append")
    args = parser.parse_args(argv)
    digest, = args.evidence_sha256
    _check(re.fullmatch(r"[a-f0-9]{64}", digest))
    paths = []
    for values, directory in ((args.approved_fixes, True), (args.advisories, False), (args.reachability_dir, True)):
        name, = values
        path = Path(name)
        _check(path.is_absolute() and path.name and not name.startswith(("//", "\\\\")))
        paths.append(evidence_bundle._checked(evidence_bundle._absolute(path), paths, directory=directory))
    return (*paths, digest)


def main(argv=None):
    """Emit only positions in a trusted, freshly verified, single-project report."""
    import sys
    from scripts.osv import approved_fix_targets

    args = sys.argv[1:] if argv is None else argv
    if len(args) == 1 and args[0] in ("-h", "--help"):
        print("usage: python -I -B -m scripts.reach_explain --approved-fixes REPORT --advisories SNAPSHOT "
              "--reachability-dir SEALED_DIRECTORY --evidence-sha256 DIGEST\n"
              "Use separate absolute local paths, a trusted fresh CI report and an independently approved "
              "manifest SHA-256. A digest does not authenticate the report.\n"
              "Output is empty or partial, with up to 32 one-based [finding, installation, target] positions. "
              "No runtime conclusion. Exit 4 on invalid input. Keep the original CI exit code.")
        return 0
    try:
        report, snapshot, directory, digest = _fix_inputs(args)
        positions = approved_fix_targets(report, snapshot=snapshot, directory=directory, manifest_sha256=digest)
        output = []
        for finding, instance, target in positions[:32]:
            output.append([_int(i, 1) for i in (finding, instance, target)])
        print(json.dumps({"status": "partial" if output else "empty", "positions": output}))
        return 0
    except Exception:
        # Never echo parser diagnostics, supplied paths or raw evidence into a job log.
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
