"""Project validated saved evidence onto local, anonymous ranking candidates."""
from collections import Counter, defaultdict
from dataclasses import asdict
from functools import partial
import hashlib
from itertools import product
import json
from pathlib import Path

from packageurl import PackageURL

from scripts import fleet_sources, node_reviewed, python_reviewed, reach_explain, shadow_build
from scripts.reach_explain import _check
from scripts.review_catalog import _ID, _text


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _catalog(summary, path):
    """Keep 1-based positions in the original document, including unrelated targets."""
    project, = summary["projects"]
    _check("/" not in project["manifest"] and not summary["skipped"] and "static_evidence" in project)
    npm = project["provider"] == "npm"
    catalog = node_reviewed.load_reviewed(path) if npm else python_reviewed.load_catalog(path)
    _check(catalog.sha256 == project["static_evidence"]["catalog_sha256"])
    index = defaultdict(dict)
    for number, item in enumerate(catalog.targets, 1):
        if npm:
            target = asdict(item)
        else:
            target = dict(item, wheel_sha256=catalog.wheels[item["purl"]][1])
            del target["reference"]
        index[target["purl"], target["advisory"]][number] = target
    return index


def _targets(row, catalog, npm):
    ids = {row["cve"], *row.get("aliases", [])}
    _check(len(row.get("aliases", [])) <= 128 and all(_text(v, 192, _ID) for v in ids))
    if not npm:
        pkg = PackageURL.from_string(row["purl"])
        _check(row["component_refs"] == [f"python:{pkg.name}@{pkg.version}"])
    if catalog is None:
        return {}
    targets = {i: t for name in ids for i, t in catalog.get((row["purl"], name), {}).items()}
    _check(targets)
    if row["reviewed_static_evidence"]["witnesses"]:
        _check(len({t["advisory"] for t in targets.values()}) == 1)
    test = row.get("test_evidence", {})
    if not npm and test.get("status") in ("body_line_reported", "not_observed"):
        # A coverage.py observation can exist independently of a static path.
        target, = targets.values()
        module = target["relative_file"][:-3].removesuffix("/__init__").replace("/", ".")
        _check(target["qualified_name"].rpartition(".")[0] == module
               and test["definition_line"] == target["line"]
               and all(test[k] == target[k] for k in ("qualified_name", "module_source_sha256", "wheel_sha256")))
    return dict(sorted(targets.items()))


def _witness_target(path, npm):
    end = path["steps"][-1]["target"]
    target = {key: end[key] for key in ("purl", "relative_file", "module_source_sha256")}
    target["advisory"] = path["advisory"]
    if npm:
        target.update({k: end[k] for k in ("qualified_name", "start_byte", "source_sha256")})
    else:
        target.update(qualified_name=end["symbol"], line=path["definition_line"], wheel_sha256=path["wheel_sha256"])
    return target


def _observation(test, path, npm):
    if test is None:
        return "absent", None
    if not npm:
        state = {"body_line_reported": "observed", "not_observed": "not_observed"}
        return state.get(test["status"], "unknown"), test
    # Never use the finding-level V8 status. A sibling installation may be the
    # only one with a positive count, even for byte-identical functions.
    if path:
        target = path["steps"][-1]["target"]
        fields = ("relative_file", "qualified_name", "module_source_sha256", "source_sha256", "start_byte", "end_byte")
        for item in test["instances"]:
            if item["component_ref"] == path["component_ref"] and all(item.get(k) == target[k] for k in fields):
                state = {"function_count_reported": "observed", "not_observed": "not_observed"}
                return state.get(item["status"], "unknown"), item
    return "unknown", None


def _combinations(paths, entries, refs, targets, npm, slots):
    seen = set()
    # Validate every witness against the supplied catalog, even beyond the
    # presentation limit. The saved-run reader already checks path uniqueness.
    for witness, path in enumerate(paths, 1):
        target = _witness_target(path, npm)
        position = None
        if targets:
            position, = (i for i, item in targets.items() if item == target)
            key = path["entry"], path["component_ref"], position
            _check(key not in seen)
            seen.add(key)
        if slots:
            yield path["entry"], path["component_ref"], position, target, witness, path
            slots -= 1
    if slots and targets:
        for entry, ref, position in product(entries, refs, targets):
            if (entry, ref, position) not in seen:
                yield entry, ref, position, targets[position], None, None
                slots -= 1
                if not slots:
                    break


def _collect(summary, rows, summary_digest, limit, catalog):
    candidates, omitted = [], Counter()
    records = iter(rows)
    for number, project in enumerate(summary["projects"], 1):
        npm = project["provider"] == "npm"
        stats = project.get("static_evidence")
        for index in range(1, project["findings"] + 1):
            row = next(records)
            review = row.get("reviewed_static_evidence")
            if not review or review["status"] == "unsupported":
                omitted["unreviewed_finding"] += 1
                continue
            targets = _targets(row, catalog, npm)
            paths = review["witnesses"]
            if not paths and not targets:
                omitted["unconfirmed_target"] += 1
                continue
            entries = {name: i for i, name in enumerate(stats["entries"], 1)}
            refs = {ref: i for i, ref in enumerate(row["component_refs"], 1)}
            test = row.get("test_evidence")
            slots = limit - len(candidates)
            total = len(entries) * len(refs) * len(targets) if targets else len(paths)
            if total > slots:
                omitted["limit"] += total - slots
            pairs = _combinations(paths, entries, refs, targets, npm, slots)
            for entry, ref, target_index, target, witness_index, path in pairs:
                status, observation = _observation(test, path, npm)
                features = {
                    "language": "typescript" if "typescript_profile" in stats else "javascript" if npm else "python",
                    "path_status": "witnessed" if path else "unconfirmed",
                    "test_status": status, "depth": min(64, len(path["steps"])) if path else 0,
                    "duplicates": len(refs) > 1,
                    "gaps": bool(not path or review["reasons"] or stats["reasons"] or status == "unknown"
                                 or project["completeness"] != "complete" or project["lookup_issues"]),
                }
                binding = [summary_digest, project["manifest"], project["input_sha256"], stats.get("input_sha256"),
                           stats["catalog_sha256"], row["purl"], row["cve"], sorted(row.get("aliases", [])),
                           entry, ref, target, path, test and test["report_sha256"], observation]
                candidates.append({"project_index": number, "finding_index": index, "entry_index": entries[entry],
                                   "instance_index": refs[ref], "target_index": target_index,
                                   "witness_index": witness_index, "binding_sha256": _digest(binding),
                                   "features": features})

    return summary["exit_code"], candidates, dict(omitted)


def _build_candidates(summary, rows, summary_digest, limit, language):
    """Only recorded, version-bound witnesses are eligible for build adapters."""
    project, = summary["projects"]
    stats = project[language + "_calls"]
    candidates, omitted = [], Counter()
    for index, row in enumerate(rows, 1):
        data = row[language + "_call_evidence"]
        if not data["witnesses"]:
            reason = "unreviewed_finding" if data["status"] == "unsupported" else "unconfirmed_target"
            omitted[reason] += 1
            continue
        refs = row["component_refs"]
        for number, witness in enumerate(data["witnesses"], 1):
            if len(candidates) >= limit:
                omitted["limit"] += 1
                continue
            ref = witness["component_ref"]
            binding = [summary_digest, language, stats["review_sha256"], row["fingerprint"], ref, witness]
            flags = {"language": language, "path_status": "witnessed", "test_status": "absent",
                     "depth": min(64, len(witness["steps"])), "duplicates": len(refs) > 1,
                     "gaps": bool(data["reasons"] or project["completeness"] != "complete"
                                  or project["lookup_issues"])}
            candidates.append({"project_index": 1, "finding_index": index, "entry_index": 1,
                               "instance_index": refs.index(ref) + 1, "target_index": None,
                               "witness_index": number, "binding_sha256": _digest(binding), "features": flags})
    return summary["exit_code"], candidates, dict(omitted)


def _project(records, limit, catalog=None):
    summary, rows, summary_digest, boms = records
    language = shadow_build.validate(summary, rows, boms)
    if language:
        _check(catalog is None)
        return _build_candidates(summary, rows, summary_digest, limit, language)
    shadow_build.validate_policy(summary, rows)
    targets = _catalog(summary, catalog.absolute()) if catalog is not None else None
    return _collect(summary, rows, summary_digest, limit, targets)


_INVALID = (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, StopIteration, RuntimeError,
            OverflowError)


def collect(root: Path, limit: int, *, catalog: Path | None = None) -> tuple[int, list[dict], dict[str, int]]:
    """Read one trusted saved run. Never reopen checkout files or run a target."""
    try:
        _check(type(limit) is int and 1 <= limit <= 32)
        for path in (root, catalog):
            if path is not None:
                _check(".." not in path.parts and not str(path).startswith(("//", "\\\\")))
        return _project(reach_explain._packets(root.absolute(), limit, return_records=True), limit, catalog)
    except _INVALID:
        raise ValueError("invalid_reachability_evidence") from None


class _BatchReader(fleet_sources._Reader):
    """Bind the exact root and per-project records, without holding their contents across runs."""

    def __init__(self, folder, *, batch, digests):
        super().__init__(folder, batch.budget)
        self.batch = batch
        self.digests = digests

    def __call__(self, path):
        data, digest = super().__call__(path)
        state = self.states[path]
        _check(self.batch.states.setdefault(path, state) == state)
        _check(self.digests.setdefault(path, digest) == digest)
        return data, digest


def collect_batch(roots, limit):
    """Validate all runs under one budget. Keep a separate bounded pool per run."""
    return validated_batch(roots, limit, minimum=2, projector=_project)


def validated_batch(roots, limit, *, minimum, projector):
    """Project complete, checked records and bind every artifact even when the queue is full."""
    try:
        _check(isinstance(roots, (list, tuple)) and minimum <= len(roots) <= 16
               and type(limit) is int and 1 <= limit <= 32)
        _check(all(isinstance(root, Path) and ".." not in root.parts and not str(root).startswith(("//", "\\\\"))
                   for root in roots))
        batch = fleet_sources._Reader(roots[0], fleet_sources.Budget())
        pools, evidence, seen = [], [], set()
        for root in roots:
            root = root.absolute()
            digests = {}
            factory = partial(_BatchReader, batch=batch, digests=digests)
            records = reach_explain._packets(root, limit, return_records=True, reader_factory=factory)
            summary = records[0]
            identity = _digest(summary)
            _check(identity not in seen)
            seen.add(identity)
            pools.append(projector(records, limit))
            batch.budget.projects += len(summary["projects"])
            batch.budget.occurrences += summary["findings"]
            evidence.append({path.relative_to(root).as_posix(): value for path, value in digests.items()})
            del records, summary
        batch.confirm()
        return pools, _digest(evidence)
    except _INVALID:
        raise ValueError("invalid_reachability_evidence") from None
