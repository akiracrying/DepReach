"""Bounded candidate call paths from explicit first-party JS modules.

The graph contains calls between modeled functions. Imports, callback arguments
and generator creation do not enter a function body. A witness is syntactic
evidence only, and the absence of one carries no negative verdict.
"""
from collections import Counter, defaultdict, deque
import json

from scripts.node_symbols import NodeSymbols, record_text_within_limit


MAX_ENTRIES = 32
MAX_ENTRY_BYTES = 512
MAX_DEPTH = 24
MAX_PATHS = 100
MAX_PATH_BYTES = 512 * 1024
MAX_INDEXED_CALLS = 100_000
MAX_EXAMINED_CALLS = 10_000


def validate_entry_files(entries) -> list[str]:
    """Canonical capture keys only. Never resolve a supplied filesystem path."""
    if isinstance(entries, (str, bytes)):
        raise ValueError("Expected a sequence of relative entry files")
    names = set()
    for index, name in enumerate(entries):
        if index >= MAX_ENTRIES:
            raise ValueError(f"At most {MAX_ENTRIES} entry files are supported")
        if not isinstance(name, str) or len(name) > MAX_ENTRY_BYTES or len(name.encode()) > MAX_ENTRY_BYTES:
            raise ValueError(f"Entry files must be strings of at most {MAX_ENTRY_BYTES} UTF-8 bytes")
        name = name.removeprefix("./")
        if ("\\" in name or ":" in name or any(ord(c) < 32 or ord(c) == 127 for c in name)
                or any(part.lower() in {"", ".", "..", "node_modules"} for part in name.split("/"))):
            raise ValueError("Expected a project-relative entry file using '/' outside node_modules")
        names.add(name)
    return sorted(names)


def _unsupported(module):
    if not module:
        return "entry_file_outside_symbol_scope"
    if module["binding_profile"] not in {"commonjs", "esm"}:
        return module.get("binding_profile_reason") or "unsupported_module_profile"
    if not module["ir"]["complete"]:
        return "symbol_ir_incomplete_or_limit"
    if module["ir"]["dynamic_reasons"]:
        return module["ir"]["dynamic_reasons"][0]
    return None


def _step(record):
    # Keep identities and positions to join back to calls.jsonl, never call
    # arguments, source excerpts or parameter names from the target.
    return {
        "caller": {
            "instance": record["importer_instance"],
            "relative_file": record["importer_file"],
            "symbol": record["owner"],
            "module_source_sha256": record["source_sha256"],
        },
        "line": record["line"], "column": record["column"],
        "start_byte": record["start_byte"], "end_byte": record["end_byte"],
        "invocation_semantics": record["invocation_semantics"],
        "target": {field: record["target"][field] for field in (
            "instance", "relative_file", "purl", "symbol", "qualified_name",
            "line", "start_byte", "end_byte", "source_sha256", "module_source_sha256",
        )},
    }


def entrypoint_report(engine: NodeSymbols, entry_files, *, complete=True) -> dict:
    """Return one shortest modeled witness per entry and contextual function.

    ``complete`` refers to upstream capture/import coverage only. Unsupported
    entry profiles and unresolved reachable calls are recorded independently.
    """
    requested = validate_entry_files(entry_files)
    resolved, paths = [], []
    reasons, limits = set(), set()
    counts = Counter(visited=0, indexed_calls=0, examined_calls=0, unresolved_calls=0,
                     builtin_calls=0, generator_creations=0, repeated_targets=0)
    if not requested:
        reasons.add("no_entry_files")
    if not complete:
        reasons.add("upstream_module_audit_incomplete")

    queue, seen, by_owner = deque(), set(), {}
    for entry in requested:
        key = ("", entry)
        reason = _unsupported(engine.modules.get(key))
        if reason:
            reasons.add(reason)
            continue
        resolved.append(entry)
        queue.append((entry, key, "<module>", []))

    output_bytes = 0
    while queue:
        entry, key, owner, steps = queue.popleft()
        counts["visited"] += 1
        # A file is indexed once, even when several roots and function bodies
        # share it. No top-level calls in imported modules are seeded here.
        if key not in by_owner:
            calls = engine.modules[key]["ir"]["calls"]
            if counts["indexed_calls"] + len(calls) > MAX_INDEXED_CALLS:
                limits.add("entrypoint_call_index_limit")
                break
            counts["indexed_calls"] += len(calls)
            by_owner[key] = defaultdict(list)
            for call in calls:
                by_owner[key][call["owner"]].append(call)

        for call in by_owner[key].get(owner, ()):
            if counts["examined_calls"] >= MAX_EXAMINED_CALLS:
                limits.add("entrypoint_call_count_limit")
                queue.clear()
                break
            counts["examined_calls"] += 1
            if call.get("deferred_class_field"):
                reasons.add("instance_field_initialization_not_modeled")
                counts["unresolved_calls"] += 1
                continue
            record = engine.resolve_call(key, call)
            if record["status"] == "builtin":
                counts["builtin_calls"] += 1
                continue
            if record["status"] != "modeled_function_target":
                reasons.add(record.get("reason") or "unresolved_call")
                counts["unresolved_calls"] += 1
                continue
            if record["invocation_semantics"] == "generator_creation":
                counts["generator_creations"] += 1
                reasons.add("generator_resumption_not_modeled")
                continue
            if record["invocation_semantics"] not in {"direct_call", "constructor_call"}:
                reasons.add("invocation_semantics_not_modeled")
                counts["unresolved_calls"] += 1
                continue
            target = record["target"]
            target_key = target["instance"], target["relative_file"]
            reason = _unsupported(engine.modules.get(target_key))
            if reason:
                reasons.add(reason)
                counts["unresolved_calls"] += 1
                continue
            identity = entry, target_key, target["symbol"]
            if identity in seen:
                counts["repeated_targets"] += 1
                continue
            if len(steps) >= MAX_DEPTH:
                limits.add("entrypoint_depth_limit")
                continue
            if len(paths) >= MAX_PATHS:
                limits.add("entrypoint_path_count_limit")
                queue.clear()
                break
            step = _step(record)
            if not record_text_within_limit(step):
                limits.add("entrypoint_step_text_limit")
                continue
            path = {"entry": entry, "steps": [*steps, step]}
            # Include indentation and ASCII escapes in the evidence budget.
            size = len(json.dumps([path], indent=4))
            if output_bytes + size > MAX_PATH_BYTES:
                limits.add("entrypoint_path_byte_limit")
                queue.clear()
                break
            output_bytes += size
            paths.append(path)
            seen.add(identity)
            queue.append((*identity, path["steps"]))

    return {
        "schema_version": 1, "scope": "static_call_path_candidates",
        "status": "unsupported", "is_reachable": None, "entrypoint_reachable": None,
        "vulnerability_reachable": None, "target_is_runtime_proven": False,
        "requested": requested, "resolved": resolved, "paths": paths,
        "counts": {**counts, "paths": len(paths)},
        "reasons": sorted(reasons | limits), "truncated": bool(limits),
        "boundaries": [
            "module_initialization_and_loadability", "control_flow_and_runtime_execution",
            "receiver_callback_and_return_flow", "custom_loaders_and_compilers",
            "vulnerability_target_mapping",
        ],
    }
