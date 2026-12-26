"""Validate recorded build witnesses before projecting anonymous ranking features.

The saved CI directory must come from a trusted run. These checks detect
inconsistent evidence without reading source files or re-running a build.
"""
from collections import Counter
from types import SimpleNamespace

from packageurl import PackageURL

from scripts.discovery import DependencyPaths
from scripts.osv import package_key
from scripts.reach_explain import _check, _hash, _int, _reasons, _same
from scripts.review_catalog import _ID, _text


# Adapter, provider, root input, package type and supported evidence schema.
_PROFILES = {
    "go": ("go-list", "go-deps.json", "golang", "go_main_static_v1"),
    "jvm": ("maven-tree", "maven-deps.json", "maven", "jvm_main_static_v1"),
    "dotnet": ("nuget-assets", "project.assets.json", "nuget", "dotnet_entry_static_v1"),
    "rust": ("cargo", "Cargo.lock", "cargo", "rust_entry_static_v1"),
    "php": ("composer", "composer.lock", "composer", "php_psr4_static_v1"),
    "ruby": ("bundler", "Gemfile.lock", "gem", "ruby_singleton_static_v1"),
}
_FIELDS = {"status", "is_reachable", "calls_evaluated", "runtime_proven", "reasons", "witnesses"}
_WITNESS = {"advisory", "component_ref", "steps"}
_VALUE = {"reachable": True, "no_path_found": False, "unknown": None, "unsupported": None}
_INVENTORY_GAPS = {
    "go": set(), "dotnet": set(), "jvm": {"maven_tree_coverage_not_verified"},
    "rust": {"cargo_features_and_target_unknown"}, "php": {"composer_platform_not_verified"},
    "ruby": {"version_ranges_not_validated", "bundler_platform_selection_unknown"},
}


def _policy(language, summary, project, rows):
    """Recompute the original single-build gate from saved facts on a fresh dictionary."""
    from scripts import ci, risk

    gaps = set(_INVENTORY_GAPS[language])
    if language == "php" and "composer_platform_requirement_unmodeled" in project["inventory_reasons"]:
        gaps.add("composer_platform_requirement_unmodeled")
    _check(project["inventory_reasons"] == sorted(gaps)
           and project["completeness"] == ("partial" if gaps else "complete"))
    policy = summary["policy"]
    _check(policy["fail_on"] in ("never", "any", "high", "critical")
           and type(policy["require_complete"]) is bool and policy["new_only"] is False
           and not {"comparison", "supply_chain", "migration", "mitigation_control"}.intersection(summary))
    args = SimpleNamespace(fail_on=policy["fail_on"], require_complete=policy["require_complete"],
                           new_only=False, signals=None, fail_on_kev=False)
    if "risk" in summary:
        signals = summary["risk"]
        sources = signals["sources"]
        _check(type(signals["fail_on_kev"]) is bool and (not signals["fail_on_kev"] or "kev" in sources))
        args.signals = risk.Signals(sources, None, {} if "epss" in sources else None, signals["max_age_days"])
        args.fail_on_kev = signals["fail_on_kev"]
    expected = {"projects": [project], "skipped": [], "errors": []}
    ci._summarize(expected, rows, args)
    for key in expected.keys() - {"projects"}:
        _same(summary[key], expected[key])


def _row(language, stats, row, paths, package_type):
    pkg = PackageURL.from_string(row["purl"])
    _check(pkg.type == package_type and row["package"] == package_key(pkg)[1]
           and pkg.version and pkg.version == row["installed_version"]
           and not pkg.subpath and not pkg.qualifiers)
    _check({k for k in row if k.endswith("_build_evidence")} == ({"cargo_build_evidence"} if language == "rust" else set())
           and ("go_package_evidence" not in row or language == "go"))
    refs = row["component_refs"]
    _check(refs and refs == sorted(set(refs)))
    _same(row["dependency_paths"], paths.for_finding(row))
    reach = row["reachability"]
    _check(_text(reach["analyzer_version"], 128))
    _same(reach, {"status": "unsupported", "is_reachable": None, "paths": [], "reasons": ["inventory_only"],
                  "analyzer_version": reach["analyzer_version"]})
    data = row[language + "_call_evidence"]
    status, reasons, witnesses = data["status"], data["reasons"], data["witnesses"]
    extra = {"target"} if language in ("rust", "dotnet") else set()
    _check(data.keys() == _FIELDS | extra and (not extra or data["target"] == stats["target"])
           and data["runtime_proven"] is False and data["calls_evaluated"] is (status != "unsupported")
           and data["is_reachable"] is _VALUE[status] and type(witnesses) is list and len(witnesses) <= 8
           and bool(witnesses) == (status == "reachable"))
    _reasons(reasons)
    if status == "unsupported":
        _check(reasons == [f"no_reviewed_{language}_target"])
        return status
    expected = set(stats["reasons"])
    if "call_witness_limit" in reasons:
        _check(len(witnesses) == 8)
        expected.add("call_witness_limit")
    _check(reasons == sorted(expected) and (witnesses or bool(reasons) == (status == "unknown")))
    aliases = row.get("aliases", [])
    _check(type(aliases) is list and len(aliases) <= 128)
    ids = {row["cve"], *aliases}
    _check(all(_text(value, 512) for value in ids))
    keys = _WITNESS | {"php": {"reference"}, "dotnet": {"target"}}.get(language, set())
    connected = {p["component_ref"] for p in row["dependency_paths"] if p["status"] == "resolved"}
    for path in witnesses:
        _check(path.keys() == keys and path["component_ref"] in connected
               and _text(path["advisory"], 192, _ID) and path["advisory"] in ids
               and path["advisory"] == witnesses[0]["advisory"] and type(path["steps"]) is list
               and 2 <= len(path["steps"]) <= min(65, stats["visited"]))
    return status


def validate(summary, rows, boms):
    """Return one adapter name or None for a run without build call evidence."""
    fields = {k for project in summary["projects"] for k in project if k.endswith("_calls")}
    evidence = {k for row in rows for k in row if k.endswith("_call_evidence")}
    if not fields and not evidence:
        return None
    _check(len(fields) == len(summary["projects"]) == 1 and not summary["skipped"])
    language = fields.pop().removesuffix("_calls")
    provider, manifest, package_type, scope = _PROFILES[language]
    project, = summary["projects"]
    _check(project["manifest"] == manifest and project["provider"] == provider
           and not {"static_evidence", "test_evidence"}.intersection(project)
           and {k for k in project if k.endswith("_build")} == ({"cargo_build"} if language == "rust" else set())
           and ("composer_graph" in project) == (language == "php")
           and evidence == ({language + "_call_evidence"} if rows else set()))
    _policy(language, summary, project, rows)
    stats = project[language + "_calls"]
    _hash(project["input_sha256"])
    _hash(stats["review_sha256"])
    _int(stats["visited"], 1, 20000)
    maximum = 4096 if language in ("rust", "php", "ruby") else 256
    _int(stats["unmatched_reviews"], 0, maximum)
    _reasons(stats["reasons"])
    _check(stats["scope"] == scope and stats["runtime_proven"] is False
           and stats["reasons"] == sorted(set(stats["reasons"])))
    paths = DependencyPaths(boms[manifest], provider=provider)
    counts = Counter(_row(language, stats, row, paths, package_type) for row in rows)
    reviewed = [r[language + "_call_evidence"] for r in rows if r[language + "_call_evidence"]["calls_evaluated"]]
    minimum = stats["unmatched_reviews"] + sum(max(1, len(data["witnesses"])) for data in reviewed)
    _check(1 <= minimum <= maximum)
    _same(stats["counts"], counts)
    incomplete = stats["reasons"] or any(row[language + "_call_evidence"]["reasons"] for row in rows)
    _check(stats["status"] == ("incomplete" if incomplete else "analyzed"))
    if language in ("jvm", "dotnet"):
        from scripts import shadow_bytecode
        shadow_bytecode.validate(language, stats, rows)
    else:
        from scripts import shadow_source
        shadow_source.validate(language, stats, rows, project=project, bom=boms[manifest])
    return language
