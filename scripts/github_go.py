"""Re-bind a root Go draft to the public receipts and the two tested graphs."""
import hashlib
from pathlib import Path

from scripts import go_contract, go_downloads, go_fix, go_releases, isolated_tests
from scripts.discovery import declaration_bytes


def _require(condition):
    if not condition:
        raise ValueError("unverified_go_update")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _project(root, proposals, report):
    _require(report.keys() <= {
        "format", "schema_version", "projects", "skipped", "errors", "applied", "scope", "excluded_directories",
        "target_os", "target_cpu", "node_version", "libc", "python_version", "include_dev", "autofix_profile",
        "advisories", "releases", "findings_sha256", "projects_scanned", "versions_checked", "findings",
        "coverage", "policy", "status", "exit_code", "risk", "verified_inputs", "go_checks", "verification",
    })
    _require(report["format"] == "depreach.ci" and report["scope"] == "declarative_inventory"
             and type(report["schema_version"]) is int and report["schema_version"] == 1
             and report["autofix_profile"] == "go" and report["include_dev"] is True
             and report["status"] == "observed" and report["coverage"] == "partial"
             and report["errors"] == report["skipped"] == report["applied"] == []
             and all(type(report[key]) is int for key in ("projects_scanned", "versions_checked", "findings", "exit_code"))
             and report["projects_scanned"] == len(report["projects"]) == 1
             and report["policy"]["triggered"] is report["policy"]["new_only"] is False
             and report["policy"]["require_complete"] is False)
    if "risk" in report:
        sources = report["risk"]["sources"]
        _require(not report["risk"]["triggered"] and sources and sources.keys() <= {"kev", "epss"}
                 and all(item["source"] == key and item["transport"] == "https" for key, item in sources.items()))
    project, = report["projects"]
    _require(project.keys() <= {"manifest", "artifacts", "status", "sbom_sha256", "open_risks_sha256", "provider",
                               "input_sha256", "manifest_sha256", "completeness", "inventory_reasons", "instances",
                               "versions_checked", "packages", "lookup_issues", "findings", "update"}
             and project["manifest"] == "go.mod" and project["provider"] == "gomod"
             and project["status"] == "scanned" and project["update"] == "proposed"
             and project["completeness"] == "partial" and project["lookup_issues"] == []
             and project.get("manifest_sha256") is None
             and all(type(project[key]) is int for key in ("instances", "versions_checked", "findings"))
             and project["findings"] == report["findings"] > 0)
    _require(type(proposals) in (tuple, list) and 1 <= len(proposals) <= 2)
    changes = {}
    for (path, old, new), filename in zip(proposals, ("go.mod", "go.sum")):
        _require(path.parts == (*root.parts, filename) and type(old) is bytes and type(new) is bytes and old != new)
        changes[filename] = old, new
    before, after = changes["go.mod"]
    _require(project["input_sha256"] == _sha(before))
    current = go_contract._parse(before, root=True).requires
    proposed = go_contract._parse(after, root=True).requires
    _require(current.keys() == proposed.keys())
    target, = [name for name in current if proposed[name][0] != current[name][0]]
    sums = go_fix._read(root / "go.sum", go_contract._MAX_SUM)
    requests = go_downloads.requests_for(before, sums, target, proposed[target][0])
    reasons = ["go_requirements_are_minimum_versions"]
    if any(indirect for _, indirect in current.values()):
        reasons.insert(0, "go_indirect_paths_unknown")
    _require(project["inventory_reasons"] == reasons
             and project["instances"] == project["versions_checked"] == report["versions_checked"] == len(current)
             and project["packages"] == sorted(f"pkg:golang/{name}@{v}" for name, (v, _) in current.items()))
    return changes, requests


def _source(root, report, options, requests):
    proxy, receipts, output = options["go_inputs"]
    excluded = set(options["exclude"])
    _require(output in excluded and all(isinstance(p, Path) and p.is_absolute() for p in excluded))
    if output.is_relative_to(root):
        _require(output.is_relative_to(root / ".depreach-ci"))
    excluded.remove(output)
    if report["advisories"]["mode"] == "snapshot":
        advisory, = excluded
        _require(not advisory.resolve(strict=True).is_relative_to(root.resolve(strict=True))
                 and _sha(declaration_bytes(advisory, 128 * 1024 * 1024)) == report["advisories"]["sha256"])
    else:
        _require(not excluded)
    releases = report["releases"]
    _require(releases.keys() <= {"golang", "pypi", "npm"}
             and all(releases[name] == {"source": name, "mode": "disabled"} for name in releases if name != "golang"))
    raw = go_releases._read(receipts, (root, output, proxy))
    _require(raw == go_downloads._receipts(raw, requests)
             and type(releases["golang"]["modules"]) is int and releases["golang"] == {
                 "mode": "public_proxy", "source": "go", "sha256": _sha(raw), "modules": len(requests)})


def changes(root, proposals, report, proof):
    """Return only exact go.mod and optional go.sum substitutions, or abstain."""
    try:
        _require(type(proof) is tuple and len(proof) == 2)
        tests, options = proof
        _require(options.keys() == {"go_inputs", "image", "timeout", "exclude"}
                 and options["image"] == isolated_tests.GO_IMAGE
                 and type(options["timeout"]) is int and 1 <= options["timeout"] <= 3600
                 and type(options["go_inputs"]) is tuple and len(options["go_inputs"]) == 3
                 and all(isinstance(path, Path) and path.is_absolute() for path in options["go_inputs"])
                 and type(tests["schema_version"]) is int and type(tests["timeout_seconds"]) is int
                 and all(tests[side].keys() == {"status", "snapshot_sha256", "command", "exit_code",
                                                "tests", "suite_sha256"} for side in ("before", "after"))
                 and tests.keys() == {"schema_version", "image", "status", "reasons", "before", "after",
                                      "go_profile", "timeout_seconds", "excluded_entries", "checker_sha256",
                                      "go_preparation", "verified_inputs"})
        expected, requests = _project(root, proposals, report)
        _source(root, report, options, requests)
        # confirm reopens go.mod/go.sum and all proxy contents, reconstructs the
        # transition, then replays snapshot and test suite checks on both sides.
        verified = isolated_tests.confirm(root, proposals, tests, **options)
        _require(verified and verified == report["verified_inputs"])
        outcome = tests["after"]
        _require(isolated_tests._valid_suite(report["go_checks"]) and report["go_checks"] == {
            "profile": "go test", "toolchain": isolated_tests.GO_VERSION, "checker_sha256": tests["checker_sha256"],
            "tests": outcome["tests"], "suite_sha256": outcome["suite_sha256"],
            "input_sha256": {s: tests["go_preparation"][s]["manifest_sha256"] for s in ("before", "after")},
        })
        return expected
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, RuntimeError, OverflowError):
        return None
