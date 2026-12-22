"""Synthetic uv snapshots through the CI CLI. Never run uv or a target project."""
import hashlib
import os
from types import SimpleNamespace

import pytest

from scripts import ci
from tests.test_ci import read, write


_PARENT = "pkg:pypi/outer@1.0"
_OLD = "pkg:pypi/leaf@1.2.0"
_NEW = "pkg:pypi/leaf@1.2.1"
_IMAGE = "sha256:" + "d" * 64
_PROJECT = b"""[project]
name = "demo-app"
version = "0.1.0"
requires-python = ">=3.11,<3.12"
dependencies = ["outer>=1"]
"""


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _artifact(name, version, kind):
    suffix = ".tar.gz" if kind == "sdist" else "-py3-none-any.whl"
    filename = f"{name}-{version}{suffix}"
    data = f"synthetic {filename}".encode()
    digest = hashlib.blake2b(data, digest_size=32).hexdigest()
    url = f"https://files.pythonhosted.org/packages/{digest[:2]}/{digest[2:4]}/{digest[4:]}/{filename}"
    return {"filename": filename, "packagetype": kind, "url": url, "size": len(data),
            "digests": {"sha256": _sha(data), "blake2b_256": digest}, "yanked": False,
            "requires_python": ">=3.9", "upload_time_iso_8601": "2025-01-02T03:04:05.123456Z"}


def _release(name, version):
    return {"info": {"name": name, "version": version, "yanked": False, "requires_python": ">=3.9",
                     "requires_dist": ["leaf>=1"] if name == "outer" else []},
            "urls": [_artifact(name, version, kind) for kind in ("sdist", "bdist_wheel")]}


def _records():
    return [_release("outer", "1.0"), _release("leaf", "1.2.0"), _release("leaf", "1.2.1")]


def _package(name, version):
    def artifact(row):
        return (f'{{ url = "{row["url"]}", hash = "sha256:{row["digests"]["sha256"]}", '
                f'size = {row["size"]}, upload-time = "2025-01-02T03:04:05.123Z" }}')

    sdist, wheel = [artifact(row) for row in _release(name, version)["urls"]]
    dependencies = 'dependencies = [{ name = "leaf" }]\n' if name == "outer" else ""
    return f'''
[[package]]
name = "{name}"
version = "{version}"
source = {{ registry = "https://pypi.org/simple" }}
{dependencies}sdist = {sdist}
wheels = [
    {wheel},
]
'''


def _lock(leaf="1.2.0", outer="1.0"):
    header = """version = 1
revision = 5
requires-python = "==3.11.*"

[[package]]
name = "demo-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "outer" }]

[package.metadata]
requires-dist = [{ name = "outer", specifier = ">=1" }]
"""
    return (header + _package("leaf", leaf) + _package("outer", outer)).encode()


def _advisory(name="leaf", key="TEST-LEAF", introduced="1.2.0", fixed="1.2.1"):
    return {"id": key, "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "PyPI", "name": name},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": introduced}, {"fixed": fixed}]}]}]}


def _binary(repo):
    return repo.parent / ("uv.exe" if os.name == "nt" else "uv")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, package manager or external process allowed")

    # Avoid the Windows host probe that can shell out while reading marker defaults.
    monkeypatch.setattr("scripts.inventory.default_environment",
                        lambda: {"python_version": "3.11", "python_full_version": "3.11.9"})
    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    root = tmp_path / "source"
    root.mkdir()
    (root / "uv.lock").write_bytes(_lock())
    (root / "pyproject.toml").write_bytes(_PROJECT)
    (root / "app.py").write_bytes(b"raise AssertionError('private-project-content')\n")
    (tmp_path / "uv-cache").mkdir()
    _binary(root).write_bytes(b"inert-test-uv")
    if os.name != "nt":
        _binary(root).chmod(0o755)
    write(tmp_path / "osv.json", [_advisory()])
    write(tmp_path / "pypi.json", _records())
    return root


@pytest.fixture
def resolver(repo, monkeypatch):
    from scripts import uv_resolver

    state = SimpleNamespace(calls=[], result=_lock("1.2.1"), failure=None)

    def resolve(raw, manifest, name, version, *, binary, cache):
        state.calls.append((raw, manifest, name, version, binary, cache))
        if state.failure:
            raise uv_resolver.ResolverError(state.failure)
        return state.result

    monkeypatch.setattr(uv_resolver, "resolve", resolve)
    return state


def _args(root, *, uv=True, metadata=True):
    args = [str(root), "--python-version", "3.11.9", "--advisories", str(root.parent / "osv.json")]
    if metadata:
        args += ["--releases", str(root.parent / "pypi.json")]
    if uv:
        args += ["--uv-binary", str(_binary(root)), "--uv-cache", str(root.parent / "uv-cache")]
    return args


def _scan(root, *opts, uv=True, metadata=True, name="report"):
    out = root.parent / name
    original = {p.name: p.read_bytes() for p in root.iterdir()}
    code = ci.main([*_args(root, uv=uv, metadata=metadata), "--offline", *opts, "-o", str(out)])
    assert original == {p.name: p.read_bytes() for p in root.iterdir()}
    summary = read(out / "summary.json")
    assert summary["exit_code"] == code and not summary["errors"] and not summary["applied"], summary["errors"]
    assert summary["projects_scanned"] == 1 and summary["versions_checked"] == 2
    project, = summary["projects"]
    assert project["provider"] == project["manifest"] == "uv.lock"
    assert project["completeness"] == "complete" and not project["inventory_reasons"]
    assert project["manifest_sha256"] == _sha(original["pyproject.toml"])
    assert project["input_sha256"] == _sha(original["uv.lock"])
    for path in out.rglob("*"):
        if path.is_file():
            assert b"private-project-content" not in path.read_bytes()
    return out, summary


def _assert_edges(path, leaf):
    bom = read(path)
    packages = {row["bom-ref"]: row["purl"] for row in bom["components"]}
    assert len(packages) == 2 and set(packages.values()) == {_PARENT, leaf}
    root = bom["metadata"]["component"]["bom-ref"]
    packages[root] = "root"
    assert {(packages[d["ref"]], packages[child]) for d in bom["dependencies"] for child in d["dependsOn"]} == {
        ("root", _PARENT), (_PARENT, leaf),
    }


def _assert_old_finding(out):
    finding, = read(out / "findings.json")
    assert finding["purl"] == _OLD and finding["cve"] == "TEST-LEAF"
    assert finding["reachability"]["status"] == "unsupported" and finding["reachability"]["is_reachable"] is None
    path, = finding["dependency_paths"]
    assert path["status"] == "resolved" and [s["purl"] for s in path["steps"]] == [_PARENT, _OLD]
    action, = read(out / "project-0001/plan.json")["actions"]
    instance, = action["instances"]
    assert action["purl"] == _OLD and action["candidate_version"] == "1.2.1"
    assert instance["relationship"] == "transitive" and instance["root_dependency"] == _PARENT
    assert instance["component_ref"] == path["component_ref"] and instance["declaration_group"] == "project.dependencies"


@pytest.mark.parametrize("threshold,code", [("never", 0), ("high", 1)])
def test_uv_preview_rescans_one_transitive_update_and_keeps_original_policy(repo, resolver, threshold, code):
    out, summary = _scan(repo, "--fail-on", threshold)
    assert summary["exit_code"] == code and summary["projects"][0]["update"] == "proposed"
    assert summary["releases"]["pypi"]["mode"] == "snapshot"
    assert resolver.calls == [(_lock(), _PROJECT, "leaf", "1.2.1", _binary(repo), repo.parent / "uv-cache")]
    _assert_old_finding(out)
    artifacts = out / "project-0001"
    proposal = read(artifacts / "proposal.json")
    assert proposal["status"] == "proposed" and proposal["apply_eligible"] is False
    assert proposal["verification"] == "metadata_only" and proposal["project_tests"] == "not_run"
    assert proposal["manifest_sha256"] == _sha(_PROJECT)
    assert proposal["before_sha256"] == _sha(_lock()) and proposal["after_sha256"] == _sha(resolver.result)
    action, = proposal["actions"]
    assert action["purl"] == _OLD and action["target_purl"] == _NEW
    check = proposal["rescan"]
    assert check["status"] == "passed" and not check["remaining"]
    assert check["versions_checked"] == check["instances"] == 2
    assert check["removed"] == [{"advisory": "TEST-LEAF", "purl": _OLD}]
    assert check["input_sha256"] == proposal["after_sha256"] and check["completeness"] == "complete"
    _assert_edges(artifacts / "sbom.json", _OLD)
    _assert_edges(artifacts / "proposed-sbom.json", _NEW)


@pytest.mark.parametrize("base_leaf,new", [("1.2.0", False), ("1.2.1", True)])
def test_base_is_comparison_only_and_never_resolved_or_changed(repo, resolver, base_leaf, new):
    base = repo.parent / "base"
    base.mkdir()
    (base / "pyproject.toml").write_bytes(_PROJECT)
    (base / "uv.lock").write_bytes(_lock(base_leaf))
    out, summary = _scan(repo, "--base-root", str(base), "--new-only", "--fail-on", "any")
    assert len(resolver.calls) == 1 and summary["projects"][0]["update"] == "proposed"
    assert summary["exit_code"] == int(new)
    comparison = read(out / "diff.json")
    assert comparison["comparable"] and not comparison["uncertain"]
    assert len(comparison["new"]) == int(new) and len(comparison["unchanged"]) == int(not new)
    assert read(out / "base/summary.json")["projects"][0]["update"] == "not_requested"
    assert not (out / "base/project-0001/proposal.json").exists()
    assert (base / "uv.lock").read_bytes() == _lock(base_leaf) and (base / "pyproject.toml").read_bytes() == _PROJECT


@pytest.mark.parametrize("metadata", [False, True])
def test_uv_inventory_or_metadata_without_resolver_does_not_authorize_upgrades(repo, metadata):
    out, summary = _scan(repo, uv=False, metadata=metadata)
    assert summary["exit_code"] == 0 and summary["projects"][0]["update"] == "not_requested"
    assert not (out / "project-0001/proposal.json").exists()
    _assert_old_finding(out)


def test_no_finding_does_not_resolve_anything(repo, resolver):
    (repo / "uv.lock").write_bytes(_lock("1.2.1"))
    out, summary = _scan(repo)
    assert summary["exit_code"] == summary["findings"] == 0 and not resolver.calls
    assert summary["projects"][0]["update"] == "no_findings"
    assert not (out / "project-0001/proposed-sbom.json").exists()
    _assert_edges(out / "project-0001/sbom.json", _NEW)


def _blocked(repo, reason):
    out, summary = _scan(repo)
    assert summary["projects"][0]["update"] == "blocked" and summary["findings"]
    proposal = read(out / "project-0001/proposal.json")
    assert proposal["status"] == "blocked" and proposal["reason"] == reason, proposal
    assert proposal["apply_eligible"] is False
    assert not (out / "project-0001/proposed-sbom.json").exists()
    _assert_edges(out / "project-0001/sbom.json", _OLD)
    return out


def test_extra_project_settings_are_not_forwarded_to_uv(repo, resolver):
    (repo / "pyproject.toml").write_bytes(_PROJECT + b'\n[tool.demo]\nsetting = "private-project-content"\n')
    _blocked(repo, "unsupported_manifest")
    assert not resolver.calls


def test_incomplete_project_identity_keeps_the_finding_without_resolution(repo, resolver):
    manifest = _PROJECT.replace(b"demo-app", b"other-app")
    (repo / "pyproject.toml").write_bytes(manifest)
    out = repo.parent / "mismatch"
    code = ci.main([*_args(repo), "--offline", "--require-complete", "-o", str(out)])
    summary = read(out / "summary.json")
    project, = summary["projects"]
    assert code == summary["exit_code"] == 3 and not resolver.calls
    assert project["update"] == "incomplete_inputs" and "project_identity_mismatch" in project["inventory_reasons"]
    assert not summary["applied"] and not (out / "project-0001/proposed-sbom.json").exists()
    assert (repo / "uv.lock").read_bytes() == _lock() and (repo / "pyproject.toml").read_bytes() == manifest
    _assert_old_finding(out)


@pytest.mark.parametrize("case, reason", [
    ("no_fix", "no_version_evidence"), ("multiple_affected", "multiple_affected_packages"),
    ("new_advisory", "candidate_has_findings"), ("missing_release", "missing_release_metadata"),
    ("yanked", "yanked_release"), ("missing_requires_dist", "missing_requires_dist"),
    ("bad_python", "incompatible_requires_python"), ("bad_parent", "dependency_version_conflict"),
    ("new_dependency", "dependency_graph_mismatch"), ("old_artifact", "artifact_mismatch"),
])
def test_bad_plan_or_release_evidence_refuses_a_proposal(repo, resolver, case, reason):
    records, advisories = _records(), [_advisory()]
    if case == "no_fix":
        affected, = advisories[0]["affected"]
        del affected["ranges"]
        affected["versions"] = ["1.2.0"]
    elif case == "multiple_affected":
        advisories.append(_advisory("outer", "TEST-PARENT", "1.0", "1.1"))
        records.append(_release("outer", "1.1"))
    elif case == "new_advisory":
        advisories.append(_advisory("leaf", "TEST-OTHER", "1.2.1", "1.2.2"))
    elif case == "missing_release":
        records.pop()
    elif case == "yanked":
        records[2]["info"]["yanked"] = True
    elif case == "missing_requires_dist":
        del records[2]["info"]["requires_dist"]
    elif case == "bad_python":
        records[2]["info"]["requires_python"] = ">=3.12"
    elif case == "bad_parent":
        records[0]["info"]["requires_dist"] = ["leaf==1.2.0"]
    elif case == "new_dependency":
        records[2]["info"]["requires_dist"] = ["absent>=1"]
    elif case == "old_artifact":
        records[1]["urls"][0]["digests"]["sha256"] = "a" * 64
    write(repo.parent / "pypi.json", records)
    write(repo.parent / "osv.json", advisories)
    _blocked(repo, reason)
    if case in {"no_fix", "multiple_affected", "old_artifact"}:
        assert not resolver.calls


@pytest.mark.parametrize("case, reason", [
    ("hash", "artifact_mismatch"), ("timestamp", "artifact_mismatch"),
    ("wrong_version", "unexpected_lock_delta"), ("other_change", "unexpected_lock_delta"),
    ("unsupported_lock", "unsupported_uv_lock"), ("resolver_failure", "uv_upgrade_failed"),
])
def test_unexpected_resolver_output_never_exports_an_unverified_graph(repo, resolver, case, reason):
    records = _records()
    if case == "hash":
        digest = records[2]["urls"][1]["digests"]["sha256"].encode()
        resolver.result = resolver.result.replace(digest, b"f" * 64)
    elif case == "timestamp":
        resolver.result = resolver.result.replace(b"05.123Z", b"05.124Z", 1)
    elif case == "wrong_version":
        resolver.result = _lock("1.2.2")
        records.append(_release("leaf", "1.2.2"))
    elif case == "other_change":
        resolver.result = _lock("1.2.1", outer="1.1")
        records.append(_release("outer", "1.1"))
    elif case == "unsupported_lock":
        resolver.result = b"version = 1\n"
    elif case == "resolver_failure":
        resolver.failure = "uv_upgrade_failed"
    write(repo.parent / "pypi.json", records)
    out = _blocked(repo, reason)
    assert len(resolver.calls) == 1
    _assert_old_finding(out)


@pytest.mark.parametrize("case", [
    "binary_only", "cache_only", "no_snapshot", "live_registry", "apply", "draft", "python_checker", "node_checker",
    "omit_dev", "relative_cache", "relative_binary", "internal_binary", "internal_cache", "internal_snapshot",
    "cache_not_directory", "cache_contains_checkout", "missing_binary", "missing_cache",
])
def test_uv_cli_requires_explicit_external_inputs_and_dedicated_checks(repo, case):
    binary, cache = _binary(repo), repo.parent / "uv-cache"
    args = _args(repo, uv=False, metadata=False)
    snapshot = repo.parent / "pypi.json"
    if case == "relative_cache":
        cache = cache.name
    elif case == "relative_binary":
        binary = binary.name
    elif case == "internal_binary":
        binary = repo / binary.name
        binary.write_bytes(b"inert")
        if os.name != "nt":
            binary.chmod(0o755)
    elif case == "internal_cache":
        cache = repo / "uv-cache"
        cache.mkdir()
    elif case == "internal_snapshot":
        snapshot = write(repo / "pypi.json", _records())
    elif case == "cache_not_directory":
        cache = snapshot
    elif case == "cache_contains_checkout":
        cache = repo.parent
    elif case == "missing_binary":
        binary = repo.parent / "absent"
    elif case == "missing_cache":
        cache = repo.parent / "absent"
    elif case == "live_registry":
        args += ["--allow-pypi"]
    elif case == "apply":
        args += ["--apply"]
    elif case == "draft":
        args += ["--github-draft", "--verify-image", _IMAGE]
    elif case == "python_checker":
        args += ["--verify-python", "unittest", "--wheelhouse", str(cache)]
    elif case == "node_checker":
        args += ["--verify-node", "--npm-archive-cache", str(cache),
                 "--npm-releases", str(write(repo.parent / "npm.json", []))]
    elif case == "omit_dev":
        args += ["--omit-dev"]
    if case != "cache_only":
        args += ["--uv-binary", str(binary)]
    if case != "binary_only":
        args += ["--uv-cache", str(cache)]
    if case not in {"live_registry", "no_snapshot"}:
        args += ["--releases", str(snapshot)]
    out = repo.parent / "rejected"
    with pytest.raises(SystemExit) as exc:
        ci.main([*args, "-o", str(out)])
    assert exc.value.code == 2 and not out.exists()
    assert (repo / "uv.lock").read_bytes() == _lock()


def test_explicit_uv_mode_refuses_other_manifests_before_resolving(repo, resolver):
    (repo / "requirements.txt").write_bytes(b"demo==1.0\n")
    out = repo.parent / "mixed"
    code = ci.main([*_args(repo), "--offline", "-o", str(out)])
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == 4 and summary["errors"] and not resolver.calls
    assert not summary["applied"] and not list(out.rglob("proposed-sbom.json"))
    assert (repo / "uv.lock").read_bytes() == _lock()
