"""Verify an offline npm update keeps every incoming and outgoing lock edge."""
import hashlib
import json

from packaging.markers import default_environment
import pytest

from scripts.npm_paths import instance_ref
from tests.test_ci_npm import read, scan
from tests.test_npm_fix import dist, leaf, release


_OLD, _NEW = "1.2.0", "1.2.1"
_PURL = "pkg:npm/middle@"
_COPIES = ("node_modules/middle", "node_modules/left/node_modules/middle")
_EXISTING = "node_modules/other/node_modules/middle"
_CHILDREN = {"codec": "^2.0.0", "helper": "~3.1.0"}


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    default_environment()  # Cache the Windows platform probe first.

    def forbidden(*args, **kwargs):
        pytest.fail("No network, package manager or project execution in metadata-only CI")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen"):
        monkeypatch.setattr(operation, forbidden)


def _encoded(value):
    return (json.dumps(value, indent="\t") + "\n").replace("\n", "\r\n").encode()


def _middle(version):
    return leaf("middle", version, dependencies=dict(_CHILDREN))


def _repo(tmp_path, *, existing=False):
    root = tmp_path / "source"
    root.mkdir()
    app = {"name": "app", "dependencies": {"left": "1", "right": "1"}}
    packages = {
        "": app,
        "node_modules/left": leaf("left", dependencies={"middle": "^1.2.0"}),
        "node_modules/right": leaf("right", dependencies={"middle": "~1.2.0"}),
        _COPIES[0]: _middle(_OLD),
        _COPIES[1]: _middle(_OLD),
        # Both copies ask for the same ranges. Their actual resolved codec
        # installations differ and must remain distinct after the update.
        "node_modules/codec": leaf("codec", "2.3.0"),
        _COPIES[1] + "/node_modules/codec": leaf("codec", "2.1.0"),
        "node_modules/helper": leaf("helper", "3.1.5"),
    }
    if existing:
        app["dependencies"]["other"] = "1"
        packages["node_modules/other"] = leaf("other", dependencies={"middle": _NEW})
        packages[_EXISTING] = _middle(_NEW)
    (root / "package.json").write_bytes(_encoded(app))
    lock = {"name": "app", "lockfileVersion": 3, "requires": True, "packages": packages}
    (root / "package-lock.json").write_bytes(_encoded(lock))
    (tmp_path / "osv.json").write_bytes(_encoded([{
        "id": "TEST-MIDDLE", "affected": [{"package": {"ecosystem": "npm", "name": "middle"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": _NEW}]}]}],
    }]))
    (tmp_path / "npm.json").write_bytes(_encoded([
        {**release("middle", _OLD), "dependencies": _CHILDREN},
        {**release("middle", _NEW), "dependencies": dict(reversed(_CHILDREN.items()))},
    ]))
    return root


def _state(root):
    return {p.name: (p.read_bytes(), p.stat().st_ino, p.stat().st_mtime_ns) for p in root.iterdir()}


@pytest.mark.parametrize("existing", [False, True])
def test_preview_policy_and_apply_keep_the_exact_installation_graph(tmp_path, existing):
    root = _repo(tmp_path, existing=existing)
    original = _state(root)
    before = original["package-lock.json"][0]
    wanted = json.loads(before)
    for location in _COPIES:
        wanted["packages"][location] = _middle(_NEW)
    expected = _encoded(wanted)
    out, preview = scan(root)
    assert preview["exit_code"] == 0 and not preview["applied"] and _state(root) == original
    assert preview["coverage"] == "complete_for_inputs" and preview["projects"][0]["update"] == "proposed"
    finding, = read(out / "findings.json")
    assert finding["purl"] == _PURL + _OLD
    assert set(finding["component_refs"]) == {instance_ref(location) for location in _COPIES}
    assert [len(path["steps"]) for path in finding["installation_paths"]] == [2, 2]
    folder = out / "project-0001"
    proposal = read(folder / "proposal.json")
    assert proposal["status"] == "proposed" and proposal["strategy"] == "unchanged_npm_dependencies"
    assert proposal["verification"] == "metadata_only" and not proposal["archive_verified"]
    assert proposal["apply_eligible"] and proposal["project_tests"] == "not_run"
    assert proposal["before_sha256"] == hashlib.sha256(before).hexdigest()
    assert proposal["after_sha256"] == hashlib.sha256(expected).hexdigest()
    action, = proposal["actions"]
    assert action["dependency_count"] == 2 and action["status"] == "proposed"
    assert action["locations"] == sorted(_COPIES)
    assert action["purl"] == _PURL + _OLD and action["target_purl"] == _PURL + _NEW
    check = proposal["rescan"]
    assert check["status"] == "passed" and not check["remaining"]
    assert check["removed"] == [{"advisory": "TEST-MIDDLE", "purl": _PURL + _OLD}]
    assert check["input_sha256"] != preview["projects"][0]["input_sha256"]
    old, new = (read(folder / name) for name in ("sbom.json", "proposed-sbom.json"))
    assert old["dependencies"] == new["dependencies"]
    assert len(old["components"]) == len(new["components"]) == check["instances"] == (9 if existing else 7)
    paths = {component["bom-ref"]: component["purl"] for component in old["components"]}
    for location in _COPIES:
        paths[instance_ref(location)] = _PURL + _NEW
    assert {component["bom-ref"]: component["purl"] for component in new["components"]} == paths
    assert check["versions_checked"] == len(set(paths.values()))
    _, gated = scan(root, "--apply", "--fail-on", "any", name="gated")
    assert gated["exit_code"] == 1 and not gated["applied"] and _state(root) == original
    applied, summary = scan(root, "--apply", name="apply")
    assert summary["exit_code"] == 0 and summary["applied"] == ["package-lock.json"]
    assert read(applied / "findings.json") == [finding]
    assert _state(root)["package.json"] == original["package.json"]
    assert (root / "package-lock.json").read_bytes() == expected
    unchanged = _state(root)
    _, final = scan(root, "--apply", "--fail-on", "any", name="rescan")
    assert final["exit_code"] == 0 and not final["findings"] and not final["applied"]
    assert final["projects"][0]["input_sha256"] == check["input_sha256"]
    assert _state(root) == unchanged


def _blocked(root, *, findings=1):
    original = _state(root)
    out, summary = scan(root, "--apply")
    assert summary["exit_code"] == 0 and not summary["errors"] and summary["findings"] == findings
    assert not summary["applied"] and _state(root) == original
    project, = summary["projects"]
    assert project["update"] in {"blocked", "incomplete_inputs"}
    folder = out / project["artifacts"]
    assert not (folder / "proposed-sbom.json").exists()
    if project["update"] == "blocked":
        proposal = read(folder / "proposal.json")
        assert proposal["status"] == "blocked" and not proposal["apply_eligible"]
        assert proposal["after_sha256"] == proposal["before_sha256"]


@pytest.mark.parametrize("change", [
    "missing_current", "missing_target", "current_digest", "current_declarations", "target_removed_child",
    "target_added_child", "same_children_different_range", "target_alias", "target_install", "target_optional",
    "target_peer", "target_registry", "target_digest",
])
def test_both_release_records_must_match_the_locked_shape(tmp_path, change):
    root = _repo(tmp_path)
    path = tmp_path / "npm.json"
    records = read(path)
    current, target = records
    if change == "missing_current":
        records.remove(current)
    elif change == "missing_target":
        records.remove(target)
    elif change == "current_digest":
        current["dist"]["integrity"] = dist("different", _OLD)["integrity"]
    elif change == "current_declarations":
        current["dependencies"]["codec"] = "2.x"
    elif change == "target_removed_child":
        del target["dependencies"]["helper"]
    elif change == "target_added_child":
        target["dependencies"]["other"] = "1"
    elif change == "same_children_different_range":
        target["dependencies"]["codec"] = ">=2.0.0 <3.0.0"
    elif change == "target_alias":
        target["dependencies"]["codec"] = "npm:codec@^2"
    elif change == "target_install":
        target["scripts"] = {"postinstall": "never-execute-this"}
    elif change == "target_optional":
        target["optionalDependencies"] = {"codec": "^2.0.0"}
    elif change == "target_peer":
        target["peerDependencies"] = {"codec": "^2.0.0"}
    elif change == "target_registry":
        target["dist"]["tarball"] = "https://private.invalid/secret"
    else:
        target["dist"]["integrity"] = "sha512-invalid"
    path.write_bytes(_encoded(records))
    _blocked(root)


@pytest.mark.parametrize("change", [
    "incoming", "outgoing", "incompatible_child", "duplicate_digest", "duplicate_dependencies",
    "duplicate_url", "duplicate_hook", "v2",
])
def test_inconsistent_installations_block_the_entire_batch(tmp_path, change):
    root = _repo(tmp_path, existing=True)
    path = root / "package-lock.json"
    data = read(path)
    packages = data["packages"]
    if change == "incoming":
        packages["node_modules/left"]["dependencies"]["middle"] = _OLD
    elif change == "outgoing":
        packages[_COPIES[1]]["dependencies"]["helper"] = "3.x"
    elif change == "incompatible_child":
        packages[_COPIES[1] + "/node_modules/codec"] = leaf("codec", "1.9.9")
    elif change == "duplicate_digest":
        packages[_EXISTING]["integrity"] = dist("different", _NEW)["integrity"]
    elif change == "duplicate_dependencies":
        packages[_EXISTING]["dependencies"]["helper"] = "^3"
    elif change == "duplicate_url":
        packages[_EXISTING]["resolved"] = "https://private.invalid/secret"
    elif change == "duplicate_hook":
        packages[_EXISTING]["hasInstallScript"] = True
    else:
        data["lockfileVersion"] = 2
    path.write_bytes(_encoded(data))
    _blocked(root)


def test_second_advisory_on_candidate_blocks_the_update(tmp_path):
    root = _repo(tmp_path)
    db = tmp_path / "osv.json"
    db.write_bytes(_encoded(read(db) + [{"id": "TEST-OTHER", "affected": [
        {"package": {"ecosystem": "npm", "name": "middle"}, "versions": [_NEW]},
    ]}]))
    _blocked(root)


def test_parent_ranges_cannot_authorize_a_new_major_branch(tmp_path):
    root = _repo(tmp_path)
    lock, db, metadata = root / "package-lock.json", tmp_path / "osv.json", tmp_path / "npm.json"
    data = read(lock)
    for parent in ("left", "right"):
        data["packages"]["node_modules/" + parent]["dependencies"]["middle"] = ">=1.2.0 <3.0.0"
    lock.write_bytes(_encoded(data))
    records = read(db)
    records[0]["affected"][0]["ranges"][0]["events"][1]["fixed"] = "2.0.0"
    db.write_bytes(_encoded(records))
    metadata.write_bytes(_encoded([read(metadata)[0], {**release("middle", "2.0.0"), "dependencies": _CHILDREN}]))
    _blocked(root)


def test_mixed_leaf_and_parent_actions_cannot_apply_a_partial_batch(tmp_path):
    root = _repo(tmp_path)
    db, metadata = tmp_path / "osv.json", tmp_path / "npm.json"
    db.write_bytes(_encoded(read(db) + [{"id": "TEST-HELPER", "affected": [
        {"package": {"ecosystem": "npm", "name": "helper"},
         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "3.1.6"}]}]},
    ]}]))
    metadata.write_bytes(_encoded(read(metadata) + [release("helper", "3.1.6")]))
    _blocked(root, findings=2)
