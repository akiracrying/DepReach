"""Synthetic Package.resolved documents only. No Swift toolchain or checkout."""
import hashlib
import json

import pytest
from packageurl import PackageURL

from scripts import swift_lock
from scripts.polyglot import _Inventory


_PRIVATE = "private-example"
_REVISION = "a" * 40
_URL = "https://github.com/TestOrg/ToolKit.git"
_GRAPH = "swift_dependency_graph_unavailable"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network or package manager")

    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)


def _pin(**fields):
    return {"identity": "toolkit", "kind": "remoteSourceControl", "location": _URL,
            "state": {"version": "1.2.3", "revision": _REVISION}, **fields}


def _inventory(data, *, include_dev=True):
    inv = _Inventory("swift", include_dev)
    raw = json.dumps(data).encode()
    swift_lock.read_swift(inv, data)
    assert json.dumps(data).encode() == raw
    result = inv.export(raw)
    assert result["dependencies"] == []
    meta = result["depreach"]
    assert meta["provider"] == "swift" and meta["evidence"] == "lockfile"
    assert meta["input_sha256"] == hashlib.sha256(raw).hexdigest()
    assert _GRAPH in meta["reasons"] and meta["completeness"] != "complete"
    assert not meta["installed_tree_verified"] and not meta["source_artifacts_verified"]
    assert not any(token in json.dumps(result) for token in (_PRIVATE, _REVISION, "https://", "ssh://"))
    return result["components"], meta


def _reject(data):
    inv = _Inventory("swift", True)
    with pytest.raises(ValueError) as error:
        swift_lock.read_swift(inv, data)
    assert str(error.value) == "Invalid Swift Package.resolved"
    assert not inv.components and not inv.edges


@pytest.mark.parametrize("display", [{}, {"package": None}, {"package": _PRIVATE}])
def test_v1_uses_repository_identity_instead_of_display_name(display):
    state = {"branch": None, "revision": _REVISION, "version": "1.2.3"}
    components, meta = _inventory({"version": 1, "object": {"pins": [
        {"repositoryURL": _URL, "state": state, **display},
    ]}})
    assert components[0]["purl"] == "pkg:swift/github.com/TestOrg/ToolKit@1.2.3"
    assert meta["reasons"] == [_GRAPH]


@pytest.mark.parametrize("schema,metadata", [(2, {}), (3, {}), (3, {"originHash": None}),
                                             (3, {"originHash": "b" * 64})])
def test_swiftpm_exact_coordinates_preserve_case_and_no_edges(schema, metadata):
    version = "2.0.0-rc.2+Build.4"
    rows = [_pin(), _pin(identity="parser-kit", location="https://github.com/Team-2/Parser-Kit",
                         state={"version": version})]
    components, meta = _inventory({"version": schema, "pins": rows, **metadata}, include_dev=False)
    first, second = components
    assert first["purl"] == "pkg:swift/github.com/TestOrg/ToolKit@1.2.3"
    assert first["bom-ref"] != second["bom-ref"] and second["group"] == "github.com/Team-2"
    assert second["name"] == "Parser-Kit" and second["version"] == version
    assert PackageURL.from_string(second["purl"]).version == version
    assert meta["completeness"] == "partial" and "dev_scope_not_distinguishable" in meta["reasons"]


@pytest.mark.parametrize("location", [
    "https://private-example:token@github.com/TestOrg/ToolKit.git",
    "https://github.com:443/TestOrg/ToolKit", "https://github.com/TestOrg/ToolKit?token=private-example",
    "https://github.com/TestOrg/ToolKit#private-example", "https://github.com.invalid/TestOrg/ToolKit",
    "https://github.com/TestOrg/ToolKit/", "https://github.com@TestOrg.invalid/private-example/ToolKit",
    "https://github.com/TestOrg/ToolKit%2Fprivate-example", "https://github.com/TestOrg/ToolKit.git.git",
    "https://github.com/TestOrg/subgroup/ToolKit", "https://github.com/../ToolKit",
    "https://github.com/Org--Name/ToolKit", "https://github.com/TestOrg/..",
    "http://github.com/TestOrg/ToolKit", "ssh://git@github.com/TestOrg/ToolKit",
    "git@github.com:TestOrg/ToolKit.git", "/private-example/ToolKit", r"C:\private-example\ToolKit",
])
def test_unsupported_sources_are_never_rewritten_as_github_identities(location):
    rows, meta = _inventory({"version": 2, "pins": [_pin(location=location)]})
    assert not rows and meta["completeness"] == "unknown"
    assert "swift_source_unmodeled" in meta["reasons"] and "no_versioned_components" in meta["reasons"]


def test_registry_mapping_branch_and_local_sources_preserve_valid_pins():
    pins = [
        _pin(), _pin(kind="registry", identity="private-example.registry", location="", originalLocation=_URL,
                     state={"version": "1.0.0"}),
        _pin(kind="localSourceControl", identity="local", location="/private-example/Local"),
        _pin(identity="branch", location="https://github.com/TestOrg/Branch",
             state={"revision": _REVISION, "branch": _PRIVATE}),
        _pin(identity="commit", location="https://github.com/TestOrg/Commit", state={"revision": "b" * 64}),
        _pin(identity="mirrored", location="https://github.com/TestOrg/Mirrored", originalLocation=_PRIVATE),
    ]
    rows, meta = _inventory({"version": 3, "pins": pins})
    assert [r["name"] for r in rows] == ["ToolKit"]
    assert set(meta["reasons"]) == {_GRAPH, "swift_source_unmodeled", "swift_version_unavailable"}


@pytest.mark.parametrize("version", ["1", "1.2", "v1.2.3", "1.2.*", "01.2.3", "1.2.3-01", ">=1.2.3",
                                     "1.2.3+bad+build", "1.2.3 " + _PRIVATE, "１.２.３"])
def test_only_exact_semver_is_indexed(version):
    rows, meta = _inventory({"version": 3, "pins": [_pin(state={"version": version})]})
    assert not rows and "swift_version_unavailable" in meta["reasons"]


@pytest.mark.parametrize("other", [
    _pin(), _pin(state={"version": "1.2.4"}), _pin(state={"version": "1.2.3", "revision": "c" * 40}),
    _pin(identity="TOOLKIT", location="https://github.com/OtherOrg/Toolkit"),
    _pin(location=_URL.removesuffix(".git")), _pin(location="https://github.com/TestOrg/Other"),
])
def test_conflicting_or_duplicate_pins_reject_the_whole_input(other):
    _reject({"version": 2, "pins": [_pin(), other]})


@pytest.mark.parametrize("location", [_URL, "https://git.example.org/private-example/TOOLKIT.git",
                                       "/private-example/toolkit/"])
def test_v1_different_labels_cannot_hide_a_duplicate_identity(location):
    pin = {"repositoryURL": _URL, "state": {"version": "1.2.3", "revision": _REVISION}}
    _reject({"version": 1, "object": {"pins": [pin, {**pin, "repositoryURL": location, "package": _PRIVATE}]}})


@pytest.mark.parametrize("data", [
    [], {}, {"version": True, "object": {"pins": []}}, {"version": 1, "pins": []},
    {"version": 4, "pins": []}, {"version": 2.0, "pins": []}, {"version": 3, "originHash": _PRIVATE, "pins": []},
    {"version": 2, "pins": [], "originHash": "a" * 64}, {"version": 1, "object": {"pins": [_pin()]}},
    {"version": 1, "object": {"pins": [{"repositoryURL": _URL, "state": {"version": "1.2.3"}}]}},
    {"version": 2, "pins": [_pin(identity="other")]}, {"version": 3, "pins": {}},
    {"version": 2, "pins": [_pin(identity="tool\u212ait")]},
    {"version": 2, "pins": [None]}, {"version": 3, "pins": [_pin(unknown=_PRIVATE)]},
    {"version": 3, "pins": [_pin(location="x" * 2049)]}, {"version": 2, "pins": [_pin(identity=None)]},
    {"version": 2, "pins": [_pin(kind=1)]}, {"version": 3, "pins": [_pin(location="")]},
])
def test_invalid_or_mixed_schema_is_rejected_without_private_details(data):
    _reject(data)


@pytest.mark.parametrize("state", [
    None, [], {}, {"version": "1.2.3", "branch": _PRIVATE, "revision": _REVISION},
    {"revision": None}, {"branch": "main"}, {"version": True}, {"revision": True},
    {"revision": "x" * 40}, {"version": "1.2.3", "revision": _PRIVATE}, {"version": "1.2.3", "extra": _PRIVATE},
])
def test_inconsistent_pin_state_is_rejected(state):
    _reject({"version": 3, "pins": [_pin(state=state)]})


def test_empty_and_bounded_documents(monkeypatch):
    rows, meta = _inventory({"version": 2, "pins": []})
    assert not rows and meta["completeness"] == "unknown"
    monkeypatch.setattr(swift_lock, "_MAX_PINS", 1)
    _inventory({"version": 2, "pins": [_pin()]})
    _reject({"version": 2, "pins": [_pin(), _pin(identity="two", location="https://github.com/Team/Two")]})
