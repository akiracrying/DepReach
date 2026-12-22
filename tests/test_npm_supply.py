"""Local, synthetic npm installation evidence. No packages or registries."""
import base64
import hashlib
import json
from copy import deepcopy

import pytest

from scripts import npm_supply
from scripts.npm_inventory import read_npm_inventory
from tests.test_npm_inventory import manifests


_ORIGIN = "https://registry.npmjs.org"
_PATH = "/leaf/-/leaf-1.2.3.tgz"
_URL = _ORIGIN + _PATH
_LOCATION = "node_modules/leaf"
_PURL = "pkg:npm/leaf@1.2.3"
_SHA = {"sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64}


def _digest(algorithm, byte=5):
    return bytes([byte]) * _SHA[algorithm]


def _sri(algorithm="sha512", byte=5):
    return algorithm + "-" + base64.b64encode(_digest(algorithm, byte)).decode("ascii")


def _hash(text):
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def _row(**changes):
    return {"location": _LOCATION, "name": "leaf", "version": "1.2.3", "purl": _PURL,
            "link": False, "source_kind": "registry_tarball", "resolved": _URL,
            "integrity": _sri(), "has_install_script": True, **changes}


def _facts(**changes):
    return {"location": _LOCATION, "purl": _PURL, "has_install_script": True,
            "integrity": {"sha512": [_digest("sha512").hex()]},
            "source_sha256": _hash(_ORIGIN), "tarball_sha256": _hash(_URL), **changes}


def _capture(*rows):
    return npm_supply.capture({"ecosystem": "npm", "instances": list(rows)})


@pytest.mark.parametrize("lock_version", [2, 3])
def test_authoritative_active_instances_include_hoisted_and_nested_copy(tmp_path, lock_version):
    leaf = {"version": "1.2.3", "resolved": _URL, "integrity": _sri()}
    parent = {"version": "2.0.0", "resolved": "https://mirror.invalid/custom/download",
              "integrity": _sri("sha384"), "dependencies": {"leaf": "^1.2.0"}}
    nested = "node_modules/parent/node_modules/leaf"
    manifests(tmp_path, {
        _LOCATION: leaf, "node_modules/parent": parent,
        nested: {**leaf, "hasInstallScript": True},
        "node_modules/dev": {"version": "1.0.0", "dev": True},
        "node_modules/other-os": {"version": "1.0.0", "os": ["!linux"]},
    }, {"dependencies": {"parent": "^2", "leaf": "1.2.3"}}, version=lock_version)
    inv = read_npm_inventory(tmp_path, omit_dev=True, target_os="linux")
    assert len(inv["omitted"]) == 2
    before = deepcopy(inv)
    rows, gaps = npm_supply.capture(inv)
    assert not gaps and inv == before
    assert rows == [
        _facts(has_install_script=False),
        _facts(location="node_modules/parent", purl="pkg:npm/parent@2.0.0", has_install_script=False,
               source_sha256=_hash("https://mirror.invalid"), tarball_sha256=_hash(parent["resolved"]),
               integrity={"sha384": [_digest("sha384").hex()]}),
        _facts(location=nested),
    ]
    inv["instances"].reverse()
    assert npm_supply.capture(inv) == (rows, [])


def test_workspace_and_bundled_artifacts_are_excluded_but_remote_children_remain(tmp_path):
    child = "packages/ui/node_modules/leaf"
    manifests(tmp_path, {
        "node_modules/ui": {"link": True, "resolved": "packages/ui"},
        "packages/ui": {"name": "ui", "version": "1.0.0", "dependencies": {"leaf": "^1"}},
        child: {"version": "1.2.3", "resolved": _URL, "integrity": _sri()},
        child + "/node_modules/other": {"inBundle": True, "version": "1.2.3"},
        child + "/node_modules/leaf": {"inBundle": True, "version": "1.2.3",
                                      "resolved": _URL, "integrity": _sri()},
    }, {"workspaces": ["packages/*"], "dependencies": {"ui": "file:packages/ui"}})
    assert npm_supply.capture(read_npm_inventory(tmp_path)) == (
        [_facts(location=child, has_install_script=False)], ["npm_bundled_source", "npm_non_remote_source"])


@pytest.mark.parametrize("encoded", ["@scope/tool", "%40scope%2Ftool", "@scope%2ftool"])
def test_registry_scoped_real_name_and_physical_alias_are_independent(tmp_path, encoded):
    location = "node_modules/@vendor/aliased"
    version = "1.2.3-rc.2+build.7"
    url = f"{_ORIGIN}/{encoded}/-/tool-1.2.3-rc.2%2Bbuild.7.tgz"
    manifests(tmp_path, {location: {"name": "@scope/tool", "version": version, "resolved": url,
                                    "hasInstallScript": True, "integrity": _sri()}},
              {"dependencies": {"@vendor/aliased": "npm:@scope/tool@1.2.3-rc.2+build.7"}})
    inv = read_npm_inventory(tmp_path)
    purl = inv["instances"][0]["purl"]
    assert purl.startswith("pkg:npm/%40scope/tool@1.2.3-rc.2")
    assert npm_supply.capture(inv) == ([_facts(location=location, purl=purl, tarball_sha256=_hash(url))], [])


@pytest.mark.parametrize("url,origin", [
    ("HTTPS://REGISTRY.NPMJS.ORG:443", _ORIGIN),
    ("https://mirror.invalid", "https://mirror.invalid"),
    ("https://mirror.invalid:8443", "https://mirror.invalid:8443"),
    ("http://MIRROR.invalid:80", "http://mirror.invalid"),
    ("http://mirror.invalid:443", "http://mirror.invalid:443"),
    ("https://127.0.0.1:8080", "https://127.0.0.1:8080"),
    ("https://[2001:0DB8:0:0::1]:443", "https://[2001:db8::1]"),
])
def test_origin_and_tarball_have_distinct_canonical_inputs(url, origin):
    gaps = ["npm_source_insecure"] if origin.startswith("http:") else []
    assert _capture(_row(resolved=url + _PATH)) == (
        [_facts(source_sha256=_hash(origin), tarball_sha256=_hash(origin + _PATH))], gaps)


def test_exact_escaped_path_changes_do_not_change_mirror_origin():
    first, _ = _capture(_row(resolved="https://mirror.invalid/leaf/a%2Fb"))
    second, _ = _capture(_row(resolved="https://mirror.invalid/leaf/a/b"))
    assert first[0]["source_sha256"] == second[0]["source_sha256"]
    assert first[0]["tarball_sha256"] != second[0]["tarball_sha256"]


@pytest.mark.parametrize("auth,suffix", [
    ("private-login:private-secret@", ""), ("private%40token@", ""), ("", "#private-fragment"),
    ("", "?auth=private-signature"), ("private@", "?private-key#private-fragment"),
])
def test_no_credentials_or_query_material_even_in_hash_input(auth, suffix):
    url = f"https://{auth}registry.npmjs.org{_PATH}{suffix}"
    result = _capture(_row(resolved=url, declared_dependencies={"private": "private-data"}))
    assert result == ([_facts()], ["npm_source_redacted"])
    serialized = json.dumps(result)
    assert not any(token in serialized for token in ("registry.npmjs.org", "private", _PATH, _sri(), _hash(url)))


def test_mismatched_registry_path_is_still_comparable():
    url = _ORIGIN + "/other/-/other-1.2.3.tgz"
    assert _capture(_row(resolved=url)) == (
        [_facts(tarball_sha256=_hash(url))], ["npm_registry_path_mismatch"])


@pytest.mark.parametrize("value", [
    "git+https://private.invalid/user/repo.git", "git://private.invalid/repo",
    "//registry.npmjs.org/leaf/-/leaf-1.2.3.tgz", "/leaf/-/leaf-1.2.3.tgz", "leaf/-/leaf-1.2.3.tgz",
    "registry.npmjs.org/leaf/-/leaf-1.2.3.tgz", "data:text/plain,private",
])
def test_unsupported_or_relative_url_never_implies_default_registry(value):
    assert _capture(_row(resolved=value)) == (
        [_facts(source_sha256=None, tarball_sha256=None)], ["npm_source_unsupported"])


@pytest.mark.parametrize("value", [
    1, True, [], {}, " https://private.invalid/x", "https://private.invalid/x\n",
    "https://private.invalid\\a", "https://private.invalid/\x00", "https://mírroŕ.test/x",
    "https:///x", "https://:443/x", "https://[foo]/x", "https://[::1]private/x",
    "https://-test.invalid/a", "https://host../a", "https://host:/a", "https://host:0/a",
    "https://host:65536/a", "https://host:nonport/a", "https://127.1/a", "https://999.0.0.0/a",
])
def test_malformed_origin_retains_script_and_sri(value):
    assert _capture(_row(resolved=value)) == (
        [_facts(source_sha256=None, tarball_sha256=None)], ["npm_source_invalid"])


@pytest.mark.parametrize("value", [
    "", "/", "/a/", "/../abc", "/prefix/%2E%2e/test", "/x//test", "/%00", "/%5C", "/%zz",
])
def test_bad_path_keeps_valid_origin_but_no_tarball_hash(value):
    assert _capture(_row(resolved=_ORIGIN + value)) == (
        [_facts(tarball_sha256=None)], ["npm_source_invalid"])


@pytest.mark.parametrize("changes,gap", [
    ({"source_kind": "workspace"}, "npm_non_remote_source"), ({"link": True}, "npm_non_remote_source"),
    ({"resolved": "file:../folder"}, "npm_non_remote_source"),
    ({"resolved": "workspace:*"}, "npm_non_remote_source"),
    ({"resolved": "link:other"}, "npm_non_remote_source"),
    ({"in_bundle": True}, "npm_bundled_source"), ({"source_kind": "bundled"}, "npm_bundled_source"),
])
def test_local_and_bundled_records_are_not_independent_downloads(changes, gap):
    assert _capture(_row(**changes)) == ([], [gap])


def test_all_valid_sri_tokens_preserved_sorted_and_deduplicated():
    tokens = [_sri(algorithm, n) for algorithm in _SHA for n in (255, 0, 0)]
    expected = {algorithm: [_digest(algorithm, n).hex() for n in (0, 255)] for algorithm in _SHA}
    assert _capture(_row(integrity="\t" + "\r\n  ".join(tokens))) == ([_facts(integrity=expected)], [])
    assert _capture(_row(integrity=" ".join(reversed(tokens)))) == ([_facts(integrity=expected)], [])


def test_sha1_only_is_reported_as_weak():
    assert _capture(_row(integrity=_sri("sha1"))) == (
        [_facts(integrity={"sha1": [_digest("sha1").hex()]})], ["npm_strong_integrity_missing"])


@pytest.mark.parametrize("value", [
    10, True, [], {}, b"private", "private", "SHA512-invalid", "sha256-invalid",
    "sha512-" + _sri("sha256")[7:], _sri().rstrip("="), _sri() + "=", _sri() + "?private",
    _sri("sha256", 0)[:-2] + "B=", "sha384-\ud800", "unsupported-" + _sri()[7:],
])
def test_invalid_or_noncanonical_sri_never_creates_a_digest(value):
    assert _capture(_row(integrity=value)) == (
        [_facts(integrity={})], ["npm_integrity_invalid", "npm_strong_integrity_missing"])


def test_valid_sri_tokens_survive_an_invalid_neighbor():
    assert _capture(_row(integrity=f"private-token {_sri()} sha256-123")) == (
        [_facts()], ["npm_integrity_invalid"])


@pytest.mark.parametrize("value", [None, ""])
def test_absent_material_has_explicit_gaps_but_keeps_install_script(value):
    assert _capture(_row(resolved=value, integrity=value)) == (
        [_facts(source_sha256=None, tarball_sha256=None, integrity={})],
        ["npm_integrity_missing", "npm_source_missing", "npm_strong_integrity_missing"])


@pytest.mark.parametrize("changes", [
    {"name": "wrong"}, {"version": "1.2.4"}, {"purl": "pkg:cargo/leaf@1.2.3"},
    {"name": "../leaf"}, {"version": "1.2"}, {"version": "^1.2.3"}, {"purl": _PURL + "?private=foo"},
    {"purl": None}, {"purl": []}, {"name": 1}, {"version": {}}, {"version": "1" * 257},
])
def test_only_exact_package_identity_is_accepted(changes):
    assert _capture(_row(**changes)) == ([], ["npm_identity_invalid"])


@pytest.mark.parametrize("location", [
    None, [], {}, "", "/private", "node_modules", "node_modules/../leaf", "node_modules/leaf\x00",
    "node_modules/@scope", "node_modules\\leaf", "node_modules/leaf/extra", "node_modules/leaf?secret",
    "C:/node_modules/leaf", "https://user:pass@private.invalid/node_modules/leaf",
    "node_modules/" + "a" * 215, "node_modules/x/" * 140 + "node_modules/a",
])
def test_locations_must_be_safe_installation_paths(location):
    assert _capture(_row(location=location)) == ([], ["npm_location_invalid"])


@pytest.mark.parametrize("value", [None, [], (), 3, "private", {}, {"instances": {}},
                                    {"instances": [1], "ecosystem": "pypi"}])
def test_invalid_inventory(value):
    assert npm_supply.capture(value) == ([], ["npm_inventory_invalid"])


@pytest.mark.parametrize("invalid", [
    None, "private", 1, {}, _row(link=1), _row(in_bundle={}), _row(source_kind=[]),
    _row(has_install_script="false"), _row(source_location="other"), _row(source_kind="private"),
])
def test_invalid_rows_do_not_throw(invalid):
    rows, gaps = _capture(invalid)
    assert not rows and len(gaps) == 1 and gaps[0] in {"npm_instance_invalid", "npm_location_invalid"}


def test_duplicate_locations_do_not_select_an_arbitrary_copy():
    sibling = "node_modules/alias"
    rows = (_row(), _row(location=sibling), _row(has_install_script=False))
    expected = ([_facts(location=sibling)], ["npm_location_duplicate"])
    assert _capture(*rows) == _capture(*reversed(rows)) == expected


def test_global_size_and_count_limits(monkeypatch):
    assert _capture() == ([], [])
    monkeypatch.setattr(npm_supply, "_MAX_INSTANCES", 1)
    assert _capture(_row(), _row()) == ([], ["npm_supply_limit"])
    monkeypatch.setattr(npm_supply, "_MAX_TEXT", 1)
    assert _capture(_row()) == ([], ["npm_supply_limit"])


def test_per_field_limits_do_not_hide_independent_facts():
    assert _capture(_row(resolved="x" * 4097)) == (
        [_facts(source_sha256=None, tarball_sha256=None)], ["npm_supply_limit"])
    for sri in ("a" * 4097, " ".join([_sri()] * 17)):
        assert _capture(_row(integrity=sri)) == (
            [_facts(integrity={})], ["npm_strong_integrity_missing", "npm_supply_limit"])


def test_capture_has_no_io_or_execution(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, package manager or local file access")

    inv = {"instances": [_row()], "root": "private", "issues": [{"reason": "private"}]}
    with monkeypatch.context() as environment:
        for target in ("socket.socket.connect", "subprocess.Popen", "builtins.open", "io.open", "os.open"):
            environment.setattr(target, forbidden)
        assert npm_supply.capture(inv) == ([_facts()], [])
