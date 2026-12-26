"""Pure data tests for a small universal uv resolution. No uv, registry or build."""
from copy import deepcopy
from hashlib import blake2b, sha256
import re

import pytest

from scripts.uv_contract import Blocked, validate_delta, validate_lock


_PYPI = "https://pypi.org/simple"
_TIME = "2025-01-02T03:04:05.123Z"
_OLD, _NEW = "1.2.0", "1.2.1"


@pytest.fixture(autouse=True)
def forbid_external_access(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("the contract cannot execute a project or access a registry")

    for path in ("subprocess.Popen", "socket.socket.connect", "requests.Session.request", "os.system"):
        monkeypatch.setattr(path, forbidden)


def _file(name, version, kind):
    suffix = ".tar.gz" if kind == "sdist" else "-py3-none-any.whl"
    filename = f"{name.replace('-', '_')}-{version}{suffix}"
    content = f"authored {filename}".encode()
    key = blake2b(content, digest_size=32).hexdigest()
    return {"packagetype": kind, "filename": filename, "size": len(content), "yanked": False,
            "url": f"https://files.pythonhosted.org/packages/{key[:2]}/{key[2:4]}/{key[4:]}/{filename}",
            "digests": {"sha256": sha256(content).hexdigest(), "blake2b_256": key},
            "requires_python": ">=3.9", "upload_time_iso_8601": "2025-01-02T03:04:05.123999Z"}


def _inline(row):
    return (f'{{ url = "{row["url"]}", hash = "sha256:{row["digests"]["sha256"]}", '
            f'size = {row["size"]}, upload-time = "{_TIME}" }}')


def _inputs(version=_OLD, *, direct=False, other="2.0", count=None):
    versions = {"first-lib": "1.0", "leaf": version, "other": other}
    constraints = {"first-lib": ["Leaf~=1.2"], "other": ["leaf>=1.2,<1.5"], "leaf": []}
    if count is not None:
        versions = {f"demo{i}": "1" for i in range(count)}
        constraints = {name: [] for name in versions}
    roots = sorted(versions.keys() - (set() if direct else {"leaf"}))
    refs = ", ".join(f'{{ name = "{n}" }}' for n in roots)
    declarations = ", ".join(f'"{n}>=1"' for n in roots)
    metadata = ", ".join(f'{{ name = "{n}", specifier = ">=1" }}' for n in roots)
    project = f'''[project]
name = "demo-app"
version = "0.1.0"
requires-python = ">=3.11,<3.12"
dependencies = [{declarations}]
'''
    lock = f'''version = 1
revision = 5
requires-python = "==3.11.*"

[[package]]
name = "demo-app"
version = "0.1.0"
source = {{ virtual = "." }}
dependencies = [{refs}]

[package.metadata]
requires-dist = [{metadata}]
'''
    releases = {}
    for name, value in versions.items():
        sdist, wheel = [_file(name, value, kind) for kind in ("sdist", "bdist_wheel")]
        releases[name] = {"info": {"name": name.upper().replace("-", "_"), "version": value,
                                   "yanked": False, "requires_python": ">=3.8", "requires_dist": constraints[name]},
                          "urls": [wheel, sdist]}
        deps = 'dependencies = [{ name = "leaf" }]\n' if constraints[name] else ""
        lock += f'''
[[package]]
name = "{name}"
version = "{value}"
source = {{ registry = "{_PYPI}" }}
{deps}sdist = {_inline(sdist)}
wheels = [
    {_inline(wheel)},
]
'''
    return lock.encode(), project.encode(), releases


def _validate(raw, project, releases):
    before = deepcopy(releases)
    seen = []

    def lookup(name, version):
        assert name not in seen
        seen.append(name)
        return releases.get(name)

    result = validate_lock(raw, project, lookup_release=lookup)
    assert sorted(seen) == sorted(releases)
    assert releases == before
    return result


def _refuse(raw, project, releases=None, *, reason=None):
    def lookup(name, version):
        if releases is None:
            pytest.fail("local schema and graph checks must precede every lookup")
        return releases.get(name)

    with pytest.raises(Blocked) as error:
        validate_lock(raw, project, lookup_release=lookup)
    code = error.value.reason
    assert code == str(error.value) and re.fullmatch(r"[a-z_]{1,64}", code)
    assert "private" not in code and (reason is None or code == reason)


def _delta(old, new, name="leaf", target=_NEW):
    return validate_delta(_validate(*old), _validate(*new), old[0], new[0], name, target)


@pytest.mark.parametrize("direct", [True, False])
def test_one_upgrade_is_allowed_with_two_parents_and_optionally_a_root_constraint(direct):
    old, new = _inputs(direct=direct), _inputs(_NEW, direct=direct)
    names = ["first-lib", "leaf", "other"] if direct else ["first-lib", "other"]
    assert _validate(*old) == {
        "versions": {"first-lib": "1.0", "leaf": _OLD, "other": "2.0"},
        "edges": {"first-lib": ["leaf"], "leaf": [], "other": ["leaf"]}, "direct": names,
    }
    assert _delta(old, new) is None


def test_nonleaf_direct_upgrade_can_preserve_all_transitive_edges():
    assert _delta(_inputs(), _inputs(other="2.1"), "other", "2.1") is None


def test_unchanged_unbounded_root_and_alternative_minor():
    raw, project, rows = _inputs()
    raw = raw.replace(b', specifier = ">=1"', b"").replace(b"3.11.*", b"3.12.*")
    project = project.replace(b'>=1"', b'"').replace(b">=3.11,<3.12", b">=3.12,<3.13")
    assert _validate(raw, project, rows)["direct"] == ["first-lib", "other"]


@pytest.mark.parametrize("name", ["first-lib", "other"])
def test_each_parent_constrains_the_same_shared_leaf(name):
    old, new = _inputs(), _inputs(_NEW)
    for data in (old, new):
        data[2][name]["info"]["requires_dist"] = ["leaf>=1,<1.2.1"]
    assert _validate(*old)["versions"]["leaf"] == _OLD
    _refuse(*new, reason="dependency_version_conflict")


def test_direct_version_constraint_cannot_be_ignored():
    raw, project, records = _inputs(_NEW, direct=True)
    raw = raw.replace(b'"leaf", specifier = ">=1"', b'"leaf", specifier = "==1.2.0"')
    project = project.replace(b"leaf>=1", b"leaf==1.2.0")
    _refuse(raw, project, reason="dependency_version_conflict")


@pytest.mark.parametrize("field", [
    "[tool.uv]", "[tool.other]", "[build-system]", "[dependency-groups]", "[project.optional-dependencies]",
    "[project.scripts]", "[tool.uv.sources]", "[tool.uv.workspace]", "[[tool.uv.index]]",
    'readme = "private"', 'dynamic = ["dependencies"]', 'scripts = {a="private"}', "unknown = true",
])
def test_no_extra_manifest_sections_or_dynamic_fields(field):
    raw, project, _ = _inputs()
    _refuse(raw, project + field.encode(), reason="unsupported_manifest")


@pytest.mark.parametrize("dependency", [
    "first-lib @ https://private.invalid/a.whl", "first-lib @ file:///private", "first-lib[fast]",
    "first-lib; sys_platform == 'linux'", "first-lib===1.0", "first-lib>=1rc1", "first-lib==1.0+build",
    "first-lib>>>1", "first-lib>=2", "first-lib", "first-lib>=0", "other>=1", "missing", "../private",
])
def test_mismatched_metadata_or_dynamic_requirements_block_locally(dependency):
    raw, project, _ = _inputs()
    _refuse(raw, project.replace(b"first-lib>=1", dependency.encode()))


@pytest.mark.parametrize(("old", "new"), [
    ('version = 1\n', 'version = true\n'), ('revision = 5', 'revision = 3'), ('revision = 5', 'revision = 5.0'),
    ('revision = 5', 'revision = 5\noptions = {}'), ('revision = 5', 'revision = 5\nresolution-markers = []'),
    ('virtual = "."', 'editable = "."'), ('virtual = "."', 'virtual = "../private"'),
    ('"demo-app"', '"other-app"'), ('"0.1.0"', '"0.2.0"'), ('"leaf"\nversion', '"other"\nversion'),
    ('"leaf"\nversion', '"Leaf"\nversion'), ('"leaf"\nversion', '"leaf"\ndev-dependencies = {}\nversion'),
    ('"leaf"\nversion', '"leaf"\nresolution-markers = []\nversion'),
    ('name = "leaf" }]', 'name = "leaf", source = {url = "private"} }]'),
    ('name = "leaf" }]', 'name = "leaf", version = "1.2.0" }]'),
    ('name = "leaf" }]', 'name = "leaf", extra = ["other"] }]'),
    ('name = "leaf" }]', 'name = "leaf", marker = "private" }]'),
    ('name = "leaf" }]', 'name = "absent" }]'), ('name = "leaf" }]', 'name = "first-lib" }]'),
    ('name = "leaf" }]', 'name = "leaf" }, {name = "leaf"}]'),
    ('specifier = ">=1"', 'specifier = ">=0"'), ('specifier = ">=1"', 'url = "private"'),
    ('[package.metadata]', '[package.metadata]\nrequires-dev = {}'),
    ('"1.2.0"', '"1.2.0rc1"'), ('"1.2.0"', '"1.02.0"'), ('"1.2.0"', '"1.2.0+local"'),
    ('"1.2.0"', '"' + "1" * 81 + '"'), ('"1.2.0"', '[]'),
    (_PYPI, "https://pypi.org/simple/"), (_PYPI, "https://private:p@pypi.org/simple"),
    (_PYPI, "https://private.invalid/simple"), ('registry = ', 'git = '), ('registry = ', 'path = '),
    ('registry = ', 'directory = '), ('registry = ', 'url = '), ('registry = ', 'extra = 1, registry = '),
    ('wheels = [', 'wheels = [{ url = "private" },'), ('sdist = {', 'sdist = { path = "private",'),
    ('version = 1\n', 'version = 1\nversion = 1\n'),
])
def test_unknown_lock_shapes_and_invalid_local_coordinates_are_not_proposed(old, new):
    raw, project, _ = _inputs()
    assert old.encode() in raw
    _refuse(raw.replace(old.encode(), new.encode(), 1), project)


def test_disconnected_external_package_is_not_omitted_from_validation():
    raw, project, _ = _inputs()
    _refuse(raw.replace(b'dependencies = [{ name = "leaf" }]\n', b""), project, reason="dependency_graph_mismatch")


@pytest.mark.parametrize("size", [0, 1, 63, 64])
def test_package_limits_before_any_lookup(size):
    data = _inputs(count=size)
    if 1 <= size <= 63:
        assert len(_validate(*data)["versions"]) == size
    else:
        _refuse(*data[:2])


@pytest.mark.parametrize("index", [0, 1])
@pytest.mark.parametrize("bad", [b"", b"\xff", b"\0", b"[[[", b" " * (1024 * 1024 + 1)])
def test_toml_inputs_are_bounded_and_parser_messages_never_escape(index, bad):
    data = list(_inputs()[:2])
    data[index] = bad
    _refuse(*data)


@pytest.mark.parametrize("value", [
    ">=3.11", "<3.12", "==3.11", "==3.12.*", "==3.*", ">=3.11.1,<3.12",
    ">=3.10,<3.12", ">=3.11,<3.12,!=3.11.3", "~=3.11", "private",
])
def test_manifest_and_lock_must_describe_the_same_whole_minor(value):
    raw, project, _ = _inputs()
    _refuse(raw, project.replace(b">=3.11,<3.12", value.encode()), reason="unsupported_python_range")


@pytest.mark.parametrize("spec", [
    ">=3.9", ">=3.8,<4", "~=3.11.0", "==3.11.*", "==3.*", ">=3.11.0,<3.12",
    ">=3.9,!=3.10.*,!=3.12.1", ">3.10.1", "<=3.12.0",
])
def test_release_supporting_the_entire_minor_is_accepted(spec):
    raw, project, docs = _inputs()
    docs["leaf"]["info"]["requires_python"] = spec
    assert _validate(raw, project, docs)["versions"]["leaf"] == _OLD


@pytest.mark.parametrize("location", ["info", 0, 1])
@pytest.mark.parametrize("spec", [
    ">=3.12", ">=3.11.1", ">3.11", "<=3.11.99", "==3.11", "==3.11.0.*", "!=3.11.25",
    ">=3.8,!=3.11.7.*", "!=3.11.*", "~=3.10.0", "3.11", "private", None, "",
])
def test_release_and_both_files_must_cover_every_patch(location, spec):
    data = _inputs()
    release = data[2]["other"]
    item = release["info"] if location == "info" else release["urls"][location]
    item["requires_python"] = spec
    _refuse(*data, reason="incompatible_requires_python")


@pytest.mark.parametrize("changes,reason", [
    ({"name": "other"}, "release_identity_mismatch"), ({"version": "1.2.0.0"}, "release_identity_mismatch"),
    ({"yanked": True}, "yanked_release"), ({"yanked": 0}, "yanked_release"),
    ({"requires_dist": None}, "missing_requires_dist"), ({"requires_dist": ["other"]}, "dependency_graph_mismatch"),
    ({"requires_dist": ["other @ file:///private"]}, "unsupported_dependency"),
    ({"requires_dist": ["other; extra == 'private'"]}, "unsupported_dependency"),
    ({"requires_dist": ["other[private]"]}, "unsupported_dependency"),
    ({"requires_dist": [{"name": "private"}]}, "unsupported_dependency"),
])
def test_release_identity_graph_and_conditions_must_be_proven(changes, reason):
    data = _inputs()
    data[2]["leaf"]["info"].update(changes)
    _refuse(*data, reason=reason)


@pytest.mark.parametrize("index", [0, 1])
@pytest.mark.parametrize("key,value", [
    ("yanked", True), ("yanked", None), ("size", 0), ("size", True), ("size", 1.0), ("size", 123456),
    ("url", "https://private.invalid/path"), ("filename", "private.whl"),
    ("upload_time_iso_8601", "2025-01-02T03:04:05.124000Z"), ("upload_time_iso_8601", "private"),
    ("packagetype", []), ("digests", {"sha256": "f" * 64}), ("digests", {"sha256": "F" * 64}),
    ("digests", {"md5": "x"}), ("digests", None),
])
def test_every_release_artifact_is_bound_to_the_corresponding_lock_record(index, key, value):
    data = _inputs()
    data[2]["first-lib"]["urls"][index][key] = value
    _refuse(*data)


@pytest.mark.parametrize("index", [0, 1])
def test_disagreeing_content_address_or_duplicate_artifacts_are_rejected(index):
    data = _inputs()
    files = data[2]["leaf"]["urls"]
    files[index]["digests"]["blake2b_256"] = "0" * 64
    _refuse(*data, reason="artifact_mismatch")
    data = _inputs()
    files = data[2]["leaf"]["urls"]
    files[1 - index] = files[index]
    _refuse(*data, reason="invalid_release_artifacts")
    files.pop()
    _refuse(*data, reason="invalid_release_artifacts")


@pytest.mark.parametrize("old,new", [
    ("files.pythonhosted.org/", "files.pythonhosted.org.private/"), ("https://files.", "http://files."),
    ("files.pythonhosted.org/", "private@files.pythonhosted.org/"), ("/packages/", "/packages/../"),
    ("leaf-1.2.0.tar.gz", "other-1.2.0.tar.gz"), ("leaf-1.2.0.tar.gz", "leaf-1.2.1.tar.gz"),
    ("leaf-1.2.0.tar.gz", "leaf-1.2.0.zip"), ("leaf-1.2.0.tar.gz", "leaf-1.2.0.tar.gz#private"),
    ("leaf-1.2.0-py3", "other-1.2.0-py3"), ("leaf-1.2.0-py3", "leaf-1.2.1-py3"),
    ("-py3-none-any", "-cp311-none-any"), ("-none-any", "-none-linux_x86_64"),
    ("sha256:", "sha512:"), (_TIME, "2025-02-30T00:00:00.123Z"), (_TIME, "2025-01-02T03:04:05.1234Z"),
])
def test_noncanonical_sources_and_wrong_package_filenames_fail_before_lookup(old, new):
    raw, project, _ = _inputs()
    assert old.encode() in raw
    _refuse(raw.replace(old.encode(), new.encode(), 1), project, reason="artifact_mismatch")


def test_upload_time_is_nonrounded_utc_milliseconds():
    raw, project, docs = _inputs()
    raw = raw.replace(b".123Z", b".1Z")
    for release in docs.values():
        for item in release["urls"]:
            item["upload_time_iso_8601"] = "2025-01-02T03:04:05.100999Z"
    assert _validate(raw, project, docs)["versions"]["leaf"] == _OLD


def test_absent_record_and_transport_failure_are_distinct():
    data = _inputs()
    del data[2]["other"]
    _refuse(*data, reason="missing_release_metadata")

    def failed(*args):
        raise ValueError("provider unavailable")

    with pytest.raises(ValueError, match="provider unavailable"):
        validate_lock(*data[:2], lookup_release=failed)


@pytest.mark.parametrize("new,other,name,expected", [
    (_OLD, "2.0", "leaf", _OLD), ("1.1.0", "2.0", "leaf", "1.1.0"),
    (_NEW, "2.0", "leaf", "1.2.2"), (_NEW, "2.0", "other", _NEW),
    (_NEW, "2.1", "leaf", _NEW), (_NEW, "2.0", "missing", _NEW),
])
def test_delta_must_be_the_exact_requested_upgrade(new, other, name, expected):
    replacement = _inputs(new, other=other)
    if new == "1.1.0":
        replacement[2]["first-lib"]["info"]["requires_dist"] = ["leaf>=1"]
        replacement[2]["other"]["info"]["requires_dist"] = ["leaf>=1"]
    with pytest.raises(Blocked, match="^unexpected_lock_delta$"):
        _delta(_inputs(), replacement, name, expected)


def test_valid_but_different_root_and_graph_are_not_the_requested_change():
    old = _inputs()
    with pytest.raises(Blocked, match="^unexpected_lock_delta$"):
        _delta(old, _inputs(_NEW, direct=True))
    raw, project, rows = _inputs(_NEW)
    changed = (raw.replace(b"0.1.0", b"0.1.1"), project.replace(b"0.1.0", b"0.1.1"), rows)
    with pytest.raises(Blocked, match="^unexpected_lock_delta$"):
        _delta(old, changed)


def test_changed_parent_edge_is_blocked_even_if_the_pin_set_and_both_locks_are_valid():
    raw, project, rows = _inputs(_NEW)
    raw = raw.replace(b'dependencies = [{ name = "leaf" }]', b'dependencies = [{ name = "other" }]', 1)
    rows["first-lib"]["info"]["requires_dist"] = ["other>=1"]
    new = (raw, project, rows)
    assert _validate(*new)["edges"]["first-lib"] == ["other"]
    with pytest.raises(Blocked, match="^unexpected_lock_delta$"):
        _delta(_inputs(), new)


def test_root_bounds_cannot_change_even_if_both_accept_the_new_version():
    old = _inputs()
    raw, project, rows = _inputs(_NEW)
    # Both bounds accept the selected version. Rewriting the root is outside
    # the scope of the lock update even if the package graph looks identical.
    changed = (raw.replace(b'specifier = ">=1"', b'specifier = ">=0"'),
               project.replace(b'>=1"', b'>=0"'), rows)
    assert _validate(*changed) == _validate(raw, project, rows)
    with pytest.raises(Blocked, match="^unexpected_lock_delta$"):
        _delta(old, changed)


def test_package_reordering_is_not_an_allowed_change_but_layout_is_not_semantic():
    old = _inputs()
    raw, project, rows = _inputs(_NEW)
    header, root, first, leaf, other = raw.split(b"[[package]]")
    reordered = b"[[package]]".join([header, root, leaf, first, other])
    assert _validate(reordered, project, rows) == _validate(raw, project, rows)
    with pytest.raises(Blocked, match="^unexpected_lock_delta$"):
        _delta(old, (reordered, project, rows))
    assert _delta(old, (raw.replace(b"\n", b"\r\n"), project, rows)) is None


@pytest.mark.parametrize("old,new", [
    ("leaf-1.2.0-py3-none-any.whl", "leaf-1.2.0-cp311-none-any.whl"),
    ("leaf-1.2.0.tar.gz", "leaf-1.2.0.zip"),
])
def test_agreement_with_index_does_not_authorize_an_unsupported_artifact(old, new):
    raw, project, docs = _inputs()
    for row in docs["leaf"]["urls"]:
        row["filename"] = row["filename"].replace(old, new)
        row["url"] = row["url"].replace(old, new)
    _refuse(raw.replace(old.encode(), new.encode()), project, docs, reason="artifact_mismatch")


@pytest.mark.parametrize("kind", [0, 1])
def test_delta_rejects_reused_or_unrelated_artifact_replacements(kind):
    old = _inputs()
    raw, project, rows = _inputs(_NEW)
    for name in ("other", "leaf"):
        replacement = deepcopy(rows)
        item = replacement[name]["urls"][kind]
        before = item["digests"]["sha256"]
        after = old[2]["leaf"]["urls"][kind]["digests"]["sha256"] if name == "leaf" else "0" * 64
        item["digests"]["sha256"] = after
        changed = (raw.replace(before.encode(), after.encode()), project, replacement)
        with pytest.raises(Blocked, match="^unexpected_lock_delta$"):
            _delta(old, changed)


def test_delta_recomputes_projection_and_rejects_malformed_toml():
    old, new = _inputs(), _inputs(_NEW)
    before, after = _validate(*old), _validate(*new)
    for raw, updated, actual in [(old[0], new[0], {**after, "direct": []}), (b"[", new[0], after),
                                 (old[0], b"private", after)]:
        with pytest.raises(Blocked, match="^unexpected_lock_delta$"):
            validate_delta(before, actual, raw, updated, "leaf", _NEW)
