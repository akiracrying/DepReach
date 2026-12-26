"""Synthetic wheel ZIPs only. No package is downloaded, imported or installed."""
import hashlib
import stat
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from packaging.tags import parse_tag, sys_tags

from scripts import wheelhouse as wh


def _wheel(directory, name="depreach", version="1.0", *, dependencies=(), provides=(),
           tags="py3-none-any", build="", meta="", wheel="", root=None, remove=(), add=None):
    owner = name.replace("-", "_")
    root = root or f"{owner}-{version}.dist-info"
    path = directory / f"{owner}-{version}-{build}{tags}.whl"
    metadata = f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n"
    metadata += "".join(f"Provides-Extra: {extra}\n" for extra in provides)
    metadata += "".join(f"Requires-Dist: {req}\n" for req in dependencies)
    metadata += meta + "\nDescription and unrelated examples\nRequires-Dist: prose-only\n"
    compatibility = wheel or ("Wheel-Version: 1.0\nRoot-Is-Purelib: true\n"
                              + "".join(f"Tag: {tag}\n" for tag in sorted(parse_tag(tags), key=str)))
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for field, content in {"METADATA": metadata, "WHEEL": compatibility, "RECORD": ""}.items():
            if field not in remove:
                archive.writestr(root + "/" + field, content)
        for member, content in (add or {}).items():
            archive.writestr(member, content)
    return path


def _record(path, name, version="1.0"):
    data = path.read_bytes()
    return dict(filename=path.name, name=name, version=version, size=len(data),
                sha256=hashlib.sha256(data).hexdigest())


def _reject(directory, code=None, *, node=False, all_parsers=False):
    with pytest.raises(ValueError, match=rf"^{code or '[a-z0-9_]+'}$") as error:
        wh.inspect_wheels(directory, node=node, all_parsers=all_parsers)
    assert "private" not in str(error.value)


def test_manifest_covers_original_bytes_sorted_by_canonical_name(tmp_path):
    root = _wheel(tmp_path, "DepReach", "0.2.0.post1.dev9",
                  dependencies=("zz-pkg>=1", "alpha_namespace~=1.2"),
                  meta="Requires-Python: >=3.10, <4\n",
                  add={"demo/__init__.py": "raise AssertionError()\n", "demo/docs/": ""})
    last = _wheel(tmp_path, "zz-pkg", tags="py2.py3-none-any", build="2-")
    first = _wheel(tmp_path, "Alpha.Namespace", "1.2.3", root="alpha_namespace-1.2.3.dist-info")
    before = sorted(tmp_path.iterdir())
    expected = [_record(first, "alpha-namespace", "1.2.3"), _record(root, "depreach", "0.2.0.post1.dev9"),
                _record(last, "zz-pkg")]
    assert wh.inspect_wheels(tmp_path) == expected
    assert wh.inspect_wheels(tmp_path) == expected
    assert sorted(tmp_path.iterdir()) == before


def test_runtime_version_and_platform_markers(tmp_path):
    version = ".".join(map(str, sys.version_info[:3]))
    root = _wheel(tmp_path, dependencies=(
        f'native-wheel>=1; sys_platform == "{sys.platform}" and python_full_version == "{version}"',
        f'not-for-this-platform; sys_platform != "{sys.platform}"',
        f'not-for-this-python; python_full_version != "{version}"',
    ), meta=f"Requires-Python: =={version}\n")
    _reject(tmp_path, "missing_wheel_dependency")
    native = _wheel(tmp_path, "native-wheel", tags=str(next(sys_tags())))
    assert wh.inspect_wheels(tmp_path) == [_record(root, "depreach"), _record(native, "native-wheel")]
    _wheel(tmp_path, "not-for-this-python")
    _reject(tmp_path, "unexpected_wheel")


@pytest.mark.parametrize("native,other", [
    ("cp311-cp311-win_amd64", "cp311-cp311-win_arm64"),
    ("cp310-abi3-manylinux_2_17_x86_64", "cp310-abi3-musllinux_1_2_x86_64"),
    ("cp311-cp311-manylinux_2_17_x86_64.manylinux2014_x86_64", "cp310-cp310-manylinux_2_17_x86_64"),
])
def test_platform_specific_compatibility_and_compressed_tag_sets(tmp_path, monkeypatch, native, other):
    monkeypatch.setattr(wh.tags, "sys_tags", lambda: iter(parse_tag(native.split(".")[0])))
    path = _wheel(tmp_path, tags=native)
    assert wh.inspect_wheels(tmp_path) == [_record(path, "depreach")]
    path.unlink()
    _wheel(tmp_path, tags=other)
    _reject(tmp_path, "incompatible_wheel_tag")


def test_optional_build_number_and_folded_declaration(tmp_path):
    headers = "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\nBuild: 2b\n"
    root = _wheel(tmp_path, dependencies=('leaf>=1,\r\n <2; python_version >= "3.10"',))
    leaf = _wheel(tmp_path, "leaf", build="2b-", wheel=headers)
    assert wh.inspect_wheels(tmp_path) == [_record(root, "depreach"), _record(leaf, "leaf")]
    _wheel(tmp_path, "leaf", build="2b-", wheel=headers.replace("2b", "3"))
    _reject(tmp_path, "wheel_build_mismatch")


@pytest.mark.parametrize("build", ["1.0-", "private-", "1+2-"])
def test_invalid_build_number(tmp_path, build):
    _wheel(tmp_path, build=build)
    _reject(tmp_path, "invalid_wheel_filename")


def test_node_is_explicit_dev_is_never_selected(tmp_path):
    root = _wheel(tmp_path, provides=("node", "dev"), dependencies=(
        'tree-sitter>=0.25,<0.26; extra == "node"', 'pytest; extra == "dev"',
    ))
    assert wh.inspect_wheels(tmp_path) == [_record(root, "depreach")]
    _reject(tmp_path, "missing_wheel_dependency", node=True)
    parser = _wheel(tmp_path, "tree-sitter", "0.25.2")
    _reject(tmp_path, "unexpected_wheel")
    assert wh.inspect_wheels(tmp_path, node=True) == [_record(root, "depreach"), _record(parser, "tree-sitter", "0.25.2")]
    _wheel(tmp_path, "pytest")
    _reject(tmp_path, "unexpected_wheel", node=True)


def test_parser_profile_collects_exact_union_without_dev(tmp_path):
    _wheel(tmp_path, provides=("node", "php", "ruby", "rust", "dev"), dependencies=(
        'tree-sitter>=0.25; extra == "node"', 'tree-sitter-javascript; extra == "node"',
        'tree-sitter-typescript; extra == "node"', 'tree-sitter-php; extra == "php"',
        'tree-sitter-ruby; extra == "ruby"', 'tree-sitter-rust; extra == "rust"',
        'tree-sitter<0.26; extra == "rust"', 'pytest; extra == "dev"',
    ))
    _wheel(tmp_path, "tree-sitter", "0.25.2")
    for language in ("javascript", "typescript", "rust", "ruby"):
        _wheel(tmp_path, "tree-sitter-" + language)
    _reject(tmp_path, "missing_wheel_dependency", all_parsers=True)
    _wheel(tmp_path, "tree-sitter-php")
    assert [row["name"] for row in wh.inspect_wheels(tmp_path, all_parsers=True)] == [
        "depreach", "tree-sitter", "tree-sitter-javascript", "tree-sitter-php",
        "tree-sitter-ruby", "tree-sitter-rust", "tree-sitter-typescript",
    ]
    _reject(tmp_path, "unexpected_wheel", node=True)
    _wheel(tmp_path, "pytest")
    _reject(tmp_path, "unexpected_wheel", all_parsers=True)


@pytest.mark.parametrize("missing", ["node", "php", "ruby", "rust"])
def test_all_parsers_requires_every_declared_extra(tmp_path, missing):
    _wheel(tmp_path, provides={"node", "php", "ruby", "rust"} - {missing})
    _reject(tmp_path, "missing_wheel_extra", all_parsers=True)


def test_parser_extras_must_agree_on_shared_dependency_version(tmp_path):
    _wheel(tmp_path, provides=("node", "php", "ruby", "rust"), dependencies=(
        'tree-sitter>=0.25; extra == "node"', 'tree-sitter<0.26; extra == "ruby"',
    ))
    _wheel(tmp_path, "tree-sitter", "0.26.0")
    assert len(wh.inspect_wheels(tmp_path, node=True)) == 2
    _reject(tmp_path, "wheel_version_conflict", all_parsers=True)


@pytest.mark.parametrize("node,all_parsers", [(True, True), (1, False), (False, 1), (False, None)])
def test_parser_profiles_are_exclusive_boolean_options(tmp_path, node, all_parsers):
    _reject(tmp_path, "invalid_wheel_profile", node=node, all_parsers=all_parsers)


def test_nested_extras_requested_after_first_visit_and_cycle(tmp_path):
    _wheel(tmp_path, dependencies=("cyclonedx-python-lib", "cyclonedx-bom"))
    _wheel(tmp_path, "cyclonedx-python-lib", provides=("validation", "json-validation"), dependencies=(
        'jsonschema[format-nongpl] (>=4.25,<5) ; extra == "validation" or extra == "json-validation"',
        'not-included; extra == "xml-validation"',
    ))
    _wheel(tmp_path, "cyclonedx-bom", dependencies=("cyclonedx_python_lib[validation]>=1",))
    _wheel(tmp_path, "jsonschema", "4.26", provides=("format_nongpl",),
           dependencies=('formatter; extra == "format-nongpl"',))
    _reject(tmp_path, "missing_wheel_dependency")
    _wheel(tmp_path, "formatter", dependencies=("jsonschema[format-nongpl]>=4.25",))
    assert [row["name"] for row in wh.inspect_wheels(tmp_path)] == [
        "cyclonedx-bom", "cyclonedx-python-lib", "depreach", "formatter", "jsonschema",
    ]


def test_two_parents_activate_distinct_constraints_on_one_child(tmp_path):
    _wheel(tmp_path, dependencies=("shared[one]", "parent"))
    _wheel(tmp_path, "parent", dependencies=("shared[two]",))
    _wheel(tmp_path, "shared", provides=("one", "two"), dependencies=(
        'leaf>=1; extra == "one"', 'leaf<2; extra == "two"',
    ))
    _wheel(tmp_path, "leaf", "2.0")
    _reject(tmp_path, "wheel_version_conflict")


def test_other_parent_cannot_override_first_constraint(tmp_path):
    _wheel(tmp_path, dependencies=("shared>=1.0", "parent"))
    _wheel(tmp_path, "shared")
    _wheel(tmp_path, "parent", dependencies=("shared!=1.*",))
    _reject(tmp_path, "wheel_version_conflict")


@pytest.mark.parametrize("extra,node,all_parsers", [
    ("dev", True, False), ("dev", False, False), ("node", False, False),
    ("php", True, False), ("dev", False, True),
])
def test_cycles_cannot_select_another_root_profile(tmp_path, extra, node, all_parsers):
    _wheel(tmp_path, dependencies=("parent",), provides=("node", "php", "ruby", "rust", "dev"))
    _wheel(tmp_path, "parent", dependencies=(f"depreach[{extra}]",))
    _reject(tmp_path, "unexpected_depreach_extra", node=node, all_parsers=all_parsers)


def test_extra_must_be_declared_by_each_project(tmp_path):
    _wheel(tmp_path)
    _reject(tmp_path, "missing_wheel_extra", node=True)
    _wheel(tmp_path, dependencies=("lib[validation]",))
    _wheel(tmp_path, "lib", provides=("other",))
    _reject(tmp_path, "missing_wheel_extra")


@pytest.mark.parametrize("dependency", [
    "lib @ https://private.invalid/archive.zip",
    "lib @ file:///private.whl",
    "lib @ git+https://private.invalid/repo",
    'lib @ https://private.invalid/file ; extra == "dev"',
    'lib @ https://private.invalid/file ; python_version < "2"',
])
def test_no_direct_url_even_if_inactive(tmp_path, dependency):
    _wheel(tmp_path, dependencies=("lib",))
    _wheel(tmp_path, "lib", dependencies=(dependency,))
    _reject(tmp_path, "direct_url_dependency")


@pytest.mark.parametrize("text", [
    "-r private.txt", "git+https://private.invalid/repo", "lib @ ", "lib>=private",
    'lib; unknown_environment_name == "private"', "lib # private", "private==", "\x00",
])
def test_invalid_dependency_is_not_silently_discarded(tmp_path, text):
    _wheel(tmp_path, dependencies=(text,))
    _reject(tmp_path)


def test_missing_root_or_unreachable_cycle(tmp_path):
    _reject(tmp_path, "missing_depreach")
    _wheel(tmp_path, "first", dependencies=("second",))
    _wheel(tmp_path, "second", dependencies=("first",))
    _reject(tmp_path, "missing_depreach")
    _wheel(tmp_path)
    _reject(tmp_path, "unexpected_wheel")


@pytest.mark.parametrize("owner,alias,version", [
    ("depreach", "DepReach", "2.0"),
    ("leaf-lib", "leaf.lib", "2.0"),
    ("leaf-lib", "leaf_lib", "1.0"),
])
def test_duplicate_wheel_even_for_same_version(tmp_path, owner, alias, version):
    _wheel(tmp_path, owner)
    _wheel(tmp_path, alias, version, build="1-")
    _reject(tmp_path, "duplicate_wheel_project")


@pytest.mark.parametrize("headers", [
    "Metadata-Version: 2.1\n", "Name: private\n", "Version: 1.0\n",
    "Requires-Python: >=3\nRequires-Python: >=3\n", "Requires-Python: private\n",
    "Provides-Extra: a-b\nProvides-Extra: a_b\n", "Provides-Extra: @private\n",
    "Requires: private\n", "private malformed header\n", "Requires-Dist: \n",
])
def test_malformed_headers(tmp_path, headers):
    _wheel(tmp_path, meta=headers)
    _reject(tmp_path)


@pytest.mark.parametrize("spec", [">=99", "<2", "!=3.*", ","])
def test_transitive_python_version_checked(tmp_path, spec):
    _wheel(tmp_path, dependencies=("lib",))
    _wheel(tmp_path, "lib", meta=f"Requires-Python: {spec}\n")
    _reject(tmp_path, "incompatible_requires_python")


@pytest.mark.parametrize("root", [
    "private-1.0.dist-info", "depreach-2.0.dist-info", "depreach-1.dist-info",
    "private.dist-info", "foo/depreach-1.0.dist-info", "depreach-1.0.egg-info",
])
def test_directory_identity(tmp_path, root):
    _wheel(tmp_path, root=root)
    _reject(tmp_path)


@pytest.mark.parametrize("name,version", [("private", "1.0"), ("depreach", "2.0")])
def test_metadata_identity_independent_of_directory(tmp_path, name, version):
    path = _wheel(tmp_path, name, version, root="depreach-1.0.dist-info")
    path.rename(path.with_name("depreach-1.0-py3-none-any.whl"))
    _reject(tmp_path, "wheel_identity_mismatch")


@pytest.mark.parametrize("field", ["METADATA", "WHEEL", "RECORD"])
def test_missing_member(tmp_path, field):
    _wheel(tmp_path, remove=(field,))
    _reject(tmp_path, "incomplete_wheel")


@pytest.mark.parametrize("tag", ["py2-none-any", "cp311-cp311-win_amd64", "py2.py3-none-any", "bad"])
def test_internal_compatibility_tag_must_match_filename(tmp_path, tag):
    _wheel(tmp_path, wheel=f"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: {tag}\n")
    _reject(tmp_path)


@pytest.mark.parametrize("member", [
    "/private", "test/../private", "../private", "C:/private", "foo//private", "foo./private",
    "other-1.0.dist-info/WHEEL", "depreach-1.0.dist-info/metadata",
])
def test_unsafe_duplicate_and_extra_archive_paths(tmp_path, member):
    _wheel(tmp_path, add={member: b""})
    _reject(tmp_path)


@pytest.mark.parametrize("mode", [stat.S_IFLNK, stat.S_IFSOCK, stat.S_IFCHR, stat.S_IFIFO, stat.S_IFDIR])
def test_links_and_special_archive_members(tmp_path, mode):
    member = zipfile.ZipInfo("private")
    member.external_attr = (mode | 0o644) << 16
    _wheel(tmp_path, add={member: b"target"})
    _reject(tmp_path, "unsafe_wheel_member")


@pytest.mark.parametrize("member", [
    "private.PTH", "sitecustomize.py", "usercustomize/__init__.py", "pip/__init__.py", "pip.py",
    "depreach-1.0.data/purelib/sitecustomize.py", "depreach-1.0.data/platlib/pip/main.py",
])
def test_startup_files_and_pip_shadows(tmp_path, member):
    _wheel(tmp_path, add={member: b""})
    _reject(tmp_path, "unsafe_wheel_startup")


def test_pip_distribution(tmp_path):
    _wheel(tmp_path, dependencies=("pip",))
    _wheel(tmp_path, "Pip")
    _reject(tmp_path, "unsafe_wheel_startup")


@pytest.mark.parametrize("filename", [
    "notes.txt", "private.whl", "private.tar.gz", "private-1.0-py3-none-any.whl", "private name.whl",
])
def test_only_valid_wheels_allowed(tmp_path, filename):
    _wheel(tmp_path)
    (tmp_path / filename).write_bytes(b"private")
    _reject(tmp_path)


def test_non_flat_directory(tmp_path):
    _wheel(tmp_path)
    (tmp_path / "subdirectory").mkdir()
    _reject(tmp_path, "unsafe_wheel_file")


def test_missing_or_non_directory(tmp_path):
    _reject(tmp_path / "private", "unreadable_wheelhouse")
    path = _wheel(tmp_path)
    _reject(path, "unsafe_wheelhouse")
    _reject(tmp_path / ".." / tmp_path.name, "unsafe_wheelhouse")


@pytest.mark.parametrize("target,change", [
    ("file", {"st_nlink": 2}),
    ("file", {"st_mode": stat.S_IFLNK}),
    ("file", {"st_file_attributes": stat.FILE_ATTRIBUTE_REPARSE_POINT}),
    ("directory", {"st_mode": stat.S_IFLNK}),
    ("parent", {"st_file_attributes": stat.FILE_ATTRIBUTE_REPARSE_POINT}),
])
def test_linked_directory_and_file(tmp_path, monkeypatch, target, change):
    # Provide stat results without requiring permission to create NTFS links.
    folder = tmp_path / "wheels"
    folder.mkdir()
    root = _wheel(folder)
    affected = {"file": root, "directory": folder, "parent": tmp_path}[target]
    original = Path.lstat

    def inspect(path):
        info = original(path)
        if path != affected:
            return info
        attrs = {"st_mode": info.st_mode, "st_nlink": info.st_nlink}
        return SimpleNamespace(**(attrs | change))

    monkeypatch.setattr(Path, "lstat", inspect)
    _reject(folder, "unsafe_wheel_file" if target == "file" else "unsafe_wheelhouse")


@pytest.mark.parametrize("constant,code", [
    ("_MAX_TOTAL", "wheelhouse_limit"), ("_MAX_WHEELS", "wheelhouse_limit"),
    ("_MAX_WHEEL", "wheelhouse_limit"), ("_MAX_MEMBERS", "wheel_archive_limit"),
    ("_MAX_EXPANDED", "wheel_archive_limit"), ("_MAX_METADATA", "wheel_metadata_limit"),
    ("_MAX_REQUIREMENTS", "wheel_dependency_limit"), ("_MAX_CHECKS", "wheel_dependency_limit"),
])
def test_archive_and_graph_budgets(tmp_path, monkeypatch, constant, code):
    _wheel(tmp_path, dependencies=("one", "two"))
    _wheel(tmp_path, "one")
    _wheel(tmp_path, "two")
    monkeypatch.setattr(wh, constant, 1)
    _reject(tmp_path, code)
