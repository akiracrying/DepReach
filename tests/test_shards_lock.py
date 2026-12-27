"""Shards metadata alone establishes neither a dependency graph nor a public origin."""
import pytest

from scripts.shards_lock import manifest, matches, read, validate


_HEADER = "version: 2.0\nshards:\n"
_ROOT = "name: example-kit\nversion: 1.0.0\n"
_LEAF = "  leaf:\n    git: https://github.com/acme/leaf.git\n    version: 1.2.3\n"
_COMMIT = "4" * 40


@pytest.mark.parametrize("line_end", ["\n", "\r\n"])
def test_read_flat_git_and_path_selection(line_end):
    text = (_HEADER + _LEAF + "\n"
            "  legacy_2:\n    git: ssh://private.invalid/team/repo.git\n"
            f"    version: '2.0.0+git.commit.{_COMMIT}'\n"
            "  tools:\n    path: ../local\n    version: 0.1.0\n")
    assert read(text.replace("\n", line_end).encode()) == {
        "leaf": {"git": "https://github.com/acme/leaf.git", "path": None, "version": "1.2.3", "commit": None},
        "legacy_2": {"git": "ssh://private.invalid/team/repo.git", "path": None, "version": "2.0.0", "commit": _COMMIT},
        "tools": {"git": None, "path": "../local", "version": "0.1.0", "commit": None},
    }


def test_preserve_text_and_distinguish_release_from_commit():
    assert read(b"version: '2.0'\nshards: {}\n") == {}
    lock = (_HEADER + _LEAF.replace("leaf:", "on:") + _LEAF.replace("leaf:", "true:")).encode()
    assert set(read(lock)) == {"on", "true"}
    assert read((_HEADER + _LEAF).encode())["leaf"]["commit"] is None


def test_source_scope_and_selector_projection():
    root = _ROOT + """# A comment on an ordinary manifest is harmless.
crystal: '>= 1.0.0'
license: MIT
description: Example façade
authors: [Example]
targets:
  app:
    main: src/main.cr
libraries: {example: '1.0'}
executables: [app]
dependencies:
  adapter:
    github: Acme/Lib
    version: ">= 1.0.0, < 2.0.0" # production only
  preview:
    git: http://www.github.com/Acme/Lib
    branch: releases/current
  binary:
    git: https://github.com/acme/lib.git
    tag: v1.0.0
  builtin:
    path: ../private
development_dependencies:
  support:
    github: acme/lib
    commit: """ + _COMMIT
    source = {"git": "https://github.com/acme/lib.git", "path": None}
    assert manifest(root.encode("utf-8-sig")) == {
        "name": "example-kit", "version": "1.0.0",
        "dependencies": {
            "adapter": {**source, "kind": "version", "value": ">= 1.0.0, < 2.0.0"},
            "preview": {"git": "http://www.github.com/Acme/Lib", "path": None,
                        "kind": "branch", "value": "releases/current"},
            "binary": {**source, "kind": "tag", "value": "v1.0.0"},
            "builtin": {"git": None, "path": "../private", "kind": "default", "value": ""},
        },
        "development_dependencies": {"support": {**source, "kind": "commit", "value": _COMMIT}},
    }


def test_omitted_requirement_is_distinct_from_explicit_wildcard():
    spec = _ROOT + "dependencies:\n  a: {github: acme/a}\n  b: {github: acme/b, version: '*'}\n"
    deps = manifest(spec.encode())["dependencies"]
    assert (deps["a"]["kind"], deps["a"]["value"]) == ("default", "")
    assert (deps["b"]["kind"], deps["b"]["value"]) == ("version", "*")
    assert manifest(_ROOT.encode())["development_dependencies"] == {}


@pytest.mark.parametrize(("version", "requirement", "result"), [
    ("1.2.0", "*", True), ("1.2.0", "1.2", True), ("1.2.1", "1.2", False),
    ("10.0.0", "> 2.10.3", True), ("1.2.3", ">=1.2.3, <2, != 1.3", True),
    ("1.2.3", ">=1.2.3, <2, != 1.2.3", False), ("1.0.0", "=1", True),
    ("0.0.9", ">= 0.0.10", False), ("1.0.0", "< 1", False), ("1.0.0", "<=1", True),
    ("1.0.0", ">1", False), ("1.2.1", "1.2.1, <1.0.0", False),
    ("1.2.3", "~> 1.2.3", True), ("1.2.2", "~> 1.2.3", False), ("1.3.0", "~> 1.2.3", False),
    ("1.9.9", "~>1.2", True), ("1.1.9", "~>1.2", False), ("2.0.0", "~>1.2", False),
    ("1.3.0", "~> 1", True), ("10.2.0", "~> 1", False), ("1.20.0", "~> 1.2.0", False),
    ("0.9.9", "~> 0.1", True), ("0.9.9", "~> 0.1.0", False),
])
def test_numeric_constraints(version, requirement, result):
    validate("app", version, "version", requirement)
    assert matches(version, requirement) is result


@pytest.mark.parametrize("requirement", [
    "01.2.3", "^1", "", "1.2.*", "< 1.2 || > 2.0", "1.2.0-beta", "1+build", "~>", "1.,2",
    "1.0.0,", ",1", "1,,2", "*,2", "1.0.0 || 2.0.0", "0.0.0.0", ">= 1.0.0, ?",
    "1.0.0, " + "1," * 16 + "1", "1.0.0" + " " * 252, "\t1", "1\n", "𝟏.0.0", True, None, {},
])
def test_invalid_bounds_are_never_silently_removed(requirement):
    with pytest.raises(ValueError):
        validate("app", "1.0.0", "version", requirement)
    with pytest.raises(ValueError):
        matches("0.0.0", requirement)


@pytest.mark.parametrize("version", [
    "1", "1.2", "1.2.3.4", "1.02.3", "1.0.0+meta", "1.2.0-pre", " 1.2.3",
    "1000000000.1.1", "１.0.0", "0.0.0+git.commit." + _COMMIT,
])
def test_only_stable_versions_as_manifest_or_reviewed_identity(version):
    with pytest.raises(ValueError):
        manifest(f"name: app\nversion: '{version}'\n".encode())
    with pytest.raises(ValueError):
        matches(version, "*")
    with pytest.raises(ValueError):
        validate("app", version, "default", "")


@pytest.mark.parametrize(("key", "value"), [
    ("tag", "../x"), ("branch", "topic//other"), ("branch", "./dev"), ("tag", "tags/v1.lock"),
    ("branch", "A@{1}"), ("branch", "-x"), ("tag", "demo+."), ("tag", ""), ("branch", "a/.x/y"),
    ("branch", "a/"), ("branch", "a" * 256), ("branch", "a b"), ("commit", "0" * 40),
    ("commit", "A" * 40), ("commit", "a" * 7), ("commit", "g" * 40), ("commit", "a" * 41),
    ("tag", None), ("ref", _COMMIT), ("default", "1.0.0"), ("branch", []), ([], "demo"),
])
def test_reject_ambiguous_ref(key, value):
    with pytest.raises(ValueError):
        validate("app", "1.0.0", key, value)


@pytest.mark.parametrize("name", ["", "-", "-x", "a.b", "a/b", "X", "a" * 101, "例", "team:user", True])
def test_shard_name_validation(name):
    with pytest.raises(ValueError):
        validate(name, "1.0.0", "default", "")


@pytest.mark.parametrize("data", [
    "version: 1.0\nshards: {}", "shards: {}\nversion: 2.0", "version: 2.0\nshards: []", _HEADER,
    _HEADER + _LEAF + _LEAF, _HEADER + _LEAF + "overrides: false",
    "# NOTICE: This lockfile contains some overrides from x\n" + _HEADER + _LEAF,
    _HEADER + _LEAF.replace("leaf:", "leaf: # Overridden"),
    _HEADER + _LEAF.replace("git:", "github:"), _HEADER + _LEAF + "    path: ../demo",
    _HEADER + _LEAF.replace("1.2.3", "1.2.3+git.commit." + "0" * 40),
    _HEADER + _LEAF.replace("1.2.3", "1.2.3+git.commit." + "a" * 39),
    _HEADER + _LEAF.replace("1.2.3", "1.2.3+git.commit." + "A" * 40),
    _HEADER + _LEAF.replace("1.2.3", "1.2.3+git.branch.release"),
    _HEADER + _LEAF.replace("1.2.3", "1.02.3"),
    _HEADER + _LEAF.replace("1.2.3", "~>1.2"), _HEADER + _LEAF.replace("1.2.3", "{}"),
    _HEADER + "  leaf:\n    version: 1.2.3\n    git: any",
    _HEADER + "  leaf:\n    path: ../demo\n    version: 1.2.3+git.commit." + _COMMIT,
])
def test_reject_conflicting_or_unsupported_lock_fields(data):
    with pytest.raises(ValueError):
        read(data.encode())


@pytest.mark.parametrize("data", [
    "unknown: true", "name: different", "overrides: {}", "scripts: {postinstall: ignored}",
    "authors: [1, {}]", "targets: {app: {main: {}}}", "targets: {app: {main: a, other: b}}",
    "libraries: {foo: ''}", "description: []", "dependencies: []", "development_dependencies: nope",
    "dependencies:\n  leaf:\n    github: acme/demo\ndevelopment_dependencies:\n  leaf: {path: ../foo}",
])
def test_reject_unsupported_manifest_fields(data):
    with pytest.raises(ValueError):
        manifest((_ROOT + data).encode())


@pytest.mark.parametrize("row", [
    "[]", "{}", "{version: 1.0.0}", "{github: test/demo.git}", "{github: a/b/c}",
    "{github: demo}", "{github: a/b, git: private}", "{git: private, path: ../local}",
    "{path: ../x, tag: v1.0.0}", "{git: x, branch: main, version: 1.0.0}", "{git: x, branch: dev, tag: v1}",
    "{git: x, default: ''}", "{git: x, override: true}", "{git: x, commit: [1]}", "{git: ''}",
    "{git: x, tag: y, tag: z}", "{git: []}", "{git: ' not-exact'}", "{github: Acme/Kit}",
])
def test_ambiguous_resolver_or_selector(row):
    with pytest.raises(ValueError):
        manifest((_ROOT + "dependencies:\n  demo: " + row).encode())


@pytest.mark.parametrize("fragment", [
    "git: &x private", "git: *x", "git: !!str private", "git: secret\n    git: private",
    "git: private\n    'git': secret", "<<: {}", "git: >-\n      private", "git: |\n      private",
    "git: part\n      private", "git: 'part\n      private'", r'git: "\x61"', "git: invalid\x00control",
    "git: part\u2028two", "git: part\u2029two", "git: part\u0085two", "git: part\ufefftwo",
    "git: " + "[" * 100 + "x" + "]" * 100, "git: invalid\n---\nname: duplicate",
])
def test_unsafe_yaml_never_exposes_source(fragment):
    for reader, header in ((read, _HEADER), (manifest, _ROOT + "dependencies:\n")):
        body = header + "  private:\n    " + fragment + "\n    version: 1.0.0\n"
        with pytest.raises(ValueError, match=r"^Invalid (?:Shards YAML|or unsupported Shards metadata)$"):
            reader(body.encode())


@pytest.mark.parametrize(("reader", "limit", "prefix"), [
    (read, 1 << 20, _HEADER), (manifest, 128 << 10, _ROOT + "dependencies:\n"),
])
def test_limits(reader, limit, prefix):
    rows = "".join(_LEAF.replace("leaf:", f"lib{i}:") for i in range(512))
    data = (prefix + rows).encode().ljust(limit)
    result = reader(data)
    assert len(result["dependencies"] if reader is manifest else result) == 512
    too_many = prefix + rows + ("development_dependencies:\n" if reader is manifest else "") + _LEAF
    for invalid in (too_many.encode(), data + b" ", b"%YAML 1.1\n---\n" + (prefix + rows).encode(),
                    b"\x80", b"", False, {}, "not bytes"):
        with pytest.raises(ValueError):
            reader(invalid)
