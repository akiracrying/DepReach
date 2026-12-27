"""Static workflow and composite declaration fixtures. Never invoke a runner."""
import json

import pytest

from scripts.actions_yaml import parse, valid_repository, valid_subpath


_A = "1a" * 20
_B = "2b" * 20
_PATH = ".github/workflows/CI.yaml"


def _read(source, *, action=False):
    return parse(source.encode("utf-8"), action=action)


def _step(value):
    item, = _read("jobs:\n  x:\n    steps:\n      - uses: " + json.dumps(value))
    return item


def _opaque(kind, line, state):
    return dict(kind=kind, line=line, state=state, repository=None, commit=None, subpath=None)


@pytest.mark.parametrize("line_break", ["\n", "\r\n"])
def test_source_order_exact_commits_and_distinct_occurrences(line_break):
    text = f"""\
name: "Test ✓"
on: push
jobs:
  calls:
    uses: Demo/Actions/{_PATH}@{_A}
    with:
      uses: private/repo@{_B}
  build:
    runs-on: ubuntu-latest
    steps:
      - run: |
          uses: private/repo@{_B}
      - name: Install
        uses: 'Demo/Actions@{_A.upper()}' # v9.9.9
      - uses: demo/actions/Tools/Build@{_B}
      - uses: demo/actions@{_A}
"""
    items = _read("\ufeff" + text.replace("\n", line_break))
    assert items == [
        dict(kind="workflow", line=5, state="pinned", repository="demo/actions", commit=_A, subpath=_PATH),
        dict(kind="step", line=14, state="pinned", repository="demo/actions", commit=_A, subpath=""),
        dict(kind="step", line=15, state="pinned", repository="demo/actions", commit=_B, subpath="Tools/Build"),
        dict(kind="step", line=16, state="pinned", repository="demo/actions", commit=_A, subpath=""),
    ]


def test_job_and_step_names_do_not_change_context():
    rows = _read("JOBS: {uses: {STEPS: [{USES: On/No@v1}, {uses: './'}]}, "
                 "steps: {uses: ./.github/workflows/build.yml}}")
    assert rows == [
        dict(kind="step", line=1, state="mutable", repository="on/no", commit=None, subpath=""),
        _opaque("step", 1, "local"), _opaque("workflow", 1, "local"),
    ]


def test_composite_actions_only_export_uses_fields():
    source = f"""\
name: Action
description: private
runs:
  using: composite
  steps:
    - run: "echo private"
      shell: bash
    - uses: org/tool/.github/actions/lint@{_A}
      with:
        token: private
    - uses: docker://private/image:tag
    - uses: ./private
    - uses: org/tool@private
    - uses: org/tool@${{{{ inputs.private }}}}"""
    refs = _read(source, action=True)
    assert refs == [
        dict(kind="composite", line=8, state="pinned", repository="org/tool", commit=_A,
             subpath=".github/actions/lint"),
        _opaque("composite", 11, "docker"), _opaque("composite", 12, "local"),
        dict(kind="composite", line=13, state="mutable", repository="org/tool", commit=None, subpath=""),
        _opaque("composite", 14, "unsupported"),
    ]
    assert "private" not in json.dumps(refs)


@pytest.mark.parametrize("runtime", ["docker", "node12", "node20", "node24"])
def test_other_action_runtimes_have_no_step_evidence(runtime):
    assert _read(f"runs: {{using: {runtime}}}", action=True) == []


@pytest.mark.parametrize("ref", ["v1", "v4.0", "v1.2.3", "1.2.3", "release/v3", "refs/heads/main", _A[:7],
                                 _A[:-1], _A + "1", "x" * 40, "1.2.3+2"])
def test_refs_are_never_versions_even_with_a_pinned_comment(ref):
    value = f"Demo/Tool/Build@{ref}"
    item, = _read(f"jobs:\n  x:\n    steps:\n      - uses: {value} # {_A}\n")
    assert item == dict(kind="step", line=4, state="mutable", repository="demo/tool", commit=None, subpath="Build")


@pytest.mark.parametrize("value", [
    "git+https://github.com/x/y@v3", "https://github.com/x/y@v3", "x/y@" + "0" * 40,
    "x/y@v3 ", " x/y@v3", "x/y@", "x/y", "x/y/@" + _A, "x/y/a/@" + _A,
    "x/y@ref@" + _A, "x/y@v3#tag", "x/y/a/%2e%2e@v1", "x/y/../p@v1", "x/y/./p@v1",
    "x/y@ref\n#" + _A, "x/y@release//branch", "x/y@../branch", "x/y@ref\x00",
    "${{ matrix.input }}", "x/y@${{ github.sha }}", "./${{ inputs.name }}",
    "./../outside", "./private@" + _A, "docker://", "K/repo@" + _A, "org/K@" + _A,
    "org/repo\\path@" + _A, "x/y@" + "v" * 1024, "org/tool@" + _A + "?key=private",
])
def test_opaque_step_does_not_expose_raw_input_or_supply_a_package(value):
    assert _step(value) == _opaque("step", 4, "unsupported")


@pytest.mark.parametrize("value,state", [
    ("org/repo@" + _A, "unsupported"), ("docker://repo/image:1.0", "unsupported"),
    ("./", "unsupported"), ("./.github/workflows/nested/file.yml", "unsupported"),
    ("org/repo/.github/workflows/nested/file.yaml@" + _A, "unsupported"),
    ("org/repo/.github/workflows/file.yaml", "unsupported"), ("./" + _PATH, "local"),
    ("org/repo/" + _PATH + "@v1", "mutable"), ("./" + _PATH + "@" + _A, "unsupported"),
])
def test_reusable_job_has_stricter_target_shape(value, state):
    item, = _read("jobs:\n  lint:\n    uses: " + value)
    if state == "mutable":
        assert item == dict(kind="workflow", line=3, repository="org/repo", subpath=_PATH, state=state, commit=None)
    else:
        assert item == _opaque("workflow", 3, state)


@pytest.mark.parametrize("value", ["a/b", "0/a", "a-b-c/_tool", "1" * 39 + "/" + "a" * 100, "org/r.a-b"])
def test_canonical_repositories(value):
    assert valid_repository(value) is True


@pytest.mark.parametrize("value", [
    None, True, 1, {}, [], "A/b", "a/B", "a//b", "a/", "a", "/a", "1" * 40 + "/b", "a/" + "a" * 101,
    "a/.x", "_a/b", "a--b/c", "a-b-/c", "-a/b", "a/b..c", "a/b.", "a/b.git", "a/b#p", "a/b\n",
    "а/b", "a/K", "a/b/dir",
])
def test_repository_cannot_be_normalized_from_ambiguous_saved_values(value):
    assert valid_repository(value) is False


@pytest.mark.parametrize("value", [None, False, [], ".", "..", ".git/../x", "a/.", "a/b.", "ab..cd",
                                   "/foo", "a/", "a//b", "x\\y", "x%2fy", "a" * 101, "a/" * 128 + "b"])
def test_reject_unsafe_subpath(value):
    for kind in ("step", "composite", "workflow"):
        assert valid_subpath(value, kind) is False


@pytest.mark.parametrize("value", ["", ".github/actions/Tool", "a" * 100, "tools/bin/cache-v3"])
def test_subpath_is_context_sensitive(value):
    for kind in ("step", "composite"):
        assert valid_subpath(value, kind) is True
    assert valid_subpath(value, "workflow") is False
    assert valid_subpath(value, "run") is False


@pytest.mark.parametrize("source", [
    "", "---\n", "jobs: {}", "jobs: []", "jobs: {x: null}", "jobs: {x: {}}", "not jobs: value",
    "runs: {using: composite, steps: []}", "jobs: {x: {steps: bad}}", "jobs: {x: {steps: [0]}}",
    "jobs: {x: {steps: [{foo: private}]}}", "jobs: {x: {steps: [{uses: a/b@v2, run: private}]}}",
    "jobs: {x: {steps: [{uses: [a/b@v1]}]}}", "jobs: {x: {steps: [{uses: null}, {uses: ''}]}}",
    "jobs: {x: {steps: [{run: [private]}]}}", "jobs: {x: {steps: [], uses: a/b@v3}}",
    "jobs: {x: {steps: [], Steps: []}}", "jobs: {x: {steps: [{uses: a/b@v1, USES: a/b@v2}]}}",
    "jobs: {x: {steps: []}, X: {steps: []}}", "jobs: {x: {steps: []}}\njobs: {y: {steps: []}}",
    "jobs: {x: {steps: []}}\n---\nother: value", "jobs: {x: {steps: []}}\nother: {A: 1, a: 2}",
    "jobs: {x: {steps: []}}\nother: {<<: {private: nested}}", "jobs: {x: {steps: []}}\n? [a, b]\n: c",
    "jobs: {x: {steps: []}}\nother: !private data", "jobs: {x: {steps: !!seq []}}",
    'jobs: {x: {steps: []}}\nother: "\\UFFFFFFFF"', 'jobs: {x: {steps: []}}\nother: "\\uDFFF"',
    "jobs: {x: {steps: *missing}}", "jobs: {x: {steps: &loop [*loop]}}",
    "jobs: {x: {steps: []}}\nother: {a: &a private, b: &a value}",
    "jobs: {x: {steps: []}}\nother: {a: &a private, *a : value}",
    "jobs: {x: {steps: []}}\nother: {a: &a {private: nested}, b: {<<: *a}}",
    "jobs: {x: {steps: []}}\nprivate: [",
])
def test_reject_untrusted_or_ambiguous_yaml_without_echoing_content(source):
    with pytest.raises(ValueError) as error:
        _read(source)
    assert "private" not in str(error.value)


@pytest.mark.parametrize("source", ["jobs: {x: {steps: []}}", "runs: []", "runs: {using: composite}",
                                     "runs: {using: docker, steps: []}", "runs: {using: unknown}",
                                     "runs: {steps: []}", "runs: {using: [composite], steps: []}"])
def test_action_metadata_cannot_silently_hide_steps(source):
    with pytest.raises(ValueError):
        _read(source, action=True)


def test_aliases_keep_occurrence_count_and_use_the_source_key_line():
    text = f"""\
jobs:
  a:
    if: &condition inputs.enabled
    steps: &common
      - &first
        uses: &tool Demo/Actions@{_A}
      - uses: Demo/Actions@{_B}
  b:
    if: *condition
    steps:
      - uses: *tool
      - *first
  c:
    steps: *common
"""
    refs = _read(text)
    assert [(item["line"], item["commit"]) for item in refs] == [
        (6, _A), (6, _A), (6, _A), (7, _B), (7, _B), (11, _A)]
    assert all(item["state"] == "pinned" and item["kind"] == "step" for item in refs)


def test_alias_does_not_inherit_the_reference_kind_of_another_site():
    rows = _read(f"jobs:\n  x:\n    steps:\n      - &task\n        uses: demo/tool@{_A}\n  y: *task\n")
    assert rows == [
        dict(kind="step", line=5, state="pinned", repository="demo/tool", commit=_A, subpath=""),
        _opaque("workflow", 5, "unsupported"),
    ]


def test_repeated_scalar_cost_is_measured_in_utf8_bytes():
    text = "jobs: {x: {steps: []}}\nmessage: &long " + "✓" * 50_000 + "\nrepeat: "
    assert _read(text + "[" + "*long," * 4 + "]") == []
    with pytest.raises(ValueError):
        _read(text + "[" + "*long," * 15 + "]")


@pytest.mark.parametrize("count,fanout", [(45, 1), (12, 4)])
def test_alias_chains_must_obey_expanded_depth_and_node_limits(count, fanout):
    head = "jobs: {x: {steps: []}}\nsequence:\n  - &a0 0\n"
    parts = [f"  - &a{i} [" + f"*a{i - 1}," * fanout + "]\n" for i in range(1, count)]
    assert _read(head + "".join(parts[:4])) == []
    with pytest.raises(ValueError):
        _read(head + "".join(parts))


def test_aliased_references_cannot_bypass_site_limit():
    head = f"jobs:\n  x:\n    steps:\n      - &first {{uses: demo/tool@{_A}}}\n"
    with pytest.raises(ValueError):
        _read(head + "      - *first\n" * 1000)


@pytest.mark.parametrize("raw", [None, "jobs: {}", b"\xff", b"jobs: \x00", b"a" * ((1 << 20) + 1),
                                 b"x: " + b"[" * 50 + b"]" * 50 + b"\njobs: {x: {steps: []}}",
                                 b"x: [" + b"0," * 50_000 + b"]\njobs: {x: {steps: []}}"],
                         ids=["none", "text", "encoding", "control", "bytes", "depth", "nodes"])
def test_bound_resources_before_inventory(raw):
    with pytest.raises(ValueError):
        parse(raw, action=False)


def test_document_limit_counts_sites_even_when_all_references_are_the_same():
    declaration = f"    - uses: org/tool@{_A}\n"
    text = "jobs:\n  lint:\n    steps:\n" + declaration * 1000
    assert len(_read(text)) == 1000
    with pytest.raises(ValueError):
        _read(text + declaration)
