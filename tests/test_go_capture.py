"""Verify Go call and catalog identities without consulting a source tree."""
import hashlib
import json

import pytest

from scripts.go_capture import validate
from tests.test_ci_go_list import _API, _APP, _CODEC, _HELPER, _LEAF, _records


def _seal(records, calls, review):
    raw = json.dumps(records).encode()
    calls["input_sha256"] = hashlib.sha256(raw).hexdigest()
    review["calls_sha256"] = hashlib.sha256(json.dumps(calls).encode()).hexdigest()
    return raw, calls, review, review["calls_sha256"]


def _fixture():
    records = _records()
    build = {"go_version": "go1.27.5", "goos": "linux", "goarch": "amd64", "tags": ["prod"], "cgo": False}
    files = {r["ImportPath"]: r["GoFiles"][0] for r in records if not r.get("Standard")}
    calls = {"format": "depreach.go.calls", "schema_version": 1, "build": build, "entry": _APP,
             "files": [{"package": p, "file": f, "sha256": hashlib.sha256(p.encode()).hexdigest()}
                       for p, f in files.items()], "functions": []}
    chain = [(_APP, "main"), (_HELPER, "Run"), (_API, "Forward"), (_CODEC, "Writer.Encode")]
    for package, symbol in chain:
        if calls["functions"]:
            calls["functions"][-1]["calls"].append({"package": package, "symbol": symbol, "line": 4})
        calls["functions"].append({"package": package, "symbol": symbol, "line": 3,
                                   "file": files[package], "calls": [], "gaps": []})
    review = {"format": "depreach.go.review", "schema_version": 1, "entry": _APP,
              "build": {**build, "tags": ["prod"]},
              "targets": [{"purl": _LEAF, "advisory": "TEST-GO-1", "symbol": "Writer.Encode",
                           "line": 3, **calls["files"][0]}]}
    _seal(records, calls, review)
    return records, calls, review


def test_validated_capture_preserves_raw_package_identities_and_calls():
    graph = validate(*_seal(*_fixture()))
    assert graph["entry"] == _APP and graph["build"]["tags"] == ["prod"]
    assert graph["packages"][_CODEC] == _LEAF
    assert graph["imports"][_APP] == sorted([_HELPER, "fmt"])
    assert graph["functions"][_API, "Forward"]["calls"] == [
        {"package": _CODEC, "symbol": "Writer.Encode", "line": 4}]
    target, = graph["targets"]
    assert graph["sources"][_CODEC, target["file"]] == target["sha256"]


def test_default_build_has_no_extra_tags():
    records, calls, review = _fixture()
    calls["build"]["tags"] = []
    review["build"]["tags"] = []
    assert validate(*_seal(records, calls, review))["build"]["tags"] == []


def test_private_method_cannot_be_called_directly_from_another_package():
    records, calls, review = _fixture()
    calls["functions"][-2]["calls"][0]["symbol"] = "Writer.encode"
    calls["functions"][-1]["symbol"] = "Writer.encode"
    review["targets"][0]["symbol"] = "Writer.encode"
    with pytest.raises(ValueError):
        validate(*_seal(records, calls, review))


def test_stream_and_unicode_identifiers_preserve_source_identity():
    records, calls, review = _fixture()
    symbol, file = "Writer.Écrire", "codec_é.go"
    records[1]["GoFiles"] = [file]
    calls["files"][0]["file"] = file
    calls["functions"][-2]["calls"][0]["symbol"] = symbol
    calls["functions"][-1].update(file=file, symbol=symbol)
    review["targets"][0].update(file=file, symbol=symbol)
    raw = b"\n".join(json.dumps(item).encode() for item in reversed(records))
    calls["input_sha256"] = hashlib.sha256(raw).hexdigest()
    digest = review["calls_sha256"] = hashlib.sha256(json.dumps(calls).encode()).hexdigest()
    graph = validate(raw, calls, review, digest)
    assert graph["functions"][_CODEC, symbol]["file"] == file


def test_recursive_calls_and_multiple_advisories_keep_distinct_identities():
    records, calls, review = _fixture()
    calls["functions"][1]["calls"].append({"package": _HELPER, "symbol": "Run", "line": 8})
    review["targets"].append(dict(review["targets"][0], advisory="TEST-GO-2"))
    graph = validate(*_seal(records, calls, review))
    assert len(graph["functions"][_HELPER, "Run"]["calls"]) == len(graph["targets"]) == 2


@pytest.mark.parametrize("stale", ["export", "capture", "digest"])
def test_exact_bytes_of_both_inputs_must_match(stale):
    raw, calls, review, digest = _seal(*_fixture())
    if stale == "export":
        raw += b" "
    elif stale == "capture":
        review["calls_sha256"] = "0" * 64
    else:
        digest = review["calls_sha256"] = "wrong"
    with pytest.raises(ValueError, match="^invalid_go_capture$"):
        validate(raw, calls, review, digest)


@pytest.mark.parametrize("change", [
    {"format": "depreach.go.calls"}, {"schema_version": True}, {"extra": True},
    {"entry": _HELPER}, {"targets": []}, {"targets": None},
])
def test_approval_is_an_independent_document(change):
    records, calls, review = _fixture()
    review.update(change)
    with pytest.raises(ValueError, match="invalid_go_capture"):
        validate(*_seal(records, calls, review))


@pytest.mark.parametrize("change", [
    {"go_version": "go1.27.4"}, {"goos": "darwin"}, {"goarch": "arm64"},
    {"tags": []}, {"cgo": 0}, {"unknown": "option"},
])
def test_selected_build_must_agree_including_types(change):
    records, calls, review = _fixture()
    review["build"].update(change)
    with pytest.raises(ValueError):
        validate(*_seal(records, calls, review))


@pytest.mark.parametrize("change", [
    {"go_version": "devel"}, {"goos": "../linux"}, {"goarch": ""}, {"cgo": True},
    {"tags": ["prod", "prod"]}, {"tags": ["prod", "custom"]}, {"tags": ["prod,other"]},
    {"tags": None}, {"tags": ["cgo"]}, {"tags": ["t" + str(i) for i in range(65)]},
])
def test_invalid_build_rejected_even_when_approved(change):
    records, calls, review = _fixture()
    for data in calls, review:
        data["build"].update(change)
    with pytest.raises(ValueError):
        validate(*_seal(records, calls, review))


@pytest.mark.parametrize("index,change", [
    (4, {"Name": "app"}), (4, {"DepOnly": True}), (3, {"DepOnly": False}),
    (3, {"Name": "main"}), (3, {"Imports": []}), (3, {"Imports": [_API, "missing"]}),
    (2, {"Imports": [_HELPER]}), (1, {"Imports": [_API]}), (2, {"Incomplete": True}),
    (1, {"Module": {"Path": "example.org/leaf", "Version": "v1.2.4"}}),
    (1, {"GoFiles": []}), (1, {"GoFiles": ["another.go"]}),
    (1, {"CgoFiles": ["other.go"]}), (1, {"InvalidGoFiles": ["broken.go"]}),
    (3, {"ImportMap": {"another/path": _API}}),
])
def test_unusable_package_graph_invalidates_capture(index, change):
    records, calls, review = _fixture()
    records[index].update(change)
    with pytest.raises(ValueError):
        validate(*_seal(records, calls, review))


@pytest.mark.parametrize("name", ["../leaf.go", "bad\\file.go", "c:leaf.go", "leaf_test.go", ".leaf.go",
                                  "_hidden.go", "leaf.js", "leaf.go\x00"])
def test_unsafe_or_unselected_filename_rejected_across_all_documents(name):
    records, calls, review = _fixture()
    records[1]["GoFiles"] = [name]
    for row in calls["files"][0], calls["functions"][-1], review["targets"][0]:
        row["file"] = name
    with pytest.raises(ValueError):
        validate(*_seal(records, calls, review))


@pytest.mark.parametrize("change", [
    {"purl": _LEAF + "0"}, {"purl": _LEAF.removesuffix("@v1.2.3")}, {"package": _API},
    {"symbol": "Encoder.Encode"}, {"symbol": "Encode"}, {"file": "other.go"}, {"line": 4},
    {"line": 3.0}, {"sha256": "0" * 64}, {"advisory": "not an ID"}, {"extra": False},
])
def test_review_must_bind_the_exact_definition_and_module(change):
    records, calls, review = _fixture()
    review["targets"][0].update(change)
    with pytest.raises(ValueError):
        validate(*_seal(records, calls, review))


@pytest.mark.parametrize("change", [
    {"package": _CODEC, "symbol": "Writer.Encode"},  # Transitive dependency, no direct import.
    {"package": "fmt", "symbol": "Print"}, {"symbol": "Missing"},
    {"line": 1}, {"line": True}, {"line": 4.0}, {"line": 2**31}, {"extra": "edge"},
])
def test_call_site_must_bind_declared_function_and_direct_import(change):
    records, calls, review = _fixture()
    calls["functions"][0]["calls"][0].update(change)
    with pytest.raises(ValueError):
        validate(*_seal(records, calls, review))


@pytest.mark.parametrize("change", [
    {"gaps": ["private"]}, {"gaps": ["closure", "closure"]}, {"gaps": None},
    {"gaps": ["missing_body"]}, {"gaps": ["missing_body"], "calls": []},
    {"calls": None}, {"line": False}, {"symbol": "Main"},
    {"symbol": "Generic[int]"}, {"package": "fmt"}, {"file": "unknown.go"},
])
def test_entry_declaration_must_be_well_formed(change):
    records, calls, review = _fixture()
    calls["functions"][0].update(change)
    with pytest.raises(ValueError):
        validate(*_seal(records, calls, review))


@pytest.mark.parametrize("index", range(5))
def test_duplicate_declarations_never_overwrite_another(index):
    records, calls, review = _fixture()
    collection = [records, calls["files"], calls["functions"], calls["functions"][0]["calls"],
                  review["targets"]][index]
    collection.append(collection[0])
    with pytest.raises(ValueError):
        validate(*_seal(records, calls, review))


@pytest.mark.parametrize("unsupported", [
    {"go_version": "go1.23.7"}, {"goarch": "fake"}, {"goos": "other"}, {"goos": "wasip1"},
])
def test_approval_cannot_extend_the_producer_build_profile(unsupported):
    records, calls, review = _fixture()
    calls["build"].update(unsupported)
    review["build"].update(unsupported)
    with pytest.raises(ValueError):
        validate(*_seal(records, calls, review))


def test_selected_file_without_a_function_still_requires_a_digest():
    records, calls, review = _fixture()
    records[1]["GoFiles"].append("types.go")
    with pytest.raises(ValueError):
        validate(*_seal(records, calls, review))
    calls["files"].append({"package": _CODEC, "file": "types.go", "sha256": "a" * 64})
    graph = validate(*_seal(records, calls, review))
    assert graph["sources"][_CODEC, "types.go"] == "a" * 64
