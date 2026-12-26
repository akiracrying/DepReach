"""Dart analyzer snapshots are untrusted until their protected review and Pub graph agree."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_ci_pub_build import _hash
from tests.test_fleet import offline
from tests.test_pub_lock import _hosted


pytestmark = pytest.mark.usefixtures("offline")
_MAIN = "bin/start.dart"
_GATEWAY = "package:gateway/entry.dart"
_CODEC = "package:codec/src/body.dart"
_PRIVATE = "private_dart_app"
_PREFIX = "// \U0001f331 private_marker\r\n"


def _offset(source, token):
    return len(source[:source.index(token)].encode("utf-16-le")) // 2


def _snapshot(root, uri, text, purl, functions):
    raw = text.encode("utf-8")
    sha = hashlib.sha256(raw).hexdigest()
    (root / "sources" / f"{sha}.dart").write_bytes(raw)
    return {"uri": uri, "sha256": sha, "purl": purl, "functions": functions}


def _function(text, name, calls=(), gaps=()):
    return {"offset": _offset(text, name), "symbol": name, "gaps": list(gaps), "calls": list(calls)}


def _prepare(tmp_path, *, mode="transitive"):
    source = tmp_path / "inventory"
    manifest = write(source / "pubspec.yaml", {
        "name": _PRIVATE, "dependencies": {"gateway": "^1.0.0"}, "dev_dependencies": {"tool": "^1.0.0"},
    })
    lock = write(source / "pubspec.lock", {
        "packages": {"gateway": _hosted("gateway", sha256="a" * 64),
                     "codec": _hosted("codec", "transitive", sha256="b" * 64),
                     "tool": _hosted("tool", "direct dev", sha256="c" * 64)}, "sdks": {"dart": "^3.14.0"},
    })

    def hosted(name, kind, children):
        return {"name": name, "version": "1.2.3", "kind": kind, "source": "hosted",
                "dependencies": children, "directDependencies": children}

    deps = write(tmp_path / "deps.json", {
        "root": _PRIVATE, "sdks": [{"name": "Dart", "version": "3.14.5"}], "packages": [
            {"name": _PRIVATE, "version": "0.0.0", "kind": "root", "source": "root",
             "dependencies": ["gateway", "tool"], "directDependencies": ["gateway"], "devDependencies": ["tool"]},
            hosted("gateway", "direct", ["codec"]), hosted("codec", "transitive", []),
            hosted("tool", "dev", ["codec"]),
        ],
    })
    build = write(tmp_path / "build.json", {
        "schema": 1, "lock_sha256": _hash(lock), "manifest_sha256": _hash(manifest), "deps_sha256": _hash(deps),
    })
    db = write(tmp_path / "osv.json", [record("Pub", "codec")])
    snapshots = tmp_path / "sources"
    snapshots.mkdir()
    codec = _PREFIX + "void encode() {}\r\n"
    target = _function(codec, "encode")
    leaf = _snapshot(tmp_path, _CODEC, codec, "pkg:pub/codec@1.2.3", [target])
    gateway = _PREFIX + f"import '{_CODEC}' as api;\r\nvoid forward() => api.encode(/* */);\r\n"
    call = {"offset": _offset(gateway, "encode"), "target": {"uri": _CODEC, "offset": target["offset"]}}
    forward = _function(gateway, "forward", [call])
    middle = _snapshot(tmp_path, _GATEWAY, gateway, "pkg:pub/gateway@1.2.3", [forward])
    app = _PREFIX + f"import '{_GATEWAY}' as g;\r\n"
    if mode == "unused":
        app += "void main() {}\r\n"
        main = _function(app, "main")
    elif mode == "unresolved":
        app += "dynamic obj;\r\nvoid main() { obj.encode(); g.forward(); }\r\n"
        main = _function(app, "main", gaps=["dart_dynamic_dispatch"])
    else:
        app += "void main() {\r\n  g./* outer /* inner */ */forward /* note */ ();\r\n}\r\n"
        call = {"offset": _offset(app, "forward"), "target": {"uri": _GATEWAY, "offset": forward["offset"]}}
        main = _function(app, "main", [call])
    first = _snapshot(tmp_path, _MAIN, app, None, [main])
    entry = {"uri": _MAIN, "offset": main["offset"]}
    calls = write(tmp_path / "calls.json", {
        "format": "depreach.dart.calls", "schema_version": 1, "sdk": "3.14.5", "analyzer": "14.8.0",
        "pub_build_sha256": _hash(build), "entry": entry, "units": [first, middle, leaf],
    })
    review = write(tmp_path / "review.json", {
        "format": "depreach.dart.review", "schema_version": 1, "entry": entry,
        "pub_build_sha256": _hash(build), "calls_sha256": _hash(calls), "targets": [
            {"purl": leaf["purl"], "advisory": "TEST-other" if mode == "other" else "TEST-Pub",
             "uri": _CODEC, "offset": target["offset"], "symbol": "encode", "sha256": leaf["sha256"]}],
    })
    return [str(source), "--offline", "--advisories", str(db), "--pub-deps", str(deps), "--pub-build", str(build),
            "--dart-calls", str(calls), "--dart-reviewed-targets", str(review), "--dart-sources", str(snapshots),
            "--fail-on", "any", "-o", str(tmp_path / "out")]


@pytest.mark.parametrize("mode,status,reason", [
    ("transitive", "reachable", None), ("unused", "no_path_found", None),
    ("unresolved", "unknown", "dart_dynamic_dispatch"), ("other", "unsupported", "no_reviewed_dart_target"),
])
def test_review_does_not_change_policy_or_inventory(tmp_path, mode, status, reason):
    argv = _prepare(tmp_path, mode=mode)
    assert ci.main(argv) == 1
    out = Path(argv[-1])
    row, = read(out / "findings.json")
    project, = read(out / "summary.json")["projects"]
    summary = project["dart_calls"]
    assert summary["counts"] == {status: 1} and summary["runtime_proven"] is False
    assert summary["status"] == ("incomplete" if reason else "analyzed")
    assert summary["calls_sha256"] == _hash(tmp_path / "calls.json")
    assert summary["review_sha256"] == _hash(tmp_path / "review.json")
    assert summary["pub_build_sha256"] == project["pub_build"]["build_sha256"] == _hash(tmp_path / "build.json")
    assert summary["visited"] == (3 if mode in ("transitive", "other") else 1)
    assert {path["scope"] for path in row["pub_build_evidence"]["paths"]} == {"main", "dev"}
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    item, = read(out / "results.sarif")["runs"][0]["results"]
    evidence = row.pop("dart_call_evidence")
    assert item["properties"]["dart_call_evidence"] == evidence and "codeFlows" not in item
    assert evidence["status"] == status and evidence["runtime_proven"] is False
    assert evidence["calls_evaluated"] is (status != "unsupported")
    assert evidence["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert evidence["reasons"] == ([reason] if reason else [])
    if status == "reachable":
        witness, = evidence["witnesses"]
        assert witness["component_ref"] == row["pub_build_evidence"]["component_ref"]
        steps = witness["steps"]
        assert [(s["package"], s["symbol"], s["line"], s["call_line"]) for s in steps] == [
            ("application", "main", 3, 4), ("gateway", "forward", 3, 3), ("codec", "encode", 2, None),
        ]
        for unit, step in zip(read(tmp_path / "calls.json")["units"], steps, strict=True):
            raw = (tmp_path / "sources" / f'{step["sha256"]}.dart').read_bytes()
            assert step["sha256"] == unit["sha256"]
            utf16 = raw.decode("utf-8").encode("utf-16-le")
            assert utf16[step["offset"] * 2:].decode("utf-16-le").startswith(step["symbol"])
            if step["call_offset"] is not None:
                assert utf16[step["call_offset"] * 2:].decode("utf-16-le").startswith(("forward", "encode"))
    else:
        assert not evidence["witnesses"]
    assert "Dart static call review" in (out / "index.html").read_text(encoding="utf-8")
    for path in out.rglob("*"):
        if path.is_file():
            assert not any(token in path.read_bytes() for token in (_PRIVATE.encode(), b"private_marker", _MAIN.encode()))
    assert ci.main([*argv[:8], "--fail-on", "any", "-o", str(tmp_path / "plain")]) == 1
    assert read(tmp_path / "plain/findings.json") == [row]


def _reapprove(root, calls, review):
    receipt = root / "build.json"
    write(receipt, {"schema": 1, "lock_sha256": _hash(root / "inventory/pubspec.lock"),
                    "manifest_sha256": _hash(root / "inventory/pubspec.yaml"), "deps_sha256": _hash(root / "deps.json")})
    calls["pub_build_sha256"] = review["pub_build_sha256"] = _hash(receipt)
    review["calls_sha256"] = _hash(write(root / "calls.json", calls))
    write(root / "review.json", review)


def _rejected(argv):
    assert ci.main(argv) == 4
    out = Path(argv[-1])
    summary = read(out / "summary.json")
    assert summary["errors"] and not summary["findings"]
    assert all(not read(file) for file in out.rglob("findings.json"))


@pytest.mark.parametrize("change", [
    "schema", "tool", "sdk", "shape", "entry", "entry_type", "declaration", "name", "call", "call_type",
    "wrong_target", "dangling", "duplicate_uri", "ambiguous", "duplicate_target", "duplicate_function",
    "duplicate_call", "duplicate_gap", "unknown_gap", "alias", "unbound", "stale", "digest", "package",
    "version", "target_type", "target_name", "target_digest", "target_version", "target_uri", "wrong_edge",
])
def test_reapproved_capture_still_needs_consistent_evidence(tmp_path, change):
    argv = _prepare(tmp_path)
    calls, review = read(tmp_path / "calls.json"), read(tmp_path / "review.json")
    first, middle, leaf = calls["units"]
    main = first["functions"][0]
    call = main["calls"][0]
    target = review["targets"][0]
    if change == "schema":
        calls["schema_version"] = True
    elif change == "tool":
        calls["analyzer"] = "14.8.1"
    elif change == "sdk":
        calls["sdk"] = "3.14.6"
    elif change == "shape":
        main["notes"] = "not in schema"
    elif change == "entry":
        review["entry"] = call["target"]
    elif change == "entry_type":
        review["entry"]["offset"] = False
    elif change == "declaration":
        calls["entry"]["offset"] -= 1
        review["entry"] = calls["entry"]
        main["offset"] -= 1
    elif change == "name":
        middle["functions"][0]["symbol"] = "forwarder"
    elif change == "call":
        call["offset"] -= 1
    elif change == "call_type":
        call["offset"] = True
    elif change == "wrong_target":
        call["target"] = middle["functions"][0]["calls"][0]["target"]
    elif change == "dangling":
        call["target"]["offset"] += 1
    elif change == "duplicate_uri":
        calls["units"].append(dict(leaf, uri=leaf["uri"].replace("body", "Body")))
    elif change == "ambiguous":
        calls["units"].append(dict(leaf, uri=leaf["uri"].replace("body", "other")))
    elif change == "duplicate_target":
        review["targets"].append(target)
    elif change == "duplicate_function":
        first["functions"].append(main)
    elif change == "duplicate_call":
        main["calls"].append(call)
    elif change == "duplicate_gap":
        main["gaps"] = ["dart_dynamic_dispatch"] * 2
    elif change == "unknown_gap":
        main["gaps"] = ["custom_unknown"]
    elif change == "alias":
        review["targets"].append(dict(target, advisory="CVE-2000-0001"))
        write(tmp_path / "osv.json", [dict(record("Pub", "codec"), aliases=["CVE-2000-0001"])])
    elif change == "unbound":
        first["purl"] = middle["purl"]
    elif change == "stale":
        first["uri"] = calls["entry"]["uri"] = review["entry"]["uri"] = "bin/../stale.dart"
    elif change == "digest":
        first["sha256"] = "d" * 64
    elif change == "package":
        middle["purl"] = leaf["purl"]
    elif change == "version":
        middle["purl"] = "pkg:pub/gateway@1.2.4"
        write(tmp_path / "osv.json", [])
    elif change == "target_type":
        target["offset"] = True
    elif change == "target_name":
        target["symbol"] = "Encode"
    elif change == "target_digest":
        target["sha256"] = middle["sha256"]
    elif change == "target_version":
        target["purl"] = "pkg:pub/codec@1.2.2"
    elif change == "target_uri":
        target["uri"] = _GATEWAY
    else:
        # Keep both packages in main scope. Only the gateway -> codec edge is absent.
        path = tmp_path / "inventory/pubspec.yaml"
        manifest = read(path)
        manifest["dependencies"]["codec"] = "^1.0.0"
        write(path, manifest)
        path = tmp_path / "inventory/pubspec.lock"
        lock = read(path)
        lock["packages"]["codec"]["dependency"] = "direct main"
        write(path, lock)
        data = read(tmp_path / "deps.json")
        root, gateway, codec, _ = data["packages"]
        codec["kind"] = "direct"
        for key in ("dependencies", "directDependencies"):
            gateway[key] = []
            root[key].append("codec")
        write(tmp_path / "deps.json", data)
    _reapprove(tmp_path, calls, review)
    _rejected(argv)


@pytest.mark.parametrize("change", ["development", "version", "flutter", "legacy", "sha256", "private"])
def test_pub_selection_is_broader_than_the_supported_dart_profile(tmp_path, change):
    argv = _prepare(tmp_path)
    calls, review = read(tmp_path / "calls.json"), read(tmp_path / "review.json")
    lock_path = tmp_path / "inventory/pubspec.lock"
    lock, deps = read(lock_path), read(tmp_path / "deps.json")
    if change == "development":
        deps["packages"][1].update(dependencies=[], directDependencies=[])
    elif change == "version":
        deps["sdks"][0]["version"] = "3.14.6"
    elif change == "flutter":
        deps["sdks"].append({"name": "Flutter", "version": "3.38.0"})
    elif change == "legacy":
        lock["packages"]["codec"]["description"]["url"] = "https://pub.dartlang.org"
    elif change == "sha256":
        del lock["packages"]["codec"]["description"]["sha256"]
    else:
        spec = tmp_path / "inventory/pubspec.yaml"
        doc = read(spec)
        doc["dev_dependencies"]["tool"] = {"path": "../tool"}
        write(spec, doc)
        deps["packages"][-1]["source"] = "path"
        lock["packages"]["tool"].update(source="path", description={"path": "../tool", "relative": True})
    write(lock_path, lock)
    write(tmp_path / "deps.json", deps)
    _reapprove(tmp_path, calls, review)
    assert ci.main([*argv[:8], "--fail-on", "any", "-o", str(tmp_path / "inventory_only")]) == 1
    _rejected(argv)


@pytest.mark.parametrize("change", ["calls", "build", "source", "keys", "inside", "extra", "float"])
def test_stale_capture_and_unsafe_input_paths_fail_closed(tmp_path, change):
    argv = _prepare(tmp_path)
    calls = tmp_path / "calls.json"
    if change in ("calls", "build"):
        path = tmp_path / f"{change}.json"
        path.write_bytes(path.read_bytes() + b" ")
    elif change == "source":
        path = next((tmp_path / "sources").iterdir())
        path.write_bytes(path.read_bytes() + b"\n")
    elif change == "keys":
        review = tmp_path / "review.json"
        review.write_bytes(b'{"schema_version": 1,' + review.read_bytes()[1:])
    elif change == "inside":
        argv[9] = str(write(Path(argv[0]) / "calls.json", read(calls)))
    elif change == "extra":
        path = tmp_path / "review.json"
        write(path, dict(read(path), debug="not allowed"))
    else:
        path = tmp_path / "review.json"
        write(path, dict(read(path), schema_version=1.0))
    _rejected(argv)


@pytest.mark.parametrize("extra", [["--apply"], ["--omit-dev"], ["--base-root", "."], ["--go-calls", "other"]])
def test_call_review_requires_a_dedicated_read_only_build(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*_prepare(tmp_path), *extra])
    assert exc.value.code == 2


@pytest.mark.parametrize("filename", ["inventory/pubspec.lock", "inventory/pubspec.yaml",
                                      "inventory/pubspec_overrides.yaml", "deps.json"])
def test_late_changes_withdraw_the_project_findings(tmp_path, filename, monkeypatch):
    argv = _prepare(tmp_path)
    prepare = ci.prepare

    def change(*args, **kwargs):
        result = prepare(*args, **kwargs)
        (tmp_path / filename).write_bytes(b"changed")
        return result

    monkeypatch.setattr(ci, "prepare", change)
    _rejected(argv)


@pytest.mark.parametrize("recursive,expected", [(True, "unknown"), (False, "reachable")])
def test_local_continuation_needs_a_returning_prefix(tmp_path, recursive, expected):
    argv = _prepare(tmp_path)
    calls, review = read(tmp_path / "calls.json"), read(tmp_path / "review.json")
    text = f"import '{_GATEWAY}' as g;\nvoid main() {{ guard(); g.forward(); }}\n"
    position = len(text) + len("void ")
    text += "void guard() { guard(); }" if recursive else "void guard() {}"
    guard = {"uri": _MAIN, "offset": position}
    invocation = calls["units"][0]["functions"][0]["calls"][0]
    invocation["offset"] = _offset(text, "forward")
    main = _function(text, "main", [{"offset": _offset(text, "guard"), "target": guard}, invocation])
    node = {"offset": position, "symbol": "guard", "gaps": [], "calls": [
        {"offset": text.rindex("guard"), "target": guard}] if recursive else []}
    calls["units"][0] = _snapshot(tmp_path, _MAIN, text, None, [main, node])
    calls["entry"]["offset"] = review["entry"]["offset"] = main["offset"]
    _reapprove(tmp_path, calls, review)
    assert ci.main(argv) == 1
    row, = read(tmp_path / "out/findings.json")
    assert row["dart_call_evidence"]["status"] == expected
    assert row["dart_call_evidence"]["reasons"] == (["dart_return_unverified"] if recursive else [])


@pytest.mark.parametrize("body", [
    "if (false) g.forward();", "obj.other(); g.forward();", "/* g.forward(); */", "'g.forward();';",
    "g.forward(42);", "g.forward(); g.forward();", "g.forward();\r", "return; g.forward();",
])
def test_reapproved_call_cannot_skip_control_flow_or_target_a_comment(tmp_path, body):
    argv = _prepare(tmp_path)
    calls, review = read(tmp_path / "calls.json"), read(tmp_path / "review.json")
    text = f"import '{_GATEWAY}' as g;\nvoid main() {{ {body} }}\n"
    call = calls["units"][0]["functions"][0]["calls"][0]
    call["offset"] = _offset(text, "forward")
    main = _function(text, "main", [call])
    calls["units"][0] = _snapshot(tmp_path, _MAIN, text, None, [main])
    calls["entry"]["offset"] = review["entry"]["offset"] = main["offset"]
    _reapprove(tmp_path, calls, review)
    _rejected(argv)


def test_async_target_cannot_receive_a_plain_call(tmp_path):
    argv = _prepare(tmp_path)
    calls, review = read(tmp_path / "calls.json"), read(tmp_path / "review.json")
    text = _PREFIX + "void encode() async {}"
    target = _function(text, "encode", gaps=["dart_unsupported_body"])
    leaf = _snapshot(tmp_path, _CODEC, text, calls["units"][2]["purl"], [target])
    calls["units"][2] = leaf
    review["targets"][0]["sha256"] = leaf["sha256"]
    _reapprove(tmp_path, calls, review)
    _rejected(argv)


def _change_entry(root, calls, review, source, callee="forward", target=None):
    call = calls["units"][0]["functions"][0]["calls"][0]
    call["offset"] = _offset(source, callee + "()")
    if target is not None:
        call["target"] = target
    main = _function(source, "main", [call])
    calls["units"][0] = _snapshot(root, _MAIN, source, None, [main])
    calls["entry"]["offset"] = review["entry"]["offset"] = main["offset"]
    _reapprove(root, calls, review)


@pytest.mark.parametrize("wrapper", [
    "// @\n", "/* /* */ @ */", "const value='@';", "const value=r'''@''';", 'const value="""@""";',
    "const value=\"#{'@'}\";", "void helper() { @ }", "class Example { @ }", "void helper() => () { @ };",
])
def test_declaration_must_be_a_top_level_token(tmp_path, wrapper):
    argv = _prepare(tmp_path)
    calls, review = read(tmp_path / "calls.json"), read(tmp_path / "review.json")
    fake = wrapper.replace("#", "$").replace("@", "void main() { g.forward(); }")
    _change_entry(tmp_path, calls, review, f"import '{_GATEWAY}' as g;\n{fake}\nvoid main() {{}}\n")
    _rejected(argv)


@pytest.mark.parametrize("directive,expression,valid", [
    ("import '@' as g;", "g.forward()", True),
    ("import '@' show forward, other hide other;", "forward()", True),
    ("import '@' show forward;", "forward()", True),
    ("import '@' as g show forward;", "forward()", False),
    ("import '@';", "g.forward()", False),
    ("import '@' hide forward;", "forward()", False),
    ("import '@' as g show other;", "g.forward()", False),
    ("import '@' as g show forward hide forward;", "g.forward()", False),
    ("import '@' deferred as g;", "g.forward()", False),
    ("import '@' as g; dynamic obj;", "obj.forward()", False),
    ("import 'package:gateway/other.dart' as g;", "g.forward()", False),
    ("// import '@' as g;\ndynamic g;", "g.forward()", False),
    ("const value=\"import '@' as g;\";", "g.forward()", False),
    ("import '@' if (dart.library.io) 'package:gateway/io.dart';", "forward()", False),
])
def test_direct_import_must_expose_the_selected_function(tmp_path, directive, expression, valid):
    argv = _prepare(tmp_path)
    calls, review = read(tmp_path / "calls.json"), read(tmp_path / "review.json")
    source = directive.replace("@", _GATEWAY) + "\nvoid main() => " + expression + ";\n"
    _change_entry(tmp_path, calls, review, source)
    if valid:
        assert ci.main(argv) == 1
        row, = read(tmp_path / "out/findings.json")
        assert row["dart_call_evidence"]["status"] == "reachable"
    else:
        _rejected(argv)


def test_prefixed_call_cannot_be_redirected_to_a_local_shadow(tmp_path):
    argv = _prepare(tmp_path)
    calls, review = read(tmp_path / "calls.json"), read(tmp_path / "review.json")
    text = f"import '{_CODEC}' as api;\nvoid encode() {{}}\nvoid forward() => api.encode();\n"
    local = _function(text, "encode")
    forward = _function(text, "forward", [{"offset": text.rindex("encode"),
                                           "target": {"uri": _GATEWAY, "offset": local["offset"]}}])
    calls["units"][0]["functions"][0]["calls"][0]["target"]["offset"] = forward["offset"]
    calls["units"][1] = _snapshot(tmp_path, _GATEWAY, text, calls["units"][1]["purl"], [local, forward])
    _reapprove(tmp_path, calls, review)
    _rejected(argv)


@pytest.mark.parametrize("path", ["package:private_dart_app/helper.dart", "../lib/helper.dart"])
def test_selected_application_library_and_relative_package_imports(tmp_path, path):
    argv = _prepare(tmp_path)
    calls, review = read(tmp_path / "calls.json"), read(tmp_path / "review.json")
    library = f"import '{_GATEWAY}';\nvoid bridge() => forward();\n"
    forward = calls["units"][0]["functions"][0]["calls"][0]["target"]
    bridge = _function(library, "bridge", [{"offset": _offset(library, "forward"), "target": forward}])
    calls["units"].append(_snapshot(tmp_path, "lib/helper.dart", library, None, [bridge]))
    middle = calls["units"][1]
    codec = middle["functions"][0]["calls"][0]["target"]
    # A relative import may move within a package but cannot name a different one.
    helper = f"import '{_CODEC}';\nvoid route() => encode();\n"
    route = _function(helper, "route", [{"offset": _offset(helper, "encode"), "target": codec}])
    util = "package:gateway/src/util.dart"
    calls["units"].append(_snapshot(tmp_path, util, helper, middle["purl"], [route]))
    text = "import 'src/util.dart' as api;\nvoid forward() => api.route();\n"
    transfer = _function(text, "forward", [{"offset": _offset(text, "route"),
                                            "target": {"uri": util, "offset": route["offset"]}}])
    forward["offset"] = transfer["offset"]
    calls["units"][1] = _snapshot(tmp_path, _GATEWAY, text, middle["purl"], [transfer])
    entry = f"import '{path}';\nvoid main() => bridge();\n"
    _change_entry(tmp_path, calls, review, entry, "bridge", {"uri": "lib/helper.dart", "offset": bridge["offset"]})
    assert ci.main(argv) == 1
    row, = read(tmp_path / "out/findings.json")
    witness, = row["dart_call_evidence"]["witnesses"]
    assert [s["symbol"] for s in witness["steps"]] == ["main", "bridge", "forward", "route", "encode"]


def test_repeated_imports_cannot_exceed_the_binding_budget():
    from scripts.dart_tokens import bindings

    text = f"import '{_GATEWAY}';\n" * 2
    with pytest.raises(ValueError):
        bindings(text, _MAIN, _PRIVATE, [], {_GATEWAY: {"forward"}}, 1)


@pytest.mark.parametrize("case", ["collision", "local", "nested", "unclosed", "overflow"])
def test_direct_imports_reject_ambiguous_names_and_bounded_input_failures(tmp_path, case):
    argv = _prepare(tmp_path)
    calls, review = read(tmp_path / "calls.json"), read(tmp_path / "review.json")
    directive = f"import '{_GATEWAY}';\n"
    if case == "collision":
        directive += "import 'package:gateway/other.dart';\n"
        source = "void forward() {}"
        calls["units"].append(_snapshot(tmp_path, "package:gateway/other.dart", source, calls["units"][1]["purl"],
                                         [_function(source, "forward")]))
    if case == "nested":
        directive += "const dummy = " + "(" * 257 + "1" + ")" * 257 + ";\n"
    if case == "unclosed":
        directive += "/*"
    if case == "overflow":
        directive += "import 'dart:core' show " + "A," * 2100 + "B;\n"
    text = directive + "void main() { forward(); }\n"
    if case == "local":
        text += "void forward() {}\n"
    _change_entry(tmp_path, calls, review, text)
    if case == "local":
        local = {"symbol": "forward", "offset": text.rindex("forward"), "calls": [], "gaps": []}
        calls["units"][0]["functions"].append(local)
        _reapprove(tmp_path, calls, review)
    _rejected(argv)
