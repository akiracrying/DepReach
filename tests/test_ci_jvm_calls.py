"""Bind classpath evidence to one export. Native javac tests cover the byte reader."""
from dataclasses import replace
import hashlib

import pytest

from scripts import ci, jvm_class, jvm_jars, watch
from tests.test_ci import read, write
from tests.test_ci_resolved_exports import _jar, _advisories, _MAVEN, _JAVA_LEAF, _JAVA_PARENT
from tests.test_fleet import offline


_MAIN = "([Ljava/lang/String;)V"
_TARGET = ("sample/Codec", "encode", "(I)V")
_ORIGIN = ("client/App", "main", _MAIN)


def _class(key, access=9, calls=(), gaps=()):
    return jvm_class.ClassFile(key[0], 1, 61, {key[1:]: jvm_class.Method(access, calls, gaps)})


@pytest.fixture
def project(tmp_path, monkeypatch, offline):
    inventory, jars = tmp_path / "inventory", tmp_path / "jars"
    jars.mkdir()
    catalogue = tmp_path / "review.json"
    db = write(tmp_path / "osv.json", _advisories())
    output = tmp_path / "result"
    extras = []
    classes = {
        "entry": _class(_ORIGIN, calls=(jvm_class.Call(*_TARGET, "invokestatic", 0),)),
        "bridge": _class(("sample/Bridge", "unused", "()V")),
        "lib": _class(_TARGET),
    }

    def mock_reader(raw, *, java, allow_clojure_sources=False):
        cls = classes[raw.decode()]
        if cls is None and allow_clojure_sources:
            return {}
        return {cls.owner: cls}

    monkeypatch.setattr(jvm_jars, "read", mock_reader)

    def file(name, /, **details):
        data = name.encode()
        path = jars / (name + ".jar")
        path.write_bytes(data)
        return {"file": path.name, "sha256": hashlib.sha256(data).hexdigest(), **details}

    leaf = _jar("codec", "1.2.3", scope="runtime")
    app = _jar("app", "1.0.0", _jar("gateway", "2.0.0", leaf), scope="")
    review = {"format": "depreach.jvm.review", "schema_version": 1, "java": 17,
              "entry": file("entry", owner=_ORIGIN[0], name="main", descriptor=_MAIN),
              "classpath": [file("bridge", purl=_JAVA_PARENT), file("lib", purl=_JAVA_LEAF)],
              "targets": [{"purl": _JAVA_LEAF, "advisory": "TEST-JAVA", "owner": _TARGET[0],
                           "name": _TARGET[1], "descriptor": _TARGET[2]}]}

    def run(expected=4):
        export = write(inventory / _MAVEN, app)
        review.setdefault("input_sha256", hashlib.sha256(export.read_bytes()).hexdigest())
        write(catalogue, review)
        args = [str(inventory), "--offline", "--advisories", str(db), "--jvm-jars", str(jars),
                "--jvm-reviewed-targets", str(catalogue), "-o", str(output), *extras]
        assert ci.main(args) == expected
        summary = read(output / "summary.json")
        assert summary["exit_code"] == expected
        if expected == 4:
            assert summary["errors"] and summary["findings"] == 0
            return
        assert summary["coverage"] == "partial"
        assert summary["projects"][0]["inventory_reasons"] == ["maven_tree_coverage_not_verified"]
        assert "JVM static call review" in (output / "index.html").read_text(encoding="utf-8")
        assert "JVM static call review" in (output / "summary.md").read_text(encoding="utf-8")
        finding, = read(output / "findings.json")
        assert finding["reachability"]["is_reachable"] is None
        return finding["jvm_call_evidence"]

    return review, classes, app, leaf, extras, run


@pytest.mark.parametrize("case", [
    "stale", "wrong_version", "mismatched_jar", "duplicate_owner", "duplicate_file", "extra",
    "test", "provided", "duplicate_occurrence", "no_parent", "conflict", "missing_overload",
    "duplicate_target", "static_initializer", "path", "absolute", "wrong_java", "wrong_main", "no_main",
])
def test_unbound_classpath_rejected(project, case):
    doc, classes, app, leaf, _, run = project
    main, cp, targets = doc["entry"], doc["classpath"], doc["targets"]
    if case == "stale":
        doc["input_sha256"] = "0" * 64
    elif case == "wrong_version":
        leaf["version"] = "1.2.4"
    elif case == "mismatched_jar":
        targets[0]["purl"] = _JAVA_PARENT
    elif case == "duplicate_owner":
        classes["bridge"] = classes["lib"]
    elif case == "duplicate_file":
        cp[0].update(file="lib.jar", sha256=cp[1]["sha256"])
    elif case == "extra":
        doc["override"] = True
    elif case in ("test", "provided"):
        leaf["scope"] = case
    elif case == "duplicate_occurrence":
        app["children"].append(leaf)
    elif case == "no_parent":
        cp.pop(0)
    elif case == "conflict":
        app["children"].append(_jar("codec", "1.2.4"))
    elif case == "missing_overload":
        targets[0]["descriptor"] = "(J)V"
    elif case == "duplicate_target":
        targets.append(targets[0])
    elif case == "static_initializer":
        targets[0].update(name="<clinit>", descriptor="()V")
    elif case in ("path", "absolute"):
        main["file"] = "../entry.jar" if case == "path" else "/entry.jar"
    elif case == "wrong_java":
        doc["java"] = True
    elif case == "wrong_main":
        main["descriptor"] = "()V"
    else:
        classes["entry"] = _class(_ORIGIN, access=1)
    run()


@pytest.mark.parametrize("case,reason", [
    ("virtual", "virtual_dispatch"), ("private", "unresolved_call"),
    ("protected", "access_unverified"), ("hidden_class", "access_unverified"),
    ("missing", "unresolved_call"), ("static_mismatch", "unresolved_call"),
    ("owner_kind", "unresolved_call"),
])
def test_doubtful_dispatch_never_creates_a_witness(project, case, reason):
    _, classes, _, _, _, run = project
    if case == "virtual":
        classes["lib"] = _class(_TARGET, access=1)
        classes["entry"] = _class(_ORIGIN, calls=(jvm_class.Call(*_TARGET, "invokevirtual", 1),))
    elif case == "private":
        classes["lib"] = _class(_TARGET, access=10)
    elif case == "protected":
        classes["lib"] = _class(_TARGET, access=12)
    elif case == "hidden_class":
        classes["lib"] = replace(classes["lib"], access=0)
    elif case == "owner_kind":
        classes["lib"] = replace(classes["lib"], access=0x0601)
    elif case == "missing":
        classes["entry"] = _class(_ORIGIN, calls=(jvm_class.Call("x/Y", "f", "()V", "invokestatic", 9),))
    else:
        classes["lib"] = _class(_TARGET, access=1)
    result = run(0)
    assert result["status"] == "unknown" and result["is_reachable"] is None
    assert result["reasons"] == [reason] and not result["witnesses"]


def test_exact_static_call_and_fresh_watch(project, tmp_path):
    _, _, _, _, extras, run = project
    extras.append("--require-complete")
    data = run(3)
    assert data["is_reachable"] is True and not data["runtime_proven"]
    assert data["witnesses"][0]["steps"][0]["offset"] == 0
    assert all("method_flags" not in step for step in data["witnesses"][0]["steps"])
    report = tmp_path / "result"
    assert "method_flag_counts" not in read(report / "summary.json")["projects"][0]["jvm_calls"]
    page = (report / "index.html").read_text(encoding="utf-8")
    assert "invokestatic at byte 0" in page and "sample/Codec.encode(I)V" in page
    fresh = tmp_path / "fresh"
    assert watch.main([str(report), "--offline", "--advisories", str(tmp_path / "osv.json"),
                       "-o", str(fresh)]) == 0
    row, = read(fresh / "findings.json")
    assert "jvm_call_evidence" not in row
    assert "jvm_calls" not in read(fresh / "summary.json")["projects"][0]


def _counts(tmp_path):
    return read(tmp_path / "result" / "summary.json")["projects"][0]["jvm_calls"].get("method_flag_counts")


def test_bridge_and_default_methods_are_distinct_visited_declarations(project, tmp_path):
    doc, classes, _, _, _, run = project
    helper = ("sample/Bridge", "forward$default", "(IILjava/lang/Object;)V")
    classes["entry"] = _class(_ORIGIN, access=0x1009, calls=(
        jvm_class.Call(*helper, "invokestatic", 0), jvm_class.Call(*helper, "invokestatic", 8)))
    classes["bridge"] = _class(helper, access=0x1009, calls=(jvm_class.Call(*_TARGET, "invokevirtual", 5),))
    classes["lib"] = _class(_TARGET, access=0x1051)
    classes["lib"].methods["encode", "(J)V"] = jvm_class.Method(0x1051, (), ())

    data = run(0)
    assert data["status"] == "reachable" and data["runtime_proven"] is False
    witness, = data["witnesses"]
    steps = witness["steps"]
    assert [(s["owner"], s["name"], s["descriptor"]) for s in steps] == [_ORIGIN, helper, _TARGET]
    assert [s["jar_sha256"] for s in steps] == [jar["sha256"] for jar in [doc["entry"], *doc["classpath"]]]
    assert [s["method_flags"] for s in steps] == [
        ["synthetic"], ["synthetic", "default_argument_helper"], ["bridge", "synthetic"]]
    assert _counts(tmp_path) == {"synthetic": 3, "default_argument_helper": 1, "bridge": 1}
    result, = read(tmp_path / "result" / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["jvm_call_evidence"] == data


@pytest.mark.parametrize("reason", [None, "virtual_dispatch"])
def test_bridge_never_redirects_to_an_overload_or_resolves_dynamic_dispatch(project, tmp_path, reason):
    _, classes, _, _, _, run = project
    classes["entry"] = _class(_ORIGIN, access=0x1009, calls=(
        jvm_class.Call("sample/Codec", "encode", "(J)V", "invokevirtual", 2),))
    access = 0x1041 if reason else 0x1051
    classes["lib"].methods["encode", "(J)V"] = jvm_class.Method(access, (), ())
    data = run(0)
    assert data["status"] == ("unknown" if reason else "no_path_found")
    assert data["is_reachable"] is (None if reason else False)
    assert data["reasons"] == ([reason] if reason else [])
    assert data["witnesses"] == []
    assert _counts(tmp_path) == ({"synthetic": 1} if reason else {"bridge": 1, "synthetic": 2})


@pytest.mark.parametrize("name,access,expected", [
    ("forward$default$1", 9, ["default_argument_helper"]),
    ("forward$default$10", 0x1011, ["synthetic", "default_argument_helper"]),
    ("$default$1", 9, []), ("forward$default$0", 9, []), ("forward$default$01", 9, []),
    ("forward$default$1extra", 9, []), ("forward$default", 9, []),
    ("access$synthetic$bridge", 9, []), ("$default", 0x1009, ["synthetic"]),
    ("forward$default", 0x1011, ["synthetic"]),
])
def test_default_helpers_are_only_shape_labels(project, tmp_path, name, access, expected):
    _, classes, _, _, _, run = project
    helper = ("sample/Bridge", name, "()I")
    opcode = "invokestatic" if access & 8 else "invokevirtual"
    classes["entry"] = _class(_ORIGIN, calls=(jvm_class.Call(*helper, opcode, 3),))
    classes["bridge"] = _class(helper, access=access, calls=(jvm_class.Call(*_TARGET, "invokestatic", 0),))
    data = run(0)
    assert data["status"] == "reachable"
    step = data["witnesses"][0]["steps"][1]
    assert step["name"] == name and step.get("method_flags", []) == expected
    assert _counts(tmp_path) == ({flag: 1 for flag in expected} or None)


@pytest.mark.parametrize("params,base,synthetic,helper", [
    ("JI", "J", True, True), ("I" * 35, "I" * 33, True, True),
    ("JI", "J", False, False), ("J", "J", True, False),
    ("JI", "JI", True, False), ("[I", "J", True, False),
])
def test_constructor_marker_requires_a_mask_and_a_matching_shorter_constructor(
        project, params, base, synthetic, helper):
    _, classes, _, _, _, run = project
    ctor = ("sample/Bridge", "<init>", f"({params}Lkotlin/jvm/internal/DefaultConstructorMarker;)V")
    classes["entry"] = _class(_ORIGIN, calls=(jvm_class.Call(*ctor, "invokespecial", 3),))
    delegate = jvm_class.Call(ctor[0], "<init>", f"({base})V", "invokespecial", 0)
    classes["bridge"] = _class(ctor, access=0x1001 if synthetic else 1,
                               calls=(delegate, jvm_class.Call(*_TARGET, "invokestatic", 3)))
    classes["bridge"].methods["<init>", "(J)V"] = jvm_class.Method(1, (), ())
    classes["bridge"].methods["<init>", f"({base})V"] = jvm_class.Method(1, (), ())
    data = run(0)
    assert data["status"] == "reachable"
    step = data["witnesses"][0]["steps"][1]
    assert step["descriptor"] == ctor[2]
    expected = ["synthetic"] if synthetic else []
    if helper:
        expected.append("default_argument_helper")
    assert step.get("method_flags", []) == expected


def test_unreviewed_advisory_remains_unsupported(project):
    review, _, _, _, _, run = project
    review["targets"][0]["advisory"] = "TEST-OTHER"
    result = run(0)
    assert result["status"] == "unsupported" and result["is_reachable"] is None


@pytest.mark.parametrize("flags", [
    ["--jvm-jars", "jars"], ["--jvm-reviewed-targets", "review"],
    ["--jvm-jars", "jars", "--jvm-reviewed-targets", "review", "--go-calls", "both"],
    ["--jvm-jars", "jars", "--jvm-reviewed-targets", "review", "--apply"],
])
def test_options_require_one_dedicated_read_only_review(flags):
    with pytest.raises(SystemExit) as exc:
        ci.main(flags)
    assert exc.value.code == 2
