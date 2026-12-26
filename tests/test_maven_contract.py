"""Closed, invented Maven graphs. Never evaluate a build or read repository paths."""
from codecs import BOM_UTF8
import re

import pytest

from scripts import maven_contract as contract, maven_tree, polyglot


_GROUP = "org.example"
_OLD, _NEW = "1.2.9", "1.2.10"
_NS = ' xmlns="http://maven.apache.org/POM/4.0.0"'
_XSI = (' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"\n'
        ' xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 '
        'https://maven.apache.org/xsd/maven-4.0.0.xsd"')


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No build, external entity, network, or external program allowed")

    for api in ("socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen", "os.system"):
        monkeypatch.setattr(api, forbidden)


def _gav(name, version=_OLD, group=_GROUP):
    return f"<groupId>{group}</groupId><artifactId>{name}</artifactId><version>{version}</version>"


def _dep(name, version=_OLD, group=_GROUP, extra=""):
    return f"<dependency>{_gav(name, version, group)}{extra}</dependency>"


def _management(*dependencies):
    return f"<dependencyManagement><dependencies>{''.join(dependencies)}</dependencies></dependencyManagement>"


def _pom(name, *dependencies, version=_OLD, group=_GROUP, extra="", attrs=""):
    requirements = f"<dependencies>{''.join(dependencies)}</dependencies>" if dependencies else ""
    return (f"<project{attrs}><modelVersion>4.0.0</modelVersion>{_gav(name, version, group)}"
            f"{extra}{requirements}</project>").encode()


def _lookup(group, artifact, version):
    children = [_dep("leaf")] if artifact == "bridge" else []
    return _pom(artifact, *children, group=group, version=version)


def _prepare(raw, *, name="leaf", target=_NEW, lookup=_lookup):
    return contract.prepare(raw, _GROUP, name, target, lookup=lookup)


def _resolve(raw, lookup=_lookup):
    return contract.resolve(raw, lookup=lookup)


def _reject(function, *args, **kwargs):
    with pytest.raises(ValueError) as error:
        function(*args, **kwargs)
    reason = str(error.value)
    assert re.fullmatch("maven_[a-z_]+", reason) and "private" not in reason
    return reason


@pytest.mark.parametrize("attrs", ["", _NS, _NS + _XSI])
@pytest.mark.parametrize("bom,newline", [(b"", b"\n"), (BOM_UTF8, b"\r\n")])
def test_direct_edit_preserves_every_other_byte_including_comments(attrs, bom, newline):
    options = "<scope>compile</scope><optional>false</optional><type>jar</type>"
    raw = _pom("app", _dep("leaf", group="org.other"), _dep("leaf", "  1.2.9\t", extra=options),
               attrs=attrs, extra="<packaging>jar</packaging><!-- Версия <version>1.2.9</version> -->")
    raw = bom + b'<?xml version="1.0" encoding="UTF-8"?>' + newline + raw.replace(b"\n", newline)
    changed, proof = _prepare(raw)
    assert proof == {"strategy": "maven_direct_pin", "previous_version": _OLD,
                     "packages_checked": 3, "incoming_requirements": 1}
    assert changed == raw.replace(b"  1.2.9\t", b"  1.2.10\t")
    tree = _resolve(changed)
    assert tree == {"groupId": _GROUP, "artifactId": "app", "version": _OLD, "scope": "", "type": "jar",
                    "classifier": "", "optional": False, "children": [
                        {"groupId": group, "artifactId": "leaf", "version": version, "scope": "compile",
                         "type": "jar", "classifier": "", "optional": False, "children": []}
                        for group, version in (("org.other", _OLD), (_GROUP, _NEW))]}


def test_indirect_override_retains_true_ancestry_and_can_be_upgraded_again():
    raw = _pom("app", _dep("bridge"))
    changed, proof = _prepare(raw)
    assert proof == {"strategy": "maven_transitive_management", "previous_version": _OLD,
                     "packages_checked": 3, "incoming_requirements": 1}
    assert changed == _pom("app", _dep("bridge"), extra=_management(_dep("leaf", _NEW)))
    newer, proof = _prepare(changed, target="1.2.11")
    assert newer == changed.replace(b"1.2.10", b"1.2.11") and proof["previous_version"] == _NEW
    for data, expected in ((raw, _OLD), (changed, _NEW), (newer, "1.2.11")):
        calls = []

        def capture(*args):
            calls.append(args)
            return _lookup(*args)

        tree = _resolve(data, capture)
        assert calls == [(_GROUP, "bridge", _OLD), (_GROUP, "leaf", expected)]
        inv = polyglot._Inventory("maven-tree", True)
        metrics = maven_tree.project(inv, tree, polyglot._ROOT)
        assert metrics == dict(nodes=2, direct=1, transitive=1, disconnected=0, omitted_test=0)
        assert inv.reasons == {"maven_tree_coverage_not_verified"}
        assert [node["purl"] for node in inv.components] == [
            "pkg:maven/org.example/bridge@1.2.9", f"pkg:maven/org.example/leaf@{expected}"]


@pytest.mark.parametrize("unit", [b"\t", b"  ", b"    "])
def test_insert_uses_existing_indentation_bom_and_crlf(unit):
    start = BOM_UTF8 + b"<project><modelVersion>4.0.0</modelVersion>" + _gav("app").encode()
    start += b"<!-- <dependencies/> -->\r\n" + unit
    tail = b"<dependencies>\r\n" + 2 * unit + _dep("bridge").encode() + b"\r\n" + unit + b"</dependencies></project>"
    changed, _ = _prepare(start + tail)
    block = [b"<dependencyManagement>", unit + b"<dependencies>", 2 * unit + b"<dependency>",
             3 * unit + b"<groupId>org.example</groupId>", 3 * unit + b"<artifactId>leaf</artifactId>",
             3 * unit + b"<version>1.2.10</version>", 2 * unit + b"</dependency>",
             unit + b"</dependencies>", b"</dependencyManagement>", b""]
    assert changed == start + (b"\r\n" + unit).join(block) + tail


@pytest.mark.parametrize("extra", [
    "<parent/>", "<build><plugins/></build>", "<properties/>", "<repositories/>", "<profiles/>",
    "<modules/>", "<pluginRepositories/>", "<distributionManagement/>", "<packaging>pom</packaging>",
    "<version>1.2.9</version>", "<dependencies/>", "<name>private</name>", "unexpected-text",
    "<?hidden private?>", "<![CDATA[private]]>", '<groupId xml:space="preserve">org.example</groupId>',
])
def test_project_effects_rejected_before_lookup(extra):
    def forbidden(*args):
        pytest.fail("The root POM must be valid before consulting the repository")

    _reject(_prepare, _pom("app", _dep("leaf"), extra=extra), lookup=forbidden)


@pytest.mark.parametrize("extra", [
    "<scope>test</scope>", "<scope>system</scope><systemPath>/private</systemPath>",
    "<scope>runtime</scope>", "<scope>provided</scope>", "<type>pom</type>", "<type>test-jar</type>",
    "<classifier>sources</classifier>", "<optional>true</optional>", "<optional>0</optional>",
    "<exclusions/>", "<version>1.2.9</version>", "<scope>compile</scope><scope>compile</scope>",
])
def test_dependency_must_be_an_ordinary_nonoptional_compile_jar(extra):
    _reject(_resolve, _pom("app", _dep("leaf", extra=extra)))


@pytest.mark.parametrize("version", [
    "1", "1.2", "1.2.03", "1.2.3-SNAPSHOT", "1.2.3.0", "latest", "RELEASE", "[1.2.9]", "(,1.3.0]",
    "[1.2.9,)", "1.2.1234567890", "1.2.$" + "{patch}", "1.2.&#57;", "1.<!-- note -->2.9", "",
])
def test_only_literal_numeric_versions_in_project_all_dependencies_and_candidate(version):
    _reject(_resolve, _pom("app", _dep("leaf"), version=version))
    _reject(_resolve, _pom("app", _dep("leaf", version)))
    _reject(_prepare, _pom("app", _dep("leaf")), target=version)


@pytest.mark.parametrize("attrs", [
    ' xmlns="https://private.invalid/"', ' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"',
    _NS + ' other="secret"', _NS + _XSI.replace("https://maven.apache.org/xsd", "https://private.invalid"),
    _NS + _XSI.replace("XMLSchema-instance", "not-schema-instance"), _NS + ' xsi:schemaLocation="a b"',
])
def test_unknown_namespaces_and_attributes(attrs):
    _reject(_resolve, _pom("app", _dep("leaf"), attrs=attrs))


@pytest.mark.parametrize("mutate", [
    lambda b: b.replace(b"<dependency>", b'<dependency xmlns="">'),
    lambda b: b.replace(b"<artifactId>", b'<artifactId id="private">'),
    lambda b: b.replace(b"4.0.0", b"4.1.0"),
    lambda b: b'<?xml version="1.0" encoding="ISO-8859-1"?>' + b,
    lambda b: b'<!DOCTYPE project SYSTEM "file:///private">' + b,
    lambda b: b'<!DOCTYPE project [<!ENTITY x "private">]>' + b,
    lambda b: b'<?xml-stylesheet type="text/xsl" href="https://private.invalid/"?>' + b,
    lambda b: b.replace(b"org.example", b"../private"), lambda b: b[:-1],
    lambda b: b.decode().encode("utf-16"), lambda b: b"\xff" + b,
    lambda b: b + b"\r\n\n", lambda b: b + b" " * (256 * 1024),
    lambda b: b + b, lambda b: b"<project>" * 99 + b"</project>" * 99,
    lambda b: b"<project>" + b"<x/>" * 512 + b"</project>", lambda b: None, lambda b: "private",
])
def test_untrusted_or_oversize_xml_abstains_without_echoes(mutate):
    _reject(_resolve, mutate(_pom("app", _dep("leaf"), attrs=_NS)))


@pytest.mark.parametrize("target", [_OLD, "1.2.8", "1.3.0", "2.0.0"])
def test_only_increasing_patch_releases(target):
    assert _reject(_prepare, _pom("app", _dep("leaf")), target=target) == "maven_not_patch_upgrade"


@pytest.mark.parametrize("bad", [
    _pom("wrong"), _pom("leaf", group="org.other"), _pom("leaf", version="1.2.4"),
    _pom("leaf", extra="<build/>"), _pom("leaf", extra=_management(_dep("child"))), None, b"private",
])
@pytest.mark.parametrize("candidate", [False, True])
def test_release_must_be_present_plain_and_identity_bound(candidate, bad):
    def lookup(group, artifact, version):
        return bad if (version == _NEW) is candidate else _lookup(group, artifact, version)

    _reject(_prepare, _pom("app", _dep("leaf")), lookup=lookup)


@pytest.mark.parametrize("fail", [ValueError("private-path"), OSError("private"), KeyError("private"),
                                  ValueError("maven_jar_hash_mismatch")])
def test_lookup_diagnostics_are_closed(fail):
    def lookup(*args):
        raise fail

    reason = _reject(_resolve, _pom("app", _dep("leaf")), lookup=lookup)
    assert reason == ("maven_jar_hash_mismatch" if str(fail) == "maven_jar_hash_mismatch" else "maven_lookup_failed")


@pytest.mark.parametrize("next_deps", [
    [], [_dep("child", "1.2.8")], [_dep("other")], [_dep("child"), _dep("other")],
])
def test_changed_dependencies_are_never_resolved_from_a_candidate(next_deps):
    def lookup(group, artifact, version):
        if artifact == "child" and version == _OLD:
            return _pom("child")
        assert artifact == "leaf"
        return _pom("leaf", *([_dep("child")] if version == _OLD else next_deps), version=version)

    assert _reject(_prepare, _pom("app", _dep("leaf")), lookup=lookup) == "maven_requirements_changed"


@pytest.mark.parametrize("direct", [True, False])
def test_nonleaf_target_preserves_descendants(direct):
    def lookup(group, artifact, version):
        if artifact == "leaf":
            return _pom("leaf", _dep("child"), _dep("second"), version=version)
        return _lookup(group, artifact, version)

    raw = _pom("app", _dep("leaf" if direct else "bridge"))
    changed, proof = _prepare(raw, lookup=lookup)
    assert proof["packages_checked"] == (4 if direct else 5)
    old, new = _resolve(raw, lookup), _resolve(changed, lookup)
    original = old["children"][0]
    target = original if direct else original["children"][0]
    assert target["artifactId"] == "leaf" and target["version"] == _OLD
    target["version"] = _NEW
    assert new == old


@pytest.mark.parametrize("dependency", ["leaf", "bridge"])
def test_updated_pom_must_fit_the_same_byte_budget(dependency):
    raw = _pom("app", _dep(dependency))
    padded = raw.ljust(256 * 1024, b" ")
    assert _resolve(raw) == _resolve(padded)
    assert _reject(_prepare, padded) == "maven_pom_limit"


@pytest.mark.parametrize("management", [
    _management(), _management(_dep("bridge")), _management(_dep("missing")), _management(_dep("leaf", "1.2.0")),
    _management(_dep("leaf", "1.3.0")), _management(_dep("leaf"), _dep("more")),
    _management(_dep("leaf")) * 2, "<dependencyManagement/>",
])
def test_management_is_limited_to_one_existing_transitive_patch(management):
    _reject(_resolve, _pom("app", _dep("bridge"), extra=management))


def test_direct_patch_after_a_transitive_patch_preserves_the_existing_override():
    raw = _pom("app", _dep("bridge"))
    managed, _ = _prepare(raw)
    updated, proof = _prepare(managed, name="bridge")
    assert updated == _pom("app", _dep("bridge", _NEW), extra=_management(_dep("leaf", _NEW)))
    assert proof == {"strategy": "maven_direct_pin", "previous_version": _OLD,
                     "packages_checked": 3, "incoming_requirements": 1}
    bridge, = _resolve(updated)["children"]
    leaf, = bridge["children"]
    assert bridge["version"] == leaf["version"] == _NEW


def test_management_of_a_different_transitive_target_is_out_of_scope():
    def lookup(group, artifact, version):
        if artifact == "other":
            return _pom("other", _dep("second"))
        return _lookup(group, artifact, version)

    raw = _pom("app", _dep("bridge"), _dep("other"), extra=_management(_dep("leaf", _NEW)))
    assert _reject(_prepare, raw, name="second", lookup=lookup) == "maven_target_invalid"
    assert _reject(_prepare, raw, name="missing") == "maven_target_invalid"


@pytest.mark.parametrize("root,reason", [
    (_pom("app"), "maven_no_dependencies"), (_pom("app", _dep("app")), "maven_graph_cycle"),
    (_pom("app", _dep("bridge"), _dep("bridge")), "maven_duplicate_dependency"),
    (_pom("app", _dep("bridge"), _dep("leaf")), "maven_duplicate_dependency"),
    (_pom("app", _dep("bridge"), _dep("leaf", _NEW)), "maven_dependency_conflict"),
])
def test_repeated_or_conflicting_declarations_are_never_mediated(root, reason):
    assert _reject(_resolve, root) == reason


def test_cycles_and_shared_subtrees_are_blocked_before_repeated_lookup():
    calls = []

    def lookup(group, artifact, version):
        assert artifact not in calls
        calls.append(artifact)
        return _pom(artifact, _dep("left" if artifact == "shared" else "shared"))

    assert _reject(_resolve, _pom("app", _dep("left")), lookup) == "maven_graph_cycle"
    assert calls == ["left", "shared"]
    calls.clear()

    def diamond(group, artifact, version):
        assert artifact not in calls
        calls.append(artifact)
        return _pom(artifact) if artifact == "shared" else _pom(artifact, _dep("shared"))

    assert _reject(_resolve, _pom("app", _dep("left"), _dep("right")), diamond) == "maven_duplicate_dependency"
    assert calls == ["left", "shared", "right"]


def test_budget_for_unique_coordinates_candidate_and_depth():
    many = [_dep("lib" + str(i)) for i in range(63)]
    _, proof = _prepare(_pom("app", *many), name="lib0")
    assert proof["packages_checked"] == 64
    assert _reject(_resolve, _pom("app", *many, _dep("extra"))) == "maven_package_limit"
    assert _reject(_resolve, _pom("app", *many[1:], _dep("bridge"))) == "maven_package_limit"
    calls = []

    def chain(group, name, version):
        current = int(name[3:])
        calls.append(current)
        if current == length:
            return _pom(name)
        return _pom(name, _dep("lib" + str(current + 1)))

    root = _pom("app", _dep("lib1"))
    length = 24
    _resolve(root, chain)
    assert calls == list(range(1, 25))
    calls.clear()
    length = 25
    assert _reject(_resolve, root, chain) == "maven_package_limit"
    assert calls == list(range(1, 25))
