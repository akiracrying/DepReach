"""Compiler-independent JVM controls using the same decoded classes as the CI tests."""
from scripts import jvm_class
from tests.test_ci_jvm_calls import _class, _ORIGIN, _TARGET, project
from tests.test_fleet import offline


def test_jvm_same_name_different_descriptor(project):
    _, classes, _, _, _, run = project
    owner, name, _ = _TARGET
    descriptor = "(J)V"
    classes["lib"].methods[name, descriptor] = jvm_class.Method(9, (), ())
    classes["entry"] = _class(_ORIGIN, calls=(jvm_class.Call(owner, name, descriptor, "invokestatic", 0),))

    evidence = run(0)
    assert evidence["status"] == "no_path_found" and evidence["is_reachable"] is False
    assert not evidence["witnesses"] and not evidence["reasons"]
