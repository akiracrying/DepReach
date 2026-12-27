"""Verify the compiler bootstrap and invocation without a JDK, network or real JARs."""
import hashlib
import io
import os
from pathlib import Path

import pytest

from tests import jvm_toolchain as tools


@pytest.fixture
def kit(tmp_path, monkeypatch):
    digest = hashlib.sha256(b"jar").hexdigest()
    monkeypatch.setattr(tools, "_PINS", {
        "kotlin": (("test", "kotlin-stdlib", "1", 3, digest),),
        "scala": (("test", "scala-library", "1", 3, digest),),
        "clojure": tuple(("test", name, "1", 3, digest)
                         for name in ("clojure", "spec.alpha", "core.specs.alpha")),
    })

    def download(url, timeout):
        stream = io.BytesIO(b"jar")
        stream.url = url
        return stream

    monkeypatch.setattr(tools, "urlopen", download)
    root = tmp_path / "compiler tools"
    tools.provision(root)
    javac = tmp_path / ("javac.exe" if os.name == "nt" else "javac")
    javac.touch()
    monkeypatch.setenv("DEPREACH_JAVAC_BINARY", str(javac))
    monkeypatch.setenv("DEPREACH_JVM_TOOLCHAIN", str(root))
    monkeypatch.setattr(tools, "urlopen", lambda *a, **k: pytest.fail("No network after provisioning"))
    monkeypatch.setattr(tools.subprocess, "run", lambda *a, **k: pytest.fail("No Java for invalid inputs"))
    return root


def test_provision_requires_a_new_absolute_directory(kit):
    with pytest.raises(FileExistsError):
        tools.provision(kit)
    with pytest.raises(ValueError):
        tools.provision(Path("relative"))


@pytest.mark.parametrize("value", [b"ja", b"jab", b"jar\n", b"redirect"])
def test_failed_digest_size_or_redirect_never_falls_back_to_another_mirror(tmp_path, monkeypatch, kit, value):
    calls = []

    def mismatch(url, timeout):
        calls.append(url)
        stream = io.BytesIO(b"jar" if value == b"redirect" else value)
        stream.url = url + "/changed" if value == b"redirect" else url
        return stream

    monkeypatch.setattr(tools, "urlopen", mismatch)
    out = tmp_path / "second"
    with pytest.raises(ValueError):
        tools.provision(out)
    assert len(calls) == 1 and not list(out.iterdir())


@pytest.mark.parametrize("damage", ["unexpected", "changed", "missing", "ambiguous_path", "missing_source"])
def test_provisioned_artifacts_are_rechecked_before_compilation(tmp_path, kit, damage):
    jar = kit / "kotlin-stdlib-1.jar"
    cp = ()
    if damage == "unexpected":
        (kit / "kotlin-stdlib.jar").touch()
    elif damage == "changed":
        jar.write_bytes(b"bad")
    elif damage == "missing":
        jar.unlink()
    elif damage == "ambiguous_path":
        cp = (tmp_path / ("a" + os.pathsep + "b"),)
    if damage != "missing_source":
        (tmp_path / "Example.kt").touch()
    out = tmp_path / "compiled"
    with pytest.raises(ValueError):
        tools.compile_sources("kotlin", tmp_path, out, cp)
    assert not out.exists()


@pytest.mark.parametrize("language,source,compiler,target", [
    ("kotlin", "Example.kt", "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler", "-Xjdk-release=17"),
    ("scala", "Example.scala", "scala.tools.nsc.Main", "-release:17"),
])
def test_offline_compilation_does_not_inherit_ambient_java_settings(tmp_path, monkeypatch, kit,
                                                                   language, source, compiler, target):
    ambient = ("CLASSPATH", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "JAVA_TOOL_OPTIONS", "JAVA_HOME", "KOTLIN_HOME")
    for key in ambient:
        monkeypatch.setenv(key, "untrusted")
    src = tmp_path / source
    src.touch()
    script = tmp_path / "other.kts"
    script.touch()
    out, api = tmp_path / "classes", tmp_path / "api"
    api.mkdir()
    calls = []

    def record(args, *, cwd, env, stdin, timeout, check):
        calls.append(args)
        assert not set(env).intersection(ambient)
        assert Path(cwd).is_dir() and Path(cwd) != tmp_path
        assert stdin == tools.subprocess.DEVNULL and check and timeout > 0

    monkeypatch.setattr(tools.subprocess, "run", record)
    tools.compile_sources(language, tmp_path, out, (api,))
    args, = calls
    assert args[0] == tmp_path.resolve() / ("java.exe" if os.name == "nt" else "java")
    assert compiler in args and target in args and src.resolve() in args and script not in args
    assert args[args.index("-classpath") + 1].split(os.pathsep)[-1] == str(api)
    assert out.is_dir()


@pytest.mark.parametrize("direct", [True, False])
def test_clojure_aot_uses_only_pinned_tools_and_fixture_classes(tmp_path, monkeypatch, kit, direct):
    ambient = ("CLASSPATH", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "JAVA_TOOL_OPTIONS", "CLJ_CONFIG", "CLJ_JVM_OPTS")
    for key in ambient:
        monkeypatch.setenv(key, "untrusted")
    source, output, api = tmp_path / "source", tmp_path / "out", tmp_path / "api"
    (source / "client").mkdir(parents=True)
    (source / "client" / "test_app.clj").touch()
    api.mkdir()
    calls = []

    def record(args, *, cwd, env, stdin, timeout, check):
        assert not set(env).intersection(ambient)
        assert Path(cwd).is_dir() and Path(cwd) != source
        assert stdin == tools.subprocess.DEVNULL and check and timeout > 0
        calls.append(args)

    monkeypatch.setattr(tools.subprocess, "run", record)
    tools.compile_clojure(source, output, ("client.test-app",), (api,), direct=direct)
    args, = calls
    assert args[-2:] == ["clojure.lang.Compile", "client.test-app"]
    assert f"-Dclojure.compile.path={output.resolve()}" in args
    assert f"-Dclojure.compiler.direct-linking={str(direct).lower()}" in args
    assert output.is_dir()
    cp = args[args.index("-cp") + 1].split(os.pathsep)
    jars = ("clojure-1.jar", "spec.alpha-1.jar", "core.specs.alpha-1.jar")
    assert cp == [*(str(kit / jar) for jar in jars), str(source.resolve()), str(api)]


@pytest.mark.parametrize("damage", ["pin", "missing", "wildcard", "relative", "separator", "no_mode"])
def test_clojure_rejects_unverified_toolchain_or_inputs_before_compilation(tmp_path, kit, damage):
    source, output = tmp_path / "sample.clj", tmp_path / "out"
    if damage != "missing":
        source.touch()
    if damage == "pin":
        (kit / "spec.alpha-1.jar").write_bytes(b"bad")
    cp = {"relative": (Path("api"),), "wildcard": (tmp_path / "*",),
          "separator": (tmp_path / ("a" + os.pathsep + "b"),)}.get(damage, ())
    with pytest.raises(ValueError):
        tools.compile_clojure(tmp_path, output, ("sample",), cp, direct=None if damage == "no_mode" else False)
    assert not output.exists()


@pytest.mark.parametrize("names", [(), ("../sample",), ("@args",), ("-h",), ("a..b",), ("a/b",)])
def test_clojure_requires_explicit_fixture_namespaces(tmp_path, kit, names):
    with pytest.raises(ValueError):
        tools.compile_clojure(tmp_path, tmp_path / "out", names, direct=True)


def test_clojure_never_reuses_a_previous_build(tmp_path, kit):
    (tmp_path / "sample.clj").touch()
    output = tmp_path / "out"
    output.mkdir()
    stale = output / "sample.class"
    stale.write_bytes(b"old")
    with pytest.raises(FileExistsError):
        tools.compile_clojure(tmp_path, output, ("sample",), direct=False)
    assert stale.read_bytes() == b"old"
