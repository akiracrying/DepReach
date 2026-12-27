"""Provision pinned compilers separately, then compile only trusted test fixtures offline."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from urllib.error import URLError
from urllib.request import urlopen


# Pinned JARs were compared byte-for-byte across the two Maven Central mirrors.
_MIRRORS = ("https://repo.maven.apache.org/maven2/", "https://maven-central.storage-download.googleapis.com/maven2/")
_PINS = {
    "kotlin": (
        ("org/jetbrains/kotlin", "kotlin-compiler", "2.2.21", 58340006,
         "0885d5546e3a18d8509ae99aaf735decc7b88e0c33fc0287b5f74bc085a7cff5"),
        ("org/jetbrains/kotlin", "kotlin-stdlib", "2.2.21", 1761445,
         "6558a3d233da56a20934b32159f9db5f86ed5816ef098f78a2c223dc6abb79dd"),
        ("org/jetbrains/kotlin", "kotlin-script-runtime", "2.2.21", 44769,
         "2b1519b427b514d1536c1b425674b03fe914af637924028e9959c6625442df51"),
        ("org/jetbrains/kotlin", "kotlin-reflect", "1.6.10", 3038560,
         "3277ac102ae17aad10a55abec75ff5696c8d109790396434b496e75087854203"),
        ("org/jetbrains/kotlinx", "kotlinx-coroutines-core-jvm", "1.8.0", 1548360,
         "9860906a1937490bf5f3b06d2f0e10ef451e65b95b269f22daf68a3d1f5065c5"),
        ("org/jetbrains", "annotations", "13.0", 17536,
         "ace2a10dc8e2d5fd34925ecac03e4988b2c0f851650c94b8cef49ba1bd111478"),
    ),
    "scala": (
        ("org/scala-lang", "scala-compiler", "2.13.17", 12357949,
         "073ab364dc902519719bd6b9463562128abc5881d2a2e4b7a5e2d04cdd7bc025"),
        ("org/scala-lang", "scala-library", "2.13.17", 5940636,
         "b7822c4225243215f185925724a6edff92cf18777a136cc738276c4446fac76c"),
        ("org/scala-lang", "scala-reflect", "2.13.17", 3816847,
         "734533897bcfabe7a6e7fa09dbee165b257b0396e14e8a57c75111db8e04bb98"),
    ),
    "clojure": (
        ("org/clojure", "clojure", "1.12.2", 4230423,
         "a58bf807ecefecaea222b8b8b47e14368ee8e32cb4540b3ffefff8ca0953480d"),
        ("org/clojure", "spec.alpha", "0.5.238", 636643,
         "94cd99b6ea639641f37af4860a643b6ed399ee5a8be5d717cff0b663c8d75077"),
        ("org/clojure", "core.specs.alpha", "0.4.74", 4306,
         "eb73ac08cf49ba840c88ba67beef11336ca554333d9408808d78946e0feb9ddb"),
    ),
}


def _checked(stream, size, digest):
    data = stream.read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Unexpected compiler JAR size or SHA-256")
    return data


def _download(path, size, digest):
    for mirror in _MIRRORS:
        url = mirror + path
        try:
            with urlopen(url, timeout=90) as response:
                if response.url != url:
                    raise ValueError("Unexpected compiler mirror redirect")
                return _checked(response, size, digest)
        except (URLError, TimeoutError):
            if mirror == _MIRRORS[-1]:
                raise


def _filename(module, version):
    return f"{module}-{version}.jar"


def provision(root):
    if not root.is_absolute():
        raise ValueError("Expected an absolute toolchain path")
    root.mkdir(mode=0o700)
    for pins in _PINS.values():
        for group, module, version, size, digest in pins:
            name = _filename(module, version)
            data = _download(f"{group}/{module}/{version}/{name}", size, digest)
            with (root / name).open("xb") as target:
                target.write(data)
            print("Verified", name, digest)


def _jars(root, language):
    # Compiler manifests also reference unversioned sibling JARs. Reject any additions.
    names = {_filename(m, v) for pins in _PINS.values() for _, m, v, _, _ in pins}
    if not root.is_absolute() or {p.name for p in root.iterdir()} != names:
        raise ValueError("Unexpected JVM toolchain contents")
    jars = {}
    for _, module, version, size, digest in _PINS[language]:
        path = root / _filename(module, version)
        if path.is_symlink() or not path.is_file():
            raise ValueError("Expected an ordinary compiler JAR")
        with path.open("rb") as stream:
            _checked(stream, size, digest)
        jars[module] = path
    return jars


def _classpath(paths):
    if any(not p.is_absolute() or os.pathsep in str(p) or "*" in str(p) for p in paths):
        raise ValueError("Expected absolute JVM classpath entries")
    return os.pathsep.join(map(str, paths))


def _compile(output, *args):
    javac = Path(os.environ["DEPREACH_JAVAC_BINARY"])
    if not javac.is_absolute() or not javac.is_file():
        raise ValueError("Expected an absolute path to javac")
    java = javac.resolve().with_name("java.exe" if os.name == "nt" else "java")
    output.mkdir()
    with TemporaryDirectory() as work:
        env = {key: work for key in ("HOME", "USERPROFILE", "TEMP", "TMP", "TMPDIR")}
        env["PATH"] = str(Path(work) / "no-tools")
        if os.name == "nt":
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        subprocess.run([java, "-Dfile.encoding=UTF-8", f"-Duser.home={work}", f"-Djava.io.tmpdir={work}", *args],
                       cwd=work, env=env, stdin=subprocess.DEVNULL, check=True, timeout=90)


def compile_sources(language: str, source_dir: Path, output: Path, classpath: tuple[Path, ...] = ()) -> None:
    """Compile authored sources for Java 17 without running the resulting application."""
    suffix = {"kotlin": "*.kt", "scala": "*.scala"}[language]
    files = sorted(source_dir.resolve().glob(suffix))
    if not files or any(p.is_symlink() or not p.is_file() for p in files):
        raise ValueError("Missing or invalid authored fixture")
    jars = _jars(Path(os.environ["DEPREACH_JVM_TOOLCHAIN"]), language)
    if language == "kotlin":
        library = jars["kotlin-stdlib"]
        compiler = ["org.jetbrains.kotlin.cli.jvm.K2JVMCompiler", "-Xjdk-release=17", "-no-reflect",
                    "-no-stdlib", "-Xdisable-default-scripting-plugin"]
    else:
        library = jars["scala-library"]
        compiler = ["scala.tools.nsc.Main", "-release:17", "-encoding", "UTF-8"]
    sources = _classpath((library, *classpath))
    tools = _classpath(jars.values())
    _compile(output, "-cp", tools, *compiler, "-classpath", sources, "-d", output.resolve(), *files)


def compile_clojure(source_dir: Path, output: Path, namespaces: tuple[str, ...],
                    classpath: tuple[Path, ...] = (), *, direct: bool) -> None:
    """AOT compilation evaluates namespace forms. Use only trusted, authored fixtures."""
    if type(direct) is not bool or not namespaces or source_dir.is_symlink():
        raise ValueError("Expected authored namespaces and an explicit linking mode")
    root = source_dir.resolve()
    for name in namespaces:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)*", name):
            raise ValueError("Invalid fixture namespace")
        path = root.joinpath(*name.replace("-", "_").split(".")).with_suffix(".clj")
        if path.resolve() != path or not path.is_file():
            raise ValueError("Missing or invalid authored fixture")
    jars = _jars(Path(os.environ["DEPREACH_JVM_TOOLCHAIN"]), "clojure")
    sources = _classpath((*jars.values(), root, *classpath))
    _compile(output, f"-Dclojure.compile.path={output.resolve()}",
             f"-Dclojure.compiler.direct-linking={str(direct).lower()}",
             "-cp", sources, "clojure.lang.Compile", *namespaces)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="Absolute path of a new private directory")
    provision(parser.parse_args().directory)
