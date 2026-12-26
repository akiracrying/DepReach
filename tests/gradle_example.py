"""Build a tiny Maven repository and run Gradle only on our authored offline fixtures."""
import json
import os
from pathlib import Path
import subprocess
import zipfile


GRADLE = Path(os.environ.get("DEPREACH_GRADLE_BINARY", ""))
INIT = Path(__file__).resolve().parents[1] / "scripts" / "gradle_capture.gradle"


def publish(repo, name, version, dependencies=(), *, classes=None, classifier=None):
    """Place a test-only JAR in a local file repository. No compiler or plugin is needed."""
    folder = repo / "org" / "demo" / name / version
    folder.mkdir(parents=True, exist_ok=True)
    artifact = f"{name}-{version}"
    jar = folder / (artifact + (f"-{classifier}" if classifier else "") + ".jar")
    with zipfile.ZipFile(jar, "x") as archive:
        for path, data in (classes or {}).items():
            archive.writestr(path, data)
        if not classes:
            archive.comment = jar.name.encode()
    if not classifier:
        body = "".join(f"<dependency><groupId>org.demo</groupId><artifactId>{dep}</artifactId>"
                       f"<version>{ver}</version></dependency>" for dep, ver in dependencies)
        (folder / (artifact + ".pom")).write_text(
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.demo</groupId>"
            f"<artifactId>{name}</artifactId><version>{version}</version>"
            f"<dependencies>{body}</dependencies></project>", encoding="utf-8")
    return jar


def application(root, dependencies, *, rules=""):
    app = root / "app"
    app.mkdir()
    (app / "settings.gradle").write_text("rootProject.name = 'private-fixture'\n", encoding="utf-8")
    (app / "build.gradle").write_text(
        "plugins { id 'java' }\n"
        "repositories { maven { url = uri('../repo') } }\n"
        "dependencyLocking { lockAllConfigurations() }\n"
        f"dependencies {{\n{dependencies}\n}}\n{rules}\n"
        "tasks.register('fixtureLocks') { doLast {\n"
        "  configurations.runtimeClasspath.resolve()\n"
        "  configurations.testRuntimeClasspath.resolve()\n"
        "} }\n"
        "tasks.named('compileJava') { doFirst { throw new GradleException('Unexpected compilation') } }\n",
        encoding="utf-8")
    return app


def run(app, *options, fail=False):
    java = Path(os.environ["JAVA_HOME"])
    assert java.is_absolute() and GRADLE.is_absolute()
    home = app.parent / "host"
    home.mkdir(exist_ok=True)
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC") if k in os.environ}
    system = [str(Path(env["SYSTEMROOT"]) / "System32")] if os.name == "nt" else ["/usr/bin", "/bin"]
    env.update(HOME=str(home), USERPROFILE=str(home), TMP=str(home), TEMP=str(home), TMPDIR=str(home),
               LANG="C.UTF-8", PATH=os.pathsep.join([str(java / "bin"), *system]), JAVA_HOME=str(java),
               GRADLE_USER_HOME=str(home / "cache"))
    result = subprocess.run([GRADLE, "--offline", "--no-daemon", "--no-scan", "--no-configuration-cache",
                             "--max-workers=2", "--console=plain", *options],
                            cwd=app, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=160)
    assert (result.returncode != 0) == fail, (result.stdout + result.stderr).decode(errors="replace")[-3000:]
    return result


def lock(app):
    run(app, "--write-locks", "fixtureLocks")
    return app / "gradle.lockfile"


def capture(app, path, *, fail=False):
    result = run(app, "--init-script", str(INIT), f"-PdepreachOutput={path}", "depreachRuntimeGraph", fail=fail)
    if fail:
        return result
    return json.loads(path.read_bytes())
