"""Verify the host tool selection without fetching or executing Gradle."""
from pathlib import Path
import subprocess

import pytest
import yaml


_ROOT = Path(__file__).resolve().parents[1]
_WORKFLOW = yaml.safe_load((_ROOT / ".github/workflows/tests.yml").read_bytes())
_STEPS = _WORKFLOW["jobs"]["tests"]["steps"]
_STEP, = [step for step in _STEPS if "tests/test_gradle_native.py" in step.get("run", "")]
_DIGEST = "b266d5ff6b90eada6dc3b20cb090e3731302e553a27c5d3e4df1f0d76beaff06"


def test_native_gradle_uses_a_verified_distribution_and_isolated_cache():
    job = _WORKFLOW["jobs"]["tests"]
    assert job["runs-on"] == "ubuntu-latest"
    assert job.get("permissions", _WORKFLOW["permissions"]) == {"contents": "read"}
    assert _STEP["if"] == "matrix.python == '3.11'"
    script = _STEP["run"]
    assert 'export JAVA_HOME="$JAVA_HOME_21_X64"' in script
    assert 'mktemp -d "$RUNNER_TEMP/' in script
    assert 'export GRADLE_USER_HOME="$tools/home"' in script
    assert 'export DEPREACH_GRADLE_BINARY="$tools/gradle-9.3.1/bin/gradle"' in script
    assert 'export DEPREACH_JAVAC_BINARY="$JAVA_HOME/bin/javac"' in script
    assert "tests/test_jvm_gradle_native.py" in script and "tests/test_shadow_gradle.py" in script
    groovy = 'export DEPREACH_GROOVY_JAR="$tools/gradle-9.3.1/lib/groovy-4.0.29.jar"'
    assert "tests/test_jvm_groovy_native.py" in script
    assert "16b1259f5404bc43bf066556e043769b1f7570b2ca23fdaf169f12499677e936  $DEPREACH_GROOVY_JAR" in script
    assert script.index(groovy) < script.rindex("sha256sum --strict -c -") < script.index("python -m pytest")
    assert "archive=gradle-9.3.1-bin.zip" in script and f"digest={_DIGEST}" in script
    assert "download services.gradle.org || download downloads.gradle.org" in script
    assert script.index("sha256sum --strict -c -") < script.index("unzip -q") < script.index("python -m pytest")
    assert "gradlew" not in script


@pytest.mark.skipif(not Path("/bin/bash").is_file(), reason="Run the Gradle download guard on Ubuntu")
def test_altered_distribution_stops_before_extraction_on_both_hosts(tmp_path):
    javac = tmp_path / "jdk/bin/javac"
    javac.parent.mkdir(parents=True)
    javac.touch(mode=0o700)
    # Simulate the primary host being unavailable and a mirror returning a bad ZIP.
    stubs = """
    curl() {
      echo "$*" >> "$RUNNER_TEMP/fetch"
      [[ "$*" != *services.gradle.org* ]] || return 22
      echo invalid > "$archive"
    }
    unzip() { touch "$RUNNER_TEMP/extracted"; }
    python() { touch "$RUNNER_TEMP/tested"; }
    """
    result = subprocess.run(["/bin/bash", "-c", stubs + _STEP["run"]], cwd=tmp_path, timeout=10,
                            env={"RUNNER_TEMP": str(tmp_path), "JAVA_HOME_21_X64": str(javac.parent.parent),
                                 "PATH": "/usr/bin:/bin", "LC_ALL": "C"}, capture_output=True)
    assert result.returncode != 0 and b"gradle-9.3.1-bin.zip: FAILED" in result.stdout
    first, second = (tmp_path / "fetch").read_text().splitlines()
    assert "https://services.gradle.org/" in first and "https://downloads.gradle.org/" in second
    assert not (tmp_path / "extracted").exists() and not (tmp_path / "tested").exists()


@pytest.mark.skipif(not Path("/bin/bash").is_file(), reason="Run the Groovy archive guard on Ubuntu")
def test_altered_groovy_jar_stops_before_running_compiler_tests(tmp_path):
    javac = tmp_path / "jdk/bin/javac"
    javac.parent.mkdir(parents=True)
    javac.touch(mode=0o700)
    # Stub only the outer distribution. The inner digest check uses real sha256sum.
    stubs = """
    curl() { touch "$archive"; }
    sha256sum() {
      local record
      read -r record
      if [[ "$record" != *gradle-9.3.1-bin.zip ]]; then
        printf '%s\\n' "$record" | command sha256sum "$@"
      fi
    }
    unzip() {
      mkdir -p gradle-9.3.1/{bin,lib}
      touch gradle-9.3.1/bin/gradle
      chmod 700 gradle-9.3.1/bin/gradle
      echo altered > gradle-9.3.1/lib/groovy-4.0.29.jar
    }
    python() { touch "$RUNNER_TEMP/tested"; }
    """
    result = subprocess.run(["/bin/bash", "-c", stubs + _STEP["run"]], cwd=tmp_path, timeout=10,
                            env={"RUNNER_TEMP": str(tmp_path), "JAVA_HOME_21_X64": str(javac.parent.parent),
                                 "PATH": "/usr/bin:/bin", "LC_ALL": "C"}, capture_output=True)
    assert result.returncode != 0 and b"groovy-4.0.29.jar: FAILED" in result.stdout
    assert not (tmp_path / "tested").exists()
