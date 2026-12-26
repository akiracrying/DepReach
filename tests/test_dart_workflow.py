"""Verify the analyzer tool stays separate from the Python scanner."""
from pathlib import Path
import re

import yaml


_ROOT = Path(__file__).resolve().parents[1]
_TOOL = _ROOT / "tools/dart_capture"


def test_dart_capture_tool_uses_locked_public_packages():
    spec = yaml.safe_load((_TOOL / "pubspec.yaml").read_bytes())
    lock = yaml.safe_load((_TOOL / "pubspec.lock").read_bytes())
    assert spec["publish_to"] == "none"
    assert spec["dependencies"]["analyzer"] == "14.8.0"
    assert {name: pin["version"] for name, pin in lock["packages"].items()
            if pin["dependency"] == "direct main"} == spec["dependencies"]
    for name, pin in lock["packages"].items():
        assert pin["source"] == "hosted"
        desc = pin["description"]
        assert desc["name"] == name and desc["url"] == "https://pub.dev"
        assert re.fullmatch(r"[a-f0-9]{64}", desc["sha256"])


def test_dart_native_job_verifies_the_sdk_and_enforces_only_the_tool_lock():
    flow = yaml.safe_load((_ROOT / ".github/workflows/tests.yml").read_bytes())
    job = flow["jobs"]["tests"]
    assert job["runs-on"] == "ubuntu-latest"
    assert job.get("permissions", flow["permissions"]) == {"contents": "read"}
    step, = [s for s in job["steps"] if "tests/test_dart_calls_native.py" in s.get("run", "")]
    assert step["if"] == "matrix.python == '3.11'"
    script = step["run"]
    assert "/3.14.5/sdk/dartsdk-linux-x64-release.zip" in script
    assert "digest=a3adc63537fd9b84a3cc53bd3efff002f9360afb73ca9da6c43e1295e1b1051c" in script
    assert script.index("sha256sum --strict -c -") < script.index("unzip -q") < script.index("pub get")
    assert 'PUB_CACHE="$RUNNER_TEMP/dart-tools"' in script
    assert script.count("pub get") == 1
    assert "pub get --enforce-lockfile --no-example --directory=tools/dart_capture" in script
    assert script.index("pub get") < script.index("python -m pytest tests/test_pub_native.py")
