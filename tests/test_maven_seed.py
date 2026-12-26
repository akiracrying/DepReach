"""Exercise the hosted retry loop with no network, actual Maven or real sleeps."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest
import yaml


_WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/tests.yml"
_STEPS = yaml.safe_load(_WORKFLOW.read_text(encoding="utf-8"))["jobs"]["tests"]["steps"]
_CACHE = next(step for step in _STEPS if step.get("id") == "tree-cache")
_SEED = _STEPS[_STEPS.index(_CACHE) + 1]
_BASH = os.getenv("DEPREACH_TEST_BASH") if sys.platform == "win32" else shutil.which("bash")
_MOCK = r"""
sleep() { echo "delay $1" >> ../calls; }
mvn() {
  echo "$3" >> ../calls
  case "$1 $2 $3" in
    '-B -ntp -o'|'-B -ntp -U') ;;
    *) return 1 ;;
  esac
  case "$RESULT" in
    retry) if [[ -s failed ]]; then echo ok > seed.json; return 0; fi; echo once > failed ;;
    success) echo ok > seed.json; return 0 ;;
    empty) return 0 ;;
    broken) echo 'Plugin resolution failed'; return 1 ;;
    limited) echo partial > seed.json ;;
  esac
  echo 'status code: 429, reason phrase: Too Many Requests'
  return 1
}
"""


def test_maven_cache_is_limited_to_repeated_branch_pushes_and_one_plugin_directory():
    assert "github.event_name == 'push'" in _CACHE["if"]
    assert "startsWith(github.ref, 'refs/heads/codex/ci-')" in _CACHE["if"]
    assert _CACHE["uses"] == "actions/cache@caa296126883cff596d87d8935842f9db880ef25"
    assert _CACHE["with"]["path"] == "$"+"{{ runner.temp }}/tree-cache"
    assert set(_CACHE["with"]) == {"path", "key"}
    assert "3.9.0" in _CACHE["with"]["key"] and "github.ref_name" in _CACHE["with"]["key"]
    assert _SEED["env"] == {"CACHED": "$"+"{{ steps.tree-cache.outputs.cache-hit }}"}
    assert _SEED["working-directory"] == "$"+"{{ runner.temp }}"
    assert "maven-dependency-plugin:3.9.0:tree" in _SEED["run"]


@pytest.mark.skipif(not _BASH, reason="requires Bash")
@pytest.mark.parametrize("cached,result,expected,calls", [
    ("true", "success", 0, ["-o"]),
    ("true", "limited", 1, ["-o"]),
    ("", "success", 0, ["-U"]),
    ("false", "retry", 0, ["-U", "delay 30", "-U"]),
    ("", "limited", 1, ["-U", "delay 30", "-U", "delay 90", "-U"]),
    ("false", "broken", 1, ["-U"]),
    ("false", "empty", 1, ["-U"]),
])
def test_plugin_seed_uses_offline_cache_or_bounded_retries(tmp_path, cached, result, expected, calls):
    env = {k: v for k, v in os.environ.items() if k.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP"}}
    run = subprocess.run([_BASH, "--noprofile", "--norc", "-c", _MOCK + _SEED["run"]],
                         env=dict(env, RESULT=result, CACHED=cached, RUNNER_TEMP="."),
                         cwd=tmp_path, stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
    assert run.returncode == expected, run.stderr
    assert (tmp_path / "calls").read_text().splitlines() == calls
