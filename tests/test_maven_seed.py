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
_SAVE = _STEPS[_STEPS.index(_CACHE) + 2]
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
    partial_then_empty) if [[ -s failed ]]; then return 0; fi; echo once > failed; echo partial > seed.json ;;
    success) echo ok > seed.json; return 0 ;;
    empty) return 0 ;;
    broken) echo 'Plugin resolution failed'; return 1 ;;
    limited) echo partial > seed.json ;;
  esac
  echo 'status code: 429, reason phrase: Too Many Requests'
  return 1
}
"""


def test_only_default_branch_pushes_save_the_public_plugin_directory():
    pin = "caa296126883cff596d87d8935842f9db880ef25"
    assert _CACHE["if"] == ("matrix.python == '3.11' && (github.event_name == 'pull_request' || "
                            "(github.event_name == 'push' && github.ref_type == 'branch'))")
    assert _CACHE["uses"] == "actions/cache/restore@" + pin
    assert _CACHE["with"]["path"] == "$"+"{{ runner.temp }}/tree-cache"
    assert set(_CACHE["with"]) == {"path", "key"}
    assert _CACHE["with"]["key"] == "depreach-test-maven-tree-3.9.0-v2-${{ runner.os }}-${{ runner.arch }}"
    assert _SAVE["uses"] == "actions/cache/save@" + pin
    assert _SAVE["if"] == ("success() && matrix.python == '3.11' && github.event_name == 'push' && "
                           "github.ref_type == 'branch' && steps.tree-seed.outputs.default-branch == 'true' "
                           "&& steps.tree-cache.outputs.cache-hit != 'true' && steps.tree-cache.outputs.cache-primary-key != ''")
    assert _SAVE["with"] == {"path": _CACHE["with"]["path"], "key": "${{ steps.tree-cache.outputs.cache-primary-key }}"}
    assert _SEED["id"] == "tree-seed"
    assert _SEED["env"] == {"CACHED": "${{ steps.tree-cache.outputs.cache-hit }}",
                            "MATCHED": "${{ steps.tree-cache.outputs.cache-matched-key }}",
                            "PRIMARY": "${{ steps.tree-cache.outputs.cache-primary-key }}",
                            "DEFAULT_BRANCH": "${{ github.event.repository.default_branch }}"}
    assert _SEED["working-directory"] == "$"+"{{ runner.temp }}"
    assert "maven-dependency-plugin:3.9.0:tree" in _SEED["run"]


def _simulate(tmp_path, cached, matched, result, ref="refs/heads/main"):
    env = {k: v for k, v in os.environ.items() if k.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP"}}
    env.update(RESULT=result, CACHED=cached, MATCHED=matched, PRIMARY="exact", RUNNER_TEMP=".",
               DEFAULT_BRANCH="main", GITHUB_REF=ref, GITHUB_OUTPUT="../outputs")
    return subprocess.run([_BASH, "--noprofile", "--norc", "-c", _MOCK + _SEED["run"]],
                          env=env, cwd=tmp_path, stdin=subprocess.DEVNULL, capture_output=True, timeout=15)


@pytest.mark.skipif(not _BASH, reason="requires Bash")
@pytest.mark.parametrize("cached,result,expected,calls", [
    ("true", "success", 0, ["-o"]),
    ("true", "limited", 1, ["-o"]),
    ("", "success", 0, ["-U"]),
    ("false", "retry", 0, ["-U", "delay 30", "-U"]),
    ("false", "partial_then_empty", 1, ["-U", "delay 30", "-U"]),
    ("", "limited", 1, ["-U", "delay 30", "-U", "delay 90", "-U"]),
    ("false", "broken", 1, ["-U"]),
    ("false", "empty", 1, ["-U"]),
])
def test_plugin_seed_uses_offline_cache_or_bounded_retries(tmp_path, cached, result, expected, calls):
    run = _simulate(tmp_path, cached, "exact" if cached == "true" else "", result)
    assert run.returncode == expected, run.stderr
    assert (tmp_path / "calls").read_text().splitlines() == calls
    assert (tmp_path / "outputs").exists() is (expected == 0)


@pytest.mark.skipif(not _BASH, reason="requires Bash")
@pytest.mark.parametrize("cached,matched", [("false", "partial"), ("true", "EXACT"), ("true", "")])
def test_partial_hit_cannot_run_maven_or_seed_another_cache(tmp_path, cached, matched):
    run = _simulate(tmp_path, cached, matched, "success")
    assert run.returncode == 1 and b"unexpected Maven plugin cache key" in run.stdout
    assert not (tmp_path / "calls").exists()


@pytest.mark.skipif(not _BASH, reason="requires Bash")
@pytest.mark.parametrize("ref", ["refs/heads/Main", "refs/heads/feature", "refs/tags/main", "refs/pull/42/merge"])
def test_only_exact_default_branch_can_mark_a_successful_seed_for_saving(tmp_path, ref):
    run = _simulate(tmp_path, "", "", "success", ref)
    assert run.returncode == 0 and not (tmp_path / "outputs").exists()
