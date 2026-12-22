"""The rule is reviewed input. It can name a single replacement but cannot provide code."""
import ast
import hashlib
import json

import pytest

from scripts import migration


RECIPE = {
    "schema": 1, "purl": "pkg:pypi/demo@1.2.0", "target_purl": "pkg:pypi/demo@1.3.0",
    "module": "demo", "old": "old", "new": "new", "file": "app.py", "sha256": "a" * 64,
    "wrapper": "convert", "args": ["hello"], "expected": "HELLO", "reference": "https://example.test/upgrade",
}


def _load(tmp_path, **fields):
    rule = tmp_path / "rule.json"
    raw = json.dumps({**RECIPE, **fields}, ensure_ascii=False).encode()
    rule.write_bytes(raw)
    result, digest = migration.load_rule(rule, [tmp_path / "app"])
    assert digest == hashlib.sha256(raw).hexdigest()
    return result


@pytest.mark.parametrize("edit", [
    {"schema": False}, {"extra": "nonstandard"}, {"module": "json"}, {"module": "import demo"},
    {"module": "1"}, {"new": "old"}, {"new": "demo.next"}, {"new": "__name__"},
    {"old": "class"}, {"wrapper": "x()"}, {"reference": "https://user:token@example.test"},
    {"reference": "file://secret"}, {"args": ["ok"] * 9}, {"args": {"kw": 1}}, {"args": [1.01]},
    {"expected": ["x"]}, {"expected": 2**64}, {"expected": "\n"}, {"expected": "a" * 257},
    {"purl": "pkg:npm/demo@1.2.0"}, {"target_purl": "pkg:pypi/demo@1.3.0?local=1"},
    {"target_purl": "pkg:pypi/demo@>=1.2.0"}, {"sha256": "z" * 64},
    *[{"file": path} for path in ["../app.py", "app", "entry/test.py", "App.PY", "TestApp.py", "conftest.py",
                                  "demo.py", "setup.py", "AUX.py", "type.py", "os.py", "unittest.py",
                                  "self.py", "actual.py", "Migration.py", "__init__.py", "pytest.py"]],
])
def test_rule_cannot_request_arbitrary_code_or_path(tmp_path, edit):
    with pytest.raises(ValueError):
        _load(tmp_path, **edit)


@pytest.mark.parametrize("origin", ["app", "base"])
def test_rules_outside_both_revisions(tmp_path, origin):
    root, base = tmp_path / "app", tmp_path / "base"
    root.mkdir()
    base.mkdir()
    rule = tmp_path / origin / "rule.json"
    rule.write_text(json.dumps(RECIPE), encoding="utf-8")
    with pytest.raises(ValueError):
        migration.load_rule(rule, [root, base])


@pytest.mark.parametrize("expected", [None, False, -42, "hello", "é🧪", "a'); pass #", '"""\\x01'])
def test_generated_regression_is_a_single_call_with_literal_arguments(tmp_path, expected):
    args = ["'\"\\", "a'); pass #", None, False, True, 2]
    raw = migration.regression_case(_load(tmp_path, args=args, expected=expected))
    assert raw.isascii()
    module = ast.parse(raw)
    imports = [n for n in ast.walk(module) if isinstance(n, ast.Import)]
    assert [i.names[0].name for i in imports] == ["unittest", "app"]
    functions = [n for n in ast.walk(module) if isinstance(n, ast.FunctionDef)]
    fn, = functions
    action, check_type, check_value = fn.body
    assert ast.unparse(action.value.func) == "app.convert"
    assert [ast.literal_eval(arg) for arg in action.value.args] == args
    assert ast.unparse(check_type.value.func) == "self.assertIs"
    assert ast.unparse(check_value.value.func) == "self.assertEqual"
    assert ast.literal_eval(check_value.value.args[1]) == expected


def test_generated_test_has_encoded_size_limit(tmp_path):
    rule = _load(tmp_path, args=["🧪" * 256] * 8)
    with pytest.raises(migration._Blocked, match="regression_size_limit"):
        migration.regression_case(rule)
