"""Static PHP call controls use only authored bytes. No application code is run."""
import pytest

from scripts import build_calls, php_calls


pytest.importorskip("tree_sitter_php")
_ENTRY = r"App\Entry::run"
_DECODE = r"Demo\Codec::decode"
_SKIP = r"Demo\Codec::skip"
_CODEC = """public static function decode(): string {return 'ok';}
static function skip() { return "other"; }"""


def _file(source):
    return {"source": source.encode()}


def _graph(body, *, imports=r"use Demo\Codec as Alias;", codec=_CODEC, extra=""):
    return php_calls.analyze({
        r"App\Entry": _file(f"""<?php
declare(strict_types=1);
namespace App;
{imports}
final class Entry {{
  public static function run() {{
    {body}
  }}
  {extra}
}}"""),
        r"Demo\Codec": _file(f"<?php namespace Demo; class Codec {{ {codec} }}"),
    })


def _entry(*args, **kwargs):
    return _graph(*args, **kwargs)[_ENTRY]


@pytest.mark.parametrize("expression", [
    "Alias::decode()", r"\Demo\Codec::DECODE()", "alias::DeCoDe()", r"Other\Codec::decode()",
])
def test_direct_paths_preserve_class_and_method_spelling(expression):
    assert _entry(f"return {expression};", imports=r"use Demo\Codec as Alias, Demo as Other;") == {
        "class": r"App\Entry", "public": True, "line": 6, "calls": [(_DECODE, 7)], "gaps": [],
    }


def test_braced_namespace_private_self_and_two_qualified_paths():
    files = {
        r"App\Entry": _file(r"""<?php
namespace App {
  use Demo\Bridge;
  class Entry {
    public static function run() { return Bridge::call(); }
  }
}"""),
        r"Demo\Bridge": _file(r"""<?php namespace Demo;
class Bridge {
    public static function call() { self::helper(); }
    private static function helper() {
        namespace\Codec::decode();
        Codec::skip();
    }
}"""),
        r"Demo\Codec": _file(f"<?php namespace Demo; class Codec {{ {_CODEC} }}"),
    }
    graph = php_calls.analyze(files)
    previous, gaps = build_calls.walk(_ENTRY, lambda key: (graph[key]["calls"], graph[key]["gaps"]))
    assert not gaps
    assert list(build_calls.trace(previous, _DECODE)) == [
        (_ENTRY, 5), (r"Demo\Bridge::call", 3), (r"Demo\Bridge::helper", 5), (_DECODE, None),
    ]
    assert not graph[r"Demo\Bridge::helper"]["public"]
    assert graph[r"Demo\Bridge::helper"]["calls"] == [(_DECODE, 5), (_SKIP, 6)]


@pytest.mark.parametrize("body", [
    "if (false) { Alias::decode(); } Alias::skip();",
    "if (true) { Alias::skip(); } else { Alias::decode(); }",
    "if (false) Alias::decode(); else return Alias::skip();",
    "return Alias::skip(); Alias::decode();",
    "/* Alias::decode(); */ $x = 'Alias::decode()'; Alias::skip();",
])
def test_dead_and_non_code_mentions_do_not_create_calls(body):
    graph = _graph(body, extra="private static function unused() { Alias::decode(); }")
    assert graph[_ENTRY]["calls"] == [(_SKIP, 7)]
    assert graph[_ENTRY]["gaps"] == []
    assert graph[r"App\Entry::unused"]["calls"] == [(_DECODE, 9)]


@pytest.mark.parametrize("body,reason", [
    ("include $file;", "php_dynamic_include"),
    ("include_once 'file.php';", "php_dynamic_include"),
    ("require $file;", "php_dynamic_include"),
    ("require_once $file;", "php_dynamic_include"),
    ("return $name();", "php_dynamic_call"),
    ("$class::decode();", "php_dynamic_call"),
    ("Alias::$name();", "php_dynamic_call"),
    ("Alias::{decode}();", "php_dynamic_call"),
    ("$instance->decode();", "php_dynamic_call"),
    ("$instance?->decode();", "php_dynamic_call"),
    ("static::decode();", "php_dynamic_call"),
    ("if ($flag) { Alias::decode(); }", "php_conditional"),
    ("if (false) {} elseif (true) { Alias::decode(); }", "php_conditional"),
    ("Missing::decode();", "php_unresolved_autoload"),
    (r"\Demo\codec::decode();", "php_unresolved_autoload"),
    ("Alias::missing();", "php_unresolved_dispatch"),
    ("Alias::decode(42);", "php_call_signature"),
    ("$a = fn() => Alias::decode();", "php_unmodeled_expression"),
    ("yield Alias::decode();", "php_generator"),
])
def test_ambiguous_dispatch_and_conditional_paths_prevent_a_negative(body, reason):
    entry = _entry(body + " Alias::decode();")
    assert entry["calls"] == [] and entry["gaps"] == [reason]


@pytest.mark.parametrize("declaration", [
    "private static function decode() {}",
    "protected static function decode() {}",
    "public function decode() {}",
    "public static function __callStatic($name, $args) {return 1;}",
])
def test_inaccessible_magic_and_instance_dispatch(declaration):
    entry = _entry("Alias::decode();", codec=declaration)
    assert not entry["calls"] and entry["gaps"] == ["php_unresolved_dispatch"]


def test_nested_arguments_and_defaults_are_checked_before_outer_call():
    codec = _CODEC + " public static function wrap($input, $limit = 2) { return $input; }"
    entry = _entry("return Alias::wrap(Alias::decode());", codec=codec)
    assert entry["calls"] == [(_DECODE, 7), (r"Demo\Codec::wrap", 7)]
    assert not entry["gaps"]
    for unsupported in ("Alias::wrap();", "Alias::wrap(...);", "Alias::wrap(input: 1);", "Alias::wrap($o->x());"):
        result = _entry(unsupported, codec=codec)
        assert not result["calls"] and result["gaps"]


def test_unmodeled_parameter_initializers_and_generator_bodies_are_uncertain():
    for decl in ("$value = new Other()", "&$value", "...$args"):
        entry = _entry("Alias::decode();", codec=f"static function decode({decl}) {{}}")
        assert entry["gaps"] == ["php_call_signature"] and not entry["calls"]
    generator = _entry("Alias::decode();", codec="static function decode(){yield 1;}")
    assert generator["gaps"] == ["php_generator"] and not generator["calls"]


def test_source_and_alias_changes_do_not_reuse_prior_graph_results():
    assert _entry("Alias::decode();")["calls"] == [(_DECODE, 7)]
    assert _entry("Alias::decode();", imports=r"use Other\Codec as Alias;")["gaps"] == ["php_unresolved_autoload"]
    assert _entry("Alias::decode();", codec="static function skip(){}")["gaps"] == ["php_unresolved_dispatch"]


@pytest.mark.parametrize("hint,argument", [
    ("int", "42"), ("string", "'abc'"), ("float", "1.5"), ("bool", "true"), ("?int", "null"),
])
def test_direct_scalar_argument_bindings(hint, argument):
    codec = f"static function decode({hint} $value) {{}}"
    entry = _entry(f"Alias::decode({argument});", codec=codec)
    assert entry["calls"] == [(_DECODE, 7)] and not entry["gaps"]


@pytest.mark.parametrize("hint,argument", [
    ("int", "'bad'"), ("string", "42"), ("array", "42"), ("callable", "42"), ("int", "$unknown"),
    ("bool", "null"), ("string", "null"), ("float", "'bad'"), ("int", "2147483648"),
])
def test_no_assumption_of_php_type_coercion(hint, argument):
    codec = f"static function decode({hint} $value) {{}}"
    entry = _entry(f"Alias::decode({argument});", codec=codec)
    assert entry["calls"] == [] and entry["gaps"] == ["php_argument_type"]


@pytest.mark.parametrize("body", [
    r"throw new \RuntimeException();", "exit();", "self::stop();", "include $filename;", "$f();",
])
def test_nonreturning_helpers_do_not_enable_later_calls(body):
    graph = _graph("self::proxy(); Alias::decode();", extra=f"""
        public static function proxy() {{ self::stop(); }}
        private static function stop() {{ {body} }}""")
    previous, gaps = build_calls.walk(_ENTRY, lambda key: (graph[key]["calls"], graph[key]["gaps"]))
    assert _DECODE not in previous and r"App\Entry::stop" in previous and gaps


def test_returning_helper_does_not_hide_later_calls():
    entry = _entry("self::ok(); Alias::decode();", extra="private static function ok() {return;}")
    assert entry["calls"] == [(r"App\Entry::ok", 7), (_DECODE, 7)] and not entry["gaps"]


@pytest.mark.parametrize("signature,continues", [
    ("int {return 'abc';}", False), ("int {}", False), ("void {}", True), ("string {return 'abc';}", True),
])
def test_typed_helpers_must_be_able_to_return(signature, continues):
    entry = _entry("self::ok(); Alias::decode();", extra=f"private static function ok(): {signature}")
    assert ((_DECODE, 7) in entry["calls"]) is continues
    assert bool(entry["gaps"]) is not continues


@pytest.mark.parametrize("source", [
    "<?php namespace App; class Other {}",
    "<?php namespace {class Entry {}}",
    "<?php namespace App; class Entry {} class Extra {}",
    "<?php namespace App; echo 'hello'; class Entry {}",
    "<?php namespace App; class Entry {} require 'file.php';",
    "<?php namespace App; class Entry extends Other {}",
    "<?php namespace App; class Entry {use Other;}",
    "<?php namespace App; class Entry {static function f() {} static function F() {}}",
    "<?php namespace App; class Entry {static function f(}",
    "<?php namespace App; use function Demo\\Codec; class Entry {}",
    "<?php namespace App; use Demo\\{Codec, Extra}; class Entry {}",
    "<?php namespace App; use Demo\\Codec as A; use Alt\\Codec as a; class Entry {}",
    "<?php namespace App; use Demo\\Entry; class Entry {}",
    "<?php namespace App; class Entry {} ?>unapproved output",
    "unapproved output<?php namespace App; class Entry {}",
    "<?php namespace App; class Entry { static function f() {" + "{" * 205 + "}" * 205 + "}}",
    "<?php namespace App; class Entry {}" + " " * (1 << 20),
])
def test_unsupported_files_do_not_create_an_apparently_empty_graph(source):
    with pytest.raises(ValueError):
        php_calls.analyze({r"App\Entry": _file(source)})


def test_class_name_collisions_rejected_even_when_files_have_matching_case():
    with pytest.raises(ValueError):
        php_calls.analyze({r"App\Entry": _file("<?php namespace App; class Entry {}"),
                           r"App\entry": _file("<?php namespace App; class entry {}")})
