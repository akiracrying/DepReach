"""Static Ruby controls use only authored bytes. Neither Ruby nor Bundler runs here."""
import pytest

from scripts import build_calls, ruby_calls


pytest.importorskip("tree_sitter_ruby")
_ENTRY = "App.run"
_TARGET = "Codec.decode"
_CODEC = """class Codec
  def self.decode
    :decoded
  end
  def self.skip
    :skipped
  end
end
"""


def _file(source):
    return {"source": source.encode()}


def _graph(body, *, extra="", codec=_CODEC, **others):
    return ruby_calls.analyze({
        "App": _file(f"""class App
  def self.run
    {body}
  end
  {extra}
end"""),
        "Codec": _file(codec),
        **{key: _file(source) for key, source in others.items()},
    })


def _walk(graph):
    return build_calls.walk(_ENTRY, lambda key: (graph[key]["calls"], graph[key]["gaps"]))


@pytest.mark.parametrize("body", [
    "Codec.decode", "::Codec.decode()", "return Codec.decode()", "(Codec.decode)",
    "return unless true; Codec.decode", "Codec.decode if true", "Codec.decode unless false",
    "if true then Codec.decode else Codec.skip end", "unless nil then Codec.decode else Codec.skip end",
    "if false then Codec.skip elsif true then Codec.decode end", "x = Codec.decode; x",
])
def test_direct_call_has_exact_declaration_and_call_site(body):
    graph = _graph(body)
    assert graph[_ENTRY] == {"class": "App", "line": 2, "public": True,
                             "calls": [(_TARGET, 3)], "gaps": []}
    assert graph[_TARGET]["line"] == 2 and not graph[_TARGET]["calls"]


def test_transitive_calls_retain_nested_owner_and_case_sensitive_method():
    graph = _graph("Lib::Bridge.go(42)", **{
        "Lib::Bridge": """module Lib
  module Bridge
    def self.go(value)
      self.Helper(value)
    end
    def self.Helper(arg)
      ::Codec.decode
    end
  end
end"""
    })
    reached, gaps = _walk(graph)
    assert not gaps
    assert list(build_calls.trace(reached, _TARGET)) == [
        (_ENTRY, 3), ("Lib::Bridge.go", 4), ("Lib::Bridge.Helper", 7), (_TARGET, None),
    ]


def test_arguments_are_visited_before_the_method_body():
    graph = _graph("self.forward(Codec.decode)", extra="def self.forward(v); v; end")
    assert graph[_ENTRY]["calls"] == [(_TARGET, 3), ("App.forward", 3)]
    assert not _walk(graph)[1]


def test_empty_method_and_literal_arguments_do_not_hide_following_calls():
    graph = _graph("self.noop(42, true, 'x', :ok, nil); Codec.decode",
                   extra="def self.noop(a, b, c, d, e); end")
    assert graph[_ENTRY]["calls"] == [("App.noop", 3), (_TARGET, 3)]
    assert not _walk(graph)[1]


@pytest.mark.parametrize("body", [
    "Codec.skip", 'x = "Codec.decode"; x', ":decode", "nil # Codec.decode",
    "return Codec.skip; Codec.decode", "return; Codec.decode", "Codec.decode if false",
    "Codec.decode unless true", "if false; Codec.decode; end", "if true; return; end; Codec.decode",
    "unless true; Codec.decode; end", "return if true; Codec.decode", "if nil; Codec.decode; end",
])
def test_dead_statements_and_references_are_not_calls(body):
    graph = _graph(body, extra="def self.unused; Codec.decode; require 'other'; end")
    reached, gaps = _walk(graph)
    assert _TARGET not in reached and not gaps
    assert "App.unused" not in reached


@pytest.mark.parametrize("body, reason", [
    ("Codec.send(:decode)", "ruby_dynamic_call"),
    ("Codec.public_send(:decode)", "ruby_dynamic_call"),
    ("Codec.__send__(:decode)", "ruby_dynamic_call"),
    ("eval('Codec.decode')", "ruby_dynamic_call"),
    ("require 'codec'", "ruby_dynamic_load"),
    ("require_relative 'codec'", "ruby_dynamic_load"),
    ("load 'codec.rb'", "ruby_dynamic_load"),
    ("Codec.decode { Codec.skip }", "ruby_block"),
    ("[1].each { Codec.decode }", "ruby_block"),
    ("unknown", "ruby_implicit_dispatch"),
    ("unknown()", "ruby_implicit_dispatch"),
    ("Missing.decode", "ruby_unresolved_receiver"),
    ("self.object.decode", "ruby_unresolved_receiver"),
    ("Codec.Decode", "ruby_unresolved_dispatch"),
    ("Codec&.decode", "ruby_unresolved_dispatch"),
    ("Codec.decode(1)", "ruby_call_signature"),
    ("Codec.decode if runtime?", "ruby_conditional"),
    ("if runtime? then Codec.decode end", "ruby_conditional"),
    ("return; ensure; Codec.decode", "ruby_exception_flow"),
    ("raise; rescue; Codec.decode", "ruby_exception_flow"),
    ('"#{Codec.decode}"', "ruby_unmodeled_expression"),
    ("handler = Codec; handler.decode", "ruby_unmodeled_expression"),
    ("-> { Codec.decode }", "ruby_unmodeled_expression"),
])
def test_unmodeled_expressions_do_not_justify_a_negative_or_a_later_path(body, reason):
    reached, gaps = _walk(_graph(body + "; Codec.decode"))
    assert _TARGET not in reached and reason in gaps


@pytest.mark.parametrize("helper", [
    "raise 'failed'", "self.stop", "self.unknown", "Codec.decode if runtime?", "require_relative 'x'",
])
def test_unresolved_helper_can_prevent_later_calls(helper):
    graph = _graph("self.stop; Codec.decode", extra=f"def self.stop; {helper}; end")
    reached, gaps = _walk(graph)
    assert "App.stop" in reached and _TARGET not in reached
    assert "ruby_uncertain_completion" in gaps


def test_known_call_before_unknown_expression_is_retained():
    graph = _graph("Codec.decode; require 'other'")
    reached, gaps = _walk(graph)
    assert _TARGET in reached and "ruby_dynamic_load" in gaps


def test_unqualified_constant_may_refer_to_a_nested_owner():
    extra = {"App::Codec": "class App::Codec; def self.decode; :other; end; end"}
    reached, gaps = _walk(_graph("Codec.decode", **extra))
    assert _TARGET not in reached and "App::Codec.decode" not in reached and gaps
    reached, gaps = _walk(_graph("::Codec.decode", **extra))
    assert _TARGET in reached and "App::Codec.decode" not in reached and not gaps


def test_default_argument_may_perform_an_unmodeled_call():
    reached, gaps = _walk(_graph("self.helper", extra="def self.helper(x = Codec.decode); x; end"))
    assert _TARGET not in reached and "App.helper" not in reached and "ruby_call_signature" in gaps


def test_line_positions_survive_utf8_comments_and_crlf():
    source = "# encoding: utf-8\r\n# α\r\nclass App\r\n def self.run\r\n Codec.decode\r\n end\r\nend"
    graph = ruby_calls.analyze({"App": _file(source), "Codec": _file(_CODEC)})
    assert graph[_ENTRY]["line"] == 4 and graph[_ENTRY]["calls"] == [(_TARGET, 5)]


@pytest.mark.parametrize("source", [
    "class Other; def self.run; end; end",
    "class App; def self.run;",
    "class App; end; class App; def self.run; end; end",
    "class App; def self.run; end; def self.run; end; end",
    "class App < Base; def self.run; end; end",
    "class App; include Feature; def self.run; end; end",
    "class App; extend Feature; def self.run; end; end",
    "class App; def self.run; end; private_class_method :run; end",
    "class App; def self.method_missing(sym); end; end",
    "class App; def self.const_missing(sym); end; end",
    "class App; class << self; def run; end; end; end",
    "class App; def Codec.run; end; end",
    "class App; Codec = Other; def self.run; end; end",
    "class App; alias run fetch; end",
    "class App; def run; end; end",
    "require 'codec'; class App; end",
    "module App; end; App.run",
    "# encoding: shift_jis\nclass App; end",
    "class App; end\0",
    "class App; def self.run; " + "(" * 210 + "true" + ")" * 210 + "; end; end",
    "class App; end" + " " * (1 << 20),
])
def test_ambiguous_or_unsupported_class_definitions_invalidate_the_review(source):
    with pytest.raises(ValueError):
        ruby_calls.analyze({"App": _file(source)})


@pytest.mark.parametrize("owner", ["Object", "String", "Array", "Math", "IO", "Integer", "Gem::Version"])
def test_core_definitions_cannot_be_approved_as_new_owners(owner):
    with pytest.raises(ValueError):
        ruby_calls.analyze({owner: _file(f"class {owner}; def self.decode; 1; end; end")})


def test_source_count_and_encoding_limits():
    with pytest.raises(ValueError):
        ruby_calls.analyze({f"App{i}": _file(f"class App{i}; end") for i in range(257)})
    with pytest.raises(ValueError):
        ruby_calls.analyze({"App": {"source": b"class App; end #\xff"}})
