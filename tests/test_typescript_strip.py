"""Static projection checks on authored byte strings, without loading a runtime."""
import hashlib
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")

from scripts import typescript_strip as strip
from scripts.javascript_syntax import parse_javascript


@pytest.mark.parametrize("ext", [".ts", ".cts", ".mts"])
def test_original_source_identity_survives_projection(ext):
    path = Path("src", "entry" + ext)
    prefix = "type Δ = string;\r\ninterface Payload { id: Δ; enabled?: boolean }\r\n"
    function = "function forward(id: Δ): void { sink(id); }"
    raw = (prefix + "const label: Δ = 'π😀'; " + function + "\r\nforward(label);").encode()
    syntax = strip.project(path, raw)
    facts = syntax.facts()
    assert syntax.file == str(path) and syntax.raw == raw
    assert facts["parse_complete"] and facts["language"] == "javascript"
    assert facts["source_sha256"] == hashlib.sha256(raw).hexdigest()
    item, = facts["functions"]
    assert item["source_sha256"] == hashlib.sha256(function.encode()).hexdigest()
    assert raw[item["start_byte"]:item["end_byte"]] == function.encode()
    inner, outer = facts["calls"]
    assert inner["line"] == 3 and outer["line"] == 4
    assert inner["column"] == raw.splitlines()[2].index(b"sink")
    assert inner["owner"] == item["symbol"] and outer["owner"] == "<module>"
    assert raw[inner["start_byte"]:inner["end_byte"]] == b"sink(id)"
    assert raw[outer["start_byte"]:outer["end_byte"]] == b"forward(label)"
    assert parse_javascript(path, raw).facts()["language"] == "typescript"


@pytest.mark.parametrize("declaration", [
    "import type { Foo as Bar } from 'never-there';",
    "import type Foo from 'never-there';",
    "import type * as Foo from 'never-there';",
    "type Result = 'sink()' | 'fail()';",
    "interface Data { description: string; }",
])
def test_whole_type_declarations_add_no_module_or_call(declaration):
    src = declaration + "\nimport {sink} from 'real';\nconst run = (n: number): void => sink(n);\nrun(1);"
    facts = strip.project(Path("entry.mts"), src.encode()).facts()
    assert [i["specifier"] for i in facts["imports"]] == ["real"]
    assert [i["target_name"] for i in facts["calls"]] == ["sink", "run"]
    assert [i["qualified_name"] for i in facts["functions"]] == ["run"]


@pytest.mark.parametrize("source", [
    "const v: string[] = []; sink(v);",
    "async function run(): Promise<void> { await sink(); }",
    "const value: string | number = 1; sink(value);",
    "const {a}: Data = obj; sink(a);",
    "let value: unknown; value = 2; sink(value);",
    "const message = 'x: number'; /* fake() */ sink(message);",
    "const sample = {name: 'type'}; sink(sample);",
    "const {a: local} = obj; sink(local);",
    "const label: string = 'ok\\n'; sink(label);",
    "const label = '😀'; function run(n: 1 | 2): void { sink(n) }",
    "export function run(n: number) { return sink(n); }",
    "export const run = (n: number) => sink(n);",
])
def test_annotations_are_erased_only_in_syntactic_type_positions(source):
    raw = source.encode()
    report = strip.project(Path("main.ts"), raw).facts()
    call, = report["calls"]
    assert call["target_name"] == "sink"
    assert raw[call["start_byte"]:call["end_byte"]].startswith(b"sink(")


def test_runtime_binding_named_type_is_not_a_type_only_import():
    facts = strip.project(Path("entry.mts"), b"import type from 'dep'; type();").facts()
    imp, = facts["imports"]
    assert imp["specifier"] == "dep" and not imp["type_only"]
    call, = facts["calls"]
    assert call["target_name"] == "type"


@pytest.mark.parametrize("name", [
    "entry.js", "entry.tsx", "entry.TS", "types.d.ts", "types.d.cts", "types.d.mts",
    "pkg/node_modules/app/entry.ts", "Node_Modules/dep/entry.mts",
])
def test_only_first_party_runtime_typescript_can_be_projected(name):
    with pytest.raises(ValueError, match="^Unsupported TypeScript projection$"):
        strip.project(Path(name), b"sink();")


@pytest.mark.parametrize("source", [
    "enum State { Yes, No }",
    "namespace X { export const tag = 1; }",
    "class X { constructor(public prop: number) {} }",
    "@audit class Decorated {}",
    "import sink = require('dep');",
    "import type Foo = require('dep');",
    "import type Foo, {Bar} from 'dep';",
    "import {type Foo, sink} from 'dep';",
    "type Getter = typeof import('dep');",
    "type Unchecked = { [sink()]: number };",
    "declare function sink(): void;",
    "return 1;",
    "if (flag) { return 1; }",
    "if (flag) { import { sink } from 'dep'; }",
    "if (flag) { export const item: number = 1; }",
    "export { missing };",
    "export { item } from 'dep';",
    "export default function one(){} export default function two(){}",
    "throw\n 1;",
    "throw\r 1;",
    "function f(x: string) { await sink(x); }",
    "function f(x: string) { yield 1; }",
    "interface\nT {}",
    "interface /*\n*/ Item { a: number; }",
    "type X = 023;",
    "const v: number = 08;",
    "const text = '\\123';",
    "const f = (a: string): void\n => sink(a);",
    "function f(x: string, x: string) {}",
    "function f(x: string, \\u0078: string) {}",
    "function f(x?: string) {}",
    "function f(this: void) {}",
    "function f(x = sink()) {}",
    "function f<T>(x: T) {}",
    "function f(x: string): x is string { return true; }",
    "const x: number;",
    "const t: string = ;",
    "const y = value as string;",
    "const y = value satisfies Item;",
    "const y = <Foo>x;",
    "const y = x!;",
    "f<string>(x);",
    "previous()\ntype Gap = number;\n(next)();",
    "previous()\ninterface Gap {}\n(next)();",
    "let x: string\u2028= 'x';",
    "let x: string\u2029= 'x';",
])
def test_invalid_unsupported_or_reinterpreted_file_yields_no_partial_tree(source):
    with pytest.raises(ValueError, match="^Unsupported TypeScript projection$"):
        strip.project(Path("app.mts"), (source + "\nsink();").encode())


@pytest.mark.parametrize("prefix", [
    "interface number { x: string; }",
    "interface string { x: string; }",
    "interface unknown {}",
    "interface intrinsic {}",
    "import type new from 'dep';",
    "import type arguments from 'dep';",
    "import type { Foo as eval } from 'dep';",
    "import type { Foo as new } from 'dep';",
    "import type * as new from 'dep';",
    "function new() {}",
    "export default const x = 1;",
    "const await = 1;",
    "let \\u0069f = 1;",
    "const v: number = x ?? y || true;",
    "const x: number = -1 ** 2;",
    "function f(n: number) { for await (const item of xs) {} }",
    "const p = new.target;",
    "function f(n: number) { 'use strict'; delete n; }",
    "const w = {__proto__: 1, __proto__: 2};",
    "const str = /abc/gg;",
    "const str = /z/w;",
    "const m = '\\u{120010}';",
    "if (true) let j = 1;",
    "if (true) const j = 1;",
    "try {} catch (a) { const a: number = 3; }",
    "try {} catch (a) { function a(){} }",
    "{ let x = 3; var x = 4; }",
    "{ const x = 3; {var x = 4;} }",
    "const a = 1; let z = 2; (a+z) = 2;",
    "let []: number[];",
    "var []: number[];",
    "var [];",
    "let {}: Data;",
    "function fn(a: number) { try {} catch (x){ let x = 2;} }",
    "const o = { get x(a: number) {return 1;} };",
    "const o = { set x() {} };",
    "const f = async\n(x: number) => x;",
])
def test_early_errors_cannot_leave_a_valid_looking_dependency_call(prefix):
    raw = (prefix + "\nconst dep = require('inner'); dep.run();").encode()
    with pytest.raises(ValueError, match="^Unsupported TypeScript projection$"):
        strip.project(Path("main.cts"), raw)


@pytest.mark.parametrize("prefix", [
    "const sample = /type.*virtual/;",
    "function f(n: number) { const p = new.target; }",
    "const label = '\\u2603';",
    "const total = 1 + 2;",
    "if (enabled) { run(); }",
])
def test_valid_syntax_outside_the_modeled_subset_also_abstains(prefix):
    with pytest.raises(ValueError):
        strip.project(Path("main.cts"), (prefix + "\nsink();").encode())


def test_projection_limits_are_checked_before_returning_any_calls(monkeypatch):
    for raw in [b"\xff", b" " * (strip._MAX_BYTES + 1), b"(" * 150 + b"sink()" + b")" * 150]:
        with pytest.raises(ValueError):
            strip.project(Path("app.ts"), raw)
    monkeypatch.setattr(strip, "_MAX_NODES", 10)
    with pytest.raises(ValueError):
        strip.project(Path("app.ts"), b"const s: string = 'v'; sink(s);")


def test_projection_never_reads_the_supplied_path(monkeypatch):
    monkeypatch.setattr(Path, "read_bytes", lambda *_: pytest.fail("The captured bytes are the input"))
    result = strip.project(Path("entry.ts"), b"import type {Foo} from 'dep';").facts()
    assert result["parse_complete"] and not result["imports"] and not result["calls"]
