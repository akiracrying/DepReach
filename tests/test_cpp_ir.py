"""Offline scalar Clang IR fixtures. No compiler or target process is needed."""
import pytest

from scripts.cpp_ir import parse


_TRIPLE = 'target triple = "x86_64-unknown-linux-gnu"\n'
_DIRECT = """define i32 @start() {
  %1 = call i32 @codec(i32 7)
  ret i32 %1
}
declare i32 @codec(i32)
"""
_CLANG = """; ModuleID = 'gateway.cpp'
source_filename = "gateway.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

define dso_local i32 @start() #0 {
  %1 = call noundef i32 @_ZL6helperi(i32 noundef 7) #1
  ret i32 %1
}

define internal noundef i32 @_ZL6helperi(i32 noundef %0) #0 {
  %2 = alloca i32, align 4
  store i32 %0, ptr %2, align 4
  %3 = load i32, ptr %2, align 4
  %4 = call noundef i32 @_Z5codeci(i32 noundef %3) #1
  ret i32 %4
}
declare dso_local noundef i32 @_Z5codeci(i32 noundef)
attributes #0 = { mustprogress noinline nounwind optnone "target-cpu"="x86-64" }
attributes #1 = { nobuiltin "no-builtins" }
!llvm.ident = !{!0}
!0 = !{!"clang version 20.1.2"}
"""


def _read(source):
    return parse((_TRIPLE + source).encode())


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_internal_helper_preserves_linkage_locations_and_scalar_abi(newline):
    assert parse(_CLANG.replace("\n", newline).encode()) == {
        "start": {"local": False, "line": 6, "signature": "i32()", "gaps": [],
                  "calls": [("_ZL6helperi", 7, "i32(i32)")]},
        "_ZL6helperi": {"local": True, "line": 11, "signature": "i32(i32)", "gaps": [],
                        "calls": [("_Z5codeci", 15, "i32(i32)")]},
    }


def test_overload_resolution_preserves_exact_mangled_symbol():
    row = _read("""declare i32 @_Z5codecd(double noundef)
declare i32 @_Z5codeci(i32)
define i32 @start() {
  %1 = call i32 @_Z5codecd(double noundef 1.000000e+00)
  ret i32 %1
}
""")["start"]
    assert row["calls"] == [("_Z5codecd", 5, "i32(double)")] and not row["gaps"]


def test_no_edge_for_comments_metadata_data_or_pointer_argument():
    rows = _read("""; call i32 @codec(i32 3)
@callback = dso_local global ptr @codec, align 8
declare i32 @codec(i32)
declare void @register(ptr)
define void @start() {
entry:
  %p = alloca ptr, align 8
  store ptr @codec, ptr %p, align 8
  call void @register(ptr noundef @codec)
  ret void ; call i32 @codec(i32 7)
}
!0 = !{!"a; call i32 @codec(i32 3)"}
""")
    assert set(rows) == {"start"}
    assert rows["start"]["calls"] == [("register", 10, "void(ptr)")]
    assert rows["start"]["gaps"] == []


def test_calls_in_order_including_recursion_and_repeated_targets():
    row = _read("""define i32 @run(i32 %n, ptr %p) {
  %a = add nsw i32 %n, 1
  %b = call i32 @run(i32 %a, ptr %p)
  %c = call i32 @run(i32 %b, ptr null)
  ret i32 %c
}
""")["run"]
    assert row["signature"] == "i32(i32,ptr)"
    assert row["calls"] == [("run", 4, "i32(i32,ptr)"), ("run", 5, "i32(i32,ptr)")]


@pytest.mark.parametrize("stop,gap", [
    ("%cb = load ptr, ptr @callback, align 8\n  %x = call i32 %cb(i32 7)", "cpp_indirect_call"),
    ("%cmp = icmp eq i32 %n, 0\n  br i1 %cmp, label %end, label %next\nnext:", "cpp_control_flow"),
    ("br label %next\nnext:", "cpp_control_flow"),
    ("unreachable\nnext:", "cpp_control_flow"),
    ("invoke void @early() to label %ok unwind label %err\nok:", "cpp_control_flow"),
    ("%x = sdiv i32 1, %n", "cpp_unsupported_ir"),
    ("%x = call i32 bitcast (ptr @codec to ptr)(i32 7)", "cpp_unsupported_ir"),
    ("tail call void @early()", "cpp_unsupported_ir"),
    ("%x = call i32 @codec(i32 7) unexpected", "cpp_unsupported_ir"),
])
def test_unknown_stops_at_first_gap_without_dropping_proven_prefix(stop, gap):
    row = _read("""@callback = internal global ptr @codec, align 8
declare i32 @codec(i32)
declare void @early()
define i32 @start(i32 %n) {
  call void @early()
  """ + stop + """
  %later = call i32 @codec(i32 42)
  ret i32 %later
}
""")["start"]
    assert row["calls"] == [("early", 6, "void()")] and row["gaps"] == [gap]


@pytest.mark.parametrize("old,new", [
    ("declare i32 @codec(i32)", ""),
    ("declare i32 @codec(i32)", "declare i32 @codec(i64)"),
    ("declare i32 @codec(i32)", "declare i64 @codec(i32)"),
    ("declare i32 @codec(i32)", "declare i32 @codec(i32, ...)"),
    ("declare", "declare internal"),
    ("declare", "declare fastcc"),
    ("declare", "declare weak"),
    ("define", "define linkonce_odr"),
    ("define", "define available_externally"),
    ("define", "define private"),
    ("@start", '@"start"'),
    ("@start", "@start.llvm.123"),
    ("@start", "@" + "a" * 257),
    ("@start()", "@start(i32 %n, ptr %n)"),
    ("@start() {", "@start(i32 %n) {\nn:"),
    ("@start() {", "@start() {\n1:"),
    ("@start()", "@start(i32 signext %n)"),
    ("@start()", "@start() #9"),
    ("@start()", "@start() personality ptr @codec"),
    ("i32 7", "i32 %undefined"),
    ("i32 7", "i32 4294967296"),
    ("i32 7", "i32 @codec"),
    ("i32 7", "i32 1.000000e+00"),
    ("ret i32 %1", "ret i64 %1"),
    ("ret i32 %1", ""),
    ("ret i32 %1", "ret i32 %1\n  call i32 @codec(i32 2)"),
    ("ret i32 %1", "%1 = call i32 @codec(i32 3)\n  ret i32 %1"),
    ("ret i32 %1", 'unreachable\n  call void asm sideeffect "", ""()\n  ret i32 %1'),
    ("}", ""),
])
def test_reject_inconsistent_or_unmodeled_abi_and_malformed_input(old, new):
    with pytest.raises(ValueError):
        _read(_DIRECT.replace(old, new))


@pytest.mark.parametrize("extra", [
    _TRIPLE, _DIRECT, "declare i32 @codec(i32)", "declare i32 @start()",
    'module asm "call codec"', "@other = alias i32 (i32), ptr @codec",
    "@other = ifunc i32 (i32), ptr @codec", "@llvm.global_ctors = global ptr @start, align 8",
    "@llvm.global_dtors = global ptr @start, align 8", "@p = dso_local global ptr @missing, align 8",
    "@codec = global i32 0, align 4", "attributes #0 = { noreturn }", "attributes #0 = { returns_twice }",
    'target datalayout = "E-m:e-i64:64-n32:64-S128"', 'source_filename = "x\n',
    ";\0", ";\u2028", ";\rdefine", ";" + "s" * 8192,
])
def test_forbid_ambiguous_module_features(extra):
    with pytest.raises(ValueError):
        _read(extra + "\n" + _DIRECT)


@pytest.mark.parametrize("replace", [
    ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"),
    ("x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"),
    (_TRIPLE, ""), ("noundef 7", "noundef %3"),
    ("i32 noundef 7", "i64 noundef 7"), ("load i32", "load ptr"),
    ("#1 = {", "#0 = {"), ("#1 = {", "#2 = {"),
    ('"x86-64"', '"armv8-a"'), ("#0 =", "#00 ="),
])
def test_require_known_target_attributes_and_internal_signatures(replace):
    with pytest.raises(ValueError):
        parse(_CLANG.replace(*replace).encode())


@pytest.mark.parametrize("invalid", [
    None, b"", bytearray(b"bad"), b"x" * ((8 << 20) + 1),
    (_TRIPLE + _DIRECT + "\n" * 100_000).encode(),
    (_TRIPLE + _DIRECT + "".join(f"declare void @f{i}()\n" for i in range(4096))).encode(),
    (_TRIPLE + _DIRECT + "declare void @x(" + ",".join(["i32"] * 33) + ")").encode(),
], ids=["not-bytes", "empty", "mutable", "size", "lines", "symbols", "parameters"])
def test_resource_bounds(invalid):
    with pytest.raises(ValueError):
        parse(invalid)
