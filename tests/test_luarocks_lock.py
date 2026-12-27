"""Static LuaRocks lock grammar, exact identities and numeric dependency rules."""
import pytest

from scripts import luarocks_lock as lock


_TEXT = """return {
   build_dependencies = {
      codec = "1.2.3-2"
   },
   dependencies = {
      ["2fast"] = "1.0-1",
      ["end"] = "1.1-1",
      gateway = "1.2.3-1",
      lua = "5.4-1",
      ["team/codec"] = "1.2.3-2",
      ["tools/codec"] = "1.2.3-1"
   },
   test_dependencies = {},
}
"""


def _lock(body):
    return "return {dependencies={" + body + "}}"


@pytest.mark.parametrize("line_end", ["\n", "\r\n"])
def test_keep_each_scope_name_and_revision(line_end):
    assert lock.read_lock(_TEXT.replace("\n", line_end)) == {
        "dependencies": {"2fast": "1.0-1", "end": "1.1-1", "gateway": "1.2.3-1", "lua": "5.4-1",
                         "team/codec": "1.2.3-2", "tools/codec": "1.2.3-1"},
        "build_dependencies": {"codec": "1.2.3-2"}, "test_dependencies": {}}
    assert lock.read_lock("return {}") == {}
    assert lock.read_lock(' \treturn{[ "dependencies" ]={wire_tool="0-1",},}') == {
        "dependencies": {"wire_tool": "0-1"}}


@pytest.mark.parametrize("text", [
    None, 1, [], {}, b"return {}", "", "{}", "return", "return }", "return {dependencies={}",
    "return{dependencies={}}}", "return({})", "return {}; return {}", "return {};", "return {}, {}",
    "return {} -- any comment", "--[[ first ]]\nreturn {}", "return { --[[hidden]]\n }",
    'local a = {codec="1-1"}\nreturn {dependencies=a}', "return {dependencies=other}",
    "return {dependencies={}, dependencies={}}", 'return {dependencies={}, ["dependencies"]={}}',
    "return {dependencies={}build_dependencies={}}", "return {runtime_dependencies={}}",
    "return {dependencies={{}}}", "return {dependencies={};}", "return {dependencies={},,}",
    "\ufeffreturn {}", "return\x00{}", "return\v{}", "return\f{}", "return{}\u00a0",
])
def test_reject_other_lua_programs_and_noncanonical_text(text):
    with pytest.raises(ValueError):
        lock.read_lock(text)


@pytest.mark.parametrize("body", [
    'codec="1-1",codec="1-1"', 'codec="1-1",["codec"]="1-2"', '["codec"]="1-1",codec="1-1"',
    '["team/codec"]="1-1",codec="1-2"', 'codec="1-1",["team/codec"]="1-1"',
    '["team/codec"]="1-1",["team/codec"]="1-2"', 'codec="1-1" other="1-1"', ',codec="1-1"',
    'codec="1-1",,', 'codec="1-1";', 'codec="1-1" .. "2"', "codec=1", "codec=nil",
    'codec={version="1-1"}', 'codec=require("version")', 'codec=(function() return "1-1" end)()',
    '["team/".."codec"]="1-1"', '[codec]="1-1"', '[1]="1-1"', 'codec=[[1-1]]', "codec='1-1'",
    'codec="1-\\049"', '["c\\x6fdec"]="1-1"', '2fast="1-1"', 'wire-tool="1-1"', 'end="1-1"',
    'goto="1-1"', 'return="1-1"', 'lua="5"', 'lua="5_4"', 'lua="5.4-2"', 'lua="5.4.0.0"',
])
def test_reject_ambiguous_or_executable_entries(body):
    with pytest.raises(ValueError):
        lock.read_lock(_lock(body))


@pytest.mark.parametrize("name", ["2fast", "end", "team.labs/codec-v_2", "a" * 128 + "/" + "b" * 214])
def test_exact_purl_preserves_version_spelling(name):
    assert lock.valid_name(name)
    assert lock.purl(name, "1.00_2-3") == f"pkg:luarocks/{name}@1.00_2-3"
    assert lock.read_lock(_lock(f'["{name}"]="1.00_2-3"')) == {"dependencies": {name: "1.00_2-3"}}


@pytest.mark.parametrize("name", [
    "", "/codec", "team/", "team//codec", "team/sub/codec", "team/../codec", "team/Codec", "team./x",
    "team/codec.", "a..b", "tool#1", "a%2fb", "a@b", "codec?repository_url=private", "Team", "codecé",
    "codec\n", "a" * 129 + "/b", "a" * 215, 0, None, {},
])
def test_invalid_identity(name):
    assert lock.valid_name(name) is False
    with pytest.raises(ValueError):
        lock.purl(name, "1-1")
    if isinstance(name, str):
        with pytest.raises(ValueError):
            lock.read_lock(_lock(f'["{name}"]="1-1"'))


@pytest.mark.parametrize("version", ["5.4", "5.4.9", "5.4-1", "5.4.9-1"])
def test_interpreter_is_not_a_public_rock(version):
    assert lock.read_lock(_lock(f'lua="{version}"')) == {"dependencies": {"lua": version}}
    assert lock.satisfies(version, ">= 5.3, < 5.5")
    with pytest.raises(ValueError):
        lock.purl("lua", version)


@pytest.mark.parametrize("version", [
    "", "0", "1.0", "1.0-0", "1-01", "1.2-dev-1", "1.2.scm-1", "scm-1", "1.0rc1-1", "1.0-1-2",
    "1.2-1000000000", "1.1000000000-1", "1." * 127 + "1-1", "1..2-1", "1_-1", "-1", "1-1 ", [],
])
def test_version_and_revision_are_required_for_rocks(version):
    with pytest.raises(ValueError):
        lock.purl("codec", version)
    with pytest.raises(ValueError):
        lock.read_lock(_lock(f'codec="{version}"'))


@pytest.mark.parametrize("version,requirement,accepted", [
    ("1.2.3-2", "", True), ("1.2.3-2", "1.2.3", True), ("1.2.3-2", "= 1.2.3-1", False),
    ("1.2.3-2", "== 1.2", False), ("1.2.0-2", "==1.2", False), ("1.2-2", "~= 1.2.0", True),
    ("1.2.0-2", "!= 1.2.0", False), ("1.2-1", "== 1_02", True), ("1.2-2", "~> 1.2.0", True),
    ("1.2.3-2", "~> 1.2-2", True), ("1.2.3-2", "~> 1.2-1", False), ("1.3-1", "~> 1.2", False),
    ("1.2-2", "> 1.2.0", False), ("1.2-2", "> 1.2.0-1", True), ("1.2-2", "<= 1.2.0-1", False),
    ("1.2.0-2", "<= 1.2", True), ("1.2-2", "< 1.2.1-1", True), ("1.10-1", ">=1.9-3", True),
    ("1.2.3-2", "~> 1.2, >=1.2.3-1, != 1.2.3-2", False), ("1.2.3-2", "~> 1.2,>= 1.2.3-1", True),
    ("5.4", "== 5.4-1", True), ("5.4", "~> 5.4-1", False),
])
def test_numeric_constraints(version, requirement, accepted):
    assert lock.validate_requirement(requirement) is None
    assert lock.satisfies(version, requirement) is accepted


@pytest.mark.parametrize("requirement", [
    None, False, [], " ", " =1", "=1 ", "==", "1,", ",1", "1,,2", "1, ,2", "1.2 >=1", ">=\t1",
    "1\n", "1 || 2", ">=1, @<3", "1.2.x", "!=1-0", "1.0.alpha", "1.0-01", "1.1000000000",
    "1," * 32 + "1", ">=" + " " * 4094 + "1", "> 2, bad",
])
def test_parse_all_terms_before_matching(requirement):
    with pytest.raises(ValueError):
        lock.validate_requirement(requirement)
    with pytest.raises(ValueError):
        lock.satisfies("1-1", requirement)


def test_aggregate_budgets_across_scopes(monkeypatch):
    monkeypatch.setattr(lock, "_MAX_ENTRIES", 7)
    monkeypatch.setattr(lock, "_MAX_BYTES", len(_TEXT))
    assert len(lock.read_lock(_TEXT)) == 3
    with pytest.raises(ValueError):
        lock.read_lock(_TEXT + " ")
    monkeypatch.setattr(lock, "_MAX_ENTRIES", 6)
    with pytest.raises(ValueError):
        lock.read_lock(_TEXT)
