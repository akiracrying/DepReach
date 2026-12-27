"""Static lock constraints and source evidence for authored CocoaPods examples."""
import pytest

from scripts import cocoapods_lock as pods


_LOCK = """PODS:
  - Kit (1.2.3):
    - Kit/Core (= 1.2.3)
    - Extra (~> 3.0)
  - Kit/Core (1.2.3):
    - Codec/Zip+IO (~> 2.0, >= 2.2.0)
  - Codec/Zip+IO (2.2.1)
  - Codec/Text (2.2.1)
  - Detached (3.0)
  - Internal (1.0)
  - Local (5.0)

DEPENDENCIES:
  - Kit (~> 1.2)
  - Local (from `../private`)
  - Absent (>= 1.0)

SPEC REPOS:
  trunk:
    - Kit
  https://cdn.cocoapods.org/:
    - Codec
  https://private.invalid/specs:
    - Internal

EXTERNAL SOURCES:
  Local:
    :path: "../private"

SPEC CHECKSUMS:
  Kit: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  Codec: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb

PODFILE CHECKSUM: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb

COCOAPODS: 1.17.0
"""


def test_exact_spec_names_missing_dependencies_and_provenance():
    result = pods.read_lock(_LOCK)
    assert result == {
        "versions": {"Kit": "1.2.3", "Kit/Core": "1.2.3", "Codec/Zip+IO": "2.2.1",
                     "Codec/Text": "2.2.1", "Detached": "3.0", "Internal": "1.0", "Local": "5.0"},
        "roots": {"Kit", "Local", "Absent"},
        "edges": {"Kit": {"Kit/Core", "Extra"}, "Kit/Core": {"Codec/Zip+IO"},
                  "Codec/Zip+IO": set(), "Codec/Text": set(), "Detached": set(),
                  "Internal": set(), "Local": set()},
        "public": {"Kit", "Codec"}, "external": {"Local", "Internal"},
        "checksums": {"Kit": "a" * 40, "Codec": "b" * 40}, "unverified": 0}
    assert "private" not in repr(result)


def test_no_implicit_roots_family_edges_or_approvals():
    result = pods.read_lock("PODS:\n  - Kit (1.0)\n  - Kit/Core (1.0)")
    assert result["roots"] == result["public"] == result["external"] == set()
    assert result["edges"] == {"Kit": set(), "Kit/Core": set()}
    assert result["checksums"] == {}


def test_missing_root_cannot_be_substituted_by_subspec():
    text = "PODS: [Kit/Core (1.0)]\nDEPENDENCIES: [Kit (~> 1)]"
    result = pods.read_lock(text)
    assert result["roots"] == {"Kit"}
    assert result["edges"] == {"Kit/Core": set()}
    with pytest.raises(ValueError):
        pods.read_lock(text.replace("~> 1", "~> 4"))


@pytest.mark.parametrize("name", ["no", "ON", "false", "Null", "0x12", "0xCA_FE", "0b101", "1.2e-2",
                                  "2026-03-11", "1.23", "0" * 40])
def test_ambiguous_plain_scalar_requires_quoting(name):
    quoted = (f"PODS: [{name} (1.0)]\nSPEC REPOS:\n  trunk: ['{name}']\n"
              f"SPEC CHECKSUMS:\n  '{name}': {'a' * 40}\n")
    assert pods.read_lock(quoted)["public"] == {name}
    with pytest.raises(ValueError):
        pods.read_lock(quoted.replace("'", ""))


def test_two_targets_require_compatible_versions():
    text = "PODS: [Kit (1.0)]\nDEPENDENCIES: [Kit (~> 1), Kit (< 2)]"
    assert pods.read_lock(text)["roots"] == {"Kit"}
    with pytest.raises(ValueError):
        pods.read_lock(text.replace("< 2", "< 1"))


@pytest.mark.parametrize("section", [
    "EXTERNAL SOURCES:\n  Kit:\n    :git: https://private.invalid/kit.git\n    :submodules: true",
    "CHECKOUT OPTIONS:\n  Kit:\n    :commit: abc123\n    :git: https://private.invalid/kit.git",
    "DEPENDENCIES:\n  - Kit/Core (from `../private`)",
    "SPEC REPOS:\n  https://cdn.cocoapods.org.private.invalid/:\n    - Kit",
    "SPEC REPOS:\n  https://cdn.cocoapods.org:\n    - Kit",
])
def test_local_source_applies_to_the_whole_family(section):
    result = pods.read_lock("PODS: [Kit/Core (1.0), Kit/UI (1.0)]\n" + section)
    assert result["external"] == {"Kit"} and not result["public"]
    assert "private" not in repr(result)


@pytest.mark.parametrize("before,after", [
    ("Kit/Core (1.2.3):", "Kit/Core (1.2.4):"),
    ("Kit/Core (= 1.2.3)", "Kit/Core (= 1.2.4)"),
    ("Kit (~> 1.2)", "Kit (~> 2.2)"),
    ("~> 2.0, >= 2.2.0", "~> 2.0, > 2.2.1"),
    ("Extra (~> 3.0)", "Extra (>= bad)"),
    ("Extra (~> 3.0)", "Kit (1.2.3)"),
    ("Extra (~> 3.0)", "Kit/Core (= 1.2.3)"),
    ("Codec/Zip+IO (~> 2.0, >= 2.2.0)", "Kit"),
    ("Kit/Core (= 1.2.3)", "Kit/Core (from `../local`)"),
    ("Detached (3.0)", "Kit (1.2.3)"),
    ("Detached (3.0)", "Detached"),
    ("Detached (3.0)", "Detached (git)"),
    ("Detached (3.0)", "Detached (3.0+build)"),
    ("Detached (3.0)", "Bad+Kit (1.0)"),
    ("Detached (3.0)", "Kit//Core (1.2.3)"),
    ("Detached (3.0)", "Kit/../Core (1.2.3)"),
    ("Detached (3.0)", "Detached/ (3.0)"),
    ("Detached (3.0)", "Detached (3.0) trailing"),
    ("Detached (3.0)", "Detached (1.0.x)"),
    ("Detached (3.0)", "Detached (1.0-SNAPSHOT)"),
    ("trunk:\n    - Kit", "trunk:\n    - Kit\n    - Kit"),
    ("trunk:\n    - Kit", "trunk:\n    - Kit/Core"),
    ("trunk:\n    - Kit", "trunk:\n    - Codec"),
    ("trunk:\n    - Kit", "trunk:\n    - Absent"),
    ("trunk:\n    - Kit", "trunk:\n    - Local"),
    ("trunk:\n    - Kit", "trunk:\n    - Internal"),
    ("    - Internal\n", "    - Kit\n"),
    ("Kit: " + "a" * 40, "Alien: " + "a" * 40),
    ("a" * 40, "f" * 39), ("a" * 40, "A" * 40),
    ("  Local:\n", "  Kit:\n"),
    (":path: \"../private\"", ":path: [private]"),
    ("COCOAPODS: 1.17.0", "COCOAPODS: 1.17.0\nFUTURE: demo"),
])
def test_conflicting_invalid_or_opaque_lock_is_rejected(before, after):
    assert before in _LOCK
    with pytest.raises(ValueError, match="Invalid or unsupported Podfile.lock") as error:
        pods.read_lock(_LOCK.replace(before, after))
    assert "private" not in str(error.value)


@pytest.mark.parametrize("text", [
    "", None, 1, b"", "[]", "{}", "PODS: {}", "PODS: [[]]", "PODS: [{}]",
    "PODS: [{Kit (1): [], Demo (2): []}]", "PODS:\n  - Kit (1):\n      - {name: Kit}",
    "PODS: [Kit (1)]\nDEPENDENCIES: {}", "PODS: []\nSPEC CHECKSUMS: []",
    "PODS: []\nEXTERNAL SOURCES: []", "PODS: []\nCHECKOUT OPTIONS: []",
    "PODS: []\nPODFILE CHECKSUM: []", "PODS: []\nPODS: []",
    "PODS: [Kit (1)]\nSPEC REPOS:\n  trunk: [Kit]\n  trunk: [Kit]",
    "PODS: [Kit (1)]\nDEPENDENCIES: [*private]", "PODS: &private []",
    "PODS: !!seq []", "PODS: [!!ruby/object:Pod::Spec {}]", "PODS: []\n<<: {}",
    "PODS: []\n---\nPODS: []", "PODS: " + "[" * 100 + "]" * 100,
    "PODS: [Kit (1)]\nDEPENDENCIES: [null]", "PODS: [no (1)]\nDEPENDENCIES: [no]",
    "PODS: [Kit (1)]\nDEPENDENCIES: [Kit (\\u0000)]",
    "PODS: [Kit (1)]\nDEPENDENCIES: [\"" + "a" * 8193 + "\"]",
    "PODS: [Kit (1)]\nDEPENDENCIES:\n  - >-\n    Kit",
    "PODS: [Kit (1)]\nDEPENDENCIES:\n  - Kit\n    (>= 1)",
])
def test_unsupported_yaml(text):
    with pytest.raises(ValueError):
        pods.read_lock(text)


@pytest.mark.parametrize("version,term,expected", [
    ("1.2.3", "", True), ("1.2.3", "1.2.3", True), ("1.2.3", "= 1.2.4", False),
    ("1.2.3", "~> 1.0, >= 1.2.0, < 1.3", True), ("1.10", "> 1.2", True),
    ("1.2", "~> 1.1.1", False), ("1.1.9", "~> 1.1.1", True), ("2.0", "~> 1", False),
    ("1.0.0", "> 1.0", True), ("1.0.0", "<= 1.0", True), ("1.0.0", "!= 1", False),
    ("01.2", "< 1.2", True), ("01.2", ">= 1.2", True),
    ("1.0.b10", ">1.0.b2", True), ("1.0.0-beta.1", "<1.0", True),
    ("1.0.0", "~> 1.0.0-beta.1", True), ("2.0.0-beta.1", "~> 1.1", False),
    ("1.0-beta.1", "<1.0-beta.alpha", True), ("0", ">=0", True), ("0.0.0-alpha.1", "", False),
])
def test_cocoapods_operators(version, term, expected):
    assert pods.satisfies(version, term) is expected


@pytest.mark.parametrize("version,term", [
    ("invalid", ""), (None, ""), ("1.0", None), ("1", "> 3, != unknown"),
    ("1", "~> 1.0,"), ("1", "== 1"), ("1", ">= 1 || < 3"), ("1", "="),
    ("1", "1.0+metadata"), ("1", "1.0-DEV"), ("1", "1" * 257), ("1", ", ".join(["1"] * 33)),
])
def test_unsupported_requirement_is_not_a_match(version, term):
    with pytest.raises(ValueError):
        pods.satisfies(version, term)


def test_bound_counts_include_root_declarations(monkeypatch):
    text = "PODS:\n  - Kit (1):\n    - Other\n  - Other (2)\nDEPENDENCIES: [Kit]"
    monkeypatch.setattr(pods, "_MAX_SPECS", 2)
    monkeypatch.setattr(pods, "_MAX_LINKS", 2)
    assert pods.read_lock(text)["roots"] == {"Kit"}
    for changed in (text.replace("[Kit]", "[Kit, Extra]"), text.replace("PODS:", "PODS:\n  - Extra (1)")):
        with pytest.raises(ValueError):
            pods.read_lock(changed)
    monkeypatch.setattr(pods, "_MAX_BYTES", len(text.encode()))
    with pytest.raises(ValueError):
        pods.read_lock(text + "\n")
