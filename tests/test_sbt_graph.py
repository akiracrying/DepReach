from hashlib import sha256

import pytest

from scripts.sbt_graph import select, verify_classpath


LEFT, RIGHT = "example:left:1.0", "example:right:1.0"
OLD, NEW = "example:codec_2.13:1.0", "example:codec_2.13:1.1"
OTHER = "example:codec_3:1.0"


@pytest.fixture
def graph():
    return {
        "schema": 1,
        "configuration": "runtime",
        "selected": [LEFT, RIGHT, NEW],
        "evicted": [OLD],
        "classpath": [
            {"module": RIGHT, "sha256": "a" * 64},
            {"module": NEW, "sha256": "b" * 64},
            {"module": LEFT, "sha256": "c" * 64},
        ],
        "edges": [
            {"from": "root", "requested": LEFT, "to": LEFT},
            {"from": "root", "requested": RIGHT, "to": RIGHT},
            {"from": LEFT, "requested": OLD, "to": NEW},
            {"from": RIGHT, "requested": NEW, "to": NEW},
        ],
    }


def test_diamond_preserves_classpath_order_and_both_requests(graph):
    result = select(graph)
    left = "pkg:maven/example/left@1.0"
    right = "pkg:maven/example/right@1.0"
    winner = "pkg:maven/example/codec_2.13@1.1"
    assert result["packages"] == [
        {"purl": right, "sha256": "a" * 64},
        {"purl": winner, "sha256": "b" * 64},
        {"purl": left, "sha256": "c" * 64},
    ]
    assert result["evicted"] == [OLD]
    assert len(result["edges"]) == 4
    assert {"from": left, "requested": OLD, "to": winner} in result["edges"]
    assert {"from": right, "requested": NEW, "to": winner} in result["edges"]


def test_scala_binary_suffix_is_part_of_identity(graph):
    graph["selected"].append(OTHER)
    graph["classpath"].append({"module": OTHER, "sha256": "d" * 64})
    graph["edges"].append({"from": LEFT, "requested": OTHER, "to": OTHER})
    purls = [p["purl"] for p in select(graph)["packages"]]
    assert "pkg:maven/example/codec_3@1.0" in purls
    assert "pkg:maven/example/codec_2.13@1.1" in purls


@pytest.mark.parametrize("invalidate", [
    lambda g: g.update(schema=True),
    lambda g: g.update(configuration="test"),
    lambda g: g["edges"].pop(0),
    lambda g: g["edges"][0].update({"from": OLD}),
    lambda g: g["edges"][2].update(requested=NEW),
    lambda g: g["evicted"].clear(),
    lambda g: g["classpath"].pop(),
    lambda g: g["classpath"].append(g["classpath"][0].copy()),
    lambda g: g["classpath"][0].update(module=OLD),
    lambda g: g["classpath"][1].update(sha256="B" * 64),
    lambda g: g["classpath"][1].update(sha256=None),
    lambda g: g["selected"].append("example:missing-version"),
])
def test_invalid_selection_rejected(graph, invalidate):
    invalidate(graph)
    with pytest.raises(ValueError):
        select(graph)


def test_eviction_cannot_cross_scala_binary_suffix(graph):
    graph["evicted"] = [OTHER]
    graph["edges"][2].update(requested=OTHER)
    with pytest.raises(ValueError):
        select(graph)


def test_ordered_artifact_checks_include_entry_and_unaffected_modules(graph):
    def digest(raw):
        return sha256(raw).hexdigest()

    entry = digest(b"application")
    jars = {f"pkg:maven/example/{name}": digest(name.encode())
            for name in ("right@1.0", "codec_2.13@1.1", "left@1.0")}
    for package, value in zip(graph["classpath"], jars.values(), strict=True):
        package["sha256"] = value
    assert verify_classpath(graph, entry, jars) == select(graph)
    wrong = dict(jars)
    wrong["pkg:maven/example/left@1.0"] = digest(b"left@1.1")
    for changed in (wrong, dict(reversed(jars.items())), dict(list(jars.items())[1:])):
        with pytest.raises(ValueError):
            verify_classpath(graph, entry, changed)
    with pytest.raises(ValueError):
        verify_classpath(graph, next(iter(jars.values())), jars)


@pytest.mark.parametrize("version", ["1.+", "1.x", "1.1-SNAPSHOT", "[1,2)", "1:2", ""])
def test_reject_non_release_even_when_all_references_match(graph, version):
    key = "example:left:" + version
    graph["selected"][0] = graph["classpath"][2]["module"] = key
    graph["edges"][0].update(requested=key, to=key)
    graph["edges"][2]["from"] = key
    with pytest.raises(ValueError):
        select(graph)
