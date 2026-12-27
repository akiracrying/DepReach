"""Synthetic, local-only release observations. No remote advisory source is used."""
import hashlib
import json

import pytest

from scripts.purl_catalog import Index, REGISTRIES, coordinate, facts, name, validate_finding


POD = "pkg:cocoapods/ExampleKit@1.2.3"
PERL = "pkg:cpan/Example-Codec@1.02?author=DEMO"
ROCK = "pkg:luarocks/example@1.0-1"
COMMIT = "pkg:github/example/codec@" + "ab" * 20
DIGEST = "a" * 64
REF = "https://example.invalid/advisory"


def record(purl=PERL, **changes):
    row = {"registry": REGISTRIES[coordinate(purl).type], "purl": purl, "id": "LOCAL-1",
           "summary": "Example · Δ", "severity": "HIGH", "references": [REF]}
    return {**row, **changes}


def catalog(*records):
    return {"format": "depreach.purl.advisories", "schema_version": 1, "records": list(records)}


@pytest.mark.parametrize("purl,registry,package,version", [
    (POD, "https://cdn.cocoapods.org/", "ExampleKit", "1.2.3"),
    (POD + "#Core/IO%2Bzip", "https://cdn.cocoapods.org/", "ExampleKit/Core/IO+zip", "1.2.3"),
    (PERL, "https://www.cpan.org/", "Example-Codec", "1.02"),
    (PERL.replace("1.02", "v1.02.003_01"), "https://www.cpan.org/", "Example-Codec", "v1.02.003_01"),
    (ROCK, "https://luarocks.org", "example", "1.0-1"),
    (COMMIT, "https://github.com", "example/codec", "ab" * 20),
    ("pkg:luarocks/owner/example@1.0rc1-2", "https://luarocks.org", "owner/example", "1.0rc1-2"),
])
def test_exact_release(purl, registry, package, version):
    assert name(coordinate(purl)) == package
    data = record(purl)
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    index = Index(catalog(data), DIGEST)
    assert index.info == {"source": "purl", "mode": "snapshot", "sha256": DIGEST, "records": 1}
    index.prefetch([purl])
    rows, gaps = index.lookup(purl)
    assert gaps == []
    assert rows == [{"package": package, "installed_version": version, "purl": purl, "source": "purl",
                     "cve": "LOCAL-1", "aliases": [], "severity": "HIGH", "score": None, "description": "Example · Δ",
                     "references": [REF], "purl_evidence": {"registry": registry,
                                                            "record_sha256": hashlib.sha256(raw).hexdigest()}}]
    saved = dict(rows[0], manifest="purl-inventory.json", component_refs=[], dependency_paths=[],
                 reachability={}, fingerprint="hash", risk={})
    assert validate_finding(saved) is None
    assert facts(saved) == rows[0]


def test_source_commit_never_inherits_a_tag_or_an_actions_release():
    from scripts.osv import supported_coordinate

    exact = Index(catalog(record(COMMIT)), DIGEST)
    for other in (COMMIT[:-1] + "0", COMMIT.replace("/codec", "/other"), COMMIT.replace("/example", "/other")):
        assert exact.lookup(other) == ([], ["purl_no_record"])
    assert not supported_coordinate(coordinate(COMMIT), COMMIT)
    with pytest.raises(ValueError):
        Index(catalog(record(COMMIT, registry="https://github.example.com")), DIGEST)


def test_positive_only_records_never_inherit_to_a_related_coordinate():
    assert Index(catalog(), DIGEST).lookup(PERL) == ([], ["purl_no_record"])
    index = Index(catalog(record(POD), record(PERL), record(ROCK)), DIGEST)
    for purl in [POD, PERL, ROCK]:
        assert index.lookup(purl)[0][0]["cve"] == "LOCAL-1"
    for purl in [POD + "#Core", POD.lower(), PERL.replace("Codec", "codec"), PERL.replace("DEMO", "OTHER"),
                 PERL.replace("1.02", "1.2"), ROCK.replace("-1", "-2"), ROCK.replace("/example", "/owner/example")]:
        assert index.lookup(purl) == ([], ["purl_no_record"])


def test_sorted_observations_and_stable_evidence_for_reference_sets():
    other = REF + "/2"
    first = record(references=[other, REF, other])
    second = record(id="LOCAL-2", severity="UNKNOWN", references=[])
    index = Index(catalog(second, first), DIGEST)
    first["references"].clear()
    rows, gaps = index.lookup(PERL)
    assert gaps == [] and [row["cve"] for row in rows] == ["LOCAL-1", "LOCAL-2"]
    assert rows[0]["references"] == [REF, other]
    canonical = Index(catalog(record(references=[REF, other]), second), DIGEST)
    assert rows == canonical.lookup(PERL)[0]
    rows[0]["references"].clear()
    rows[1]["purl_evidence"].clear()
    assert index.lookup(PERL) == canonical.lookup(PERL)


@pytest.mark.parametrize("purl", [
    None, [], {}, 123, "", "pkg:", "pkg:npm/example@1.0.0", "pkg:COCOAPODS/ExampleKit@1.2.3",
    POD + "\n", POD + "#Core/../Extras", POD + "#Core%0A", POD + "#IO+zip", POD + "#%ZZ",
    "pkg:cocoapods/vendor/ExampleKit@1", "pkg:cocoapods/.hidden@1", "pkg:cocoapods/A%2BB@1",
    "pkg:cocoapods/" + "a" * 215 + "@1", POD + "#" + "x" * 2048, POD + "?private=true",
    "pkg:cocoapods/ExampleKit", "pkg:cocoapods/ExampleKit@1.x", "pkg:cocoapods/ExampleKit@1.2-SNAPSHOT",
    "pkg:cocoapods/ExampleKit@latest", "pkg:cocoapods/ExampleKit@%3E1", "pkg:cocoapods/ExampleKit@1.*",
    PERL.split("?")[0], PERL + "#Core", PERL + "&author=OTHER", PERL + "&repository_url=private.invalid",
    PERL.replace("DEMO", "Demo"), PERL.replace("-", "::"), PERL.replace("1.02", "1.02~2"),
    PERL.replace("Example", "DEMO/Example"), ROCK.replace("/example", "/Example"),
    ROCK.replace("/example", "/User/example"), ROCK.replace("/example", "/team/sub/example"),
    ROCK.replace("1.0-1", "scm-1"), ROCK.replace("1.0-1", "1.X-1"), ROCK.split("-")[0],
    ROCK.replace("-1", "-0"), ROCK.replace("-1", "-1.0"), ROCK + "#Core", ROCK + "?repository_url=private.invalid",
    COMMIT[:-1], COMMIT + "1", COMMIT.replace("example", "Example"), COMMIT.replace("codec", "Codec"),
    COMMIT.replace("codec", "codec.git"), COMMIT.replace("/example", ""), COMMIT.replace("/codec", "/else/codec"),
    COMMIT + "?subpath=src", COMMIT + "#demo", COMMIT.replace("/codec", "/.."), COMMIT.replace("/example", "/-a"),
    *["pkg:github/example/codec@" + ref for ref in ("0" * 40, "a" * 64, "F" * 40, "g" * 40, "1.0.0", "main")],
])
def test_reject_ambiguous_or_noncanonical_coordinates_at_each_boundary(purl):
    with pytest.raises(ValueError):
        coordinate(purl)
    with pytest.raises(ValueError):
        Index(catalog(dict(record(), purl=purl)), DIGEST)
    with pytest.raises(ValueError):
        Index(catalog(), DIGEST).lookup(purl)


@pytest.mark.parametrize("changes", [
    {"registry": "https://www.cpan.org"}, {"registry": REGISTRIES["cocoapods"]}, {"registry": "https://user@host/"},
    {"id": "1"}, {"id": "ID-1\n"}, {"severity": "high"}, {"severity": []}, {"severity": None},
    {"summary": ""}, {"summary": "Embedded\tcontrol"}, {"summary": "a" * 1501}, {"references": REF},
    {"references": [REF] * 17}, {"references": [None]}, {"references": ["https://secret:token@host.invalid"]},
    {"references": ["http://host.invalid"]}, {"references": ["https://host.invalid:invalid"]},
    {"aliases": []}, {"fix": "2.0"}, {"ranges": []},
])
def test_invalid_record_rejects_entire_catalog(changes):
    with pytest.raises(ValueError) as error:
        Index(catalog(record(POD), record(**changes)), DIGEST)
    assert "secret" not in str(error.value)


def test_strict_catalog_shape_digest_and_record_bounds():
    for field in record():
        incomplete = record()
        del incomplete[field]
        with pytest.raises(ValueError):
            Index(catalog(incomplete), DIGEST)
    for data in [None, [], {}, catalog(None), dict(catalog(), format="something-else"),
                 dict(catalog(), schema_version=True), dict(catalog(), schema_version=1.0),
                 dict(catalog(), extra=[]), dict(catalog(), records={})]:
        with pytest.raises(ValueError):
            Index(data, DIGEST)
    for digest in [None, "X" * 64, DIGEST[:-1]]:
        with pytest.raises(ValueError):
            Index(catalog(), digest)


def test_record_limit_inclusive():
    template = record()
    data = catalog(*(dict(template, id=f"LOCAL-{i}") for i in range(10_000)))
    assert Index(data, DIGEST).info["records"] == 10_000
    data["records"].append(record(POD))
    with pytest.raises(ValueError):
        Index(data, DIGEST)


@pytest.mark.parametrize("left,right", [("LOCAL-1", "LOCAL-1"), ("CVE-2025-0001", "cve-2025-0001"),
                                        ("GHSA-example", "ghsa-example")])
def test_duplicate_identity_is_ambiguous_even_with_different_severity(left, right):
    with pytest.raises(ValueError):
        Index(catalog(record(id=left), record(id=right, severity="LOW")), DIGEST)


@pytest.mark.parametrize("changes", [
    {"source": "osv"}, {"source_records": []}, {"osv_evidence": {}}, {"vdb_evidence": {}}, {"fix": "2.0"},
    {"package": "Example"}, {"installed_version": "1.2"}, {"purl": PERL.replace("DEMO", "OTHER")},
    {"cve": "LOCAL-2"}, {"aliases": ["LOCAL-2"]}, {"score": 0}, {"severity": "LOW"}, {"description": "Changed"},
    {"references": [REF, REF]}, {"references": []}, {"purl_evidence": None},
    {"purl_evidence": {"registry": REGISTRIES["cpan"], "record_sha256": DIGEST}},
])
def test_replay_rejects_mutated_source_facts_or_injected_evidence(changes):
    row = Index(catalog(record()), DIGEST).lookup(PERL)[0][0]
    with pytest.raises(ValueError):
        facts({**row, **changes})
