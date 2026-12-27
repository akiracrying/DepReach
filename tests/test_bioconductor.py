"""Reconcile reviewed Bioconductor package indexes and CRAN pins without R or network access."""
import hashlib
import json

from packageurl import PackageURL
import pytest

from scripts import bioconductor, polyglot, renv_build, snapshot_graph
from scripts.discovery import DependencyPaths


_REPO = "https://bioconductor.org/packages/3.21/"
_CODEC = "pkg:generic/bioconductor/Codec@1.2-3?bioconductor_release=3.21&channel=software"
_INDEX = "a" * 64


def _doc():
    return {
        "R": {"Version": "4.5.2", "Repositories": [{"Name": "CRAN", "URL": "https://cloud.r-project.org"}]},
        "Bioconductor": {"Version": "3.21"},
        "Packages": {
            "Gateway": {"Package": "Gateway", "Source": "Repository", "Repository": "CRAN",
                        "Version": "2.0", "Imports": ["Codec (>= 1.2.3)"]},
            "Codec": {"Package": "Codec", "Version": "1.2-3", "Source": "Bioconductor",
                      "biocViews": "privateMarker", "Imports": ["Leaf"]},
            "Leaf": {"Package": "Leaf", "Version": "1.0", "Source": "Repository", "Repository": "CRAN"},
        },
    }


def _catalog():
    return {"release": "3.21", "r_version": "4.5.2",
            "packages": [{"name": "Codec", "version": "1.2-3", "repository": _REPO + "bioc",
                          "index_sha256": _INDEX}]}


def _project(doc, catalog, *, roots=("Gateway",), schema=2):
    raw = json.dumps(doc).encode()
    approval = None
    if schema is not None:
        record = {"schema": schema, "lock_sha256": hashlib.sha256(raw).hexdigest(), "roots": list(roots)}
        if catalog is not None:
            record["bioconductor"] = catalog
        approval = record, hashlib.sha256(json.dumps(record).encode()).hexdigest()
    bom, inventory, build = renv_build.project(polyglot._Inventory("renv", True), doc, raw, approval=approval)
    project = dict(inventory, manifest="renv.lock", manifest_sha256=None, update="not_requested",
                   instances=len(bom["components"]), inventory_reasons=inventory["reasons"])
    if build:
        project["renv_build"] = build
    renv_build.validate_saved(project, bom, True)
    return project, bom


@pytest.mark.parametrize("channel,path", [("software", "bioc"), ("annotation", "data/annotation"),
                                           ("experiment", "data/experiment"), ("workflows", "workflows"),
                                           ("books", "books")])
@pytest.mark.parametrize("repository", [None, "Bioconductor", "Bioconductor 3.21"])
def test_one_release_with_required_edges_across_both_registries(channel, path, repository):
    doc, catalog = _doc(), _catalog()
    if repository:
        doc["Packages"]["Codec"]["Repository"] = repository
    catalog["packages"][0]["repository"] = _REPO + path
    before = json.dumps([doc, catalog])
    saved, bom = _project(doc, catalog)
    assert before == json.dumps([doc, catalog])
    assert "privateMarker" not in json.dumps([saved, bom])
    assert saved["renv_counts"] == {"packages": 3, "public": 3, "other": 0, "edges": 2,
                                    "missing_edges": 0, "optional": 0}
    assert saved["inventory_reasons"] == ["renv_installation_unverified"] and saved["completeness"] == "partial"
    assert saved["renv_build"]["schema"] == 2
    assert saved["renv_build"]["bioconductor"] == {"release": "3.21", "r_version": "4.5.2", "packages": 1}
    codec, gateway, leaf = bom["components"]
    assert codec["properties"] == [{"name": "depreach:index_sha256", "value": _INDEX}]
    assert "properties" not in gateway and "properties" not in leaf
    purl = _CODEC.replace("software", channel)
    assert codec["purl"] == purl and bioconductor.public_purl(renv_build.package(codec), purl)
    route = DependencyPaths(bom, provider="renv").path(leaf["bom-ref"])
    assert [s["purl"] for s in route["steps"]] == ["pkg:cran/Gateway@2.0", purl, "pkg:cran/Leaf@1.0"]


@pytest.mark.parametrize("schema", [None, 1])
def test_legacy_or_unapproved_selection_cannot_promote_a_bioconductor_pin(schema):
    saved, bom = _project(_doc(), None, schema=schema)
    assert [p["purl"] for p in bom["components"]] == ["pkg:cran/Gateway@2.0", "pkg:cran/Leaf@1.0"]
    assert saved["renv_counts"]["missing_edges"] == saved["renv_counts"]["other"] == 1
    assert "renv_unverified_package" in saved["inventory_reasons"]
    assert "Codec" not in json.dumps([saved, bom])
    assert not saved["renv_counts"]["edges"]


@pytest.mark.parametrize("case", ["missing", "private", "mismatch", "optional", "wrong_case"])
def test_unconfirmed_parent_does_not_make_an_approved_package_direct(case):
    doc = _doc()
    package = doc["Packages"]["Gateway"]
    if case == "missing":
        package.pop("Imports")
    elif case == "private":
        doc["Packages"]["Private"] = dict(doc["Packages"]["Codec"], Package="Private", RemoteUrl="privateMarker")
        package["Imports"] = ["Private"]
    elif case == "mismatch":
        package["Imports"] = ["Codec (>= 1.2-4)"]
    elif case == "optional":
        package["Suggests"] = package.pop("Imports")
    else:
        package["Imports"] = ["codec"]
    saved, bom = _project(doc, _catalog())
    codec, gateway, _ = bom["components"]
    assert saved["renv_build"]["roots"] == [gateway["bom-ref"]]
    assert DependencyPaths(bom, provider="renv").path(codec["bom-ref"])["status"] == "unknown"
    assert saved["renv_counts"]["missing_edges"] == int(case in ("mismatch", "private", "wrong_case"))
    assert saved["renv_counts"]["optional"] == int(case == "optional")
    assert "privateMarker" not in json.dumps([saved, bom])


@pytest.mark.parametrize("field,value", [
    ("name", "codec"), ("name", "Other"), ("version", "1.2.3"), ("version", "1.2.3.0"), ("version", 1),
    ("index_sha256", None), ("index_sha256", "g" * 64), ("index_sha256", "a" * 63), ("index_sha256", "A" * 64),
    ("secret", False), ("repository", None), ("repository", []),
    *(("repository", url) for url in [
        _REPO + "bioc/", _REPO + "bioc?secret", _REPO + "bioc#workflows", _REPO + "../bioc",
        _REPO + "BioC", _REPO + "data", _REPO + "bioc\n", _REPO + "bioc/src/contrib",
        "http://bioconductor.org/packages/3.21/bioc", "https://bioconductor.org/packages/3.22/bioc",
        "https://bioconductor.org.evil/packages/3.21/bioc", "https://user@bioconductor.org/packages/3.21/bioc",
    ]),
])
def test_approval_names_exact_package_index_and_record(field, value):
    catalog = _catalog()
    catalog["packages"][0][field] = value
    with pytest.raises(ValueError):
        _project(_doc(), catalog)


@pytest.mark.parametrize("fields", [
    {"Source": "Repository", "Repository": "CRAN"}, {"Source": "GitHub"}, {"Source": "bioconductor"},
    {"Repository": None}, {"Repository": "CRAN"}, {"Repository": "Bioconductor 3.20"},
    {"Repository": _REPO + "bioc"}, {"Repository": ["Bioconductor"]}, {"Package": "codec"},
    {"Version": "1.2.3"}, {"version": "1.2-3"}, {"source": "Bioconductor"}, {"Remotes": []},
    {"RemoteSha": "a" * 40}, {"GitURL": "privateMarker"}, {"RepositoryPath": "privateMarker"},
    {"repo": ""}, {"LocalSource": ""}, {"Path": "privateMarker"}, {"BiocVersion": "3.19"},
])
def test_source_and_version_cannot_be_replaced_by_approval(fields):
    doc = _doc()
    doc["Packages"]["Codec"].update(fields)
    with pytest.raises(ValueError):
        _project(doc, _catalog())


@pytest.mark.parametrize("case", ["empty", "over", "wrong_case", "case_alias", "extra", "cran", "repo", "root",
                                  "ambiguous", "duplicate", "double", "runtime", "release", "missing", "extra_r",
                                  "cran_shadow", "collision", "metadata", "top_level"])
def test_conflicting_context_is_rejected(case):
    doc, catalog = _doc(), _catalog()
    entry, = catalog["packages"]
    if case == "empty":
        catalog["packages"] = []
    elif case == "over":
        catalog["packages"] *= 10001
    elif case == "wrong_case":
        doc["Packages"]["codec"] = doc["Packages"].pop("Codec")
    elif case == "case_alias":
        doc["Packages"]["codec"] = dict(doc["Packages"]["Gateway"], Package="codec")
    elif case == "extra":
        catalog["registry"] = "privateMarker"
    elif case == "cran":
        doc["R"]["Repositories"][0]["URL"] = "https://private.invalid"
    elif case == "repo":
        doc["R"]["Repositories"].append({"Name": "Bioconductor", "URL": _REPO + "bioc"})
    elif case == "root":
        doc["Packages"].pop("Gateway")
    elif case == "ambiguous":
        doc["R"]["repositories"] = []
    elif case == "duplicate":
        catalog["packages"].append(entry)
    elif case == "double":
        catalog["packages"].append(dict(entry, repository=_REPO + "books"))
    elif case == "runtime":
        doc["R"]["Version"] = "4.5.1"
    elif case == "release":
        doc["Bioconductor"]["Version"] = "3.22"
    elif case == "missing":
        doc.pop("Bioconductor")
    elif case == "extra_r":
        doc["R"]["version"] = "4.5.1"
    elif case == "cran_shadow":
        catalog["packages"].append(dict(entry, name="Leaf", version="1.0"))
    elif case == "collision":
        doc["Packages"]["Codec"]["Imports"] = ["Gateway"]
    elif case == "metadata":
        doc["Bioconductor"]["URL"] = "privateMarker"
    else:
        doc["bioconductor"] = {"Version": "3.22"}
    with pytest.raises(ValueError):
        _project(doc, catalog)


@pytest.mark.parametrize("name", ["Codec", "codec", "CODEC"])
@pytest.mark.parametrize("source", [{"Source": "Repository", "Repository": "CRAN"},
                                    {"Source": "GitHub", "RemoteUrl": "https://private.invalid"}])
def test_another_lock_key_cannot_claim_an_approved_name(name, source):
    doc = _doc()
    doc["Packages"]["Alias"] = dict(source, Package=name, Version="1.2-3")
    with pytest.raises(ValueError):
        _project(doc, _catalog())


@pytest.mark.parametrize("approval", [False, True])
@pytest.mark.parametrize("schema", [True, 1.0, False, 0, 3, "2", [], {}, 2, 1])
def test_approval_must_have_exact_schema(approval, schema):
    if type(schema) is int and schema == (2 if approval else 1):
        _project(_doc(), _catalog() if approval else None, schema=schema)
    else:
        with pytest.raises(ValueError):
            _project(_doc(), _catalog() if approval else None, schema=schema)


@pytest.mark.parametrize("version", ["0.1", "3.2100", "03.21", "3.021", "3", "3-21", "3.21.1", "3.21\n", None, 3])
def test_even_consistent_noncanonical_releases_are_rejected(version):
    doc, catalog = _doc(), _catalog()
    doc["Bioconductor"]["Version"] = catalog["release"] = version
    catalog["packages"][0]["repository"] = f"https://bioconductor.org/packages/{version}/bioc"
    with pytest.raises(ValueError):
        _project(doc, catalog)


@pytest.mark.parametrize("version", ["0.1.1", "4.5", "4.05.2", "4.5-2", "4.5.2.0", "4.5.1000", "4.5.2\n", None, True])
def test_runtime_version_must_be_stable_and_exact(version):
    doc, catalog = _doc(), _catalog()
    doc["R"]["Version"] = catalog["r_version"] = version
    with pytest.raises(ValueError):
        _project(doc, catalog)


@pytest.mark.parametrize("same_channel", [True, False])
@pytest.mark.parametrize("same_index", [True, False])
def test_selected_indexes_bind_exactly_one_digest_per_channel(same_channel, same_index):
    doc, catalog = _doc(), _catalog()
    doc["Packages"]["Leaf"] = dict(Package="Leaf", Source="Bioconductor", Version="1.0")
    catalog["packages"].append(dict(name="Leaf", version="1.0", repository=_REPO + ("bioc" if same_channel else "books"),
                                    index_sha256=_INDEX if same_index else "b" * 64))
    if same_channel != same_index:
        with pytest.raises(ValueError):
            _project(doc, catalog)
        return
    saved, bom = _project(doc, catalog)
    assert saved["renv_build"]["bioconductor"]["packages"] == 2
    assert saved["renv_counts"]["edges"] == 2
    assert bom["components"][-1]["properties"][0]["value"] == catalog["packages"][-1]["index_sha256"]


@pytest.mark.parametrize("case", ["release", "extra", "count", "boolean", "runtime", "schema", "no_approval",
                                  "digest", "name", "version", "property", "canonical", "conflict", "foreign",
                                  "channel", "namespace", "tag", "roots"])
def test_invalid_saved_bindings_fail_even_after_recomputing_graph_digest(case):
    saved, bom = _project(_doc(), _catalog())
    build = saved["renv_build"]
    evidence = build["bioconductor"]
    codec, gateway, _ = bom["components"]
    if case == "release":
        evidence["release"] = "3.22"
    elif case == "extra":
        evidence["private"] = True
    elif case in ("count", "boolean"):
        evidence["packages"] = 2 if case == "count" else True
    elif case == "runtime":
        evidence["r_version"] = "4.5"
    elif case == "schema":
        build["schema"] = 1
    elif case == "no_approval":
        build["schema"] = 1
        del build["bioconductor"]
    elif case == "digest":
        codec["properties"][0]["value"] = "0" * 63
    elif case == "name":
        codec["name"] = "codec"
    elif case == "version":
        codec["version"] = "1.2.3"
    elif case == "property":
        codec["properties"][0]["name"] = "depreach:source"
    elif case == "canonical":
        codec["purl"] = _CODEC.replace("Codec", "%43odec")
    elif case == "conflict":
        gateway["properties"] = codec["properties"]
    elif case == "foreign":
        codec["purl"] = "pkg:cran/Codec@1.2-3"
        del codec["group"], codec["properties"]
    elif case == "channel":
        codec["purl"] = _CODEC.replace("software", "private")
    elif case == "namespace":
        codec["purl"] = _CODEC.replace("bioconductor/", "private/")
    elif case == "tag":
        codec["purl"] += "#other"
    else:
        build["roots"] = [codec["bom-ref"]]
    saved["renv_graph_sha256"] = snapshot_graph.digest(
        bom, saved["input_sha256"], saved["renv_counts"], saved["inventory_reasons"], build)
    with pytest.raises(ValueError):
        renv_build.validate_saved(saved, bom, True)


@pytest.mark.parametrize("raw", [
    _CODEC.replace("Codec", "%43odec"), _CODEC.replace("?", "?unknown=&"), _CODEC + "#",
    _CODEC.replace("generic", "Generic"), _CODEC.replace("bioconductor/", "Bioconductor/"),
    _CODEC.replace("bioconductor_release=3.21&channel=software", "channel=software&bioconductor_release=3.21"),
    _CODEC.replace("channel", "CHANNEL"), _CODEC.replace("3.21", "03.21"),
    _CODEC.replace("1.2-3", "2147483648.0"), _CODEC.replace("Codec", "R"),
])
def test_raw_purl_spelling_is_part_of_the_public_identity(raw):
    assert not bioconductor.public_purl(PackageURL.from_string(raw), raw)
