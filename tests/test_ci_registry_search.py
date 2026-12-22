"""Opt-in live metadata routes are exercised with offline test doubles only."""
import pytest

from scripts import ci, ci_data
from tests.test_ci import advisory, read, repo, release, write
from tests.test_npm_fix import release as npm_release
from tests.test_npm_parent import NEW, parent, project


def run(root, registry, *, search=True):
    out = root.parent / "out"
    flags = ["--search-alternatives"] if search else []
    code = ci.main([str(root), "-o", str(out), "--advisories", str(root.parent / "db.json"),
                    f"--allow-{registry}", "--apply", *flags])
    summary = read(out / "summary.json")
    assert code == 0 and summary["findings"] == 1, summary
    proposal = read(out / "project-0001/proposal.json")
    assert "private-token" not in str(proposal)
    return summary, proposal


@pytest.mark.parametrize("case", ["disabled", "normal", "error", "identity", "missing_floor"])
def test_python_search_invokes_only_permitted_metadata_endpoints(repo, case, monkeypatch):
    queries = []
    def fetch(url):
        queries.append(url)
        if url == "https://pypi.org/simple/demo/":
            if case == "error":
                raise OSError("private-token")
            return {"meta": {"api-version": "1.1"}, "name": "unrelated" if case == "identity" else "demo",
                    "versions": ["1.4.0"] if case == "missing_floor" else ["1.4.0", "1.3.0", "2.0.0"],
                    "files": []}
        if url == "https://pypi.org/pypi/demo/1.3.0/json":
            row = release()
            row["info"]["yanked"] = True
            return row
        assert url == "https://pypi.org/pypi/demo/1.4.0/json"
        return release("1.4.0")

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    summary, proposal = run(repo, "pypi", search=case != "disabled")
    assert queries.count("https://pypi.org/pypi/demo/1.3.0/json") == 1
    assert bool(summary["applied"]) == (case == "normal")
    assert (b"1.4.0" in (repo / "requirements.txt").read_bytes()) == (case == "normal")
    if case == "disabled":
        assert len(queries) == 1 and "registry_search" not in proposal
    elif case == "normal":
        assert len(queries) == 3 and proposal["rescan"]["remaining"] == []
        assert len(proposal["registry_search"]["records_sha256"]) == 64
    else:
        assert proposal["registry_search"]["reason"] and proposal["status"] == "blocked"


@pytest.mark.parametrize("mode", ["offline", "network", "disabled"])
def test_python_can_skip_candidate_that_introduces_another_advisory(repo, mode, monkeypatch):
    second = {**advisory(fix="1.4.0"), "id": "TEST-2", "aliases": []}
    second["affected"][0]["ranges"][0]["events"][0]["introduced"] = "1.3.0"
    write(repo.parent / "db.json", [advisory(), second])
    write(repo.parent / "releases.json", [release(), release("1.4.0")])
    calls = []

    def fetch(url):
        assert mode != "offline"
        calls.append(url)
        if url == "https://pypi.org/simple/demo/":
            return {"meta": {"api-version": "1.1"}, "name": "demo",
                    "versions": ["1.4.0", "1.3.0"], "files": []}
        return release(url.split("/")[-2])

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    if mode == "offline":
        out = repo.parent / "out"
        assert ci.main([str(repo), "--offline", "--advisories", str(repo.parent / "db.json"),
                        "--releases", str(repo.parent / "releases.json"), "--apply", "-o", str(out)]) == 0
        summary, proposal = read(out / "summary.json"), read(out / "project-0001/proposal.json")
    else:
        summary, proposal = run(repo, "pypi", search=mode == "network")
    assert len(calls) == {"network": 3, "disabled": 1, "offline": 0}[mode]
    assert bool(summary["applied"]) == (mode != "disabled")
    if mode != "disabled":
        assert proposal["direct_reasons"] == ["candidate_has_findings"]
        assert proposal["rescan"]["remaining"] == []
        assert b"1.4.0" in (repo / "requirements.txt").read_bytes()
    else:
        assert b"1.2.0" in (repo / "requirements.txt").read_bytes()


def test_same_releases_across_projects_do_not_spend_transport_budget_twice(repo, monkeypatch):
    calls = []
    versions = [f"1.3.{i}" for i in range(8)]

    def fetch(url):
        calls.append(url)
        if url == "https://pypi.org/simple/demo/":
            return {"meta": {"api-version": "1.1"}, "name": "demo", "versions": versions, "files": []}
        result = release(url.split("/")[-2])
        result["info"]["yanked"] = result["info"]["version"] != versions[-1]
        return result

    for i in range(10):
        sub = repo / str(i)
        sub.mkdir()
        (sub / "requirements.txt").write_bytes((repo / "requirements.txt").read_bytes())
    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    out = repo.parent / "out"
    assert ci.main([str(repo), "--advisories", str(repo.parent / "db.json"), "--allow-pypi",
                    "--apply", "--search-alternatives", "-o", str(out)]) == 0
    summary = read(out / "summary.json")
    assert len(calls) == len(set(calls)) == 9
    assert len(summary["applied"]) == 11
    for index, project in enumerate(summary["projects"]):
        search = read(out / project["artifacts"] / "proposal.json")["registry_search"]
        assert search["network_requests"] == (0 if index else 8)
        assert search["cache_hits"] == (9 if index else 1)


@pytest.mark.parametrize("case", ["normal", "unavailable", "disabled", "new_advisory"])
def test_npm_enumerates_only_for_the_blocking_parent(tmp_path, case, monkeypatch):
    root = tmp_path / "source"
    root.mkdir()
    project(root)
    records = [advisory("npm", "leaf", "1.1.0")]
    if case == "new_advisory":
        row = {**advisory("npm", "parent", "2.2.0"), "id": "TEST-2", "aliases": []}
        row["affected"][0]["ranges"][0]["events"][0]["introduced"] = "2.1.0"
        records.append(row)
    write(tmp_path / "db.json", records)
    calls = []
    def fetch(url):
        calls.append(url)
        if url == "https://registry.npmjs.org/parent":
            if case == "unavailable":
                raise OSError("private-token")
            return {"name": "parent", "versions": {"2.0.0": {}, "2.1.0": {}, "3.0.0": {}}}
        return {"https://registry.npmjs.org/leaf/1.1.0": npm_release("leaf", "1.1.0"),
                "https://registry.npmjs.org/parent/2.0.0": parent(),
                "https://registry.npmjs.org/parent/2.1.0": parent("2.1.0", NEW)}[url]

    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    summary, proposal = run(root, "npm", search=case != "disabled")
    assert bool(summary["applied"]) == (case == "normal")
    assert len(set(calls)) == len(calls)
    if case == "normal":
        assert len(calls) == 4 and proposal["strategy"] == "parent_upgrade"
        assert not proposal["rescan"]["remaining"] and proposal["registry_search"]["records_sha256"]
    elif case == "disabled":
        assert len(calls) == 1 and "registry_search" not in proposal
    else:
        assert proposal["reason"] == "dependency_range_mismatch"


def test_argument_and_transport_guards(monkeypatch):
    with pytest.raises(SystemExit):
        ci.main(["--search-alternatives"])
    with pytest.raises(SystemExit):
        ci.main(["--offline", "--allow-pypi", "--search-alternatives"])
    def check(session, method, url, **kwargs):
        assert session.headers["Accept"] == "application/vnd.pypi.simple.v1+json"
        assert not session.trust_env and not kwargs["allow_redirects"] and method == "GET"
        raise OSError("fixture")
    monkeypatch.setattr(ci_data.requests.Session, "request", check)
    with pytest.raises(OSError):
        ci_data._fetch_json("https://pypi.org/simple/demo/")


def test_hard_search_budget_and_endpoint_isolation(monkeypatch):
    calls = []
    def fetch(url):
        calls.append(url)
        return {"test": 1}
    monkeypatch.setattr(ci_data, "_fetch_json", fetch)
    registry = ci_data.Releases(network=True)
    search = ci_data.CandidateSearch()

    def collect(data, plan, *, fetch, lookup_release):
        return [fetch(data)], {}
    with pytest.raises(ValueError):
        search.collect(registry, collect, "https://registry.npmjs.org/private", None)
    with pytest.raises(ValueError):
        search.collect(registry, collect, "https://pypi.org/simple/../", None)
    assert not calls
    search.remaining_bytes = 2
    with pytest.raises(RuntimeError):
        search.collect(registry, collect, "https://pypi.org/simple/demo/", None)
    with pytest.raises(RuntimeError):
        search.collect(registry, collect, "https://pypi.org/simple/demo/", None)
    assert len(calls) == 1

    search = ci_data.CandidateSearch()
    search.calls = 64
    with pytest.raises(RuntimeError):
        search.collect(registry, collect, "https://pypi.org/simple/demo/", None)
    assert len(calls) == 1
