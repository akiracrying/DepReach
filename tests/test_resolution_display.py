"""Show what each build export adds, even when the checkout also has declarations."""
import json

import pytest

from scripts import ci, doctor
from tests.test_ci import read, write
from tests.test_ci_resolved_exports import _advisories, _assets, _tree
from tests.test_fleet import offline


def _example(folder):
    root = folder / "sample"
    _tree(root / "java")
    _assets(root / "dotnet")
    db = write(folder / "records.json", _advisories(second=True))
    return root, db


def test_export_totals_and_origin_context_in_doctor_html_and_sarif(tmp_path, capsys):
    root, db = _example(tmp_path)
    args = [str(root), "--advisories", str(db)]
    assert doctor.main([*args, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    graphs = {p["provider"]: p["resolution_graph"] for p in data["projects"]}
    assert graphs["maven-tree"]["direct"] == 2 and graphs["maven-tree"]["transitive"] == 1
    assert graphs["nuget-assets"]["targets"] == 3 and graphs["nuget-assets"]["transitive"] == 3
    assert any("freshness" in hint for hint in data["hints"])
    assert doctor.main(args) == 0
    message = capsys.readouterr().out
    assert "Build export · 3 direct · 3 transitive · 0 unlinked" in message
    assert "Build export · 2 direct · 1 transitive · 0 unlinked" in message
    dest = tmp_path / "report"
    assert ci.main([*args, "--offline", "-o", str(dest)]) == 0
    html = (dest / "index.html").read_text(encoding="utf-8")
    assert "Maven dependency tree · 2 direct · 1 transitive" in html
    assert "NuGet restore · 3 targets · 3 direct · 3 transitive" in html
    assert "Maven scope · runtime" in html
    paths = [path for result in read(dest / "results.sarif")["runs"][0]["results"]
             for path in result["properties"]["dependency_paths"]]
    scopes = [p["scope"] for p in paths if "scope" in p]
    assert scopes == ["runtime"]
    targets = sorted(p["target"] for p in paths if "target" in p)
    assert targets == ["net8.0", "net9.0", "net9.0/linux-x64"]
    for target in targets:
        assert f"NuGet target · {target}<" in html
    for project in read(dest / "summary.json")["projects"]:
        assert project["resolution_graph"] == graphs[project["provider"]]
        inventory = read(dest / project["artifacts"] / "inventory.json")
        assert inventory["evidence"] == "resolution_export"
        assert not inventory["installed_tree_verified"]


@pytest.mark.parametrize("name, body, export", [
    ("pom.xml", "<project><dependencies><dependency><groupId>app</groupId><artifactId>demo</artifactId>"
                "<version>1.0</version></dependency></dependencies></project>", "maven-deps.json"),
    ("app.csproj", '<Project><ItemGroup><PackageReference Include="Demo" Version="[1.2.3]" />'
                   '</ItemGroup></Project>', "project.assets.json"),
])
def test_preflight_suggests_a_build_export_for_declarations(tmp_path, capsys, name, body, export):
    sample = tmp_path / "source"
    sample.mkdir()
    (sample / name).write_text(body, encoding="utf-8")
    db = write(tmp_path / "records.json", _advisories())
    assert doctor.main([str(sample), "--advisories", str(db), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert any(export in hint for hint in result["hints"])
    assert "resolution_graph" not in result["projects"][0]
