import json

import pytest

from scripts import demo


def test_demo_offline(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("The demo must use synthetic data only")
    monkeypatch.setattr("requests.Session.request", forbidden)
    folder = tmp_path / "demo"
    assert demo.main(["-o", str(folder)]) == 0
    before = json.loads((folder / "before/summary.json").read_bytes())
    assert before["applied"] == ["api/requirements.txt", "web/package-lock.json"]
    assert before["findings"] == 3 and before["coverage"] == "partial"
    assert "verification" not in before
    assert (folder / "before/index.html").is_file()
    assert (folder / "after/index.html").is_file()
    assert not {"index.html", "control-app", "control", "extended-data", "migration", "rust", "fleet", "services"} & {
        path.name for path in folder.iterdir()
    }
    assert (folder / "example/api/requirements.txt").read_bytes() == b"demo-client==1.0.1\n"
    packages = json.loads((folder / "example/web/package-lock.json").read_bytes())["packages"]
    assert [v["version"] for loc, v in packages.items() if loc.endswith("/demo-leaf")] == ["2.1.0", "2.1.0"]
    assert json.loads((folder / "after/findings.json").read_bytes())[0]["cve"] == "EXAMPLE-GO"
    with pytest.raises(SystemExit) as exc:
        demo.main(["-o", str(folder)])
    assert exc.value.code == 2
