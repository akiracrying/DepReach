import json

import pytest

from scripts import repair_keyword_review as api
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_repair_keyword_checks import staged, checks, scan
from tests.test_repair_keyword_rule import upgrade
from tests.test_repair_keyword_selection import selected


pytestmark = pytest.mark.usefixtures("offline")


def test_sanitized_packet(scan, tmp_path):
    before = snapshot(tmp_path)
    packet = api.owner_packet(**scan)
    assert packet["approval"] == "pending" and packet["original_risk"] == "open"
    assert packet["installed"] == "unavailable" and packet["original_failure"] == "after_failed"
    text = json.dumps(packet)
    assert len(text) < 1400 and not any(s in text for s in ("sample", "trial-1", "demo", "width", "app.py", "/"))
    assert snapshot(tmp_path) == before


def test_replay_each_time(scan, staged):
    with pytest.raises(ValueError):
        api.owner_packet(**dict(scan, checks=dict(scan["checks"], attempt_id="trial-2")))
    (staged / "candidate/app.py").write_bytes(b"private-sentinel")
    with pytest.raises(ValueError, match="^Keyword owner review withheld$"):
        api.owner_packet(**scan)


def command(tmp_path, scan):
    from tests.test_repair_keyword_preview import command as flags
    from tests.test_repair_adaptation_checks import pair

    folder = tmp_path / "host"
    folder.mkdir()
    args = scan["checks"].copy()
    inputs = args.pop("inputs")
    target = args.pop("destination")
    records = {k: args.pop(k) for k in api.RESULTS}
    records["receipt"] = scan["receipt"], scan["receipt_sha256"]
    for key, (raw, _) in records.items():
        (folder / (key + ".json")).write_bytes(raw)
    host, pin = pair(dict(args, run_id=scan["run_id"], pins={k: v[1] for k, v in records.items()}))
    (folder / "host.json").write_bytes(host)
    return flags(dict(inputs, destination=target, report=scan["report"], releases=scan["releases"],
                      advisories=scan["advisories"], evidence_dir=folder, host_sha256=pin))


def test_offline_review(tmp_path, scan, capsys):
    argv = command(tmp_path, scan)
    before = snapshot(tmp_path)
    capsys.readouterr()
    for mode in ("compare", "handoff"):
        assert api.main([mode, *argv]) == 0
        result = json.loads(capsys.readouterr().out)
        assert result["approval"] == "pending" and result["original_risk"] == "open"
    assert snapshot(tmp_path) == before
    (tmp_path / "host/adapted_suite.json").write_bytes(b"{}")
    assert api.main(["handoff", *argv]) == 1
    assert capsys.readouterr() == ("", "Keyword review withheld.\n")
