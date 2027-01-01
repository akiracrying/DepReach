from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json

import pytest

from scripts import temporary_protection as api


SOURCE = b"from imaginary_audio import waveform\n\n\ndef thumbnail(clip: bytes):\n    return waveform(clip)\n"
RULE = dict(source="audio.py", function="thumbnail", parameter="clip", module="imaginary_audio",
            callee="waveform", advisory="DEMO-AUDIO-7", owner="media-team", review_by="2099-01-31",
            max_bytes=4096, fallback=None, original_sha256=sha256(SOURCE).hexdigest())


@pytest.fixture
def selection(tmp_path):
    root = tmp_path / "app"
    root.mkdir()
    (root / "audio.py").write_bytes(SOURCE)
    rule = tmp_path / "trusted.json"
    rule.write_text(json.dumps(RULE))
    return [str(root), "--source", "audio.py", "--rule", str(rule), "--choice", "limit_bytes"]


def _refused(selection, capsys):
    assert api.main(selection) == 1
    output = capsys.readouterr()
    assert output.out == "" and output.err.startswith("Preview withheld.")
    assert "audio" not in output.err and "private" not in output.err


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"])
def test_preview_preserves_source_and_hashes(selection, tmp_path, capsys, newline):
    original = SOURCE.replace(b"\n", newline)
    path = tmp_path / "app/audio.py"
    path.write_bytes(original)
    digest = sha256(original).hexdigest()
    rule = tmp_path / "trusted.json"
    rule.write_text(json.dumps(dict(RULE, original_sha256=digest)))
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert api.main(selection) == 0
    report = json.loads(capsys.readouterr().out)
    guard = b"    if len(clip) > 4096:" + newline + b"        return None" + newline
    candidate = original.replace(b"    return", guard + b"    return")
    assert set(report) == {"original_sha256", "candidate_sha256", "diff"}
    assert report["original_sha256"] == digest
    assert report["candidate_sha256"] == sha256(candidate).hexdigest()
    assert report["diff"].startswith("--- a/audio.py\n+++ b/audio.py\n")
    assert [line for line in report["diff"].splitlines() if line.startswith("+ ")] == [
        "+    if len(clip) > 4096:", "+        return None"]
    assert before == {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}


@pytest.mark.parametrize("change", [
    {"function": "other"}, {"parameter": "data"}, {"callee": "other"}, {"module": "other"},
    {"owner": ""}, {"advisory": ""}, {"max_bytes": True}, {"max_bytes": 0}, {"max_bytes": 2**30},
    {"fallback": "None"}, {"review_by": "2025-02-29"}, {"source": "other.py"}, {"command": "private"},
    {"review_by": (datetime.now(timezone.utc).date() - timedelta(days=1)).isoformat()},
])
def test_bad_rule(selection, tmp_path, capsys, change):
    (tmp_path / "trusted.json").write_text(json.dumps({**RULE, **change}))
    _refused(selection, capsys)


@pytest.mark.parametrize("field", RULE)
def test_incomplete_rule(selection, tmp_path, capsys, field):
    (tmp_path / "trusted.json").write_text(json.dumps({k: v for k, v in RULE.items() if k != field}))
    _refused(selection, capsys)


@pytest.mark.parametrize("original,replacement", [
    (b"def thumbnail", b"@other\ndef thumbnail"), (b"def thumbnail", b"async def thumbnail"),
    (b"clip: bytes", b"clip"), (b"clip: bytes", b"clip: bytes = b''"),
    (b"waveform(clip)", b"other.waveform(clip)"), (b"waveform(clip)", b"waveform(copy(clip))"),
    (b"    return", b"    print(clip)\n    return"), (b"    return", b"    return ("),
    (b"from imaginary", b"len = other\nfrom imaginary"), (b"from imaginary", b"raise SystemExit(99)\nfrom imaginary"),
    (b"def thumbnail", b"def thumbnail(clip): pass\ndef thumbnail"),
])
def test_unsupported_even_if_hash_matches(selection, tmp_path, capsys, original, replacement):
    raw = SOURCE.replace(original, replacement)
    (tmp_path / "app/audio.py").write_bytes(raw)
    (tmp_path / "trusted.json").write_text(json.dumps(dict(RULE, original_sha256=sha256(raw).hexdigest())))
    _refused(selection, capsys)


def test_drift_duplicate_key_and_rule_in_checkout(selection, tmp_path, capsys):
    source = tmp_path / "app/audio.py"
    source.write_bytes(SOURCE + b"\n")
    _refused(selection, capsys)
    source.write_bytes(SOURCE)
    (tmp_path / "trusted.json").write_text('{"owner":"private",' + json.dumps(RULE)[1:])
    _refused(selection, capsys)
    inside = tmp_path / "app/rule.json"
    inside.write_text(json.dumps(RULE))
    selection[4] = str(inside)
    _refused(selection, capsys)


@pytest.mark.parametrize("name", ["../audio.py", "/audio.py", "C:/audio.py", "dir\\audio.py", "aux.py", ".git/audio.py"])
def test_unsafe_selection(selection, capsys, name):
    selection[2] = name
    _refused(selection, capsys)


@pytest.mark.parametrize("name", ["app/audio.py", "trusted.json"])
def test_hardlink(selection, tmp_path, capsys, name):
    try:
        (tmp_path / "alias").hardlink_to(tmp_path / name)
    except OSError:
        pytest.skip("Hard links unavailable")
    _refused(selection, capsys)


def test_suggestion_cannot_supply_instructions(selection, capsys):
    selection[-1] = 'limit_bytes; private'
    _refused(selection, capsys)
    with pytest.raises(SystemExit) as exc:
        api.main(selection + ["--choice", "limit_bytes"])
    assert exc.value.code == 2


@pytest.mark.parametrize("name", ["app/audio.py", "trusted.json", "app"])
def test_redirected_input(selection, tmp_path, capsys, name):
    real = tmp_path / name
    link = tmp_path / {"app/audio.py": "app/alias.py", "trusted.json": "alias.json", "app": "redirect"}[name]
    try:
        link.symlink_to(real, target_is_directory=real.is_dir())
    except OSError:
        pytest.skip("Symlinks unavailable")
    if name == "app/audio.py":
        (tmp_path / "trusted.json").write_text(json.dumps(dict(RULE, source="alias.py")))
        selection[2] = "alias.py"
    else:
        selection[4 if name == "trusted.json" else 0] = str(link)
    _refused(selection, capsys)


@pytest.mark.parametrize("name", ["app/audio.py", "trusted.json", "app"])
def test_redirected_metadata_blocks_preview(selection, tmp_path, capsys, monkeypatch, name):
    from scripts import discovery

    info = (tmp_path / name).lstat()
    original = discovery.redirected

    def redirected(current):
        return (current.st_dev, current.st_ino) == (info.st_dev, info.st_ino) or original(current)

    monkeypatch.setattr(discovery, "redirected", redirected)
    _refused(selection, capsys)
