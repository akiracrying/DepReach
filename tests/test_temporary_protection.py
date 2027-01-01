from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path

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


GUARD = b"    if len(clip) > 4096:\n        return None\n"
PROTECTED = SOURCE.replace(b"    return", GUARD + b"    return")


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"])
@pytest.mark.parametrize("at_limit", [False, True])
def test_inverse_round_trip(selection, tmp_path, capsys, newline, at_limit):
    raw = SOURCE.replace(b"\n", newline)
    if at_limit:
        raw = newline * ((16384 - len(raw)) // len(newline)) + raw
    path = tmp_path / "app/audio.py"
    path.write_bytes(raw)
    rule = tmp_path / "trusted.json"
    rule.write_text(json.dumps(dict(RULE, original_sha256=sha256(raw).hexdigest())))
    assert api.main(selection) == 0
    forward = json.loads(capsys.readouterr().out)
    protected = raw.replace(b"    return", GUARD.replace(b"\n", newline) + b"    return")
    path.write_bytes(protected)
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert api.main(selection + ["--inverse"]) == 0
    inverse = json.loads(capsys.readouterr().out)
    assert set(inverse) == set(forward) == {"original_sha256", "candidate_sha256", "diff"}
    assert inverse["original_sha256"] == forward["candidate_sha256"] == sha256(protected).hexdigest()
    assert inverse["candidate_sha256"] == forward["original_sha256"] == sha256(raw).hexdigest()
    removed = [line[1:] for line in inverse["diff"].splitlines(True) if line.startswith("- ")]
    assert "".join(removed).encode() == GUARD.replace(b"\n", newline)
    assert not any(line.startswith("+ ") for line in inverse["diff"].splitlines())
    assert before == {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"])
@pytest.mark.parametrize("changed", [
    SOURCE, SOURCE + GUARD, PROTECTED + GUARD, PROTECTED + b"\n",
    PROTECTED.replace(b"4096", b"4097"), PROTECTED.replace(b"None", b"False"),
    PROTECTED.replace(b"waveform(clip)", b"other(clip)"), PROTECTED.replace(b">", b">="),
])
def test_inverse_refuses_drift(selection, tmp_path, capsys, newline, changed):
    original = SOURCE.replace(b"\n", newline)
    (tmp_path / "trusted.json").write_text(json.dumps(dict(RULE, original_sha256=sha256(original).hexdigest())))
    (tmp_path / "app/audio.py").write_bytes(changed.replace(b"\n", newline))
    _refused(selection + ["--inverse"], capsys)


@pytest.mark.parametrize("change", [{"review_by": "2000-01-01"}, {"function": "other"},
                                     {"original_sha256": sha256(PROTECTED).hexdigest()},
                                     {"replacement": "private"}, {"max_bytes": 2048}])
def test_inverse_requires_original_rule(selection, tmp_path, capsys, change):
    (tmp_path / "trusted.json").write_text(json.dumps({**RULE, **change}))
    (tmp_path / "app/audio.py").write_bytes(PROTECTED)
    _refused(selection + ["--inverse"], capsys)


def test_inverse_rejects_patch_input(selection, capsys):
    for options in (["--inverse", "--diff", "private"], ["--inverse", "--inverse"]):
        with pytest.raises(SystemExit) as exc:
            api.main(selection + options)
        assert exc.value.code == 2
        output = capsys.readouterr()
        assert not output.out and "private" not in output.err


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"])
def test_candidate_directory_round_trip(selection, tmp_path, capsys, newline):
    raw = SOURCE.replace(b"\n", newline)
    protected = PROTECTED.replace(b"\n", newline)
    (tmp_path / "app/audio.py").write_bytes(raw)
    (tmp_path / "app/private.txt").write_bytes(b"private")
    rule = dict(RULE, original_sha256=sha256(raw).hexdigest())
    (tmp_path / "trusted.json").write_text(json.dumps(rule))
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    for inverse, expected in [(False, protected), (True, raw)]:
        out = tmp_path / ("reverse" if inverse else "forward")
        options = selection.copy()
        if inverse:
            # The host provides the same relative source name in another isolated fixture.
            other = tmp_path / "guarded"
            other.mkdir()
            (other / "audio.py").write_bytes((tmp_path / "forward/candidate.py").read_bytes())
            options[0] = str(other)
            options.append("--inverse")
        assert api.main(options) == 0
        preview = capsys.readouterr().out
        assert api.main(options + ["--candidate-dir", str(out)]) == 0
        assert capsys.readouterr().out == preview
        assert {file.name for file in out.iterdir()} == {"candidate.py", "review.json"}
        assert (out / "review.json").read_text() == preview
        assert (out / "candidate.py").read_bytes() == expected
        source = (Path(options[0]) / "audio.py").read_bytes()
        assert source == (protected if inverse else raw)
        assert json.loads(preview)["original_sha256"] == sha256(source).hexdigest()
        assert json.loads(preview)["candidate_sha256"] == sha256(expected).hexdigest()
    assert all(file.read_bytes() == data for file, data in before.items())


@pytest.mark.parametrize("fault", ["wrong_digest", "inside", "existing", "occupied", "traversal"])
def test_candidate_directory_refusal(selection, tmp_path, capsys, fault):
    out = tmp_path / "out"
    if fault == "wrong_digest":
        (tmp_path / "trusted.json").write_text(json.dumps(dict(RULE, original_sha256="0" * 64)))
    if fault == "inside":
        out = tmp_path / "app/out"
    if fault in ("existing", "occupied"):
        out.mkdir()
        if fault == "occupied":
            (out / "candidate.py").write_bytes(b"preserve")
    if fault == "traversal":
        out = tmp_path / "app/../out"
    before = {p: p.read_bytes() if p.is_file() else None for p in tmp_path.rglob("*")}
    _refused(selection + ["--candidate-dir", str(out)], capsys)
    assert before == {p: p.read_bytes() if p.is_file() else None for p in tmp_path.rglob("*")}


@pytest.mark.parametrize("fault", ["write", "candidate.py", "review.json", "source", "rule", "race"])
def test_candidate_staging_failure(selection, tmp_path, capsys, monkeypatch, fault):
    out = tmp_path / "out"
    original = Path.open
    injected = []

    def opened(path, mode="r", *args, **kwargs):
        if path.name == "review.json" and mode == "xb":
            injected.append(path)
            if fault == "write":
                raise OSError("private")
            if fault == "source":
                (tmp_path / "app/audio.py").write_bytes(SOURCE + b"\n")
            if fault == "rule":
                (tmp_path / "trusted.json").write_text("{}")
            if fault == "race":
                out.mkdir()
        return original(path, mode, *args, **kwargs)

    read = api._read

    def corrupt_before_read(path, limit):
        if path.name == fault:
            path.write_bytes(b"private")
        return read(path, limit)

    monkeypatch.setattr(api, "_read", corrupt_before_read)
    monkeypatch.setattr(Path, "open", opened)
    _refused(selection + ["--candidate-dir", str(out)], capsys)
    assert injected and not list(tmp_path.glob(".preview-*"))
    if fault == "race":
        assert out.is_dir() and not list(out.iterdir())
    else:
        assert not out.exists()


def test_candidate_redirected_parent(selection, tmp_path, capsys, monkeypatch):
    from scripts import discovery

    folder = tmp_path / "redirect"
    folder.mkdir()
    inode = folder.stat().st_ino
    monkeypatch.setattr(discovery, "redirected", lambda info: info.st_ino == inode)
    _refused(selection + ["--candidate-dir", str(folder / "out")], capsys)
    assert not list(folder.iterdir())


def test_candidate_directory_cannot_repeat(selection, tmp_path):
    with pytest.raises(SystemExit) as exc:
        api.main(selection + ["--candidate-dir", str(tmp_path / "out")] * 2)
    assert exc.value.code == 2 and not (tmp_path / "out").exists()
