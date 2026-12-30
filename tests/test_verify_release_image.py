"""Synthetic Docker inspection records only. No daemon or registry is required."""
import io
import json
import sys

import pytest

from scripts import verify_release_image as verifier
from tests.test_ci_setup import preview


_PIN = "registry.example:5000/group/team/scanner@sha256:" + "ab" * 32
_ID = "sha256:" + "cd" * 32
_VERSION = "1.2.3"
_REVISION = "de" * 20
_ARGS = ["--pin", _PIN, "--version", _VERSION, "--revision", _REVISION]


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Verification must not call Docker or the network")

    for name in ("subprocess.Popen", "os.system", "socket.getaddrinfo", "socket.socket.connect"):
        monkeypatch.setattr(name, forbidden)


@pytest.fixture
def record():
    return {
        "Id": _ID, "RepoDigests": [_PIN], "Os": "linux", "Architecture": "amd64",
        "Config": {"Env": ["PRIVATE=private-sentinel"], "Labels": {
            "org.opencontainers.image.source": "https://github.com/akiracrying/DepReach",
            "org.opencontainers.image.version": _VERSION,
            "org.opencontainers.image.revision": _REVISION,
        }},
    }


def _run(monkeypatch, capsys, data, args=_ARGS, *, accepted=False):
    raw = data if isinstance(data, bytes) else json.dumps(data).encode()
    stream = io.BytesIO(raw)
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(stream))
    code = verifier.main(args)
    assert stream.tell() <= verifier._MAX_BYTES + 1
    output = capsys.readouterr()
    if accepted:
        assert code == 0 and output == (_PIN + "\n", "")
    else:
        assert code == 4 and output == ("", "DepReach release image verification failed.\n")
    return output.out


@pytest.mark.parametrize("descriptor", [False, True])
def test_verified_pin_round_trips_into_gitlab_init(record, monkeypatch, capsys, tmp_path, descriptor):
    if descriptor:
        record["Descriptor"] = {"digest": _PIN.split("@")[1], "size": 1234,
                                "platform": {"os": "linux", "architecture": "amd64"}}
    raw = json.dumps([record]).encode()
    pin = _run(monkeypatch, capsys, raw.ljust(verifier._MAX_BYTES), accepted=True).rstrip("\n")
    workflow, _ = preview(tmp_path, capsys, "--platform", "gitlab", "--sca", "--image", pin)
    assert workflow["depreach-sca"]["image"]["name"] == _PIN
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("missing", ["Id", "RepoDigests", "Os", "Architecture", "Config", "Labels",
                                     "source", "version", "revision"])
def test_missing_evidence(record, monkeypatch, capsys, missing):
    if missing == "Labels":
        del record["Config"]["Labels"]
    elif missing in ("source", "version", "revision"):
        del record["Config"]["Labels"]["org.opencontainers.image." + missing]
    else:
        del record[missing]
    _run(monkeypatch, capsys, [record])


@pytest.mark.parametrize("change", [
    {"Architecture": "arm64"}, {"Os": "windows"}, {"Config": None}, {"Config": {"Labels": []}},
    {"RepoDigests": []}, {"RepoDigests": _PIN}, {"RepoDigests": [_PIN, _PIN]},
    {"RepoDigests": [_PIN, _PIN.replace("team", "other")]},
    {"RepoDigests": [_PIN.replace("team", "other")]}, {"RepoDigests": [_PIN[:-1] + "1"]},
    {"RepoDigests": [_ID]}, {"Id": _PIN.split("@")[1]}, {"Id": "sha256:" + "0" * 64},
    {"Id": _PIN}, {"Descriptor": {"digest": _ID}}, {"Descriptor": None},
    {"Descriptor": {"digest": _PIN.split("@")[1], "platform": {"os": "linux", "architecture": "arm64"}}},
])
def test_conflicting_image_evidence(record, monkeypatch, capsys, change):
    record.update(change)
    _run(monkeypatch, capsys, [record])


@pytest.mark.parametrize("field,value", [
    ("pin", _ID), ("pin", _PIN.replace("team", "other")), ("pin", _PIN[:-1] + "1"),
    ("version", "1.2.4"), ("revision", "12" * 20),
])
def test_approval_is_independent_of_inspection(record, monkeypatch, capsys, field, value):
    args = _ARGS.copy()
    args[args.index("--" + field) + 1] = value
    _run(monkeypatch, capsys, [record], args)


@pytest.mark.parametrize("field,value", [
    ("pin", _PIN.replace("ab" * 32, "0" * 64)), ("pin", _PIN.replace("ab" * 32, "f" * 64)),
    ("pin", _PIN.replace("registry.example:5000/", "")), ("pin", "private-sentinel@" + _PIN),
    ("pin", _PIN.replace("@", ":latest@")), ("pin", _PIN.replace("team", "$GROUP")),
    ("version", "0.0.0"), ("version", "v1.2.3"), ("version", "01.2.3"), ("version", "0.0.0.dev0"),
    ("revision", "0" * 40), ("revision", _REVISION.upper()), ("revision", _REVISION[:-1]),
])
def test_matching_but_invalid_claims(record, monkeypatch, capsys, field, value):
    args = _ARGS.copy()
    args[args.index("--" + field) + 1] = value
    if field == "pin":
        record["RepoDigests"] = [value]
    else:
        record["Config"]["Labels"]["org.opencontainers.image." + field] = value
    _run(monkeypatch, capsys, [record], args)


def test_reject_ambiguous_or_untrusted_json(record, monkeypatch, capsys):
    raw = json.dumps([record]).encode()
    for data in (b"", b"\xff", b"private-sentinel", b"[" * 2048, [], [None], record, [record, record],
                 raw + raw, raw.ljust(verifier._MAX_BYTES + 2),
                 raw.replace(b'"Id":', b'"Id": "private-sentinel", "Id":'),
                 raw.replace(b'"Env":', b'"unknown": NaN, "Env":'),
                 raw.replace(b'"Labels": {', b'"Labels": {"org.opencontainers.image.version": "1.2.3", ')):
        _run(monkeypatch, capsys, data)
    record["Config"]["Labels"]["org.opencontainers.image.source"] = "https://private-sentinel.invalid"
    _run(monkeypatch, capsys, [record])


def test_reject_ambiguous_arguments_without_echoing_input(record, monkeypatch, capsys):
    for args in ([], _ARGS[2:], _ARGS + ["--private-sentinel"], ["--pi", *_ARGS[1:]],
                 *(_ARGS + _ARGS[i:i + 2] for i in (0, 2, 4))):
        _run(monkeypatch, capsys, [record], args)
