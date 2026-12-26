"""Recheck authored reports through the isolated Action adapter without network or shells."""
import io
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest
from packaging.markers import default_environment

from scripts import action_watch, ci_html, watch
from tests.test_watch import advisory, previous, read, write


_PRIVATE = "private-data-should-not-leave"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    default_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("No network or external commands in a local watch test")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen"):
        monkeypatch.setattr(operation, forbidden)


def _options(previous, **values):
    return {
        "previous": str(previous), "source": "vdb", "advisories": "", "kev": "", "epss": "", "mitigations": "",
        "fetch-kev": "false", "fetch-epss": "false", "risk-max-age-days": "", "fail-on-event": "",
        "allow-pypi": "false", "allow-npm": "false", "allow-cargo": "false", "require-complete": "false",
        **values,
    }


@pytest.fixture
def case(tmp_path):
    temp = tmp_path / "runner temp"
    previous = temp / "download (private)"
    previous.mkdir(parents=True)
    return SimpleNamespace(temp=temp, previous=previous, output=temp / "fresh report", data=_options(previous))


@pytest.fixture
def run(monkeypatch, capsys):
    def invoke(temp, output, data, status, events=0, unconfirmed=0, *, argv=None):
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(raw)))
        capsys.readouterr()
        actual = action_watch.main([str(temp), str(output)] if argv is None else argv)
        captured = capsys.readouterr()
        assert actual == status and type(actual) is int
        expected = {"status": status, "events": events, "unconfirmed": unconfirmed}
        assert captured.out == json.dumps(expected, separators=(",", ":")) + "\n"
        assert not captured.err

    return invoke


def test_real_offline_event_gate_followed_by_a_quiet_repeat(previous, run):
    temp = previous.parent
    snapshot = write(temp / "snapshot.json", [advisory(), advisory("TEST-new", fix="1.1")])
    data = _options(previous, advisories=str(snapshot), **{"fail-on-event": " new_advisory , fix_hints_changed "})
    first = temp / "first"
    run(temp, first, data, 1, events=1)
    assert read(first / "watch.json")["event_policy"]["matched"] == {"new_advisory": 1}
    assert read(first / "summary.json")["advisories"]["mode"] == "snapshot"
    run(temp, temp / "repeat", dict(data, previous=str(first)), 0)


def test_unconfirmed_is_a_count_not_an_identifier_and_strict_is_higher_priority(previous, run):
    temp = previous.parent
    snapshot = write(temp / "snapshot.json", [])
    output = temp / "fresh" / "report"
    data = _options(previous, advisories=str(snapshot), **{"fail-on-event": "any", "require-complete": "true"})
    run(temp, output, data, 3, events=1, unconfirmed=1)
    assert read(output / "watch.json")["events"][0]["kind"] == "advisory_unconfirmed"


def test_existing_directory_with_no_saved_inventory_is_a_watch_failure(case, run):
    case.data["advisories"] = str(write(case.temp / "local.json", []))
    run(case.temp, case.output, case.data, 4)
    assert read(case.output / "watch.json")["error"]["stage"] == "previous_report"


@pytest.mark.parametrize("network", [None, "allow-pypi", "allow-npm", "allow-cargo", "fetch-kev", "fetch-epss"])
def test_snapshot_is_automatically_offline_unless_explicit_network_options_are_on(case, run, monkeypatch, network):
    for key in ("advisories", "mitigations", "kev", "epss"):
        if network != "fetch-" + key:
            case.data[key] = str(write(case.temp / (key + " private.json"), []))
    case.data.update({"risk-max-age-days": "3650", "fail-on-event": " , ".join(ci_html.WATCH_LABELS),
                      "require-complete": "true"})
    if network:
        case.data[network] = "true"
    seen = []

    def fake(args):
        seen.append(args)
        print(_PRIVATE)
        print(_PRIVATE, file=sys.stderr)
        return 4

    monkeypatch.setattr(watch, "main", fake)
    run(case.temp, case.output, case.data, 4)
    args, = seen
    assert args[:3] == [str(case.previous.resolve()), "--output", str(case.output.resolve())]
    assert "--source" not in args and ("--offline" in args) == (network is None)
    assert "--require-complete" in args and args[args.index("--risk-max-age-days") + 1] == "3650"
    assert [args[i + 1] for i, value in enumerate(args) if value == "--fail-on-event"] == list(ci_html.WATCH_LABELS)
    for name in ("allow-pypi", "allow-npm", "allow-cargo", "fetch-kev", "fetch-epss"):
        assert ("--" + name in args) == (name == network)
    for name in ("advisories", "mitigations", "kev", "epss"):
        if case.data[name]:
            assert args[args.index("--" + name) + 1] == str(Path(case.data[name]).resolve())


@pytest.mark.parametrize("source", ["osv", "vdb"])
def test_explicit_live_source_arguments_without_provider_calls(case, run, monkeypatch, source):
    case.data.update({"source": source, "risk-max-age-days": "0"})
    seen = []
    monkeypatch.setattr(watch, "main", lambda args: seen.append(args) or 2)
    run(case.temp, case.output, json.dumps(case.data).encode().ljust(32768), 2)
    args, = seen
    assert args[3:] == ["--source", source, "--risk-max-age-days", "0"]


@pytest.fixture
def reject(case, run, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Invalid selections must be rejected before starting a recheck")

    monkeypatch.setattr(watch, "main", forbidden)

    def check(raw=None, *, argv=None):
        run(case.temp, case.output, case.data if raw is None else raw, 2, argv=argv)

    return check


@pytest.mark.parametrize("key,value", [
    ("source", "OSV"), ("source", ""), ("scan-directory", "service"), ("unexpected", _PRIVATE),
    ("require-complete", True), ("fetch-kev", "True"), ("fetch-epss", "0"), ("allow-cargo", "yes"),
    ("allow-npm", ""), ("allow-pypi", 1), ("mitigations", None), ("fail-on-event", ["new_advisory"]),
    ("fail-on-event", " "), ("fail-on-event", "any,new_advisory"), ("fail-on-event", "new_advisory,"),
    ("fail-on-event", ",new_advisory"), ("fail-on-event", "new_advisory, new_advisory"),
    ("fail-on-event", "new_advisory\t"), ("fail-on-event", _PRIVATE), ("fail-on-event", "any,any"),
    ("risk-max-age-days", "-1"), ("risk-max-age-days", "00"), ("risk-max-age-days", "3651"),
    ("risk-max-age-days", "1.5"), ("risk-max-age-days", "7\n"), ("risk-max-age-days", "１"),
])
def test_only_literal_values_and_known_fields(case, reject, key, value):
    case.data[key] = value
    reject()


def test_exact_utf8_envelope_and_program_arguments(case, reject):
    valid = json.dumps(case.data).encode()
    for raw in (b"", b"[]", b"true", b"{}\xff", valid + valid, valid.ljust(32769),
                b'{"previous":"private",' + valid[1:], b'{"extra":NaN,' + valid[1:]):
        reject(raw)
    for args in ([], [str(case.temp)], [str(case.temp), str(case.output), _PRIVATE], [".", str(case.output)]):
        reject(argv=args)
    for key in case.data:
        reject({name: value for name, value in case.data.items() if name != key})


@pytest.mark.parametrize("field,conflict", [("advisories", "source"), ("kev", "fetch-kev"), ("epss", "fetch-epss")])
def test_mutually_exclusive_sources_are_rejected(case, reject, field, conflict):
    case.data[field] = str(write(case.temp / "data.json", {}))
    case.data[conflict] = "osv" if conflict == "source" else "true"
    reject()


@pytest.mark.parametrize("case_name", [
    "temp_is_previous", "temp_is_output", "previous_missing", "previous_file", "previous_outside",
    "previous_relative", "previous_parent", "previous_newline", "existing_output", "output_inside_previous",
    "output_relative", "output_outside", "output_escape", "output_alias", "input_missing", "input_directory",
    "input_inside_previous", "input_outside", "input_repeat", "input_ntfs", "input_symlink",
])
def test_inputs_are_disjoint_normalized_and_strictly_inside_runner_temp(case, reject, case_name):
    temp = case.temp
    if case_name == "temp_is_previous":
        case.data["previous"] = str(temp)
    elif case_name == "temp_is_output":
        case.output = temp
    elif case_name == "previous_missing":
        case.data["previous"] = str(temp / "missing")
    elif case_name == "previous_file":
        case.data["previous"] = str(write(temp / "previous.json", {}))
    elif case_name == "previous_outside":
        case.data["previous"] = str(temp.parent)
    elif case_name == "previous_relative":
        case.data["previous"] = "previous"
    elif case_name == "previous_parent":
        case.data["previous"] = str(case.previous / ".." / case.previous.name)
    elif case_name == "previous_newline":
        case.data["previous"] += "\n"
    elif case_name == "existing_output":
        case.output.mkdir()
    elif case_name == "output_inside_previous":
        case.output = case.previous / "new"
    elif case_name == "output_relative":
        case.output = Path("new")
    elif case_name == "output_outside":
        case.output = temp.parent / "other"
    elif case_name == "output_escape":
        case.output = temp / "../new"
    elif case_name == "output_alias":
        case.output = case.previous
    elif case_name == "input_missing":
        case.data["kev"] = str(temp / "missing.json")
    elif case_name == "input_directory":
        case.data["mitigations"] = str(case.previous)
    elif case_name == "input_inside_previous":
        case.data["advisories"] = str(write(case.previous / "db.json", []))
    elif case_name == "input_outside":
        case.data["advisories"] = str(write(temp.parent / "db.json", []))
    elif case_name == "input_repeat":
        case.data["kev"] = case.data["epss"] = str(write(temp / "same.json", []))
    elif case_name == "input_ntfs":
        case.data["advisories"] = str(temp / "db:private")
    elif case_name == "input_symlink":
        link = temp / "link"
        try:
            link.symlink_to(case.previous, target_is_directory=True)
        except OSError:
            pytest.skip("Directory symlinks unavailable")
        case.data["previous"] = str(link)
    reject()


def test_file_with_multiple_names_is_not_a_trusted_input(case, reject, monkeypatch):
    path = write(case.temp / "advisories.json", [])
    case.data["advisories"] = str(path)
    try:
        os.link(path, case.temp / "alias")
    except PermissionError:
        if os.name != "nt":
            raise
        original = Path.lstat

        def linked(candidate):
            info = original(candidate)
            return SimpleNamespace(st_mode=info.st_mode, st_nlink=2) if candidate == path else info

        monkeypatch.setattr(Path, "lstat", linked)
    reject()


@pytest.mark.parametrize("fault", [
    "watch_schema", "watch_format", "summary_format", "summary_schema", "status", "event_type", "unknown_event",
    "summary_exit", "watch_exit", "unconfirmed", "boolean", "missing", "private_error", "exception", "unknown_code",
])
def test_unconfirmed_output_never_exports_counts_or_private_text(case, run, monkeypatch, fault):
    def fake(args):
        print(_PRIVATE)
        print(_PRIVATE, file=sys.stderr)
        if fault == "private_error":
            raise SystemExit(_PRIVATE)
        if fault == "exception":
            raise ValueError(_PRIVATE)
        case.output.mkdir()
        shared = {"schema_version": 1, "exit_code": 0, "status": "observed"}
        state = dict(shared, format="depreach.watch", events=[{"kind": "new_advisory"}], unconfirmed=1)
        summary = dict(shared, format="depreach.ci", unconfirmed=[{}], errors=[], applied=[], inventory_reused=True)
        if fault == "watch_schema":
            state["schema_version"] = True
        elif fault == "watch_format":
            state["format"] = "depreach.ci"
        elif fault == "summary_format":
            summary["format"] = "depreach.watch"
        elif fault == "summary_schema":
            summary["schema_version"] = 2
        elif fault == "status":
            state["status"] = "scanned"
        elif fault == "event_type":
            state["events"] = _PRIVATE
        elif fault == "unknown_event":
            state["events"][0]["kind"] = _PRIVATE
        elif fault == "summary_exit":
            summary["exit_code"] = False
        elif fault == "watch_exit":
            state["exit_code"] = 1
        elif fault == "unconfirmed":
            state["unconfirmed"] = 2
        elif fault == "boolean":
            state["unconfirmed"] = True
        write(case.output / "watch.json", state)
        if fault != "missing":
            write(case.output / "summary.json", summary)
        return 99 if fault == "unknown_code" else 0

    monkeypatch.setattr(watch, "main", fake)
    run(case.temp, case.output, case.data, 4)
