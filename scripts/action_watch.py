"""Recheck one saved report in runner.temp. Emit only the job status and counts."""
from contextlib import redirect_stderr, redirect_stdout
import json
import os
from pathlib import Path
import re
import stat
import sys

from scripts import ci_html, watch
from scripts.ci_data import _unique
from scripts.discovery import check_path
from scripts.review_catalog import read_catalog


_FILES = ("advisories", "mitigations", "kev", "epss")
_NETWORK = ("allow-pypi", "allow-npm", "allow-cargo", "fetch-kev", "fetch-epss")
_FLAGS = ("require-complete", *_NETWORK)
_KEYS = {"previous", "source", "fail-on-event", "risk-max-age-days", *_FLAGS, *_FILES}
_STATUSES = {0: ("scanned", "observed"), 1: ("policy_failed",), 3: ("incomplete",)}
_DEVICE = re.compile(r"con|prn|aux|nul|com[0-9]|lpt[0-9]", re.I)
_LIMIT = 32 * 1024


def _require(condition):
    if not condition:
        raise ValueError


def _path(text, *, under=None, directory=False, fresh=False):
    _require(type(text) is str and 0 < len(text) <= 4096 and text.isprintable()
             and not text.startswith(("//", "\\\\")))
    path = Path(text)
    _require(path.is_absolute() and path.parent != path and str(path) == text.replace("/", os.sep)
             and all(part != ".." and not part.endswith((".", " ")) and ":" not in part
                     and "\\" not in part and not _DEVICE.fullmatch(part.split(".", 1)[0])
                     for part in path.parts[1:]))
    if under is not None:
        _require(path != under and path.is_relative_to(under))
    check_path(path, allow_missing=fresh)
    if fresh:
        _require(not path.exists())
    else:
        info = path.lstat()
        _require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    resolved = path.resolve(strict=not fresh)
    if under is not None:
        _require(resolved != under and resolved.is_relative_to(under))
    return resolved


def _arguments(argv):
    _require(len(argv) == 2)
    raw = sys.stdin.buffer.read(_LIMIT + 1)
    _require(len(raw) <= _LIMIT)
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    _require(type(data) is dict and data.keys() == _KEYS and all(type(v) is str for v in data.values()))
    _require(all(data[key] in ("true", "false") for key in _FLAGS))
    _require(data["source"] in ("vdb", "osv") and not (data["advisories"] and data["source"] == "osv"))
    _require(not any(data[key] and data["fetch-" + key] == "true" for key in ("kev", "epss")))

    temp = _path(argv[0], directory=True)
    output = _path(argv[1], under=temp, fresh=True)
    previous = _path(data["previous"], under=temp, directory=True)
    _require(not output.is_relative_to(previous) and not previous.is_relative_to(output))
    args = [str(previous), "--output", str(output)]
    occupied = [previous, output]
    for key in _FILES:
        if data[key]:
            path = _path(data[key], under=temp)
            _require(all(not path.is_relative_to(other) and not other.is_relative_to(path) for other in occupied))
            occupied.append(path)
            args.extend(["--" + key, str(path)])
    if not data["advisories"]:
        args.extend(["--source", data["source"]])
    elif all(data[key] == "false" for key in _NETWORK):
        args.append("--offline")
    args.extend("--" + key for key in _FLAGS if data[key] == "true")
    if age := data["risk-max-age-days"]:
        _require(re.fullmatch(r"0|[1-9][0-9]{0,3}", age) and int(age) <= 3650)
        args.extend(["--risk-max-age-days", age])
    if events := data["fail-on-event"]:
        kinds = [value.strip(" ") for value in events.split(",")]
        _require(len(kinds) == len(set(kinds))
                 and (kinds == ["any"] or all(value in ci_html.WATCH_LABELS for value in kinds)))
        for kind in kinds:
            args.extend(["--fail-on-event", kind])
    return args, output


def _report(output, name, status):
    data, _ = read_catalog(output / (name + ".json"), max_bytes=128 * 1024 * 1024)
    expected = "depreach.watch" if name == "watch" else "depreach.ci"
    _require(type(data) is dict and data["format"] == expected
             and type(data["schema_version"]) is int and data["schema_version"] == 1
             and type(data["exit_code"]) is int and data["exit_code"] == status
             and data["status"] in _STATUSES[status])
    return data


def _run(args, output):
    status = watch.main(args)
    _require(type(status) is int)
    if status in (2, 4):
        return status, 0, 0
    _require(status in _STATUSES)
    state = _report(output, "watch", status)
    summary = _report(output, "summary", status)
    _require(state["status"] == summary["status"] and summary["inventory_reused"] is True
             and summary["errors"] == [] and summary["applied"] == [])
    events, pending = state["events"], summary["unconfirmed"]
    _require(type(events) is list and all(type(event) is dict and event["kind"] in ci_html.WATCH_LABELS
                                         for event in events))
    _require(type(pending) is list and all(type(row) is dict for row in pending)
             and type(state["unconfirmed"]) is int and state["unconfirmed"] == len(pending))
    return status, len(events), len(pending)


def main(argv=None):
    status, events, unconfirmed = 2, 0, 0
    try:
        with open(os.devnull, "w", encoding="utf-8") as sink, redirect_stdout(sink), redirect_stderr(sink):
            args, output = _arguments(sys.argv[1:] if argv is None else argv)
            status = 4
            status, events, unconfirmed = _run(args, output)
    except SystemExit as exc:
        status = 2 if exc.code == 2 else 4
    except Exception:
        # Keep the stage's failure code and never reflect input or diagnostics.
        pass
    print(json.dumps({"status": status, "events": events, "unconfirmed": unconfirmed}, separators=(",", ":")))
    return status


if __name__ == "__main__":
    sys.exit(main())
