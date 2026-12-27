"""Exercise the standalone Julia capture boundary with an offline parser double."""
from hashlib import sha256
import os
from pathlib import Path
import subprocess

import pytest

from tests.test_ci import read, write
from tests.test_ci_julia_build import _DEP
from tools.julia_capture import capture


# Comments and CRLF bytes are omitted from the stream but still affect byte ranges.
_DEMO = "module Demo\r\n# \u03b1\r\nend\r\n".encode()
_CODEC = b"module Codec_jll\nend\n"
_REPLY = (b"1.13.5\n3\nmodule 1 6\nIdentifier 8 11\nend 20 22\n"
          b"3\nmodule 1 6\nIdentifier 8 16\nend 18 20\n")


@pytest.fixture
def paths(tmp_path, monkeypatch):
    binary = tmp_path / ("julia.exe" if os.name == "nt" else "julia")
    binary.write_bytes(b"fixture")
    sources = tmp_path / "units"
    sources.mkdir()
    (sources / "Demo.jl").write_bytes(_DEMO)
    (sources / "Codec_jll.jl").write_bytes(_CODEC)
    selection = write(tmp_path / "selection.json", {"schema": 1, "units": [
        {"file": "Demo.jl", "purl": None}, {"file": "Codec_jll.jl", "purl": _DEP},
    ]})

    def forbidden(*args, **kwargs):
        pytest.fail("The parser must not start on invalid input")

    monkeypatch.setattr(subprocess, "run", forbidden)
    return binary, sources, selection, tmp_path / "calls.json"


def _main(binary, sources, selection, output, *extra):
    return capture.main(["--julia", str(binary), "--sources", str(sources),
                         "--selection", str(selection), "--output", str(output), *extra])


def test_native_parser_only_receives_staged_bytes_and_fixed_arguments(paths, monkeypatch, capsys):
    binary, sources, selection, output = paths
    homes = []
    for key in ("JULIA_DEPOT_PATH", "JULIA_LOAD_PATH", "JULIA_PROJECT", "JULIA_BINDIR", "JULIA_PKG_SERVER",
                "JULIA_CPU_TARGET", "LD_PRELOAD", "GITHUB_TOKEN"):
        monkeypatch.setenv(key, "privateMarker")

    def simulate(command, *, cwd, env, stdin, stdout, stderr, check, timeout):
        assert command == [binary, "--startup-file=no", "--history-file=no", "--compiled-modules=no", "parse.jl", "2"]
        homes.append(cwd)
        assert cwd.parent == output.parent and cwd != sources
        assert {file.name for file in cwd.iterdir()} == {"parse.jl", "1.txt", "2.txt"}
        assert (cwd / "parse.jl").read_bytes() == capture._PARSER.encode("ascii")
        assert (cwd / "1.txt").read_bytes() == _DEMO
        assert (cwd / "2.txt").read_bytes() == _CODEC
        assert env["JULIA_LOAD_PATH"] == "@stdlib" and env["JULIA_DEPOT_PATH"] == str(cwd / "depot")
        assert env["JULIA_PKG_OFFLINE"] == "true" and env["JULIA_PKG_SERVER"] == ""
        assert env["HOME"] == env["TMPDIR"] == env["JULIA_PROJECT"] == str(cwd)
        assert "privateMarker" not in repr(env)
        assert stdin == stderr == subprocess.DEVNULL and stdout == subprocess.PIPE and check and timeout <= 60
        return subprocess.CompletedProcess(command, 0, stdout=_REPLY)

    monkeypatch.setattr(subprocess, "run", simulate)
    assert _main(*paths) == 0 and capsys.readouterr() == ("", "")
    assert read(output) == {
        "format": "depreach.julia.calls", "schema_version": 1, "julia_version": "1.13.5",
        "units": [
            {"file": "Demo.jl", "purl": None, "sha256": sha256(_DEMO).hexdigest(),
             "tokens": [["module", 1, 6], ["Identifier", 8, 11], ["end", 20, 22]]},
            {"file": "Codec_jll.jl", "purl": _DEP, "sha256": sha256(_CODEC).hexdigest(),
             "tokens": [["module", 1, 6], ["Identifier", 8, 16], ["end", 18, 20]]},
        ],
    }
    assert len(homes) == 1 and not homes[0].exists()


@pytest.mark.parametrize("damage", ["extra", "float", "bool", "missing", "no_packages", "many", "unknown",
                                    "two_apps", "no_app", "case", "uuid_collision", "non_string", "duplicate_key"])
def test_require_exact_selection_and_unique_owners(paths, damage):
    selection = paths[2]
    doc = read(selection)
    app, pkg = doc["units"]
    if damage == "extra":
        doc["extra"] = True
    elif damage == "float":
        doc["schema"] = 1.0
    elif damage == "bool":
        doc["schema"] = True
    elif damage == "missing":
        del pkg["purl"]
    elif damage == "no_packages":
        doc["units"] = [app]
    elif damage == "many":
        doc["units"] = [app] * 129
    elif damage == "unknown":
        pkg["path"] = "elsewhere"
    elif damage == "two_apps":
        pkg["purl"] = None
    elif damage == "no_app":
        app["purl"] = _DEP.replace("Codec_jll", "Demo").replace("bbbbbbbb-", "aaaaaaaa-")
    elif damage == "case":
        app["file"] = "CODEC_JLL.jl"
    elif damage == "uuid_collision":
        doc["units"].append({"file": "Other.jl", "purl": _DEP.replace("Codec_jll", "Other")})
    elif damage == "non_string":
        pkg["purl"] = 1
    write(selection, doc)
    if damage == "duplicate_key":
        selection.write_bytes(b'{"schema":1,' + selection.read_bytes()[1:])
    assert _main(*paths) == 1 and not paths[-1].exists()


@pytest.mark.parametrize("name", ["../Demo.jl", "demo.jl", "Demo.jl.", "A" * 64 + ".jl", "Demo.JL",
                                  "Main.jl", "Base.jl", "Core.jl", "NuL.jl", "COM9.jl", "Demo:other.jl", None])
def test_bad_names_rejected_without_path_resolution(paths, name):
    doc = read(paths[2])
    doc["units"][0]["file"] = name
    with pytest.raises(ValueError):
        capture._units(write(paths[2], doc).read_bytes())


@pytest.mark.parametrize("purl", [
    _DEP.split("?")[0], _DEP.split("?")[0] + "?uuid=00000000-0000-0000-0000-000000000000",
    _DEP.replace("bbbbbbbb-", "BBBBBBBB-"), _DEP + "&repo=private", _DEP + "#subpath", _DEP + " ",
    _DEP.replace("Codec_jll", "Codec"), _DEP.replace("julia", "npm"), _DEP.replace("%2B", "+"),
    _DEP.replace("%2B", "%2b"), _DEP.replace("%2B1", "%2B01"), _DEP.replace("1.2.3", "01.2.3"),
    _DEP.replace("1.2.3", "1.2"), _DEP.replace("1.2.3", "1.2.4294967296"),
    _DEP.replace("1.2.3", "1.2.3-18446744073709551616"), _DEP.replace("1.2.3", "1.2.3-" + "x" * 256),
])
def test_only_canonical_general_purls(paths, purl):
    doc = read(paths[2])
    doc["units"][1]["purl"] = purl
    write(paths[2], doc)
    assert _main(*paths) == 1 and not paths[-1].exists()


@pytest.mark.parametrize("raw", [b"", b"\xff", b"\xef\xbb\xbf" + _DEMO, b"private\x00data", b"private\r",
                                 b"x" * ((1 << 20) + 1)], ids=["empty", "encoding", "bom", "nul", "cr", "size"])
def test_invalid_source_rejected_privately(paths, raw, capsys):
    (paths[1] / "Demo.jl").write_bytes(raw)
    assert _main(*paths) == 1 and not paths[-1].exists()
    channels = capsys.readouterr()
    assert not channels.out and "private" not in channels.err and str(paths[1]) not in channels.err


def test_combined_source_byte_limit_before_parse(paths):
    doc = read(paths[2])
    for i in range(8):
        name = f"More{i}"
        purl = _DEP.replace("Codec_jll", name).replace("bbbbbbbb-", f"0000000{i}-")
        doc["units"].append({"file": name + ".jl", "purl": purl})
        (paths[1] / (name + ".jl")).write_bytes(b"x" * (1 << 20))
    write(paths[2], doc)
    assert _main(*paths) == 1 and not paths[-1].exists()


def test_executable_and_selection_must_be_external(paths):
    binary, sources, selection, output = paths
    inside = sources / selection.name
    inside.write_bytes(selection.read_bytes())
    scratch = sources / binary.name
    scratch.write_bytes(b"fixture")
    assert _main(binary, sources, inside, output) == 1
    assert _main(scratch, sources, selection, output) == 1
    assert _main(binary, sources, selection, sources / "calls.json") == 1
    assert _main(Path(binary.name), sources, selection, output) == 1
    assert _main(binary.with_name("other"), sources, selection, output) == 1
    output.write_bytes(b"original")
    assert _main(*paths) == 1 and output.read_bytes() == b"original"


def test_repeated_option_is_rejected(paths):
    with pytest.raises(SystemExit) as exc:
        _main(*paths, "--selection", str(paths[2]))
    assert exc.value.code == 2 and not paths[-1].exists()


def test_scratch_path_cannot_add_a_depot(paths):
    parent = paths[-1].parent / ("one" + os.pathsep + "two")
    parent.mkdir()
    output = parent / "calls.json"
    assert _main(*paths[:3], output) == 1 and not output.exists()


@pytest.mark.parametrize("kind", ["file", "directory", "hard", "binary"])
def test_linked_inputs_are_not_read(paths, kind):
    binary, sources, selection, output = paths
    link = output.parent / "redirect"
    try:
        if kind == "hard":
            os.link(sources / "Demo.jl", link)
        elif kind == "file":
            link.symlink_to(selection)
            selection = link
        elif kind == "binary":
            link.symlink_to(binary.parent, target_is_directory=True)
            binary = link / binary.name
        else:
            link.symlink_to(sources, target_is_directory=True)
            sources = link
    except OSError:
        pytest.skip("Link creation unavailable")
    assert _main(binary, sources, selection, output) == 1 and not output.exists()


@pytest.mark.parametrize("reply", [
    b"", b"1.13.4\n", _REPLY + b"extra\n", _REPLY[:-3], _REPLY.replace(b"1.13.5\n3", b"1.13.5\n100001"),
    _REPLY.replace(b"\n3\n", b"\n+3\n"), _REPLY.replace(b"module 1 6", b"module 01 6"),
    _REPLY.replace(b"end 20 22", b"end 2_0 22"), _REPLY.replace(b"module 1 6", b"module 1 7"),
    _REPLY.replace(b"module 1 6", b"module 0 6"), _REPLY.replace(b"end 20 22", b"end 20 24"),
    _REPLY.replace(b"Identifier 8 11", b"Identifier 6 11"), _REPLY.replace(b"end 20 22", b"end 22 20"),
    _REPLY.replace(b"module 1 6", b"unknown 1 6"), _REPLY.replace(b"Identifier 8 11", b"Identifier 8 10"),
    _REPLY.replace(b"Identifier", b"String"), _REPLY.replace(b"end 18 20", b"Integer 18 20"),
])
def test_reject_invalid_or_incomplete_capture(paths, monkeypatch, reply):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout=reply))
    assert _main(*paths) == 1 and not paths[-1].exists()


@pytest.mark.parametrize("event", ["source", "staged", "selection", "timeout", "error", "output"])
def test_changes_or_parser_failure_do_not_publish(paths, monkeypatch, capsys, event):
    _, sources, selection, output = paths
    previous = set(output.parent.iterdir())

    def simulate(command, *, cwd, **kwargs):
        if event == "source":
            (sources / "Demo.jl").write_bytes(b"changed")
        elif event == "staged":
            (cwd / "1.txt").write_bytes(b"changed")
        elif event == "selection":
            selection.write_bytes(selection.read_bytes() + b"\n")
        elif event == "timeout":
            raise subprocess.TimeoutExpired("private", 60)
        elif event == "error":
            raise subprocess.CalledProcessError(1, "private")
        else:
            output.write_bytes(b"earlier")
        return subprocess.CompletedProcess(command, 0, stdout=_REPLY)

    monkeypatch.setattr(subprocess, "run", simulate)
    assert _main(*paths) == 1 and "private" not in capsys.readouterr().err
    if event == "output":
        assert output.read_bytes() == b"earlier"
        previous.add(output)
    assert set(output.parent.iterdir()) == previous
