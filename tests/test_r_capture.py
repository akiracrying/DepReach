"""Check the standalone R parser boundary using authored bytes and a simulated parser."""
from hashlib import sha256
import os
from pathlib import Path
import subprocess

import pytest

from tests.test_ci import read, write
from tools.r_capture import capture


_REPLY = b"4.5.2\n1\n1 1 1 4 SYMBOL\n1\n1 1 1 6 SYMBOL\n"
_BIOC = "pkg:generic/bioconductor/Codec@1.2-3?bioconductor_release=3.21&channel=software"


@pytest.fixture
def paths(tmp_path, monkeypatch):
    binary = tmp_path / ("Rscript.exe" if os.name == "nt" else "Rscript")
    binary.write_bytes(b"fixture")
    sources = tmp_path / "selected"
    sources.mkdir()
    (sources / "main.R").write_bytes(b"main\r\n")
    (sources / "codec.R").write_bytes(b"encode\n")
    manifest = write(tmp_path / "approved.json", {"schema": 1, "units": [
        {"file": "main.R", "purl": None, "exports": []},
        {"file": "codec.R", "purl": "pkg:cran/Codec@1.2-3", "exports": ["encode"]},
    ]})

    def forbidden(*args, **kwargs):
        pytest.fail("The parser must not start with invalid inputs")

    monkeypatch.setattr(subprocess, "run", forbidden)
    return binary, sources, manifest, tmp_path / "calls.json"


def _main(binary, sources, manifest, output):
    return capture.main(["--rscript", str(binary), "--sources", str(sources),
                         "--manifest", str(manifest), "--output", str(output)])


def test_parser_receives_only_captured_data(paths, monkeypatch):
    binary, sources, manifest, output = paths
    dirs = []
    monkeypatch.setenv("R_PROFILE_USER", "PRIVATE")
    monkeypatch.setenv("R_DEFAULT_PACKAGES", "PRIVATE")

    def simulate(command, *, cwd, env, stdin, stdout, stderr, check, timeout):
        assert command == [binary, "--vanilla", "--default-packages=NULL", "parse.R", "2"]
        dirs.append(cwd)
        assert cwd.parent == output.parent and cwd != sources
        assert (cwd / "parse.R").read_bytes() == capture._PARSER.encode("ascii")
        assert (cwd / "1.txt").read_bytes() == b"main\r\n"
        assert (cwd / "2.txt").read_bytes() == b"encode\n"
        assert stdin == stderr == subprocess.DEVNULL and stdout == subprocess.PIPE and check and timeout <= 60
        assert env["HOME"] == env["TMPDIR"] == env["R_LIBS_USER"] == env["R_LIBS_SITE"] == str(cwd)
        assert "PRIVATE" not in repr(env)
        return subprocess.CompletedProcess(command, 0, stdout=_REPLY)

    monkeypatch.setattr(subprocess, "run", simulate)
    assert _main(*paths) == 0
    assert read(output) == {
        "format": "depreach.r.calls", "r_version": "4.5.2", "schema_version": 1,
        "units": [dict(unit, sha256=sha256((sources / unit["file"]).read_bytes()).hexdigest(),
                       tokens=[[1, 1, 1, last, "SYMBOL"]])
                  for unit, last in zip(read(manifest)["units"], [4, 6], strict=True)],
    }
    assert len(dirs) == 1 and not dirs[0].exists()


@pytest.mark.parametrize("channel", ["software", "annotation", "experiment", "workflows", "books"])
def test_standalone_parser_preserves_bioconductor_identity(paths, monkeypatch, channel):
    _, _, manifest, output = paths
    doc = read(manifest)
    owner = doc["units"][1]["purl"] = _BIOC.replace("software", channel)
    write(manifest, doc)

    def simulate(command, **options):
        assert owner not in repr(command) + repr(options["env"])
        return subprocess.CompletedProcess(command, 0, stdout=_REPLY)

    monkeypatch.setattr(subprocess, "run", simulate)
    assert _main(*paths) == 0
    assert read(output)["units"][1]["purl"] == owner


@pytest.mark.parametrize("owner", [
    _BIOC.partition("?")[0], _BIOC.partition("&")[0], _BIOC + "&channel=software", _BIOC + "#path",
    _BIOC + "&repository_url=https://private.invalid", _BIOC.replace("software", "Software"),
    _BIOC.replace("software", "bioc"), _BIOC.replace("software", "software/annotation"),
    _BIOC.replace("3.21", "03.21"), _BIOC.replace("3.21", "3.021"), _BIOC.replace("3.21", "0.21"),
    _BIOC.replace("3.21", "3.1000"), _BIOC.replace("3.21", "3.21.1"), _BIOC.replace("3.21", "3.%321"),
    _BIOC.replace("Codec", "utils"), _BIOC.replace("Codec", "R"), _BIOC.replace("Codec", "Codec."),
    _BIOC.replace("1.2-3", "1.2147483648"), _BIOC.replace("1.2-3", "1.2+3"), _BIOC.replace("1.2-3", "1"),
    _BIOC.replace("generic/", ""), _BIOC.replace("generic/bioconductor", "cran"),
    _BIOC.replace("bioconductor/", "Bioconductor/"), _BIOC.replace("Codec", "%43odec"),
    _BIOC.replace("bioconductor_release=3.21&channel=software", "channel=software&bioconductor_release=3.21"),
])
def test_bioconductor_requires_canonical_owner_before_parser(paths, owner):
    doc = read(paths[2])
    doc["units"][1]["purl"] = owner
    write(paths[2], doc)
    assert _main(*paths) == 1 and not paths[-1].exists()


@pytest.mark.parametrize("second", [
    "pkg:cran/Codec@1.2-3", "pkg:cran/codec@1.2-3", _BIOC.replace("1.2-3", "1.2.3"),
    _BIOC.replace("software", "books"), _BIOC.replace("Codec", "Other").replace("3.21", "3.22"),
])
def test_reject_conflicting_namespace_or_release_before_parser(paths, second):
    doc = read(paths[2])
    doc["units"][1]["purl"] = _BIOC
    doc["units"].append({"file": "extra.R", "purl": second, "exports": []})
    (paths[1] / "extra.R").write_bytes(b"extra")
    write(paths[2], doc)
    assert _main(*paths) == 1 and not paths[-1].exists()


@pytest.mark.parametrize("damage", [
    "case", "extra", "empty", "top_level", "version", "many", "long", "traversal", "reserved",
    "purl", "bad_version", "types", "order", "duplicates", "symbol", "entry", "all_apps", "all_packages",
    "version_conflict", "package_case", "keyword", "bundled",
])
def test_reject_ambiguous_manifest_before_starting_r(paths, damage):
    manifest = paths[2]
    doc = read(manifest)
    app, pkg = doc["units"]
    if damage == "case":
        pkg["file"] = "MAIN.R"
    elif damage == "extra":
        pkg["ignored"] = True
    elif damage == "empty":
        doc["units"] = []
    elif damage == "top_level":
        doc["extra"] = True
    elif damage == "version":
        doc["schema"] = True
    elif damage == "many":
        doc["units"] = [app] * 129
    elif damage == "long":
        app["file"] = "a" * 64 + ".R"
    elif damage == "traversal":
        app["file"] = "../main.R"
    elif damage == "reserved":
        app["file"] = "coM1.R"
    elif damage == "purl":
        pkg["purl"] = "pkg:cran/Codec@1.2-3?repository=custom"
    elif damage == "bad_version":
        pkg["purl"] = "pkg:cran/Codec@1.2147483648"
    elif damage == "bundled":
        pkg["purl"] = "pkg:cran/utils@4.5.2"
    elif damage == "keyword":
        pkg["exports"] = ["function"]
    elif damage in {"version_conflict", "package_case"}:
        purl = "pkg:cran/Codec@1.2.3" if damage == "version_conflict" else "pkg:cran/codec@1.2-3"
        doc["units"].append({"file": "extra.R", "purl": purl, "exports": []})
        (paths[1] / "extra.R").write_bytes(b"extra")
    elif damage == "types":
        pkg["exports"] = [False]
    elif damage == "order":
        pkg["exports"] = ["encode", "decode"]
    elif damage == "duplicates":
        pkg["exports"] = ["encode", "encode"]
    elif damage == "symbol":
        pkg["exports"] = ["other::encode"]
    elif damage == "entry":
        app["exports"] = ["run"]
    elif damage == "all_apps":
        pkg.update(purl=None, exports=[])
    else:
        app["purl"] = pkg["purl"]
    write(manifest, doc)
    assert _main(*paths) == 1 and not paths[-1].exists()


@pytest.mark.parametrize("raw", [
    b"", b"\xff", b"\xef\xbb\xbfmain", b"secret\x00data", b"main\r", b"encode\n", b"a" * ((1 << 20) + 1),
], ids=["empty", "encoding", "bom", "nul", "carriage", "copy", "size"])
def test_invalid_source_bytes_are_private(paths, raw, capsys):
    (paths[1] / "main.R").write_bytes(raw)
    assert _main(*paths) == 1 and not paths[-1].exists()
    channels = capsys.readouterr()
    assert not channels.out and "secret" not in channels.err and str(paths[1]) not in channels.err


def test_total_byte_limit_precedes_parser(paths):
    _, src, manifest, _ = paths
    doc = read(manifest)
    for i in range(8):
        name = f"More{i}.R"
        (src / name).write_bytes(bytes([65 + i]) * (1 << 20))
        doc["units"].append({"file": name, "purl": None, "exports": []})
    write(manifest, doc)
    assert _main(*paths) == 1 and not paths[-1].exists()


def test_duplicate_keys_even_in_approved_metadata_are_invalid(paths):
    manifest = paths[2]
    manifest.write_bytes(b'{"schema":1,' + manifest.read_bytes()[1:])
    assert _main(*paths) == 1 and not paths[-1].exists()


def test_require_external_inputs_and_fresh_output(paths):
    binary, src, manifest, output = paths
    internal = src / "selected.json"
    internal.write_bytes(manifest.read_bytes())
    parser = src / binary.name
    parser.write_bytes(b"fixture")
    assert _main(Path("Rscript"), src, manifest, output) == 1
    assert _main(binary, src, internal, output) == 1
    assert _main(parser, src, manifest, output) == 1
    assert _main(binary, src, manifest, src / "calls.json") == 1
    output.write_bytes(b"earlier")
    assert _main(*paths) == 1 and output.read_bytes() == b"earlier"


def test_ambiguous_cli_is_refused(paths):
    binary, src, manifest, output = paths
    with pytest.raises(SystemExit) as exc:
        capture.main(["--rscript", str(binary), "--sources", str(src), "--manifest", str(manifest),
                      "--output", str(output), "--manifest", str(manifest)])
    assert exc.value.code == 2 and not output.exists()


@pytest.mark.parametrize("kind", ["file", "directory", "hard"])
def test_linked_inputs_are_not_read(paths, kind):
    binary, src, manifest, output = paths
    link = output.parent / "redirect"
    try:
        if kind == "hard":
            os.link(src / "main.R", link)
        elif kind == "file":
            link.symlink_to(manifest)
            manifest = link
        else:
            link.symlink_to(src, target_is_directory=True)
            src = link
    except OSError:
        pytest.skip("Link creation unavailable")
    assert _main(binary, src, manifest, output) == 1 and not output.exists()


@pytest.mark.parametrize("reply", [
    b"", b"4.4.2\n", b"4.5.2\n100001\n", _REPLY + b"extra\n",
    _REPLY.replace(b"1 1 1 4", b"1 4 1 3"), _REPLY.replace(b"SYMBOL", b""),
    _REPLY.replace(b"1\n1 1 1 4", b"2\n1 1 1 1 SYMBOL\n1 1 1 4"),
])
def test_reject_wrong_version_excess_or_incomplete_parse(paths, monkeypatch, reply):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout=reply))
    assert _main(*paths) == 1 and not paths[-1].exists()


@pytest.mark.parametrize("event", ["source", "approval", "timeout", "error", "output"])
def test_parse_failure_or_late_change_prevents_publication(paths, event, monkeypatch, capsys):
    _, src, manifest, output = paths
    previous = set(output.parent.iterdir())

    def simulate(*args, **kwargs):
        if event == "source":
            (src / "main.R").write_bytes(b"changed")
        elif event == "approval":
            manifest.write_bytes(manifest.read_bytes() + b"\n")
        elif event == "timeout":
            raise subprocess.TimeoutExpired("private", 60)
        elif event == "error":
            raise subprocess.CalledProcessError(1, "private")
        else:
            output.write_bytes(b"earlier")
        return subprocess.CompletedProcess(args, 0, stdout=_REPLY)

    monkeypatch.setattr(subprocess, "run", simulate)
    assert _main(*paths) == 1
    assert "private" not in capsys.readouterr().err
    if event == "output":
        assert output.read_bytes() == b"earlier"
        previous.add(output)
    assert set(output.parent.iterdir()) == previous
