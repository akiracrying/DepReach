"""Capture byte ranges and token classes with a trusted Julia 1.13.5 parser."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


_MIB = 1 << 20
_FILE = re.compile(r"([A-Z][A-Za-z0-9_]{0,62})\.jl")
_DEVICE = re.compile(r"CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]", re.I | re.ASCII)
_IDS = r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*"
_PUBLIC = re.compile(
    rf"pkg:julia/([A-Z][A-Za-z0-9_]{{0,62}})@([0-9]+)\.([0-9]+)\.([0-9]+)(?:-({_IDS}))?(?:%2B({_IDS}))?"
    r"\?uuid=([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})")
_KINDS = {"module", "end", "import", "export", "Identifier", "(", ")", ".", "=", "Integer", ",",
          "function", "return", "::", "@"}

# Use a fixed script in a private directory. Module names, paths and source
# text never enter the command line or the script. No expansion or lowering.
_PARSER = r"""
const js = Base.JuliaSyntax
const kinds = Set(["module", "end", "import", "export", "Identifier", "(", ")", ".", "=", "Integer",
                   ",", "function", "return", "::", "@"])

function parse_unit(index, remaining)
    source = read(string(index, ".txt"), String)
    tokens = Tuple{String, Int, Int}[]
    for token in js.tokenize(source)
        kind = string(js.kind(token))
        kind in ("Whitespace", "NewlineWs") && continue
        if kind == "Comment"
            startswith(js.untokenize(token, source), "#=") && error("Block comment")
            continue
        end
        kind in kinds && length(tokens) < remaining || error("Unsupported token or limit")
        push!(tokens, (kind, Int(first(token.range)), Int(last(token.range))))
    end
    tree = Meta.parseall(source)
    pending = Any[tree]
    while !isempty(pending)
        node = pop!(pending)
        node isa Expr || continue
        node.head in (:error, :incomplete) && error("Invalid syntax")
        append!(pending, node.args)
    end
    forms = filter(node -> !(node isa LineNumberNode), tree.args)
    length(forms) == 1 && Meta.isexpr(only(forms), :module) || error("Expected one module")
    println(length(tokens))
    for (kind, start, stop) in tokens
        println(kind, " ", start, " ", stop)
    end
    return remaining - length(tokens)
end

VERSION == v"1.13.5" || error("Unexpected Julia version")
println(VERSION)
let remaining = 100000
    for index in 1:parse(Int, only(ARGS))
        remaining = parse_unit(index, remaining)
    end
end
"""


def _require(ok):
    if not ok:
        raise ValueError("Invalid Julia capture")


def _local(path):
    _require(".." not in path.parts and not str(path).startswith(("//", "\\\\")))
    path = path.absolute()
    for part in (*reversed(path.parents), path):
        state = part.lstat()
        _require(not stat.S_ISLNK(state.st_mode) and not (
            getattr(state, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT))
    return path


def _read(path):
    before = _local(path).lstat()
    _require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= _MIB)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
        _require(os.path.samestat(before, os.fstat(stream.fileno())))
        raw = stream.read(before.st_size + 1)
    _require(len(raw) == before.st_size and os.path.samestat(before, path.lstat()))
    return raw


def _unique(items):
    result = dict(items)
    _require(len(result) == len(items))
    return result


def _package(purl, module):
    match = type(purl) is str and len(purl) <= 400 and _PUBLIC.fullmatch(purl)
    _require(match and match[1] == module)
    _, major, minor, patch, pre, build, uuid = match.groups()
    version = purl.partition("@")[2].partition("?")[0].replace("%2B", "+")
    _require(len(version) <= 256 and uuid != "00000000-0000-0000-0000-000000000000")
    for value in (major, minor, patch):
        _require(str(int(value)) == value and int(value) < 1 << 32)
    for identifiers in (pre, build):
        for value in (identifiers or "").split("."):
            if value.isdigit():
                _require(str(int(value)) == value and int(value) < 1 << 64)
    return uuid


def _units(raw):
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    _require(type(doc) is dict and doc.keys() == {"schema", "units"}
             and type(doc["schema"]) is int and doc["schema"] == 1)
    units = doc["units"]
    _require(type(units) is list and 2 <= len(units) <= 128)
    names, owners = set(), set()
    for unit in units:
        _require(type(unit) is dict and unit.keys() == {"file", "purl"})
        name, purl = unit["file"], unit["purl"]
        match = type(name) is str and _FILE.fullmatch(name)
        _require(match and match[1] not in ("Base", "Main", "Core") and not _DEVICE.fullmatch(match[1])
                 and name.lower() not in names)
        names.add(name.lower())
        owner = None if purl is None else _package(purl, match[1])
        _require(owner not in owners)
        owners.add(owner)
    _require(None in owners)
    return units


def _parse(binary, home, units):
    _require(os.pathsep not in str(home))
    env = dict.fromkeys(("HOME", "USERPROFILE", "TMPDIR", "TMP", "TEMP", "JULIA_PROJECT"), str(home))
    env.update(JULIA_LOAD_PATH="@stdlib", JULIA_DEPOT_PATH=str(home / "depot"), JULIA_NUM_THREADS="1",
               JULIA_PKG_OFFLINE="true", JULIA_PKG_SERVER="", JULIA_PKG_PRECOMPILE_AUTO="0")
    if os.name == "nt":
        env.update(SYSTEMROOT=os.environ["SYSTEMROOT"], PATH=str(binary.parent))
    else:
        env.update(LC_ALL="C.UTF-8", PATH="/usr/bin:/bin")
    (home / "parse.jl").write_bytes(_PARSER.encode("ascii"))
    command = [binary, "--startup-file=no", "--history-file=no", "--compiled-modules=no",
               "parse.jl", str(len(units))]
    result = subprocess.run(command, cwd=home, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, check=True, timeout=60)
    _require(len(result.stdout) <= 4 * _MIB)
    lines = iter(result.stdout.decode("ascii").splitlines())
    version = next(lines)
    _require(version == "1.13.5")
    remaining = 100_000
    for index, unit in enumerate(units, 1):
        size = next(lines)
        _require(size.isdecimal() and len(size) <= 6)
        count = int(size)
        _require(str(count) == size and 3 <= count <= remaining)
        remaining -= count
        source = _read(home / f"{index}.txt")
        _require(hashlib.sha256(source).hexdigest() == unit["sha256"])
        tokens = unit["tokens"] = []
        for _ in range(count):
            kind, start, stop = next(lines).split()
            _require(start.isdecimal() and stop.isdecimal() and max(len(start), len(stop)) <= 7)
            first, last = int(start), int(stop)
            _require(kind in _KINDS and str(first) == start and str(last) == stop
                     and 1 <= first <= last <= len(source) and (not tokens or tokens[-1][2] < first))
            if kind not in ("Identifier", "Integer"):
                _require(source[first - 1:last] == kind.encode("ascii"))
            tokens.append([kind, first, last])
        _, first, last = tokens[1]
        _require(tokens[0][0] == "module" and tokens[1][0] == "Identifier" and tokens[-1][0] == "end"
                 and source[first - 1:last] == unit["file"][:-3].encode("ascii"))
    _require(next(lines, None) is None)
    return version


def capture(binary, sources, selection, output):
    _require(binary.is_absolute() and binary.name == ("julia.exe" if os.name == "nt" else "julia"))
    binary, sources, selection = _local(binary), _local(sources), _local(selection)
    parent = _local(output.parent)
    _require(sources.is_dir() and not parent.is_relative_to(sources) and not selection.is_relative_to(sources)
             and not binary.is_relative_to(sources) and binary.is_file() and not os.path.lexists(output))
    approved = _read(selection)
    units = _units(approved)
    with tempfile.TemporaryDirectory(dir=parent) as scratch:
        home = Path(scratch)
        remaining = 8 * _MIB
        for index, unit in enumerate(units, 1):
            raw = _read(sources / unit["file"])
            remaining -= len(raw)
            _require(remaining >= 0 and not raw.startswith(b"\xef\xbb\xbf") and b"\0" not in raw
                     and b"\r" not in raw.replace(b"\r\n", b""))
            raw.decode("utf-8")
            unit["sha256"] = hashlib.sha256(raw).hexdigest()
            (home / f"{index}.txt").write_bytes(raw)
        version = _parse(binary, home, units)
        doc = {"format": "depreach.julia.calls", "schema_version": 1, "julia_version": version, "units": units}
        data = (json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii")
        _require(len(data) <= 16 * _MIB and _read(selection) == approved)
        for unit in units:
            _require(hashlib.sha256(_read(sources / unit["file"])).hexdigest() == unit["sha256"])
        staged = home / "calls.json"
        staged.write_bytes(data)
        # Publish exactly once. Preserve any output created while Julia ran.
        if os.name == "nt":
            os.rename(staged, output)
        else:
            os.link(staged, output)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("julia", "sources", "selection", "output"):
        parser.add_argument("--" + name, type=Path, action="append", required=True)
    args = parser.parse_args(argv)
    if any(len(values) != 1 for values in vars(args).values()):
        parser.error("Supply each Julia capture option exactly once")
    try:
        capture(args.julia[0], args.sources[0], args.selection[0], args.output[0])
    except (OSError, ValueError, RecursionError, StopIteration, subprocess.SubprocessError):
        print("Julia capture failed. Check the trusted Julia 1.13.5 parser, selected sources and output.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
