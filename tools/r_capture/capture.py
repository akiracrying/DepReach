"""Export locations and token classes from an isolated, trusted R 4.5 parser."""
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
_FILE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,62}\.R")
_DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])\.R", re.I | re.ASCII)
_PACKAGE = r"([A-Za-z][A-Za-z0-9.]{0,99})@([0-9]+(?:[.-][0-9]+)+)"
_CRAN = re.compile(r"pkg:cran/" + _PACKAGE)
_BIOC = re.compile(r"pkg:generic/bioconductor/" + _PACKAGE
                   + r"\?bioconductor_release=([1-9][0-9]{0,2}\.(?:0|[1-9][0-9]{0,2}))"
                     r"&channel=(?:software|annotation|experiment|workflows|books)")
_BUNDLED = {"R", "base", "compiler", "datasets", "graphics", "grDevices", "grid", "methods", "parallel",
            "splines", "stats", "stats4", "tcltk", "tools", "utils"}
_RESERVED = {"if", "else", "for", "in", "while", "repeat", "break", "next", "function",
             "NULL", "TRUE", "FALSE", "Inf", "NaN", "NA", "NA_integer_", "NA_real_", "NA_complex_", "NA_character_"}

# Source bytes enter only as data. The interpreter sees fixed file names
# in a fresh directory, without the checkout, its profiles or libraries.
_PARSER = r"""
.libPaths(.Library, include.site = FALSE)
version <- as.character(getRversion())
stopifnot(grepl("^4[.]5[.][0-9]+$", version), l10n_info()[["UTF-8"]])
cat(version, "\n", sep = "")
remaining <- 100000L
for (i in seq_len(as.integer(commandArgs(trailingOnly = TRUE)))) {
    lines <- readLines(paste0(i, ".txt"), warn = FALSE, encoding = "UTF-8")
    tree <- parse(text = lines, keep.source = TRUE)
    data <- utils::getParseData(tree, includeText = FALSE)
    data <- data[data$terminal, ]
    n <- nrow(data)
    stopifnot(n > 0L, n <= remaining)
    remaining <- remaining - n
    data <- data[order(data$line1, data$col1), ]
    cat(n, "\n", sep = "")
    cat(paste(data$line1, data$col1, data$line2, data$col2, data$token), sep = "\n")
}
"""


def _require(ok):
    if not ok:
        raise ValueError("Invalid R capture")


def _local(path):
    _require(".." not in path.parts and not str(path).startswith(("//", "\\\\")))
    path = path.absolute()
    for parent in (*reversed(path.parents), path):
        state = parent.lstat()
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


def _units(raw):
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    _require(type(doc) is dict and doc.keys() == {"schema", "units"}
             and type(doc["schema"]) is int and doc["schema"] == 1)
    units = doc["units"]
    _require(type(units) is list and 2 <= len(units) <= 128)
    names, symbols, packages = set(), set(), {}
    releases = set()
    for unit in units:
        _require(type(unit) is dict and unit.keys() == {"file", "purl", "exports"})
        name, purl, exports = unit["file"], unit["purl"], unit["exports"]
        _require(type(name) is str and _FILE.fullmatch(name) and not _DEVICE.fullmatch(name)
                 and name.lower() not in names)
        names.add(name.lower())
        _require(type(exports) is list)
        if purl is None:
            _require(not exports)
        else:
            _require(type(purl) is str and len(purl) <= 512)
            match = _CRAN.fullmatch(purl) or _BIOC.fullmatch(purl)
            _require(match and match[1] not in _BUNDLED and not match[1].endswith(".") and len(match[2]) <= 256
                     and max(map(int, re.split("[.-]", match[2]))) < 2**31)
            if match.re is _BIOC:
                releases.add(match[3])
                _require(len(releases) == 1)
            # A namespace resolves to one owner even if the package spans several files.
            _require(packages.setdefault(match[1].lower(), purl) == purl)
            for symbol in exports:
                _require(type(symbol) is str and len(symbol) <= 128 and symbol not in _RESERVED
                         and re.fullmatch(r"\.?[A-Za-z][A-Za-z0-9._]*", symbol)
                         and (purl, symbol) not in symbols)
                symbols.add((purl, symbol))
            _require(exports == sorted(exports))
    _require(any(unit["purl"] is None for unit in units) and 0 < len(symbols) <= 20_000)
    return units


def _parse(binary, home, units):
    env = dict.fromkeys(("HOME", "TMPDIR", "TMP", "TEMP", "R_LIBS_USER", "R_LIBS_SITE"), str(home))
    if os.name == "nt":
        env.update(SYSTEMROOT=os.environ["SYSTEMROOT"], USERPROFILE=str(home), PATH=str(binary.parent))
    else:
        env.update(LC_ALL="C.UTF-8", PATH="/usr/bin:/bin")
    (home / "parse.R").write_bytes(_PARSER.encode("ascii"))
    command = [binary, "--vanilla", "--default-packages=NULL", "parse.R", str(len(units))]
    result = subprocess.run(command, cwd=home, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, check=True, timeout=60)
    _require(len(result.stdout) <= 16 * _MIB)
    lines = iter(result.stdout.decode("ascii").splitlines())
    version = next(lines)
    _require(re.fullmatch(r"4\.5\.(?:0|[1-9][0-9]?)", version))
    remaining = 100_000
    for unit in units:
        count = int(next(lines))
        _require(0 < count <= remaining)
        remaining -= count
        tokens = unit["tokens"] = []
        for _ in range(count):
            line, col, end, last, kind = next(lines).split()
            token = [int(line), int(col), int(end), int(last), kind]
            _require(min(token[:4]) > 0 and token[:2] <= token[2:4]
                     and (not tokens or tokens[-1][2:4] < token[:2]))
            tokens.append(token)
    _require(next(lines, None) is None)
    return version


def capture(binary, sources, manifest, output):
    _require(binary.is_absolute() and binary.name == ("Rscript.exe" if os.name == "nt" else "Rscript")
             and not str(binary).startswith(("//", "\\\\")) and ".." not in binary.parts)
    sources, manifest = _local(sources), _local(manifest)
    parent = _local(output.parent)
    _require(sources.is_dir() and not parent.is_relative_to(sources) and not manifest.is_relative_to(sources)
             and not binary.is_relative_to(sources) and not binary.resolve().is_relative_to(sources)
             and binary.is_file() and not os.path.lexists(output))
    approved = _read(manifest)
    units = _units(approved)
    with tempfile.TemporaryDirectory(dir=parent) as scratch:
        home = Path(scratch)
        remaining, digests = 8 * _MIB, set()
        for index, unit in enumerate(units, 1):
            raw = _read(sources / unit["file"])
            remaining -= len(raw)
            _require(remaining >= 0 and not raw.startswith(b"\xef\xbb\xbf") and b"\0" not in raw
                     and b"\r" not in raw.replace(b"\r\n", b""))
            raw.decode("utf-8")
            unit["sha256"] = digest = hashlib.sha256(raw).hexdigest()
            _require(digest not in digests)
            digests.add(digest)
            (home / f"{index}.txt").write_bytes(raw)
        version = _parse(binary, home, units)
        doc = {"format": "depreach.r.calls", "schema_version": 1, "r_version": version, "units": units}
        data = (json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii")
        _require(len(data) <= 16 * _MIB and _read(manifest) == approved)
        for unit in units:
            _require(hashlib.sha256(_read(sources / unit["file"])).hexdigest() == unit["sha256"])
        staged = home / "calls.json"
        staged.write_bytes(data)
        # Publish exactly once. Never replace a file created during parsing.
        if os.name == "nt":
            os.rename(staged, output)
        else:
            os.link(staged, output)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("rscript", "sources", "manifest", "output"):
        parser.add_argument("--" + name, type=Path, action="append", required=True)
    args = parser.parse_args(argv)
    if any(len(values) != 1 for values in vars(args).values()):
        parser.error("Supply each R capture option exactly once")
    try:
        capture(args.rscript[0], args.sources[0], args.manifest[0], args.output[0])
    except (OSError, ValueError, RecursionError, StopIteration, subprocess.SubprocessError):
        print("R capture failed. Check the trusted R 4.5 parser, selected sources and output.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
