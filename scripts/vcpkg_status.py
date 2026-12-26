"""Read a completed vcpkg status export without inferring registry or root dependencies."""
import re


_MAX_BYTES = 16 << 20
_MAX_INSTALLATIONS = 10_000
_MAX_PARAGRAPHS = 50_000
_MAX_DEPENDENCIES = 50_000
_MAX_FEATURES = 128
_IDENTIFIER = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~-]{0,99}")
_PROSE = {"Description", "Maintainer"}
_CORE = {"Version", "Port-Version", "Abi", "Default-Features"}
_FIELDS = _PROSE | _CORE | {"Feature", "Package", "Architecture", "Multi-Arch", "Depends", "Status"}


def _require(ok):
    if not ok:
        raise ValueError("Invalid vcpkg status or parser limit exceeded")


def valid_name(value):
    return type(value) is str and len(value) <= 100 and bool(_IDENTIFIER.fullmatch(value))


def valid_triplet(value):
    return valid_name(value)


def valid_feature(value):
    return valid_name(value) and value not in {"core", "default"}


def valid_version(value):
    return (type(value) is str and bool(_VERSION.fullmatch(value))
            and ".." not in value and not value.endswith("."))


def _paragraphs(text):
    _require(type(text) is str and len(text) <= _MAX_BYTES
             and not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff]|\r(?!\n)", text)
             and len(text.encode("utf-8")) <= _MAX_BYTES)
    fields, previous = {}, None
    # Avoid allocating a list of lines for untrusted, mostly blank exports.
    for match in re.finditer(r"([^\n]+)(\n*)", text.replace("\r\n", "\n")):
        line = match[1]
        if line.startswith(" "):
            _require(previous in _PROSE and line.strip(" \t"))
        else:
            previous, separator, value = line.partition(": ")
            _require(separator and previous in _FIELDS and previous not in fields and value.strip(" \t"))
            fields[previous] = None if previous in _PROSE else value
        if match.end(2) - match.start(2) >= 2:
            yield fields
            fields, previous = {}, None
    if fields:
        yield fields


def _core(fields):
    version = fields.get("Version")
    port = fields.get("Port-Version", "0")
    abi = fields.get("Abi")
    _require(valid_version(version) and re.fullmatch(r"0|[1-9][0-9]{0,9}", port) and int(port) < 2**31)
    _require(abi is None or re.fullmatch(r"[a-f0-9]{64}", abi))
    # Defaults describe what a new installation may request, not the installed features.
    if defaults := fields.get("Default-Features"):
        _require(defaults.count(",") < _MAX_FEATURES)
        names = [name.strip(" ") for name in defaults.split(",")]
        _require(all(map(valid_feature, names)) and len(set(names)) == len(names))
    return {"version": version, "port_version": int(port), "abi": abi}


def parse(text: str) -> list[dict]:
    """Merge installed features into the core at the same triplet, retaining missing edges."""
    installations = {}
    remaining = _MAX_DEPENDENCIES
    for number, fields in enumerate(_paragraphs(text), 1):
        name, triplet = fields.get("Package"), fields.get("Architecture")
        _require(number <= _MAX_PARAGRAPHS and valid_name(name) and valid_triplet(triplet)
                 and fields.get("Multi-Arch") == "same" and fields.get("Status") == "install ok installed")
        key = name, triplet
        item = installations.setdefault(key, {"name": name, "triplet": triplet,
                                              "features": set(), "dependencies": set()})
        _require(len(installations) <= _MAX_INSTALLATIONS)
        if feature := fields.get("Feature"):
            _require(_CORE.isdisjoint(fields) and valid_feature(feature)
                     and feature not in item["features"] and len(item["features"]) < _MAX_FEATURES)
            item["features"].add(feature)
        else:
            _require("version" not in item)
            item.update(_core(fields))
        if depends := fields.get("Depends"):
            remaining -= 1 + depends.count(",")
            _require(remaining >= 0)
            for value in depends.split(","):
                child, colon, target = value.strip(" ").partition(":")
                _require(valid_name(child) and (not colon or valid_triplet(target)))
                child_key = child, target if colon else triplet
                if child_key != key:
                    item["dependencies"].add(child_key)

    records = []
    for key in sorted(installations):
        item = installations[key]
        _require("version" in item)
        item["features"] = sorted(item["features"])
        item["dependencies"] = sorted(item["dependencies"])
        records.append(item)
    return records
