"""Reproduce Zig 0.15.2 package identities from bounded, in-memory source archives."""
import base64
import hashlib
import re
import struct
import zlib

from scripts import zig_manifest
from scripts.build_calls import require


_COMPRESSED = 16 << 20
_EXPANDED = 32 << 20
_MEMBERS = 4096
_MANIFEST = "build.zig.zon"
_PART = re.compile(r"[A-Za-z0-9_@.+ -]{1,155}")
_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9]) *(?:\..*)?", re.I)


def _name(field):
    value, _, tail = field.partition(b"\0")
    require(not any(tail))
    return value.decode("ascii")


def _octal(field):
    require(re.fullmatch(rb"[0-7]+(?:\x00 |\x00| )", field))
    return int(field.rstrip(b"\0 "), 8)


def _header(block):
    """Keep only literal USTAR names, sizes and ordinary file/directory modes."""
    require(block[257:265] == b"ustar\x0000" and not any(block[157:257]) and not any(block[500:])
            and _octal(block[148:156]) == sum(block[:148]) + 8 * 32 + sum(block[156:]))
    kind = block[156:157]
    require(kind in (b"0", b"5", b"g") and _octal(block[100:108]) <= 0o777)
    for field in (block[108:116], block[116:124], block[136:148]):
        _octal(field)
    for field in (block[329:337], block[337:345]):
        require(not any(field) or _octal(field) == 0)
    prefix, name = _name(block[345:500]), _name(block[:100])
    require(name)
    return (prefix + "/" + name if prefix else name), kind, _octal(block[124:136])


def _record(tree, path, directory):
    """Reserve implicit directories too. Never map two spellings to the same entry."""
    parts = path.split("/")
    require(len(parts) <= 33 and (len(parts) > 1 or directory))
    for i, part in enumerate(parts, 1):
        require(_PART.fullmatch(part) and not _DEVICE.fullmatch(part)
                and not part.startswith(" ") and not part.endswith((".", " ")))
        prefix = "/".join(parts[:i])
        key = prefix.lower()
        folder, explicit = i < len(parts) or directory, i == len(parts)
        if key in tree:
            previous, is_dir, seen = tree[key]
            require(folder and is_dir and previous == prefix and not (explicit and seen))
            explicit |= seen
        tree[key] = prefix, folder, explicit
    return parts[0]


def _files(data, commit):
    require(len(data) % 512 == 0)
    view = memoryview(data)
    files, tree, root = {}, {}, None
    cursor = 0
    for index in range(_MEMBERS + 1):
        header = data[cursor:cursor + 512]
        if not any(header):
            require(len(data) - cursor >= 1024 and not any(view[cursor:]) and _MANIFEST in files)
            return files
        require(index < _MEMBERS)
        name, kind, size = _header(header)
        start = cursor + 512
        end = start + size
        cursor = (end + 511) // 512 * 512
        require(cursor <= len(data) and not any(view[end:cursor]))
        if kind == b"g":
            # Git's global commit comment is the sole supported PAX extension.
            require(index == 0 and name == "pax_global_header"
                    and view[start:end] == f"52 comment={commit}\n".encode("ascii"))
            continue
        directory = kind == b"5"
        if directory:
            require(not size)
            name = name.removesuffix("/")
        wrapper = _record(tree, name, directory)
        if root is None:
            root = wrapper
        require(root == wrapper)
        if not directory:
            files[name[len(root) + 1:]] = view[start:end]


def _token(files, manifest):
    """Match src/Package/Fetch.zig for regular files and canonical slash paths."""
    paths = set(manifest["paths"])
    fingerprint = manifest["fingerprint"]
    require(fingerprint is not None and ("" in paths or _MANIFEST in paths))
    digest, size = hashlib.sha256(), 0
    for name in sorted(files):
        if "" not in paths and name not in paths and not any(
                name[:i] in paths for i, char in enumerate(name) if char == "/"):
            continue
        item = hashlib.sha256(name.encode("ascii") + b"\0\0")
        item.update(files[name])
        digest.update(item.digest())
        size += len(files[name])
    payload = struct.pack("<II", fingerprint & 0xFFFFFFFF, size) + digest.digest()[:25]
    suffix = base64.urlsafe_b64encode(payload).decode("ascii")
    return f'{manifest["name"]}-{manifest["version"]}-{suffix}'


def inspect(raw: bytes, commit: str) -> tuple[dict, str, int]:
    """Inspect one approved .tar.gz without extracting files or invoking a build tool."""
    try:
        require(type(raw) is bytes and 0 < len(raw) <= _COMPRESSED
                and type(commit) is str and re.fullmatch("[0-9a-f]{40}", commit) and commit != "0" * 40)
        inflater = zlib.decompressobj(31)
        data = inflater.decompress(raw, _EXPANDED + 1)
        require(len(data) <= _EXPANDED and inflater.eof and not inflater.unused_data and not inflater.unconsumed_tail)
        files = _files(data, commit)
        require(0 < len(files[_MANIFEST]) <= 256 << 10)
        manifest = zig_manifest.read(bytes(files[_MANIFEST]))
        return manifest, _token(files, manifest), len(data)
    except (ValueError, zlib.error):
        raise ValueError("Invalid Zig source archive") from None
