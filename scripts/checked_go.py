"""Build two minimal, local file proxies without invoking Go or extracting ZIPs."""
import hashlib
import json
import shutil
from contextlib import ExitStack
from pathlib import Path

from scripts import go_artifacts, go_contract, go_fix
from scripts.go_releases import GoReleases


_BLOCKED = (go_artifacts.Blocked, go_contract.Blocked)
_INVALID = (OSError, ValueError, TypeError, AttributeError, IndexError, KeyError, OverflowError, RuntimeError)


def _check(condition, reason="go_invalid_updates"):
    if not condition:
        raise go_contract.Blocked(reason)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _absolute(path):
    _check(isinstance(path, Path) and path.is_absolute() and not str(path).startswith(("\\\\", "//"))
           and str(path).isprintable() and all(":" not in part and not part.endswith((".", " "))
                                               for part in path.parts[1:]), "go_unsafe_path")


def _paths(root, output, proxy, receipts, destination):
    for path in (root, output, proxy, receipts):
        _absolute(path)
    roots = go_artifacts._directories(root), go_artifacts._directories(output)
    excluded = tuple(chain[-1] for chain in roots)
    cache = go_artifacts._directories(proxy, excluded)
    _check(all(cache[-1] not in chain for chain in roots), "go_unsafe_path")
    excluded += (cache[-1],)
    release_dir = go_artifacts._directories(receipts.parent, excluded)
    if destination is not None:
        _absolute(destination)
        go_artifacts._directories(destination.parent, excluded)
    return roots, cache, release_dir


def _transition(root, updates):
    _check(type(updates) in (list, tuple) and len(updates) in (1, 2))
    declarations = (("go.mod", go_contract._MAX_MOD), ("go.sum", go_contract._MAX_SUM))
    for change, (filename, limit) in zip(updates, declarations):
        _check(type(change) in (tuple, list) and len(change) == 3)
        path, before, after = change
        _check(isinstance(path, Path) and path.parts == (root / filename).parts
               and type(before) is bytes and type(after) is bytes
               and max(len(before), len(after)) <= limit and before != after)
    old, new = updates[0][1:]
    first, second = go_contract._parse(old, root=True), go_contract._parse(new, root=True)
    _check(first.requires.keys() == second.requires.keys())
    changed = [name for name in first.requires if first.requires[name][0] != second.requires[name][0]]
    _check(len(changed) == 1)
    name, = changed
    version = second.requires[name][0]
    _check(go_fix._read(root / "go.mod", go_contract._MAX_MOD) == old, "go_stale_update")
    sums = go_fix._read(root / "go.sum", go_contract._MAX_SUM)
    if len(updates) == 2:
        _check(updates[1][1] == sums, "go_stale_update")
    return name, version, (old, sums, first), (new, updates[1][2] if len(updates) == 2 else sums, second)


def _side(declaration, artifacts, receipts_digest):
    mod, sums, graph = declaration
    selected = {name: version for name, (version, _) in graph.requires.items()}
    expected = {"module": graph.name, "requires": selected,
                "mod_sha256": _sha(mod), "sum_sha256": _sha(sums)}
    files = {"expected.json": _json(expected)}
    for name, version in sorted(selected.items()):
        raw, archive = artifacts.captured(name, version)
        prefix = f"{name}/@v/{version}"
        files[prefix + ".mod"] = raw
        files[prefix + ".zip"] = archive
        # Stable versions need no timestamp from an unverified proxy .info.
        files[prefix + ".info"] = _json({"Version": version, "Time": "1970-01-01T00:00:00Z"})
        for child, (minimum, _) in go_contract._parse(raw).requires.items():
            if selected[child] != minimum:
                # The only non-selected constraint allowed by go_contract is
                # a parent's old minimum. Go may need its .mod, never its code.
                key = f"{child}/@v/{minimum}.mod"
                if key not in files:
                    files[key] = artifacts.captured(child, minimum)[0]
    manifest = {"go.mod": expected["mod_sha256"], "go.sum": expected["sum_sha256"],
                "receipts": receipts_digest, "proxy": {path: _sha(raw) for path, raw in files.items()}}
    return {"modules": len(selected), "manifest_sha256": _sha(_json(manifest))}, files


def _verified(root, updates, proxy, receipts, output, destination=None):
    paths = _paths(root, output, proxy, receipts, destination)
    go_fix._check_mode(root)
    states = {path: go_artifacts._file(path.lstat()) for path in (root / "go.mod", root / "go.sum", receipts)}
    name, version, before, after = _transition(root, updates)
    releases = GoReleases(receipts, outside=(root, output, proxy))
    artifacts = go_artifacts.Artifacts(proxy, releases, outside=(root, output), capture=True)
    new, sums, _ = go_contract.prepare(before[0], before[1], name, version, lookup=artifacts.lookup)
    _check((new, sums) == after[:2], "go_transition_mismatch")
    result, contents = {"status": "prepared"}, {}
    for side, declaration in (("before", before), ("after", after)):
        result[side], contents[side] = _side(declaration, artifacts, releases.info["sha256"])
    _check(paths == _paths(root, output, proxy, receipts, destination)
           and all(go_artifacts._file(path.lstat()) == state for path, state in states.items()), "go_stale_update")
    return result, contents


def _stage(destination, contents):
    with ExitStack() as cleanup:
        try:
            destination.mkdir(mode=0o700)
        except FileExistsError:
            raise go_contract.Blocked("go_destination_exists") from None
        cleanup.callback(shutil.rmtree, destination)
        created = set()
        for side, files in contents.items():
            for name, payload in sorted(files.items()):
                directory = destination
                for part in (side, *name.split("/")[:-1]):
                    directory = directory / part
                    if directory not in created:
                        directory.mkdir()
                        directory.chmod(0o755)
                        created.add(directory)
                path = destination / side / name
                with path.open("xb") as stream:
                    _check(stream.write(payload) == len(payload), "go_staging_failed")
                path.chmod(0o644)
        destination.chmod(0o755)
        cleanup.pop_all()


def prepare(root, updates, destination, *, proxy, receipts, output) -> dict:
    """Write only verified modules and generated metadata to a fresh private directory."""
    try:
        _absolute(destination)
        proof, contents = _verified(root, updates, proxy, receipts, output, destination)
        _stage(destination, contents)
        return proof
    except _BLOCKED as exc:
        reason = exc.reason
    except _INVALID:
        reason = "go_preparation_failed"
    return {"status": "blocked", "reasons": [reason]}


def confirm(root, updates, preparation, *, proxy, receipts, output) -> bool:
    """Rebuild the exact proofs from live inputs without writing or relying on a cache."""
    try:
        if (type(preparation) is not dict or preparation.get("status") != "prepared"
                or not all(type(preparation[side]) is dict and type(preparation[side]["modules"]) is int
                           for side in ("before", "after"))):
            return False
        proof, _ = _verified(root, updates, proxy, receipts, output)
        return proof == preparation
    except _INVALID:
        return False
