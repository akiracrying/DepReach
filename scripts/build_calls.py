"""Read approved build artifacts and search only explicitly modeled call edges."""
from collections import defaultdict, deque
import hashlib
import json
import math
from pathlib import Path

from scripts.ci_data import _unique
from scripts.discovery import check_path, declaration_bytes, declaration_digest
from scripts.reachability_result import reachability_value


def require(ok):
    if not ok:
        raise ValueError("Invalid reviewed build input")


def _invalid(_):
    raise ValueError("Invalid number")


def _finite(value):
    number = float(value)
    require(math.isfinite(number))
    return number


class Inputs:
    """Capture one snapshot of each bounded input and detect later changes."""

    def __init__(self, root, output):
        self.excluded = (root.resolve(), output.resolve())
        self.states = {}
        self.digests = {}

    @staticmethod
    def _identity(path):
        check_path(path)
        s = path.lstat()
        require(s.st_nlink == 1)
        return s.st_dev, s.st_ino, s.st_size, s.st_ctime_ns, s.st_mtime_ns

    def capture(self, path: Path, limit=16 * 1024 * 1024, *, inventory=False):
        require(".." not in path.parts and not str(path).startswith(("//", "\\\\")))
        path = path.absolute()
        before = self._identity(path)
        require(path not in self.states and (inventory or not any(
            path.resolve().is_relative_to(root) for root in self.excluded)))
        raw = declaration_bytes(path, limit)
        require(before == self._identity(path))
        self.states[path] = before
        self.digests[path] = hashlib.sha256(raw).hexdigest()
        return raw, self.digests[path]

    def document(self, path, limit=16 * 1024 * 1024, *, inventory=False, allow_floats=False):
        raw, digest = self.capture(path, limit, inventory=inventory)
        require(raw.count(b"[") + raw.count(b"{") <= 300_000 and raw.count(b",") <= 1_000_000)
        try:
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                              parse_float=_finite if allow_floats else _invalid, parse_constant=_invalid)
        except (RecursionError, OverflowError, ValueError):
            raise ValueError("Invalid reviewed build document") from None
        require(type(data) is dict)
        return data, digest

    def confirm(self):
        # A same-size edit with restored mtime can retain Windows creation time.
        for path, state in self.states.items():
            # The bounded reader checks parents and the opened file's device and inode.
            digest = declaration_digest(path, state[2], expected_file=state[:2])
            require(digest == self.digests[path])
        # Revisit early files after the last read in the group.
        for path, state in self.states.items():
            require(self._identity(path) == state)


def bound_continuations(result, reason):
    """A later call needs each earlier call to return along the modeled path."""
    callers, waiting, ready = defaultdict(list), {}, deque()
    for symbol, row in result.items():
        waiting[symbol] = len(row["calls"])
        if not waiting[symbol] and not row["gaps"]:
            ready.append(symbol)
        for target, _ in row["calls"]:
            callers[target].append(symbol)
    finished = set()
    while ready:
        target = ready.popleft()
        finished.add(target)
        for caller in callers[target]:
            waiting[caller] -= 1
            if not waiting[caller] and not result[caller]["gaps"]:
                ready.append(caller)
    for row in result.values():
        for index, (target, _) in enumerate(row["calls"]):
            if target not in finished and index + 1 < len(row["calls"]):
                del row["calls"][index + 1:]
                if not row["gaps"]:
                    row["gaps"].append(reason)
                break


def walk(entry, outgoing, *, depth_limit=64, node_limit=20000, edge_limit=100000):
    """Keep the first shortest path. Only reachable callers can add gaps."""
    previous = {entry: (None, None)}
    queue = deque([(entry, 0)])
    reasons = set()
    edges = 0
    while queue:
        caller, depth = queue.popleft()
        calls, gaps = outgoing(caller)
        reasons.update(gaps)
        for callee, site in calls:
            edges += 1
            if edges > edge_limit:
                return previous, reasons | {"call_edge_limit"}
            if callee in previous:
                continue
            if depth >= depth_limit:
                reasons.add("call_depth_limit")
            elif len(previous) >= node_limit:
                reasons.add("call_node_limit")
            else:
                previous[callee] = caller, site
                queue.append((callee, depth + 1))
    return previous, reasons


def trace(previous, target):
    """Return pairs of declaration and outgoing call site, ending at the target."""
    steps = []
    node, site = target, None
    while node is not None:
        steps.append((node, site))
        node, site = previous[node]
    return reversed(steps)


def match(row, targets, used):
    """Prevent aliases from silently pooling distinct reviews or findings."""
    keys = {(row["purl"], value) for value in {row["cve"], *row.get("aliases", [])}}
    matches = keys.intersection(targets)
    if not matches:
        return None
    require(len(matches) == 1 and not used.intersection(matches))
    used.update(matches)
    return matches.pop()


def evidence(witnesses, reasons, *, reviewed):
    if not reviewed:
        status = "unsupported"
    elif witnesses:
        status = "reachable"
    else:
        status = "unknown" if reasons else "no_path_found"
    return {"status": status, "is_reachable": reachability_value({"status": status}),
            "calls_evaluated": reviewed, "runtime_proven": False,
            "reasons": sorted(set(reasons)), "witnesses": witnesses}
