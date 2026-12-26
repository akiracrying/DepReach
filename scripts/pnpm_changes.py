"""Keep exact source positions for edits to a plain pnpm v9 lock document."""
import copy
import re

import yaml

from scripts.npm_fix import _Blocked, _check
from scripts.pnpm_lock import _LockLoader


_MAX_BYTES = 2 * 1024 * 1024
_AMBIGUOUS = re.compile(
    r"null|true|false|on|off|yes|no|~|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}|"
    r"[-+]?(?:[0-9][0-9_]*(?:\.[0-9_]*)?(?:e[-+]?[0-9]+)?"
    r"|0[box][0-9a-f_]+|\.(?:inf|nan))", re.I)


class _Loader(_LockLoader):
    def compose_node(self, parent, index):
        _check(self.node_count < 16_384 and self.depth < 10, "pnpm_input_limit")
        return super().compose_node(parent, index)


class Lock:
    """Reject implicit type changes, complex keys, escapes and multiline scalars.

    The shared loader excludes aliases, anchors and explicit tags. We walk the
    composed nodes directly to keep key and value spans, so also check duplicate
    keys here before constructing any dictionary.
    """
    def __init__(self, raw):
        _check(len(raw) <= _MAX_BYTES, "pnpm_input_limit")
        self.keys, self.values = {}, {}
        try:
            self.text = raw.decode("utf-8")
            _check(not re.search(r"\r(?!\n)|[\u0085\u2028\u2029]|^%", self.text, re.M), "unsupported_pnpm_yaml")
            loader = _Loader(self.text)
            try:
                self.data = self._map(loader.get_single_node(), ())
            finally:
                loader.dispose()
        except (yaml.YAMLError, ValueError, RecursionError):
            raise _Blocked("unsupported_pnpm_yaml") from None

    def _scalar(self, node, path, *, key=False):
        _check(isinstance(node, yaml.ScalarNode) and node.style in (None, "'", '"')
               and node.value and len(node.value) <= 1024, "unsupported_pnpm_yaml")
        value, quote = node.value, node.style or ""
        start, end = node.start_mark.index, node.end_mark.index
        _check(self.text[start:end] == quote + value + quote and value.isascii() and value.isprintable(),
               "unsupported_pnpm_yaml")
        if not key and path[:-1] == ("settings",):
            _check(not quote and value in ("true", "false"), "unsupported_pnpm_settings")
        else:
            _check(quote or not _AMBIGUOUS.fullmatch(value), "unsupported_pnpm_yaml")
        spans = self.keys if key else self.values
        spans[path] = start + len(quote), end - len(quote)
        return value

    def _map(self, node, path):
        _check(isinstance(node, yaml.MappingNode), "unsupported_pnpm_yaml")
        result = {}
        for key_node, child in node.value:
            _check(isinstance(key_node, yaml.ScalarNode), "unsupported_pnpm_yaml")
            key = key_node.value
            _check(key != "<<" and key not in result, "unsupported_pnpm_yaml")
            here = (*path, key)
            self._scalar(key_node, here, key=True)
            result[key] = (self._scalar(child, here) if isinstance(child, yaml.ScalarNode)
                           else self._map(child, here))
        return result

    def replace(self, old, new, integrity, incoming):
        """Only change the exact package key, resolution and incoming references."""
        expected = copy.deepcopy(self.data)
        changes = []
        version = new.rsplit("@", 1)[1]
        updates = [(path, version) for path in incoming]
        updates.append((("packages", old, "resolution", "integrity"), integrity))
        for path, value in updates:
            changes.append((*self.values[path], value))
            parent = expected
            for key in path[:-1]:
                parent = parent[key]
            parent[path[-1]] = value
        for group in ("packages", "snapshots"):
            changes.append((*self.keys[group, old], new))
            _check(new not in expected[group], "target_already_present")
            expected[group][new] = expected[group].pop(old)
        parts, cursor = [], 0
        for start, end, value in sorted(changes):
            _check(cursor <= start < end, "pnpm_edit_conflict")
            parts.extend((self.text[cursor:start], value))
            cursor = end
        parts.append(self.text[cursor:])
        raw = "".join(parts).encode("utf-8")
        parsed = Lock(raw)
        _check(parsed.data == expected, "pnpm_edit_conflict")
        return raw, parsed.data
