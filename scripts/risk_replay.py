"""Reproduce the original KEV and EPSS assessment without updating it or contacting providers."""
from pathlib import Path

from scripts import risk, risk_data
from scripts.discovery import check_path, declaration_digest
from scripts.risk_data import _require


class Snapshots:
    """Parse each independently supplied feed once, even across many services."""

    def __init__(self, kev: Path | None, epss: Path | None, *, outside: tuple[Path, ...]):
        self._data = {}
        self._metadata = {}
        self._files = {}
        try:
            excluded = tuple(root.resolve() for root in outside)
            for name, path, read in (("kev", kev, risk_data.read_kev), ("epss", epss, risk_data.read_epss)):
                if path is None:
                    continue
                _require(".." not in path.parts and not str(path).startswith(("//", "\\\\")))
                path = path.absolute()
                check_path(path)
                resolved = path.resolve()
                _require(not any(resolved.is_relative_to(root) for root in excluded))
                before = path.lstat()
                risk_data._regular(before)
                self._data[name], self._metadata[name] = read(path)
                risk_data._regular(path.lstat(), before)
                self._files[name] = path, before
            _require(self._files)
        except (OSError, ValueError, RuntimeError, OverflowError):
            raise ValueError("Invalid original risk snapshot") from None

    @property
    def digests(self):
        return {key: info["sha256"] for key, info in self._metadata.items()}

    def confirm(self):
        """Check original bytes and identities again before publishing the verification."""
        try:
            for name, (path, info) in self._files.items():
                digest = declaration_digest(path, info.st_size, expected_file=(info.st_dev, info.st_ino))
                _require(digest == self._metadata[name]["sha256"])
            for path, info in self._files.values():
                check_path(path)
                risk_data._regular(path.lstat(), info)
        except (OSError, ValueError, RuntimeError, OverflowError):
            raise ValueError("Original risk snapshot changed") from None

    def verify(self, signals, rows):
        _require(self._metadata.keys() == signals.sources.keys())
        for key, info in self._metadata.items():
            # A local copy can reproduce bytes originally fetched over HTTPS.
            _require(all(signals.sources[key][field] == value for field, value in info.items()))
        original = risk.Signals(signals.sources, self._data.get("kev"), self._data.get("epss"), signals.max_days)
        _require(all(original.evidence(row) == row["risk"] for row in rows))


def _validate_gate(summary, expected):
    reused = summary.get("inventory_reused", False)
    _require(type(reused) is bool and type(summary["exit_code"]) is int)
    status = summary["status"]
    _require(summary["exit_code"] == {"observed": 0, "scanned": 0, "policy_failed": 1, "incomplete": 3}[status])
    strict = summary["policy"]["require_complete"]
    _require(type(strict) is bool)
    if reused:
        # A watch run has its own event gate. Never replay a previous CI trigger here.
        _require(not expected["fail_on_kev"] and not strict)
        strict = summary.get("event_policy", {}).get("require_complete", False)
        _require(type(strict) is bool)
    elif status == "policy_failed":
        _require(expected["triggered"] or summary["policy"].get("triggered") is True
                 or summary.get("supply_chain", {}).get("triggered") is True)
    if ((strict and expected["coverage"] == "partial")
            or (expected["fail_on_kev"] and expected["sources"]["kev"]["stale"])):
        _require(status == "incomplete")
    elif expected["triggered"]:
        _require(status in ("policy_failed", "incomplete"))


def validate(summary, rows, selected, snapshots=None):
    """Check all current evidence and the policy subset. Leave historical rows untouched."""
    try:
        signals = risk.restore(summary, rows)
        if signals is None:
            _require(snapshots is None)
            return None
        recorded = summary["risk"]
        expected = signals.summarize(rows, selected, recorded["fail_on_kev"])
        # restore checks every source and observation. Counters must also reject true for 1.
        _require(recorded == expected and all(type(recorded[k]) is type(v) for k, v in expected.items()))
        _validate_gate(summary, expected)
        if snapshots is not None:
            snapshots.verify(signals, rows)
        return signals
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OverflowError, RecursionError):
        raise ValueError("Invalid saved risk assessment") from None
