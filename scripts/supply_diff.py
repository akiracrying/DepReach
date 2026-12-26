"""Compare normalized npm_supply.capture results without reading any artifacts.

Counts describe installation locations. An upgrade at one location counts as a
comparison. A move or a different package in the same slot counts as a removal
and an addition. A prior copy of the exact PURL can still provide evidence
about the new copy's integrity and source. No comparison attests tarball bytes.
"""
from collections import defaultdict
from typing import NamedTuple


KINDS = ("integrity_changed", "integrity_removed", "source_changed", "install_script_added")
_STRONG = ("sha256", "sha384", "sha512")
_MISSING_CAPTURE = {"npm_inventory_invalid", "npm_supply_limit"}
_OPAQUE_SOURCE = {"npm_source_missing", "npm_source_invalid", "npm_source_unsupported", "npm_supply_limit"}


class _Evidence(NamedTuple):
    strong: dict[str, tuple[str, ...]]
    origin: str | None
    tarball: str | None


def _evidence(row):
    sri = row["integrity"]
    strong = {alg: tuple(sri[alg]) for alg in _STRONG if sri.get(alg)}
    return _Evidence(strong, row["source_sha256"], row["tarball_sha256"])


def _index(rows, duplicates):
    result = {}
    for row in rows:
        location = row["location"]
        if location in result:
            duplicates.add(location)
        result[location] = row
    return result


def _agreement(copies, gaps):
    """Keep only evidence shared by all copies. Never choose by input order."""
    first = copies[0]
    if len(copies) == 1:
        return first
    origins = {item.origin for item in copies}
    tarballs = {item.tarball for item in copies}
    if len(origins - {None}) > 1 or len(tarballs - {None}) > 1:
        gaps.add("npm_source_conflict")
    # Distinct hashes under different algorithms are not a contradiction.
    # A missing algorithm in one copy cannot support a moved copy's comparison.
    strong = {}
    conflict = False
    for alg in _STRONG:
        values = {item.strong.get(alg) for item in copies}
        if len(values - {None}) > 1:
            conflict = True
        elif len(values) == 1 and None not in values:
            strong[alg] = first.strong[alg]
    if conflict:
        gaps.add("npm_integrity_conflict")
        strong.clear()
    elif not strong and any(item.strong for item in copies):
        gaps.add("npm_integrity_incomparable")
    return _Evidence(strong, first.origin if len(origins) == 1 else None,
                     first.tarball if len(tarballs) == 1 else None)


def _profiles(index, gaps):
    by_purl = defaultdict(list)
    for row in index.values():
        evidence = _evidence(row)
        if not evidence.strong:
            gaps.add("npm_strong_integrity_missing")
        # Capture normally gives a more specific reason for an opaque source.
        if (evidence.origin is None or evidence.tarball is None) and gaps.isdisjoint(_OPAQUE_SOURCE):
            gaps.add("npm_source_missing")
        by_purl[row["purl"]].append(evidence)
    return {purl: _agreement(copies, gaps) for purl, copies in by_purl.items()}


def _integrity(previous, current, gaps, *, can_confirm_removal):
    if not previous:
        return None
    if not current:
        return "integrity_removed" if can_confirm_removal else None
    comparable = previous.keys() & current.keys()
    if not comparable:
        gaps.add("npm_integrity_incomparable")
    elif any(previous[alg] != current[alg] for alg in comparable):
        # A change in the allowed digest set matters even when one entry remains.
        return "integrity_changed"
    return None


def _changed(old, new):
    return old is not None and new is not None and old != new


def compare(before, after) -> dict:
    """Compare two in-memory captures with validated identities and fixed gap codes."""
    old_rows, old_gaps = before
    new_rows, new_gaps = after
    gaps = set(old_gaps) | set(new_gaps)
    duplicates = set()
    old = _index(old_rows, duplicates)
    new = _index(new_rows, duplicates)
    if duplicates:
        # No unique counterpart exists in these slots on at least one side.
        gaps.add("npm_location_duplicate")
        for location in duplicates:
            old.pop(location, None)
            new.pop(location, None)
    history = _profiles(old, gaps)
    _profiles(new, gaps)  # Conflicting current copies also limit the comparison.
    if ((not old_rows and _MISSING_CAPTURE.intersection(old_gaps))
            or (not new_rows and _MISSING_CAPTURE.intersection(new_gaps))):
        # A failed capture is not evidence that every package was added or removed.
        return {"events": [], "gaps": sorted(gaps), "compared": 0, "added": 0, "removed": 0}
    # Capture gaps are aggregate. An empty map may mean an unparsed field
    # instead of a removed checksum. Keep comparing any positive evidence.
    incomplete_sri = bool({"npm_supply_limit", "npm_integrity_invalid"}.intersection(new_gaps))
    compared, events = 0, []
    for location, row in new.items():
        purl = row["purl"]
        prior = old.get(location)
        # A lockfile alias can be repointed to an entirely different package.
        if prior and prior["purl"].rpartition("@")[0] != purl.rpartition("@")[0]:
            prior = None
        if prior:
            compared += 1
        previous_purl = prior["purl"] if prior else None
        current = _evidence(row)
        exact = _evidence(prior) if previous_purl == purl else history.get(purl)

        def emit(kind, previous):
            events.append({"kind": kind, "location": location, "purl": purl, "previous_purl": previous})

        if row["has_install_script"] and not (prior and prior["has_install_script"]):
            emit("install_script_added", previous_purl)
        if prior and _changed(prior["source_sha256"], current.origin):
            emit("source_changed", previous_purl)
        elif exact and (_changed(exact.origin, current.origin) or _changed(exact.tarball, current.tarball)):
            emit("source_changed", purl)
        if exact:
            kind = _integrity(exact.strong, current.strong, gaps,
                              can_confirm_removal=not incomplete_sri or bool(row["integrity"]))
            if kind:
                emit(kind, purl)
    events.sort(key=lambda event: (event["location"], event["kind"]))
    return {"events": events, "gaps": sorted(gaps), "compared": compared,
            "added": len(new) - compared, "removed": len(old) - compared}
