"""Attach dated, public CVE evidence to existing findings.

These signals concern the advisory. They never imply that the installed
application calls affected code, and do not select a release or suppress a risk.
"""
import re
from datetime import date, datetime, timezone
from pathlib import Path


_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}", re.ASCII | re.IGNORECASE)


def add_arguments(parser, *, policy):
    kev = parser.add_mutually_exclusive_group()
    kev.add_argument("--kev", type=Path, help="Local CISA Known Exploited Vulnerabilities catalog JSON")
    kev.add_argument("--fetch-kev", action="store_true", help="Download the complete CISA KEV file from GitHub")
    epss = parser.add_mutually_exclusive_group()
    epss.add_argument("--epss", type=Path, help="Local FIRST EPSS daily CSV or CSV.gz with model and date")
    epss.add_argument("--fetch-epss", action="store_true", help="Download the complete FIRST EPSS daily CSV.gz")
    parser.add_argument("--risk-max-age-days", type=int, default=14,
                        help="Age limit for KEV and EPSS snapshots in UTC days (default 14)")
    if policy:
        parser.add_argument("--fail-on-kev", action="store_true",
                            help="Fail on KEV matches in scope. Requires --kev or --fetch-kev")


def validate(parser, args):
    if getattr(args, "fail_on_kev", False) and not (args.kev or args.fetch_kev):
        parser.error("--fail-on-kev requires --kev or --fetch-kev")
    if args.offline and (args.fetch_kev or args.fetch_epss):
        parser.error("--offline cannot download risk snapshots")
    if not 0 <= args.risk_max_age_days <= 3650:
        parser.error("--risk-max-age-days must be in 0..3650")


def load(args):
    if not (args.kev or args.epss or args.fetch_kev or args.fetch_epss):
        return None
    from scripts.risk_data import read_epss, read_kev

    sources, data = {}, {}
    today = datetime.now(timezone.utc).date()
    for key, path, reader in (("kev", args.kev, read_kev), ("epss", args.epss, read_epss)):
        if path is not None:
            data[key], metadata = reader(path.absolute())
            metadata = {**metadata, "transport": "local"}
        elif getattr(args, "fetch_" + key):
            from scripts.risk_fetch import fetch_snapshot
            data[key], metadata = fetch_snapshot(key)
        else:
            continue
        age = (today - date.fromisoformat(metadata["date"])).days
        if age < 0:
            raise ValueError("A risk snapshot is dated in the future")
        sources[key] = {**metadata, "age_days": age, "stale": age > args.risk_max_age_days}
    return Signals(sources, data.get("kev"), data.get("epss"), args.risk_max_age_days)


def _identifiers(row):
    aliases = row.get("aliases")
    values = aliases if isinstance(aliases, list) else []
    return sorted({key.upper() for key in [row.get("cve"), *values]
                   if isinstance(key, str) and _CVE.fullmatch(key)})


class Signals:
    def __init__(self, sources, kev, epss, max_days):
        self.sources = sources
        self.kev = kev
        self.epss = epss
        self.max_days = max_days

    def evidence(self, row):
        cves = _identifiers(row)
        kev = {"status": "not_checked", "matches": []}
        if self.kev is not None:
            matches = [{"cve": key, "date_added": self.kev[key]} for key in cves if key in self.kev]
            kev.update(status="listed" if matches else "not_listed" if cves else "unknown", matches=matches)
        epss = {"status": "not_checked", "scored": 0, "max_probability": None, "percentile": None, "cve": None}
        if self.epss is not None:
            scores = {key: self.epss[key] for key in cves if key in self.epss}
            epss.update(status="unknown", scored=len(scores))
            if scores:
                # The percentile always belongs to the chosen CVE, including ties.
                top = max(scores, key=lambda key: scores[key][0])
                probability, percentile = scores[top]
                epss.update(status="scored", max_probability=probability, percentile=percentile, cve=top)
        return {"cves": cves, "kev": kev, "epss": epss}

    def enrich(self, rows):
        for row in rows:
            row["risk"] = self.evidence(row)

    def summarize(self, rows, selected, fail_on_kev=False):
        kev = sum(row["risk"]["kev"]["status"] == "listed" for row in rows)
        epss = sum(row["risk"]["epss"]["status"] == "scored" for row in rows)
        unmapped = sum(not row["risk"]["cves"] for row in rows)
        missing = sum(len(row["risk"]["cves"]) - row["risk"]["epss"]["scored"]
                      for row in rows) if self.epss is not None else 0
        partial = unmapped or missing or any(info["stale"] for info in self.sources.values())
        triggered = fail_on_kev and any(row["risk"]["kev"]["status"] == "listed" for row in selected)
        return {"sources": self.sources, "max_age_days": self.max_days,
                "coverage": "partial" if partial else "complete_for_findings",
                "kev_findings": kev, "epss_findings": epss, "unmapped_findings": unmapped,
                "missing_scores": missing, "fail_on_kev": fail_on_kev, "triggered": triggered}


def _saved_sources(sources, max_days):
    """Reconstruct the original UTC assessment day. A later review must not age a saved scan."""
    from scripts import risk_data, risk_fetch
    from scripts.risk_data import _require

    _require(type(max_days) is int and 0 <= max_days <= 3650)
    _require(type(sources) is dict and sources and sources.keys() <= {"kev", "epss"})
    dates = set()
    for key, info in sources.items():
        fields = {"source", "date", "sha256", "version", "records", "transport", "age_days", "stale"}
        _require(type(info) is dict and info["source"] == key and info["transport"] in ("local", "https"))
        if info["transport"] == "https":
            fields.add("source_url")
            _require(info["source_url"] == (risk_fetch._KEV_URL if key == "kev" else risk_fetch._EPSS_URL))
        _require(info.keys() == fields and re.fullmatch("[0-9a-f]{64}", info["sha256"]))
        maximum = risk_data._MAX_KEV_RECORDS if key == "kev" else risk_data._MAX_EPSS_RECORDS
        _require(type(info["records"]) is int and 1 <= info["records"] <= maximum)
        risk_data.check_version(key, info["version"], info["date"])
        age = info["age_days"]
        _require(type(age) is int and age >= 0 and info["stale"] is (age > max_days))
        dates.add(date.fromisoformat(info["date"]).toordinal() + age)
    _require(len(dates) == 1 and dates.pop() <= datetime.now(timezone.utc).date().toordinal())
    # The same bytes cannot be both a KEV JSON catalog and an EPSS CSV or gzip.
    _require(len({info["sha256"] for info in sources.values()}) == len(sources))


def _check_score_counts(counts, scored, missing, records):
    """Propagate forced EPSS membership without guessing scores or comparing every pair of rows."""
    from scripts.risk_data import _require

    _require(scored.isdisjoint(missing))
    groups, needed, pending, ready = [], [], {}, set()
    for cves, n in counts.items():
        remaining = set(cves).difference(scored, missing)
        need = n - len(scored.intersection(cves))
        _require(0 <= need <= len(remaining))
        if not remaining:
            continue
        i = len(groups)
        groups.append(remaining)
        needed.append(need)
        for key in remaining:
            pending.setdefault(key, []).append(i)
        if need in (0, len(remaining)):
            ready.add(i)

    # When all or none of the remaining aliases must be scored, apply that
    # decision to every group sharing them. Each membership is removed once.
    while ready:
        i = ready.pop()
        present = needed[i] > 0
        for key in list(groups[i]):
            if present:
                scored.add(key)
            for other in pending.pop(key):
                groups[other].remove(key)
                needed[other] -= int(present)
                size = len(groups[other])
                _require(0 <= needed[other] <= size)
                if size and other != i and needed[other] in (0, size):
                    ready.add(other)

    # Distinct winners can leave the same set of unresolved aliases.
    residual = {}
    minimum, covered = len(scored), set()
    _require(minimum <= records)
    for group, need in zip(groups, needed):
        # A disjoint set needs its own records. For an overlap, only count
        # scores that could not possibly come from any earlier group.
        minimum += max(0, need - len(covered.intersection(group)))
        covered.update(group)
        _require(max(minimum, len(scored) + need) <= records and residual.setdefault(frozenset(group), need) == need)


def restore(report, rows):
    """Validate saved signal evidence for CI policy replay, without fetching either source."""
    from scripts.risk_data import _day, _require

    if "risk" not in report:
        _require(all("risk" not in row for row in rows))
        return None
    risk = report["risk"]
    sources = risk["sources"]
    _saved_sources(sources, risk["max_age_days"])
    _require(type(risk["fail_on_kev"]) is bool and (not risk["fail_on_kev"] or "kev" in sources))
    kev, scores, counts = {}, {}, {}
    scored, missing = set(), set()
    for row in rows:
        evidence = row["risk"]
        cves = _identifiers(row)
        _require(evidence["cves"] == cves and type(evidence["kev"]["matches"]) is list)
        for match in evidence["kev"]["matches"]:
            key, added = match["cve"], _day(match["date_added"])
            _require("kev" in sources and added <= sources["kev"]["date"] and kev.setdefault(key, added) == added)
        epss = evidence["epss"]
        n = epss["scored"]
        _require(type(n) is int and 0 <= n <= len(cves) and counts.setdefault(tuple(cves), n) == n)
        if n:
            _require("epss" in sources and n <= sources["epss"]["records"] and epss["cve"] in cves)
            if n == len(cves):
                scored.update(cves)
            else:
                scored.add(epss["cve"])
            pair = epss["max_probability"], epss["percentile"]
            # The daily CSV accepts at most fifteen fractional digits.
            _require(all(type(v) is float and 0 <= v <= 1 and round(v, 15) == v for v in pair))
            if pair[0] == 0:
                # All scored aliases must tie. No earlier CVE could have lost this tie.
                missing.update(cves[:cves.index(epss["cve"])])
            _require(scores.setdefault(epss["cve"], pair) == pair)
        else:
            missing.update(cves)
    _require(len(kev) <= sources.get("kev", {}).get("records", 0))
    _check_score_counts(counts, scored, missing, sources.get("epss", {}).get("records", 0))
    # Only the highest score per finding survives export. Other scores may be
    # known from sibling findings. Never invent them to recreate a full feed.
    signals = Signals(sources, kev if "kev" in sources else None,
                      scores if "epss" in sources else None, risk["max_age_days"])
    for row in rows:
        expected = signals.evidence(row)
        count = row["risk"]["epss"]["scored"]
        expected["epss"]["scored"] = count
        _require(expected == row["risk"])
    return signals


def markdown(report):
    if not (signals := report.get("risk")):
        return []
    lines = ["", "### CVE prioritization", ""]
    for key, title in (("kev", "CISA KEV"), ("epss", "FIRST EPSS")):
        if source := signals["sources"].get(key):
            state = "stale" if source["stale"] else "within age limit"
            lines.append(f"- {title} · {signals[key + '_findings']} matching findings · {source['date']} · {state}")
    lines.append(f"- Findings without a CVE · {signals['unmapped_findings']}")
    if signals["missing_scores"]:
        lines.append(f"- Missing EPSS scores across findings · {signals['missing_scores']}")
    if signals["fail_on_kev"]:
        state = "triggered" if signals["triggered"] else "no listed matches in scope"
        lines.append(f"- KEV policy · {state}")
    return lines
