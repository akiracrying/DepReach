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
