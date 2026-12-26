"""Download an explicitly selected public feed and validate the original bytes."""
import hashlib
import re
import tempfile
import time
from datetime import date
from functools import partial
from pathlib import Path

import requests

from scripts import risk_data
from scripts.discovery import check_path


_KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
_EPSS_BASE = "https://epss.empiricalsecurity.com/"
_EPSS_URL = _EPSS_BASE + "epss_scores-current.csv.gz"
_DAILY = re.compile(rf"(?:/|{re.escape(_EPSS_BASE)})?epss_scores-([0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}})\.csv\.gz")
_TIMEOUT = 60


class _DailySnapshot(Exception):
    """Stop requests before it resolves FIRST's Location or consumes its body."""


def _check_status(response, *, allow_daily, **_):
    # requests can consume a redirect body to prepare Response.next even
    # with allow_redirects=False. Reject it in the response hook first.
    if response.status_code != 200:
        response.close()
        if allow_daily and response.status_code == 302:
            match = _DAILY.fullmatch(response.headers.get("Location", ""))
            if match:
                raise _DailySnapshot(date.fromisoformat(match[1]).isoformat())
        raise ValueError("Expected a complete snapshot")


def _length(response, limit):
    headers = response.headers
    if "Content-Range" in headers or headers.get("Content-Encoding", "identity").lower() != "identity":
        raise ValueError("Unexpected snapshot encoding or range")
    size = headers.get("Content-Length")
    transfer = headers.get("Transfer-Encoding")
    if transfer is not None and (transfer.lower() != "chunked" or size is not None):
        raise ValueError("Unexpected transfer encoding")
    if size is None:
        return None
    if not re.fullmatch(r"[0-9]{1,12}", size) or not 0 < int(size) <= limit:
        raise ValueError("Invalid snapshot length")
    return int(size)


def _download(url, limit, stream, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ValueError("Snapshot download limit exceeded")
    check_status = partial(_check_status, allow_daily=url == _EPSS_URL)
    digest, size = hashlib.sha256(), 0
    with requests.Session() as session:
        session.trust_env = False
        session.cookies.clear()
        with session.request("GET", url, stream=True, allow_redirects=False,
                             timeout=(min(5, remaining), min(15, remaining)),
                             headers={"Accept-Encoding": "identity", "User-Agent": "DepReach"},
                             hooks={"response": check_status}) as response:
            check_status(response)
            expected = _length(response, limit)
            for block in response.iter_content(chunk_size=65536):
                size += len(block)
                if size > (expected or limit) or time.monotonic() >= deadline:
                    raise ValueError("Snapshot download limit exceeded")
                if stream.write(block) != len(block):
                    raise ValueError("Incomplete snapshot write")
                digest.update(block)
            if not size or (expected is not None and size != expected) or time.monotonic() >= deadline:
                raise ValueError("Incomplete snapshot")
    return digest.hexdigest()


def fetch_snapshot(source: str) -> tuple[dict, dict]:
    """Fetch a public feed. FIRST may select a single dated file on its own host."""
    if source == "kev":
        url, suffix, limit, reader = _KEV_URL, ".json", risk_data._MAX_KEV_BYTES, risk_data.read_kev
    elif source == "epss":
        url, suffix, limit, reader = _EPSS_URL, ".csv.gz", risk_data._MAX_EPSS_GZIP, risk_data.read_epss
    else:
        raise ValueError("Unknown risk source")
    try:
        base = Path(tempfile.gettempdir()).absolute()
        if ".." in base.parts or str(base).startswith(("\\", "//")):
            raise ValueError("Expected a local temporary directory")
        check_path(base)
        with tempfile.TemporaryDirectory(prefix="depreach-risk-", dir=base) as directory:
            check_path(Path(directory))
            expected_date = None
            with tempfile.NamedTemporaryFile(dir=directory, suffix=suffix, delete=False) as stream:
                deadline = time.monotonic() + _TIMEOUT
                try:
                    digest = _download(url, limit, stream, deadline)
                except _DailySnapshot as daily:
                    expected_date, = daily.args
                    dated_url = f"{_EPSS_BASE}epss_scores-{expected_date}.csv.gz"
                    digest = _download(dated_url, limit, stream, deadline)
            index, metadata = reader(Path(stream.name))
            if metadata["sha256"] != digest:
                raise ValueError("Snapshot changed before validation")
            if expected_date and metadata["date"] != expected_date:
                raise ValueError("EPSS publication date mismatch")
            return index, {**metadata, "transport": "https", "source_url": url}
    except (OSError, ValueError, requests.RequestException):
        # Do not expose response bodies, network details or local paths.
        raise ValueError(f"Unable to fetch {source.upper()} snapshot") from None
