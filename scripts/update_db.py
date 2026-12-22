import json
import logging
from datetime import datetime, timezone
from pathlib import Path

logger = logging.getLogger(__name__)


def snapshot_time() -> str | None:
    """Return VDB's creation time in UTC, never an inferred filesystem date."""
    try:
        from vdb.lib import config
        metadata = json.loads(Path(config.VDB_METADATA_FILE).read_text(encoding="utf-8"))
        created = datetime.fromisoformat(metadata["created_utc"].replace("Z", "+00:00"))
    except (ImportError, OSError, AttributeError, KeyError, TypeError, ValueError):
        return None
    return created.astimezone(timezone.utc).isoformat() if created.tzinfo else None


def update_vdb(silent: bool = False) -> str:
    """Report refresh outcome. The scanner separately validates both local databases."""
    from vdb.lib import config, db6 as db_lib
    from vdb.lib.orasclient import download_image

    try:
        if not db_lib.needs_update(hours=8, days=0, default_status=True):
            logger.info("Vulnerability database is up to date")
            return "current"
        if not silent:
            print("Updating Vulnerabilities Database...")
        if download_image(config.VDB_DATABASE_URL, config.DATA_DIR):
            logger.info("Vulnerability database updated from %s", config.VDB_DATABASE_URL)
            return "updated"
        logger.warning("Vulnerability database update reported failure")
    except Exception as e:
        logger.error("VDB update failed: %s", e)
    return "failed"
