import hashlib
import hmac
import logging
import os
import shutil
import tarfile
import tempfile
import time
from pathlib import Path

import httpx

logger = logging.getLogger("banhammer")

MAXMIND_URL = "https://download.maxmind.com/app/geoip_download"
EDITION = "GeoLite2-City"


def db_age_days(db_path: str) -> float | None:
    p = Path(db_path)
    if not p.exists():
        return None
    return (time.time() - p.stat().st_mtime) / 86400


def _fetch_expected_sha256(license_key: str) -> str | None:
    """Download the SHA256 checksum file from MaxMind and return the hex digest."""
    try:
        resp = httpx.get(
            MAXMIND_URL,
            params={"edition_id": EDITION, "license_key": license_key, "suffix": "tar.gz.sha256"},
            timeout=30.0,
            follow_redirects=True,
        )
        resp.raise_for_status()
        # Format: "<hexdigest>  <filename>"
        return resp.text.strip().split()[0]
    except Exception as e:
        # Avoid logging the exception message — it may contain the URL with license_key
        logger.warning("Could not fetch GeoLite2 SHA256 checksum (%s) — skipping verification", type(e).__name__)
        return None


def download_geodb(license_key: str, db_path: str) -> bool:
    try:
        logger.info("Downloading GeoLite2-City database...")
        dest_dir = os.path.dirname(db_path)

        expected_sha256 = _fetch_expected_sha256(license_key)

        tmp_fd, tmp_path = tempfile.mkstemp(dir=dest_dir, suffix=".tar.gz")
        try:
            _MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024  # 200 MB hard cap
            _downloaded = 0
            # Close the raw fd first so we can reopen via path; avoids fd
            # leak if the httpx.stream context raises before fdopen.
            os.close(tmp_fd)
            sha256 = hashlib.sha256()
            with httpx.stream(
                "GET",
                MAXMIND_URL,
                params={
                    "edition_id": EDITION,
                    "license_key": license_key,
                    "suffix": "tar.gz",
                },
                timeout=60.0,
                follow_redirects=True,
            ) as resp:
                resp.raise_for_status()
                with open(tmp_path, "wb") as f:
                    for chunk in resp.iter_bytes(chunk_size=65536):
                        _downloaded += len(chunk)
                        if _downloaded > _MAX_DOWNLOAD_BYTES:
                            raise ValueError(
                                f"GeoLite2 download exceeded {_MAX_DOWNLOAD_BYTES // (1024*1024)} MB limit"
                            )
                        sha256.update(chunk)
                        f.write(chunk)

            if expected_sha256 is not None:
                actual = sha256.hexdigest()
                if not hmac.compare_digest(actual, expected_sha256.lower()):
                    raise ValueError("GeoLite2 SHA256 mismatch — download may be corrupt or tampered")
                logger.info("GeoLite2 SHA256 verified")

            with tarfile.open(tmp_path, "r:gz") as tar:
                for member in tar.getmembers():
                    if member.name.endswith(".mmdb"):
                        member.name = os.path.basename(member.name)
                        tar.extract(member, path=dest_dir, filter="data")
                        extracted = os.path.join(dest_dir, member.name)

                        real_extracted = os.path.realpath(extracted)
                        real_dest_dir = os.path.realpath(dest_dir)
                        if not real_extracted.startswith(real_dest_dir + os.sep):
                            raise ValueError(f"Extracted path escapes destination: {extracted}")

                        if os.path.exists(db_path):
                            shutil.copy2(db_path, db_path + ".bak")
                            os.chmod(db_path + ".bak", 0o600)

                        shutil.move(real_extracted, db_path)
                        os.chmod(db_path, 0o600)
                        break
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        logger.info("GeoLite2-City database updated: %s", db_path)
        return True

    except Exception as e:
        # Avoid logging the URL which contains the license key as a query parameter
        logger.warning("Failed to update GeoLite2 database: %s", type(e).__name__)
        return False


def check_and_update(db_path: str, license_key: str | None, max_age_days: int = 30) -> bool:
    """Download a new database when it is missing or too old. True if one was installed."""
    if not license_key:
        age = db_age_days(db_path)
        if age is not None and age > max_age_days:
            logger.warning(
                "GeoLite2 DB is %.0f days old. Configure maxmind_license_key for auto-update.", age
            )
        elif age is None:
            logger.info("No GeoLite2 DB at %s. Configure maxmind_license_key for auto-download.", db_path)
        return False

    age = db_age_days(db_path)
    if age is not None and age <= max_age_days:
        logger.info("GeoLite2 DB is %.0f days old (max %d) — no update needed.", age, max_age_days)
        return False

    return download_geodb(license_key, db_path)
