import contextlib
import ipaddress
import json
import os
import sqlite3
import threading
import time
from pathlib import Path


def normalize_ip(ip: str) -> str:
    """Canonical text form (IPv6 compressed, lower case), so one address has one spelling."""
    try:
        return ipaddress.ip_address(ip.strip()).compressed
    except ValueError:
        return ip


class EventDB:
    """SQLite permanent storage for ban/unban events and status snapshots."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    @contextlib.contextmanager
    def _session(self):
        """A connection that commits on success, rolls back on error and is always closed.
        sqlite3's own context manager only commits or rolls back: the connection stays
        open until the garbage collector gets to it, and every call opens a new one."""
        conn = self._connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self):
        with self._lock:
            with self._session() as conn:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute(
                    """CREATE TABLE IF NOT EXISTS ban_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        type TEXT NOT NULL,
                        jail TEXT NOT NULL,
                        ip TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        lat REAL,
                        lon REAL,
                        country_code TEXT,
                        country_name TEXT,
                        city TEXT,
                        UNIQUE(type, jail, ip, timestamp)
                    )"""
                )
                conn.execute(
                    """CREATE TABLE IF NOT EXISTS status_snapshots (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        data TEXT NOT NULL,
                        created_at REAL NOT NULL
                    )"""
                )
                conn.execute(
                    """CREATE TABLE IF NOT EXISTS whitelist (
                        ip TEXT PRIMARY KEY,
                        created_at REAL NOT NULL
                    )"""
                )
                conn.execute(
                    """CREATE TABLE IF NOT EXISTS tailer_state (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        log_path TEXT NOT NULL,
                        inode INTEGER,
                        position INTEGER NOT NULL,
                        fingerprint BLOB
                    )"""
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_events_created_at ON ban_events(created_at)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_events_type ON ban_events(type)"
                )
                # Migration: add geo columns to existing DBs
                existing_cols = {
                    row[1]
                    for row in conn.execute("PRAGMA table_info(ban_events)").fetchall()
                }
                _ALLOWED_MIGRATION_COLS = {
                    "lat": "REAL", "lon": "REAL",
                    "country_code": "TEXT", "country_name": "TEXT", "city": "TEXT",
                }
                for col, col_type in _ALLOWED_MIGRATION_COLS.items():
                    if col not in existing_cols:
                        conn.execute(f"ALTER TABLE ban_events ADD COLUMN {col} {col_type}")
                # Migration: whitelist entries in canonical form (the oldest of duplicates stays)
                for ip, created_at in conn.execute(
                    "SELECT ip, created_at FROM whitelist ORDER BY created_at ASC"
                ).fetchall():
                    canonical = normalize_ip(ip)
                    if canonical != ip:
                        conn.execute("DELETE FROM whitelist WHERE ip = ?", (ip,))
                        conn.execute(
                            "INSERT OR IGNORE INTO whitelist (ip, created_at) VALUES (?, ?)",
                            (canonical, created_at),
                        )

    def _insert_with_timestamp(
        self,
        event_type: str,
        jail: str,
        ip: str,
        timestamp: str,
        created_at: float,
        *,
        lat=None,
        lon=None,
        country_code=None,
        country_name=None,
        city=None,
    ):
        """Insert a ban event with an explicit created_at — for testing only."""
        assert "PYTEST_CURRENT_TEST" in os.environ, "_insert_with_timestamp is for tests only"
        # Normalize timestamp format: replace +00:00 with Z for consistent SQLite strftime
        if timestamp.endswith("+00:00"):
            timestamp = timestamp[:-6] + "Z"
        with self._lock:
            with self._session() as conn:
                try:
                    conn.execute(
                        "INSERT INTO ban_events "
                        "(type, jail, ip, timestamp, created_at, lat, lon, country_code, country_name, city) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (event_type, jail, ip, timestamp, created_at, lat, lon, country_code, country_name, city),
                    )
                except sqlite3.IntegrityError:
                    pass  # Duplicate event, skip

    def insert_event(
        self,
        event_type: str,
        jail: str,
        ip: str,
        timestamp: str,
        *,
        lat=None,
        lon=None,
        country_code=None,
        country_name=None,
        city=None,
    ):
        # Normalize timestamp format: replace +00:00 with Z for consistent SQLite strftime
        if timestamp.endswith("+00:00"):
            timestamp = timestamp[:-6] + "Z"
        with self._lock:
            with self._session() as conn:
                try:
                    conn.execute(
                        "INSERT INTO ban_events "
                        "(type, jail, ip, timestamp, created_at, lat, lon, country_code, country_name, city) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (event_type, jail, ip, timestamp, time.time(), lat, lon, country_code, country_name, city),
                    )
                except sqlite3.IntegrityError:
                    pass  # Duplicate event, skip

    def get_tailer_state(self) -> dict | None:
        """Where the log tailer stopped, so a restart continues there."""
        with self._lock:
            with self._session() as conn:
                row = conn.execute(
                    "SELECT log_path, inode, position, fingerprint FROM tailer_state WHERE id = 1"
                ).fetchone()
        if row is None:
            return None
        return {"log_path": row[0], "inode": row[1], "position": row[2],
                "fingerprint": bytes(row[3]) if row[3] is not None else None}

    def set_tailer_state(self, state: dict):
        with self._lock:
            with self._session() as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO tailer_state (id, log_path, inode, position, fingerprint) "
                    "VALUES (1, ?, ?, ?, ?)",
                    (state["log_path"], state["inode"], state["position"], state["fingerprint"]),
                )

    def get_events(self, limit: int = 50, offset: int = 0, since_id: int = 0) -> list[dict]:
        """Newest first. With since_id only events with a larger id (inserted later)."""
        with self._lock:
            with self._session() as conn:
                rows = conn.execute(
                    "SELECT id, type, jail, ip, timestamp, lat, lon, country_code, country_name, city "
                    "FROM ban_events WHERE id > ? "
                    "ORDER BY id DESC LIMIT ? OFFSET ?",
                    (since_id, limit, offset),
                ).fetchall()
        return [
            {
                "id": r[0],
                "type": r[1],
                "jail": r[2],
                "ip": r[3],
                "timestamp": r[4],
                "lat": r[5],
                "lon": r[6],
                "country_code": r[7],
                "country_name": r[8],
                "city": r[9],
            }
            for r in rows
        ]

    def get_events_missing_geo(self, limit: int = 500, min_id: int = 0) -> list[tuple[int, str]]:
        """Return (id, ip) for events where country_code IS NULL, in batches."""
        with self._lock:
            with self._session() as conn:
                rows = conn.execute(
                    "SELECT id, ip FROM ban_events WHERE country_code IS NULL AND id > ? ORDER BY id ASC LIMIT ?",
                    (min_id, limit),
                ).fetchall()
        return [(r[0], r[1]) for r in rows]

    def update_event_geo(
        self,
        event_id: int,
        *,
        lat,
        lon,
        country_code,
        country_name,
        city,
    ):
        """Update geo fields for one event."""
        with self._lock:
            with self._session() as conn:
                conn.execute(
                    "UPDATE ban_events SET lat=?, lon=?, country_code=?, country_name=?, city=? "
                    "WHERE id=?",
                    (lat, lon, country_code, country_name, city, event_id),
                )

    def count_events(self, since_id: int = 0) -> int:
        with self._lock:
            with self._session() as conn:
                return conn.execute(
                    "SELECT COUNT(*) FROM ban_events WHERE id > ?", (since_id,)
                ).fetchone()[0]

    def top_attackers(self, limit: int = 10) -> list[dict]:
        with self._lock:
            with self._session() as conn:
                rows = conn.execute(
                    "SELECT ip, COUNT(*) as ban_count, MIN(timestamp) as first_seen, MAX(timestamp) as last_seen "
                    "FROM ban_events "
                    "WHERE type = 'ban' GROUP BY ip ORDER BY ban_count DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [
            {"ip": r[0], "ban_count": r[1], "first_seen": r[2], "last_seen": r[3]}
            for r in rows
        ]

    def timeline_buckets(self, period: str = "24h") -> list[dict]:
        """Return ban counts grouped by hour and jail for the given period."""
        hours = {"24h": 24, "7d": 7 * 24, "30d": 30 * 24}.get(period, 24)
        cutoff_time = time.time() - hours * 3600
        # Convert to ISO8601 for string comparison (SQLite sorts ISO8601 strings correctly)
        cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(cutoff_time))
        with self._lock:
            with self._session() as conn:
                rows = conn.execute(
                    "SELECT strftime('%Y-%m-%dT%H:00:00Z', timestamp) as hour, "
                    "jail, COUNT(*) as cnt "
                    "FROM ban_events WHERE type = 'ban' AND timestamp >= ? "
                    "GROUP BY hour, jail ORDER BY hour",
                    (cutoff,),
                ).fetchall()
        # Aggregate into buckets keyed by hour
        buckets: dict[str, dict] = {}
        for hour, jail, cnt in rows:
            if hour not in buckets:
                buckets[hour] = {"timestamp": hour, "total": 0, "by_jail": {}}
            buckets[hour]["total"] += cnt
            buckets[hour]["by_jail"][jail] = cnt
        return list(buckets.values())

    def bans_by_jail(self) -> dict[str, int]:
        with self._lock:
            with self._session() as conn:
                rows = conn.execute(
                    "SELECT jail, COUNT(*) FROM ban_events "
                    "WHERE type = 'ban' GROUP BY jail LIMIT 500"
                ).fetchall()
        return {r[0]: r[1] for r in rows}

    def bans_since(self, since_timestamp: float) -> int:
        with self._lock:
            with self._session() as conn:
                return conn.execute(
                    "SELECT COUNT(*) FROM ban_events WHERE type = 'ban' AND created_at >= ?",
                    (since_timestamp,),
                ).fetchone()[0]

    def countries_stats(self) -> dict:
        """Return ban counts grouped by country (geo-resolved events only)."""
        with self._lock:
            with self._session() as conn:
                rows = conn.execute(
                    "SELECT country_code, country_name, COUNT(*) as ban_count "
                    "FROM ban_events "
                    "WHERE type = 'ban' AND country_code IS NOT NULL "
                    "GROUP BY country_code, country_name "
                    "ORDER BY ban_count DESC LIMIT 1000"
                ).fetchall()
        countries = [
            {"country_code": r[0], "country_name": r[1], "ban_count": r[2]}
            for r in rows
        ]
        total_bans = sum(c["ban_count"] for c in countries)
        return {"total_bans": total_bans, "countries": countries}

    def prune(self, retention_days: int):
        cutoff = time.time() - (retention_days * 86400)
        with self._lock:
            with self._session() as conn:
                conn.execute("DELETE FROM ban_events WHERE created_at < ?", (cutoff,))

    def save_status(self, jails_data: dict):
        with self._lock:
            with self._session() as conn:
                conn.execute(
                    "INSERT INTO status_snapshots (data, created_at) VALUES (?, ?)",
                    (json.dumps(jails_data), time.time()),
                )
                # Keep only the latest snapshot
                conn.execute(
                    "DELETE FROM status_snapshots WHERE id NOT IN "
                    "(SELECT id FROM status_snapshots ORDER BY id DESC LIMIT 1)"
                )

    def get_latest_status(self) -> dict | None:
        with self._lock:
            with self._session() as conn:
                row = conn.execute(
                    "SELECT data FROM status_snapshots ORDER BY id DESC LIMIT 1"
                ).fetchone()
        if row is None:
            return None
        return json.loads(row[0])

    def size_bytes(self) -> int:
        p = Path(self.db_path)
        return p.stat().st_size if p.exists() else 0

    # --- Whitelist ---

    def whitelist_add(self, ip: str):
        """Add an IP to the whitelist (idempotent)."""
        with self._lock:
            with self._session() as conn:
                conn.execute(
                    "INSERT OR IGNORE INTO whitelist (ip, created_at) VALUES (?, ?)",
                    (normalize_ip(ip), time.time()),
                )

    def whitelist_remove(self, ip: str) -> bool:
        """Remove an IP from the whitelist. Returns True if it existed."""
        with self._lock:
            with self._session() as conn:
                cursor = conn.execute(
                    "DELETE FROM whitelist WHERE ip = ?", (normalize_ip(ip),)
                )
                return cursor.rowcount > 0

    def whitelist_list(self) -> list[str]:
        """Return all whitelisted IPs ordered by creation time (newest first)."""
        with self._lock:
            with self._session() as conn:
                rows = conn.execute(
                    "SELECT ip FROM whitelist ORDER BY created_at DESC LIMIT 10000"
                ).fetchall()
        return [r[0] for r in rows]

    def whitelist_contains(self, ip: str) -> bool:
        """Check if an IP is in the whitelist."""
        with self._lock:
            with self._session() as conn:
                row = conn.execute(
                    "SELECT 1 FROM whitelist WHERE ip = ?", (normalize_ip(ip),)
                ).fetchone()
        return row is not None
