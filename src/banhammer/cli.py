import argparse
import asyncio
import logging
import os
import re
import secrets
import signal
import socket
import sys
import tempfile
import textwrap
import time
from datetime import datetime, timezone
from pathlib import Path

import uvicorn

from banhammer.api import create_app, resolve_server_location
from banhammer.config import load_config
from banhammer.db import EventDB
from banhammer.geo import GeoIPService
from banhammer.log_tailer import LogTailer
from banhammer.poller import Poller
from banhammer.geodb_updater import check_and_update, db_age_days, download_geodb
from banhammer.websocket import WebSocketManager

logger = logging.getLogger("banhammer")

DEFAULT_CONFIG_PATH = "/etc/banhammer/config.toml"
CONFIG_DIR = Path("/etc/banhammer")
DATA_DIR = Path("/var/lib/banhammer")


_TOKEN_IN_URL = re.compile(r"([?&](?:token|license_key)=)[^&\s\"']+")


class _RedactSecrets(logging.Filter):
    """uvicorn logs the full path with query string when a WebSocket connects, so a
    client that still sends ?token=KEY would put the API key into the journal."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            return True
        redacted = _TOKEN_IN_URL.sub(r"\1***", message)
        if redacted != message:
            record.msg, record.args = redacted, ()
        return True


def setup_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )
    # httpx logs every request URL at INFO, and the MaxMind URL carries the license key.
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        logging.getLogger(name).addFilter(_RedactSecrets())


GEODB_MAX_AGE_DAYS = 30
GEODB_CHECK_INTERVAL = 86400  # seconds between checks while the file is fresh
GEODB_RETRY_INTERVAL = 3600  # seconds until the next try after a failed download
MAX_EVENTS_PER_CYCLE = 500
LIVE_EVENT_MAX_AGE = 120  # seconds


class Agent:
    def __init__(self, config: dict):
        self.config = config
        self.running = False
        self.db = EventDB(config["storage"]["db_path"])
        self.tailer = LogTailer(config["fail2ban"]["log_path"], state=self.db.get_tailer_state())
        self.poller = Poller(
            config["fail2ban"]["client_path"],
            use_sudo=config["fail2ban"].get("use_sudo", False),
        )
        geo_config = config.get("geo", {})
        self.geo = GeoIPService(
            db_path=geo_config.get("geoip_db_path"),
            allow_http_fallback=geo_config.get("allow_http_fallback", False),
        )
        self.server_id = config["agent"]["server_id"]
        self._last_poll = 0.0
        self._last_whitelist_sync = 0.0
        self._saved_tailer_state = None
        self.ws_manager = WebSocketManager()
        self._loop = None

    def _monitor_once(self):
        """Run one monitoring cycle: tail log + poll fail2ban."""
        now = time.time()
        poll_interval = self.config["agent"]["poll_interval"]

        # Tail log for new ban/unban events
        events = self.tailer.poll()
        handled = 0
        for event in events:
            # After a long pause the log holds many events at once. A cycle takes at most
            # MAX_EVENTS_PER_CYCLE of them (a lookup for each new IP takes time); the rest
            # follows in the next cycles, because the tailer's position moves line by line.
            handled += 1
            if handled > MAX_EVENTS_PER_CYCLE:
                break
            # Skip events for whitelisted IPs
            if self.db.whitelist_contains(event["ip"]):
                continue
            geo = self.geo.lookup(event["ip"])
            geo_kwargs = {}
            if geo:
                geo_kwargs = {
                    "lat": geo["lat"], "lon": geo["lon"],
                    "country_code": geo["country_code"],
                    "country_name": geo["country_name"],
                    "city": geo["city"],
                }
            self.db.insert_event(
                event_type=event["type"],
                jail=event["jail"],
                ip=event["ip"],
                timestamp=event["timestamp"].isoformat(),
                **geo_kwargs,
            )
            # Broadcast new event via WebSocket. Not what was caught up from before a
            # pause: the app would show it as if it had just happened.
            age = (datetime.now(timezone.utc) - event["timestamp"]).total_seconds()
            if self._loop and age < LIVE_EVENT_MAX_AGE:
                event_data = {
                    "type": event["type"],
                    "jail": event["jail"],
                    "ip": event["ip"],
                    "timestamp": event["timestamp"].isoformat(),
                }
                if geo:
                    event_data.update(geo)
                asyncio.run_coroutine_threadsafe(
                    self.ws_manager.broadcast("ban_event", event_data), self._loop
                )
        events.close()
        self._save_tailer_state()

        # Poll fail2ban-client periodically. The time is taken before the attempt: when
        # fail2ban-client fails, the next try comes after poll_interval, not after one
        # second (that was 85000 failed calls and log lines a day).
        if now - self._last_poll >= poll_interval:
            self._last_poll = now
            try:
                jails = self.poller.poll(with_details=False)
                # Strip ip_details before storing and broadcasting — may contain
                # usernames/password fragments from failed SSH logins (data minimization).
                safe_jails = {
                    jail: {k: v for k, v in data.items() if k != "ip_details"}
                    for jail, data in jails.items()
                }
                self.db.save_status(safe_jails)
                if self._loop:
                    asyncio.run_coroutine_threadsafe(
                        self.ws_manager.broadcast("status_update", safe_jails), self._loop
                    )
            except Exception:
                logger.warning("Polling fail2ban-client failed", exc_info=True)

            # Prune old events
            retention_days = self.config["storage"]["retention_days"]
            self.db.prune(retention_days)

        # fail2ban keeps `addignoreip` only until it restarts, so the whitelist is set
        # again in every jail: in the first cycle after start, then at an interval.
        sync_interval = self.config["agent"].get("whitelist_sync_interval", 600)
        if now - self._last_whitelist_sync >= sync_interval:
            self._last_whitelist_sync = now
            self._sync_whitelist()

    def _save_tailer_state(self):
        """Remember where the tailer is, so a restart continues there instead of at the end."""
        state = self.tailer.state()
        if state == self._saved_tailer_state:
            return
        try:
            self.db.set_tailer_state(state)
            self._saved_tailer_state = state
        except Exception:
            logger.warning("Could not save the log position", exc_info=True)

    def _sync_whitelist(self):
        try:
            ips = self.db.whitelist_list()
            if not ips:
                return
            done, failed = self.poller.apply_whitelist(ips, is_listed=self.db.whitelist_contains)
            if failed:
                logger.warning("Whitelist set in fail2ban: %d calls worked, %d failed", done, failed)
        except Exception:
            logger.warning("Setting the whitelist in fail2ban failed", exc_info=True)

    async def _geodb_refresh_loop(self, db_path: str, license_key: str):
        """Keep the GeoLite2 file current while the agent runs. The check at startup alone
        leaves an agent that runs for months on an old file. The download runs in a thread,
        so it does not hold up the monitoring."""
        age = db_age_days(db_path)
        delay = GEODB_CHECK_INTERVAL if age is not None and age <= GEODB_MAX_AGE_DAYS else GEODB_RETRY_INTERVAL
        while True:
            await asyncio.sleep(delay)
            age = db_age_days(db_path)
            if age is not None and age <= GEODB_MAX_AGE_DAYS:
                delay = GEODB_CHECK_INTERVAL
                continue
            ok = await asyncio.to_thread(download_geodb, license_key, db_path)
            if ok:
                await asyncio.to_thread(self.geo.reload, db_path)
                delay = GEODB_CHECK_INTERVAL
            else:
                delay = GEODB_RETRY_INTERVAL

    async def _monitoring_loop(self):
        """Async monitoring loop that runs blocking calls in a thread."""
        logger.info("Monitoring loop started (server_id=%s)", self.server_id)
        while self.running:
            try:
                await asyncio.to_thread(self._monitor_once)
            except Exception:
                logger.warning("Monitoring cycle failed", exc_info=True)
            await asyncio.sleep(1)
        logger.info("Monitoring loop stopped")

    async def run_async(self):
        """Start monitoring loop + FastAPI server concurrently."""
        self.running = True
        self._loop = asyncio.get_running_loop()

        # Auto-update GeoLite2 DB if needed
        geo_config = self.config.get("geo", {})
        db_path = geo_config.get("geoip_db_path")
        license_key = geo_config.get("maxmind_license_key")
        if db_path:
            updated = await asyncio.to_thread(check_and_update, db_path, license_key)
            if updated:
                # The reader opened in __init__ is missing (first download) or still
                # on the old file.
                await asyncio.to_thread(self.geo.reload, db_path)

        # Resolve server location in a thread to avoid blocking the event loop.
        # Only run if a geo backend is available (a GeoLite2 reader, or the opt-in
        # HTTP fallback) — avoids an outbound request to api.ipify.org when none is
        # configured. Without this the map has no server marker on hosts that use
        # the fallback.
        server_location = None
        if self.geo and (self.geo._reader is not None or self.geo._allow_http_fallback):
            server_location = await asyncio.to_thread(resolve_server_location, self.geo)

        # Create FastAPI app
        app = create_app(
            db=self.db,
            server_id=self.server_id,
            api_key=self.config["api"]["api_key"],
            poller=self.poller,
            path_prefix=self.config["api"].get("path_prefix", ""),
            geo_service=self.geo,
            ws_manager=self.ws_manager,
            server_location=server_location,
        )

        # Configure uvicorn
        uvicorn_config = uvicorn.Config(
            app=app,
            host=self.config["api"]["bind"],
            port=self.config["api"]["port"],
            log_level="info",
            access_log=False,
            server_header=False,
            date_header=False,
        )

        # Add TLS if configured
        tls_cert = self.config["api"].get("tls_cert")
        tls_key = self.config["api"].get("tls_key")
        if tls_cert and tls_key:
            uvicorn_config.ssl_certfile = tls_cert
            uvicorn_config.ssl_keyfile = tls_key

        server = uvicorn.Server(uvicorn_config)

        # Handle shutdown signals
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, lambda s=server: self._shutdown(s))

        logger.info(
            "API server starting on %s:%d",
            self.config["api"]["bind"],
            self.config["api"]["port"],
        )

        # Run both concurrently
        geodb_task = None
        if db_path and license_key:
            geodb_task = asyncio.create_task(self._geodb_refresh_loop(db_path, license_key))
        try:
            await asyncio.gather(
                self._monitoring_loop(),
                server.serve(),
            )
        finally:
            if geodb_task:
                geodb_task.cancel()

    def _shutdown(self, server):
        if not self.running:
            return  # Already shutting down — prevent double geo.close() on double signal
        logger.info("Shutdown signal received")
        self.running = False
        self.geo.close()
        server.should_exit = True

    def run(self):
        """Synchronous entry point."""
        asyncio.run(self.run_async())


def cmd_run(args):
    config = load_config(args.config)
    setup_logging()
    agent = Agent(config)
    agent.run()


# Everything below is written into a TOML file, so every value is checked against a
# strict pattern instead of being escaped.
_API_KEY_RE = re.compile(r"bh_[A-Za-z0-9]{16,64}")
_PREFIX_RE = re.compile(r"/[A-Za-z0-9]{6,32}")
_SERVER_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
_PATH_RE = re.compile(r"/[A-Za-z0-9._/-]{1,200}")


def _option(args, name: str, env: str):
    """A value from the command line, else from the environment, else None.

    Secrets are meant to arrive through the environment: a command line is visible to
    every user in the process list."""
    value = getattr(args, name, None)
    if isinstance(value, str) and value:
        return value
    return os.environ.get(env) or None


def _checked(value: str, pattern, what: str, secret: bool = False) -> str:
    # fullmatch: "$" in a pattern also matches before a trailing newline, which would
    # break the TOML string it is written into. A secret is never echoed.
    if not pattern.fullmatch(value):
        shown = "(not shown)" if secret else repr(value)
        print(f"Invalid {what}: {shown}", file=sys.stderr)
        sys.exit(2)
    return value


def cmd_init(args):
    config_dir = CONFIG_DIR
    config_file = config_dir / "config.toml"
    data_dir = DATA_DIR

    if config_file.exists():
        print(f"Config already exists: {config_file}")
        return

    # Credentials can be supplied (BANHAMMER_API_KEY, BANHAMMER_PATH_PREFIX), so that a
    # reinstall keeps the key the app already knows. Otherwise they are generated.
    api_key = _option(args, "api_key", "BANHAMMER_API_KEY") or "bh_" + secrets.token_hex(16)
    path_prefix = _option(args, "path_prefix", "BANHAMMER_PATH_PREFIX") or "/" + secrets.token_hex(6)
    if not path_prefix.startswith("/"):
        path_prefix = "/" + path_prefix
    server_id = _option(args, "server_id", "BANHAMMER_SERVER_ID") or socket.gethostname()
    client_path = getattr(args, "fail2ban_client", None) or "/usr/bin/fail2ban-client"
    _checked(api_key, _API_KEY_RE, "API key (expected bh_ and 16-64 letters or digits)", secret=True)
    _checked(path_prefix, _PREFIX_RE, "path prefix (expected / and 6-32 letters or digits)")
    _checked(server_id, _SERVER_ID_RE, "server id")
    _checked(client_path, _PATH_RE, "fail2ban-client path")
    use_sudo = bool(getattr(args, "use_sudo", False))
    http_fallback = bool(getattr(args, "allow_http_fallback", False))

    config_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    lines = [
        "[api]",
        'bind = "127.0.0.1"',
        "port = 8443",
        f'api_key = "{api_key}"',
        f'path_prefix = "{path_prefix}"',
        '# tls_cert = "/etc/banhammer/cert.pem"',
        '# tls_key = "/etc/banhammer/key.pem"',
        "",
        "[agent]",
        f'server_id = "{server_id}"',
        "poll_interval = 60",
        "",
        "[fail2ban]",
        'log_path = "/var/log/fail2ban.log"',
        f'client_path = "{client_path}"',
    ]
    if use_sudo:
        lines.append("use_sudo = true")
    lines += [
        "",
        "[storage]",
        'db_path = "/var/lib/banhammer/banhammer.db"',
        "retention_days = 90",
    ]
    if http_fallback:
        lines += ["", "[geo]", "allow_http_fallback = true"]
    config_content = "\n".join(lines) + "\n"

    # Write atomically: set permissions before content to avoid a window
    # where the file is world-readable (write_text uses umask-derived perms).
    fd, tmp_path = tempfile.mkstemp(dir=config_dir)
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(config_content)
        os.replace(tmp_path, config_file)
    except Exception:
        os.unlink(tmp_path)
        raise
    print(f"Config written to {config_file}")
    print(f"Data directory: {data_dir}")
    print(f"API key and path prefix written to {config_file} (readable only by its owner).")
    print("Show them with: banhammer-agent show-key")
    print("Start the agent with: banhammer-agent run")


def cmd_show_key(args):
    """Print what the app needs: the path prefix, the API key and, given a domain, the URL."""
    try:
        config = load_config(args.config)
    except PermissionError:
        print(f"Cannot read {args.config}. Run this command with sudo.", file=sys.stderr)
        sys.exit(1)
    except FileNotFoundError:
        print(f"No configuration at {args.config}. Run: banhammer-agent init", file=sys.stderr)
        sys.exit(1)

    api_key = config["api"]["api_key"]
    path_prefix = config["api"].get("path_prefix", "")
    field = getattr(args, "field", None)
    if field == "api_key":
        print(api_key)
        return
    if field == "path_prefix":
        print(path_prefix)
        return

    domain = getattr(args, "domain", None)
    if domain:
        _checked(domain, re.compile(r"[A-Za-z0-9.-]{1,253}"), "domain")
        print(f"URL:      https://{domain}{path_prefix}")
    else:
        print(f"Path prefix: {path_prefix}")
    print(f"API key:  {api_key}")


def cmd_status(args):
    config = load_config(args.config)
    if not os.path.exists(config["storage"]["db_path"]):
        # Opening it would create it, and run as root that leaves a database the
        # service user cannot write.
        print(f"No database yet at {config['storage']['db_path']}. Start the agent first.")
        return
    db = EventDB(config["storage"]["db_path"])

    event_count = db.count_events()
    db_size = db.size_bytes()
    server_id = config["agent"]["server_id"]
    bind = config["api"]["bind"]
    port = config["api"]["port"]

    print(f"Server ID: {server_id}")
    print(f"Events in DB: {event_count}")
    print(f"DB size: {db_size / 1024:.1f} KB")
    print(f"API: {bind}:{port}")


def cmd_backfill(args):
    """Backfill geo data for existing events missing geo info."""
    config = load_config(args.config)
    setup_logging()
    db_inst = EventDB(config["storage"]["db_path"])
    geo_config = config.get("geo", {})
    geo = GeoIPService(
        db_path=geo_config.get("geoip_db_path"),
        allow_http_fallback=geo_config.get("allow_http_fallback", False),
    )

    # Process in batches with cursor-based pagination to avoid OOM and skipping
    BATCH = 500
    total = 0
    updated = 0
    cursor = 0
    while True:
        rows = db_inst.get_events_missing_geo(limit=BATCH, min_id=cursor)
        if not rows:
            break
        total += len(rows)
        logger.info("Processing batch of %d events (%d total so far)", len(rows), total)
        for event_id, ip in rows:
            result = geo.lookup(ip)
            if result:
                db_inst.update_event_geo(
                    event_id, lat=result["lat"], lon=result["lon"],
                    country_code=result["country_code"],
                    country_name=result["country_name"], city=result["city"],
                )
                updated += 1
            cursor = max(cursor, event_id)

    logger.info("Backfill complete: %d/%d events enriched", updated, total)
    print(f"Backfill complete: {updated}/{total} events enriched with geo data")


def cmd_update_geodb(args):
    config = load_config(args.config)
    setup_logging()
    geo_config = config.get("geo", {})
    db_path = geo_config.get("geoip_db_path")
    license_key = geo_config.get("maxmind_license_key")
    if not db_path:
        print("Error: geo.geoip_db_path not configured", file=sys.stderr)
        sys.exit(1)
    if not license_key:
        print("Error: geo.maxmind_license_key not configured", file=sys.stderr)
        sys.exit(1)
    if download_geodb(license_key, db_path):
        print(f"GeoLite2 database updated: {db_path}")
    else:
        print("Failed to update GeoLite2 database", file=sys.stderr)
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        prog="banhammer-agent",
        description="BanHammer Agent — Fail2Ban monitor + API",
    )
    parser.add_argument(
        "-c", "--config",
        default=DEFAULT_CONFIG_PATH,
        help=f"Config file path (default: {DEFAULT_CONFIG_PATH})",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("run", help="Start monitoring + API server")
    init_parser = subparsers.add_parser("init", help="Initialize configuration")
    init_parser.add_argument("--server-id", help="Name of this server (default: hostname; env BANHAMMER_SERVER_ID)")
    init_parser.add_argument("--use-sudo", action="store_true", help="Call fail2ban-client through sudo")
    init_parser.add_argument("--allow-http-fallback", action="store_true",
                             help="Allow the ip-api.com geo fallback (sends banned IPs unencrypted)")
    init_parser.add_argument("--fail2ban-client", help="Path to fail2ban-client")
    # The API key and the path prefix are read from BANHAMMER_API_KEY and
    # BANHAMMER_PATH_PREFIX when set, and generated otherwise.
    show_parser = subparsers.add_parser("show-key", help="Show the API key and path prefix the app needs")
    show_parser.add_argument("--domain", help="Print the full URL for this domain")
    show_parser.add_argument("--field", choices=["api_key", "path_prefix"], help="Print only this value")
    subparsers.add_parser("status", help="Show agent status")
    subparsers.add_parser("backfill-geo", help="Backfill geo data for existing events")
    subparsers.add_parser("update-geodb", help="Download/update GeoLite2 database")

    args = parser.parse_args()

    commands = {
        "run": cmd_run,
        "init": cmd_init,
        "show-key": cmd_show_key,
        "status": cmd_status,
        "backfill-geo": cmd_backfill,
        "update-geodb": cmd_update_geodb,
    }
    commands[args.command](args)


if __name__ == "__main__":
    main()
