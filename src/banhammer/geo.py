import ipaddress
import logging
import threading
from typing import Optional

logger = logging.getLogger("banhammer")


class GeoIPService:
    """IP geolocation with GeoLite2 (primary) and ip-api.com (fallback)."""

    def __init__(self, db_path: str | None = None, allow_http_fallback: bool = False):
        self._reader = None
        self._allow_http_fallback = allow_http_fallback
        if db_path:
            try:
                import geoip2.database
                self._reader = geoip2.database.Reader(db_path)
                logger.info("GeoLite2 database loaded: %s", db_path)
            except Exception as e:
                logger.warning("GeoLite2 database not available: %s", e)
        if not self._reader and self._allow_http_fallback:
            logger.warning(
                "SECURITY: No GeoLite2 database configured. "
                "Using ip-api.com over plaintext HTTP as fallback. "
                "Banned IPs will be sent unencrypted to a third party. "
                "Configure [geo] geoip_db_path for secure offline lookups."
            )
        elif not self._reader:
            logger.info("GeoIP disabled: no GeoLite2 database and HTTP fallback not enabled")
        self._cache: dict[str, Optional[dict]] = {}
        self._max_cache = 10000
        self._cache_lock = threading.Lock()
        self._in_flight: set[str] = set()
        self._in_flight_lock = threading.Lock()

    def lookup(self, ip: str) -> dict | None:
        """Resolve IP to geo data. Returns None for private/invalid IPs or on failure."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None

        # Not is_private and friends: 100.64.0.0/10 (carrier NAT) and multicast are none of
        # those, and would otherwise be sent to the HTTP fallback.
        if not addr.is_global or addr.is_multicast:
            return None

        # Check cache
        with self._cache_lock:
            if ip in self._cache:
                return self._cache[ip]

        # Coalesce concurrent lookups for same IP
        with self._in_flight_lock:
            if ip in self._in_flight:
                return None  # Another thread is resolving this IP; skip
            self._in_flight.add(ip)

        try:
            result = None
            transient_failure = False

            reader = self._reader
            if reader:
                try:
                    result = self._lookup_geoip2(ip, reader)
                except Exception:
                    pass

            if result is None and self._allow_http_fallback:
                try:
                    result = self._lookup_api(ip)
                except Exception:
                    # Timeout, rate limit, network: not an answer about this IP. Caching
                    # None would leave it without geo data until the next restart.
                    transient_failure = True

            if transient_failure:
                return None

            # Store in cache — re-check cap after potential eviction by another thread
            with self._cache_lock:
                if len(self._cache) >= self._max_cache:
                    for key in list(self._cache.keys())[:1000]:
                        del self._cache[key]
                if len(self._cache) < self._max_cache:
                    self._cache[ip] = result
            return result
        finally:
            with self._in_flight_lock:
                self._in_flight.discard(ip)

    def reload(self, db_path: str | None) -> None:
        """Open the GeoLite2 database (again). After a download at startup the reader
        created before it is missing or still on the old file."""
        if not db_path:
            return
        try:
            import geoip2.database
            new_reader = geoip2.database.Reader(db_path)
        except Exception as e:
            logger.warning("GeoLite2 database not available: %s", e)
            return
        old, self._reader = self._reader, new_reader
        with self._cache_lock:
            self._cache.clear()
        if old:
            old.close()
        logger.info("GeoLite2 database loaded: %s", db_path)

    def _lookup_geoip2(self, ip: str, reader=None) -> dict | None:
        resp = (reader or self._reader).city(ip)
        if resp.location.latitude is None:
            return None
        return {
            "lat": resp.location.latitude,
            "lon": resp.location.longitude,
            "country_code": resp.country.iso_code,
            "country_name": resp.country.name,
            "city": resp.city.name,
        }

    def _lookup_api(self, ip: str) -> dict | None:
        """Fallback: ip-api.com (free tier, 45 req/min).
        Note: HTTP not HTTPS — free tier only supports HTTP."""
        import httpx
        resp = httpx.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,lat,lon,countryCode,country,city"},
            timeout=5.0,
        )
        data = resp.json()
        if data.get("status") != "success":
            return None
        try:
            lat = float(data["lat"])
            lon = float(data["lon"])
        except (TypeError, ValueError, KeyError):
            return None
        if not (-90.0 <= lat <= 90.0) or not (-180.0 <= lon <= 180.0):
            return None
        return {
            "lat": lat,
            "lon": lon,
            "country_code": str(data.get("countryCode", ""))[:2],
            "country_name": str(data.get("country", ""))[:100],
            "city": str(data["city"])[:100] if data.get("city") else None,
        }

    def close(self):
        if self._reader:
            self._reader.close()
