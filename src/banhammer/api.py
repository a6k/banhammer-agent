import asyncio
import hmac
import ipaddress
import logging
import re
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field, field_validator

from banhammer import __version__
from banhammer.db import EventDB

logger = logging.getLogger("banhammer")

# fullmatch, not match with "$": "$" also matches before a trailing newline, so
# "sshd\n" would pass.
JAIL_RE = re.compile(r"[a-zA-Z0-9_-]+")

security = HTTPBearer()


def _key_matches(candidate: str, api_key: str) -> bool:
    """Constant-time comparison. Compares bytes: compare_digest raises TypeError for a
    str with non-ASCII characters, which a client can send in a header, and that would
    turn a wrong key into a 500."""
    return hmac.compare_digest(candidate.encode("utf-8"), api_key.encode("utf-8"))


def _get_version() -> str:
    # Der laufende Code, nicht die Metadaten der Installation: bei einer editierbaren
    # Installation bleiben die nach einem git pull auf dem alten Stand.
    return __version__


def _get_client_ip(request: Request) -> str:
    """Use X-Real-IP when behind a reverse proxy on loopback, validated."""
    peer = request.client.host if request.client else "unknown"
    if peer in ("127.0.0.1", "::1"):
        raw = request.headers.get("X-Real-IP", "")
        try:
            ipaddress.ip_address(raw)
            return raw
        except ValueError:
            return peer
    return peer


class BulkUnbanEntry(BaseModel):
    ip: str
    jail: str

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ValueError("Invalid IP address format")
        return v

    @field_validator("jail")
    @classmethod
    def validate_jail(cls, v: str) -> str:
        if not v or not JAIL_RE.fullmatch(v):
            raise ValueError("Invalid jail name format")
        return v


class BulkUnbanRequest(BaseModel):
    entries: list[BulkUnbanEntry] = Field(..., max_length=25)


class WhitelistRequest(BaseModel):
    ip: str

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        try:
            return ipaddress.ip_address(v).compressed
        except ValueError:
            raise ValueError("Invalid IP address format")


class UnbanRequest(BaseModel):
    ip: str
    jail: str

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ValueError("Invalid IP address format")
        return v

    @field_validator("jail")
    @classmethod
    def validate_jail(cls, v: str) -> str:
        if not v or not JAIL_RE.fullmatch(v):
            raise ValueError("Invalid jail name format")
        return v


class RateLimiter:
    """Simple per-IP rate limiter using a sliding window."""

    def __init__(self, max_requests: int = 10, window_seconds: float = 1.0):
        self.max_requests = max_requests
        self.window = window_seconds
        self._requests: dict[str, list[float]] = {}
        self._lock = threading.Lock()
        self._check_count = 0

    def check(self, client_ip: str) -> bool:
        with self._lock:
            now = time.time()
            self._check_count += 1

            # Periodic cleanup every 100 checks
            if self._check_count % 100 == 0:
                stale = [k for k, v in self._requests.items()
                         if not v or (now - v[-1]) >= self.window]
                for k in stale:
                    del self._requests[k]

                # Hard cap to prevent unbounded growth
                if len(self._requests) > 10000:
                    # Emergency prune: remove oldest half
                    sorted_ips = sorted(self._requests.keys(),
                                        key=lambda k: self._requests[k][-1] if self._requests[k] else 0)
                    for k in sorted_ips[:5000]:
                        del self._requests[k]

            window = self._requests.get(client_ip, [])
            window = [t for t in window if now - t < self.window]
            if len(window) >= self.max_requests:
                self._requests[client_ip] = window
                return False
            window.append(now)
            self._requests[client_ip] = window
            return True


BULK_UNBAN_WORKERS = 4
BULK_UNBAN_DEADLINE = 15.0  # seconds; stays below the app's 20 s request timeout


def _do_bulk_unban(entries, poller_ref, deadline: float = BULK_UNBAN_DEADLINE):
    """Unban entries in parallel. Entries not started before the deadline come back as
    "not processed", so the caller always gets a result per entry instead of a timeout."""
    stop_at = time.monotonic() + deadline

    def one(entry):
        base = {"ip": entry.ip, "jail": entry.jail}
        if poller_ref is None:
            return {**base, "success": False, "error": "poller not available"}
        remaining = stop_at - time.monotonic()
        if remaining <= 0:
            return {**base, "success": False, "error": "not processed"}
        try:
            result = subprocess.run(
                poller_ref.build_cmd("set", entry.jail, "unbanip", entry.ip),
                capture_output=True, text=True, timeout=max(1.0, min(10.0, remaining)),
            )
            if result.returncode != 0:
                logger.warning("Bulk unban failed for %s in %s (rc=%d)", entry.ip, entry.jail, result.returncode)
                return {**base, "success": False, "error": "unban failed"}
            return {**base, "success": True}
        except Exception as e:
            logger.warning("Bulk unban error for %s in %s: %s", entry.ip, entry.jail, type(e).__name__)
            return {**base, "success": False, "error": "command error"}

    with ThreadPoolExecutor(max_workers=BULK_UNBAN_WORKERS) as pool:
        return list(pool.map(one, entries))


def resolve_server_location(geo_service) -> "dict | None":
    """Resolve the server's own public IP and look up its geo location.
    Runs synchronously — call via asyncio.to_thread() to avoid blocking
    the event loop."""
    try:
        import httpx as _httpx
        resp = _httpx.get("https://api.ipify.org", timeout=5.0)
        public_ip = resp.text.strip()
        ipaddress.ip_address(public_ip)  # validate before use
        location = geo_service.lookup(public_ip)
        if location:
            logger.info("Server location resolved (%s)", location.get("city"))
        return location
    except Exception:
        logger.debug("Could not resolve server location")
        return None


def create_app(
    db: EventDB,
    server_id: str,
    api_key: str,
    poller=None,
    path_prefix: str = "",
    geo_service=None,
    ws_manager=None,
    server_location: "dict | None" = None,
) -> FastAPI:
    app = FastAPI(title="BanHammer Agent", docs_url=None, redoc_url=None)
    prefix = path_prefix.rstrip("/") if path_prefix else ""

    _server_location = server_location
    rate_limiter = RateLimiter(max_requests=10, window_seconds=1.0)

    caps = ["geo", "timeline", "countries", "whitelist", "bulk_unban"]
    if ws_manager is not None:
        caps.append("websocket")

    def verify_api_key(credentials: HTTPAuthorizationCredentials = Depends(security)):
        # HIGH-3: Use constant-time comparison for API key
        if not _key_matches(credentials.credentials, api_key):
            raise HTTPException(status_code=401, detail="Invalid API key")
        return credentials

    @app.middleware("http")
    async def rate_limit_middleware(request: Request, call_next):
        # HIGH-1: Use X-Real-IP behind reverse proxy
        client_ip = _get_client_ip(request)
        if not rate_limiter.check(client_ip):
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded"},
            )
        return await call_next(request)

    @app.get(f"{prefix}/api/v1/health")
    async def health():
        # HIGH-2: Only return status, no hostname/version
        return {"status": "ok"}

    @app.get(f"{prefix}/api/v1/status")
    async def status(_=Depends(verify_api_key)):
        latest = await asyncio.to_thread(db.get_latest_status)
        result = {
            "server_id": server_id,
            "version": _get_version(),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "jails": latest or {},
            "capabilities": caps,
        }
        if _server_location:
            result["server_lat"] = _server_location["lat"]
            result["server_lon"] = _server_location["lon"]
        return result

    @app.get(f"{prefix}/api/v1/events")
    async def events(
        limit: Annotated[int, Query(ge=1, le=500)] = 50,
        offset: Annotated[int, Query(ge=0, le=10_000)] = 0,
        since_id: Annotated[int, Query(ge=0)] = 0,
        _=Depends(verify_api_key),
    ):
        total = await asyncio.to_thread(db.count_events, since_id)
        event_list = await asyncio.to_thread(
            db.get_events, limit=limit, offset=offset, since_id=since_id
        )
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "events": event_list,
        }

    @app.get(f"{prefix}/api/v1/stats")
    async def stats(_=Depends(verify_api_key)):
        now = time.time()
        return {
            "top_attackers": await asyncio.to_thread(db.top_attackers, limit=10),
            "bans_by_jail": await asyncio.to_thread(db.bans_by_jail),
            "total_bans_24h": await asyncio.to_thread(db.bans_since, now - 86400),
            "total_bans_7d": await asyncio.to_thread(db.bans_since, now - 7 * 86400),
        }

    @app.get(f"{prefix}/api/v1/whitelist")
    async def whitelist_list_endpoint(_=Depends(verify_api_key)):
        ips = await asyncio.to_thread(db.whitelist_list)
        return {"ips": ips}

    @app.post(f"{prefix}/api/v1/whitelist")
    async def whitelist_add_endpoint(req: WhitelistRequest, _=Depends(verify_api_key)):
        await asyncio.to_thread(db.whitelist_add, req.ip)
        if poller:
            def _apply_whitelist_add(ip, poller_ref):
                try:
                    # Under the lock the agent's periodic re-set of the whitelist uses too.
                    with poller_ref.ignore_lock:
                        latest = db.get_latest_status()
                        jails = poller_ref.get_jail_list()
                        for jail in jails:
                            # Only unban if IP is actually banned in this jail
                            jail_status = (latest or {}).get(jail, {})
                            banned_ips = jail_status.get("banned_ips", [])
                            if ip in banned_ips:
                                subprocess.run(
                                    poller_ref.build_cmd("set", jail, "unbanip", ip),
                                    capture_output=True, text=True, timeout=10,
                                )
                            # Always add to ignore list for all jails
                            subprocess.run(
                                poller_ref.build_cmd("set", jail, "addignoreip", ip),
                                capture_output=True, text=True, timeout=10,
                            )
                except Exception:
                    logger.warning("Failed to apply whitelist to fail2ban for %s", ip)
            try:
                await asyncio.wait_for(
                    asyncio.to_thread(_apply_whitelist_add, req.ip, poller),
                    timeout=60.0,
                )
            except asyncio.TimeoutError:
                logger.warning(
                    "Whitelist apply to fail2ban timed out for %s — "
                    "IP is saved in DB whitelist but may not be fully applied to all jails",
                    req.ip,
                )
        return {"status": "ok"}

    @app.delete(f"{prefix}/api/v1/whitelist/{{ip}}")
    async def whitelist_delete_endpoint(ip: str, _=Depends(verify_api_key)):
        try:
            ip = ipaddress.ip_address(ip).compressed
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid IP address format")
        removed = await asyncio.to_thread(db.whitelist_remove, ip)
        if not removed:
            raise HTTPException(status_code=404, detail="IP not in whitelist")
        if poller:
            def _apply_whitelist_delete(ip_addr, poller_ref):
                try:
                    with poller_ref.ignore_lock:
                        jails = poller_ref.get_jail_list()
                        for jail in jails:
                            subprocess.run(
                                poller_ref.build_cmd("set", jail, "delignoreip", ip_addr),
                                capture_output=True, text=True, timeout=10,
                            )
                except Exception:
                    logger.warning("Failed to remove whitelist from fail2ban for %s", ip_addr)
            try:
                await asyncio.wait_for(
                    asyncio.to_thread(_apply_whitelist_delete, ip, poller),
                    timeout=60.0,
                )
            except asyncio.TimeoutError:
                logger.warning(
                    "Whitelist delete from fail2ban timed out for %s — "
                    "IP is removed from DB whitelist but may still be in some jail ignore lists",
                    ip,
                )
        return {"status": "ok"}

    @app.get(f"{prefix}/api/v1/stats/countries")
    async def countries(_=Depends(verify_api_key)):
        return await asyncio.to_thread(db.countries_stats)

    @app.get(f"{prefix}/api/v1/stats/timeline")
    async def timeline(
        period: Annotated[str, Query(pattern="^(24h|7d|30d)$")] = "24h",
        _=Depends(verify_api_key),
    ):
        buckets = await asyncio.to_thread(db.timeline_buckets, period=period)
        return {"period": period, "buckets": buckets}

    @app.post(f"{prefix}/api/v1/unban/bulk")
    async def unban_bulk(req: BulkUnbanRequest, _=Depends(verify_api_key)):
        try:
            results = await asyncio.wait_for(
                asyncio.to_thread(_do_bulk_unban, req.entries, poller),
                timeout=30.0,
            )
        except asyncio.TimeoutError:
            raise HTTPException(status_code=504, detail="Bulk unban timed out")
        return {"results": results}

    @app.post(f"{prefix}/api/v1/unban")
    async def unban(req: UnbanRequest, _=Depends(verify_api_key)):
        if poller is None:
            raise HTTPException(status_code=503, detail="Poller not available")
        def _do():
            return subprocess.run(
                poller.build_cmd("set", req.jail, "unbanip", req.ip),
                capture_output=True, text=True, timeout=10,
            )
        try:
            result = await asyncio.to_thread(_do)
            if result.returncode != 0:
                # HIGH-5: Don't reflect fail2ban-client stderr to caller
                logger.warning("Unban failed: %s", result.stderr.strip() or result.stdout.strip())
                raise HTTPException(
                    status_code=400,
                    detail="Unban command failed. Check server logs.",
                )
            return {"status": "ok", "message": f"{req.ip} unbanned from {req.jail}"}
        except subprocess.TimeoutExpired:
            raise HTTPException(status_code=504, detail="fail2ban-client timed out")
        except FileNotFoundError:
            raise HTTPException(status_code=503, detail="fail2ban-client not found")

    @app.websocket(f"{prefix}/api/v1/ws")
    async def websocket_endpoint(websocket: WebSocket, token: str = ""):
        # The HTTP middleware does not see WebSocket connections, so the rate limit is
        # applied here, before the handshake. Without it the key could be guessed on
        # this endpoint without any limit.
        if not rate_limiter.check(_get_client_ip(websocket)):
            await websocket.close(code=1008)
            return
        await websocket.accept()
        # Prefer Authorization header over query parameter to avoid token in proxy logs
        auth_header = websocket.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            effective_token = auth_header[7:]
        else:
            effective_token = token
            if token:
                logger.warning(
                    "WebSocket token via query parameter is deprecated and will be removed "
                    "in a future version — use Authorization: Bearer header instead"
                )
        if not effective_token or not _key_matches(effective_token, api_key):
            await websocket.close(code=4001, reason="Invalid token")
            return
        if ws_manager is None:
            await websocket.close(code=4002, reason="WebSocket not available")
            return
        if not await ws_manager.connect(websocket):
            return
        try:
            while True:
                data = await websocket.receive()
                if data.get("type") == "websocket.disconnect":
                    break
        except WebSocketDisconnect:
            pass
        except Exception as e:
            logger.warning("WebSocket receive error: %s", e)
        finally:
            await ws_manager.disconnect(websocket)

    return app
