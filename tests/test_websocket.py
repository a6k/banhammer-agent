import pytest
from starlette.websockets import WebSocketDisconnect
from fastapi.testclient import TestClient
from banhammer.api import create_app
from banhammer.db import EventDB
from banhammer.websocket import WebSocketManager

API_KEY = "bh_testapikey1234567890abcdef1234"

@pytest.fixture
def db(tmp_path):
    return EventDB(str(tmp_path / "banhammer.db"))

@pytest.fixture
def ws_manager():
    return WebSocketManager()

@pytest.fixture
def app(db, ws_manager):
    return create_app(db=db, server_id="test", api_key=API_KEY, ws_manager=ws_manager)

@pytest.fixture
def client(app):
    return TestClient(app)

def _close_code(client, url, **kwargs):
    """The server accepts the handshake and then closes with a code (4001 = bad token)."""
    with client.websocket_connect(url, **kwargs) as ws:
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_text()
    return exc.value.code


def test_websocket_rejects_invalid_token(client, ws_manager):
    assert _close_code(client, "/api/v1/ws?token=wrong") == 4001
    assert ws_manager.client_count == 0


def test_websocket_rejects_empty_token(client):
    assert _close_code(client, "/api/v1/ws") == 4001


def test_websocket_rejects_non_ascii_token(client):
    # compare_digest raises TypeError for a str with non-ASCII characters
    assert _close_code(client, "/api/v1/ws", headers={"Authorization": "Bearer k\u00e9y".encode("latin-1")}) == 4001


def test_websocket_connect_is_rate_limited(client):
    codes = []
    for _ in range(14):
        try:
            codes.append(_close_code(client, "/api/v1/ws?token=wrong"))
        except WebSocketDisconnect as exc:
            codes.append(exc.code)
    assert 4001 in codes
    assert 1008 in codes  # refused before the handshake once the limit is reached


def test_manager_refuses_client_over_limit():
    import asyncio
    from unittest.mock import AsyncMock, MagicMock
    from banhammer.websocket import MAX_WS_CLIENTS

    async def run():
        manager = WebSocketManager()
        for _ in range(MAX_WS_CLIENTS):
            assert await manager.connect(MagicMock(close=AsyncMock())) is True
        extra = MagicMock(close=AsyncMock())
        assert await manager.connect(extra) is False
        extra.close.assert_awaited_once()
        assert manager.client_count == MAX_WS_CLIENTS

    asyncio.run(run())


def test_broadcast_does_not_wait_for_one_stalled_client_after_another(monkeypatch):
    import asyncio
    import time
    from unittest.mock import AsyncMock, MagicMock
    import banhammer.websocket as wsmod

    monkeypatch.setattr(wsmod, "_SEND_TIMEOUT", 0.3)

    async def stall(_):
        await asyncio.sleep(10)

    async def run():
        manager = WebSocketManager()
        stalled = [MagicMock(send_text=stall) for _ in range(3)]
        good = MagicMock(send_text=AsyncMock())
        for c in [*stalled, good]:
            await manager.connect(c)
        start = time.monotonic()
        await manager.broadcast("t", {})
        elapsed = time.monotonic() - start
        assert elapsed < 0.6  # one timeout, not three in a row
        assert manager.client_count == 1  # stalled clients dropped
        good.send_text.assert_awaited_once()

    asyncio.run(run())

def test_websocket_connects_with_valid_token(client, ws_manager):
    with client.websocket_connect(f"/api/v1/ws?token={API_KEY}") as ws:
        assert ws_manager.client_count == 1

def test_capabilities_include_websocket(client):
    resp = client.get("/api/v1/status", headers={"Authorization": f"Bearer {API_KEY}"})
    assert "websocket" in resp.json()["capabilities"]

def test_capabilities_without_ws_manager(db):
    app = create_app(db=db, server_id="test", api_key=API_KEY, ws_manager=None)
    client = TestClient(app)
    resp = client.get("/api/v1/status", headers={"Authorization": f"Bearer {API_KEY}"})
    assert "websocket" not in resp.json()["capabilities"]
