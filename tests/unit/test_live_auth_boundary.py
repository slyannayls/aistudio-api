"""Offline Live WebSocket auth tests against the unchanged HTTP auth contract."""

from __future__ import annotations

import json
import socket
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import urlencode

import httpx
import pytest
from fastapi import HTTPException, Request

from aistudio_api.api import dependencies, routes_live
from aistudio_api.config import settings
from aistudio_api.infrastructure.gateway.model_defaults import (
    get_configured_api_keys,
    invalidate_config_cache,
)
from aistudio_api.infrastructure.gateway.session import SessionContext

_WS_PATH = (
    "/ws/google.ai.generativelanguage.v1beta."
    "GenerativeService.BidiGenerateContent"
)
_CONFIG_KEY = "offline-config-key"
_RUNTIME_KEY = "offline-runtime-key"
_ADMIN_KEY = "offline-admin-password"


@pytest.fixture
def configure_auth(monkeypatch, tmp_path, isolate_test_config):
    """Exercise the real YAML key loader, with no repository config or credentials."""
    config_file = tmp_path / "live-auth.yaml"

    def configure(*, keys=(_CONFIG_KEY,), runtime_keys=(), password=None):
        # JSON is valid YAML and supports both string and structured key entries.
        config_file.write_text(json.dumps({"api_keys": list(keys)}), encoding="utf-8")
        monkeypatch.setenv("AISTUDIO_CONFIG_FILE", str(config_file))
        monkeypatch.setattr(settings, "api_keys", frozenset(runtime_keys))
        monkeypatch.setattr(settings, "web_password", password)
        invalidate_config_cache()

    yield configure
    invalidate_config_cache()


@pytest.fixture
async def offline_live(monkeypatch):
    """Fake upstream I/O after asyncio has created its local wakeup sockets."""

    def blocked(*args, **kwargs):
        raise AssertionError("Live auth tests must not perform network I/O")

    with monkeypatch.context() as patcher:
        patcher.setattr(socket, "create_connection", blocked)
        patcher.setattr(socket.socket, "connect", blocked)
        patcher.setattr(socket.socket, "connect_ex", blocked)
        patcher.setattr(httpx.AsyncClient, "send", blocked)

        ctx = SessionContext(cookies={"SAPISID": "offline-fake-cookie"})
        ensure = AsyncMock(return_value=ctx)
        signer = AsyncMock(return_value="!offline-fake-proof")
        session = SimpleNamespace(
            ensure_ready=AsyncMock(return_value=ctx), generate_snapshot=signer
        )
        bridge = SimpleNamespace(
            open_and_send_setup=AsyncMock(),
            send_client_message=AsyncMock(),
            read_server_messages=AsyncMock(),
            close=AsyncMock(),
        )
        bridge_factory = MagicMock(return_value=bridge)
        patcher.setattr(routes_live, "ensure_active_account", ensure)
        patcher.setattr(
            routes_live.runtime_state, "client", SimpleNamespace(session=session)
        )
        patcher.setattr(routes_live, "WebChannelBidiBridge", bridge_factory)
        yield SimpleNamespace(
            ensure=ensure,
            signer=signer,
            session=session,
            bridge=bridge,
            bridge_factory=bridge_factory,
        )


def _scope(query=None, headers=None):
    return {
        "type": "websocket",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "scheme": "ws",
        "server": ("offline.test", 80),
        "client": ("127.0.0.1", 10000),
        "root_path": "",
        "path": _WS_PATH,
        "raw_path": _WS_PATH.encode("ascii"),
        "query_string": urlencode(query or {}).encode("ascii"),
        "headers": [
            (name.lower().encode("ascii"), value.encode("latin-1"))
            for name, value in (headers or {}).items()
        ],
        "subprotocols": [],
    }


def _http_allows(query=None, headers=None):
    scope = dict(_scope(query, headers), type="http", scheme="http", method="GET")
    try:
        dependencies.require_api_key(Request(scope))
    except HTTPException as exc:
        assert exc.status_code == 401
        return False
    return True


async def _drive_live(query=None, headers=None):
    """Run the actual router without application lifespan, sockets or TestClient."""
    from fastapi import FastAPI

    app = FastAPI()
    app.include_router(routes_live.router)
    incoming = iter(
        [
            {"type": "websocket.connect"},
            {
                "type": "websocket.receive",
                "text": json.dumps({"setup": {"model": "models/gemini-4-live"}}),
            },
            {"type": "websocket.disconnect", "code": 1000},
        ]
    )
    sent = []

    async def receive():
        return next(incoming)

    async def send(message):
        sent.append(message)

    await app(_scope(query, headers), receive, send)
    return sent


def _assert_rejected(sent, boundary):
    assert not any(msg["type"] == "websocket.accept" for msg in sent), (
        "unauthorized Live WebSocket was accepted before authentication"
    )
    assert sent == [
        {
            "type": "websocket.close",
            "code": 1008,
            "reason": "Unauthorized API key",
        }
    ]
    boundary.ensure.assert_not_awaited()
    boundary.session.ensure_ready.assert_not_awaited()
    boundary.signer.assert_not_awaited()
    boundary.bridge_factory.assert_not_called()


def _assert_accepted(sent, boundary):
    assert [msg["type"] for msg in sent] == ["websocket.accept", "websocket.send"]
    assert json.loads(sent[1]["text"]) == {"setupComplete": {}}
    boundary.ensure.assert_awaited_once_with(0, model="models/gemini-4-live")
    boundary.signer.assert_awaited_once()
    boundary.bridge_factory.assert_called_once()
    boundary.bridge.open_and_send_setup.assert_awaited_once()
    boundary.bridge.close.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("query", "headers"),
    [
        ({}, {}),
        ({"key": "wrong"}, {}),
        ({"key": "   "}, {}),
        ({}, {"x-goog-api-key": "wrong"}),
        ({}, {"x-api-key": "wrong"}),
        ({}, {"authorization": "Bearer wrong"}),
        ({}, {"authorization": f"Basic {_CONFIG_KEY}"}),
        ({}, {"authorization": "Bearer   "}),
    ],
    ids=[
        "missing",
        "wrong-query",
        "blank-query",
        "wrong-goog-header",
        "wrong-api-header",
        "wrong-bearer",
        "non-bearer",
        "blank-bearer",
    ],
)
async def test_config_only_keys_reject_before_accept_or_signing(
    configure_auth, offline_live, query, headers
):
    configure_auth()
    assert settings.api_keys == frozenset()
    assert get_configured_api_keys() == frozenset({_CONFIG_KEY})
    assert not _http_allows(query, headers)
    _assert_rejected(await _drive_live(query, headers), offline_live)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("query", "headers"),
    [
        ({"key": f"  {_CONFIG_KEY}  "}, {}),
        ({}, {"X-Goog-API-Key": f"  {_CONFIG_KEY}  "}),
        ({}, {"X-API-Key": f"  {_CONFIG_KEY}  "}),
        ({}, {"Authorization": f"Bearer {_CONFIG_KEY}"}),
        ({}, {"Authorization": f"bearer {_CONFIG_KEY}"}),
        ({}, {"Authorization": f"  bEaReR   {_CONFIG_KEY}  "}),
        ({"key": "   "}, {"x-goog-api-key": _CONFIG_KEY}),
        ({}, {"x-goog-api-key": "   ", "x-api-key": _CONFIG_KEY}),
    ],
    ids=[
        "query",
        "goog-header",
        "api-header",
        "bearer",
        "lowercase-bearer",
        "mixed-case-bearer",
        "blank-query-fallback",
        "blank-header-fallback",
    ],
)
async def test_config_only_keys_accept_http_token_forms(
    configure_auth, offline_live, query, headers
):
    configure_auth(keys=({"key": _CONFIG_KEY, "name": "offline"},))
    assert _http_allows(query, headers)
    _assert_accepted(await _drive_live(query, headers), offline_live)


@pytest.mark.asyncio
@pytest.mark.parametrize("key", [_CONFIG_KEY, _RUNTIME_KEY])
async def test_live_accepts_union_of_config_and_runtime_keys(
    configure_auth, offline_live, key
):
    configure_auth(runtime_keys=(_RUNTIME_KEY,))
    query = {"key": key}
    assert _http_allows(query)
    _assert_accepted(await _drive_live(query), offline_live)


@pytest.mark.asyncio
@pytest.mark.parametrize("query", [{}, {"key": "wrong"}])
async def test_runtime_only_keys_do_not_become_passwordless(
    configure_auth, offline_live, query
):
    configure_auth(keys=(), runtime_keys=(_RUNTIME_KEY,))
    assert not _http_allows(query)
    _assert_rejected(await _drive_live(query), offline_live)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("query", "headers"),
    [
        ({"key": _ADMIN_KEY}, {}),
        ({}, {"x-goog-api-key": _ADMIN_KEY}),
        ({}, {"x-api-key": _ADMIN_KEY}),
        ({}, {"Authorization": f"bEaReR {_ADMIN_KEY}"}),
    ],
    ids=["query", "goog-header", "api-header", "bearer"],
)
async def test_admin_password_is_accepted_as_defined_by_http(
    configure_auth, offline_live, query, headers
):
    configure_auth(runtime_keys=(_RUNTIME_KEY,), password=_ADMIN_KEY)
    assert _http_allows(query, headers)
    _assert_accepted(await _drive_live(query, headers), offline_live)


@pytest.mark.asyncio
@pytest.mark.parametrize("password", ["", "   "])
async def test_empty_admin_password_cannot_bypass_auth(
    configure_auth, offline_live, password
):
    configure_auth(runtime_keys=(_RUNTIME_KEY,), password=password)
    query = {"key": password}
    assert not _http_allows(query)
    _assert_rejected(await _drive_live(query), offline_live)


@pytest.mark.asyncio
@pytest.mark.parametrize("password", [None, _ADMIN_KEY])
@pytest.mark.parametrize("query", [{}, {"key": "unconfigured-token"}])
async def test_no_api_keys_retains_http_passwordless_behavior(
    configure_auth, offline_live, password, query
):
    configure_auth(keys=(), password=password)
    assert _http_allows(query)
    _assert_accepted(await _drive_live(query), offline_live)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("query", "headers", "allowed"),
    [
        ({"key": "wrong"}, {"x-goog-api-key": _CONFIG_KEY}, False),
        ({}, {"x-goog-api-key": "wrong", "x-api-key": _CONFIG_KEY}, False),
        ({}, {"x-api-key": "wrong", "authorization": f"Bearer {_CONFIG_KEY}"}, False),
        ({"key": _CONFIG_KEY}, {"x-goog-api-key": "wrong"}, True),
        ({}, {"x-api-key": " ", "authorization": f"Bearer {_CONFIG_KEY}"}, True),
        ({"key": _CONFIG_KEY.upper()}, {}, False),
    ],
    ids=[
        "query-wins",
        "goog-header-wins",
        "api-header-wins",
        "valid-query-wins",
        "blank-api-header-fallback",
        "keys-are-case-sensitive",
    ],
)
async def test_live_uses_http_token_precedence_and_case_sensitivity(
    configure_auth, offline_live, query, headers, allowed
):
    configure_auth()
    assert _http_allows(query, headers) is allowed
    sent = await _drive_live(query, headers)
    if allowed:
        _assert_accepted(sent, offline_live)
    else:
        _assert_rejected(sent, offline_live)


@pytest.mark.asyncio
@pytest.mark.parametrize("token", [_CONFIG_KEY, _RUNTIME_KEY, _ADMIN_KEY, "wrong"])
async def test_api_and_admin_checks_use_constant_time_comparison(
    configure_auth, offline_live, monkeypatch, token
):
    configure_auth(runtime_keys=(_RUNTIME_KEY,), password=_ADMIN_KEY)
    expected = _http_allows({"key": token})
    compare = MagicMock(wraps=routes_live.secrets.compare_digest)
    monkeypatch.setattr(routes_live.secrets, "compare_digest", compare)
    sent = await _drive_live({"key": token})
    if expected:
        _assert_accepted(sent, offline_live)
        assert (token, token) in [call.args for call in compare.call_args_list]
    else:
        _assert_rejected(sent, offline_live)
        assert {call.args for call in compare.call_args_list} == {
            (token, _CONFIG_KEY),
            (token, _RUNTIME_KEY),
            (token, _ADMIN_KEY),
        }
