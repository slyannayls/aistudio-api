"""Bundle session boundaries: synthetic cookies, mocked probes, no network."""

from __future__ import annotations

import json
import socket
import urllib.request
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest


@pytest.fixture(autouse=True)
def bundle_offline_probes(monkeypatch):
    """Also usable via -p for the adjacent cookie tests' implicit probes."""
    from aistudio_api.application import account_import_service
    from aistudio_api.infrastructure.account import account_prober

    probe = AsyncMock(return_value=[])
    monkeypatch.setattr(account_prober, "probe_google_accounts_infinite", probe)
    monkeypatch.setattr(
        account_import_service, "probe_google_accounts_infinite", probe
    )

    def forbidden_network(*_args, **_kwargs):
        pytest.fail("Real network access is forbidden in bundle/cookie tests")

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", forbidden_network)
    monkeypatch.setattr(
        httpx.AsyncHTTPTransport, "handle_async_request", forbidden_network
    )
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", forbidden_network)
    monkeypatch.setattr(socket, "create_connection", forbidden_network)
    return probe


@pytest.fixture
def bundle_case(tmp_path, monkeypatch):
    from aistudio_api.application import account_import_service
    from aistudio_api.application.account_service import AccountService
    from aistudio_api.infrastructure.account.account_store import AccountStore

    monkeypatch.setattr(
        account_import_service,
        "probe_account_email",
        AsyncMock(return_value=None),
    )
    monkeypatch.setattr(
        account_import_service,
        "probe_account_benefit_tier",
        AsyncMock(return_value="Free"),
    )
    store = AccountStore(accounts_dir=tmp_path / "bundle-accounts")
    service = AccountService(store)
    runtime = SimpleNamespace(client=None, rotator=None)
    return store, service, runtime


def _item(name, cookies, auth_user="0"):
    return {
        "name": name,
        "email": f"{name}@example.invalid",
        "cookies": cookies,
        "auth_user": auth_user,
        "tier": "Free",
    }


async def _import_items(bundle_case, items):
    from aistudio_api.api.routes_accounts import ImportBundleRequest, import_bundle

    _store, service, runtime = bundle_case
    return await import_bundle(
        ImportBundleRequest(content=json.dumps({"accounts": items})),
        account_service=service,
        runtime_state=runtime,
    )


def _cookies(store, account_id):
    from aistudio_api.infrastructure.account.credential_cache import (
        load_cookies_from_auth_file,
    )

    auth_path = store.get_auth_path(account_id)
    assert auth_path is not None
    return load_cookies_from_auth_file(auth_path)


def _mixed_items():
    return [
        _item("a0", "SAPISID=session-a; SID=sid-a"),
        _item("a1", "SAPISID=session-a; SID=sid-a", "1"),
        _item("b0", "SAPISID=session-b; SID=sid-b"),
    ]


@pytest.mark.parametrize(
    "anchor_cookie",
    ["SAPISID", "__Secure-3PAPISID", "__Secure-1PAPISID", "SID", "__Secure-3PSID"],
)
async def test_bundle_groups_parsed_session_not_raw_text(
    bundle_case, bundle_offline_probes, anchor_cookie
):
    store, _service, _runtime = bundle_case
    response = await _import_items(
        bundle_case,
        [
            _item("a0", f"{anchor_cookie}=session-a; LSID=lsid-a"),
            _item(
                "a1",
                json.dumps([{"name": anchor_cookie, "value": "session-a"}]),
                "1",
            ),
            _item("b0", f"{anchor_cookie}=session-b; LSID=lsid-b"),
        ],
    )

    assert response.imported_count == 3
    a0, a1, b0 = response.accounts
    assert a0.cookie_id == a1.cookie_id
    assert a0.cookie_id != b0.cookie_id
    for account in response.accounts:
        assert store.get_account(account.id).cookie_id == account.cookie_id
        assert account.cookie_id.startswith("cookie_")
        assert "session-" not in account.cookie_id
    bundle_offline_probes.assert_not_awaited()


@pytest.mark.parametrize("raw", ["LSID=unanchored", "__Host-GAPS=unanchored"])
async def test_bundle_without_reliable_anchor_keeps_each_entry_independent(
    bundle_case, raw
):
    response = await _import_items(
        bundle_case, [_item("unknown0", raw), _item("unknown1", raw, "1")]
    )
    assert response.imported_count == 2
    assert response.accounts[0].cookie_id != response.accounts[1].cookie_id


async def test_cookie_writeback_only_updates_same_session_siblings(bundle_case):
    store, _service, _runtime = bundle_case
    response = await _import_items(bundle_case, _mixed_items())
    a0, a1, b0 = response.accounts
    original_b = _cookies(store, b0.id)

    updated_ids = store.update_account_cookies(
        a0.id,
        new_cookies={"SAPISID": "session-a", "SID": "sid-a-fresh", "SIDCC": "fresh"},
        expected_cookie_id=a0.cookie_id,
    )

    assert _cookies(store, b0.id) == original_b
    assert set(updated_ids) == {a0.id, a1.id}
    assert _cookies(store, a1.id)["SID"] == "sid-a-fresh"
    assert _cookies(store, a1.id)["SIDCC"] == "fresh"


async def test_deleting_cookie_group_preserves_other_bundle_sessions(bundle_case):
    from aistudio_api.api.routes_accounts import delete_cookie_group

    store, service, runtime = bundle_case
    response = await _import_items(bundle_case, _mixed_items())
    a0, a1, b0 = response.accounts
    original_b = _cookies(store, b0.id)

    result = await delete_cookie_group(
        a0.cookie_id, account_service=service, runtime_state=runtime
    )

    assert result == {"deleted": 2}
    assert store.get_account(a0.id) is None
    assert store.get_account(a1.id) is None
    assert [account.id for account in store.list_accounts()] == [b0.id]
    assert _cookies(store, b0.id) == original_b
    assert service.get_active_account().id == b0.id


async def test_reimport_allocates_new_generation_and_rejects_old_writeback(bundle_case):
    store, _service, _runtime = bundle_case
    items = _mixed_items()[:2]
    first = await _import_items(bundle_case, items)
    second = await _import_items(bundle_case, items)

    assert [account.id for account in first.accounts] == [
        account.id for account in second.accounts
    ]
    assert first.accounts[0].cookie_id != second.accounts[0].cookie_id
    assert second.accounts[0].cookie_id == second.accounts[1].cookie_id
    assert store.update_account_cookies(
        first.accounts[0].id,
        new_cookies={"SID": "stale-result"},
        expected_cookie_id=first.accounts[0].cookie_id,
    ) == []
    assert _cookies(store, second.accounts[0].id)["SID"] == "sid-a"


@pytest.mark.parametrize(
    ("auth_key", "tier_key"), [("auth_user", "tier"), ("authUser", "g1Tier")]
)
async def test_recursive_probe_preserves_explicit_seed_metadata_on_matching_user(
    bundle_case, bundle_offline_probes, auth_key, tier_key
):
    bundle_offline_probes.return_value = [
        {"auth_user": "0", "email": "probe0@example.invalid", "tier": "Free"},
        {"auth_user": 1, "email": "probe1@example.invalid", "tier": "Free"},
        {"auth_user": "2", "email": "probe2@example.invalid", "tier": "Pro"},
    ]
    raw = "SAPISID=seed-session; SID=seed-sid"
    response = await _import_items(
        bundle_case,
        [{
            "name": "Seed",
            "cookies": raw,
            auth_key: "1",
            "email": "explicit@example.invalid",
            tier_key: "TIER2",
        }],
    )

    assert response.imported_count == 3
    by_user = {account.auth_user: account for account in response.accounts}
    assert by_user["1"].email == "explicit@example.invalid"
    assert by_user["1"].tier == "Ultra"
    assert by_user["0"].email == "probe0@example.invalid"
    assert by_user["0"].tier == "Free"
    assert by_user["2"].email == "probe2@example.invalid"
    assert by_user["2"].tier == "Pro"
    assert len({account.cookie_id for account in response.accounts}) == 1
    bundle_offline_probes.assert_awaited_once_with(raw)


@pytest.mark.parametrize("probe_mode", ["empty", "single", "error"])
async def test_nonexpanded_probe_keeps_original_seed(
    bundle_case, bundle_offline_probes, probe_mode
):
    if probe_mode == "single":
        bundle_offline_probes.return_value = [
            {"auth_user": "0", "email": "ignored@example.invalid", "tier": "Free"}
        ]
    elif probe_mode == "error":
        bundle_offline_probes.side_effect = RuntimeError("synthetic probe failure")
    seed = _item("seed", "SAPISID=seed-session; SID=seed-sid", "1")
    seed["tier"] = "Pro"
    response = await _import_items(bundle_case, [seed])

    assert response.imported_count == 1
    account = response.accounts[0]
    assert account.name == seed["name"]
    assert account.auth_user == "1"
    assert account.email == seed["email"]
    assert account.tier == "Pro"
    bundle_offline_probes.assert_awaited_once_with(seed["cookies"])


async def test_recursive_probe_without_anchor_does_not_invent_a_shared_group(
    bundle_case, bundle_offline_probes
):
    bundle_offline_probes.return_value = [
        {"auth_user": "0", "email": "probe0@example.invalid", "tier": "Free"},
        {"auth_user": "1", "email": "probe1@example.invalid", "tier": "Free"},
    ]
    response = await _import_items(bundle_case, [_item("seed", "LSID=no-anchor")])

    assert response.imported_count == 2
    assert response.accounts[0].cookie_id != response.accounts[1].cookie_id
