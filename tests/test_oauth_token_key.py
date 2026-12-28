"""Which store key a server's token lives under (login, refresh, logout).

Seen with a server at https://host/api/mcp whose metadata started announcing
the resource https://host: login and refresh wrote the new token under the base
URL, while lookups kept finding the old one under the exact URL.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from mcp_launchpad.oauth import manager as manager_module
from mcp_launchpad.oauth.flow import OAuthFlow, TokenExchangeError
from mcp_launchpad.oauth.manager import OAuthManager
from mcp_launchpad.oauth.store import TokenStore
from mcp_launchpad.oauth.tokens import ClientCredentials, TokenSet

BASE = "https://host.example.com"
SERVER = f"{BASE}/api/mcp"
SIBLING = f"{BASE}/other/mcp"
ISSUER = "https://auth.example.com"


@pytest.fixture
def store(tmp_path: Path) -> TokenStore:
    # Fallback (machine-derived) key: never touch the real OS keychain in tests
    with patch(
        "mcp_launchpad.oauth.store.keyring.get_password",
        side_effect=Exception("no keyring in tests"),
    ):
        return TokenStore(store_dir=tmp_path / "oauth")


def _config(resource: str) -> MagicMock:
    cfg = MagicMock()
    cfg.auth_server_metadata.issuer = ISSUER
    cfg.auth_server_metadata.supports_revocation.return_value = True
    cfg.resource_uri = resource
    return cfg


def _manager(store: TokenStore, **resources: str) -> OAuthManager:
    """Manager that already discovered SERVER (and optionally SIBLING, BASE)."""
    urls = {"server": SERVER, "sibling": SIBLING, "base": BASE}
    m = OAuthManager(_store=store)
    for name, resource in resources.items():
        m._oauth_configs[urls[name]] = _config(resource)
    store.set_client(ISSUER, ClientCredentials("cid"))
    return m


def _token(access: str, expires_in: int = 600, resource: str = SERVER) -> TokenSet:
    now = datetime.now(timezone.utc)
    return TokenSet(
        access_token=access,
        token_type="Bearer",
        resource=resource,
        refresh_token=f"rt-{access}",
        expires_at=now + timedelta(seconds=expires_in),
        issued_at=now,
    )


class RotatingServer:
    """Token endpoint that accepts each refresh token exactly once."""

    def __init__(self, *live: str) -> None:
        self.live = set(live)
        self.count = 0

    async def refresh(self, metadata, client, refresh_token, resource):
        if refresh_token not in self.live:
            raise TokenExchangeError("invalid_grant")
        self.live.remove(refresh_token)
        self.count += 1
        self.live.add(f"rt-new{self.count}")
        return {
            "access_token": f"new{self.count}",
            "refresh_token": f"rt-new{self.count}",
            "expires_in": 600,
        }


async def _login(m: OAuthManager, url: str, resource: str, access: str = "login") -> None:
    callback = MagicMock(redirect_uri="http://localhost:47391/callback")
    callback.wait_for_callback = AsyncMock(
        return_value=MagicMock(is_success=lambda: True, state="fixed-state", code="the-code")
    )
    cb_cm = MagicMock()
    cb_cm.__aenter__ = AsyncMock(return_value=callback)
    cb_cm.__aexit__ = AsyncMock(return_value=False)
    response = {"access_token": access, "expires_in": 600, "refresh_token": f"rt-{access}"}
    flow_module = "mcp_launchpad.oauth.flow"

    async def discover(flow: OAuthFlow) -> MagicMock:
        flow._oauth_config = _config(resource)
        return flow._oauth_config

    with (
        patch.object(OAuthFlow, "discover", discover),
        patch(f"{flow_module}.LocalhostCallbackServer", return_value=cb_cm),
        patch(f"{flow_module}.build_authorization_url", return_value="https://x"),
        patch(f"{flow_module}.generate_state", return_value="fixed-state"),
        patch(f"{flow_module}.webbrowser.open", return_value=True),
        patch(f"{flow_module}.exchange_code_for_tokens", AsyncMock(return_value=response)),
    ):
        await m.authenticate(url, client_id="cid")


class TestLogin:
    @pytest.mark.asyncio
    async def test_login_replaces_stale_token_under_exact_url(self, store) -> None:
        m = _manager(store)
        store.set_token(SERVER, _token("stale", -100))
        await _login(m, SERVER, resource=BASE)
        status = m.get_auth_status(SERVER, "s")
        assert status.authenticated and not status.expired
        assert m.get_token(SERVER).access_token == "login"

    @pytest.mark.asyncio
    async def test_token_renews_repeatedly_after_that_login(self, store) -> None:
        m = _manager(store)
        store.set_token(SERVER, _token("stale", -100))
        await _login(m, SERVER, resource=BASE)
        server = RotatingServer("rt-login")
        with patch.object(manager_module, "refresh_token", server.refresh):
            for n in (1, 2, 3):
                assert await m.refresh_proactively(SERVER)
                assert m.get_token(SERVER).access_token == f"new{n}"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("resource", [f"{BASE}/api", "https://api.elsewhere.example.com"])
    async def test_login_is_found_whatever_resource_is_announced(self, store, resource) -> None:
        m = _manager(store)
        await _login(m, SERVER, resource=resource)
        assert m.has_valid_token(SERVER)

    @pytest.mark.asyncio
    async def test_login_leaves_other_server_on_same_host_alone(self, store) -> None:
        m = _manager(store)
        store.set_token(SIBLING, _token("sibling", resource=SIBLING))
        await _login(m, SERVER, resource=BASE)
        assert m.get_token(SIBLING).access_token == "sibling"

    @pytest.mark.asyncio
    async def test_login_does_not_overwrite_server_whose_url_is_announced(self, store) -> None:
        m = _manager(store)
        store.set_token(SIBLING, _token("sibling", resource=SIBLING))
        await _login(m, SERVER, resource=SIBLING)
        assert m.get_token(SIBLING).access_token == "sibling"
        assert m.get_token(SERVER).access_token == "login"


class TestRefresh:
    @pytest.mark.asyncio
    async def test_token_under_exact_url_renews_after_resource_moved(self, store) -> None:
        """No re-login needed: the rotated token replaces the one redeemed."""
        m = _manager(store, server=BASE)
        store.set_token(SERVER, _token("old", -10))
        server = RotatingServer("rt-old")
        with patch.object(manager_module, "refresh_token", server.refresh):
            for n in (1, 2, 3):
                assert await m.refresh_proactively(SERVER)
                assert m.get_token(SERVER).access_token == f"new{n}"

    @pytest.mark.asyncio
    async def test_refresh_leaves_token_under_base_url_alone(self, store) -> None:
        m = _manager(store, server=BASE)
        store.set_token(SERVER, _token("old", -10))
        store.set_token(BASE, _token("other", resource=BASE))
        with patch.object(manager_module, "refresh_token", RotatingServer("rt-old").refresh):
            assert (await m.get_fresh_token(SERVER)).access_token == "new1"
        assert store.get_token(BASE).access_token == "other"

    @pytest.mark.asyncio
    async def test_token_shared_under_base_url_stays_usable_by_both(self, store) -> None:
        """Existing base-URL tokens keep working, whichever server renews them."""
        m = _manager(store, server=BASE, sibling=SIBLING)
        store.set_token(BASE, _token("shared", -10, resource=BASE))
        with patch.object(manager_module, "refresh_token", RotatingServer("rt-shared").refresh):
            assert await m.refresh_proactively(SIBLING)
            assert await m.refresh_proactively(SERVER)
        assert m.get_token(SERVER).access_token == "new2"
        assert store.list_resources() == [BASE]


class TestLogout:
    @pytest.mark.asyncio
    async def test_logout_removes_token_found_under_base_url(self, store) -> None:
        m = _manager(store, server=BASE)
        store.set_token(BASE, _token("at", resource=BASE))
        with patch.object(manager_module, "revoke_token", AsyncMock()):
            assert await m.logout_async(SERVER)
        assert m.get_token(SERVER) is None

    def test_sync_logout_removes_token_found_under_base_url(self, store) -> None:
        m = _manager(store)
        store.set_token(BASE, _token("at", resource=BASE))
        assert m.logout(SERVER)
        assert m.get_token(SERVER) is None

    @pytest.mark.asyncio
    async def test_logout_does_not_uncover_the_token_behind(self, store) -> None:
        """Stores left by older versions hold both; both are revoked and removed."""
        m = _manager(store, server=BASE)
        store.set_token(SERVER, _token("stale", -10))
        store.set_token(BASE, _token("fresh", resource=BASE))
        revoke = AsyncMock()
        with patch.object(manager_module, "revoke_token", revoke):
            assert await m.logout_async(SERVER)
        assert m.get_token(SERVER) is None
        assert {c.args[2] for c in revoke.await_args_list} == {
            "stale", "rt-stale", "fresh", "rt-fresh",
        }

    @pytest.mark.asyncio
    async def test_logout_keeps_base_token_of_another_server(self, store) -> None:
        m = _manager(store, server=SERVER)
        store.set_token(SERVER, _token("mine"))
        store.set_token(BASE, _token("other", resource=BASE))
        with patch.object(manager_module, "revoke_token", AsyncMock()):
            assert await m.logout_async(SERVER)
        assert store.get_token(BASE).access_token == "other"
