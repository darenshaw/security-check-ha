"""Accounts without two-factor login."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from homeassistant.exceptions import HomeAssistantError

from custom_components.security_checker.checks import NOT_AFFECTED, _accept, _retitle, check_mfa
from custom_components.security_checker.manager import SecurityManager


def _user(uid, *, local=True, admin=False, mfa=False, login=True, system=False):
    return SimpleNamespace(
        id=uid, name=uid, local_only=local, is_admin=admin, is_active=True, system_generated=system, mfa=mfa,
        credentials=[SimpleNamespace(data={"username": uid})] if login else [],
    )


@pytest_asyncio.fixture
async def run(hass, monkeypatch):
    mgr = SecurityManager(hass, SimpleNamespace(options={}, data={}), None)
    await mgr.async_load()
    state = {"users": [], "http": {"ip_ban_enabled": True, "login_attempts_threshold": 5}}
    hass.auth = SimpleNamespace(
        async_get_users=AsyncMock(side_effect=lambda: state["users"]),
        async_get_enabled_mfa=AsyncMock(side_effect=lambda u: {"totp": "x"} if u.mfa else {}),
    )
    monkeypatch.setattr(mgr, "http_settings", lambda: state["http"])

    async def _run(*users, ban=None):
        if users:
            state["users"] = list(users)
        if ban is not None:
            state["http"] = {"ip_ban_enabled": ban, "login_attempts_threshold": 5}
        mgr.results = [_retitle(_accept(await check_mfa(mgr)))]
        return mgr.results[0]

    mgr.async_run = AsyncMock(side_effect=_run)
    _run.mgr = mgr
    return _run


async def test_all_protected(run):
    assert (await run(_user("a", local=False, mfa=True), _user("s", login=False), _user("x", system=True))).status == "pass"


async def test_accept_panel_and_changes_bring_it_back(run):
    res = await run(_user("a", local=False, mfa=True), _user("panels"))
    assert res.status == "warn" and res.items[0]["risk"] == "low" and res.severity == "medium"
    await run.mgr.async_ignore(res.items[0]["key"], True, NOT_AFFECTED, "wall panel")
    res = run.mgr.results[0]
    assert res.status == "pass" and res.accepted
    assert (await run(_user("panels", admin=True))).items[0]["risk"] == "medium"
    assert run.mgr.results[0].status == "warn"
    assert (await run(_user("panels", local=False))).status == "fail"
    assert (await run(_user("panels"), ban=False)).status == "warn"
    assert run.mgr.results[0].items[0]["risk"] == "medium"
    assert (await run(_user("panels"), ban=True)).accepted
    assert (await run(_user("panels"), _user("kitchen"))).status == "warn"


async def test_other_reason_stays_amber(run):
    res = await run(_user("panels"))
    await run.mgr.async_ignore(res.items[0]["key"], True, "Other", "x")
    assert run.mgr.results[0].status == "warn" and run.mgr.results[0].all_ignored


async def test_anywhere_can_never_be_ignored(run):
    res = await run(_user("panels"), _user("open", local=False))
    key = res.items[0]["key"]
    assert res.status == "fail" and res.severity == "critical" and res.items[0]["risk"] == "high" and res.items[0]["locked"]
    with pytest.raises(HomeAssistantError):
        await run.mgr.async_ignore(key, True, NOT_AFFECTED)
    run.mgr._data["ignored"][key] = {"reason": NOT_AFFECTED, "at": ""}  # even if it got stored somehow
    await run.mgr.async_ignore(res.items[1]["key"], True, NOT_AFFECTED)
    res = run.mgr.results[0]
    assert res.status == "fail" and not res.accepted and not res.all_ignored
