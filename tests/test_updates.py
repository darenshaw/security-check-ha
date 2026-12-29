"""Each update is upgraded or ignored on its own."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from homeassistant.exceptions import HomeAssistantError

from custom_components.security_checker.alerts import Alerts
from custom_components.security_checker.checks import _accept, _retitle, _update_risk, check_updates
from custom_components.security_checker.manager import SecurityManager
from custom_components.security_checker.recovery import RecoveryView

INSTALL, BACKUP = 1, 8
CORE, PROXY = "update.home_assistant_core_update", "update.bt_proxy_1_firmware"


def _update(hass, eid, latest="2", features=INSTALL, **attrs):
    hass.states.async_set(
        eid, "on", {"title": eid, "installed_version": "1", "latest_version": latest, "supported_features": features, **attrs}
    )


@pytest_asyncio.fixture
async def mgr(hass):
    entry = SimpleNamespace(options={}, data={})
    manager = SecurityManager(hass, entry, None)
    await manager.async_load()

    async def run():
        manager.results = [_retitle(_accept(await check_updates(manager)))]

    manager.vuln_data = AsyncMock(return_value={"core": {"advisories": []}})
    manager.async_run = AsyncMock(side_effect=run)
    _update(hass, CORE, features=INSTALL | BACKUP)
    _update(hass, PROXY, device_class="firmware", release_url="javascript:alert(1)")
    await run()
    return manager


async def test_items_include_firmware(mgr):
    res = mgr.results[0]
    ups = {i["update"]["entity_id"]: i["update"] for i in res.items}
    assert set(ups) == {CORE, PROXY} and res.status == "fail" and res.fix != "auto"
    assert ups[CORE]["backup"] and ups[CORE]["restarts"] and not ups[CORE]["firmware"]
    assert ups[PROXY]["firmware"] and not ups[PROXY]["backup"] and ups[PROXY]["url"] == ""
    with pytest.raises(HomeAssistantError):
        await mgr.async_fix("updates")


async def test_only_chosen_update_and_one_at_a_time(hass, mgr):
    calls, gate = [], asyncio.Event()

    async def install(call):
        calls.append(dict(call.data))
        await gate.wait()
        hass.states.async_set(call.data["entity_id"], "off")

    hass.services.async_register("update", "install", install)
    await mgr.async_start_update(PROXY)
    await asyncio.sleep(0)
    assert calls == [{"entity_id": PROXY}]
    await mgr.async_start_update(CORE)
    await asyncio.sleep(0)
    assert len(calls) == 1
    assert mgr.update_status()["installing"] == {PROXY: "running", CORE: "queued"}
    with pytest.raises(HomeAssistantError):
        await mgr.async_start_update(PROXY)
    gate.set()
    await hass.async_block_till_done(wait_background_tasks=True)
    assert calls[1] == {"entity_id": CORE, "backup": True}
    assert not mgr.update_status()["installing"] and mgr.results[0].status == "pass"


async def test_failure_is_shown_and_queue_continues(hass, mgr):
    async def install(call):
        raise HomeAssistantError("no space")

    hass.services.async_register("update", "install", install)
    await mgr.async_start_update(PROXY)
    await mgr.async_start_update(CORE)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert mgr.update_status() == {"installing": {}, "errors": {PROXY: "no space", CORE: "no space"}}


async def test_cannot_install(hass, mgr):
    _update(hass, "update.x", features=0)
    for eid in ("update.x", "update.nope"):
        with pytest.raises(HomeAssistantError):
            await mgr.async_start_update(eid)


async def test_ignore_needs_reason_and_ends_with_new_version(hass, mgr):
    key = next(i["key"] for i in mgr.results[0].items if PROXY in i["key"])
    for args in (("", ""), ("  ", "x"), ("Other", " ")):
        with pytest.raises(HomeAssistantError):
            await mgr.async_ignore(key, True, *args)
    assert not mgr.is_ignored(key)
    await mgr.async_ignore(key, True, "Known bug in this update", "issue 1")
    item = next(i for i in mgr.results[0].items if i["key"] == key)
    assert item["ignored"] and item["why"]["note"] == "issue 1"
    assert mgr.results[0].lines() == [f"{CORE}: 1 -> 2"]
    _update(hass, PROXY, latest="3")
    await mgr.async_run()
    assert not any(i["ignored"] for i in mgr.results[0].items)


async def test_alerts(hass, mgr):
    alerts = Alerts(hass, mgr)
    alerts._alerted = {"updates": ["_check"]}  # stored by 1.0.0
    with patch.object(alerts, "async_send", AsyncMock()) as send, patch.object(alerts, "_want", return_value=True):
        await alerts.async_results_changed()
        send.assert_not_called()  # nothing repeated after upgrading from 1.0.0
        _update(hass, PROXY, latest="3")
        await mgr.async_run()
        await alerts.async_results_changed()
        send.assert_called_once()


@pytest.mark.parametrize(
    ("remote", "cloud", "ok"),
    [("192.168.1.50", False, True), ("192.168.1.50", True, False), ("127.0.0.1", False, False),
     ("172.30.33.4", False, False), ("172.17.0.1", False, True), ("8.8.8.8", False, False), (None, False, False)],
)
async def test_recovery_only_from_home(hass, remote, cloud, ok):
    view = RecoveryView(hass, None, lambda: None)
    with patch("custom_components.security_checker.recovery.is_cloud_connection", return_value=cloud):
        assert view._allowed(SimpleNamespace(remote=remote)) is ok


async def _ignore_all(mgr, *reasons):
    for item, reason in zip(list(mgr.results[0].items), reasons, strict=True):
        await mgr.async_ignore(item["key"], True, reason, "note")
    return mgr.results[0]


async def test_breaking_reasons_are_left_out_of_the_score(hass, mgr):
    passed = SimpleNamespace(status="pass", unscored=False)
    res = await _ignore_all(mgr, "Known bug in this update", "It would break something I use")
    assert res.status == "warn" and res.unscored and res.title == "Updates are on hold"
    mgr.results = [passed, res]
    assert mgr.score() == 100
    _update(hass, PROXY, latest="3")  # a newer version counts again
    await mgr.async_run()
    assert mgr.results[0].status == "fail" and not mgr.results[0].unscored


@pytest.mark.parametrize("reason", ["Doesn't affect my setup", "I'll do it later", "Other"])
async def test_other_reasons_still_count(mgr, reason):
    res = await _ignore_all(mgr, "Known bug in this update", reason)
    assert res.status == "fail" and not res.unscored and not res.accepted and res.all_ignored
    assert mgr.score() == 0


@pytest.mark.parametrize(
    ("eid", "platform", "summary", "product", "risk"),
    [
        (CORE, "hassio", "", "frontend", "high"),
        (CORE, "hassio", "", "os", "medium"),
        ("update.addon", "hassio", "", "core", "medium"),
        ("update.card", "hacs", "Fixes CVE-2026-1", None, "high"),
        ("update.card", "hacs", "New colours", None, "medium"),
        ("update.card", "marketplace", "New colours", None, "medium"),
        (PROXY, "esphome", "", "core", "low"),
        (PROXY, "esphome", "Security camera support", None, "low"),
    ],
)
def test_risk(eid, platform, summary, product, risk):
    upd = {"entity_id": eid, "platform": platform, "summary": summary}
    assert _update_risk(upd, {"advisories": [{"product": product}] if product else []})[0] == risk


async def test_high_risk_warning_survives_ignoring(mgr):
    mgr.vuln_data.return_value = {"core": {"advisories": [{"product": "core"}]}}
    res = await _ignore_all(mgr, "Known bug in this update", "Known bug in this update")
    assert res.unscored and "high risk" in res.summary


def test_risk_says_when_it_could_not_check():
    upd = {"entity_id": CORE, "platform": "hassio", "summary": ""}
    for core in ({}, {"error": "offline"}, {"partial": "GitHub"}):
        risk, why = _update_risk(upd, core)
        assert risk == "medium" and "Couldn't check" in why


async def test_offline_device_does_not_repeat_or_stick(hass, mgr):
    """One device that never reports must not freeze the whole check."""
    hass.states.async_set("update.zigbee", "unknown")
    alerts = Alerts(hass, mgr)
    with patch.object(alerts, "async_send", AsyncMock()) as send, patch.object(alerts, "_want", return_value=True):
        await alerts.async_results_changed()
        assert send.call_count == 1
        hass.states.async_set(CORE, "off")
        hass.states.async_set(PROXY, "unavailable")
        await mgr.async_run()
        assert mgr.results[0].status == "pass" and not mgr.results[0].incomplete  # Repairs notice clears
        await alerts.async_results_changed()
        _update(hass, PROXY)
        await mgr.async_run()
        await alerts.async_results_changed()
        assert send.call_count == 1  # same version, back online
        _update(hass, CORE)
        await mgr.async_run()
        await alerts.async_results_changed()
        assert send.call_count == 2  # core really was updated, then waiting again
