"""The Repairs notice for updates: ignore from the pop-up, and clear soon after installing."""

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest_asyncio
from homeassistant.helpers import issue_registry as ir

from custom_components.security_checker import checks, watcher
from custom_components.security_checker.const import DOMAIN
from custom_components.security_checker.manager import SecurityManager
from custom_components.security_checker.repairs import IgnoreUpdateFlow, async_create_fix_flow

A, B = "update.tessera", "update.proxy"
BASE = Path(checks.__file__).parent


def _set(hass, eid, state="on", latest="2"):
    hass.states.async_set(eid, state, {"title": eid, "installed_version": "1", "latest_version": latest, "supported_features": 1})


@pytest_asyncio.fixture
async def mgr(hass):
    await ir.async_load(hass, load_empty=True)
    manager = SecurityManager(hass, SimpleNamespace(options={}, data={}), None)
    await manager.async_load()
    manager.async_prime = AsyncMock()
    manager.async_detect_router = AsyncMock()
    manager.vuln_data = AsyncMock(return_value={"core": {}})
    hass.data[DOMAIN] = manager
    _set(hass, A)
    _set(hass, B)

    async def only_updates(mgr):
        return [checks._retitle(checks._accept(await checks.check_updates(mgr)))]

    with patch("custom_components.security_checker.manager.async_run_checks", only_updates):
        await manager.async_run()
        yield manager


def _issue(hass):
    return ir.async_get(hass).async_get_issue(DOMAIN, "check_updates")


async def _flow(hass):
    flow = await async_create_fix_flow(hass, "check_updates", {"check_id": "updates"})
    assert isinstance(flow, IgnoreUpdateFlow)
    flow.hass, flow.handler, flow.flow_id, flow.context = hass, DOMAIN, "x", {}
    return flow


async def test_ignore_from_popup(hass, mgr):
    assert _issue(hass).translation_key == "updates"
    flow = await _flow(hass)
    form = await flow.async_step_init()
    assert form["type"] == "form" and "risk to skip" in form["description_placeholders"]["details"]
    keys = [i["key"] for i in mgr.results[0].items]
    bad = await flow.async_step_ignore({"update": keys[0], "reason": "Other", "note": " "})
    assert bad["errors"] == {"note": "note_needed"} and not mgr.is_ignored(keys[0])
    assert (await flow.async_step_ignore({"update": "updates|x|1", "reason": "Other"}))["errors"] == {"base": "list_changed"}
    done = await flow.async_step_ignore({"update": keys[0], "reason": "Known bug in this update"})
    assert done["type"] == "abort" and done["reason"] == "ignored_more" and _issue(hass)
    assert mgr.ignore_info(keys[0])["reason"] == "Known bug in this update"
    done = await (await _flow(hass)).async_step_ignore({"update": keys[1], "reason": "I'll do it later"})
    assert done["reason"] == "ignored" and _issue(hass) is None


async def test_popup_refreshes_an_old_list(hass, mgr):
    _set(hass, A, "off")
    form = await (await _flow(hass)).async_step_init()
    assert A not in form["description_placeholders"]["details"]
    _set(hass, B, "off")
    assert (await (await _flow(hass)).async_step_init())["reason"] == "gone"
    assert _issue(hass) is None


async def test_watcher_clears_notice(hass, mgr):
    with patch.object(watcher, "UPDATE_RECHECK_DELAY", 0.05):
        stop = watcher.UpdateWatcher(hass, mgr).async_start()
        with patch.object(mgr, "async_run", wraps=mgr.async_run) as run:
            hass.states.async_set("light.x", "on")
            _set(hass, A, "unavailable")  # offline isn't the same as installed
            await _wait(hass)
            run.assert_not_called()
            _set(hass, A, "off")
            _set(hass, B, "off")
            await _wait(hass)
            assert run.call_count == 1 and _issue(hass) is None
            _set(hass, B, latest="3")
            await _wait(hass)
            assert run.call_count == 2 and _issue(hass)
            _set(hass, B, "off")
            stop()
            await _wait(hass)
            assert run.call_count == 2


async def _wait(hass):
    await hass.async_block_till_done()
    await asyncio.sleep(0.15)
    await hass.async_block_till_done()


def test_reasons_and_texts_match():
    js = (BASE / "frontend/security-checker-panel.js").read_text()
    for name in ("BREAKING_REASONS", "UPDATE_REASONS"):
        block = js.split(f"const {name} = [", 1)[1].split("]", 1)[0]
        assert all(json.dumps(r) in block for r in getattr(checks, name))
        assert block.count('"') == 2 * len(getattr(checks, name))
    assert (BASE / "strings.json").read_text() == (BASE / "translations/en.json").read_text()


async def test_popup_through_home_assistants_own_repairs(hass, mgr):
    from homeassistant.components.repairs.const import DATA_REPAIRS
    from homeassistant.components.repairs.issue_handler import RepairsFlowManager
    from homeassistant.helpers.data_entry_flow import FlowManagerIndexView
    from custom_components.security_checker import repairs

    platforms = SimpleNamespace(async_get_platform=AsyncMock(return_value=repairs))
    hass.data[DATA_REPAIRS] = SimpleNamespace(platforms=platforms)
    manager = RepairsFlowManager(hass)
    form = await manager.async_init(DOMAIN, context={"issue_id": "check_updates"})
    assert form["step_id"] == "ignore"
    sent = FlowManagerIndexView(manager)._prepare_result_json(form)
    assert [f["name"] for f in json.loads(json.dumps(sent["data_schema"]))] == ["update", "reason", "note"]
    key = mgr.results[0].items[0]["key"]
    done = await manager.async_configure(form["flow_id"], {"update": key, "reason": "Known bug in this update"})
    assert done["reason"] == "ignored_more"
    assert _issue(hass) is not None and mgr.is_ignored(key)
