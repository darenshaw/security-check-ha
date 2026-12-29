"""Updates that were switched off, set to manual or skipped."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from homeassistant.helpers import device_registry as dr, entity_registry as er

from custom_components.security_checker.checks import _accept, check_device_updates
from custom_components.security_checker.firmware import _AUTO_RE, _words


@pytest.fixture
def add(hass):
    entry = SimpleNamespace(entry_id="e")
    from homeassistant.config_entries import ConfigEntry, ConfigEntryState
    from types import MappingProxyType

    entry = ConfigEntry(
        data={}, discovery_keys=MappingProxyType({}), domain="test", minor_version=1, options={}, source="user",
        state=ConfigEntryState.LOADED, subentries_data=None, title="t", unique_id=None, version=1, entry_id="e",
    )
    hass.config_entries._entries["e"] = entry

    def _add(domain, name, *, mac=None, state=None, disabled=None, device_disabled=None, **attrs):
        device = dr.async_get(hass).async_get_or_create(
            config_entry_id="e", name=name, identifiers={("test", name)}, connections={(dr.CONNECTION_NETWORK_MAC, mac)} if mac else set(),
        )
        if device_disabled:
            dr.async_get(hass).async_update_device(device.id, disabled_by=dr.DeviceEntryDisabler.USER)
        ent = er.async_get(hass).async_get_or_create(
            domain, "test", f"{domain}{name}", config_entry=entry, device_id=device.id, original_name=attrs.pop("original", name), disabled_by=disabled,
        )
        if state:
            hass.states.async_set(ent.entity_id, state, attrs)
        return ent.entity_id

    return _add


@pytest.fixture
def mgr(hass):
    ignored = {}
    return SimpleNamespace(
        hass=hass, ignored=ignored, is_ignored=lambda k: k in ignored, ignore_info=ignored.get,
        vuln_data=AsyncMock(return_value={"core": {"advisories": []}}),
    )


async def test_nothing_wrong(add, mgr):
    add("update", "Plug", mac="aa:bb:cc:dd:ee:01", state="off")
    add("switch", "Panel", state="on", original="Install updates automatically")
    add("switch", "Light", state="off", original="Power")
    add("update", "Zigbee", state="unknown")
    add("light", "Bulb", mac="aa:bb:cc:dd:ee:02", state="on")
    res = await check_device_updates(mgr)
    assert res.status == "pass" and not res.items
    assert "Zigbee" in res.details[0] and "own apps" in res.details[1]


async def test_switched_off(add, mgr):
    add("update", "Camera", mac="aa:bb:cc:dd:ee:01", disabled=er.RegistryEntryDisabler.USER)
    add("update", "Sensor", disabled=er.RegistryEntryDisabler.INTEGRATION)
    add("switch", "Panel", mac="aa:bb:cc:dd:ee:03", state="off", original="Install updates automatically")
    add("update", "Old", device_disabled=True, disabled=er.RegistryEntryDisabler.DEVICE)
    res = await check_device_updates(mgr)
    assert res.status == "warn"
    assert {i["text"].split(":")[0]: i["risk"] for i in res.items} == {"Camera": "medium", "Sensor": "low", "Panel": "medium"}
    mgr.ignored.update({i["key"]: {"reason": "Doesn't affect my setup"} for i in res.items})
    assert _accept(await check_device_updates(mgr)).accepted


async def test_skipped_update(hass, mgr):
    eid = "update.home_assistant_core_update"
    hass.states.async_set(eid, "off", {"installed_version": "1", "latest_version": "2", "skipped_version": "2"})
    res = await check_device_updates(mgr)
    assert res.status == "warn" and res.items[0]["risk"] == "medium"
    mgr.vuln_data.return_value = {"core": {"advisories": [{"product": "core"}]}}
    res = await check_device_updates(mgr)
    assert res.status == "fail" and res.items[0]["risk"] == "high"
    hass.states.async_set(eid, "off", {"installed_version": "2", "latest_version": "2", "skipped_version": "2"})
    assert (await check_device_updates(mgr)).status == "pass"


@pytest.mark.parametrize(
    ("name", "hit"),
    [
        ("Auto update", True), ("Automatic firmware update", True), ("Install updates automatically", True), ("Auto-update enabled", True), ("auto_update", True),
        ("Autoplay", False), ("Update channel", False), ("Auto brightness", False),
    ],
)
def test_auto_names(name, hit):
    assert bool(_AUTO_RE.search(_words(name))) is hit
