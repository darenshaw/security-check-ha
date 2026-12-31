"""Security Check for HA: checks Home Assistant security and fixes what it can."""

from __future__ import annotations

from pathlib import Path

from homeassistant.components import panel_custom
from homeassistant.components.http import StaticPathConfig
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.event import async_call_later, async_track_time_interval

from . import websocket
from .const import DOMAIN, PANEL_URL, SCAN_INTERVAL, STATIC_URL, VERSION
from .activity import ActivityLog
from .alerts import Alerts
from .lockdown import Lockdown
from .manager import SecurityManager
from .watcher import UpdateWatcher
from .recovery import RecoverShortcutView, RecoveryKeys, RecoveryView

DATA_KEYS = f"{DOMAIN}_keys"

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)

PLATFORMS = [Platform.BINARY_SENSOR, Platform.SENSOR]

type SecurityConfigEntry = ConfigEntry[SecurityManager]


async def async_setup(hass: HomeAssistant, config: dict) -> bool:
    """Register things that live for the whole HA run."""
    await hass.http.async_register_static_paths(
        [StaticPathConfig(STATIC_URL, str(Path(__file__).parent / "frontend"), False)]
    )
    websocket.async_register(hass)
    keys = RecoveryKeys(hass)
    await keys.async_load()
    hass.data[DATA_KEYS] = keys
    hass.http.register_view(
        RecoveryView(hass, keys, lambda: getattr(hass.data.get(DOMAIN), "entry", None))
    )
    hass.http.register_view(RecoverShortcutView())
    return True


async def async_setup_entry(hass: HomeAssistant, entry: SecurityConfigEntry) -> bool:
    """Set up from the config entry."""
    if entry.title == "Security Checker":  # renamed in 1.0.0
        hass.config_entries.async_update_entry(entry, title="Security Check for HA")
    manager = SecurityManager(hass, entry, hass.data[DATA_KEYS])
    await manager.async_load()
    manager.lockdown = Lockdown(hass)
    await manager.lockdown.async_load()
    entry.async_on_unload(manager.lockdown.async_unload)
    manager.activity = ActivityLog(hass)
    await manager.activity.async_load()
    manager.alerts = Alerts(hass, manager)
    await manager.alerts.async_start()
    entry.async_on_unload(manager.alerts.async_stop)
    entry.runtime_data = manager
    hass.data[DOMAIN] = manager

    await panel_custom.async_register_panel(
        hass,
        frontend_url_path=PANEL_URL,
        webcomponent_name="security-checker-panel",
        sidebar_title="Security Check",
        sidebar_icon="mdi:shield-lock",
        module_url=f"{STATIC_URL}/security-checker-panel.js?v={VERSION}",
        require_admin=True,
        config={},
    )

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    async def _run(_now=None) -> None:
        await manager.async_run()

    # First run shortly after start-up, so every integration has loaded.
    entry.async_on_unload(async_call_later(hass, 30, _run))
    entry.async_on_unload(async_track_time_interval(hass, _run, SCAN_INTERVAL))
    entry.async_on_unload(UpdateWatcher(hass, manager).async_start())
    entry.async_on_unload(entry.add_update_listener(_options_updated))
    return True


async def _options_updated(hass: HomeAssistant, entry: SecurityConfigEntry) -> None:
    await entry.runtime_data.async_run()


async def async_unload_entry(hass: HomeAssistant, entry: SecurityConfigEntry) -> bool:
    """Unload."""
    from homeassistant.components import frontend  # noqa: PLC0415

    frontend.async_remove_panel(hass, PANEL_URL)
    ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if ok:
        hass.data.pop(DOMAIN, None)
    return ok


async def async_remove_entry(hass: HomeAssistant, entry: SecurityConfigEntry) -> None:
    """Delete stored data and repairs when the integration is removed."""
    from homeassistant.helpers import issue_registry as ir  # noqa: PLC0415
    from homeassistant.helpers.storage import Store  # noqa: PLC0415

    from .const import STORAGE_KEY  # noqa: PLC0415

    await Store(hass, 1, STORAGE_KEY).async_remove()
    lockdown = Lockdown(hass)
    lockdown._data = await Store(hass, 1, f"{DOMAIN}.lockdown").async_load() or {}  # noqa: SLF001
    if lockdown.until is not None:
        # Never leave remote access switched off after removal.
        await lockdown.async_end(reason="ended because Security Check was removed")
    await Store(hass, 1, f"{DOMAIN}.lockdown").async_remove()
    await Store(hass, 1, f"{DOMAIN}.alerts").async_remove()
    await Store(hass, 1, f"{DOMAIN}.vulns").async_remove()
    await Store(hass, 1, f"{DOMAIN}.activity").async_remove()
    if (keys := hass.data.get(DATA_KEYS)) is not None:
        await keys.async_clear()
    registry = ir.async_get(hass)
    for (domain, issue_id) in list(registry.issues):
        if domain == DOMAIN:
            ir.async_delete_issue(hass, DOMAIN, issue_id)
