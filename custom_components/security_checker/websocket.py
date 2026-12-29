"""WebSocket commands used by the Security panel."""

from __future__ import annotations

from typing import Any

try:
    import probatio as vol
except ImportError:  # older Home Assistant
    import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError

from .const import DOMAIN
from .help import AREAS, HELP
from .recovery import async_unban, async_unban_all, list_bans


@callback
def async_register(hass: HomeAssistant) -> None:
    """Register commands."""
    for cmd in (ws_results, ws_run, ws_fix, ws_unconfirm, ws_unban, ws_unban_one, ws_bans, ws_lockdown_start, ws_lockdown_end, ws_test_alert, ws_ignore, ws_update):
        websocket_api.async_register_command(hass, cmd)


def _manager(hass: HomeAssistant, connection: Any, msg_id: int) -> Any | None:
    mgr = hass.data.get(DOMAIN)
    if mgr is None:
        connection.send_error(msg_id, "not_set_up", "Add the Security Check for HA integration first")
    return mgr


def _payload(mgr: Any) -> dict[str, Any]:
    return {
        "results": [r.as_dict() for r in mgr.results],
        "last_run": mgr.last_run,
        "running": mgr.running,
        "score": mgr.score(),
        "remote_access": mgr.remote_access,
        "recovery": mgr.recovery.info(),
        "entry_id": mgr.entry.entry_id,
        "bans": list_bans(mgr.hass),
        "lockdown": mgr.lockdown.info() if mgr.lockdown else None,
        "alerts": mgr.alerts.info() if mgr.alerts else None,
        "activity": mgr.activity.as_list() if mgr.activity else [],
        "router": mgr.router_info(),
        "updates": mgr.update_status(),
        "help": {cid: {"what": w, "why": y} for cid, (w, y) in HELP.items()},
        "areas": AREAS,
    }


@websocket_api.require_admin
@websocket_api.websocket_command({vol.Required("type"): f"{DOMAIN}/results"})
@callback
def ws_results(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict) -> None:
    """Return the latest results."""
    if mgr := _manager(hass, connection, msg["id"]):
        connection.send_result(msg["id"], _payload(mgr))


@websocket_api.require_admin
@websocket_api.websocket_command({vol.Required("type"): f"{DOMAIN}/run"})
@websocket_api.async_response
async def ws_run(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict) -> None:
    """Run all checks now."""
    if mgr := _manager(hass, connection, msg["id"]):
        await mgr.async_run()
        connection.send_result(msg["id"], _payload(mgr))


@websocket_api.require_admin
@websocket_api.websocket_command({vol.Required("type"): f"{DOMAIN}/fix", vol.Required("check_id"): str})
@websocket_api.async_response
async def ws_fix(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict) -> None:
    """Apply the fix (or record a confirmation) for one check."""
    if mgr := _manager(hass, connection, msg["id"]):
        try:
            message = await mgr.async_fix(msg["check_id"])
        except HomeAssistantError as err:
            connection.send_error(msg["id"], "fix_failed", str(err))
            return
        connection.send_result(msg["id"], {"message": message, **_payload(mgr)})


@websocket_api.require_admin
@websocket_api.websocket_command({vol.Required("type"): f"{DOMAIN}/unconfirm", vol.Required("check_id"): str})
@websocket_api.async_response
async def ws_unconfirm(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict) -> None:
    """Undo a manual confirmation."""
    if mgr := _manager(hass, connection, msg["id"]):
        await mgr.async_confirm(msg["check_id"], confirmed=False)
        await mgr.async_run()
        connection.send_result(msg["id"], _payload(mgr))


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): f"{DOMAIN}/ignore",
        vol.Required("key"): str,
        vol.Optional("ignore", default=True): bool,
        vol.Optional("reason", default=""): str,
        vol.Optional("note", default=""): str,
    }
)
@websocket_api.async_response
async def ws_ignore(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict) -> None:
    """Ignore (or stop ignoring) one finding."""
    if mgr := _manager(hass, connection, msg["id"]):
        try:
            await mgr.async_ignore(msg["key"], msg["ignore"], msg["reason"], msg["note"])
        except HomeAssistantError as err:
            connection.send_error(msg["id"], "ignore_failed", str(err))
            return
        connection.send_result(msg["id"], _payload(mgr))


@websocket_api.require_admin
@websocket_api.websocket_command({vol.Required("type"): f"{DOMAIN}/update", vol.Required("entity_id"): str})
@websocket_api.async_response
async def ws_update(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict) -> None:
    """Install one waiting update."""
    if mgr := _manager(hass, connection, msg["id"]):
        try:
            message = await mgr.async_start_update(msg["entity_id"], connection.context(msg))
        except HomeAssistantError as err:
            connection.send_error(msg["id"], "update_failed", str(err))
            return
        connection.send_result(msg["id"], {"message": message, **_payload(mgr)})


@websocket_api.require_admin
@websocket_api.websocket_command({vol.Required("type"): f"{DOMAIN}/unban_all"})
@websocket_api.async_response
async def ws_unban(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict) -> None:
    """Clear every IP ban without a restart."""
    message = await async_unban_all(hass)
    connection.send_result(msg["id"], {"message": message, "bans": list_bans(hass)})


@websocket_api.require_admin
@websocket_api.websocket_command({vol.Required("type"): f"{DOMAIN}/unban", vol.Required("ip"): str})
@websocket_api.async_response
async def ws_unban_one(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict) -> None:
    """Unban a single IP address without a restart."""
    message = await async_unban(hass, msg["ip"])
    connection.send_result(msg["id"], {"message": message, "bans": list_bans(hass)})


@websocket_api.require_admin
@websocket_api.websocket_command({vol.Required("type"): f"{DOMAIN}/bans"})
@callback
def ws_bans(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict) -> None:
    """List banned IPs and recent failed logins."""
    connection.send_result(msg["id"], list_bans(hass))


@websocket_api.require_admin
@websocket_api.websocket_command(
    {vol.Required("type"): f"{DOMAIN}/lockdown_start", vol.Required("hours"): int}
)
@websocket_api.async_response
async def ws_lockdown_start(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict) -> None:
    """Switch off remote access for a fixed time."""
    if mgr := _manager(hass, connection, msg["id"]):
        user = connection.user
        who = user.name if user else "unknown"
        try:
            message = await mgr.lockdown.async_start(msg["hours"], who)
        except HomeAssistantError as err:
            connection.send_error(msg["id"], "lockdown_failed", str(err))
            return
        connection.send_result(msg["id"], {"message": message, **_payload(mgr)})


@websocket_api.require_admin
@websocket_api.websocket_command({vol.Required("type"): f"{DOMAIN}/lockdown_end"})
@websocket_api.async_response
async def ws_lockdown_end(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict) -> None:
    """End the lockdown early."""
    if mgr := _manager(hass, connection, msg["id"]):
        if not mgr.lockdown.active:
            connection.send_error(msg["id"], "not_active", "No lockdown is running")
            return
        message = await mgr.lockdown.async_end()
        connection.send_result(msg["id"], {"message": message, **_payload(mgr)})


@websocket_api.require_admin
@websocket_api.websocket_command({vol.Required("type"): f"{DOMAIN}/test_alert"})
@websocket_api.async_response
async def ws_test_alert(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict) -> None:
    """Send a test notification to the chosen phone."""
    if mgr := _manager(hass, connection, msg["id"]):
        ok = await mgr.alerts.async_send("🛡️ Security Check", "Test alert: security alerts will arrive here.")
        if not ok:
            connection.send_error(msg["id"], "not_sent", "Not sent. Choose a phone under Security Check settings first.")
            return
        connection.send_result(msg["id"], {"message": f"Test alert sent to {mgr.alerts.service}."})
