"""Manual lockdown: switch off every remote way in for a fixed time."""

from __future__ import annotations

from datetime import datetime, timedelta
import logging
from typing import Any

from homeassistant.components import persistent_notification
from homeassistant.core import CALLBACK_TYPE, HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.event import async_track_point_in_utc_time
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .const import DOMAIN, SIGNAL_UPDATED
from .activity import log_event

_LOGGER = logging.getLogger(__name__)

STORE_KEY = f"{DOMAIN}.lockdown"
NOTIFY_ID = f"{DOMAIN}_lockdown"
LOCKDOWN_HOURS = (1, 6, 24)

# Add-ons that let people in from outside the home network.
REMOTE_ADDONS = {
    "homeway": "Homeway",
    "cloudflared": "Cloudflare Tunnel",
    "nginx_proxy_manager": "Nginx Proxy Manager",
    "nginxproxymanager": "Nginx Proxy Manager",
    "nginx_proxy": "NGINX SSL proxy",
    "tailscale": "Tailscale",
    "zerotier": "ZeroTier",
    "wireguard": "WireGuard",
    "ngrok": "ngrok",
}


def _remote_name(slug: str) -> str | None:
    """Return a friendly name if this add-on slug is a remote access add-on."""
    short = slug.split("_", 1)[1] if "_" in slug and len(slug.split("_", 1)[0]) == 8 else slug
    for key, name in REMOTE_ADDONS.items():
        if short == key or short.startswith(f"{key}_") or key in short:
            return name
    return None


class Lockdown:
    """Stops remote access add-ons and Nabu Casa remote, then restores them."""

    def __init__(self, hass: HomeAssistant) -> None:
        """Initialise."""
        self.hass = hass
        self._store: Store[dict[str, Any]] = Store(hass, 1, STORE_KEY)
        self._data: dict[str, Any] = {}
        self._unsub: CALLBACK_TYPE | None = None

    # ---------------------------------------------------------------- state

    @property
    def until(self) -> datetime | None:
        """End of the current lockdown, if any."""
        if raw := self._data.get("until"):
            return dt_util.parse_datetime(raw)
        return None

    @property
    def active(self) -> bool:
        """Is a lockdown running."""
        return (until := self.until) is not None and until > dt_util.utcnow()

    def info(self) -> dict[str, Any]:
        """Data for the panel."""
        return {
            "active": self.active,
            "until": self._data.get("until"),
            "stopped": [a["name"] for a in self._data.get("addons", [])],
            "cloud": bool(self._data.get("cloud")),
            "hours": list(LOCKDOWN_HOURS),
        }

    # ------------------------------------------------------------ lifecycle

    async def async_load(self) -> None:
        """Load state and pick up a lockdown that was running before a restart."""
        self._data = await self._store.async_load() or {}
        if not self._data.get("until"):
            return
        if self.active:
            # Add-ons with boot "auto" start again after a host reboot.
            await self._stop_targets()
            self._schedule()
        else:
            await self.async_end(reason="time up")

    @callback
    def async_unload(self) -> None:
        """Cancel the timer (state stays stored)."""
        if self._unsub:
            self._unsub()
            self._unsub = None

    def _schedule(self) -> None:
        self.async_unload()
        if (until := self.until) is None:
            return

        async def _finish(_now: datetime) -> None:
            self._unsub = None
            await self.async_end(reason="time up")

        self._unsub = async_track_point_in_utc_time(self.hass, _finish, until)

    def _client(self) -> Any | None:
        try:
            from homeassistant.components.hassio import get_supervisor_client  # noqa: PLC0415

            return get_supervisor_client(self.hass)
        except Exception:  # noqa: BLE001
            return None

    async def async_targets(self) -> tuple[list[dict[str, str]], bool]:
        """Running remote add-ons, and whether Nabu Casa remote is connected."""
        addons: list[dict[str, str]] = []
        if (client := self._client()) is not None:
            try:
                for addon in await client.addons.list():
                    name = _remote_name(addon.slug)
                    if name and str(addon.state) in ("started", "AddonState.STARTED"):
                        addons.append({"slug": addon.slug, "name": addon.name or name})
            except Exception as err:  # noqa: BLE001
                _LOGGER.warning("Could not list add-ons: %s", err)
        cloud = False
        if "cloud" in self.hass.config.components:
            try:
                cloud_obj = self.hass.data["cloud"]
                cloud = bool(cloud_obj.is_logged_in and cloud_obj.client.prefs.remote_enabled)
            except Exception:  # noqa: BLE001
                cloud = False
        return addons, cloud

    async def _stop_targets(self) -> None:
        client = self._client()
        for addon in self._data.get("addons", []):
            if client is None:
                break
            try:
                await client.addons.stop_addon(addon["slug"])
            except Exception as err:  # noqa: BLE001
                _LOGGER.warning("Lockdown could not stop %s: %s", addon["slug"], err)
        if self._data.get("cloud") and self.hass.services.has_service("cloud", "remote_disconnect"):
            await self.hass.services.async_call("cloud", "remote_disconnect", blocking=True)

    async def async_start(self, hours: int, who: str) -> str:
        """Start a lockdown."""
        if hours not in LOCKDOWN_HOURS:
            raise HomeAssistantError("Choose 1, 6 or 24 hours")
        if self.active:
            raise HomeAssistantError("A lockdown is already running")
        addons, cloud = await self.async_targets()
        if not addons and not cloud:
            raise HomeAssistantError(
                "Nothing to switch off: no remote access add-on is running and Home Assistant "
                "Cloud remote is not connected. If you forward a port on your router, "
                "switch that rule off on the router instead."
            )
        until = dt_util.utcnow() + timedelta(hours=hours)
        self._data = {"until": until.isoformat(), "addons": addons, "cloud": cloud, "by": who}
        await self._store.async_save(self._data)
        _LOGGER.warning("Lockdown started by %s for %s hour(s)", who, hours)
        log_event(self.hass, "lockdown", f"Started by {who} for {hours} hour{'s' if hours > 1 else ''}")
        await self._stop_targets()
        self._schedule()
        names = [a["name"] for a in addons] + (["Home Assistant Cloud remote"] if cloud else [])
        local_end = dt_util.as_local(until).strftime("%a %d %b %H:%M")
        message = (
            f"Remote access is off until {local_end}: {', '.join(names)}. "
            "Logging in at home still works. It turns back on by itself, "
            "or press End lockdown on the Security Check page at home."
        )
        persistent_notification.async_create(self.hass, message, "🔒 Lockdown on", NOTIFY_ID)
        async_dispatcher_send(self.hass, SIGNAL_UPDATED)
        return message

    async def async_end(self, reason: str = "ended early") -> str:
        """End the lockdown and restore what was switched off."""
        self.async_unload()
        data, self._data = self._data, {}
        await self._store.async_save(self._data)
        client = self._client()
        restored: list[str] = []
        for addon in data.get("addons", []):
            if client is None:
                break
            try:
                await client.addons.start_addon(addon["slug"])
                restored.append(addon["name"])
            except Exception as err:  # noqa: BLE001
                _LOGGER.warning("Lockdown could not restart %s: %s", addon["slug"], err)
        if data.get("cloud") and self.hass.services.has_service("cloud", "remote_connect"):
            await self.hass.services.async_call("cloud", "remote_connect", blocking=True)
            restored.append("Home Assistant Cloud remote")
        _LOGGER.warning("Lockdown %s", reason)
        log_event(self.hass, "lockdown", f"Lockdown {reason}" + (f", restored {', '.join(restored)}" if restored else ""))
        message = (
            f"Lockdown {reason}. Remote access is back on: {', '.join(restored)}."
            if restored
            else f"Lockdown {reason}."
        )
        persistent_notification.async_create(self.hass, message, "🔓 Lockdown over", NOTIFY_ID)
        async_dispatcher_send(self.hass, SIGNAL_UPDATED)
        return message
