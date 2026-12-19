"""Activity log: bans, unbans, wrong logins, lockdowns, alerts and changes, kept 28 days."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .const import DOMAIN

STORE_KEY = f"{DOMAIN}.activity"
KEEP = timedelta(days=28)
MAX_EVENTS = 1000

# kind -> (emoji, label) for the panel
KINDS = {
    "ban": ("🚫", "Banned"),
    "unban": ("✅", "Unbanned"),
    "failed_login": ("🔑", "Wrong password"),
    "burst": ("⚠️", "Lots of wrong logins"),
    "lockdown": ("🔒", "Lockdown"),
    "recovery": ("🛟", "Recovery page used"),
    "router": ("📡", "Router"),
    "alert": ("🔔", "Alert sent"),
    "fix": ("🛠️", "Fix applied"),
    "ignore": ("📝", "Ignored"),
}


class ActivityLog:
    """A small rolling log of security events."""

    def __init__(self, hass: HomeAssistant) -> None:
        """Initialise."""
        self.hass = hass
        self._store: Store[dict[str, Any]] = Store(hass, 1, STORE_KEY)
        self.events: list[dict[str, Any]] = []

    async def async_load(self) -> None:
        """Load and prune."""
        data = await self._store.async_load() or {}
        self.events = data.get("events", [])
        self._prune()

    def _prune(self) -> None:
        cutoff = (dt_util.utcnow() - KEEP).isoformat()
        self.events = [e for e in self.events if e.get("at", "") >= cutoff][-MAX_EVENTS:]

    @callback
    def add(self, kind: str, text: str, **extra: Any) -> None:
        """Record one event (saved a few seconds later)."""
        self.events.append({"at": dt_util.utcnow().isoformat(), "kind": kind, "text": text, **extra})
        self._prune()
        self._store.async_delay_save(lambda: {"events": self.events}, 5)

    async def async_clear(self) -> None:
        """Forget everything (when the integration is removed)."""
        self.events = []
        await self._store.async_remove()

    def as_list(self) -> list[dict[str, Any]]:
        """Newest first, for the panel."""
        return [
            {**e, "icon": KINDS.get(e["kind"], ("•", e["kind"]))[0], "label": KINDS.get(e["kind"], ("•", e["kind"]))[1]}
            for e in reversed(self.events)
        ]


@callback
def log_event(hass: HomeAssistant, kind: str, text: str, **extra: Any) -> None:
    """Record an event if Security Check for HA is running; never raises."""
    mgr = hass.data.get(DOMAIN)
    log = getattr(mgr, "activity", None)
    if log is not None:
        try:
            log.add(kind, text, **extra)
        except Exception:  # noqa: BLE001
            pass
