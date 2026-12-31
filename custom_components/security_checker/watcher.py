"""Re-checks soon after an update appears, is installed or is skipped, however that happened."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from homeassistant.const import EVENT_STATE_CHANGED
from homeassistant.core import CALLBACK_TYPE, Event, HomeAssistant, callback
from homeassistant.helpers.event import async_call_later

from .const import UPDATE_RECHECK_DELAY

if TYPE_CHECKING:
    from .manager import SecurityManager


@callback
def _is_update(data: dict) -> bool:
    return data["entity_id"].startswith("update.")


class UpdateWatcher:
    """Listens to update entities, so old alerts clear without waiting for the 6-hour check."""

    def __init__(self, hass: HomeAssistant, mgr: SecurityManager) -> None:
        """Initialise."""
        self.hass = hass
        self.mgr = mgr
        self._timer: CALLBACK_TYPE | None = None

    @callback
    def async_start(self) -> CALLBACK_TYPE:
        """Start listening. Returns the function that stops it."""
        unsub = self.hass.bus.async_listen(EVENT_STATE_CHANGED, self._changed, event_filter=_is_update)

        @callback
        def stop() -> None:
            unsub()
            if self._timer:
                self._timer()
                self._timer = None

        return stop

    @callback
    def _changed(self, _event: Event) -> None:
        # One timer covers a batch of updates; later changes don't push it back.
        if self._timer is None and self.mgr.updates_changed():
            self._timer = async_call_later(self.hass, UPDATE_RECHECK_DELAY, self._recheck)

    async def _recheck(self, _now: datetime) -> None:
        self._timer = None
        if self.mgr.updates_changed():  # may have been checked, or put back, meanwhile
            await self.mgr.async_refresh()
