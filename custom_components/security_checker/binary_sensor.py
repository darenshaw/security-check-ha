"""One problem sensor per check: on = needs attention."""

from __future__ import annotations

from homeassistant.components.binary_sensor import BinarySensorDeviceClass, BinarySensorEntity
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .checks import CHECKS
from .entity import SecurityEntity


async def async_setup_entry(hass: HomeAssistant, entry, async_add_entities: AddEntitiesCallback) -> None:
    """Add a sensor for every check."""
    async_add_entities(CheckSensor(entry.runtime_data, check_id) for check_id, _ in CHECKS)


class CheckSensor(SecurityEntity, BinarySensorEntity):
    """A single check."""

    _attr_device_class = BinarySensorDeviceClass.PROBLEM
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, manager, check_id: str) -> None:
        """Initialise."""
        super().__init__(manager)
        self.check_id = check_id
        self._attr_unique_id = f"security_checker_{check_id}"
        self._attr_translation_key = check_id

    @property
    def available(self) -> bool:
        """Unavailable until checked, or when the check can't run here."""
        res = self.manager.result(self.check_id)
        return res is not None and res.status != "unknown"

    @property
    def is_on(self) -> bool | None:
        """On when it fails, warns or needs confirming."""
        res = self.manager.result(self.check_id)
        return None if res is None else res.status in ("fail", "warn", "manual")

    @property
    def extra_state_attributes(self) -> dict:
        """Result details."""
        res = self.manager.result(self.check_id)
        if res is None:
            return {}
        return {"status": res.status, "severity": res.severity, "summary": res.summary, "details": res.details[:20]}
