"""Security score sensor."""

from __future__ import annotations

from homeassistant.components.sensor import SensorEntity, SensorStateClass
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .entity import SecurityEntity
from .recovery import list_bans


async def async_setup_entry(hass: HomeAssistant, entry, async_add_entities: AddEntitiesCallback) -> None:
    """Add the score sensor."""
    async_add_entities([SecurityScore(entry.runtime_data)])


class SecurityScore(SecurityEntity, SensorEntity):
    """Percent of checks passing."""

    _attr_translation_key = "score"
    _attr_native_unit_of_measurement = "%"
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_icon = "mdi:shield-check"

    def __init__(self, manager) -> None:
        """Initialise."""
        super().__init__(manager)
        self._attr_unique_id = "security_checker_score"

    @property
    def native_value(self) -> int | None:
        """Score."""
        return self.manager.score() if self.manager.results else None

    @property
    def extra_state_attributes(self) -> dict:
        """Counts."""
        res = self.manager.results
        return {
            "failed": sum(r.status == "fail" for r in res),
            "warnings": sum(r.status == "warn" for r in res),
            "to_confirm": sum(r.status == "manual" for r in res),
            "passed": sum(r.status == "pass" for r in res),
            "banned_ips": len(list_bans(self.hass)["bans"]),
            "last_run": self.manager.last_run,
        }
