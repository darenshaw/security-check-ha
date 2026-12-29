"""Find updates that have been switched off, skipped or turned to manual.

Home Assistant only says an update is waiting if the device tells it, the
update sensor is on and nobody pressed Skip. This looks for the gaps.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr, entity_registry as er

# "Auto update", "Automatic firmware updates", "Install updates automatically"...
_AUTO_RE = re.compile(r"\bauto\w*\s(?:\w+\s)?(?:update|upgrade)|\b(?:update|upgrade)s?\s(?:\w+\s)?auto", re.IGNORECASE)


@dataclass
class Firmware:
    """What was found."""

    # (key, text, risk, why)
    found: list[tuple[str, str, str, str]] = field(default_factory=list)
    # (key, text, what the risk rating needs)
    skipped: list[tuple[str, str, dict[str, Any]]] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)


def _words(*parts: str | None) -> str:
    return " ".join(re.sub(r"[_-]", " ", p) for p in parts if p)


def _risk(device: dr.DeviceEntry | None) -> tuple[str, str]:
    """Devices on your network can be reached directly; Zigbee and Bluetooth ones can't."""
    if device and any(kind == dr.CONNECTION_NETWORK_MAC for kind, _ in device.connections):
        return "medium", "It's on your network, so an unfixed hole could be reached from there."
    return "low", "It doesn't look like it's directly on your network."


def scan(hass: HomeAssistant) -> Firmware:
    """Look through the entity and device lists."""
    res = Firmware()
    entities, devices = er.async_get(hass), dr.async_get(hass)
    for entry in list(entities.entities.values()):
        device = devices.async_get(entry.device_id) if entry.device_id else None
        if device and device.disabled_by:
            continue
        label = (device and (device.name_by_user or device.name)) or entry.name or entry.original_name or entry.entity_id
        state = hass.states.get(entry.entity_id)
        if entry.domain == "update":
            if entry.disabled_by in (er.RegistryEntryDisabler.USER, er.RegistryEntryDisabler.INTEGRATION):
                risk, why = _risk(device)
                who = "you or another admin switched it off" if entry.disabled_by == er.RegistryEntryDisabler.USER else "it's off by default"
                res.found.append(
                    (f"device_updates|disabled|{entry.entity_id}", f"{label}: the update sensor is off ({who}), so you won't hear about updates", risk, why)
                )
            elif state is None or entry.disabled_by:
                continue
            else:
                if state.state in ("unknown", "unavailable"):
                    res.unreadable.append(label)
        elif (
            entry.domain == "switch"
            and state is not None
            and state.state == "off"
            and _AUTO_RE.search(_words(entry.original_name, entry.translation_key) or _words(entry.entity_id.split(".")[1]))
        ):
            risk, why = _risk(device)
            res.found.append(
                (f"device_updates|auto|{entry.entity_id}", f"{label}: automatic updates are switched off, so you need to install them yourself", risk, why)
            )
    for state in hass.states.async_all("update"):
        latest = state.attributes.get("latest_version")
        if latest and state.attributes.get("skipped_version") == latest and state.attributes.get("installed_version") != latest:
            entry = entities.async_get(state.entity_id)
            name = state.attributes.get("title") or state.name
            res.skipped.append(
                (
                    f"device_updates|skipped|{state.entity_id}|{latest}",
                    f"{name}: {state.attributes.get('installed_version') or '?'} -> {latest} was skipped in Home Assistant, so it no longer shows as waiting",
                    {"entity_id": state.entity_id, "platform": entry.platform if entry else "", "summary": str(state.attributes.get("release_summary") or "")},
                )
            )
    res.unreadable.sort()
    return res
