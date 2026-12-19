"""Fix flows for the issues shown under Settings > Repairs."""

from __future__ import annotations

from typing import Any

try:
    import probatio as vol
except ImportError:  # older Home Assistant
    import voluptuous as vol

from homeassistant.components.repairs import RepairsFlow
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResult
from homeassistant.exceptions import HomeAssistantError

from .const import DOMAIN


class SecurityFixFlow(RepairsFlow):
    """Show the problem, then fix it (or show the steps)."""

    def __init__(self, check_id: str) -> None:
        """Initialise."""
        self.check_id = check_id

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> FlowResult:
        """Start."""
        return await self.async_step_confirm()

    async def async_step_confirm(self, user_input: dict[str, Any] | None = None) -> FlowResult:
        """Confirm and run."""
        mgr = self.hass.data.get(DOMAIN)
        res = mgr.result(self.check_id) if mgr else None
        if res is None:
            return self.async_abort(reason="gone")
        placeholders = {
            "title": res.title,
            "summary": res.summary,
            "details": "\n".join(f"- {d}" for d in res.details[:15]) or "-",
            "steps": "\n".join(f"{i}. {s}" for i, s in enumerate(res.guide, 1)) or "-",
            "warning": res.fix_warning or "",
        }
        if res.fix != "auto":
            return self.async_abort(reason="manual_steps", description_placeholders=placeholders)
        if user_input is not None:
            try:
                message = await mgr.async_fix(self.check_id)
            except HomeAssistantError as err:
                return self.async_abort(reason="fix_failed", description_placeholders={"error": str(err)})
            return self.async_abort(reason="fixed", description_placeholders={"message": message})
        return self.async_show_form(
            step_id="confirm", data_schema=vol.Schema({}), description_placeholders=placeholders
        )


async def async_create_fix_flow(
    hass: HomeAssistant, issue_id: str, data: dict[str, str | int | float | None] | None
) -> RepairsFlow:
    """Create the fix flow."""
    check_id = str((data or {}).get("check_id") or issue_id.removeprefix("check_"))
    return SecurityFixFlow(check_id)
