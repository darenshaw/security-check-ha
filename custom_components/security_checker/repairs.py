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
from homeassistant.helpers import selector

from .checks import BREAKING_REASONS, UPDATE_REASONS
from .const import DOMAIN, PANEL_URL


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
            "details": "\n".join(f"- {d}" for d in res.lines()[:15]) or "-",
            "steps": "\n".join(f"{i}. {s}" for i, s in enumerate(res.guide, 1)) or "-",
            "warning": res.fix_warning or "",
            "panel": f"/{PANEL_URL}",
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


class IgnoreUpdateFlow(RepairsFlow):
    """List the waiting updates, and ignore one with a reason."""

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> FlowResult:
        """Start with an up-to-date list."""
        mgr = self.hass.data.get(DOMAIN)
        if mgr is not None and mgr.updates_changed():
            await mgr.async_refresh()
        return await self.async_step_ignore()

    async def async_step_ignore(self, user_input: dict[str, Any] | None = None) -> FlowResult:
        """Pick an update and a reason."""
        mgr = self.hass.data.get(DOMAIN)
        res = mgr.result("updates") if mgr else None
        items = {i["key"]: i for i in res.items if not i["ignored"]} if res else {}
        if not items:
            return self.async_abort(reason="gone")
        errors: dict[str, str] = {}
        if user_input is not None:
            key, reason = user_input["update"], user_input["reason"]
            note = user_input.get("note", "")
            if key not in items:  # installed or replaced by a newer one while this was open
                errors["base"] = "list_changed"
            elif reason == "Other" and not note.strip():
                errors["note"] = "note_needed"
            else:
                try:
                    await mgr.async_ignore(key, True, reason, note)
                except HomeAssistantError as err:
                    return self.async_abort(reason="fix_failed", description_placeholders={"error": str(err)})
                # Abort, not create_entry: that would delete the notice while others are still waiting.
                return self.async_abort(
                    reason="ignored_more" if len(items) > 1 else "ignored",
                    description_placeholders={"update": items[key]["text"], "count": str(len(items) - 1)},
                )
        schema = vol.Schema(
            {
                vol.Required("update", default=next(iter(items))): selector.SelectSelector(
                    selector.SelectSelectorConfig(
                        options=[selector.SelectOptionDict(value=k, label=i["text"]) for k, i in items.items()],
                        mode=selector.SelectSelectorMode.DROPDOWN,
                    )
                ),
                vol.Required("reason"): selector.SelectSelector(
                    selector.SelectSelectorConfig(
                        options=[
                            *(selector.SelectOptionDict(value=r, label=f"{r} (score not lowered)") for r in BREAKING_REASONS),
                            *(selector.SelectOptionDict(value=r, label=f"{r} (still counts)") for r in UPDATE_REASONS),
                        ],
                        mode=selector.SelectSelectorMode.DROPDOWN,
                    )
                ),
                vol.Optional("note"): selector.TextSelector(selector.TextSelectorConfig(multiline=True)),
            }
        )
        if user_input is not None:  # keep what was typed
            keep = {k: v for k, v in user_input.items() if k != "update" or v in items}
            schema = self.add_suggested_values_to_schema(schema, keep)
        return self.async_show_form(
            step_id="ignore",
            data_schema=schema,
            errors=errors,
            description_placeholders={
                "details": "\n".join(
                    f"- **{i['text']}**: {i['risk']} risk to skip. {i['risk_why']}" for i in items.values()
                ),
                "panel": f"/{PANEL_URL}",
            },
        )


async def async_create_fix_flow(
    hass: HomeAssistant, issue_id: str, data: dict[str, str | int | float | None] | None
) -> RepairsFlow:
    """Create the fix flow."""
    check_id = str((data or {}).get("check_id") or issue_id.removeprefix("check_"))
    if check_id == "updates":
        return IgnoreUpdateFlow()
    return SecurityFixFlow(check_id)
