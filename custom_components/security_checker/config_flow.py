"""Config flow: asks if it should check your security, and how you connect from outside."""

from __future__ import annotations

from typing import Any

try:
    import probatio as vol
except ImportError:  # older Home Assistant
    import voluptuous as vol

from homeassistant.config_entries import ConfigEntry, ConfigFlow, ConfigFlowResult, OptionsFlow
from homeassistant.core import callback
from homeassistant.helpers.selector import (
    BooleanSelector,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
)

from .const import CONF_ALERT_BANS, CONF_ALERT_CHECKS, CONF_NOTIFY, CONF_RECOVERY_REMOTE, CONF_REMOTE_ACCESS, DOMAIN, REMOTE_HOMEWAY, REMOTE_NABU_CASA, REMOTE_NONE, REMOTE_OPTIONS

from .alerts import notify_services

NO_ALERTS = "none"


def _remote_selector() -> SelectSelector:
    return SelectSelector(
        SelectSelectorConfig(
            options=REMOTE_OPTIONS,
            mode=SelectSelectorMode.LIST,
            translation_key="remote_access",
        )
    )


class SecurityCheckerConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle setup."""

    VERSION = 1

    def __init__(self) -> None:
        """Initialise."""
        self._guess = REMOTE_NONE

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Ask: do you want me to check your security?"""
        if user_input is not None:
            if not user_input.get("check_now"):
                return self.async_abort(reason="not_now")
            return await self.async_step_remote()
        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema({vol.Required("check_now", default=True): BooleanSelector()}),
        )

    async def async_step_remote(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Ask how they reach Home Assistant away from home."""
        if user_input is not None:
            return self.async_create_entry(
                title="Security Check for HA",
                data={CONF_REMOTE_ACCESS: user_input[CONF_REMOTE_ACCESS]},
            )
        guess = REMOTE_NONE
        if _cloud_logged_in(self.hass):
            guess = REMOTE_NABU_CASA
        if "hassio" in self.hass.config.components:
            from homeassistant.components.hassio import get_addons_info  # noqa: PLC0415

            try:
                addons = get_addons_info(self.hass) or {}
            except Exception:  # noqa: BLE001
                addons = {}
            if any("homeway" in slug for slug in addons):
                guess = REMOTE_HOMEWAY
        return self.async_show_form(
            step_id="remote",
            data_schema=vol.Schema({vol.Required(CONF_REMOTE_ACCESS, default=guess): _remote_selector()}),
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        """Options."""
        return SecurityCheckerOptionsFlow()


def _cloud_logged_in(hass) -> bool:
    try:
        from homeassistant.components.cloud import async_is_logged_in  # noqa: PLC0415

        return async_is_logged_in(hass)
    except Exception:  # noqa: BLE001
        return False


class SecurityCheckerOptionsFlow(OptionsFlow):
    """Change remote access mode or recovery settings."""

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Show options."""
        if user_input is not None:
            if user_input.get(CONF_NOTIFY) == NO_ALERTS:
                user_input[CONF_NOTIFY] = ""
            return self.async_create_entry(data=user_input)
        current = self.config_entry.options.get(
            CONF_REMOTE_ACCESS, self.config_entry.data.get(CONF_REMOTE_ACCESS, REMOTE_NONE)
        )
        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_REMOTE_ACCESS, default=current): _remote_selector(),
                    vol.Required(
                        CONF_RECOVERY_REMOTE,
                        default=self.config_entry.options.get(CONF_RECOVERY_REMOTE, False),
                    ): BooleanSelector(),
                    vol.Required(
                        CONF_NOTIFY, default=self.config_entry.options.get(CONF_NOTIFY) or NO_ALERTS
                    ): SelectSelector(
                        SelectSelectorConfig(
                            options=[NO_ALERTS, *notify_services(self.hass)],
                            mode=SelectSelectorMode.DROPDOWN,
                            translation_key="notify_service",
                        )
                    ),
                    vol.Required(
                        CONF_ALERT_CHECKS, default=self.config_entry.options.get(CONF_ALERT_CHECKS, True)
                    ): BooleanSelector(),
                    vol.Required(
                        CONF_ALERT_BANS, default=self.config_entry.options.get(CONF_ALERT_BANS, True)
                    ): BooleanSelector(),
                }
            ),
        )
