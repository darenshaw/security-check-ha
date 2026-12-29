"""Automatic fixes. Each runs only when the user presses Fix."""

from __future__ import annotations

from typing import TYPE_CHECKING

from homeassistant.exceptions import HomeAssistantError

if TYPE_CHECKING:
    from .manager import SecurityManager


async def fix_tokens(mgr: SecurityManager) -> str:
    """Revoke long-lived tokens unused for a long time, except ignored ones."""
    await mgr.async_prime()
    kept = {i["key"].split("|")[1] for r in mgr.results if r.id == "tokens" for i in r.items if i["ignored"]}
    stale = [tok for tok in mgr.stale_tokens() if tok.id not in kept]
    names = []
    for tok in stale:
        names.append(tok.client_name or "Unnamed")
        mgr.hass.auth.async_remove_refresh_token(tok)
    return f"Revoked {len(names)} token(s): {', '.join(names)}." if names else "Nothing to revoke."


async def fix_recovery_key(mgr: SecurityManager) -> str:
    """Create a recovery key and return it so it can be shown once."""
    key = await mgr.recovery.async_generate()
    return (
        f"Your recovery key is {key} . Save it in your password manager now; "
        "it will not be shown again. In a lockout, open "
        f"{mgr.recovery.info()['short_url']} from another device on your home network."
    )


async def fix_addon_protection(mgr: SecurityManager) -> str:
    """Turn protection mode back on for every add-on."""
    from aiohasupervisor.models import AddonsSecurityOptions  # noqa: PLC0415

    client = mgr._supervisor()  # noqa: SLF001
    if client is None:
        raise HomeAssistantError("Supervisor not available")
    addons = await mgr.addons() or []
    fixed = []
    for addon in addons:
        if not addon["protected"]:
            await client.addons.set_addon_security(
                addon["slug"], AddonsSecurityOptions(protected=True)
            )
            fixed.append(addon["name"])
    return (
        f"Protection mode is back on for {', '.join(fixed)}. Restart those add-ons for it to take effect."
        if fixed
        else "Nothing to change."
    )


async def fix_backups_encrypted(mgr: SecurityManager) -> str:
    """Encrypt backups in every location."""
    from homeassistant.components.backup.const import DATA_MANAGER  # noqa: PLC0415

    cfg = mgr.backup_config()
    if cfg is None or not cfg["has_password"]:
        raise HomeAssistantError(
            "Set a backup encryption key first: Settings > System > Backups > Configure backup settings."
        )
    plain = [a for a, prot in cfg["protected"].items() if not prot]
    mgr.hass.data[DATA_MANAGER].config.update(
        agents={agent_id: {"protected": True} for agent_id in plain}
    )
    return (
        f"Encryption is now on for {len(plain)} location(s). The next backup will be encrypted; "
        "delete old unencrypted copies once it has run."
    )
