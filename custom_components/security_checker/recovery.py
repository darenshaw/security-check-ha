"""Recovery key: a one-time key that gets you back in after a lockout.

The key is shown once and only a salted hash is stored. It can be used on an
unauthenticated page to unban every IP address and/or turn off two-factor
authentication for one account. By default the page only answers requests
from the local network, every wrong key counts as a failed login (so IP ban
applies), and a key works only once.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
from html import escape
from ipaddress import ip_address, ip_network
import logging
import secrets
from typing import Any

from aiohttp import web

from homeassistant.components import persistent_notification
from homeassistant.components.http import HomeAssistantView
from homeassistant.core import HomeAssistant
from homeassistant.helpers.network import is_cloud_connection
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .const import CONF_RECOVERY_REMOTE, DOMAIN, RECOVERY_URL

_LOGGER = logging.getLogger(__name__)

# Add-ons talk to Home Assistant from this network. Remote access add-ons pass
# on visitors from the internet, so an address here doesn't prove they're at home.
ADDON_NETWORK = ip_network("172.30.32.0/23")
NOT_LOCAL = (
    "<h1>Not available</h1><p>Recovery only works from your home network. Open it with Home Assistant's own "
    "address, for example http://192.168.1.10:8123/recover, not your remote address.</p>"
)


def _hash(salt: bytes, key: str) -> str:
    normal = key.replace("-", "").replace(" ", "").upper().encode()
    return hashlib.pbkdf2_hmac("sha256", normal, salt, 200_000).hex()


class RecoveryKeys:
    """Create, store and check the recovery key."""

    def __init__(self, hass: HomeAssistant) -> None:
        """Initialise."""
        self.hass = hass
        self._store: Store[dict[str, Any]] = Store(hass, 1, f"{DOMAIN}.recovery")
        self._data: dict[str, Any] = {}
        self._lock = asyncio.Lock()

    async def async_load(self) -> None:
        """Load the stored hash."""
        self._data = await self._store.async_load() or {}

    async def async_clear(self) -> None:
        """Forget the key (integration removed)."""
        self._data = {}
        await self._store.async_remove()

    def info(self) -> dict[str, Any]:
        """Public info about the key (never the key)."""
        created = dt_util.parse_datetime(self._data.get("created", "")) if self._data.get("created") else None
        return {
            "exists": bool(self._data.get("hash")),
            "created": f"{dt_util.as_local(created):%d %b %Y}" if created else None,
            "url": RECOVERY_URL,
            "short_url": short_recovery_url(self.hass),
        }

    async def async_generate(self) -> str:
        """Create a new key, replacing any old one, and return it once."""
        raw = base64.b32encode(secrets.token_bytes(20)).decode()  # 160 bits
        key = "-".join(raw[i : i + 4] for i in range(0, len(raw), 4))
        salt = secrets.token_bytes(16)
        digest = await self.hass.async_add_executor_job(_hash, salt, key)
        self._data = {
            "salt": salt.hex(),
            "hash": digest,
            "created": dt_util.utcnow().isoformat(),
        }
        await self._store.async_save(self._data)
        return key

    async def async_check_and_consume(self, key: str) -> bool:
        """Return True if the key is right, and burn it so it can't be reused."""
        async with self._lock:
            if not self._data.get("hash") or not key:
                return False
            digest = await self.hass.async_add_executor_job(
                _hash, bytes.fromhex(self._data["salt"]), key
            )
            if not hmac.compare_digest(digest, self._data["hash"]):
                return False
            self._data = {"used": dt_util.utcnow().isoformat()}
            await self._store.async_save(self._data)
            return True


def _page(body: str, status: int = 200) -> web.Response:
    html = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><title>Home Assistant recovery</title>
<style>body{{font-family:system-ui,sans-serif;max-width:520px;margin:40px auto;padding:0 16px;color:#212121}}
h1{{font-size:22px}}label{{display:block;margin:14px 0 4px;font-weight:600}}
input,select{{width:100%;padding:10px;font-size:16px;box-sizing:border-box}}
button{{margin-top:18px;padding:12px 18px;font-size:16px;background:#03a9f4;color:#fff;border:0;border-radius:6px}}
.ok{{color:#2e7d32}}.bad{{color:#c62828}}small{{color:#666}}</style></head>
<body>{body}</body></html>"""
    return web.Response(text=html, content_type="text/html", status=status,
                        headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY"})


FORM = """<h1>🔐 Home Assistant recovery</h1>
<p>Use the recovery key you saved from the Security panel. It works once; make a new one afterwards.</p>
<form method="post">
<label for="key">Recovery key</label>
<input id="key" name="key" autocomplete="off" placeholder="XXXX-XXXX-XXXX-..." required>
<label><input type="checkbox" name="unban" value="1" checked style="width:auto"> Unban every blocked IP address</label>
<label for="username">Turn off two-factor login for this username (optional)</label>
<input id="username" name="username" autocomplete="username" placeholder="leave empty to keep 2FA">
<button type="submit">Recover</button>
</form>
<p><small>Locked-out device still blocked? Home Assistant refuses banned devices before this page loads. Use another phone or computer on your home network.</small></p>"""


class RecoverShortcutView(HomeAssistantView):
    """Easy-to-remember /recover address that forwards to the recovery page."""

    url = "/recover"
    name = "security_checker:recover_shortcut"
    requires_auth = False

    async def get(self, request: web.Request) -> web.Response:
        """Redirect."""
        raise web.HTTPFound(RECOVERY_URL)


def short_recovery_url(hass: HomeAssistant) -> str:
    """Local address of the shortcut, for showing to the user."""
    try:
        from homeassistant.helpers.network import get_url  # noqa: PLC0415

        return get_url(hass, allow_external=False, allow_cloud=False) + "/recover"
    except Exception:  # noqa: BLE001
        return "http://<your Home Assistant address>/recover"


class RecoveryView(HomeAssistantView):
    """Unauthenticated recovery page."""

    url = RECOVERY_URL
    name = "api:security_checker:recover"
    requires_auth = False

    def __init__(self, hass: HomeAssistant, keys: RecoveryKeys, entry_getter: Any) -> None:
        """Initialise."""
        self.hass = hass
        self.keys = keys
        self._entry = entry_getter

    def _allowed(self, request: web.Request) -> bool:
        entry = self._entry()
        if entry is not None and entry.options.get(CONF_RECOVERY_REMOTE, False):
            return True
        if is_cloud_connection(self.hass):
            return False
        try:
            addr = ip_address(request.remote or "")
        except ValueError:
            return False
        if addr.is_loopback or addr in ADDON_NETWORK:
            return False  # a tunnel or proxy on this machine, not a device at home
        return addr.is_private or addr.is_link_local

    async def get(self, request: web.Request) -> web.Response:
        """Show the form."""
        if not self._allowed(request):
            return _page(NOT_LOCAL, 403)
        return _page(FORM)

    async def post(self, request: web.Request) -> web.Response:
        """Check the key and recover."""
        from homeassistant.components.http.ban import process_wrong_login  # noqa: PLC0415

        if not self._allowed(request):
            return _page(NOT_LOCAL, 403)
        form = await request.post()
        key = str(form.get("key", "")).strip()
        username = str(form.get("username", "")).strip()
        unban = form.get("unban") == "1"

        if not await self.keys.async_check_and_consume(key):
            await asyncio.sleep(2)
            await process_wrong_login(request)
            return _page('<h1 class="bad">Wrong or used key</h1><p>This counts as a failed login.</p><p><a href="">Try again</a></p>', 401)

        done: list[str] = []
        if unban:
            done.append(await async_unban_all(self.hass))
        if username:
            done.append(await async_disable_mfa_for(self.hass, username))

        msg = (
            f"The Security Check for HA recovery key was used from {request.remote} on "
            f"{dt_util.now():%d %b %Y %H:%M}. Actions: {'; '.join(done) or 'none'}. "
            "The key no longer works. Create a new one on the Security panel. "
            "If this was not you, change your passwords now."
        )
        _LOGGER.warning(msg)
        from .activity import log_event  # noqa: PLC0415

        log_event(self.hass, "recovery", f"Recovery key used from {request.remote}. {'; '.join(done) or 'Nothing selected'}")
        persistent_notification.async_create(self.hass, msg, "Recovery key used", f"{DOMAIN}_recovery_used")
        items = "".join(f"<li>{escape(d)}</li>" for d in done) or "<li>Nothing selected</li>"
        return _page(
            f'<h1 class="ok">✅ Done</h1><ul>{items}</ul><p>This key is now used up. '
            'Log in, then create a new recovery key on the Security panel.</p><p><a href="/">Go to login</a></p>'
        )


def _ban_state(hass: HomeAssistant) -> tuple[Any, Any]:
    """Return the running ban manager and failed-login counter (either may be None)."""
    from homeassistant.components.http.ban import (  # noqa: PLC0415
        KEY_BAN_MANAGER,
        KEY_FAILED_LOGIN_ATTEMPTS,
    )

    app = hass.http.app
    return app.get(KEY_BAN_MANAGER), app.get(KEY_FAILED_LOGIN_ATTEMPTS)


def _describe_ip(addr: Any) -> str:
    if addr.is_loopback:
        return "this machine"
    if addr.is_global:
        return "internet"
    return "home network"


def list_bans(hass: HomeAssistant) -> dict[str, Any]:
    """Banned IPs and IPs with failed logins that are not banned yet."""
    manager, attempts = _ban_state(hass)
    bans = []
    if manager is not None:
        for addr, ban in sorted(
            manager.ip_bans_lookup.items(), key=lambda kv: kv[1].banned_at, reverse=True
        ):
            bans.append(
                {
                    "ip": str(addr),
                    "banned_at": ban.banned_at.isoformat(),
                    "where": _describe_ip(addr),
                }
            )
    failed = []
    if attempts is not None:
        for addr, count in attempts.items():
            if count > 0 and (manager is None or addr not in manager.ip_bans_lookup):
                failed.append({"ip": str(addr), "count": count, "where": _describe_ip(addr)})
    return {"enabled": manager is not None, "bans": bans, "failed": failed}


async def _async_write_bans(hass: HomeAssistant, manager: Any) -> None:
    """Rewrite ip_bans.yaml so it matches the bans still in memory."""
    from homeassistant.components.http.ban import IP_BANS_FILE  # noqa: PLC0415
    from homeassistant.util import yaml as yaml_util  # noqa: PLC0415

    remaining = {
        str(addr): {"banned_at": ban.banned_at.isoformat()}
        for addr, ban in (manager.ip_bans_lookup.items() if manager else [])
    }

    def _write() -> None:
        path = hass.config.path(IP_BANS_FILE)
        text = yaml_util.dump(remaining) if remaining else ""
        try:
            with open(path, "w", encoding="utf8") as fil:
                fil.write(text)
        except FileNotFoundError:
            pass

    await hass.async_add_executor_job(_write)


async def async_unban(hass: HomeAssistant, ip: str) -> str:
    """Remove one IP from the ban list, no restart needed."""
    try:
        addr = ip_address(ip.strip())
    except ValueError:
        return f"{ip} is not a valid IP address"
    manager, attempts = _ban_state(hass)
    if attempts is not None:
        attempts.pop(addr, None)
    if manager is None or addr not in manager.ip_bans_lookup:
        return f"{addr} was not banned"
    manager.ip_bans_lookup.pop(addr)
    await _async_write_bans(hass, manager)
    _LOGGER.warning("Security Check for HA unbanned %s", addr)
    return f"Unbanned {addr}"


async def async_unban_all(hass: HomeAssistant) -> str:
    """Clear IP bans in memory and on disk, no restart needed."""
    manager, attempts = _ban_state(hass)
    count = 0
    if manager is not None:
        count = len(manager.ip_bans_lookup)
        manager.ip_bans_lookup.clear()
    if attempts is not None:
        attempts.clear()
    await _async_write_bans(hass, manager)
    if count:
        _LOGGER.warning("Security Check for HA unbanned all %s IP address(es)", count)
    return f"Unbanned {count} IP address(es)"


async def async_disable_mfa_for(hass: HomeAssistant, username: str) -> str:
    """Turn off every 2FA module for the user with this login name."""
    for user in await hass.auth.async_get_users():
        if user.system_generated:
            continue
        names = {str(c.data.get("username", "")).lower() for c in user.credentials}
        if username.lower() in names:
            modules = await hass.auth.async_get_enabled_mfa(user)
            for module_id in modules:
                await hass.auth.async_disable_user_mfa(user, module_id)
            if not modules:
                return f"{username} had no two-factor login turned on"
            return f"Turned off two-factor login for {username}. Set it up again after you log in"
    return f"No account called {username}"
