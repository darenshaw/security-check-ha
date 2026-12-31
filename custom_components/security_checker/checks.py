"""The security checks.

Every check returns a CheckResult. Checks never change anything; fixes live in
fixes.py and only run when the user presses Fix.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, field
from datetime import timedelta
from ipaddress import ip_address, ip_network
import logging
import os
from pathlib import Path
import re
from typing import TYPE_CHECKING, Any

from homeassistant.core import HomeAssistant
from homeassistant.util import dt as dt_util

from . import exposed, firmware, guides
from .const import (
    FAIL,
    FIX_AUTO,
    FIX_CONFIRM,
    FIX_GUIDE,
    MANUAL,
    MANUAL_CONFIRM_VALID_DAYS,
    PASS,
    REMOTE_HOMEWAY,
    REMOTE_NABU_CASA,
    REMOTE_NONE,
    REMOTE_PROXY,
    REMOTE_ROUTER,
    REMOTE_VPN,
    STALE_TOKEN_DAYS,
    UNKNOWN,
    WARN,
)

if TYPE_CHECKING:
    from .manager import SecurityManager

_LOGGER = logging.getLogger(__name__)

LONG_LIVED = "long_lived_access_token"
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class CheckResult:
    """Outcome of one check."""

    id: str
    title: str
    category: str
    severity: str
    status: str
    summary: str
    details: list[str] = field(default_factory=list)
    fix: str | None = None
    fix_label: str | None = None
    fix_warning: str | None = None
    guide: list[str] = field(default_factory=list)
    link: str | None = None
    # Individual findings the user can ignore one by one: {"key", "text", "ignored"}.
    items: list[dict[str, Any]] = field(default_factory=list)

    # True when every finding was ignored as "doesn't affect my setup", so it counts as passed.
    accepted: bool = False

    # True when this check is left out of the score (every update is on hold for a good reason).
    unscored: bool = False

    # True when part of the check couldn't be read, so missing findings may still be there.
    incomplete: bool = False

    @property
    def all_ignored(self) -> bool:
        """True when every finding is ignored (still red, but no alerts or repairs)."""
        return bool(self.items) and all(i["ignored"] for i in self.items)

    def lines(self) -> list[str]:
        """Details plus every finding that isn't ignored, for Settings > Repairs."""
        return self.details + [i["text"] for i in self.items if not i["ignored"]]

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON friendly dict."""
        return {**asdict(self), "all_ignored": self.all_ignored}


# Ignoring with this reason means "checked, not a risk here", so it counts as passed.
NOT_AFFECTED = "Doesn't affect my setup"

# Reasons to hold back an update because installing it would do harm. These don't
# lower the score; every other reason does. Keep in step with the panel.
BREAKING_REASONS = ("Known bug in this update", "It would break something I use")
UPDATE_REASONS = ("Waiting to see how others get on", "I'll do it later", NOT_AFFECTED, "Other")


def _is_accepted(item: dict[str, Any]) -> bool:
    return bool(item.get("ignored")) and (item.get("why") or {}).get("reason") == NOT_AFFECTED


def _accept(res: CheckResult) -> CheckResult:
    """Every finding accepted as not affecting this setup: show as passed (grey tick)."""
    if res.id != "updates" and res.items and res.status in (FAIL, WARN) and all(_is_accepted(i) for i in res.items):
        n = len(res.items)
        res.status = PASS
        res.accepted = True
        res.summary = (
            f"You checked {'this finding' if n == 1 else f'all {n} findings'} and marked "
            f"{'it' if n == 1 else 'them'} as not affecting your setup, so this counts as passed. "
            "If it changes or updates, it comes back as new."
        )
        res.fix = None
    return res


CheckFunc = Callable[["SecurityManager"], Awaitable[CheckResult]]
CHECKS: list[tuple[str, CheckFunc]] = []


def check(check_id: str) -> Callable[[CheckFunc], CheckFunc]:
    """Register a check."""

    def wrap(func: CheckFunc) -> CheckFunc:
        CHECKS.append((check_id, func))
        return func

    return wrap


def _people(hass: HomeAssistant, users: list[Any]) -> list[Any]:
    return [u for u in users if not u.system_generated and u.is_active]


def _user_label(user: Any) -> str:
    for cred in user.credentials:
        if username := cred.data.get("username"):
            return f"{user.name} ({username})"
    return user.name or user.id


# --------------------------------------------------------------------------
# Accounts and logins
# --------------------------------------------------------------------------


def _ban_is_on(http: dict[str, Any]) -> bool:
    """Whether an address is blocked after a sensible number of wrong passwords."""
    threshold = http.get("login_attempts_threshold", -1)
    return bool(http.get("ip_ban_enabled")) and isinstance(threshold, int) and 0 < threshold <= 10


def _mfa_item(mgr: SecurityManager, user: Any, ban_on: bool) -> dict[str, Any]:
    """One account without two-factor login, with how risky that is."""
    name = _user_label(user)
    if not user.local_only:
        # Never ignorable: a password alone gets in from anywhere.
        return {
            "key": f"mfa|{user.id}|anywhere", "text": f"{name}: can log in from anywhere with only a password",
            "ignored": False, "why": None, "locked": True,
            "risk": "high", "risk_why": "Turn on two-factor login, or set the account to local network only.",
        }
    # The safeguards are in the key, so if one changes the account comes back as new.
    key = f"mfa|{user.id}|local|{'admin' if user.is_admin else 'user'}|{'ban' if ban_on else 'noban'}"
    item = _items(mgr, [(key, f"{name}: no two-factor login, but it only works on your home network")])[0]
    if user.is_admin:
        item["risk"], item["risk_why"] = "medium", "It's an admin, so anyone at home with the password can change everything."
    elif not ban_on:
        item["risk"], item["risk_why"] = "medium", "Wrong passwords aren't blocked, so someone on your network could keep guessing."
    else:
        item["risk"], item["risk_why"] = "low", (
            "It isn't an admin and wrong passwords get blocked. It can still control your devices, so give it a long password you don't use anywhere else."
        )
    return item


@check("mfa")
async def check_mfa(mgr: SecurityManager) -> CheckResult:
    """Every person who can log in uses two-factor authentication."""
    hass = mgr.hass
    missing = [
        user
        for user in _people(hass, await hass.auth.async_get_users())
        if user.credentials and not await hass.auth.async_get_enabled_mfa(user)
    ]
    ban_on = _ban_is_on(mgr.http_settings())
    items = [_mfa_item(mgr, user, ban_on) for user in sorted(missing, key=lambda u: u.local_only)]
    anywhere = sum(not user.local_only for user in missing)
    if anywhere:
        status, summary = FAIL, f"{anywhere} account(s) can log in from anywhere with only a password."
    elif missing:
        status = WARN
        summary = "Only local-network accounts are missing two-factor authentication." + _ignored_note(items)
    else:
        status, summary = PASS, "Every account uses two-factor authentication."
    return CheckResult(
        id="mfa",
        title="Two-factor authentication on every account",
        category="Accounts and logins",
        severity="medium" if status == WARN else "critical",
        status=status,
        summary=summary,
        items=items,
        fix=FIX_GUIDE if status != PASS else None,
        guide=guides.MFA,
        link="/profile/security",
    )


@check("admins")
async def check_admins(mgr: SecurityManager) -> CheckResult:
    """Only people who need it are administrators."""
    hass = mgr.hass
    people = [u for u in _people(hass, await hass.auth.async_get_users()) if u.credentials]
    admins = [u for u in people if u.is_admin]
    status = PASS if len(admins) <= 2 else WARN
    return CheckResult(
        id="admins",
        title="Only people who need it are administrators",
        category="Accounts and logins",
        severity="medium",
        status=status,
        summary=f"{len(admins)} of {len(people)} accounts are administrators.",
        details=[f"Admin: {_user_label(u)}" for u in admins],
        fix=FIX_GUIDE if status != PASS else None,
        guide=guides.USERS,
        link="/config/users",
    )


def _token_item(mgr: SecurityManager, tok: Any, stale: bool) -> dict[str, Any]:
    """One long-lived token, with how risky it is."""
    outside = False
    if tok.last_used_ip:
        try:
            addr = ip_address(tok.last_used_ip)
            outside = not (addr.is_private or addr.is_loopback or addr.is_link_local)
        except ValueError:
            pass
    admin = tok.user.is_admin
    # Without an address, "last used" is only the day it was made: nothing has used it
    # since Home Assistant began recording this in 2026.12.
    if tok.last_used_at and tok.last_used_ip:
        used = f"last used {tok.last_used_at:%d %b %Y} from " + ("the internet" if outside else "your home network")
    else:
        used = "no use recorded"
    # What it can do and where it's used are in the key, so a change brings it back as new.
    key = f"tokens|{tok.id}|{'admin' if admin else 'user'}|{'outside' if outside else 'home'}{'|unused' if stale else ''}"
    item = _items(mgr, [(key, f"{tok.client_name or 'Unnamed'} ({_user_label(tok.user)}), made {tok.created_at:%d %b %Y}, {used}")])[0]
    if admin and outside:
        item["risk"], item["risk_why"] = "high", "It has full control, skips two-factor login and is used from outside your home."
    elif admin:
        item["risk"], item["risk_why"] = "medium", "It has full control and skips two-factor login."
    elif outside:
        item["risk"], item["risk_why"] = "medium", "It isn't an admin, but it's used from outside your home."
    else:
        item["risk"], item["risk_why"] = "low", "It isn't an admin and hasn't been seen used from outside."
    if stale:
        item["risk_why"] += " Nothing seems to need it, so it's best removed."
    elif not tok.last_used_ip:
        item["risk_why"] += " Check whether anything still needs it."
    return item


@check("tokens")
async def check_tokens(mgr: SecurityManager) -> CheckResult:
    """Long-lived access tokens: unused ones, and ones that could do real damage."""
    stale_ids = {tok.id for tok in mgr.stale_tokens()}
    tokens = [
        tok
        for user in await mgr.hass.auth.async_get_users()
        for tok in user.refresh_tokens.values()
        if tok.token_type == LONG_LIVED
    ]
    stale, in_use, low = [], [], []
    for tok in tokens:
        item = _token_item(mgr, tok, tok.id in stale_ids)
        (stale if tok.id in stale_ids else low if item["risk"] == "low" else in_use).append(item)
    in_use.sort(key=lambda i: _sev_rank(i["risk"]))
    items = stale + in_use
    # Ignored tokens are never revoked, so only offer the button when there's one to remove.
    unused = [i for i in stale if not i["ignored"]]
    status = FAIL if any(not _is_accepted(i) for i in stale) else WARN if items else PASS
    notes = []
    if stale:
        notes.append(f"{len(stale)} of {len(tokens)} long-lived tokens look abandoned (unused for {STALE_TOKEN_DAYS}+ days).")
    if in_use:
        notes.append(f"{len(in_use)} could do real damage if copied.")
    return CheckResult(
        id="tokens",
        title="",
        category="Accounts and logins",
        severity="high" if stale else "medium",
        status=status,
        summary=(
            " ".join(notes) + " Each one is a key that never needs a password." + _ignored_note(items)
            if items
            else f"All {len(tokens)} long-lived tokens are low risk."
            if tokens
            else "There are no long-lived access tokens."
        ),
        details=[f"Low risk: {i['text']}" for i in low],
        items=items,
        fix=FIX_AUTO if unused else FIX_GUIDE if items else None,
        fix_label="Revoke unused tokens",
        fix_warning="Anything still using these tokens (scripts, apps, other servers) will stop working until you make it a new token. Ones you've ignored are kept.",
        guide=guides.TOKENS,
    )


@check("login_ban")
async def check_login_ban(mgr: SecurityManager) -> CheckResult:
    """Repeated failed logins get banned."""
    http = mgr.http_settings()
    enabled = http.get("ip_ban_enabled")
    threshold = http.get("login_attempts_threshold", -1)
    good = _ban_is_on(http)
    return CheckResult(
        id="login_ban",
        title="Repeated wrong passwords get blocked",
        category="Accounts and logins",
        severity="high",
        status=PASS if good else FAIL,
        summary=(
            f"IP ban is on and blocks after {threshold} failed logins."
            if good
            else "Someone can guess passwords forever: no login attempt limit is set."
        ),
        details=[f"ip_ban_enabled: {enabled}", f"login_attempts_threshold: {threshold}"],
        fix=FIX_GUIDE if not good else None,
        guide=guides.LOGIN_BAN,
        link="/config/network",
    )


@check("recovery_key")
async def check_recovery_key(mgr: SecurityManager) -> CheckResult:
    """A recovery key exists for lockouts."""
    info = mgr.recovery.info()
    ok = info["exists"]
    return CheckResult(
        id="recovery_key",
        title="Recovery key ready in case you get locked out",
        category="Accounts and logins",
        severity="medium",
        status=PASS if ok else WARN,
        summary=(
            f"Created {info['created']}. Keep it in your password manager."
            if ok
            else "If your IP gets banned or a 2FA phone is lost, there is no way back in without SSH."
        ),
        details=[
            f"The recovery page is at {info.get('short_url', '/recover')}",
            "It can unban all IP addresses and turn off 2FA for one account.",
            "Use it from another device on your home network (a banned device is blocked by Home Assistant itself).",
        ],
        fix=FIX_AUTO if not ok else None,
        fix_label="Create recovery key",
    )


@check("trusted_networks")
async def check_trusted_networks(mgr: SecurityManager) -> CheckResult:
    """No password-less logins."""
    risky: list[str] = []
    for provider in mgr.hass.auth.auth_providers:
        if provider.type == "trusted_networks":
            nets = [str(n) for n in provider.config.get("trusted_networks", [])]
            bypass = provider.config.get("allow_bypass_login", False)
            risky.append(
                f"trusted_networks: {', '.join(nets)}" + (" (bypass login ON)" if bypass else "")
            )
        elif provider.type in ("legacy_api_password", "command_line"):
            risky.append(f"{provider.type} login provider is enabled")
    return CheckResult(
        id="trusted_networks",
        title="Every login needs a password",
        category="Accounts and logins",
        severity="high",
        status=FAIL if risky else PASS,
        summary=(
            "Some devices or networks can log in without a password."
            if risky
            else "Only the normal username and password login is enabled."
        ),
        details=risky,
        fix=FIX_GUIDE if risky else None,
        guide=guides.TRUSTED_NETWORKS,
    )


# --------------------------------------------------------------------------
# Remote access and network
# --------------------------------------------------------------------------


NEW_ROUTER = "New router detected, so this needs checking again. Each router remembers its own ticks."


def _router_is_new(mgr: SecurityManager) -> bool:
    return bool((mgr.router_info() or {}).get("new"))


def _router_lines(mgr: SecurityManager) -> list[str]:
    info = mgr.router_info()
    if not info:
        return []
    lines = [f"Router: {info['gateway']} ({info['id']}), first seen {info['since']}."]
    if info["new"] and not mgr.is_confirmed("remote_access"):
        lines.insert(0, NEW_ROUTER)
    return lines


@check("remote_access")
async def check_remote_access(mgr: SecurityManager) -> CheckResult:
    """Router and remote access set up safely for the chosen method."""
    mode = mgr.remote_access
    names = {
        REMOTE_NONE: "Home only (no remote access)",
        REMOTE_NABU_CASA: "Home Assistant Cloud (Nabu Casa)",
        REMOTE_HOMEWAY: "Homeway",
        REMOTE_VPN: "Tailscale / WireGuard / VPN",
        REMOTE_ROUTER: "Port forwarding on the router",
        REMOTE_PROXY: "Reverse proxy",
    }
    details = [f"Remote access: {names.get(mode, mode)} (change under the integration's Configure button)"]
    details += _router_lines(mgr)
    status = MANUAL
    if mode == REMOTE_ROUTER:
        ssl = bool(mgr.http_settings().get("ssl_certificate"))
        details.append("SSL certificate: " + ("set" if ssl else "NOT set"))
        if not ssl:
            status = FAIL
    if status == MANUAL and mgr.is_confirmed("remote_access"):
        status = PASS
        details.append(f"You confirmed the router on {mgr.confirmed_on('remote_access')}.")
    if mode == REMOTE_NABU_CASA and not mgr.cloud_logged_in():
        details.append("Home Assistant Cloud is not logged in, so remote access may not work.")
    summary = {
        PASS: "Router checked and confirmed.",
        FAIL: "Your router forwards to Home Assistant without HTTPS, so passwords cross the internet in plain text.",
        MANUAL: "Walk through your router settings and confirm when done.",
    }[status]
    return CheckResult(
        id="remote_access",
        title="Router and remote access set up safely",
        category="Remote access and network",
        severity="critical" if mode == REMOTE_ROUTER else "high",
        status=status,
        summary=summary,
        details=details,
        fix=FIX_CONFIRM if status == MANUAL else (FIX_GUIDE if status == FAIL else None),
        fix_label="I've checked my router",
        guide=guides.remote_access_guide(mode),
    )


@check("external_url")
async def check_external_url(mgr: SecurityManager) -> CheckResult:
    """External URL is HTTPS."""
    url = mgr.hass.config.external_url
    bad = bool(url) and url.lower().startswith("http://")
    return CheckResult(
        id="external_url",
        title="Internet address uses HTTPS",
        category="Remote access and network",
        severity="high",
        status=FAIL if bad else PASS,
        summary=(
            f"The internet address is {url}, which is not encrypted."
            if bad
            else (f"Internet address is {url}." if url else "No plain-HTTP internet address is set.")
        ),
        fix=FIX_GUIDE if bad else None,
        guide=guides.EXTERNAL_URL_HTTPS,
        link="/config/network",
    )


@check("http_hardening")
async def check_http(mgr: SecurityManager) -> CheckResult:
    """Proxy and CORS settings are not wide open."""
    http = mgr.http_settings()
    problems = []
    for proxy in http.get("trusted_proxies") or []:
        try:
            if ip_network(str(proxy), strict=False).prefixlen == 0:
                problems.append(f"Trusted proxy {proxy} trusts the whole internet")
        except ValueError:
            continue
    if "*" in (http.get("cors_allowed_origins") or []):
        problems.append("CORS allows any website (*)")
    if http.get("use_x_frame_options") is False:
        problems.append("X-Frame-Options is off, so other sites can embed the login page")
    return CheckResult(
        id="http_hardening",
        title="Web server settings are not wide open",
        category="Remote access and network",
        severity="high",
        status=FAIL if problems else PASS,
        summary="Some HTTP server settings are too permissive." if problems else "Proxy, CORS and framing settings look tight.",
        details=problems,
        fix=FIX_GUIDE if problems else None,
        guide=guides.HTTP_PROXY,
        link="/config/network",
    )


@check("ipv6")
async def check_ipv6(mgr: SecurityManager) -> CheckResult:
    """Public IPv6 addresses need the router's IPv6 firewall."""
    public = await mgr.public_ipv6_addresses()
    if public is None:
        status = UNKNOWN
    elif not public:
        status = PASS
    else:
        status = PASS if mgr.is_confirmed("ipv6") else MANUAL
    return CheckResult(
        id="ipv6",
        title="Router blocks incoming IPv6",
        category="Remote access and network",
        severity="high",
        status=status,
        summary=(
            "Could not read network info (needs Home Assistant OS or Supervised)."
            if status == UNKNOWN
            else "No public IPv6 address on this machine."
            if not public
            else "This machine has a public IPv6 address. Port forwarding does not protect it, the router's IPv6 firewall does."
            if status == MANUAL
            else f"You confirmed the IPv6 firewall on {mgr.confirmed_on('ipv6')}."
        ),
        details=([NEW_ROUTER] if status == MANUAL and _router_is_new(mgr) else []) + [f"Public IPv6: {a}" for a in public or []],
        fix=FIX_CONFIRM if status == MANUAL else None,
        fix_label="My router blocks incoming IPv6",
        guide=[
            "Log in to your router and find the IPv6 or Firewall settings.",
            "Make sure inbound IPv6 is blocked, or set to allow only replies to outgoing connections. On most routers this is the default.",
            "Make sure there is no IPv6 pinhole or exposed host rule pointing at Home Assistant.",
            "To test, turn off Wi-Fi on your phone and open http://[address shown above]:8123 using mobile data (only works if your mobile network has IPv6). It should not load.",
        ],
    )


@check("iot_network")
async def check_iot_network(mgr: SecurityManager) -> CheckResult:
    """Separate network for IoT gadgets."""
    ok = mgr.is_confirmed("iot_network")
    return CheckResult(
        id="iot_network",
        title="Smart gadgets on their own network",
        category="Remote access and network",
        severity="low",
        status=PASS if ok else MANUAL,
        summary=(
            f"You confirmed this on {mgr.confirmed_on('iot_network')}."
            if ok
            else "Cheap Wi-Fi gadgets are the easiest way into a home network. A guest or IoT network keeps them away from your laptops."
        ),
        details=[NEW_ROUTER] if not ok and _router_is_new(mgr) else [],
        fix=FIX_CONFIRM if not ok else None,
        fix_label="Done, or not needed",
        guide=guides.IOT_NETWORK,
    )


@check("cloud_accounts")
async def check_cloud_accounts(mgr: SecurityManager) -> CheckResult:
    """2FA on the cloud accounts Home Assistant depends on."""
    ok = mgr.is_confirmed("cloud_accounts")
    return CheckResult(
        id="cloud_accounts",
        title="Two-factor authentication on linked cloud accounts",
        category="Remote access and network",
        severity="medium",
        status=PASS if ok else MANUAL,
        summary=(
            f"You confirmed this on {mgr.confirmed_on('cloud_accounts')}."
            if ok
            else "Remote access and backup accounts (Nabu Casa, Homeway, OneDrive, Google...) can reach your home too."
        ),
        details=mgr.cloud_integrations(),
        fix=FIX_CONFIRM if not ok else None,
        fix_label="2FA is on for all of them",
        guide=guides.CLOUD_ACCOUNTS,
    )


# --------------------------------------------------------------------------
# Updates and add-ons
# --------------------------------------------------------------------------


_SECURITY_RE = re.compile(r"\bCVE-\d|\bGHSA-|\bsecurity (?:fix|issue|patch|update|advisor|vulnerab)|\bvulnerabilit", re.IGNORECASE)
# Update entity ending -> the products (as named in the advisories) it updates.
_UPDATES_PRODUCT = {
    "home_assistant_core_update": ("core", "frontend"),
    "home_assistant_operating_system_update": ("os",),
    "home_assistant_supervisor_update": ("supervisor",),
}


def _update_risk(upd: dict[str, Any], core: dict[str, Any]) -> tuple[str, str]:
    """How risky it is to leave an update waiting: (low, medium or high, why)."""
    products = next((p for end, p in _UPDATES_PRODUCT.items() if upd["entity_id"].endswith(end)), ())
    holes = sum(a.get("product") in products for a in core.get("advisories") or [])
    if holes:
        return "high", f"Your version has {holes} published security hole(s)."
    if _SECURITY_RE.search(upd["summary"]):
        return "high", "Its release summary mentions security."
    if products and (not core or core.get("error") or core.get("partial")):
        return "medium", "Couldn't check for known security holes this time, so treat this with care."
    if products:
        return "medium", "No known security hole, but everything else relies on this part of Home Assistant."
    if upd["platform"] == "hassio":
        return "medium", "Its security history isn't checked, and add-ons run on the same machine as Home Assistant."
    if upd["platform"] in ("marketplace", "hacs"):
        return "medium", "Its security history isn't checked, and custom code can have full access to Home Assistant."
    return "low", "Nothing found that links this update to a security problem."


def _on_hold(item: dict[str, Any]) -> bool:
    """Ignored because installing it would break something."""
    return bool(item["ignored"]) and (item.get("why") or {}).get("reason") in BREAKING_REASONS


@check("updates")
async def check_updates(mgr: SecurityManager) -> CheckResult:
    """Everything is up to date."""
    pending = mgr.pending_updates()
    core = (await mgr.vuln_data()).get("core") or {} if pending else {}
    items = _items(mgr, [(u["key"], f"{u['name']}: {u['current']} -> {u['latest']}") for u in pending])
    for item, upd in zip(items, pending, strict=True):
        item["update"] = {k: upd[k] for k in ("entity_id", "can_install", "backup", "in_progress", "restarts", "firmware", "url")}
        item["risk"], item["risk_why"] = _update_risk(upd, core)
    held = sum(_on_hold(i) for i in items)
    counted = len(items) - held
    ignored = sum(i["ignored"] for i in items) - held
    notes = [f"{len(pending)} update(s) waiting."]
    if held:
        notes.append(f"{held} on hold because of a problem with the update, which doesn't lower your score.")
    if ignored:
        notes.append(f"{ignored} ignored for another reason, which still counts.")
    if risky := sum(i["ignored"] and i["risk"] == "high" for i in items):
        notes.append(f"⚠️ {risky} you've ignored {'is' if risky == 1 else 'are'} high risk.")
    return CheckResult(
        id="updates",
        title="Home Assistant, OS and add-ons up to date",
        category="Updates and add-ons",
        severity="high",
        status=FAIL if counted else WARN if held else PASS,
        unscored=bool(held) and not counted,
        summary=(
            " ".join(notes)
            if pending
            else "No updates waiting for Home Assistant, the OS, add-ons, HACS or your devices."
        ),
        items=items,
        fix=FIX_GUIDE if pending else None,
        guide=guides.UPDATES,
        link="/config/updates",
    )


@check("device_updates")
async def check_device_updates(mgr: SecurityManager) -> CheckResult:
    """Nothing has had its updates switched off or skipped."""
    res = firmware.scan(mgr.hass)
    core = (await mgr.vuln_data()).get("core") or {} if res.skipped else {}
    rows = [*res.found, *((key, text, *_update_risk(upd, core)) for key, text, upd in res.skipped)]
    rows.sort(key=lambda r: _sev_rank(r[2]))
    items = _items(mgr, [(key, text) for key, text, _, _ in rows])
    for item, (_, _, risk, why) in zip(items, rows, strict=True):
        item["risk"], item["risk_why"] = risk, why
    serious = any(i["risk"] == "high" and not _is_accepted(i) for i in items)
    details = []
    if res.unreadable:
        details.append(f"Can't tell if these are up to date, because they haven't reported a version: {', '.join(res.unreadable)}")
    details.append("Devices that never report updates can't be checked here, such as many Tuya gadgets. Look in their own apps.")
    return CheckResult(
        id="device_updates",
        title="",
        category="Updates and add-ons",
        severity="high" if serious else "medium",
        status=FAIL if serious else WARN if items else PASS,
        summary=(
            f"{len(items)} update setting(s) are off or skipped, so a security fix could be missed." + _ignored_note(items)
            if items
            else "No updates have been switched off or skipped, as far as Home Assistant can see."
        ),
        details=details,
        items=items,
        fix=FIX_GUIDE if items else None,
        guide=guides.DEVICE_UPDATES,
        link="/config/devices/dashboard",
    )


@check("addon_protection")
async def check_addon_protection(mgr: SecurityManager) -> CheckResult:
    """Add-on protection mode on."""
    addons = await mgr.addons()
    if addons is None:
        return _unknown(mgr, "addon_protection", "Add-on protection mode is on", "Updates and add-ons")
    off = [a for a in addons if not a["protected"]]
    return CheckResult(
        id="addon_protection",
        title="Add-on protection mode is on",
        category="Updates and add-ons",
        severity="high",
        status=FAIL if off else PASS,
        summary=(
            f"{len(off)} add-on(s) have protection mode off, giving them extra access to the host."
            if off
            else "Every add-on runs with protection mode on."
        ),
        details=[a["name"] for a in off],
        fix=FIX_AUTO if off else None,
        fix_label="Turn protection back on",
        fix_warning="A few add-ons (for example some system monitors) need protection off to work. Turn it off again for those only.",
    )


@check("addon_ports")
async def check_addon_ports(mgr: SecurityManager) -> CheckResult:
    """Add-ons do not expose ports or SSH passwords."""
    addons = await mgr.addons()
    if addons is None:
        return _unknown(mgr, "addon_ports", "Add-ons do not open extra ports", "Updates and add-ons")
    exposed: list[tuple[str, str]] = []
    ssh_problems: list[tuple[str, str]] = []
    for a in addons:
        ports = [f"{k}->{v}" for k, v in (a["network"] or {}).items() if v]
        if ports and a["state"] == "started":
            text = f"{a['name']}: {', '.join(ports)}"
            if a["host_network"]:
                text += " (it also shares Home Assistant's network, so it may open others)"
            exposed.append((f"addon_ports|{a['slug']}|{','.join(sorted(ports))}", text))
        elif a["host_network"] and a["state"] == "started":
            exposed.append(
                (f"addon_ports|{a['slug']}|host", f"{a['name']}: shares Home Assistant's network, so any port it opens can be reached")
            )
        if "ssh" in a["slug"]:
            opts = a.get("options") or {}
            password = opts.get("password") or (opts.get("ssh") or {}).get("password")
            has_port = any((a["network"] or {}).values()) or (a["host_network"] and not a["network"])
            if password and has_port:
                ssh_problems.append((f"addon_ports|{a['slug']}|ssh_password", f"{a['name']} allows password login on an open port"))
    items = _items(mgr, ssh_problems + exposed)
    status = FAIL if ssh_problems else (WARN if exposed else PASS)
    return CheckResult(
        id="addon_ports",
        title="Add-ons do not open extra ports",
        category="Updates and add-ons",
        severity="high" if ssh_problems else "medium",
        status=status,
        summary=(
            "SSH accepts passwords on an open port."
            if ssh_problems
            else f"{len(exposed)} add-on(s) can be reached directly on your home network. Some need this to work, so ignore those with a reason."
            if exposed
            else "No add-on listens on your network outside Home Assistant."
        ),
        items=items,
        fix=FIX_GUIDE if status != PASS else None,
        guide=guides.SSH if ssh_problems else guides.ADDON_PORTS,
        link="/hassio/dashboard",
    )


@check("supervisor_health")
async def check_supervisor(mgr: SecurityManager) -> CheckResult:
    """System is supported and healthy."""
    info = await mgr.resolution()
    if info is None:
        return _unknown(mgr, "supervisor_health", "System is supported and healthy", "Updates and add-ons")
    bad = [f"Unsupported: {r}" for r in info["unsupported"]] + [
        f"Unhealthy: {r}" for r in info["unhealthy"]
    ]
    return CheckResult(
        id="supervisor_health",
        title="System is supported and healthy",
        category="Updates and add-ons",
        severity="high",
        status=FAIL if bad else PASS,
        summary="The Supervisor reports problems that can block updates." if bad else "The Supervisor reports a supported, healthy system.",
        details=bad,
        fix=FIX_GUIDE if bad else None,
        guide=guides.SUPERVISOR,
        link="/config/repairs",
    )


@check("custom_code")
async def check_custom_code(mgr: SecurityManager) -> CheckResult:
    """Custom integrations installed."""
    names = await mgr.custom_integrations()
    return CheckResult(
        id="custom_code",
        title="Custom integrations reviewed",
        category="Updates and add-ons",
        severity="info",
        status=PASS if len(names) <= 10 or mgr.is_confirmed("custom_code") else MANUAL,
        summary=f"{len(names)} custom integration(s) run with full access to Home Assistant.",
        details=names,
        fix=FIX_CONFIRM if len(names) > 10 and not mgr.is_confirmed("custom_code") else None,
        fix_label="I've reviewed them",
        guide=guides.CUSTOM_COMPONENTS,
    )


PRODUCTS = {"core": "Home Assistant Core", "frontend": "the frontend", "os": "the Operating System", "supervisor": "the Supervisor"}


def _sev_rank(sev: str) -> int:
    return SEVERITY_ORDER.get(sev, 5)


async def _versions(mgr: SecurityManager) -> dict[str, str]:
    """Custom integration name -> installed version, so an update ends an ignore."""
    return {c.name: str(c.version or "?") for c in await mgr.custom_components()}


def _store_link(mgr: SecurityManager) -> str | None:
    """The page that manages custom integrations: the built-in Marketplace, or HACS."""
    found = mgr.hass.config.components
    return "/marketplace" if "marketplace" in found else "/hacs/dashboard" if "hacs" in found else None


def _items(mgr: SecurityManager, pairs: list[tuple[str, str]]) -> list[dict[str, Any]]:
    return [{"key": k, "text": t, "ignored": mgr.is_ignored(k), "why": mgr.ignore_info(k)} for k, t in pairs]


def _ignored_note(items: list[dict[str, Any]]) -> str:
    n = sum(i["ignored"] for i in items)
    if not n:
        return ""
    if n == len(items) and not all(_is_accepted(i) for i in items):
        return " You've ignored all of them, so no alerts. It stays red because at least one is still a real risk."
    return " You've ignored all of them, so no alerts." if n == len(items) else f" You've ignored {n}, so only the others alert."


@check("ha_advisories")
async def check_ha_advisories(mgr: SecurityManager) -> CheckResult:
    """Home Assistant's own published security advisories."""
    data = (await mgr.vuln_data()).get("core") or {}
    base = {"id": "ha_advisories", "category": "Updates and add-ons", "severity": "critical", "link": "/config/updates"}
    if data.get("error"):
        return CheckResult(**base, title="", status=UNKNOWN,
                           summary="Couldn't reach Home Assistant's security advisories. I'll try again next run.",
                           details=[data["error"]])
    found = sorted(data.get("advisories") or [], key=lambda a: _sev_rank(a["severity"]))
    ver = (data.get("versions") or {})
    items = _items(mgr, [
        (
            f"ha_advisories|{a['id']}|{a.get('product')}|{ver.get(a.get('product') or 'core', data.get('version'))}",
            f"{a['severity'].upper()} in {PRODUCTS.get(a.get('product'), 'Home Assistant')}: {a['summary']}"
            f" (fixed in {a['fixed'] if a['fixed'] and a['fixed'] != 'N/A' else 'a newer version'})",
        )
        for a in found
    ])
    return CheckResult(
        **base,
        title="",
        incomplete=bool(data.get("partial")),
        status=FAIL if found else PASS,
        summary=(
            f"Your Home Assistant has {len(found)} published security hole(s). Updating fixes them." + _ignored_note(items)
            if found
            else "No published security advisories affect your versions"
            f" (Core {data.get('version')}" + (f", OS {data['versions']['os']}" if 'os' in (data.get('versions') or {}) else "") + ")."
        ),
        items=items,
        details=(
            ["Couldn't reach GitHub this time, so OS and Supervisor advisories weren't checked. I'll try again in an hour."]
            if data.get("partial") and "GitHub" in data["partial"]
            else ["Couldn't reach OSV.dev this time, so Core advisories weren't checked. I'll try again in an hour."]
            if data.get("partial")
            else []
        ),
        fix=FIX_GUIDE if found else None,
        guide=guides.HA_ADVISORIES,
    )


@check("library_vulns")
async def check_library_vulns(mgr: SecurityManager) -> CheckResult:
    """Known vulnerabilities in libraries that custom integrations install."""
    data = (await mgr.vuln_data()).get("libraries") or {}
    base = {"id": "library_vulns", "category": "Updates and add-ons", "severity": "high"}
    if data.get("error"):
        return CheckResult(**base, title="", status=UNKNOWN,
                           summary="Couldn't reach the OSV.dev vulnerability database. I'll try again next run.",
                           details=[data["error"]])
    vulns = sorted(data.get("vulns") or [], key=lambda v: _sev_rank(v["severity"]))
    serious = [v for v in vulns if v["severity"] in ("critical", "high", "unknown")]
    versions = await _versions(mgr)
    items = _items(mgr, [
        (
            f"library_vulns|{v['id']}|{v['package']}=={v['version']}|"
            + ",".join(f"{n}@{versions.get(n, '?')}" for n in v["used_by"]),
            f"{v['package']} {v['version']} ({', '.join(v['used_by'])}): {v['summary'] or v['id']}"
            f" [{v['severity']}, {'fixed in ' + v['fixed'] if v['fixed'] else 'no fix yet'}, {v['id']}]",
        )
        for v in vulns
    ])
    if not vulns:
        summary = f"None of the {data.get('checked', 0)} libraries your custom integrations install have known security holes."
    else:
        pkgs = sorted({v["package"] for v in vulns})
        summary = (
            f"{len(vulns)} known security hole(s) in {len(pkgs)} librar{'y' if len(pkgs) == 1 else 'ies'} used by custom integrations."
            + _ignored_note(items)
        )
    return CheckResult(
        **base,
        title="",
        status=FAIL if serious else WARN if vulns else PASS,
        summary=summary,
        items=items,
        fix=FIX_GUIDE if vulns else None,
        guide=guides.LIBRARY_VULNS,
        link=_store_link(mgr),
    )


@check("integration_health")
async def check_integration_health(mgr: SecurityManager) -> CheckResult:
    """Custom integrations that were pulled from HACS, archived or abandoned."""
    data = (await mgr.vuln_data()).get("repos") or {}
    base = {"id": "integration_health", "category": "Updates and add-ons", "severity": "medium"}
    details: list[str] = []
    pairs: list[tuple[str, str]] = []
    versions = await _versions(mgr)

    def key(kind: str, r: dict[str, Any]) -> str:
        return f"integration_health|{kind}|{r['repo']}|" + ",".join(f"{n}@{versions.get(n, '?')}" for n in r["used_by"])

    bad_keys: set[str] = set()
    for r in data.get("removed") or []:
        kind = str(r["type"]).lower()
        if kind in ("critical", "blacklist"):
            bad_keys.add(key("removed", r))
        pairs.append((key("removed", r), f"Removed from HACS ({kind}): {', '.join(r['used_by'])}: {r['reason']}"))
    pairs += [(key("archived", r), f"Archived by its author: {', '.join(r['used_by'])} ({r['repo']})") for r in data.get("archived") or []]
    pairs += [(key("gone", r), f"GitHub project deleted: {', '.join(r['used_by'])} ({r['repo']})") for r in data.get("gone") or []]
    pairs += [(key("stale", r), f"No updates since {r['pushed']}: {', '.join(r['used_by'])}") for r in data.get("stale") or []]
    items = _items(mgr, pairs)
    bad = bool(bad_keys)
    if data.get("error") and not items and not data.get("hacs_ok"):
        return CheckResult(**base, title="", status=UNKNOWN,
                           summary="Couldn't reach HACS or GitHub to check your custom integrations. I'll try again later.",
                           details=[data["error"]])
    if data.get("error"):
        details.append(
            "Couldn't reach GitHub this time (it allows 60 checks an hour), so archived or abandoned projects weren't checked."
            if data.get("hacs_ok")
            else "Couldn't reach HACS this time, so the removed list wasn't checked."
        )
    problems = len({r["repo"] for key in ("removed", "archived", "gone", "stale") for r in data.get(key) or []})
    return CheckResult(
        **base,
        title="",
        incomplete=bool(data.get("error")),
        status=FAIL if bad else WARN if problems else PASS,
        summary=(
            f"{problems} custom integration project(s) are removed, archived or no longer updated." + _ignored_note(items)
            if problems
            else f"None of your {data.get('checked', 0)} custom integration projects were removed from HACS. GitHub couldn't be checked this time."
            if data.get("error")
            else f"All {data.get('checked', 0)} custom integration projects are listed in HACS and still maintained."
        ),
        details=details,
        items=items,
        fix=FIX_GUIDE if problems else None,
        guide=guides.INTEGRATION_HEALTH,
        link=_store_link(mgr),
    )


# --------------------------------------------------------------------------
# Backups and config
# --------------------------------------------------------------------------


def _backup_limit(days: list[str] | None) -> timedelta:
    """How old the last backup can be: the longest gap in the schedule, plus 2 days."""
    week = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
    picked = sorted(week.index(d) for d in days or [] if d in week)
    if not picked:
        return timedelta(days=3)  # daily
    gaps = [b - a for a, b in zip(picked, [*picked[1:], picked[0] + 7], strict=True)]
    return timedelta(days=max(gaps) + 2)


@check("backups_automatic")
async def check_backups_automatic(mgr: SecurityManager) -> CheckResult:
    """Automatic backups run and leave the machine."""
    cfg = mgr.backup_config()
    if cfg is None:
        return _unknown(mgr, "backups_automatic", "Automatic backups off this machine", "Backups and config")
    problems = []
    limit = _backup_limit(cfg["days"])
    if cfg["schedule"] in (None, "never") or (cfg["schedule"] == "custom_days" and not cfg["days"]):
        problems.append("Automatic backups are not scheduled")
    last = cfg["last_completed"]
    if last is None or dt_util.utcnow() - last > limit:
        problems.append(
            f"No automatic backup has completed in the last {limit.days} days"
            if last
            else "No automatic backup has ever completed"
        )
    offsite = [a for a in cfg["agents"] if a not in ("backup.local", "hassio.local")]
    if not offsite:
        problems.append("Backups are only stored on this machine")
    return CheckResult(
        id="backups_automatic",
        title="Automatic backups, stored off this machine",
        category="Backups and config",
        severity="high",
        status=FAIL if problems else PASS,
        summary="Backups would not survive a dead disk or ransomware." if problems else f"Last backup {last:%d %b %H:%M}, stored in {len(cfg['agents'])} places.",
        details=problems or [f"Location: {a}" for a in cfg["agents"]],
        fix=FIX_GUIDE if problems else None,
        guide=guides.AUTO_BACKUPS,
        link="/config/backup",
    )


@check("backups_encrypted")
async def check_backups_encrypted(mgr: SecurityManager) -> CheckResult:
    """Backups are encrypted everywhere."""
    cfg = mgr.backup_config()
    if cfg is None:
        return _unknown(mgr, "backups_encrypted", "Backups are encrypted", "Backups and config")
    plain = [a for a, protected in cfg["protected"].items() if not protected and a in cfg["agents"]]
    has_password = cfg["has_password"]
    if not cfg["agents"] and not has_password:
        return CheckResult(
            id="backups_encrypted",
            title="Backups are encrypted",
            category="Backups and config",
            severity="high",
            status=WARN,
            summary="Backups are not set up yet, so there is no encryption key either.",
            fix=FIX_GUIDE,
            guide=guides.AUTO_BACKUPS,
            link="/config/backup/settings",
        )
    return CheckResult(
        id="backups_encrypted",
        title="Backups are encrypted",
        category="Backups and config",
        severity="high",
        status=FAIL if plain else PASS,
        summary=(
            f"{len(plain)} backup location(s) store your passwords and tokens unencrypted."
            if plain
            else "Every backup location is encrypted."
        ),
        details=[f"Unencrypted: {a}" for a in plain]
        + ([] if plain else ["Keep the emergency kit (encryption key) in your password manager."]),
        fix=(FIX_AUTO if has_password else FIX_GUIDE) if plain else None,
        fix_label="Encrypt all backups",
        fix_warning="New backups will be encrypted with your backup encryption key. Old unencrypted copies stay as they are; delete them once a new encrypted backup exists.",
        guide=[] if has_password else guides.BACKUP_PASSWORD,
        link="/config/backup/settings",
    )


# Any key ending in one of these words, such as wifi_password or bot_token.
_SECRET_RE = re.compile(
    r"""^\s*(?:-\s*)?["']?(?P<key>(?:[\w-]*[_-])?(?:password|passwd|passphrase|api_?key|token|secret|private_key|psk))["']?\s*:\s+(?P<val>\S.*)$""",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"""^\s*(?:-\s*)?["']?authorization["']?\s*:\s*["']?(?:bearer|basic)\s+(?P<val>[^\s"']+)""", re.IGNORECASE)
_ESPHOME_KEY_RE = re.compile(r"""^\s*key\s*:\s*["']?[A-Za-z0-9+/]{43}=["']?\s*(?:#.*)?$""")
# A login inside an address, such as rtsp://user:password@camera.
_URL_LOGIN_RE = re.compile(r"""\b[a-z][a-z0-9+.-]*://[^\s/:@"']+:(?P<val>[^\s/@"']+)@""", re.IGNORECASE)

# Dummy values some add-ons write (Homeway puts private_key: "nokey" in google_assistant).
_PLACEHOLDERS = {
    "", "null", "~", "nokey", "none", "changeme", "your_key", "xxx", "x", "true", "false", "yes", "no", "on", "off", "pass", "password",
}
_SKIP_FILES = {"secrets.yaml", "secrets.yml", "ip_bans.yaml", "known_devices.yaml"}
# Code and generated folders that aren't the user's own config.
_SKIP_DIRS = {"custom_components", "blueprints", "node_modules", "__pycache__", "deps", "venv", "tts", "backups", "build"}
_MAX_YAML = 1_000_000


def _real_secret(value: str) -> bool:
    """False for !secret references, templates, variables, comments and dummy values."""
    value = value.strip()
    if value[:1] in ("'", '"') and (end := value.find(value[0], 1)) > 0:
        value = value[1:end]
    else:
        value = re.split(r"(?:^|\s)#", value, maxsplit=1)[0].strip()
    return not value.startswith(("!", "{{", "{%", "$", "<")) and value.lower() not in _PLACEHOLDERS


# Keys that can be recognised by how they start, whatever they're called.
_KEY_SHAPES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(pattern))
    for name, pattern in (
        ("GitHub key", r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40})"),
        ("GitLab key", r"\bglpat-[A-Za-z0-9_-]{20}"),
        ("Amazon key", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
        ("Google key", r"\bAIza[A-Za-z0-9_-]{35}"),
        ("Anthropic key", r"\bsk-ant-[A-Za-z0-9_-]{20}"),
        ("OpenAI key", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_]{32}"),
        ("Slack key", r"\bxox[abeprs]-[A-Za-z0-9-]{20}"),
        ("Stripe key", r"\b[rs]k_live_[A-Za-z0-9]{20}"),
        ("Telegram bot key", r"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{33}"),
        ("Discord webhook", r"\bdiscord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60}"),
        ("Slack webhook", r"\bhooks\.slack\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{20}"),
        ("Home Assistant token", r"\beyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20}"),
        ("private key", r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"),
    )
)


def _key_shape(line: str) -> str | None:
    """The kind of key on this line, going by how it looks."""
    return next((name for name, pattern in _KEY_SHAPES if pattern.search(line)), None)


def _secret_in(line: str) -> str | None:
    """What kind of secret is written on this line, if any (never the value)."""
    if shape := _key_shape(line):  # even in a comment, a real key is a real key
        return shape
    if line.lstrip().startswith("#"):
        return None
    if (m := _SECRET_RE.match(line)) and _real_secret(m["val"]):
        return m["key"]
    if (m := _BEARER_RE.match(line)) and _real_secret(m["val"]):
        return "authorization"
    if _ESPHOME_KEY_RE.match(line):
        return "encryption key"
    if any(_real_secret(m["val"]) for m in _URL_LOGIN_RE.finditer(line)):
        return "login inside an address"
    return None


# YAML, including old copies such as lights.yaml.bak-20260101.
_YAML_RE = re.compile(r"\.ya?ml(?:[.~].*)?$", re.IGNORECASE)
# Other files that only get the "looks like a key" test, to avoid false alarms.
_KEY_FILES = (".py", ".sh", ".js", ".json", ".txt", ".conf", ".ini", ".env", ".md", ".jinja", ".j2")


def _scan_for_secrets(config_dir: str) -> list[tuple[str, str]]:
    """(key, text) for each password or key written in a file. Never the value."""
    hits: list[tuple[str, str]] = []
    root = Path(config_dir)
    for folder, dirs, files in os.walk(root):
        here = Path(folder)
        dirs[:] = sorted(
            d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".") and not (d == "community" and here == root / "www")
        )
        for name in sorted(files):
            yaml = bool(_YAML_RE.search(name))
            if name in _SKIP_FILES or not (yaml or name.lower().endswith(_KEY_FILES)):
                continue
            path = here / name
            try:
                if path.stat().st_size > _MAX_YAML:
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = path.relative_to(root).as_posix()
            seen: dict[str, int] = {}
            for num, line in enumerate(text.splitlines(), 1):
                if kind := (_secret_in(line) if yaml else _key_shape(line)):
                    # Counted rather than by line number, so editing above it doesn't undo an ignore.
                    seen[kind] = seen.get(kind, 0) + 1
                    hits.append((f"plaintext_secrets|{rel}|{kind}|{seen[kind]}", f"{rel} line {num}: {kind}"))
            if len(hits) > 50:
                return hits
    return hits


@check("plaintext_secrets")
async def check_plaintext_secrets(mgr: SecurityManager) -> CheckResult:
    """Passwords and keys use !secret."""
    hits = await mgr.hass.async_add_executor_job(_scan_for_secrets, mgr.hass.config.config_dir)
    items = _items(mgr, hits)
    return CheckResult(
        id="plaintext_secrets",
        title="Passwords kept in secrets.yaml",
        category="Backups and config",
        severity="medium",
        status=WARN if hits else PASS,
        summary=(
            f"{len(hits)} password or key(s) are written straight into files." + _ignored_note(items)
            if hits
            else "No plain-text passwords or keys found in your config files and scripts."
        ),
        items=items,
        fix=FIX_GUIDE if hits else None,
        guide=guides.PLAINTEXT_SECRETS,
    )


SHOW_EXPOSED = 50


@check("exposed_files")
async def check_exposed_files(mgr: SecurityManager) -> CheckResult:
    """No private files in folders that open without a login."""
    served = exposed.served_paths(mgr.hass.http.app)
    res = await mgr.hass.async_add_executor_job(exposed.scan, served, mgr.hass.config.config_dir, _secret_in)
    items = _items(mgr, [(key, text) for key, text, _ in res.found[:SHOW_EXPOSED]])
    serious = any(bad and not _is_accepted(item) for item, (_, _, bad) in zip(items, res.found, strict=False))
    details = []
    if len(res.found) > SHOW_EXPOSED:
        details.append(f"Showing the first {SHOW_EXPOSED} of {len(res.found)}. Clear these to see the rest.")
    if res.cut_short:
        details.append(f"Stopped after {exposed.MAX_FILES} files, so some weren't looked at.")
    who = (
        "anyone on your home network"
        if mgr.remote_access == REMOTE_NONE
        else "anyone who can reach your Home Assistant, including from outside if your remote access lets them through"
    )
    return CheckResult(
        id="exposed_files",
        title="",
        category="Remote access and network",
        severity="high",
        status=FAIL if serious else WARN if items else PASS,
        summary=(
            f"{len(res.found)} private-looking item(s) can be opened without logging in by {who}. They'd need to know or guess the name."
            + _ignored_note(items)
            if items
            else f"Your main config folder isn't open, and nothing private was found in the folders that are ({res.checked} files checked)."
        ),
        details=details,
        items=items,
        incomplete=res.cut_short,
        fix=FIX_GUIDE if items else None,
        guide=guides.EXPOSED_FILES,
    )


@check("allowlist_dirs")
async def check_allowlist(mgr: SecurityManager) -> CheckResult:
    """allowlist_external_dirs is narrow."""
    dirs = sorted(str(d) for d in mgr.hass.config.allowlist_external_dirs)
    config_dir = mgr.hass.config.config_dir.rstrip("/")
    broad = [
        d
        for d in dirs
        if d.rstrip("/") in ("", "/config", "/homeassistant", "/root", "/etc", "/data", config_dir)
    ]
    return CheckResult(
        id="allowlist_dirs",
        title="Integrations can only read the folders they need",
        category="Backups and config",
        severity="medium",
        status=FAIL if broad else PASS,
        summary=(
            "Integrations are allowed to read whole system folders, including your secrets."
            if broad
            else "Folder access is limited to: " + (", ".join(dirs) or "none")
        ),
        details=[f"Too broad: {d}" for d in broad],
        fix=FIX_GUIDE if broad else None,
        guide=guides.ALLOWLIST,
    )


def _unknown(mgr: SecurityManager, check_id: str, title: str, category: str) -> CheckResult:
    return CheckResult(
        id=check_id,
        title=title,
        category=category,
        severity="info",
        status=UNKNOWN,
        summary=(
            "Couldn't read this from Home Assistant just now. I'll try again next run."
            if "hassio" in mgr.hass.config.components
            else "Not available on this type of installation."
        ),
    )

# Titles that say what is actually true: (passed, failed or warning, needs you to check)
TITLES: dict[str, tuple[str, str, str]] = {
    "mfa": ("Every account uses two-factor login", "Some accounts have no two-factor login", "Two-factor login"),
    "admins": ("Only people who need it are admins", "More people are admins than need to be", "Admin accounts"),
    "tokens": ("Access tokens look safe", "Some access tokens need a look", "Access tokens"),
    "login_ban": ("Wrong passwords get blocked", "Wrong passwords are not blocked", "Login blocking"),
    "recovery_key": ("Recovery key is ready", "No recovery key yet", "Recovery key"),
    "trusted_networks": ("Every login needs a password", "Some logins skip the password", "Password-less logins"),
    "remote_access": ("Router and remote access checked", "Remote access is not safe", "Check your router and remote access"),
    "external_url": ("Internet address uses HTTPS", "Internet address is not encrypted", "Internet address"),
    "http_hardening": ("Web server settings are tight", "Web server settings are too open", "Web server settings"),
    "ipv6": ("Incoming IPv6 is blocked", "Incoming IPv6 may not be blocked", "Check your router blocks incoming IPv6"),
    "iot_network": ("Smart gadgets are on their own network", "Smart gadgets share your main network", "Check if smart gadgets are on their own network"),
    "cloud_accounts": ("Cloud accounts use two-factor login", "Cloud accounts may lack two-factor login", "Check two-factor login on your cloud accounts"),
    "updates": ("Everything is up to date", "Updates are waiting", "Updates"),
    "device_updates": ("No updates are switched off or skipped", "Some updates are switched off or skipped", "Switched-off updates"),
    "addon_protection": ("Add-on protection mode is on", "Add-on protection mode is off", "Add-on protection mode"),
    "addon_ports": ("No add-ons open extra ports", "Some add-ons open ports on your network", "Add-on ports"),
    "supervisor_health": ("System is supported and healthy", "System is unsupported or unhealthy", "System health"),
    "ha_advisories": ("No known security holes in Home Assistant", "Your Home Assistant version has known security holes", "Home Assistant security advisories"),
    "library_vulns": ("No known security holes in integration libraries", "Integration libraries have known security holes", "Integration libraries"),
    "integration_health": ("Custom integrations are maintained", "Some custom integrations are removed or abandoned", "Custom integration projects"),
    "custom_code": ("Custom integrations reviewed", "Custom integrations need a review", "Review your custom integrations"),
    "backups_automatic": ("Automatic backups are stored off this machine", "Backups are not safe from a dead disk", "Automatic backups"),
    "backups_encrypted": ("Backups are encrypted", "Some backups are not encrypted", "Backup encryption"),
    "plaintext_secrets": ("Passwords are kept in secrets.yaml", "Passwords are written in config files", "Passwords in config files"),
    "exposed_files": ("No private files are open without a login", "Private files can be opened without a login", "Files open without a login"),
    "allowlist_dirs": ("Integrations only read the folders they need", "Integrations can read too many folders", "Folder access"),
}


def _retitle(res: CheckResult) -> CheckResult:
    if (titles := TITLES.get(res.id)) is not None:
        good, bad, neutral = titles
        res.title = {PASS: good, FAIL: bad, WARN: bad}.get(res.status, neutral)
        if res.unscored:
            res.title = "Updates are on hold"
        if res.accepted:
            res.title = f"{neutral}: accepted as not affecting you"
    return res


async def async_run_checks(mgr: SecurityManager) -> list[CheckResult]:
    """Run every check, never letting one failure stop the rest."""
    results: list[CheckResult] = []
    for check_id, func in CHECKS:
        try:
            results.append(_retitle(_accept(await func(mgr))))
        except Exception as err:  # noqa: BLE001 - one bad check must not hide the rest
            _LOGGER.exception("Security check %s failed", check_id)
            results.append(
                CheckResult(
                    id=check_id,
                    title=check_id.replace("_", " ").capitalize(),
                    category="Other",
                    severity="info",
                    status=UNKNOWN,
                    summary=f"The check could not run: {err}",
                )
            )
    return results
