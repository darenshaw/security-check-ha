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
from pathlib import Path
import re
from typing import TYPE_CHECKING, Any

from homeassistant.core import HomeAssistant
from homeassistant.util import dt as dt_util

from . import guides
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

    @property
    def all_ignored(self) -> bool:
        """True when every finding is ignored (still red, but no alerts or repairs)."""
        return bool(self.items) and all(i["ignored"] for i in self.items)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON friendly dict."""
        return {**asdict(self), "all_ignored": self.all_ignored}


# Ignoring with this reason means "checked, not a risk here", so it counts as passed.
NOT_AFFECTED = "Doesn't affect my setup"


def _is_accepted(item: dict[str, Any]) -> bool:
    return bool(item.get("ignored")) and (item.get("why") or {}).get("reason") == NOT_AFFECTED


def _accept(res: CheckResult) -> CheckResult:
    """Every finding accepted as not affecting this setup: show as passed (grey tick)."""
    if res.items and res.status in (FAIL, WARN) and all(_is_accepted(i) for i in res.items):
        n = len(res.items)
        res.status = PASS
        res.accepted = True
        res.summary = (
            f"You checked {'this finding' if n == 1 else f'all {n} findings'} and marked "
            f"{'it' if n == 1 else 'them'} as not affecting your setup, so this counts as passed. "
            "An update brings it back as new."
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


@check("mfa")
async def check_mfa(mgr: SecurityManager) -> CheckResult:
    """Every person who can log in uses two-factor authentication."""
    hass = mgr.hass
    missing: list[str] = []
    local_only: list[str] = []
    for user in _people(hass, await hass.auth.async_get_users()):
        if not user.credentials:
            continue
        if await hass.auth.async_get_enabled_mfa(user):
            continue
        (local_only if user.local_only else missing).append(_user_label(user))
    if missing:
        status, summary = FAIL, f"{len(missing)} account(s) can log in from anywhere with only a password."
    elif local_only:
        status, summary = WARN, "Only local-network accounts are missing two-factor authentication."
    else:
        status, summary = PASS, "Every account uses two-factor authentication."
    return CheckResult(
        id="mfa",
        title="Two-factor authentication on every account",
        category="Accounts and logins",
        severity="critical",
        status=status,
        summary=summary,
        details=[f"No 2FA: {name}" for name in missing]
        + [f"No 2FA (local only): {name}" for name in local_only],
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


@check("tokens")
async def check_tokens(mgr: SecurityManager) -> CheckResult:
    """Long-lived access tokens that have not been used for a long time."""
    stale = mgr.stale_tokens()
    total = sum(
        1
        for user in await mgr.hass.auth.async_get_users()
        for tok in user.refresh_tokens.values()
        if tok.token_type == LONG_LIVED
    )
    details = []
    for tok in stale:
        used = (
            f"last used {tok.last_used_at:%d %b %Y}" if tok.last_used_at else "never used"
        )
        details.append(f"{tok.client_name or 'Unnamed'} ({_user_label(tok.user)}), {used}")
    return CheckResult(
        id="tokens",
        title=f"No access tokens left unused for {STALE_TOKEN_DAYS}+ days",
        category="Accounts and logins",
        severity="high",
        status=FAIL if stale else PASS,
        summary=(
            f"{len(stale)} of {total} long-lived tokens look abandoned. Each one is a key that never expires."
            if stale
            else f"All {total} long-lived tokens have been used recently."
            if total
            else "There are no long-lived access tokens."
        ),
        details=details,
        fix=FIX_AUTO if stale else None,
        fix_label="Revoke unused tokens",
        fix_warning="Anything still using these tokens (scripts, apps, other servers) will stop working until you make it a new token.",
    )


@check("login_ban")
async def check_login_ban(mgr: SecurityManager) -> CheckResult:
    """Repeated failed logins get banned."""
    http = mgr.http_settings()
    enabled = http.get("ip_ban_enabled")
    threshold = http.get("login_attempts_threshold", -1)
    good = bool(enabled) and isinstance(threshold, int) and 0 < threshold <= 10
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


@check("updates")
async def check_updates(mgr: SecurityManager) -> CheckResult:
    """Everything is up to date."""
    pending = mgr.pending_updates()
    return CheckResult(
        id="updates",
        title="Home Assistant, OS and add-ons up to date",
        category="Updates and add-ons",
        severity="high",
        status=FAIL if pending else PASS,
        summary=f"{len(pending)} update(s) waiting." if pending else "No updates waiting for Home Assistant, the OS, add-ons or HACS.",
        details=[f"{name}: {cur} -> {new}" for _eid, name, cur, new in pending],
        fix=FIX_AUTO if pending else None,
        fix_label="Install updates",
        fix_warning="Home Assistant takes a backup before each update that supports it. Core and OS updates restart Home Assistant. Read release notes for breaking changes first.",
        link="/config/updates",
    )


@check("addon_protection")
async def check_addon_protection(mgr: SecurityManager) -> CheckResult:
    """Add-on protection mode on."""
    addons = await mgr.addons()
    if addons is None:
        return _unknown("addon_protection", "Add-on protection mode is on", "Updates and add-ons")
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
        return _unknown("addon_ports", "Add-ons do not open extra ports", "Updates and add-ons")
    exposed, ssh_problems = [], []
    for a in addons:
        ports = [f"{k}->{v}" for k, v in (a["network"] or {}).items() if v]
        if ports and a["state"] == "started":
            exposed.append(f"{a['name']}: {', '.join(ports)}")
        if "ssh" in a["slug"]:
            opts = a.get("options") or {}
            password = opts.get("password") or (opts.get("ssh") or {}).get("password")
            has_port = any((a["network"] or {}).values())
            if password and has_port:
                ssh_problems.append(f"{a['name']} allows password login on an open port")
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
            else f"{len(exposed)} add-on(s) listen on your home network directly."
            if exposed
            else "No add-on listens on your network outside Home Assistant."
        ),
        details=ssh_problems + exposed,
        fix=FIX_GUIDE if status != PASS else None,
        guide=guides.SSH if ssh_problems else guides.ADDON_PORTS,
        link="/hassio/dashboard",
    )


@check("supervisor_health")
async def check_supervisor(mgr: SecurityManager) -> CheckResult:
    """System is supported and healthy."""
    info = await mgr.resolution()
    if info is None:
        return _unknown("supervisor_health", "System is supported and healthy", "Updates and add-ons")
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
        link="/hacs/dashboard" if "hacs" in mgr.hass.config.components else None,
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
        link="/hacs/dashboard" if "hacs" in mgr.hass.config.components else None,
    )


# --------------------------------------------------------------------------
# Backups and config
# --------------------------------------------------------------------------


@check("backups_automatic")
async def check_backups_automatic(mgr: SecurityManager) -> CheckResult:
    """Automatic backups run and leave the machine."""
    cfg = mgr.backup_config()
    if cfg is None:
        return _unknown("backups_automatic", "Automatic backups off this machine", "Backups and config")
    problems = []
    if cfg["schedule"] in (None, "never"):
        problems.append("Automatic backups are not scheduled")
    last = cfg["last_completed"]
    if last is None or dt_util.utcnow() - last > timedelta(days=3):
        problems.append(
            "No automatic backup has completed in the last 3 days"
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
        return _unknown("backups_encrypted", "Backups are encrypted", "Backups and config")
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


_SECRET_RE = re.compile(
    r"^\s*(?:-\s*)?(password|passwd|api_key|apikey|token|access_token|secret|client_secret|private_key)\s*:\s*(?P<val>\S.*)$",
    re.IGNORECASE,
)


# Dummy values some add-ons write (Homeway puts private_key: "nokey" in google_assistant).
_PLACEHOLDERS = {"null", "~", "''", "nokey", "none", "changeme", "your_key", "xxx", "x"}


def _scan_yaml_for_secrets(config_dir: str) -> list[str]:
    hits: list[str] = []
    root = Path(config_dir)
    files = [*root.glob("*.yaml"), *root.glob("packages/**/*.yaml"), *root.glob("includes/**/*.yaml")]
    for path in files:
        if path.name in ("secrets.yaml", "ip_bans.yaml", "known_devices.yaml"):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for num, line in enumerate(text.splitlines(), 1):
            if m := _SECRET_RE.match(line):
                val = m.group("val").strip().strip("'\"")
                if not val or val.startswith(("!secret", "!env_var", "{{", "{%", "!input")) or val.lower() in _PLACEHOLDERS:
                    continue
                hits.append(f"{path.relative_to(root)} line {num}: {m.group(1)}")
        if len(hits) > 50:
            break
    return hits


@check("plaintext_secrets")
async def check_plaintext_secrets(mgr: SecurityManager) -> CheckResult:
    """Passwords in YAML use !secret."""
    hits = await mgr.hass.async_add_executor_job(_scan_yaml_for_secrets, mgr.hass.config.config_dir)
    return CheckResult(
        id="plaintext_secrets",
        title="Passwords kept in secrets.yaml",
        category="Backups and config",
        severity="medium",
        status=WARN if hits else PASS,
        summary=(
            f"{len(hits)} password or key(s) are written straight into config files."
            if hits
            else "No plain-text passwords found in YAML files."
        ),
        details=hits,
        fix=FIX_GUIDE if hits else None,
        guide=guides.PLAINTEXT_SECRETS,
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


def _unknown(check_id: str, title: str, category: str) -> CheckResult:
    return CheckResult(
        id=check_id,
        title=title,
        category=category,
        severity="info",
        status=UNKNOWN,
        summary="Not available on this type of installation.",
    )

# Titles that say what is actually true: (passed, failed or warning, needs you to check)
TITLES: dict[str, tuple[str, str, str]] = {
    "mfa": ("Every account uses two-factor login", "Some accounts have no two-factor login", "Two-factor login"),
    "admins": ("Only people who need it are admins", "More people are admins than need to be", "Admin accounts"),
    "tokens": ("No abandoned access tokens", "Abandoned access tokens found", "Access tokens"),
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
    "allowlist_dirs": ("Integrations only read the folders they need", "Integrations can read too many folders", "Folder access"),
}


def _retitle(res: CheckResult) -> CheckResult:
    if (titles := TITLES.get(res.id)) is not None:
        good, bad, neutral = titles
        res.title = {PASS: good, FAIL: bad, WARN: bad}.get(res.status, neutral)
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
