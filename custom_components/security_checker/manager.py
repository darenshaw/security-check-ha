"""Runs checks, keeps results and applies fixes."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from ipaddress import ip_interface
import logging
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import Context, HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er, issue_registry as ir
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .checks import LONG_LIVED, SEVERITY_ORDER, CheckResult, async_run_checks
from .const import (
    CONF_REMOTE_ACCESS,
    DOMAIN,
    FAIL,
    FIX_AUTO,
    FIX_CONFIRM,
    MANUAL_CONFIRM_VALID_DAYS,
    PANEL_URL,
    PASS,
    REMOTE_NONE,
    SIGNAL_UPDATED,
    STALE_TOKEN_DAYS,
    STORAGE_KEY,
    STORAGE_VERSION,
    UNKNOWN,
    WARN,
)
from .activity import log_event
from .recovery import RecoveryKeys

_LOGGER = logging.getLogger(__name__)

UPDATE_KEY = "updates|"
# Updates that restart Home Assistant or the whole machine.
RESTARTS = ("home_assistant_core_update", "home_assistant_operating_system_update")
# Manual checks that are about the router, so a new router asks for them again.
ROUTER_CHECKS = ("remote_access", "ipv6", "iot_network")


def read_gateway() -> tuple[str, str] | None:
    """(MAC, IP) of the default gateway, from the host's routing and ARP tables."""
    import socket  # noqa: PLC0415
    import struct  # noqa: PLC0415

    try:
        with open("/proc/net/route", encoding="ascii") as file:
            rows = [line.split() for line in file.readlines()[1:]]
        gateway = next(
            socket.inet_ntoa(struct.pack("<L", int(r[2], 16)))
            for r in rows
            if len(r) > 3 and r[1] == "00000000" and int(r[3], 16) & 2
        )
        with open("/proc/net/arp", encoding="ascii") as file:
            for line in file.readlines()[1:]:
                cols = line.split()
                if len(cols) > 3 and cols[0] == gateway and cols[3] != "00:00:00:00:00:00":
                    return cols[3].lower(), gateway
    except (OSError, StopIteration, ValueError):
        return None
    return None

CLOUD_DOMAINS = {
    "cloud": "Home Assistant Cloud (Nabu Casa)",
    "onedrive": "Microsoft OneDrive",
    "google_drive": "Google Drive",
    "google_assistant": "Google",
    "alexa": "Amazon Alexa",
    "tuya": "Tuya / Smart Life",
    "github": "GitHub",
    "google_generative_ai_conversation": "Google AI",
    "openai_conversation": "OpenAI",
    "anthropic": "Anthropic",
    "ring": "Ring",
    "nest": "Google Nest",
    "smartthings": "SmartThings",
    "tesla_fleet": "Tesla",
}


class SecurityManager:
    """Owns state for the integration."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, keys: RecoveryKeys) -> None:
        """Initialise."""
        self.hass = hass
        self.entry = entry
        self._store: Store[dict[str, Any]] = Store(hass, STORAGE_VERSION, STORAGE_KEY)
        self._data: dict[str, Any] = {"confirmed": {}}
        self.recovery = keys
        self.results: list[CheckResult] = []
        self.last_run: str | None = None
        self.running = False
        self._cache: dict[str, Any] = {}
        self.lockdown: Any = None
        self._vulns: Any = None
        self.alerts: Any = None
        self.activity: Any = None
        self._installing: dict[str, str] = {}  # entity id -> "queued" or "running"
        self._install_errors: dict[str, str] = {}
        self._install_lock = asyncio.Lock()

    # ------------------------------------------------------------------ setup

    async def async_load(self) -> None:
        """Load stored confirmations and recovery key."""
        self._data = await self._store.async_load() or {"confirmed": {}}
        self._data.setdefault("confirmed", {})
        self._data.setdefault("ignored", {})

    @property
    def remote_access(self) -> str:
        """How the user reaches HA from outside."""
        return self.entry.options.get(
            CONF_REMOTE_ACCESS, self.entry.data.get(CONF_REMOTE_ACCESS, REMOTE_NONE)
        )

    # ------------------------------------------------------------------ running

    async def async_run(self) -> list[CheckResult]:
        """Run every check and publish the results."""
        if self.running:
            return self.results
        self.running = True
        self._cache = {}
        try:
            await self.async_prime()
            try:
                await self.async_detect_router()
            except Exception:  # noqa: BLE001 - never let this stop the checks
                _LOGGER.debug("Router detection failed", exc_info=True)
            results = await async_run_checks(self)
        finally:
            self.running = False
        results.sort(key=lambda r: (_status_rank(r.status), SEVERITY_ORDER.get(r.severity, 9)))
        self.results = results
        self.last_run = dt_util.now().isoformat()
        self._sync_repairs()
        async_dispatcher_send(self.hass, SIGNAL_UPDATED)
        if self.alerts is not None:
            try:
                await self.alerts.async_results_changed()
            except Exception:  # noqa: BLE001
                _LOGGER.exception("Security alerts failed")
        return results

    async def async_refresh(self) -> None:
        """Run the checks with fresh data, even if an earlier run is still going."""
        while self.running:  # that one may have read the old state already
            await asyncio.sleep(0.5)
        await self.async_run()

    def updates_changed(self) -> bool:
        """Whether the waiting updates differ from the ones last reported."""
        res = self.result("updates")
        if res is None:
            return False  # not checked yet; the first run is on its way
        known = {i["key"] for i in res.items}
        now = {u["key"] for u in self.pending_updates()}
        # A device that's offline can't say whether it was updated, so keep what we had.
        gone = {k for k in known - now if not self._update_offline(k)}
        return bool(gone or now - known)

    def _update_offline(self, key: str) -> bool:
        parts = key.split("|")
        state = self.hass.states.get(parts[1]) if len(parts) == 3 else None
        return state is not None and state.state in ("unavailable", "unknown")

    def result(self, check_id: str) -> CheckResult | None:
        """Return the latest result for a check."""
        return next((r for r in self.results if r.id == check_id), None)

    def score(self) -> int:
        """Percentage of applicable checks that pass."""
        scored = [r for r in self.results if r.status in (PASS, FAIL, WARN, "manual") and not r.unscored]
        if not scored:
            return 0
        return round(100 * sum(r.status == PASS for r in scored) / len(scored))

    @callback
    def _sync_repairs(self) -> None:
        """Mirror serious failures into Settings > Repairs."""
        for res in self.results:
            issue_id = f"check_{res.id}"
            serious = res.status == FAIL and res.severity in ("critical", "high") and not res.all_ignored
            if serious:
                ir.async_create_issue(
                    self.hass,
                    DOMAIN,
                    issue_id,
                    is_fixable=True,
                    is_persistent=False,
                    severity=ir.IssueSeverity.CRITICAL
                    if res.severity == "critical"
                    else ir.IssueSeverity.ERROR,
                    translation_key="updates"
                    if res.id == "updates"
                    else "auto_fix"
                    if res.fix == FIX_AUTO
                    else "guided_fix",
                    translation_placeholders={
                        "title": res.title,
                        "summary": res.summary,
                        "details": "\n".join(f"- {d}" for d in res.lines()[:15]) or "-",
                        "steps": "\n".join(f"{i}. {s}" for i, s in enumerate(res.guide, 1)) or "-",
                        "warning": res.fix_warning or "",
                        "panel": f"/{PANEL_URL}",
                    },
                    data={"check_id": res.id},
                )
            elif res.status != UNKNOWN and not res.incomplete:  # else keep it until we can check again
                ir.async_delete_issue(self.hass, DOMAIN, issue_id)

    # ------------------------------------------------------------------ confirmations

    def _confirmations(self, key: str) -> dict[str, str]:
        """Where a confirmation lives: per router for router checks, else global."""
        router = self._data.get("router")
        if key in ROUTER_CHECKS and router:
            return self._data.setdefault("routers", {}).setdefault(router, {}).setdefault("confirmed", {})
        return self._data["confirmed"]

    def is_confirmed(self, key: str) -> bool:
        """Whether the user confirmed a manual check recently."""
        when = self._confirmations(key).get(key)
        if not when:
            return False
        parsed = dt_util.parse_datetime(when)
        return bool(parsed) and dt_util.utcnow() - parsed < timedelta(days=MANUAL_CONFIRM_VALID_DAYS)

    def confirmed_on(self, key: str) -> str:
        """Human date of a confirmation."""
        when = self._confirmations(key).get(key)
        parsed = dt_util.parse_datetime(when) if when else None
        return f"{dt_util.as_local(parsed):%d %b %Y}" if parsed else "-"

    async def async_confirm(self, check_id: str, confirmed: bool = True) -> None:
        """Record (or clear) a manual confirmation."""
        store = self._confirmations(check_id)
        if confirmed:
            store[check_id] = dt_util.utcnow().isoformat()
        else:
            store.pop(check_id, None)
        await self._store.async_save(self._data)

    # ------------------------------------------------------------------ router

    def router_info(self) -> dict[str, Any] | None:
        """The router Home Assistant is behind now, as far as we can tell."""
        router = self._data.get("router")
        if not router:
            return None
        info = self._data.get("routers", {}).get(router, {})
        parsed = dt_util.parse_datetime(info.get("first_seen", ""))
        return {
            "id": router,
            "gateway": info.get("gateway", ""),
            "since": f"{dt_util.as_local(parsed):%d %b %Y}" if parsed else "",
            "new": bool(info.get("new")),
            "known": len(self._data.get("routers", {})),
        }

    async def async_detect_router(self) -> None:
        """Notice a router change. A router never seen before resets the router checks.

        Each router keeps its own ticks, so going back to a known router (home, or
        a campsite you've been to) brings its earlier confirmations back.
        """
        found = self.hass.data.get(f"{DOMAIN}_router_override") or await self.hass.async_add_executor_job(read_gateway)
        if not found:
            return  # can't tell; keep what we have
        mac, gateway = found
        routers = self._data.setdefault("routers", {})
        current = self._data.get("router")
        if mac == current:
            return
        now = dt_util.utcnow().isoformat()
        if current is None and not routers:
            # First time: this is the router the user has been confirming all along.
            routers[mac] = {
                "first_seen": now,
                "gateway": gateway,
                "confirmed": {k: v for k, v in self._data["confirmed"].items() if k in ROUTER_CHECKS},
            }
            for key in ROUTER_CHECKS:
                self._data["confirmed"].pop(key, None)
            self._data["router"] = mac
            await self._store.async_save(self._data)
            return
        is_new = mac not in routers
        if is_new:
            routers[mac] = {"first_seen": now, "gateway": gateway, "confirmed": {}, "new": True}
        if current in routers:
            routers[current].pop("new", None)
        self._data["router"] = mac
        await self._store.async_save(self._data)
        _LOGGER.warning("Security Check for HA: %s router detected (%s at %s)", "new" if is_new else "known", mac, gateway)
        log_event(
            self.hass,
            "router",
            f"New router {gateway} ({mac}): router checks need ticking again"
            if is_new
            else f"Back on known router {gateway} ({mac}): its earlier ticks are back",
        )
        if is_new and self.alerts is not None:
            await self.alerts.async_send(
                "📡 New router detected",
                f"Home Assistant is now behind a router it hasn't seen before ({gateway}). "
                "Please check its settings again on the Security Check page.",
            )

    # ------------------------------------------------------------------ ignored findings

    def is_ignored(self, key: str) -> bool:
        """Whether the user ignored one finding. Keys include versions, so an update ends it."""
        return key in self._data.setdefault("ignored", {})

    def ignore_info(self, key: str) -> dict[str, Any] | None:
        """Why and when a finding was ignored (reason, note, date)."""
        info = self._data.setdefault("ignored", {}).get(key)
        if info is None:
            return None
        parsed = dt_util.parse_datetime(info.get("at", ""))
        return {
            "reason": info.get("reason") or "",
            "note": info.get("note") or "",
            "date": f"{dt_util.as_local(parsed):%d %b %Y}" if parsed else "",
        }

    async def async_ignore(self, key: str, ignore: bool = True, reason: str = "", note: str = "") -> None:
        """Ignore (or stop ignoring) one finding, then refresh the results."""
        ignored = self._data.setdefault("ignored", {})
        if ignore and any(i.get("locked") for r in self.results for i in r.items if i["key"] == key):
            raise HomeAssistantError("This one can't be ignored, because it's a real way in from outside.")
        if ignore and key.startswith(UPDATE_KEY):
            if not reason.strip():
                raise HomeAssistantError("Pick a reason for ignoring this update.")
            if reason.strip() == "Other" and not note.strip():
                raise HomeAssistantError("Add a note saying why you're ignoring this update.")
        if ignore:
            text = next((i["text"] for r in self.results for i in r.items if i["key"] == key), "")
            ignored[key] = {
                "at": dt_util.utcnow().isoformat(),
                "text": text,
                "reason": reason.strip()[:100],
                "note": note.strip()[:500],
            }
            _LOGGER.info("Security Check for HA: finding ignored by user: %s", text or key)
            log_event(self.hass, "ignore", f"{text or key} ({reason or 'no reason'}{': ' + note if note else ''})")
        else:
            old = ignored.pop(key, None)
            log_event(self.hass, "ignore", f"Stopped ignoring: {(old or {}).get('text') or key}")
        await self._store.async_save(self._data)
        await self.async_refresh()

    # ------------------------------------------------------------------ fixes

    async def async_fix(self, check_id: str) -> str:
        """Apply the automatic fix for a check. Returns a message for the user."""
        res = self.result(check_id)
        if res is None:
            raise HomeAssistantError(f"Unknown check {check_id}")
        if res.fix == FIX_CONFIRM:
            await self.async_confirm(check_id)
            await self.async_run()
            return "Marked as checked. You'll be asked again in 6 months."
        # A recovery key can always be (re)created, even when the check passes.
        if res.fix != FIX_AUTO and check_id != "recovery_key":
            raise HomeAssistantError("This item has to be fixed by hand; follow the steps shown.")
        from . import fixes  # noqa: PLC0415

        handler = getattr(fixes, f"fix_{check_id}", None)
        if handler is None:
            raise HomeAssistantError(f"No automatic fix for {check_id}")
        message = await handler(self)
        _LOGGER.warning("Security Check for HA applied the fix for %s", check_id)
        if check_id != "recovery_key":
            log_event(self.hass, "fix", f"{res.title}: {message}")
        else:
            log_event(self.hass, "fix", "New recovery key created (the old one no longer works)")
        await self.async_run()
        return message

    # ------------------------------------------------------------------ data sources

    def http_settings(self) -> dict[str, Any]:
        """Current HTTP server settings (UI store first, then the running server)."""
        settings: dict[str, Any] = {}
        try:
            from homeassistant.components.http.config import DATA_STORE  # noqa: PLC0415

            if (store := self.hass.data.get(DATA_STORE)) is not None:
                active = getattr(store, "active_config_type", "stable")
                slot = store.pending if str(active) == "pending" and store.pending else store.stable
                settings.update(dict(slot))
        except ImportError:
            pass
        http = getattr(self.hass, "http", None)
        if http is not None:
            try:
                from homeassistant.components.http.ban import (  # noqa: PLC0415
                    KEY_BAN_MANAGER,
                    KEY_LOGIN_THRESHOLD,
                )

                app = http.app
                settings["ip_ban_enabled"] = KEY_BAN_MANAGER in app
                settings["login_attempts_threshold"] = app.get(
                    KEY_LOGIN_THRESHOLD, settings.get("login_attempts_threshold", -1)
                )
            except ImportError:
                pass
            if http.ssl_certificate:
                settings["ssl_certificate"] = http.ssl_certificate
            if getattr(http, "trusted_proxies", None):
                settings["trusted_proxies"] = [str(p) for p in http.trusted_proxies]
        return settings

    def stale_tokens(self) -> list[Any]:
        """Long-lived tokens unused for STALE_TOKEN_DAYS.

        Home Assistant records their use from 2026.12 on. Before that, "last used" is
        just the day the token was made, so one with no recorded use only counts once
        we've watched for the whole period.
        """
        cutoff = dt_util.utcnow() - timedelta(days=STALE_TOKEN_DAYS)
        since = dt_util.parse_datetime(self._data.get("token_watch_since") or "")
        watched = since is not None and since < cutoff
        stale = []
        for user in self._users_sync():
            for tok in user.refresh_tokens.values():
                if tok.token_type != LONG_LIVED:
                    continue
                if tok.last_used_at and tok.last_used_ip:
                    if tok.last_used_at < cutoff:
                        stale.append(tok)
                elif watched and tok.created_at < cutoff:
                    stale.append(tok)
        return stale

    def _users_sync(self) -> list[Any]:
        return self._cache.get("users", [])

    async def async_prime(self) -> None:
        """Fetch slow data once per run."""
        self._cache["users"] = await self.hass.auth.async_get_users()
        if not self._data.get("token_watch_since") and hasattr(self.hass.auth, "async_log_access_token_usage"):
            self._data["token_watch_since"] = dt_util.utcnow().isoformat()
            await self._store.async_save(self._data)

    def pending_updates(self) -> list[dict[str, Any]]:
        """Every waiting update, including device firmware."""
        from homeassistant.components.update import UpdateEntityFeature  # noqa: PLC0415

        out = []
        registry = er.async_get(self.hass)
        for state in self.hass.states.async_all("update"):
            attrs = state.attributes
            latest = attrs.get("latest_version")
            if state.state != "on" or attrs.get("skipped_version") == latest:
                continue
            features = attrs.get("supported_features", 0)
            url = str(attrs.get("release_url") or "")
            entry = registry.async_get(state.entity_id)
            out.append(
                {
                    # The version is in the key, so a newer update counts as new.
                    "key": f"{UPDATE_KEY}{state.entity_id}|{latest}",
                    "entity_id": state.entity_id,
                    "name": attrs.get("title") or state.name,
                    "current": attrs.get("installed_version") or "?",
                    "latest": latest or "?",
                    "can_install": bool(features & UpdateEntityFeature.INSTALL),
                    "backup": bool(features & UpdateEntityFeature.BACKUP),
                    "in_progress": bool(attrs.get("in_progress")),
                    "restarts": state.entity_id.endswith(RESTARTS),
                    "platform": entry.platform if entry else "",
                    "summary": str(attrs.get("release_summary") or ""),
                    "firmware": attrs.get("device_class") == "firmware",
                    "url": url if url.startswith(("https://", "http://")) else "",
                }
            )
        return out

    # ------------------------------------------------------------------ installing updates

    def update_status(self) -> dict[str, Any]:
        """Updates queued or running, and the ones that failed (for the panel)."""
        return {"installing": dict(self._installing), "errors": dict(self._install_errors)}

    async def async_start_update(self, entity_id: str, context: Context | None = None) -> str:
        """Install one update in the background. Several are done one after another."""
        upd = next((u for u in self.pending_updates() if u["entity_id"] == entity_id), None)
        if upd is None:
            raise HomeAssistantError("That update is no longer waiting. Press Run checks to refresh the list.")
        if not upd["can_install"]:
            raise HomeAssistantError(f"{upd['name']} can't be updated from Home Assistant.")
        if entity_id in self._installing or upd["in_progress"]:
            raise HomeAssistantError(f"{upd['name']} is already being updated.")
        waiting = bool(self._installing)
        self._installing[entity_id] = "queued"
        self._install_errors.pop(entity_id, None)
        self.hass.async_create_background_task(
            self._async_install(upd, context), f"{DOMAIN} update {entity_id}"
        )
        return (
            f"{upd['name']} is in the queue. It starts when the update before it finishes."
            if waiting
            else f"Updating {upd['name']} to {upd['latest']}."
        )

    async def _async_install(self, upd: dict[str, Any], context: Context | None) -> None:
        """Install one update, then refresh the results."""
        entity_id, name = upd["entity_id"], upd["name"]
        try:
            async with self._install_lock:
                self._installing[entity_id] = "running"
                data: dict[str, Any] = {"entity_id": entity_id}
                if upd["backup"]:
                    data["backup"] = True
                log_event(self.hass, "fix", f"Updating {name}: {upd['current']} -> {upd['latest']}")
                await self.hass.services.async_call("update", "install", data, blocking=True, context=context)
        except Exception as err:  # noqa: BLE001 - shown next to the update
            _LOGGER.warning("Update of %s failed: %s", entity_id, err)
            self._install_errors[entity_id] = str(err) or type(err).__name__
            log_event(self.hass, "fix", f"Updating {name} failed: {err}")
        finally:
            self._installing.pop(entity_id, None)
        await self.async_refresh()

    def cloud_logged_in(self) -> bool:
        """Is Home Assistant Cloud logged in."""
        try:
            from homeassistant.components.cloud import async_is_logged_in  # noqa: PLC0415

            return async_is_logged_in(self.hass)
        except (ImportError, KeyError):
            return False

    def cloud_integrations(self) -> list[str]:
        """Names of cloud services in use."""
        found = []
        for entry in self.hass.config_entries.async_entries():
            if entry.domain in CLOUD_DOMAINS and CLOUD_DOMAINS[entry.domain] not in found:
                found.append(CLOUD_DOMAINS[entry.domain])
        if self.cloud_logged_in() and CLOUD_DOMAINS["cloud"] not in found:
            found.insert(0, CLOUD_DOMAINS["cloud"])
        return found

    async def custom_integrations(self) -> list[str]:
        """Installed custom integrations."""
        from homeassistant.loader import async_get_custom_components  # noqa: PLC0415

        comps = await async_get_custom_components(self.hass)
        return sorted(f"{c.name} ({c.domain})" for c in comps.values() if c.domain != DOMAIN)

    async def custom_components(self) -> list[Any]:
        """Installed custom integrations as loader objects (not this one)."""
        from homeassistant.loader import async_get_custom_components  # noqa: PLC0415

        comps = await async_get_custom_components(self.hass)
        return [c for c in comps.values() if c.domain != DOMAIN]

    async def vuln_data(self) -> dict[str, Any]:
        """Vulnerability scan results (cached for a day by the scanner)."""
        if "vulns" not in self._cache:
            from .vulns import VulnScanner  # noqa: PLC0415

            if self._vulns is None:
                self._vulns = VulnScanner(self.hass)
            self._cache["vulns"] = await self._vulns.async_get(await self.custom_components())
        return self._cache["vulns"]

    def _supervisor(self) -> Any | None:
        if "hassio" not in self.hass.config.components:
            return None
        try:
            from homeassistant.components.hassio import get_supervisor_client  # noqa: PLC0415

            return get_supervisor_client(self.hass)
        except (ImportError, KeyError, HomeAssistantError):
            return None

    async def addons(self) -> list[dict[str, Any]] | None:
        """Installed add-ons with the fields the checks need."""
        if "addons" in self._cache:
            return self._cache["addons"]
        client = self._supervisor()
        if client is None:
            return None
        result = []
        try:
            for addon in await client.addons.list():
                info = await client.addons.addon_info(addon.slug)
                result.append(
                    {
                        "slug": info.slug,
                        "name": info.name,
                        "state": str(info.state),
                        "protected": info.protected,
                        "network": info.network,
                        "host_network": bool(info.host_network),
                        "options": info.options,
                    }
                )
        except Exception:  # noqa: BLE001
            _LOGGER.debug("Could not read add-ons", exc_info=True)
            return None
        self._cache["addons"] = result
        return result

    async def resolution(self) -> dict[str, list[str]] | None:
        """Supervisor unsupported / unhealthy reasons."""
        client = self._supervisor()
        if client is None:
            return None
        try:
            info = await client.resolution.info()
        except Exception:  # noqa: BLE001
            return None
        return {
            "unsupported": [str(r) for r in info.unsupported],
            "unhealthy": [str(r) for r in info.unhealthy],
        }

    async def public_ipv6_addresses(self) -> list[str] | None:
        """Global IPv6 addresses on the host's interfaces."""
        client = self._supervisor()
        addrs: list[str] = []
        if client is not None:
            try:
                info = await client.network.info()
            except Exception:  # noqa: BLE001
                return None
            for iface in info.interfaces:
                if iface.enabled and iface.ipv6:
                    addrs.extend(str(a) for a in iface.ipv6.address or [])
        else:
            try:
                from homeassistant.components import network  # noqa: PLC0415

                for adapter in await network.async_get_adapters(self.hass):
                    if adapter["enabled"]:
                        addrs.extend(
                            f"{a['address']}/{a['network_prefix']}" for a in adapter["ipv6"]
                        )
            except Exception:  # noqa: BLE001
                return None
        public = []
        for addr in addrs:
            try:
                ip = ip_interface(addr).ip
            except ValueError:
                continue
            if ip.is_global:
                public.append(str(ip))
        return public

    def backup_config(self) -> dict[str, Any] | None:
        """Backup schedule, locations and encryption."""
        try:
            from homeassistant.components.backup.const import DATA_MANAGER  # noqa: PLC0415
        except ImportError:
            return None
        manager = self.hass.data.get(DATA_MANAGER)
        if manager is None:
            return None
        data = manager.config.data
        password = data.create_backup.password
        agents = list(data.create_backup.agent_ids)
        protected = {}
        for agent_id in agents:
            agent_cfg = data.agents.get(agent_id)
            protected[agent_id] = (
                agent_cfg.protected and password is not None
                if agent_cfg is not None
                else password is not None
            )
        return {
            "agents": agents,
            "protected": protected,
            "has_password": bool(password),
            "days": [str(d) for d in data.schedule.days] if str(data.schedule.recurrence) == "custom_days" else [],
            "schedule": str(data.schedule.recurrence) if agents else None,
            "last_completed": data.last_completed_automatic_backup,
        }


def _status_rank(status: str) -> int:
    return {FAIL: 0, WARN: 1, "manual": 2, "unknown": 4, PASS: 3}.get(status, 5)
