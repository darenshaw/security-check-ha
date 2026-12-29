"""Phone alerts: a check turns red, an address gets banned, or a burst of wrong logins."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta
from ipaddress import ip_address
import logging
from typing import TYPE_CHECKING, Any

from homeassistant.core import CALLBACK_TYPE, HomeAssistant, callback
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .const import CONF_ALERT_BANS, CONF_ALERT_CHECKS, CONF_NOTIFY, DOMAIN, FAIL, PANEL_URL, UNKNOWN
from .activity import log_event
from .recovery import _ban_state, _describe_ip

if TYPE_CHECKING:
    from .manager import SecurityManager

_LOGGER = logging.getLogger(__name__)

STORE_KEY = f"{DOMAIN}.alerts"
POLL = timedelta(seconds=30)
BURST_WINDOW = timedelta(minutes=10)
BURST_LIMIT = 10
BURST_QUIET = timedelta(minutes=30)


def _where(ip: str) -> str:
    try:
        return _describe_ip(ip_address(ip))
    except ValueError:
        return "unknown"


def notify_services(hass: HomeAssistant) -> list[str]:
    """notify.* services that can reach a phone or person (mobile app first)."""
    services = sorted(hass.services.async_services_for_domain("notify"))
    mobile = [s for s in services if s.startswith("mobile_app_")]
    others = [s for s in services if not s.startswith("mobile_app_") and s not in ("notify", "persistent_notification", "send_message")]
    return mobile + others


class Alerts:
    """Watches results and the login ban list, and sends notifications."""

    def __init__(self, hass: HomeAssistant, mgr: SecurityManager) -> None:
        """Initialise."""
        self.hass = hass
        self.mgr = mgr
        self._store: Store[dict[str, Any]] = Store(hass, 1, STORE_KEY)
        # check id -> finding keys already alerted ("*" = unknown, adopt without alerting).
        self._alerted: dict[str, list[str]] = {}
        self._known_bans: set[str] | None = None
        self._last_attempts: dict[str, int] = {}
        self._failures: deque[tuple[datetime, int]] = deque()
        self._last_burst: datetime | None = None
        self._unsub: CALLBACK_TYPE | None = None

    # -------------------------------------------------------------- settings

    @property
    def service(self) -> str | None:
        """notify service name, or None when alerts are off."""
        return self.mgr.entry.options.get(CONF_NOTIFY) or None

    def _want(self, key: str) -> bool:
        return self.service is not None and self.mgr.entry.options.get(key, True)

    def info(self) -> dict[str, Any]:
        """Data for the panel."""
        return {
            "service": self.service,
            "checks": self._want(CONF_ALERT_CHECKS),
            "bans": self._want(CONF_ALERT_BANS),
        }

    # ------------------------------------------------------------- lifecycle

    async def async_start(self) -> None:
        """Load state and start watching bans."""
        data = await self._store.async_load() or {}
        alerted = data.get("alerted", {})
        if isinstance(alerted, list):  # 0.4.0 stored check ids only
            alerted = {cid: ["*"] for cid in alerted}
        self._alerted = alerted
        self._unsub = async_track_time_interval(self.hass, self._poll, POLL)

    @callback
    def async_stop(self) -> None:
        """Stop watching."""
        if self._unsub:
            self._unsub()
            self._unsub = None

    async def async_send(self, title: str, message: str) -> bool:
        """Send one alert. Returns False when alerts are off or sending failed."""
        if not (service := self.service):
            return False
        if not self.hass.services.has_service("notify", service):
            _LOGGER.warning("Security alert not sent: notify.%s does not exist", service)
            return False
        data: dict[str, Any] = {"url": f"/{PANEL_URL}", "clickAction": f"/{PANEL_URL}", "tag": "security_checker"}
        try:
            await self.hass.services.async_call(
                "notify", service, {"title": title, "message": message, "data": data}, blocking=True
            )
        except Exception as err:  # noqa: BLE001
            _LOGGER.warning("Security alert not sent: %s", err)
            return False
        log_event(self.hass, "alert", f"{title}: {message}")
        return True

    # ---------------------------------------------------------------- checks

    def _offline(self, key: str) -> bool:
        """Whether the device behind an update finding can't be read right now."""
        parts = key.split("|")
        state = self.hass.states.get(parts[1]) if len(parts) == 3 else None
        return len(parts) == 3 and (state is None or state.state in ("unavailable", "unknown"))

    async def async_results_changed(self) -> None:
        """Alert for checks that newly failed, or gained a finding you haven't ignored.

        Ignored findings stay red on the panel but never alert. Their keys include
        the installed versions, so after an update they count as new and alert again.
        """
        state: dict[str, list[str]] = {}
        new: list[tuple[Any, list[dict[str, Any]]]] = []
        for res in self.mgr.results:
            before = self._alerted.get(res.id)
            if before and (res.status == UNKNOWN or res.incomplete):
                # Offline or not readable: remember what was alerted, so it isn't sent twice.
                state[res.id] = list(before)
            elif before and res.id == "updates" and (kept := [k for k in before if self._offline(k)]):
                state[res.id] = kept  # that device can't say whether it's updated, so don't alert twice
            if res.status != FAIL:
                continue  # recovered checks are forgotten, so they alert again if they break again
            active = [i for i in res.items if not i["ignored"]]
            keys = [i["key"] for i in active] if res.items else ["_check"]
            state[res.id] = list(dict.fromkeys([*state.get(res.id, []), *keys]))
            prev = self._alerted.get(res.id)
            # "_check": stored before this check listed its findings one by one.
            if prev is not None and ("*" in prev or (res.items and "_check" in prev)):
                continue
            fresh = [k for k in keys if prev is None or k not in prev]
            if fresh:
                new.append((res, [i for i in active if i["key"] in fresh]))
        self._alerted = state
        await self._store.async_save({"alerted": state})
        if not new or not self._want(CONF_ALERT_CHECKS):
            return
        if len(new) == 1:
            res, found = new[0]
            title = f"🛡️ {res.title}"
            message = "; ".join(i["text"] for i in found[:3]) if found else res.summary
            if len(found) > 3:
                message += f" (+{len(found) - 3} more)"
        else:
            title = f"🛡️ {len(new)} security checks need fixing"
            message = "; ".join(r.title for r, _ in new)
        await self.async_send(title, message)

    # ------------------------------------------------------------------ bans

    async def _poll(self, _now: datetime | None = None) -> None:
        manager, attempts = _ban_state(self.hass)
        now = dt_util.utcnow()

        bans = {str(addr) for addr in (manager.ip_bans_lookup if manager is not None else {})}
        current = {str(ip): int(count) for ip, count in (attempts or {}).items()}
        if self._known_bans is None:
            # Start-up: don't alert or log what already existed.
            self._known_bans = bans
            self._last_attempts = current
        new_bans = sorted(bans - self._known_bans)
        lifted = sorted(self._known_bans - bans)
        self._known_bans = bans

        # Count new wrong logins since the last poll.
        per_ip = {ip: n - self._last_attempts.get(ip, 0) for ip, n in current.items() if n > self._last_attempts.get(ip, 0)}
        added = sum(per_ip.values())
        self._last_attempts = current
        if added:
            self._failures.append((now, added))
        while self._failures and now - self._failures[0][0] > BURST_WINDOW:
            self._failures.popleft()
        recent = sum(n for _, n in self._failures)

        for ip, n in per_ip.items():
            log_event(self.hass, "failed_login", f"{n} wrong login{'s' if n > 1 else ''} from {ip} ({_where(ip)})", ip=ip)
        for ip in new_bans:
            log_event(self.hass, "ban", f"{ip} ({_where(ip)}) banned after too many wrong passwords", ip=ip)
        for ip in lifted:
            log_event(self.hass, "unban", f"{ip} ({_where(ip)}) unbanned", ip=ip)
        burst = recent >= BURST_LIMIT and (self._last_burst is None or now - self._last_burst > BURST_QUIET)
        if burst:
            self._last_burst = now
            log_event(self.hass, "burst", f"{recent} wrong logins in 10 minutes")

        if not self._want(CONF_ALERT_BANS):
            return
        for ip in new_bans:
            try:
                where = _describe_ip(ip_address(ip))
            except ValueError:
                where = "unknown"
            await self.async_send(
                "🚫 Address banned",
                f"{ip} ({where}) typed a wrong password too many times and is now blocked. "
                "Unban it on the Security Check page if it was you.",
            )
        if burst:
            await self.async_send(
                "⚠️ Lots of wrong logins",
                f"{recent} wrong logins in the last 10 minutes. If this isn't you, consider starting a lockdown.",
            )
