"""Constants for Security Check for HA."""

from __future__ import annotations

from datetime import timedelta
from typing import Final

DOMAIN: Final = "security_checker"
VERSION: Final = "1.2.1"

CONF_REMOTE_ACCESS: Final = "remote_access"
CONF_RECOVERY_REMOTE: Final = "recovery_allow_remote"
CONF_NOTIFY: Final = "notify_service"
CONF_ALERT_CHECKS: Final = "alert_checks"
CONF_ALERT_BANS: Final = "alert_bans"

# How the user reaches Home Assistant from outside the home.
REMOTE_NONE: Final = "none"
REMOTE_NABU_CASA: Final = "nabu_casa"
REMOTE_HOMEWAY: Final = "homeway"
REMOTE_VPN: Final = "vpn"
REMOTE_ROUTER: Final = "router_port_forward"
REMOTE_PROXY: Final = "reverse_proxy"
REMOTE_OPTIONS: Final = [
    REMOTE_NONE,
    REMOTE_NABU_CASA,
    REMOTE_HOMEWAY,
    REMOTE_VPN,
    REMOTE_ROUTER,
    REMOTE_PROXY,
]

SCAN_INTERVAL: Final = timedelta(hours=6)
UPDATE_RECHECK_DELAY: Final = 60  # seconds after an update appears, is installed or is skipped
STALE_TOKEN_DAYS: Final = 90
MANUAL_CONFIRM_VALID_DAYS: Final = 180

PANEL_URL: Final = "security-checker"
STATIC_URL: Final = "/security_checker_static"
RECOVERY_URL: Final = "/api/security_checker/recover"

SIGNAL_UPDATED: Final = f"{DOMAIN}_updated"

STORAGE_KEY: Final = f"{DOMAIN}.state"
STORAGE_VERSION: Final = 1

# Result statuses
PASS: Final = "pass"
FAIL: Final = "fail"
WARN: Final = "warn"
MANUAL: Final = "manual"  # needs the user to look and confirm
UNKNOWN: Final = "unknown"  # could not be checked on this install

# Fix types
FIX_AUTO: Final = "auto"  # the integration can fix it with one press
FIX_GUIDE: Final = "guide"  # step-by-step walkthrough
FIX_CONFIRM: Final = "confirm"  # user checks something outside HA and confirms
