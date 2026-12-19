"""Look up known vulnerabilities for Home Assistant and custom integrations.

Sources (all public, no account needed):
* Home Assistant security advisories on GitHub (home-assistant/core).
* OSV.dev, the open vulnerability database behind GitHub and PyPI alerts,
  for the Python libraries custom integrations install.
* HACS's list of removed repositories, and GitHub for archived projects.

Results are cached for a day so the 6-hourly checks don't hammer the APIs.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
from importlib import metadata
import logging
import re
from typing import Any

import aiohttp
from homeassistant.const import __version__ as HA_VERSION
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

CACHE_KEY = f"{DOMAIN}.vulns"
CACHE_FOR = timedelta(hours=24)
RETRY_AFTER = timedelta(hours=1)
TIMEOUT = 20
STALE_AFTER = timedelta(days=548)  # about 18 months without a commit

HA_ADVISORIES = "https://api.github.com/repos/home-assistant/core/security-advisories?per_page=100&state=published"
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{}"
HACS_REMOVED = "https://data-v2.hacs.xyz/removed/data.json"
GITHUB_REPO = "https://api.github.com/repos/{}"

_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_GITHUB = re.compile(r"github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", re.I)
_HEADERS = {"Accept": "application/vnd.github+json", "User-Agent": "ha-security-checker"}


# ----------------------------------------------------------------- versions


def _ver(value: str) -> Any:
    from awesomeversion import AwesomeVersion  # noqa: PLC0415

    # "2026.03.1" and "2026.3.1" are the same release.
    value = re.sub(r"(?<![\d])0+(\d)", r"\1", value.strip())
    return AwesomeVersion(value)


def in_range(version: str, spec: str | None) -> bool:
    """True if version matches a GitHub range such as '>= 2023.1.0, < 2023.9.1'."""
    if not spec:
        return False
    current = _ver(version)
    for part in spec.split(","):
        part = part.strip()
        match = re.match(r"(<=|>=|<|>|=|==)?\s*(\S+)", part)
        if not match:
            return False
        op, bound = match.group(1) or "=", _ver(match.group(2))
        ok = {
            "<": current < bound,
            "<=": current <= bound,
            ">": current > bound,
            ">=": current >= bound,
            "=": current == bound,
            "==": current == bound,
        }[op]
        if not ok:
            return False
    return True


def affected(version: str, vuln_range: str | None, patched: str | None) -> bool | None:
    """Is this version affected? None when the advisory can't be read.

    Advisory ranges are typed by hand and are sometimes odd (for example
    '2025.1.4<'), so fall back to 'older than the patched version'.
    """
    try:
        return in_range(version, vuln_range)
    except Exception:  # noqa: BLE001
        pass
    if patched:
        match = re.search(r"\d+(\.\d+)*", patched)
        if match:
            try:
                return _ver(version) < _ver(match.group(0))
            except Exception:  # noqa: BLE001
                return None
    return None


def _product(name: str) -> str | None:
    """Which part of Home Assistant an advisory package names."""
    n = name.lower().replace("-", " ").replace("_", " ")
    if any(word in n for word in ("android", "ios", "companion", "mobile")):
        return None
    if "frontend" in n:
        return "frontend"
    if "operating system" in n or n.endswith(" os") or n == "haos":
        return "os"
    if "supervisor" in n:
        return "supervisor"
    if n in ("homeassistant", "home assistant", "home assistant core", "core"):
        return "core"
    return None


def _versions(hass: HomeAssistant) -> dict[str, str]:
    """Installed versions of Home Assistant's parts."""
    found = {"core": HA_VERSION}
    try:
        found["frontend"] = metadata.version("home-assistant-frontend")
    except Exception:  # noqa: BLE001
        pass
    if "hassio" in hass.config.components:
        try:
            from homeassistant.components.hassio import get_os_info, get_supervisor_info  # noqa: PLC0415

            if (os_info := get_os_info(hass)) and os_info.get("version"):
                found["os"] = str(os_info["version"])
            if (sup := get_supervisor_info(hass)) and sup.get("version"):
                found["supervisor"] = str(sup["version"])
        except Exception:  # noqa: BLE001
            pass
    return found


# ------------------------------------------------------------------ helpers


def requirement_name(req: str) -> str | None:
    """Package name from a requirement string, or None for URLs and paths."""
    if "://" in req or req.startswith((".", "/")):
        return None
    if match := _REQ_NAME.match(req):
        return match.group(1)
    return None


def github_repo(*urls: str | None) -> str | None:
    """owner/repo from the first GitHub URL given."""
    for url in urls:
        if url and (match := _GITHUB.search(url)):
            repo = match.group(2)
            repo = repo[:-4] if repo.lower().endswith(".git") else repo
            return f"{match.group(1)}/{repo}"
    return None


def _installed_versions(names: list[str]) -> dict[str, str]:
    """Installed versions, read from package metadata (runs in the executor)."""
    found: dict[str, str] = {}
    for name in names:
        try:
            found[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            continue
        except Exception:  # noqa: BLE001
            continue
    return found


def _osv_fixed(vuln: dict[str, Any], package: str) -> str | None:
    norm = package.lower().replace("_", "-")
    for affected in vuln.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("name", "").lower().replace("_", "-") != norm:
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if fixed := event.get("fixed"):
                    return fixed
    return None


def _osv_severity(vuln: dict[str, Any]) -> str:
    sev = str((vuln.get("database_specific") or {}).get("severity", "")).lower()
    return {"critical": "critical", "high": "high", "moderate": "medium", "medium": "medium", "low": "low"}.get(sev, "unknown")


# ------------------------------------------------------------------ scanner


class VulnScanner:
    """Fetches and caches vulnerability data."""

    def __init__(self, hass: HomeAssistant) -> None:
        """Initialise."""
        self.hass = hass
        self._store: Store[dict[str, Any]] = Store(hass, 1, CACHE_KEY)
        self._data: dict[str, Any] | None = None
        self._lock = asyncio.Lock()

    async def async_get(self, components: list[Any], force: bool = False) -> dict[str, Any]:
        """Return scan results, refreshing them when the cache is old."""
        async with self._lock:
            if self._data is None:
                self._data = await self._store.async_load() or {}
            fetched = dt_util.parse_datetime(self._data.get("fetched", "")) if self._data.get("fetched") else None
            had_errors = any(
                (self._data.get(part) or {}).get(key)
                for part in ("core", "libraries", "repos")
                for key in ("error", "partial")
            )
            max_age = RETRY_AFTER if had_errors else CACHE_FOR
            signature = sorted(f"{c.domain}@{c.version}" for c in components) + [HA_VERSION]
            if (
                force
                or fetched is None
                or dt_util.utcnow() - fetched > max_age
                or self._data.get("signature") != signature
            ):
                self._data = await self._scan(components)
                self._data["signature"] = signature
                await self._store.async_save(self._data)
            return self._data

    async def _json(self, method: str, url: str, **kwargs: Any) -> Any:
        session = async_get_clientsession(self.hass)
        async with session.request(method, url, timeout=aiohttp.ClientTimeout(total=TIMEOUT), headers=_HEADERS, **kwargs) as resp:
            if resp.status == 404:
                return None
            resp.raise_for_status()
            return await resp.json(content_type=None)

    async def _scan(self, components: list[Any]) -> dict[str, Any]:
        core, libraries, repos = await asyncio.gather(
            self._scan_core(), self._scan_libraries(components), self._scan_repos(components)
        )
        return {"fetched": dt_util.utcnow().isoformat(), "core": core, "libraries": libraries, "repos": repos}

    # -- OSV lookups shared by Home Assistant and library scans

    async def _osv(self, versions: dict[str, str]) -> list[dict[str, Any]]:
        """Known vulnerabilities for PyPI packages at the given versions (raises on network errors)."""
        names = sorted(versions)
        if not names:
            return []
        queries = [{"package": {"name": n, "ecosystem": "PyPI"}, "version": versions[n]} for n in names]
        batch = await self._json("POST", OSV_BATCH, json={"queries": queries}) or {}
        found = []
        for name, result in zip(names, batch.get("results", []), strict=False):
            ids = sorted(v["id"] for v in (result or {}).get("vulns", []) if "id" in v)
            seen: set[str] = set()  # the same hole is often listed as GHSA-, PYSEC- and CVE-
            for vuln_id in ids[:25]:
                if vuln_id in seen:
                    continue
                try:
                    vuln = await self._json("GET", OSV_VULN.format(vuln_id)) or {}
                except Exception:  # noqa: BLE001
                    vuln = {}
                if vuln.get("withdrawn"):
                    continue
                seen.add(vuln_id)
                seen.update(vuln.get("aliases") or [])
                found.append(
                    {
                        "package": name,
                        "version": versions[name],
                        "id": vuln_id,
                        "summary": vuln.get("summary") or (vuln.get("details") or "")[:160],
                        "severity": _osv_severity(vuln),
                        "fixed": _osv_fixed(vuln, name),
                    }
                )
        return found

    # -- Home Assistant itself

    async def _scan_core(self) -> dict[str, Any]:
        versions = await self.hass.async_add_executor_job(_versions, self.hass)
        errors: list[str] = []
        found: list[dict[str, Any]] = []
        # Core and frontend: OSV has the GitHub advisories with clean version ranges.
        pypi = {"homeassistant": versions["core"]}
        if "frontend" in versions:
            pypi["home-assistant-frontend"] = versions["frontend"]
        try:
            for v in await self._osv(pypi):
                found.append(
                    {
                        "id": v["id"],
                        "summary": v["summary"],
                        "severity": v["severity"],
                        "product": "core" if v["package"] == "homeassistant" else "frontend",
                        "fixed": v["fixed"] or "",
                    }
                )
        except Exception as err:  # noqa: BLE001
            _LOGGER.debug("OSV lookup for Home Assistant failed", exc_info=True)
            errors.append(f"OSV.dev: {err}")
        checked = 0
        # OS and Supervisor: only in Home Assistant's own GitHub advisories.
        if "os" in versions or "supervisor" in versions:
            try:
                advisories = await self._json("GET", HA_ADVISORIES) or []
                checked = len(advisories)
                seen = {f["id"] for f in found}
                for adv in advisories:
                    if adv.get("ghsa_id") in seen:
                        continue
                    for vul in adv.get("vulnerabilities") or []:
                        product = _product((vul.get("package") or {}).get("name", ""))
                        if product not in ("os", "supervisor") or product not in versions:
                            continue
                        if affected(versions[product], vul.get("vulnerable_version_range"), vul.get("patched_versions")):
                            found.append(
                                {
                                    "id": adv.get("ghsa_id") or adv.get("cve_id"),
                                    "summary": adv.get("summary", ""),
                                    "severity": adv.get("severity", "unknown"),
                                    "product": product,
                                    "fixed": vul.get("patched_versions") or "",
                                }
                            )
                            break
            except Exception as err:  # noqa: BLE001
                _LOGGER.debug("GitHub advisory lookup failed", exc_info=True)
                errors.append(f"GitHub: {err}")
        complete_failure = len(errors) == (2 if ("os" in versions or "supervisor" in versions) else 1)
        return {
            "version": versions["core"],
            "versions": versions,
            "advisories": found,
            "checked": checked,
            "error": "; ".join(errors) if complete_failure else None,
            "partial": "; ".join(errors) if errors and not complete_failure else None,
        }

    # -- Python libraries that custom integrations install

    async def _scan_libraries(self, components: list[Any]) -> dict[str, Any]:
        wanted: dict[str, set[str]] = {}
        for comp in components:
            for req in comp.requirements or []:
                if name := requirement_name(req):
                    wanted.setdefault(name, set()).add(comp.name)
        versions = await self.hass.async_add_executor_job(_installed_versions, sorted(wanted))
        try:
            found = await self._osv(versions)
        except Exception as err:  # noqa: BLE001
            _LOGGER.debug("OSV lookup failed", exc_info=True)
            return {"checked": len(versions), "vulns": [], "error": f"OSV.dev: {err}"}
        for v in found:
            v["used_by"] = sorted(wanted[v["package"]])
        return {"checked": len(versions), "vulns": found, "error": None}

    # -- Is each custom integration still maintained?

    async def _scan_repos(self, components: list[Any]) -> dict[str, Any]:
        repos: dict[str, list[str]] = {}
        unknown: list[str] = []
        for comp in components:
            manifest = getattr(comp, "manifest", {}) or {}
            repo = github_repo(
                manifest.get("issue_tracker"), manifest.get("documentation"), getattr(comp, "documentation", None)
            )
            if repo:
                repos.setdefault(repo.lower(), []).append(comp.name)
            else:
                unknown.append(comp.name)
        errors: list[str] = []
        removed: list[dict[str, Any]] = []
        hacs_ok = False
        try:
            data = await self._json("GET", HACS_REMOVED) or []
            entries = list(data.values()) if isinstance(data, dict) else list(data)
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                repo = str(entry.get("repository", "")).lower()
                if repo in repos:
                    removed.append(
                        {
                            "repo": repo,
                            "used_by": repos[repo],
                            "reason": entry.get("reason") or "No reason given",
                            "type": entry.get("removal_type") or "removal",
                            "link": entry.get("link"),
                        }
                    )
            hacs_ok = True
        except Exception as err:  # noqa: BLE001
            _LOGGER.debug("HACS removed list failed", exc_info=True)
            errors.append(f"HACS: {err}")
        archived: list[dict[str, Any]] = []
        stale: list[dict[str, Any]] = []
        gone: list[dict[str, Any]] = []
        for repo, used_by in repos.items():
            try:
                info = await self._json("GET", GITHUB_REPO.format(repo))
            except Exception as err:  # noqa: BLE001 - usually the 60/hour rate limit
                errors.append(f"GitHub: {err}")
                break
            if info is None:
                gone.append({"repo": repo, "used_by": used_by})
                continue
            if info.get("archived"):
                archived.append({"repo": repo, "used_by": used_by})
                continue
            pushed = dt_util.parse_datetime(info.get("pushed_at") or "")
            if pushed and dt_util.utcnow() - pushed > STALE_AFTER:
                stale.append({"repo": repo, "used_by": used_by, "pushed": pushed.date().isoformat()})
        return {
            "checked": len(repos),
            "hacs_ok": hacs_ok,
            "removed": removed,
            "archived": archived,
            "stale": stale,
            "gone": gone,
            "no_repo": unknown,
            "error": "; ".join(errors) or None,
        }
