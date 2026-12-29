"""Find private files that Home Assistant hands out without a login.

Home Assistant serves some folders with no login, such as www (as /local).
Integrations can add more. This reads the running web server's own list, so it
also notices if the whole config folder has been opened up. Files are only
looked at on this machine; nothing is sent anywhere.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
import os
from pathlib import Path
import re
from typing import Any

MAX_FILES = 20_000
MAX_TEXT = 1_000_000

_PRIVATE_DIRS = {".git": "Git history", ".storage": "Home Assistant's private storage", ".ssh": "SSH keys", ".cloud": "cloud login files"}
_PRIVATE_NAMES = {
    "secrets.yaml": "your passwords file", "secrets.yml": "your passwords file", ".env": "a settings file that often holds passwords",
    "id_rsa": "a private SSH key", "id_ed25519": "a private SSH key", "id_ecdsa": "a private SSH key", ".htpasswd": "a password file",
}
# Endings that nearly always mean private data.
_PRIVATE_ENDS = {
    (".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite3", ".sql"): "a database",
    (".tar", ".tar.gz", ".tgz", ".bak", ".backup"): "a backup",
    (".pem", ".key", ".p12", ".pfx"): "a certificate or key file",
    (".ovpn", ".kdbx"): "a VPN or password manager file",
    (".log", ".log.1", ".log.old"): "a log file",
}
# Endings worth a look.
_CHECK_ENDS = {
    (".yaml", ".yml", ".conf", ".ini"): "a config file",
    (".bin", ".uf2"): "a device firmware file, which can hold your Wi-Fi password",
    (".zip", ".7z", ".rar"): "an archive",
    (".csv", ".xlsx", ".xls", ".docx", ".doc", ".pdf", ".gpx", ".eml"): "a document",
}
_TEXT_ENDS = (".yaml", ".yml", ".json", ".txt", ".conf", ".ini")
_MEDIA_ENDS = (".jpg", ".jpeg", ".png", ".webp", ".gif", ".mp4", ".mkv", ".avi", ".mov")
_CAMERA_RE = re.compile(r"snapshot|camera|cctv|doorbell|frigate|recording|intruder|motion", re.IGNORECASE)


@dataclass
class Exposed:
    """What was found: (key, text, serious)."""

    found: list[tuple[str, str, bool]] = field(default_factory=list)
    checked: int = 0
    cut_short: bool = False


def served_paths(app: Any) -> list[tuple[str, str]]:
    """(web address, folder or file) for everything the web server hands out without a login."""
    out: set[tuple[str, str]] = set()
    for resource in app.router.resources():
        info = resource.get_info()
        if "directory" in info:
            out.add((info.get("prefix", "").rstrip("/"), str(info["directory"])))
        for route in resource:
            handler = getattr(route, "handler", None)
            # Single files: Home Assistant registers partial(serve_file, path).
            if isinstance(handler, partial) and handler.args and isinstance(handler.args[0], (str, Path)):
                out.add((info.get("path", ""), str(handler.args[0])))
    return sorted(out)


def _is_code(path: Path, config: Path) -> bool:
    """Web pages that belong to Home Assistant or an integration, not the user's files."""
    return "site-packages" in path.parts or "dist-packages" in path.parts or path.is_relative_to(config / "custom_components")


def _ending(name: str, table: dict[tuple[str, ...], str]) -> str | None:
    return next((what for ends, what in table.items() if name.endswith(ends)), None)


def _classify(path: Path, rel: Path, secret_in: Callable[[str], str | None]) -> tuple[str, bool] | None:
    """(what it is, serious), or None when it looks harmless."""
    name = path.name.lower()
    for part in rel.parts[:-1]:
        if part in _PRIVATE_DIRS:
            return _PRIVATE_DIRS[part], True
    if what := _PRIVATE_NAMES.get(name) or _ending(name, _PRIVATE_ENDS):
        return what, True
    if name.endswith(_TEXT_ENDS) and path.stat().st_size <= MAX_TEXT:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            kind = secret_in(line)
            # "password": "Enter your password" in a translation file isn't a secret.
            if kind and not (name.endswith(".json") and re.search(r':\s*"[^"]*\s[^"]*"', line)):
                return f"contains a password or key ({kind})", True
    if what := _ending(name, _CHECK_ENDS):
        return what, False
    return None


def scan(served: list[tuple[str, str]], config_dir: str, secret_in: Callable[[str], str | None]) -> Exposed:
    """Look through the open folders (runs in the executor)."""
    res = Exposed()
    config = Path(config_dir).resolve()
    seen: set[Path] = set()
    # www is only opened at start-up, so include it even if it was made since.
    for url, raw in [*served, ("/local", str(config / "www"))]:
        base = Path(raw).resolve()
        if config.is_relative_to(base):
            key = f"exposed_files|root|{url}"
            if all(key != k for k, _, _ in res.found):
                res.found.append((key, f"Your whole config folder is open at {url or '/'}, including secrets.yaml and logins", True))
            continue
        if _is_code(base, config) or not base.exists():
            continue
        if base.is_file():
            _look(res, base, Path(base.name), url, config, secret_in, seen, {})
            continue
        cameras: dict[Path, int] = {}
        for folder, dirs, files in os.walk(base):  # links aren't followed, and aren't served either
            here = Path(folder)
            if here == config / "www":
                dirs[:] = [d for d in dirs if d != "community"]  # Marketplace downloads
            dirs.sort()
            for name in sorted(files):
                path = here / name
                if path.is_symlink() and not path.resolve().is_relative_to(base):
                    continue
                if res.checked >= MAX_FILES:
                    res.cut_short = True
                    break
                rel = path.relative_to(base)
                _look(res, path, rel, f"{url}/{rel.as_posix()}", config, secret_in, seen, cameras)
            if res.cut_short:
                break
        for folder, count in cameras.items():
            shown = folder.relative_to(config) if folder.is_relative_to(config) else folder
            res.found.append((f"exposed_files|cameras|{shown}", f"{shown}: {count} camera picture(s) or video(s)", False))
    res.found.sort(key=lambda f: (not f[2], f[1]))
    return res


def _look(
    res: Exposed, path: Path, rel: Path, url: str, config: Path,
    secret_in: Callable[[str], str | None], seen: set[Path], cameras: dict[Path, int],
) -> None:
    if path in seen:
        return
    seen.add(path)
    res.checked += 1
    try:
        hit = _classify(path, rel, secret_in)
    except OSError:
        return
    if hit:
        shown = path.relative_to(config) if path.is_relative_to(config) else path
        res.found.append((f"exposed_files|{shown}", f"{shown}: {hit[0]} (opens at {url})", hit[1]))
    elif path.name.lower().endswith(_MEDIA_ENDS) and _CAMERA_RE.search(rel.as_posix()):
        cameras[path.parent] = cameras.get(path.parent, 0) + 1
