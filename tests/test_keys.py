"""Keys found by how they look, and long-lived tokens."""

from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from homeassistant.util import dt as dt_util

from custom_components.security_checker.checks import NOT_AFFECTED, _accept, _key_shape, _scan_for_secrets, check_plaintext_secrets, check_tokens
from custom_components.security_checker.fixes import fix_tokens
from custom_components.security_checker.manager import SecurityManager

# Built from pieces, so no scanner mistakes these made-up keys for real ones.
A = "aB3dE6gH9k"
KEYS = {
    "GitHub key": "gh" + "p_" + A * 4,
    "GitLab key": "glpat" + "-" + A * 2,
    "Amazon key": "AK" + "IA" + "ABCDEFGH23456789",
    "Google key": "AI" + "za" + A * 3 + "abcde",
    "Anthropic key": "sk-" + "ant-api03-" + A * 4,
    "OpenAI key": "sk-" + "proj-" + A * 4,
    "Slack key": "xo" + "xb-" + A * 3,
    "Stripe key": "sk_" + "live_" + A * 3,
    "Telegram bot key": "123456789" + ":AA" + A * 3 + "abc",
    "Discord webhook": "https://discord" + ".com/api/webhooks/" + "1" * 18 + "/" + A * 6 + "abcdefgh",
    "Slack webhook": "https://hooks" + ".slack.com/services/T" + "A" * 9 + "/B" + "A" * 9 + "/" + A * 3,
    "Home Assistant token": "ey" + "J" + A * 3 + ".ey" + "J" + A * 5 + "." + A * 4,
    "private key": "-----BEGIN RSA " + "PRIVATE KEY-----",
}
HARMLESS = [
    "sk-learn is a library", "entity_id: sensor.sk_live_status", "eyJ", "unique_id: 0123456789abcdef0123456789abcdef", "mac: AA:BB:CC:DD:EE:FF",
    "url: https://discord.com/api/webhooks/", "-----BEGIN CERTIFICATE-----", "https://github.com/a/b/commit/" + "a1" * 20, "class: ask-for-permission-before-doing-anything-at-all",
    "id: 1700000000:ABCDEF",
]


@pytest.mark.parametrize("name", KEYS)
def test_shapes(name):
    assert _key_shape(f"my_weather: {KEYS[name]}") == name
    assert _key_shape(f'x = "{KEYS[name]}"') == name


@pytest.mark.parametrize("line", HARMLESS)
def test_harmless(line):
    assert _key_shape(line) is None


def test_files(tmp_path):
    key = KEYS["GitHub key"]
    for name, text in {
        "scripts.yaml": f"x:\n  my_weather: {key}\n# {key}\n", "shell/run.sh": f"curl -H {key}\n", "sa.json": '{"private_key": "' + KEYS["private key"] + '"}',
        "old.yaml.bak-20261226": "password: hunter2\n", "note.json": '"password": "Your password"\n', "secrets.yaml": key, "clean.yaml": "key: !secret a\n",
        "www/community/card.js": key, "custom_components/a/b.py": key, ".storage/core": key, "photo.jpg": key,
    }.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    hits = _scan_for_secrets(str(tmp_path))
    assert sorted(t for _, t in hits) == [
        "old.yaml.bak-20261226 line 1: password", "sa.json line 1: private key", "scripts.yaml line 2: GitHub key", "scripts.yaml line 3: GitHub key",
        "shell/run.sh line 1: GitHub key",
    ]
    assert key not in str(hits) and "hunter2" not in str(hits) and len({k for k, _ in hits}) == len(hits)


async def test_ignore_survives_edits_above(hass, tmp_path):
    ignored = {}
    mgr = SimpleNamespace(hass=hass, is_ignored=lambda k: k in ignored, ignore_info=ignored.get)
    (tmp_path / "a.yaml").write_text("password: hunter2\n")
    res = await check_plaintext_secrets(mgr)
    assert res.status == "warn"
    ignored[res.items[0]["key"]] = {"reason": NOT_AFFECTED}
    (tmp_path / "a.yaml").write_text("a: b\n\npassword: hunter2\n")
    assert _accept(await check_plaintext_secrets(mgr)).accepted
    (tmp_path / "a.yaml").write_text("password: hunter2\npassword: other\n")
    assert _accept(await check_plaintext_secrets(mgr)).status == "warn"


def _tok(tid, *, admin=True, ip="192.168.1.5", days=1, kind="long_lived_access_token"):
    now = dt_util.utcnow()
    user = SimpleNamespace(id="u", name="u", is_admin=admin, local_only=False, credentials=[], refresh_tokens={})
    return SimpleNamespace(
        id=tid, user=user, client_name=tid, token_type=kind, created_at=now - timedelta(days=400),
        last_used_at=None if days is None else now - timedelta(days=days), last_used_ip=None if days is None else ip,
    )


@pytest_asyncio.fixture
async def run(hass):
    mgr = SecurityManager(hass, SimpleNamespace(options={}, data={}), None)
    await mgr.async_load()
    toks = []
    hass.auth = SimpleNamespace(
        async_get_users=AsyncMock(side_effect=lambda: [SimpleNamespace(refresh_tokens={t.id: t for t in toks})]), async_remove_refresh_token=lambda t: toks.remove(t), async_log_access_token_usage=None
    )

    async def _run(*new):
        if new:
            toks[:] = new
        await mgr.async_prime()
        mgr.results = [_accept(await check_tokens(mgr))]
        return mgr.results[0]

    mgr.async_run = AsyncMock(side_effect=_run)
    _run.mgr, _run.toks = mgr, toks
    return _run


async def test_token_risks(run):
    res = await run(
        _tok("out", ip="8.8.8.8"), _tok("home"), _tok("user-out", admin=False, ip="8.8.8.8"), _tok("user", admin=False), _tok("login", kind="normal")
    )
    assert res.status == "warn" and res.fix == "guide"
    assert [(i["text"].split(" ")[0], i["risk"]) for i in res.items] == [("out", "high"), ("home", "medium"), ("user-out", "medium")]
    assert len(res.details) == 1 and "user (u)" in res.details[0]
    assert (await run(_tok("user", admin=False))).status == "pass"


async def test_no_recorded_use_is_not_abandoned_until_watched_long_enough(run):
    """Home Assistant only records use from 2026.12, so an old token may still be in use."""
    old = _tok("old", ip=None, days=400)  # "last used" is just the day it was made
    res = await run(old)
    assert res.status == "warn" and res.fix == "guide" and "no use recorded" in res.items[0]["text"]
    assert await fix_tokens(run.mgr) == "Nothing to revoke." and run.toks == [old]
    run.mgr._data["token_watch_since"] = (dt_util.utcnow() - timedelta(days=91)).isoformat()
    assert (await run(old)).status == "fail"
    assert (await run(_tok("new", ip="192.168.1.5", days=1))).status == "warn"


async def test_revoke_keeps_ignored_and_used(run):
    run.mgr._data["token_watch_since"] = (dt_util.utcnow() - timedelta(days=200)).isoformat()
    res = await run(_tok("keep", days=200), _tok("drop", days=None), _tok("used"))
    assert res.status == "fail" and res.fix == "auto"
    await run.mgr.async_ignore(next(i["key"] for i in res.items if i["text"].startswith("keep")), True, "Other", "winter only")
    assert "drop" in await fix_tokens(run.mgr)
    assert [t.id for t in run.toks] == ["keep", "used"]
    assert (await run()).fix == "guide"  # nothing left to revoke
    assert await fix_tokens(run.mgr) == "Nothing to revoke."


async def test_accepted_token_comes_back_if_used_outside(run):
    res = await run(_tok("t"))
    await run.mgr.async_ignore(res.items[0]["key"], True, NOT_AFFECTED)
    assert run.mgr.results[0].accepted
    assert (await run(_tok("t", ip="8.8.8.8"))).status == "warn"
