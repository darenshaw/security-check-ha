"""Backups, repeat alerts, password scan and add-on ports."""

from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from homeassistant.util import dt as dt_util

from custom_components.security_checker.alerts import Alerts
from custom_components.security_checker.checks import (
    CheckResult, _accept, _scan_for_secrets, check_addon_ports, check_backups_automatic,
)
from custom_components.security_checker.manager import SecurityManager


@pytest.mark.parametrize(
    ("schedule", "days", "age", "status"),
    [
        ("daily", [], 2, "pass"), ("daily", [], 4, "fail"),
        ("custom_days", ["mon"], 8, "pass"), ("custom_days", ["mon"], 10, "fail"),
        ("custom_days", ["mon", "thu"], 5, "pass"), ("custom_days", ["mon", "thu"], 7, "fail"),
        ("custom_days", [], 1, "fail"), ("never", [], 1, "fail"),
    ],
)
async def test_backup_age_follows_schedule(schedule, days, age, status):
    cfg = {"schedule": schedule, "days": days, "agents": ["cloud.x"], "last_completed": dt_util.utcnow() - timedelta(days=age)}
    assert (await check_backups_automatic(SimpleNamespace(backup_config=lambda: cfg))).status == status


def _res(status, *keys, **kw):
    items = [{"key": k, "text": k, "ignored": False} for k in keys]
    return CheckResult("x", "X", "c", "high", status, "", items=items, **kw)


async def test_offline_does_not_repeat_alerts(hass):
    mgr = SimpleNamespace(results=[])
    alerts = Alerts(hass, mgr)
    with patch.object(alerts, "async_send", AsyncMock()) as send, patch.object(alerts, "_want", return_value=True):
        for res, sent in [
            (_res("fail", "a", "b"), 1),
            (_res("unknown"), 1),
            (_res("fail", "a", "b"), 1),
            (_res("pass", incomplete=True), 1),
            (_res("fail", "a", incomplete=True), 1),
            (_res("fail", "a", "b"), 1),
            (_res("fail", "a", "b", "c"), 2),  # really new
            (_res("pass"), 2),  # really fixed
            (_res("fail", "a"), 3),  # broken again
        ]:
            mgr.results = [res]
            await alerts.async_results_changed()
            assert send.call_count == sent, res


async def test_offline_keeps_repairs_notice(hass):
    mgr = SecurityManager(hass, SimpleNamespace(options={}, data={}), None)
    mod = "custom_components.security_checker.manager.ir.async_delete_issue"
    for res, deleted in [(_res("unknown"), 0), (_res("pass", incomplete=True), 0), (_res("pass"), 1)]:
        mgr.results = [res]
        with patch(mod) as delete:
            mgr._sync_repairs()
        assert delete.call_count == deleted


FOUND = [
    "password: hunter2", "password: 1234", "wifi_password: hunter2", "bot_token: abc", "- api_key: 'abc'", '"client_secret": abc',
    "url: rtsp://admin:hunter2@192.168.1.9/live", 'authorization: "Bearer abc"', 'key: "' + "A" * 43 + '="', "private_key: |",
]
NOT_FOUND = [
    "password: !secret x", "password: ${pw}", 'token: "{{ t }}"', "show_password: true", "password: # todo", 'password: ""',
    "# password: hunter2", "url: rtsp://admin:${pw}@cam/", "url: http://192.168.1.9:8123/a@b", "password:", "max_tokens: 5",
    "key: turn_on", "private_key: nokey", "url: !secret cam", "tokenizer: abc", "entity: sensor.token",
]


@pytest.mark.parametrize(("line", "hit"), [(x, True) for x in FOUND] + [(x, False) for x in NOT_FOUND])
def test_secret_lines(tmp_path, line, hit):
    (tmp_path / "a.yaml").write_text(line + "\n")
    hits = _scan_for_secrets(str(tmp_path))
    assert bool(hits) is hit
    assert "hunter2" not in str(hits)


def test_secret_folders(tmp_path):
    for name in ("esphome/a.yaml", "deep/er/b.yml", "esphome/secrets.yaml", ".storage/c.yaml", "custom_components/x/d.yaml"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("password: hunter2\n")
    assert [t for _, t in _scan_for_secrets(str(tmp_path))] == ["deep/er/b.yml line 1: password", "esphome/a.yaml line 1: password"]


def _addon(slug, network=None, host=False, state="started", options=None):
    return {"slug": slug, "name": slug, "network": network, "host_network": host, "state": state, "options": options or {}}


async def _ports(*addons, ignored=()):
    why = {"reason": "Doesn't affect my setup"}
    mgr = SimpleNamespace(
        addons=AsyncMock(return_value=list(addons)), is_ignored=lambda k: k in ignored, ignore_info=lambda k: why if k in ignored else None
    )
    return _accept(await check_addon_ports(mgr))


async def test_addon_ports():
    assert (await _ports()).status == "pass"
    assert (await _ports(_addon("a", {"80/tcp": None}), _addon("b", host=True, state="stopped"))).status == "pass"
    res = await _ports(_addon("a", {"80/tcp": 80}), _addon("b", host=True))
    assert res.status == "warn" and len(res.items) == 2
    keys = [i["key"] for i in res.items]
    assert (await _ports(_addon("a", {"80/tcp": 80}), _addon("b", host=True), ignored=keys)).accepted
    assert not (await _ports(_addon("a", {"80/tcp": 81}), _addon("b", host=True), ignored=keys)).accepted
    ssh = _addon("core_ssh", {"22/tcp": 22}, options={"password": "x"})
    res = await _ports(ssh, ignored=["addon_ports|core_ssh|22/tcp->22"])
    assert res.status == "fail" and not res.accepted
