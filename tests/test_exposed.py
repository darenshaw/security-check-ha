"""Files that Home Assistant hands out without a login."""

import os
from functools import partial
from types import SimpleNamespace

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from homeassistant.components.http.server import _serve_file
from homeassistant.components.http.static import CachingStaticResource

from custom_components.security_checker.checks import _secret_in, check_exposed_files
from custom_components.security_checker.exposed import scan, served_paths


def _files(root, **files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def _app(*folders):
    """Register folders the same way Home Assistant does."""
    app = web.Application()
    for url, path in folders:
        if os.path.isdir(path):
            app.router.register_resource(CachingStaticResource(url, path))
        app.router.add_route("GET", url, partial(_serve_file, str(path)))
    return app


SERIOUS = ["b.tar.gz", "home-assistant_v2.db", "x/.storage/auth", "secrets.yaml", "ha.log", "k.pem", ".git/config"]
LOOK = ["a.yaml", "proxy.bin", "bills.pdf"]
FINE = ["card.js", "logo.png", "floorplan.svg", "lang.json", "community/x/demo.yaml"]


async def test_finds_private_files(tmp_path):
    _files(tmp_path / "www", **dict.fromkeys([*SERIOUS, *LOOK, *FINE], "name: x\n"))
    _files(tmp_path / "www", **{"lang.json": '"password": "Enter your password"\n', "c.json": '{\n"password": "hunter2"\n}', "cameras/1.jpg": "", "cameras/2.jpg": ""})
    _files(tmp_path, **{"secrets.yaml": "a: b", "configuration.yaml": "a: b"})
    res = scan(served_paths(_app(("/local", tmp_path / "www"))), str(tmp_path), _secret_in)
    got = {k.split("|", 1)[1]: bad for k, _, bad in res.found}
    assert got == {**{f"www/{n}": True for n in [*SERIOUS, "c.json"]}, **{f"www/{n}": False for n in LOOK}, "cameras|www/cameras": False}
    assert "hunter2" not in str(res.found)
    assert any("2 camera" in t for _, t, _ in res.found)


async def test_whole_config_open(tmp_path):
    _files(tmp_path, **{"secrets.yaml": "a: b"})
    for folder in (tmp_path, tmp_path.parent):
        res = scan(served_paths(_app(("/oops", folder))), str(tmp_path), _secret_in)
        assert len(res.found) == 1 and res.found[0][2] and "whole config folder" in res.found[0][1]


async def test_other_open_folder_and_single_file(tmp_path):
    _files(tmp_path, **{"pub/x.db": "", "one.log": "", "custom_components/a/fe/x.yaml": "", "home-assistant.log": ""})
    app = _app(("/pub", tmp_path / "pub"), ("/one", tmp_path / "one.log"), ("/fe", tmp_path / "custom_components/a/fe"))
    res = scan(served_paths(app), str(tmp_path), _secret_in)
    assert {k for k, _, _ in res.found} == {"exposed_files|pub/x.db", "exposed_files|one.log"}


async def test_matches_what_the_server_really_serves(tmp_path):
    """Every reported address opens; a link out of www does not, and isn't reported."""
    _files(tmp_path, **{"private.db": "x", "www/b.tar": "x", "www/.git/config": "x"})
    os.symlink(tmp_path / "private.db", tmp_path / "www/link.db")
    app = _app(("/local", tmp_path / "www"))
    res = scan(served_paths(app), str(tmp_path), _secret_in)
    assert len(res.found) == 2
    async with TestClient(TestServer(app)) as client:
        for _, text, _ in res.found:
            assert (await client.get(text.split("opens at ")[1].rstrip(")"))).status == 200
        assert (await client.get("/local/link.db")).status in (403, 404)


async def test_check(hass, tmp_path):
    ignored = {}
    hass.http = SimpleNamespace(app=_app())
    mgr = SimpleNamespace(hass=hass, remote_access="homeway", is_ignored=lambda k: k in ignored, ignore_info=ignored.get)
    res = await check_exposed_files(mgr)
    assert res.status == "pass"
    _files(tmp_path / "www", **{"b.tar": "", "a.pdf": ""})
    res = await check_exposed_files(mgr)
    assert res.status == "fail" and "from outside" in res.summary
    ignored["exposed_files|www/b.tar"] = {"reason": "Doesn't affect my setup"}
    assert (await check_exposed_files(mgr)).status == "warn"
