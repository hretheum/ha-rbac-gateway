"""End-to-end: real gateway in front of the fake HA. The fake filters nothing,
so anything scoped here was scoped by the gateway."""

import asyncio
import json
import logging
import time

import aiohttp
import pytest
from conftest import COMPOSITE_SPLITS, FAKE_MINTED_TOKEN

pytestmark = pytest.mark.asyncio

RESTRICTED = {"Authorization": "Bearer restricted"}
ADMIN = {"Authorization": "Bearer admin"}


def base(server):
    return f"http://{server.host}:{server.port}"


async def test_rest_states_filtered(gateway):
    async with aiohttp.ClientSession() as s:
        async with s.get(base(gateway) + "/api/states", headers=RESTRICTED) as r:
            assert r.status == 200
            ids = {e["entity_id"] for e in await r.json()}
    assert ids == {"light.kitchen", "sensor.temp"}
    assert "sensor.secret" not in ids


async def test_rest_single_state_allowed_and_denied(gateway):
    async with aiohttp.ClientSession() as s:
        async with s.get(base(gateway) + "/api/states/sensor.temp", headers=RESTRICTED) as r:
            assert r.status == 200
        async with s.get(base(gateway) + "/api/states/sensor.secret", headers=RESTRICTED) as r:
            assert r.status == 403


async def test_rest_template_endpoint_denied(gateway):
    async with aiohttp.ClientSession() as s:
        async with s.post(
            base(gateway) + "/api/template",
            headers=RESTRICTED,
            json={"template": "{{ states('sensor.secret') }}"},
        ) as r:
            assert r.status == 403
            assert (await r.json())["error"] == "forbidden_by_gateway"


async def test_rest_error_log_denied(gateway):
    async with aiohttp.ClientSession() as s:
        async with s.get(base(gateway) + "/api/error_log", headers=RESTRICTED) as r:
            assert r.status == 403


async def test_rest_service_call_allowed_target(gateway):
    async with aiohttp.ClientSession() as s:
        async with s.post(
            base(gateway) + "/api/services/light/turn_on",
            headers=RESTRICTED,
            json={"entity_id": "light.kitchen"},
        ) as r:
            assert r.status == 200
            # response (changed states) is itself filtered: secret must be gone
            ids = {e["entity_id"] for e in await r.json()}
    assert ids == {"light.kitchen"}


async def test_rest_service_call_forbidden_target(gateway):
    async with aiohttp.ClientSession() as s:
        async with s.post(
            base(gateway) + "/api/services/light/turn_on",
            headers=RESTRICTED,
            json={"entity_id": "light.hidden"},
        ) as r:
            assert r.status == 403


async def test_rest_service_call_return_response_denied(gateway):
    async with aiohttp.ClientSession() as s:
        async with s.post(
            base(gateway) + "/api/services/light/turn_on?return_response",
            headers=RESTRICTED,
            json={"entity_id": "light.kitchen"},
        ) as r:
            assert r.status == 403  # even an allowed target: response shape not filterable


async def test_rest_config_redacts_home_location(gateway):
    async with aiohttp.ClientSession() as s:
        async with s.get(base(gateway) + "/api/config", headers=RESTRICTED) as r:
            assert r.status == 200
            cfg = await r.json()
    assert cfg["latitude"] == 0 and cfg["longitude"] == 0 and cfg["elevation"] == 0
    assert cfg["version"] == "2026.7.1"  # non-sensitive fields survive


async def test_admin_config_not_redacted(gateway):
    async with aiohttp.ClientSession() as s:
        async with s.get(base(gateway) + "/api/config", headers=ADMIN) as r:
            cfg = await r.json()
    assert cfg["latitude"] != 0  # admin passthrough keeps real coordinates


async def test_rest_states_malformed_upstream_fails_closed(gateway):
    # If HA answers with an unexpected shape, the gateway must NOT forward it raw.
    async with aiohttp.ClientSession() as s:
        async with s.get(base(gateway) + "/api/states?_malform=1", headers=RESTRICTED) as r:
            assert r.status == 200
            body = await r.json()
    assert body == []  # fail closed, not the upstream dict


async def test_rest_config_malformed_upstream_fails_closed(gateway):
    async with aiohttp.ClientSession() as s:
        async with s.get(base(gateway) + "/api/config?_malform=1", headers=RESTRICTED) as r:
            body = await r.json()
    assert body == {}  # fail closed, not the upstream list


async def test_rest_missing_token_401(gateway):
    async with aiohttp.ClientSession() as s:
        async with s.get(base(gateway) + "/api/states") as r:
            assert r.status == 401


async def test_admin_passthrough_sees_everything(gateway):
    async with aiohttp.ClientSession() as s:
        async with s.get(base(gateway) + "/api/states", headers=ADMIN) as r:
            assert r.status == 200
            ids = {e["entity_id"] for e in await r.json()}
    assert "sensor.secret" in ids  # admin is not restricted by the gateway


async def test_healthz(gateway):
    async with aiohttp.ClientSession() as s:
        async with s.get(base(gateway) + "/healthz") as r:
            assert r.status == 200
            body = await r.json()
    assert body["status"] == "ok"


# --- unauthenticated public prefixes + query-string token --------------------


async def test_public_prefix_tts_proxy_passes_without_token(gateway):
    # HA serves this view with requires_auth = False; a speaker fetching the
    # audio cannot carry our auth. The bytes must arrive unchanged.
    async with aiohttp.ClientSession() as s:
        async with s.get(base(gateway) + "/api/tts_proxy/abcdef123.mp3") as r:
            assert r.status == 200
            assert await r.read() == b"ID3fake-tts-audio"


@pytest.mark.parametrize(
    "path",
    ["/api/assist_satellite/connection_test/abc123", "/api/esphome/ffmpeg_proxy/dev/abc.flac"],
)
async def test_public_prefixes_reach_upstream_without_token(gateway, path):
    # The fake HA has no route for these, so a 404 *from upstream* is the proof
    # they were forwarded; a gateway rejection would be 401/403 instead.
    async with aiohttp.ClientSession() as s:
        async with s.get(base(gateway) + path) as r:
            assert r.status == 404


async def test_public_prefix_post_still_denied(gateway):
    # The unauthenticated exception is GET-only: no writes without a token.
    async with aiohttp.ClientSession() as s:
        async with s.post(base(gateway) + "/api/tts_proxy/abcdef123.mp3", data=b"x") as r:
            assert r.status == 401


@pytest.mark.parametrize(
    "path",
    ["/api/tts_proxyEVIL/x", "/api/tts_proxy_evil/x", "/api/esphome/ffmpeg_proxyX/y"],
)
async def test_public_prefix_lookalikes_denied(gateway, path):
    # The allowlist matches whole path segments (each entry ends in "/"), so a
    # neighbouring path that merely starts with the same letters stays closed.
    async with aiohttp.ClientSession() as s:
        async with s.get(base(gateway) + path) as r:
            assert r.status == 401


@pytest.mark.parametrize("param", ["token", "access_token"])
async def test_query_token_garbage_denied(gateway, param):
    async with aiohttp.ClientSession() as s:
        async with s.get(base(gateway) + f"/api/states?{param}=not-a-real-token") as r:
            assert r.status == 401


@pytest.mark.parametrize("param", ["token", "access_token"])
async def test_query_token_resolves_same_identity_as_header(gateway, param):
    # 403 (not 401) proves the query-string token authenticated and the policy
    # was applied to it — the same verdict the Authorization header gets for
    # this entity (see test_rest_single_state_allowed_and_denied).
    url = base(gateway) + f"/api/states/sensor.secret?{param}=restricted"
    async with aiohttp.ClientSession() as s:
        async with s.get(url) as r:
            assert r.status == 403
            assert (await r.json())["error"] == "forbidden_by_gateway"


async def test_access_log_never_records_the_query_token(gateway, caplog):
    # aiohttp's default access log formats %r (the request line, query string
    # included) — with tokens travelling in the query string that would write
    # live credentials to the container log.
    url = base(gateway) + "/api/tts_proxy/abcdef123.mp3?token=SUPERSECRETCANARY"
    with caplog.at_level(logging.INFO, logger="aiohttp.access"):
        async with aiohttp.ClientSession() as s:
            async with s.get(url) as r:
                assert r.status == 200
        text = await _wait_for_access_log(caplog, "/api/tts_proxy/abcdef123.mp3")
    assert "SUPERSECRETCANARY" not in text
    assert "SUPERSECRETCANARY" not in caplog.text  # nor in any other logger


async def _wait_for_access_log(caplog, needle: str, timeout: float = 2.0) -> str:
    # The server logs the request after the client already has the response.
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        records = [r.getMessage() for r in caplog.records if r.name == "aiohttp.access"]
        text = "\n".join(records)
        if needle in text:
            return text
        await asyncio.sleep(0.01)
    raise AssertionError(f"no access-log line containing {needle!r}")


# --- WebSocket ---------------------------------------------------------------


async def _ws_auth(s, url, token):
    ws = await s.ws_connect(url)
    await ws.receive_json()  # auth_required
    await ws.send_json({"type": "auth", "access_token": token})
    reply = await ws.receive_json()
    return ws, reply


async def _result(ws, mid):
    while True:
        m = await ws.receive_json()
        if m.get("id") == mid and m.get("type") == "result":
            return m
        if m.get("id") == mid and m.get("type") == "event":
            return m


async def test_ws_auth_invalid_token(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, reply = await _ws_auth(s, url, "bogus")
        assert reply["type"] == "auth_invalid"
        await ws.close()


async def test_ws_get_config_redacted(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        await ws.send_json({"id": 20, "type": "get_config"})
        res = await _result(ws, 20)
        cfg = res["result"]
        assert cfg["latitude"] == 0 and cfg["longitude"] == 0
        assert cfg["version"] == "2026.7.1"
        await ws.close()


async def test_ws_get_states_filtered(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, reply = await _ws_auth(s, url, "restricted")
        assert reply["type"] == "auth_ok"
        await ws.send_json({"id": 5, "type": "get_states"})
        res = await _result(ws, 5)
        ids = {e["entity_id"] for e in res["result"]}
        assert ids == {"light.kitchen", "sensor.temp"}
        await ws.close()


async def test_ws_get_states_malformed_upstream_fails_closed(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        await ws.send_json({"id": 50, "type": "get_states", "_malform": True})
        res = await _result(ws, 50)
        assert res["result"] == []  # fail closed, not the upstream dict
        await ws.close()


async def test_ws_render_template_denied(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        await ws.send_json(
            {"id": 6, "type": "render_template", "template": "{{ states('sensor.secret') }}"}
        )
        res = await _result(ws, 6)
        assert res["type"] == "result"
        assert res["success"] is False
        assert res["error"]["code"] == "unauthorized"
        await ws.close()


async def test_ws_unknown_command_denied(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        # config/auth/list is admin-only in HA and never in the gateway allowlist
        await ws.send_json({"id": 7, "type": "config/auth/list"})
        res = await _result(ws, 7)
        assert res["success"] is False
        await ws.send_json({"id": 71, "type": "totally/unknown_command"})
        assert (await _result(ws, 71))["success"] is False
        await ws.close()


async def test_ws_subscribe_entities_rewritten(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        # ask for everything; gateway must narrow to allowed set
        await ws.send_json({"id": 8, "type": "subscribe_entities"})
        # first the result, then the initial 'a' event
        got = {}
        for _ in range(3):
            m = await ws.receive_json()
            if m.get("id") == 8 and m.get("type") == "event":
                got = m["event"].get("a", {})
                break
        assert set(got) == {"light.kitchen", "sensor.temp"}
        await ws.close()


async def test_ws_call_service_forbidden_denied(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        await ws.send_json(
            {
                "id": 9,
                "type": "call_service",
                "domain": "light",
                "service": "turn_on",
                "target": {"entity_id": "light.hidden"},
            }
        )
        res = await _result(ws, 9)
        assert res["success"] is False
        await ws.close()


async def test_ws_lovelace_config_allowed_and_denied(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        # allowed dashboard
        await ws.send_json({"id": 30, "type": "lovelace/config", "url_path": "guest-home"})
        assert (await _result(ws, 30))["success"] is True
        # another dashboard the user has no policy for
        await ws.send_json({"id": 31, "type": "lovelace/config", "url_path": "dashboard-secret"})
        assert (await _result(ws, 31))["success"] is False
        await ws.close()


async def test_ws_lovelace_config_default_aliases_to_user_dashboard(gateway):
    # The router's default (url_path None or "lovelace") must NOT serve the admin
    # overview; it is rewritten to the user's own default dashboard.
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        await ws.send_json({"id": 32, "type": "lovelace/config", "url_path": "lovelace"})
        r = await _result(ws, 32)
        assert r["success"] is True
        assert r["result"]["title"] == "guest-home"  # fake echoes the aliased url_path
        await ws.send_json({"id": 33, "type": "lovelace/config"})  # url_path omitted
        r = await _result(ws, 33)
        assert r["success"] is True and r["result"]["title"] == "guest-home"
        await ws.close()


async def test_ws_get_panels_filtered_with_default_alias(gateway):
    # Sidebar shows only the user's dashboards + profile; other dashboards and
    # panels are stripped; a hidden "lovelace" alias keeps the router's default.
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        await ws.send_json({"id": 34, "type": "get_panels"})
        panels = (await _result(ws, 34))["result"]
        assert set(panels.keys()) == {"guest-home", "profile", "lovelace"}
        assert "dashboard-secret" not in panels and "config" not in panels
        assert panels["lovelace"]["show_in_sidebar"] is False
        assert panels["lovelace"]["url_path"] == "lovelace"
        await ws.close()


async def test_ws_entity_registry_filtered(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        await ws.send_json({"id": 40, "type": "config/entity_registry/list"})
        res = await _result(ws, 40)
        ids = {e["entity_id"] for e in res["result"]}
        assert ids == {"light.kitchen", "sensor.temp"}  # secret/hidden stripped
        await ws.close()


async def test_ws_entity_registry_display_filtered(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        await ws.send_json({"id": 41, "type": "config/entity_registry/list_for_display"})
        res = await _result(ws, 41)
        ids = {e["entity_id"] for e in res["result"]["entities"]}
        assert ids == {"light.kitchen", "sensor.temp"}
        await ws.close()


async def test_ws_area_and_device_registry_filtered(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        await ws.send_json({"id": 42, "type": "config/area_registry/list"})
        areas = {a["area_id"] for a in (await _result(ws, 42))["result"]}
        assert areas == {"kitchen"}  # vault (only forbidden entities) stripped
        await ws.send_json({"id": 43, "type": "config/device_registry/list"})
        devices = {d["id"] for d in (await _result(ws, 43))["result"]}
        assert devices == {"d1"}  # d2 (only forbidden entities) stripped
        await ws.close()


async def test_ws_list_linked_devices_filtered(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        # d1 (kitchen) is visible to "restricted"; its linked device d2 (vault) is not.
        await ws.send_json(
            {"id": 50, "type": "config/device_registry/list_linked_devices", "device_id": "d1"}
        )
        res = await _result(ws, 50)
        assert res["result"]["linked_devices"] == []  # d2 pruned
        await ws.close()


async def test_ws_list_linked_devices_denied_for_hidden_device(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        # d2 (vault) is NOT visible to "restricted" -> deny before forwarding upstream.
        await ws.send_json(
            {"id": 51, "type": "config/device_registry/list_linked_devices", "device_id": "d2"}
        )
        res = await _result(ws, 51)
        assert res["success"] is False
        await ws.close()


async def test_ws_list_composite_splits_filtered(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        await ws.send_json({"id": 52, "type": "config/device_registry/list_composite_splits"})
        res = await _result(ws, 52)
        # "bridge1" itself isn't in the restricted user's allowed device set -> dropped.
        assert res["result"] == {}
        await ws.close()


async def test_ws_list_composite_splits_filtered_for_admin(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "admin")
        # Admin passthrough: forwarded verbatim, unfiltered.
        await ws.send_json({"id": 53, "type": "config/device_registry/list_composite_splits"})
        res = await _result(ws, 53)
        assert res["result"] == COMPOSITE_SPLITS
        await ws.close()


async def test_ws_floor_registry_empty(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        await ws.send_json({"id": 44, "type": "config/floor_registry/list"})
        assert (await _result(ws, 44))["result"] == []
        await ws.close()


async def test_ws_registry_updated_synthetic_accept(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        await ws.send_json(
            {"id": 45, "type": "subscribe_events", "event_type": "entity_registry_updated"}
        )
        res = await _result(ws, 45)
        assert res["success"] is True  # accepted so the frontend can boot
        await ws.close()


async def test_ws_trip_blocks_everything(gateway):
    gateway.gateway.trip.trip("test trip")
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, reply = await _ws_auth(s, url, "restricted")
        assert reply["type"] == "auth_invalid"
        await ws.close()


# --- own-token management (allow.token_creation) -----------------------------


async def test_ws_token_creation_denied_without_the_grant(gateway):
    # u1's policy has no token_creation — this is today's behaviour and the
    # regression guard for every policy file written before the field existed.
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        await ws.send_json(
            {"id": 60, "type": "auth/long_lived_access_token", "client_name": "x", "lifespan": 10}
        )
        res = await _result(ws, 60)
        assert res["success"] is False
        assert res["error"]["code"] == "unauthorized"
        assert FAKE_MINTED_TOKEN not in json.dumps(res)
        await ws.close()


async def test_ws_refresh_tokens_denied_without_the_grant(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "restricted")
        await ws.send_json({"id": 61, "type": "auth/refresh_tokens"})
        res = await _result(ws, 61)
        assert res["success"] is False
        await ws.close()


async def test_ws_token_creation_allowed_with_the_grant(gateway):
    # u2 differs from u1 in exactly one field: allow.token_creation.
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "tokenuser")
        await ws.send_json(
            {
                "id": 62,
                "type": "auth/long_lived_access_token",
                "client_name": "my script",
                "lifespan": 3650,
            }
        )
        res = await _result(ws, 62)
        assert res["success"] is True
        assert res["result"] == FAKE_MINTED_TOKEN  # relayed verbatim to the user
        await ws.close()


async def test_ws_refresh_tokens_allowed_with_the_grant(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "tokenuser")
        await ws.send_json({"id": 63, "type": "auth/refresh_tokens"})
        res = await _result(ws, 63)
        assert res["success"] is True
        assert [t["id"] for t in res["result"]] == ["rt1"]
        await ws.close()


async def test_ws_refresh_tokens_malformed_upstream_fails_closed(gateway):
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "tokenuser")
        await ws.send_json({"id": 64, "type": "auth/refresh_tokens", "_malform": True})
        res = await _result(ws, 64)
        assert res["result"] == []  # fail closed, not the upstream dict
        await ws.close()


async def test_token_grant_does_not_widen_anything_else(gateway):
    # The whole risk of a new allowlist branch is collateral: u2 must still be
    # exactly as restricted as u1 everywhere else.
    url = base(gateway) + "/api/websocket"
    async with aiohttp.ClientSession() as s:
        ws, _ = await _ws_auth(s, url, "tokenuser")
        await ws.send_json({"id": 65, "type": "get_states"})
        ids = {e["entity_id"] for e in (await _result(ws, 65))["result"]}
        assert ids == {"light.kitchen", "sensor.temp"}  # not sensor.secret

        await ws.send_json({"id": 66, "type": "render_template", "template": "{{ 1 }}"})
        assert (await _result(ws, 66))["success"] is False

        # Revocation is deliberately NOT part of the grant (see commands.py).
        await ws.send_json(
            {"id": 67, "type": "auth/delete_refresh_token", "refresh_token_id": "rt1"}
        )
        assert (await _result(ws, 67))["success"] is False

        # Nor does it unlock the admin surface.
        await ws.send_json({"id": 68, "type": "config/auth/list"})
        assert (await _result(ws, 68))["success"] is False
        await ws.close()


async def test_ws_token_creation_never_reaches_the_logs(gateway, caplog):
    # The result of this command IS a credential; the audit line must name the
    # command and nothing else.
    url = base(gateway) + "/api/websocket"
    with caplog.at_level(logging.INFO):
        async with aiohttp.ClientSession() as s:
            ws, _ = await _ws_auth(s, url, "tokenuser")
            await ws.send_json(
                {
                    "id": 69,
                    "type": "auth/long_lived_access_token",
                    "client_name": "x",
                    "lifespan": 10,
                }
            )
            assert (await _result(ws, 69))["result"] == FAKE_MINTED_TOKEN
            await ws.close()
    assert FAKE_MINTED_TOKEN not in caplog.text
    assert "auth/long_lived_access_token" in caplog.text  # the decision IS audited
