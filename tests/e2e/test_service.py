"""Authentication, guards, port-forward and DHCP specifics, and the MCP endpoint."""
import asyncio
import json

from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

from harness import SERVICE
from resources import BASELINE, reservations


def test_tokens_and_scopes(api):
    assert api.request("GET", "/pending", token=None)[0] == 401
    assert api.request("GET", "/pending", token="readonly")[0] == 200
    assert api.request("PATCH", "/port-forwards/e2e-no", {"enabled": False}, token="readonly")[0] == 403
    assert api.request("POST", "/apply", {"plan_id": "x"}, token="readonly")[0] == 403


def test_port_outside_allowlist_is_refused(api, ctl):
    status, _ = api.request("PATCH", "/port-forwards/e2e-bad",
                            {"external_port": "9999", "forward_port": "80", "forward_ip": "192.168.10.50"})
    assert status == 422
    assert api.plan()["changes"] == []
    assert "e2e-bad" not in ctl.port_forwards()


def test_forward_device_resolves_to_its_ip(api, ctl):
    api.ok("PATCH", "/port-forwards/e2e-dev",
           {"external_port": "8082", "forward_port": "22", "forward_device": "test-device-2"})
    api.apply(("create", "e2e-dev"))
    assert ctl.port_forwards()["e2e-dev"]["forwardIp"] == "192.168.10.101"


def test_reservation_ip_change_recreates_it(api, ctl):
    api.ok("PATCH", "/devices/test-iot-device", {"ip": "192.168.20.11"})
    api.apply(("create", "test-iot-device"), ("delete", "test-iot-device"))
    assert reservations(ctl)["test-iot-device"]["ip"] == "192.168.20.11"
    assert api.plan()["changes"] == []
    api.ok("PATCH", "/devices/test-iot-device", {"ip": "192.168.20.10"})  # applied edits are committed
    api.sync()


def test_devices_swap_reserved_ips(api, ctl):
    def swap(ip2, wired):
        api.ok("PATCH", "/devices/test-device-2", {"ip": ip2})
        status, _ = api.request("POST", "/plan")
        assert status == 422, "two devices with one IP must not be planned"
        api.ok("PATCH", "/devices/test-wired-device", {"ip": wired})
        api.apply(("create", "test-device-2"), ("delete", "test-device-2"),
                  ("create", "test-wired-device"), ("delete", "test-wired-device"))
        live = reservations(ctl)
        assert (live["test-device-2"]["ip"], live["test-wired-device"]["ip"]) == (ip2, wired)

    swap("192.168.10.50", "192.168.10.101")
    swap("192.168.10.101", "192.168.10.50")  # back: applied edits are committed


def test_device_with_port_forward_cannot_be_deleted(api):
    status, body = api.request("DELETE", "/devices/test-device-1")
    assert status == 422 and "test-device-1" in body["detail"]


def test_mcp_create_and_delete(ctl, api):
    async def run():
        http = create_mcp_http_client(headers={"Authorization": "Bearer " + api.tokens["full"]})
        async with http, streamable_http_client(SERVICE + "/mcp", http_client=http) as streams:
            async with ClientSession(streams[0], streams[1]) as session:
                await session.initialize()

                async def call(tool, args):
                    result = await session.call_tool(tool, args)
                    assert not result.is_error, (tool, result.content[0].text)
                    return json.loads(result.content[0].text)

                async def apply(*expected):
                    plan = await call("plan", {})
                    assert api.changes(plan) == list(expected)
                    await call("apply", {"plan_id": plan["id"]})

                await call("set_port_forward", {"name": "e2e-mcp", "external_port": "8083",
                                                "forward_port": "22", "forward_ip": "192.168.10.50"})
                await apply(("create", "e2e-mcp"))
                assert "e2e-mcp" in ctl.port_forwards()
                await call("delete_port_forward", {"name": "e2e-mcp"})
                await apply(("delete", "e2e-mcp"))
                assert sorted(ctl.port_forwards()) == [BASELINE]

    asyncio.run(run())
