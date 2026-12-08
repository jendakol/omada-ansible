"""Authentication, guards, port-forward specifics and the MCP endpoint."""
import asyncio
import json

from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

from harness import SERVICE
from resources import BASELINE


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
