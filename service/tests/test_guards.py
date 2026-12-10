"""Rules every new resource type has to keep; checked on the real API and with the synthetic singleton."""

import pytest
import fake_singleton
from test_service import mcp_call

from omada_core.secrets import SECRET_KEY as SECRET
from omada_service.config import SCOPES, Token
from omada_service.openapi import schema
from omada_service.ops import SINGLETONS

METHODS = {"get", "post", "put", "patch", "delete"}
# REST operationId -> MCP tool; None = no tool on purpose
MCP_TOOLS = {
    "list_vlans": "list_vlans", "get_vlan": None, "set_vlan": "set_vlan", "delete_vlan": "delete_vlan",
    "list_ppsk_profiles": "list_ppsk_profiles", "get_ppsk_profile": None, "set_ppsk_profile": "set_ppsk_profile",
    "delete_ppsk_profile": "delete_ppsk_profile",
    "list_wifi_ssids": "list_wifi_ssids", "get_wifi_ssid": None, "set_wifi_ssid": "set_wifi_ssid",
    "delete_wifi_ssid": "delete_wifi_ssid",
    "list_port_forwards": "list_port_forwards", "get_port_forward": None, "set_port_forward": "set_port_forward",
    "delete_port_forward": "delete_port_forward", "list_devices": "list_devices", "get_device": None,
    "set_device": "set_device", "delete_device": "delete_device",
    "list_ip_groups": "list_ip_groups", "get_ip_group": None, "set_ip_group": "set_ip_group",
    "delete_ip_group": "delete_ip_group", "list_ip_port_groups": "list_ip_port_groups", "get_ip_port_group": None,
    "set_ip_port_group": "set_ip_port_group", "delete_ip_port_group": "delete_ip_port_group",
    "list_firewall_rules": "list_firewall_rules", "get_firewall_rule": None, "set_firewall_rule": "set_firewall_rule",
    "move_firewall_rule": "move_firewall_rule", "delete_firewall_rule": "delete_firewall_rule", "pending": "pending_changes", "discard": "discard_changes",
    "plan": "plan", "apply": "apply", "rollback": "rollback",
    "list_live_devices": "list_live_devices", "list_live_clients": "list_live_clients",
    "list_unknown_devices": "list_unknown_devices", "list_live_ports": "list_live_ports",
    "list_switch_ports": "list_switch_ports", "get_switch_ports": None, "set_switch_ports": "set_switch_ports",
    "delete_switch_ports": "delete_switch_ports",
}


def singleton_tools(api):
    """Every singleton: PUT is set_<tool>(replace=true)."""
    t = api.tool
    return {f"get_{t}": f"get_{t}", f"replace_{t}": f"set_{t}", f"set_{t}": f"set_{t}", f"reset_{t}": f"reset_{t}"}


@pytest.fixture(params=["real", "singleton"])
def setup(request):
    """(client, schema, expected MCP tools) of the real API and of one with the synthetic singleton."""
    if request.param == "real":
        tools = dict(MCP_TOOLS)
        for api in SINGLETONS:
            tools |= singleton_tools(api)
        return request.getfixturevalue("client"), schema(), tools
    return (request.getfixturevalue("sclient"), schema([fake_singleton.API]),
            MCP_TOOLS | singleton_tools(fake_singleton.API))


def operations(spec):
    for path, item in spec["paths"].items():
        if path != "/health":
            for method in METHODS & set(item):
                yield method, path, item[method]


def test_enforced_scope_matches_schema(setup):
    """The documented scope is both necessary and sufficient."""
    client, spec, _ = setup
    for method, path, op in operations(spec):
        need = op["x-required-scope"]
        url = "/api/v1" + path.replace("{name}", "web")
        for scopes, allowed in (([s for s in SCOPES if s != need], False), ([need], True)):
            client.conf.tokens[:] = [Token("t", client.sha("t"), scopes)]
            body = {"json": {"plan_id": "x"}} if path == "/apply" else {"json": {}} if method in ("patch", "put") else {}
            r = client.request(method.upper(), url, headers={"Authorization": "Bearer t"}, **body)
            assert (r.status_code != 403) == allowed, (method, path, scopes, r.status_code)


def test_every_operation_has_an_mcp_tool(setup):
    client, spec, expected = setup
    assert {op["operationId"] for _, _, op in operations(spec)} == set(expected)
    tools = mcp_call(client, "tools/list", {}).json()["result"]["tools"]
    assert {t["name"] for t in tools} == set(expected.values()) - {None}


@pytest.mark.parametrize("singletons", [None, [fake_singleton.API]])
def test_responses_have_no_secret_fields(singletons):
    spec = schema(singletons)
    seen, todo = set(), [op["responses"] for _, _, op in operations(spec)]
    while todo:
        node = todo.pop()
        if isinstance(node, list):
            todo.extend(node)
        elif isinstance(node, dict):
            assert not node.get("writeOnly"), node
            bad = [k for k in node.get("properties", {}) if SECRET.search(k)]
            assert not bad, f"secret-like response field(s): {bad}"
            ref = node.get("$ref")
            if ref and ref not in seen:
                seen.add(ref)
                todo.append(spec["components"]["schemas"][ref.rsplit("/", 1)[1]])
            todo.extend(node.values())
    assert seen
