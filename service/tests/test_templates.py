"""Jinja markers are refused in everything the service writes to the inventory (Ansible would render them)."""
from urllib.parse import quote

import pytest

from omada_core.changes import InventoryError
from omada_core.engine import Engine

ADMIN = {"Authorization": "Bearer admin-token"}
MH = {"Accept": "application/json, text/event-stream"}
MARK = "pwn-0001"
TEMPLATES = ["{{ lookup('pipe', 'id') }} " + MARK, "{% if 1 %}" + MARK + "{% endif %}", "{# " + MARK + " #}"]

# (REST path, body, MCP tool, MCP arguments); T is replaced by a template
CASES = [
    ("/port-forwards/x", {"description": "T"}, "set_port_forward", {"name": "x", "description": "T"}),
    ("/port-forwards/x", {"wan_interfaces": ["WAN1", "T"]}, "set_port_forward",
     {"name": "x", "wan_interfaces": ["WAN1", "T"]}),
    ("/port-forwards/T", {"description": "ok"}, "set_port_forward", {"name": "T", "description": "ok"}),
    ("/devices/x", {"hostname": "T"}, "set_device", {"name": "x", "hostname": "T"}),
    ("/devices/T", {"hostname": "h"}, "set_device", {"name": "T", "hostname": "h"}),
    ("/ip-groups/x", {"ip_list": [{"ip": "192.0.2.1", "mask": 32, "description": "T"}]}, "set_ip_group",
     {"name": "x", "ip_list": [{"ip": "192.0.2.1", "mask": 32, "description": "T"}]}),
    ("/ip-groups/x", {"devices": ["server", "T"]}, "set_ip_group", {"name": "x", "devices": ["server", "T"]}),
    ("/ip-groups/x", {"description": "T", "addresses": ["192.0.2.0/24"]}, "set_ip_group",
     {"name": "x", "description": "T", "addresses": ["192.0.2.0/24"]}),
    ("/ip-port-groups/x", {"addresses": ["192.0.2.0/24"], "ports": ["80", "T"]}, "set_ip_port_group",
     {"name": "x", "addresses": ["192.0.2.0/24"], "ports": ["80", "T"]}),
    ("/firewall-rules/gateway/T", {"position": "last"}, "set_firewall_rule",
     {"acl_type": "gateway", "name": "T", "position": "last"}),
    ("/firewall-rules/gateway/x", {"position": "last", "source_networks": ["LAN", "T"]}, "set_firewall_rule",
     {"acl_type": "gateway", "name": "x", "position": "last", "source_networks": ["LAN", "T"]}),
    ("/firewall-rules/gateway/x", {"position": "last", "direction": {"wan_in_ids": ["T"]}}, "set_firewall_rule",
     {"acl_type": "gateway", "name": "x", "position": "last", "direction": {"wan_in_ids": ["T"]}}),
    ("/firewall-rules/switch/x", {"position": "last", "protocols": ["tcp", "T"]}, "set_firewall_rule",
     {"acl_type": "switch", "name": "x", "position": "last", "protocols": ["tcp", "T"]}),
    ("/firewall-rules/switch/x", {"position": "last", "source_type": "ip_address_group", "source_ids": ["T"]},
     "set_firewall_rule", {"acl_type": "switch", "name": "x", "position": "last",
                           "source_type": "ip_address_group", "source_ids": ["T"]}),
    ("/firewall-rules/switch/x", {"position": "last", "custom_acl_ports": [{"port": "T"}]}, "set_firewall_rule",
     {"acl_type": "switch", "name": "x", "position": "last", "custom_acl_ports": [{"port": "T"}]}),
    ("/firewall-rules/switch/x", {"position": "last", "custom_acl_ports": [{"T": 1}]}, "set_firewall_rule",
     {"acl_type": "switch", "name": "x", "position": "last", "custom_acl_ports": [{"T": 1}]}),
    ("/tunnel", {"subnet": "T"}, "set_tunnel", {"subnet": "T"}),
    ("/tunnel", {"peers": [{"name": "laptop", "device": "T"}]}, "set_tunnel",
     {"peers": [{"name": "laptop", "device": "T"}]}),
]


def _sub(v, t):
    if isinstance(v, str):
        return v.replace("T", t) if v == "T" else v
    if isinstance(v, dict):
        return {_sub(k, t): _sub(x, t) for k, x in v.items()}
    if isinstance(v, list):
        return [_sub(x, t) for x in v]
    return v


def _files(client):
    d = client.conf.inventory_dir + "/group_vars/all"
    import pathlib
    return {p.name: p.read_text() for p in pathlib.Path(d).iterdir() if p.is_file()}


@pytest.mark.parametrize("t", TEMPLATES)
def test_rest_and_mcp_refuse_templates(sclient, t):
    before = _files(sclient)
    for path, body, tool, args in CASES:
        url = "/api/v1" + "/".join(quote(_sub(p, t), safe="") for p in path.split("/"))
        r = sclient.patch(url, headers=ADMIN, json=_sub(body, t))
        assert r.status_code == 422, (path, body, r.text)
        assert "Jinja" in r.text and MARK not in r.text and "***" not in r.text, (path, r.text)
        rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": _sub(args, t)}}
        res = sclient.post("/mcp", headers={**ADMIN, **MH}, json=rpc)
        assert res.json()["result"]["isError"], (tool, args, res.text)
        assert "Jinja" in res.text and MARK not in res.text, (tool, res.text)
    assert _files(sclient) == before


def test_put_singleton_and_existing_templates(sclient, tunnel_repo):
    r = sclient.put("/api/v1/tunnel", headers=ADMIN, json={"enabled": True, "subnet": "{{ x }}"})
    assert r.status_code == 422 and "subnet" in r.text
    # values already in the file (e.g. vault lookups written by hand) do not block an edit of other fields
    text = tunnel_repo["tunnel"].read_text().replace('subnet: "198.51.100.0/24"', 'subnet: "{{ vault_subnet }}"')
    tunnel_repo["tunnel"].write_text(text)
    r = sclient.patch("/api/v1/tunnel", headers=ADMIN, json={"enabled": False})
    assert r.status_code == 200, r.text
    assert "{{ vault_subnet }}" in tunnel_repo["tunnel"].read_text()


def test_engine_refuses_templates_in_names_scopes_and_keys(repo):
    e = Engine(str(repo["inv"]))
    for name, fields, scope in (("a{#b", {}, None), ("ok", {"description": "{%x"}, None),
                                ("ok", {"{{k}}": 1}, None)):
        with pytest.raises(InventoryError, match="Jinja") as err:
            e.upsert("port_forward_rules", name, fields, scope)
        assert "{" not in str(err.value).replace("'{{', '{%' and '{#'", "")
    with pytest.raises(InventoryError, match="Jinja"):
        e.upsert("firewall_acl_rules", "r", {}, scope="{{gateway}}", position="last")
