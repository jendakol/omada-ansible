"""Rules every new resource type has to keep."""

from test_service import mcp_call

from omada_core.secrets import SECRET_KEY as SECRET
from omada_service.config import SCOPES, Token
from omada_service.openapi import schema

METHODS = {"get", "post", "put", "patch", "delete"}
# REST operationId -> MCP tool; None = no tool on purpose
MCP_TOOLS = {
    "list_port_forwards": "list_port_forwards", "get_port_forward": None, "set_port_forward": "set_port_forward",
    "delete_port_forward": "delete_port_forward", "list_devices": "list_devices", "get_device": None,
    "set_device": "set_device", "delete_device": "delete_device", "pending": "pending_changes", "discard": "discard_changes",
    "plan": "plan", "apply": "apply",
}


def operations():
    for path, item in schema()["paths"].items():
        if path != "/health":
            for method in METHODS & set(item):
                yield method, path, item[method]


def test_enforced_scope_matches_schema(client):
    """The documented scope is both necessary and sufficient."""
    for method, path, op in operations():
        need = op["x-required-scope"]
        url = "/api/v1" + path.replace("{name}", "web")
        for scopes, allowed in (([s for s in SCOPES if s != need], False), ([need], True)):
            client.conf.tokens[:] = [Token("t", client.sha("t"), scopes)]
            body = {"json": {"plan_id": "x"}} if path == "/apply" else {"json": {}} if method == "patch" else {}
            r = client.request(method.upper(), url, headers={"Authorization": "Bearer t"}, **body)
            assert (r.status_code != 403) == allowed, (method, path, scopes, r.status_code)


def test_every_operation_has_an_mcp_tool(client):
    assert {op["operationId"] for _, _, op in operations()} == set(MCP_TOOLS)
    tools = mcp_call(client, "tools/list", {}).json()["result"]["tools"]
    assert {t["name"] for t in tools} == set(MCP_TOOLS.values()) - {None}


def test_responses_have_no_secret_fields():
    spec = schema()
    seen, todo = set(), [op["responses"] for _, _, op in operations()]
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
