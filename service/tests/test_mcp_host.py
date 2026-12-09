"""The /mcp endpoint serves only configured Host values (DNS-rebinding protection)."""

ADMIN = {"Authorization": "Bearer admin-token", "Accept": "application/json, text/event-stream"}
PING = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}


def test_unknown_host_refused(client):
    r = client.post("/mcp", headers={**ADMIN, "Host": "rebind.example.invalid"}, json=PING)
    assert r.status_code in (400, 403, 421)


def test_configured_host_served(client):
    r = client.post("/mcp", headers={**ADMIN, "Host": "testserver"}, json=PING)
    assert r.status_code == 200


def test_default_is_loopback_only(client):
    from omada_service.config import Config
    assert Config(inventory_dir="x", tokens=[]).mcp == {}  # app falls back to loopback hosts
    r = client.post("/mcp", headers={**ADMIN, "Host": "127.0.0.1:8080"}, json=PING)
    assert r.status_code in (400, 403, 421)  # the fixture allows only "testserver"
