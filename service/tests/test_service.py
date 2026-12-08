import hashlib
import json

import pytest
from fakes import FakeController, live_rule
from fastapi.testclient import TestClient

from omada_core.engine import Engine
from omada_core.gitops import Git
from omada_service.app import create_app
from omada_service.config import Config, Token


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


@pytest.fixture
def client(repo, tmp_path):
    ctl = FakeController([live_rule("web", "443"), live_rule("ssh", "29", fwd="22")])
    conf = Config(inventory_dir=str(repo["inv"]), audit_log=str(tmp_path / "audit.jsonl"), tokens=[
        Token("admin", sha("admin-token"), ["read", "edit", "apply"]),
        Token("viewer", sha("viewer-token"), ["read"]),
    ], guards={"port_forward": {"allowed_external_ports": ["443", "29", "80"]}})
    eng = Engine(conf.inventory_dir, guards=conf.guards, git=Git(conf.inventory_dir, "omada-api", "a@example.invalid"),
                 client_factory=ctl)
    with TestClient(create_app(conf, eng)) as c:
        c.ctl = ctl
        c.audit = tmp_path / "audit.jsonl"
        yield c


ADMIN = {"Authorization": "Bearer admin-token"}
VIEWER = {"Authorization": "Bearer viewer-token"}


def test_auth(client):
    assert client.get("/health").status_code == 200
    assert client.get("/openapi.json").status_code == 200 and client.get("/docs").status_code == 200
    assert client.get("/api/v1/port-forwards").status_code == 401
    assert client.get("/api/v1/port-forwards", headers={"Authorization": "Bearer nope"}).status_code == 401
    assert client.get("/api/v1/port-forwards", headers=VIEWER).status_code == 200
    r = client.patch("/api/v1/port-forwards/web", json={"forward_port": "8443"}, headers=VIEWER)
    assert r.status_code == 403


def test_rest_flow(client):
    r = client.patch("/api/v1/port-forwards/http", headers=ADMIN,
                     json={"external_port": 80, "forward_port": "80", "forward_device": "server"})
    assert r.status_code == 200, r.text
    assert client.get("/api/v1/port-forwards/http", headers=ADMIN).json()["external_port"] == "80"
    assert client.patch("/api/v1/port-forwards/db", headers=ADMIN, json={
        "external_port": "5432", "forward_port": "5432", "forward_device": "server"}).status_code == 422
    assert "nat_port_forward.yml" in client.get("/api/v1/pending", headers=ADMIN).json()["diff"]
    plan = client.post("/api/v1/plan", headers=ADMIN).json()
    assert [(c["action"], c["name"]) for c in plan["changes"]] == [("create", "http")]
    assert client.post("/api/v1/apply", headers=VIEWER, json={"plan_id": plan["id"]}).status_code == 403
    r = client.post("/api/v1/apply", headers=ADMIN, json={"plan_id": plan["id"], "message": "omada: add http"})
    assert r.status_code == 200, r.text
    assert r.json()["git"]["committed"]
    assert client.post("/api/v1/apply", headers=ADMIN, json={"plan_id": plan["id"]}).status_code == 404
    audit = [json.loads(line) for line in client.audit.read_text().splitlines()]
    assert [(a["action"], a["outcome"]) for a in audit] == [
        ("set_port_forward", "ok"), ("set_port_forward", "error"), ("plan", "ok"),
        ("apply", "denied"), ("apply", "ok"), ("apply", "error")]


def mcp_call(client, method, params, headers=ADMIN, rid=1):
    h = dict(headers, Accept="application/json, text/event-stream")
    r = client.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
    return r


def test_mcp(client):
    assert mcp_call(client, "tools/list", {}, headers={}).status_code == 401
    init = mcp_call(client, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                           "clientInfo": {"name": "t", "version": "0"}})
    assert init.status_code == 200, init.text
    tools = mcp_call(client, "tools/list", {}).json()["result"]["tools"]
    assert {t["name"] for t in tools} >= {"list_port_forwards", "set_port_forward", "plan", "apply"}
    r = mcp_call(client, "tools/call", {"name": "set_port_forward", "arguments": {
        "name": "web", "forward_port": "8443"}}).json()["result"]
    assert not r.get("isError"), r
    r = mcp_call(client, "tools/call", {"name": "set_port_forward", "arguments": {
        "name": "web", "forward_port": "443"}}, headers=VIEWER).json()["result"]
    assert r["isError"] and "scope" in json.dumps(r)
    plan = mcp_call(client, "tools/call", {"name": "plan", "arguments": {}}).json()["result"]
    changes = json.loads(plan["content"][0]["text"])["changes"]
    assert [(c["action"], c["name"]) for c in changes] == [("update", "web")]


def test_openapi_schema_is_published():
    """service/openapi.yaml must match the code; regenerate with UPDATE_OPENAPI=1 pytest."""
    import os
    from pathlib import Path

    from omada_service.openapi import render

    path = Path(__file__).parent.parent / "openapi.yaml"
    if os.environ.get("UPDATE_OPENAPI"):
        path.write_text(render())
    assert path.exists() and path.read_text() == render(), "service/openapi.yaml is stale"


def test_responses_keep_engine_keys(client):
    """Response models must not drop keys or add nulls."""
    rules = client.get("/api/v1/port-forwards", headers=ADMIN).json()
    assert rules and all(None not in r.values() for r in rules)
    r = client.patch("/api/v1/port-forwards/new", headers=ADMIN, json={
        "external_port": 80, "forward_port": "8080", "forward_ip": "192.168.1.5"}).json()
    assert r["action"] == "created" and r["rule"]["external_port"] == "80" and "name" not in r
    plan = client.post("/api/v1/plan", headers=ADMIN).json()
    assert [c["action"] for c in plan["changes"]] == ["create"] and "payload" in plan["changes"][0]
    done = client.post("/api/v1/apply", headers=ADMIN, json={"plan_id": plan["id"]}).json()
    assert done["git"]["committed"] is True and done["applied"] == plan["changes"]


def test_openapi_paths_resolve_to_routes(client):
    """The API prefix lives in `servers`; server URL + path must still reach each operation."""
    schema = client.get("/openapi.json").json()
    assert schema["servers"] == [{"url": "/api/v1"}]
    for path, item in schema["paths"].items():
        base = item.get("servers", schema["servers"])[0]["url"].rstrip("/")
        assert not path.startswith("/api/")
        for method in set(item) - {"servers"}:
            r = client.request(method.upper(), base + path.replace("{name}", "web"))
            assert r.status_code == (200 if path == "/health" else 401), (method, base + path)
