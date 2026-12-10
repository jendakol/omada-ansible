"""Live controller state: joins with the registry, paging, caching, and keeping apart from plan/apply."""
import pytest
from test_client import ok, make
from test_service import mcp_call

from omada_core import live

ADMIN = {"Authorization": "Bearer admin-token"}
SWITCH, GATEWAY, NEW_AP = "AA-BB-CC-DD-EE-01", "AA-BB-CC-DD-EE-02", "AA-BB-CC-DD-EE-03"
NAS, PHONE, OLD = "00-00-5E-00-53-01", "AA-BB-CC-DD-EE-04", "00-00-5E-00-53-03"
NEVER = "00-00-5E-00-53-04"  # known to the controller only from settings


def seed(ctl):
    ctl.live_devices = [
        {"mac": GATEWAY, "name": "gw", "type": "gateway", "model": "G", "status": 1, "ip": "192.0.2.1",
         "firmwareVersion": "1"},
        {"mac": SWITCH, "name": "sw", "type": "switch", "model": "S", "status": 0},
    ]
    ctl.pending_devices = [{"mac": NEW_AP, "name": "new", "type": "ap", "status": 2}]
    ctl.uplinks = {SWITCH: {"deviceMac": SWITCH, "uplinkDeviceMac": GATEWAY, "uplinkDeviceName": "gw",
                            "uplinkDevicePort": "LAN1"}}
    ctl.clients = [
        {"mac": NAS, "name": "nas", "wireless": False, "active": True, "switchMac": SWITCH, "switchName": "sw",
         "port": 3, "vid": 20, "networkName": "IoT", "lastSeen": 1700000000000},
        {"mac": PHONE, "name": "phone", "hostName": "phone", "wireless": True, "active": True, "apMac": NEW_AP,
         "apName": "ap", "ssid": "home"},
        {"mac": OLD, "name": "old", "active": False, "lastSeen": 1600000000000},
        {"mac": NEVER, "name": "reserved", "active": False, "lastSeen": 0},
    ]


@pytest.fixture
def api(client, repo):
    (repo["inv"] / "group_vars/all/infra_devices.yml").write_text(
        f'---\ndevices:\n  - name: server\n    ip: "192.0.2.10"\n  - name: nas\n    mac: "{NAS.lower().replace("-", ":")}"\n'
        f'  - name: switch\n    mac: "{SWITCH}"\n  - name: broken\n    mac: "nonsense"\n  - name: bare\n')
    seed(client.ctl)
    return client


def get(api, path):
    r = api.get("/api/v1" + path, headers=ADMIN)
    assert r.status_code == 200, r.text
    return r.json()


def test_devices(api):
    out = {d["mac"]: d for d in get(api, "/live/devices")}
    assert out[SWITCH] == {"mac": SWITCH, "name": "sw", "model": "S", "type": "switch", "status": "disconnected",
                           "ip": None, "firmware": None, "uplink": {"device": "gw", "port": "LAN1"},
                           "inventory": "switch"}
    assert out[GATEWAY]["uplink"] is None and out[GATEWAY]["status"] == "connected"
    assert out[NEW_AP]["status"] == "pending" and out[NEW_AP]["inventory"] is None


def test_clients(api):
    out = {c["mac"]: c for c in get(api, "/live/clients")}
    assert out[NAS]["inventory"] == "nas" and out[NAS]["location"] == {"switch": "sw", "port": 3}
    assert out[NAS]["online"] and not out[NAS]["randomized"] and out[NAS]["network"] == "IoT"
    assert out[PHONE]["location"] == {"ap": "ap", "ssid": "home"} and out[PHONE]["randomized"]
    assert out[OLD]["location"] is None and not out[OLD]["online"]
    assert {c["mac"] for c in get(api, "/live/clients?scope=online")} == {NAS, PHONE}
    assert {c["mac"] for c in get(api, "/live/clients?scope=offline")} == {OLD, NEVER}
    assert out[NEVER]["last_seen"] is None and out[OLD]["last_seen"] == 1600000000000
    assert api.get("/api/v1/live/clients?scope=x", headers=ADMIN).status_code == 422


def test_unknown_follows_the_registry(api):
    out = get(api, "/live/unknown")
    assert {d["mac"] for d in out["devices"]} == {GATEWAY, NEW_AP}
    assert {c["mac"] for c in out["clients"]} == {PHONE, OLD}
    r = api.patch("/api/v1/devices/phone", headers=ADMIN, json={"mac": PHONE})
    assert r.status_code == 200, r.text
    logins = api.ctl.logged_in
    assert {c["mac"] for c in get(api, "/live/unknown")["clients"]} == {OLD}  # same snapshot, fresh registry
    assert api.ctl.logged_in == logins


def test_one_login_per_ttl(api):
    now = [100.0]
    api.engine.live.clock = lambda: now[0]
    for path in ("devices", "clients", "unknown", "devices"):
        get(api, f"/live/{path}")
    assert api.ctl.logged_in == 1
    now[0] += live.TTL
    get(api, "/live/devices")
    assert api.ctl.logged_in == 2


def test_busy_controller(api, monkeypatch):
    monkeypatch.setattr(live, "WAIT", 0.01)
    now = [100.0]
    api.engine.live.clock = lambda: now[0]
    with api.engine.controller_lock:  # as a running apply
        assert api.get("/api/v1/live/devices", headers=ADMIN).status_code == 503
        assert api.ctl.logged_in == 0
    first = get(api, "/live/devices")
    now[0] += live.TTL
    api.ctl.live_devices = []
    with api.engine.controller_lock:
        assert get(api, "/live/devices") == first  # the old snapshot rather than a second session


def test_plan_holds_the_controller(api):
    seen = []
    factory = api.engine.client_factory
    api.engine.client_factory = lambda s: (seen.append(api.engine.controller_lock.locked()), factory(s))[1]
    assert api.post("/api/v1/plan", headers=ADMIN).status_code == 200
    assert seen == [True] and not api.engine.controller_lock.locked()


def test_paging(api):
    api.ctl.live_page = 1
    assert len(get(api, "/live/devices")) == 3
    assert len(get(api, "/live/clients")) == 4


def test_openapi_version(client):
    c = make([ok({})])
    c.openapi_request("POST", "/clients", json={}, version=2)
    assert "/openapi/v2/omada-id/sites/site-id/clients" in c.session.calls[0][1]


def test_mcp(api):
    r = mcp_call(api, "tools/call", {"name": "list_live_clients", "arguments": {"scope": "offline"}})
    result = r.json()["result"]
    assert not result.get("isError") and OLD in str(result) and NAS not in str(result)
