"""Switch ports: inventory -> port form, guards, verified writes with restore, rollback and the per-port API."""
import copy
import random

import pytest
from fakes import NETWORKS
from test_service import mcp_call

from omada_core import switch_ports as swp

ADMIN = {"Authorization": "Bearer admin-token"}
SWITCH, GATEWAY, HOST = "AA-BB-CC-DD-EE-01", "AA-BB-CC-DD-EE-02", "00-00-5E-00-53-01"
LAN, IOT, OFF = (n["id"] for n in NETWORKS)
UPLINK, SERVER, PC, FREE = 1, 2, 3, 8


def port(number, **kw):
    """A port detail as recorded on an ES208GP, ids and names replaced."""
    return {"port": number, "switchMac": SWITCH, "name": f"Port{number}", "disable": False, "profileId": "prof-all",
            "profileName": "All", "profileOverrideEnable": True, "profileVlanOverrideEnable": True,
            "operation": "switching", "nativeNetworkId": LAN, "networkTagsSetting": 1, "networkMode": 0,
            "tagNetworkIds": [], "untagNetworkIds": [LAN], "tagIds": [], "linkSpeed": 0, "duplex": 0, "dot1x": 2,
            "supportPoe": True, "poe": 1, "bandWidthCtrlType": 0, "igmpFastLeaveEnable": False,
            "mldFastLeaveEnable": False, "flowControlEnable": False, "eeeEnable": False, "lldpMedEnable": False,
            "topoNotifyEnable": False, "spanningTreeEnable": False, "loopbackDetectEnable": False,
            "loopbackDetectVlanBasedEnable": False, "portIsolationEnable": False, "voiceNetworkEnable": False,
            "voiceDscpEnable": False, "stormCtrl": {"broadcastEnable": False}, "bandCtrl": {"egressEnable": False},
            "dhcpL2RelaySettings": {"enable": False, "format": 0}, "portStatus": {"linkStatus": 1},
            "portSpeedCap": [1, 2, 3], **kw}


def client_on(number, mac, network="LAN", **kw):
    return {"mac": mac, "switchMac": SWITCH, "port": number, "active": True, "networkName": network, **kw}


def seed(ctl, **switch):
    ports = {n: port(n) for n in (UPLINK, SERVER, PC, FREE)}
    ports[SERVER].update(networkTagsSetting=0)
    detail = {"mac": SWITCH, "es": True, "statusCategory": 1, "uplinkPort": UPLINK, "downlinkList": [],
              "ports": [{"port": n} for n in ports], **switch}
    ctl.switches = {SWITCH: (detail, ports)}
    ctl.clients = [client_on(SERVER, HOST), client_on(SERVER, "00-00-5E-00-53-02", "IoT")]
    return ports


ENTRY = """---
switch_ports:
  - name: switch
    ports:
      - port: 3
        label: PC
        native: IoT
        tagged: none
"""


@pytest.fixture(autouse=True)
def no_wait(monkeypatch):
    monkeypatch.setattr(swp, "SETTLE", 0)


@pytest.fixture
def api(client, repo):
    (repo["inv"] / "group_vars/all/infra_devices.yml").write_text(
        f'---\ndevices:\n  - name: server\n    ip: "192.0.2.10"\n    mac: "{HOST}"\n  - name: nas\n    ip: "192.0.2.20"\n'
        f'  - name: switch\n    type: switch\n    mac: "{SWITCH}"\n')
    client.ports = seed(client.ctl)
    client.file = repo["inv"] / "group_vars/all/infra_switch_ports.yml"
    return client


def call(api, method, path, status=200, **kw):
    r = api.request(method, "/api/v1" + path, headers=ADMIN, **kw)
    assert r.status_code == status, r.text
    return r.json()


def plan(api, text=None):
    if text:
        api.file.write_text(text)
    out = call(api, "POST", "/plan")
    out["changes"] = [c for c in out["changes"] if c["resource"] == "switch_ports"]
    return out


def apply(api, p, status=200):
    return call(api, "POST", "/apply", status, json={"plan_id": p["id"]})


def writes(api):
    return [(path, body) for method, path, body in api.ctl.openapi_calls if method == "PATCH"]


def test_nothing_managed(api):
    assert plan(api)["changes"] == []
    assert not any(path.startswith("/switches/") for _, path, _ in api.ctl.calls)


def test_plan_and_apply_full_body(api):
    p = plan(api, ENTRY)
    [change] = p["changes"]
    assert (change["name"], change["id"]) == ("switch/3", f"{SWITCH}/3")
    assert change["fields"] == {"label": {"from": "Port3", "to": "PC"}, "native": {"from": "LAN", "to": "IoT"}}
    assert set(change["payload"]) == set(swp.BODY_KEYS)
    assert not p["violations"]
    apply(api, p)
    [(path, body)] = writes(api)
    assert path == f"/switches/{SWITCH}/ports/3"
    assert body == {**{k: port(3)[k] for k in swp.BODY_KEYS}, "name": "PC", "nativeNetworkId": IOT}
    assert plan(api)["changes"] == []


def test_stable_over_volatile_fields(api):
    api.ports[PC].update(tagIds=["b", "a"], networkTagsSetting=2, tagNetworkIds=[IOT, OFF])
    text = ENTRY.replace("tagged: none", "tagged: [Guest, LAN]")
    first = plan(api, text)["changes"]
    api.ports[PC].update(tagIds=["a", "b"], tagNetworkIds=[OFF, IOT], portStatus={"linkStatus": 0})
    random.shuffle(api.ports[PC]["portSpeedCap"])
    assert plan(api)["changes"] == first
    apply(api, plan(api))


def test_omitted_fields_stay(api):
    api.ports[PC].update(profileOverrideEnable=False, profileVlanOverrideEnable=False, poe=0)
    [change] = plan(api, "---\nswitch_ports:\n  - name: switch\n    ports:\n      - {port: 3, label: PC}\n")["changes"]
    assert change["payload"]["profileVlanOverrideEnable"] is False
    assert change["payload"]["profileOverrideEnable"] is False and change["payload"]["poe"] == 0
    assert set(change["fields"]) == {"label"}


def test_port_following_its_profile_needs_both_vlan_fields(api):
    api.ports[PC].update(profileOverrideEnable=False, profileVlanOverrideEnable=False)
    api.file.write_text(ENTRY.replace("        tagged: none\n", ""))
    assert "set both native and tagged" in call(api, "POST", "/plan", 422)["detail"]
    [change] = plan(api, ENTRY)["changes"]
    assert change["payload"]["profileVlanOverrideEnable"] is True


@pytest.mark.parametrize("number,setup,reason", [
    (UPLINK, {}, "uplink of the switch"),
    (PC, {"downlinkList": [{"port": PC}]}, "adopted device"),
    (PC, {"es": False}, "only ES"),
    (PC, {"statusCategory": 0}, "not connected"),
])
def test_guards(api, number, setup, reason):
    api.ctl.switches[SWITCH][0].update(setup)
    p = plan(api, ENTRY.replace("port: 3", f"port: {number}"))
    assert any(reason in v for v in p["violations"]), p["violations"]
    assert reason in apply(api, p, 422)["detail"]
    assert not writes(api)


@pytest.mark.parametrize("setup,reason", [
    ({"lldpMedEnable": True}, "lldpMedEnable"),
    ({"stormCtrl": {"broadcastEnable": True}}, "stormCtrl.broadcastEnable"),
    ({"dot1x": 1}, "dot1x"),
    ({"operation": "aggregating"}, "aggregated"),
    ({"disable": True}, "disabled"),
    ({"bandWidthCtrlType": 1}, "bandWidthCtrlType"),
    ({"bandCtrl": {"egressEnable": True}}, "bandCtrl.egressEnable"),
    ({"dhcpL2RelaySettings": {"enable": True}}, "dhcpL2RelaySettings"),
])
def test_guards_of_port_settings(api, setup, reason):
    api.ports[PC].update(setup)
    assert any(reason in v for v in plan(api, ENTRY)["violations"])


def test_poe_of_a_port_without_it(api):
    api.ports[PC].update(supportPoe=False, poe=0)
    p = plan(api, "---\nswitch_ports:\n  - name: switch\n    ports:\n      - {port: 3, poe: true}\n")
    assert any("no PoE" in v for v in p["violations"]), p["violations"]


def test_label_of_the_uplink_may_change(api):
    p = plan(api, "---\nswitch_ports:\n  - name: switch\n    ports:\n      - {port: 1, label: Uplink}\n")
    assert not p["violations"]
    apply(api, p)


def test_controller_host_port(api, monkeypatch):
    monkeypatch.setattr(swp, "_controller_ips", lambda client: {"192.0.2.10"})  # the ip of device `server`
    p = plan(api, ENTRY.replace("port: 3", f"port: {SERVER}"))
    assert any("controller is behind it" in v for v in p["violations"])


def test_trunk_of_a_host_keeps_the_networks_in_use(api):
    entry = "---\nswitch_ports:\n  - name: switch\n    ports:\n      - {port: 2, native: LAN, tagged: %s}\n"
    assert any("use IoT" in v for v in plan(api, entry % "[Guest]")["violations"])
    assert not plan(api, entry % "[IoT]")["violations"]
    moved = plan(api, entry.replace("LAN", "Guest") % "[LAN, IoT]")["violations"]
    assert any("use LAN" in v for v in moved)


def test_unknown_port_and_switch(api):
    assert any("no such port" in v for v in plan(api, ENTRY.replace("port: 3", "port: 24"))["violations"])
    api.ctl.switches = {}
    assert any("cannot be read" in v for v in plan(api, ENTRY)["violations"])


def test_apply_restores_a_port_that_reads_back_wrong(api):
    p = plan(api, ENTRY)
    before = copy.deepcopy(api.ports[PC])

    def distort(detail, body):
        if body["name"] == "PC":
            detail["poe"] = 0

    api.ctl.on_port_write = distort
    out = apply(api, p, 502)
    assert "does not read back as written: poe; port restored" in out["detail"]
    assert api.ports[PC] == before
    assert [b["name"] for _, b in writes(api)] == ["PC", "Port3"]


def test_failed_apply_rolls_back_the_written_ports(api):
    two = ENTRY + "      - {port: 8, label: spare}\n"
    api.file.write_text("---\nswitch_ports:\n  - name: switch\n    ports:\n"
                        "      - {port: 3, label: Port3, native: LAN, tagged: none}\n      - {port: 8, label: Port8}\n")
    api.engine.git.commit([api.file, api.file.with_name("infra_devices.yml")], "current ports")
    before = copy.deepcopy(api.ports)
    p = plan(api, two)

    def fail(detail, body):
        if body["name"] == "spare":
            detail["eeeEnable"] = True

    api.ctl.on_port_write = fail
    out = apply(api, p, 502)
    assert out["rollback"]["status"] == "success", out
    assert api.ports == before


def test_edit_merges_ports(api):
    call(api, "PATCH", "/switch-ports/switch", json={"ports": [{"port": 8, "label": "spare"}, {"port": 3, "poe": False}]})
    call(api, "PATCH", "/switch-ports/switch", json={"ports": [{"port": 3, "native": "IoT", "poe": None}]})
    assert call(api, "GET", "/switch-ports/switch") == {
        "name": "switch", "ports": [{"port": 3, "native": "IoT"}, {"port": 8, "label": "spare"}]}
    call(api, "PATCH", "/switch-ports/switch", json={"ports": [{"port": 8, "remove": True}]})
    call(api, "PATCH", "/switch-ports/switch", 422, json={"ports": [{"port": 8, "remove": True}]})
    assert "label" not in api.file.read_text()
    call(api, "DELETE", "/switch-ports/switch")


@pytest.mark.parametrize("name,fields", [
    ("nas", {"port": 3}),  # not a switch
    ("switch", {"port": 3, "native": "Nope"}),
    ("switch", {"port": 3, "tagged": ["Nope"]}),
    ("switch", {"port": 3, "native": "IoT", "tagged": ["IoT"]}),
    ("switch", {"port": 0}),
])
def test_edit_refused(api, name, fields):
    call(api, "PATCH", f"/switch-ports/{name}", 422, json={"ports": [fields]})
    assert not api.file.exists()


def test_references(api):
    call(api, "PATCH", "/switch-ports/switch", json={"ports": [{"port": 3, "native": "IoT", "tagged": "all"}]})
    assert "switch port set" in call(api, "DELETE", "/devices/switch", 422)["detail"]
    assert "switch port set" in call(api, "DELETE", "/vlans/IoT", 422)["detail"]


def test_live_ports(api):
    out = {p["port"]: p for p in call(api, "GET", "/live/ports", params={"switch": "switch"})}
    assert out[PC] == {"port": 3, "label": "Port3", "native": "LAN", "tagged": "none", "poe": True, "link": True,
                       "follows_profile": False, "protected": None}
    assert out[UPLINK]["protected"] == "it is the uplink of the switch"
    call(api, "GET", "/live/ports", 404, params={"switch": "nope"})
    call(api, "GET", "/live/ports", 422, params={"switch": "nas"})


def test_mcp(api):
    def tool(name, arguments):
        out = mcp_call(api, "tools/call", {"name": name, "arguments": arguments}).json()["result"]
        assert not out.get("isError"), out
        return out

    tool("set_switch_ports", {"name": "switch", "ports": [{"port": 3, "label": "PC"}]})
    assert 'label: "PC"' in api.file.read_text() and "native" not in api.file.read_text()
    tool("list_live_ports", {"switch": "switch"})
    tool("list_switch_ports", {})
    tool("delete_switch_ports", {"name": "switch"})
