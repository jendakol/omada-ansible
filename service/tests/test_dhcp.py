import pytest
from conftest import git
from fakes import NETWORKS, FakeController, live_reservation, live_rule
from test_service import ADMIN as H, mcp_call

from omada_core import dhcp
from omada_core.changes import ApplyError, InventoryError
from omada_core.engine import Engine
from omada_core.gitops import Git

NETS = dhcp.network_map(NETWORKS)
DEVICES_YAML = """\
---
devices:
  - name: server
    mac: "AA-BB-CC-DD-EE-01"
    network: "LAN"
    type: wired
    ip: "192.0.2.10"
    description: "Server"
  - name: nas
    mac: "aa:bb:cc:dd:ee:02"
    network: "LAN"
    type: wired
    ip: "192.0.2.20"
    hostname: "nas-box"
  - name: phone
    mac: "AA-BB-CC-DD-EE-03"
    type: wifi
"""
IN_SYNC = [live_reservation("AA-BB-CC-DD-EE-01", "192.0.2.10", "server", desc="Server"),
           live_reservation("AA-BB-CC-DD-EE-02", "192.0.2.20", "nas-box")]
PF = [live_rule("web", "443"), live_rule("ssh", "29", fwd="22")]


def dev(name, **kw):
    return {"name": name, "mac": kw.pop("mac", "AA-BB-CC-DD-EE-09"), **kw}


@pytest.fixture
def repo_dev(repo):
    (repo["inv"] / "group_vars/all/infra_devices.yml").write_text(DEVICES_YAML)
    git(repo["root"], "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-am", "devices")
    return repo


def engine(repo, ctl):
    return Engine(str(repo["inv"]), guards={"port_forward": {"allowed_external_ports": ["443", "29"]}},
                  git=Git(str(repo["inv"]), "omada-api", "a@example.invalid"), client_factory=ctl)


def changes(plan):
    return [(c["resource"], c["action"], c["name"]) for c in plan["changes"]]


def test_payload_mapping():
    devices = [dev("srv", mac="aa:bb:cc:dd:ee:01", network="LAN", ip="192.0.2.10", description="Server"),
               dev("cam", mac="AA-BB-CC-DD-EE-02", network="IoT", ip="198.51.100.5", hostname="cam-1"),
               dev("laptop", mac="AA-BB-CC-DD-EE-03", network="LAN"),  # no ip: no reservation
               dev("tv", mac="AA-BB-CC-DD-EE-04", ip="192.0.2.30")]    # no network: no reservation
    srv, cam = dhcp.desired_state(devices, None, NETS)
    assert srv == {"_device": "srv", "netId": "net-lan", "mac": "AA-BB-CC-DD-EE-01", "clientName": "srv",
                   "ip": "192.0.2.10", "ipStart": 3221225985, "ipEnd": 3221226238, "description": "Server",
                   "status": True, "options": []}
    assert (cam["netId"], cam["clientName"], cam["description"]) == ("net-iot", "cam-1", "")


def test_manual_map_replaces_generated_list_per_network():
    devices = [dev("a", mac="AA-BB-CC-DD-EE-01", network="LAN", ip="192.0.2.10"),
               dev("b", mac="AA-BB-CC-DD-EE-02", network="IoT", ip="198.51.100.5"),
               dev("c", mac="AA-BB-CC-DD-EE-03")]
    manual = {"LAN": [{"device": "c", "ip": "192.0.2.50", "enabled": False, "description": "manual"}]}
    got = {d["_device"]: d for d in dhcp.desired_state(devices, manual, NETS)}
    assert sorted(got) == ["b", "c"]
    assert (got["c"]["status"], got["c"]["description"]) == (False, "manual")


@pytest.mark.parametrize("devices, manual, nets, error", [
    ([dev("a", mac="AA-BB", network="LAN", ip="192.0.2.1")], None, NETS, "invalid MAC"),
    ([dev("a", network="LAN", ip="192.0.2.300")], None, NETS, "invalid IPv4"),
    ([dev("a", network="LAN", ip="192.0.2.1"), dev("a", mac="AA-BB-CC-DD-EE-08")], None, NETS, "defined twice"),
    ([dev("a", network="LAN", ip="192.0.2.1"), dev("b", network="IoT", ip="198.51.100.1")], None, NETS,
     "MAC already reserved for 'a'"),
    ([dev("a", network="LAN", ip="192.0.2.1"), dev("b", mac="AA-BB-CC-DD-EE-08", network="LAN", ip="192.0.2.1")],
     None, NETS, "already reserved"),
    ([], {"LAN": [{"device": "ghost", "ip": "192.0.2.1"}]}, NETS, "unknown device"),
    ([], ["not", "a", "map"], NETS, "must map network names"),
    ([dev("a", network="Nope", ip="192.0.2.1")], None, NETS, r"network of device\(s\) 'a' not found on the controller"),
    ([dev("a", network="Guest", ip="192.0.2.1")], None, NETS, "no DHCP range"),
])
def test_invalid_inventory(devices, manual, nets, error):
    with pytest.raises(InventoryError, match=error):
        dhcp.desired_state(devices, manual, nets)


def test_offline_check_skips_network_lookup():
    assert dhcp.Reservations().check({"devices": [dev("a", network="Nope", ip="192.0.2.1")]}, {}) == []


def test_diff_matches_like_the_role():
    want = dhcp.desired_state([dev("a", network="LAN", ip="192.0.2.10", hostname="Host")], None, NETS)
    live = [live_reservation("aa:bb:cc:dd:ee:09", "192.0.2.10", "host")]  # case and MAC format differ
    assert dhcp.diff(want, live, cleanup=True) == []
    live[0]["description"] = "changed by hand"
    (c,) = dhcp.diff(want, live, cleanup=True)
    assert (c.action, c.id, c.fields) == ("update", "AA-BB-CC-DD-EE-09", {"description": ["changed by hand", ""]})


def test_ip_change_is_recreate_with_cleanup_and_update_without():
    want = dhcp.desired_state([dev("a", network="LAN", ip="192.0.2.11")], None, NETS)
    live = [live_reservation("AA-BB-CC-DD-EE-09", "192.0.2.10", "a")]
    assert [c.action for c in dhcp.diff(want, live, cleanup=True)] == ["delete", "create"]
    assert [(c.action, list(c.fields)) for c in dhcp.diff(want, live, cleanup=False)] == [("update", ["ip"])]


def test_stale_reservations_deleted_only_with_cleanup_and_config():
    want = dhcp.desired_state([dev("a", network="LAN", ip="192.0.2.10")], None, NETS)
    live = [live_reservation("AA-BB-CC-DD-EE-09", "192.0.2.10", "a"),
            live_reservation("AA-BB-CC-DD-EE-0F", "192.0.2.99", "rogue")]
    assert [(c.action, c.name) for c in dhcp.diff(want, live, cleanup=True)] == [("delete", "rogue")]
    assert dhcp.diff(want, live, cleanup=False) == []
    assert dhcp.diff([], live, cleanup=True) == []


def test_no_reservations_no_controller_calls(repo):
    ctl = FakeController(PF, [live_reservation("AA-BB-CC-DD-EE-0F", "192.0.2.99", "x")])
    changes, _ = dhcp.Reservations().plan(ctl, {"devices": [dev("a")]}, {}, True)
    assert changes == [] and ctl.calls == []


def test_engine_device_lifecycle(repo_dev):
    ctl = FakeController(PF, IN_SYNC)
    e = engine(repo_dev, ctl)
    assert e.plan()["changes"] == []
    r = e.upsert("devices", "phone", {"network": "IoT", "ip": "198.51.100.7"})
    assert r["item"] == {"name": "phone", "mac": "AA-BB-CC-DD-EE-03", "type": "wifi", "network": "IoT",
                         "ip": "198.51.100.7"}
    e.upsert("devices", "printer", {"mac": "AA-BB-CC-DD-EE-04", "network": "LAN", "ip": "192.0.2.40",
                                    "type": "wired"})
    text = (repo_dev["inv"] / "group_vars/all/infra_devices.yml").read_text()
    assert text.endswith('- name: "printer"\n    mac: "AA-BB-CC-DD-EE-04"\n    network: "LAN"\n'
                         '    type: wired\n    ip: "192.0.2.40"\n')
    plan = e.plan()
    assert sorted(changes(plan)) == [("dhcp", "create", "phone"), ("dhcp", "create", "printer")]
    e.apply(plan["id"])
    assert e.plan()["changes"] == []
    assert git(repo_dev["root"], "log", "-1", "--format=%s").strip() == "omada: dhcp create printer, create phone"

    e.upsert("devices", "phone", {"ip": None})
    e.delete("devices", "printer")
    plan = e.plan()
    assert sorted(changes(plan)) == [("dhcp", "delete", "phone"), ("dhcp", "delete", "printer")]
    e.apply(plan["id"])
    assert sorted(r["mac"] for r in ctl.reservations) == ["AA-BB-CC-DD-EE-01", "AA-BB-CC-DD-EE-02"]


def test_ip_swap_between_devices(repo_dev):
    ctl = FakeController(PF, IN_SYNC)
    e = engine(repo_dev, ctl)
    e.upsert("devices", "nas", {"ip": "192.0.2.10"})  # half-way: accepted as an edit, refused by plan
    with pytest.raises(InventoryError, match="already reserved"):
        e.plan()
    e.upsert("devices", "server", {"ip": "192.0.2.20"})
    plan = e.plan()
    assert sorted(changes(plan)) == [("dhcp", "create", "nas"), ("dhcp", "create", "server"),
                                     ("dhcp", "delete", "nas"), ("dhcp", "delete", "server"),
                                     ("port_forward", "update", "ssh"), ("port_forward", "update", "web")]
    e.apply(plan["id"])
    assert {r["clientName"]: r["ip"] for r in ctl.reservations} == {"server": "192.0.2.20", "nas-box": "192.0.2.10"}
    assert e.plan()["changes"] == []


def test_failed_create_after_delete_is_reported(repo_dev):
    ctl = FakeController(PF, IN_SYNC)
    ctl.reservations[0]["ip"] = "192.0.2.11"  # server must be recreated at .10
    ctl.fail.add(("POST", "AA-BB-CC-DD-EE-01"))
    e = engine(repo_dev, ctl)
    plan = e.plan()
    assert changes(plan) == [("dhcp", "delete", "server"), ("dhcp", "create", "server")]
    with pytest.raises(ApplyError, match="create server failed: .*already applied: delete server"):
        e.apply(plan["id"])


def test_device_used_by_port_forward_cannot_be_deleted(repo_dev):
    e = engine(repo_dev, FakeController(PF, IN_SYNC))
    with pytest.raises(InventoryError, match="device 'server' is still referenced by port forward 'web'"):
        e.delete("devices", "server")


def test_rest_normalizes_and_validates(client):
    r = client.patch("/api/v1/devices/cam", headers=H, json={"mac": "aa:bb:cc:dd:ee:0a", "network": "IoT",
                                                            "ip": "198.51.100.9"})
    assert r.status_code == 200 and r.json()["item"]["mac"] == "AA-BB-CC-DD-EE-0A"
    assert client.get("/api/v1/devices/cam", headers=H).json()["ip"] == "198.51.100.9"
    assert client.patch("/api/v1/devices/cam", headers=H, json={"mac": "nope"}).status_code == 422
    assert client.patch("/api/v1/devices/cam", headers=H, json={"ip": "198.51.100.300"}).status_code == 422
    assert client.patch("/api/v1/devices/cam", headers=H, json={"vlan": "IoT"}).status_code == 422
    plan = client.post("/api/v1/plan", headers=H).json()
    assert [(c["action"], c["name"], c["id"]) for c in plan["changes"]] == [("create", "cam", "AA-BB-CC-DD-EE-0A")]


def test_mcp_set_device(client):
    def call(tool, args):
        return mcp_call(client, "tools/call", {"name": tool, "arguments": args}).json()["result"]

    res = call("set_device", {"name": "cam", "mac": "AA-BB-CC-DD-EE-0A", "network": "IoT", "ip": "198.51.100.9"})
    assert not res["isError"], res
    res = call("set_device", {"name": "cam", "remove": ["ip"]})
    assert not res["isError"], res
    assert [d for d in call("list_devices", {})["structuredContent"]["result"] if d["name"] == "cam"] == \
        [{"name": "cam", "mac": "AA-BB-CC-DD-EE-0A", "network": "IoT"}]
    res = call("set_device", {"name": "cam", "mac": "bad"})
    assert res["isError"] and "invalid MAC" in res["content"][0]["text"]
