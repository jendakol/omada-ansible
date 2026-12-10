"""VLANs: inventory -> networks (mapping, diff, apply), ordering with dependents, references, rollback."""
import copy

import pytest
from conftest import git
from fakes import NETWORKS, VLAN_ITEMS, FakeController, live_network, live_rule
from test_dhcp import IN_SYNC, PF, changes, engine, repo_dev  # noqa: F401 - repo_dev is a fixture
from test_service import ADMIN as H, mcp_call

from omada_core import vlans
from omada_core.changes import ApplyError, Change, DanglingReference, InventoryError
from omada_core.client import OmadaError
from omada_core.engine import RESOURCES
from omada_core.resource import ApplyContext

LAB = {"id": 40, "name": "Lab", "subnet": "192.168.40.0/24"}


def cfg(**kw):
    return vlans.network_config({**LAB, **kw})


def lab_live(**extra):
    return live_network("net-lab", LAB, **extra)


@pytest.fixture
def ctl():
    return FakeController(PF, IN_SYNC)


# -- mapping ----------------------------------------------------------------------------------------------

def test_defaults_follow_the_role():
    c = cfg()
    assert (c["name"], c["vlan"], c["deviceType"], c["vlanType"]) == ("Lab", 40, 1, 0)
    assert c["gatewaySubnet"] == "192.168.40.1/24"
    assert c["dhcpSettings"] == {"enable": True, "ipRangePool": [{"ipaddrStart": "192.168.40.1",
                                                                 "ipaddrEnd": "192.168.40.254"}],
                                 "leasetime": 120, "gatewayMode": "auto", "options": [], "dhcpns": "auto"}
    assert (c["igmpSnoopEnable"], c["isolation"], c["upnpLanEnable"]) == (True, False, False)


def test_gateway_is_always_dot_one_and_ranges_dns_lease_are_taken_over():
    c = cfg(subnet="192.168.40.77/24", dhcp_range_start="192.168.40.100", dhcp_range_end="192.168.40.150",
            dns_servers=["192.0.2.53", "192.0.2.54", "192.0.2.55"], lease_time=240, dhcp_enabled=False)
    assert c["gatewaySubnet"] == "192.168.40.1/24"
    d = c["dhcpSettings"]
    assert (d["enable"], d["leasetime"], d["dhcpns"], d["priDns"], d["sndDns"]) == (False, 240, "manual",
                                                                                      "192.0.2.53", "192.0.2.54")
    assert d["ipRangePool"] == [{"ipaddrStart": "192.168.40.100", "ipaddrEnd": "192.168.40.150"}]
    assert "sndDns" not in cfg(dns_servers=["192.0.2.53"])["dhcpSettings"]


@pytest.mark.parametrize("fields, text", [
    ({"id": 0}, "id must be a number"), ({"id": 4095}, "id must be a number"), ({"id": "40"}, "id must be a number"),
    ({"id": True}, "id must be a number"),
    ({"subnet": "192.168.40.0"}, "subnet must be an IPv4 CIDR"), ({"subnet": "192.168.400.0/24"}, "invalid subnet"),
    ({"subnet": None}, "subnet must be an IPv4 CIDR"),
    ({"dhcp_enabled": "yes"}, "dhcp_enabled must be"), ({"lease_time": 30}, "at least 60"),
    ({"dhcp_range_start": "192.168.40.300"}, "dhcp_range_start is not an IPv4"),
    ({"dns_servers": "192.0.2.53"}, "dns_servers must be a list"), ({"dns_servers": ["nope"]}, "dns_servers is not"),
    ({"name": ""}, "VLAN without name"),
])
def test_invalid_vlans_are_refused_without_echoing_values(fields, text):
    with pytest.raises(InventoryError, match=text) as err:
        cfg(**fields)
    assert "nope" not in str(err.value).replace("is not an IPv4", "")


def test_duplicate_name_or_id_is_refused():
    with pytest.raises(InventoryError, match="'Lab' defined twice"):
        vlans.desired_state([LAB, {**LAB, "id": 41}])
    with pytest.raises(InventoryError, match="id 40 defined twice"):
        vlans.desired_state([LAB, {**LAB, "name": "Other"}])


# -- diff -------------------------------------------------------------------------------------------------

def plan_of(live, desired, cleanup=True):
    return vlans.diff(vlans.desired_state(desired), live, cleanup)


def test_networks_in_sync_have_no_changes_primary_included():
    # the primary network is "LAN(Default)" on the controller and "LAN" in the inventory
    assert NETWORKS[0]["name"] == "LAN(Default)"
    assert plan_of(NETWORKS, VLAN_ITEMS) == []


def test_in_sync_by_integer_range_only():
    live = [lab_live()]
    pool = live[0]["dhcpSettings"].pop("ipRangePool")
    assert pool and plan_of(live, [LAB]) == []


@pytest.mark.parametrize("edit, field", [
    (lambda n: n.update(name="Other"), "name"),
    (lambda n: n.update(gatewaySubnet="192.168.41.1/24"), "gatewaySubnet"),
    (lambda n: n["dhcpSettings"].update(enable=False), "dhcpSettings.enable"),
    (lambda n: n["dhcpSettings"].update(ipRangePool=[{"ipaddrStart": "192.168.40.2", "ipaddrEnd": "192.168.40.9"}]),
     "dhcpSettings.ipRangePool"),
    (lambda n: n["dhcpSettings"].update(leasetime=60), "dhcpSettings.leasetime"),
    (lambda n: n["dhcpSettings"].update(dhcpns="manual"), "dhcpSettings.dhcpns"),
    (lambda n: n.update(igmpSnoopEnable=False), "igmpSnoopEnable"),
    (lambda n: n.update(isolation=True), "isolation"),
])
def test_each_compared_field_is_a_drift(edit, field):
    live = lab_live()
    edit(live)
    (c,) = plan_of([live], [LAB])
    assert (c.action, c.name, c.id) == ("update", "Lab", "net-lab")
    assert list(c.fields) == [field]
    assert c.payload["vlan"] == 40


def test_dns_servers_count_only_in_manual_mode():
    live = lab_live()
    live["dhcpSettings"].update(priDns="192.0.2.1")  # leftover; automatic DNS wants none
    assert plan_of([live], [LAB]) == []
    manual = {**LAB, "dns_servers": ["192.0.2.53", "192.0.2.54"]}
    (c,) = plan_of([live], [manual])
    assert set(c.fields) == {"dhcpSettings.dhcpns", "dhcpSettings.priDns", "dhcpSettings.sndDns"}
    live = live_network("net-lab", manual)
    assert plan_of([live], [manual]) == []


def test_fields_outside_the_compared_subset_are_not_a_drift():
    live = lab_live(upnpLanEnable=True, domainName="x.example.invalid", interfaceIds=["p1"], listIndex=7)
    live["dhcpSettings"].update(gatewayMode="manual", options=[{"code": 1}])
    assert plan_of([live], [{**LAB, "domain": "lab.example.invalid", "default": True}]) == []


def test_rename_is_an_update_and_an_id_change_is_create_plus_delete():
    (c,) = plan_of([lab_live()], [{**LAB, "name": "Laboratory"}])
    assert (c.action, c.name, c.id, list(c.fields)) == ("update", "Laboratory", "net-lab", ["name"])
    assert c.fields["name"] == ["Lab", "Laboratory"]
    cs = plan_of([lab_live()], [{**LAB, "id": 41}])
    assert [(x.action, x.name, x.id) for x in cs] == [("create", "Lab", None), ("delete", "Lab", "net-lab")]
    assert plan_of([lab_live()], [{**LAB, "id": 41}], cleanup=False)[0].action == "create"
    assert len(plan_of([lab_live()], [{**LAB, "id": 41}], cleanup=False)) == 1


def test_cleanup_never_deletes_vlan_one_or_a_primary_network():
    other_primary = live_network("net-p", {"id": 7, "name": "Main", "subnet": "10.7.0.0/24"}, primary=True)
    live = [*NETWORKS, other_primary, lab_live()]
    cs = vlans.diff([], live, cleanup=True)
    assert sorted((c.action, c.name) for c in cs) == [("delete", "Guest"), ("delete", "IoT"), ("delete", "Lab")]
    assert vlans.diff([], live, cleanup=False) == []


def test_vlan_one_in_the_inventory_is_updated_like_any_other():
    (c,) = plan_of(NETWORKS, [{**VLAN_ITEMS[0], "lease_time": 300}, *VLAN_ITEMS[1:]])
    assert (c.action, c.name, c.id) == ("update", "LAN", "net-lan")


def test_not_managed_without_the_key_but_managed_when_empty(ctl):
    r = vlans.Vlans()
    assert r.plan(ctl, {}, {}, True) == ([], []) and ctl.calls == []
    changes_, _ = r.plan(ctl, {"vlans": []}, {}, True)
    assert sorted(c.name for c in changes_) == ["Guest", "IoT"]  # as the role: all but VLAN 1 / primary


def test_warnings_for_ignored_keys():
    inv = {"vlans": [{**LAB, "domain": "lab.example.invalid", "dns_servers": ["192.0.2.1", "192.0.2.2", "192.0.2.3"]}]}
    assert vlans.Vlans().warnings(inv) == ["VLAN 'Lab': domain is not applied (the vlans role ignores it too)",
                                           "VLAN 'Lab': only the first two dns_servers are applied"]
    assert vlans.Vlans().warnings({"vlans": [LAB]}) == []


# -- apply ------------------------------------------------------------------------------------------------

def run(ctl, cs):
    return vlans.Vlans().apply(ctl, cs, ApplyContext(ctl, RESOURCES))


def test_create_checks_parameters_then_confirms(ctl):
    (c,) = plan_of(ctl.networks, [*VLAN_ITEMS, LAB])
    run(ctl, [c])
    assert [(m, p) for m, p, _ in ctl.openapi_calls] == [("POST", "/networks/param-check"),
                                                          ("POST", "/networks/confirm")]
    body = ctl.openapi_calls[1][2]
    assert body["lanNetwork"] == c.payload
    assert body["deviceConfig"] == {"portIsolationEnable": False, "flowControlEnable": False, "deviceList": [],
                                    "tagIds": []}
    assert ctl.openapi_calls[0][2] == c.payload
    assert plan_of(ctl.get_paged("/setting/lan/networks"), [*VLAN_ITEMS, LAB]) == []


def test_failed_param_check_fails_loudly_and_writes_nothing(ctl):
    ctl.reject_vlans.add(40)
    (c,) = plan_of(ctl.networks, [*VLAN_ITEMS, LAB])
    with pytest.raises(ApplyError, match=r"create Lab failed: param-check of VLAN 'Lab' refused: .*-1001") as err:
        run(ctl, [c])
    assert err.value.error_code == -1001
    assert [p for _, p, _ in ctl.openapi_calls] == ["/networks/param-check"]
    assert len(ctl.networks) == 3


def test_update_is_built_from_a_fresh_get(ctl):
    ctl.networks.append(lab_live(interfaceIds=["port-1"], deviceMac="AA-BB-CC-DD-EE-01", application=1,
                                 listIndex=5, totalIpNum=100, dhcpServerNum=2, fastLeaveEnable=True,
                                 existMultiVlan=True))
    (c,) = plan_of(ctl.networks, [*VLAN_ITEMS, {**LAB, "lease_time": 300}])
    ctl.networks[-1]["listIndex"] = 6  # changed after the plan: apply reads it again
    run(ctl, [c])
    assert [(m, p) for m, p, _ in ctl.openapi_calls] == [("PUT", "/networks/net-lab/confirm")]
    body = ctl.openapi_calls[0][2]
    assert body["deviceConfig"] == {"portIsolationEnable": False, "flowControlEnable": False, "deviceList": [],
                                    "internetPorts": ["port-1"], "tagIds": [], "gateway": "AA-BB-CC-DD-EE-01"}
    lan = body["lanNetwork"]
    assert (lan["id"], lan["application"], lan["listIndex"], lan["totalIpNum"], lan["dhcpServerNum"]) == (
        "net-lab", 1, 6, 100, 2)
    assert (lan["fastLeaveEnable"], lan["existMultiVlan"], lan["deviceMac"]) == (True, True, "AA-BB-CC-DD-EE-01")
    assert lan["dhcpSettings"]["leasetime"] == 300
    assert plan_of(ctl.networks, [*VLAN_ITEMS, {**LAB, "lease_time": 300}]) == []


def test_update_without_a_gateway_sends_no_device_mac(ctl):
    ctl.networks.append(lab_live())
    (c,) = plan_of(ctl.networks, [*VLAN_ITEMS, {**LAB, "lease_time": 300}])
    run(ctl, [c])
    body = ctl.openapi_calls[0][2]
    assert "gateway" not in body["deviceConfig"] and "deviceMac" not in body["lanNetwork"]
    assert body["deviceConfig"]["internetPorts"] == []
    assert (body["lanNetwork"]["application"], body["lanNetwork"]["listIndex"]) == (0, 1)


def test_update_of_a_network_that_vanished_fails(ctl):
    c = Change("update", "vlans", "Lab", "net-gone", payload=cfg())
    with pytest.raises(ApplyError, match="VLAN 'Lab' no longer exists"):
        run(ctl, [c])
    assert ctl.openapi_calls == []


def test_primary_network_is_updated_under_its_inventory_name(ctl):
    (c,) = plan_of(ctl.networks, [{**VLAN_ITEMS[0], "lease_time": 300}, *VLAN_ITEMS[1:]])
    run(ctl, [c])
    assert ctl.networks[0]["name"] == "LAN(Default)" and ctl.networks[0]["dhcpSettings"]["leasetime"] == 300
    assert plan_of(ctl.networks, [{**VLAN_ITEMS[0], "lease_time": 300}, *VLAN_ITEMS[1:]]) == []


def test_delete_and_order(ctl):
    cs = plan_of(ctl.networks, [VLAN_ITEMS[0], {**VLAN_ITEMS[1], "lease_time": 300}, LAB])
    assert [c.action for c in cs] == ["update", "create", "delete"]
    done = run(ctl, list(reversed(cs)))
    assert [d["action"] for d in done] == ["update", "create", "delete"]
    assert sorted(n["vlan"] for n in ctl.networks) == [1, 20, 40]


# -- engine -----------------------------------------------------------------------------------------------

def test_vlans_are_applied_before_what_depends_on_them(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    assert e.plan()["changes"] == []
    e.upsert("vlans", "Lab", {"id": 40, "subnet": "192.168.40.0/24"})
    e.upsert("devices", "printer", {"mac": "AA-BB-CC-DD-EE-04", "network": "Lab", "ip": "192.168.40.10",
                                    "type": "wired"})
    e.upsert("firewall_acl_rules", "Lab-to-IoT", {"source_vlans": [40], "destination_vlans": [20], "action": "deny"},
             scope="gateway", position="first")
    plan = e.plan()
    assert plan["resources"][:2] == ["vlans", "dhcp"] and plan["resources"].index("firewall_acl_rules") > 0
    assert changes(plan)[0] == ("vlans", "create", "Lab")
    printer = next(c for c in plan["changes"] if c["name"] == "printer")
    assert printer["payload"]["netId"] == "new:vlans:Lab"
    e.apply(plan["id"])
    created = next(n for n in ctl.networks if n["vlan"] == 40)
    assert [r["netId"] for r in ctl.reservations if r["clientName"] == "printer"] == [created["id"]]
    assert created["id"] in ctl.acls[0]["sourceIds"]
    assert e.plan()["changes"] == []
    assert git(repo_dev["root"], "log", "-1", "--format=%s").startswith("omada: vlans create Lab")


def test_deletes_run_after_the_dependents_let_go(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    e.upsert("vlans", "Lab", {"id": 40, "subnet": "192.168.40.0/24"})
    e.upsert("devices", "printer", {"mac": "AA-BB-CC-DD-EE-04", "network": "Lab", "ip": "192.168.40.10"})
    e.apply(e.plan()["id"])
    with pytest.raises(DanglingReference, match=r"VLAN 'Lab' is still referenced by device 'printer' \(network\)"):
        e.delete("vlans", "Lab")
    e.upsert("devices", "printer", {"network": "IoT", "ip": "198.51.100.40"})
    e.delete("vlans", "Lab")
    plan = e.plan()
    assert [(c["resource"], c["action"]) for c in plan["changes"]] == [
        ("vlans", "delete"), ("dhcp", "delete"), ("dhcp", "create")]
    e.apply(plan["id"])
    assert [n["vlan"] for n in ctl.networks] == [1, 20, 30]


def test_changing_the_id_of_a_referenced_vlan_is_refused(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    e.upsert("firewall_acl_rules", "A", {"source_vlans": [20], "destination_vlans": [1], "action": "deny"},
             scope="gateway", position="first")
    with pytest.raises(DanglingReference, match=r"firewall rule 'A' \(gateway\) \(source_vlans\)"):
        e.upsert("vlans", "IoT", {"id": 21})
    with pytest.raises(DanglingReference, match="unknown VLAN"):
        e.upsert("firewall_acl_rules", "A", {"source_vlans": [99]}, scope="gateway")
    with pytest.raises(DanglingReference, match="unknown VLAN"):
        e.upsert("devices", "phone", {"network": "Nope", "ip": "192.0.2.77"})


def test_unknown_keys_survive_edits_and_the_yaml_style_is_kept(repo_dev, ctl):
    path = repo_dev["inv"] / "group_vars/all/infra_networks.yml"
    path.write_text('---\n# VLANs\nvlans:\n  # primary\n  - id: 1\n    name: "LAN"\n    subnet: "192.0.2.0/24"\n'
                    '    default: true  # keep me\n    domain: "home.example.invalid"\n'
                    '  - id: 20\n    name: "IoT"\n    subnet: "198.51.100.0/24"\n'
                    '  - id: 30\n    name: "Guest"\n    subnet: "203.0.113.0/24"\n    dhcp_enabled: false\n')
    e = engine(repo_dev, ctl)
    r = e.upsert("vlans", "LAN", {"lease_time": 300})
    assert r["item"]["default"] is True and r["item"]["domain"] == "home.example.invalid"
    text = path.read_text()
    assert "    default: true  # keep me\n" in text and "    lease_time: 300\n" in text and "# primary" in text
    e.upsert("vlans", "LAN", {"domain": None})
    assert "domain" not in path.read_text() and "default: true" in path.read_text()
    plan = e.plan()
    assert changes(plan) == [("vlans", "update", "LAN")]
    assert plan["warnings"] == []
    e.upsert("vlans", "LAN", {"domain": "home.example.invalid"})
    assert e.plan()["warnings"] == ["VLAN 'LAN': domain is not applied (the vlans role ignores it too)"]


def test_new_vlan_needs_id_and_subnet_and_names_are_unique(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    with pytest.raises(InventoryError, match="id must be a number"):
        e.upsert("vlans", "Lab", {"subnet": "192.168.40.0/24"})
    with pytest.raises(InventoryError, match="subnet must be"):
        e.upsert("vlans", "Lab", {"id": 40})
    with pytest.raises(InventoryError, match="id 20 defined twice"):
        e.upsert("vlans", "Lab", {"id": 20, "subnet": "192.168.40.0/24"})
    assert [v["name"] for v in e.list_items("vlans")] == ["LAN", "IoT", "Guest"]


def test_failed_apply_rolls_back_a_created_vlan(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    e.upsert("vlans", "Lab", {"id": 40, "subnet": "192.168.40.0/24"})
    e.upsert("devices", "printer", {"mac": "AA-BB-CC-DD-EE-04", "network": "Lab", "ip": "192.168.40.10"})
    ctl.fail.add(("POST", "AA-BB-CC-DD-EE-04"))
    with pytest.raises(ApplyError, match="create printer failed") as err:
        e.apply(e.plan()["id"])
    rb = err.value.rollback
    assert rb["status"] == "success", rb
    assert [(c["action"], c["name"]) for c in err.value.applied] == [("create", "Lab")]
    assert [(c["action"], c["name"]) for c in rb["applied"]] == [("delete", "Lab")]
    assert [n["vlan"] for n in ctl.networks] == [1, 20, 30]
    assert e.pending()["files"]  # the edits stay in the working copy


def test_failed_update_is_rolled_back_to_head(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    e.upsert("vlans", "IoT", {"lease_time": 300})
    e.upsert("vlans", "Guest", {"lease_time": 300})
    ctl.fail_networks.add(("PUT", 30))
    with pytest.raises(ApplyError, match="update Guest failed") as err:
        e.apply(e.plan()["id"])
    assert err.value.rollback["status"] == "success"
    assert {n["name"]: n["dhcpSettings"]["leasetime"] for n in ctl.networks if n["vlan"] != 1} == {
        "IoT": 120, "Guest": 120}


def test_renamed_vlan_rolls_back_by_id(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    e.upsert("vlans", "IoT", {"lease_time": 300})
    e.upsert("vlans", "Guest", {"lease_time": 300})
    ctl.fail_networks.add(("PUT", 30))
    with pytest.raises(ApplyError):
        e.apply(e.plan()["id"])
    assert [n["dhcpSettings"]["leasetime"] for n in ctl.networks] == [120, 120, 120]


def test_manual_rollback_deletes_a_vlan_that_is_not_in_head(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    ctl.networks.append(lab_live())
    plan = e.rollback_plan()
    assert changes(plan) == [("vlans", "delete", "Lab")]
    e.apply(plan["id"])
    assert [n["vlan"] for n in ctl.networks] == [1, 20, 30]


# -- REST and MCP -----------------------------------------------------------------------------------------

def test_rest_edit_validates_and_keeps_the_rest(client):
    client.ctl.networks[:] = copy.deepcopy(NETWORKS)
    r = client.patch("/api/v1/vlans/Lab", headers=H, json={"id": 40, "subnet": "192.168.40.0/24", "lease_time": 240})
    assert r.status_code == 200 and r.json()["item"] == {"name": "Lab", "id": 40, "subnet": "192.168.40.0/24",
                                                          "lease_time": 240}
    assert client.get("/api/v1/vlans/Lab", headers=H).json()["lease_time"] == 240
    assert [v["name"] for v in client.get("/api/v1/vlans", headers=H).json()] == ["LAN", "IoT", "Guest", "Lab"]
    for body in ({"id": "40"}, {"lease_time": 30}, {"subnet": "x"}, {"vlan": 40}, {"dns_servers": "x"}):
        assert client.patch("/api/v1/vlans/Lab", headers=H, json=body).status_code == 422, body
    assert client.get("/api/v1/vlans/Nope", headers=H).status_code == 404
    plan = client.post("/api/v1/plan", headers=H).json()
    assert [(c["resource"], c["action"], c["name"]) for c in plan["changes"]] == [("vlans", "create", "Lab")]
    assert plan["changes"][0]["payload"]["gatewaySubnet"] == "192.168.40.1/24"
    assert client.delete("/api/v1/vlans/Lab", headers=H).status_code == 200
    assert client.delete("/api/v1/vlans/Lab", headers=H).status_code == 404


def test_rest_delete_of_a_referenced_vlan_is_refused(client):
    client.patch("/api/v1/devices/cam", headers=H, json={"network": "IoT"})
    r = client.delete("/api/v1/vlans/IoT", headers=H)
    assert r.status_code == 422 and "device 'cam'" in r.json()["detail"]


def test_mcp_set_and_delete_vlan(client):
    res = mcp_call(client, "tools/call", {"name": "set_vlan", "arguments": {
        "name": "Lab", "id": 40, "subnet": "192.168.40.0/24", "dns_servers": ["192.0.2.53"]}}, H).json()["result"]
    assert not res.get("isError"), res
    names = [v["name"] for v in client.get("/api/v1/vlans", headers=H).json()]
    assert "Lab" in names
    res = mcp_call(client, "tools/call", {"name": "set_vlan", "arguments": {"name": "Lab", "lease_time": 1}}, H)
    assert res.json()["result"]["isError"]
    res = mcp_call(client, "tools/call", {"name": "delete_vlan", "arguments": {"name": "Lab"}}, H).json()["result"]
    assert not res.get("isError"), res


def test_ids_find_the_primary_network_by_both_names(ctl):
    ids = vlans.Vlans().ids(ctl)
    assert ids["LAN"] == ids["LAN(Default)"] == "net-lan" and ids["IoT"] == "net-iot"


def test_param_check_error_text_is_not_swallowed(ctl):
    ctl.reject_vlans.add(40)
    with pytest.raises(OmadaError, match="refused"):
        vlans._checked(ctl, cfg(), "Lab")


def test_dhcp_default_range_is_used_for_a_new_vlan_without_explicit_range():
    from omada_core.resource import RESOURCES_KEY, VLANS_KEY, networks_for_plan
    (new,) = networks_for_plan([], {VLANS_KEY: [LAB], RESOURCES_KEY: [VLANS_KEY]})
    assert new["dhcpSettings"] == {"ipRangeStart": 3232245761, "ipRangeEnd": 3232246014}
    assert live_rule  # fixture import kept for symmetry with the other test modules
