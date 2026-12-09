"""Dependents (dhcp, firewall) resolve networks from the inventory's `vlans` the plan creates, else the controller."""
import pytest
from fakes import NETWORKS, FakeController

from omada_core import dhcp
from omada_core import firewall as fw
from omada_core.changes import DanglingReference, InventoryError
from omada_core.client import OmadaError
from omada_core.resource import RESOURCES_KEY, VLANS_KEY, ApplyContext, networks_for_plan, placeholder, resolve_id

LAB = {"id": 40, "name": "Lab", "dhcp_enabled": True, "dhcp_range_start": "198.51.100.50",
       "dhcp_range_end": "198.51.100.200"}
PLANNED = {RESOURCES_KEY: [VLANS_KEY]}  # a `vlans` resource is registered


class FakeVlans:
    """Stand-in for the future vlans resource: knows the ids of the controller's networks."""

    name = VLANS_KEY
    reads = (VLANS_KEY,)

    def ids(self, client):
        return {n["name"]: n["id"] for n in client.get_paged(dhcp.NETWORKS_PATH)}


def ctx_for(ctl, created=None):
    ctx = ApplyContext(ctl, [FakeVlans()])
    for name, obj_id in (created or {}).items():
        ctx.remember(VLANS_KEY, name, obj_id)
    return ctx


# -- the helper ---------------------------------------------------------------------------------------------

def test_inventory_vlans_are_ignored_without_a_vlans_resource():
    assert networks_for_plan(NETWORKS, {VLANS_KEY: [LAB]}) == NETWORKS
    assert networks_for_plan(NETWORKS, {VLANS_KEY: [LAB], RESOURCES_KEY: ["dhcp"]}) == NETWORKS


def test_missing_vlan_gets_a_placeholder_and_the_inventory_range():
    out = networks_for_plan(NETWORKS, {VLANS_KEY: [LAB], **PLANNED})
    assert out[:len(NETWORKS)] == NETWORKS
    (new,) = out[len(NETWORKS):]
    assert new["id"] == placeholder(VLANS_KEY, "Lab") == "new:vlans:Lab" and new["vlan"] == 40
    assert new["dhcpSettings"] == {"ipRangeStart": 3325256754, "ipRangeEnd": 3325256904}


def test_vlan_without_dhcp_has_no_range():
    off = {"id": 41, "name": "Off", "dhcp_enabled": False, "dhcp_range_start": "198.51.100.50",
           "dhcp_range_end": "198.51.100.200"}
    assert networks_for_plan([], {VLANS_KEY: [off], **PLANNED})[0]["dhcpSettings"] == {}


def test_existing_vlan_is_matched_by_id_and_found_by_both_names():
    out = networks_for_plan(NETWORKS, {VLANS_KEY: [{"id": 20, "name": "Things"}, {"id": 30, "name": "Guest"}],
                                       **PLANNED})
    assert [n["name"] for n in out] == ["LAN(Default)", "IoT", "Guest", "Things"]
    assert out[-1] == {**NETWORKS[1], "name": "Things"}  # same controller id, inventory name
    assert not any(str(n["id"]).startswith("new:") for n in out)


def test_resolve_id_uses_the_apply_context():
    ctl = FakeController()
    assert resolve_id("net-x", ctx_for(ctl)) == "net-x" and resolve_id(None, ctx_for(ctl)) is None
    assert resolve_id("new:vlans:Lab", ctx_for(ctl, {"Lab": "net-lab"})) == "net-lab"
    with pytest.raises(OmadaError, match="does not exist on the controller"):
        resolve_id("new:vlans:Lab", ctx_for(ctl))


# -- dhcp ---------------------------------------------------------------------------------------------------

def device_inv(**extra):
    return {"devices": [{"name": "cam", "mac": "AA-BB-CC-DD-EE-09", "network": "Lab", "ip": "198.51.100.60"}],
            VLANS_KEY: [LAB], **extra}


def test_dhcp_plans_a_reservation_on_a_vlan_created_by_the_plan():
    ctl = FakeController()
    (c,), _ = dhcp.Reservations().plan(ctl, device_inv(**PLANNED), {}, True)
    assert c.action == "create" and c.payload["netId"] == "new:vlans:Lab"
    assert (c.payload["ipStart"], c.payload["ipEnd"]) == (3325256754, 3325256904)
    dhcp.Reservations().apply(ctl, [c], ctx_for(ctl, {"Lab": "net-lab"}))
    (call,) = [x for x in ctl.calls if x[0] == "POST"]
    assert call[2]["netId"] == "net-lab" and c.payload["netId"] == "new:vlans:Lab"  # the plan is not modified


def test_dhcp_apply_fails_when_the_vlan_was_not_created():
    ctl = FakeController()
    (c,), _ = dhcp.Reservations().plan(ctl, device_inv(**PLANNED), {}, True)
    with pytest.raises(OmadaError, match="vlans 'Lab' does not exist"):
        dhcp.Reservations().apply(ctl, [c], ctx_for(ctl))
    assert not [x for x in ctl.calls if x[0] == "POST"]


def test_dhcp_without_a_vlans_resource_still_asks_the_controller_only():
    with pytest.raises(InventoryError, match="not found on the controller"):
        dhcp.Reservations().plan(FakeController(), device_inv(), {}, True)


def test_dhcp_controller_network_wins_over_the_inventory():
    inv = {"devices": [{"name": "cam", "mac": "AA-BB-CC-DD-EE-09", "network": "IoT", "ip": "198.51.100.60"}],
           VLANS_KEY: [{"id": 20, "name": "IoT"}], **PLANNED}
    (c,), _ = dhcp.Reservations().plan(FakeController(), inv, {}, True)
    assert c.payload["netId"] == "net-iot"


def test_dhcp_reads_the_vlans():
    assert VLANS_KEY in dhcp.Reservations.reads


# -- firewall -----------------------------------------------------------------------------------------------

def acl_inv(**extra):
    rule = {"name": "Lab-to-IoT", "acl_type": "gateway", "action": "deny", "source_vlans": [40],
            "destination_networks": ["IoT"]}
    return {fw.KEY: [rule], VLANS_KEY: [LAB], **extra}


def test_firewall_plans_a_rule_on_a_vlan_created_by_the_plan():
    ctl = FakeController()
    changes, _ = fw.AclRules().plan(ctl, acl_inv(**PLANNED), {}, True)
    (c,) = [c for c in changes if c.action == "create"]
    assert c.payload["sourceIds"] == ["new:vlans:Lab"] and c.payload["destinationIds"] == ["net-iot"]
    body = fw._resolve(c.payload, ctx_for(ctl, {"Lab": "net-lab"}))
    assert body["sourceIds"] == ["net-lab"] and body["destinationIds"] == ["net-iot"]
    with pytest.raises(OmadaError, match="does not exist"):
        fw._resolve(c.payload, ctx_for(ctl))


def test_firewall_unknown_vlan_without_a_vlans_resource_is_an_error_at_plan_time():
    with pytest.raises(DanglingReference, match="source VLAN 40 not found on the controller"):
        fw.AclRules().plan(FakeController(), acl_inv(), {}, True)


def test_firewall_reads_the_vlans():
    assert VLANS_KEY in fw.AclRules.reads
