"""Mapping/diff tests; must also pass on Python 3.8 (Ansible runner image)."""
import pytest
from fakes import WAN1, WAN2, WAN_RESULT, live_rule

from omada_core import port_forward as pf
from omada_core.changes import InventoryError

DEVICES = [{"name": "server", "ip": "192.0.2.10"}, {"name": "nas", "mac": "00:00:5e:00:53:01"}]
WAN = pf.WanInfo.from_api(WAN_RESULT)


def rule(**kw):
    r = {"name": "web", "enabled": True, "external_port": "443", "forward_device": "server",
         "forward_port": "443", "protocol": "tcp", "wan_interface": "WAN2"}
    r.update(kw)
    return r


def test_mapping_matches_former_ansible_role():
    p = pf.desired_payload(rule(), pf.device_ip_map(DEVICES), WAN)
    assert p == {"name": "web", "status": True, "externalPort": "443", "forwardIp": "192.0.2.10",
                 "forwardPort": "443", "protocol": 1, "dMZ": False, "from": 0,
                 "interfaceWanPortId": [WAN2], "virtualWanId": []}


@pytest.mark.parametrize("proto,num", [("tcp", 1), ("UDP", 2), ("both", 0), ("all", 0)])
def test_protocols(proto, num):
    assert pf.desired_payload(rule(protocol=proto), {"server": "192.0.2.10"}, WAN)["protocol"] == num


def test_wan_resolution_order():
    dev = {"server": "192.0.2.10"}
    assert pf.desired_payload(rule(wan_interfaces=["WAN1", "WAN2"]), dev, WAN)["interfaceWanPortId"] == [WAN1, WAN2]
    no_wan = rule()
    del no_wan["wan_interface"]
    assert pf.desired_payload(no_wan, dev, WAN)["interfaceWanPortId"] == [WAN1, WAN2]
    assert pf.desired_payload(dict(no_wan, interface_wan_port_ids=["x"]), dev, WAN)["interfaceWanPortId"] == ["x"]
    with pytest.raises(InventoryError, match="unknown WAN"):
        pf.desired_payload(rule(wan_interface="WAN9"), dev, WAN)


@pytest.mark.parametrize("bad", [
    {"forward_device": "nas"},          # device without ip
    {"forward_device": "missing"},
    {"external_port": "http"},
    {"forward_port": "123456"},
    {"protocol": "icmp"},
])
def test_invalid_rules(bad):
    with pytest.raises(InventoryError):
        pf.desired_state([rule(**bad)], DEVICES, WAN)


def test_duplicate_names_rejected():
    with pytest.raises(InventoryError, match="twice"):
        pf.desired_state([rule(), rule()], DEVICES, WAN)


def test_no_diff_when_equal_and_int_ports_in_yaml():
    desired = pf.desired_state([rule(external_port=443, forward_port=443)], DEVICES, WAN)
    assert pf.diff(desired, [live_rule("web", "443")], cleanup=True) == []


def test_wan_list_order_ignored():
    desired = pf.desired_state([rule(wan_interfaces=["WAN2", "WAN1"], wan_interface=None)], DEVICES, WAN)
    assert pf.diff(desired, [live_rule("web", "443", wans=(WAN1, WAN2))], cleanup=True) == []


def test_update_create_delete():
    desired = pf.desired_state([rule(forward_port="8443"), rule(name="ssh", external_port="29",
                                                               forward_port="22")], DEVICES, WAN)
    live = [live_rule("web", "443"), live_rule("old", "8080")]
    changes = pf.diff(desired, live, cleanup=True)
    assert [(c.action, c.name) for c in changes] == [("update", "web"), ("create", "ssh"), ("delete", "old")]
    assert changes[0].fields == {"forwardPort": ["443", "8443"]}
    assert changes[0].id == "id-web"
    assert [c.action for c in pf.diff(desired, live, cleanup=False)] == ["update", "create"]


def test_duplicate_live_names_are_cleaned():
    desired = pf.desired_state([rule()], DEVICES, WAN)
    live = [live_rule("web", "443"), live_rule("web", "443", obj_id="dup")]
    changes = pf.diff(desired, live, cleanup=True)
    assert [(c.action, c.id) for c in changes] == [("delete", "dup")]


def test_guard_allowlist():
    desired = pf.desired_state([rule(), rule(name="db", external_port="5433", forward_port="5432"),
                                rule(name="off", external_port="9999", enabled=False)], DEVICES, WAN)
    assert pf.guard_violations(desired, None) == []
    bad = pf.guard_violations(desired, [443, "80"])
    assert len(bad) == 1 and "5433" in bad[0]


def test_validate_rules_static():
    pf.validate_rules([rule(wan_interface="anything")], DEVICES)
    with pytest.raises(InventoryError, match="unknown key"):
        pf.validate_rules([rule(foo=1)], DEVICES)
    with pytest.raises(InventoryError, match="not both"):
        pf.validate_rules([rule(forward_ip="192.0.2.5")], DEVICES)


def test_apply_orders_deletes_last():
    from fakes import FakeController
    ctl = FakeController([live_rule("old", "8080")])
    desired = pf.desired_state([rule()], DEVICES, WAN)
    changes = pf.diff(desired, ctl.get_paged(pf.PATH), cleanup=True)
    pf.apply(ctl, list(reversed(changes)))
    assert [m for m, _, _ in ctl.calls] == ["POST", "DELETE"]
    assert [r["name"] for r in ctl.rules] == ["web"]
