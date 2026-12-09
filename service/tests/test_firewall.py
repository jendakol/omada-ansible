import importlib.util
import itertools
from pathlib import Path

import pytest
from ruamel.yaml import YAML
from conftest import git
from fakes import FakeController, live_acl, live_group, live_rule, stored_acl
from test_service import ADMIN as H, mcp_call

from omada_core import engine as eng
from omada_core import firewall as fw
from omada_core.changes import ApplyError, DanglingReference, InventoryError
from omada_core.engine import Engine, NotFoundError
from omada_core.gitops import Git
from omada_core.resource import ApplyContext

GROUPS_YAML = """\
---
ip_groups:
  - name: "Servers"
    devices: [server, nas]
  - name: "Public-DNS"
    addresses: ["198.51.100.53/32"]

ip_port_groups:
  - name: "Web"
    devices: [server]
    ports: [80, 443]
"""
FW_YAML = """\
---
# Firewall rules (test fixture)

firewall_acl_rules:
  # LAN to IoT
  - name: "Switch-Allow-LAN-to-IoT"
    acl_type: switch
    action: allow
    protocols: [tcp, udp]  # web and DNS
    source_type: network
    source_vlans: [1]
    destination_type: network
    destination_vlans: [20]

  # servers to the web services
  - name: "Switch-Servers-to-Web"
    acl_type: switch
    action: allow
    source_type: ip_group
    source_ip_groups: ["Servers"]
    destination_type: ip_group
    destination_ip_groups: ["Web"]
    mirror: false

  # guests stay out
  - name: "Block-Guest"
    acl_type: gateway
    action: deny
    source_vlans: [30]
    destination_vlans: [1, 20]
    direction:
      lan_to_lan: true
      lan_to_wan: false

  # the mirror of the first rule
  - name: "EAP-Allow-LAN-to-IoT"
    acl_type: eap
    action: allow
    protocols: [tcp, udp]
    source_vlans: [1]
    destination_vlans: [20]

  # internet
  - name: "Guest-to-DNS"
    acl_type: gateway
    action: allow
    source_vlans: [30]
    destination_type: ip_group
    destination_ip_groups: ["Public-DNS"]
    direction: {lan_to_lan: false, lan_to_wan: true}

# trailing comment
"""
DEVICES = [{"name": "server", "ip": "192.0.2.10"}, {"name": "nas", "ip": "192.0.2.20"}]
GROUPS = [live_group("Servers", [("192.0.2.10", 32, "Device: server"), ("192.0.2.20", 32, "Device: nas")],
                     group_id="g-srv"),
          live_group("Public-DNS", [("198.51.100.53", 32, "")], group_id="g-dns"),
          live_group("Web", [("192.0.2.10", 32, "Device: server")], ports=["80", "443"], group_id="g-web")]
PF = [live_rule("web", "443"), live_rule("ssh", "29", fwd="22")]
SW, EAP, GW = 1, 2, 0
_load = YAML(typ="safe", pure=True).load


@pytest.fixture
def repo_fw(repo):
    vars_dir = repo["inv"] / "group_vars/all"
    (vars_dir / "security_ip_groups.yml").write_text(GROUPS_YAML)
    (vars_dir / "security_firewall.yml").write_text(FW_YAML)
    git(repo["root"], "add", "net")
    git(repo["root"], "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "fw",
        "--", "net")
    return dict(repo, fw=vars_dir / "security_firewall.yml")


def engine(repo, ctl):
    return Engine(str(repo["inv"]), guards={"port_forward": {"allowed_external_ports": ["443", "29"]}},
                  git=Git(str(repo["inv"]), "omada-api", "a@example.invalid"), client_factory=ctl)


def synced(repo, **kw):
    """A controller holding the groups and every rule of the fixture, in order."""
    ctl = FakeController(PF, groups=GROUPS, **kw)
    e = engine(repo, ctl)
    res = fw.AclRules()
    changes, _ = res.plan(ctl, e._view(), {}, True)
    res.apply(ctl, changes, ApplyContext(ctl, eng.RESOURCES))
    ctl.calls.clear()
    return ctl


def changes(plan):
    return [(c["action"], c["name"]) for c in plan["changes"]]


def order(ctl, t):
    return [a["name"] for a in sorted((a for a in ctl.acls if a["type"] == t), key=lambda a: a["index"])]


def acl(ctl, t, name):
    return next(a for a in ctl.acls if (a["type"], a["name"]) == (t, name))


def yaml_names(repo):
    return [(r.get("acl_type", "gateway"), r["name"]) for r in _load(repo["fw"].read_text())["firewall_acl_rules"]]


# -- mapping (parity with the role) -------------------------------------------

FILTERS = Path(__file__).resolve().parents[2] / "playbooks/roles/omada_controller/filter_plugins/omada_filters.py"
EXAMPLES = FILTERS.parents[4] / "examples/inventories/example/group_vars/all"
TEST_INV = FILTERS.parents[4] / "tests/inventories/test/group_vars/all"


def _role():
    spec = importlib.util.spec_from_file_location("omada_filters", FILTERS)
    role = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(role)
    return role


@pytest.mark.skipif(not FILTERS.exists(), reason="the Ansible roles are not mounted (tests/check.sh)")
@pytest.mark.parametrize("rules_file, groups_file", [
    (EXAMPLES / "security_firewall.yml.example", EXAMPLES / "security_ip_groups.yml.example"),
    (TEST_INV / "security_firewall.yml", TEST_INV / "security_ip_groups.yml")])
def test_body_and_compare_match_the_role_filter(rules_file, groups_file):
    role = _role()
    groups = _load(groups_file.read_text())
    ctx = {"networks": [{"id": f"net-{v}", "name": f"VLAN{v}", "vlan": v} for v in (1, 10, 20, 30)],
           "groups": [{"name": g["name"], "type": t, "groupId": f"g-{t}-{g['name']}"}
                      for key, t in (("ip_groups", 0), ("ip_port_groups", 1)) for g in groups[key]],
           "ipgroup_any_id": "g-any"}
    extra = [{"name": "Mgmt", "acl_type": "gateway", "source_vlans": [10], "destination_type": "gateway_management"},
             {"name": "Wan", "acl_type": "gateway", "source_networks": ["VLAN20"],
              "direction": {"lan_to_wan": True, "lan_to_lan": False}, "enable_logging": True},
             {"name": "Ether", "acl_type": "switch", "protocols": [6, "icmp"], "source_vlans": [10],
              "destination_vlans": [20], "ether_type": {"enable": True, "value": "0800"}, "mirror": False},
             {"name": "Forced", "acl_type": "eap", "source_type": "ip_port_group", "source_ids": ["raw-id"],
              "destination_vlans": [20], "enabled": False}]
    rules = _load(rules_file.read_text())["firewall_acl_rules"] + extra
    for rule in rules:
        want = role.omada_acl_build(rule, ctx)
        assert not want["error"], want["error"]
        acl_type, body = fw.build(rule, ctx)
        assert (fw.ACL_TYPES[acl_type], body) == (want["type"], want["body"])
        live = stored_acl(body, "a-1", 1)
        assert fw.changed_fields(live, body) == {}
        assert role.omada_diff(live, body, role.ACL_WRITE_ONLY) == []
        live["protocols"] = live["protocols"] + [99]
        assert list(fw.changed_fields(live, body)) == ["protocols"] and role.omada_diff(live, body, role.ACL_WRITE_ONLY) == ["protocols"]


@pytest.mark.skipif(not FILTERS.exists(), reason="the Ansible roles are not mounted (tests/check.sh)")
def test_reorder_map_matches_the_role_filter():
    role = _role()
    for perm in itertools.permutations("ABCDE"):
        current = [{"id": n, "index": i + 1} for i, n in enumerate(perm)]
        for managed in ("ACE", "EDCBA", "BD", "A"):
            assert fw.reorder_map(current, list(managed)) == role.omada_acl_reorder(current, list(managed))


@pytest.mark.parametrize("rule, error", [
    ({"name": "x", "bidirectional": True}, "bidirectional: true is not supported"),
    ({"name": "x", "acl_type": "router"}, "unknown acl_type"),
    ({"name": "x", "action": "maybe"}, "unknown action"),
    ({"name": "x", "protocols": ["carrier-pigeon"]}, "unknown protocol"),
    ({"name": "x", "source_type": "mac"}, "unsupported source_type \\(supported"),
    ({"name": "x", "source_type": "gateway_management"}, "destination type only"),
    ({"name": "x", "source_vlans": [1], "source_ip_groups": ["Servers"]}, "needs source_type: ip_group"),
    ({"name": "x", "source_type": "ip_group"}, "needs source_ip_groups"),
    ({"name": "x", "source_type": "ip_group", "source_ip_groups": ["Servers"]}, "IP groups only for LAN-to-WAN"),
    ({"name": "x", "acl_type": "eap", "source_type": "ip_group", "source_ip_groups": ["Servers", "Web"]},
     "mixes IP groups and IP-Port groups"),
    ({"name": "x", "colour": "red"}, "unknown key"),
    ({"name": "x", "direction": {"inbound": True}}, "direction takes"),
    ({"name": "x", "mirror": "no"}, "mirror must be true or false"),
    ({"name": "x_reverse"}, "reserved"),
    ({"acl_type": "eap"}, "name is required"),
    ({"name": "x", "direction": {"lan_to_wan": True}}, "cannot both be true"),
    ({"name": "x", "protocols": [300]}, "unknown protocol"),
    ({"name": "x", "acl_type": "switch", "ether_type": {"enable": True}}, "ether_type takes"),
    ({"name": "x", "acl_type": "switch", "ether_type": {"enable": False, "value": "0x08"}}, "ether_type takes"),
    ({"name": "x", "acl_type": "switch", "ether_type": "0800"}, "ether_type takes"),
    ({"name": "x", "acl_type": "switch", "ether_type": {"enable": True, "value": "0800", "x": 1}}, "ether_type takes"),
    ({"name": "x", "acl_type": "switch", "binding_type": 2}, "binding_type must be 0 or 1"),
    ({"name": "x", "acl_type": "switch", "binding_type": 1}, "needs custom_acl_ports"),
    ({"name": "x", "acl_type": "switch", "custom_acl_ports": [[1]]}, "custom_acl_ports must be"),
    ({"name": "x", "acl_type": "switch", "custom_acl_ports": [{"a": {"b": 1}}]}, "custom_acl_ports must be"),
    ({"name": "x", "acl_type": "switch", "custom_acl_ports": "1"}, "custom_acl_ports must be"),
    ({"name": "x", "source_vlans": [1], "source_ids": ["g-srv"]}, "source_ids are used only"),
    ({"name": "x", "acl_type": "eap", "destination_type": "ip_address_group", "destination_ip_groups": ["Servers"],
      "destination_ids": ["g-srv"]}, "destination_ids are used only"),
])
def test_invalid_rules(rule, error):
    inv = _load(GROUPS_YAML) | {fw.KEY: [rule]}
    with pytest.raises(InventoryError, match=error):
        fw.AclRules().check(inv, {})


def test_duplicates_per_acl_type_only():
    rule = {"name": "dup", "source_vlans": [1], "destination_vlans": [20]}
    with pytest.raises(InventoryError, match="'dup' defined twice for acl_type eap"):
        fw.AclRules().check({fw.KEY: [dict(rule, acl_type="eap"), dict(rule, acl_type="EAP")]}, {})
    assert fw.AclRules().check({fw.KEY: [dict(rule, acl_type="eap"), dict(rule, acl_type="switch")]}, {}) == []


def test_unmanaged_inventory_makes_no_controller_calls():
    ctl = FakeController(acls=[live_acl("x", "eap", 1)])
    assert fw.AclRules().plan(ctl, {}, {}, True) == ([], [])
    assert ctl.calls == []
    changes_, _ = fw.AclRules().plan(ctl, {fw.KEY: []}, {}, True)  # an empty list deletes every rule (as the role)
    assert [(c.action, c.name) for c in changes_] == [("delete", "eap/x")]


# -- plan / apply ----------------------------------------------------------------

def test_create_all_in_order_then_in_sync(repo_fw):
    ctl = FakeController(PF, groups=GROUPS)
    e = engine(repo_fw, ctl)
    plan = e.plan()
    assert changes(plan) == [("create", "switch/Switch-Allow-LAN-to-IoT"), ("create", "switch/Switch-Servers-to-Web"),
                             ("create", "gateway/Block-Guest"), ("create", "eap/EAP-Allow-LAN-to-IoT"),
                             ("create", "gateway/Guest-to-DNS")]  # new rules land last, in order: no reorder
    body = plan["changes"][1]["payload"]
    assert (body["sourceType"], body["sourceIds"], body["destinationType"], body["destinationIds"]) == \
        (1, ["g-srv"], 2, ["g-web"])
    assert plan["changes"][4]["payload"]["destinationIds"] == ["g-dns"]
    assert plan["warnings"] == []
    e.apply(plan["id"])
    assert order(ctl, SW) == ["Switch-Allow-LAN-to-IoT", "Switch-Servers-to-Web"]
    assert order(ctl, GW) == ["Block-Guest", "Guest-to-DNS"]
    assert acl(ctl, GW, "Block-Guest")["destinationIds"] == ["net-lan", "net-iot"]
    assert e.plan()["changes"] == []
    assert not [c for c in ctl.calls if c[1] == fw.REORDER_PATH]


def test_in_sync_ignores_write_only_fields(repo_fw):
    ctl = synced(repo_fw)
    assert all(k not in a for a in ctl.acls for k in fw.WRITE_ONLY)
    assert engine(repo_fw, ctl).plan()["changes"] == []
    assert [c[0] for c in ctl.calls] == ["GET"] * len(ctl.calls)


@pytest.mark.parametrize("t, name, change, field", [
    (SW, "Switch-Allow-LAN-to-IoT", lambda a: a.update(status=False), "status"),
    (SW, "Switch-Allow-LAN-to-IoT", lambda a: a.update(policy=0), "policy"),
    (SW, "Switch-Allow-LAN-to-IoT", lambda a: a["protocols"].reverse(), "protocols"),  # order counts
    (SW, "Switch-Allow-LAN-to-IoT", lambda a: a.update(destinationIds=["net-off"]), "destinationIds"),
    (SW, "Switch-Allow-LAN-to-IoT", lambda a: a.update(syslog=True), "syslog"),
    (SW, "Switch-Allow-LAN-to-IoT", lambda a: a.update(etherType={"enable": True, "value": "0800"}), "etherType"),
    (SW, "Switch-Allow-LAN-to-IoT", lambda a: a.pop("stateMode"), "stateMode"),  # missing in GET = different
    (SW, "Switch-Servers-to-Web", lambda a: a.update(sourceIds=["g-dns"]), "sourceIds"),
    (SW, "Switch-Servers-to-Web", lambda a: a.update(destinationType=1), "destinationType"),
    (GW, "Block-Guest", lambda a: a["direction"].update(lanToWan=True), "direction"),
    (GW, "Block-Guest", lambda a: a["direction"].pop("wanInIds"), "direction"),
    (EAP, "EAP-Allow-LAN-to-IoT", lambda a: a.update(customAclPorts=["x"]), None),  # not sent for EAP: ignored
])
def test_drift_of_each_field(repo_fw, t, name, change, field):
    ctl = synced(repo_fw)
    change(acl(ctl, t, name))
    e = engine(repo_fw, ctl)
    plan = e.plan()
    if field is None:
        assert plan["changes"] == []
        return
    (c,) = plan["changes"]
    label = fw.label(fw.TYPE_NAMES[t], name)
    assert (c["action"], c["name"], c["id"], list(c["fields"])) == ("update", label, acl(ctl, t, name)["id"], [field])
    e.apply(plan["id"])
    put = [c for c in ctl.calls if c[0] == "PUT"]
    assert len(put) == 1 and set(fw.WRITE_ONLY) <= set(put[0][2])  # the full body
    assert e.plan()["changes"] == []


def test_reorder_around_an_unmanaged_rule(repo_fw):
    ctl = synced(repo_fw)
    rogue = live_acl("Rogue", "switch", 3, acl_id="acl-rogue")
    ctl.acls.append(rogue)
    for a in ctl.acls:  # controller order: Servers-to-Web, Rogue, LAN-to-IoT
        if a["type"] == SW:
            a["index"] = {"Switch-Servers-to-Web": 1, "Rogue": 2, "Switch-Allow-LAN-to-IoT": 3}[a["name"]]
    (repo_fw["inv"] / "group_vars/all/00_controller.yml").write_text(
        (repo_fw["inv"] / "group_vars/all/00_controller.yml").read_text().replace("cleanup: true", "cleanup: false"))
    e = engine(repo_fw, ctl)
    plan = e.plan()
    (c,) = plan["changes"]
    assert (c["action"], c["name"], c["payload"]) == \
        ("reorder", "switch", {"type": SW, "order": ["Switch-Allow-LAN-to-IoT", "Switch-Servers-to-Web"]})
    assert c["fields"]["order"] == {"from": ["Switch-Servers-to-Web", "Rogue", "Switch-Allow-LAN-to-IoT"],
                                    "to": ["Switch-Allow-LAN-to-IoT", "Rogue", "Switch-Servers-to-Web"]}
    e.apply(plan["id"])
    (call,) = [x for x in ctl.calls if x[1] == fw.REORDER_PATH]
    ids = {a["name"]: a["id"] for a in ctl.acls}
    assert call[2] == {"type": SW, "indexes": {ids["Switch-Allow-LAN-to-IoT"]: 1, ids["Switch-Servers-to-Web"]: 3}}
    assert order(ctl, SW) == ["Switch-Allow-LAN-to-IoT", "Rogue", "Switch-Servers-to-Web"]  # unmanaged keeps its slot
    assert e.plan()["changes"] == []


def test_reorder_then_cleanup_deletes_last(repo_fw):
    ctl = synced(repo_fw)
    ctl.acls.append(live_acl("Rogue", "switch", 2, acl_id="acl-rogue"))
    for a in ctl.acls:
        if a["type"] == SW:
            a["index"] = {"Switch-Servers-to-Web": 1, "Rogue": 2, "Switch-Allow-LAN-to-IoT": 3}[a["name"]]
    e = engine(repo_fw, ctl)
    plan = e.plan()
    assert changes(plan) == [("reorder", "switch"), ("delete", "switch/Rogue")]
    assert plan["changes"][0]["fields"]["order"]["to"] == ["Switch-Allow-LAN-to-IoT", "Switch-Servers-to-Web"]
    e.apply(plan["id"])
    writes = [(m, p) for m, p, _ in ctl.calls if m != "GET"]
    assert writes == [("POST", fw.REORDER_PATH), ("DELETE", f"{fw.PATH}/acl-rogue")]
    assert order(ctl, SW) == ["Switch-Allow-LAN-to-IoT", "Switch-Servers-to-Web"]


@pytest.mark.parametrize("position, yaml_switch, live_switch", [
    ("first", ["New", "Switch-Allow-LAN-to-IoT", "Switch-Servers-to-Web"], None),
    ("last", ["Switch-Allow-LAN-to-IoT", "Switch-Servers-to-Web", "New"], None),
    ("before:Switch-Servers-to-Web", ["Switch-Allow-LAN-to-IoT", "New", "Switch-Servers-to-Web"], None),
    ("after:Switch-Allow-LAN-to-IoT", ["Switch-Allow-LAN-to-IoT", "New", "Switch-Servers-to-Web"], None),
])
def test_new_rule_positions(repo_fw, position, yaml_switch, live_switch):
    ctl = synced(repo_fw)
    e = engine(repo_fw, ctl)
    r = e.upsert(fw.KEY, "New", {"action": "deny", "source_vlans": [20], "destination_vlans": [1], "mirror": False},
                 scope="switch", position=position)
    assert r["action"] == "created" and r["item"]["acl_type"] == "switch"
    assert [n for t, n in yaml_names(repo_fw) if t == "switch"] == yaml_switch
    assert "position" not in repo_fw["fw"].read_text()
    plan = e.plan()
    expected = [("create", "switch/New")] + ([] if position == "last" else [("reorder", "switch")])
    assert changes(plan) == expected
    e.apply(plan["id"])
    assert order(ctl, SW) == yaml_switch
    assert e.plan()["changes"] == []


def test_new_rule_into_an_empty_type_and_position_errors(repo_fw):
    e = engine(repo_fw, synced(repo_fw))
    with pytest.raises(InventoryError, match="position is required"):
        e.upsert(fw.KEY, "New", {"source_vlans": [1]}, scope="eap")
    with pytest.raises(InventoryError, match="position must be"):
        e.upsert(fw.KEY, "New", {"source_vlans": [1]}, scope="eap", position="top")
    with pytest.raises(InventoryError, match="unknown firewall rule with acl_type eap$"):
        e.upsert(fw.KEY, "New", {"source_vlans": [1]}, scope="eap", position="before:Switch-Servers-to-Web")
    with pytest.raises(InventoryError, match="acl_type is required"):
        e.upsert(fw.KEY, "New", {"source_vlans": [1]}, position="first")
    with pytest.raises(InventoryError, match="acl_type cannot be changed"):
        e.upsert(fw.KEY, "Block-Guest", {"acl_type": "switch"}, scope="gateway")
    e.delete(fw.KEY, "EAP-Allow-LAN-to-IoT", scope="eap")
    e.upsert(fw.KEY, "New", {"source_vlans": [1], "destination_vlans": [20], "mirror": False}, scope="EAP",
             position="first")
    assert yaml_names(repo_fw)[-1] == ("eap", "New")  # no eap rule left: appended


def test_move_edits_the_order_and_keeps_comments(repo_fw):
    ctl = synced(repo_fw)
    e = engine(repo_fw, ctl)
    assert e.move(fw.KEY, "Switch-Allow-LAN-to-IoT", "last", scope="switch")["action"] == "moved"
    text = repo_fw["fw"].read_text()
    assert [n for t, n in yaml_names(repo_fw) if t == "switch"] == ["Switch-Servers-to-Web", "Switch-Allow-LAN-to-IoT"]
    assert yaml_names(repo_fw)[0] == ("switch", "Switch-Servers-to-Web")
    # the comment block above a rule moves with it, eol comments stay on their line
    assert '  # servers to the web services\n  - name: "Switch-Servers-to-Web"' in text
    assert ('\n  # LAN to IoT\n  - name: "Switch-Allow-LAN-to-IoT"\n    acl_type: switch\n    action: allow\n'
            '    protocols: [tcp, udp]  # web and DNS\n') in text
    assert text.endswith("\n# trailing comment\n") and text.count("#") == FW_YAML.count("#")
    plan = e.plan()
    assert changes(plan) == [("reorder", "switch")]
    e.apply(plan["id"])
    assert order(ctl, SW) == ["Switch-Servers-to-Web", "Switch-Allow-LAN-to-IoT"]
    # back to the first place: the original file again
    e.move(fw.KEY, "Switch-Allow-LAN-to-IoT", "before:Switch-Servers-to-Web", scope="switch")
    assert repo_fw["fw"].read_text() == FW_YAML
    with pytest.raises(NotFoundError):
        e.move(fw.KEY, "Switch-Allow-LAN-to-IoT", "first", scope="eap")
    with pytest.raises(InventoryError, match="itself"):
        e.move(fw.KEY, "Block-Guest", "after:Block-Guest", scope="gateway")


def test_update_with_position_moves_and_keeps_flow_lists(repo_fw):
    e = engine(repo_fw, synced(repo_fw))
    e.upsert(fw.KEY, "Guest-to-DNS", {"enable_logging": True}, scope="gateway", position="first")
    assert yaml_names(repo_fw)[2:4] == [("gateway", "Guest-to-DNS"), ("gateway", "Block-Guest")]  # first gateway rule
    e.upsert(fw.KEY, "Block-Guest", {"destination_vlans": [20]}, scope="gateway")
    assert "    destination_vlans: [20]\n" in repo_fw["fw"].read_text()


def test_same_name_in_two_acl_types(repo_fw):
    ctl = synced(repo_fw)
    e = engine(repo_fw, ctl)
    e.upsert(fw.KEY, "Block-Guest", {"source_vlans": [30], "destination_vlans": [1]}, scope="eap", position="last")
    plan = e.plan()
    assert changes(plan) == [("create", "eap/Block-Guest")]
    e.apply(plan["id"])
    e.upsert(fw.KEY, "Block-Guest", {"enabled": False}, scope="eap")
    plan = e.plan()
    assert changes(plan) == [("update", "eap/Block-Guest")]
    e.apply(plan["id"])
    assert (acl(ctl, EAP, "Block-Guest")["status"], acl(ctl, GW, "Block-Guest")["status"]) == (False, True)
    e.delete(fw.KEY, "Block-Guest", scope="eap")
    assert ("gateway", "Block-Guest") in yaml_names(repo_fw)
    e.apply(e.plan()["id"])
    assert [a["name"] for a in ctl.acls if a["name"] == "Block-Guest"] == ["Block-Guest"]


def test_dangling_references(repo_fw):
    ctl = synced(repo_fw)
    e = engine(repo_fw, ctl)
    with pytest.raises(DanglingReference, match="refers to an unknown IP group or IP-Port group$"):
        e.upsert(fw.KEY, "New", {"source_type": "ip_group", "source_ip_groups": ["Ghost"]}, scope="eap",
                 position="first")
    with pytest.raises(DanglingReference, match="IP group 'Servers' is still referenced by firewall rule "
                                                 "'Switch-Servers-to-Web' \\(switch\\)"):
        e.delete("ip_groups", "Servers")
    with pytest.raises(DanglingReference, match="still referenced"):
        e.delete("ip_port_groups", "Web")
    with pytest.raises(InventoryError, match="as ip_address_group"):  # the name is an IP-Port group
        e.upsert(fw.KEY, "Switch-Servers-to-Web", {"destination_type": "ip_address_group"}, scope="switch")
    with pytest.raises(InventoryError, match="'Servers' is an IPv6 group"):
        e.upsert("ip_groups", "Servers", {"devices": None, "ipv6_addresses": ["2001:db8::/64"]})
    # a VLAN or network the controller does not have: refused at plan time, nothing written
    e.upsert(fw.KEY, "Block-Guest", {"destination_vlans": [1, 99]}, scope="gateway")
    with pytest.raises(DanglingReference, match="'Block-Guest': destination VLAN 99 not found"):
        e.plan()
    e.upsert(fw.KEY, "Block-Guest", {"destination_vlans": None, "destination_networks": ["Nope"]}, scope="gateway")
    with pytest.raises(DanglingReference, match="destination network \\(1\\) not found"):
        e.plan()
    assert [c for c in ctl.calls if c[0] != "GET"] == []


def test_group_created_with_its_rule_and_deleted_after_it(repo_fw):
    ctl = synced(repo_fw)
    e = engine(repo_fw, ctl)
    e.upsert("ip_groups", "Lab", {"addresses": ["198.51.100.0/24"]})
    e.upsert(fw.KEY, "Switch-Lab", {"action": "deny", "source_type": "ip_group", "source_ip_groups": ["Lab"],
                                    "destination_vlans": [20], "mirror": False}, scope="switch", position="first")
    plan = e.plan()
    assert changes(plan) == [("create", "Lab"), ("create", "switch/Switch-Lab"), ("reorder", "switch")]
    assert plan["changes"][1]["payload"]["sourceIds"] == ["new:ip_groups:Lab"]
    e.apply(plan["id"])
    lab = next(g for g in ctl.groups if g["name"] == "Lab")
    assert acl(ctl, SW, "Switch-Lab")["sourceIds"] == [lab["groupId"]]
    assert e.plan()["changes"] == []
    # the rule and its group go together: the rule is deleted first (the controller refuses a used group)
    e.delete(fw.KEY, "Switch-Lab", scope="switch")
    e.delete("ip_groups", "Lab")
    plan = e.plan()
    e.apply(plan["id"])
    writes = [(m, p.split("/")[2]) for m, p, _ in ctl.calls if m == "DELETE"]
    assert writes == [("DELETE", "firewall"), ("DELETE", "profiles")]


def test_rollback_after_a_failed_reorder(repo_fw):
    ctl = synced(repo_fw)
    before = sorted((a["type"], a["name"], a["index"]) for a in ctl.acls)
    e = engine(repo_fw, ctl)
    e.upsert(fw.KEY, "New", {"source_vlans": [20], "destination_vlans": [1], "mirror": False}, scope="switch",
             position="first")
    e.upsert(fw.KEY, "Block-Guest", {"enable_logging": True}, scope="gateway")
    ctl.fail_acls.add(("REORDER", SW))
    with pytest.raises(ApplyError, match="reorder switch failed") as err:
        e.apply(e.plan()["id"])
    rb = err.value.rollback
    assert rb["status"] == "success", rb
    assert sorted((c["action"], c["name"]) for c in rb["applied"]) == [("delete", "switch/New"),
                                                                     ("update", "gateway/Block-Guest")]
    assert sorted((a["type"], a["name"], a["index"]) for a in ctl.acls) == before
    assert ("switch", "New") in yaml_names(repo_fw)  # the edit stays in the working copy


def test_rollback_after_a_failed_write_and_a_silent_reorder(repo_fw):
    ctl = synced(repo_fw)
    before = sorted((a["type"], a["name"], a["index"]) for a in ctl.acls)
    e = engine(repo_fw, ctl)
    for name in ("A", "B"):
        e.upsert(fw.KEY, name, {"source_vlans": [20], "destination_vlans": [1], "mirror": False}, scope="eap",
                 position="last")
    ctl.fail_acls.add(("POST", "B"))
    with pytest.raises(ApplyError, match="create eap/B failed") as err:
        e.apply(e.plan()["id"])
    assert err.value.rollback["status"] == "success"
    assert sorted((a["type"], a["name"], a["index"]) for a in ctl.acls) == before
    ctl.fail_acls.clear()
    e.move(fw.KEY, "B", "first", scope="eap")
    ctl.ignore_reorder = True  # the controller answers success but keeps the order
    with pytest.raises(ApplyError, match="did not take the new order"):
        e.apply(e.plan()["id"])


def test_rollback_restores_the_position_of_a_deleted_rule(repo_fw):
    """HEAD's reorder of the type is in the rollback scope when a rule of the type was touched."""
    ctl = synced(repo_fw)
    ctl.groups.append(live_group("Old", [("203.0.113.1", 32, "")], group_id="g-old"))
    before = order(ctl, SW)
    e = engine(repo_fw, ctl)
    e.delete(fw.KEY, "Switch-Allow-LAN-to-IoT", scope="switch")
    ctl.fail_groups.add(("DELETE", 0, "Old"))  # fails after the rule delete
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    rb = err.value.rollback
    assert rb["status"] == "success", rb
    assert [(c["action"], c["name"]) for c in rb["applied"]] == [("create", "switch/Switch-Allow-LAN-to-IoT"),
                                                                 ("reorder", "switch")]
    assert order(ctl, SW) == before


def test_rollback_reorder_skips_a_head_rule_missing_on_the_controller(repo_fw):
    """A HEAD rule deleted by hand (its create is out of the rollback scope) does not fail the HEAD reorder."""
    ctl = synced(repo_fw)
    ctl.groups.append(live_group("Old", [("203.0.113.1", 32, "")], group_id="g-old"))
    ctl.acls = [a for a in ctl.acls if a["name"] != "Switch-Servers-to-Web"]
    e = engine(repo_fw, ctl)
    e.delete(fw.KEY, "Switch-Servers-to-Web", scope="switch")
    e.upsert(fw.KEY, "N", {"source_vlans": [20], "destination_vlans": [1], "mirror": False}, scope="switch",
             position="first")
    ctl.fail_groups.add(("DELETE", 0, "Old"))
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    rb = err.value.rollback
    assert rb["status"] == "success" and rb["error"] is None, rb
    assert ("delete", "switch/N") in [(c["action"], c["name"]) for c in rb["applied"]]
    assert order(ctl, SW) == ["Switch-Allow-LAN-to-IoT"]


def test_valid_shapes_of_switch_fields():
    rule = {"name": "x", "acl_type": "switch", "binding_type": 1, "custom_acl_ports": ["p1", 2, {"port": 3}],
            "ether_type": {"enable": True, "value": "0800"}, "direction": {"lan_to_wan": True}}
    _, body = fw.build(rule, fw.offline_ctx({}))  # both directions on a switch rule: not refused (ignored there)
    assert body["customAclPorts"] == ["p1", 2, {"port": 3}] and body["etherType"]["value"] == "0800"


def test_direction_patch_replaces_the_mapping(repo_fw):
    e = engine(repo_fw, synced(repo_fw))
    text = repo_fw["fw"].read_text()
    with pytest.raises(InventoryError, match="cannot both be true.*replaces direction as a whole"):
        e.upsert(fw.KEY, "Guest-to-DNS", {"direction": {"lan_to_wan": True}}, scope="gateway")
    assert repo_fw["fw"].read_text() == text
    e.upsert(fw.KEY, "Guest-to-DNS", {"direction": {"lan_to_wan": True, "lan_to_lan": False}}, scope="gateway")
    assert e.plan()["changes"] == []


def test_raw_group_ids_are_checked_against_the_controller(repo_fw):
    ctl = synced(repo_fw)
    e = engine(repo_fw, ctl)
    rule = {"source_type": "ip_address_group", "source_ids": ["g-nope"], "destination_vlans": [20], "mirror": False}
    e.upsert(fw.KEY, "Raw", rule, scope="switch", position="last")  # offline: ids cannot be checked
    with pytest.raises(DanglingReference, match="source_ids: a group id not found on the controller") as err:
        e.plan()
    assert "g-nope" not in str(err.value)
    e.upsert(fw.KEY, "Raw", {"source_ids": ["g-web"]}, scope="switch")  # an IP-Port group, not an IP group
    with pytest.raises(DanglingReference, match="as ip_address_group"):
        e.plan()
    e.upsert(fw.KEY, "Raw", {"source_ids": ["g-srv"]}, scope="switch")
    plan = e.plan()
    assert ("create", "switch/Raw") in changes(plan)
    assert next(c for c in plan["changes"] if c["name"] == "switch/Raw")["payload"]["sourceIds"] == ["g-srv"]


def test_switch_field_shapes_rest_and_mcp(fclient):
    url = "/api/v1/firewall-rules/switch/S"
    for extra in ({"ether_type": {"enable": True}}, {"ether_type": {"enable": True, "value": "08000"}},
                  {"custom_acl_ports": [[1]]}, {"custom_acl_ports": [{"a": {"b": 1}}]}, {"binding_type": 2},
                  {"binding_type": 1}, {"direction": {"lan_to_wan": True}, "acl_type_gw": True}):
        gw = extra.pop("acl_type_gw", False)
        body = {"position": "last", "source_vlans": [1], "destination_vlans": [20], **extra}
        r = fclient.patch(url.replace("switch", "gateway") if gw else url, headers=H, json=body)
        assert r.status_code == 422, (extra, r.text)
        res = mcp_call(fclient, "tools/call", {"name": "set_firewall_rule", "arguments": {
            "acl_type": "gateway" if gw else "switch", "name": "S", **body}}).json()["result"]
        assert res["isError"], (extra, res)
    r = fclient.patch(url, headers=H, json={"position": "last", "source_vlans": [1], "destination_vlans": [20],
                                            "ether_type": {"enable": True, "value": "0800"}, "binding_type": 1,
                                            "custom_acl_ports": ["p1", 2, {"port": 3}], "mirror": False})
    assert r.status_code == 200, r.text
    assert r.json()["item"]["custom_acl_ports"] == ["p1", 2, {"port": 3}]


def test_mirror_warnings(repo_fw):
    ctl = synced(repo_fw)
    e = engine(repo_fw, ctl)
    e.upsert(fw.KEY, "Switch-Only", {"source_vlans": [20], "destination_vlans": [1]}, scope="switch",
             position="last")
    e.upsert(fw.KEY, "eap-allow-lan-to-iot", {"source_vlans": [1], "destination_vlans": [20]}, scope="switch",
             position="last")  # pairs case-insensitively, but EAP has it already: no new warning
    e.upsert(fw.KEY, "To-WAN", {"source_vlans": [1], "direction": {"lan_to_wan": True, "lan_to_lan": False}},
             scope="eap", position="last")  # LAN-to-WAN: not checked
    e.upsert(fw.KEY, "To-Gateway", {"source_vlans": [1], "destination_type": "gateway_management"},
             scope="switch", position="last")
    plan = e.plan()
    assert plan["warnings"] == [
        "firewall rule 'Switch-Only' (switch) is LAN-to-LAN but has no eap counterpart (a eap rule with the same name "
        "apart from an EAP-/Switch- prefix); add one or set mirror: false"]
    e.apply(plan["id"])  # warnings do not block
    e.upsert(fw.KEY, "Switch-Only", {"mirror": False}, scope="switch")
    assert "mirror: false" in repo_fw["fw"].read_text()
    plan = e.plan()
    assert plan["warnings"] == [] and plan["changes"] == []  # mirror is never sent to the controller
    e.upsert(fw.KEY, "Switch-Only", {"mirror": None}, scope="switch")
    e.upsert(fw.KEY, "EAP-Only", {"source_vlans": [20], "destination_vlans": [1]}, scope="eap", position="first")
    assert engine(repo_fw, ctl).plan()["warnings"] == []  # paired by the name without the prefix


# -- REST / MCP --------------------------------------------------------------------

@pytest.fixture
def fclient(repo_fw, tmp_path):
    from conftest import _client
    gen = _client(repo_fw, tmp_path)
    c = next(gen)
    c.engine.client_factory = ctl = synced(repo_fw)
    c.ctl = ctl
    yield c
    gen.close()


def test_rest(fclient):
    c = fclient
    rules = c.get("/api/v1/firewall-rules", headers=H).json()
    assert [(r["acl_type"], r["name"]) for r in rules] == [("switch", "Switch-Allow-LAN-to-IoT"),
                                                          ("switch", "Switch-Servers-to-Web"),
                                                          ("gateway", "Block-Guest"), ("eap", "EAP-Allow-LAN-to-IoT"),
                                                          ("gateway", "Guest-to-DNS")]
    r = c.get("/api/v1/firewall-rules/gateway/Guest-to-DNS", headers=H)
    assert r.status_code == 200 and r.json()["direction"] == {"lan_to_lan": False, "lan_to_wan": True}
    assert c.get("/api/v1/firewall-rules/eap/Guest-to-DNS", headers=H).status_code == 404
    r = c.patch("/api/v1/firewall-rules/eap/New", headers=H, json={"source_vlans": [1]})
    assert r.status_code == 422 and "position is required" in r.json()["detail"]
    r = c.patch("/api/v1/firewall-rules/eap/New", headers=H,
                json={"action": "allow", "source_vlans": [1], "destination_vlans": [20], "position": "first",
                      "direction": {"lan_to_lan": True}})
    assert r.status_code == 200, r.json()
    assert r.json()["item"] == {"name": "New", "acl_type": "eap", "action": "allow", "source_vlans": [1],
                                "destination_vlans": [20], "direction": {"lan_to_lan": True}}
    assert c.patch("/api/v1/firewall-rules/eap/New", headers=H, json={"bidirectional": True}).status_code == 422
    assert c.patch("/api/v1/firewall-rules/eap/New", headers=H, json={"source_type": "mac"}).status_code == 422
    assert c.patch("/api/v1/firewall-rules/router/New", headers=H, json={}).status_code == 422
    r = c.post("/api/v1/firewall-rules/eap/New/move", headers=H, json={"position": "last"})
    assert r.status_code == 200 and r.json() == {"action": "moved", "file": "security_firewall.yml", "name": "New"}
    assert [r["name"] for r in c.get("/api/v1/firewall-rules", headers=H).json() if r["acl_type"] == "eap"] == \
        ["EAP-Allow-LAN-to-IoT", "New"]
    plan = c.post("/api/v1/plan", headers=H).json()
    assert [(x["action"], x["name"]) for x in plan["changes"]] == [("create", "eap/New")]
    assert len(plan["warnings"]) == 1 and "'New' (eap)" in plan["warnings"][0]
    assert c.delete("/api/v1/firewall-rules/eap/New", headers=H).json()["action"] == "deleted"
    assert c.delete("/api/v1/firewall-rules/eap/New", headers=H).status_code == 404


def test_mcp(fclient):
    c = fclient

    def call(tool, args):
        r = mcp_call(c, "tools/call", {"name": tool, "arguments": args}).json()["result"]
        return r

    r = call("set_firewall_rule", {"acl_type": "switch", "name": "Mcp", "position": "after:Switch-Allow-LAN-to-IoT",
                                   "action": "deny", "source_vlans": [20], "destination_vlans": [30],
                                   "mirror": False})
    assert not r["isError"], r
    r = call("move_firewall_rule", {"acl_type": "switch", "name": "Mcp", "position": "first"})
    assert not r["isError"], r
    rules = call("list_firewall_rules", {})
    assert not rules["isError"]
    r = call("set_firewall_rule", {"acl_type": "switch", "name": "Mcp", "remove": ["mirror"]})
    assert not r["isError"]
    r = call("set_firewall_rule", {"acl_type": "switch", "name": "Mcp", "bidirectional": True})
    assert r["isError"] and "bidirectional" in r["content"][0]["text"]
    r = call("delete_firewall_rule", {"acl_type": "switch", "name": "Mcp"})
    assert not r["isError"]
    assert c.engine.pending()["diff"] == ""


# -- YAML comments follow reordered items (C6) ----------------------------------------

BLOCK_YAML = """\
---
# header

rules:
  # first rule
  # (two lines)
  - name: "A"
    protocols: [tcp, udp]  # eol A
    direction:
      lan_to_lan: true
      lan_to_wan: false

  # second rule
  - name: "B"
    vlans: [10]  # B vlans

  - name: "C"
    x: 1

  # fourth rule
  - name: "D"
    y: {a: 1}

# trailer
other: 1
"""


def _headers(text):
    """name -> the comment lines right above its `- name:` line."""
    lines, out = text.splitlines(), {}
    for i, line in enumerate(lines):
        if line.lstrip().startswith("- name: "):
            above = []
            for prev in reversed(lines[:i]):
                if not prev.strip().startswith("#"):
                    break
                above.insert(0, prev.strip())
            out[line.split("name: ")[1].strip('"')] = above
    return out


@pytest.mark.parametrize("text, key", [(FW_YAML, "firewall_acl_rules"), (BLOCK_YAML, "rules")])
def test_reorder_keeps_comments_with_their_items(tmp_path, text, key):
    from omada_core.inventory import Inventory
    vars_dir = tmp_path / "group_vars/all"
    vars_dir.mkdir(parents=True)
    path = vars_dir / "f.yml"
    path.write_text(text)
    inv = Inventory(str(tmp_path))
    names = [x["name"] for x in inv.get(key)]
    headers = _headers(text)
    trailer = text[text.rindex("\n\n#"):]

    def arrange(target):
        def fn(seq):
            items = {x["name"]: x for x in seq}
            seq[:] = [items[n] for n in target]
        return fn

    for perm in itertools.permutations(names):
        inv.edit_list(key, "f.yml", arrange(list(perm)))
        now = path.read_text()
        assert [x["name"] for x in inv.get(key)] == list(perm)
        assert _headers(now) == headers, (perm, now)
        assert now.count("#") == text.count("#") and trailer in now, (perm, now)
        inv.edit_list(key, "f.yml", arrange(names))
        assert path.read_text() == text, perm
    # a new first item: the old first one keeps its header
    inv.edit_list(key, "f.yml", lambda seq: seq.insert(0, {"name": "N"}))
    assert _headers(path.read_text()) == headers | {"N": []}


def test_nested_mapping_update_keeps_the_next_header(repo_fw):
    e = engine(repo_fw, synced(repo_fw))
    e.upsert(fw.KEY, "Block-Guest", {"direction": {"lan_to_lan": True, "lan_to_wan": False, "wan_in_ids": []}},
             scope="gateway")
    e.upsert(fw.KEY, "Guest-to-DNS", {"direction": {"lan_to_lan": False, "lan_to_wan": True, "vpn_in_ids": []}},
             scope="gateway")
    e.upsert(fw.KEY, "Switch-Servers-to-Web", {"ether_type": {"enable": True, "value": "0800"}}, scope="switch")
    text = repo_fw["fw"].read_text()
    assert _headers(text) == _headers(FW_YAML) and text.endswith("\n# trailing comment\n"), text
