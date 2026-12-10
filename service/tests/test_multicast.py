"""mDNS forwarding (the `multicast_forwarding` singleton): mapping, diff, apply, ordering, rollback, REST + MCP."""
import pytest
from conftest import git
from fakes import NETWORKS, FakeController
from test_dhcp import IN_SYNC, PF, changes, engine, repo_dev  # noqa: F401 - repo_dev is a fixture
from test_service import ADMIN as H, VIEWER, mcp_call

from omada_core import multicast as mc
from omada_core.changes import ApplyError, DanglingReference, InventoryError
from omada_core.client import OmadaError
from omada_core.engine import RESOURCES, SINGLETONS
from omada_core.resource import ordered

URL = "/api/v1/multicast-forwarding"
YAML = """---
# mDNS (test fixture)

multicast_forwarding:
  enabled: true
  service_networks: ["IoT"]
  client_networks: ["LAN", "Guest"]
"""
NETS = {n["name"]: n for n in NETWORKS} | {"LAN": NETWORKS[0]}
PROFILES = [f"buildIn-{i}" for i in range(1, 11)]


def live_mdns(service=("net-iot",), client=("net-lan", "net-off"), name="mDNS forward", **extra):
    """A rule as the list endpoint returns it (with fields the role does not send)."""
    return {"id": "mdns-1", "name": name, "status": True, "type": 1, "resource": 0,
            "osg": {"profileIds": list(PROFILES), "serviceNetworks": list(service), "clientNetworks": list(client)},
            **extra}


def cfg(**kw):
    return mc.desired_rule(mc.validate({"enabled": True, "service_networks": ["IoT"], "client_networks": ["LAN"],
                                        **kw}), NETS)


@pytest.fixture
def ctl():
    return FakeController(PF, IN_SYNC, mdns=[live_mdns()])


@pytest.fixture
def repo_mc(repo_dev):
    (repo_dev["inv"] / "group_vars/all/services_multicast.yml").write_text(YAML)
    git(repo_dev["root"], "-c", "user.name=t", "-c", "user.email=t@example.invalid", "add", "-A")
    git(repo_dev["root"], "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "mdns")
    return repo_dev


# -- mapping ----------------------------------------------------------------------------------------------

def test_rule_follows_the_role():
    assert cfg() == {"name": "mDNS forward", "status": True, "type": 1,
                     "osg": {"profileIds": PROFILES, "serviceNetworks": ["net-iot"], "clientNetworks": ["net-lan"]}}
    c = cfg(rule_name="Custom", profile_ids=["buildIn-2"], client_networks=["Guest", "LAN"])
    assert c["name"] == "Custom" and c["osg"]["profileIds"] == ["buildIn-2"]
    assert c["osg"]["clientNetworks"] == ["net-off", "net-lan"]  # the inventory order


@pytest.mark.parametrize("value, text", [
    ("x", "must be a mapping"), ({"enabled": "yes"}, "enabled must be"), ({"rule_name": ""}, "rule_name must be"),
    ({"rule_name": 5}, "rule_name must be"), ({"service_networks": "IoT"}, "service_networks must be a list"),
    ({"client_networks": [1]}, "client_networks must be a list"), ({"profile_ids": "buildIn-1"}, "profile_ids must be"),
])
def test_invalid_values_are_refused(value, text):
    with pytest.raises(InventoryError, match=text):
        mc.validate(value)


def test_unknown_network_is_a_clear_error():
    with pytest.raises(InventoryError, match="network\\(s\\) not found.*'Nope'"):
        cfg(service_networks=["Nope"])


# -- diff (the role's omada_matches) ----------------------------------------------------------------------

def test_in_sync_is_no_change_and_extra_controller_keys_are_ignored():
    assert mc.diff(cfg(client_networks=["LAN", "Guest"]), [live_mdns(extra="x")]) == []
    have = live_mdns()
    del have["type"], have["osg"]["profileIds"]  # keys the controller does not return are not compared
    assert mc.diff(cfg(client_networks=["LAN", "Guest"]), [have]) == []


@pytest.mark.parametrize("edit, field", [
    (lambda r: r.update(status=False), "status"),
    (lambda r: r.update(type=0), "type"),
    (lambda r: r["osg"].update(profileIds=PROFILES[:5]), "osg.profileIds"),
    (lambda r: r["osg"].update(serviceNetworks=["net-lan"]), "osg.serviceNetworks"),
    (lambda r: r["osg"].update(clientNetworks=["net-off", "net-lan"]), "osg.clientNetworks"),  # the order counts
    (lambda r: r["osg"].update(clientNetworks=["net-lan"]), "osg.clientNetworks"),
])
def test_each_compared_field_is_a_drift(edit, field):
    have = live_mdns()
    edit(have)
    (c,) = mc.diff(cfg(client_networks=["LAN", "Guest"]), [have])
    assert (c.action, c.name, c.id, list(c.fields)) == ("update", "mDNS forward", "mdns-1", [field])


def test_rule_is_found_by_name_only_and_the_others_are_left_alone():
    other = live_mdns(name="other", service=("net-lan",))
    (c,) = mc.diff(cfg(), [other])
    assert c.action == "create" and c.payload["name"] == "mDNS forward"
    assert mc.diff(cfg(client_networks=["LAN", "Guest"]), [other, {**live_mdns(), "id": "mdns-2"}]) == []


# -- plan -------------------------------------------------------------------------------------------------

def plan_changes(e):
    return changes(e.plan())


def test_plan_in_sync_and_not_managed(repo_mc, ctl):
    e = engine(repo_mc, ctl)
    assert plan_changes(e) == []
    e.reset_object("multicast_forwarding")  # not configured: the controller is left alone
    assert plan_changes(e) == []
    assert ctl.mdns == [live_mdns()]


@pytest.mark.parametrize("fields", [{"enabled": False}, {"enabled": None}])
def test_disabled_or_without_enabled_leaves_the_rule_alone(repo_mc, ctl, fields):
    e = engine(repo_mc, ctl)
    e.set_object("multicast_forwarding", {"client_networks": ["LAN"], **fields})
    assert plan_changes(e) == []
    assert ctl.mdns == [live_mdns()]


def test_create_and_update_apply_and_commit(repo_mc):
    ctl = FakeController(PF, IN_SYNC)
    e = engine(repo_mc, ctl)
    plan = e.plan()
    assert changes(plan) == [("multicast_forwarding", "create", "mDNS forward")]
    assert plan["changes"][0]["payload"]["osg"]["serviceNetworks"] == ["net-iot"]
    e.apply(plan["id"])
    assert [(r["name"], r["osg"]["clientNetworks"]) for r in ctl.mdns] == [("mDNS forward", ["net-lan", "net-off"])]
    assert plan_changes(e) == []
    e.set_object("multicast_forwarding", {"client_networks": ["LAN"]})
    plan = e.plan()
    assert changes(plan) == [("multicast_forwarding", "update", "mDNS forward")]
    assert plan["changes"][0]["fields"] == {"osg.clientNetworks": {"from": ["net-lan", "net-off"], "to": ["net-lan"]}}
    res = e.apply(plan["id"])
    assert ctl.mdns[0]["osg"]["clientNetworks"] == ["net-lan"] and res["git"]["committed"]
    assert [c for m, p, c in ctl.calls if m == "PUT" and p.endswith("/mdns-new-1")]
    assert plan_changes(e) == []


def test_drift_is_repaired_with_a_put(repo_mc, ctl):
    e = engine(repo_mc, ctl)
    ctl.mdns[0]["status"] = False
    ctl.mdns[0]["osg"]["profileIds"] = ["buildIn-1"]
    plan = e.plan()
    assert set(plan["changes"][0]["fields"]) == {"status", "osg.profileIds"}
    e.apply(plan["id"])
    assert ctl.mdns[0]["status"] is True and ctl.mdns[0]["osg"]["profileIds"] == PROFILES
    assert ("PUT", f"{mc.PATH}/mdns-1") in [(m, p) for m, p, _ in ctl.calls]


def test_unsupported_endpoint_is_skipped_but_other_errors_are_not(repo_mc, ctl):
    e = engine(repo_mc, ctl)
    ctl.mdns_unsupported = True
    assert plan_changes(e) == []
    ctl.mdns_unsupported = False
    ctl.get_paged = lambda path: (_ for _ in ()).throw(OmadaError("boom", 500))
    with pytest.raises(OmadaError, match="boom"):
        e.plan()


def test_unknown_network_in_a_hand_edit_fails_the_plan(repo_mc, ctl):
    path = repo_mc["inv"] / "group_vars/all/services_multicast.yml"
    path.write_text(YAML.replace('"IoT"', '"Nope"'))
    with pytest.raises(DanglingReference, match="service_networks refers to an unknown VLAN"):
        engine(repo_mc, ctl).plan()


# -- ordering: networks the same apply creates --------------------------------------------------------------

def test_it_is_applied_after_the_vlans_it_names(repo_mc):
    ctl = FakeController(PF, IN_SYNC, mdns=[live_mdns()])
    e = engine(repo_mc, ctl)
    e.upsert("vlans", "Lab", {"id": 40, "subnet": "192.168.40.0/24"})
    e.set_object("multicast_forwarding", {"client_networks": ["LAN", "Lab"]})
    plan = e.plan()
    assert changes(plan) == [("vlans", "create", "Lab"), ("multicast_forwarding", "update", "mDNS forward")]
    assert plan["changes"][1]["payload"]["osg"]["clientNetworks"] == ["net-lan", "new:vlans:Lab"]
    e.apply(plan["id"])
    lab = next(n["id"] for n in ctl.networks if n["name"] == "Lab")
    assert ctl.mdns[0]["osg"]["clientNetworks"] == ["net-lan", lab]
    assert plan_changes(e) == []
    order = [r.name for r in ordered(RESOURCES)]
    assert order.index("vlans") < order.index("multicast_forwarding")


def test_a_referenced_vlan_cannot_be_deleted(repo_mc, ctl):
    with pytest.raises(DanglingReference, match="mDNS forwarding"):
        engine(repo_mc, ctl).delete("vlans", "IoT")


# -- rollback ---------------------------------------------------------------------------------------------

def test_failed_apply_restores_the_rule_from_head(repo_mc, ctl):
    e = engine(repo_mc, ctl)
    e.set_object("multicast_forwarding", {"client_networks": ["LAN"], "profile_ids": ["buildIn-1"]})
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    ctl.fail_rules[("PUT", "web")] = 0
    with pytest.raises(ApplyError, match="update web failed") as err:
        e.apply(e.plan()["id"])
    assert [(c["action"], c["name"]) for c in err.value.applied] == [("update", "mDNS forward")]
    rb = err.value.rollback
    assert rb["status"] == "success", rb
    assert [(c["action"], c["name"]) for c in rb["applied"]] == [("update", "mDNS forward")]
    assert ctl.mdns == [live_mdns()]  # HEAD's state again
    assert e.pending()["files"]


def test_a_created_rule_is_not_deleted_by_the_rollback_but_reported(repo_mc):
    ctl = FakeController(PF, IN_SYNC, mdns=[live_mdns()])
    e = engine(repo_mc, ctl)
    e.set_object("multicast_forwarding", {"rule_name": "Renamed"})
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    ctl.fail_rules[("PUT", "web")] = 0
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    rb = err.value.rollback
    assert rb["status"] == "success" and [r["name"] for r in ctl.mdns] == ["mDNS forward", "Renamed"]
    assert any("mDNS rule 'Renamed' created by the failed apply may remain" in w for w in rb["warnings"])


def test_rollback_without_the_key_in_head_is_left_to_the_user(repo_dev):
    ctl = FakeController(PF, IN_SYNC)
    e = engine(repo_dev, ctl)
    e.set_object("multicast_forwarding", {"service_networks": ["IoT"], "client_networks": ["LAN"]})
    ctl.fail_mdns.add("POST")
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    assert "HEAD) has no multicast_forwarding" in err.value.rollback["error"]


def test_manual_rollback_puts_the_head_rule_back(repo_mc, ctl):
    e = engine(repo_mc, ctl)
    ctl.mdns[0]["osg"]["clientNetworks"] = ["net-lan"]  # drift on the controller
    e.set_object("multicast_forwarding", {"client_networks": ["Guest"]})  # uncommitted: ignored by a rollback
    plan = e.rollback_plan()
    assert changes(plan) == [("multicast_forwarding", "update", "mDNS forward")]
    e.apply(plan["id"])
    assert ctl.mdns[0]["osg"]["clientNetworks"] == ["net-lan", "net-off"]


def test_failed_write_is_an_apply_error(repo_mc):
    ctl = FakeController(PF, IN_SYNC)
    ctl.fail_mdns.add("POST")
    e = engine(repo_mc, ctl)
    with pytest.raises(ApplyError, match="create mDNS forward failed"):
        e.apply(e.plan()["id"])


# -- inventory edits, REST and MCP ------------------------------------------------------------------------

def test_edit_keeps_the_yaml_style(repo_mc, ctl):
    e = engine(repo_mc, ctl)
    path = repo_mc["inv"] / "group_vars/all/services_multicast.yml"
    r = e.set_object("multicast_forwarding", {"rule_name": "Home mDNS", "profile_ids": ["buildIn-1", "buildIn-2"]})
    assert r["action"] == "updated" and r["file"] == "services_multicast.yml"
    text = path.read_text()
    assert text.startswith("---\n# mDNS (test fixture)\n") and '  rule_name: "Home mDNS"\n' in text
    assert 'service_networks: ["IoT"]' in text and '  profile_ids:\n    - "buildIn-1"\n' in text
    assert plan_changes(e) == [("multicast_forwarding", "create", "Home mDNS")]  # another name = another rule
    with pytest.raises(DanglingReference, match="client_networks refers to an unknown VLAN"):
        e.set_object("multicast_forwarding", {"client_networks": ["Nope"]})
    with pytest.raises(InventoryError, match="profile_ids must be"):
        e.set_object("multicast_forwarding", {"profile_ids": "x"})


def test_reset_and_create_in_a_new_file(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    r = e.set_object("multicast_forwarding", {"service_networks": ["IoT"], "client_networks": ["LAN"]})
    assert r["action"] == "created" and r["item"]["enabled"] is True
    path = repo_dev["inv"] / "group_vars/all" / r["file"]
    assert path.read_text() == ('---\nmulticast_forwarding:\n  enabled: true\n  service_networks:\n    - "IoT"\n'
                                '  client_networks:\n    - "LAN"\n')
    assert e.reset_object("multicast_forwarding")["action"] == "deleted"


def test_rest(client):
    client.ctl.mdns[:] = [live_mdns()]
    assert client.get(URL, headers=VIEWER).json() == {}
    assert client.patch(URL, headers=VIEWER, json={"enabled": True}).status_code == 403
    r = client.patch(URL, headers=H, json={"service_networks": ["IoT"], "client_networks": ["LAN", "Guest"]})
    assert r.status_code == 200 and r.json()["action"] == "created"
    assert r.json()["item"] == {"enabled": True, "service_networks": ["IoT"], "client_networks": ["LAN", "Guest"]}
    assert client.get(URL, headers=VIEWER).json()["client_networks"] == ["LAN", "Guest"]
    for body in ({"bogus": 1}, {"enabled": "maybe"}, {"client_networks": ["Nope"]}, {"profile_ids": "x"}):
        assert client.patch(URL, headers=H, json=body).status_code == 422, body
    r = client.put(URL, headers=H, json={"enabled": True, "rule_name": "x", "service_networks": ["IoT"]})
    assert r.status_code == 200 and r.json()["item"] == {"enabled": True, "rule_name": "x", "service_networks": ["IoT"]}
    plan = client.post("/api/v1/plan", headers=H).json()
    assert [(c["action"], c["name"]) for c in plan["changes"]] == [("create", "x")]
    assert client.delete(URL, headers=H).json()["action"] == "deleted"
    assert client.delete(URL, headers=H).status_code == 404


def test_mcp(client):
    def call(name, args, headers=H):
        return mcp_call(client, "tools/call", {"name": name, "arguments": args}, headers=headers).json()["result"]

    r = call("set_multicast_forwarding", {"enabled": True, "service_networks": ["IoT"], "client_networks": ["LAN"]})
    assert not r.get("isError"), r
    assert call("set_multicast_forwarding", {"client_networks": ["Nope"]})["isError"]
    assert call("set_multicast_forwarding", {"enabled": False}, headers=VIEWER)["isError"]
    r = call("set_multicast_forwarding", {"rule_name": "x", "replace": True})
    assert r["content"][0]["text"].count("rule_name") == 1
    assert not call("get_multicast_forwarding", {}).get("isError")
    assert not call("reset_multicast_forwarding", {}).get("isError")
    assert "multicast_forwarding" in SINGLETONS
