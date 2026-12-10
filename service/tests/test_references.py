"""Declarative reference checks between collections (edit time and plan time)."""
import pytest
from fakes import FakeController

from omada_core import dhcp, vlans
from omada_core.changes import DanglingReference, InventoryError
from omada_core.engine import Engine
from omada_core.resource import Collection, Ref

GROUPS = Collection("ip_groups", "ip_groups.yml", ("name", "members"), label="IP group",
                    refs=(Ref("members", "devices"),))
ACLS = Collection("acls", "acls.yml", ("name", "source", "destination"), label="ACL",
                  refs=(Ref("source", "ip_groups"), Ref("destination", "ip_groups")))


@pytest.fixture
def e(repo):
    vars_dir = repo["inv"] / "group_vars/all"
    (vars_dir / "ip_groups.yml").write_text('---\nip_groups:\n  - name: "lan"\n    members: ["server"]\n')
    (vars_dir / "acls.yml").write_text('---\nacls:\n  - name: "allow"\n    source: "lan"\n    destination: ["lan"]\n')
    colls = {c.key: c for c in (dhcp.COLLECTION, vlans.COLLECTION, GROUPS, ACLS)}
    eng = Engine(str(repo["inv"]), collections=colls, resources=[], client_factory=FakeController())
    eng.repo = repo
    return eng


def test_create_with_unknown_target_is_refused(e):
    path = e.repo["inv"] / "group_vars/all/ip_groups.yml"
    before = path.read_text()
    with pytest.raises(DanglingReference, match=r"IP group \(new\): members refers to an unknown device$"):
        e.upsert("ip_groups", "x", {"members": ["server", "ghost"]})
    with pytest.raises(DanglingReference, match=r"ACL \(new\): destination refers to an unknown IP group$"):
        e.upsert("acls", "y", {"source": "lan", "destination": "nope"})
    assert path.read_text() == before
    assert e.upsert("ip_groups", "x", {"members": ["server", "nas"]})["action"] == "created"


def test_patch_to_unknown_target_is_refused(e):
    with pytest.raises(DanglingReference, match="refers to an unknown IP group$"):
        e.upsert("acls", "allow", {"source": "other"})
    assert e.upsert("acls", "allow", {"destination": ["lan"]})["action"] == "updated"


def test_delete_of_referenced_object_is_refused_down_the_chain(e):
    with pytest.raises(DanglingReference, match="device 'server' is still referenced by IP group 'lan' \\(members\\)"):
        e.delete("devices", "server")
    with pytest.raises(DanglingReference, match="IP group 'lan' is still referenced by ACL 'allow' \\(source\\), "
                                                 "ACL 'allow' \\(destination\\)"):
        e.delete("ip_groups", "lan")
    e.delete("acls", "allow")  # referrers can always go
    e.delete("ip_groups", "lan")
    e.delete("devices", "server")
    assert [d["name"] for d in e.list_items("devices")] == ["nas"]


def test_rename_is_refused(e):
    with pytest.raises(InventoryError, match="renaming is not supported"):
        e.upsert("ip_groups", "lan", {"name": "lan2"})
    assert e.upsert("ip_groups", "lan", {"name": "lan"})["action"] == "updated"  # same name is fine


def test_unrelated_dangling_reference_does_not_block_other_edits(e):
    (e.repo["inv"] / "group_vars/all/acls.yml").write_text(
        '---\nacls:\n  - name: "allow"\n    source: "gone"\n    destination: []\n')
    assert e.upsert("devices", "cam", {"ip": "192.0.2.77"})["action"] == "created"
    with pytest.raises(DanglingReference, match="ACL 'allow': source refers to an unknown IP group$"):
        e.plan()  # a hand edit is caught at plan time


def test_refs_of_registered_collections():
    from omada_core import engine
    refs = {(c.key, r.field, r.targets) for c in engine.COLLECTIONS.values() for r in c.refs}
    groups = ("ip_groups", "ip_port_groups")
    assert refs == {("port_forward_rules", "forward_device", ("devices",)), ("ip_groups", "devices", ("devices",)),
                    ("ip_port_groups", "devices", ("devices",)), ("devices", "network", ("vlans",)),
                    ("ppsk_profiles", "entries.vlan", ("vlans",)), ("wifi_ssids", "vlan", ("vlans",)),
                    ("wifi_ssids", "ppsk_profile", ("ppsk_profiles",)),
                    ("firewall_acl_rules", "source_ip_groups", groups),
                    ("firewall_acl_rules", "destination_ip_groups", groups),
                    ("firewall_acl_rules", "source_vlans", ("vlans",)),
                    ("firewall_acl_rules", "destination_vlans", ("vlans",)),
                    ("firewall_acl_rules", "source_networks", ("vlans",)),
                    ("firewall_acl_rules", "destination_networks", ("vlans",)),
                    ("switch_ports", "name", ("devices",)), ("switch_ports", "ports.native", ("vlans",)),
                    ("switch_ports", "ports.tagged", ("vlans",))}
    assert all(c.label for c in engine.COLLECTIONS.values())


# -- references by an identifier other than the name (VLAN id) ---------------------------------------------

VLANS = Collection("vlans", "vlans.yml", ("name", "id"), label="VLAN")
VLAN_RULES = Collection("vlan_rules", "vlan_rules.yml", ("name", "source_vlans", "vlan"), label="VLAN rule",
                        refs=(Ref("source_vlans", "vlans", by=("id",)), Ref("vlan", "vlans", by=("id", "name"))))


@pytest.fixture
def ev(repo):
    vars_dir = repo["inv"] / "group_vars/all"
    (vars_dir / "vlans.yml").write_text('---\nvlans:\n  - name: "Trusted"\n    id: 10\n  - name: "IoT"\n    id: 20\n')
    (vars_dir / "vlan_rules.yml").write_text(
        '---\nvlan_rules:\n  - name: "r1"\n    source_vlans: [10]\n    vlan: "IoT"\n')
    colls = {c.key: c for c in (dhcp.COLLECTION, VLANS, VLAN_RULES)}
    eng = Engine(str(repo["inv"]), collections=colls, resources=[], client_factory=FakeController())
    eng.repo = repo
    return eng


def test_vlan_id_references_are_checked(ev):
    with pytest.raises(DanglingReference, match=r"VLAN rule \(new\): source_vlans refers to an unknown VLAN$"):
        ev.upsert("vlan_rules", "x", {"source_vlans": [10, 99]})
    with pytest.raises(DanglingReference, match=r"VLAN rule \(new\): source_vlans refers to an unknown VLAN$"):
        ev.upsert("vlan_rules", "x", {"source_vlans": ["Trusted"]})  # by id only: the name does not match
    assert ev.upsert("vlan_rules", "x", {"source_vlans": [10, 20]})["action"] == "created"
    assert ev.upsert("vlan_rules", "x", {"source_vlans": ["20"]})["action"] == "updated"  # ids compare as text


def test_reference_by_id_or_name(ev):
    for ref in (10, "Trusted", "IoT", 20):
        assert ev.upsert("vlan_rules", "r1", {"vlan": ref})["action"] == "updated"
    with pytest.raises(DanglingReference, match=r"VLAN rule 'r1': vlan refers to an unknown VLAN$"):
        ev.upsert("vlan_rules", "r1", {"vlan": 99})


def test_deleting_a_vlan_referenced_by_id_or_name_is_refused(ev):
    with pytest.raises(DanglingReference, match=r"VLAN 'Trusted' is still referenced by VLAN rule 'r1' "
                                                r"\(source_vlans\)"):
        ev.delete("vlans", "Trusted")
    with pytest.raises(DanglingReference, match=r"VLAN 'IoT' is still referenced by VLAN rule 'r1' \(vlan\)"):
        ev.delete("vlans", "IoT")
    ev.delete("vlan_rules", "r1")
    ev.delete("vlans", "Trusted")
    ev.delete("vlans", "IoT")
    assert ev.list_items("vlans") == []


def test_changing_the_id_of_a_referenced_vlan_is_refused(ev):
    with pytest.raises(DanglingReference, match=r"VLAN rule 'r1' \(source_vlans\)"):
        ev.upsert("vlans", "Trusted", {"id": 11})
    assert ev.upsert("vlans", "IoT", {"id": 21})["action"] == "updated"  # r1 refers to it by name
    assert ev.upsert("vlans", "Trusted", {"id": 10})["action"] == "updated"  # unchanged
    ev.upsert("vlan_rules", "r1", {"source_vlans": [21]})
    with pytest.raises(DanglingReference):
        ev.upsert("vlans", "IoT", {"id": 22})


def test_hand_edit_to_a_missing_vlan_id_is_caught_at_plan_time(ev):
    (ev.repo["inv"] / "group_vars/all/vlan_rules.yml").write_text(
        '---\nvlan_rules:\n  - name: "r1"\n    source_vlans: [10, 77]\n')
    with pytest.raises(DanglingReference, match=r"VLAN rule 'r1': source_vlans refers to an unknown VLAN$"):
        ev.plan()


def test_ref_without_a_matching_field_is_refused(repo):
    bad = Collection("vlan_rules", "vlan_rules.yml", ("name", "vlan"), refs=(Ref("vlan", "vlans", by=()),))
    with pytest.raises(ValueError, match="names no field to refer by"):
        Engine(str(repo["inv"]), resources=[], collections={"devices": dhcp.COLLECTION, "vlans": VLANS,
                                                             "vlan_rules": bad})
