"""Declarative reference checks between collections (edit time and plan time)."""
import pytest
from fakes import FakeController

from omada_core import dhcp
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
    colls = {c.key: c for c in (dhcp.COLLECTION, GROUPS, ACLS)}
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
                    ("ip_port_groups", "devices", ("devices",)),
                    ("firewall_acl_rules", "source_ip_groups", groups),
                    ("firewall_acl_rules", "destination_ip_groups", groups)}
    assert all(c.label for c in engine.COLLECTIONS.values())
