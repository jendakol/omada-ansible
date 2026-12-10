"""Engine over several collections and resources (the registry), with stand-ins for future resources."""
import pytest
from conftest import git
from test_engine import engine, in_sync

from omada_core import engine as eng
from omada_core.changes import ApplyError, Change, InventoryError
from omada_core.client import OmadaError
from omada_core.engine import NotFoundError
from omada_core.resource import Collection

DEVICES = Collection("devices", "infra_devices.yml", ("name", "mac", "ip"), label="device")


class Second:
    """A resource after port_forward; `fail` makes its write fail."""

    name = "second"
    reads = ("devices",)

    def __init__(self, fail=False):
        self.fail = fail
        self.applied = []

    def check(self, inv, guards):
        return []

    def plan(self, client, inv, guards, cleanup):
        return [Change("create", self.name, d["name"]) for d in inv["devices"] if d["name"] == "nas"], []

    def apply(self, client, changes, ctx):
        if self.fail:
            raise ApplyError(OmadaError("boom", 500), [], changes[0].to_dict())
        self.applied += changes
        return [c.to_dict() for c in changes]


@pytest.fixture
def registry(monkeypatch):
    def setup(second=None):
        monkeypatch.setitem(eng.COLLECTIONS, "devices", DEVICES)
        if second:
            monkeypatch.setattr(eng, "RESOURCES", eng.RESOURCES + [second])
    return setup


def test_unknown_collection(repo):
    with pytest.raises(NotFoundError):
        engine(repo, in_sync()).list_items("nope")


def test_deleting_a_referenced_device_is_refused(repo, registry):
    registry()
    e = engine(repo, in_sync())
    with pytest.raises(InventoryError, match="device 'server' is still referenced by port forward 'web'"):
        e.delete("devices", "server")
    assert git(repo["root"], "status", "--porcelain", "net").strip() == ""
    e.delete("devices", "nas")  # not referenced
    assert [d["name"] for d in e.list_items("devices")] == ["server"]


def test_plan_and_apply_span_resources(repo, registry):
    second = Second()
    registry(second)
    e = engine(repo, in_sync())
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    plan = e.plan()
    assert plan["resources"] == ["vlans", "dhcp", "ppsk_profiles", "wifi_ssids", "ip_groups", "ip_port_groups", "firewall_acl_rules", "multicast_forwarding",
                                 "port_forward", "switch_ports", "second"]
    assert [(c["resource"], c["action"], c["name"]) for c in plan["changes"]] == \
        [("port_forward", "update", "web"), ("second", "create", "nas")]
    e.apply(plan["id"])
    assert [c.name for c in second.applied] == ["nas"]
    assert git(repo["root"], "log", "-1", "--format=%s").strip() == "omada: port_forward update web; second create nas"


def test_failure_in_a_later_resource_reports_earlier_ones(repo, registry):
    registry(Second(fail=True))
    e = engine(repo, in_sync())
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    head = git(repo["root"], "rev-parse", "HEAD")
    with pytest.raises(ApplyError, match="create nas failed: boom .*already applied: update web") as err:
        e.apply(e.plan()["id"])
    assert [c["name"] for c in err.value.applied] == ["web"] and err.value.failed["name"] == "nas"
    assert git(repo["root"], "rev-parse", "HEAD") == head
