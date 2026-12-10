"""Cross-resource apply ordering and id resolution, with synthetic resources."""
import pytest
from fakes import FakeController

from omada_core.changes import ApplyError, Change
from omada_core.client import OmadaError
from omada_core.engine import Engine
from omada_core.resource import ApplyContext, BaseResource, ordered


class Fake(BaseResource):
    """Plans one change per action; apply records (resource, [(action, name)]) calls in `log`."""

    reads = ()

    def __init__(self, name, log, requires=(), inline=False, actions=("create", "update", "delete"), fail=None):
        self.name, self.log, self.requires, self.inline_deletes = name, log, requires, inline
        self.actions, self.fail = actions, fail

    def check(self, inv, guards):
        return []

    def plan(self, client, inv, guards, cleanup):
        return [Change(a, self.name, f"{self.name}-{a}", payload={"ref": "name-only"}) for a in self.actions], []

    def apply(self, client, changes, ctx):
        self.log.append((self.name, [(c.action, c.name) for c in changes]))
        done = []
        for c in changes:
            if self.fail == c.action:
                raise ApplyError(OmadaError("boom", 500), done, c.to_dict())
            done.append(c.to_dict())
        return done


def engine(repo, resources):
    return Engine(str(repo["inv"]), client_factory=FakeController(), resources=resources, collections={}, singletons={})


def site_yml_order(log):
    return [Fake("vlans", log), Fake("dhcp", log, inline=True), Fake("ppsk", log, requires=("vlans",)),
            Fake("wifi", log, requires=("vlans", "ppsk")), Fake("ip_groups", log),
            Fake("firewall", log, requires=("ip_groups", "vlans", "wifi")), Fake("port_forward", log)]


def test_creates_in_dependency_order_then_deletes_in_reverse(repo):
    log = []
    e = engine(repo, site_yml_order(log))
    plan = e.plan()
    assert plan["resources"] == ["vlans", "dhcp", "ppsk", "wifi", "ip_groups", "firewall", "port_forward"]
    res = e.apply(plan["id"])
    assert log == [
        ("vlans", [("create", "vlans-create"), ("update", "vlans-update")]),
        ("dhcp", [("create", "dhcp-create"), ("update", "dhcp-update"), ("delete", "dhcp-delete")]),  # inline
        ("ppsk", [("create", "ppsk-create"), ("update", "ppsk-update")]),
        ("wifi", [("create", "wifi-create"), ("update", "wifi-update")]),
        ("ip_groups", [("create", "ip_groups-create"), ("update", "ip_groups-update")]),
        ("firewall", [("create", "firewall-create"), ("update", "firewall-update")]),
        ("port_forward", [("create", "port_forward-create"), ("update", "port_forward-update")]),
        ("port_forward", [("delete", "port_forward-delete")]),
        ("firewall", [("delete", "firewall-delete")]),
        ("ip_groups", [("delete", "ip_groups-delete")]),
        ("wifi", [("delete", "wifi-delete")]),
        ("ppsk", [("delete", "ppsk-delete")]),
        ("vlans", [("delete", "vlans-delete")]),
    ]
    assert [c["name"] for c in res["applied"]][:2] == ["vlans-create", "vlans-update"]
    assert len(res["applied"]) == 7 * 3  # every planned change was applied


def test_inline_deletes_on_a_required_resource_is_refused(repo):
    log = []
    with pytest.raises(ValueError, match="inline_deletes"):
        ordered([Fake("vlans", log, inline=True), Fake("wifi", log, requires=("vlans",))])
    with pytest.raises(ValueError, match="inline_deletes"):
        engine(repo, [Fake("vlans", log, inline=True), Fake("wifi", log, requires=("vlans",))])


def test_registration_order_does_not_matter(repo):
    log = []
    wifi, vlans, ppsk = (Fake("wifi", log, requires=("ppsk",)), Fake("vlans", log),
                         Fake("ppsk", log, requires=("vlans",)))
    assert [r.name for r in ordered([wifi, ppsk, vlans])] == ["vlans", "ppsk", "wifi"]
    e = engine(repo, [wifi, ppsk, vlans])
    e.apply(e.plan()["id"])
    creates = [n for n, calls in log if calls[0][0] == "create"]
    deletes = [n for n, calls in log if calls == [("delete", n + "-delete")]]
    assert creates == ["vlans", "ppsk", "wifi"] and deletes == ["wifi", "ppsk", "vlans"]


def test_ties_keep_registration_order():
    a, b, c = (Fake(n, []) for n in "abc")
    assert [r.name for r in ordered([c, a, b])] == ["c", "a", "b"]


def test_broken_registry_fails_early(repo):
    with pytest.raises(ValueError, match="cycle"):
        engine(repo, [Fake("a", [], requires=("b",)), Fake("b", [], requires=("a",))])
    with pytest.raises(ValueError, match="unknown resource 'zzz'"):
        engine(repo, [Fake("a", [], requires=("zzz",))])
    with pytest.raises(ValueError, match="duplicate"):
        engine(repo, [Fake("a", []), Fake("a", [])])


def test_failure_in_create_phase_skips_all_deletes(repo):
    log = []
    res = site_yml_order(log)
    res[3].fail = "create"  # wifi
    e = engine(repo, res)
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    assert [c["name"] for c in err.value.applied] == [
        "vlans-create", "vlans-update", "dhcp-create", "dhcp-update", "dhcp-delete", "ppsk-create", "ppsk-update"]
    assert err.value.failed["name"] == "wifi-create"


def test_failure_in_delete_phase_reports_everything_before(repo):
    log = []
    res = site_yml_order(log)
    res[5].fail = "delete"  # firewall
    e = engine(repo, res)
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    names = [c["name"] for c in err.value.applied]
    assert names[-1] == "port_forward-delete" and "ip_groups-delete" not in names
    assert err.value.failed["name"] == "firewall-delete"


class Producer(BaseResource):
    """Creates objects and hands out ids."""

    name, reads = "producer", ()

    def __init__(self):
        self.live = {"old": "id-old"}

    def check(self, inv, guards):
        return []

    def plan(self, client, inv, guards, cleanup):
        return [Change("create", self.name, "new")], []

    def apply(self, client, changes, ctx):
        self.live["new"] = "id-new"  # not reported to ctx: found through ids() after the phase
        return [c.to_dict() for c in changes]

    def ids(self, client):
        return dict(self.live)


class Consumer(BaseResource):
    """References producer objects by name; the payload only carries names."""

    name, reads, requires = "consumer", (), ("producer",)

    def __init__(self, wanted=("old", "new")):
        self.wanted, self.resolved = wanted, []

    def check(self, inv, guards):
        return []

    def plan(self, client, inv, guards, cleanup):
        return [Change("create", self.name, "c", payload={"producers": list(self.wanted)})], []

    def apply(self, client, changes, ctx):
        try:
            self.resolved = [ctx.id_of("producer", n) for n in changes[0].payload["producers"]]
        except OmadaError as e:
            raise ApplyError(e, [], changes[0].to_dict()) from e
        return [c.to_dict() for c in changes]


def test_ids_are_resolved_at_apply_time(repo):
    prod, cons = Producer(), Consumer()
    e = engine(repo, [cons, prod])  # registration order is irrelevant
    plan = e.plan()
    assert [c["resource"] for c in plan["changes"]] == ["producer", "consumer"]
    assert plan["changes"][1]["payload"] == {"producers": ["old", "new"]}  # names, not ids
    e.apply(plan["id"])
    assert cons.resolved == ["id-old", "id-new"]


def test_unresolvable_reference_is_an_apply_error(repo):
    e = engine(repo, [Producer(), Consumer(("ghost",))])
    with pytest.raises(ApplyError, match="producer 'ghost' does not exist"):
        e.apply(e.plan()["id"])


def test_apply_context_remember():
    ctx = ApplyContext(None, [])
    ctx.remember("x", "a", "id-a")
    assert ctx.id_of("x", "a") == "id-a"
    with pytest.raises(OmadaError, match="no id known"):
        ctx.id_of("x", "b")
