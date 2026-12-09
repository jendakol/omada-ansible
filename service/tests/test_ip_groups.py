import importlib.util
from pathlib import Path

import pytest
from ruamel.yaml import YAML
from conftest import git
from fakes import FakeController, live_group, live_rule, stored_group
from test_service import ADMIN as H, mcp_call

from omada_core import ip_groups as ipg
from omada_core.changes import ApplyError, DanglingReference, InventoryError
from omada_core.engine import Engine
from omada_core.gitops import Git
from omada_core.resource import ApplyContext

GROUPS_YAML = """\
---
# IP groups (test fixture)

ip_groups:
  # servers by device
  - name: "Servers"
    description: "servers"
    devices:
      - server
      - nas

  # external resolvers
  - name: "Public-DNS"
    addresses:
      - "198.51.100.53/32"  # resolver A
      - "203.0.113.53/32"   # resolver B

ip_port_groups:
  - name: "Servers"  # same name as the IP group
    devices:
      - server
    ports:
      - 53
      - "8000-8080"

# trailing comment
"""
_load = YAML(typ="safe", pure=True).load
SERVERS = [("192.0.2.10", 32, "Device: server"), ("192.0.2.20", 32, "Device: nas")]
DNS = [("198.51.100.53", 32, ""), ("203.0.113.53", 32, "")]
IN_SYNC = [live_group("Servers", SERVERS, group_id="g-srv"), live_group("Public-DNS", DNS, group_id="g-dns"),
           live_group("Servers", SERVERS[:1], ports=["53", "8000-8080"], group_id="g-srv-p")]
PF = [live_rule("web", "443"), live_rule("ssh", "29", fwd="22")]
DEVICES = [{"name": "server", "ip": "192.0.2.10"}, {"name": "nas", "ip": "192.0.2.20"}]


@pytest.fixture
def repo_g(repo):
    path = repo["inv"] / "group_vars/all/security_ip_groups.yml"
    path.write_text(GROUPS_YAML)
    git(repo["root"], "add", str(path))
    git(repo["root"], "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "groups",
        "--", str(path))
    return dict(repo, groups=path)


def engine(repo, ctl):
    return Engine(str(repo["inv"]), guards={"port_forward": {"allowed_external_ports": ["443", "29"]}},
                  git=Git(str(repo["inv"]), "omada-api", "a@example.invalid"), client_factory=ctl)


def ctl_in_sync(**kw):
    return FakeController(PF, groups=IN_SYNC, **kw)


def changes(plan):
    return [(c["resource"], c["action"], c["name"]) for c in plan["changes"]]


def group(ctl, gtype, name):
    return next(g for g in ctl.groups if (g["type"], g["name"]) == (gtype, name))


def body(item, gtype=0, devices=DEVICES):
    (b,) = ipg.desired_state([item], gtype, devices)
    return b


# -- mapping -----------------------------------------------------------------

FILTERS = Path(__file__).resolve().parents[2] / "playbooks/roles/omada_controller/filter_plugins/omada_filters.py"
EXAMPLE = FILTERS.parents[4] / "examples/inventories/example/group_vars/all/security_ip_groups.yml.example"


@pytest.mark.skipif(not FILTERS.exists(), reason="the Ansible roles are not mounted (tests/check.sh)")
def test_body_and_compare_match_the_role_filter():
    spec = importlib.util.spec_from_file_location("omada_filters", FILTERS)
    role = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(role)
    inv = _load(EXAMPLE.read_text())
    names = {d for g in inv["ip_groups"] + inv["ip_port_groups"] for d in g.get("devices") or []}
    devices = [{"name": n, "ip": f"192.0.2.{i + 1}"} for i, n in enumerate(sorted(names))]
    extra = [{"name": "v6", "ipv6_addresses": ["2001:db8::/64"]},
             {"name": "explicit", "ip_list": [{"ip": "192.0.2.0", "mask": 24, "description": "net"}]}]
    for gtype, key in ((0, "ip_groups"), (1, "ip_port_groups")):
        for item in inv[key] + (extra if gtype == 0 else []):
            want = role.omada_ip_group_build(item, gtype, devices)
            assert not want["error"]
            mine = body(item, gtype, devices)
            assert mine == want["body"]
            live = stored_group(mine, "g-1")
            assert ipg.changed_fields(live, mine) == {}
            assert role.omada_diff(live, mine, role.GROUP_WRITE_ONLY) == []


def test_body_mapping():
    b = body({"name": "g", "description": "d", "devices": ["nas"], "addresses": ["198.51.100.0/24"]})
    assert b == {"name": "g", "ipv6List": None, "macAddressList": None, "portList": None, "countryList": None,
                 "portType": None, "portMaskList": None, "domainNamePort": None, "ouiList": None, "description": "d",
                 "count": 0, "type": 0, "ipList": [{"ip": "192.0.2.20", "mask": 32, "description": "Device: nas"},
                                                   {"ip": "198.51.100.0", "mask": 24, "description": ""}]}
    p = body({"name": "p", "ports": [53, "8000-8080"]}, 1)
    assert (p["type"], p["ipList"], p["portList"], p["portType"], p["portMaskList"]) == (1, [], ["53", "8000-8080"], 0, [])
    v6 = body({"name": "v6", "ipv6_addresses": ["2001:db8::/64"]})
    assert (v6["type"], v6["ipList"], v6["ipv6List"]) == (3, None, [{"ip": "2001:db8::", "prefix": 64, "description": ""}])
    explicit = body({"name": "e", "devices": ["nas"], "ip_list": [{"ip": "192.0.2.0", "mask": 24}]})
    assert explicit["ipList"] == [{"ip": "192.0.2.0", "mask": 24, "description": ""}]  # replaces devices


@pytest.mark.parametrize("item, gtype, error", [
    ({"name": "g"}, 0, "no IP address"),
    ({"name": "g", "devices": []}, 0, "no IP address"),
    ({"name": "p", "devices": ["nas"]}, 1, "at least one port"),
    ({"name": "p", "ports": []}, 1, "at least one port"),
    ({"name": "p", "ports": [70000]}, 1, "invalid port"),
    ({"name": "p", "ports": ["90-80"]}, 1, "invalid port"),
    ({"name": "g", "addresses": ["198.51.100.1"]}, 0, "invalid IPv4"),
    ({"name": "g", "addresses": ["198.51.100.1/0"]}, 0, "invalid IPv4"),
    ({"name": "g", "addresses": ["198.51.100.300/32"]}, 0, "invalid IPv4"),
    ({"name": "g", "ip_list": [{"ip": "192.0.2.1", "mask": 33}]}, 0, "invalid IPv4"),
    ({"name": "g", "ipv6_addresses": ["2001:db8::"]}, 0, "invalid IPv6"),
    ({"name": "g", "addresses": ["192.0.2.1/32"], "ipv6_addresses": ["2001:db8::/64"]}, 0, "mixes IPv4"),
    ({"name": "p", "ports": [53], "ipv6_addresses": ["2001:db8::/64"]}, 1, "unknown key"),
    ({"name": "g", "addresses": ["192.0.2.1/32"], "ports": [53]}, 0, "unknown key"),
    ({"name": "x" * 65, "addresses": ["192.0.2.1/32"]}, 0, "longer than 64"),
    ({"addresses": ["192.0.2.1/32"]}, 0, "without name"),
    ({"name": "g", "devices": "nas"}, 0, "must be a list"),
    ({"name": "g", "devices": ["ghost"]}, 0, "unknown device"),
])
def test_invalid_groups(item, gtype, error):
    with pytest.raises(InventoryError, match=error):
        ipg.desired_state([item], gtype, DEVICES + [{"name": "noip"}])


def test_unknown_device_is_a_dangling_reference_and_a_device_without_ip_an_error():
    with pytest.raises(DanglingReference):
        body({"name": "g", "devices": ["ghost"]})
    with pytest.raises(InventoryError, match="device 'noip' has no ip"):
        body({"name": "g", "devices": ["noip"]}, devices=DEVICES + [{"name": "noip"}])


def test_duplicates_per_type_only():
    g = {"name": "dup", "addresses": ["192.0.2.1/32"]}
    with pytest.raises(InventoryError, match="IP group 'dup' defined twice"):
        ipg.desired_state([g, g], 0, [])
    inv = {"ip_groups": [g], "ip_port_groups": [dict(g, ports=[53])], "devices": []}
    assert ipg.IpGroups().check(inv, {}) == [] and ipg.IpPortGroups().check(inv, {}) == []


# -- compare -----------------------------------------------------------------

@pytest.mark.parametrize("gtype, change, field", [
    (0, lambda g: g["ipList"][0].update(ip="192.0.2.99"), "ipList"),
    (0, lambda g: g["ipList"][0].update(mask=24), "ipList"),
    (0, lambda g: g["ipList"][0].update(description="hand"), "ipList"),
    (0, lambda g: g["ipList"].reverse(), "ipList"),  # order is significant
    (0, lambda g: g["ipList"].append({"ip": "192.0.2.1", "mask": 32, "description": ""}), "ipList"),
    (0, lambda g: g["ipList"][0].pop("description"), "ipList"),
    (0, lambda g: g.update(macAddressList=["AA-BB-CC-DD-EE-FF"]), "macAddressList"),
    (1, lambda g: g["portList"].reverse(), "portList"),
    (1, lambda g: g["portList"].append("22"), "portList"),
    (1, lambda g: g.update(portType=1), "portType"),
    (1, lambda g: g.update(portMaskList=["x"]), "portMaskList"),
    (1, lambda g: g["ipList"].pop(), "ipList"),
])
def test_drift_of_each_field(gtype, change, field):
    live = [live_group("Servers", SERVERS, ports=["53", "8000-8080"] if gtype else None, group_id="g1")]
    item = {"name": "Servers", "devices": ["server", "nas"], **({"ports": [53, "8000-8080"]} if gtype else {})}
    desired = ipg.desired_state([item], gtype, DEVICES)
    types = (1,) if gtype else (0, 3)
    assert ipg.diff(desired, live, "r", types, True, True) == []
    change(live[0])
    (c,) = ipg.diff(desired, live, "r", types, True, True)
    assert (c.action, c.id, list(c.fields)) == ("update", "g1", [field])


def test_loose_types_and_write_only_fields_are_equal():
    desired = ipg.desired_state([{"name": "p", "description": "new", "addresses": ["192.0.2.1/32"],
                                  "ports": [53]}], 1, [])
    live = live_group("p", [("192.0.2.1", "32", "")], ports=[53])  # mask as string, port as int
    live.update(type="1", description="old", count=7, resource=1, ipv6List=[], ouiList=None, groupId="g")
    assert ipg.diff(desired, [live], "r", (1,), True, True) == []


def test_cleanup_and_built_ins():
    live = IN_SYNC + [live_group("rogue", DNS), live_group("rogue-p", [], ports=["1"]),
                      dict(live_group("v6-rogue", []), type=3, ipList=None, ipv6List=[{"ip": "2001:db8::", "prefix": 64}]),
                      live_group("IPGroup_Any", [("0.0.0.0", 0, "")]),
                      live_group("My-Group_Any", DNS), live_group("IPGroup_Any", [], ports=["1"])]
    want = {k: ipg.desired_state(_load(GROUPS_YAML)[k], t, DEVICES)
            for k, t in (("ip_groups", 0), ("ip_port_groups", 1))}
    got = [(c.action, c.name, c.id) for c in ipg.diff(want["ip_groups"], live, "ip_groups", (0, 3), True, True)]
    # never IPGroup_Any or an IPv6 group; a user group whose name merely ends in Group_Any is managed
    assert got == [("delete", "rogue", "g-rogue"), ("delete", "My-Group_Any", "g-My-Group_Any")]
    got = [(c.action, c.name) for c in ipg.diff(want["ip_port_groups"], live, "ip_port_groups", (1,), True, True)]
    assert got == [("delete", "rogue-p"), ("delete", "IPGroup_Any")]  # the name is built in for type 0 only
    assert ipg.diff(want["ip_groups"], live, "ip_groups", (0, 3), False, True) == []


def test_unmanaged_inventory_makes_no_controller_calls():
    ctl = FakeController(groups=IN_SYNC)
    assert ipg.IpGroups().plan(ctl, {"devices": DEVICES}, {}, True) == ([], [])
    assert ctl.calls == []
    # one list defined: both types are managed (as the role), so the other type's groups are deleted
    changes_, _ = ipg.IpGroups().plan(ctl, {"ip_port_groups": [], "devices": DEVICES}, {}, True)
    assert sorted(c.name for c in changes_) == ["Public-DNS", "Servers"]
    assert [c[1] for c in ctl.calls] == [f"{ipg.PATH}/0", f"{ipg.PATH}/3"]


def test_ids_include_built_ins_and_creates_are_remembered():
    ctl = FakeController(groups=IN_SYNC)
    assert ipg.IpGroups().ids(ctl) == {"IPGroup_Any": "g-any", "Servers": "g-srv", "Public-DNS": "g-dns",
                                       "IPv6Group_Any": "BI-IPv6Group_Any"}
    ctx = ApplyContext(ctl, [ipg.IpPortGroups()])
    (c,) = ipg.diff(ipg.desired_state([{"name": "new", "ports": [1]}], 1, []), [], "ip_port_groups", (1,), True, True)
    ipg.IpPortGroups().apply(ctl, [c], ctx)
    assert ctx.id_of("ip_port_groups", "new") == group(ctl, 1, "new")["groupId"]


# -- engine ------------------------------------------------------------------

def test_in_sync_and_description_only_change(repo_g):
    ctl = ctl_in_sync()
    e = engine(repo_g, ctl)
    assert e.plan()["changes"] == []
    e.upsert("ip_groups", "Servers", {"description": "renamed"})  # never returned: cannot be compared
    assert e.plan()["changes"] == []


def test_create_update_delete(repo_g):
    ctl = ctl_in_sync()
    e = engine(repo_g, ctl)
    e.upsert("ip_groups", "Lab", {"addresses": ["198.51.100.0/24"], "description": "lab"})
    e.upsert("ip_port_groups", "Lab", {"devices": ["nas"], "ports": [22, 443]})
    plan = e.plan()
    assert changes(plan) == [("ip_groups", "create", "Lab"), ("ip_port_groups", "create", "Lab")]
    e.apply(plan["id"])
    assert group(ctl, 0, "Lab")["ipList"] == [{"ip": "198.51.100.0", "mask": 24, "description": ""}]
    assert group(ctl, 1, "Lab")["portList"] == ["22", "443"]
    assert e.plan()["changes"] == []
    assert git(repo_g["root"], "log", "-1", "--format=%s").strip() == \
        "omada: ip_groups create Lab; ip_port_groups create Lab"

    e.upsert("ip_port_groups", "Lab", {"ports": [443, 22]})  # order only
    plan = e.plan()
    assert changes(plan) == [("ip_port_groups", "update", "Lab")]
    assert plan["changes"][0]["fields"] == {"portList": {"from": ["22", "443"], "to": ["443", "22"]}}
    e.apply(plan["id"])
    patch = [c for c in ctl.calls if c[0] == "PATCH"][-1]
    assert patch[1] == f"{ipg.PATH}/1/{group(ctl, 1, 'Lab')['groupId']}" and patch[2]["resource"] == 0
    assert group(ctl, 1, "Lab")["portList"] == ["443", "22"]

    e.delete("ip_groups", "Lab")  # the IP-Port group of the same name stays
    plan = e.plan()
    assert changes(plan) == [("ip_groups", "delete", "Lab")]
    e.apply(plan["id"])
    assert [c[:2] for c in ctl.calls if c[0] == "DELETE"] == [("DELETE", f"{ipg.PATH}/0/g-new-1")]
    assert group(ctl, 1, "Lab")


def test_device_ip_change_updates_the_groups(repo_g):
    ctl = ctl_in_sync()
    e = engine(repo_g, ctl)
    e.upsert("devices", "server", {"ip": "192.0.2.11"})
    plan = e.plan()
    assert sorted(changes(plan)) == [("ip_groups", "update", "Servers"), ("ip_port_groups", "update", "Servers"),
                                     ("port_forward", "update", "ssh"), ("port_forward", "update", "web")]
    e.apply(plan["id"])
    assert group(ctl, 0, "Servers")["ipList"][0] == {"ip": "192.0.2.11", "mask": 32, "description": "Device: server"}
    assert group(ctl, 1, "Servers")["ipList"][0]["ip"] == "192.0.2.11"


def test_device_references(repo_g):
    e = engine(repo_g, ctl_in_sync())
    with pytest.raises(DanglingReference, match="IP group 'Servers': devices refers to an unknown device"):
        e.upsert("ip_groups", "Servers", {"devices": ["server", "ghost"]})
    with pytest.raises(DanglingReference, match=r"\(new\): devices refers to an unknown device"):
        e.upsert("ip_port_groups", "ghost-p", {"devices": ["ghost"], "ports": [1]})
    with pytest.raises(DanglingReference, match="device 'nas' is still referenced by IP group 'Servers'"):
        e.delete("devices", "nas")
    with pytest.raises(InventoryError, match="device 'nas' has no ip"):
        e.upsert("devices", "nas", {"ip": None})
    assert git(repo_g["root"], "status", "--porcelain", "net").strip() == ""


def test_empty_lists_are_refused_on_edit(repo_g):
    e = engine(repo_g, ctl_in_sync())
    with pytest.raises(InventoryError, match="no IP address"):
        e.upsert("ip_groups", "Public-DNS", {"addresses": []})
    with pytest.raises(InventoryError, match="at least one port"):
        e.upsert("ip_port_groups", "Servers", {"ports": None})
    e.upsert("ip_port_groups", "Servers", {"devices": None})  # no members is fine for an IP-Port group
    plan = e.plan()
    assert plan["changes"][0]["fields"]["ipList"]["to"] == []


def test_ipv6_switch_creates_the_new_type_and_deletes_the_old(repo_g):
    ctl = ctl_in_sync()
    e = engine(repo_g, ctl)
    e.upsert("ip_groups", "Public-DNS", {"addresses": None, "ipv6_addresses": ["2001:db8::53/128"]})
    plan = e.plan()
    assert changes(plan) == [("ip_groups", "create", "Public-DNS"), ("ip_groups", "delete", "Public-DNS")]
    e.apply(plan["id"])
    assert group(ctl, 3, "Public-DNS")["ipv6List"] == [{"ip": "2001:db8::53", "prefix": 128, "description": ""}]
    assert not any(g["type"] == 0 and g["name"] == "Public-DNS" for g in ctl.groups)
    assert e.plan()["changes"] == []


def test_failed_write_rolls_back_the_touched_groups(repo_g):
    ctl = ctl_in_sync()
    ctl.fail_groups.add(("POST", 1, "New"))
    e = engine(repo_g, ctl)
    before = [dict(g) for g in ctl.groups]
    e.upsert("ip_groups", "Public-DNS", {"addresses": ["198.51.100.54/32"]})
    e.upsert("ip_port_groups", "New", {"ports": [1]})
    with pytest.raises(ApplyError, match="create New failed: .*already applied: update Public-DNS") as err:
        e.apply(e.plan()["id"])
    rb = err.value.rollback
    assert rb["status"] == "success", rb
    assert [(c["resource"], c["action"], c["name"]) for c in rb["applied"]] == [("ip_groups", "update", "Public-DNS")]
    assert ctl.groups == before


def test_rollback_deletes_a_group_the_failed_apply_created(repo_g):
    ctl = ctl_in_sync()
    ctl.fail_groups.add(("POST", 1, "Bad"))
    e = engine(repo_g, ctl)
    e.upsert("ip_groups", "Made", {"addresses": ["198.51.100.1/32"]})
    e.upsert("ip_port_groups", "Bad", {"ports": [1]})
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    assert [(c["action"], c["name"]) for c in err.value.rollback["applied"]] == [("delete", "Made")]
    assert not any(g["name"] in ("Made", "Bad") for g in ctl.groups)


def test_yaml_edits_keep_comments(repo_g):
    e = engine(repo_g, ctl_in_sync())
    e.upsert("ip_groups", "Servers", {"description": "all servers"})
    e.upsert("ip_groups", "Lab", {"devices": ["nas"], "addresses": ["198.51.100.0/24"]})
    text = repo_g["groups"].read_text()
    for kept in ("# IP groups (test fixture)", "# servers by device", "# external resolvers",
                 '"198.51.100.53/32"  # resolver A', "# same name as the IP group", "# trailing comment"):
        assert kept in text, kept
    assert '    description: "all servers"\n' in text
    assert '  - name: "Lab"\n    devices:\n      - nas\n    addresses:\n      - "198.51.100.0/24"\n' in text
    assert text.rstrip().endswith("# trailing comment")
    # a list that is replaced loses the comments of its items; the others stay
    e.upsert("ip_groups", "Public-DNS", {"addresses": ["198.51.100.53/32"]})
    text = repo_g["groups"].read_text()
    assert "# resolver A" not in text and "# servers by device" in text and "# trailing comment" in text
    assert ('  - name: "Public-DNS"\n    addresses:\n      - "198.51.100.53/32"\n\n  - name: "Lab"\n' in text
            and '      - "198.51.100.0/24"\n\nip_port_groups:\n' in text)


def test_appended_item_keeps_the_eol_comment_of_the_previous_last_item(repo_g):
    e = engine(repo_g, ctl_in_sync())
    e.upsert("ip_port_groups", "Web", {"addresses": ["198.51.100.80/32"], "ports": [80]})
    e.upsert("ip_groups", "Lab", {"addresses": ["198.51.100.0/24"]})
    text = repo_g["groups"].read_text()
    assert '      - "203.0.113.53/32"   # resolver B\n\n  - name: "Lab"\n' in text
    assert '      - "198.51.100.0/24"\n\nip_port_groups:\n' in text
    assert text.endswith('  - name: "Web"\n    addresses:\n      - "198.51.100.80/32"\n    ports:\n      - 80\n'
                         '\n# trailing comment\n')
    e.delete("ip_groups", "Lab")
    assert '      - "203.0.113.53/32"   # resolver B\n\nip_port_groups:\n' in repo_g["groups"].read_text()


def test_new_list_goes_to_the_groups_file(repo):
    e = engine(repo, FakeController(PF))
    r = e.upsert("ip_port_groups", "dns", {"addresses": ["192.0.2.53/32"], "ports": [53]})
    assert r["file"] == "security_ip_groups.yml"
    path = repo["inv"] / "group_vars/all/security_ip_groups.yml"
    assert _load(path.read_text()) == {"ip_port_groups": [
        {"name": "dns", "addresses": ["192.0.2.53/32"], "ports": [53]}]}
    e.discard()
    assert not path.exists()


# -- REST / MCP --------------------------------------------------------------

def test_rest(client):
    r = client.patch("/api/v1/ip-groups/lab", headers=H,
                     json={"devices": ["server"], "ip_list": None, "addresses": ["198.51.100.0/24"]})
    assert r.status_code == 200, r.text
    assert r.json()["item"] == {"name": "lab", "devices": ["server"], "addresses": ["198.51.100.0/24"]}
    assert client.get("/api/v1/ip-groups/lab", headers=H).json()["devices"] == ["server"]
    assert client.get("/api/v1/ip-groups/nope", headers=H).status_code == 404
    assert client.get("/api/v1/ip-port-groups/lab", headers=H).status_code == 404  # another type
    r = client.patch("/api/v1/ip-port-groups/lab", headers=H, json={"ip_list": [{"ip": "192.0.2.1", "mask": 32}],
                                                                   "ports": [80, "8000-8080"]})
    assert r.status_code == 200, r.text
    assert [g["name"] for g in client.get("/api/v1/ip-port-groups", headers=H).json()] == ["lab"]
    for bad in ({"addresses": ["198.51.100.0"]}, {"devices": ["ghost"]}, {"ports": [1]}, {"vlan": 1}):
        assert client.patch("/api/v1/ip-groups/bad", headers=H, json=bad).status_code == 422, bad
    plan = client.post("/api/v1/plan", headers=H).json()
    assert sorted((c["resource"], c["action"], c["name"]) for c in plan["changes"]) == \
        [("ip_groups", "create", "lab"), ("ip_port_groups", "create", "lab")]
    assert client.delete("/api/v1/ip-groups/lab", headers=H).json()["action"] == "deleted"
    assert client.delete("/api/v1/ip-groups/lab", headers=H).status_code == 404


def test_mcp(client):
    def call(tool, args):
        return mcp_call(client, "tools/call", {"name": tool, "arguments": args}).json()["result"]

    res = call("set_ip_port_group", {"name": "dns", "devices": ["server"], "ports": [53, "5353"]})
    assert not res["isError"], res
    res = call("set_ip_group", {"name": "dns", "ip_list": [{"ip": "192.0.2.53", "mask": 32, "description": "x"}]})
    assert not res["isError"], res
    assert call("list_ip_port_groups", {})["structuredContent"]["result"] == \
        [{"name": "dns", "devices": ["server"], "ports": [53, "5353"]}]
    res = call("set_ip_group", {"name": "dns", "remove": ["ip_list"]})
    assert res["isError"] and "no IP address" in res["content"][0]["text"]
    assert not call("delete_ip_group", {"name": "dns"})["isError"]
    assert call("list_ip_groups", {})["structuredContent"]["result"] == []


def _load_yaml11(text):
    """As Ansible reads it (YAML 1.1: yes/no/on/off are booleans, 1:20 is a number)."""
    try:
        import yaml
        return yaml.safe_load(text)
    except ImportError:
        return YAML(typ="safe", pure=True).load("%YAML 1.1\n" + text)


def test_ambiguous_device_names_are_quoted(repo_g):
    e = engine(repo_g, ctl_in_sync())
    odd = ["yes", "Off", "null", "~", "1:20", "012", "1e3", "2024-01-01"]
    for i, n in enumerate(odd):
        e.upsert("devices", n, {"ip": f"192.0.2.{100 + i}"})
    e.upsert("ip_groups", "Odd", {"devices": ["server", *odd]})
    text = repo_g["groups"].read_text()
    item = next(g for g in _load_yaml11(text)["ip_groups"] if g["name"] == "Odd")
    assert item["devices"] == ["server", *odd]
    assert "- server\n" in text  # plain names stay unquoted, like the example inventory


def test_rollback_warns_about_an_ipv6_group_it_cannot_remove(repo_g):
    ctl = ctl_in_sync()
    ctl.fail_groups.add(("POST", 1, "Bad"))
    e = engine(repo_g, ctl)
    e.upsert("ip_groups", "V6", {"ipv6_addresses": ["2001:db8::/64"]})
    e.upsert("ip_port_groups", "Bad", {"ports": [1]})
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    rb = err.value.rollback
    assert rb["status"] == "success" and rb["applied"] == []  # status semantics unchanged
    assert rb["warnings"] == ["IPv6 group 'V6' created by the failed apply may remain (IPv6 groups are never "
                              "deleted automatically); if it exists, delete it on the controller by hand"]
    assert "warning: IPv6 group 'V6'" in str(err.value)
    assert group(ctl, 3, "V6")  # still there
    # a rollback that removes everything it created has no warnings
    ctl.fail_groups.add(("POST", 1, "Bad2"))
    e.delete("ip_groups", "V6")
    e.upsert("ip_groups", "Made", {"addresses": ["198.51.100.1/32"]})
    e.upsert("ip_port_groups", "Bad2", {"ports": [1]})
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    assert err.value.rollback["warnings"] == []
