"""PPSK profiles: inventory -> payloads, diff on the detail (clear-text passwords), apply, ordering, secrets."""
import json

import pytest
from conftest import git
from fakes import FakeController, live_ppsk
from test_dhcp import IN_SYNC, PF, changes, engine, repo_dev  # noqa: F401 - repo_dev is a fixture
from test_service import ADMIN as H, mcp_call

from omada_core import ppsk_profiles as pp
from omada_core.changes import ApplyError, Change, DanglingReference, InventoryError
from omada_core.client import OmadaError
from omada_core.resource import BaseResource, ordered

PW1, PW2, PW3 = "fake-psk-alpha-0001", "fake-psk-beta-0002", "fake-psk-gamma-0003"
NAMES = {"IoT": 20, "Lab": 40}
KIDS = {"name": "kids", "entries": [{"name": "alice", "psk": PW1, "vlan": "IoT"},
                                    {"name": "bob", "psk": PW2, "vlan": 30}, {"name": "guest", "psk": PW3}]}


def kids_live(**kw):
    return live_ppsk("kids", [("alice", PW1, 20), ("bob", PW2, 30), ("guest", PW3, None)], **kw)


def plan_of(ctl, profiles, cleanup=True, names=NAMES):
    return pp.diff(ctl, pp.desired_state(profiles, names), pp._profile_list(ctl), cleanup)


@pytest.fixture
def kctl():
    """A controller that has the profile `kids`."""
    return FakeController(PF, IN_SYNC, ppsk_profiles=[kids_live()])


@pytest.fixture
def ctl():
    return FakeController(PF, IN_SYNC)


def seed(e):
    """The inventory (and the controller) have the profile `kids`; committed."""
    e.upsert("ppsk_profiles", "kids", {"entries": KIDS["entries"]})
    e.apply(e.plan()["id"])


# -- mapping ----------------------------------------------------------------------------------------------

def test_vlan_by_name_number_text_or_omitted():
    (p,) = pp.desired_state([KIDS], NAMES)
    assert p["entries"] == [{"name": "alice", "psk": PW1, "vlan": 20}, {"name": "bob", "psk": PW2, "vlan": 30},
                            {"name": "guest", "psk": PW3}]
    assert pp.desired_state([{"name": "x", "entries": [{"name": "a", "psk": 12345678, "vlan": " 10 "}]}], NAMES) == [
        {"name": "x", "entries": [{"name": "a", "psk": "12345678", "vlan": 10}]}]


def test_payload_follows_the_role():
    (p,) = pp.desired_state([KIDS], NAMES)
    assert pp.body(p) == {"profileName": "kids", "type": 0, "ppsk": [
        {"name": "alice", "psk": PW1, "vlan": 20, "mac": ""}, {"name": "bob", "psk": PW2, "vlan": 30, "mac": ""},
        {"name": "guest", "psk": PW3, "mac": ""}]}


@pytest.mark.parametrize("profiles, text", [
    ([{"entries": []}], "without name"),
    ([{"name": "k", "x": 1}], "unknown key"),
    ([{"name": "k", "entries": "a"}], "entries must be a list"),
    ([{"name": "k", "entries": ["a"]}], "must be a mapping"),
    ([{"name": "k", "entries": [{"psk": PW1}]}], "entry without name"),
    ([{"name": "k", "entries": [{"name": "a", "psk": PW1, "x": 1}]}], "unknown key"),
    ([{"name": "k", "entries": [{"name": "a"}]}], "psk must be a non-empty string"),
    ([{"name": "k", "entries": [{"name": "a", "psk": ""}]}], "psk must be a non-empty string"),
    ([{"name": "k", "entries": [{"name": "a", "psk": True}]}], "psk must be a non-empty string"),
    ([{"name": "k", "entries": [{"name": "a", "psk": PW1, "vlan": 0}]}], "vlan must be a number 1-4094"),
    ([{"name": "k", "entries": [{"name": "a", "psk": PW1, "vlan": "4095"}]}], "vlan must be a number"),
    ([{"name": "k", "entries": [{"name": "a", "psk": PW1, "vlan": True}]}], "VLAN name or number"),
    ([{"name": "k", "entries": [{"name": "a", "psk": PW1, "vlan": "Nope"}]}], "unknown VLAN"),
    ([{"name": "k", "entries": [{"name": "a", "psk": PW1}, {"name": "a", "psk": PW2}]}], "used twice"),
    ([{"name": "k"}, {"name": "k"}], "name is used twice"),
])
def test_invalid_profiles_are_refused_without_echoing_passwords(profiles, text):
    with pytest.raises(InventoryError, match=text) as err:
        pp.desired_state(profiles, NAMES)
    assert not any(pw in str(err.value) for pw in (PW1, PW2))


def test_offline_check_does_not_resolve_names():
    assert pp.desired_state([{"name": "k", "entries": [{"name": "a", "psk": PW1, "vlan": "Nope"}]}]) == [
        {"name": "k", "entries": [{"name": "a", "psk": PW1}]}]


# -- diff -------------------------------------------------------------------------------------------------

def test_in_sync_ignores_mac_order_and_a_zero_vlan(kctl):
    live = kids_live()
    live["ppsk"].reverse()
    live["ppsk"][0]["mac"] = "AA-BB-CC-DD-EE-01"
    live["ppsk"][0]["vlan"] = 0
    kctl.ppsk[:] = [live]
    assert plan_of(kctl, [KIDS]) == []


@pytest.mark.parametrize("edit", [
    lambda e: e[0].update(psk="changed-fake"),
    lambda e: e[1].update(vlan=31),
    lambda e: e[2].update(vlan=10),
    lambda e: e[0].pop("vlan"),
    lambda e: e[0].update(name="alice2"),
    lambda e: e.pop(),
    lambda e: e.append({"name": "extra", "psk": "x-fake-extra"}),
])
def test_each_difference_is_an_update_with_the_entries_masked(kctl, edit):
    edit(kctl.ppsk[0]["ppsk"])
    (c,) = plan_of(kctl, [KIDS])
    assert (c.action, c.name, c.id) == ("update", "kids", "ppsk-kids") and list(c.fields) == ["ppsk"]
    assert c.payload["profileName"] == "kids"
    d = json.dumps(c.to_dict())
    assert not any(s in d for s in (PW1, PW2, PW3, "changed-fake", "x-fake-extra"))
    assert d.count('"psk": "***') >= 2


def test_a_changed_password_shows_as_a_changed_fingerprint_only(kctl):
    d0 = plan_of(kctl, [KIDS], cleanup=False)
    assert d0 == []
    kctl.ppsk[0]["ppsk"][0]["psk"] = "changed-fake"
    (c,) = plan_of(kctl, [KIDS])
    old, new = (c.to_dict()["fields"]["ppsk"][k][0] for k in ("from", "to"))
    assert old["name"] == new["name"] == "alice" and old["psk"] != new["psk"] and old["psk"].startswith("***")
    assert c.to_dict()["fields"]["ppsk"]["from"][1] == c.to_dict()["fields"]["ppsk"]["to"][1]


def test_create_and_cleanup_delete(kctl):
    other = {"name": "other", "entries": [{"name": "o", "psk": "other-fake-0004"}]}
    cs = plan_of(kctl, [KIDS, other])
    assert [(c.action, c.name) for c in cs] == [("create", "other")]
    assert cs[0].payload["ppsk"] == [{"name": "o", "psk": "other-fake-0004", "mac": ""}]
    cs = plan_of(kctl, [other])
    assert [(c.action, c.name, c.id) for c in cs] == [("create", "other", None), ("delete", "kids", "ppsk-kids")]
    assert [c.action for c in plan_of(kctl, [other], cleanup=False)] == ["create"]


def test_only_profiles_of_the_inventory_are_read_in_detail(kctl):
    kctl.ppsk.append(live_ppsk("old", [("x", "fake-old-0005", None)]))
    plan_of(kctl, [KIDS])
    assert [p for m, p, _ in kctl.calls if m == "GET"] == [pp.PATH, f"{pp.PATH}/ppsk-kids"]


def test_list_may_come_paged(ctl):
    class Paged(FakeController):
        def site_request(self, method, path, json=None, params=None):
            r = super().site_request(method, path, json, params)
            return {"data": r, "totalRows": len(r)} if path == pp.PATH and method == "GET" else r
    c = Paged(ppsk_profiles=[kids_live()])
    assert plan_of(c, [KIDS]) == []


def test_warnings_for_a_mac():
    w = pp.PpskProfiles().warnings({"ppsk_profiles": [{"name": "k", "entries": [
        {"name": "a", "psk": PW1, "mac": "AA-BB-CC-DD-EE-01"}, {"name": "b", "psk": PW2, "mac": ""}, {"name": "c"}]}]})
    assert len(w) == 2 and "mac is not applied" in w[0] and PW1 not in " ".join(w)


# -- engine: management, ordering, apply ----------------------------------------------------------------------

def test_not_managed_without_the_key_but_managed_when_empty(repo_dev, kctl):
    ctl = kctl
    e = engine(repo_dev, ctl)
    assert e.plan()["changes"] == [] and not any(m == "GET" and p.startswith(pp.PATH) for m, p, _ in ctl.calls)
    e.upsert("ppsk_profiles", "kids", {"entries": []})
    e.delete("ppsk_profiles", "kids")
    assert changes(e.plan()) == [("ppsk_profiles", "delete", "kids")]  # the key stays, now an empty list


def test_create_update_delete_and_ids(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    seed(e)
    assert e.plan()["changes"] == []
    e.upsert("ppsk_profiles", "iot", {"entries": [{"name": "cam", "psk": "fake-cam-0006", "vlan": 20}]})
    e.upsert("ppsk_profiles", "kids", {"entries": [{"name": "alice", "vlan": 20}, {"name": "bob", "psk": "new-fake-1"}]})
    plan = e.plan()
    assert changes(plan) == [("ppsk_profiles", "update", "kids"), ("ppsk_profiles", "create", "iot")]
    e.apply(plan["id"])
    by = {p["profileName"]: p for p in ctl.ppsk}
    assert by["iot"]["ppsk"] == [{"name": "cam", "psk": "fake-cam-0006", "vlan": 20, "mac": ""}]
    # alice keeps its stored password, bob's changed, and bob lost its VLAN
    assert by["kids"]["ppsk"] == [{"name": "alice", "psk": PW1, "vlan": 20, "mac": ""},
                                  {"name": "bob", "psk": "new-fake-1", "mac": ""}]
    assert by["kids"]["resource"] == 0
    assert e.plan()["changes"] == []
    e.delete("ppsk_profiles", "iot")
    e.apply(e.plan()["id"])
    assert [p["profileName"] for p in ctl.ppsk] == ["kids"]
    assert pp.PpskProfiles().ids(ctl) == {"kids": ctl.ppsk[0]["id"]}


def test_a_new_vlan_is_resolved_before_it_exists(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    e.upsert("vlans", "Lab", {"id": 40, "subnet": "192.168.40.0/24"})
    e.upsert("ppsk_profiles", "lab", {"entries": [{"name": "a", "psk": PW1, "vlan": "Lab"},
                                                   {"name": "b", "psk": PW2, "vlan": 40}]})
    plan = e.plan()
    assert changes(plan) == [("vlans", "create", "Lab"), ("ppsk_profiles", "create", "lab")]
    assert [x["vlan"] for x in plan["changes"][1]["payload"]["ppsk"]] == [40, 40]
    e.apply(plan["id"])
    assert [x["vlan"] for x in ctl.ppsk[-1]["ppsk"]] == [40, 40] and e.plan()["changes"] == []


def test_references_to_vlans_are_checked(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    with pytest.raises(DanglingReference, match="PPSK profile.*entries.vlan refers to an unknown VLAN"):
        e.upsert("ppsk_profiles", "k", {"entries": [{"name": "a", "psk": PW1, "vlan": "Nope"}]})
    e.upsert("ppsk_profiles", "k", {"entries": [{"name": "a", "psk": PW1, "vlan": "IoT"}]})
    with pytest.raises(DanglingReference, match=r"PPSK profile 'k' \(entries.vlan\)"):
        e.delete("vlans", "IoT")
    e.upsert("vlans", "IoT", {"id": 21})  # referred to by name: the new number is applied
    e.upsert("ppsk_profiles", "n", {"entries": [{"name": "a", "psk": PW1, "vlan": 30}]})
    with pytest.raises(DanglingReference, match=r"PPSK profile 'n' \(entries.vlan\)"):
        e.upsert("vlans", "Guest", {"id": 31})
    with pytest.raises(InventoryError, match="psk must be a non-empty string"):
        e.upsert("ppsk_profiles", "k", {"entries": [{"name": "new", "vlan": "IoT"}]})  # nothing stored to keep


def test_registered_order_and_deferred_deletes():
    r = pp.PpskProfiles()
    assert (r.requires, r.inline_deletes) == (("vlans",), False)

    class Wifi(BaseResource):
        name, reads, requires = "wifi", (), ("ppsk_profiles",)

    from omada_core.engine import RESOURCES
    order = [x.name for x in ordered([Wifi(), *RESOURCES])]
    assert order.index("vlans") < order.index("ppsk_profiles") < order.index("wifi")  # deletes: the reverse


def test_vlan_and_profile_deleted_together_profile_goes_first(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    e.upsert("vlans", "Lab", {"id": 40, "subnet": "192.168.40.0/24"})
    e.upsert("ppsk_profiles", "lab", {"entries": [{"name": "a", "psk": PW1, "vlan": "Lab"}]})
    e.apply(e.plan()["id"])
    e.delete("ppsk_profiles", "lab")
    e.delete("vlans", "Lab")
    plan = e.plan()
    assert sorted(changes(plan)) == [("ppsk_profiles", "delete", "lab"), ("vlans", "delete", "Lab")]
    applied = e.apply(plan["id"])["applied"]
    assert [(c["resource"], c["action"]) for c in applied] == [("ppsk_profiles", "delete"), ("vlans", "delete")]
    assert ctl.ppsk == [] and [n["vlan"] for n in ctl.networks] == [1, 20, 30]


def test_profile_in_use_by_an_ssid_is_not_deleted_before_it_is_let_go(repo_dev):
    ctl = FakeController(PF, IN_SYNC, ppsk_profiles=[kids_live(ssids=["home"])])
    e = engine(repo_dev, ctl)
    e.upsert("ppsk_profiles", "x", {"entries": []})
    e.delete("ppsk_profiles", "x")
    with pytest.raises(ApplyError, match="delete kids failed") as err:
        e.apply(e.plan()["id"])
    assert "used by an SSID" in str(err.value)


# -- failures and rollback ------------------------------------------------------------------------------------

def test_failed_create_rolls_back_the_created_profile_and_the_vlan(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    seed(e)
    e.upsert("vlans", "Lab", {"id": 40, "subnet": "192.168.40.0/24"})
    e.upsert("ppsk_profiles", "lab", {"entries": [{"name": "a", "psk": PW1, "vlan": "Lab"}]})
    e.upsert("ppsk_profiles", "iot", {"entries": [{"name": "c", "psk": PW2, "vlan": "IoT"}]})
    ctl.fail_ppsk.add(("POST", "iot"))
    with pytest.raises(ApplyError, match="create iot failed") as err:
        e.apply(e.plan()["id"])
    rb = err.value.rollback
    assert rb["status"] == "success", rb
    assert [p["profileName"] for p in ctl.ppsk] == ["kids"] and [n["vlan"] for n in ctl.networks] == [1, 20, 30]
    assert PW1 not in str(err.value) and PW2 not in str(err.value)


def test_failed_update_is_rolled_back_to_head(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    seed(e)
    e.upsert("ppsk_profiles", "kids", {"entries": [{"name": "alice", "psk": "changed-fake-9"}]})
    ctl.fail_ppsk.add(("POST", "kids"))
    with pytest.raises(ApplyError, match="update kids failed") as err:
        e.apply(e.plan()["id"])
    assert err.value.rollback["status"] == "success"
    assert [x["psk"] for x in ctl.ppsk[0]["ppsk"]] == [PW1, PW2, PW3]
    assert "changed-fake-9" not in str(err.value)


def test_manual_rollback_deletes_a_profile_that_is_not_in_head(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    seed(e)
    ctl.ppsk.append(live_ppsk("rogue", [("r", "fake-rogue-0008", None)]))
    ctl.ppsk[0]["ppsk"][1]["psk"] = "drifted-fake"
    plan = e.rollback_plan()
    assert changes(plan) == [("ppsk_profiles", "update", "kids"), ("ppsk_profiles", "delete", "rogue")]
    e.apply(plan["id"])
    assert [p["profileName"] for p in ctl.ppsk] == ["kids"] and ctl.ppsk[0]["ppsk"][1]["psk"] == PW2


def test_controller_errors_do_not_carry_passwords(kctl):
    kctl.fail_ppsk.add(("POST", "kids"))
    kctl.ppsk[0]["ppsk"][0]["psk"] = "changed-fake"
    (c,) = plan_of(kctl, [KIDS])
    with pytest.raises(ApplyError) as err:
        pp.apply(kctl, [c], type("Ctx", (), {"remember": lambda *a: None})())
    assert "changed-fake" not in json.dumps(err.value.failed) and PW1 not in str(err.value)


# -- REST and MCP -----------------------------------------------------------------------------------------------

def test_rest_never_returns_passwords(client):
    r = client.patch("/api/v1/ppsk-profiles/kids", headers=H, json={"entries": [
        {"name": "alice", "psk": PW1, "vlan": "IoT"}, {"name": "bob", "psk": PW2, "vlan": 30}]})
    assert r.status_code == 200, r.text
    assert r.json()["item"] == {"name": "kids", "entries": [{"name": "alice", "vlan": "IoT"},
                                                              {"name": "bob", "vlan": 30}]}
    for url in ("/api/v1/ppsk-profiles", "/api/v1/ppsk-profiles/kids", "/api/v1/pending"):
        text = client.get(url, headers=H).text
        assert PW1 not in text and PW2 not in text, url
    # an entry without psk keeps the stored one
    r = client.patch("/api/v1/ppsk-profiles/kids", headers=H, json={"entries": [{"name": "alice", "vlan": 20}]})
    assert r.status_code == 200
    assert PW1 in (client.engine.inv.root / "group_vars/all/wireless_ppsk.yml").read_text()
    plan = client.post("/api/v1/plan", headers=H).json()
    assert [(c["resource"], c["action"]) for c in plan["changes"]] == [("ppsk_profiles", "create")]
    assert PW1 not in json.dumps(plan) and plan["changes"][0]["payload"]["ppsk"][0]["psk"].startswith("***")


def test_rest_validation(client):
    for body in ({"entries": [{"psk": PW1}]}, {"entries": [{"name": "a", "x": 1}]}, {"entries": "a"},
                 {"entries": [{"name": "a", "psk": PW1, "vlan": 1.5}]}, {"extra": 1}):
        r = client.patch("/api/v1/ppsk-profiles/k", headers=H, json=body)
        assert r.status_code == 422 and PW1 not in r.text, body
    r = client.patch("/api/v1/ppsk-profiles/k", headers=H, json={"entries": [{"name": "a", "psk": PW1, "vlan": "Nope"}]})
    assert r.status_code == 422 and "unknown VLAN" in r.text and PW1 not in r.text
    r = client.patch("/api/v1/ppsk-profiles/k", headers=H, json={"entries": [{"name": "a", "psk": PW1, "vlan": 99}]})
    assert r.status_code == 422
    assert client.get("/api/v1/ppsk-profiles/Nope", headers=H).status_code == 404
    assert client.delete("/api/v1/ppsk-profiles/Nope", headers=H).status_code == 404


def test_mcp_set_and_delete_ppsk_profile(client):
    args = {"name": "kids", "entries": [{"name": "alice", "psk": PW1, "vlan": "IoT"}]}
    res = mcp_call(client, "tools/call", {"name": "set_ppsk_profile", "arguments": args}, H).json()["result"]
    assert not res.get("isError") and PW1 not in json.dumps(res), res
    res = mcp_call(client, "tools/call", {"name": "list_ppsk_profiles", "arguments": {}}, H).json()["result"]
    assert PW1 not in json.dumps(res) and "alice" in json.dumps(res)
    bad = {"name": "kids", "entries": [{"name": "alice", "psk": PW1, "vlan": "Nope"}]}
    res = mcp_call(client, "tools/call", {"name": "set_ppsk_profile", "arguments": bad}, H).json()["result"]
    assert res["isError"] and PW1 not in json.dumps(res)
    res = mcp_call(client, "tools/call", {"name": "delete_ppsk_profile", "arguments": {"name": "kids"}}, H).json()["result"]
    assert not res.get("isError"), res


def test_secrets_stay_out_of_audit_state_and_commit_messages(client):
    client.patch("/api/v1/ppsk-profiles/kids", headers=H, json={"entries": [{"name": "alice", "psk": PW1}]})
    plan = client.post("/api/v1/plan", headers=H)
    res = client.post("/api/v1/apply", headers=H, json={"plan_id": plan.json()["id"]})
    assert res.status_code == 200, res.text
    state = client.engine.git.git_path("omada-api-state.json")
    message = git(client.engine.inv.root.parent.parent, "log", "-1", "--format=%B")
    for text in (plan.text, res.text, client.audit.read_text(), state.read_text() if state.exists() else "", message):
        assert PW1 not in text
