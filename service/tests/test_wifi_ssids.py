"""Wi-Fi SSIDs: inventory -> payloads, diff on the list items (clear-text passphrase), apply, ordering, secrets."""
import json

import pytest
from conftest import git
from fakes import FakeController, live_ppsk, live_ssid
from test_dhcp import IN_SYNC, PF, changes, engine, repo_dev  # noqa: F401 - repo_dev is a fixture
from test_service import ADMIN as H, mcp_call

from omada_core import wifi_ssids as ws
from omada_core.changes import ApplyError, Change, DanglingReference, InventoryError
from omada_core.resource import BaseResource, ordered, placeholder

PW1, PW2 = "fake-wifi-pass-0001", "fake-wifi-pass-0002"
HOME = {"name": "home", "password": PW1, "vlan": 20, "security": "wpa2_wpa3_personal"}
KIDS_PPSK = {"name": "kids-ppsk", "ppsk_profile": "kids"}
NETS = {1: "net-lan", 20: "net-iot", 30: "net-off"}


def home_live(**kw):
    return live_ssid(HOME, "net-iot", **kw)


def plan_of(ctl, items, cleanup=True, profiles=None, networks=NETS):
    live = ctl.get_paged(ws.WLANS_PATH + "/wlan-1/ssids")
    return ws.diff(ws.desired_state(items), live, networks, profiles or {}, cleanup)


@pytest.fixture
def hctl():
    """A controller that has the SSID `home` and the first WLAN group."""
    return FakeController(PF, IN_SYNC, ssids=[home_live()])


@pytest.fixture
def ctl():
    return FakeController(PF, IN_SYNC)


def seed(e):
    """The inventory (and the controller) have the SSID `home`; committed."""
    e.upsert("wifi_ssids", "home", {"password": PW1, "vlan": 20})
    e.apply(e.plan()["id"])


# -- mapping ----------------------------------------------------------------------------------------------

def test_payload_follows_the_role_for_a_password_ssid():
    (w,) = ws.desired_state([HOME])
    b = ws.body(w, "net-iot")
    assert (b["band"], b["security"], b["pmfMode"], b["guestNetEnable"]) == (7, 3, 2, False)
    assert b["pskSetting"] == {"securityKey": PW1, "encryptionPsk": 3, "versionPsk": 4, "gikRekeyPskEnable": False}
    assert b["vlanSetting"] == {"mode": 1, "customConfig": {"customMode": 0, "lanNetworkVlanIds": {"net-iot": [20]}}}
    assert "ppskSetting" not in b and b["wlanId"] == "" and b["ssidEnable"] is True and b["broadcast"] is True


def test_payload_follows_the_role_for_a_ppsk_ssid():
    (w,) = ws.desired_state([KIDS_PPSK])
    b = ws.body(w, None, "ppsk-kids")
    assert (b["band"], b["security"], b["pmfMode"], b["guestNetEnable"]) == (3, 4, 3, True)
    assert b["pskSetting"] == {"encryptionPsk": 3, "versionPsk": 2, "gikRekeyPskEnable": False}
    assert b["ppskSetting"] == {"ppskProfileId": "ppsk-kids", "macFormat": 2, "type": 0}
    assert b["vlanSetting"] == {"mode": 0}


def test_flags_and_vlan_forms():
    (w,) = ws.desired_state([{"name": "x", "password": PW1, "vlan": " 20 ", "enabled": False, "broadcast_ssid": False,
                              "guest_network": True}])
    b = ws.body(w, "n")
    assert (w["vlan"], b["ssidEnable"], b["broadcast"], b["guestNetEnable"]) == (20, False, False, True)
    (m,) = ws.desired_state([{"name": "m", "password": PW1, "vlan": 20, "mac_based_vlan": True}])
    assert ws.body(m, "n")["vlanSetting"] == {"mode": 0}  # as the role: no fixed VLAN


@pytest.mark.parametrize("items, text", [
    ([{"password": PW1}], "without name"),
    ([{"name": "x" * 33, "password": PW1}], "longer than 32"),
    ([{"name": "x", "password": PW1, "nope": 1}], "unknown key"),
    ([{"name": "x"}], "password is required"),
    ([{"name": "x", "password": ""}], "password is required"),
    ([{"name": "x", "password": "short"}], "at least 8 characters"),
    ([{"name": "x", "password": PW1, "enabled": "yes"}], "enabled must be true or false"),
    ([{"name": "x", "password": PW1, "vlan": 0}], "vlan must be a VLAN number"),
    ([{"name": "x", "password": PW1, "vlan": "IoT"}], "vlan must be a VLAN number"),
    ([{"name": "x", "password": PW1, "vlan": True}], "vlan must be a VLAN number"),
    ([{"name": "x", "ppsk_profile": ""}], "ppsk_profile must be"),
    ([{"name": "x", "password": PW1, "band": 5}], "band must be a string"),
    ([{"name": "x", "password": PW1}, {"name": "x", "password": PW2}], "used twice"),
    ("x", "must be a list"),
])
def test_invalid_ssids_are_refused_without_echoing_passwords(items, text):
    with pytest.raises(InventoryError, match=text) as err:
        ws.desired_state(items)
    assert PW1 not in str(err.value) and PW2 not in str(err.value) and "short" not in str(err.value)


def test_ppsk_ssid_needs_no_password():
    assert ws.desired_state([KIDS_PPSK])[0].get("password") is None


# -- warnings ----------------------------------------------------------------------------------------------

def test_warnings_for_values_the_role_does_not_use():
    w = ws.WifiSsids().warnings({"wifi_ssids": [
        {"name": "a", "password": PW1, "band": "5ghz", "security": "wpa3_personal", "default_network": "IoT",
         "mac_based_vlan": True},
        {"name": "b", "password": PW1, "band": "2.4+5+6ghz", "security": "WPA2-WPA3-Personal"},
        {"name": "c", "ppsk_profile": "kids", "password": PW2, "band": "2.4+5ghz", "security": "wpa2_personal"},
        {"name": "d", "ppsk_profile": "kids", "band": "2.4+5+6ghz"},
    ]})
    text = "\n".join(w)
    assert [x.split(":")[0] for x in w] == ["SSID 'a'"] * 4 + ["SSID 'c'"] * 2 + ["SSID 'd'"]
    assert "band is not applied" in w[0] and "security is not applied" in w[1] and "default_network" in w[2]
    assert "mac_based_vlan is not implemented" in w[3]
    assert "password is ignored" in w[4] and "PPSK" in w[5] and "band" in w[6]
    assert PW1 not in text and PW2 not in text


def test_no_warnings_when_the_values_match():
    assert ws.WifiSsids().warnings({"wifi_ssids": [
        {"name": "a", "password": PW1, "band": "2.4+5+6ghz", "security": "wpa2_wpa3_personal"}]}) == []


# -- diff -------------------------------------------------------------------------------------------------

def test_in_sync_ignores_keys_the_role_does_not_send(hctl):
    assert plan_of(hctl, [HOME]) == []
    hctl.ssids[0]["vlanSetting"]["customConfig"]["extra"] = 1  # the controller returns more than the role sends
    assert plan_of(hctl, [HOME]) == []


def test_the_list_item_is_compared_there_is_no_detail_endpoint(hctl, repo_dev):
    e = engine(repo_dev, hctl)
    seed(e)
    hctl.ssids[0]["pskSetting"]["securityKey"] = "changed-fake-pass"
    assert changes(e.plan()) == [("wifi_ssids", "update", "home")]  # the fake refuses GET .../ssids/{id}
    assert not [p for m, p, _ in hctl.calls if m == "GET" and p.startswith(f"{ws.WLANS_PATH}/wlan-1/ssids/")]


@pytest.mark.parametrize("path, edit", [
    ("pskSetting.securityKey", lambda s: s["pskSetting"].update(securityKey="changed-fake-pass")),
    ("broadcast", lambda s: s.update(broadcast=False)),
    ("guestNetEnable", lambda s: s.update(guestNetEnable=True)),
    ("band", lambda s: s.update(band=3)),
    ("pmfMode", lambda s: s.update(pmfMode=3)),
    ("vlanSetting.mode", lambda s: s["vlanSetting"].update(mode=0)),
    ("vlanSetting.customConfig.lanNetworkVlanIds",
     lambda s: s["vlanSetting"]["customConfig"].update(lanNetworkVlanIds={"net-lan": [20]})),
    ("vlanSetting.customConfig.lanNetworkVlanIds",
     lambda s: s["vlanSetting"]["customConfig"].update(lanNetworkVlanIds={"net-iot": [20], "net-lan": [1]})),
    ("multiCastSetting.channelUtil", lambda s: s["multiCastSetting"].update(channelUtil=50)),
])
def test_each_difference_is_an_update_naming_the_field(hctl, path, edit):
    edit(hctl.ssids[0])
    (c,) = plan_of(hctl, [HOME])
    assert (c.action, c.name, c.id) == ("update", "home", "ssid-home") and list(c.fields) == [path]
    d = json.dumps(c.to_dict())
    assert PW1 not in d and "changed-fake-pass" not in d


def test_a_changed_passphrase_shows_as_a_changed_fingerprint_only(hctl):
    hctl.ssids[0]["pskSetting"]["securityKey"] = "changed-fake-pass"
    (c,) = plan_of(hctl, [HOME])
    pair = c.to_dict()["fields"]["pskSetting.securityKey"]
    assert pair["from"].startswith("***") and pair["to"].startswith("***") and pair["from"] != pair["to"]
    assert c.to_dict()["payload"]["pskSetting"]["securityKey"] == pair["to"]
    again = plan_of(hctl, [HOME])[0].to_dict()["fields"]["pskSetting.securityKey"]
    assert again == pair  # same value, same fingerprint within the process


def test_the_ppsk_profile_and_its_id_are_compared(hctl):
    live = live_ssid(KIDS_PPSK, None, "ppsk-kids")
    hctl.ssids[:] = [live]
    assert plan_of(hctl, [KIDS_PPSK], profiles={"kids": "ppsk-kids"}) == []
    (c,) = plan_of(hctl, [KIDS_PPSK], profiles={"kids": "ppsk-other"})
    assert list(c.fields) == ["ppskSetting.ppskProfileId"]


def test_create_and_cleanup_delete(hctl):
    other = {"name": "other", "password": PW2}
    cs = plan_of(hctl, [HOME, other])
    assert [(c.action, c.name) for c in cs] == [("create", "other")]
    assert cs[0].payload["pskSetting"]["securityKey"] == PW2
    cs = plan_of(hctl, [other])
    assert [(c.action, c.name, c.id) for c in cs] == [("create", "other", None), ("delete", "home", "ssid-home")]
    assert [c.action for c in plan_of(hctl, [other], cleanup=False)] == ["create"]


def test_an_unknown_vlan_is_an_error_not_a_silent_no_vlan(hctl):
    with pytest.raises(InventoryError, match="VLAN 20 is not on the controller") as err:
        plan_of(hctl, [HOME], networks={1: "net-lan"})
    assert PW1 not in str(err.value)


def test_a_ppsk_profile_of_the_same_apply_is_a_placeholder(ctl):
    (c,) = plan_of(ctl, [KIDS_PPSK])
    assert c.payload["ppskSetting"]["ppskProfileId"] == placeholder("ppsk_profiles", "kids")


# -- engine: management, ordering, apply ----------------------------------------------------------------------

def test_not_managed_without_the_key_or_with_an_empty_list(repo_dev, hctl):
    e = engine(repo_dev, hctl)
    assert e.plan()["changes"] == [] and not any(p.startswith(ws.WLANS_PATH) for _, p, _ in hctl.calls)
    e.upsert("wifi_ssids", "other", {"password": PW2})
    e.delete("wifi_ssids", "other")  # the key stays, now an empty list: the controller's SSIDs stay (as the role)
    assert e.plan()["changes"] == []


def test_create_update_delete_and_ids(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    seed(e)
    assert e.plan()["changes"] == [] and ctl.ssids[0]["vlanSetting"]["customConfig"]["lanNetworkVlanIds"] == {"net-iot": [20]}
    e.upsert("wifi_ssids", "guest", {"password": PW2, "vlan": 30, "guest_network": True})
    e.upsert("wifi_ssids", "home", {"password": "new-fake-pass-3", "enabled": False})
    plan = e.plan()
    assert changes(plan) == [("wifi_ssids", "update", "home"), ("wifi_ssids", "create", "guest")]
    e.apply(plan["id"])
    by = {s["name"]: s for s in ctl.ssids}
    assert by["home"]["pskSetting"]["securityKey"] == "new-fake-pass-3" and by["home"]["ssidEnable"] is False
    assert by["guest"]["vlanSetting"]["customConfig"]["lanNetworkVlanIds"] == {"net-off": [30]}
    assert e.plan()["changes"] == []
    e.delete("wifi_ssids", "guest")
    e.apply(e.plan()["id"])
    assert [s["name"] for s in ctl.ssids] == ["home"]


def test_a_stored_password_survives_an_edit_of_other_fields(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    seed(e)
    e.upsert("wifi_ssids", "home", {"password": "***abcd1234", "broadcast_ssid": False})  # as a read returns it
    e.upsert("wifi_ssids", "home", {"enabled": False})
    e.apply(e.plan()["id"])
    assert ctl.ssids[0]["pskSetting"]["securityKey"] == PW1 and ctl.ssids[0]["broadcast"] is False


def test_a_ppsk_profile_and_a_vlan_of_the_same_apply(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    e.upsert("vlans", "Lab", {"id": 40, "subnet": "192.168.40.0/24"})
    e.upsert("ppsk_profiles", "kids", {"entries": [{"name": "a", "psk": PW2, "vlan": "Lab"}]})
    e.upsert("wifi_ssids", "lab", {"password": PW1, "vlan": 40})
    e.upsert("wifi_ssids", "kids-ppsk", {"ppsk_profile": "kids"})
    plan = e.plan()
    assert changes(plan) == [("vlans", "create", "Lab"), ("ppsk_profiles", "create", "kids"),
                             ("wifi_ssids", "create", "lab"), ("wifi_ssids", "create", "kids-ppsk")]
    e.apply(plan["id"])
    new_net = next(n["id"] for n in ctl.networks if n["vlan"] == 40)
    by = {s["name"]: s for s in ctl.ssids}
    assert by["lab"]["vlanSetting"]["customConfig"]["lanNetworkVlanIds"] == {new_net: [40]}
    assert by["kids-ppsk"]["ppskSetting"]["ppskProfileId"] == ctl.ppsk[0]["id"]
    assert e.plan()["changes"] == []


def test_references_are_checked(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    with pytest.raises(DanglingReference, match="SSID.*vlan refers to an unknown VLAN"):
        e.upsert("wifi_ssids", "x", {"password": PW1, "vlan": 99})
    with pytest.raises(DanglingReference, match="SSID.*ppsk_profile refers to an unknown PPSK profile"):
        e.upsert("wifi_ssids", "x", {"ppsk_profile": "nope"})
    e.upsert("wifi_ssids", "x", {"password": PW1, "vlan": 20})
    with pytest.raises(DanglingReference, match=r"SSID 'x' \(vlan\)"):
        e.delete("vlans", "IoT")
    with pytest.raises(DanglingReference, match=r"SSID 'x' \(vlan\)"):
        e.upsert("vlans", "IoT", {"id": 21})  # referred to by its id
    e.upsert("ppsk_profiles", "kids", {"entries": [{"name": "a", "psk": PW2}]})
    e.upsert("wifi_ssids", "k", {"ppsk_profile": "kids"})
    with pytest.raises(DanglingReference, match=r"SSID 'k' \(ppsk_profile\)"):
        e.delete("ppsk_profiles", "kids")
    with pytest.raises(InventoryError, match="password is required"):
        e.upsert("wifi_ssids", "new", {"vlan": 20})  # neither a password nor a profile


def test_registered_order_and_deferred_deletes():
    r = ws.WifiSsids()
    assert (r.requires, r.inline_deletes) == (("vlans", "ppsk_profiles"), False)
    from omada_core.engine import RESOURCES
    order = [x.name for x in ordered(RESOURCES)]
    assert order.index("vlans") < order.index("ppsk_profiles") < order.index("wifi_ssids")  # deletes: the reverse


def test_ssid_profile_and_vlan_deleted_together_in_a_safe_order(repo_dev):
    ctl = FakeController(PF, IN_SYNC)
    e = engine(repo_dev, ctl)
    e.upsert("vlans", "Lab", {"id": 40, "subnet": "192.168.40.0/24"})
    e.upsert("ppsk_profiles", "kids", {"entries": [{"name": "a", "psk": PW2, "vlan": "Lab"}]})
    e.upsert("wifi_ssids", "lab", {"password": PW1, "vlan": 40})
    e.upsert("wifi_ssids", "kids-ppsk", {"ppsk_profile": "kids"})
    e.upsert("wifi_ssids", "keep", {"password": PW1})
    e.apply(e.plan()["id"])
    # the controller refuses to delete a profile that an SSID still uses
    ctl.ppsk[0]["ssid"] = ["kids-ppsk"]
    for n in ("lab", "kids-ppsk"):
        e.delete("wifi_ssids", n)
    e.delete("ppsk_profiles", "kids")
    e.delete("vlans", "Lab")
    plan = e.plan()
    assert sorted(changes(plan)) == [("ppsk_profiles", "delete", "kids"), ("vlans", "delete", "Lab"),
                                     ("wifi_ssids", "delete", "kids-ppsk"), ("wifi_ssids", "delete", "lab")]
    ctl.ppsk[0]["ssid"] = []  # the fake does not track usage; the order is what is checked
    applied = e.apply(plan["id"])["applied"]
    assert [c["resource"] for c in applied] == ["wifi_ssids", "wifi_ssids", "ppsk_profiles", "vlans"]
    assert [s["name"] for s in ctl.ssids] == ["keep"] and ctl.ppsk == []


def test_no_wlan_group_blocks_the_apply(repo_dev):
    e = engine(repo_dev, FakeController(PF, IN_SYNC, wlans=()))
    e.upsert("wifi_ssids", "x", {"password": PW1})
    plan = e.plan()
    assert plan["changes"] == [] and "no WLAN group" in plan["violations"][0]


def test_only_the_first_wlan_group_is_used(repo_dev):
    ctl = FakeController(PF, IN_SYNC, wlans=({"id": "wlan-1"}, {"id": "wlan-2"}))
    e = engine(repo_dev, ctl)
    seed(e)
    assert all(p.startswith(f"{ws.WLANS_PATH}/wlan-1/") or p == ws.WLANS_PATH for _, p, _ in ctl.calls
               if p.startswith(ws.WLANS_PATH))


# -- failures and rollback ------------------------------------------------------------------------------------

def test_failed_create_rolls_back_the_created_ssid(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    seed(e)
    e.upsert("wifi_ssids", "a", {"password": PW1})
    e.upsert("wifi_ssids", "b", {"password": PW2})
    ctl.fail_ssids.add(("POST", "b"))
    with pytest.raises(ApplyError, match="create b failed") as err:
        e.apply(e.plan()["id"])
    assert err.value.rollback["status"] == "success", err.value.rollback
    assert [s["name"] for s in ctl.ssids] == ["home"]
    assert PW1 not in str(err.value) and PW2 not in str(err.value)


def test_failed_update_is_rolled_back_to_head(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    seed(e)
    e.upsert("wifi_ssids", "home", {"password": "changed-fake-9"})
    ctl.fail_ssids.add(("PATCH", "home"))
    with pytest.raises(ApplyError, match="update home failed") as err:
        e.apply(e.plan()["id"])
    assert err.value.rollback["status"] == "success"
    assert ctl.ssids[0]["pskSetting"]["securityKey"] == PW1
    assert "changed-fake-9" not in str(err.value)


def test_manual_rollback_deletes_an_ssid_that_is_not_in_head(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    seed(e)
    ctl.ssids.append(live_ssid({"name": "rogue", "password": "rogue-fake-0008"}, None))
    ctl.ssids[0]["pskSetting"]["securityKey"] = "drifted-fake"
    plan = e.rollback_plan()
    assert changes(plan) == [("wifi_ssids", "update", "home"), ("wifi_ssids", "delete", "rogue")]
    e.apply(plan["id"])
    assert [s["name"] for s in ctl.ssids] == ["home"] and ctl.ssids[0]["pskSetting"]["securityKey"] == PW1


def test_controller_errors_do_not_carry_passphrases(hctl):
    hctl.fail_ssids.add(("PATCH", "home"))
    hctl.ssids[0]["pskSetting"]["securityKey"] = "changed-fake"
    (c,) = plan_of(hctl, [HOME])
    with pytest.raises(ApplyError) as err:
        ws.apply(hctl, [c], type("Ctx", (), {"remember": lambda *a: None})())
    assert "changed-fake" not in json.dumps(err.value.failed) and PW1 not in str(err.value)
    assert PW1 not in json.dumps(err.value.failed)


# -- REST and MCP -----------------------------------------------------------------------------------------------

def test_rest_never_returns_passwords(client):
    r = client.patch("/api/v1/wifi-ssids/home", headers=H, json={"password": PW1, "vlan": 20, "band": "5ghz"})
    assert r.status_code == 200, r.text
    assert r.json()["item"] == {"name": "home", "vlan": 20, "band": "5ghz"}
    for url in ("/api/v1/wifi-ssids", "/api/v1/wifi-ssids/home", "/api/v1/pending"):
        assert PW1 not in client.get(url, headers=H).text, url
    # without a password in the request the stored one is kept
    r = client.patch("/api/v1/wifi-ssids/home", headers=H, json={"enabled": False})
    assert r.status_code == 200
    assert PW1 in (client.engine.inv.root / "group_vars/all/wireless_ssids.yml").read_text()
    plan = client.post("/api/v1/plan", headers=H).json()
    assert [(c["resource"], c["action"]) for c in plan["changes"]] == [("wifi_ssids", "create")]
    assert PW1 not in json.dumps(plan) and plan["changes"][0]["payload"]["pskSetting"]["securityKey"].startswith("***")
    assert any("band is not applied" in w for w in plan["warnings"])


def test_rest_validation(client):
    for body in ({"password": 5}, {"vlan": "20"}, {"vlan": 1.5}, {"enabled": "x"}, {"extra": 1}):
        r = client.patch("/api/v1/wifi-ssids/x", headers=H, json={"password": PW1, **body})
        assert r.status_code == 422 and PW1 not in r.text, body
    r = client.patch("/api/v1/wifi-ssids/x", headers=H, json={"password": "short"})
    assert r.status_code == 422 and "short" not in r.text
    r = client.patch("/api/v1/wifi-ssids/x", headers=H, json={"password": PW1, "vlan": 99})
    assert r.status_code == 422 and "unknown VLAN" in r.text and PW1 not in r.text
    r = client.patch("/api/v1/wifi-ssids/x", headers=H, json={"enabled": True})
    assert r.status_code == 422 and "password is required" in r.text
    assert client.get("/api/v1/wifi-ssids/Nope", headers=H).status_code == 404
    assert client.delete("/api/v1/wifi-ssids/Nope", headers=H).status_code == 404


def test_mcp_set_and_delete_wifi_ssid(client):
    args = {"name": "home", "password": PW1, "vlan": 20}
    res = mcp_call(client, "tools/call", {"name": "set_wifi_ssid", "arguments": args}, H).json()["result"]
    assert not res.get("isError") and PW1 not in json.dumps(res), res
    res = mcp_call(client, "tools/call", {"name": "list_wifi_ssids", "arguments": {}}, H).json()["result"]
    assert PW1 not in json.dumps(res) and "home" in json.dumps(res)
    bad = {"name": "home", "password": PW2, "vlan": 99}
    res = mcp_call(client, "tools/call", {"name": "set_wifi_ssid", "arguments": bad}, H).json()["result"]
    assert res["isError"] and PW2 not in json.dumps(res)
    res = mcp_call(client, "tools/call", {"name": "delete_wifi_ssid", "arguments": {"name": "home"}}, H).json()["result"]
    assert not res.get("isError"), res


def test_secrets_stay_out_of_audit_state_and_commit_messages(client):
    client.patch("/api/v1/wifi-ssids/home", headers=H, json={"password": PW1})
    plan = client.post("/api/v1/plan", headers=H)
    res = client.post("/api/v1/apply", headers=H, json={"plan_id": plan.json()["id"]})
    assert res.status_code == 200, res.text
    state = client.engine.git.git_path("omada-api-state.json")
    message = git(client.engine.inv.root.parent.parent, "log", "-1", "--format=%B")
    for text in (plan.text, res.text, client.audit.read_text(), state.read_text() if state.exists() else "", message):
        assert PW1 not in text


def test_passphrase_changes_stay_out_of_the_pending_diff(client):
    client.patch("/api/v1/wifi-ssids/home", headers=H, json={"password": PW1})
    res = client.post("/api/v1/apply", headers=H, json={"plan_id": client.post("/api/v1/plan", headers=H).json()["id"]})
    assert res.status_code == 200
    client.patch("/api/v1/wifi-ssids/home", headers=H, json={"password": PW2})
    pending = client.get("/api/v1/pending", headers=H).text
    assert PW1 not in pending and PW2 not in pending


def test_enable_is_compared_and_switched_by_its_own_endpoint(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    seed(e)
    e.upsert("wifi_ssids", "home", {"enabled": False})
    plan = e.plan()
    assert [(c["action"], c["fields"]) for c in plan["changes"]] == [("update", {"ssidEnable": {"from": True, "to": False}})]
    ctl.calls.clear()
    e.apply(plan["id"])
    assert ctl.ssids[0]["ssidEnable"] is False
    assert not [c for c in ctl.calls if c[0] == "PATCH"]  # only the enable endpoint, no body update
    assert ctl.openapi_calls[-1] == ("PATCH", f"/wireless-network/ssids/{ctl.ssids[0]['id']}/enable", {"ssidEnable": False})
    assert e.plan()["changes"] == []
    e.upsert("wifi_ssids", "home", {"enabled": True, "broadcast_ssid": False})  # both: body update, then enable
    e.apply(e.plan()["id"])
    assert ctl.ssids[0]["ssidEnable"] is True and ctl.ssids[0]["broadcast"] is False


def test_a_new_ssid_is_created_disabled(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    seed(e)
    e.upsert("wifi_ssids", "off", {"password": PW2, "enabled": False})
    e.apply(e.plan()["id"])
    assert {s["name"]: s["ssidEnable"] for s in ctl.ssids} == {"home": True, "off": False}
