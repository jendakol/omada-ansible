"""Authentication, guards, port-forward, DHCP, IP group and firewall specifics, and the MCP endpoint."""
import asyncio
import json

from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

from harness import SERVICE
from resources import BASELINE, reservations


def test_tokens_and_scopes(api):
    assert api.request("GET", "/pending", token=None)[0] == 401
    assert api.request("GET", "/pending", token="readonly")[0] == 200
    assert api.request("PATCH", "/port-forwards/e2e-no", {"enabled": False}, token="readonly")[0] == 403
    assert api.request("POST", "/apply", {"plan_id": "x"}, token="readonly")[0] == 403


def test_port_outside_allowlist_is_refused(api, ctl):
    status, _ = api.request("PATCH", "/port-forwards/e2e-bad",
                            {"external_port": "9999", "forward_port": "80", "forward_ip": "192.168.10.50"})
    assert status == 422
    assert api.plan()["changes"] == []
    assert "e2e-bad" not in ctl.port_forwards()


def test_forward_device_resolves_to_its_ip(api, ctl):
    api.ok("PATCH", "/port-forwards/e2e-dev",
           {"external_port": "8082", "forward_port": "22", "forward_device": "test-device-2"})
    api.apply(("create", "e2e-dev"))
    assert ctl.port_forwards()["e2e-dev"]["forwardIp"] == "192.168.10.101"


def test_reservation_ip_change_recreates_it(api, ctl):
    api.ok("PATCH", "/devices/test-iot-device", {"ip": "192.168.20.11"})
    api.apply(("create", "test-iot-device"), ("delete", "test-iot-device"))
    assert reservations(ctl)["test-iot-device"]["ip"] == "192.168.20.11"
    assert api.plan()["changes"] == []
    api.ok("PATCH", "/devices/test-iot-device", {"ip": "192.168.20.10"})  # applied edits are committed
    api.sync()


def test_devices_swap_reserved_ips(api, ctl):
    def swap(ip2, wired):
        api.ok("PATCH", "/devices/test-device-2", {"ip": ip2})
        status, _ = api.request("POST", "/plan")
        assert status == 422, "two devices with one IP must not be planned"
        api.ok("PATCH", "/devices/test-wired-device", {"ip": wired})
        api.apply(("create", "test-device-2"), ("delete", "test-device-2"),
                  ("create", "test-wired-device"), ("delete", "test-wired-device"),
                  ("update", "Test-Group-1"), ("update", "Test-IP-Port-Group"))  # groups listing test-device-2
        live = reservations(ctl)
        assert (live["test-device-2"]["ip"], live["test-wired-device"]["ip"]) == (ip2, wired)

    swap("192.168.10.50", "192.168.10.101")
    swap("192.168.10.101", "192.168.10.50")  # back: applied edits are committed


def test_device_with_port_forward_cannot_be_deleted(api):
    status, body = api.request("DELETE", "/devices/test-device-1")
    assert status == 422 and "test-device-1" in body["detail"]


def test_ip_group_members_follow_the_device_registry(api, ctl):
    api.ok("PATCH", "/ip-groups/e2e-dev", {"devices": ["test-device-2", "test-wired-device"]})
    api.ok("PATCH", "/ip-port-groups/e2e-dev", {"devices": ["test-device-2"], "ports": [22, "8000-8010"]})
    api.apply(("create", "e2e-dev"), ("create", "e2e-dev"))
    assert [e["ip"] for e in ctl.groups(0)["e2e-dev"]["ipList"]] == ["192.168.10.101", "192.168.10.50"]
    assert ctl.groups(1)["e2e-dev"]["portList"] == ["22", "8000-8010"]

    api.ok("PATCH", "/ip-groups/e2e-dev", {"devices": ["test-wired-device", "test-device-2"]})  # order counts
    api.apply(("update", "e2e-dev"))
    assert [e["ip"] for e in ctl.groups(0)["e2e-dev"]["ipList"]] == ["192.168.10.50", "192.168.10.101"]

    # a device IP change moves its reservation and updates every group that lists the device
    def move(ip):
        api.ok("PATCH", "/devices/test-device-2", {"ip": ip})
        api.apply(("create", "test-device-2"), ("delete", "test-device-2"), ("update", "e2e-dev"),
                  ("update", "e2e-dev"), ("update", "Test-Group-1"), ("update", "Test-IP-Port-Group"))
        assert ctl.groups(1)["e2e-dev"]["ipList"][0]["ip"] == ip

    move("192.168.10.102")
    move("192.168.10.101")  # back: applied edits are committed


def test_ip_group_validation(api, ctl):
    for path, body in (("/ip-groups/e2e-bad", {"devices": ["no-such-device"]}),
                       ("/ip-groups/e2e-bad", {"devices": []}),
                       ("/ip-groups/e2e-bad", {"addresses": ["192.168.30.1"]}),
                       ("/ip-port-groups/e2e-bad", {"addresses": ["192.168.30.1/32"]}),
                       ("/ip-port-groups/e2e-bad", {"ports": [70000]})):
        status, _ = api.request("PATCH", path, body)
        assert status == 422, (path, body)
    status, body = api.request("DELETE", "/devices/test-device-2")
    assert status == 422 and "IP group 'Test-Group-1'" in body["detail"]
    assert api.plan()["changes"] == []


def test_ip_group_switch_to_ipv6(api, ctl):
    api.ok("PATCH", "/ip-groups/e2e-v6", {"addresses": ["192.168.30.5/32"]})
    api.apply(("create", "e2e-v6"))
    api.ok("PATCH", "/ip-groups/e2e-v6", {"addresses": None, "ipv6_addresses": ["2001:db8::5/128"]})
    api.apply(("create", "e2e-v6"), ("delete", "e2e-v6"))
    assert "e2e-v6" not in ctl.groups(0)
    assert ctl.groups(3)["e2e-v6"]["ipv6List"] == [{"ip": "2001:db8::5", "prefix": 128, "description": ""}]
    assert api.plan()["changes"] == []
    # IPv6 groups are never deleted by cleanup (as the role): remove it by hand
    api.ok("DELETE", "/ip-groups/e2e-v6")
    assert api.plan()["changes"] == []
    ctl.delete_group(3, "e2e-v6")


def test_firewall_order_follows_the_inventory(api, ctl):
    base = ctl.acl_order("gateway")  # Test-Allow-Rule, Test-Gateway-LAN-WAN-IP-Port-Group
    rule = {"action": "deny", "source_vlans": [20], "destination_vlans": [10], "mirror": False}
    api.ok("PATCH", "/firewall-rules/gateway/e2e-first", dict(rule, position="first",
                                                             direction={"lan_to_lan": True, "lan_to_wan": False}))
    api.ok("PATCH", "/firewall-rules/gateway/e2e-mid", dict(rule, position=f"after:{base[0]}"))
    plan = api.plan()
    reorder = next(c for c in plan["changes"] if c["action"] == "reorder")
    assert reorder["name"] == "gateway" and reorder["fields"]["order"] == {
        "from": base, "to": ["e2e-first", base[0], "e2e-mid", base[1]]}
    api.apply(("create", "gateway/e2e-first"), ("create", "gateway/e2e-mid"), ("reorder", "gateway"))
    assert ctl.acl_order("gateway") == ["e2e-first", base[0], "e2e-mid", base[1]]
    assert api.plan()["changes"] == []

    api.ok("POST", "/firewall-rules/gateway/e2e-first/move", {"position": "last"})
    api.apply(("reorder", "gateway"))
    assert ctl.acl_order("gateway") == [base[0], "e2e-mid", base[1], "e2e-first"]

    # order drift on the controller is repaired; a rule created behind the service is deleted after the reorder
    ctl.create_acl("gateway", {"name": "e2e-rogue"})
    ctl.reorder_acls("gateway", ["e2e-first", "e2e-rogue", base[1], "e2e-mid", base[0]])
    api.apply(("reorder", "gateway"), ("delete", "gateway/e2e-rogue"))
    assert ctl.acl_order("gateway") == [base[0], "e2e-mid", base[1], "e2e-first"]
    assert api.plan()["changes"] == []


def test_firewall_rule_with_a_new_group_and_cross_type_names(api, ctl):
    api.ok("PATCH", "/ip-port-groups/e2e-web", {"devices": ["test-device-2"], "ports": [443]})
    api.ok("PATCH", "/firewall-rules/eap/e2e-same", {"position": "first", "action": "allow",
                                                     "source_type": "ip_group", "source_ip_groups": ["Test-Group-1"],
                                                     "destination_type": "ip_group",
                                                     "destination_ip_groups": ["e2e-web"]})
    api.ok("PATCH", "/firewall-rules/switch/e2e-same", {"position": "first", "source_vlans": [10],
                                                        "destination_vlans": [20]})
    plan = api.plan()
    assert not [w for w in plan["warnings"] if "e2e-same" in w]  # paired with the switch rule
    api.apply(("create", "e2e-web"), ("create", "eap/e2e-same"), ("create", "switch/e2e-same"),
              ("reorder", "switch"))
    rule = ctl.acls()["eap/e2e-same"]
    assert (rule["destinationType"], rule["destinationIds"]) == (2, [ctl.groups(1)["e2e-web"]["groupId"]])
    assert ctl.acls()["switch/e2e-same"]["policy"] == 0
    status, body = api.request("DELETE", "/ip-port-groups/e2e-web")
    assert status == 422 and "firewall rule 'e2e-same' (eap)" in body["detail"]
    api.ok("DELETE", "/firewall-rules/eap/e2e-same")
    api.ok("DELETE", "/ip-port-groups/e2e-web")
    api.apply(("delete", "eap/e2e-same"), ("delete", "e2e-web"))  # the rule goes first
    assert "switch/e2e-same" in ctl.acls() and "eap/e2e-same" not in ctl.acls()


def test_firewall_validation(api, ctl):
    for path, body in (("/firewall-rules/eap/e2e-bad", {"source_vlans": [10]}),  # no position
                       ("/firewall-rules/eap/e2e-bad", {"position": "first", "bidirectional": True}),
                       ("/firewall-rules/eap/e2e-bad", {"position": "first", "source_type": "mac"}),
                       ("/firewall-rules/eap/e2e-bad", {"position": "first", "source_type": "ip_group",
                                                        "source_ip_groups": ["no-such-group"]}),
                       ("/firewall-rules/gateway/e2e-bad", {"position": "first", "source_type": "ip_group",
                                                            "source_ip_groups": ["Test-Group-1"]}),
                       ("/firewall-rules/router/e2e-bad", {"position": "first"})):
        status, _ = api.request("PATCH", path, body)
        assert status == 422, (path, body)
    status, body = api.request("DELETE", "/ip-groups/Test-Group-2")
    assert status == 422 and "Test-IP-Group-Rule" in body["detail"]
    status, body = api.request("PATCH", "/firewall-rules/eap/e2e-bad", {"position": "first", "source_vlans": [99]})
    assert status == 422 and "unknown VLAN" in body["detail"]
    assert api.plan()["changes"] == []


def test_firewall_failed_write_is_rolled_back(api, ctl):
    before = {a: ctl.acl_order(a) for a in ("gateway", "switch", "eap")}
    head = api.git("rev-parse", "HEAD")
    api.ok("PATCH", "/firewall-rules/switch/e2e-ok", {"position": "first", "source_vlans": [10],
                                                      "destination_vlans": [20], "mirror": False})
    # the controller refuses the same network on both sides of a LAN-to-LAN rule (-33750)
    api.ok("PATCH", "/firewall-rules/gateway/e2e-same-net", {"position": "last", "source_vlans": [10],
                                                             "destination_vlans": [10]})
    plan = api.plan()
    status, body = api.request("POST", "/apply", {"plan_id": plan["id"]})
    assert status == 502 and body["failed"]["name"] == "gateway/e2e-same-net"
    assert [c["name"] for c in body["applied"]] == ["switch/e2e-ok"]
    assert body["rollback"]["status"] == "success"
    assert [(c["action"], c["name"]) for c in body["rollback"]["applied"]] == [("delete", "switch/e2e-ok")]
    assert {a: ctl.acl_order(a) for a in before} == before
    assert api.git("rev-parse", "HEAD") == head


def test_mcp_create_and_delete(ctl, api):
    async def run():
        http = create_mcp_http_client(headers={"Authorization": "Bearer " + api.tokens["full"]})
        async with http, streamable_http_client(SERVICE + "/mcp", http_client=http) as streams:
            async with ClientSession(streams[0], streams[1]) as session:
                await session.initialize()

                async def call(tool, args):
                    result = await session.call_tool(tool, args)
                    assert not result.is_error, (tool, result.content[0].text)
                    return json.loads(result.content[0].text)

                async def apply(*expected):
                    plan = await call("plan", {})
                    assert api.changes(plan) == list(expected)
                    await call("apply", {"plan_id": plan["id"]})

                await call("set_port_forward", {"name": "e2e-mcp", "external_port": "8083",
                                                "forward_port": "22", "forward_ip": "192.168.10.50"})
                await apply(("create", "e2e-mcp"))
                assert "e2e-mcp" in ctl.port_forwards()
                await call("delete_port_forward", {"name": "e2e-mcp"})
                await apply(("delete", "e2e-mcp"))
                assert sorted(ctl.port_forwards()) == [BASELINE]

    asyncio.run(run())


def test_mdns_forwarding_singleton(api, ctl):
    """The rule comes from the baseline sync; `enabled: false` and a reset leave it on the controller alone."""
    ids = {n: o["id"] for n, o in ctl.networks().items()}

    def clients():
        return ctl.mdns_rules()["mDNS forward"]["osg"]["clientNetworks"]

    both = ["Test-Trusted", "Test-IoT"]
    assert ctl.mdns_rules()["mDNS forward"]["osg"]["serviceNetworks"] == [ids["Test-IoT"]]
    assert clients() == [ids["Test-Trusted"]]
    assert api.ok("GET", "/multicast-forwarding")["client_networks"] == ["Test-Trusted"]

    api.ok("PATCH", "/multicast-forwarding", {"client_networks": both})
    assert clients() == [ids["Test-Trusted"]], "an edit alone must not touch the controller"
    api.apply(("update", "mDNS forward"))
    assert clients() == [ids[n] for n in both]
    assert api.plan()["changes"] == []

    ctl.update_mdns("mDNS forward", {"status": False})  # drift
    api.apply(("update", "mDNS forward"))
    assert ctl.mdns_rules()["mDNS forward"]["status"] is True

    status, _ = api.request("PATCH", "/multicast-forwarding", {"client_networks": ["no-such-vlan"]})
    assert status == 422
    api.ok("PATCH", "/multicast-forwarding", {"enabled": False, "client_networks": ["Test-Trusted"]})
    assert api.plan()["changes"] == []
    api.ok("DELETE", "/multicast-forwarding")
    assert api.plan()["changes"] == []
    assert clients() == [ids[n] for n in both]  # never deleted or changed

    api.ok("PATCH", "/multicast-forwarding", {"service_networks": ["Test-IoT"], "client_networks": ["Test-Trusted"]})
    api.apply(("update", "mDNS forward"))  # back to the baseline: applied edits are committed
    assert clients() == [ids["Test-Trusted"]]


def test_ppsk_passwords_are_compared_but_never_shown(api, ctl):
    entry = {"name": "a", "psk": "e2e-secret-one", "vlan": "Test-IoT"}
    api.ok("PATCH", "/ppsk-profiles/e2e-ppsk", {"entries": [entry]})
    api.apply(("create", "e2e-ppsk"))
    assert ctl.ppsk_profiles()["e2e-ppsk"]["entries"] == [{"name": "a", "psk": "e2e-secret-one", "vlan": 20}]
    assert api.plan()["changes"] == []

    ctl.update_ppsk_profile("e2e-ppsk", [{"name": "a", "psk": "e2e-secret-two", "vlan": 20}])  # only the password
    plan = api.plan()
    assert api.changes(plan) == [("update", "e2e-ppsk")]
    assert "e2e-secret" not in json.dumps(plan) and "e2e-secret" not in json.dumps(api.ok("GET", "/ppsk-profiles"))
    api.ok("POST", "/apply", {"plan_id": plan["id"]})
    assert ctl.ppsk_profiles()["e2e-ppsk"]["entries"][0]["psk"] == "e2e-secret-one"

    status, body = api.request("PATCH", "/ppsk-profiles/e2e-bad", {"entries": [{"name": "a", "psk": "x-fake-psk",
                                                                               "vlan": "no-such-vlan"}]})
    assert status == 422 and "x-fake-psk" not in json.dumps(body)


def test_ssid_passphrase_is_compared_but_never_shown(api, ctl):
    api.ok("PATCH", "/wifi-ssids/e2e-ssid", {"password": "e2e-secret-one", "vlan": 20})
    api.apply(("create", "e2e-ssid"))
    assert ctl.ssids()["e2e-ssid"]["psk"] == "e2e-secret-one" and ctl.ssids()["e2e-ssid"]["vlan"] == 20
    assert api.plan()["changes"] == []

    ctl.update_ssid("e2e-ssid", {"psk": "e2e-secret-two"})  # only the passphrase
    plan = api.plan()
    assert api.changes(plan) == [("update", "e2e-ssid")]
    assert "e2e-secret" not in json.dumps(plan) and "e2e-secret" not in json.dumps(api.ok("GET", "/wifi-ssids"))
    api.ok("POST", "/apply", {"plan_id": plan["id"]})
    assert ctl.ssids()["e2e-ssid"]["psk"] == "e2e-secret-one"

    status, body = api.request("PATCH", "/wifi-ssids/e2e-bad", {"password": "x-fake-psk-1", "vlan": 99})
    assert status == 422 and "x-fake-psk" not in json.dumps(body)


def test_ssid_of_a_ppsk_profile(api, ctl):
    api.ok("PATCH", "/ppsk-profiles/e2e-ppsk", {"entries": [{"name": "a", "psk": "e2e-secret-ppsk"}]})
    api.ok("PATCH", "/wifi-ssids/e2e-ssid", {"ppsk_profile": "e2e-ppsk"})
    api.apply(("create", "e2e-ppsk"), ("create", "e2e-ssid"))
    ssid = ctl.ssids()["e2e-ssid"]
    assert (ssid["security"], ssid["band"], ssid["pmfMode"], ssid["psk"]) == (4, 3, 3, None)
    assert ssid["ppskProfileId"] == ctl.ppsk_profiles()["e2e-ppsk"]["id"]
    assert api.plan()["changes"] == []
    api.ok("DELETE", "/wifi-ssids/e2e-ssid")  # the profile may only go after the SSID
    api.ok("DELETE", "/ppsk-profiles/e2e-ppsk")
    api.apply(("delete", "e2e-ppsk"), ("delete", "e2e-ssid"))
    assert "e2e-ssid" not in ctl.ssids() and "e2e-ppsk" not in ctl.ppsk_profiles()


def test_ppsk_ssid_profile_and_vlan_changes_are_seen(api, ctl):
    """The list item of a PPSK SSID carries ppskSetting and the VLAN, so a switch of either shows in the plan."""
    for name in ("e2e-ppsk", "e2e-ppsk-b"):
        api.ok("PATCH", f"/ppsk-profiles/{name}", {"entries": [{"name": "a", "psk": f"e2e-secret-{name}"}]})
    api.ok("PATCH", "/wifi-ssids/e2e-ssid", {"ppsk_profile": "e2e-ppsk", "vlan": 10})
    api.apply(("create", "e2e-ppsk"), ("create", "e2e-ppsk-b"), ("create", "e2e-ssid"))
    ssid = ctl.ssids()["e2e-ssid"]
    assert (ssid["vlan"], ssid["ppskProfileId"]) == (10, ctl.ppsk_profiles()["e2e-ppsk"]["id"])
    assert api.plan()["changes"] == []
    for fields, check in (({"ppsk_profile": "e2e-ppsk-b"},
                           lambda s: s["ppskProfileId"] == ctl.ppsk_profiles()["e2e-ppsk-b"]["id"]),
                          ({"vlan": 20}, lambda s: s["vlan"] == 20)):
        api.ok("PATCH", "/wifi-ssids/e2e-ssid", fields)
        plan = api.plan()
        assert api.changes(plan) == [("update", "e2e-ssid")], plan
        api.apply(("update", "e2e-ssid"))
        assert check(ctl.ssids()["e2e-ssid"]) and api.plan()["changes"] == []
    api.ok("DELETE", "/wifi-ssids/e2e-ssid")
    for name in ("e2e-ppsk", "e2e-ppsk-b"):
        api.ok("DELETE", f"/ppsk-profiles/{name}")
    api.apply(("delete", "e2e-ppsk"), ("delete", "e2e-ppsk-b"), ("delete", "e2e-ssid"))


def test_switch_ports_of_a_switch_the_controller_does_not_have(api):
    """No hardware: the networks and clients calls run, the unknown switch is a violation and nothing is written."""
    api.ok("PATCH", "/devices/e2e-switch", {"type": "switch", "mac": "AA-BB-CC-DD-EE-70"})
    api.ok("PATCH", "/switch-ports/e2e-switch", {"ports": [{"port": 1, "label": "e2e"}]})
    plan = api.plan()
    assert plan["changes"] == [] and "cannot be read" in plan["violations"][0], plan
    api.ok("DELETE", "/switch-ports/e2e-switch")
    api.ok("DELETE", "/devices/e2e-switch")
    assert api.plan()["changes"] == []


def test_live_state_of_a_controller_without_devices(api):
    """No hardware: this checks the calls themselves (paths, paging, session) on a real controller. The controller
    also lists MACs it only knows from settings (e.g. DHCP reservations of earlier tests) as offline clients."""
    assert api.ok("GET", "/live/devices") == []
    clients = api.ok("GET", "/live/clients")
    assert all(not c["online"] and c["location"] is None and c["last_seen"] is None for c in clients)
    assert api.ok("GET", "/live/clients?scope=online") == []
    assert api.ok("GET", "/live/clients?scope=offline") == clients
    assert api.ok("GET", "/live/unknown") == {"devices": [], "clients": []}
