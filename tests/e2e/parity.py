"""Service and Ansible roles must agree on the same inventory. Steps around two ansible-playbook runs:
seed  - create a VLAN, a PPSK profile, two SSIDs, the mDNS rule's client networks, port forwards, a DHCP reservation, IP groups and firewall rules (and reorder them) through the service;
        Ansible must then report changed=0
drift - change an SSID, delete an SSID, change the mDNS rule, delete a rule, the reservation, an IP-Port group and an ACL, change an ACL and the ACL order behind both;
        Ansible must then repair them
check - after Ansible's repair the service must have nothing to do"""
import sys

PARITY_MAC = "AA-BB-CC-DD-EE-70"
GATEWAY = ["Test-Gateway-LAN-WAN-IP-Port-Group", "Test-Allow-Rule", "parity-wan"]

from harness import Api, controller

api, ctl = Api(), controller()
step = sys.argv[1]
if step == "seed":
    api.ok("PATCH", "/vlans/parity-lab", {"id": 45, "subnet": "192.168.45.0/24", "dhcp_range_start": "192.168.45.10",
                                          "dns_servers": ["192.0.2.53", "192.0.2.54"], "lease_time": 240})
    api.ok("PATCH", "/multicast-forwarding", {"client_networks": ["Test-Trusted", "parity-lab"]})  # a VLAN of this apply
    api.ok("PATCH", "/ppsk-profiles/parity-ppsk", {"entries": [  # VLANs by name (one of this apply) and by number
        {"name": "p1", "psk": "parity-pass-one", "vlan": "parity-lab"},
        {"name": "p2", "psk": "parity-pass-two", "vlan": "Test-IoT"}, {"name": "p3", "psk": "parity-pass-three"}]})
    api.ok("PATCH", "/wifi-ssids/parity-ssid", {"password": "parity-wifi-pass", "vlan": 45})  # a VLAN of this apply
    api.ok("PATCH", "/wifi-ssids/parity-ppsk-ssid", {"ppsk_profile": "parity-ppsk"})  # a profile of this apply
    api.ok("PATCH", "/port-forwards/parity-dev",
           {"external_port": "8082", "forward_port": "22", "forward_device": "test-device-2"})
    api.ok("PATCH", "/port-forwards/parity-udp",
           {"external_port": "8084", "forward_port": "53", "forward_ip": "192.168.10.50",
            "protocol": "udp", "enabled": False})
    api.ok("PATCH", "/devices/parity-host", {"mac": PARITY_MAC, "network": "Test-IoT", "ip": "192.168.20.70",
                                             "hostname": "parity-client", "description": "parity"})
    api.ok("PATCH", "/ip-groups/parity-group", {"devices": ["test-device-2"], "addresses": ["192.168.30.0/24"],
                                                 "description": "parity"})
    api.ok("PATCH", "/ip-port-groups/parity-group", {"ip_list": [{"ip": "192.168.30.7", "mask": 32,
                                                                  "description": "seven"}],
                                                     "ports": ["8000-8010", 53]})
    # ACLs: forced group kinds (both groups are named parity-group), every position form, a moved baseline rule
    api.ok("PATCH", "/firewall-rules/eap/parity-eap", {
        "position": "first", "action": "allow", "protocols": ["tcp", "udp"],
        "source_type": "ip_address_group", "source_ip_groups": ["parity-group"],
        "destination_type": "ip_port_group", "destination_ip_groups": ["parity-group"], "mirror": False})
    api.ok("PATCH", "/firewall-rules/switch/parity-switch", {
        "position": "first", "action": "deny", "source_vlans": [20], "destination_vlans": [10],
        "enable_logging": True, "mirror": False})
    api.ok("PATCH", "/firewall-rules/gateway/parity-wan", {
        "position": "after:Test-Allow-Rule", "action": "allow", "source_vlans": [20],
        "direction": {"lan_to_lan": False, "lan_to_wan": True}})
    api.ok("POST", "/firewall-rules/gateway/Test-Gateway-LAN-WAN-IP-Port-Group/move", {"position": "first"})
    api.apply(("create", "parity-lab"), ("update", "mDNS forward"), ("create", "parity-ppsk"),
              ("create", "parity-ssid"), ("create", "parity-ppsk-ssid"), ("create", "parity-dev"), ("create", "parity-udp"), ("create", "parity-host"),
              ("create", "parity-group"), ("create", "parity-group"), ("create", "eap/parity-eap"),
              ("create", "switch/parity-switch"), ("create", "gateway/parity-wan"), ("reorder", "switch"),
              ("reorder", "gateway"))
    assert ctl.acl_order("gateway") == GATEWAY, ctl.acl_order("gateway")
elif step == "drift":
    ctl.update_network("parity-lab", {"igmpSnoopEnable": False})
    osg = ctl.mdns_rules()["mDNS forward"]["osg"]
    ctl.update_mdns("mDNS forward", {"osg": {**osg, "clientNetworks": osg["clientNetworks"][:1]}})
    ctl.update_ppsk_profile("parity-ppsk", [{"name": "p1", "psk": "parity-drifted", "vlan": 45},
                                            {"name": "p2", "psk": "parity-pass-two", "vlan": 20},
                                            {"name": "p3", "psk": "parity-pass-three"}])
    ctl.update_ssid("parity-ssid", {"psk": "parity-wifi-drifted", "vlan": 20, "enable": False})
    ctl.delete_ssid("parity-ppsk-ssid")
    ctl.delete_port_forward("parity-udp")
    ctl.delete_reservation(PARITY_MAC)
    ctl.delete_acl("eap", "parity-eap")  # before its IP-Port group: the controller refuses a used group
    ctl.delete_group(1, "parity-group")
    ctl.update_acl("switch", "parity-switch", {"syslog": False, "protocols": [6]})
    ctl.reorder_acls("gateway", list(reversed(GATEWAY)))
elif step == "check":
    assert ctl.networks()["parity-lab"]["igmpSnoopEnable"] is True, "Ansible did not repair the network"
    clients = ctl.mdns_rules()["mDNS forward"]["osg"]["clientNetworks"]
    assert clients == [ctl.networks()[n]["id"] for n in ("Test-Trusted", "parity-lab")], "Ansible did not repair mDNS"
    assert ctl.ppsk_profiles()["parity-ppsk"]["entries"][0]["psk"] == "parity-pass-one", "Ansible did not repair PPSK"
    ssids = ctl.ssids()
    assert (ssids["parity-ssid"]["psk"], ssids["parity-ssid"]["vlan"]) == ("parity-wifi-pass", 45), "Ansible did not repair the SSID"
    assert ssids["parity-ppsk-ssid"]["ppskProfileId"] == ctl.ppsk_profiles()["parity-ppsk"]["id"], "Ansible did not recreate the PPSK SSID"
    assert "parity-udp" in ctl.port_forwards(),"Ansible did not recreate the rule"
    assert ctl.reservations()[PARITY_MAC]["clientName"] == "parity-client", "Ansible did not recreate the reservation"
    assert ctl.groups(1)["parity-group"]["portList"] == ["8000-8010", "53"], "Ansible did not recreate the group"
    eap = ctl.acls()["eap/parity-eap"]
    assert (eap["sourceIds"], eap["destinationIds"]) == ([ctl.groups(0)["parity-group"]["groupId"]],
                                                        [ctl.groups(1)["parity-group"]["groupId"]])
    assert ctl.acls()["switch/parity-switch"]["syslog"] is True, "Ansible did not repair the rule"
    assert ctl.acl_order("gateway") == GATEWAY, "Ansible did not restore the order"
    plan = api.plan()
    assert plan["changes"] == [], plan["changes"]
