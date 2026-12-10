"""One Resource per service resource type; test_lifecycle.py runs the same scenarios for each."""
import os
from dataclasses import dataclass
from typing import Callable

import yaml

BASELINE = "Test-Port-Forward"  # the only port forward in the test inventory
with open(os.path.join(os.path.dirname(__file__), "../inventories/test/group_vars/all/infra_devices.yml")) as f:
    TEST_DEVICES = yaml.safe_load(f)["devices"]  # all have ip + network, so all have a reservation
E2E_MAC = "AA-BB-CC-DD-EE-60"
with open(os.path.join(os.path.dirname(__file__), "../inventories/test/group_vars/all/security_ip_groups.yml")) as f:
    TEST_GROUPS = yaml.safe_load(f)
with open(os.path.join(os.path.dirname(__file__), "../inventories/test/group_vars/all/security_firewall.yml")) as f:
    TEST_RULES = [f"{r.get('acl_type', 'gateway')}/{r['name']}" for r in yaml.safe_load(f)["firewall_acl_rules"]]
# Reservations are keyed by MAC; the scenarios name them by device.
DEVICE_BY_MAC = {d["mac"]: d["name"] for d in TEST_DEVICES} | {E2E_MAC: "e2e-dhcp"}


def reservations(ctl):
    return {DEVICE_BY_MAC.get(mac, r["clientName"]): r for mac, r in ctl.reservations().items()}


def mac_of(ctl, name):
    return reservations(ctl)[name]["mac"]


@dataclass(frozen=True)
class Resource:
    path: str          # REST collection
    name: str          # object the scenarios create
    baseline: tuple    # names the test inventory defines; every test starts and ends with exactly these
    create: dict       # service input
    update: dict       # service input
    rogue: dict        # controller fields (incl. "name") of an object created behind the service's back
    drift: dict        # controller fields changed behind the service's back
    live: Callable     # ctl -> {name: controller object}
    drop: Callable     # (ctl, name): delete behind the service's back
    direct_create: Callable  # (ctl, fields): create behind the service's back
    direct_update: Callable  # (ctl, name, fields): change behind the service's back
    created: dict      # expected controller fields after create
    updated: dict      # ... after update
    key: Callable = lambda obj: obj["name"]  # REST object -> its name in paths, plans and `live`


def networks(ctl):
    """Networks by inventory name; the primary network (VLAN 1, "LAN(Default)") is not managed by the scenarios."""
    return {n["name"]: n for n in ctl.networks().values() if n.get("vlan") != 1 and not n.get("primary")}


RESOURCES = {
    "vlans": Resource(
        path="/vlans",
        name="e2e-lab",
        baseline=("Test-Trusted", "Test-IoT"),
        create={"id": 40, "subnet": "192.168.40.0/24"},
        update={"subnet": "192.168.41.0/24"},
        rogue={"name": "e2e-rogue", "vlan": 49, "gatewaySubnet": "192.168.49.1/24"},
        drift={"igmpSnoopEnable": False},
        live=networks,
        drop=lambda ctl, name: ctl.delete_network(name),
        direct_create=lambda ctl, fields: ctl.create_network(fields),
        direct_update=lambda ctl, name, fields: ctl.update_network(name, fields),
        created={"vlan": 40, "gatewaySubnet": "192.168.40.1/24", "igmpSnoopEnable": True},
        updated={"vlan": 40, "gatewaySubnet": "192.168.41.1/24"},
    ),
    "ppsk_profiles": Resource(
        path="/ppsk-profiles",
        name="e2e-ppsk",
        baseline=("Test-PPSK-VLANs",),  # created by the ppsk_profiles role before the service tests
        create={"entries": [{"name": "alice", "psk": "e2e-pass-alice", "vlan": "Test-Trusted"},
                            {"name": "bob", "psk": "e2e-pass-bob"}]},
        update={"entries": [{"name": "alice", "vlan": 20},  # no psk: the stored password is kept
                            {"name": "bob", "psk": "e2e-pass-bob-2"}]},
        rogue={"name": "e2e-rogue", "entries": [{"name": "rex", "psk": "e2e-pass-rex"}]},
        drift={"entries": [{"name": "alice", "psk": "e2e-pass-drifted", "vlan": 10},
                           {"name": "bob", "psk": "e2e-pass-bob"}]},
        live=lambda ctl: ctl.ppsk_profiles(),
        drop=lambda ctl, name: ctl.delete_ppsk_profile(name),
        direct_create=lambda ctl, f: ctl.create_ppsk_profile(f["name"], f["entries"]),
        direct_update=lambda ctl, name, fields: ctl.update_ppsk_profile(name, fields["entries"]),
        created={"entries": [{"name": "alice", "psk": "e2e-pass-alice", "vlan": 10},
                             {"name": "bob", "psk": "e2e-pass-bob"}]},
        updated={"entries": [{"name": "alice", "psk": "e2e-pass-alice", "vlan": 20},
                             {"name": "bob", "psk": "e2e-pass-bob-2"}]},
    ),
    "wifi_ssids": Resource(
        path="/wifi-ssids",
        name="e2e-ssid",
        baseline=("Test-SSID", "Test-PPSK-SSID"),  # created by the wifi role before the service tests
        create={"password": "e2e-pass-one-1", "vlan": 10},
        update={"password": "e2e-pass-two-2", "vlan": 20, "broadcast_ssid": False},  # a password is write-only
        rogue={"name": "e2e-rogue", "psk": "e2e-pass-rogue-1", "vlan": 10},
        drift={"psk": "e2e-pass-drifted", "broadcast": False},
        live=lambda ctl: ctl.ssids(),
        drop=lambda ctl, name: ctl.delete_ssid(name),
        direct_create=lambda ctl, f: ctl.create_ssid(f["name"], f["psk"], f.get("vlan")),
        direct_update=lambda ctl, name, fields: ctl.update_ssid(name, fields),
        created={"enable": True, "broadcast": True, "security": 3, "band": 7, "vlan": 10, "psk": "e2e-pass-one-1"},
        updated={"broadcast": False, "vlan": 20, "psk": "e2e-pass-two-2"},
    ),
    "port_forward": Resource(
        path="/port-forwards",
        name="e2e-web",
        baseline=(BASELINE,),
        create={"external_port": "8081", "forward_port": "80", "forward_ip": "192.168.10.50"},
        update={"forward_port": "8000", "enabled": False},
        rogue={"name": "e2e-rogue", "externalPort": "8085", "forwardPort": "80",
               "forwardIp": "192.168.10.60", "protocol": 1},
        drift={"forwardPort": "9000"},
        live=lambda ctl: ctl.port_forwards(),
        drop=lambda ctl, name: ctl.delete_port_forward(name),
        direct_create=lambda ctl, fields: ctl.create_port_forward(fields),
        direct_update=lambda ctl, name, fields: ctl.update_port_forward(name, fields),
        created={"externalPort": "8081", "forwardPort": "80", "forwardIp": "192.168.10.50", "status": True},
        updated={"forwardPort": "8000", "status": False},
    ),
    "dhcp": Resource(
        path="/devices",
        name="e2e-dhcp",
        baseline=tuple(d["name"] for d in TEST_DEVICES),
        create={"mac": E2E_MAC, "network": "Test-Trusted", "ip": "192.168.10.160", "type": "wired"},
        update={"description": "e2e changed"},  # an IP change is delete + create, see test_service.py
        rogue={"name": "e2e-rogue", "mac": "AA-BB-CC-DD-EE-61", "ip": "192.168.10.161"},
        drift={"description": "drifted"},
        live=reservations,
        drop=lambda ctl, name: ctl.delete_reservation(mac_of(ctl, name)),
        direct_create=lambda ctl, f: ctl.create_reservation(
            "Test-Trusted", {"clientName": f["name"], **{k: v for k, v in f.items() if k != "name"}}),
        direct_update=lambda ctl, name, fields: ctl.update_reservation(mac_of(ctl, name), fields),
        created={"mac": E2E_MAC, "ip": "192.168.10.160", "clientName": "e2e-dhcp", "description": "",
                 "status": True},
        updated={"description": "e2e changed"},
    ),
}


def _entry(ip, description=""):
    return {"ip": ip, "mask": 32, "description": description}


def _groups(gtype, key, create, update, rogue, drift, created, updated):
    return Resource(
        path="/" + key.replace("_", "-"),
        name="e2e-group",  # the same name in both types
        baseline=tuple(g["name"] for g in TEST_GROUPS[key]),
        create=create, update=update, rogue=rogue, drift=drift,
        live=lambda ctl: ctl.groups(gtype),
        drop=lambda ctl, name: ctl.delete_group(gtype, name),
        direct_create=lambda ctl, fields: ctl.create_group(gtype, fields),
        direct_update=lambda ctl, name, fields: ctl.update_group(gtype, name, fields),
        created=created, updated=updated,
    )


RESOURCES["ip_groups"] = _groups(
    0, "ip_groups",
    create={"addresses": ["192.168.30.10/32"], "description": "e2e"},
    update={"addresses": ["192.168.30.10/32", "192.168.30.0/24"]},
    rogue={"name": "e2e-rogue", "ipList": [_entry("192.168.30.60")]},
    drift={"ipList": [_entry("192.168.30.99")]},
    created={"ipList": [_entry("192.168.30.10")]},
    updated={"ipList": [_entry("192.168.30.10"), {"ip": "192.168.30.0", "mask": 24, "description": ""}]},
)
RESOURCES["ip_port_groups"] = _groups(
    1, "ip_port_groups",
    create={"devices": ["test-device-2"], "ports": [8443]},
    update={"ports": [8443, "9000-9010"]},
    rogue={"name": "e2e-rogue", "portList": ["22"]},
    drift={"portList": ["22"]},
    created={"ipList": [_entry("192.168.10.101", "Device: test-device-2")], "portList": ["8443"]},
    updated={"portList": ["8443", "9000-9010"]},
)


def _split(label):
    return label.split("/", 1)


# Rules are named "<acl_type>/<name>": the REST path, the change name in plans and the key of `live`.
RESOURCES["firewall_acl_rules"] = Resource(
    path="/firewall-rules",
    name="switch/e2e-rule",
    baseline=tuple(TEST_RULES),
    create={"position": "last", "action": "allow", "protocols": ["tcp"], "source_vlans": [10],
            "destination_vlans": [20], "mirror": False},
    update={"action": "deny", "enabled": False},
    rogue={"name": "switch/e2e-rogue"},
    drift={"policy": 0, "protocols": [17]},
    live=lambda ctl: ctl.acls(),
    drop=lambda ctl, label: ctl.delete_acl(*_split(label)),
    direct_create=lambda ctl, f: ctl.create_acl(_split(f["name"])[0], {**f, "name": _split(f["name"])[1]}),
    direct_update=lambda ctl, label, fields: ctl.update_acl(*_split(label), fields),
    created={"policy": 1, "status": True, "protocols": [6], "bindingType": 0},
    updated={"policy": 0, "status": False},
    key=lambda obj: f"{obj.get('acl_type') or 'gateway'}/{obj['name']}",
)
