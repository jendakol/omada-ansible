"""VLANs / networks: inventory -> OpenAPI payloads, diff and apply. Same mapping and comparison as the vlans role
(ensure_network.yml, cleanup.yml). The controller pairs networks by VLAN id; the inventory identifies them by name
(a rename is an update, a changed id is a create + delete). Read via /api/v2, written via the OpenAPI base."""

import ipaddress
import re
from typing import Any

from .changes import ApplyError, Change, InventoryError
from .client import OmadaClient, OmadaError, path_segment
from .resource import (DEFAULT_SUFFIX, VLANS_KEY, ApplyContext, BaseResource, Collection, default_dhcp_range,
                       gateway_subnet)

RESOURCE = VLANS_KEY
FILE = "infra_networks.yml"
PATH = "/setting/lan/networks"  # /api/v2: list and delete
OPENAPI = "/networks"  # OpenAPI base: param-check, confirm
KEYS = ("id", "name", "subnet", "dhcp_enabled", "dhcp_range_start", "dhcp_range_end", "dns_servers", "domain",
        "lease_time")
SUBNET_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}/\d{1,2}$")
LEASE_MIN = 60  # minutes (schema)
DEFAULT_LEASE = 120


def base_name(name: Any) -> str:
    """The controller adds " (Default)" to the primary network's name ("LAN(Default)")."""
    return DEFAULT_SUFFIX.sub("", str(name or ""))


def _ipv4(where: str, key: str, value: Any) -> str:
    try:
        return str(ipaddress.IPv4Address(str(value)))
    except ValueError:
        raise InventoryError(f"VLAN {where}: {key} is not an IPv4 address") from None


def network_config(item: dict[str, Any]) -> dict[str, Any]:
    """The `lanNetwork` body of one inventory VLAN (the role's _network_config). Raises InventoryError."""
    name, vid = item.get("name"), item.get("id")
    if not isinstance(name, str) or not name:
        raise InventoryError("VLAN without name")
    where = repr(name)
    if isinstance(vid, bool) or not isinstance(vid, int) or not 1 <= vid <= 4094:
        raise InventoryError(f"VLAN {where}: id must be a number 1-4094")
    subnet = item.get("subnet")
    if not isinstance(subnet, str) or not SUBNET_RE.match(subnet):
        raise InventoryError(f"VLAN {where}: subnet must be an IPv4 CIDR such as 192.168.10.0/24")
    try:
        ipaddress.ip_interface(subnet)
    except ValueError:
        raise InventoryError(f"VLAN {where}: invalid subnet") from None
    enabled = item.get("dhcp_enabled", True)
    if not isinstance(enabled, bool):
        raise InventoryError(f"VLAN {where}: dhcp_enabled must be true or false")
    lease = item.get("lease_time", DEFAULT_LEASE)
    if isinstance(lease, bool) or not isinstance(lease, int) or lease < LEASE_MIN:
        raise InventoryError(f"VLAN {where}: lease_time must be a number of minutes, at least {LEASE_MIN}")
    start, end = default_dhcp_range(subnet)
    start = _ipv4(where, "dhcp_range_start", item.get("dhcp_range_start", start))
    end = _ipv4(where, "dhcp_range_end", item.get("dhcp_range_end", end))
    dns = item.get("dns_servers")
    if dns is not None and (not isinstance(dns, list) or not all(isinstance(d, str) for d in dns)):
        raise InventoryError(f"VLAN {where}: dns_servers must be a list of IPv4 addresses")
    dns = [_ipv4(where, "dns_servers", d) for d in dns or []]
    dhcp: dict[str, Any] = {"enable": enabled, "ipRangePool": [{"ipaddrStart": start, "ipaddrEnd": end}],
                            "leasetime": lease, "gatewayMode": "auto", "options": [], "dhcpns": "auto"}
    if dns:  # manual: the first two servers (as the role)
        dhcp.update(dhcpns="manual", priDns=dns[0], **({"sndDns": dns[1]} if len(dns) > 1 else {}))
    return {
        "name": name, "deviceType": 1, "vlanType": 0, "vlan": vid, "gatewaySubnet": gateway_subnet(subnet),
        "dhcpSettings": dhcp, "upnpLanEnable": False, "igmpSnoopEnable": True, "dhcpGuard": {"enable": False},
        "dhcpv6Guard": {"enable": False},
        "lanNetworkIpv6Config": {
            "proto": 0, "enable": 0, "dhcpv6": {"leasetime": 1440, "dnsv6": 0},
            "slaac": {"preType": 0, "preId": 0, "dnsv6": 0}, "rdnss": {"preType": 0, "preId": 0, "dnsv6": 0},
            "passthrough": {}, "ra": {"preference": 1, "validLifetime": 86400, "preferredLifetime": 14400}},
        "qosQueueEnable": False, "isolation": False, "mldSnoopEnable": False, "arpDetectionEnable": False,
        "dhcpL2RelayEnable": False,
    }


def desired_state(items: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """`lanNetwork` bodies of the inventory VLANs; duplicate names and ids are refused."""
    if items is not None and not isinstance(items, list):
        raise InventoryError(f"{VLANS_KEY} must be a list")
    out: list[dict[str, Any]] = []
    for item in items or []:
        if not isinstance(item, dict):
            raise InventoryError("a VLAN must be a mapping")
        out.append(network_config(item))
    names: set[str] = set()
    ids: set[int] = set()
    for cfg in out:
        if cfg["name"] in names:
            raise InventoryError(f"VLAN {cfg['name']!r} defined twice")
        if cfg["vlan"] in ids:
            raise InventoryError(f"VLAN id {cfg['vlan']} defined twice")
        names.add(cfg["name"])
        ids.add(cfg["vlan"])
    return out


def _live_pool(dhcp: dict[str, Any]) -> list[dict[str, Any]]:
    """The DHCP range as [{ipaddrStart, ipaddrEnd}]; the list may only carry ipRangeStart/End (integers)."""
    pool = dhcp.get("ipRangePool")
    if pool is None and dhcp.get("ipRangeStart") is not None and dhcp.get("ipRangeEnd") is not None:
        pool = [{"ipaddrStart": str(ipaddress.IPv4Address(int(dhcp["ipRangeStart"]))),
                 "ipaddrEnd": str(ipaddress.IPv4Address(int(dhcp["ipRangeEnd"])))}]
    return [{"ipaddrStart": p.get("ipaddrStart"), "ipaddrEnd": p.get("ipaddrEnd")} for p in pool or []]


def changed_fields(have: dict[str, Any], want: dict[str, Any]) -> dict[str, list[Any]]:
    """Compared fields that differ (the role's _network_unchanged), as field -> [live, wanted]."""
    hd, wd = have.get("dhcpSettings") or {}, want["dhcpSettings"]
    pairs = {
        "name": (base_name(have.get("name")), base_name(want["name"])),
        "gatewaySubnet": (have.get("gatewaySubnet") or "", want["gatewaySubnet"]),
        "dhcpSettings.enable": (bool(hd.get("enable", False)), wd["enable"]),
        "dhcpSettings.ipRangePool": (_live_pool(hd), wd["ipRangePool"]),
        "dhcpSettings.leasetime": (int(hd.get("leasetime") or 0), wd["leasetime"]),
        "dhcpSettings.dhcpns": (hd.get("dhcpns") or "auto", wd["dhcpns"]),
        "igmpSnoopEnable": (bool(have.get("igmpSnoopEnable", False)), want["igmpSnoopEnable"]),
        "isolation": (bool(have.get("isolation", False)), want["isolation"]),
    }
    if wd["dhcpns"] != "auto":  # DNS servers only matter in manual mode
        pairs["dhcpSettings.priDns"] = (hd.get("priDns") or "", wd.get("priDns") or "")
        pairs["dhcpSettings.sndDns"] = (hd.get("sndDns") or "", wd.get("sndDns") or "")
    return {k: [a, b] for k, (a, b) in pairs.items() if a != b}


def is_protected(obj: dict[str, Any]) -> bool:
    """VLAN 1 and primary networks are never deleted."""
    return obj.get("vlan") == 1 or obj.get("primary") is True


def diff(desired: list[dict[str, Any]], live: list[dict[str, Any]], cleanup: bool) -> list[Change]:
    by_id = {n["vlan"]: n for n in live if n.get("vlan") is not None}
    changes: list[Change] = []
    for want in desired:
        have = by_id.get(want["vlan"])
        if have is None:
            changes.append(Change("create", RESOURCE, want["name"], payload=want))
        else:
            fields = changed_fields(have, want)
            if fields:
                changes.append(Change("update", RESOURCE, want["name"], have.get("id"), fields, payload=want))
    if cleanup:
        wanted = {w["vlan"] for w in desired}
        changes += [Change("delete", RESOURCE, base_name(n.get("name")) or str(n["vlan"]), n.get("id"))
                    for n in live if n.get("vlan") is not None and n["vlan"] not in wanted and not is_protected(n)]
    return changes


def fetch(client: OmadaClient) -> list[dict[str, Any]]:
    return client.get_paged(PATH)


def _checked(client: OmadaClient, config: dict[str, Any], name: str) -> None:
    """param-check of a new network: unlike the role, a refusal stops the apply (with the controller's reason)."""
    try:
        client.openapi_request("POST", f"{OPENAPI}/param-check", json=config)
    except OmadaError as e:
        raise OmadaError(f"param-check of VLAN {name!r} refused: {e}", e.status, e.error_code) from e


def update_payload(existing: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
    """PUT body from the desired config and a fresh GET of the network (the role's update payload)."""
    device: dict[str, Any] = {"portIsolationEnable": False, "flowControlEnable": False, "deviceList": [],
                              "internetPorts": existing.get("interfaceIds") or [], "tagIds": []}
    lan = {**config, "id": existing["id"], "application": existing.get("application", 0),
           "fastLeaveEnable": existing.get("fastLeaveEnable", False),
           "existMultiVlan": existing.get("existMultiVlan", False), "totalIpNum": existing.get("totalIpNum", 254),
           "dhcpServerNum": existing.get("dhcpServerNum", 0), "listIndex": existing.get("listIndex", 1)}
    if existing.get("deviceMac"):  # a site with a gateway
        device["gateway"] = existing["deviceMac"]
        lan["deviceMac"] = existing["deviceMac"]
    return {"deviceConfig": device, "lanNetwork": lan}


def apply(client: OmadaClient, changes: list[Change]) -> list[dict[str, Any]]:
    """Updates, then creates, then deletes (the engine passes deletes in a later phase)."""
    done: list[dict[str, Any]] = []
    rank = {"update": 0, "create": 1, "delete": 2}
    fresh: dict[Any, dict[str, Any]] | None = None
    for c in sorted(changes, key=lambda c: rank[c.action]):
        try:
            if c.action == "create":
                _checked(client, c.payload, c.name)  # type: ignore[arg-type]
                client.openapi_request("POST", f"{OPENAPI}/confirm", json={
                    "deviceConfig": {"portIsolationEnable": False, "flowControlEnable": False, "deviceList": [],
                                     "tagIds": []},
                    "lanNetwork": c.payload})
            elif c.action == "update":
                if fresh is None:
                    fresh = {n.get("id"): n for n in fetch(client)}
                if c.id not in fresh:
                    raise OmadaError(f"VLAN {c.name!r} no longer exists on the controller")
                # no param-check: for an existing VLAN it answers -34517 "VLAN ID already used" (as the role ignores)
                client.openapi_request("PUT", f"{OPENAPI}/{path_segment(c.id)}/confirm",
                                       json=update_payload(fresh[c.id], c.payload))  # type: ignore[arg-type]
            else:
                client.site_request("DELETE", f"{PATH}/{path_segment(c.id)}")
        except OmadaError as e:
            raise ApplyError(e, done, c.to_dict()) from e
        done.append(c.to_dict())
    return done


COLLECTION = Collection(VLANS_KEY, FILE, KEYS, label="VLAN")


class Vlans(BaseResource):
    """The vlans resource for the engine."""

    name = RESOURCE
    reads = (VLANS_KEY,)

    def check(self, inv: dict[str, Any], guards: dict[str, Any]) -> list[str]:
        desired_state(inv.get(VLANS_KEY))
        return []

    def warnings(self, inv: dict[str, Any]) -> list[str]:
        out = []
        for v in inv.get(VLANS_KEY) or []:
            if not isinstance(v, dict):
                continue
            if v.get("domain") is not None:
                out.append(f"VLAN {v.get('name')!r}: domain is not applied (the vlans role ignores it too)")
            if isinstance(v.get("dns_servers"), list) and len(v["dns_servers"]) > 2:
                out.append(f"VLAN {v.get('name')!r}: only the first two dns_servers are applied")
        return out

    def plan(self, client: OmadaClient, inv: dict[str, Any], guards: dict[str, Any],
             cleanup: bool) -> tuple[list[Change], list[str]]:
        if inv.get(VLANS_KEY) is None:
            return [], []  # not managed: the controller's networks are left alone
        desired = desired_state(inv[VLANS_KEY])
        return diff(desired, fetch(client), cleanup), []

    def ids(self, client: OmadaClient) -> dict[str, str]:
        """name -> network id; the primary network is found as "LAN" and as "LAN(Default)"."""
        out: dict[str, str] = {}
        for n in fetch(client):
            if n.get("name") and n.get("id"):
                out[n["name"]] = n["id"]
                out.setdefault(base_name(n["name"]), n["id"])
        return out

    def apply(self, client: OmadaClient, changes: list[Change], ctx: ApplyContext) -> list[dict[str, Any]]:
        return apply(client, changes)
