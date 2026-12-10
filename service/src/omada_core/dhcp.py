"""DHCP reservations: devices with ip + network (and the manual dhcp_reservations map) -> controller."""

import ipaddress
import re
from collections.abc import Iterable
from typing import Any

from .changes import ApplyError, Change, InventoryError
from .client import OmadaClient, OmadaError
from .resource import (DEFAULT_SUFFIX, VLANS_KEY, ApplyContext, BaseResource, Collection, Ref, networks_for_plan,
                       resolve_id)

RESOURCE = "dhcp"
DEVICES_KEY = "devices"
MANUAL_KEY = "dhcp_reservations"
PATH = "/setting/service/dhcp"
NETWORKS_PATH = "/setting/lan/networks"
MAC_RE = re.compile(r"^[0-9A-F]{2}(-[0-9A-F]{2}){5}$")
DEVICE_KEYS = ("name", "mac", "network", "type", "ip", "hostname", "description")


def normalize_mac(value: Any) -> str:
    """Controller format: upper case with dashes. Raises ValueError."""
    mac = str(value or "").strip().upper().replace(":", "-")
    if not MAC_RE.match(mac):
        raise ValueError("invalid MAC address")  # no echo: the input may be anything
    return mac


def _ipv4(where: str, value: Any) -> str:
    try:
        return str(ipaddress.IPv4Address(str(value)))
    except ValueError:
        raise InventoryError(f"{where}: invalid IPv4 address") from None


def reservations(devices: Iterable[dict[str, Any]] | None, manual: Any) -> dict[str, list[dict[str, Any]]]:
    """network -> reservations; a network in the manual map replaces the generated list (as the role's combine)."""
    by_net: dict[str, list[dict[str, Any]]] = {}
    for d in devices or []:
        if d.get("ip") and d.get("network"):
            by_net.setdefault(str(d["network"]), []).append({"device": d.get("name"), "ip": d["ip"]})
    if manual is None:
        return by_net
    if not isinstance(manual, dict):
        raise InventoryError(f"{MANUAL_KEY} must map network names to lists of reservations")
    for net, items in manual.items():
        by_net[str(net)] = list(items or [])
    return by_net


def network_map(networks: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Name -> network; "LAN(Default)" is also found as "LAN" (as in the role)."""
    by_name = {n["name"]: n for n in networks if n.get("name")}
    for n in networks:
        if n.get("name") and DEFAULT_SUFFIX.search(n["name"]):
            by_name.setdefault(DEFAULT_SUFFIX.sub("", n["name"]), n)
    return by_name


def desired_state(devices: list[dict[str, Any]] | None, manual: Any,
                  networks: dict[str, dict[str, Any]] | None) -> list[dict[str, Any]]:
    """Reservation payloads, each with the device name under "_device".
    networks=None: offline check of single devices; duplicates are found at plan time, so that two
    devices can swap IPs in two edits."""
    by_name: dict[str, dict[str, Any]] = {}
    for d in devices or []:
        if d.get("name") in by_name:
            raise InventoryError(f"device {d.get('name')!r} defined twice")
        by_name[d.get("name")] = d
    out: list[dict[str, Any]] = []
    macs: dict[str, str] = {}
    ips: dict[tuple[str, str], str] = {}
    for net_name, items in reservations(devices, manual).items():
        net = None
        if networks is not None:
            net = networks.get(net_name)
            if net is None:
                devs = ", ".join(repr(r.get("device")) for r in items)
                raise InventoryError(f"network of device(s) {devs} not found on the controller, available: "
                                     f"{', '.join(sorted(networks))}")
            dhcp = net.get("dhcpSettings") or {}
            if dhcp.get("ipRangeStart") is None or dhcp.get("ipRangeEnd") is None:
                raise InventoryError(f"network {net_name!r} has no DHCP range on the controller")
        for r in items:
            name = r.get("device")
            dev = by_name.get(name)
            where = f"DHCP reservation of device {name!r}"
            if dev is None:
                raise InventoryError(f"{where}: unknown device")
            try:
                mac = normalize_mac(dev.get("mac"))
            except ValueError as e:
                raise InventoryError(f"device {name!r}: {e}") from None
            ip = _ipv4(where, r.get("ip"))
            if networks is not None and mac in macs:
                raise InventoryError(f"device {name!r}: MAC already reserved for {macs[mac]!r}")
            if networks is not None and (net_name, ip) in ips:
                raise InventoryError(f"{where}: IP {ip} already reserved for {ips[net_name, ip]!r}")
            macs[mac] = name
            ips[net_name, ip] = name
            desc = dev["description"] if "description" in dev else r.get("description", "")
            out.append({
                "_device": name,
                "netId": net and net.get("id"),
                "mac": mac,
                "clientName": str(dev["hostname"] if "hostname" in dev else name),
                "ip": ip,
                "ipStart": net and net["dhcpSettings"]["ipRangeStart"],
                "ipEnd": net and net["dhcpSettings"]["ipRangeEnd"],
                "description": "" if desc is None else str(desc),
                "status": bool(r.get("enabled", True)),
                "options": [],
            })
    return out


def _same(have: Any, want: Any) -> bool:
    """The role's omada_matches: loose types and case, None matches empty."""
    if isinstance(want, dict):
        return isinstance(have, dict) and all(_same(have[k], v) for k, v in want.items() if k in have)
    if isinstance(want, list):
        return isinstance(have, list) and len(have) == len(want) and all(map(_same, have, want))
    if want is None:
        return have in (None, "", [], {})
    return str(have).lower() == str(want).lower()


def diff(desired: list[dict[str, Any]], live: list[dict[str, Any]], cleanup: bool) -> list[Change]:
    by_mac: dict[str, dict[str, Any]] = {}
    for obj in live:
        try:
            by_mac[normalize_mac(obj.get("mac"))] = obj
        except ValueError:
            continue
    changes: list[Change] = []
    for want in desired:
        name, mac = want["_device"], want["mac"]
        payload = {k: v for k, v in want.items() if k != "_device"}
        have = by_mac.get(mac)
        if have is None:
            changes.append(Change("create", RESOURCE, name, mac, payload=payload))
        elif cleanup and str(have.get("ip")) != payload["ip"]:
            # the role deletes before it creates, so IPs can move between devices
            changes.append(Change("delete", RESOURCE, name, mac, {"ip": [have.get("ip"), None]}))
            changes.append(Change("create", RESOURCE, name, mac, payload=payload))
        else:
            fields = {k: [have[k], v] for k, v in payload.items()
                      if k != "mac" and k in have and not _same(have[k], v)}
            if fields:
                changes.append(Change("update", RESOURCE, name, mac, fields, payload=payload))
    if cleanup and desired:  # nothing configured: the role leaves the controller alone
        wanted = {d["mac"] for d in desired}
        for mac, obj in by_mac.items():
            if mac not in wanted:
                changes.append(Change("delete", RESOURCE, obj.get("clientName") or mac, mac))
    return changes


def fetch(client: OmadaClient, inv: dict[str, Any] | None = None) -> dict[str, Any]:
    """Live reservations and networks; the VLANs of `inv` that the plan creates are added to the networks."""
    nets = client.get_paged(NETWORKS_PATH)
    return {"live": client.get_paged(PATH), "networks": network_map(networks_for_plan(nets, inv or {}))}


def _body(c: Change, ctx: ApplyContext | None) -> dict[str, Any] | None:
    """Payload with the network id of a VLAN created in the same apply resolved."""
    if ctx is None or c.payload is None:
        return c.payload
    return {**c.payload, "netId": resolve_id(c.payload.get("netId"), ctx)}


def apply(client: OmadaClient, changes: list[Change], ctx: ApplyContext | None = None) -> list[dict[str, Any]]:
    """Deletes first (frees IPs), then updates, then creates."""
    done = []
    rank = {"delete": 0, "update": 1, "create": 2}
    for c in sorted(changes, key=lambda c: rank[c.action]):
        try:
            if c.action == "create":
                client.site_request("POST", PATH, json=_body(c, ctx))
            elif c.action == "update":
                client.site_request("PUT", f"{PATH}/{c.id}", json=_body(c, ctx))
            else:
                client.site_request("DELETE", f"{PATH}/{c.id}")
        except OmadaError as e:
            raise ApplyError(e, done, c.to_dict()) from e
        done.append(c.to_dict())
    return done


COLLECTION = Collection(DEVICES_KEY, "infra_devices.yml", DEVICE_KEYS, unquoted=frozenset({"type"}), label="device",
                        refs=(Ref("network", VLANS_KEY),))


class Reservations(BaseResource):
    """The dhcp resource for the engine."""

    inline_deletes = True  # an IP change is delete + create; apply deletes first so IPs can swap

    name = RESOURCE
    reads = (DEVICES_KEY, MANUAL_KEY, VLANS_KEY)
    requires = (VLANS_KEY,)  # reservations on networks the same apply creates

    def check(self, inv: dict[str, Any], guards: dict[str, Any]) -> list[str]:
        desired_state(inv.get(DEVICES_KEY), inv.get(MANUAL_KEY), None)
        return []

    def plan(self, client: OmadaClient, inv: dict[str, Any], guards: dict[str, Any],
             cleanup: bool) -> tuple[list[Change], list[str]]:
        if not reservations(inv.get(DEVICES_KEY), inv.get(MANUAL_KEY)):
            return [], []
        state = fetch(client, inv)
        desired = desired_state(inv.get(DEVICES_KEY), inv.get(MANUAL_KEY), state["networks"])
        return diff(desired, state["live"], cleanup), []

    def apply(self, client: OmadaClient, changes: list[Change], ctx: ApplyContext) -> list[dict[str, Any]]:
        return apply(client, changes, ctx)
