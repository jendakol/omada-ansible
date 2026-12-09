"""NAT port forwarding: inventory -> API mapping, diff and apply."""

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from .changes import ApplyError, Change, InventoryError
from .client import OmadaClient, OmadaError
from .resource import ApplyContext, BaseResource, Collection, Ref

RESOURCE = "port_forward"
INVENTORY_KEY = "port_forward_rules"
PATH = "/setting/transmission/portForwardings"
WAN_PATH = "/setting/wan/networks"
PROTOCOLS = {"tcp": 1, "udp": 2, "both": 0, "all": 0}
PORT_RE = re.compile(r"^\d{1,5}(-\d{1,5})?$")
# Fields we own; everything else on the live object is ignored by the diff.
MANAGED = ("status", "externalPort", "forwardIp", "forwardPort", "protocol", "dMZ", "from",
           "interfaceWanPortId", "virtualWanId")
LIST_FIELDS = ("interfaceWanPortId", "virtualWanId")


@dataclass
class WanInfo:
    all_ids: list[str]
    by_name: dict[str, str]

    @classmethod
    def from_api(cls, result: dict[str, Any]) -> "WanInfo":
        by_name = {p["portName"]: p["portUuid"] for p in result.get("wanPortSettings") or []
                   if p.get("portName") and p.get("portUuid")}
        return cls(list(result.get("portUuids") or []), by_name)


def _port(rule_name: str, key: str, value: Any) -> str:
    s = str(value) if value is not None else ""
    ends = [int(p) for p in s.split("-")] if PORT_RE.match(s) else []
    if not ends or not all(1 <= p <= 65535 for p in ends) or ends != sorted(ends):
        raise InventoryError(f"port forward {rule_name!r}: invalid {key} (a port or range such as 8000-8010)")
    return s


def _wan_ids(rule: dict[str, Any], wan: WanInfo) -> list[str]:
    name = rule["name"]
    names = rule.get("wan_interfaces") or ([rule["wan_interface"]] if rule.get("wan_interface") else [])
    if names:
        missing = [n for n in names if n not in wan.by_name]
        if missing:
            raise InventoryError(f"port forward {name!r}: unknown WAN interface name, "
                                 f"available: {', '.join(sorted(wan.by_name))}")
        return [wan.by_name[n] for n in names]
    if rule.get("interface_wan_port_ids"):
        return list(rule["interface_wan_port_ids"])
    if not wan.all_ids:
        raise InventoryError(f"port forward {name!r}: no WAN interfaces detected on the controller")
    return list(wan.all_ids)


def desired_payload(rule: dict[str, Any], devices: dict[str, str], wan: WanInfo) -> dict[str, Any]:
    """Map one inventory rule to the controller payload (same mapping as the former Ansible role)."""
    name = rule.get("name")
    if not name:
        raise InventoryError("port forward rule without name")
    if rule.get("forward_ip"):
        ip = str(rule["forward_ip"])
    elif rule.get("forward_device"):
        ip = devices.get(rule["forward_device"], "")
        if not ip:
            raise InventoryError(f"port forward {name!r}: forward_device not found or has no ip")
    else:
        raise InventoryError(f"port forward {name!r}: forward_ip or forward_device is required")
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        raise InventoryError(f"port forward {name!r}: invalid IPv4 address") from None
    proto = str(rule.get("protocol", "tcp")).lower()
    if proto not in PROTOCOLS:
        raise InventoryError(f"port forward {name!r}: invalid protocol, use {' | '.join(PROTOCOLS)}")
    return {
        "name": name,
        "status": bool(rule.get("enabled", True)),
        "externalPort": _port(name, "external_port", rule.get("external_port")),
        "forwardIp": ip,
        "forwardPort": _port(name, "forward_port", rule.get("forward_port")),
        "protocol": PROTOCOLS[proto],
        "dMZ": bool(rule.get("dmz", False)),
        "from": int(rule.get("from", 0)),
        "interfaceWanPortId": _wan_ids(rule, wan),
        "virtualWanId": list(rule.get("virtual_wan_ids") or []),
    }


def device_ip_map(devices: Iterable[dict[str, Any]] | None) -> dict[str, str]:
    return {d["name"]: str(d["ip"]) for d in devices or [] if d.get("name") and d.get("ip")}


def desired_state(rules: list[dict[str, Any]] | None, devices: Iterable[dict[str, Any]] | None,
                  wan: WanInfo) -> list[dict[str, Any]]:
    rules = rules or []
    seen = set()
    for r in rules:
        if r.get("name") in seen:
            raise InventoryError(f"port forward {r.get('name')!r} defined twice")
        seen.add(r.get("name"))
    dev = device_ip_map(devices)
    return [desired_payload(r, dev, wan) for r in rules]


# Also the key order used for new rules (matches the documented inventory style).
RULE_KEYS = ("name", "enabled", "wan_interfaces", "wan_interface", "interface_wan_port_ids", "virtual_wan_ids",
             "external_port", "forward_device", "forward_ip", "forward_port", "protocol", "dmz", "from",
             "description")
# Setting one key of a pair drops the other (they are alternatives).
EXCLUSIVE = {"forward_ip": "forward_device", "forward_device": "forward_ip",
             "wan_interfaces": "wan_interface", "wan_interface": "wan_interfaces"}


class _AnyName(dict):
    """Accepts any WAN interface name (static validation without a controller)."""

    def __contains__(self, key: object) -> bool:
        return True

    def __getitem__(self, key: str) -> str:
        return key


def validate_rules(rules: list[dict[str, Any]], devices: Iterable[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """Validate inventory rules without contacting the controller (WAN names are checked at plan time)."""
    for r in rules:
        unknown = sorted(set(r) - set(RULE_KEYS))
        if unknown:
            raise InventoryError(f"port forward {r.get('name')!r}: unknown key(s) {', '.join(unknown)}")
        if r.get("forward_ip") and r.get("forward_device"):
            raise InventoryError(f"port forward {r.get('name')!r}: use forward_ip or forward_device, not both")
    return desired_state(rules, devices, WanInfo(["*"], _AnyName()))


def _norm(field: str, value: Any) -> Any:
    if field in LIST_FIELDS:
        return sorted(value or [])
    if field in ("externalPort", "forwardPort", "forwardIp"):
        return "" if value is None else str(value)
    if field in ("status", "dMZ"):
        return bool(value)
    if field in ("protocol", "from"):
        return int(value or 0)
    return value


def diff(desired: list[dict[str, Any]], live: list[dict[str, Any]], cleanup: bool) -> list[Change]:
    by_name: dict[str, dict[str, Any]] = {}
    extra: list[dict[str, Any]] = []
    for obj in live:
        if obj.get("name") in by_name:
            extra.append(obj)  # duplicate name on the controller
        else:
            by_name[obj.get("name")] = obj
    changes: list[Change] = []
    wanted = set()
    for want in desired:
        wanted.add(want["name"])
        have = by_name.get(want["name"])
        if have is None:
            changes.append(Change("create", RESOURCE, want["name"], payload=want))
            continue
        fields = {}
        for f in MANAGED:
            old, new = _norm(f, have.get(f)), _norm(f, want[f])
            if old != new:
                fields[f] = [old, new]
        if fields:
            changes.append(Change("update", RESOURCE, want["name"], have.get("id"), fields, payload=want))
    if cleanup:
        stale = [o for o in by_name.values() if o.get("name") not in wanted] + extra
        for obj in stale:
            changes.append(Change("delete", RESOURCE, obj.get("name") or "", obj.get("id")))
    return changes


def guard_violations(desired: list[dict[str, Any]], allowed_external_ports: list[Any] | None) -> list[str]:
    """Enabled rules exposing an external port outside the allowlist (None = no guard)."""
    if allowed_external_ports is None:
        return []
    allowed = set(str(p) for p in allowed_external_ports)
    return [f"port forward {d['name']!r} exposes external port {d['externalPort']} which is not in the allowlist"
            for d in desired if d["status"] and d["externalPort"] not in allowed]


def fetch(client: OmadaClient) -> dict[str, Any]:
    """Live rules + WAN info."""
    return {
        "live": client.get_paged(PATH),
        "wan": WanInfo.from_api(client.site_request("GET", WAN_PATH) or {}),
    }


def apply(client: OmadaClient, changes: list[Change]) -> list[dict[str, Any]]:
    """Create/update first, delete last (so traffic never loses a rule that is only renamed)."""
    done = []
    ordered = [c for c in changes if c.action != "delete"] + [c for c in changes if c.action == "delete"]
    for c in ordered:
        try:
            if c.action == "create":
                client.site_request("POST", PATH, json=c.payload)
            elif c.action == "update":
                client.site_request("PUT", f"{PATH}/{c.id}", json=c.payload)
            elif c.action == "delete":
                client.site_request("DELETE", f"{PATH}/{c.id}")
        except OmadaError as e:
            raise ApplyError(e, done, c.to_dict()) from e
        done.append(c.to_dict())
    return done


COLLECTION = Collection(INVENTORY_KEY, "nat_port_forward.yml", RULE_KEYS, defaults={"enabled": True, "protocol": "tcp"},
                        exclusive=EXCLUSIVE, unquoted=frozenset({"protocol"}),
                        refs=(Ref("forward_device", "devices"),), label="port forward")


def _allowed(guards: dict[str, Any]) -> list[Any] | None:
    return (guards.get(RESOURCE) or {}).get("allowed_external_ports")


class PortForwards(BaseResource):
    """The port_forward resource for the engine."""

    name = RESOURCE
    reads = (INVENTORY_KEY, "devices")

    def check(self, inv: dict[str, Any], guards: dict[str, Any]) -> list[str]:
        return guard_violations(validate_rules(inv.get(INVENTORY_KEY) or [], inv.get("devices")), _allowed(guards))

    def plan(self, client: OmadaClient, inv: dict[str, Any], guards: dict[str, Any],
             cleanup: bool) -> tuple[list[Change], list[str]]:
        state = fetch(client)
        desired = desired_state(inv.get(INVENTORY_KEY), inv.get("devices"), state["wan"])
        return diff(desired, state["live"], cleanup), guard_violations(desired, _allowed(guards))

    def ids(self, client: OmadaClient) -> dict[str, str]:
        return {o["name"]: o["id"] for o in client.get_paged(PATH) if o.get("name") and o.get("id")}

    def apply(self, client: OmadaClient, changes: list[Change], ctx: ApplyContext) -> list[dict[str, Any]]:
        return apply(client, changes)
