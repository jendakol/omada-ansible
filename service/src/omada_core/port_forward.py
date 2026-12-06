"""NAT port forwarding: inventory -> API mapping, diff and apply."""

import re
from typing import Any, Dict, Iterable, List, Optional

from .changes import Change, InventoryError
from .client import OmadaClient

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


class WanInfo(object):
    def __init__(self, all_ids: List[str], by_name: Dict[str, str]):
        self.all_ids = all_ids
        self.by_name = by_name

    @classmethod
    def from_api(cls, result: Dict[str, Any]) -> "WanInfo":
        by_name = {p["portName"]: p["portUuid"] for p in result.get("wanPortSettings") or []
                   if p.get("portName") and p.get("portUuid")}
        return cls(list(result.get("portUuids") or []), by_name)


def _port(rule_name: str, key: str, value: Any) -> str:
    s = str(value) if value is not None else ""
    if not PORT_RE.match(s):
        raise InventoryError("port forward %r: invalid %s %r" % (rule_name, key, value))
    return s


def _wan_ids(rule: Dict[str, Any], wan: WanInfo) -> List[str]:
    name = rule["name"]
    names = rule.get("wan_interfaces") or ([rule["wan_interface"]] if rule.get("wan_interface") else [])
    if names:
        missing = [n for n in names if n not in wan.by_name]
        if missing:
            raise InventoryError("port forward %r: unknown WAN interface(s) %s, available: %s"
                                 % (name, ", ".join(missing), ", ".join(sorted(wan.by_name))))
        return [wan.by_name[n] for n in names]
    if rule.get("interface_wan_port_ids"):
        return list(rule["interface_wan_port_ids"])
    if not wan.all_ids:
        raise InventoryError("port forward %r: no WAN interfaces detected on the controller" % name)
    return list(wan.all_ids)


def desired_payload(rule: Dict[str, Any], devices: Dict[str, str], wan: WanInfo) -> Dict[str, Any]:
    """Map one inventory rule to the controller payload (same mapping as the former Ansible role)."""
    name = rule.get("name")
    if not name:
        raise InventoryError("port forward rule without name")
    if rule.get("forward_ip"):
        ip = str(rule["forward_ip"])
    elif rule.get("forward_device"):
        ip = devices.get(rule["forward_device"], "")
        if not ip:
            raise InventoryError("port forward %r: device %r not found or has no ip"
                                 % (name, rule["forward_device"]))
    else:
        raise InventoryError("port forward %r: forward_ip or forward_device is required" % name)
    proto = str(rule.get("protocol", "tcp")).lower()
    if proto not in PROTOCOLS:
        raise InventoryError("port forward %r: invalid protocol %r" % (name, rule.get("protocol")))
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


def device_ip_map(devices: Optional[Iterable[Dict[str, Any]]]) -> Dict[str, str]:
    return {d["name"]: str(d["ip"]) for d in devices or [] if d.get("name") and d.get("ip")}


def desired_state(rules: Optional[List[Dict[str, Any]]], devices: Optional[Iterable[Dict[str, Any]]],
                  wan: WanInfo) -> List[Dict[str, Any]]:
    rules = rules or []
    seen = set()
    for r in rules:
        if r.get("name") in seen:
            raise InventoryError("port forward %r defined twice" % r.get("name"))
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


class _AnyWan(WanInfo):
    """WAN info that accepts any interface name (static validation without a controller)."""

    class _Names(dict):
        def __contains__(self, key: object) -> bool:
            return True

        def __getitem__(self, key: str) -> str:
            return key

    def __init__(self) -> None:
        super().__init__(["*"], self._Names())


def validate_rules(rules: List[Dict[str, Any]], devices: Optional[Iterable[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """Validate inventory rules without contacting the controller (WAN names are checked at plan time)."""
    for r in rules:
        unknown = sorted(set(r) - set(RULE_KEYS))
        if unknown:
            raise InventoryError("port forward %r: unknown key(s) %s" % (r.get("name"), ", ".join(unknown)))
        if r.get("forward_ip") and r.get("forward_device"):
            raise InventoryError("port forward %r: use forward_ip or forward_device, not both" % r.get("name"))
    return desired_state(rules, devices, _AnyWan())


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


def diff(desired: List[Dict[str, Any]], live: List[Dict[str, Any]], cleanup: bool) -> List[Change]:
    by_name = {}  # type: Dict[str, Dict[str, Any]]
    extra = []  # type: List[Dict[str, Any]]
    for obj in live:
        if obj.get("name") in by_name:
            extra.append(obj)  # duplicate name on the controller
        else:
            by_name[obj.get("name")] = obj
    changes = []  # type: List[Change]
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
            changes.append(Change("update", RESOURCE, want["name"], have.get("id"), fields, want))
    if cleanup:
        stale = [o for o in by_name.values() if o.get("name") not in wanted] + extra
        for obj in stale:
            changes.append(Change("delete", RESOURCE, obj.get("name") or "", obj.get("id")))
    return changes


def guard_violations(desired: List[Dict[str, Any]], allowed_external_ports: Optional[List[Any]]) -> List[str]:
    """Enabled rules exposing an external port outside the allowlist (None = no guard)."""
    if allowed_external_ports is None:
        return []
    allowed = set(str(p) for p in allowed_external_ports)
    return ["port forward %r exposes external port %s which is not in the allowlist" % (d["name"], d["externalPort"])
            for d in desired if d["status"] and d["externalPort"] not in allowed]


def fetch(client: OmadaClient) -> Dict[str, Any]:
    """Live rules + WAN info."""
    return {
        "live": client.get_paged(PATH),
        "wan": WanInfo.from_api(client.site_request("GET", WAN_PATH) or {}),
    }


def apply(client: OmadaClient, changes: List[Change]) -> List[Dict[str, Any]]:
    """Create/update first, delete last (so traffic never loses a rule that is only renamed)."""
    done = []
    ordered = [c for c in changes if c.action != "delete"] + [c for c in changes if c.action == "delete"]
    for c in ordered:
        if c.action == "create":
            client.site_request("POST", PATH, json=c.payload)
        elif c.action == "update":
            client.site_request("PUT", "%s/%s" % (PATH, c.id), json=c.payload)
        elif c.action == "delete":
            client.site_request("DELETE", "%s/%s" % (PATH, c.id))
        done.append(c.to_dict())
    return done
