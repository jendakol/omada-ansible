"""IP groups (type 0, IPv6 type 3) and IP-Port groups (type 1): inventory -> request body, diff and apply.
Same mapping and comparison as the ip_groups role (omada_ip_group_build / omada_group_diff)."""

import ipaddress
import re
from collections.abc import Iterable
from typing import Any

from .changes import ApplyError, Change, DanglingReference, InventoryError
from .client import OmadaClient, OmadaError
from .resource import ApplyContext, BaseResource, Collection, Ref

IP_KEY = "ip_groups"
PORT_KEY = "ip_port_groups"
DEVICES_KEY = "devices"
FILE = "security_ip_groups.yml"
PATH = "/setting/profiles/groups"  # POST; list/PATCH/DELETE under /{type}
PAGE = {"currentPage": 1, "currentPageSize": 1000}  # the list has no totalRows: one big page, as the role
# (type, name) of the built-in groups (IPGroup_Any has a per-site id and no buildIn flag); never managed
BUILT_IN = {(0, "IPGroup_Any"), (3, "IPv6Group_Any")}
NAME_MAX = 64
PORT_RE = re.compile(r"^\d{1,5}(-\d{1,5})?$")
# Sent as null, omitted by GET (null == missing).
NULLS = ("ipv6List", "macAddressList", "portList", "countryList", "portType", "portMaskList", "domainNamePort",
         "ouiList")
# Accepted but never returned (description) or computed by the controller.
WRITE_ONLY = ("description", "count", "resource")
IP_KEYS = ("name", "description", "devices", "addresses", "ip_list", "ipv6_addresses")
PORT_KEYS = ("name", "description", "devices", "addresses", "ip_list", "ports")


def _cidr(where: str, value: Any, v6: bool = False) -> tuple[str, int]:
    ip, _, bits = str(value).partition("/")
    top = 128 if v6 else 32
    try:
        (ipaddress.IPv6Address if v6 else ipaddress.IPv4Address)(ip)
        n = int(bits)
    except ValueError:
        n = -1
    if not 1 <= n <= top:
        what = "IPv6 address (addr/prefix)" if v6 else "IPv4 address (a.b.c.d/n)"
        raise InventoryError(f"{where}: invalid {what}, prefix 1-{top}")
    return ip, n


def _ports(where: str, values: Any) -> list[str]:
    if not isinstance(values, list) or not values:
        raise InventoryError(f"{where}: an IP-Port group needs at least one port")
    out = []
    for p in values:
        s = str(p) if isinstance(p, (int, str)) and not isinstance(p, bool) else ""
        ends = [int(x) for x in s.split("-")] if PORT_RE.match(s) else []
        if not ends or not all(0 <= x <= 65535 for x in ends) or ends != sorted(ends):
            raise InventoryError(f"{where}: invalid port (0-65535 or an ascending range such as 8000-8080)")
        out.append(s)
    return out


def build(item: dict[str, Any], group_type: int, dev_ip: dict[str, str], known: set[str] | None) -> dict[str, Any]:
    """Request body of one entry (group_type 0: ip_groups, 1: ip_port_groups); ipv6_addresses makes type 3.
    `known`: device names (None = skip the device checks, the engine's Ref check covers unknown names)."""
    name = item.get("name")
    label = "IP-Port group" if group_type == 1 else "IP group"
    if not isinstance(name, str) or not name:
        raise InventoryError(f"{label} without name")
    where = f"{label} {name!r}"
    if len(name) > NAME_MAX:
        raise InventoryError(f"{where}: name longer than {NAME_MAX} characters")
    allowed = PORT_KEYS if group_type == 1 else IP_KEYS
    unknown = sorted(set(item) - set(allowed))
    if unknown:
        raise InventoryError(f"{where}: unknown key(s) {', '.join(unknown)}")
    for k in ("devices", "addresses", "ip_list", "ipv6_addresses"):
        if item.get(k) is not None and not isinstance(item[k], list):
            raise InventoryError(f"{where}: {k} must be a list")
    ips: list[dict[str, Any]] = []
    for dev in item.get("devices") or []:
        dev = str(dev)
        if dev not in dev_ip:
            if known is not None and dev not in known:
                raise DanglingReference(f"{where}: devices refers to an unknown device")
            raise InventoryError(f"{where}: device {dev!r} has no ip in the device registry")
        ips.append({"ip": dev_ip[dev], "mask": 32, "description": f"Device: {dev}"})
    for addr in item.get("addresses") or []:
        ip, mask = _cidr(where, addr)
        ips.append({"ip": ip, "mask": mask, "description": ""})
    if item.get("ip_list") is not None:  # replaces devices and addresses (as the role)
        ips = []
        for e in item["ip_list"]:
            if not isinstance(e, dict) or set(e) - {"ip", "mask", "description"}:
                raise InventoryError(f"{where}: ip_list items have ip, mask and description")
            ip, mask = _cidr(where, f"{e.get('ip')}/{e.get('mask')}")
            ips.append({"ip": ip, "mask": mask, "description": str(e.get("description") or "")})
    ipv6 = []
    for addr in item.get("ipv6_addresses") or []:
        ip, prefix = _cidr(where, addr, v6=True)
        ipv6.append({"ip": ip, "prefix": prefix, "description": ""})

    body: dict[str, Any] = {"name": name, **dict.fromkeys(NULLS)}
    body["description"] = str(item.get("description") or "")
    body["count"] = 0
    if group_type == 1:
        body.update({"type": 1, "ipList": ips, "portList": _ports(where, item.get("ports")), "portType": 0,
                     "portMaskList": []})
    elif ipv6:
        if ips:
            raise InventoryError(f"{where}: mixes IPv4 (devices/addresses/ip_list) and ipv6_addresses; use two groups")
        body.update({"type": 3, "ipList": None, "ipv6List": ipv6})
    else:
        if not ips:
            raise InventoryError(f"{where}: no IP address; the controller rejects an empty IP group")
        body.update({"type": 0, "ipList": ips})
    return body


def desired_state(items: list[dict[str, Any]] | None, group_type: int,
                  devices: Iterable[dict[str, Any]] | None) -> list[dict[str, Any]]:
    if items is not None and not isinstance(items, list):
        raise InventoryError(f"{PORT_KEY if group_type == 1 else IP_KEY} must be a list")
    devices = [d for d in devices or [] if isinstance(d, dict)]
    dev_ip = {str(d["name"]): str(d["ip"]) for d in devices if d.get("name") and d.get("ip")}
    known = {str(d.get("name")) for d in devices}
    out, seen = [], set()
    for item in items or []:
        if not isinstance(item, dict):
            raise InventoryError(f"{PORT_KEY if group_type == 1 else IP_KEY}: every item must be a mapping")
        body = build(item, group_type, dev_ip, known)
        if body["name"] in seen:
            raise InventoryError(f"{'IP-Port' if group_type == 1 else 'IP'} group {body['name']!r} defined twice")
        seen.add(body["name"])
        out.append(body)
    return out


# -- strict compare (the role's omada_diff) ---------------------------------

_INT = re.compile(r"^-?\d+$")


def _int_like(v: Any) -> bool:
    return not isinstance(v, bool) and (isinstance(v, int) or (isinstance(v, str) and bool(_INT.match(v))))


def _bool_like(v: Any) -> bool:
    return isinstance(v, bool) or (isinstance(v, str) and v.lower() in ("true", "false"))


def _scalar_eq(e: Any, d: Any) -> bool:
    if isinstance(e, bool) or isinstance(d, bool):
        return _bool_like(e) and _bool_like(d) and str(e).lower() == str(d).lower()
    if _int_like(e) and _int_like(d):
        return int(e) == int(d)
    return isinstance(e, str) == isinstance(d, str) and e == d


def same(e: Any, d: Any) -> bool:
    """`e` (GET) matches `d` (request): keys only in `e` are ignored, a non-null key missing in `e` differs,
    null == missing/empty, lists compare in order, ints may come as strings."""
    if isinstance(d, dict):
        return isinstance(e, dict) and all(same(e[k], v) if k in e else v is None for k, v in d.items())
    if isinstance(d, (list, tuple)):
        return isinstance(e, (list, tuple)) and len(e) == len(d) and all(map(same, e, d))
    if d is None:
        return e in (None, "", [], {})
    return _scalar_eq(e, d)


def changed_fields(have: dict[str, Any], want: dict[str, Any]) -> dict[str, list[Any]]:
    """Top-level fields of `want` that differ (write-only fields are never compared)."""
    return {k: [have.get(k), v] for k, v in want.items()
            if k not in WRITE_ONLY and not (same(have[k], v) if k in have else v is None)}


def diff(desired: list[dict[str, Any]], live: list[dict[str, Any]], resource: str, types: tuple[int, ...],
         cleanup: bool, managed: bool) -> list[Change]:
    """Live groups of `types` keyed by (type, name). Cleanup deletes groups of types[0] (never IPv6 type 3)."""
    by_key: dict[tuple[int, str], dict[str, Any]] = {}
    extra: list[dict[str, Any]] = []
    for obj in live:
        key = (int(obj.get("type", -1)), str(obj.get("name")))
        if key[0] not in types or key in BUILT_IN or obj.get("buildIn") is True:
            continue
        if key in by_key:
            extra.append(obj)  # duplicate name on the controller
        else:
            by_key[key] = obj
    changes: list[Change] = []
    for want in desired:
        have = by_key.get((want["type"], want["name"]))
        if have is None:
            changes.append(Change("create", resource, want["name"], payload=want))
            continue
        fields = changed_fields(have, want)
        if fields:
            changes.append(Change("update", resource, want["name"], have.get("groupId"), fields, payload=want))
    if cleanup and managed:
        wanted = {(d["type"], d["name"]) for d in desired}
        stale = [o for k, o in by_key.items() if k not in wanted and k[0] == types[0]]
        for obj in stale + [o for o in extra if int(o.get("type", -1)) == types[0]]:
            changes.append(Change("delete", resource, str(obj.get("name") or ""), obj.get("groupId")))
    return changes


def fetch(client: OmadaClient, group_type: int) -> list[dict[str, Any]]:
    # `?type=N` is ignored by the controller; the path form filters
    return list((client.site_request("GET", f"{PATH}/{group_type}", params=PAGE) or {}).get("data") or [])


class _Groups(BaseResource):
    """One resource per inventory list. Both read both lists: when either is defined the inventory manages
    groups, and cleanup deletes the unlisted groups of both types (as the role)."""

    key: str
    group_type: int
    types: tuple[int, ...]
    reads = (IP_KEY, PORT_KEY, DEVICES_KEY)

    def _desired(self, inv: dict[str, Any]) -> list[dict[str, Any]]:
        return desired_state(inv.get(self.key), self.group_type, inv.get(DEVICES_KEY))

    def check(self, inv: dict[str, Any], guards: dict[str, Any]) -> list[str]:
        self._desired(inv)
        return []

    def plan(self, client: OmadaClient, inv: dict[str, Any], guards: dict[str, Any],
             cleanup: bool) -> tuple[list[Change], list[str]]:
        managed = inv.get(IP_KEY) is not None or inv.get(PORT_KEY) is not None
        if not managed:
            return [], []
        desired = self._desired(inv)
        live = [o for t in self.types for o in fetch(client, t)]
        return diff(desired, live, self.name, self.types, cleanup, managed), []

    def rollback_leftovers(self, head: dict[str, Any], created: list[dict[str, Any]]) -> list[str]:
        """Creates of a failed apply the rollback cannot undo: IPv6 groups (type 3) HEAD does not define (cleanup
        never deletes type 3)."""
        if self.group_type != 0:
            return []
        v6 = {str(g.get("name")) for g in head.get(IP_KEY) or [] if isinstance(g, dict) and g.get("ipv6_addresses")}
        return [f"IPv6 group {c['name']!r} created by the failed apply may remain (IPv6 groups are never "
                "deleted automatically); if it exists, delete it on the controller by hand"
                for c in created if (c.get("payload") or {}).get("type") == 3 and c["name"] not in v6]

    def ids(self, client: OmadaClient) -> dict[str, str]:
        """name -> groupId, built-in groups included (ACLs may refer to IPGroup_Any); type 0 wins over 3."""
        out: dict[str, str] = {}
        for t in self.types:
            for o in fetch(client, t):
                if o.get("name") and o.get("groupId"):
                    out.setdefault(o["name"], o["groupId"])
        return out

    def apply(self, client: OmadaClient, changes: list[Change], ctx: ApplyContext) -> list[dict[str, Any]]:
        """The engine passes creates/updates and the (deferred) deletes in separate calls; run them in order."""
        done = []
        for c in changes:
            try:
                if c.action == "create":
                    ctx.remember(self.name, c.name, client.site_request("POST", PATH, json=c.payload))
                elif c.action == "update":
                    t = c.payload["type"]  # type: ignore[index]
                    client.site_request("PATCH", f"{PATH}/{t}/{c.id}", json={**c.payload, "resource": 0})
                else:
                    client.site_request("DELETE", f"{PATH}/{self.types[0]}/{c.id}")
            except OmadaError as e:
                raise ApplyError(e, done, c.to_dict()) from e
            done.append(c.to_dict())
        return done


class IpGroups(_Groups):
    name = IP_KEY
    key = IP_KEY
    group_type = 0
    types = (0, 3)


class IpPortGroups(_Groups):
    name = PORT_KEY
    key = PORT_KEY
    group_type = 1
    types = (1,)


_REFS = (Ref("devices", DEVICES_KEY),)
IP_COLLECTION = Collection(IP_KEY, FILE, IP_KEYS, unquoted=frozenset({"devices"}), refs=_REFS, label="IP group")
PORT_COLLECTION = Collection(PORT_KEY, FILE, PORT_KEYS, unquoted=frozenset({"devices"}), refs=_REFS,
                             label="IP-Port group")
