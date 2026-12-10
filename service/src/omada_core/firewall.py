"""Firewall ACL rules (gateway, switch, EAP): inventory -> request body, diff, order and apply.
Same mapping and comparison as the firewall_policies role (omada_acl_build / omada_acl_diff / omada_acl_reorder).
Rules are keyed by (acl_type, name); within each acl_type the inventory order is the controller order."""

import re
from typing import Any

from . import dhcp
from . import ip_groups as ipg
from .changes import ApplyError, Change, DanglingReference, InventoryError
from .client import OmadaClient, OmadaError
from .resource import (NEW, VLANS_KEY, ApplyContext, BaseResource, Collection, Ref, networks_for_plan, placeholder,
                       resolve_id)

KEY = "firewall_acl_rules"
RESOURCE = KEY
FILE = "security_firewall.yml"
PATH = "/setting/firewall/acls"
REORDER_PATH = "/cmd/acls/modifyIndex"
PAGE = {"currentPage": 1, "currentPageSize": 1000}

ACL_TYPES = {"gateway": 0, "switch": 1, "eap": 2}
TYPE_NAMES = {v: k for k, v in ACL_TYPES.items()}
GROUP_AUTO = ("ip_group", "ip-group", "ipgroup")
GROUP_FORCED = {"ip_address_group": 0, "ip-address-group": 0, "ip_port_group": 1, "ip-port-group": 1}
MANAGEMENT = ("gateway_management", "gateway-management", "management")
ACL_GROUP_TYPE = {0: 1, 1: 2}  # source/destination type by group type: 1 = IP group, 2 = IP-Port group
GROUP_RESOURCE = {1: ipg.IP_KEY, 2: ipg.PORT_KEY}
POLICY = {"deny": 0, "drop": 0, "reject": 0, "allow": 1, "accept": 1, "permit": 1}
PROTOCOLS = {
    "all": 256, "icmp": 1, "ggp": 3, "ggg": 3, "ip": 4, "ipencap": 4, "st": 5, "tcp": 6, "egp": 8, "igp": 9,
    "pup": 12, "udp": 17, "hmp": 20, "xns-idp": 22, "rdp": 27, "iso-tp4": 29, "dccp": 33, "xtp": 36,
    "ddp": 37, "idrp-cmtp": 38, "idrp": 45, "rsvp": 46, "gre": 47, "esp": 50, "ah": 51, "skip": 57,
    "icmpv6": 58, "vmtp": 81, "eigrp": 88, "ospf": 89, "ax.25": 93, "ipip": 94, "etherip": 97, "encap": 98,
    "pim": 103, "ipcomp": 108, "vrrp": 112, "l2tp": 115, "is-is": 124, "sctp": 132, "fc": 133,
    "mobility-header": 135, "udp-lite": 136, "mpls-in-ip": 137, "manet": 138, "hip": 139, "shim6": 140,
    "wesp": 141, "rohc": 142,
}
# Accepted by the controller but never returned by GET: sent on every write, not compared.
WRITE_ONLY = ("biDirectional", "ipSec", "customAclOsws", "customAclStacks")
KEYS = ("name", "acl_type", "action", "enabled", "protocols",
        "source_type", "source_vlans", "source_networks", "source_ip_groups", "source_ids",
        "destination_type", "destination_vlans", "destination_networks", "destination_ip_groups", "destination_ids",
        "direction", "bidirectional", "enable_logging", "binding_type", "custom_acl_ports", "ether_type", "mirror")
DIRECTION_KEYS = ("lan_to_lan", "lan_to_wan", "wan_in_ids", "wan_in", "vpn_in_ids", "vpn_in")
# Ids of groups and VLANs the same apply creates are placeholders (resource.NEW): resolved at apply time.
MIRROR_TYPES = ("eap", "switch")
PREFIXES = ("eap-", "switch-", "gateway-")
HEX4 = re.compile(r"^[0-9A-Fa-f]{4}$")


def _truthy(v: Any) -> bool:
    return str(v).lower() in ("true", "yes", "1", "on")


def label(acl_type: str, name: str) -> str:
    """Change name of a rule."""
    return f"{acl_type}/{name}"


def _endpoint(rule: dict[str, Any], side: str, direction: dict[str, Any], ctx: dict[str, Any]) -> tuple[int, list]:
    """(sourceType or destinationType, ids) for one side (the role's _endpoint). ctx["networks"] None: offline,
    VLANs and networks are not resolved."""
    kind = rule.get(side + "_type")
    kind = None if kind is None else str(kind).lower()
    names = rule.get(side + "_ip_groups")
    raw = rule.get(side + "_ids")
    if raw and (kind not in GROUP_FORCED or names):
        # the role ignores them otherwise: refused rather than silently dropped
        raise InventoryError(f"{side}_ids are used only with {side}_type ip_address_group or ip_port_group "
                             f"and without {side}_ip_groups")
    if kind is None and side == "destination" and direction["lanToWan"] and not direction["lanToLan"]:
        any_id = ctx.get("ipgroup_any_id") or ""
        if not any_id:
            raise DanglingReference("built-in IPGroup_Any not found on the controller (LAN-to-WAN destination)")
        return 1, [any_id]
    if kind is None or kind == "network":
        if names:
            raise InventoryError(f"{side}_ip_groups needs {side}_type: ip_group")
        nets = ctx.get("networks")
        if rule.get(side + "_networks"):
            refs, what, field = rule[side + "_networks"], "network", "name"
        else:
            refs, what, field = rule.get(side + "_vlans") or [], "VLAN", "vlan"
        if not isinstance(refs, list):
            raise InventoryError(f"{side}_{what.lower()}s must be a list")
        if nets is None:
            return 0, [f"{what}:{r}" for r in refs]
        table = {str(n.get(field)): n.get("id") for n in nets if n.get(field) is not None}
        missing = [str(r) for r in refs if str(r) not in table]
        if missing:
            # network names are not echoed (input); VLAN ids are numbers
            listed = ", ".join(missing) if all(ipg._int_like(m) for m in missing) else f"({len(missing)})"
            raise DanglingReference(f"{side} {what} {listed} not found on the controller")
        return 0, [table[str(r)] for r in refs]
    if kind in MANAGEMENT:
        if side != "destination":
            raise InventoryError("gateway_management is a destination type only")
        return 5, []
    if kind in GROUP_AUTO or kind in GROUP_FORCED:
        forced = GROUP_FORCED.get(kind)
        if not names:
            ids = rule.get(side + "_ids")
            if ids and forced is not None:
                if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
                    raise InventoryError(f"{side}_ids must be a list of group ids")
                live = (ctx.get("live_ids") or {}).get(forced)  # None offline
                if live is not None and any(i not in live for i in ids):  # not echoed: input
                    raise DanglingReference(f"{side}_ids: a group id not found on the controller as {kind}")
                return ACL_GROUP_TYPE[forced], list(ids)
            raise InventoryError(f"{side}_type {kind} needs {side}_ip_groups")
        if not isinstance(names, list):
            raise InventoryError(f"{side}_ip_groups must be a list")
        groups = [g for g in ctx.get("groups") or [] if g.get("type") in (0, 1)]
        v6 = {g.get("name") for g in ctx.get("groups") or [] if g.get("type") == 3}
        kinds, ids = set(), []
        for n in names:
            found = [g for g in groups if g.get("name") == n and (forced is None or g.get("type") == forced)]
            if not found and n in v6:
                # names here are inventory groups (the Ref check runs first): echoing them is no oracle
                raise InventoryError(f"{side} group '{n}' is an IPv6 group; ACLs take IPv4 IP groups only")
            if not found:
                raise DanglingReference(f"{side}_ip_groups: a group not found"
                                        + ("" if forced is None else f" as {kind}"))
            if len(found) > 1:
                raise InventoryError(f"{side} group '{n}' exists both as an IP group and as an IP-Port group; set "
                                     f"{side}_type: ip_address_group or ip_port_group")
            kinds.add(found[0]["type"])
            ids.append(found[0]["groupId"])
        if len(kinds) > 1:
            raise InventoryError(f"{side}_ip_groups mixes IP groups and IP-Port groups; one side takes one kind")
        return ACL_GROUP_TYPE[kinds.pop()], ids
    raise InventoryError(f"unsupported {side}_type (supported: network, ip_group, ip_address_group, "
                         f"ip_port_group{', gateway_management' if side == 'destination' else ''}); MAC, service "
                         "and device types are not supported: their controller values are unknown")


def _validate(rule: dict[str, Any]) -> None:
    """Checks the role does not make (it ignores unknown keys)."""
    unknown = sorted(set(rule) - set(KEYS))
    if unknown:
        raise InventoryError(f"unknown key(s) {', '.join(unknown)}")
    d = rule.get("direction")
    if d is not None and (not isinstance(d, dict) or set(d) - set(DIRECTION_KEYS)):
        raise InventoryError(f"direction takes {', '.join(DIRECTION_KEYS)}")
    if "mirror" in rule and not isinstance(rule["mirror"], bool):
        raise InventoryError("mirror must be true or false")
    if "_reverse" in str(rule.get("name")):
        raise InventoryError("'_reverse' in a name is reserved by the controller")
    if rule.get("protocols") is not None and not isinstance(rule["protocols"], list):
        raise InventoryError("protocols must be a list")
    et = rule.get("ether_type")
    if et is not None:
        value = et.get("value") if isinstance(et, dict) else None
        if (not isinstance(et, dict) or set(et) - {"enable", "value"} or not isinstance(et.get("enable"), bool)
                or (value is not None and not (isinstance(value, str) and HEX4.match(value)))
                or (et["enable"] and value is None)):
            raise InventoryError("ether_type takes enable (true/false) and value (4 hex digits, e.g. 0800; "
                                 "required when enabled)")
    bt = rule.get("binding_type")
    if bt is not None and (isinstance(bt, bool) or bt not in (0, 1)):
        raise InventoryError("binding_type must be 0 or 1")
    ports = rule.get("custom_acl_ports")
    if ports is not None and (not isinstance(ports, list) or not all(_port_item(p) for p in ports)):
        raise InventoryError("custom_acl_ports must be a list of port ids (strings or numbers) or flat mappings")
    if bt == 1 and str(rule.get("acl_type", "")).lower() == "switch" and not ports:
        raise InventoryError("binding_type 1 needs custom_acl_ports (the controller refuses it without ports)")


def _port_item(p: Any) -> bool:
    scalar = (str, int, float)
    if isinstance(p, dict):
        return all(isinstance(k, str) and (v is None or isinstance(v, (*scalar, bool))) for k, v in p.items())
    return isinstance(p, scalar) and not isinstance(p, bool)


def build(rule: dict[str, Any], ctx: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """(acl_type, request body) of a firewall_acl_rules entry (the role's omada_acl_build). Raises InventoryError
    (DanglingReference for a VLAN, network or group that cannot be resolved)."""
    if not isinstance(rule, dict):
        raise InventoryError(f"{KEY}: every item must be a mapping")
    name = rule.get("name") or ""
    try:
        if not isinstance(name, str) or not name:
            raise InventoryError("name is required")
        _validate(rule)
        if _truthy(rule.get("bidirectional", False)):
            raise InventoryError("bidirectional: true is not supported (the controller creates a '<name>_reverse' "
                                 "copy only on create and never updates it; EAP rejects it). Add an explicit "
                                 "reverse rule with source and destination swapped instead.")
        acl_type = str(rule.get("acl_type", "gateway")).lower()
        if acl_type not in ACL_TYPES:
            raise InventoryError("unknown acl_type (gateway, switch, eap)")
        t = ACL_TYPES[acl_type]
        action = str(rule.get("action", "deny")).lower()
        if action not in POLICY:
            raise InventoryError("unknown action (allow, accept, permit, deny, drop, reject)")
        protocols = []
        for p in rule.get("protocols") or ["all"]:
            if ipg._int_like(p) and 0 <= int(p) <= 256:
                protocols.append(int(p))
            elif isinstance(p, str) and p.lower() in PROTOCOLS:
                protocols.append(PROTOCOLS[p.lower()])
            else:  # not echoed: input
                raise InventoryError("unknown protocol (a name such as all, tcp, udp, icmp, or a number 0-255)")
        d = rule.get("direction")
        if d is None:
            direction = {"wanInIds": [], "vpnInIds": [], "lanToWan": False, "lanToLan": True}
        else:
            direction = {
                "wanInIds": list(d.get("wan_in_ids", d.get("wan_in")) or []),
                "vpnInIds": list(d.get("vpn_in_ids", d.get("vpn_in")) or []),
                "lanToWan": _truthy(d.get("lan_to_wan", False)),
                "lanToLan": _truthy(d.get("lan_to_lan", True)),
            }
        if t == 0 and direction["lanToWan"] and direction["lanToLan"]:
            raise InventoryError("direction: lan_to_wan and lan_to_lan cannot both be true on a gateway rule (the "
                                 "controller refuses it); for LAN-to-WAN set lan_to_lan: false. lan_to_lan defaults "
                                 "to true, and an edit replaces direction as a whole")
        src_type, src_ids = _endpoint(rule, "source", direction, ctx)
        dst_type, dst_ids = _endpoint(rule, "destination", direction, ctx)
        if (t == 0 and direction["lanToLan"] and not direction["lanToWan"]
                and (src_type in (1, 2) or dst_type in (1, 2))):
            raise InventoryError("gateway ACLs take IP groups only for LAN-to-WAN; for LAN-to-LAN use networks "
                                 "or a switch/EAP rule")
        body: dict[str, Any] = {
            "name": name,
            "type": t,
            "status": _truthy(rule.get("enabled", True)),
            "policy": POLICY[action],
            "protocols": protocols,
            "sourceType": src_type,
            "sourceIds": src_ids,
            "destinationType": dst_type,
            "destinationIds": dst_ids,
            "direction": direction,
            "biDirectional": False,
            "ipSec": 0,
            "stateMode": 0,
            "syslog": _truthy(rule.get("enable_logging", False)),
            "customAclOsws": [],
            "customAclStacks": [],
        }
        if t == 1:
            body.update({
                "bindingType": int(rule.get("binding_type", 0)),
                "customAclPorts": list(rule.get("custom_acl_ports") or []),
                "etherType": rule.get("ether_type") or {"enable": False},
            })
    except DanglingReference as e:
        raise DanglingReference(f"firewall rule {name!r}: {e}") from None
    except InventoryError as e:
        raise InventoryError(f"firewall rule {name!r}: {e}") from None
    except (ValueError, KeyError, TypeError, AttributeError):  # builtin messages may quote input
        raise InventoryError(f"firewall rule {name!r}: a value has the wrong type") from None
    return acl_type, body


def _group_ctx(inv: dict[str, Any], live_groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Groups the rules may name: those of the inventory (the engine refuses other names), with the controller id
    when the group exists there, else a placeholder resolved at apply time (created by the same apply)."""
    ids = {(g.get("type"), g.get("name")): g.get("groupId") for g in live_groups}
    out = []
    for key, gtype in ((ipg.IP_KEY, 0), (ipg.PORT_KEY, 1)):
        for item in inv.get(key) or []:
            if not isinstance(item, dict) or not item.get("name"):
                continue
            name = str(item["name"])
            if gtype == 0 and item.get("ipv6_addresses"):
                out.append({"name": name, "type": 3, "groupId": ""})  # not usable in ACLs (for the message)
                continue
            out.append({"name": name, "type": gtype,
                        "groupId": ids.get((gtype, name)) or placeholder(GROUP_RESOURCE[ACL_GROUP_TYPE[gtype]], name)})
    return out


def desired_state(inv: dict[str, Any], ctx: dict[str, Any]) -> list[tuple[str, dict[str, Any], dict[str, Any]]]:
    """[(acl_type, body, inventory item)] in inventory order; duplicates (acl_type, name) are refused."""
    rules = inv.get(KEY)
    if rules is None:
        return []
    if not isinstance(rules, list):
        raise InventoryError(f"{KEY} must be a list")
    out, seen = [], set()
    for rule in rules:
        acl_type, body = build(rule, ctx)
        if (acl_type, body["name"]) in seen:
            raise InventoryError(f"firewall rule {body['name']!r} defined twice for acl_type {acl_type}")
        seen.add((acl_type, body["name"]))
        out.append((acl_type, body, rule))
    return out


def offline_ctx(inv: dict[str, Any]) -> dict[str, Any]:
    return {"networks": None, "groups": _group_ctx(inv, []), "ipgroup_any_id": "IPGroup_Any"}


# -- compare and order ---------------------------------------------------------

def changed_fields(have: dict[str, Any], want: dict[str, Any]) -> dict[str, list[Any]]:
    """Top-level fields of `want` that differ (the role's omada_acl_diff; write-only fields are not compared)."""
    return {k: [have.get(k), v] for k, v in want.items()
            if k not in WRITE_ONLY and not (ipg.same(have[k], v) if k in have else v is None)}


def reorder_map(current: list[dict[str, Any]], desired_ids: list[str]) -> dict[str, int]:
    """modifyIndex `indexes` for one ACL type; {} when already in order (the role's omada_acl_reorder).
    The controller accepts only a permutation of the slots the listed rules hold: the managed rules get their
    own current slots (sorted) in inventory order; unmanaged rules keep theirs."""
    index = {r["id"]: int(r["index"]) for r in current}
    order = [i for i in desired_ids if i in index]
    slots = sorted(index[i] for i in order)
    if all(index[i] == s for i, s in zip(order, slots)):
        return {}
    return dict(zip(order, slots))


def _final_order(live_names: list[str], desired: list[str], gone: set[str]) -> list[str] | None:
    """Order after creates (appended) and reorder, without the rules cleanup deletes; None when no reorder."""
    after = live_names + [n for n in desired if n not in live_names]
    m = reorder_map([{"id": n, "index": i + 1} for i, n in enumerate(after)], desired)
    if not m:
        return None
    slots = list(after)
    for n, s in m.items():
        slots[s - 1] = n
    return [n for n in slots if n not in gone]


def fetch(client: OmadaClient, t: int) -> list[dict[str, Any]]:
    """Rules of one ACL type in controller order."""
    data = (client.site_request("GET", PATH, params={**PAGE, "type": t}) or {}).get("data") or []
    return sorted((r for r in data if int(r.get("type", -1)) == t), key=lambda r: int(r.get("index", 0)))


def _live_groups(client: OmadaClient) -> list[dict[str, Any]]:
    return [g for t in (0, 1) for g in ipg.fetch(client, t)]


def diff(desired: list[tuple[str, dict[str, Any], dict[str, Any]]], live: dict[int, list[dict[str, Any]]],
         cleanup: bool) -> list[Change]:
    """`live`: rules by type for the types that could be read. Updates, creates, reorders, then deletes."""
    changes: list[Change] = []
    by_key = {(t, r.get("name")): r for t, rules in live.items() for r in rules}
    for acl_type, body, _ in desired:
        have = by_key.get((body["type"], body["name"]))
        if have is None:
            changes.append(Change("create", RESOURCE, label(acl_type, body["name"]), payload=body))
            continue
        fields = changed_fields(have, body)
        if fields:
            changes.append(Change("update", RESOURCE, label(acl_type, body["name"]), have.get("id"), fields,
                                  payload=body))
    wanted = {(body["type"], body["name"]) for _, body, _ in desired}
    stale = [r for t, rules in sorted(live.items()) for r in rules if (t, r.get("name")) not in wanted] \
        if cleanup else []
    for t, acl_type in TYPE_NAMES.items():
        if t not in live:
            continue
        names = [body["name"] for _, body, _ in desired if body["type"] == t]
        live_names = [str(r.get("name")) for r in live[t]]
        gone = {str(r.get("name")) for r in stale if int(r["type"]) == t}
        final = _final_order(live_names, names, gone)
        if final is not None:
            changes.append(Change("reorder", RESOURCE, acl_type, fields={"order": [live_names, final]},
                                  payload={"type": t, "order": names}))
    for r in stale:
        changes.append(Change("delete", RESOURCE, label(TYPE_NAMES[int(r["type"])], str(r.get("name"))), r.get("id")))
    return changes


# -- mirror warnings -------------------------------------------------------------

def _base(name: str) -> str:
    low = name.lower()
    for p in PREFIXES:
        if low.startswith(p):
            return low[len(p):]
    return low


def _lan_to_lan(body: dict[str, Any], rule: dict[str, Any]) -> bool:
    """Both sides are networks or groups (not the gateway, not IPGroup_Any as the LAN-to-WAN default)."""
    wan_default = rule.get("destination_type") is None and body["destinationType"] == 1 \
        and body["direction"]["lanToWan"] and not body["direction"]["lanToLan"]
    return body["sourceType"] in (0, 1, 2) and body["destinationType"] in (0, 1, 2) and not wan_default


def mirror_warnings(desired: list[tuple[str, dict[str, Any], dict[str, Any]]]) -> list[str]:
    """LAN-to-LAN EAP/switch rules without a counterpart (same name without the type prefix) in the other type."""
    bases = {t: {_base(body["name"]) for a, body, _ in desired if a == t} for t in MIRROR_TYPES}
    out = []
    for acl_type, body, rule in desired:
        if acl_type not in MIRROR_TYPES or rule.get("mirror") is False or not _lan_to_lan(body, rule):
            continue
        other = MIRROR_TYPES[1 - MIRROR_TYPES.index(acl_type)]
        if _base(body["name"]) not in bases[other]:
            out.append(f"firewall rule {body['name']!r} ({acl_type}) is LAN-to-LAN but has no {other} counterpart "
                       f"(a {other} rule with the same name apart from an EAP-/Switch- prefix); add one or set "
                       "mirror: false")
    return out


# -- apply ---------------------------------------------------------------------

def _resolve(body: dict[str, Any], ctx: ApplyContext) -> dict[str, Any]:
    """Placeholders of groups created by this apply -> their ids."""
    out = dict(body)
    for side in ("source", "destination"):
        ids = body[side + "Ids"]
        if any(isinstance(i, str) and i.startswith(NEW) for i in ids):
            out[side + "Ids"] = [resolve_id(i, ctx) for i in ids]
    return out


def _reorder(client: OmadaClient, t: int, order: list[str], present_only: bool = False) -> None:
    """present_only (automatic rollback): order the rules that exist, skipping those whose create was left out."""
    current = fetch(client, t)
    ids = {r.get("name"): r["id"] for r in current}
    missing = [n for n in order if n not in ids]
    if missing and not present_only:
        raise OmadaError(f"reorder {TYPE_NAMES[t]}: {len(missing)} rule(s) missing on the controller")
    order = [n for n in order if n in ids]
    indexes = reorder_map(current, [ids[n] for n in order])
    if not indexes:
        return
    client.site_request("POST", REORDER_PATH, json={"indexes": indexes, "type": t})
    now = [r.get("name") for r in fetch(client, t) if r.get("name") in set(order)]
    if now != order:
        raise OmadaError(f"reorder {TYPE_NAMES[t]}: the controller did not take the new order")


def apply(client: OmadaClient, changes: list[Change], ctx: ApplyContext) -> list[dict[str, Any]]:
    """Updates, creates, reorders (new rules land at the end of their type), then deletes."""
    done = []
    rank = {"update": 0, "create": 1, "reorder": 2, "delete": 3}
    for c in sorted(changes, key=lambda c: rank[c.action]):
        try:
            if c.action == "create":
                client.site_request("POST", PATH, json=_resolve(c.payload, ctx))  # type: ignore[arg-type]
            elif c.action == "update":
                client.site_request("PUT", f"{PATH}/{c.id}", json=_resolve(c.payload, ctx))  # type: ignore[arg-type]
            elif c.action == "reorder":
                _reorder(client, c.payload["type"], c.payload["order"], ctx.rollback)  # type: ignore[index]
            else:
                client.site_request("DELETE", f"{PATH}/{c.id}")
        except OmadaError as e:
            raise ApplyError(e, done, c.to_dict()) from e
        done.append(c.to_dict())
    return done


class AclRules(BaseResource):
    name = RESOURCE
    reads = (KEY, ipg.IP_KEY, ipg.PORT_KEY, VLANS_KEY)
    requires = (VLANS_KEY, ipg.IP_KEY, ipg.PORT_KEY)

    def check(self, inv: dict[str, Any], guards: dict[str, Any]) -> list[str]:
        desired_state(inv, offline_ctx(inv))
        return []

    def warnings(self, inv: dict[str, Any]) -> list[str]:
        return mirror_warnings(desired_state(inv, offline_ctx(inv)))

    def plan(self, client: OmadaClient, inv: dict[str, Any], guards: dict[str, Any],
             cleanup: bool) -> tuple[list[Change], list[str]]:
        if inv.get(KEY) is None:
            return [], []  # not managed: the role leaves the controller alone
        desired_state(inv, offline_ctx(inv))  # input errors before any controller call
        groups = _live_groups(client)
        ctx = {"networks": networks_for_plan(client.get_paged(dhcp.NETWORKS_PATH), inv), "groups": _group_ctx(inv, groups),
               "live_ids": {t: {g.get("groupId") for g in groups if g.get("type") == t} for t in (0, 1)},
               "ipgroup_any_id": next((g["groupId"] for g in groups
                                       if g.get("type") == 0 and g.get("name") == "IPGroup_Any"), "")}
        desired = desired_state(inv, ctx)
        live: dict[int, list[dict[str, Any]]] = {}
        for t in TYPE_NAMES:
            try:
                live[t] = fetch(client, t)
            except OmadaError:
                if any(body["type"] == t for _, body, _ in desired):
                    raise
                # the controller does not support this ACL type: nothing to manage (as the role)
        return diff(desired, live, cleanup), []

    def apply(self, client: OmadaClient, changes: list[Change], ctx: ApplyContext) -> list[dict[str, Any]]:
        return apply(client, changes, ctx)


_GROUP_REFS = dict(target=ipg.IP_KEY, also=(ipg.PORT_KEY,))
COLLECTION = Collection(
    KEY, FILE, KEYS, label="firewall rule", scope="acl_type", scope_default="gateway", positioned=True,
    unquoted=frozenset({"acl_type", "action", "protocols", "source_type", "destination_type"}),
    refs=(Ref("source_ip_groups", **_GROUP_REFS), Ref("destination_ip_groups", **_GROUP_REFS),
          Ref("source_vlans", VLANS_KEY, by=("id",)), Ref("destination_vlans", VLANS_KEY, by=("id",)),
          Ref("source_networks", VLANS_KEY), Ref("destination_networks", VLANS_KEY)))
