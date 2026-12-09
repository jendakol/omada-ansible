"""Filters shared by the Omada roles (loaded with the omada_controller role, which every play includes)."""

import re

_INT = re.compile(r"^-?\d+$")


def _same(existing, desired):
    if isinstance(desired, dict):
        if not isinstance(existing, dict):
            return False
        # Keys the controller does not echo back cannot be compared and are ignored.
        return all(_same(existing[k], v) for k, v in desired.items() if k in existing)
    if isinstance(desired, (list, tuple)):
        return (isinstance(existing, (list, tuple)) and len(existing) == len(desired)
                and all(_same(e, d) for e, d in zip(existing, desired)))
    if desired is None:
        return existing in (None, "", [], {})
    # The API mixes "3" / 3 / true / "true" between responses and requests
    return str(existing).lower() == str(desired).lower()


def omada_matches(existing, desired):
    """True if every key of `desired` that the controller returns has the same value in `existing`."""
    return _same(existing, desired)


# ---------------------------------------------------------------------------
# Strict compare (ip_groups, firewall_policies)

def _int_like(v):
    if isinstance(v, bool):
        return False
    return isinstance(v, int) or (isinstance(v, str) and bool(_INT.match(v)))


def _bool_like(v):
    return isinstance(v, bool) or (isinstance(v, str) and v.lower() in ("true", "false"))


def _truthy(v):
    return str(v).lower() in ("true", "yes", "1", "on")


def _scalar_eq(e, d):
    if isinstance(e, bool) or isinstance(d, bool):
        return _bool_like(e) and _bool_like(d) and str(e).lower() == str(d).lower()
    if _int_like(e) and _int_like(d):
        return int(e) == int(d)
    return isinstance(e, str) == isinstance(d, str) and e == d


def _diff(e, d, path, out):
    if isinstance(d, dict):
        if not isinstance(e, dict):
            out.append(path or ".")
            return
        for k, v in d.items():
            p = "%s.%s" % (path, k) if path else k
            if k not in e:
                if v is not None:
                    out.append(p)
                continue
            _diff(e[k], v, p, out)
    elif isinstance(d, (list, tuple)):
        if not isinstance(e, (list, tuple)) or len(e) != len(d):
            out.append(path)
            return
        for i, (x, y) in enumerate(zip(e, d)):
            _diff(x, y, "%s[%d]" % (path, i), out)
    elif d is None:
        if e not in (None, "", [], {}):
            out.append(path)
    elif not _scalar_eq(e, d):
        out.append(path)


def omada_diff(existing, desired, ignore=()):
    """Paths where `existing` (GET) differs from `desired` (request body); [] means equal.

    Strict: a non-null desired key missing in `existing` is a difference, lists compare in order,
    ints and bools may come as strings. Top-level keys in `ignore` (write-only fields) are skipped.
    Keys only in `existing` (ids, computed fields) are ignored."""
    if not isinstance(existing, dict):
        return ["."]
    out = []
    _diff(existing, {k: v for k, v in desired.items() if k not in ignore}, "", out)
    return out


def omada_unmanaged(existing, keys):
    """Objects whose "<type>:<name>" is not in `keys`."""
    keys = set(keys)
    return [o for o in existing if "%s:%s" % (o.get("type"), o.get("name")) not in keys]


def omada_dupes(items):
    """Values that occur more than once."""
    seen, dup = set(), []
    for i in items:
        if i in seen and i not in dup:
            dup.append(i)
        seen.add(i)
    return dup


# ---------------------------------------------------------------------------
# IP groups

GROUP_NULLS = ("ipv6List", "macAddressList", "portList", "countryList", "portType", "portMaskList",
               "domainNamePort", "ouiList")
# Accepted but never returned (description) or computed by the controller.
GROUP_WRITE_ONLY = ["description", "count", "resource"]


def omada_ip_group_build(item, group_type, devices=None):
    """Request body for an ip_groups (group_type 0) or ip_port_groups (1) entry.

    Returns {key, type, name, body, warnings, error}. An ip_groups entry with ipv6_addresses becomes type 3."""
    name = item.get("name") or ""
    res = {"name": name, "type": int(group_type), "key": "", "body": {}, "warnings": [], "error": ""}

    def fail(msg):
        res["error"] = "IP group '%s': %s" % (name, msg)
        return res

    if not name:
        return fail("name is required")
    dev_ip = {d.get("name"): d.get("ip") for d in (devices or []) if d.get("ip")}
    ips = []
    for dev in item.get("devices") or []:
        if dev in dev_ip:
            ips.append({"ip": dev_ip[dev], "mask": 32, "description": "Device: %s" % dev})
        else:
            res["warnings"].append("IP group '%s': device '%s' not found in the device registry or has "
                                   "no IP address; skipped" % (name, dev))
    for addr in item.get("addresses") or []:
        ip, _, mask = str(addr).partition("/")
        if not _INT.match(mask):
            return fail("address '%s' must be in CIDR notation (a.b.c.d/n)" % addr)
        ips.append({"ip": ip, "mask": int(mask), "description": ""})
    if item.get("ip_list") is not None:  # replaces devices and addresses
        ips = [{"ip": e["ip"], "mask": int(e["mask"]), "description": e.get("description") or ""}
               for e in item["ip_list"]]
    ipv6 = []
    for addr in item.get("ipv6_addresses") or []:
        ip, _, prefix = str(addr).partition("/")
        if not _INT.match(prefix):
            return fail("IPv6 address '%s' must be in CIDR notation (addr/prefix)" % addr)
        ipv6.append({"ip": ip, "prefix": int(prefix), "description": ""})

    body = {"name": name}
    body.update({k: None for k in GROUP_NULLS})
    body["description"] = item.get("description") or ""
    body["count"] = 0
    if int(group_type) == 1:
        if ipv6:
            return fail("IP-Port groups do not support ipv6_addresses")
        ports = [str(p) for p in item.get("ports") or []]
        if not ports:
            return fail("an IP-Port group needs at least one port")
        body.update({"type": 1, "ipList": ips, "portList": ports, "portType": 0, "portMaskList": []})
    elif ipv6:
        if ips:
            return fail("mixes IPv4 (devices/addresses/ip_list) and ipv6_addresses; use two groups")
        body.update({"type": 3, "ipList": None, "ipv6List": ipv6})
    else:
        if not ips:
            return fail("no IP address (devices not resolved?); the controller rejects an empty IP group")
        body.update({"type": 0, "ipList": ips})
    res.update(type=body["type"], key="%s:%s" % (body["type"], name), body=body)
    return res


# ---------------------------------------------------------------------------
# Firewall ACLs

ACL_TYPES = {"gateway": 0, "switch": 1, "eap": 2}
GROUP_AUTO = ("ip_group", "ip-group", "ipgroup")
GROUP_FORCED = {"ip_address_group": 0, "ip-address-group": 0, "ip_port_group": 1, "ip-port-group": 1}
# ACL source/destination type by group type: 1 = IP group (type 0), 2 = IP-Port group (type 1)
ACL_GROUP_TYPE = {0: 1, 1: 2}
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
ACL_WRITE_ONLY = ["biDirectional", "ipSec", "customAclOsws", "customAclStacks"]


def _endpoint(rule, side, direction, ctx):
    """(sourceType or destinationType, ids) for one side of a rule; raises ValueError."""
    kind = rule.get(side + "_type")
    kind = None if kind is None else str(kind).lower()
    names = rule.get(side + "_ip_groups")
    if kind is None and side == "destination" and direction["lanToWan"] and not direction["lanToLan"]:
        any_id = ctx.get("ipgroup_any_id") or ""
        if not any_id:
            raise ValueError("built-in IPGroup_Any not found on the controller (LAN-to-WAN destination)")
        return 1, [any_id]
    if kind is None or kind == "network":
        if names:
            raise ValueError("%s_ip_groups needs %s_type: ip_group" % (side, side))
        nets = ctx.get("networks") or []
        if rule.get(side + "_networks"):
            table = {str(n.get("name")): n.get("id") for n in nets}
            refs, what = rule[side + "_networks"], "network"
        else:
            table = {str(n.get("vlan")): n.get("id") for n in nets if n.get("vlan") is not None}
            refs, what = rule.get(side + "_vlans") or [], "VLAN"
        missing = [str(r) for r in refs if str(r) not in table]
        if missing:
            raise ValueError("%s %s %s not found on the controller" % (side, what, ", ".join(missing)))
        return 0, [table[str(r)] for r in refs]
    if kind in ("gateway_management", "gateway-management", "management"):
        if side != "destination":
            raise ValueError("gateway_management is a destination type only")
        return 5, []
    if kind in GROUP_AUTO or kind in GROUP_FORCED:
        forced = GROUP_FORCED.get(kind)
        if not names:
            ids = rule.get(side + "_ids")
            if ids and forced is not None:
                return ACL_GROUP_TYPE[forced], list(ids)
            raise ValueError("%s_type %s needs %s_ip_groups" % (side, kind, side))
        groups = [g for g in ctx.get("groups") or [] if g.get("type") in (0, 1)]
        kinds, ids = set(), []
        for n in names:
            found = [g for g in groups if g.get("name") == n and (forced is None or g.get("type") == forced)]
            if not found:
                raise ValueError("%s group '%s' not found on the controller%s" % (
                    side, n, "" if forced is None else " as " + kind))
            if len(found) > 1:
                raise ValueError("%s group '%s' exists both as an IP group and as an IP-Port group; set "
                                 "%s_type: ip_address_group or ip_port_group" % (side, n, side))
            kinds.add(found[0]["type"])
            ids.append(found[0]["groupId"])
        if len(kinds) > 1:
            raise ValueError("%s_ip_groups mixes IP groups and IP-Port groups; one side takes one kind" % side)
        return ACL_GROUP_TYPE[kinds.pop()], ids
    raise ValueError("unsupported %s_type '%s' (supported: network, ip_group, ip_address_group, ip_port_group%s); "
                     "MAC, service and device types are not supported: their controller values are unknown"
                     % (side, kind, ", gateway_management" if side == "destination" else ""))


def omada_acl_build(rule, ctx):
    """Request body for a firewall_acl_rules entry.

    ctx: {networks: [...], groups: [...] (types 0 and 1), ipgroup_any_id}.
    Returns {key, type, name, body, error}. Unknown keys in `rule` (e.g. `mirror`) are ignored."""
    name = rule.get("name") or ""
    res = {"name": name, "type": None, "key": "", "body": {}, "error": ""}
    try:
        if not name:
            raise ValueError("name is required")
        if _truthy(rule.get("bidirectional", False)):
            raise ValueError("bidirectional: true is not supported (the controller creates a '<name>_reverse' "
                             "copy only on create and never updates it; EAP rejects it). Add an explicit "
                             "reverse rule with source and destination swapped instead.")
        acl_type = str(rule.get("acl_type", "gateway")).lower()
        if acl_type not in ACL_TYPES:
            raise ValueError("unknown acl_type '%s' (gateway, switch, eap)" % acl_type)
        t = ACL_TYPES[acl_type]
        action = str(rule.get("action", "deny")).lower()
        if action not in POLICY:
            raise ValueError("unknown action '%s' (allow, deny)" % action)
        protocols = []
        for p in rule.get("protocols") or ["all"]:
            if _int_like(p):
                protocols.append(int(p))
            elif str(p).lower() in PROTOCOLS:
                protocols.append(PROTOCOLS[str(p).lower()])
            else:
                raise ValueError("unknown protocol '%s'" % p)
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
        src_type, src_ids = _endpoint(rule, "source", direction, ctx)
        dst_type, dst_ids = _endpoint(rule, "destination", direction, ctx)
        if (t == 0 and direction["lanToLan"] and not direction["lanToWan"]
                and (src_type in (1, 2) or dst_type in (1, 2))):
            raise ValueError("gateway ACLs take IP groups only for LAN-to-WAN; for LAN-to-LAN use networks "
                             "or a switch/EAP rule")
        body = {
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
        res.update(type=t, key="%d:%s" % (t, name), body=body)
    except (ValueError, KeyError, TypeError) as e:
        res["error"] = "ACL rule '%s': %s" % (name, e)
    return res


def omada_acl_reorder(current, desired_ids):
    """modifyIndex `indexes` map for one ACL type; {} if already in order.

    The controller accepts only a permutation of the slots the listed rules hold, so the managed rules
    get their own current slots (sorted) in config order; unmanaged rules keep their positions."""
    index = {r["id"]: int(r["index"]) for r in current}
    order = [i for i in desired_ids if i in index]
    slots = sorted(index[i] for i in order)
    if all(index[i] == s for i, s in zip(order, slots)):
        return {}
    return dict(zip(order, slots))


class FilterModule(object):
    def filters(self):
        return {
            "omada_matches": omada_matches,
            "omada_diff": omada_diff,
            "omada_unmanaged": omada_unmanaged,
            "omada_dupes": omada_dupes,
            "omada_ip_group_build": omada_ip_group_build,
            "omada_acl_build": omada_acl_build,
            "omada_acl_reorder": omada_acl_reorder,
            "omada_group_diff": lambda existing, body: omada_diff(existing, body, GROUP_WRITE_ONLY),
            "omada_acl_diff": lambda existing, body: omada_diff(existing, body, ACL_WRITE_ONLY),
        }
