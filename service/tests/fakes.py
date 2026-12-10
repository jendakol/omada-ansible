"""In-memory controller standing in for OmadaClient (documentation-range IPs, fake ids)."""
import copy
import ipaddress
import itertools

from omada_core import dhcp
from omada_core import firewall as fw
from omada_core import ip_groups as ipg
from omada_core import multicast as mc
from omada_core import port_forward as pf
from omada_core import ppsk_profiles as ppsk
from omada_core import vlans
from omada_core import wifi_ssids as wifi
from omada_core.client import OmadaError

WAN1 = "1_00000000000000000000000000000001"
WAN2 = "2_00000000000000000000000000000002"
WAN_RESULT = {
    "portUuids": [WAN1, WAN2],
    "wanPortSettings": [{"portName": "WAN1", "portUuid": WAN1}, {"portName": "WAN2", "portUuid": WAN2}],
}


# The inventory VLANs the engine tests run with (conftest) and the controller networks that match them.
VLAN_ITEMS = [
    {"id": 1, "name": "LAN", "subnet": "192.0.2.0/24"},
    {"id": 20, "name": "IoT", "subnet": "198.51.100.0/24"},
    {"id": 30, "name": "Guest", "subnet": "203.0.113.0/24", "dhcp_enabled": False},
]
VLANS_YAML = ("---\nvlans:\n" + "".join(
    f'  - id: {v["id"]}\n    name: "{v["name"]}"\n    subnet: "{v["subnet"]}"\n'
    + ("    dhcp_enabled: false\n" if v.get("dhcp_enabled") is False else "") for v in VLAN_ITEMS))


def live_network(net_id, item, ranges=True, **extra):
    """A network as the list endpoint returns it for the inventory item `item` (in sync with it)."""
    obj = vlans.network_config(item)
    pool = obj["dhcpSettings"]["ipRangePool"][0]
    if ranges:  # the list also carries the range as integers (what dhcp reads)
        obj["dhcpSettings"].update(ipRangeStart=int(ipaddress.IPv4Address(pool["ipaddrStart"])),
                                   ipRangeEnd=int(ipaddress.IPv4Address(pool["ipaddrEnd"])))
    primary = item["id"] == 1
    if primary:
        obj["name"] += "(Default)"
    return {**obj, "id": net_id, "primary": primary, **extra}


NETWORKS = [live_network("net-lan", VLAN_ITEMS[0]), live_network("net-iot", VLAN_ITEMS[1]),
            live_network("net-off", VLAN_ITEMS[2], ranges=False)]


def live_reservation(mac, ip, name, net="net-lan", desc="", status=True):
    """As the list endpoint returns it (no ipStart/ipEnd)."""
    return {"id": "r-" + mac, "netId": net, "mac": mac, "ip": ip, "clientName": name, "description": desc,
            "status": status, "netName": net, "options": []}


def live_rule(name, ext, ip="192.0.2.10", fwd=None, proto=1, wans=(WAN2,), obj_id=None):
    return {
        "id": obj_id or "id-" + name, "site": "site-1", "name": name, "status": True, "from": 0,
        "interfaceWanPortId": list(wans), "virtualWanId": [], "externalPort": ext, "forwardIp": ip,
        "forwardPort": fwd or ext, "protocol": proto, "resource": 0, "existWanIp": False,
        "existVirtualWan": False, "featureDescription": [], "dMZ": False,
    }


BUILT_IN_GROUPS = [
    {"groupId": "g-any", "site": "site-1", "name": "IPGroup_Any", "type": 0, "resource": 0, "count": 1,
     "ipList": [{"ip": "0.0.0.0", "mask": 0, "description": ""}]},
    {"groupId": "BI-IPv6Group_Any", "name": "IPv6Group_Any", "type": 3, "resource": 1, "buildIn": True,
     "ipv6List": [{"ip": "::", "prefix": 0}]},
]


def stored_group(body, group_id):
    """A group as the list endpoint returns it: no description, nulls or ipList `key`; ints; count recomputed."""
    obj = {k: copy.deepcopy(v) for k, v in body.items()
           if v is not None and k not in ("description", "count", "resource")}
    for e in obj.get("ipList") or []:
        e.pop("key", None)
        e["mask"] = int(e["mask"])
    for e in obj.get("ipv6List") or []:
        e["prefix"] = int(e["prefix"])
    if "portList" in obj:
        obj["portList"] = [str(p) for p in obj["portList"]]
    obj["type"] = int(obj["type"])
    count = len(obj.get("ipList") or []) + len(obj.get("ipv6List") or []) + len(obj.get("portList") or [])
    return dict(obj, groupId=group_id, site="site-1", resource=0, count=count)


def live_group(name, ips=(), ports=None, group_type=None, group_id=None):
    """`ips`: (ip, mask, description) tuples."""
    body = {"name": name, "type": group_type if group_type is not None else (0 if ports is None else 1),
            "ipList": [{"ip": ip, "mask": m, "description": d} for ip, m, d in ips]}
    if ports is not None:
        body.update(portList=list(ports), portType=0, portMaskList=[])
    return stored_group(body, group_id or "g-" + name)


def stored_acl(body, acl_id, index):
    """An ACL as the list endpoint returns it (probe on 6.3): write-only fields dropped, ids and computed fields
    added, ints; what was not sent is not returned (direction, stateMode)."""
    obj = {k: copy.deepcopy(v) for k, v in body.items() if k not in fw.WRITE_ONLY}
    for k in ("type", "policy", "sourceType", "destinationType"):
        obj[k] = int(obj[k])
    obj.setdefault("syslog", False)
    obj.setdefault("customAclPorts", [])
    return dict(obj, id=acl_id, index=index, entryId=1000 + index, resource=0, siteId="site-1",
                existSyslog=obj["syslog"], customAclDevices=[])


def live_acl(name, acl_type, index, acl_id=None, **fields):
    """A switch/EAP/gateway rule net-lan -> net-iot (allow all), changed by `fields`."""
    t = fw.ACL_TYPES[acl_type]
    body = {"name": name, "type": t, "status": True, "policy": 1, "protocols": [256], "sourceType": 0,
            "sourceIds": ["net-lan"], "destinationType": 0, "destinationIds": ["net-iot"],
            "direction": {"wanInIds": [], "vpnInIds": [], "lanToWan": False, "lanToLan": True}, "stateMode": 0,
            "syslog": False}
    if t == 1:
        body.update(bindingType=0, customAclPorts=[], etherType={"enable": False})
    return stored_acl({**body, **fields}, acl_id or f"acl-{acl_type}-{name}", index)


def live_ppsk(name, entries, pid=None, ssids=()):
    """A PPSK profile as the detail GET returns it; `entries` are (name, psk, vlan or None) -> mac '' as sent."""
    return {"id": pid or f"ppsk-{name}", "profileName": name, "type": 0, "resource": 0, "ssid": list(ssids),
            "ppsk": [{"name": n, "psk": p, "mac": "", **({"vlan": v} if v else {})} for n, p, v in entries]}


def live_ssid(item, network=None, profile=None, ssid_id=None, **extra):
    """An SSID as the controller stores it: the body the role would send for the inventory item `item`
    (see wifi_ssids.desired_state), with the group id in wlanId and a few keys the role does not send."""
    body = wifi.body(wifi.desired_state([item])[0], network, profile)
    return _as_listed({**body, "id": ssid_id or f"ssid-{item['name']}", "wlanId": "wlan-1", "site": "site-1",
                       "rateLimit": {**body["rateLimit"], "rateLimitId": "rl-1"}, **extra})


def _as_listed(body):
    """The list item has no wlanId."""
    return {k: v for k, v in body.items() if k != "wlanId"}


class FakeController:
    def __init__(self, rules=None, reservations=None, networks=NETWORKS, groups=None, acls=None, mdns=None,
                 ppsk_profiles=None, ssids=None, wlans=({"id": "wlan-1", "name": "Default"},)):
        self.rules = [copy.deepcopy(r) for r in rules or []]
        self.mdns = [copy.deepcopy(r) for r in mdns or []]
        self.mdns_unsupported = False  # the mDNS endpoint answers 404
        self.fail_mdns = set()  # methods (POST, PUT) of mDNS writes that fail
        self.acls = [copy.deepcopy(a) for a in acls or []]
        self.fail_acls = set()  # (method, rule name), ("REORDER", type) of ACL writes that fail
        self.ignore_reorder = False  # modifyIndex answers success but changes nothing
        self.groups = copy.deepcopy(BUILT_IN_GROUPS) + [copy.deepcopy(g) for g in groups or []]
        self.fail_groups = set()  # (method, type, name) of group writes that fail
        self.reservations = [copy.deepcopy(r) for r in reservations or []]
        self.networks = copy.deepcopy(networks)
        self.fail = set()  # (method, MAC) of DHCP writes that fail
        self.ppsk = [copy.deepcopy(p) for p in ppsk_profiles or []]
        self.fail_ppsk = set()  # (method, profile name) of PPSK writes that fail
        self.wlans = [copy.deepcopy(w) for w in wlans]
        self.ssids = [copy.deepcopy(s) for s in ssids or []]  # of the first WLAN group
        self.fail_ssids = set()  # (method, SSID name) of SSID writes that fail
        self.openapi_calls = []  # (method, path, json) of OpenAPI requests
        self.switches = {}  # MAC -> (switch detail, {port number: port detail})
        self.on_port_write = None  # callback(port detail, body) after a port write, to distort it
        self.live_devices, self.pending_devices, self.clients, self.uplinks = [], [], [], {}
        self.live_page = None  # smaller pages than asked for
        self.reject_vlans = set()  # VLAN ids that param-check refuses
        self.fail_networks = set()  # (method, VLAN id) of network writes that fail (POST, PUT, DELETE)
        self.fail_rules = {}  # (method, rule name) -> successful writes allowed before it fails
        self.fail_after = set()  # (method, rule name): the write happens, then the call fails once (a timeout)
        self.on_write = None  # callback(method, path) before each write
        self.calls = []
        self.logged_in = 0
        self._ids = itertools.count(1)

    def __call__(self, settings):  # used as client_factory
        return self

    def __enter__(self):
        self.logged_in += 1
        return self

    def __exit__(self, *exc):
        pass

    def get_paged(self, path):
        if path == mc.PATH:
            if self.mdns_unsupported:
                raise OmadaError(f"GET {mc.PATH}: HTTP 404", 404)
            return copy.deepcopy(self.mdns)
        if path == wifi.WLANS_PATH:
            return copy.deepcopy(self.wlans)
        if path == f"{wifi.WLANS_PATH}/wlan-1/ssids":  # the list items carry the passphrase in clear text
            return copy.deepcopy(self.ssids)
        return copy.deepcopy({pf.PATH: self.rules, dhcp.PATH: self.reservations,
                              dhcp.NETWORKS_PATH: self.networks}[path])

    def site_request(self, method, path, json=None, params=None):
        self.calls.append((method, path, json))
        if method != "GET" and self.on_write:
            self.on_write(method, path)
        if path.startswith("/switches/"):
            assert method == "GET"
            parts = path.split("/")[2:]
            if parts[0] not in self.switches:
                raise OmadaError(f"GET {path}: HTTP 200, errorCode -1", 200, -1)
            detail, ports = self.switches[parts[0]]
            return copy.deepcopy(detail if len(parts) == 1 else ports[int(parts[2])])
        if path == pf.WAN_PATH:
            return copy.deepcopy(WAN_RESULT)
        if path.startswith(vlans.PATH + "/"):
            return self._network_delete(method, path)
        if path.startswith(wifi.WLANS_PATH):
            return self._ssid(method, path, json)
        if path.startswith(ppsk.PATH):
            return self._ppsk(method, path, json, params)
        if path.startswith(mc.PATH):
            return self._mdns(method, path, json)
        if path.startswith(dhcp.PATH):
            return self._dhcp(method, path, json)
        if path.startswith(ipg.PATH):
            return self._group(method, path, json)
        if path.startswith(fw.PATH) or path == fw.REORDER_PATH:
            return self._acl(method, path, json, params)
        if method != "GET":
            rule = json["name"] if method == "POST" else next(r["name"] for r in self.rules if r["id"] == path.rsplit("/", 1)[1])
            if (method, rule) in self.fail_rules:
                if self.fail_rules[method, rule] <= 0:
                    raise OmadaError(f"{method} {pf.PATH}: boom", 200, -1)
                self.fail_rules[method, rule] -= 1
        result = self._rule_write(method, path, json)
        if method != "GET" and (method, rule) in self.fail_after:
            self.fail_after.discard((method, rule))
            raise OmadaError(f"{method} {pf.PATH}: timeout", None, None)
        return result

    def _ssid(self, method, path, json):
        """SSIDs of the group wlan-1 (reads go through get_paged); writes take the whole body."""
        _, group, kind, *rest = path[len(wifi.WLANS_PATH):].split("/")
        assert group == "wlan-1" and kind == "ssids", path
        sid = rest[0] if rest else None
        if method == "GET":  # as controller 6.3: there is no detail endpoint
            raise OmadaError(f"GET {path}: HTTP 200, errorCode -1600: Unsupported request path.", 200, -1600)
        name = json["name"] if method == "POST" else next(s["name"] for s in self.ssids if s["id"] == sid)
        if (method, name) in self.fail_ssids:
            raise OmadaError(f"{method} {path}: boom", 200, -1)
        if method == "POST":
            assert json["wlanId"] == ""
            self.ssids.append({**_as_listed(copy.deepcopy(json)), "id": f"ssid-new-{next(self._ids)}"})
            return {"ssidId": self.ssids[-1]["id"]}
        idx = next(i for i, s in enumerate(self.ssids) if s["id"] == sid)
        if method == "DELETE":
            del self.ssids[idx]
            return None
        assert method == "PATCH"
        # as controller 6.3: the update ignores ssidEnable (it has a separate endpoint)
        self.ssids[idx] = {**_as_listed(copy.deepcopy(json)), "id": sid, "ssidEnable": self.ssids[idx]["ssidEnable"]}
        return None

    def _ppsk(self, method, path, json, params):
        """PPSK profiles: the list has no entries; the detail has them with clear-text passwords."""
        pid = path[len(ppsk.PATH):].lstrip("/")
        if method == "GET" and not pid:
            assert params == {"type": 0}, params
            return [{k: v for k, v in p.items() if k != "ppsk"} for p in copy.deepcopy(self.ppsk)]
        if method == "GET":
            return copy.deepcopy(next(p for p in self.ppsk if p["id"] == pid))
        if method == "POST" and not pid:
            if (method, json["profileName"]) in self.fail_ppsk:
                raise OmadaError(f"{method} {ppsk.PATH}: boom", 200, -1)
            assert "resource" not in json and json["type"] == 0
            self.ppsk.append({**copy.deepcopy(json), "id": f"ppsk-new-{next(self._ids)}", "resource": 0, "ssid": []})
            return {"id": self.ppsk[-1]["id"]}
        idx = next(i for i, p in enumerate(self.ppsk) if p["id"] == pid)
        name = self.ppsk[idx]["profileName"]
        if (method, name) in self.fail_ppsk:
            raise OmadaError(f"{method} {ppsk.PATH}: boom", 200, -1)
        if method == "DELETE":
            if self.ppsk[idx]["ssid"]:
                raise OmadaError(f"DELETE {ppsk.PATH}: the profile is used by an SSID", 200, -1)
            del self.ppsk[idx]
            return None
        assert method == "POST" and json["resource"] == 0
        self.ppsk[idx] = {**copy.deepcopy(json), "id": pid, "ssid": self.ppsk[idx]["ssid"]}
        return None

    def _live(self, method, path, json, params, version):
        """The OpenAPI lists of the live state, paged as the controller pages them (`self.live_page` per page)."""
        if path == "/devices/uplink-info":
            return [copy.deepcopy(self.uplinks.get(m, {"deviceMac": m})) for m in json["deviceMacs"]]
        items, paging, version_ = {"/devices": (self.live_devices, params, 1),
                                   "/grid/devices/pending": (self.pending_devices, params, 1),
                                   "/clients": (self.clients, json, 2)}[path]
        assert version == version_
        page = paging["page"]
        size = self.live_page or paging["pageSize"]
        return {"totalRows": len(items), "data": copy.deepcopy(items[(page - 1) * size:page * size])}

    def openapi_request(self, method, path, json=None, params=None, version=1):
        """The network endpoints of the OpenAPI base: param-check, confirm (create), {id}/confirm (update)."""
        self.openapi_calls.append((method, path, copy.deepcopy(json)))
        if path in ("/devices", "/devices/uplink-info", "/grid/devices/pending", "/clients"):
            return self._live(method, path, json, params, version)
        if method != "GET" and self.on_write:
            self.on_write(method, path)
        if path.startswith("/switches/"):
            assert method == "PATCH"
            _, _, mac, _, number = path.split("/")
            port = self.switches[mac][1][int(number)]
            port.update(copy.deepcopy(json))
            if self.on_port_write:
                self.on_port_write(port, json)
            return None
        if path.startswith("/wireless-network/ssids/") and path.endswith("/enable"):
            assert method == "PATCH" and set(json) == {"ssidEnable"}
            sid = path.split("/")[3]
            name = next(s["name"] for s in self.ssids if s["id"] == sid)
            if ("ENABLE", name) in self.fail_ssids:
                raise OmadaError(f"{method} {path}: boom", 200, -1)
            next(s for s in self.ssids if s["id"] == sid)["ssidEnable"] = json["ssidEnable"]
            return None
        lan = json["lanNetwork"] if "lanNetwork" in (json or {}) else json
        if path == "/networks/param-check":
            if any(n["vlan"] == lan["vlan"] for n in self.networks):  # as probed: updates must not call this
                raise OmadaError(f"POST /openapi{path}: HTTP 200, errorCode -34517: This VLAN ID is already used "
                                 "by the LAN interface", 200, -34517)
            if lan["vlan"] in self.reject_vlans:
                raise OmadaError(f"POST /openapi{path}: HTTP 400, errorCode -1001: Invalid request parameters.", 400, -1001)
            return None
        if (method, lan["vlan"]) in self.fail_networks:
            raise OmadaError(f"{method} {path}: boom", 200, -1)
        if path == "/networks/confirm":
            if any(n["vlan"] == lan["vlan"] for n in self.networks):
                raise OmadaError(f"{method} {path}: VLAN exists", 200, -33006)
            self.networks.append(self._stored_network(lan, f"net-new-{next(self._ids)}"))
            return {"id": self.networks[-1]["id"]}
        net_id = path.split("/")[2]
        idx = next(i for i, n in enumerate(self.networks) if n["id"] == net_id)
        assert json["lanNetwork"]["id"] == net_id
        self.networks[idx] = self._stored_network(lan, net_id, self.networks[idx])
        return None

    @staticmethod
    def _stored_network(lan, net_id, old=None):
        """A network as the list endpoint returns it: the primary one is named "<name>(Default)"."""
        obj = {k: copy.deepcopy(v) for k, v in lan.items() if k not in ("deviceMac",)}
        obj.update(id=net_id, primary=bool((old or {}).get("primary")) or lan["vlan"] == 1)
        if old:  # not sent back in a write
            obj.update({k: old[k] for k in ("interfaceIds", "deviceMac") if k in old})
        pool = (obj.get("dhcpSettings") or {}).get("ipRangePool") or []
        if pool:  # the list also carries the range as integers (what dhcp reads)
            obj["dhcpSettings"].update(ipRangeStart=int(ipaddress.IPv4Address(pool[0]["ipaddrStart"])),
                                       ipRangeEnd=int(ipaddress.IPv4Address(pool[0]["ipaddrEnd"])))
        if obj["primary"]:
            obj["name"] += "(Default)"
        return obj

    def _network_delete(self, method, path):
        assert method == "DELETE", method
        net = next(n for n in self.networks if n["id"] == path.rsplit("/", 1)[1])
        if (method, net["vlan"]) in self.fail_networks:
            raise OmadaError(f"{method} {vlans.PATH}: boom", 200, -1)
        if net.get("primary"):
            raise OmadaError(f"{method} {vlans.PATH}: the primary network cannot be deleted", 200, -1)
        self.networks.remove(net)
        return None

    def _rule_write(self, method, path, json):
        if method == "POST":
            obj = dict(json, id=f"new-{next(self._ids)}")
            self.rules.append(obj)
            return obj
        obj_id = path.rsplit("/", 1)[1]
        idx = next(i for i, r in enumerate(self.rules) if r["id"] == obj_id)
        if method == "PUT":
            self.rules[idx].update(json)
        elif method == "DELETE":
            del self.rules[idx]
        return None

    def _mdns(self, method, path, body):
        """mDNS rules: the list also carries `resource`; POST/PUT store the body as sent."""
        if method in self.fail_mdns:
            raise OmadaError(f"{method} {mc.PATH}: boom", 200, -1)
        if method == "POST":
            self.mdns.append(dict(copy.deepcopy(body), id=f"mdns-new-{next(self._ids)}", resource=0))
            return None
        obj = next(r for r in self.mdns if r["id"] == path.rsplit("/", 1)[1])
        assert method == "PUT", method
        obj.update(copy.deepcopy(body))
        return None

    def _dhcp(self, method, path, body):
        """Reservations keyed by MAC; like the controller, an IP held by another MAC is refused."""
        mac = body["mac"] if method == "POST" else path.rsplit("/", 1)[1]
        others = [r for r in self.reservations if r["mac"] != mac]
        if (method, mac) in self.fail:
            raise OmadaError(f"{method} {dhcp.PATH}: boom", 200, -1)
        if body and any(r["ip"] == body["ip"] for r in others):
            raise OmadaError(f"{method} {dhcp.PATH}: IP {body['ip']} in use", 200, -33515)
        if method == "DELETE":
            self.reservations = others
            return None
        obj = {k: v for k, v in body.items() if k not in ("ipStart", "ipEnd")}
        self.reservations = others + [dict(obj, id="r-" + mac, netName=body["netId"])]
        return None

    def _group(self, method, path, body):
        """Like the controller (6.3): `?type=` is ignored, the path filters; errors as probed."""
        parts = path[len(ipg.PATH):].strip("/").split("/")
        if method == "GET":
            assert len(parts) == 1 and parts[0], "list groups by /{type}"
            return {"data": copy.deepcopy([g for g in self.groups if g["type"] == int(parts[0])])}
        if method == "POST":
            gtype, obj = int(body["type"]), None
        else:
            gtype = int(parts[0])
            obj = next(g for g in self.groups if g["groupId"] == parts[1] and g["type"] == gtype)
        name = body["name"] if body else obj["name"]
        if (method, gtype, name) in self.fail_groups:
            raise OmadaError(f"{method} {ipg.PATH}: boom", 200, -1)
        if obj is not None and obj["name"] == "IPGroup_Any":
            raise OmadaError(f"{method} {ipg.PATH}: Default IpGroup not allowed to be edited.", 200, -33729)
        if method == "DELETE":
            in_use = [a for a in self.acls for side in ("source", "destination")
                      if a[side + "Type"] == fw.ACL_GROUP_TYPE.get(gtype) and obj["groupId"] in a[side + "Ids"]]
            if in_use:
                code, what = (-33717, "IP group") if gtype == 0 else (-33718, "IP-Port group")
                raise OmadaError(f"{method} {ipg.PATH}: This {what} has been used in the ACL rule.", 200, code)
            self.groups.remove(obj)
            return None
        if gtype == 0 and not body.get("ipList"):
            raise OmadaError(f"{method} {ipg.PATH}: The ipList of group should not be empty.", 200, -1001)
        if gtype == 1 and not body.get("portList"):
            raise OmadaError(f"{method} {ipg.PATH}: The port list of IPPortGroup should not be empty.", 200, -1001)
        if any(g is not obj and g["type"] == gtype and g["name"] == name for g in self.groups):
            raise OmadaError(f"{method} {ipg.PATH}: This group name already exists.", 200, -33702)
        if method == "POST":
            group_id = f"g-new-{next(self._ids)}"
            self.groups.append(stored_group(body, group_id))
            return group_id
        self.groups[self.groups.index(obj)] = stored_group(body, obj["groupId"])
        return None

    def _acl_err(self, method, msg, code):
        raise OmadaError(f"{method} {fw.PATH}: {msg}", 200, code)

    def _acl(self, method, path, body, params):
        """ACLs as probed on 6.3: indexes 1-based per type, new rules last, compacted after a delete; POST returns
        null; PUT replaces (index kept); modifyIndex takes only a permutation of the listed rules' own slots."""
        if path == fw.REORDER_PATH:
            t = int(body["type"])
            if ("REORDER", t) in self.fail_acls:
                self._acl_err(method, "boom", -1)
            mine = {a["id"]: a for a in self.acls if a["type"] == t}
            try:
                new = {i: int(v) for i, v in body["indexes"].items()}
            except (TypeError, ValueError):
                new = None
            if new is None or any(i not in mine for i in new) or \
                    sorted(new.values()) != sorted(mine[i]["index"] for i in new):
                self._acl_err(method, "Invalid request parameters.", -1001)
            if not self.ignore_reorder:
                for i, v in new.items():
                    mine[i]["index"] = v
            return None
        if method == "GET":
            t = int(params["type"])
            data = sorted((a for a in self.acls if a["type"] == t), key=lambda a: a["index"])
            return {"data": copy.deepcopy(data), "totalRows": len(data)}
        obj = None
        if method != "POST":
            obj = next((a for a in self.acls if a["id"] == path.rsplit("/", 1)[1]), None)
            if obj is None:
                self._acl_err(method, "not found", -1001)
        name = body["name"] if body else obj["name"]
        if (method, name) in self.fail_acls:
            self._acl_err(method, "boom", -1)
        if method == "DELETE":
            self.acls.remove(obj)
            for i, a in enumerate(sorted((a for a in self.acls if a["type"] == obj["type"]), key=lambda a: a["index"])):
                a["index"] = i + 1
            return None
        t = int(body["type"])
        if "_reverse" in name:
            self._acl_err(method, "'_reverse' cannot be used, it is a reserved keyword.", -33607)
        if body.get("biDirectional") is True and t == 2:
            self._acl_err(method, "Invalid request parameters.", -1001)
        d = body.get("direction")
        if t == 0 and (d is None or (d.get("lanToLan") and d.get("lanToWan"))):
            self._acl_err(method, "Invalid request parameters.", -1001)
        for side in ("source", "destination"):
            kind, ids = int(body[side + "Type"]), body[side + "Ids"]
            known = ({n["id"] for n in self.networks} if kind == 0 else
                     {g["groupId"] for g in self.groups if g["type"] == {1: 0, 2: 1}[kind]} if kind in (1, 2) else
                     set() if kind == 5 else None)
            if known is None:
                self._acl_err(method, "Invalid request parameters.", -1001)
            if any(i not in known for i in ids):
                self._acl_err(method, "Source or Destination entry does not exist.", -33603)
        if any(a is not obj and a["type"] == t and a["name"] == name for a in self.acls):
            self._acl_err(method, "This name already exists in this site.", -33006)
        if method == "PUT":
            if t == 1 and body.get("bindingType") != obj.get("bindingType"):
                self._acl_err(method, "The binding type cannot be modified.", -33616)
            self.acls[self.acls.index(obj)] = stored_acl(body, obj["id"], obj["index"])
            return None
        index = 1 + sum(a["type"] == t for a in self.acls)
        self.acls.append(stored_acl(body, f"acl-new-{next(self._ids)}", index))
        return None
