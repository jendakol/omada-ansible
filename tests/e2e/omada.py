"""Test-side controller client. Deliberately independent of omada_core, so tests verify it from outside."""
import time

import requests
import urllib3

SITE = "Test-Automation"  # the only site the tests ever create, change or delete


class Controller:
    PORT_FORWARDS = "/setting/transmission/portForwardings"
    DHCP = "/setting/service/dhcp"
    GROUPS = "/setting/profiles/groups"
    ACLS = "/setting/firewall/acls"
    MDNS = "/setting/service/mdns"
    PPSK = "/setting/profiles/ppsk"
    WLANS = "/setting/wlans"
    ACL_TYPES = {"gateway": 0, "switch": 1, "eap": 2}
    # never returned by GET, required on every write (PUT replaces the rule)
    ACL_WRITE_ONLY = {"biDirectional": False, "ipSec": 0, "customAclOsws": [], "customAclStacks": []}
    ACL_SERVER = ("id", "index", "entryId", "siteId", "resource", "existSyslog", "customAclDevices")
    PF_KEYS = ("status", "externalPort", "forwardIp", "forwardPort", "protocol", "dMZ", "from",
               "interfaceWanPortId", "virtualWanId")

    def __init__(self, url, username, password, verify=True):
        self.url = url.rstrip("/")
        self.username, self.password = username, password
        self.http = requests.Session()
        self.http.verify = verify
        if not verify:  # throwaway controller, self-signed certificate
            urllib3.disable_warnings()
        self.cid = self.site_id = None

    def _send(self, method, path, **kw):
        r = self.http.request(method, self.url + path, timeout=60, **kw)
        r.raise_for_status()
        data = r.json()
        # never include the response body: some of them carry passwords
        assert data.get("errorCode") == 0, f"{method} {path}: errorCode {data.get('errorCode')} {data.get('msg')}"
        return data.get("result")

    def wait_ready(self, timeout=420):
        deadline = time.time() + timeout
        while True:
            try:
                info = self._send("GET", "/api/info")
                self.cid = info["omadacId"]
                return info
            except (requests.RequestException, AssertionError, ValueError):
                if time.time() > deadline:
                    raise TimeoutError(f"controller at {self.url} not ready after {timeout}s")
                time.sleep(3)

    def provision(self):
        """First-run wizard of a fresh controller, as the web UI does it."""
        if self.wait_ready()["configured"]:
            return
        account = {"username": self.username, "password": self.password}
        self._send("POST", f"/{self.cid}/api/v2/anon/local/register", json=account)
        self.login()
        self._send("POST", f"/{self.cid}/api/v2/anon/cmd/wizardConfigForLocal", json={
            "orgName": "e2e", "region": "Czechia", "timeZone": "UTC", "language": 1, "expImprove": False,
            "networkConfig": {"enable": True, "name": "network", "devices": []}})

    def login(self):
        if not self.cid:
            self.wait_ready()
        result = self._send("POST", f"/{self.cid}/api/v2/login",
                            json={"username": self.username, "password": self.password})
        self.http.headers["Csrf-Token"] = result["token"]

    def call(self, method, path, **kw):
        return self._send(method, f"/{self.cid}/api/v2{path}", **kw)

    def _find_site(self):
        sites = self.call("GET", "/sites?currentPage=1&currentPageSize=100")["data"]
        return next((s["id"] for s in sites if s["name"] == SITE), None)

    def delete_site(self):
        site_id = self._find_site()
        if site_id:
            self.call("DELETE", f"/sites/{site_id}")

    def recreate_site(self):
        self.delete_site()
        self.call("POST", "/sites", json={
            "name": SITE, "region": "Czechia", "timeZone": "Europe/Prague", "scenario": "Home",
            "deviceAccountSetting": {"username": "device", "password": "This-Is-Not-Used-1"},
            "tagIds": [], "supportES": False, "supportL2": True})

    def site(self, method, path, **kw):
        if not self.site_id:
            self.site_id = self._find_site()
            assert self.site_id, f"site {SITE} not found"
        return self.call(method, f"/sites/{self.site_id}{path}", **kw)

    def port_forwards(self):
        result = self.site("GET", self.PORT_FORWARDS + "?currentPage=1&currentPageSize=100")
        return {r["name"]: r for r in result.get("data") or []}

    def delete_port_forward(self, name):
        self.site("DELETE", f"{self.PORT_FORWARDS}/{self.port_forwards()[name]['id']}")

    def create_port_forward(self, fields):
        """Create a rule directly on the controller, behind the service's back."""
        wan = self.site("GET", "/setting/wan/networks")["portUuids"]
        self.site("POST", self.PORT_FORWARDS, json={
            "status": True, "dMZ": False, "from": 0, "virtualWanId": [], "interfaceWanPortId": wan, **fields})

    def update_port_forward(self, name, fields):
        """Change fields of a rule directly on the controller, behind the service's back."""
        obj = self.port_forwards()[name]
        body = {"name": name, **{k: obj[k] for k in self.PF_KEYS if k in obj}, **fields}
        self.site("PUT", f"{self.PORT_FORWARDS}/{obj['id']}", json=body)

    def networks(self):
        return {n["name"]: n for n in self.site("GET", "/setting/lan/networks?currentPage=1&currentPageSize=100")["data"]}

    def openapi(self, method, path, json):
        """OpenAPI base with the web session (needs the omada-request-source header)."""
        self.site("GET", "/setting/lan/networks?currentPage=1&currentPageSize=1")  # resolves site_id
        return self._send(method, f"/openapi/v1/{self.cid}/sites/{self.site_id}{path}", json=json,
                          headers={"omada-request-source": "web-local"})

    @staticmethod
    def network_body(name, vlan, subnet, **over):
        """lanNetwork of a plain /24 network (automatic DNS, DHCP .1-.254), changed by `over`."""
        prefix = subnet.rsplit(".", 1)[0]
        return {"name": name, "deviceType": 1, "vlanType": 0, "vlan": vlan, "gatewaySubnet": prefix + ".1/24",
                "dhcpSettings": {"enable": True, "ipRangePool": [{"ipaddrStart": prefix + ".1",
                                                                    "ipaddrEnd": prefix + ".254"}],
                                 "leasetime": 120, "gatewayMode": "auto", "options": [], "dhcpns": "auto"},
                "upnpLanEnable": False, "igmpSnoopEnable": True, "dhcpGuard": {"enable": False},
                "dhcpv6Guard": {"enable": False}, "isolation": False, **over}

    def create_network(self, fields):
        """A network created behind the service's back; `fields` need name, vlan and gatewaySubnet."""
        over = {k: v for k, v in fields.items() if k not in ("name", "vlan", "gatewaySubnet")}
        body = self.network_body(fields["name"], fields["vlan"], fields["gatewaySubnet"], **over)
        self.openapi("POST", "/networks/confirm", {"deviceConfig": {
            "portIsolationEnable": False, "flowControlEnable": False, "deviceList": [], "tagIds": []},
            "lanNetwork": body})

    def update_network(self, name, fields):
        """Change fields of a network behind the service's back."""
        obj = self.networks()[name]
        body = self.network_body(name, obj["vlan"], obj["gatewaySubnet"], id=obj["id"], **fields)
        self.openapi("PUT", f"/networks/{obj['id']}/confirm", {"deviceConfig": {
            "portIsolationEnable": False, "flowControlEnable": False, "deviceList": [],
            "internetPorts": obj.get("interfaceIds") or [], "tagIds": []}, "lanNetwork": body})

    def delete_network(self, name):
        self.site("DELETE", f"/setting/lan/networks/{self.networks()[name]['id']}")

    def ppsk_profiles(self):
        """PPSK profiles by name; the list has no entries, so each is read in detail (`entries`: name, psk and VLAN
        number, VLAN only when set; sorted by name)."""
        out = {}
        for p in self.site("GET", self.PPSK + "?type=0") or []:
            detail = self.site("GET", f"{self.PPSK}/{p['id']}")
            entries = [{"name": e["name"], "psk": e["psk"], **({"vlan": e["vlan"]} if e.get("vlan") else {})}
                       for e in detail.get("ppsk") or []]
            out[p["profileName"]] = {"id": p["id"], "profileName": p["profileName"],
                                     "entries": sorted(entries, key=lambda e: e["name"])}
        return out

    @staticmethod
    def _ppsk_body(name, entries, **extra):
        return {"profileName": name, "type": 0, "ppsk": [{"mac": "", **e} for e in entries], **extra}

    def create_ppsk_profile(self, name, entries):
        """A profile created behind the service's back; entries are {name, psk, vlan?} with a VLAN number."""
        self.site("POST", self.PPSK, json=self._ppsk_body(name, entries))

    def update_ppsk_profile(self, name, entries):
        """Replace the entries of a profile behind the service's back."""
        self.site("POST", f"{self.PPSK}/{self.ppsk_profiles()[name]['id']}",
                  json=self._ppsk_body(name, entries, resource=0))

    def delete_ppsk_profile(self, name):
        self.site("DELETE", f"{self.PPSK}/{self.ppsk_profiles()[name]['id']}")

    def _ssids_path(self):
        """SSIDs of the first WLAN group (the only one the role and the service manage)."""
        wlan = self.site("GET", self.WLANS + "?currentPage=1&currentPageSize=50")["data"][0]["id"]
        return f"{self.WLANS}/{wlan}/ssids"

    def ssids(self):
        """SSIDs by name from the list (the items carry the passphrase in clear text; there is no detail endpoint).
        `vlan`: VLAN number of the fixed VLAN or None; `psk`: the passphrase or None (PPSK)."""
        out = {}
        for d in self.site("GET", self._ssids_path() + "?currentPage=1&currentPageSize=100")["data"]:
            s = d
            vs = d.get("vlanSetting") or {}
            ids = (vs.get("customConfig") or {}).get("lanNetworkVlanIds") or {}
            out[d["name"]] = {
                "id": s["id"], "name": d["name"], "enable": d.get("ssidEnable"), "broadcast": d.get("broadcast"),
                "band": d.get("band"), "security": d.get("security"), "guestNetEnable": d.get("guestNetEnable"),
                "pmfMode": d.get("pmfMode"), "psk": (d.get("pskSetting") or {}).get("securityKey"),
                "vlan": next((v for vs_ in ids.values() for v in vs_), None) if vs.get("mode") == 1 else None,
                "ppskProfileId": (d.get("ppskSetting") or {}).get("ppskProfileId")}
        return out

    def _ssid_body(self, name, psk, vlan=None, enable=True, broadcast=True):
        """What the wifi role sends for a password SSID."""
        net = next((n["id"] for n in self.networks().values() if n.get("vlan") == vlan), None) if vlan else None
        return {
            "name": name, "band": 7, "ssidEnable": enable, "guestNetEnable": False, "security": 3, "broadcast": broadcast,
            "vlanSetting": {"mode": 1, "customConfig": {"customMode": 0, "lanNetworkVlanIds": {net: [vlan]}}}
            if net else {"mode": 0},
            "pskSetting": {"securityKey": psk, "encryptionPsk": 3, "versionPsk": 4, "gikRekeyPskEnable": False},
            "rateLimit": {"downLimitEnable": False, "upLimitEnable": False},
            "ssidRateLimit": {"downLimitEnable": False, "upLimitEnable": False}, "wlanScheduleEnable": False,
            "rateAndBeaconCtrl": {"rate2gCtrlEnable": False, "rate5gCtrlEnable": False, "rate6gCtrlEnable": False},
            "macFilterEnable": False, "wlanId": "", "enable11r": False, "pmfMode": 2,
            "multiCastSetting": {"multiCastEnable": True, "arpCastEnable": True, "filterEnable": False,
                                 "ipv6CastEnable": True, "channelUtil": 100},
            "greEnable": False, "prohibitWifiShare": False, "mloEnable": False}

    def create_ssid(self, name, psk, vlan=None):
        """A password SSID created behind the service's back."""
        self.site("POST", self._ssids_path(), json=self._ssid_body(name, psk, vlan))

    def update_ssid(self, name, fields):
        """Change `psk`, `vlan`, `broadcast` or `enable` of a password SSID behind the service's back (the
        rest is what the role sends; the update ignores `enable`, which has its own endpoint)."""
        current = self.ssids()[name]
        new = {k: current[k] for k in ("psk", "vlan", "enable", "broadcast")} | fields
        self.site("PATCH", f"{self._ssids_path()}/{current['id']}", json=self._ssid_body(name, **new))
        if new["enable"] != current["enable"]:
            self.openapi("PATCH", f"/wireless-network/ssids/{current['id']}/enable", json={"ssidEnable": new["enable"]})

    def delete_ssid(self, name):
        self.site("DELETE", f"{self._ssids_path()}/{self.ssids()[name]['id']}")

    def mdns_rules(self):
        result = self.site("GET", self.MDNS + "?currentPage=1&currentPageSize=50")
        return {r["name"]: r for r in result.get("data") or []}

    def update_mdns(self, name, fields):
        """Change fields of an mDNS rule behind the service's back."""
        obj = self.mdns_rules()[name]
        body = {k: obj[k] for k in ("name", "status", "type", "osg")}
        self.site("PUT", f"{self.MDNS}/{obj['id']}", json={**body, **fields})

    def reservations(self):
        """DHCP reservations keyed by MAC."""
        result = self.site("GET", self.DHCP + "?currentPage=1&currentPageSize=100")
        return {r["mac"]: r for r in result.get("data") or []}

    def create_reservation(self, network, fields):
        net = self.networks()[network]
        self.site("POST", self.DHCP, json={
            "netId": net["id"], "ipStart": net["dhcpSettings"]["ipRangeStart"],
            "ipEnd": net["dhcpSettings"]["ipRangeEnd"], "description": "", "status": True, "options": [], **fields})

    def update_reservation(self, mac, fields):
        obj = self.reservations()[mac]
        net = next(n for n in self.networks().values() if n["id"] == obj["netId"])
        body = {k: obj[k] for k in ("netId", "mac", "clientName", "ip", "description", "status", "options")}
        body.update(ipStart=net["dhcpSettings"]["ipRangeStart"], ipEnd=net["dhcpSettings"]["ipRangeEnd"], **fields)
        self.site("PUT", f"{self.DHCP}/{mac}", json=body)

    def delete_reservation(self, mac):
        self.site("DELETE", f"{self.DHCP}/{mac}")

    def groups(self, gtype):
        """IP groups of one type (0 IP, 1 IP-Port, 3 IPv6) by name, without the built-in IPGroup_Any/IPv6Group_Any."""
        result = self.site("GET", f"{self.GROUPS}/{gtype}?currentPage=1&currentPageSize=1000")
        return {g["name"]: g for g in result.get("data") or []
                if g["name"] not in ("IPGroup_Any", "IPv6Group_Any") and not g.get("buildIn")}

    def create_group(self, gtype, fields):
        extra = {"portList": [], "portType": 0, "portMaskList": []} if gtype == 1 else {}
        self.site("POST", self.GROUPS, json={"type": gtype, "ipList": [], **extra, **fields})

    def update_group(self, gtype, name, fields):
        """PATCH replaces the group: send the current members with the changed fields."""
        obj = self.groups(gtype)[name]
        body = {k: obj[k] for k in ("name", "type", "ipList", "portList", "portType", "portMaskList") if k in obj}
        self.site("PATCH", f"{self.GROUPS}/{gtype}/{obj['groupId']}", json={**body, **fields, "resource": 0})

    def delete_group(self, gtype, name):
        self.site("DELETE", f"{self.GROUPS}/{gtype}/{self.groups(gtype)[name]['groupId']}")

    def acl_list(self, acl_type):
        """Rules of one ACL type in controller (evaluation) order."""
        t = self.ACL_TYPES[acl_type]
        result = self.site("GET", f"{self.ACLS}?currentPage=1&currentPageSize=1000&type={t}")
        return sorted((r for r in result.get("data") or [] if r["type"] == t), key=lambda r: r["index"])

    def acls(self):
        """All rules keyed "<acl_type>/<name>" (as the service names them in plans)."""
        return {f"{a}/{r['name']}": r for a in self.ACL_TYPES for r in self.acl_list(a)}

    def acl_order(self, acl_type):
        return [r["name"] for r in self.acl_list(acl_type)]

    def create_acl(self, acl_type, fields):
        """A rule LAN(VLAN 10) -> VLAN 20 created behind the service's back; `fields` override."""
        nets = {n.get("vlan"): n["id"] for n in self.networks().values()}
        body = {"type": self.ACL_TYPES[acl_type], "status": True, "policy": 1, "protocols": [6], "sourceType": 0,
                "sourceIds": [nets[10]], "destinationType": 0, "destinationIds": [nets[20]],
                "direction": {"wanInIds": [], "vpnInIds": [], "lanToWan": False, "lanToLan": True},
                "stateMode": 0, "syslog": False, **self.ACL_WRITE_ONLY}
        if acl_type == "switch":
            body.update(bindingType=0, customAclPorts=[], etherType={"enable": False})
        self.site("POST", self.ACLS, json={**body, **fields})

    def update_acl(self, acl_type, name, fields):
        """Change fields of a rule behind the service's back (full-body PUT, as the web UI does)."""
        obj = self.acls()[f"{acl_type}/{name}"]
        body = {k: v for k, v in obj.items() if k not in self.ACL_SERVER}
        if acl_type != "switch":
            body.pop("customAclPorts", None)
        self.site("PUT", f"{self.ACLS}/{obj['id']}", json={**body, **self.ACL_WRITE_ONLY, **fields})

    def delete_acl(self, acl_type, name):
        self.site("DELETE", f"{self.ACLS}/{self.acls()[f'{acl_type}/{name}']['id']}")

    def reorder_acls(self, acl_type, names):
        """Put the rules of the type in this order (all of them: a full permutation is always accepted)."""
        ids = {r["name"]: r["id"] for r in self.acl_list(acl_type)}
        assert sorted(ids) == sorted(names), (ids, names)
        self.site("POST", "/cmd/acls/modifyIndex", json={"type": self.ACL_TYPES[acl_type],
                                                         "indexes": {ids[n]: i + 1 for i, n in enumerate(names)}})
