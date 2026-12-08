"""Test-side controller client. Deliberately independent of omada_core, so tests verify it from outside."""
import time

import requests
import urllib3

SITE = "Test-Automation"  # the only site the tests ever create, change or delete


class Controller:
    PORT_FORWARDS = "/setting/transmission/portForwardings"
    DHCP = "/setting/service/dhcp"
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
